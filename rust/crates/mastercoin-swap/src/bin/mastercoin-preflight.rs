//! `mastercoin-preflight` — Zero-Trust Pre-Flight Safety Receipt CLI.
//!
//! Run BEFORE signing or funding any BTC <-> MSC swap, BTC <-> Arbitrum USDT swap,
//! or #306 Shielded BTC Vault deposit. Exits with code `0` ONLY when every cryptographic,
//! timelock, bytecode, and unilateral-refund invariant passes; exits with code `2`
//! (`REFUSE TO SIGN`) on ANY failed check.

use std::env;
use std::process::ExitCode;

use mastercoin_shielded::force_exit::Outpoint as VaultOutpoint;
use mastercoin_swap::adapter::evm::commitment_from_secp_point;
use mastercoin_swap::adapter::evm_rpc::{
    compute_evm_swap_id, parse_eth_address, EvmSwapStage, EvmSwapTuple,
};
use mastercoin_swap::dleq::CrossCurveDLEQProof;
use mastercoin_swap::safety_receipt::{
    fetch_live_evm_escrow_state_for_swap, verify_btc_msc_preflight,
    verify_btc_usdt_arb_preflight, verify_shielded_vault_preflight, BtcMscFundingOrder,
    BtcMscPreflightInput, BtcUsdtArbPreflightInput, ObservedEvmEscrowState, SafetyReceipt,
    ShieldedVaultPreflightInput, CANONICAL_ARBITRUM_ONE_USDC, CANONICAL_ARBITRUM_ONE_USDT,
    CANONICAL_BASE_USDC, CANONICAL_BASE_USDT, CANONICAL_ETHEREUM_USDC, CANONICAL_ETHEREUM_USDT,
};
use mastercoin_swap::secp340::{AffinePoint, Bip340AdaptorPreSig};
use mastercoin_swap::taproot_leg::TaprootNetwork;
use mastercoin_wire::address::Network as WireNetwork;
use mastercoin_wire::hex;

fn usage() -> &'static str {
    "mastercoin-preflight — Zero-Trust Pre-Flight Safety Receipt Verifier\n\n\
USAGE:\n\
  mastercoin-preflight btc-msc [FLAGS] [--json]\n\
      Verify BTC Taproot <-> Omni/MSC P2SH HTLC keys, rogue-key guard, absolute CLTV,\n\
      no-Exodus/no-mainnet-witness destinations, timelocks, and both unilateral refunds.\n\
      Public binding: --swap-id, --adaptor-presig-r/--adaptor-presig-s,\n\
      --btc-claim-sighash, committed --omni-preimage-hash. Requires explicit\n\
      --btc-funding-confirmations. Always REFUSE: public T and H cannot prove\n\
      sha256(t)==H. Never accepts an adaptor secret. DLEQ is not a substitute.\n\
      Flags must be `--name value`; `--name=value` is rejected.\n\n
  mastercoin-preflight btc-usdt-arb [FLAGS] [--evm-rpc <url>] [--json]\n\
      Verify BTC Taproot <-> Arbitrum One USDT (or EVM ERC-20/ETH) network parity,\n\
      canonical asset, exact ERC-20 approve cap, 26h Arbitrum force-inclusion margin,\n\
      Stage.Pending early-abort closure, pinned immutable bytecode hash, and BTC refund.\n\
      Requires --btc-locker-pubkey and --evm-depositor-btc-pubkey (33-byte compressed).\n\
      Refund x-only key must differ from Alice, Bob, and T. Presented P2TR addresses\n\
      that use BIP-327 a_second=1 KeyAgg are refused as incompatible encodings.\n\n\
  mastercoin-preflight shielded-vault [FLAGS] [--json]\n\
      Verify #306 P2WSH shielded BTC vault via wallet_verify_vault (zero operator-only\n\
      path), pre-broadcast ExitPackage, and unilateral CLTV ExitTx with CPFP anchor.\n\n\
EXIT CODES:\n\
  0  SAFE TO SIGN (all pre-flight safety invariants verified)\n\
  1  Usage / argument parse / RPC transport error\n\
  2  REFUSE TO SIGN (one or more safety invariants FAILED)\n"
}

struct CliArgs {
    values: std::collections::BTreeMap<String, String>,
    switches: std::collections::BTreeSet<String>,
}

impl CliArgs {
    fn parse(args: &[String], allowed: &[&str], switches: &[&str]) -> Result<Self, String> {
        let mut values = std::collections::BTreeMap::new();
        let mut seen_switches = std::collections::BTreeSet::new();
        let mut i = 0;
        while i < args.len() {
            let raw = &args[i];
            if !raw.starts_with("--") {
                return Err("unexpected positional argument".into());
            }
            if raw.contains('=') {
                return Err("unsupported --flag=value form".into());
            }
            if !allowed.contains(&raw.as_str()) && !switches.contains(&raw.as_str()) {
                return Err("unknown flag".into());
            }
            if values.contains_key(raw) || seen_switches.contains(raw) {
                return Err(format!("duplicate flag {raw}"));
            }
            if switches.contains(&raw.as_str()) {
                seen_switches.insert(raw.clone());
                i += 1;
                continue;
            }
            i += 1;
            let value = args
                .get(i)
                .ok_or_else(|| format!("missing value for {raw}"))?;
            if value.starts_with("--") {
                return Err(format!("missing value for {raw}"));
            }
            values.insert(raw.clone(), value.clone());
            i += 1;
        }
        Ok(Self {
            values,
            switches: seen_switches,
        })
    }

    fn value(&self, name: &str) -> Option<String> {
        self.values.get(name).cloned()
    }

    fn has(&self, name: &str) -> bool {
        self.switches.contains(name) || self.values.contains_key(name)
    }

    fn req(&self, name: &str) -> Result<String, String> {
        self.value(name)
            .ok_or_else(|| format!("missing required flag {name}"))
    }
}

fn parse_hex_fixed<const N: usize>(s: &str, name: &str) -> Result<[u8; N], String> {
    let clean = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s.trim());
    let bytes = hex::decode(clean).map_err(|e| format!("invalid hex for {name}: {e}"))?;
    if bytes.len() != N {
        return Err(format!("{name} must be {N} bytes ({} hex chars), got {}", N * 2, bytes.len()));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_compressed_point(s: &str, name: &str) -> Result<AffinePoint, String> {
    let bytes = parse_hex_fixed::<33>(s, name)?;
    let prefix = bytes[0];
    if prefix != 0x02 && prefix != 0x03 {
        return Err(format!("{name} must have compressed prefix 0x02 or 0x03, got 0x{prefix:02x}"));
    }
    let mut x = [0u8; 32];
    x.copy_from_slice(&bytes[1..33]);
    let even_pt = AffinePoint::lift_x(&x)
        .ok_or_else(|| format!("{name} x-coordinate is not on secp256k1"))?;
    Ok(if prefix == 0x03 { even_pt.neg() } else { even_pt })
}

fn parse_btc_network(s: &str) -> Result<TaprootNetwork, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "mainnet" | "main" => Ok(TaprootNetwork::Mainnet),
        "testnet" | "test" => Ok(TaprootNetwork::Testnet),
        "signet" => Ok(TaprootNetwork::Signet),
        "regtest" => Ok(TaprootNetwork::Regtest),
        other => Err(format!("unknown BTC network '{other}' (expected mainnet|testnet|signet|regtest)")),
    }
}

fn parse_wire_network(s: &str) -> Result<WireNetwork, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "mainnet" | "main" => Ok(WireNetwork::Mainnet),
        "testnet" | "test" | "signet" => Ok(WireNetwork::Testnet),
        "regtest" => Ok(WireNetwork::Regtest),
        other => Err(format!("unknown Omni network '{other}' (expected mainnet|testnet|regtest)")),
    }
}

fn resolve_asset_cli(chain_id: u64, spec: &str) -> Result<[u8; 20], String> {
    match spec.trim().to_ascii_lowercase().as_str() {
        "eth" | "native" => Ok([0u8; 20]),
        "usdt" | "usdt0" => match chain_id {
            42161 => Ok(CANONICAL_ARBITRUM_ONE_USDT),
            8453 => Ok(CANONICAL_BASE_USDT),
            1 => Ok(CANONICAL_ETHEREUM_USDT),
            _ => Err(format!("no canonical USDT shortcut for chain_id {chain_id}; pass explicit 0x address")),
        },
        "usdc" => match chain_id {
            42161 => Ok(CANONICAL_ARBITRUM_ONE_USDC),
            8453 => Ok(CANONICAL_BASE_USDC),
            1 => Ok(CANONICAL_ETHEREUM_USDC),
            _ => Err(format!("no canonical USDC shortcut for chain_id {chain_id}; pass explicit 0x address")),
        },
        other => parse_eth_address(other).map_err(|e| e.to_string()),
    }
}

fn parse_evm_stage(s: &str) -> Result<EvmSwapStage, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "invalid" => Ok(EvmSwapStage::Invalid),
        "pending" => Ok(EvmSwapStage::Pending),
        "ready" => Ok(EvmSwapStage::Ready),
        "claimed" => Ok(EvmSwapStage::Claimed),
        "refunded" => Ok(EvmSwapStage::Refunded),
        other => Err(format!("unknown --observed-stage '{other}' (expected invalid|pending|ready|claimed|refunded)")),
    }
}

fn emit_receipt(receipt: &SafetyReceipt, json: bool) -> ExitCode {
    if json {
        println!("{}", receipt.render_json());
    } else {
        print!("{}", receipt.render_human());
    }
    if receipt.verdict_safe_to_sign {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

fn reject_raw_secret_flags(args: &[String]) -> Result<(), String> {
    for forbidden in [
        "--adaptor-htlc-witness",
        "--adaptor-secret",
        "--htlc-preimage",
        "--raw-secret",
    ] {
        let eq = format!("{forbidden}=");
        if args.iter().any(|a| a == forbidden || a.starts_with(&eq)) {
            return Err(format!(
                "{forbidden} is not accepted: preflight never takes a raw adaptor secret"
            ));
        }
    }
    Ok(())
}

fn parse_dleq_proof(path_or_hex: &str) -> Result<CrossCurveDLEQProof, String> {
    let need = 4 + 128 * (33 + 32 + 32);
    let raw = if std::path::Path::new(path_or_hex).is_file() {
        let len = std::fs::metadata(path_or_hex)
            .map_err(|e| format!("stat --dleq-proof: {e}"))?
            .len();
        if len > need as u64 {
            return Err(format!("--dleq-proof file is {len} bytes; refusing to read more than {need}"));
        }
        std::fs::read(path_or_hex).map_err(|e| format!("read --dleq-proof: {e}"))?
    } else {
        let hex_body = path_or_hex.strip_prefix("0x").unwrap_or(path_or_hex);
        if hex_body.len() > need * 2 {
            return Err("--dleq-proof hex exceeds the 128-round proof size".into());
        }
        hex::decode(hex_body).map_err(|e| format!("invalid --dleq-proof hex: {e}"))?
    };
    // Wire: rounds_u32_be || 128 * (r_secp_33 || r_ed_32 || response_32)
    if raw.len() < 4 {
        return Err("truncated --dleq-proof".into());
    }
    let rounds = u32::from_be_bytes(raw[0..4].try_into().unwrap());
    if rounds != 128 {
        return Err("DLEQ rounds must be 128".into());
    }
    if raw.len() != need {
        return Err(format!("--dleq-proof must be {need} bytes, got {}", raw.len()));
    }
    let mut r_secp = Vec::with_capacity(128);
    let mut r_ed = Vec::with_capacity(128);
    let mut responses = Vec::with_capacity(128);
    let mut off = 4;
    for _ in 0..128 {
        let mut rs = [0u8; 33];
        rs.copy_from_slice(&raw[off..off + 33]);
        off += 33;
        let mut re = [0u8; 32];
        re.copy_from_slice(&raw[off..off + 32]);
        off += 32;
        let mut resp = [0u8; 32];
        resp.copy_from_slice(&raw[off..off + 32]);
        off += 32;
        r_secp.push(rs);
        r_ed.push(re);
        responses.push(mastercoin_swap::dleq::U256::from_be_bytes(&resp));
    }
    Ok(CrossCurveDLEQProof {
        rounds,
        r_secp,
        r_ed,
        responses,
    })
}

fn run_btc_msc(args: &[String]) -> Result<SafetyReceipt, String> {
    reject_raw_secret_flags(args)?;
    let args = CliArgs::parse(
        args,
        &[
            "--btc-network",
            "--omni-network",
            "--funding-order",
            "--current-btc-height",
            "--btc-sats",
            "--btc-fee-sats",
            "--btc-csv-blocks",
            "--btc-maker-internal-xonly",
            "--btc-maker-refund-xonly",
            "--adaptor-point",
            "--btc-refund-dest",
            "--expected-btc-p2tr",
            "--omni-property-id",
            "--omni-amount",
            "--omni-carrier-sats",
            "--omni-fee-sats",
            "--omni-taker-pubkey",
            "--omni-maker-pubkey",
            "--omni-preimage-hash",
            "--omni-refund-locktime",
            "--omni-claim-dest",
            "--omni-refund-dest",
            "--expected-omni-p2sh",
            "--btc-funding-confirmations",
            "--adaptor-presig-r",
            "--adaptor-presig-s",
            "--adaptor-negated-t",
            "--btc-claim-sighash",
            "--adaptor-point-ed",
            "--dleq-proof",
            "--swap-id",
        ],
        &["--json"],
    )?;
    if let Some(p) = args.value("--dleq-proof") {
        let _ = parse_dleq_proof(&p)?;
    }
    let btc_network = parse_btc_network(
        &args.value("--btc-network").unwrap_or_else(|| "mainnet".to_string()),
    )?;
    let omni_network = parse_wire_network(
        &args.value("--omni-network").unwrap_or_else(|| "mainnet".to_string()),
    )?;
    let funding_order = match args.value("--funding-order")
        .unwrap_or_else(|| "omni-first".to_string())
        .to_ascii_lowercase()
        .as_str()
    {
        "btc-first" => BtcMscFundingOrder::BtcLocksFirst,
        "omni-first" => BtcMscFundingOrder::OmniLocksFirst,
        other => return Err(format!("invalid --funding-order '{other}' (expected btc-first|omni-first)")),
    };
    let current_btc_height: u32 = args.req("--current-btc-height")?
        .parse()
        .map_err(|_| "invalid --current-btc-height")?;
    let btc_amount_sats: u64 = args.req("--btc-sats")?
        .parse()
        .map_err(|_| "invalid --btc-sats")?;
    let btc_fee_sats: u64 = args.value("--btc-fee-sats")
        .unwrap_or_else(|| "1000".to_string())
        .parse()
        .map_err(|_| "invalid --btc-fee-sats")?;
    let btc_csv_blocks: u32 = args.req("--btc-csv-blocks")?
        .parse()
        .map_err(|_| "invalid --btc-csv-blocks")?;
    let btc_maker_internal_xonly =
        parse_hex_fixed::<32>(&args.req("--btc-maker-internal-xonly")?, "--btc-maker-internal-xonly")?;
    let btc_maker_refund_xonly =
        parse_hex_fixed::<32>(&args.req("--btc-maker-refund-xonly")?, "--btc-maker-refund-xonly")?;
    let adaptor_point_t = parse_compressed_point(&args.req("--adaptor-point")?, "--adaptor-point")?;
    let btc_refund_dest_address = args.req("--btc-refund-dest")?;
    let expected_btc_p2tr_address = args.value("--expected-btc-p2tr");

    let omni_property_id: u32 = args.value("--omni-property-id")
        .unwrap_or_else(|| "1".to_string())
        .parse()
        .map_err(|_| "invalid --omni-property-id")?;
    let omni_property_amount: u64 = args.req("--omni-amount")?
        .parse()
        .map_err(|_| "invalid --omni-amount")?;
    let omni_funding_btc_sats: u64 = args.value("--omni-carrier-sats")
        .unwrap_or_else(|| "10000".to_string())
        .parse()
        .map_err(|_| "invalid --omni-carrier-sats")?;
    let omni_fee_sats: u64 = args.value("--omni-fee-sats")
        .unwrap_or_else(|| "1000".to_string())
        .parse()
        .map_err(|_| "invalid --omni-fee-sats")?;
    let omni_taker_pubkey =
        parse_hex_fixed::<33>(&args.req("--omni-taker-pubkey")?, "--omni-taker-pubkey")?;
    let omni_maker_pubkey =
        parse_hex_fixed::<33>(&args.req("--omni-maker-pubkey")?, "--omni-maker-pubkey")?;
    let omni_preimage_hash =
        parse_hex_fixed::<32>(&args.req("--omni-preimage-hash")?, "--omni-preimage-hash")?;
    let omni_refund_locktime: u32 = args.req("--omni-refund-locktime")?
        .parse()
        .map_err(|_| "invalid --omni-refund-locktime")?;
    let omni_claim_dest_address = args.req("--omni-claim-dest")?;
    let omni_refund_dest_address = args.req("--omni-refund-dest")?;
    let expected_omni_p2sh_address = args.value("--expected-omni-p2sh");
    let btc_funding_confirmations: u32 = args.req("--btc-funding-confirmations")?
        .parse()
        .map_err(|_| "invalid --btc-funding-confirmations")?;
    let adaptor_presig = match (
        args.value("--adaptor-presig-r"),
        args.value("--adaptor-presig-s"),
    ) {
        (Some(r), Some(s)) => {
            let r_compressed = parse_hex_fixed::<33>(&r, "--adaptor-presig-r")?;
            let s_hat = parse_hex_fixed::<32>(&s, "--adaptor-presig-s")?;
            let negated_t = match args.value("--adaptor-negated-t")
                .unwrap_or_else(|| "0".to_string())
                .as_str()
            {
                "0" | "false" => false,
                "1" | "true" => true,
                other => {
                    return Err(format!(
                        "invalid --adaptor-negated-t '{other}' (expected 0|1)"
                    ))
                }
            };
            Some(Bip340AdaptorPreSig {
                r_compressed,
                s_hat,
                negated_t,
            })
        }
        (None, None) => None,
        _ => {
            return Err(
                "adaptor pre-signature requires both --adaptor-presig-r and --adaptor-presig-s"
                    .into(),
            )
        }
    };
    let btc_claim_sighash = match args.value("--btc-claim-sighash") {
        Some(h) => Some(parse_hex_fixed::<32>(&h, "--btc-claim-sighash")?),
        None => None,
    };
    let adaptor_point_ed = match args.value("--adaptor-point-ed") {
        Some(h) => Some(parse_hex_fixed::<32>(&h, "--adaptor-point-ed")?),
        None => None,
    };
    // Bound the proof file before any later required-flag parsing can skip it.
    let cross_curve_dleq = match args.value("--dleq-proof") {
        Some(p) => Some(parse_dleq_proof(&p)?),
        None => None,
    };

    let mut input = BtcMscPreflightInput {
        btc_network,
        omni_network,
        funding_order,
        current_btc_height,
        btc_funding_confirmations,
        btc_amount_sats,
        btc_fee_sats,
        btc_csv_blocks,
        btc_maker_internal_xonly,
        btc_maker_refund_xonly,
        adaptor_point_t,
        swap_id: [0u8; 32],
        adaptor_presig,
        btc_claim_sighash,
        adaptor_point_ed,
        cross_curve_dleq,
        btc_refund_dest_address,
        expected_btc_p2tr_address,
        omni_property_id,
        omni_property_amount,
        omni_funding_btc_sats,
        omni_fee_sats,
        omni_taker_pubkey,
        omni_maker_pubkey,
        omni_preimage_hash,
        omni_refund_locktime,
        omni_claim_dest_address,
        omni_refund_dest_address,
        expected_omni_p2sh_address,
    };
    input.swap_id = parse_hex_fixed::<32>(&args.req("--swap-id")?, "--swap-id")?;

    Ok(verify_btc_msc_preflight(&input))
}

fn run_btc_usdt_arb(args: &[String]) -> Result<SafetyReceipt, String> {
    reject_raw_secret_flags(args)?;
    let args = CliArgs::parse(
        args,
        &[
            "--btc-network",
            "--chain-id",
            "--escrow",
            "--asset",
            "--btc-sats",
            "--btc-fee-sats",
            "--evm-amount",
            "--approve-amount",
            "--csv-blocks",
            "--depositor",
            "--recipient",
            "--btc-locker-pubkey",
            "--evm-depositor-btc-pubkey",
            "--btc-refund-xonly",
            "--btc-refund-dest",
            "--expected-btc-p2tr",
            "--adaptor-point",
            "--evm-refund-point",
            "--now-unix",
            "--t0-unix",
            "--t1-unix",
            "--escrow-nonce",
            "--expected-code-hash",
            "--evm-rpc",
            "--socks5",
            "--observed-stage",
            "--observed-timestamp",
            "--observed-code-hash",
        ],
        &["--json", "--allow-custom-erc20", "--observed-empty-code"],
    )?;
    let observed_flags = [
        "--observed-stage",
        "--observed-timestamp",
        "--observed-code-hash",
        "--observed-empty-code",
    ];
    if args.value("--evm-rpc").is_some() && observed_flags.iter().any(|f| args.has(f)) {
        return Err("--evm-rpc cannot be combined with --observed-* flags".into());
    }
    if args.value("--socks5").is_some() && args.value("--evm-rpc").is_none() {
        return Err("--socks5 requires --evm-rpc".into());
    }
    if observed_flags.iter().any(|f| *f != "--observed-stage" && args.has(f))
        && args.value("--observed-stage").is_none()
    {
        return Err("--observed-timestamp, --observed-code-hash, and --observed-empty-code require --observed-stage".into());
    }
    let btc_network = parse_btc_network(
        &args.value("--btc-network").unwrap_or_else(|| "mainnet".to_string()),
    )?;
    let evm_chain_id: u64 = args.value("--chain-id")
        .unwrap_or_else(|| "42161".to_string())
        .parse()
        .map_err(|_| "invalid --chain-id")?;
    let escrow = parse_eth_address(&args.req("--escrow")?).map_err(|e| e.to_string())?;
    let evm_asset = resolve_asset_cli(
        evm_chain_id,
        &args.value("--asset").unwrap_or_else(|| "usdt".to_string()),
    )?;
    let allow_custom_erc20 = args.has("--allow-custom-erc20");
    let btc_amount_sats: u64 = args.req("--btc-sats")?
        .parse()
        .map_err(|_| "invalid --btc-sats")?;
    let btc_fee_sats: u64 = args.value("--btc-fee-sats")
        .unwrap_or_else(|| "1000".to_string())
        .parse()
        .map_err(|_| "invalid --btc-fee-sats")?;
    let evm_amount_atomic: u128 = args.req("--evm-amount")?
        .parse()
        .map_err(|_| "invalid --evm-amount")?;
    let planned_erc20_approve_amount: u128 = match args.value("--approve-amount") {
        Some(s) => s.parse().map_err(|_| "invalid --approve-amount")?,
        None => evm_amount_atomic,
    };
    let csv_btc_blocks: u32 = args.value("--csv-blocks")
        .unwrap_or_else(|| "72".to_string())
        .parse()
        .map_err(|_| "invalid --csv-blocks")?;
    let evm_depositor =
        parse_eth_address(&args.req("--depositor")?).map_err(|e| e.to_string())?;
    let evm_recipient =
        parse_eth_address(&args.req("--recipient")?).map_err(|e| e.to_string())?;
    let btc_locker_pubkey =
        parse_hex_fixed::<33>(&args.req("--btc-locker-pubkey")?, "--btc-locker-pubkey")?;
    let evm_depositor_btc_pubkey = parse_hex_fixed::<33>(
        &args.req("--evm-depositor-btc-pubkey")?,
        "--evm-depositor-btc-pubkey",
    )?;
    let btc_locker_refund_xonly =
        parse_hex_fixed::<32>(&args.req("--btc-refund-xonly")?, "--btc-refund-xonly")?;
    let btc_refund_dest_address = args.req("--btc-refund-dest")?;
    let expected_btc_p2tr_address = args.value("--expected-btc-p2tr");
    let adaptor_point_t = parse_compressed_point(&args.req("--adaptor-point")?, "--adaptor-point")?;
    let evm_refund_point_r =
        parse_compressed_point(&args.req("--evm-refund-point")?, "--evm-refund-point")?;
    let now_unix: u64 = match args.value("--now-unix") {
        Some(s) => s.parse().map_err(|_| "invalid --now-unix")?,
        None => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1_800_000_000),
    };
    let t0_unix: u64 = args.req("--t0-unix")?
        .parse()
        .map_err(|_| "invalid --t0-unix")?;
    let t1_unix: u64 = args.req("--t1-unix")?
        .parse()
        .map_err(|_| "invalid --t1-unix")?;
    let escrow_nonce: u64 = args.value("--escrow-nonce")
        .unwrap_or_else(|| "0".to_string())
        .parse()
        .map_err(|_| "invalid --escrow-nonce")?;
    let expected_escrow_code_hash = match args.value("--expected-code-hash") {
        Some(h) => Some(parse_hex_fixed::<32>(&h, "--expected-code-hash")?),
        None => None,
    };

    let observed_evm_state = if let Some(rpc_url) = args.value("--evm-rpc") {
        let socks5 = args.value("--socks5");
        let claim_commitment = commitment_from_secp_point(adaptor_point_t).map_err(|e| e.to_string())?;
        let refund_commitment =
            commitment_from_secp_point(evm_refund_point_r).map_err(|e| e.to_string())?;
        let tuple = EvmSwapTuple {
            depositor: evm_depositor,
            recipient: evm_recipient,
            asset: evm_asset,
            amount: evm_amount_atomic,
            claim_commitment,
            refund_commitment,
            t0: t0_unix,
            t1: t1_unix,
            nonce: escrow_nonce,
        };
        let swap_id = compute_evm_swap_id(evm_chain_id, &escrow, &tuple);
        Some(
            fetch_live_evm_escrow_state_for_swap(
                &rpc_url,
                socks5.as_deref(),
                evm_chain_id,
                &escrow,
                &evm_asset,
                &evm_depositor,
                &evm_recipient,
                &swap_id,
            )
            .map_err(|e| e.to_string())?,
        )
    } else if let Some(stage_str) = args.value("--observed-stage") {
        let stage = parse_evm_stage(&stage_str)?;
        let ts: u64 = args.value("--observed-timestamp")
            .unwrap_or_else(|| now_unix.to_string())
            .parse()
            .map_err(|_| "invalid --observed-timestamp")?;
        let empty_code = args.has("--observed-empty-code");
        let code_hash = match args.value("--observed-code-hash") {
            Some(h) => parse_hex_fixed::<32>(&h, "--observed-code-hash")?,
            None if empty_code => [0u8; 32],
            None => {
                return Err(
                    "missing --observed-code-hash <64hex> when using --observed-stage (never auto-copying --expected-code-hash)"
                        .into(),
                )
            }
        };
        Some(ObservedEvmEscrowState::clean_immutable(
            evm_chain_id,
            1,
            ts,
            stage,
            code_hash,
            !empty_code,
        ))
    } else {
        None
    };

    Ok(verify_btc_usdt_arb_preflight(&BtcUsdtArbPreflightInput {
        btc_network,
        evm_chain_id,
        escrow,
        evm_asset,
        allow_custom_erc20,
        btc_amount_sats,
        btc_fee_sats,
        evm_amount_atomic,
        planned_erc20_approve_amount,
        csv_btc_blocks,
        evm_depositor,
        evm_recipient,
        btc_locker_pubkey,
        evm_depositor_btc_pubkey,
        btc_locker_refund_xonly,
        btc_refund_dest_address,
        expected_btc_p2tr_address,
        adaptor_point_t,
        evm_refund_point_r,
        now_unix,
        t0_unix,
        t1_unix,
        escrow_nonce,
        expected_escrow_code_hash,
        observed_evm_state,
    }))
}

fn run_shielded_vault(args: &[String]) -> Result<SafetyReceipt, String> {
    reject_raw_secret_flags(args)?;
    let args = CliArgs::parse(
        args,
        &[
            "--denomination-sats",
            "--holder-pubkey",
            "--op1-pubkey",
            "--op2-pubkey",
            "--op3-pubkey",
            "--funding-height",
            "--vault-txid",
            "--vault-vout",
            "--note-commitment",
            "--exit-preimage",
            "--script-pubkey",
            "--witness-script",
            "--exit-fee-rate",
        ],
        &["--json"],
    )?;
    let denomination_sats: u64 = args.req("--denomination-sats")?
        .parse()
        .map_err(|_| "invalid --denomination-sats")?;
    let holder_pubkey =
        parse_hex_fixed::<33>(&args.req("--holder-pubkey")?, "--holder-pubkey")?;
    let op1 = parse_hex_fixed::<33>(&args.req("--op1-pubkey")?, "--op1-pubkey")?;
    let op2 = parse_hex_fixed::<33>(&args.req("--op2-pubkey")?, "--op2-pubkey")?;
    let op3 = parse_hex_fixed::<33>(&args.req("--op3-pubkey")?, "--op3-pubkey")?;
    let funding_height: u32 = args.req("--funding-height")?
        .parse()
        .map_err(|_| "invalid --funding-height")?;
    let tx_hash = parse_hex_fixed::<32>(&args.req("--vault-txid")?, "--vault-txid")?;
    let vout: u32 = args.value("--vault-vout")
        .unwrap_or_else(|| "0".to_string())
        .parse()
        .map_err(|_| "invalid --vault-vout")?;
    let note_commitment =
        parse_hex_fixed::<33>(&args.req("--note-commitment")?, "--note-commitment")?;
    let exit_preimage =
        parse_hex_fixed::<32>(&args.req("--exit-preimage")?, "--exit-preimage")?;
    let spk_hex = args.req("--script-pubkey")?;
    let presented_script_pubkey = hex::decode(
        spk_hex.strip_prefix("0x").unwrap_or(&spk_hex),
    )
    .map_err(|e| format!("invalid --script-pubkey hex: {e}"))?;
    let ws_hex = args.req("--witness-script")?;
    let revealed_witness_script = hex::decode(
        ws_hex.strip_prefix("0x").unwrap_or(&ws_hex),
    )
    .map_err(|e| format!("invalid --witness-script hex: {e}"))?;
    let exit_fee_rate_sat_per_vb: u64 = args.value("--exit-fee-rate")
        .unwrap_or_else(|| "10".to_string())
        .parse()
        .map_err(|_| "invalid --exit-fee-rate")?;

    Ok(verify_shielded_vault_preflight(&ShieldedVaultPreflightInput {
        denomination_sats,
        holder_pubkey,
        operator_pubkeys: [op1, op2, op3],
        funding_height,
        vault_outpoint: VaultOutpoint { tx_hash, vout },
        note_commitment,
        exit_preimage,
        presented_script_pubkey,
        revealed_witness_script,
        exit_fee_rate_sat_per_vb,
    }))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 || matches!(args[1].as_str(), "-h" | "--help" | "help") {
        print!("{}", usage());
        return ExitCode::SUCCESS;
    }
    if let Err(e) = reject_raw_secret_flags(&args[1..]) {
        eprintln!("error: {e}");
        return ExitCode::from(1);
    }
    let cmd = args[1].as_str();
    let rest = &args[2..];
    let json = rest.iter().any(|a| a == "--json");

    let res = match cmd {
        "btc-msc" => run_btc_msc(rest),
        "btc-usdt-arb" => run_btc_usdt_arb(rest),
        "shielded-vault" => run_shielded_vault(rest),
        _ => Err(format!("unknown subcommand\n\n{}", usage())),
    };
    match res {
        Ok(receipt) => emit_receipt(&receipt, json),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
