//! `mastercoin-preflight` — Zero-Trust Pre-Flight Safety Receipt CLI.
//!
//! Run BEFORE signing or funding any BTC <-> MSC swap, BTC <-> Arbitrum USDT swap,
//! or #306 Shielded BTC Vault deposit. Exits with code `0` ONLY when every cryptographic,
//! timelock, bytecode, and unilateral-refund invariant passes; exits with code `2`
//! (`REFUSE TO SIGN`) on ANY failed check.

use std::env;
use std::fs;
use std::process::ExitCode;

use mastercoin_shielded::force_exit::Outpoint as VaultOutpoint;
use mastercoin_swap::adapter::evm::commitment_from_secp_point;
use mastercoin_swap::adapter::evm_rpc::{
    compute_evm_swap_id, parse_eth_address, EvmSwapStage, EvmSwapTuple,
};
use mastercoin_swap::safety_receipt::{
    fetch_live_evm_escrow_state, unix_secs_to_iso8601_utc, verify_btc_msc_preflight,
    verify_btc_usdt_arb_preflight, verify_shielded_vault_preflight, BtcMscFundingOrder,
    BtcMscPreflightInput, BtcUsdtArbPreflightInput, ObservedEvmEscrowState, SafetyReceipt,
    SettlementReceiptExport, SettlementReceiptInput, SettlementStatus, ShieldedVaultPreflightInput,
    CANONICAL_ARBITRUM_ONE_USDC, CANONICAL_ARBITRUM_ONE_USDT, CANONICAL_ETHEREUM_USDC,
    CANONICAL_ETHEREUM_USDT,
};
use mastercoin_swap::secp340::AffinePoint;
use mastercoin_swap::taproot_leg::TaprootNetwork;
use mastercoin_wire::address::Network as WireNetwork;
use mastercoin_wire::hex;

fn usage() -> &'static str {
    "mastercoin-preflight — Zero-Trust Pre-Flight Safety Receipt Verifier\n\n\
USAGE:\n\
  mastercoin-preflight btc-msc [FLAGS] [--json]\n\
      Verify BTC Taproot <-> Omni/MSC P2SH HTLC keys, rogue-key guard, absolute CLTV,\n\
      no-Exodus/no-mainnet-witness destinations, timelocks, and both unilateral refunds.\n\n\
  mastercoin-preflight btc-usdt-arb [FLAGS] [--evm-rpc <url>] [--json]\n\
      Verify BTC Taproot <-> Arbitrum One USDT (or EVM ERC-20/ETH) network parity,\n\
      canonical asset, exact ERC-20 approve cap, 26h Arbitrum force-inclusion margin,\n\
      Stage.Pending early-abort closure, pinned immutable bytecode hash, and BTC refund.\n\n\
  mastercoin-preflight shielded-vault [FLAGS] [--json]\n\
      Verify #306 P2WSH shielded BTC vault via wallet_verify_vault (zero operator-only\n\
      path), pre-broadcast ExitPackage, and unilateral CLTV ExitTx with CPFP anchor.\n\n\
  mastercoin-preflight export-receipt --format json|csv [FLAGS]\n\
      Export an opt-in, single-settlement selective disclosure tax-lot / proof-of-payment\n\
      record (timestamp, asset IDs, txids, lock/claim hashes, fees, status) without\n\
      exposing unrelated wallet history.\n\n\
EXIT CODES:\n\
  0  SAFE TO SIGN (all pre-flight safety invariants verified) / export succeeded\n\
  1  Usage / argument parse / validation / RPC transport error\n\
  2  REFUSE TO SIGN (one or more safety invariants FAILED)\n"
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].clone())
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn req_flag(args: &[String], name: &str) -> Result<String, String> {
    flag_value(args, name).ok_or_else(|| format!("missing required flag {name}"))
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
            1 => Ok(CANONICAL_ETHEREUM_USDT),
            _ => Err(format!("no canonical USDT shortcut for chain_id {chain_id}; pass explicit 0x address")),
        },
        "usdc" => match chain_id {
            42161 => Ok(CANONICAL_ARBITRUM_ONE_USDC),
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

fn run_btc_msc(args: &[String]) -> Result<SafetyReceipt, String> {
    let btc_network = parse_btc_network(
        &flag_value(args, "--btc-network").unwrap_or_else(|| "mainnet".to_string()),
    )?;
    let omni_network = parse_wire_network(
        &flag_value(args, "--omni-network").unwrap_or_else(|| "mainnet".to_string()),
    )?;
    let funding_order = match flag_value(args, "--funding-order")
        .unwrap_or_else(|| "omni-first".to_string())
        .to_ascii_lowercase()
        .as_str()
    {
        "btc-first" => BtcMscFundingOrder::BtcLocksFirst,
        "omni-first" => BtcMscFundingOrder::OmniLocksFirst,
        other => return Err(format!("invalid --funding-order '{other}' (expected btc-first|omni-first)")),
    };
    let current_btc_height: u32 = req_flag(args, "--current-btc-height")?
        .parse()
        .map_err(|_| "invalid --current-btc-height")?;
    let btc_amount_sats: u64 = req_flag(args, "--btc-sats")?
        .parse()
        .map_err(|_| "invalid --btc-sats")?;
    let btc_fee_sats: u64 = flag_value(args, "--btc-fee-sats")
        .unwrap_or_else(|| "1000".to_string())
        .parse()
        .map_err(|_| "invalid --btc-fee-sats")?;
    let btc_csv_blocks: u32 = req_flag(args, "--btc-csv-blocks")?
        .parse()
        .map_err(|_| "invalid --btc-csv-blocks")?;
    let btc_maker_internal_xonly =
        parse_hex_fixed::<32>(&req_flag(args, "--btc-maker-internal-xonly")?, "--btc-maker-internal-xonly")?;
    let btc_maker_refund_xonly =
        parse_hex_fixed::<32>(&req_flag(args, "--btc-maker-refund-xonly")?, "--btc-maker-refund-xonly")?;
    let adaptor_point_t = parse_compressed_point(&req_flag(args, "--adaptor-point")?, "--adaptor-point")?;
    let btc_refund_dest_address = req_flag(args, "--btc-refund-dest")?;
    let expected_btc_p2tr_address = flag_value(args, "--expected-btc-p2tr");

    let omni_property_id: u32 = flag_value(args, "--omni-property-id")
        .unwrap_or_else(|| "1".to_string())
        .parse()
        .map_err(|_| "invalid --omni-property-id")?;
    let omni_property_amount: u64 = req_flag(args, "--omni-amount")?
        .parse()
        .map_err(|_| "invalid --omni-amount")?;
    let omni_funding_btc_sats: u64 = flag_value(args, "--omni-carrier-sats")
        .unwrap_or_else(|| "10000".to_string())
        .parse()
        .map_err(|_| "invalid --omni-carrier-sats")?;
    let omni_fee_sats: u64 = flag_value(args, "--omni-fee-sats")
        .unwrap_or_else(|| "1000".to_string())
        .parse()
        .map_err(|_| "invalid --omni-fee-sats")?;
    let omni_taker_pubkey =
        parse_hex_fixed::<33>(&req_flag(args, "--omni-taker-pubkey")?, "--omni-taker-pubkey")?;
    let omni_maker_pubkey =
        parse_hex_fixed::<33>(&req_flag(args, "--omni-maker-pubkey")?, "--omni-maker-pubkey")?;
    let omni_preimage_hash =
        parse_hex_fixed::<32>(&req_flag(args, "--omni-preimage-hash")?, "--omni-preimage-hash")?;
    let omni_refund_locktime: u32 = req_flag(args, "--omni-refund-locktime")?
        .parse()
        .map_err(|_| "invalid --omni-refund-locktime")?;
    let omni_claim_dest_address = req_flag(args, "--omni-claim-dest")?;
    let omni_refund_dest_address = req_flag(args, "--omni-refund-dest")?;
    let expected_omni_p2sh_address = flag_value(args, "--expected-omni-p2sh");
    let max_slippage_bps: u32 = flag_value(args, "--max-slippage-bps")
        .unwrap_or_else(|| "0".to_string())
        .parse()
        .map_err(|_| "invalid --max-slippage-bps")?;

    let receipt = verify_btc_msc_preflight(&BtcMscPreflightInput {
        btc_network,
        omni_network,
        funding_order,
        current_btc_height,
        btc_amount_sats,
        btc_fee_sats,
        btc_csv_blocks,
        btc_maker_internal_xonly,
        btc_maker_refund_xonly,
        adaptor_point_t,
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
    });
    Ok(if max_slippage_bps > 0 {
        receipt.with_max_slippage_bps(max_slippage_bps)
    } else {
        receipt
    })
}

fn run_btc_usdt_arb(args: &[String]) -> Result<SafetyReceipt, String> {
    let btc_network = parse_btc_network(
        &flag_value(args, "--btc-network").unwrap_or_else(|| "mainnet".to_string()),
    )?;
    let evm_chain_id: u64 = flag_value(args, "--chain-id")
        .unwrap_or_else(|| "42161".to_string())
        .parse()
        .map_err(|_| "invalid --chain-id")?;
    let escrow = parse_eth_address(&req_flag(args, "--escrow")?).map_err(|e| e.to_string())?;
    let evm_asset = resolve_asset_cli(
        evm_chain_id,
        &flag_value(args, "--asset").unwrap_or_else(|| "usdt".to_string()),
    )?;
    let allow_custom_erc20 = has_flag(args, "--allow-custom-erc20");
    let btc_amount_sats: u64 = req_flag(args, "--btc-sats")?
        .parse()
        .map_err(|_| "invalid --btc-sats")?;
    let btc_fee_sats: u64 = flag_value(args, "--btc-fee-sats")
        .unwrap_or_else(|| "1000".to_string())
        .parse()
        .map_err(|_| "invalid --btc-fee-sats")?;
    let evm_amount_atomic: u128 = req_flag(args, "--evm-amount")?
        .parse()
        .map_err(|_| "invalid --evm-amount")?;
    let planned_erc20_approve_amount: u128 = match flag_value(args, "--approve-amount") {
        Some(s) => s.parse().map_err(|_| "invalid --approve-amount")?,
        None => evm_amount_atomic,
    };
    let csv_btc_blocks: u32 = flag_value(args, "--csv-blocks")
        .unwrap_or_else(|| "72".to_string())
        .parse()
        .map_err(|_| "invalid --csv-blocks")?;
    let evm_depositor =
        parse_eth_address(&req_flag(args, "--depositor")?).map_err(|e| e.to_string())?;
    let evm_recipient =
        parse_eth_address(&req_flag(args, "--recipient")?).map_err(|e| e.to_string())?;
    let btc_locker_internal_xonly =
        parse_hex_fixed::<32>(&req_flag(args, "--btc-internal-xonly")?, "--btc-internal-xonly")?;
    let btc_locker_refund_xonly =
        parse_hex_fixed::<32>(&req_flag(args, "--btc-refund-xonly")?, "--btc-refund-xonly")?;
    let btc_refund_dest_address = req_flag(args, "--btc-refund-dest")?;
    let adaptor_point_t = parse_compressed_point(&req_flag(args, "--adaptor-point")?, "--adaptor-point")?;
    let evm_refund_point_r =
        parse_compressed_point(&req_flag(args, "--evm-refund-point")?, "--evm-refund-point")?;
    let now_unix: u64 = match flag_value(args, "--now-unix") {
        Some(s) => s.parse().map_err(|_| "invalid --now-unix")?,
        None => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1_800_000_000),
    };
    let t0_unix: u64 = req_flag(args, "--t0-unix")?
        .parse()
        .map_err(|_| "invalid --t0-unix")?;
    let t1_unix: u64 = req_flag(args, "--t1-unix")?
        .parse()
        .map_err(|_| "invalid --t1-unix")?;
    let escrow_nonce: u64 = flag_value(args, "--escrow-nonce")
        .unwrap_or_else(|| "0".to_string())
        .parse()
        .map_err(|_| "invalid --escrow-nonce")?;
    let expected_escrow_code_hash = match flag_value(args, "--expected-code-hash") {
        Some(h) => Some(parse_hex_fixed::<32>(&h, "--expected-code-hash")?),
        None => None,
    };

    let observed_evm_state = if let Some(rpc_url) = flag_value(args, "--evm-rpc") {
        let socks5 = flag_value(args, "--socks5");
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
            fetch_live_evm_escrow_state(&rpc_url, socks5.as_deref(), evm_chain_id, &escrow, &swap_id)
                .map_err(|e| e.to_string())?,
        )
    } else if let Some(stage_str) = flag_value(args, "--observed-stage") {
        let stage = parse_evm_stage(&stage_str)?;
        let ts: u64 = flag_value(args, "--observed-timestamp")
            .unwrap_or_else(|| now_unix.to_string())
            .parse()
            .map_err(|_| "invalid --observed-timestamp")?;
        let empty_code = has_flag(args, "--observed-empty-code");
        let code_hash = match flag_value(args, "--observed-code-hash") {
            Some(h) => parse_hex_fixed::<32>(&h, "--observed-code-hash")?,
            None if empty_code => [0u8; 32],
            None => {
                return Err(
                    "missing --observed-code-hash <64hex> when using --observed-stage (never auto-copying --expected-code-hash)"
                        .into(),
                )
            }
        };
        Some(ObservedEvmEscrowState {
            chain_id: evm_chain_id,
            finalized_block_number: 1,
            finalized_block_timestamp: ts,
            stage,
            escrow_runtime_code_hash: code_hash,
            escrow_code_non_empty: !empty_code,
        })
    } else {
        None
    };

    let max_slippage_bps: u32 = flag_value(args, "--max-slippage-bps")
        .unwrap_or_else(|| "0".to_string())
        .parse()
        .map_err(|_| "invalid --max-slippage-bps")?;

    let receipt = verify_btc_usdt_arb_preflight(&BtcUsdtArbPreflightInput {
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
        btc_locker_internal_xonly,
        btc_locker_refund_xonly,
        btc_refund_dest_address,
        adaptor_point_t,
        evm_refund_point_r,
        now_unix,
        t0_unix,
        t1_unix,
        escrow_nonce,
        expected_escrow_code_hash,
        observed_evm_state,
    });
    Ok(if max_slippage_bps > 0 {
        receipt.with_max_slippage_bps(max_slippage_bps)
    } else {
        receipt
    })
}

fn run_shielded_vault(args: &[String]) -> Result<SafetyReceipt, String> {
    let denomination_sats: u64 = req_flag(args, "--denomination-sats")?
        .parse()
        .map_err(|_| "invalid --denomination-sats")?;
    let holder_pubkey =
        parse_hex_fixed::<33>(&req_flag(args, "--holder-pubkey")?, "--holder-pubkey")?;
    let op1 = parse_hex_fixed::<33>(&req_flag(args, "--op1-pubkey")?, "--op1-pubkey")?;
    let op2 = parse_hex_fixed::<33>(&req_flag(args, "--op2-pubkey")?, "--op2-pubkey")?;
    let op3 = parse_hex_fixed::<33>(&req_flag(args, "--op3-pubkey")?, "--op3-pubkey")?;
    let funding_height: u32 = req_flag(args, "--funding-height")?
        .parse()
        .map_err(|_| "invalid --funding-height")?;
    let tx_hash = parse_hex_fixed::<32>(&req_flag(args, "--vault-txid")?, "--vault-txid")?;
    let vout: u32 = flag_value(args, "--vault-vout")
        .unwrap_or_else(|| "0".to_string())
        .parse()
        .map_err(|_| "invalid --vault-vout")?;
    let note_commitment =
        parse_hex_fixed::<33>(&req_flag(args, "--note-commitment")?, "--note-commitment")?;
    let exit_preimage =
        parse_hex_fixed::<32>(&req_flag(args, "--exit-preimage")?, "--exit-preimage")?;
    let spk_hex = req_flag(args, "--script-pubkey")?;
    let presented_script_pubkey = hex::decode(
        spk_hex.strip_prefix("0x").unwrap_or(&spk_hex),
    )
    .map_err(|e| format!("invalid --script-pubkey hex: {e}"))?;
    let ws_hex = req_flag(args, "--witness-script")?;
    let revealed_witness_script = hex::decode(
        ws_hex.strip_prefix("0x").unwrap_or(&ws_hex),
    )
    .map_err(|e| format!("invalid --witness-script hex: {e}"))?;
    let exit_fee_rate_sat_per_vb: u64 = flag_value(args, "--exit-fee-rate")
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

fn run_export_receipt(args: &[String]) -> Result<(), String> {
    let format = flag_value(args, "--format")
        .unwrap_or_else(|| "json".to_string())
        .trim()
        .to_ascii_lowercase();
    if format != "json" && format != "csv" {
        return Err(format!(
            "unsupported --format '{format}' (expected json|csv)"
        ));
    }

    let linked_preflight = match flag_value(args, "--preflight-receipt") {
        Some(path) => {
            let raw = fs::read_to_string(&path)
                .map_err(|e| format!("failed to read --preflight-receipt '{path}': {e}"))?;
            Some(SafetyReceipt::from_json(&raw)?)
        }
        None => None,
    };

    let timestamp_utc = if let Some(ts) = flag_value(args, "--timestamp-utc") {
        ts
    } else if let Some(u) = flag_value(args, "--timestamp-unix") {
        let secs: u64 = u.parse().map_err(|_| "invalid --timestamp-unix")?;
        unix_secs_to_iso8601_utc(secs)
    } else {
        return Err("missing required --timestamp-utc or --timestamp-unix".into());
    };

    let flow = flag_value(args, "--flow")
        .or_else(|| linked_preflight.as_ref().map(|r| r.flow.clone()))
        .ok_or_else(|| "missing required flag --flow (or --preflight-receipt)".to_string())?;
    let status = SettlementStatus::parse(&req_flag(args, "--status")?)?;
    let send_asset_id = flag_value(args, "--send-asset")
        .or_else(|| {
            linked_preflight
                .as_ref()
                .map(|r| r.quote_summary.send_asset.clone())
        })
        .ok_or_else(|| "missing required flag --send-asset (or --preflight-receipt)".to_string())?;
    let send_amount = flag_value(args, "--send-amount")
        .or_else(|| {
            linked_preflight
                .as_ref()
                .map(|r| r.quote_summary.send_amount.clone())
        })
        .ok_or_else(|| "missing required flag --send-amount (or --preflight-receipt)".to_string())?;
    let receive_asset_id = flag_value(args, "--receive-asset")
        .or_else(|| {
            linked_preflight
                .as_ref()
                .map(|r| r.quote_summary.receive_asset.clone())
        })
        .ok_or_else(|| {
            "missing required flag --receive-asset (or --preflight-receipt)".to_string()
        })?;
    let receive_amount = flag_value(args, "--receive-amount")
        .or_else(|| {
            linked_preflight
                .as_ref()
                .map(|r| r.quote_summary.receive_amount.clone())
        })
        .ok_or_else(|| {
            "missing required flag --receive-amount (or --preflight-receipt)".to_string()
        })?;
    let funding_txid = req_flag(args, "--funding-txid")?;
    let settlement_txid = flag_value(args, "--settlement-txid");
    let lock_hash = req_flag(args, "--lock-hash")?;
    let claim_hash = flag_value(args, "--claim-hash");
    let miner_fee_sats: u64 = match flag_value(args, "--miner-fee-sats") {
        Some(v) => v.parse().map_err(|_| "invalid --miner-fee-sats")?,
        None => linked_preflight
            .as_ref()
            .map(|r| r.quote_summary.estimated_miner_fee_sats)
            .ok_or_else(|| {
                "missing required flag --miner-fee-sats (or --preflight-receipt)".to_string()
            })?,
    };
    let worst_case_refund_fee_sats: u64 = match flag_value(args, "--worst-case-refund-fee-sats") {
        Some(v) => v
            .parse()
            .map_err(|_| "invalid --worst-case-refund-fee-sats")?,
        None => linked_preflight
            .as_ref()
            .map(|r| r.quote_summary.worst_case_refund_fee_sats)
            .ok_or_else(|| {
                "missing required flag --worst-case-refund-fee-sats (or --preflight-receipt)"
                    .to_string()
            })?,
    };
    let refund_lock_height: u32 = match flag_value(args, "--refund-lock-height") {
        Some(v) => v.parse().map_err(|_| "invalid --refund-lock-height")?,
        None => linked_preflight
            .as_ref()
            .map(|r| r.quote_summary.refund_lock_height)
            .ok_or_else(|| {
                "missing required flag --refund-lock-height (or --preflight-receipt)".to_string()
            })?,
    };
    let preflight_receipt_hash = flag_value(args, "--preflight-receipt-hash")
        .or_else(|| linked_preflight.as_ref().map(|r| r.receipt_hash_sha256.clone()));

    let export = SettlementReceiptExport::new(SettlementReceiptInput {
        timestamp_utc,
        flow,
        status,
        send_asset_id,
        send_amount,
        receive_asset_id,
        receive_amount,
        funding_txid,
        settlement_txid,
        lock_hash,
        claim_hash,
        miner_fee_sats,
        worst_case_refund_fee_sats,
        refund_lock_height,
        preflight_receipt_hash,
    })?;

    let rendered = match format.as_str() {
        "json" => format!("{}\n", export.render_json()),
        "csv" => export.render_csv(),
        _ => unreachable!(),
    };

    if let Some(out_path) = flag_value(args, "--out") {
        fs::write(&out_path, &rendered)
            .map_err(|e| format!("failed to write --out '{out_path}': {e}"))?;
    } else {
        print!("{rendered}");
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 || matches!(args[1].as_str(), "-h" | "--help" | "help") {
        print!("{}", usage());
        return ExitCode::SUCCESS;
    }
    let cmd = args[1].as_str();
    let rest = &args[2..];

    if cmd == "export-receipt" {
        return match run_export_receipt(rest) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(1)
            }
        };
    }

    let json = has_flag(rest, "--json");

    let res = match cmd {
        "btc-msc" => run_btc_msc(rest),
        "btc-usdt-arb" => run_btc_usdt_arb(rest),
        "shielded-vault" => run_shielded_vault(rest),
        other => Err(format!("unknown subcommand '{other}'\n\n{}", usage())),
    };
    match res {
        Ok(receipt) => emit_receipt(&receipt, json),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
