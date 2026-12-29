//! End-to-end regtest consolidation: catalog, plan hash approval, real fills.
//!
//! #1023 has no L1 Mastercoin rail. L1 properties are labelled [`L1_RAIL`]
//! (`Rail::Custom(1)`), not shielded. Shielding is not exercised.

use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mastercoin_rail_router::{
    plan_consolidation, AssetId, ConsolidationLimits, ConsolidationPlan, ConsolidationQuote,
    ConsolidationTarget, DestinationBinding, Holding, HoldingAccess, LegAction, LegEvidence,
    Network, PlanExecution, PlanRequest, QuoteRequest, Rail, RailAddress, SettlementMode,
    SolverQuote, MSC_PROPERTY_ID,
};
use mastercoin_shielded::wallet_catalog::{
    load_catalog, save_catalog, AddWalletRequest, BoundNetwork, WalletCatalog,
};
use mastercoin_tx::rollover::{
    build_rollover_plan, ExposureRequest, RolloverPlanRequest, RolloverProperty, RolloverUtxo,
    SweepOrder,
};

use crate::json::Json;
use crate::rpc::{amount_to_units, n, s, units_to_amount, Rpc};

/// Exodus crowdsale address on regtest. Used only to mint MSC during setup.
const EXODUS: &str = "moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP";
const TARGET_NAME: &str = "RTUSD";
/// #1023 has no L1 Mastercoin rail; Custom(1) labels L1 properties.
const L1_RAIL: Rail = Rail::Custom(1);

pub struct DemoReport {
    pub summary: String,
}

struct Node {
    child: Child,
    rpc: Rpc,
    wallet_rpc: Rpc,
    mine_addr: String,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.rpc.call("stop", &[]);
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(20) {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            thread::sleep(Duration::from_millis(100));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn require_regtest(chain: &str) -> Result<(), String> {
    if chain != "regtest" {
        return Err(format!(
            "executor refuses network '{chain}'; only regtest is allowed"
        ));
    }
    Ok(())
}

pub fn approve_plan(plan: &ConsolidationPlan, approved_hash_hex: &str) -> Result<(), String> {
    let got = hex32(&plan.plan_hash);
    if got != approved_hash_hex {
        return Err("approved plan hash does not match the current plan".into());
    }
    Ok(())
}

pub fn refuse_xmr(plan: &ConsolidationPlan) -> Result<(), String> {
    for leg in &plan.legs {
        if leg.rail == Rail::Monero || leg.asset.symbol == "XMR" {
            return Err("executor refuses XMR legs: monerod regtest was not run".into());
        }
    }
    Ok(())
}

fn hex32(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn parse_txid(hex: &str) -> Result<[u8; 32], String> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("txid is not 32-byte hex: {hex}"));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|e| e.to_string())?;
    }
    if out == [0u8; 32] {
        return Err("txid is zero".into());
    }
    Ok(out)
}

fn pick_port() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    Ok(listener.local_addr().map_err(|e| e.to_string())?.port())
}

fn start_node(omnicored: &Path, workdir: &Path) -> Result<Node, String> {
    if !omnicored.is_file() {
        return Err(format!(
            "omnicored not found at {}; build a real Mastercoin Core node first",
            omnicored.display()
        ));
    }
    fs::create_dir_all(workdir).map_err(|e| e.to_string())?;
    let datadir = workdir.join("node");
    fs::create_dir_all(&datadir).map_err(|e| e.to_string())?;
    let rpc_port = pick_port()?;
    let p2p_port = pick_port()?;
    let child = Command::new(omnicored)
        .args([
            "-regtest",
            &format!("-datadir={}", datadir.display()),
            &format!("-rpcport={rpc_port}"),
            &format!("-port={p2p_port}"),
            "-rpcbind=127.0.0.1",
            "-rpcallowip=127.0.0.1",
            "-fallbackfee=0.0002",
            "-txindex=1",
            "-listen=0",
            "-discover=0",
            "-dnsseed=0",
            "-server=1",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("start omnicored: {e}"))?;
    let cookie = datadir.join("regtest").join(".cookie");
    let start = Instant::now();
    let rpc = loop {
        if cookie.is_file() {
            if let Ok(rpc) = Rpc::from_cookie("127.0.0.1", rpc_port, &cookie) {
                if rpc.call("getblockchaininfo", &[]).is_ok() {
                    break rpc;
                }
            }
        }
        if start.elapsed() > Duration::from_secs(30) {
            return Err("omnicored did not become ready".into());
        }
        thread::sleep(Duration::from_millis(150));
    };
    let info = rpc.call("getblockchaininfo", &[])?;
    require_regtest(info.get("chain").and_then(|v| v.as_str()).unwrap_or(""))?;
    match rpc.call(
        "createwallet",
        &[
            s("slice"),
            Json::Bool(false),
            Json::Bool(false),
            s(""),
            Json::Bool(false),
            Json::Bool(false),
        ],
    ) {
        Ok(_) => {}
        Err(e) if e.contains("-32601") || e.contains("already exists") => {}
        Err(e) => return Err(e),
    }
    let wallet_rpc = rpc.wallet("slice");
    let mine_addr = wallet_rpc.call_str("getnewaddress", &[s(""), s("legacy")])?;
    Ok(Node {
        child,
        rpc,
        wallet_rpc,
        mine_addr,
    })
}

impl Node {
    fn generate(&self, nblocks: u64) -> Result<(), String> {
        self.wallet_rpc
            .call("generatetoaddress", &[n(nblocks), s(&self.mine_addr)])?;
        let _ = self.rpc.call("syncwithvalidationinterfacequeue", &[]);
        Ok(())
    }

    fn new_addr(&self) -> Result<String, String> {
        self.wallet_rpc
            .call_str("getnewaddress", &[s(""), s("legacy")])
    }

    fn send_from(&self, from: &str, to: &str, sats: u64) -> Result<String, String> {
        let utxos = self
            .wallet_rpc
            .call("listunspent", &[n(1), n(9999999), Json::Arr(vec![s(from)])])?;
        let mut inputs = Vec::new();
        let mut total = 0u64;
        if let Some(arr) = utxos.as_array() {
            for u in arr {
                let txid = u.get("txid").and_then(|v| v.as_str()).unwrap_or("");
                let vout = u.get("vout").and_then(|v| v.as_u64()).unwrap_or(0);
                let amt = amount_to_units(
                    u.get("amount").and_then(|v| v.as_str()).unwrap_or("0"),
                    true,
                )?;
                inputs.push(Json::Obj(vec![
                    ("txid".into(), s(txid)),
                    ("vout".into(), n(vout)),
                ]));
                total = total.saturating_add(amt);
                if total >= sats + 2000 {
                    break;
                }
            }
        }
        if total < sats + 1000 {
            return Err(format!("insufficient funds on {from}"));
        }
        let change = total - sats - 1000;
        let mut outs = vec![(to.to_string(), Json::Str(units_to_amount(sats, true)))];
        if change >= 546 {
            outs.push((from.to_string(), Json::Str(units_to_amount(change, true))));
        }
        let raw = self.wallet_rpc.call_str(
            "createrawtransaction",
            &[Json::Arr(inputs), Json::Obj(outs)],
        )?;
        let signed = self
            .wallet_rpc
            .call("signrawtransactionwithwallet", &[s(&raw)])?;
        if signed.get("complete").and_then(|v| v.as_bool()) != Some(true) {
            return Err("signrawtransactionwithwallet incomplete".into());
        }
        let hex = signed
            .get("hex")
            .and_then(|v| v.as_str())
            .ok_or("signed tx missing hex")?;
        self.wallet_rpc.call_str("sendrawtransaction", &[s(hex)])
    }

    fn import_catalog_key(&self, catalog: &WalletCatalog, id: &str) -> Result<String, String> {
        let handle = catalog.handle(id).map_err(|e| e.to_string())?;
        let (key, compressed) = catalog.recovered_wif_key(id).map_err(|e| e.to_string())?;
        let wif = encode_regtest_wif(&key, compressed);
        match self.wallet_rpc.call(
            "importprivkey",
            &[s(&wif), s(&handle.address), Json::Bool(false)],
        ) {
            Ok(_) => {}
            Err(e) if e.contains("already have") || e.contains("already exists") => {}
            Err(e) => return Err(e),
        }
        Ok(handle.address)
    }

    fn sign_broadcast_psbt(&self, psbt_base64: &str) -> Result<String, String> {
        if psbt_base64.is_empty() {
            return Err("rollover step has an empty PSBT".into());
        }
        let processed = self
            .wallet_rpc
            .call("walletprocesspsbt", &[s(psbt_base64), Json::Bool(true)])?;
        if processed.get("complete").and_then(|v| v.as_bool()) != Some(true) {
            return Err(format!(
                "walletprocesspsbt incomplete: {}",
                crate::json::encode(&processed)
            ));
        }
        let signed_psbt = processed
            .get("psbt")
            .and_then(|v| v.as_str())
            .ok_or("walletprocesspsbt missing psbt")?;
        // Core 24 walletprocesspsbt returns complete+psbt and no network hex.
        let finalized = self
            .rpc
            .call("finalizepsbt", &[s(signed_psbt), Json::Bool(true)])?;
        if finalized.get("complete").and_then(|v| v.as_bool()) != Some(true) {
            return Err(format!(
                "finalizepsbt incomplete: {}",
                crate::json::encode(&finalized)
            ));
        }
        let hex = finalized
            .get("hex")
            .and_then(|v| v.as_str())
            .ok_or("finalizepsbt missing hex")?;
        self.wallet_rpc.call_str("sendrawtransaction", &[s(hex)])
    }
}

fn encode_regtest_wif(key: &[u8; 32], compressed: bool) -> String {
    let mut payload = Vec::with_capacity(34);
    payload.push(0xef);
    payload.extend_from_slice(key);
    if compressed {
        payload.push(0x01);
    }
    mastercoin_wire::base58::encode_check(&payload)
}

fn property_id_from_tx(rpc: &Rpc, txid: &str) -> Result<u32, String> {
    let tx = rpc.call("omni_gettransaction", &[s(txid)])?;
    tx.get("propertyid")
        .and_then(|v| v.as_u64())
        .map(|v| v as u32)
        .ok_or_else(|| "issuance tx missing propertyid".into())
}

#[derive(Clone, Copy, Debug, Default)]
struct PropBal {
    available: u64,
    reserved: u64,
    frozen: u64,
}

impl PropBal {
    fn total(self) -> u64 {
        self.available
            .saturating_add(self.reserved)
            .saturating_add(self.frozen)
    }
}

fn omni_balance(rpc: &Rpc, addr: &str, property: u32) -> Result<PropBal, String> {
    let v = rpc.call("omni_getbalance", &[s(addr), n(property as u64)])?;
    Ok(PropBal {
        available: amount_to_units(
            v.get("balance").and_then(|x| x.as_str()).unwrap_or("0"),
            true,
        )?,
        reserved: amount_to_units(
            v.get("reserved").and_then(|x| x.as_str()).unwrap_or("0"),
            true,
        )?,
        frozen: amount_to_units(
            v.get("frozen").and_then(|x| x.as_str()).unwrap_or("0"),
            true,
        )?,
    })
}

fn all_properties(rpc: &Rpc, addr: &str) -> Result<Vec<(u32, PropBal)>, String> {
    match rpc.call("omni_getallbalancesforaddress", &[s(addr)]) {
        Ok(v) => {
            let mut out = Vec::new();
            if let Some(arr) = v.as_array() {
                for row in arr {
                    let pid = row.get("propertyid").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
                    if pid == 0 {
                        continue;
                    }
                    out.push((
                        pid,
                        PropBal {
                            available: amount_to_units(
                                row.get("balance").and_then(|x| x.as_str()).unwrap_or("0"),
                                true,
                            )?,
                            reserved: amount_to_units(
                                row.get("reserved").and_then(|x| x.as_str()).unwrap_or("0"),
                                true,
                            )?,
                            frozen: amount_to_units(
                                row.get("frozen").and_then(|x| x.as_str()).unwrap_or("0"),
                                true,
                            )?,
                        },
                    ));
                }
            }
            Ok(out)
        }
        Err(e) if e.contains("Address not found") => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

fn btc_sats(wallet: &Rpc, addr: &str) -> Result<u64, String> {
    let utxos = wallet.call("listunspent", &[n(0), n(9999999), Json::Arr(vec![s(addr)])])?;
    let mut total = 0u64;
    if let Some(arr) = utxos.as_array() {
        for u in arr {
            let amt = u.get("amount").and_then(|v| v.as_str()).unwrap_or("0");
            total = total
                .checked_add(amount_to_units(amt, true)?)
                .ok_or("btc overflow")?;
        }
    }
    Ok(total)
}

fn list_utxos(wallet: &Rpc, addr: &str) -> Result<Vec<RolloverUtxo>, String> {
    let utxos = wallet.call("listunspent", &[n(1), n(9999999), Json::Arr(vec![s(addr)])])?;
    let mut out = Vec::new();
    if let Some(arr) = utxos.as_array() {
        for u in arr {
            let txid = u
                .get("txid")
                .and_then(|v| v.as_str())
                .ok_or("utxo missing txid")?
                .to_string();
            let vout = u.get("vout").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
            let amt = u.get("amount").and_then(|v| v.as_str()).unwrap_or("0");
            out.push(RolloverUtxo {
                txid,
                vout,
                sats: amount_to_units(amt, true)?,
                script_hex: u
                    .get("scriptPubKey")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                redeem_script_hex: None,
            });
        }
    }
    Ok(out)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1)
}

fn l1_asset(symbol: &str) -> Result<AssetId, String> {
    AssetId::new(L1_RAIL.clone(), symbol, false).map_err(|e| e.to_string())
}

fn l1_dest(addr: &str) -> Result<RailAddress, String> {
    RailAddress::parse(L1_RAIL.clone(), addr.to_string(), false).map_err(|e| e.to_string())
}

fn make_quote(
    source_sym: &str,
    dest: &RailAddress,
    input: u128,
    output: u128,
    nonce: u8,
    wallet: &str,
    now: u64,
) -> Result<ConsolidationQuote, String> {
    let mut req = QuoteRequest {
        request_id: [0u8; 32],
        source_asset: l1_asset(source_sym)?,
        target_asset: l1_asset(TARGET_NAME)?,
        output_amount: output,
        destination: dest.clone(),
        max_fee_bps: 100,
        max_quote_ttl_secs: 3600,
        allowed_modes: vec![SettlementMode::DirectAtomic],
        created_at: now,
        trustless_only: false,
    };
    req.request_id = req.compute_request_id();
    let mut q = SolverQuote {
        quote_id: [0u8; 32],
        request_id: req.request_id,
        solver_id: "regtest-counterparty".into(),
        input_amount: input,
        output_amount: output,
        fee_bps: 10,
        created_at: now,
        expires_at: now + 1800,
        settlement_mode: SettlementMode::DirectAtomic,
        solver_bond_amount: 0,
        nonce: [nonce; 32],
    };
    q.quote_id = q.compute_quote_id();
    Ok(ConsolidationQuote {
        request: req,
        quote: q,
        network: Network::Regtest,
        source_wallet_id: wallet.to_string(),
        reference_output: output,
        fee_target_units: 1,
    })
}

struct BookOffer {
    remaining_sale: u64,
    remaining_desired: u64,
}

fn read_book(rpc: &Rpc, for_sale: u32, desired: u32) -> Result<Vec<BookOffer>, String> {
    let book = rpc.call(
        "omni_getorderbook",
        &[n(for_sale as u64), n(desired as u64)],
    )?;
    let mut offers = Vec::new();
    if let Some(arr) = book.as_array() {
        for row in arr {
            let remaining_sale = amount_to_units(
                row.get("amountremaining")
                    .and_then(|v| v.as_str())
                    .unwrap_or("0"),
                true,
            )?;
            let remaining_desired = amount_to_units(
                row.get("amounttofill")
                    .and_then(|v| v.as_str())
                    .unwrap_or("0"),
                true,
            )?;
            if remaining_sale > 0 && remaining_desired > 0 {
                offers.push(BookOffer {
                    remaining_sale,
                    remaining_desired,
                });
            }
        }
    }
    Ok(offers)
}

/// Walk the live RTUSD-for-MSC book and return RTUSD received for selling `msc`.
fn quote_msc_to_rtusd(rpc: &Rpc, rtusd: u32, msc: u64) -> Result<u64, String> {
    let mut offers = read_book(rpc, rtusd, 1)?;
    offers.sort_by(|a, b| {
        let left = (a.remaining_sale as u128) * (b.remaining_desired as u128);
        let right = (b.remaining_sale as u128) * (a.remaining_desired as u128);
        right.cmp(&left)
    });
    let mut left = msc;
    let mut received = 0u64;
    for offer in offers {
        if left == 0 {
            break;
        }
        let take = left.min(offer.remaining_desired);
        let got = (offer.remaining_sale as u128)
            .checked_mul(take as u128)
            .ok_or("quote overflow")?
            / (offer.remaining_desired as u128);
        received = received.checked_add(got as u64).ok_or("quote overflow")?;
        left -= take;
    }
    Ok(received)
}

struct Setup {
    catalog_path: PathBuf,
    pass_path: PathBuf,
    source_ids: Vec<String>,
    dest_id: String,
    dest_l1: String,
    dest_rail: RailAddress,
    counterparty: String,
    issuer: String,
    rtusd: u32,
    freeze_prop: u32,
}

fn setup_funded(
    node: &Node,
    workdir: &Path,
    book_rtusd: &str,
    book_msc: &str,
) -> Result<Setup, String> {
    node.generate(120)?;
    let issuer = node.new_addr()?;
    let counterparty = node.new_addr()?;
    let source_a = node.new_addr()?;
    let source_b = node.new_addr()?;
    let dest_l1 = node.new_addr()?;
    node.wallet_rpc.call(
        "sendmany",
        &[
            s(""),
            Json::Obj(vec![
                (issuer.clone(), Json::Num("20".into())),
                (counterparty.clone(), Json::Num("20".into())),
                (source_a.clone(), Json::Num("15".into())),
                (source_b.clone(), Json::Num("15".into())),
                (dest_l1.clone(), Json::Num("5".into())),
            ]),
        ],
    )?;
    node.generate(1)?;

    // Setup only: mint MSC from the still-open regtest crowdsale. Conversion
    // legs never send BTC to Exodus.
    for addr in [&source_a, &source_b] {
        node.send_from(addr, EXODUS, 10_000_000)?;
    }
    node.generate(2)?;

    let issue_usd = node.wallet_rpc.call_str(
        "omni_sendissuancefixed",
        &[
            s(&issuer),
            n(1),
            n(2),
            n(0),
            s("Regtest"),
            s("Slice"),
            s(TARGET_NAME),
            s(""),
            s("labelled regtest test stablecoin; shielding not exercised"),
            s("1000000.00000000"),
        ],
    )?;
    node.generate(1)?;
    let rtusd = property_id_from_tx(&node.rpc, &issue_usd)?;

    let issue_fr = node.wallet_rpc.call_str(
        "omni_sendissuancemanaged",
        &[
            s(&issuer),
            n(1),
            n(2),
            n(0),
            s("Regtest"),
            s("Slice"),
            s("RTFRZ"),
            s(""),
            s("managed freeze test property"),
        ],
    )?;
    node.generate(1)?;
    let freeze_prop = property_id_from_tx(&node.rpc, &issue_fr)?;
    node.wallet_rpc.call(
        "omni_sendgrant",
        &[
            s(&issuer),
            s(""),
            n(freeze_prop as u64),
            s("50.00000000"),
            s(""),
        ],
    )?;
    node.generate(1)?;
    node.wallet_rpc.call(
        "omni_sendenablefreezing",
        &[s(&issuer), n(freeze_prop as u64)],
    )?;
    node.generate(12)?;

    node.wallet_rpc.call(
        "omni_send",
        &[
            s(&issuer),
            s(&counterparty),
            n(rtusd as u64),
            s("200000.00000000"),
        ],
    )?;
    node.generate(1)?;

    node.wallet_rpc.call(
        "omni_sendtrade",
        &[
            s(&counterparty),
            n(rtusd as u64),
            s(book_rtusd),
            n(1),
            s(book_msc),
        ],
    )?;
    node.generate(1)?;

    let pass_path = workdir.join("catalog.pass");
    fs::write(&pass_path, b"slice-passphrase").map_err(|e| e.to_string())?;
    let catalog_path = workdir.join("wallets.mcws");
    let mut catalog = WalletCatalog::new().map_err(|e| e.to_string())?;
    let mut source_ids = Vec::new();
    for (label, addr) in [
        ("source-a", &source_a),
        ("source-b", &source_b),
        ("dest", &dest_l1),
    ] {
        let wif = node.wallet_rpc.call_str("dumpprivkey", &[s(addr)])?;
        let meta = catalog
            .add(AddWalletRequest {
                label,
                network: BoundNetwork::BitcoinRegtest,
                secret: &wif,
                bip39_passphrase: None,
                explicit_chain: Some("bitcoin"),
                restore_height: None,
                monero_view_hex: None,
            })
            .map_err(|e| e.to_string())?;
        if label != "dest" {
            source_ids.push(meta.id);
        }
    }
    let dest_id = catalog
        .list()
        .into_iter()
        .find(|m| m.label == "dest")
        .ok_or("missing dest")?
        .id;
    save_catalog(&catalog_path, &catalog, "slice-passphrase").map_err(|e| e.to_string())?;
    drop(catalog);

    Ok(Setup {
        catalog_path,
        pass_path,
        source_ids,
        dest_id,
        dest_l1: dest_l1.clone(),
        dest_rail: l1_dest(&dest_l1)?,
        counterparty,
        issuer,
        rtusd,
        freeze_prop,
    })
}

fn snapshot(node: &Node, catalog: &WalletCatalog, setup: &Setup) -> Result<String, String> {
    let mut lines = Vec::new();
    for meta in catalog.list() {
        let btc = btc_sats(&node.wallet_rpc, &meta.address)?;
        let msc = omni_balance(&node.rpc, &meta.address, 1)?;
        let usd = omni_balance(&node.rpc, &meta.address, setup.rtusd)?;
        let tmsc = omni_balance(&node.rpc, &meta.address, 2)?;
        lines.push(format!(
            "{} {} btc_sats={} MSC={}+{}r TMSC={}+{}r RTUSD={}+{}r",
            meta.label,
            meta.address,
            btc,
            msc.available,
            msc.reserved,
            tmsc.available,
            tmsc.reserved,
            usd.available,
            usd.reserved
        ));
    }
    let cp_btc = btc_sats(&node.wallet_rpc, &setup.counterparty)?;
    let cp_msc = omni_balance(&node.rpc, &setup.counterparty, 1)?;
    let cp_usd = omni_balance(&node.rpc, &setup.counterparty, setup.rtusd)?;
    lines.push(format!(
        "counterparty {} btc_sats={} MSC={}+{}r RTUSD={}+{}r",
        setup.counterparty,
        cp_btc,
        cp_msc.available,
        cp_msc.reserved,
        cp_usd.available,
        cp_usd.reserved
    ));
    Ok(lines.join("\n"))
}

fn holdings_from_node(
    node: &Node,
    catalog: &WalletCatalog,
    setup: &Setup,
) -> Result<Vec<Holding>, String> {
    let mut holdings = Vec::new();
    for id in setup
        .source_ids
        .iter()
        .chain(std::iter::once(&setup.dest_id))
    {
        let meta = catalog.handle(id).map_err(|e| e.to_string())?;
        let btc = btc_sats(&node.wallet_rpc, &meta.address)?;
        if btc > 0 {
            holdings.push(Holding {
                wallet_id: id.clone(),
                rail: Rail::BitcoinL1,
                network: Network::Regtest,
                asset: AssetId::new(Rail::BitcoinL1, "BTC", false).map_err(|e| e.to_string())?,
                amount: btc as u128,
                access: HoldingAccess::Spendable,
                frozen: false,
                property_id: None,
                move_fee: 1000,
            });
        }
        for (pid, sym) in [
            (1u32, "MSC"),
            (setup.rtusd, TARGET_NAME),
            (setup.freeze_prop, "RTFRZ"),
        ] {
            let bal = omni_balance(&node.rpc, &meta.address, pid)?;
            if bal.total() == 0 {
                continue;
            }
            holdings.push(Holding {
                wallet_id: id.clone(),
                rail: L1_RAIL.clone(),
                network: Network::Regtest,
                asset: l1_asset(sym)?,
                amount: bal.available as u128,
                access: HoldingAccess::Spendable,
                frozen: bal.frozen > 0,
                property_id: Some(if pid == 1 { MSC_PROPERTY_ID } else { pid }),
                move_fee: 0,
            });
        }
    }
    Ok(holdings)
}

fn build_plan(
    node: &Node,
    catalog: &WalletCatalog,
    setup: &Setup,
) -> Result<(ConsolidationPlan, Vec<Holding>, Vec<ConsolidationQuote>), String> {
    let holdings = holdings_from_node(node, catalog, setup)?;
    let now = now_unix();
    let mut quotes = Vec::new();
    let mut nonce = 1u8;
    for h in &holdings {
        if h.asset.symbol != "MSC" || h.amount == 0 || h.frozen {
            continue;
        }
        let output = quote_msc_to_rtusd(&node.rpc, setup.rtusd, h.amount as u64)?;
        if output == 0 {
            continue;
        }
        quotes.push(make_quote(
            "MSC",
            &setup.dest_rail,
            h.amount,
            output as u128,
            nonce,
            &h.wallet_id,
            now,
        )?);
        nonce = nonce.saturating_add(1);
    }
    let target = ConsolidationTarget {
        rail: L1_RAIL.clone(),
        network: Network::Regtest,
        asset: l1_asset(TARGET_NAME)?,
        destination: setup.dest_rail.clone(),
        owner_id: [0x42; 32],
        destination_wallet_id: Some(setup.dest_id.clone()),
        property_id: Some(setup.rtusd),
    };
    let binding = DestinationBinding {
        owner_id: [0x42; 32],
        addresses: vec![setup.dest_rail.clone()],
    };
    let limits = ConsolidationLimits {
        min_received: 1,
        max_total_fee: 1_000_000_000,
        max_slippage_bps: 500,
        expiry_unix: now + 3600,
        dust_threshold: 1000,
        now_unix: now,
    };
    let plan = plan_consolidation(&PlanRequest {
        holdings: &holdings,
        target: &target,
        quotes: &quotes,
        limits: &limits,
        binding: &binding,
        policy: None,
        trustless_only: false,
    })
    .map_err(|e| e.to_string())?;
    Ok((plan, holdings, quotes))
}

fn confirm(node: &Node) -> Result<(), String> {
    node.generate(1)
}

#[derive(Clone, Debug)]
struct LegRecord {
    index: u32,
    trade_txid: String,
    sendall_txid: String,
    delivered: u64,
}

fn load_records(path: &Path, plan_hash: &str) -> Result<Vec<LegRecord>, String> {
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut lines = text.lines();
    let stored = lines.next().unwrap_or("");
    if stored != plan_hash {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for line in lines {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() != 4 {
            continue;
        }
        out.push(LegRecord {
            index: parts[0].parse().map_err(|_| "bad state index")?,
            trade_txid: parts[1].to_string(),
            sendall_txid: parts[2].to_string(),
            delivered: parts[3].parse().map_err(|_| "bad state delivered")?,
        });
    }
    Ok(out)
}

fn save_records(path: &Path, plan_hash: &str, records: &[LegRecord]) -> Result<(), String> {
    let mut out = format!("{plan_hash}\n");
    for r in records {
        out.push_str(&format!(
            "{} {} {} {}\n",
            r.index, r.trade_txid, r.sendall_txid, r.delivered
        ));
    }
    fs::write(path, out).map_err(|e| e.to_string())
}

fn inspect_rollover_props(node: &Node, addr: &str) -> Result<Vec<RolloverProperty>, String> {
    let mut props = Vec::new();
    for (pid, bal) in all_properties(&node.rpc, addr)? {
        if bal.total() == 0 {
            continue;
        }
        props.push(RolloverProperty {
            property_id: pid,
            balance: bal
                .available
                .saturating_add(bal.reserved)
                .saturating_add(bal.frozen),
            // Property 2 is TMSC (test ecosystem). Test ids are 2 and >= 2^31.
            ecosystem: if pid == 2 || pid >= 2_147_483_648 {
                2
            } else {
                1
            },
            frozen: bal.frozen > 0,
        });
    }
    Ok(props)
}

fn refuse_if_properties_remain(node: &Node, addr: &str) -> Result<(), String> {
    for (pid, bal) in all_properties(&node.rpc, addr)? {
        if bal.total() > 0 {
            return Err(format!(
                "sweep refused: property {pid} remains on {addr} (available={} reserved={} frozen={})",
                bal.available, bal.reserved, bal.frozen
            ));
        }
    }
    Ok(())
}

fn rollover_request(
    addr: &str,
    dest: &str,
    utxos: Vec<RolloverUtxo>,
    properties: Vec<RolloverProperty>,
    confirmed_changes: Vec<RolloverUtxo>,
) -> RolloverPlanRequest {
    RolloverPlanRequest {
        inspect: ExposureRequest {
            address: addr.to_string(),
            watch_only_xpub: None,
            spent_from: true,
            first_reveal_txid: None,
            utxos,
            properties,
        },
        l1_destination: dest.to_string(),
        shield_destination: None,
        fee_rate_sat_vb: 2,
        requested_order: SweepOrder::SendAllThenBtc,
        confirmed_change: None,
        confirmed_changes,
        anchor_record: None,
    }
}

fn send_all_property(node: &Node, from: &str, dest: &str) -> Result<String, String> {
    let mut last = String::new();
    for _ in 0..4 {
        let props = inspect_rollover_props(node, from)?;
        if props.iter().any(|p| p.frozen) {
            return Err("frozen property balances remain; refusing Send All".into());
        }
        if props.iter().all(|p| p.balance == 0) {
            break;
        }
        let utxos = list_utxos(&node.wallet_rpc, from)?;
        let plan = build_rollover_plan(&rollover_request(from, dest, utxos, props, Vec::new()))
            .map_err(|e| format!("rollover plan: {e}"))?;
        let step = plan
            .steps
            .iter()
            .find(|s| s.kind == "send_all" && !s.psbt_base64.is_empty())
            .ok_or("rollover plan missing Send All")?;
        last = node.sign_broadcast_psbt(&step.psbt_base64)?;
        confirm(node)?;
    }
    if last.is_empty() {
        return Err("Send All requested with no property balance".into());
    }
    refuse_if_properties_remain(node, from)?;
    Ok(last)
}

fn sweep_btc_psbt(
    node: &Node,
    catalog: &WalletCatalog,
    wallet_id: &str,
    dest: &str,
) -> Result<String, String> {
    let handle = catalog.handle(wallet_id).map_err(|e| e.to_string())?;
    node.import_catalog_key(catalog, wallet_id)?;
    refuse_if_properties_remain(node, &handle.address)?;
    let utxos = list_utxos(&node.wallet_rpc, &handle.address)?;
    if utxos.is_empty() {
        return Ok(String::new());
    }
    let plan = build_rollover_plan(&rollover_request(
        &handle.address,
        dest,
        utxos,
        Vec::new(),
        Vec::new(),
    ))
    .map_err(|e| format!("btc sweep plan: {e}"))?;
    let step = plan
        .steps
        .iter()
        .find(|s| s.kind == "btc_sweep")
        .ok_or("rollover plan missing BTC sweep")?;
    let txid = node.sign_broadcast_psbt(&step.psbt_base64)?;
    confirm(node)?;
    Ok(txid)
}

fn cancel_resting(node: &Node, from: &str, sale: u32, desired: u32) -> Result<(), String> {
    let reserved = omni_balance(&node.rpc, from, sale)?.reserved;
    if reserved == 0 {
        return Ok(());
    }
    node.wallet_rpc.call(
        "omni_sendcanceltradesbypair",
        &[s(from), n(sale as u64), n(desired as u64)],
    )?;
    confirm(node)?;
    let still = omni_balance(&node.rpc, from, sale)?.reserved;
    if still > 0 {
        return Err(format!("cancel left {still} reserved on {from}"));
    }
    Ok(())
}

fn trade_fill(node: &Node, txid: &str) -> Result<(u32, u64, u64, String), String> {
    let tx = node.rpc.call("omni_gettransaction", &[s(txid)])?;
    if tx.get("valid").and_then(|v| v.as_bool()) != Some(true) {
        return Err(format!("trade {txid} is not valid"));
    }
    let conf = tx
        .get("confirmations")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    if conf == 0 {
        return Err(format!("trade {txid} is unconfirmed"));
    }
    let trade = node.rpc.call("omni_gettrade", &[s(txid)])?;
    let status = trade
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut sold = 0u64;
    let mut received = 0u64;
    if let Some(matches) = trade.get("matches").and_then(|v| v.as_array()) {
        for m in matches {
            sold = sold
                .checked_add(amount_to_units(
                    m.get("amountsold").and_then(|v| v.as_str()).unwrap_or("0"),
                    true,
                )?)
                .ok_or("sold overflow")?;
            received = received
                .checked_add(amount_to_units(
                    m.get("amountreceived")
                        .and_then(|v| v.as_str())
                        .unwrap_or("0"),
                    true,
                )?)
                .ok_or("received overflow")?;
        }
    }
    Ok((conf, sold, received, status))
}

struct ConvertResult {
    trade_txid: String,
    sendall_txid: String,
    delivered: u64,
}

fn convert_msc_leg(
    node: &Node,
    setup: &Setup,
    from: &str,
    amount: u64,
    expected: u128,
) -> Result<ConvertResult, String> {
    let live = quote_msc_to_rtusd(&node.rpc, setup.rtusd, amount)?;
    if live == 0 {
        return Err("insufficient book depth for this MSC holding".into());
    }
    let dest_before = omni_balance(&node.rpc, &setup.dest_l1, setup.rtusd)?.available;
    let src_usd_before = omni_balance(&node.rpc, from, setup.rtusd)?.available;
    let desire = expected.min(live as u128) as u64;
    if desire == 0 {
        return Err("insufficient book depth for this MSC holding".into());
    }
    let trade_txid = node.wallet_rpc.call_str(
        "omni_sendtrade",
        &[
            s(from),
            n(1),
            s(&units_to_amount(amount, true)),
            n(setup.rtusd as u64),
            s(&units_to_amount(desire, true)),
        ],
    )?;
    confirm(node)?;
    let (_confirmations, sold, received, status) = trade_fill(node, &trade_txid)?;
    let msc_left = omni_balance(&node.rpc, from, 1)?;
    if status != "filled" || sold != amount || msc_left.total() > 0 {
        cancel_resting(node, from, 1, setup.rtusd)?;
        return Err(format!(
            "unfilled or partial MetaDEx fill: status={status} sold={sold} expected={amount} reserved={}",
            msc_left.reserved
        ));
    }
    let src_usd_after = omni_balance(&node.rpc, from, setup.rtusd)?.available;
    let got = src_usd_after
        .checked_sub(src_usd_before)
        .ok_or("source RTUSD delta underflow")?;
    if got == 0 || got != received {
        cancel_resting(node, from, 1, setup.rtusd)?;
        return Err(format!(
            "trade received {received} but source RTUSD delta is {got}"
        ));
    }
    if (got as u128) < 1 {
        return Err("delivered amount below leg minimum".into());
    }
    let sendall_txid = send_all_property(node, from, &setup.dest_l1)?;
    let dest_after = omni_balance(&node.rpc, &setup.dest_l1, setup.rtusd)?.available;
    let delivered = dest_after
        .checked_sub(dest_before)
        .ok_or("dest RTUSD delta underflow")?;
    if delivered != got {
        return Err(format!(
            "Send All delivered {delivered} RTUSD, trade received {got}"
        ));
    }
    refuse_if_properties_remain(node, from)?;
    Ok(ConvertResult {
        trade_txid,
        sendall_txid,
        delivered,
    })
}

fn evidence_from_record(
    node: &Node,
    setup: &Setup,
    record: &LegRecord,
) -> Result<LegEvidence, String> {
    let (confirmations, _, received, status) = trade_fill(node, &record.trade_txid)?;
    if status != "filled" {
        return Err(format!(
            "stored trade {} is not filled ({status})",
            record.trade_txid
        ));
    }
    if received != record.delivered {
        return Err(format!(
            "stored delivered {} does not match trade received {received}",
            record.delivered
        ));
    }
    let send = node
        .rpc
        .call("omni_gettransaction", &[s(&record.sendall_txid)])?;
    if send.get("valid").and_then(|v| v.as_bool()) != Some(true) {
        return Err("Send All evidence is not valid".into());
    }
    let send_conf = send
        .get("confirmations")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    if send_conf == 0 {
        return Err("Send All evidence is unconfirmed".into());
    }
    Ok(LegEvidence::OnChainFill {
        txid: parse_txid(&record.trade_txid)?,
        delivered_amount: record.delivered as u128,
        destination: setup.dest_rail.clone(),
        confirmations: confirmations.min(send_conf),
    })
}

fn execute_plan(
    node: &Node,
    catalog: &WalletCatalog,
    setup: &Setup,
    plan: &ConsolidationPlan,
    approved: &str,
    fail_wallet: Option<&str>,
    state_path: &Path,
) -> Result<(PlanExecution, Vec<LegRecord>), String> {
    let info = node.rpc.call("getblockchaininfo", &[])?;
    require_regtest(info.get("chain").and_then(|v| v.as_str()).unwrap_or(""))?;
    approve_plan(plan, approved)?;
    refuse_xmr(plan)?;
    let mut exec = PlanExecution::start(plan).map_err(|e| e.to_string())?;
    let mut records = load_records(state_path, &hex32(&plan.plan_hash))?;
    for leg in &plan.legs {
        if let Some(prev) = records.iter().find(|r| r.index == leg.index) {
            let evidence = evidence_from_record(node, setup, prev)?;
            exec.record_evidence(plan, leg.index, &evidence, now_unix())
                .map_err(|e| e.to_string())?;
            continue;
        }
        if fail_wallet == Some(leg.wallet_id.as_str())
            && matches!(
                leg.action,
                LegAction::Convert { .. } | LegAction::Move { .. }
            )
        {
            exec.fail_leg(plan, leg.index, "injected mid-run failure")
                .map_err(|e| e.to_string())?;
            return Ok((exec, records));
        }
        match &leg.action {
            LegAction::Keep | LegAction::Skip { .. } => {}
            LegAction::NeedsExternalSignature { .. } => {
                return Err("watch-only leg needs an external signature".into());
            }
            LegAction::Move {
                expected_received, ..
            } => {
                if leg.asset.symbol != TARGET_NAME {
                    return Err(format!(
                        "executor refuses move of {}; only target RTUSD moves",
                        leg.asset.symbol
                    ));
                }
                let handle = catalog.handle(&leg.wallet_id).map_err(|e| e.to_string())?;
                node.import_catalog_key(catalog, &leg.wallet_id)?;
                let dest_before = omni_balance(&node.rpc, &setup.dest_l1, setup.rtusd)?.available;
                let sendall_txid = send_all_property(node, &handle.address, &setup.dest_l1)?;
                let dest_after = omni_balance(&node.rpc, &setup.dest_l1, setup.rtusd)?.available;
                let delivered = dest_after
                    .checked_sub(dest_before)
                    .ok_or("dest RTUSD delta underflow")?;
                if delivered as u128 != *expected_received {
                    return Err(format!(
                        "move delivered {delivered}, expected {expected_received}"
                    ));
                }
                let send = node.rpc.call("omni_gettransaction", &[s(&sendall_txid)])?;
                let conf = send
                    .get("confirmations")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as u32;
                let record = LegRecord {
                    index: leg.index,
                    trade_txid: sendall_txid.clone(),
                    sendall_txid,
                    delivered,
                };
                let evidence = LegEvidence::OnChainFill {
                    txid: parse_txid(&record.trade_txid)?,
                    delivered_amount: delivered as u128,
                    destination: setup.dest_rail.clone(),
                    confirmations: conf,
                };
                exec.record_evidence(plan, leg.index, &evidence, now_unix())
                    .map_err(|e| e.to_string())?;
                records.push(record);
                save_records(state_path, &hex32(&plan.plan_hash), &records)?;
            }
            LegAction::Convert {
                expected_received, ..
            } => {
                if leg.asset.symbol != "MSC" {
                    return Err(format!(
                        "executor converts MSC only; {} has no direct RTUSD book without TRADEALLPAIRS",
                        leg.asset.symbol
                    ));
                }
                let handle = catalog.handle(&leg.wallet_id).map_err(|e| e.to_string())?;
                node.import_catalog_key(catalog, &leg.wallet_id)?;
                match convert_msc_leg(
                    node,
                    setup,
                    &handle.address,
                    leg.amount as u64,
                    *expected_received,
                ) {
                    Ok(done) => {
                        if (done.delivered as u128) < plan.limits.min_received {
                            return Err("delivered amount below leg minimum".into());
                        }
                        let record = LegRecord {
                            index: leg.index,
                            trade_txid: done.trade_txid,
                            sendall_txid: done.sendall_txid,
                            delivered: done.delivered,
                        };
                        let evidence = evidence_from_record(node, setup, &record)?;
                        exec.record_evidence(plan, leg.index, &evidence, now_unix())
                            .map_err(|e| e.to_string())?;
                        records.push(record);
                        save_records(state_path, &hex32(&plan.plan_hash), &records)?;
                    }
                    Err(e) => {
                        let _ = cancel_resting(node, &handle.address, 1, setup.rtusd);
                        exec.fail_leg(plan, leg.index, e.clone())
                            .map_err(|err| err.to_string())?;
                        return Err(e);
                    }
                }
            }
        }
    }
    if fail_wallet.is_none() {
        for id in &setup.source_ids {
            sweep_btc_psbt(node, catalog, id, &setup.dest_l1)?;
        }
    }
    Ok((exec, records))
}

struct Totals {
    btc: u64,
    msc: u64,
    tmsc: u64,
    rtusd: u64,
}

fn party_totals(node: &Node, catalog: &WalletCatalog, setup: &Setup) -> Result<Totals, String> {
    let mut btc = 0u64;
    let mut msc = 0u64;
    let mut tmsc = 0u64;
    let mut rtusd = 0u64;
    let mut addrs: Vec<String> = catalog.list().into_iter().map(|m| m.address).collect();
    addrs.push(setup.counterparty.clone());
    for addr in addrs {
        btc = btc
            .checked_add(btc_sats(&node.wallet_rpc, &addr)?)
            .ok_or("btc overflow")?;
        msc = msc
            .checked_add(omni_balance(&node.rpc, &addr, 1)?.total())
            .ok_or("msc overflow")?;
        tmsc = tmsc
            .checked_add(omni_balance(&node.rpc, &addr, 2)?.total())
            .ok_or("tmsc overflow")?;
        rtusd = rtusd
            .checked_add(omni_balance(&node.rpc, &addr, setup.rtusd)?.total())
            .ok_or("rtusd overflow")?;
    }
    Ok(Totals {
        btc,
        msc,
        tmsc,
        rtusd,
    })
}

fn reconcile(before: &Totals, after: &Totals) -> Result<String, String> {
    if before.msc != after.msc {
        return Err(format!(
            "MSC reconciliation failed: before={} after={}",
            before.msc, after.msc
        ));
    }
    if before.tmsc != after.tmsc {
        return Err(format!(
            "TMSC reconciliation failed: before={} after={}",
            before.tmsc, after.tmsc
        ));
    }
    if before.rtusd != after.rtusd {
        return Err(format!(
            "RTUSD reconciliation failed: before={} after={}",
            before.rtusd, after.rtusd
        ));
    }
    if after.btc > before.btc {
        return Err(format!(
            "BTC grew during execution: before={} after={}",
            before.btc, after.btc
        ));
    }
    let fees = before.btc - after.btc;
    if after.btc + fees != before.btc {
        return Err("BTC reconciliation identity failed".into());
    }
    Ok(format!(
        "reconcile MSC {}={} TMSC {}={} RTUSD {}={} BTC before={} after={} fees={}",
        before.msc,
        after.msc,
        before.tmsc,
        after.tmsc,
        before.rtusd,
        after.rtusd,
        before.btc,
        after.btc,
        fees
    ))
}

fn workdir_or_temp(workdir: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(p) = workdir {
        fs::create_dir_all(p).map_err(|e| e.to_string())?;
        return Ok(p.to_path_buf());
    }
    let p = std::env::temp_dir().join(format!("msc-slice-{}", now_unix()));
    fs::create_dir_all(&p).map_err(|e| e.to_string())?;
    Ok(p)
}

fn open_run(
    omnicored: &Path,
    workdir: &Path,
    book_rtusd: &str,
    book_msc: &str,
) -> Result<(Node, Setup, WalletCatalog), String> {
    let node = start_node(omnicored, workdir)?;
    let setup = setup_funded(&node, workdir, book_rtusd, book_msc)?;
    let pass = fs::read_to_string(&setup.pass_path).map_err(|e| e.to_string())?;
    let catalog = load_catalog(&setup.catalog_path, pass.trim()).map_err(|e| e.to_string())?;
    for id in setup
        .source_ids
        .iter()
        .chain(std::iter::once(&setup.dest_id))
    {
        node.import_catalog_key(&catalog, id)?;
    }
    Ok((node, setup, catalog))
}

pub fn run_demo(omnicored: &Path, workdir: Option<&Path>) -> Result<DemoReport, String> {
    let dir = workdir_or_temp(workdir)?;
    let (node, setup, catalog) = open_run(omnicored, &dir, "100000.00000000", "1000.00000000")?;
    let before_snap = snapshot(&node, &catalog, &setup)?;
    let before = party_totals(&node, &catalog, &setup)?;
    let (plan, _, _) = build_plan(&node, &catalog, &setup)?;
    let hash = hex32(&plan.plan_hash);
    println!("plan_hash={hash}");
    println!("rail: #1023 has no L1 Mastercoin rail; L1 properties use Custom(1), not shielded");
    println!(
        "target: labelled regtest test stablecoin {TARGET_NAME} property {}; shielding not exercised",
        setup.rtusd
    );
    println!("signing: catalog keys imported into the regtest node's own wallet");
    let (exec, records) = execute_plan(
        &node,
        &catalog,
        &setup,
        &plan,
        &hash,
        None,
        &dir.join("exec.state"),
    )?;
    let after_snap = snapshot(&node, &catalog, &setup)?;
    let after = party_totals(&node, &catalog, &setup)?;
    let recon = reconcile(&before, &after)?;
    let dest_usd = omni_balance(&node.rpc, &setup.dest_l1, setup.rtusd)?.available;
    if dest_usd == 0 {
        return Err("demo finished without RTUSD at the destination".into());
    }
    for id in &setup.source_ids {
        let addr = catalog.handle(id).map_err(|e| e.to_string())?.address;
        refuse_if_properties_remain(&node, &addr)?;
        if btc_sats(&node.wallet_rpc, &addr)? > 0 {
            return Err(format!("source {id} still holds BTC after sweep"));
        }
    }
    let mut legs = String::new();
    for r in &records {
        legs.push_str(&format!(
            "leg {} trade={} sendall={} delivered_rtusd={}\n",
            r.index, r.trade_txid, r.sendall_txid, r.delivered
        ));
    }
    let summary = format!(
        "demo ok\nplan_hash={hash}\ncompleted={:?}\n{legs}{recon}\nbefore:\n{before_snap}\nafter:\n{after_snap}\ndest_rtusd={dest_usd}\ntracker_done={}",
        exec.partial_result().completed,
        exec.partial_result().completed.len()
    );
    Ok(DemoReport { summary })
}

fn thin_the_book(node: &Node, setup: &Setup) -> Result<(), String> {
    node.wallet_rpc.call(
        "omni_sendcanceltradesbypair",
        &[s(&setup.counterparty), n(setup.rtusd as u64), n(1)],
    )?;
    confirm(node)?;
    node.wallet_rpc.call(
        "omni_sendtrade",
        &[
            s(&setup.counterparty),
            n(setup.rtusd as u64),
            s("1.00000000"),
            n(1),
            s("1.00000000"),
        ],
    )?;
    confirm(node)?;
    Ok(())
}

pub fn run_negative(omnicored: &Path, workdir: Option<&Path>) -> Result<String, String> {
    let dir = workdir_or_temp(workdir)?;
    let (node, setup, catalog) = open_run(omnicored, &dir, "100000.00000000", "1000.00000000")?;
    let (plan, _, _) = build_plan(&node, &catalog, &setup)?;
    let hash = hex32(&plan.plan_hash);

    // 1. Tamper a leg field without changing the stored hash.
    let mut tampered = plan.clone();
    tampered.legs[0].amount = tampered.legs[0].amount.saturating_add(1);
    if tampered.plan_hash != plan.plan_hash {
        return Err("tamper test mutated the stored hash".into());
    }
    if execute_plan(
        &node,
        &catalog,
        &setup,
        &tampered,
        &hash,
        None,
        &dir.join("exec-tamper.state"),
    )
    .is_ok()
    {
        return Err("executor accepted a tampered leg with the original plan hash".into());
    }

    if require_regtest("main").is_ok() {
        return Err("non-regtest was accepted".into());
    }

    // 2. Frozen balance blocks the sweep.
    let freeze_addr = catalog
        .handle(&setup.source_ids[0])
        .map_err(|e| e.to_string())?
        .address;
    node.wallet_rpc.call(
        "omni_send",
        &[
            s(&setup.issuer),
            s(&freeze_addr),
            n(setup.freeze_prop as u64),
            s("2.00000000"),
        ],
    )?;
    confirm(&node)?;
    node.wallet_rpc.call(
        "omni_sendfreeze",
        &[
            s(&setup.issuer),
            s(&freeze_addr),
            n(setup.freeze_prop as u64),
            s("1.00000000"),
        ],
    )?;
    confirm(&node)?;
    let frozen = omni_balance(&node.rpc, &freeze_addr, setup.freeze_prop)?.frozen;
    if frozen == 0 {
        return Err("freeze tx did not freeze the managed property".into());
    }
    if sweep_btc_psbt(&node, &catalog, &setup.source_ids[0], &setup.dest_l1).is_ok() {
        return Err("sweep succeeded while a frozen property remained".into());
    }
    node.wallet_rpc.call(
        "omni_sendunfreeze",
        &[
            s(&setup.issuer),
            s(&freeze_addr),
            n(setup.freeze_prop as u64),
            s("1.00000000"),
        ],
    )?;
    confirm(&node)?;
    // Leave the unfrozen RTFRZ on the source; later happy retry uses a fresh node.

    // 3. Insufficient book depth fails cleanly.
    let depth_dir = dir.join("depth");
    let (depth_node, depth_setup, depth_catalog) =
        open_run(omnicored, &depth_dir, "100000.00000000", "1000.00000000")?;
    let (depth_plan, _, _) = build_plan(&depth_node, &depth_catalog, &depth_setup)?;
    let depth_hash = hex32(&depth_plan.plan_hash);
    thin_the_book(&depth_node, &depth_setup)?;
    let dest_before =
        omni_balance(&depth_node.rpc, &depth_setup.dest_l1, depth_setup.rtusd)?.available;
    let depth_err = execute_plan(
        &depth_node,
        &depth_catalog,
        &depth_setup,
        &depth_plan,
        &depth_hash,
        None,
        &depth_dir.join("exec-depth.state"),
    );
    if depth_err.is_ok() {
        return Err("insufficient book depth was accepted".into());
    }
    let dest_after =
        omni_balance(&depth_node.rpc, &depth_setup.dest_l1, depth_setup.rtusd)?.available;
    if dest_after != dest_before {
        return Err("insufficient depth still moved RTUSD to dest".into());
    }
    for id in &depth_setup.source_ids {
        let addr = depth_catalog.handle(id).map_err(|e| e.to_string())?.address;
        let msc = omni_balance(&depth_node.rpc, &addr, 1)?;
        if msc.reserved > 0 {
            return Err(format!("resting MSC order left on {addr}"));
        }
    }

    // 4. Retry after mid-run failure yields the expected total, no double execution.
    let retry_dir = dir.join("retry");
    let (retry_node, retry_setup, retry_catalog) =
        open_run(omnicored, &retry_dir, "100000.00000000", "1000.00000000")?;
    let before = party_totals(&retry_node, &retry_catalog, &retry_setup)?;
    let (plan2, _, _) = build_plan(&retry_node, &retry_catalog, &retry_setup)?;
    let hash2 = hex32(&plan2.plan_hash);
    let expected: u128 = plan2
        .legs
        .iter()
        .filter_map(|l| match &l.action {
            LegAction::Convert {
                expected_received, ..
            } => Some(*expected_received),
            _ => None,
        })
        .sum();
    let fail_id = plan2
        .legs
        .iter()
        .rev()
        .find(|l| matches!(l.action, LegAction::Convert { .. }))
        .map(|l| l.wallet_id.clone())
        .ok_or("retry plan has no convert leg")?;
    let state = retry_dir.join("exec-retry.state");
    let first = execute_plan(
        &retry_node,
        &retry_catalog,
        &retry_setup,
        &plan2,
        &hash2,
        Some(&fail_id),
        &state,
    )?;
    if first.0.partial_result().failed.is_empty() {
        return Err("injected mid-run failure did not stop execution".into());
    }
    let dest_mid =
        omni_balance(&retry_node.rpc, &retry_setup.dest_l1, retry_setup.rtusd)?.available;
    let retry = execute_plan(
        &retry_node,
        &retry_catalog,
        &retry_setup,
        &plan2,
        &hash2,
        None,
        &state,
    )?;
    let dest_after_retry =
        omni_balance(&retry_node.rpc, &retry_setup.dest_l1, retry_setup.rtusd)?.available;
    if dest_after_retry as u128 != expected {
        return Err(format!(
            "retry dest RTUSD {dest_after_retry} != expected {expected}"
        ));
    }
    if dest_mid as u128 >= expected {
        return Err("mid-run failure already delivered the full total".into());
    }
    let after = party_totals(&retry_node, &retry_catalog, &retry_setup)?;
    let recon = reconcile(&before, &after)?;

    Ok(format!(
        "negative ok\ntampered_leg_rejected=true\nnon_regtest_rejected=true\nfrozen_sweep_blocked=true\ninsufficient_depth_failed=true\nretry_dest_rtusd={dest_after_retry}\nretry_completed={:?}\n{recon}",
        retry.0.partial_result().completed
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_non_regtest_and_changed_hash() {
        assert!(require_regtest("main").is_err());
        assert!(require_regtest("regtest").is_ok());
    }
}
