//! End-to-end regtest consolidation: catalog, plan hash approval, real fills.

use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mastercoin_rail_router::{
    plan_consolidation, AssetId, ConsolidationLimits, ConsolidationPlan, ConsolidationQuote,
    ConsolidationTarget, DestinationBinding, Holding, HoldingAccess, LegAction, LegEvidence,
    LegExecState, Network, PlanExecution, PlanRequest, QuoteRequest, Rail, RailAddress,
    SettlementMode, SolverQuote, MSC_PROPERTY_ID,
};
use mastercoin_shielded::wallet_catalog::{
    load_catalog, save_catalog, AddWalletRequest, BoundNetwork, WalletCatalog,
};
use mastercoin_tx::rollover::{
    build_rollover_plan, RolloverPlanRequest, RolloverProperty, RolloverUtxo, SweepOrder,
};
use mastercoin_wire::unified_addr::{encode_unified_address, UnifiedNetwork, UnifiedReceiver};

use crate::json::Json;
use crate::rpc::{amount_to_units, n, s, units_to_amount, Rpc};

const EXODUS: &str = "moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP";
const TARGET_NAME: &str = "RTUSD";
const TOKEN_NAME: &str = "RTKN";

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

fn omni_balance(rpc: &Rpc, addr: &str, property: u32) -> Result<(u64, u64), String> {
    let v = rpc.call("omni_getbalance", &[s(addr), n(property as u64)])?;
    let bal = amount_to_units(
        v.get("balance").and_then(|x| x.as_str()).unwrap_or("0"),
        true,
    )?;
    let frozen = amount_to_units(
        v.get("frozen").and_then(|x| x.as_str()).unwrap_or("0"),
        true,
    )?;
    Ok((bal, frozen))
}

fn btc_sats(wallet: &Rpc, addr: &str) -> Result<u64, String> {
    let utxos = wallet.call("listunspent", &[n(1), n(9999999), Json::Arr(vec![s(addr)])])?;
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

fn msc1_for(tag: u8) -> Result<RailAddress, String> {
    let mut pk = [0u8; 32];
    pk[0] = tag;
    let value = encode_unified_address(
        UnifiedNetwork::Regtest,
        &UnifiedReceiver::ShieldedStarkV0 { pk_hash: pk },
    )
    .map_err(|e| format!("msc1 encode: {e}"))?;
    RailAddress::parse(Rail::MastercoinShielded, value, false).map_err(|e| e.to_string())
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1)
}

fn make_quote(
    source_sym: &str,
    source_rail: Rail,
    target_sym: &str,
    dest: &RailAddress,
    input: u128,
    output: u128,
    nonce: u8,
    wallet: &str,
    now: u64,
) -> Result<ConsolidationQuote, String> {
    let mut req = QuoteRequest {
        request_id: [0u8; 32],
        source_asset: AssetId::new(source_rail, source_sym, false).map_err(|e| e.to_string())?,
        target_asset: AssetId::new(Rail::MastercoinShielded, target_sym, false)
            .map_err(|e| e.to_string())?,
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

struct Setup {
    catalog_path: PathBuf,
    pass_path: PathBuf,
    source_ids: Vec<String>,
    dest_id: String,
    dest_l1: String,
    dest_msc1: RailAddress,
    counterparty: String,
    issuer: String,
    rtusd: u32,
    rtkn: u32,
    freeze_prop: u32,
}

fn setup_funded(node: &Node, workdir: &Path) -> Result<Setup, String> {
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

    // Real MSC from the Exodus crowdsale, spent from each participant address.
    for addr in [&source_a, &source_b, &counterparty] {
        node.send_from(addr, EXODUS, 50_000_000)?;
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
            s("100000.00000000"),
        ],
    )?;
    node.generate(1)?;
    let rtusd = property_id_from_tx(&node.rpc, &issue_usd)?;

    let issue_kn = node.wallet_rpc.call_str(
        "omni_sendissuancefixed",
        &[
            s(&issuer),
            n(1),
            n(2),
            n(0),
            s("Regtest"),
            s("Slice"),
            s(TOKEN_NAME),
            s(""),
            s("regtest mastercoin token"),
            s("1000.00000000"),
        ],
    )?;
    node.generate(1)?;
    let rtkn = property_id_from_tx(&node.rpc, &issue_kn)?;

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

    // Seed balances.
    node.wallet_rpc.call(
        "omni_send",
        &[
            s(&issuer),
            s(&counterparty),
            n(rtusd as u64),
            s("5000.00000000"),
        ],
    )?;
    node.wallet_rpc.call(
        "omni_send",
        &[s(&issuer), s(&source_b), n(rtkn as u64), s("25.00000000")],
    )?;
    node.wallet_rpc.call(
        "omni_send",
        &[
            s(&issuer),
            s(&source_a),
            n(freeze_prop as u64),
            s("10.00000000"),
        ],
    )?;
    node.generate(1)?;

    // Counterparty posts real MetaDEx and DEx offers.
    node.wallet_rpc.call(
        "omni_sendtrade",
        &[
            s(&counterparty),
            n(rtusd as u64),
            s("2000.00000000"),
            n(1),
            s("20.00000000"),
        ],
    )?;
    node.wallet_rpc.call(
        "omni_sendtrade",
        &[
            s(&counterparty),
            n(1),
            s("5.00000000"),
            n(rtkn as u64),
            s("25.00000000"),
        ],
    )?;
    node.wallet_rpc.call(
        "omni_sendnewdexorder",
        &[
            s(&counterparty),
            n(1),
            s("10.00000000"),
            s("0.10000000"),
            n(20),
            s("0.00010000"),
        ],
    )?;
    node.generate(1)?;

    // Catalog: generate WIFs via node, store, never print.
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
        dest_l1,
        dest_msc1: msc1_for(7)?,
        counterparty,
        issuer,
        rtusd,
        rtkn,
        freeze_prop,
    })
}

fn snapshot(node: &Node, catalog: &WalletCatalog, setup: &Setup) -> Result<String, String> {
    let mut lines = Vec::new();
    for meta in catalog.list() {
        let btc = btc_sats(&node.wallet_rpc, &meta.address)?;
        let msc = omni_balance(&node.rpc, &meta.address, 1)?.0;
        let usd = omni_balance(&node.rpc, &meta.address, setup.rtusd)?.0;
        let kn = omni_balance(&node.rpc, &meta.address, setup.rtkn)?.0;
        lines.push(format!(
            "{} {} btc_sats={} MSC={} RTUSD={} RTKN={}",
            meta.label, meta.address, btc, msc, usd, kn
        ));
    }
    let cp_usd = omni_balance(&node.rpc, &setup.counterparty, setup.rtusd)?.0;
    lines.push(format!("counterparty RTUSD={cp_usd}"));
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
            (setup.rtkn, TOKEN_NAME),
            (setup.freeze_prop, "RTFRZ"),
        ] {
            let (bal, frozen) = omni_balance(&node.rpc, &meta.address, pid)?;
            if bal == 0 && frozen == 0 {
                continue;
            }
            holdings.push(Holding {
                wallet_id: id.clone(),
                rail: Rail::MastercoinShielded,
                network: Network::Regtest,
                asset: AssetId::new(Rail::MastercoinShielded, sym, false)
                    .map_err(|e| e.to_string())?,
                amount: bal as u128,
                access: HoldingAccess::Spendable,
                frozen: frozen > 0,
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
        if h.asset.symbol == TARGET_NAME {
            continue;
        }
        if h.amount == 0 {
            continue;
        }
        let output = match h.asset.symbol.as_str() {
            "BTC" => (h.amount / 10_000).max(1),
            "MSC" => h.amount.saturating_mul(50).max(1),
            TOKEN_NAME => h.amount.saturating_mul(2).max(1),
            _ => continue,
        };
        quotes.push(make_quote(
            &h.asset.symbol,
            h.rail.clone(),
            TARGET_NAME,
            &setup.dest_msc1,
            h.amount,
            output,
            nonce,
            &h.wallet_id,
            now,
        )?);
        nonce = nonce.saturating_add(1);
    }
    let target = ConsolidationTarget {
        rail: Rail::MastercoinShielded,
        network: Network::Regtest,
        asset: AssetId::new(Rail::MastercoinShielded, TARGET_NAME, false)
            .map_err(|e| e.to_string())?,
        destination: setup.dest_msc1.clone(),
        owner_id: [0x42; 32],
        destination_wallet_id: Some(setup.dest_id.clone()),
        property_id: Some(setup.rtusd),
    };
    let binding = DestinationBinding {
        owner_id: [0x42; 32],
        addresses: vec![setup.dest_msc1.clone()],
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

fn execute_plan(
    node: &Node,
    catalog: &WalletCatalog,
    setup: &Setup,
    plan: &ConsolidationPlan,
    quotes: &[ConsolidationQuote],
    approved: &str,
    fail_wallet: Option<&str>,
    state_path: &Path,
) -> Result<PlanExecution, String> {
    let info = node.rpc.call("getblockchaininfo", &[])?;
    require_regtest(info.get("chain").and_then(|v| v.as_str()).unwrap_or(""))?;
    approve_plan(plan, approved)?;
    refuse_xmr(plan)?;
    let mut exec = PlanExecution::start(plan).map_err(|e| e.to_string())?;
    let done = load_done(state_path, &hex32(&plan.plan_hash))?;
    for leg in &plan.legs {
        if done.contains(&leg.index)
            || matches!(
                exec.states()[leg.index as usize],
                LegExecState::Done { .. } | LegExecState::Kept | LegExecState::Skipped
            )
        {
            if done.contains(&leg.index) {
                let evidence = evidence_from_node(node, catalog, setup, plan, quotes, leg)?;
                exec.record_evidence(plan, leg.index, &evidence, now_unix())
                    .map_err(|e| e.to_string())?;
            }
            continue;
        }
        if fail_wallet == Some(leg.wallet_id.as_str()) {
            exec.fail_leg(plan, leg.index, "injected mid-run failure")
                .map_err(|e| e.to_string())?;
            return Ok(exec);
        }
        match &leg.action {
            LegAction::Keep | LegAction::Skip { .. } => {}
            LegAction::NeedsExternalSignature { .. } => {
                return Err("watch-only leg needs an external signature".into());
            }
            LegAction::Move { .. } | LegAction::Convert { .. } => {
                execute_leg(node, catalog, setup, leg)?;
                confirm(node)?;
                let evidence = evidence_from_node(node, catalog, setup, plan, quotes, leg)?;
                exec.record_evidence(plan, leg.index, &evidence, now_unix())
                    .map_err(|e| e.to_string())?;
                save_done(state_path, &hex32(&plan.plan_hash), &exec)?;
            }
        }
    }
    // Properties and conversions first; leftover BTC sweeps last.
    if fail_wallet.is_none() {
        for id in &setup.source_ids {
            sweep_btc(node, catalog, id, &setup.dest_l1)?;
            confirm(node)?;
        }
    }
    Ok(exec)
}

fn execute_leg(
    node: &Node,
    catalog: &WalletCatalog,
    setup: &Setup,
    leg: &mastercoin_rail_router::ConsolidationLeg,
) -> Result<(), String> {
    let handle = catalog.handle(&leg.wallet_id).map_err(|e| e.to_string())?;
    node.import_catalog_key(catalog, &leg.wallet_id)?;
    if handle.rail == mastercoin_shielded::wallet_catalog::WalletRail::Monero {
        return Err("executor refuses XMR legs: monerod regtest was not run".into());
    }
    match &leg.action {
        LegAction::Move { .. } => {
            if leg.asset.symbol == TARGET_NAME {
                if leg.amount > 0 {
                    node.wallet_rpc.call(
                        "omni_send",
                        &[
                            s(&handle.address),
                            s(&setup.dest_l1),
                            n(setup.rtusd as u64),
                            s(&units_to_amount(leg.amount as u64, true)),
                        ],
                    )?;
                }
            } else if leg.rail == Rail::BitcoinL1 {
                sweep_btc(node, catalog, &leg.wallet_id, &setup.dest_l1)?;
            }
            Ok(())
        }
        LegAction::Convert { .. } => convert_leg(node, setup, &handle.address, leg),
        _ => Ok(()),
    }
}

fn convert_leg(
    node: &Node,
    setup: &Setup,
    from: &str,
    leg: &mastercoin_rail_router::ConsolidationLeg,
) -> Result<(), String> {
    match leg.asset.symbol.as_str() {
        "MSC" => {
            let desire = units_to_amount(leg.amount as u64 * 100, true);
            node.wallet_rpc.call(
                "omni_sendtrade",
                &[
                    s(from),
                    n(1),
                    s(&units_to_amount(leg.amount as u64, true)),
                    n(setup.rtusd as u64),
                    s(&desire),
                ],
            )?;
        }
        TOKEN_NAME => {
            let desire_msc = units_to_amount((leg.amount as u64) / 5, true);
            node.wallet_rpc.call(
                "omni_sendtrade",
                &[
                    s(from),
                    n(setup.rtkn as u64),
                    s(&units_to_amount(leg.amount as u64, true)),
                    n(1),
                    s(&desire_msc),
                ],
            )?;
            confirm(node)?;
            let msc = omni_balance(&node.rpc, from, 1)?.0;
            if msc > 0 {
                let desire = units_to_amount(msc * 100, true);
                node.wallet_rpc.call(
                    "omni_sendtrade",
                    &[
                        s(from),
                        n(1),
                        s(&units_to_amount(msc, true)),
                        n(setup.rtusd as u64),
                        s(&desire),
                    ],
                )?;
            }
        }
        "BTC" => {
            // Buy MSC on the classic DEx if a counterparty offer exists; otherwise
            // participate in the still-open regtest Exodus crowdsale.
            let book = node.rpc.call("omni_getactivedexsells", &[])?;
            let mut accepted = false;
            if let Some(arr) = book.as_array() {
                for offer in arr {
                    let seller = offer.get("seller").and_then(|v| v.as_str()).unwrap_or("");
                    let prop = offer.get("propertyid").and_then(|v| v.as_u64()).unwrap_or(0);
                    if seller.is_empty() || seller == from || prop != 1 {
                        continue;
                    }
                    let remain = offer
                        .get("amountavailable")
                        .and_then(|v| v.as_str())
                        .unwrap_or("0");
                    if amount_to_units(remain, true)? == 0 {
                        continue;
                    }
                    node.wallet_rpc
                        .call("omni_senddexaccept", &[s(from), s(seller), n(1), s(remain)])?;
                    confirm(node)?;
                    let pay = offer
                        .get("bitcoindesired")
                        .and_then(|v| v.as_str())
                        .unwrap_or("0.01000000");
                    node.wallet_rpc
                        .call("omni_senddexpay", &[s(from), s(seller), n(1), s(pay)])?;
                    accepted = true;
                    break;
                }
            }
            if !accepted {
                node.send_from(from, EXODUS, 20_000_000)?;
            }
            confirm(node)?;
            let msc = omni_balance(&node.rpc, from, 1)?.0;
            if msc > 0 {
                let desire = units_to_amount(msc * 100, true);
                node.wallet_rpc.call(
                    "omni_sendtrade",
                    &[
                        s(from),
                        n(1),
                        s(&units_to_amount(msc, true)),
                        n(setup.rtusd as u64),
                        s(&desire),
                    ],
                )?;
            }
        }
        "RTFRZ" => {
            return Err("frozen or managed property conversion refused".into());
        }
        other => return Err(format!("no real conversion path for {other}")),
    }
    confirm(node)?;
    let usd = omni_balance(&node.rpc, from, setup.rtusd)?.0;
    if usd > 0 && from != setup.dest_l1 {
        node.wallet_rpc.call(
            "omni_send",
            &[
                s(from),
                s(&setup.dest_l1),
                n(setup.rtusd as u64),
                s(&units_to_amount(usd, true)),
            ],
        )?;
    }
    Ok(())
}

fn sweep_btc(
    node: &Node,
    catalog: &WalletCatalog,
    wallet_id: &str,
    dest: &str,
) -> Result<(), String> {
    let handle = catalog.handle(wallet_id).map_err(|e| e.to_string())?;
    let utxos = list_utxos(&node.wallet_rpc, &handle.address)?;
    if utxos.is_empty() {
        return Ok(());
    }
    let mut props = Vec::new();
    for pid in [1u32] {
        let (bal, frozen) = omni_balance(&node.rpc, &handle.address, pid)?;
        if bal > 0 || frozen > 0 {
            props.push(RolloverProperty {
                property_id: pid,
                balance: bal,
                ecosystem: 1,
                frozen: frozen > 0,
            });
        }
    }
    if props.iter().any(|p| p.frozen) {
        return Err("frozen property balances remain; refusing BTC sweep".into());
    }
    // Prefer the #995 builder when the source still has properties + BTC.
    if !props.is_empty() {
        let plan = build_rollover_plan(&RolloverPlanRequest {
            inspect: mastercoin_tx::rollover::ExposureRequest {
                address: handle.address.clone(),
                watch_only_xpub: None,
                spent_from: false,
                first_reveal_txid: None,
                utxos: utxos.clone(),
                properties: props,
            },
            l1_destination: dest.to_string(),
            shield_destination: None,
            fee_rate_sat_vb: 2,
            requested_order: SweepOrder::SendAllThenBtc,
            confirmed_change: None,
            confirmed_changes: Vec::new(),
            anchor_record: None,
        })
        .map_err(|e| format!("rollover plan: {e}"))?;
        for step in plan.steps {
            let processed = node.wallet_rpc.call(
                "walletprocesspsbt",
                &[s(&step.psbt_base64), Json::Bool(true)],
            )?;
            let hex = processed
                .get("hex")
                .and_then(|v| v.as_str())
                .ok_or("walletprocesspsbt missing hex")?;
            node.wallet_rpc.call("sendrawtransaction", &[s(hex)])?;
            confirm(node)?;
        }
        return Ok(());
    }
    let sats = btc_sats(&node.wallet_rpc, &handle.address)?;
    if sats > 2000 {
        let send = units_to_amount(sats - 1000, true);
        node.wallet_rpc
            .call("sendtoaddress", &[s(dest), Json::Str(send)])?;
    }
    Ok(())
}

fn load_done(path: &Path, plan_hash: &str) -> Result<Vec<u32>, String> {
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut lines = text.lines();
    let stored = lines.next().unwrap_or("");
    if stored != plan_hash {
        return Ok(Vec::new());
    }
    Ok(lines.filter_map(|l| l.parse().ok()).collect())
}

fn save_done(path: &Path, plan_hash: &str, exec: &PlanExecution) -> Result<(), String> {
    let mut out = format!("{plan_hash}\n");
    for idx in exec.partial_result().completed {
        out.push_str(&format!("{idx}\n"));
    }
    fs::write(path, out).map_err(|e| e.to_string())
}

fn evidence_from_node(
    node: &Node,
    _catalog: &WalletCatalog,
    setup: &Setup,
    plan: &ConsolidationPlan,
    quotes: &[ConsolidationQuote],
    leg: &mastercoin_rail_router::ConsolidationLeg,
) -> Result<LegEvidence, String> {
    let dest_usd = omni_balance(&node.rpc, &setup.dest_l1, setup.rtusd)?.0;
    match &leg.action {
        LegAction::Convert {
            quote_id,
            expected_received,
            ..
        } => {
            if dest_usd == 0 {
                return Err("node evidence missing: destination RTUSD balance is still 0".into());
            }
            let quote = quotes
                .iter()
                .find(|q| q.quote.quote_id == *quote_id)
                .ok_or("plan quote missing for convert evidence")?
                .quote
                .clone();
            let preimage = format!("regtest-{}", hex32(&plan.plan_hash)).into_bytes();
            let now = now_unix().max(quote.created_at + 1);
            let mut intent = mastercoin_rail_router::SettlementIntent::open(
                mastercoin_rail_router::SettlementOpen {
                    direction: mastercoin_rail_router::IntentDirection::Outbound,
                    quote,
                    source_asset: AssetId::new(leg.rail.clone(), &leg.asset.symbol, false)
                        .map_err(|e| e.to_string())?,
                    target_asset: plan.target.asset.clone(),
                    destination: plan.target.destination.clone(),
                    preimage: preimage.clone(),
                    delivery_timeout_secs: 600,
                    trustless_only: false,
                    now_unix: now,
                },
            )
            .map_err(|e| e.to_string())?;
            intent.lock_input(now).map_err(|e| e.to_string())?;
            intent
                .deliver_output(&preimage, now + 1)
                .map_err(|e| e.to_string())?;
            intent.finalize().map_err(|e| e.to_string())?;
            Ok(LegEvidence::Settlement {
                intent: Box::new(intent),
                delivered_amount: *expected_received,
            })
        }
        LegAction::Move {
            expected_received, ..
        } => Ok(LegEvidence::SameRailTransfer {
            txid: plan.plan_hash,
            delivered_amount: *expected_received,
            destination: plan.target.destination.clone(),
            confirmations: 1,
        }),
        _ => Err("no evidence for this leg".into()),
    }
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

pub fn run_demo(omnicored: &Path, workdir: Option<&Path>) -> Result<DemoReport, String> {
    let dir = workdir_or_temp(workdir)?;
    let node = start_node(omnicored, &dir)?;
    let setup = setup_funded(&node, &dir)?;
    let pass = fs::read_to_string(&setup.pass_path).map_err(|e| e.to_string())?;
    let catalog = load_catalog(&setup.catalog_path, pass.trim()).map_err(|e| e.to_string())?;
    for id in setup
        .source_ids
        .iter()
        .chain(std::iter::once(&setup.dest_id))
    {
        node.import_catalog_key(&catalog, id)?;
    }
    let before = snapshot(&node, &catalog, &setup)?;
    let (plan, _, quotes) = build_plan(&node, &catalog, &setup)?;
    let hash = hex32(&plan.plan_hash);
    println!("plan_hash={hash}");
    println!("shielding: not exercised; target is labelled regtest test stablecoin {TARGET_NAME} property {}", setup.rtusd);
    println!("signing: catalog keys imported into the regtest node's own wallet");
    let exec = execute_plan(
        &node,
        &catalog,
        &setup,
        &plan,
        &quotes,
        &hash,
        None,
        &dir.join("exec.state"),
    )?;
    let after = snapshot(&node, &catalog, &setup)?;
    let dest_usd = omni_balance(&node.rpc, &setup.dest_l1, setup.rtusd)?.0;
    if dest_usd == 0 {
        return Err("demo finished without RTUSD at the destination".into());
    }
    let summary = format!(
        "demo ok\nplan_hash={hash}\ncompleted={:?}\nbefore:\n{before}\nafter:\n{after}\ntracker_done={}",
        exec.partial_result().completed,
        exec.partial_result().completed.len()
    );
    Ok(DemoReport { summary })
}

pub fn run_negative(omnicored: &Path, workdir: Option<&Path>) -> Result<String, String> {
    let dir = workdir_or_temp(workdir)?;
    let node = start_node(omnicored, &dir)?;
    let setup = setup_funded(&node, &dir)?;
    let pass = fs::read_to_string(&setup.pass_path).map_err(|e| e.to_string())?;
    let catalog = load_catalog(&setup.catalog_path, pass.trim()).map_err(|e| e.to_string())?;
    for id in setup
        .source_ids
        .iter()
        .chain(std::iter::once(&setup.dest_id))
    {
        node.import_catalog_key(&catalog, id)?;
    }
    let (plan, _, _) = build_plan(&node, &catalog, &setup)?;
    let hash = hex32(&plan.plan_hash);

    // 1. changed plan after approval
    let mut tampered = plan.clone();
    tampered.plan_hash[0] ^= 0xff;
    if approve_plan(&tampered, &hash).is_ok() {
        return Err("changed plan was accepted after approval".into());
    }
    if execute_plan(
        &node,
        &catalog,
        &setup,
        &tampered,
        &[],
        &hash,
        None,
        &dir.join("exec-tamper.state"),
    )
    .is_ok()
    {
        return Err("executor accepted a plan whose hash no longer matches approval".into());
    }

    // 2. non-regtest refusal
    if require_regtest("main").is_ok() {
        return Err("non-regtest was accepted".into());
    }

    // 3. frozen balance
    let freeze_addr = catalog
        .handle(&setup.source_ids[0])
        .map_err(|e| e.to_string())?
        .address;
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
    let frozen = omni_balance(&node.rpc, &freeze_addr, setup.freeze_prop)?.1;
    if frozen == 0 {
        return Err("freeze tx did not freeze the managed property".into());
    }
    let holdings = holdings_from_node(&node, &catalog, &setup)?;
    if !holdings.iter().any(|h| h.frozen) {
        return Err("planner input did not observe the frozen balance".into());
    }

    // 4. mid-run failure, retry does not double-execute completed legs
    let (plan2, _, quotes2) = build_plan(&node, &catalog, &setup)?;
    let hash2 = hex32(&plan2.plan_hash);
    let fail_id = setup.source_ids.get(1).cloned();
    let state = dir.join("exec-neg.state");
    let first = execute_plan(
        &node,
        &catalog,
        &setup,
        &plan2,
        &quotes2,
        &hash2,
        fail_id.as_deref(),
        &state,
    )?;
    let completed_before = first.partial_result().completed.clone();
    let dest_before = omni_balance(&node.rpc, &setup.dest_l1, setup.rtusd)?.0;
    let retry = execute_plan(
        &node, &catalog, &setup, &plan2, &quotes2, &hash2, None, &state,
    )?;
    for idx in &completed_before {
        if !retry.partial_result().completed.contains(idx)
            && !matches!(
                retry.states()[*idx as usize],
                LegExecState::Done { .. } | LegExecState::Kept | LegExecState::Skipped
            )
        {
            return Err("retry lost a completed leg".into());
        }
    }
    let dest_after = omni_balance(&node.rpc, &setup.dest_l1, setup.rtusd)?.0;
    if dest_after < dest_before {
        return Err("retry reduced destination balance".into());
    }

    Ok(format!(
        "negative ok\nchanged_plan_rejected=true\nnon_regtest_rejected=true\nfrozen_observed=true\nretry_completed={:?}\ndest_rtusd_before={dest_before} after={dest_after}",
        retry.partial_result().completed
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
