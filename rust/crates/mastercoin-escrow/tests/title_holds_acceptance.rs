//! Adversarial acceptance tests for on-chain title holds (PR #1127).
//!
//! Written against head 821e3a73, where two independent reviews failed the
//! PR (Grok Build comment 8263348465, Gemini recorded in reconciliation
//! comment 8264584821). Each negative test below reproduces one blocking
//! defect and asserts that verification REFUSES it with a specific error,
//! so reviewing the redesign is a matter of running this file.
//!
//! Target design (the redesign in progress): the verifier's own fully
//! validating node is the trust root; the anchor chain is a 2-of-2 UTXO
//! chain whose current head is its unspent output; every anchor is checked
//! on chain; signatures are bound to the network (chain name and genesis
//! hash); there are no dummy transactions and no bypass flags.
//!
//! Interface: tests drive the current #1127 CLI (`mastercoin-home-demo`).
//! Names the redesign has not fixed yet are marked `ASSUMED NAME`.
//!
//! Environment:
//!   OMNICORED_BIN   path to omnicored (default: src/omnicored in the repo,
//!                   then PATH). Regtest tests FAIL, not skip, without it.
//!   MC_TX_BIN       path to mastercoin-tx (default: beside the demo binary).
//!   MC_ACCEPT_REPORT  if set, each test appends "name<TAB>PASS|FAIL" here.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mastercoin_tx::crypto::SecretKey;
use mastercoin_tx::sighash::bip143_p2wsh_sighash;
use mastercoin_wire::address::Network;
use mastercoin_wire::hash::{sha256, sha256d};
use mastercoin_wire::hex;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut};

// ---------------------------------------------------------------------------
// Expected refusals. ASSUMED: the redesign's exact error texts are unknown;
// a refusal must be a non-zero exit whose stderr contains this text.
// ---------------------------------------------------------------------------
const ERR_NODE_REQUIRED: &str = "node RPC required"; // ASSUMED error text
const ERR_NOT_ON_CHAIN: &str = "anchor not found on chain"; // ASSUMED error text
const ERR_STALE_HEAD: &str = "anchor head is spent"; // ASSUMED error text
const ERR_BYPASS_FLAG: &str = "unknown or unexpected option"; // current text for a removed flag
const ERR_WRONG_CHAIN: &str = "node is not on"; // ASSUMED error text
const ERR_RPC_MISMATCH: &str = "does not match"; // ASSUMED error text
const ERR_RPC_CREDENTIALS: &str = "credentials"; // ASSUMED error text
const ERR_INTERMEDIATE: &str = "anchor chain entry"; // ASSUMED error text
const ERR_NETWORK_BINDING: &str = "network"; // ASSUMED error text
const ERR_MAINNET_KEY: &str = "mainnet"; // ASSUMED error text
const ERR_HOLD_ACTIVE: &str = "legal holds"; // current text: "title transfer refused: vault has legal holds"

/// ASSUMED NAME: flag naming the verifier's own node RPC endpoint (replaces --signet-rpc).
const FLAG_NODE_RPC: &str = "--signet-rpc"; // current name; ASSUMED NAME in redesign: --node-rpc
/// ASSUMED NAME: flag naming the chain the verifier's node must be on (signet|regtest).
/// ASSUMED NAME: file holding the anchor chain as ordered txids, genesis first, one per line.
const FLAG_ANCHOR_CHAIN: &str = "--anchor-chain";
/// ASSUMED NAME: subcommand by which a hold authority releases a hold.
const CMD_HOLD_RELEASE: &str = "title-hold-release";

const SIGNET_GENESIS: &str = "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6";

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_mastercoin-home-demo")
}

struct Out {
    ok: bool,
    stdout: String,
    stderr: String,
}

fn run(args: &[String]) -> Out {
    let out = Command::new(bin()).args(args).output().expect("spawn mastercoin-home-demo");
    Out {
        ok: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).to_string(),
        stderr: String::from_utf8_lossy(&out.stderr).to_string(),
    }
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

fn run_ok(args: &[String]) -> String {
    let o = run(args);
    assert!(o.ok, "mastercoin-home-demo {:?} failed:\nstdout: {}\nstderr: {}", args, o.stdout, o.stderr);
    o.stdout
}

/// The core acceptance assertion: the command must fail, and its error must
/// name the reason. A refusal for an unrelated reason (bad flag, missing
/// file) does not count.
fn assert_refused(what: &str, args: &[String], needle: &str) {
    let o = run(args);
    assert!(
        !o.ok,
        "{what}: ACCEPTED, expected refusal containing {needle:?}\nstdout: {}",
        o.stdout.trim()
    );
    assert!(
        o.stderr.contains(needle),
        "{what}: refused, but not with {needle:?}\nstderr: {}",
        o.stderr.trim()
    );
}

fn report(name: &str, ok: bool) {
    if let Ok(p) = std::env::var("MC_ACCEPT_REPORT") {
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(p) {
            let _ = writeln!(f, "{name}\t{}", if ok { "PASS" } else { "FAIL" });
        }
    }
}

/// Wrap a test body so its outcome is recorded even when it panics.
fn recorded(name: &str, body: impl FnOnce()) {
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(body));
    report(name, r.is_ok());
    if let Err(e) = r {
        std::panic::resume_unwind(e);
    }
}

fn temp_dir(name: &str) -> PathBuf {
    let ns = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("mc-title-accept-{name}-{}-{ns}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn json_str(json: &str, key: &str) -> String {
    let needle = format!("\"{key}\":\"");
    let start = json.find(&needle).unwrap_or_else(|| panic!("missing key '{key}' in {json}")) + needle.len();
    let rest = &json[start..];
    rest[..rest.find('"').expect("closing quote")].to_string()
}

fn json_num(json: &str, key: &str) -> u64 {
    let needle = format!("\"{key}\":");
    let start = json.find(&needle).unwrap_or_else(|| panic!("missing key '{key}' in {json}")) + needle.len();
    json[start..].chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse().unwrap()
}

fn keygen(dir: &Path, name: &str) -> (String, String) {
    let path = dir.join(name);
    let pk = run_ok(&s(&["keygen", "--out", path.to_str().unwrap()])).trim().to_string();
    (path.to_str().unwrap().to_string(), pk)
}

fn disp(b: &[u8; 32]) -> String {
    let mut x = *b;
    x.reverse();
    hex::encode(&x)
}

fn internal_of(display_hex: &str) -> [u8; 32] {
    let mut b = hex::decode(display_hex).unwrap();
    b.reverse();
    b.try_into().unwrap()
}

fn compact_target(bits: u32) -> [u8; 32] {
    let exp = (bits >> 24) as usize;
    let mant = bits & 0x007f_ffff;
    let mut t = [0u8; 32];
    let shift = exp - 3;
    let pos = 32 - 3 - shift;
    t[pos] = (mant >> 16) as u8;
    t[pos + 1] = (mant >> 8) as u8;
    t[pos + 2] = mant as u8;
    t
}

/// Mine an 80-byte header on `prev` committing to `merkle` at difficulty `bits`.
fn mine_header(prev_display: &str, merkle: [u8; 32], time: u32, bits: u32) -> (String, String) {
    let mut hdr = Vec::with_capacity(80);
    hdr.extend_from_slice(&2i32.to_le_bytes());
    hdr.extend_from_slice(&internal_of(prev_display));
    hdr.extend_from_slice(&merkle);
    hdr.extend_from_slice(&time.to_le_bytes());
    hdr.extend_from_slice(&bits.to_le_bytes());
    hdr.extend_from_slice(&0u32.to_le_bytes());
    let target = compact_target(bits);
    for nonce in 0u32.. {
        hdr[76..80].copy_from_slice(&nonce.to_le_bytes());
        let h = sha256d(&hdr);
        let mut be = h;
        be.reverse();
        if be <= target {
            return (hex::encode(&hdr), disp(&h));
        }
    }
    unreachable!()
}

// ---------------------------------------------------------------------------
// Current-interface fixtures (dummy anchor txs, synthetic SPV, head logs).
// Used only to build the attacks the reviews reproduced.
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Anch {
    tx_hex: String,
    txid: String,
}

#[derive(Clone)]
struct Proof {
    anch: Anch,
    head: String,
    spv: String,
    chain: String,
    genesis: String,
}

const TEST_CP_HEIGHT: u64 = 1000;
const TEST_ANCHOR_HEIGHT: u64 = 1001;

fn test_checkpoint() -> String {
    disp(&sha256d(b"mastercoin-home-demo test checkpoint v1"))
}

fn dummy_anchor(vault: &str, epoch: u64, prev: Option<&str>) -> Anch {
    let e = epoch.to_string();
    let mut a = vec!["title-anchor-tx", "--vault", vault, "--epoch-seq", &e];
    if let Some(p) = prev {
        a.extend(["--prev-anchor-txid", p]);
    }
    let out = run_ok(&s(&a));
    Anch { tx_hex: json_str(&out, "tx_hex"), txid: json_str(&out, "txid") }
}

fn chain_hashes_of(file: &str) -> Vec<String> {
    let text = fs::read_to_string(file).unwrap();
    let needle = "\"chain_hashes\":[";
    let st = text.find(needle).unwrap() + needle.len();
    let inner = &text[st..st + text[st..].find(']').unwrap()];
    if inner.trim().is_empty() {
        Vec::new()
    } else {
        inner.split(',').map(|x| x.trim().trim_matches('"').to_string()).collect()
    }
}

/// Synthetic SPV proof in the current format: coinbase sibling + anchor leaf,
/// `n` headers mined from `checkpoint` at `bits`, no Signet block signature.
/// Signet-path proof: the compiled checkpoint is genesis (height 0), so the anchor sits at height 1.
fn synthetic_spv_signet(dir: &Path, tag: &str, txid: &str, checkpoint: &str, bits: u32, tx_index: u64) -> String {
    synthetic_spv_at(dir, tag, txid, checkpoint, bits, tx_index, 1)
}

fn synthetic_spv(dir: &Path, tag: &str, txid: &str, checkpoint: &str, bits: u32, tx_index: u64) -> String {
    synthetic_spv_at(dir, tag, txid, checkpoint, bits, tx_index, TEST_ANCHOR_HEIGHT)
}

fn synthetic_spv_at(dir: &Path, tag: &str, txid: &str, checkpoint: &str, bits: u32, tx_index: u64, block_height: u64) -> String {
    let cb = sha256d(format!("coinbase-{txid}").as_bytes());
    let leaf = internal_of(txid);
    let root = if tx_index == 0 {
        leaf
    } else {
        let mut pre = Vec::new();
        pre.extend_from_slice(&cb);
        pre.extend_from_slice(&leaf);
        sha256d(&pre)
    };
    let mut headers = Vec::new();
    let mut prev = checkpoint.to_string();
    for i in 0..6u32 {
        let merkle = if i == 0 { root } else { sha256d(format!("filler-{i}-{txid}").as_bytes()) };
        let (h, hash) = mine_header(&prev, merkle, 1_700_000_000 + i, bits);
        headers.push(h);
        prev = hash;
    }
    let branch = if tx_index == 0 { String::new() } else { format!("\"{}\"", hex::encode(&cb)) };
    let body = format!(
        "{{\"block_height\":{block_height},\"tx_index\":{tx_index},\"merkle_branch\":[{branch}],\"headers\":[{}]}}",
        headers.iter().map(|h| format!("\"{h}\"")).collect::<Vec<_>>().join(",")
    );
    let p = dir.join(format!("spv-{tag}.json"));
    fs::write(&p, body).unwrap();
    p.to_str().unwrap().to_string()
}

fn write_chain(dir: &Path, tag: &str, entries: &[(Anch, String, Vec<String>)]) -> (String, String) {
    let body = entries
        .iter()
        .map(|(a, prev, snap)| {
            format!(
                "{{\"txid\":\"{}\",\"tx_hex\":\"{}\",\"prev_txid\":\"{}\",\"chain_hashes\":[{}]}}",
                a.txid,
                a.tx_hex,
                prev,
                snap.iter().map(|h| format!("\"{h}\"")).collect::<Vec<_>>().join(",")
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let p = dir.join(format!("chain-{tag}.json"));
    fs::write(&p, format!("[{body}]")).unwrap();
    (p.to_str().unwrap().to_string(), entries[0].0.txid.clone())
}

fn head_attest(vault: &str, authority_key: &str, txid: &str, height: u64, seq: u64, out: &str, network: &str) {
    run_ok(&s(&[
        "head-attest", "--vault", vault, "--authority-key", authority_key, "--head-anchor-txid", txid,
        "--anchor-height", &height.to_string(), "--seq", &seq.to_string(), "--out", out, "--network", network,
    ]));
}

/// Current-interface proof for the vault's current state using dummy txs and
/// a synthetic regtest SPV proof (the honest path of the existing tests).
fn prove_current(dir: &Path, tag: &str, vault: &str, authority_key: &str, seq: u64, entries: Option<Vec<(Anch, String, Vec<String>)>>, head_log: Option<&str>) -> Proof {
    let anch = match &entries {
        Some(e) => e.last().unwrap().0.clone(),
        None => dummy_anchor(vault, seq, None),
    };
    let entries = entries.unwrap_or_else(|| vec![(anch.clone(), String::new(), chain_hashes_of(vault))]);
    let head = head_log.map(|h| h.to_string()).unwrap_or_else(|| dir.join(format!("head-{tag}.json")).to_str().unwrap().to_string());
    head_attest(vault, authority_key, &anch.txid, TEST_ANCHOR_HEIGHT, seq, &head, "regtest");
    let spv = synthetic_spv(dir, tag, &anch.txid, &test_checkpoint(), 0x207f_ffff, 1);
    let (chain, genesis) = write_chain(dir, tag, &entries);
    Proof { anch, head, spv, chain, genesis }
}

fn current_args(p: &Proof) -> Vec<String> {
    s(&[
        "--anchor-tx", &p.anch.tx_hex, "--anchor-txid", &p.anch.txid, "--head-attestation", &p.head,
        "--spv-proof", &p.spv, "--anchor-chain", &p.chain, "--pinned-genesis-anchor-txid", &p.genesis,
        "--spv-mode", "regtest-test", "--spv-test-checkpoint", &format!("{TEST_CP_HEIGHT}:{}", test_checkpoint()),
    ])
}

fn export_title(vault: &str, controller_key: &str, out: &str) {
    run_ok(&s(&["export", "--vault", vault, "--controller-key", controller_key, "--out", out]));
}

struct Title {
    dir: PathBuf,
    vault: String,
    seller_key: String,
    seller_pk: String,
    authority_key: String,
    authority_pk: String,
    buyer_key: String,
    buyer_pk: String,
}

fn new_title(name: &str) -> Title {
    let dir = temp_dir(name);
    let (seller_key, seller_pk) = keygen(&dir, "seller.key");
    let (authority_key, authority_pk) = keygen(&dir, "authority.key");
    let (buyer_key, buyer_pk) = keygen(&dir, "buyer.key");
    let vault = dir.join("vault.json").to_str().unwrap().to_string();
    run_ok(&s(&["vault-create", "--vault", &vault, "--vault-id", "vault-oak-42", "--controller-pubkey", &seller_pk, "--hold-authorities", &authority_pk]));
    Title { dir, vault, seller_key, seller_pk, authority_key, authority_pk, buyer_key, buyer_pk }
}

fn place_hold(t: &Title, id: &str, unix: u64) {
    run_ok(&s(&["title-hold", "--vault", &t.vault, "--hold-id", id, "--reason", "court-order", "--placed-by-key", &t.authority_key, "--placed-unix", &unix.to_string()]));
}

// ---------------------------------------------------------------------------
// Regtest node: the verifier's own fully validating node.
// ---------------------------------------------------------------------------

fn omnicored_path() -> PathBuf {
    if let Ok(p) = std::env::var("OMNICORED_BIN") {
        return PathBuf::from(p);
    }
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    for c in ["src/omnicored", "src/mastercoind"] {
        let p = repo.join(c);
        if p.is_file() {
            return p;
        }
    }
    if let Ok(path) = std::env::var("PATH") {
        for d in std::env::split_paths(&path) {
            for n in ["omnicored", "mastercoind"] {
                if d.join(n).is_file() {
                    return d.join(n);
                }
            }
        }
    }
    panic!("omnicored not found: set OMNICORED_BIN (regtest acceptance tests need a real node)");
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

struct Node {
    child: Child,
    rpc_port: u16,
}

impl Node {
    fn start(chain: &str, dir: &Path) -> Node {
        fs::create_dir_all(dir).unwrap();
        let rpc_port = free_port();
        let p2p = free_port();
        let child = Command::new(omnicored_path())
            .args([
                format!("-{chain}"),
                format!("-datadir={}", dir.display()),
                format!("-rpcport={rpc_port}"),
                format!("-port={p2p}"),
                "-rpcuser=accept".into(),
                "-rpcpassword=accept".into(),
                "-server=1".into(),
                "-listen=0".into(),
                "-txindex=1".into(),
                "-fallbackfee=0.0002".into(),
                "-printtoconsole=0".into(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start omnicored");
        let mut n = Node { child, rpc_port };
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Ok(Some(st)) = n.child.try_wait() {
                panic!("omnicored exited early: {st}");
            }
            if n.try_rpc("getblockchaininfo", "[]").is_ok() {
                break;
            }
            if Instant::now() > deadline {
                panic!("omnicored RPC did not come up");
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        n
    }

    fn url(&self) -> String {
        format!("http://accept:accept@127.0.0.1:{}", self.rpc_port)
    }

    fn try_rpc(&self, method: &str, params: &str) -> Result<String, String> {
        let mut st = TcpStream::connect(("127.0.0.1", self.rpc_port)).map_err(|e| e.to_string())?;
        st.set_read_timeout(Some(Duration::from_secs(30))).ok();
        let body = format!("{{\"jsonrpc\":\"1.0\",\"id\":\"t\",\"method\":\"{method}\",\"params\":{params}}}");
        // base64("accept:accept")
        let req = format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic YWNjZXB0OmFjY2VwdA==\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        st.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
        let mut resp = Vec::new();
        st.read_to_end(&mut resp).map_err(|e| e.to_string())?;
        let resp = String::from_utf8_lossy(&resp).to_string();
        let (head, payload) = resp.split_once("\r\n\r\n").ok_or_else(|| format!("bad RPC response: {resp}"))?;
        let payload = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
            let mut out = String::new();
            let mut rest = payload;
            loop {
                let (size, after) = rest.split_once("\r\n").ok_or("bad chunk")?;
                let n = usize::from_str_radix(size.trim(), 16).map_err(|e| e.to_string())?;
                if n == 0 {
                    break;
                }
                out.push_str(&after[..n]);
                rest = &after[n + 2..];
            }
            out
        } else {
            payload.to_string()
        };
        if let Some(i) = payload.find("\"error\":{") {
            return Err(format!("RPC {method} error: {}", &payload[i..]));
        }
        if !head.starts_with("HTTP/1.1 200") {
            return Err(format!("RPC {method} HTTP status: {head}"));
        }
        Ok(payload)
    }

    fn rpc(&self, method: &str, params: &str) -> String {
        self.try_rpc(method, params).unwrap_or_else(|e| panic!("{e}"))
    }

    fn mine_to_script(&self, n: u64, script_hex: &str) -> Vec<String> {
        let r = self.rpc("generatetodescriptor", &format!("[{n},\"raw({script_hex})\"]"));
        let inner = &r[r.find('[').unwrap() + 1..r.rfind(']').unwrap()];
        inner.split(',').map(|x| x.trim().trim_matches('"').to_string()).collect()
    }

    fn mine(&self, n: u64) -> Vec<String> {
        self.mine_to_script(n, "51")
    }

    fn height(&self) -> u64 {
        json_num(&self.rpc("getblockchaininfo", "[]"), "blocks")
    }

    fn genesis(&self) -> String {
        json_str(&self.rpc("getblockhash", "[0]"), "result")
    }

    fn send(&self, tx_hex: &str) -> String {
        json_str(&self.rpc("sendrawtransaction", &format!("[\"{tx_hex}\"]")), "result")
    }

    /// (coinbase txid, value in sats) of the block at HEIGHT.
    fn coinbase_at(&self, height: u64) -> (String, u64) {
        let blk = self.block_of(height);
        let i = blk.find("\"tx\":[").unwrap() + 6;
        let cb = &blk[i..];
        let txid = json_str(cb, "txid");
        let v = cb.find("\"value\":").unwrap() + 8;
        let txt: String = cb[v..].chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
        let (whole, frac) = txt.split_once('.').unwrap_or((txt.as_str(), ""));
        let frac = format!("{:0<8}", frac);
        (txid, whole.parse::<u64>().unwrap() * 100_000_000 + frac[..8].parse::<u64>().unwrap())
    }

    fn block_of(&self, height: u64) -> String {
        let bh = json_str(&self.rpc("getblockhash", &format!("[{height}]")), "result");
        self.rpc("getblock", &format!("[\"{bh}\",2]"))
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.try_rpc("stop", "[]");
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = self.child.kill();
    }
}

// ---------------------------------------------------------------------------
// 2-of-2 anchor chain on the node. Each anchor tx spends the previous
// anchor's 2-of-2 P2WSH output, pays a new 2-of-2 output (vout 0) and
// carries the DCAN commitment in one OP_RETURN (vout 1). The head is the
// unspent 2-of-2 output.
// ---------------------------------------------------------------------------

const ANCHOR_VALUE: u64 = 100_000;
const FEE: u64 = 1_000;

fn p2wsh_2of2(a: &[u8; 33], b: &[u8; 33]) -> (Vec<u8>, Vec<u8>) {
    let (k1, k2) = if a <= b { (a, b) } else { (b, a) };
    let mut ws = vec![0x52, 0x21];
    ws.extend_from_slice(k1);
    ws.push(0x21);
    ws.extend_from_slice(k2);
    ws.extend_from_slice(&[0x52, 0xae]);
    let mut spk = vec![0x00, 0x20];
    spk.extend_from_slice(&sha256(&ws));
    (ws, spk)
}

fn op_return_for(vault: &str, epoch: u64, prev: Option<&str>) -> Vec<u8> {
    let e = epoch.to_string();
    let mut a = vec!["title-anchor-payload", "--vault", vault, "--epoch-seq", &e];
    if let Some(p) = prev {
        a.extend(["--prev-anchor-txid", p]);
    }
    hex::decode(&json_str(&run_ok(&s(&a)), "op_return_hex")).unwrap()
}

struct AnchorTx {
    txid: String,
    tx_hex: String,
    value: u64,
}

struct UtxoChain {
    k1: SecretKey,
    k2: SecretKey,
    ws: Vec<u8>,
    spk: Vec<u8>,
    anchors: Vec<AnchorTx>,
    funding: Vec<(String, u32, u64)>,
    change_spk: Vec<u8>,
}

impl UtxoChain {
    fn new(node: &Node) -> UtxoChain {
        let k1 = SecretKey::from_bytes([0x31; 32], Network::Regtest).unwrap();
        let k2 = SecretKey::from_bytes([0x32; 32], Network::Regtest).unwrap();
        let (ws, spk) = p2wsh_2of2(&k1.compressed_pubkey(), &k2.compressed_pubkey());
        // 101 mature coinbases paying the 2-of-2 script, plus depth.
        node.mine_to_script(101, &hex::encode(&spk));
        node.mine(6);
        let want = hex::encode(&spk);
        let mut funding = Vec::new();
        for h in 1..=node.height() {
            let blk = node.block_of(h);
            if blk.contains(&format!("\"hex\":\"{want}\"")) {
                let (txid, sats) = node.coinbase_at(h);
                funding.push((txid, 0u32, sats));
            }
        }
        assert!(funding.len() >= 3, "need mature 2-of-2 coinbases, got {}", funding.len());
        let mut change_spk = vec![0x00, 0x14];
        change_spk.extend_from_slice(&mastercoin_wire::hash::hash160(&k1.compressed_pubkey()));
        UtxoChain { k1, k2, ws, spk, anchors: Vec::new(), funding, change_spk }
    }

    fn sign_2of2(&self, tx: &mut Transaction, idx: usize, value: u64) {
        let sighash = bip143_p2wsh_sighash(tx, idx, &self.ws, value).unwrap();
        let mut keys = [(&self.k1, self.k1.compressed_pubkey()), (&self.k2, self.k2.compressed_pubkey())];
        keys.sort_by(|a, b| a.1.cmp(&b.1));
        let mut wit = vec![Vec::new()];
        for (k, _) in keys {
            let mut sig = k.sign_ecdsa_der(&sighash);
            sig.push(0x01);
            wit.push(sig);
        }
        wit.push(self.ws.clone());
        tx.inputs[idx].witness = wit;
    }

    /// Append the next anchor committing to the vault's current state.
    fn append(&mut self, node: &Node, vault: &str, epoch: u64) -> AnchorTx {
        let prev = self.anchors.last().map(|a| a.txid.clone());
        let opreturn = op_return_for(vault, epoch, prev.as_deref());
        let (in_txid, in_vout, in_value, genesis) = match self.anchors.last() {
            Some(a) => (a.txid.clone(), 0u32, a.value, false),
            None => {
                let f = self.funding.remove(0);
                (f.0, f.1, f.2, true)
            }
        };
        let out_value = if genesis { ANCHOR_VALUE } else { in_value - FEE };
        let mut tx = Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint::from_display_hex(&in_txid, in_vout).unwrap(),
                script_sig: Vec::new(),
                sequence: 0xffff_ffff,
                witness: Vec::new(),
            }],
            outputs: vec![
                TxOut { value: out_value, script_pubkey: self.spk.clone() },
                TxOut { value: 0, script_pubkey: opreturn },
            ],
            lock_time: 0,
        };
        assert!(in_value >= out_value + FEE);
        if genesis {
            // Change goes to OP_TRUE so vout 0 stays the only 2-of-2 output.
            tx.outputs.push(TxOut { value: in_value - out_value - FEE, script_pubkey: self.change_spk.clone() });
        }
        self.sign_2of2(&mut tx, 0, in_value);
        let tx_hex = hex::encode(&tx.serialize());
        let txid = node.send(&tx_hex);
        assert_eq!(txid, tx.txid_hex());
        let a = AnchorTx { txid, tx_hex, value: out_value };
        self.anchors.push(AnchorTx { txid: a.txid.clone(), tx_hex: a.tx_hex.clone(), value: a.value });
        node.mine(1);
        a
    }

    fn chain_file(&self, dir: &Path, tag: &str) -> String {
        // ASSUMED NAME/FORMAT: anchor chain given as ordered txids, genesis first.
        let p = dir.join(format!("anchors-{tag}.txt"));
        fs::write(&p, self.anchors.iter().map(|a| a.txid.clone()).collect::<Vec<_>>().join("\n") + "\n").unwrap();
        p.to_str().unwrap().to_string()
    }
}

/// Verification inputs under the redesigned trust model: the attestation,
/// the anchor chain, the independently configured authorities, and the
/// verifier's own node. No SPV proof, no head log, no bypass flag.
fn node_verify_args(att: &str, chain: &str, authorities: &str, node_url: &str, _network: &str) -> Vec<String> {
    // ASSUMED NAME: a redesign flag naming the expected chain; omitted here, the node's own chain decides.
    s(&[
        "verify-title", "--attestation", att, FLAG_ANCHOR_CHAIN, chain,
        "--expected-hold-authorities", authorities, FLAG_NODE_RPC, node_url,
    ])
}

fn node_transfer_args(vault: &str, key: &str, newc: &str, price: &str, sale: &str, chain: &str, authorities: &str, node_url: &str, _network: &str) -> Vec<String> {
    s(&[
        "title-transfer", "--vault", vault, "--controller-key", key, "--new-controller", newc,
        "--price", price, "--sale-unix", sale, FLAG_ANCHOR_CHAIN, chain,
        "--expected-hold-authorities", authorities, FLAG_NODE_RPC, node_url,
    ])
}

// ---------------------------------------------------------------------------
// Defect 1: offline SPV accepts forged Signet headers.
// Redesign: headers supplied by the caller are never the trust root; with no
// node the verifier fails closed, and a tx that is not on the node's chain
// is refused however well its headers were mined.
// ---------------------------------------------------------------------------

/// Build the current-interface Signet-path attack: authority signs a signet
/// head naming the CLI dummy tx, SPV headers forged from Signet genesis.
fn forged_signet_case(tag: &str, bits: u32, tx_index: u64) -> (Title, Vec<String>) {
    let t = new_title(tag);
    place_hold(&t, "hold-1", 5000);
    let anch = dummy_anchor(&t.vault, 1, None);
    let head = t.dir.join("head-signet.json").to_str().unwrap().to_string();
    head_attest(&t.vault, &t.authority_key, &anch.txid, 1, 1, &head, "signet");
    let spv = synthetic_spv_signet(&t.dir, tag, &anch.txid, SIGNET_GENESIS, bits, tx_index);
    let (chain, genesis) = write_chain(&t.dir, tag, &[(anch.clone(), String::new(), chain_hashes_of(&t.vault))]);
    let att = t.dir.join("att.json").to_str().unwrap().to_string();
    export_title(&t.vault, &t.seller_key, &att);
    let args = s(&[
        "verify-title", "--attestation", &att, "--anchor-tx", &anch.tx_hex, "--anchor-txid", &anch.txid,
        "--head-attestation", &head, "--spv-proof", &spv, "--anchor-chain", &chain,
        "--pinned-genesis-anchor-txid", &genesis, "--expected-hold-authorities", &t.authority_pk,
    ]);
    (t, args)
}

#[test]
fn d1_forged_signet_headers_regtest_difficulty_refused() {
    recorded("d1_forged_signet_headers_regtest_difficulty_refused", || {
        let (_t, args) = forged_signet_case("d1a", 0x207f_ffff, 1);
        assert_refused("forged Signet headers at nBits 0x207fffff", &args, ERR_NODE_REQUIRED);
    });
}

#[test]
fn d1_forged_signet_headers_min_difficulty_unsigned_refused() {
    recorded("d1_forged_signet_headers_min_difficulty_unsigned_refused", || {
        let (_t, args) = forged_signet_case("d1b", 0x1e03_77ae, 1);
        assert_refused("forged Signet headers at min difficulty 0x1e0377ae, no BIP-325 signature", &args, ERR_NODE_REQUIRED);
    });
}

#[test]
fn d1_forged_signet_headers_coinbase_slot_refused() {
    recorded("d1_forged_signet_headers_coinbase_slot_refused", || {
        let (_t, args) = forged_signet_case("d1c", 0x1e03_77ae, 0);
        assert_refused("forged Signet headers with the anchor in coinbase slot tx_index 0", &args, ERR_NODE_REQUIRED);
    });
}

#[test]
fn d1_anchor_absent_from_verifier_node_refused() {
    recorded("d1_anchor_absent_from_verifier_node_refused", || {
        let t = new_title("d1d");
        let node = Node::start("regtest", &t.dir.join("node"));
        place_hold(&t, "hold-1", 5000);
        // A real 2-of-2 chain exists on the node, but the presented anchor is a
        // never-broadcast dummy with forged headers.
        let mut uc = UtxoChain::new(&node);
        uc.append(&node, &t.vault, 1);
        node.mine(6);
        let dummy = dummy_anchor(&t.vault, 1, None);
        let chain = t.dir.join("anchors-dummy.txt");
        fs::write(&chain, format!("{}\n", dummy.txid)).unwrap();
        let att = t.dir.join("att.json").to_str().unwrap().to_string();
        export_title(&t.vault, &t.seller_key, &att);
        let args = node_verify_args(&att, chain.to_str().unwrap(), &t.authority_pk, &node.url(), "regtest");
        assert_refused("anchor absent from the verifier's node", &args, ERR_NOT_ON_CHAIN);
    });
}

// ---------------------------------------------------------------------------
// Defect 2: dummy transactions are accepted as anchors.
// ---------------------------------------------------------------------------

#[test]
fn d2_never_broadcast_dummy_anchor_refused_on_signet_path() {
    recorded("d2_never_broadcast_dummy_anchor_refused_on_signet_path", || {
        let (_t, args) = forged_signet_case("d2a", 0x1e03_77ae, 1);
        assert_refused("never-broadcast dummy anchor tx on the Signet path", &args, ERR_NODE_REQUIRED);
    });
}

#[test]
fn d2_never_broadcast_dummy_anchor_refused_on_regtest_path() {
    recorded("d2_never_broadcast_dummy_anchor_refused_on_regtest_path", || {
        let t = new_title("d2b");
        let p = prove_current(&t.dir, "d2b", &t.vault, &t.authority_key, 1, None, None);
        let att = t.dir.join("att.json").to_str().unwrap().to_string();
        export_title(&t.vault, &t.seller_key, &att);
        // Current honest regtest path (dummy tx + synthetic SPV + bypass flag).
        // The dummy was never broadcast anywhere.
        let mut args = s(&["verify-title", "--attestation", &att]);
        args.extend(current_args(&p));
        args.extend(s(&["--expected-hold-authorities", &t.authority_pk]));
        assert_refused("never-broadcast dummy anchor tx on the regtest path", &args, ERR_NODE_REQUIRED);
    });
}

#[test]
fn d2_dummy_minting_command_removed() {
    recorded("d2_dummy_minting_command_removed", || {
        let t = new_title("d2c");
        let o = run(&s(&["title-anchor-tx", "--vault", &t.vault, "--epoch-seq", "1"]));
        assert!(!o.ok, "title-anchor-tx still mints fundless dummy anchor txs: {}", o.stdout.trim());
        assert!(o.stderr.contains("unknown subcommand"), "title-anchor-tx refused without 'unknown subcommand': {}", o.stderr.trim());
    });
}

// ---------------------------------------------------------------------------
// Defect 3: a truncated head log drops a hold.
// Redesign: the head is the unspent output of the anchor chain on the
// verifier's node, so a holder cannot roll the head back by truncating a log.
// ---------------------------------------------------------------------------

struct Truncated {
    t: Title,
    pre_hold_vault: String,
    seq1: Proof,
    held: Proof,
}

fn truncated_case(tag: &str) -> Truncated {
    let t = new_title(tag);
    let seq1 = prove_current(&t.dir, &format!("{tag}-1"), &t.vault, &t.authority_key, 1, None, None);
    let pre_hold_vault = fs::read_to_string(&t.vault).unwrap();
    place_hold(&t, "hold-1", 5000);
    let held = prove_current(&t.dir, &format!("{tag}-2"), &t.vault, &t.authority_key, 2, None, Some(&seq1.head));
    // Sanity: with the full log the hold is enforced.
    let att_held = t.dir.join("att-held.json").to_str().unwrap().to_string();
    export_title(&t.vault, &t.seller_key, &att_held);
    let mut v = s(&["verify-title", "--attestation", &att_held]);
    v.extend(current_args(&held));
    v.extend(s(&["--expected-hold-authorities", &t.authority_pk]));
    let full = run_ok(&v);
    assert!(full.contains("\"legal_hold\":true"), "setup: full log must show the hold: {full}");
    // Holder rolls back to the pre-hold vault and truncates the log to seq 1.
    fs::write(&t.vault, &pre_hold_vault).unwrap();
    let log = fs::read_to_string(&seq1.head).unwrap();
    let entries: Vec<&str> = log.trim().trim_start_matches('[').trim_end_matches(']').split("},{").collect();
    assert_eq!(entries.len(), 2, "setup: log must hold seq 1 and seq 2");
    let trunc = t.dir.join("head-truncated.json");
    let first = entries[0].trim_end_matches('}');
    fs::write(&trunc, format!("[{first}}}]")).unwrap();
    let seq1 = Proof { head: trunc.to_str().unwrap().to_string(), ..seq1 };
    Truncated { t, pre_hold_vault, seq1, held }
}

#[test]
fn d3_truncated_head_log_verify_title_refused() {
    recorded("d3_truncated_head_log_verify_title_refused", || {
        let c = truncated_case("d3a");
        let att = c.t.dir.join("att-pre.json").to_str().unwrap().to_string();
        export_title(&c.t.vault, &c.t.seller_key, &att);
        let mut v = s(&["verify-title", "--attestation", &att]);
        v.extend(current_args(&c.seq1));
        v.extend(s(&["--expected-hold-authorities", &c.t.authority_pk]));
        assert_refused("verify-title with holder-truncated head log", &v, ERR_STALE_HEAD);
    });
}

#[test]
fn d3_truncated_head_log_title_transfer_refused() {
    recorded("d3_truncated_head_log_title_transfer_refused", || {
        let c = truncated_case("d3b");
        fs::write(&c.t.vault, &c.pre_hold_vault).unwrap();
        let mut v = s(&[
            "title-transfer", "--vault", &c.t.vault, "--controller-key", &c.t.seller_key,
            "--new-controller", &c.t.buyer_pk, "--price", "1", "--sale-unix", "6000",
        ]);
        v.extend(current_args(&c.seq1));
        v.extend(s(&["--expected-hold-authorities", &c.t.authority_pk]));
        assert_refused("title-transfer with holder-truncated head log", &v, ERR_STALE_HEAD);
        let _ = &c.held;
    });
}

#[test]
fn d3_spent_anchor_head_is_stale_and_refused() {
    recorded("d3_spent_anchor_head_is_stale_and_refused", || {
        // Node-model form of the same rollback: the presented chain ends at an
        // anchor whose 2-of-2 output has been spent by a later anchor that
        // carries the hold.
        let t = new_title("d3c");
        let node = Node::start("regtest", &t.dir.join("node"));
        let mut uc = UtxoChain::new(&node);
        uc.append(&node, &t.vault, 1);
        let pre = t.dir.join("att-pre.json").to_str().unwrap().to_string();
        export_title(&t.vault, &t.seller_key, &pre);
        let stale_chain = uc.chain_file(&t.dir, "stale");
        place_hold(&t, "hold-1", 5000);
        uc.append(&node, &t.vault, 2);
        node.mine(6);
        let args = node_verify_args(&pre, &stale_chain, &t.authority_pk, &node.url(), "regtest");
        assert_refused("verify-title ending at a spent (stale) anchor head", &args, ERR_STALE_HEAD);
        let x = node_transfer_args(&t.vault, &t.seller_key, &t.buyer_pk, "1", "6000", &stale_chain, &t.authority_pk, &node.url(), "regtest");
        assert_refused("title-transfer ending at a spent (stale) anchor head", &x, ERR_STALE_HEAD);
    });
}

// ---------------------------------------------------------------------------
// Defect 4: the --signet-rpc check can be bypassed.
// Redesign: the node is mandatory, there are no bypass flags, the node must
// be on the expected chain, and RPC answers are bound to the anchor.
// ---------------------------------------------------------------------------

#[test]
fn d4_verification_without_node_refused() {
    recorded("d4_verification_without_node_refused", || {
        let t = new_title("d4a");
        let p = prove_current(&t.dir, "d4a", &t.vault, &t.authority_key, 1, None, None);
        let att = t.dir.join("att.json").to_str().unwrap().to_string();
        export_title(&t.vault, &t.seller_key, &att);
        let mut v = s(&["verify-title", "--attestation", &att]);
        v.extend(current_args(&p));
        v.extend(s(&["--expected-hold-authorities", &t.authority_pk]));
        assert_refused("verify-title with no node RPC", &v, ERR_NODE_REQUIRED);
    });
}

#[test]
fn d4_bypass_flags_removed() {
    recorded("d4_bypass_flags_removed", || {
        let t = new_title("d4b");
        let p = prove_current(&t.dir, "d4b", &t.vault, &t.authority_key, 1, None, None);
        let att = t.dir.join("att.json").to_str().unwrap().to_string();
        export_title(&t.vault, &t.seller_key, &att);
        // The honest regtest bypass pair of the current head.
        let mut v = s(&["verify-title", "--attestation", &att]);
        v.extend(current_args(&p));
        v.extend(s(&["--expected-hold-authorities", &t.authority_pk]));
        assert_refused("bypass flags --spv-mode regtest-test / --spv-test-checkpoint still accepted", &v, ERR_BYPASS_FLAG);
    });
}

/// Minimal loopback JSON-RPC server that answers every request from a table.
struct MockRpc {
    port: u16,
    stop: Arc<AtomicBool>,
    seen: Arc<Mutex<Vec<String>>>,
}

impl MockRpc {
    fn start(chain: &str, txid: &str, raw_hex: &str, blockhash: &str) -> MockRpc {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (st, sn) = (stop.clone(), seen.clone());
        let (chain, txid, raw_hex, blockhash) = (chain.to_string(), txid.to_string(), raw_hex.to_string(), blockhash.to_string());
        std::thread::spawn(move || {
            while !st.load(Ordering::SeqCst) {
                let Ok((mut c, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(20));
                    continue;
                };
                c.set_read_timeout(Some(Duration::from_secs(5))).ok();
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    match c.read(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            let text = String::from_utf8_lossy(&buf).to_string();
                            if let Some((h, b)) = text.split_once("\r\n\r\n") {
                                let len = h.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0))).unwrap_or(0);
                                if b.len() >= len {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                let req = String::from_utf8_lossy(&buf).to_string();
                let method = json_str(&req, "method");
                sn.lock().unwrap().push(method.clone());
                let result = match method.as_str() {
                    "getblockchaininfo" => format!("{{\"chain\":\"{chain}\",\"blocks\":1006}}"),
                    "getrawtransaction" => format!("{{\"txid\":\"{txid}\",\"hex\":\"{raw_hex}\",\"confirmations\":6,\"blockhash\":\"{blockhash}\"}}"),
                    "getblockheader" => format!("{{\"hash\":\"{blockhash}\",\"height\":1,\"confirmations\":6}}"),
                    "gettxoutproof" => format!("\"{}\"", "ab".repeat(40)),
                    "gettxout" => "null".to_string(),
                    _ => "null".to_string(),
                };
                let body = format!("{{\"result\":{result},\"error\":null,\"id\":\"home-demo\"}}");
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = c.write_all(resp.as_bytes());
            }
        });
        MockRpc { port, stop, seen }
    }
    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
}

impl Drop for MockRpc {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = &self.seen;
    }
}

#[test]
fn d4_rpc_node_on_wrong_chain_refused() {
    recorded("d4_rpc_node_on_wrong_chain_refused", || {
        // Default (Signet) verification, RPC pointed at a node that says chain=regtest.
        let (t, mut args) = forged_signet_case("d4c", 0x1e03_77ae, 1);
        let dummy = dummy_anchor(&t.vault, 1, None);
        let mock = MockRpc::start("regtest", &dummy.txid, &dummy.tx_hex, &"cd".repeat(32));
        args.extend(s(&["--signet-rpc", &mock.url()]));
        assert_refused("--signet-rpc answered by a node on chain=regtest", &args, ERR_WRONG_CHAIN);
    });
}

#[test]
fn d4_rpc_answer_not_bound_to_anchor_refused() {
    recorded("d4_rpc_answer_not_bound_to_anchor_refused", || {
        // Node claims chain=signet but returns a different raw tx and a bogus txoutproof.
        let (t, mut args) = forged_signet_case("d4d", 0x1e03_77ae, 1);
        let dummy = dummy_anchor(&t.vault, 1, None);
        let mock = MockRpc::start("signet", &dummy.txid, "00", &"cd".repeat(32));
        args.extend(s(&["--signet-rpc", &mock.url()]));
        assert_refused("--signet-rpc returning a raw tx that is not the anchor", &args, ERR_RPC_MISMATCH);
    });
}

#[test]
fn d4_rpc_credentials_in_argv_refused() {
    recorded("d4_rpc_credentials_in_argv_refused", || {
        // Otherwise-accepted Signet-path evidence, with RPC credentials in argv.
        let (t, mut args) = forged_signet_case("d4e", 0x1e03_77ae, 1);
        let dummy = dummy_anchor(&t.vault, 1, None);
        let mock = MockRpc::start("signet", &dummy.txid, &dummy.tx_hex, &"cd".repeat(32));
        args.extend(s(&["--signet-rpc", &format!("http://accept:accept@127.0.0.1:{}", mock.port)]));
        assert_refused("RPC credentials passed on argv (user:pass@host)", &args, ERR_RPC_CREDENTIALS);
    });
}

// ---------------------------------------------------------------------------
// Defect 5: intermediate anchors are not verified.
// ---------------------------------------------------------------------------

#[test]
fn d5_unconfirmed_intermediate_anchor_refused() {
    recorded("d5_unconfirmed_intermediate_anchor_refused", || {
        let t = new_title("d5");
        // Genesis entry: never-broadcast dummy for the initial state.
        let g = dummy_anchor(&t.vault, 1, None);
        let g_snap = chain_hashes_of(&t.vault);
        place_hold(&t, "hold-1", 5000);
        let h = dummy_anchor(&t.vault, 2, Some(&g.txid));
        let entries = vec![(g.clone(), String::new(), g_snap), (h.clone(), g.txid.clone(), chain_hashes_of(&t.vault))];
        let p = prove_current(&t.dir, "d5", &t.vault, &t.authority_key, 2, Some(entries), None);
        let att = t.dir.join("att.json").to_str().unwrap().to_string();
        export_title(&t.vault, &t.seller_key, &att);
        let mut v = s(&["verify-title", "--attestation", &att]);
        v.extend(current_args(&p));
        v.extend(s(&["--expected-hold-authorities", &t.authority_pk]));
        assert_refused("anchor chain whose genesis/intermediate entry was never confirmed", &v, ERR_INTERMEDIATE);
    });
}

#[test]
fn d5_intermediate_anchor_not_on_node_chain_refused() {
    recorded("d5_intermediate_anchor_not_on_node_chain_refused", || {
        let t = new_title("d5b");
        let node = Node::start("regtest", &t.dir.join("node"));
        let mut uc = UtxoChain::new(&node);
        uc.append(&node, &t.vault, 1);
        place_hold(&t, "hold-1", 5000);
        uc.append(&node, &t.vault, 2);
        node.mine(6);
        // Replace the intermediate (genesis) entry with a txid the node never saw.
        let chain = t.dir.join("anchors-forged-mid.txt");
        fs::write(&chain, format!("{}\n{}\n", "ee".repeat(32), uc.anchors[1].txid)).unwrap();
        let att = t.dir.join("att.json").to_str().unwrap().to_string();
        export_title(&t.vault, &t.seller_key, &att);
        let args = node_verify_args(&att, chain.to_str().unwrap(), &t.authority_pk, &node.url(), "regtest");
        assert_refused("anchor chain with an intermediate entry not on the node", &args, ERR_INTERMEDIATE);
    });
}

// ---------------------------------------------------------------------------
// Defect 6: a hardcoded "signet" string allows cross-network replay.
// Redesign: signatures bind chain name and genesis hash, so evidence made
// for one network is refused on another.
// ---------------------------------------------------------------------------

#[test]
fn d6_regtest_evidence_replayed_as_signet_refused() {
    recorded("d6_regtest_evidence_replayed_as_signet_refused", || {
        let t = new_title("d6a");
        place_hold(&t, "hold-1", 5000);
        // Hold placed with no network context; present it on the Signet path.
        let (_t2, args) = {
            let anch = dummy_anchor(&t.vault, 1, None);
            let head = t.dir.join("head-signet.json").to_str().unwrap().to_string();
            head_attest(&t.vault, &t.authority_key, &anch.txid, 1, 1, &head, "signet");
            let spv = synthetic_spv_signet(&t.dir, "d6a", &anch.txid, SIGNET_GENESIS, 0x1e03_77ae, 1);
            let (chain, genesis) = write_chain(&t.dir, "d6a", &[(anch.clone(), String::new(), chain_hashes_of(&t.vault))]);
            let att = t.dir.join("att.json").to_str().unwrap().to_string();
            export_title(&t.vault, &t.seller_key, &att);
            let args = s(&[
                "verify-title", "--attestation", &att, "--anchor-tx", &anch.tx_hex, "--anchor-txid", &anch.txid,
                "--head-attestation", &head, "--spv-proof", &spv, "--anchor-chain", &chain,
                "--pinned-genesis-anchor-txid", &genesis, "--expected-hold-authorities", &t.authority_pk,
            ]);
            ((), args)
        };
        // The hold signature carries the literal "signet" on every network, so
        // it verifies here. A network-bound signature made on regtest must not.
        assert_refused("hold signed without network binding, verified on the Signet path", &args, ERR_NETWORK_BINDING);
    });
}

#[test]
fn d6_hold_signature_payload_binds_chain_and_genesis() {
    recorded("d6_hold_signature_payload_binds_chain_and_genesis", || {
        use mastercoin_escrow::vault_legal_hold_payload;
        let placed_by = [2u8; 33];
        let p = vault_legal_hold_payload("vault-oak-42", "hold-1", &placed_by, "court-order", 5000);
        let has = |needle: &[u8]| p.windows(needle.len()).any(|w| w == needle);
        // Regtest genesis hash, display order and internal order.
        let regtest_genesis_display = hex::decode("0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206").unwrap();
        let mut regtest_genesis_internal = regtest_genesis_display.clone();
        regtest_genesis_internal.reverse();
        assert!(
            has(b"regtest") && (has(&regtest_genesis_display) || has(&regtest_genesis_internal)),
            "vault_legal_hold_payload does not bind the network (chain name + genesis hash); payload = {}",
            hex::encode(&p)
        );
    });
}

#[test]
fn d6_regtest_chain_evidence_claimed_as_signet_refused() {
    recorded("d6_regtest_chain_evidence_claimed_as_signet_refused", || {
        let t = new_title("d6c");
        let node = Node::start("regtest", &t.dir.join("node"));
        let mut uc = UtxoChain::new(&node);
        place_hold(&t, "hold-1", 5000);
        uc.append(&node, &t.vault, 1);
        node.mine(6);
        let chain = uc.chain_file(&t.dir, "d6c");
        let att = t.dir.join("att.json").to_str().unwrap().to_string();
        export_title(&t.vault, &t.seller_key, &att);
        assert_ne!(node.genesis(), SIGNET_GENESIS);
        let args = node_verify_args(&att, &chain, &t.authority_pk, &node.url(), "signet");
        assert_refused("regtest node and regtest anchors presented as Signet", &args, ERR_WRONG_CHAIN);
    });
}

// ---------------------------------------------------------------------------
// Defect 7: mainnet WIFs are accepted.
// ---------------------------------------------------------------------------

#[test]
fn d7_mainnet_wif_refused() {
    recorded("d7_mainnet_wif_refused", || {
        let t = new_title("d7");
        // The authority's own key, re-encoded as a mainnet WIF, so the only
        // reason to refuse is the network byte.
        let wif = fs::read_to_string(&t.authority_key).unwrap().trim().to_string();
        let decoded = mastercoin_wire::base58::decode_check(&wif).unwrap();
        let sk = SecretKey::from_bytes(decoded[1..33].try_into().unwrap(), Network::Mainnet).unwrap();
        let mainnet_wif = sk.to_wif();
        assert!(mainnet_wif.starts_with('K') || mainnet_wif.starts_with('L') || mainnet_wif.starts_with('5'), "setup: expected mainnet WIF");
        let path = t.dir.join("mainnet.key");
        fs::write(&path, format!("{mainnet_wif}\n")).unwrap();
        let args = s(&[
            "title-hold", "--vault", &t.vault, "--hold-id", "hold-x", "--reason", "court-order",
            "--placed-by-key", path.to_str().unwrap(), "--placed-unix", "5000",
        ]);
        let o = run(&args);
        assert!(!o.ok, "mainnet WIF accepted by title-hold (refused only if the key is not an authority, which is a different reason): {}", o.stdout.trim());
        assert!(o.stderr.contains(ERR_MAINNET_KEY), "mainnet WIF refused, but not as a mainnet key: {}", o.stderr.trim());
        assert!(!o.stderr.contains(&mainnet_wif), "key material leaked in error output");
    });
}


// ---------------------------------------------------------------------------
// Positive acceptance on regtest, under the redesigned trust model: real
// 2-of-2 anchor chain on the verifier's own node, head = unspent output.
// ---------------------------------------------------------------------------

struct RegtestTitle {
    t: Title,
    node: Node,
    uc: UtxoChain,
}

fn regtest_title(tag: &str) -> RegtestTitle {
    let t = new_title(tag);
    let node = Node::start("regtest", &t.dir.join("node"));
    let uc = UtxoChain::new(&node);
    RegtestTitle { t, node, uc }
}

#[test]
fn p1_valid_hold_chain_verifies_on_regtest() {
    recorded("p1_valid_hold_chain_verifies_on_regtest", || {
        let mut r = regtest_title("p1");
        r.uc.append(&r.node, &r.t.vault, 1);
        // Sale to the buyer, then the authority places a hold.
        let c1 = r.uc.chain_file(&r.t.dir, "p1-1");
        run_ok(&node_transfer_args(&r.t.vault, &r.t.seller_key, &r.t.buyer_pk, "250000", "4000", &c1, &r.t.authority_pk, &r.node.url(), "regtest"));
        r.uc.append(&r.node, &r.t.vault, 2);
        place_hold(&r.t, "hold-1", 5000);
        r.uc.append(&r.node, &r.t.vault, 3);
        place_hold(&r.t, "hold-2", 5100);
        r.uc.append(&r.node, &r.t.vault, 4);
        r.node.mine(6);
        let chain = r.uc.chain_file(&r.t.dir, "p1-4");
        let att = r.t.dir.join("att.json").to_str().unwrap().to_string();
        export_title(&r.t.vault, &r.t.buyer_key, &att);
        let out = run_ok(&node_verify_args(&att, &chain, &r.t.authority_pk, &r.node.url(), "regtest"));
        assert!(out.contains("\"status\":\"verified\""), "valid hold chain not verified: {out}");
        assert!(out.contains("\"legal_hold\":true"), "valid hold chain must report the hold: {out}");
        // And the held title cannot be transferred.
        let x = node_transfer_args(&r.t.vault, &r.t.buyer_key, &r.t.seller_pk, "1", "6000", &chain, &r.t.authority_pk, &r.node.url(), "regtest");
        assert_refused("transfer of a held title", &x, ERR_HOLD_ACTIVE);
    });
}

#[test]
fn p2_valid_release_on_regtest() {
    recorded("p2_valid_release_on_regtest", || {
        let mut r = regtest_title("p2");
        r.uc.append(&r.node, &r.t.vault, 1);
        place_hold(&r.t, "hold-1", 5000);
        r.uc.append(&r.node, &r.t.vault, 2);
        // ASSUMED NAME: authority-signed release of a hold.
        run_ok(&s(&[CMD_HOLD_RELEASE, "--vault", &r.t.vault, "--hold-id", "hold-1", "--released-by-key", &r.t.authority_key]));
        r.uc.append(&r.node, &r.t.vault, 3);
        r.node.mine(6);
        let chain = r.uc.chain_file(&r.t.dir, "p2-3");
        let att = r.t.dir.join("att.json").to_str().unwrap().to_string();
        export_title(&r.t.vault, &r.t.seller_key, &att);
        let out = run_ok(&node_verify_args(&att, &chain, &r.t.authority_pk, &r.node.url(), "regtest"));
        assert!(out.contains("\"legal_hold\":false"), "released title must report no active hold: {out}");
        run_ok(&node_transfer_args(&r.t.vault, &r.t.seller_key, &r.t.buyer_pk, "250000", "7000", &chain, &r.t.authority_pk, &r.node.url(), "regtest"));
    });
}

#[test]
fn p2_holder_cannot_release_hold() {
    recorded("p2_holder_cannot_release_hold", || {
        let mut r = regtest_title("p2b");
        r.uc.append(&r.node, &r.t.vault, 1);
        place_hold(&r.t, "hold-1", 5000);
        r.uc.append(&r.node, &r.t.vault, 2);
        let o = run(&s(&[CMD_HOLD_RELEASE, "--vault", &r.t.vault, "--hold-id", "hold-1", "--released-by-key", &r.t.seller_key]));
        assert!(!o.ok, "holder released a hold placed by the authority: {}", o.stdout);
        assert!(o.stderr.contains("hold authority"), "holder release refused for the wrong reason: {}", o.stderr);
    });
}

#[test]
fn p3_valid_transfer_on_regtest() {
    recorded("p3_valid_transfer_on_regtest", || {
        let mut r = regtest_title("p3");
        r.uc.append(&r.node, &r.t.vault, 1);
        r.node.mine(6);
        let chain = r.uc.chain_file(&r.t.dir, "p3-1");
        let out = run_ok(&node_transfer_args(&r.t.vault, &r.t.seller_key, &r.t.buyer_pk, "250000", "4000", &chain, &r.t.authority_pk, &r.node.url(), "regtest"));
        assert!(out.contains("\"status\":\"title_transferred\""), "valid transfer failed: {out}");
        r.uc.append(&r.node, &r.t.vault, 2);
        r.node.mine(6);
        let chain2 = r.uc.chain_file(&r.t.dir, "p3-2");
        let att = r.t.dir.join("att.json").to_str().unwrap().to_string();
        export_title(&r.t.vault, &r.t.buyer_key, &att);
        let v = run_ok(&node_verify_args(&att, &chain2, &r.t.authority_pk, &r.node.url(), "regtest"));
        assert!(v.contains(&format!("\"controller_pubkey\":\"{}\"", r.t.buyer_pk)), "buyer is not the controller after transfer: {v}");
        assert!(v.contains("\"transfer_count\":1"), "transfer not recorded: {v}");
    });
}
