//! Offline Signet rehearsal helpers for the Plonky3 engine
//! (issue #751): `key=value` witness/statement files, a fixed
//! honest demo transfer, and `run_rehearsal` (prove, verify, then
//! three tampered cases that must refuse). Used by the
//! `mastercoin-stark-rehearsal` binary and its integration test.
//! Nothing here connects to a node, broadcasts, or enables
//! mainnet: `parse_network_name` refuses `mainnet`, and
//! `run_rehearsal` refuses it again before any proving work.

use crate::address::encode_private_address;
use crate::digest::StarkDigest;
use crate::params::private_transfers_activated;
use crate::prover::prove_private_transfer;
use crate::verifier::verify_stark_proof;
use crate::witness::{
    keypair_from_seed, InputNoteWitness, NoteTree, OutputNoteWitness, TransferWitness,
};
use mastercoin_ledger_core::{
    AccountId, Amount, AssetId, LedgerError, LedgerNetwork, PrivateDeltaMode,
    PrivateTransferStatement, MAX_STARK_PROOF_BYTES, NOTE_TREE_DEPTH,
};
use std::collections::BTreeMap;
use std::fmt;

/// Asset and amounts of the fixed demo transfer (100 -> 60 + 40).
pub const REHEARSAL_ASSET: AssetId = 31;
pub const REHEARSAL_INPUT_AMOUNT: Amount = 100;
pub const REHEARSAL_OUTPUT_AMOUNTS: [Amount; 2] = [60, 40];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RehearsalError(pub String);

impl fmt::Display for RehearsalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for RehearsalError {}

impl From<LedgerError> for RehearsalError {
    fn from(e: LedgerError) -> RehearsalError {
        RehearsalError(format!("{e}"))
    }
}

fn err(msg: impl Into<String>) -> RehearsalError {
    RehearsalError(msg.into())
}

/// Parse a rehearsal network name. `mainnet` always refuses:
/// private transfers stay disabled there (issue #751).
pub fn parse_network_name(name: &str) -> Result<LedgerNetwork, RehearsalError> {
    match name.trim().to_ascii_lowercase().as_str() {
        "signet" => Ok(LedgerNetwork::Signet),
        "regtest" => Ok(LedgerNetwork::Regtest),
        "testnet" => Ok(LedgerNetwork::Testnet),
        "mainnet" => Err(err(
            "--network mainnet refused: mainnet private transfers stay disabled",
        )),
        other => Err(err(format!(
            "unsupported --network '{other}' (expected signet|regtest|testnet)"
        ))),
    }
}

pub fn network_name(network: LedgerNetwork) -> &'static str {
    match network {
        LedgerNetwork::Mainnet => "mainnet",
        LedgerNetwork::Testnet => "testnet",
        LedgerNetwork::Signet => "signet",
        LedgerNetwork::Regtest => "regtest",
    }
}

pub fn mode_name(mode: PrivateDeltaMode) -> &'static str {
    match mode {
        PrivateDeltaMode::Transfer => "transfer",
        PrivateDeltaMode::Shield => "shield",
        PrivateDeltaMode::Unshield => "unshield",
    }
}

pub fn parse_mode_name(name: &str) -> Result<PrivateDeltaMode, RehearsalError> {
    match name.trim().to_ascii_lowercase().as_str() {
        "transfer" => Ok(PrivateDeltaMode::Transfer),
        "shield" => Ok(PrivateDeltaMode::Shield),
        "unshield" => Ok(PrivateDeltaMode::Unshield),
        other => Err(err(format!(
            "unsupported mode '{other}' (expected transfer|shield|unshield)"
        ))),
    }
}

// --- hex (std-only; error messages carry lengths, never secrets) ---

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

fn hex_nibble(c: u8) -> Result<u8, RehearsalError> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(err("invalid hex digit")),
    }
}

pub fn hex_to_bytes(s: &str) -> Result<Vec<u8>, RehearsalError> {
    let t = s.trim();
    let t = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    if t.len() % 2 != 0 {
        return Err(err(format!("hex must have even length, got {}", t.len())));
    }
    let b = t.as_bytes();
    let mut out = Vec::with_capacity(t.len() / 2);
    for pair in b.chunks_exact(2) {
        out.push((hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?);
    }
    Ok(out)
}

pub fn hex_to_32(s: &str) -> Result<[u8; 32], RehearsalError> {
    let v = hex_to_bytes(s)?;
    if v.len() != 32 {
        return Err(err(format!("expected 32 bytes (64 hex chars), got {}", v.len())));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    Ok(out)
}

pub fn hex_to_33(s: &str) -> Result<AccountId, RehearsalError> {
    let v = hex_to_bytes(s)?;
    if v.len() != 33 {
        return Err(err(format!("expected 33 bytes (66 hex chars), got {}", v.len())));
    }
    let mut out = [0u8; 33];
    out.copy_from_slice(&v);
    Ok(out)
}

pub fn digest_to_hex(d: &StarkDigest) -> String {
    bytes_to_hex(&d.to_bytes())
}

/// Decode a digest through `StarkDigest::from_bytes`, so a
/// non-canonical word (`>= BABY_BEAR_P`) refuses here.
pub fn digest_from_hex(s: &str) -> Result<StarkDigest, RehearsalError> {
    let bytes = hex_to_32(s)?;
    StarkDigest::from_bytes(&bytes).map_err(|e| err(format!("non-canonical digest: {e}")))
}

// --- `key=value` files (blank lines and `#` comments ignored) ---

pub fn parse_kv(text: &str) -> Result<BTreeMap<String, String>, RehearsalError> {
    let mut out = BTreeMap::new();
    for (idx, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Never echo the line itself: witness files hold
        // spending keys, so a malformed line may *be* secret
        // material. Report line number and length only (B-3).
        let (k, v) = line.split_once('=').ok_or_else(|| {
            err(format!(
                "expected key=value line at line {} ({} bytes)",
                idx + 1,
                line.len()
            ))
        })?;
        let (k, v) = (k.trim().to_string(), v.trim().to_string());
        if out.insert(k.clone(), v).is_some() {
            return Err(err(format!("duplicate key '{k}'")));
        }
    }
    Ok(out)
}

fn req<'a>(kv: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str, RehearsalError> {
    kv.get(key)
        .map(String::as_str)
        .ok_or_else(|| err(format!("missing required key '{key}'")))
}

fn parse_u64(kv: &BTreeMap<String, String>, key: &str) -> Result<u64, RehearsalError> {
    req(kv, key)?
        .parse::<u64>()
        .map_err(|_| err(format!("key '{key}' must be an unsigned integer")))
}

fn parse_bool(kv: &BTreeMap<String, String>, key: &str) -> Result<bool, RehearsalError> {
    match req(kv, key)?.to_ascii_lowercase().as_str() {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(err(format!("key '{key}' must be true or false"))),
    }
}

fn encode_bound_account(account: &Option<AccountId>) -> String {
    match account {
        Some(a) => bytes_to_hex(a),
        None => "none".to_string(),
    }
}

fn decode_bound_account(v: &str) -> Result<Option<AccountId>, RehearsalError> {
    if v.eq_ignore_ascii_case("none") {
        Ok(None)
    } else {
        Ok(Some(hex_to_33(v)?))
    }
}

/// Statement file written by `prove --public-inputs-out` and read
/// by `verify --public-inputs`. It carries the full
/// `PrivateTransferStatement`; the verifier derives the 69
/// BabyBear public inputs from it via `build_public_inputs`.
pub fn encode_statement(statement: &PrivateTransferStatement) -> String {
    let lines = [
        "# mastercoin-stark statement (public inputs source); digests are 64 hex chars".to_string(),
        format!("asset={}", statement.asset),
        format!("mode={}", mode_name(statement.mode)),
        format!("delta_amount={}", statement.delta_amount),
        format!("bound_account={}", encode_bound_account(&statement.bound_account)),
        format!("merkle_root={}", bytes_to_hex(&statement.merkle_root)),
        format!("nullifier0={}", bytes_to_hex(&statement.nullifiers[0])),
        format!("nullifier1={}", bytes_to_hex(&statement.nullifiers[1])),
        format!("commitment0={}", bytes_to_hex(&statement.new_commitments[0])),
        format!("commitment1={}", bytes_to_hex(&statement.new_commitments[1])),
    ];
    lines.join("\n") + "\n"
}

pub fn decode_statement(text: &str) -> Result<PrivateTransferStatement, RehearsalError> {
    let kv = parse_kv(text)?;
    let asset = parse_u64(&kv, "asset")?;
    let asset: AssetId =
        u32::try_from(asset).map_err(|_| err("key 'asset' does not fit in u32"))?;
    Ok(PrivateTransferStatement {
        asset,
        mode: parse_mode_name(req(&kv, "mode")?)?,
        delta_amount: parse_u64(&kv, "delta_amount")?,
        bound_account: decode_bound_account(req(&kv, "bound_account")?)?,
        merkle_root: hex_to_32(req(&kv, "merkle_root")?)?,
        nullifiers: [
            hex_to_32(req(&kv, "nullifier0")?)?,
            hex_to_32(req(&kv, "nullifier1")?)?,
        ],
        new_commitments: [
            hex_to_32(req(&kv, "commitment0")?)?,
            hex_to_32(req(&kv, "commitment1")?)?,
        ],
    })
}

/// Everything `prove_private_transfer` needs, as one witness file.
/// The `--network` flag stays authoritative: digests in the file
/// must have been built for that same network, or proving refuses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessRequest {
    pub asset: AssetId,
    pub mode: PrivateDeltaMode,
    pub delta_amount: Amount,
    pub bound_account: Option<AccountId>,
    pub merkle_root: [u8; 32],
    pub witness: TransferWitness,
}

fn encode_path_bits(bits: &[bool; NOTE_TREE_DEPTH]) -> String {
    bits.iter().map(|b| if *b { '1' } else { '0' }).collect()
}

fn decode_path_bits(v: &str) -> Result<[bool; NOTE_TREE_DEPTH], RehearsalError> {
    let chars: Vec<char> = v.trim().chars().collect();
    if chars.len() != NOTE_TREE_DEPTH {
        return Err(err(format!(
            "path_bits must be {NOTE_TREE_DEPTH} characters of 0/1, got {}",
            chars.len()
        )));
    }
    let mut bits = [false; NOTE_TREE_DEPTH];
    for (i, c) in chars.iter().enumerate() {
        bits[i] = match c {
            '0' => false,
            '1' => true,
            _ => return Err(err("path_bits must contain only 0/1")),
        };
    }
    Ok(bits)
}

pub fn encode_witness(request: &WitnessRequest) -> String {
    let mut lines = vec![
        "# mastercoin-stark witness (SECRET: holds spending keys); digests are 64 hex chars".to_string(),
        "# path_bits char i is Merkle level i (leaf first); dummy inputs ignore path/siblings".to_string(),
        format!("asset={}", request.asset),
        format!("mode={}", mode_name(request.mode)),
        format!("delta_amount={}", request.delta_amount),
        format!("bound_account={}", encode_bound_account(&request.bound_account)),
        format!("merkle_root={}", bytes_to_hex(&request.merkle_root)),
    ];
    for (i, input) in request.witness.inputs.iter().enumerate() {
        lines.push(format!("input{i}_dummy={}", input.is_dummy));
        lines.push(format!("input{i}_amount={}", input.amount));
        lines.push(format!("input{i}_secret_key={}", digest_to_hex(&input.secret_key)));
        lines.push(format!("input{i}_salt={}", digest_to_hex(&input.salt)));
        lines.push(format!("input{i}_path_bits={}", encode_path_bits(&input.path_bits)));
        for (j, sibling) in input.siblings.iter().enumerate() {
            lines.push(format!("input{i}_sibling{j}={}", digest_to_hex(sibling)));
        }
    }
    for (j, output) in request.witness.outputs.iter().enumerate() {
        lines.push(format!("output{j}_amount={}", output.amount));
        lines.push(format!("output{j}_pk_hash={}", digest_to_hex(&output.pk_hash)));
        lines.push(format!("output{j}_salt={}", digest_to_hex(&output.salt)));
    }
    lines.join("\n") + "\n"
}

pub fn decode_witness(text: &str) -> Result<WitnessRequest, RehearsalError> {
    let kv = parse_kv(text)?;
    let asset = parse_u64(&kv, "asset")?;
    let asset: AssetId =
        u32::try_from(asset).map_err(|_| err("key 'asset' does not fit in u32"))?;
    let mut inputs = Vec::with_capacity(2);
    for i in 0..2 {
        let bits_key = format!("input{i}_path_bits");
        let path_bits = match kv.get(bits_key.as_str()) {
            Some(v) => decode_path_bits(v)?,
            None => [false; NOTE_TREE_DEPTH],
        };
        let mut siblings = [StarkDigest::zero(); NOTE_TREE_DEPTH];
        for (j, sibling) in siblings.iter_mut().enumerate() {
            let key = format!("input{i}_sibling{j}");
            if let Some(v) = kv.get(key.as_str()) {
                *sibling = digest_from_hex(v)?;
            }
        }
        inputs.push(InputNoteWitness {
            is_dummy: parse_bool(&kv, &format!("input{i}_dummy"))?,
            amount: parse_u64(&kv, &format!("input{i}_amount"))?,
            secret_key: digest_from_hex(req(&kv, &format!("input{i}_secret_key"))?)?,
            salt: digest_from_hex(req(&kv, &format!("input{i}_salt"))?)?,
            path_bits,
            siblings,
        });
    }
    let mut outputs = Vec::with_capacity(2);
    for j in 0..2 {
        outputs.push(OutputNoteWitness {
            amount: parse_u64(&kv, &format!("output{j}_amount"))?,
            pk_hash: digest_from_hex(req(&kv, &format!("output{j}_pk_hash"))?)?,
            salt: digest_from_hex(req(&kv, &format!("output{j}_salt"))?)?,
        });
    }
    // Both loops push exactly twice, so indexing cannot panic.
    let inputs = [inputs.remove(0), inputs.remove(0)];
    let outputs = [outputs.remove(0), outputs.remove(0)];
    Ok(WitnessRequest {
        asset,
        mode: parse_mode_name(req(&kv, "mode")?)?,
        delta_amount: parse_u64(&kv, "delta_amount")?,
        bound_account: decode_bound_account(req(&kv, "bound_account")?)?,
        merkle_root: hex_to_32(req(&kv, "merkle_root")?)?,
        witness: TransferWitness { inputs, outputs },
    })
}

/// Deterministic rehearsal digest (same shape as the attack
/// suite's helper; every word stays well below `BABY_BEAR_P`).
fn dg(seed: u32) -> StarkDigest {
    StarkDigest(core::array::from_fn(|i| seed.wrapping_add(i as u32 * 97 + 11) % 1_000_003 + 1))
}

/// The fixed honest demo transfer: the sender spends one real
/// 100-unit note (plus a dummy) to 60 for the recipient and 40
/// change back to itself. Seeds are fixed rehearsal values, never
/// real funds.
pub struct DemoTransfer {
    pub request: WitnessRequest,
    pub sender_address: String,
    pub recipient_address: String,
}

pub fn demo_transfer(network: LedgerNetwork) -> DemoTransfer {
    let (sk_sender, pk_sender) = keypair_from_seed(network, &[11u8; 32]);
    let (_sk_recipient, pk_recipient) = keypair_from_seed(network, &[22u8; 32]);
    let mut tree = NoteTree::new(network);
    let mut input = InputNoteWitness {
        is_dummy: false,
        amount: REHEARSAL_INPUT_AMOUNT,
        secret_key: sk_sender,
        salt: dg(111),
        path_bits: [false; NOTE_TREE_DEPTH],
        siblings: [StarkDigest::zero(); NOTE_TREE_DEPTH],
    };
    let commitment = input.commitment(network, REHEARSAL_ASSET);
    let index = tree.push(commitment);
    let (bits, siblings) = tree.path(index);
    input.path_bits = bits;
    input.siblings = siblings;
    let request = WitnessRequest {
        asset: REHEARSAL_ASSET,
        mode: PrivateDeltaMode::Transfer,
        delta_amount: 0,
        bound_account: None,
        merkle_root: tree.root().to_bytes(),
        witness: TransferWitness {
            inputs: [input, InputNoteWitness::dummy(dg(303), dg(404))],
            outputs: [
                OutputNoteWitness {
                    amount: REHEARSAL_OUTPUT_AMOUNTS[0],
                    pk_hash: pk_recipient,
                    salt: dg(505),
                },
                OutputNoteWitness {
                    amount: REHEARSAL_OUTPUT_AMOUNTS[1],
                    pk_hash: pk_sender,
                    salt: dg(707),
                },
            ],
        },
    };
    DemoTransfer {
        sender_address: encode_private_address(network, &pk_sender),
        recipient_address: encode_private_address(network, &pk_recipient),
        request,
    }
}

fn wrong_network(network: LedgerNetwork) -> LedgerNetwork {
    match network {
        LedgerNetwork::Signet => LedgerNetwork::Regtest,
        _ => LedgerNetwork::Signet,
    }
}

/// Outcome of one `run_rehearsal`: the honest verdict plus the
/// three tamper verdicts, with the refusal error of each tamper.
#[derive(Clone, Debug)]
pub struct RehearsalReport {
    pub network: LedgerNetwork,
    pub sender_address: String,
    pub recipient_address: String,
    pub statement: PrivateTransferStatement,
    pub proof_len: usize,
    pub proof_cap: usize,
    pub honest_accepted: bool,
    pub flipped_byte_refused: bool,
    pub flipped_byte_error: Option<LedgerError>,
    pub wrong_network: LedgerNetwork,
    pub wrong_network_refused: bool,
    pub wrong_network_error: Option<LedgerError>,
    pub oversized_len: usize,
    pub oversized_refused: bool,
    pub oversized_error: Option<LedgerError>,
}

impl RehearsalReport {
    pub fn all_passed(&self) -> bool {
        self.honest_accepted
            && self.flipped_byte_refused
            && self.wrong_network_refused
            && self.oversized_refused
            && self.proof_len <= self.proof_cap
    }

    /// Short transcript for the `rehearse` subcommand.
    pub fn transcript(&self) -> String {
        let verdict = |ok: bool| if ok { "ACCEPT" } else { "REFUSED" };
        let refused = |ok: bool, e: &Option<LedgerError>| match e {
            Some(e) => format!("REFUSED ({e})"),
            None => verdict(ok).to_string(),
        };
        let size_note = if self.proof_len <= self.proof_cap { "within cap" } else { "OVER CAP" };
        let lines = [
            "mastercoin-stark rehearsal (offline: no node, no broadcast, no real funds)".to_string(),
            format!("network: {}", network_name(self.network)),
            format!("sender: {}", self.sender_address),
            format!("recipient: {}", self.recipient_address),
            format!(
                "transfer: asset {} mode {} ({} -> {} + {} change)",
                self.statement.asset,
                mode_name(self.statement.mode),
                REHEARSAL_INPUT_AMOUNT,
                REHEARSAL_OUTPUT_AMOUNTS[0],
                REHEARSAL_OUTPUT_AMOUNTS[1]
            ),
            format!("proof: {} bytes (cap {}) {}", self.proof_len, self.proof_cap, size_note),
            format!("honest verify: {}", verdict(self.honest_accepted)),
            format!(
                "tamper flipped proof byte: {}",
                refused(!self.flipped_byte_refused, &self.flipped_byte_error)
            ),
            format!(
                "tamper wrong network ({}): {}",
                network_name(self.wrong_network),
                refused(!self.wrong_network_refused, &self.wrong_network_error)
            ),
            format!(
                "tamper oversized proof ({} bytes): {}",
                self.oversized_len,
                refused(!self.oversized_refused, &self.oversized_error)
            ),
            format!("result: {}", if self.all_passed() { "PASS" } else { "FAIL" }),
        ];
        lines.join("\n") + "\n"
    }
}

/// Local end-to-end dry run: prove the demo transfer, verify it,
/// then confirm a flipped proof byte, a wrong-network replay, and
/// an oversized proof all refuse. Mainnet refuses up front.
pub fn run_rehearsal(network: LedgerNetwork) -> Result<RehearsalReport, RehearsalError> {
    if network == LedgerNetwork::Mainnet || !private_transfers_activated(network) {
        return Err(err(
            "rehearsal refused: mainnet private transfers stay disabled",
        ));
    }
    let demo = demo_transfer(network);
    let r = &demo.request;
    let (statement, proof) = prove_private_transfer(
        network,
        r.asset,
        r.mode,
        r.delta_amount,
        r.bound_account,
        r.merkle_root,
        &r.witness,
    )?;
    let honest_accepted = verify_stark_proof(network, &statement, &proof).is_ok();

    let mut flipped = proof.clone();
    if !flipped.is_empty() {
        let mid = flipped.len() / 2;
        flipped[mid] ^= 1;
    }
    let flipped_result = verify_stark_proof(network, &statement, &flipped);

    let other = wrong_network(network);
    let wrong_result = verify_stark_proof(other, &statement, &proof);

    let mut oversized = proof.clone();
    oversized.resize(MAX_STARK_PROOF_BYTES + 1, 0);
    let oversized_len = oversized.len();
    let oversized_result = verify_stark_proof(network, &statement, &oversized);

    Ok(RehearsalReport {
        network,
        sender_address: demo.sender_address,
        recipient_address: demo.recipient_address,
        statement,
        proof_len: proof.len(),
        proof_cap: MAX_STARK_PROOF_BYTES,
        honest_accepted,
        flipped_byte_refused: flipped_result.is_err(),
        flipped_byte_error: flipped_result.err(),
        wrong_network: other,
        wrong_network_refused: wrong_result.is_err(),
        wrong_network_error: wrong_result.err(),
        oversized_len,
        oversized_refused: oversized_result.is_err(),
        oversized_error: oversized_result.err(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_names_refuse_mainnet() {
        assert_eq!(parse_network_name("signet").expect("signet"), LedgerNetwork::Signet);
        assert_eq!(parse_network_name("regtest").expect("regtest"), LedgerNetwork::Regtest);
        assert_eq!(parse_network_name("testnet").expect("testnet"), LedgerNetwork::Testnet);
        let e = parse_network_name("mainnet").expect_err("mainnet refuses");
        assert!(e.0.contains("mainnet"), "refusal names mainnet: {e}");
        assert!(parse_network_name("bogus").is_err());
        assert!(run_rehearsal(LedgerNetwork::Mainnet).is_err());
    }

    #[test]
    fn statement_and_witness_roundtrip() {
        let demo = demo_transfer(LedgerNetwork::Signet);
        let text = encode_witness(&demo.request);
        assert_eq!(decode_witness(&text).expect("witness decodes"), demo.request);
        let statement = PrivateTransferStatement {
            asset: REHEARSAL_ASSET,
            mode: PrivateDeltaMode::Transfer,
            delta_amount: 0,
            bound_account: None,
            merkle_root: dg(10).to_bytes(),
            nullifiers: [dg(20).to_bytes(), dg(30).to_bytes()],
            new_commitments: [dg(40).to_bytes(), dg(50).to_bytes()],
        };
        let text = encode_statement(&statement);
        assert_eq!(decode_statement(&text).expect("statement decodes"), statement);
    }

    #[test]
    fn hex_and_digest_checks() {
        assert_eq!(bytes_to_hex(&[0x00, 0xab, 0xff]), "00abff");
        assert_eq!(hex_to_32(&"ab".repeat(32)).expect("32 bytes"), [0xab; 32]);
        assert!(hex_to_32("abc").is_err(), "odd/short hex refuses");
        // A word equal to BABY_BEAR_P is non-canonical and refuses.
        let mut bad = [0u8; 32];
        bad[0..4].copy_from_slice(&mastercoin_ledger_core::BABY_BEAR_P.to_be_bytes());
        assert!(digest_from_hex(&bytes_to_hex(&bad)).is_err());
    }
}
