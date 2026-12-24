//! Offline private-transfer sender for Mastercoin (issue 751).
//!
//! Builds Shield / Transfer / Unshield `PrivateTransfer`s with the
//! frozen Plonky3 prover (`mastercoin-stark`, AIR untouched), encodes
//! them with the consensus wire format (`mastercoin-consensus-ffi`),
//! and carries the whole wire in one tapscript envelope on input 0:
//! `OP_0 OP_IF <520-byte wire slices> OP_ENDIF <x-only key>
//! OP_CHECKSIG`, committed by a single-leaf P2TR output (leaf
//! version `0xc0`, internal key = leaf key, 33-byte control block) —
//! exactly the carrier `src/omnicore/privatetransfer.cpp` extracts.
//! The sender builds both transactions of the pair: a commit tx
//! funding that P2TR output from the wallet's P2WPKH funding UTXOs,
//! then the reveal spend signed with BIP-341 script-path Schnorr.
//! Output is raw transaction hex; this crate has no networking and
//! never broadcasts. Mainnet is refused (PRIVATE_TRANSFER stays off
//! there).
#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

use mastercoin_ledger_core::{
    shield_signing_bytes, LedgerNetwork, PrivateDeltaMode, PrivateTransfer, ShieldAuth,
};
use mastercoin_stark::digest::StarkDigest;
use mastercoin_stark::poseidon2::derive_secret_key;
use mastercoin_stark::{
    decode_private_address_for, encode_private_address, keypair_from_seed,
    prove_private_transfer, InputNoteWitness, NoteTree, OutputNoteWitness, TransferWitness,
};
use mastercoin_tx::{
    sign_p2tr_scriptpath_input, sign_p2wpkh_input, tapleaf_hash, taproot_output_key, PrevOut,
    SecretKey,
};
use mastercoin_wire::hash::{hash160, sha256};
use mastercoin_wire::script::{p2tr_script_pubkey, p2wpkh_script_pubkey};
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut};
use mastercoin_wire::{hex, Address, Network};

/// One MCPT wire slice per envelope push (MAX_SCRIPT_ELEMENT_SIZE).
pub const SLICE_BYTES: usize = 520;
/// Bitcoin Core standardness weight cap the reveal must fit under.
pub const MAX_STANDARD_TX_WEIGHT: usize = 400_000;
/// Satoshis the reveal returns to the funding script as change.
const REVEAL_CHANGE_SATS: u64 = 100_000;
const DUST_SATS: u64 = 546;
pub const ASSET_MSC: u32 = 1; // Property ID 1 is MSC (Mastercoin)

pub type SResult<T> = Result<T, String>;

// --- OS randomness ---
// Delegated to mastercoin-shielded's safe wrapper (BCryptGenRandom on
// Windows, /dev/urandom on Unix) so this crate keeps
// #![forbid(unsafe_code)] with no unsafe of its own and no new
// external dependency.
pub fn fill_os_random(buf: &mut [u8]) {
    mastercoin_shielded::secp256k1::fill_os_random(buf)
}

fn random_digest(network: LedgerNetwork) -> StarkDigest {
    let mut seed = [0u8; 32];
    fill_os_random(&mut seed);
    derive_secret_key(network, &seed)
}

pub fn parse_network(s: &str) -> SResult<LedgerNetwork> {
    match s.to_ascii_lowercase().as_str() {
        "signet" => Ok(LedgerNetwork::Signet),
        "regtest" => Ok(LedgerNetwork::Regtest),
        "test" | "testnet" => Ok(LedgerNetwork::Testnet),
        "main" | "mainnet" => Err("mainnet refused: PRIVATE_TRANSFER is off on mainnet".into()),
        other => Err(format!("unknown network {other}")),
    }
}
pub fn network_name(n: LedgerNetwork) -> &'static str {
    match n { LedgerNetwork::Mainnet => "mainnet", LedgerNetwork::Testnet => "testnet",
              LedgerNetwork::Signet => "signet", LedgerNetwork::Regtest => "regtest" }
}
fn wire_network(n: LedgerNetwork) -> Network {
    // mastercoin-wire folds signet onto testnet params (tb HRP, 0x6f).
    match n { LedgerNetwork::Regtest => Network::Regtest,
              LedgerNetwork::Mainnet => Network::Mainnet, _ => Network::Testnet }
}

// Minimal BIP-173 bech32 encoder for a v0 witness program address.
fn bech32_v0_address(network: LedgerNetwork, program: &[u8]) -> String {
    const CS: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let hrp = wire_network(network).bech32_hrp();
    let mut data: Vec<u32> = vec![0];
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in program { acc = (acc << 8) | u32::from(*b); bits += 8;
        while bits >= 5 { bits -= 5; data.push((acc >> bits) & 31); } }
    if bits > 0 { data.push((acc << (5 - bits)) & 31); }
    let mut values: Vec<u32> = hrp.bytes().map(|b| u32::from(b >> 5)).collect();
    values.push(0); values.extend(hrp.bytes().map(|b| u32::from(b & 31)));
    values.extend_from_slice(&data); values.extend_from_slice(&[0; 6]);
    let pm = values.iter().fold(1u32, |chk, v| {
        let top = chk >> 25; let mut c = ((chk & 0x1ff_ffff) << 5) ^ v;
        for (i, g) in [0x3b6a_57b2u32, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3].iter().enumerate() {
            if (top >> i) & 1 == 1 { c ^= g; } } c }) ^ 1;
    let mut out = format!("{hrp}1");
    for d in data.iter() { out.push(CS[*d as usize] as char); }
    for i in 0..6 { out.push(CS[((pm >> (5 * (5 - i))) & 31) as usize] as char); }
    out
}

#[derive(Clone, Debug)]
pub struct Note { pub asset: u32, pub amount: u64, pub salt: StarkDigest, pub leaf: usize, pub spent: bool }

#[derive(Clone)]
pub struct Wallet {
    pub network: LedgerNetwork,
    seed: [u8; 32],
    pub shield_nonce: u64,
    pub leaves: Vec<[u8; 32]>,
    pub notes: Vec<Note>,
}

impl Wallet {
    pub fn generate(network: LedgerNetwork) -> Wallet {
        let mut seed = [0u8; 32]; fill_os_random(&mut seed);
        Wallet { network, seed, shield_nonce: 0, leaves: Vec::new(), notes: Vec::new() }
    }
    pub fn stark_keypair(&self) -> (StarkDigest, StarkDigest) { keypair_from_seed(self.network, &self.seed) }
    pub fn private_address(&self) -> String { encode_private_address(self.network, &self.stark_keypair().1) }
    /// BTC key authorizing Shield (its P2PKH address holds the MSC
    /// tally) and signing every carrier input. Derived from the seed.
    pub fn btc_key(&self) -> SResult<SecretKey> {
        for counter in 0u8..=255 {
            let mut pre = Vec::with_capacity(53);
            pre.extend_from_slice(b"MCPT-SENDER-v1/btc"); pre.extend_from_slice(&self.seed); pre.push(counter);
            if let Ok(k) = SecretKey::from_bytes(sha256(&pre), wire_network(self.network)) { return Ok(k); }
        }
        Err("could not derive a valid BTC key".into())
    }
    pub fn shield_address(&self) -> SResult<String> {
        Ok(Address::p2pkh_from_pubkey(&self.btc_key()?.compressed_pubkey(), wire_network(self.network)).encode())
    }
    /// P2WPKH scriptPubKey of the BTC key: the script the carrier
    /// funding UTXOs must pay (the commit tx spends them).
    pub fn funding_script(&self) -> SResult<Vec<u8>> {
        Ok(p2wpkh_script_pubkey(&hash160(&self.btc_key()?.compressed_pubkey())))
    }
    /// Bech32 funding address to fund with BTC for carrier commits.
    /// (Named `carrier_address` on the CLI surface for continuity;
    /// the wire-specific P2TR commit output is derived per transfer,
    /// so it has no static address.)
    pub fn carrier_address(&self) -> SResult<String> {
        Ok(bech32_v0_address(self.network, &hash160(&self.btc_key()?.compressed_pubkey())))
    }
    pub fn tree(&self) -> NoteTree {
        let mut t = NoteTree::new(self.network);
        for l in &self.leaves { if let Ok(d) = StarkDigest::from_bytes(l) { t.push(d); } }
        t
    }
    pub fn save(&self, path: &Path) -> SResult<()> {
        let mut s = String::new();
        s.push_str("version=1\n");
        s.push_str(&format!("network={}\nseed={}\nshield_nonce={}\n", self.network.tag_byte(), hex::encode(&self.seed), self.shield_nonce));
        for l in &self.leaves { s.push_str(&format!("leaf={}\n", hex::encode(l))); }
        for n in &self.notes {
            s.push_str(&format!("note={},{},{},{},{}\n", n.asset, n.amount, hex::encode(&n.salt.to_bytes()), n.leaf, n.spent as u8));
        }
        write_secret_file(path, s.as_bytes())
    }
    pub fn load(path: &Path) -> SResult<Wallet> {
        let text = fs::read_to_string(path).map_err(|e| format!("read wallet: {e}"))?;
        let (mut network, mut seed, mut nonce) = (None, None, 0u64);
        let (mut leaves, mut notes) = (Vec::new(), Vec::new());
        for line in text.lines() {
            let (k, v) = line.split_once('=').ok_or("corrupt wallet line")?;
            match k {
                "version" => if v != "1" { return Err("unsupported wallet version".into()); },
                "network" => network = LedgerNetwork::from_tag_byte(v.parse().map_err(|_| "bad network")?),
                "seed" => { let b = hex::decode(v).map_err(|_| "bad seed")?; seed = Some(<[u8; 32]>::try_from(&b[..]).map_err(|_| "bad seed")?); }
                "shield_nonce" => nonce = v.parse().map_err(|_| "bad nonce")?,
                "leaf" => { let b = hex::decode(v).map_err(|_| "bad leaf")?; leaves.push(<[u8; 32]>::try_from(&b[..]).map_err(|_| "bad leaf")?); }
                "note" => { let p: Vec<&str> = v.split(',').collect();
                    if p.len() != 5 { return Err("bad note".into()); }
                    let sb = hex::decode(p[2]).map_err(|_| "bad salt")?;
                    notes.push(Note { asset: p[0].parse().map_err(|_| "bad note")?,
                        amount: p[1].parse().map_err(|_| "bad note")?,
                        salt: StarkDigest::from_bytes(&<[u8; 32]>::try_from(&sb[..]).map_err(|_| "bad salt")?).map_err(|_| "non-canonical salt")?,
                        leaf: p[3].parse().map_err(|_| "bad note")?, spent: p[4] == "1" }); }
                _ => return Err(format!("unknown wallet key {k}")),
            }
        }
        Ok(Wallet { network: network.ok_or("wallet missing network")?, seed: seed.ok_or("wallet missing seed")?,
                    shield_nonce: nonce, leaves, notes })
    }
}

/// Validate that an output file path (e.g. `--out` or `--out-tx`) is
/// a valid, writable file location before running STARK proving.
/// Never truncates an existing file and removes any probe file it creates.
pub fn validate_writable_output_path(flag: &str, path: &Path) -> SResult<()> {
    let raw = path.as_os_str();
    if raw.is_empty()
        || path.file_name().is_none()
        || raw.to_string_lossy().ends_with(['/', '\\'])
    {
        return Err(format!(
            "invalid {flag} path '{}': must be a file path",
            path.display()
        ));
    }
    if fs::metadata(path).map(|m| m.is_dir()).unwrap_or(false) {
        return Err(format!(
            "invalid {flag} path '{}': path is a directory",
            path.display()
        ));
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let parent_meta = fs::metadata(parent).map_err(|e| {
        format!(
            "invalid {flag} path '{}': parent directory '{}': {e}",
            path.display(),
            parent.display()
        )
    })?;
    if !parent_meta.is_dir() {
        return Err(format!(
            "invalid {flag} path '{}': parent '{}' is not a directory",
            path.display(),
            parent.display()
        ));
    }
    if path.exists() {
        fs::OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| format!("invalid {flag} path '{}': not writable: {e}", path.display()))?;
    } else {
        let probe = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| format!("invalid {flag} path '{}': not writable: {e}", path.display()))?;
        drop(probe);
        let _ = fs::remove_file(path);
    }
    Ok(())
}

/// Validate `--out <packet>` before running STARK proving: requires a
/// distinct recipient note and a writable output file path.
pub fn validate_packet_out(has_recipient_note: bool, out_path: Option<&Path>) -> SResult<()> {
    if let Some(path) = out_path {
        if !has_recipient_note {
            return Err(
                "no recipient note to export: --out is only valid when sending to another private address"
                    .into(),
            );
        }
        validate_writable_output_path("--out", path)?;
    }
    Ok(())
}

fn write_secret_file(path: &Path, bytes: &[u8]) -> SResult<()> {
    #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600)
            .open(path).map_err(|e| format!("write {}: {e}", path.display()))?;
        use std::io::Write; f.write_all(bytes).map_err(|e| e.to_string())?; return Ok(()); }
    #[cfg(not(unix))] { fs::write(path, bytes).map_err(|e| format!("write {}: {e}", path.display())) }
}

/// Canonical minimal push of `data` (1..=520 bytes) onto `out`.
fn push_slice(out: &mut Vec<u8>, data: &[u8]) {
    match data.len() {
        1..=75 => out.push(data.len() as u8),
        76..=255 => { out.push(0x4c); out.push(data.len() as u8); }
        256..=520 => { out.push(0x4d); out.extend_from_slice(&(data.len() as u16).to_le_bytes()); }
        _ => unreachable!("wire slices are 1..=520 bytes"),
    }
    out.extend_from_slice(data);
}

/// The canonical tapscript carrier leaf for `wire` under `xonly`:
/// `OP_0 OP_IF <520-byte slices> OP_ENDIF <xonly> OP_CHECKSIG`.
pub fn carrier_leaf_script(wire: &[u8], xonly: &[u8; 32]) -> Vec<u8> {
    assert!(!wire.is_empty(), "carrier wire must be non-empty");
    let mut leaf = Vec::with_capacity(wire.len() + wire.len() / SLICE_BYTES * 3 + 40);
    leaf.push(0x00); // OP_0
    leaf.push(0x63); // OP_IF
    for slice in wire.chunks(SLICE_BYTES) {
        push_slice(&mut leaf, slice);
    }
    leaf.push(0x68); // OP_ENDIF
    leaf.push(0x20);
    leaf.extend_from_slice(xonly);
    leaf.push(0xac); // OP_CHECKSIG
    leaf
}

/// Strict canonical parse of a carrier leaf (the Rust mirror of the
/// C++ consensus extractor): returns `(wire, xonly_key)` or refuses
/// any non-minimal push, short non-final slice, extra opcode, or
/// trailing byte.
pub fn extract_carrier_wire(leaf: &[u8]) -> SResult<(Vec<u8>, [u8; 32])> {
    if leaf.len() < 2 + 1 + 1 + 1 + 32 + 1 || leaf[0] != 0x00 || leaf[1] != 0x63 {
        return Err("leaf does not start with OP_0 OP_IF".into());
    }
    let mut pos = 2usize;
    let mut slices: Vec<&[u8]> = Vec::new();
    loop {
        let b = *leaf.get(pos).ok_or("unterminated envelope")?;
        if b == 0x68 { pos += 1; break; } // OP_ENDIF
        let (len, hdr) = match b {
            1..=75 => (b as usize, 1),
            0x4c => {
                let l = *leaf.get(pos + 1).ok_or("truncated push")? as usize;
                if l < 76 { return Err("non-minimal OP_PUSHDATA1".into()); }
                (l, 2)
            }
            0x4d => {
                let lo = *leaf.get(pos + 1).ok_or("truncated push")? as usize;
                let hi = *leaf.get(pos + 2).ok_or("truncated push")? as usize;
                let l = lo | (hi << 8);
                if l < 256 { return Err("non-minimal OP_PUSHDATA2".into()); }
                (l, 3)
            }
            _ => return Err("extra opcode inside envelope".into()),
        };
        if len == 0 || len > SLICE_BYTES { return Err("wire slice out of range".into()); }
        let start = pos + hdr;
        let end = start.checked_add(len).ok_or("push overflow")?;
        slices.push(leaf.get(start..end).ok_or("truncated push")?);
        pos = end;
    }
    if slices.is_empty() { return Err("empty envelope".into()); }
    for s in &slices[..slices.len() - 1] {
        if s.len() != SLICE_BYTES { return Err("non-final wire slice is not 520 bytes".into()); }
    }
    // Exactly <32-byte key> OP_CHECKSIG and nothing after.
    if leaf.get(pos) != Some(&0x20) || leaf.get(pos + 33) != Some(&0xac) || pos + 34 != leaf.len() {
        return Err("leaf does not end with <key> OP_CHECKSIG".into());
    }
    let mut xonly = [0u8; 32];
    xonly.copy_from_slice(&leaf[pos + 1..pos + 33]);
    let mut wire = Vec::with_capacity(slices.iter().map(|s| s.len()).sum());
    for s in slices { wire.extend_from_slice(s); }
    Ok((wire, xonly))
}

/// The single-leaf P2TR commitment for `wire` under `key`: returns
/// `(script_pubkey, leaf_script, control_block)` with a 33-byte
/// control block naming the leaf key as the internal key.
pub fn carrier_commit(wire: &[u8], key: &SecretKey) -> SResult<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let xonly = key.xonly_pubkey();
    let leaf = carrier_leaf_script(wire, &xonly);
    let leaf_hash = tapleaf_hash(&leaf);
    let (output_key, odd) = taproot_output_key(&xonly, Some(&leaf_hash))?;
    let mut control = Vec::with_capacity(33);
    control.push(0xc0 | u8::from(odd));
    control.extend_from_slice(&xonly);
    Ok((p2tr_script_pubkey(&output_key), leaf, control))
}

pub struct Prepared {
    pub pt: PrivateTransfer,
    spent: Vec<usize>,
    own_notes: Vec<(u64, StarkDigest)>, // (amount, salt) in output order subset owned by wallet
    pub recipient_amount: u64,
    pub recipient_salt: Option<StarkDigest>,
    shield: bool,
}

impl Wallet {
    fn select(&self, asset: u32, need: u64) -> SResult<Vec<usize>> {
        let mut picked = Vec::new(); let mut total = 0u64;
        for (i, n) in self.notes.iter().enumerate() {
            if !n.spent && n.asset == asset && n.amount > 0 { picked.push(i); total += n.amount; if total >= need { break; } }
            if picked.len() == 2 { break; }
        }
        if total < need { return Err(format!("insufficient private balance for asset {asset}: have {total}, need {need}")); }
        Ok(picked)
    }
    fn prepare(&self, mode: PrivateDeltaMode, asset: u32, amount: u64,
               to_pk: Option<StarkDigest>, unshield_to: Option<[u8; 33]>) -> SResult<Prepared> {
        if self.network == LedgerNetwork::Mainnet { return Err("mainnet refused".into()); }
        if amount == 0 { return Err("amount must be positive".into()); }
        let net = self.network;
        let (sk, my_pk) = self.stark_keypair();
        let tree = self.tree();
        let root = tree.root().to_bytes();
        let dummy = |w: &Wallet| InputNoteWitness::dummy(random_digest(w.network), random_digest(w.network));
        let (inputs, spent, in_total): ([InputNoteWitness; 2], Vec<usize>, u64) = match mode {
            PrivateDeltaMode::Shield => ([dummy(self), dummy(self)], Vec::new(), 0),
            _ => { let idx = self.select(asset, amount)?;
                let mut ins = Vec::new(); let mut tot = 0u64;
                for &i in &idx { let n = &self.notes[i]; tot += n.amount;
                    let (bits, sibs) = tree.path(n.leaf);
                    ins.push(InputNoteWitness { is_dummy: false, amount: n.amount, secret_key: sk, salt: n.salt, path_bits: bits, siblings: sibs }); }
                while ins.len() < 2 { ins.push(dummy(self)); }
                ([ins[0].clone(), ins[1].clone()], idx, tot) }
        };
        let salt0 = random_digest(net); let salt1 = random_digest(net);
        let (outputs, own, recipient_salt, bound, delta): ([OutputNoteWitness; 2], Vec<(u64, StarkDigest)>, Option<StarkDigest>, Option<[u8; 33]>, u64) = match mode {
            PrivateDeltaMode::Shield => {
                let pk = to_pk.unwrap_or(my_pk); let mine = pk == my_pk;
                ([OutputNoteWitness { amount, pk_hash: pk, salt: salt0 },
                  OutputNoteWitness { amount: 0, pk_hash: my_pk, salt: salt1 }],
                 if mine { vec![(amount, salt0), (0, salt1)] } else { vec![(0, salt1)] },
                 if mine { None } else { Some(salt0) },
                 Some(self.btc_key()?.compressed_pubkey()), amount) }
            PrivateDeltaMode::Transfer => {
                let pk = to_pk.ok_or("transfer needs a recipient")?; let mine = pk == my_pk;
                let change = in_total - amount;
                ([OutputNoteWitness { amount, pk_hash: pk, salt: salt0 },
                  OutputNoteWitness { amount: change, pk_hash: my_pk, salt: salt1 }],
                 if mine { vec![(amount, salt0), (change, salt1)] } else { vec![(change, salt1)] },
                 if mine { None } else { Some(salt0) }, None, 0) }
            PrivateDeltaMode::Unshield => {
                let change = in_total - amount;
                ([OutputNoteWitness { amount: change, pk_hash: my_pk, salt: salt0 },
                  OutputNoteWitness { amount: 0, pk_hash: my_pk, salt: salt1 }],
                 vec![(change, salt0), (0, salt1)], None,
                 Some(unshield_to.ok_or("unshield needs a bound account pubkey")?), amount) }
        };
        let witness = TransferWitness { inputs, outputs };
        let (stmt, proof) = prove_private_transfer(net, asset, mode, delta, bound, root, &witness)
            .map_err(|e| format!("proving failed: {e:?}"))?;
        let shield_auth = if mode == PrivateDeltaMode::Shield {
            let key = self.btc_key()?; let from = key.compressed_pubkey();
            let msg = shield_signing_bytes(net, &from, asset, delta, self.shield_nonce, &stmt.new_commitments);
            let der = key.sign_ecdsa_der(&sha256(&msg));
            Some(ShieldAuth { from, nonce: self.shield_nonce, signature: der_to_compact(&der)? })
        } else { None };
        Ok(Prepared { pt: PrivateTransfer { statement: stmt, shield_auth, stark_proof: proof, encrypted_memos: Vec::new() },
                      spent, own_notes: own, recipient_amount: amount, recipient_salt, shield: mode == PrivateDeltaMode::Shield })
    }
    pub fn prepare_shield(&self, asset: u32, amount: u64, to: Option<StarkDigest>) -> SResult<Prepared> {
        self.prepare(PrivateDeltaMode::Shield, asset, amount, to, None)
    }
    pub fn prepare_transfer(&self, asset: u32, amount: u64, to: StarkDigest) -> SResult<Prepared> {
        self.prepare(PrivateDeltaMode::Transfer, asset, amount, Some(to), None)
    }
    pub fn prepare_unshield(&self, asset: u32, amount: u64, to: [u8; 33]) -> SResult<Prepared> {
        self.prepare(PrivateDeltaMode::Unshield, asset, amount, None, Some(to))
    }
    /// Advance wallet state for a prepared transfer. Call only when
    /// the built transaction will be submitted; there is no reorg
    /// tracking in this first sender.
    pub fn apply_prepared(&mut self, p: &Prepared) {
        for &i in &p.spent { self.notes[i].spent = true; }
        let first_leaf = self.leaves.len();
        for cm in &p.pt.statement.new_commitments { self.leaves.push(*cm); }
        // own_notes are in output order, but only for outputs owned by
        // this wallet; recover their leaf indices from output position.
        let cms = p.pt.statement.new_commitments;
        let mut own_iter = p.own_notes.iter();
        let tree_note = |w: &Wallet, cm: &[u8; 32]| p.own_notes.iter().any(|(amt, salt)| {
            OutputNoteWitness { amount: *amt, pk_hash: w.stark_keypair().1, salt: *salt }.commitment(w.network, p.pt.statement.asset).to_bytes() == *cm
        });
        for (j, cm) in cms.iter().enumerate() {
            if tree_note(self, cm) { if let Some((amt, salt)) = own_iter.next() {
                let asset = p.pt.statement.asset;
                // Amount/salt order follows own_notes construction above.
                self.notes.push(Note { asset, amount: *amt, salt: *salt, leaf: first_leaf + j, spent: false });
            } }
        }
        if p.shield { self.shield_nonce += 1; }
    }
    pub fn packet(&self, p: &Prepared) -> SResult<String> {
        let salt = p.recipient_salt.ok_or("no recipient note to export")?;
        let mut s = String::new();
        s.push_str("version=1\n");
        s.push_str(&format!("network={}\nasset={}\namount={}\nsalt={}\ncommitment={}\n",
            self.network.tag_byte(), p.pt.statement.asset, p.recipient_amount,
            hex::encode(&salt.to_bytes()), hex::encode(&p.pt.statement.new_commitments[0])));
        for l in &self.leaves { s.push_str(&format!("leaf={}\n", hex::encode(l))); }
        for cm in &p.pt.statement.new_commitments { s.push_str(&format!("leaf={}\n", hex::encode(cm))); }
        Ok(s)
    }
    pub fn import_packet(&mut self, text: &str) -> SResult<()> {
        let (mut network, mut asset, mut amount, mut salt_cm) = (None, None, None, None);
        let mut leaves: Vec<[u8; 32]> = Vec::new();
        let mut salt = None;
        for line in text.lines() {
            let (k, v) = line.split_once('=').ok_or("corrupt packet")?;
            match k {
                "network" => {
                    let net = v.parse::<u8>().map_err(|_| "packet has invalid network")?;
                    if net != self.network.tag_byte() {
                        return Err("packet is for another network".into());
                    }
                    network = Some(net);
                }
                "asset" => asset = Some(v.parse().map_err(|_| "packet has invalid asset")?),
                "amount" => amount = Some(v.parse().map_err(|_| "packet has invalid amount")?),
                "salt" => {
                    let b = hex::decode(v).map_err(|_| "packet has invalid salt")?;
                    let arr = <[u8; 32]>::try_from(&b[..]).map_err(|_| "packet has invalid salt")?;
                    salt = Some(StarkDigest::from_bytes(&arr).map_err(|_| "non-canonical salt")?);
                }
                "commitment" => {
                    let b = hex::decode(v).map_err(|_| "packet has invalid commitment")?;
                    salt_cm = Some(
                        <[u8; 32]>::try_from(&b[..]).map_err(|_| "packet has invalid commitment")?,
                    );
                }
                "leaf" => {
                    let b = hex::decode(v).map_err(|_| "packet has invalid leaf")?;
                    leaves.push(
                        <[u8; 32]>::try_from(&b[..]).map_err(|_| "packet has invalid leaf")?,
                    );
                }
                "version" => {}
                _ => return Err(format!("unknown packet key: {k}")),
            }
        }
        let _network = network.ok_or("packet missing required field: network")?;
        let asset = asset.ok_or("packet missing required field: asset")?;
        let amount = amount.ok_or("packet missing required field: amount")?;
        let salt = salt.ok_or("packet missing required field: salt")?;
        let cm = salt_cm.ok_or("packet missing required field: commitment")?;
        if leaves.is_empty() {
            return Err("packet missing required field: leaf".into());
        }
        let check = OutputNoteWitness { amount, pk_hash: self.stark_keypair().1, salt }
            .commitment(self.network, asset)
            .to_bytes();
        if check != cm {
            return Err("packet does not open to this wallet's key".into());
        }
        let leaf = leaves
            .iter()
            .position(|l| l == &cm)
            .ok_or("commitment not in packet tree")?;
        let already_imported = self.notes.iter().any(|n| {
            n.leaf == leaf && n.salt == salt && n.asset == asset && n.amount == amount
        });
        if already_imported {
            let trees_consistent = if leaves.len() >= self.leaves.len() {
                leaves[..self.leaves.len()] == self.leaves[..]
            } else {
                self.leaves[..leaves.len()] == leaves[..]
            };
            if !trees_consistent {
                return Err("packet note tree does not extend this wallet's tree".into());
            }
            if leaves.len() > self.leaves.len() {
                self.leaves = leaves;
            }
            return Ok(());
        }
        if leaves.len() < self.leaves.len() || leaves[..self.leaves.len()] != self.leaves[..] {
            return Err("packet note tree does not extend this wallet's tree".into());
        }
        self.leaves = leaves;
        self.notes.push(Note { asset, amount, salt, leaf, spent: false });
        Ok(())
    }
}

fn der_to_compact(der: &[u8]) -> SResult<[u8; 64]> {
    let mut out = [0u8; 64];
    if der.len() < 8 || der[0] != 0x30 { return Err("bad DER".into()); }
    let mut pos = 2usize;
    for i in 0..2 {
        if der.get(pos) != Some(&0x02) { return Err("bad DER".into()); }
        let len = *der.get(pos + 1).ok_or("bad DER")? as usize;
        let body = der.get(pos + 2..pos + 2 + len).ok_or("bad DER")?;
        let body = if body.len() == 33 && body[0] == 0 { &body[1..] } else { body };
        if body.len() > 32 { return Err("bad DER".into()); }
        out[i * 32 + (32 - body.len())..i * 32 + 32].copy_from_slice(body);
        pos += 2 + len;
    }
    Ok(out)
}

pub fn wire_of(network: LedgerNetwork, pt: &PrivateTransfer) -> Vec<u8> {
    mastercoin_consensus_ffi::wire::encode(network, pt)
}
pub fn slices_needed(wire_len: usize) -> usize { wire_len.div_ceil(SLICE_BYTES) }

#[derive(Clone, Debug)]
pub struct CarrierUtxo { pub outpoint: OutPoint, pub sats: u64 }
pub fn parse_utxo(s: &str) -> SResult<CarrierUtxo> {
    let p: Vec<&str> = s.trim().split(':').collect();
    if p.len() != 3 { return Err(format!("utxo must be txid:vout:satoshis, got {s}")); }
    Ok(CarrierUtxo { outpoint: OutPoint::from_display_hex(p[0], p[1].parse().map_err(|_| "bad vout")?)
        .map_err(|e| e.to_string())?, sats: p[2].parse().map_err(|_| "bad satoshis")? })
}

/// Build and sign the carrier pair: a commit tx funding the
/// single-leaf P2TR output for `wire` from P2WPKH funding `utxos`
/// (consumed in order, as few as cover amount + fees), then the
/// reveal tx spending commit vout 0 by the script path. Change of
/// both txs returns to `key`'s P2WPKH funding script. Returns
/// `(commit, reveal, funding_utxos_used)`. The commit must confirm
/// before the reveal is broadcast (the node needs the P2TR prevout).
pub fn build_carrier_txs(wire: &[u8], utxos: &[CarrierUtxo], key: &SecretKey,
                         fee_rate_sat_vb: u64) -> SResult<(Transaction, Transaction, usize)> {
    if wire.is_empty() { return Err("carrier wire must be non-empty".into()); }
    let (commit_spk, leaf, control) = carrier_commit(wire, key)?;
    let funding_spk = p2wpkh_script_pubkey(&hash160(&key.compressed_pubkey()));

    // Reveal skeleton (prevout txid does not affect weight) sizes the
    // amount the commit output must carry.
    let mut reveal = Transaction { version: 2, lock_time: 0,
        inputs: vec![TxIn { previous_output: OutPoint { txid: [0u8; 32], vout: 0 },
                            script_sig: Vec::new(), sequence: 0xffff_fffe,
                            witness: vec![vec![0u8; 64], leaf.clone(), control.clone()] }],
        outputs: vec![TxOut { value: REVEAL_CHANGE_SATS, script_pubkey: funding_spk.clone() }] };
    if reveal.weight() >= MAX_STANDARD_TX_WEIGHT {
        return Err(format!("reveal weight {} WU is not standard (cap {MAX_STANDARD_TX_WEIGHT})", reveal.weight()));
    }
    let reveal_fee = fee_rate_sat_vb.saturating_mul(reveal.vsize() as u64);
    let commit_amount = reveal_fee + REVEAL_CHANGE_SATS;

    // Select funding UTXOs in order until they cover the commit
    // amount plus the commit fee and a dust-or-better change output.
    let mut used = 0usize;
    let mut total = 0u64;
    let mut commit;
    loop {
        if used >= utxos.len() {
            return Err(format!("funding UTXOs {total} sats cannot cover commit {commit_amount} sats plus fees"));
        }
        total += utxos[used].sats;
        used += 1;
        commit = Transaction { version: 2, lock_time: 0,
            inputs: utxos[..used].iter().map(|u| TxIn {
                previous_output: u.outpoint.clone(), script_sig: Vec::new(), sequence: 0xffff_fffe,
                witness: vec![vec![0u8; 72], key.compressed_pubkey().to_vec()] }).collect(),
            outputs: vec![TxOut { value: commit_amount, script_pubkey: commit_spk.clone() },
                          TxOut { value: 0, script_pubkey: funding_spk.clone() }] };
        let commit_fee = fee_rate_sat_vb.saturating_mul(commit.vsize() as u64);
        if total >= commit_amount + commit_fee + DUST_SATS {
            commit.outputs[1].value = total - commit_amount - commit_fee;
            break;
        }
    }
    for i in 0..used {
        sign_p2wpkh_input(&mut commit, i, utxos[i].sats, key)?;
    }

    reveal.inputs[0].previous_output = OutPoint { txid: commit.txid_bytes(), vout: 0 };
    let prevouts = vec![PrevOut { value_sats: commit_amount, script_pubkey: commit_spk }];
    sign_p2tr_scriptpath_input(&mut reveal, 0, &prevouts, &leaf, &control, key)?;
    Ok((commit, reveal, used))
}

/// Local consensus check: apply a wire to a fresh in-process pool
/// (the same code the node links). Returns MCPT_OK (0) on accept.
pub fn verify_with_pool(network: LedgerNetwork, wires: &[Vec<u8>], funding: Option<[u8; 36]>) -> i32 {
    let mut pool = mastercoin_consensus_ffi::Pool::new(network);
    let mut rc = 0;
    for (i, w) in wires.iter().enumerate() {
        rc = pool.apply_wire(w, if i == 0 { funding } else { None });
        if rc != 0 { break; }
    }
    rc
}

pub fn decode_recipient(network: LedgerNetwork, addr: &str) -> SResult<StarkDigest> {
    decode_private_address_for(network, addr).map_err(|e| format!("bad private address: {e}"))
}
pub fn parse_pubkey33(s: &str) -> SResult<[u8; 33]> {
    let b = hex::decode(s).map_err(|_| "expected compressed pubkey hex")?;
    let pk = <[u8; 33]>::try_from(&b[..]).map_err(|_| "pubkey must be 33 bytes")?;
    mastercoin_tx::validate_compressed_pubkey(&pk)?;
    Ok(pk)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shield_transfer_unshield_accepted_by_consensus_pool() {
        let net = LedgerNetwork::Regtest;
        let mut w = Wallet::generate(net);
        let funding = Some([7u8; 36]);
        let shield = w.prepare_shield(ASSET_MSC, 100, None).expect("shield");
        let w1 = wire_of(net, &shield.pt); w.apply_prepared(&shield);
        let xfer = w.prepare_transfer(ASSET_MSC, 40, w.stark_keypair().1).expect("transfer");
        let w2 = wire_of(net, &xfer.pt); w.apply_prepared(&xfer);
        let un = w.prepare_unshield(ASSET_MSC, 10, w.btc_key().unwrap().compressed_pubkey()).expect("unshield");
        let w3 = wire_of(net, &un.pt); w.apply_prepared(&un);
        assert_eq!(verify_with_pool(net, &[w1.clone(), w2, w3], funding), 0, "consensus pool must accept all three");
        // Flipped proof byte refuses.
        let mut bad = w1; let n = bad.len(); bad[n - 1] ^= 1;
        assert_ne!(verify_with_pool(net, &[bad], funding), 0);
    }
    #[test]
    fn taproot_carrier_real_sized_wire_roundtrips_and_is_standard() {
        let w = Wallet::generate(LedgerNetwork::Regtest);
        let key = w.btc_key().unwrap();
        // Real Shield wire size (~239 KB): pattern bytes so a slice
        // mix-up cannot roundtrip by accident.
        let wire: Vec<u8> = (0..238_958u32).map(|i| (i % 251) as u8).collect();
        let utxos: Vec<CarrierUtxo> = (0..2).map(|i| CarrierUtxo {
            outpoint: OutPoint::from_display_hex(&format!("{:064x}", i + 1), 0).unwrap(), sats: 5_000_000 }).collect();
        let (commit, reveal, _used) = build_carrier_txs(&wire, &utxos, &key, 2).expect("carrier pair");
        // Commit vout 0 is the P2TR output the reveal spends.
        assert_eq!(commit.outputs[0].script_pubkey.len(), 34);
        assert_eq!(commit.outputs[0].script_pubkey[0], 0x51);
        assert_eq!(reveal.inputs[0].previous_output.txid, commit.txid_bytes());
        assert_eq!(reveal.inputs[0].previous_output.vout, 0);
        // Witness is exactly [sig(64), leaf, control(33)], no annex.
        let wit = &reveal.inputs[0].witness;
        assert_eq!(wit.len(), 3);
        assert_eq!(wit[0].len(), 64);
        assert_eq!(wit[2].len(), 33);
        assert_eq!(wit[2][0] & 0xfe, 0xc0);
        assert_eq!(&wit[2][1..], &key.xonly_pubkey()[..]);
        // The entire wire is recovered from the one envelope.
        let (back, xonly) = extract_carrier_wire(&wit[1]).expect("extract");
        assert_eq!(back, wire);
        assert_eq!(xonly, key.xonly_pubkey());
        // Standard under Core policy weight cap.
        assert!(reveal.weight() < MAX_STANDARD_TX_WEIGHT,
                "reveal weight {} must be < {MAX_STANDARD_TX_WEIGHT}", reveal.weight());
        // Commit scriptPubKey commits to exactly this leaf.
        let (spk, _, _) = carrier_commit(&wire, &key).unwrap();
        assert_eq!(commit.outputs[0].script_pubkey, spk);
    }

    #[test]
    fn malformed_envelopes_are_refused() {
        let key = Wallet::generate(LedgerNetwork::Regtest).btc_key().unwrap();
        let xonly = key.xonly_pubkey();
        let wire = vec![9u8; SLICE_BYTES * 2 + 5];
        let good = carrier_leaf_script(&wire, &xonly);
        assert_eq!(extract_carrier_wire(&good).unwrap().0, wire);
        // Non-minimal push: OP_PUSHDATA1 for the 5-byte tail slice.
        let mut bad = vec![0x00, 0x63, 0x4c, 5];
        bad.extend_from_slice(&[9u8; 5]);
        bad.push(0x68); bad.push(0x20); bad.extend_from_slice(&xonly); bad.push(0xac);
        assert!(extract_carrier_wire(&bad).is_err(), "non-minimal push must refuse");
        // Short non-final slice.
        let mut bad2 = vec![0x00, 0x63];
        push_slice(&mut bad2, &[9u8; 100]);
        push_slice(&mut bad2, &[9u8; 100]);
        bad2.push(0x68); bad2.push(0x20); bad2.extend_from_slice(&xonly); bad2.push(0xac);
        assert!(extract_carrier_wire(&bad2).is_err(), "short non-final slice must refuse");
        // Extra opcode inside the envelope.
        let mut bad3 = carrier_leaf_script(&[9u8; 10], &xonly);
        bad3.insert(2, 0x75); // OP_DROP before the slice
        assert!(extract_carrier_wire(&bad3).is_err(), "extra opcode must refuse");
        // Trailing byte after OP_CHECKSIG.
        let mut bad4 = good.clone();
        bad4.push(0x00);
        assert!(extract_carrier_wire(&bad4).is_err(), "trailing byte must refuse");
        // Truncated envelope (no OP_ENDIF).
        assert!(extract_carrier_wire(&good[..good.len() - 34]).is_err(), "truncated must refuse");
    }

    fn make_temp_dir(tag: &str) -> std::path::PathBuf {
        let mut nonce = [0u8; 8];
        fill_os_random(&mut nonce);
        let dir = std::env::temp_dir().join(format!(
            "mcpt-sender-{tag}-{}-{}",
            std::process::id(),
            hex::encode(&nonce)
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn sample_packet_for(recipient: &Wallet, asset: u32, amount: u64) -> String {
        let salt = random_digest(recipient.network);
        let cm = OutputNoteWitness {
            amount,
            pk_hash: recipient.stark_keypair().1,
            salt,
        }
        .commitment(recipient.network, asset)
        .to_bytes();
        let dummy_leaf = [0x11u8; 32];
        format!(
            "version=1\nnetwork={}\nasset={asset}\namount={amount}\nsalt={}\ncommitment={}\nleaf={}\nleaf={}\n",
            recipient.network.tag_byte(),
            hex::encode(&salt.to_bytes()),
            hex::encode(&cm),
            hex::encode(&dummy_leaf),
            hex::encode(&cm),
        )
    }

    #[test]
    fn validate_out_path_and_flag_rejects_bad_and_unwritable_paths() {
        let dir = make_temp_dir("out-check");

        // No recipient note (self-shield, self-transfer, unshield) rejects --out immediately.
        let valid_new = dir.join("note.packet");
        let err = validate_packet_out(false, Some(&valid_new)).unwrap_err();
        assert!(err.contains("no recipient note to export"), "unexpected err: {err}");
        assert!(!valid_new.exists(), "failed check must not leave a file behind");

        // Omitting --out is always allowed.
        assert!(validate_packet_out(false, None).is_ok());
        assert!(validate_packet_out(true, None).is_ok());

        // Valid new file path succeeds and leaves no stray probe file behind.
        assert!(validate_packet_out(true, Some(&valid_new)).is_ok());
        assert!(!valid_new.exists(), "probe file must be cleaned up");

        // Existing writable file succeeds without modifying contents.
        let existing = dir.join("existing.packet");
        fs::write(&existing, b"keep-me").unwrap();
        assert!(validate_packet_out(true, Some(&existing)).is_ok());
        assert_eq!(fs::read(&existing).unwrap(), b"keep-me");

        // Empty path rejected.
        let err = validate_writable_output_path("--out", Path::new("")).unwrap_err();
        assert!(err.contains("must be a file path"), "unexpected err: {err}");

        // Directory path rejected.
        let err = validate_writable_output_path("--out", &dir).unwrap_err();
        assert!(err.contains("is a directory"), "unexpected err: {err}");

        // Non-existent parent directory rejected.
        let missing_parent = dir.join("does-not-exist").join("note.packet");
        let err = validate_writable_output_path("--out", &missing_parent).unwrap_err();
        assert!(err.contains("parent directory"), "unexpected err: {err}");

        // Parent that is a regular file rejected.
        let file_as_parent = existing.join("child.packet");
        let err = validate_writable_output_path("--out", &file_as_parent).unwrap_err();
        assert!(
            err.contains("is not a directory") || err.contains("parent directory"),
            "unexpected err: {err}"
        );

        // Read-only existing file rejected.
        let ro_file = dir.join("readonly.packet");
        fs::write(&ro_file, b"locked").unwrap();
        let mut perms = fs::metadata(&ro_file).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&ro_file, perms).unwrap();
        let err = validate_writable_output_path("--out", &ro_file).unwrap_err();
        assert!(err.contains("not writable"), "unexpected err: {err}");
        assert_eq!(fs::read(&ro_file).unwrap(), b"locked");

        // Restore writable bit so cleanup succeeds on Windows.
        let mut perms = fs::metadata(&ro_file).unwrap().permissions();
        perms.set_readonly(false);
        fs::set_permissions(&ro_file, perms).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn import_packet_is_idempotent_on_duplicate_and_after_spend() {
        let mut bob = Wallet::generate(LedgerNetwork::Signet);
        let pkt = sample_packet_for(&bob, ASSET_MSC, 30_000_000);

        // First import adds the note and tree leaves.
        bob.import_packet(&pkt).expect("first import");
        assert_eq!(bob.notes.len(), 1);
        assert_eq!(bob.leaves.len(), 2);
        assert_eq!(bob.notes[0].amount, 30_000_000);
        assert_eq!(bob.notes[0].leaf, 1);
        assert!(!bob.notes[0].spent);

        // Second import of the exact same packet is idempotent (no duplicate note).
        bob.import_packet(&pkt).expect("duplicate import must be idempotent");
        assert_eq!(bob.notes.len(), 1, "must not push duplicate note");
        assert_eq!(bob.leaves.len(), 2);

        // Re-importing the packet after spending the note and extending the tree
        // must remain idempotent, preserve spent=true, and not shrink leaves.
        bob.notes[0].spent = true;
        bob.leaves.push([0x22u8; 32]);
        bob.leaves.push([0x33u8; 32]);
        bob.import_packet(&pkt).expect("re-import after spend must be idempotent");
        assert_eq!(bob.notes.len(), 1, "must not resurrect or duplicate spent note");
        assert!(bob.notes[0].spent, "spent flag must be preserved");
        assert_eq!(bob.leaves.len(), 4, "must not shrink wallet leaves");

        // Tampered packet with same note commitment at index 1 but a diverged leaf 0 must still fail.
        let tampered = pkt.replace(&hex::encode(&[0x11u8; 32]), &hex::encode(&[0x99u8; 32]));
        let err = bob.import_packet(&tampered).unwrap_err();
        assert!(err.contains("does not extend"), "unexpected err: {err}");
    }

    #[test]
    fn import_packet_names_each_missing_required_field() {
        let bob = Wallet::generate(LedgerNetwork::Signet);
        let valid = sample_packet_for(&bob, ASSET_MSC, 10_000_000);

        for field in ["network", "asset", "amount", "salt", "commitment", "leaf"] {
            let prefix = format!("{field}=");
            let stripped: String = valid
                .lines()
                .filter(|line| !line.starts_with(&prefix))
                .map(|line| format!("{line}\n"))
                .collect();
            let mut w = bob.clone();
            let err = w.import_packet(&stripped).unwrap_err();
            assert_ne!(err, "packet", "error must not be bare 'packet' for missing {field}");
            assert!(
                err.contains(field),
                "error for missing '{field}' should name the field, got: {err}"
            );
        }
    }
}
