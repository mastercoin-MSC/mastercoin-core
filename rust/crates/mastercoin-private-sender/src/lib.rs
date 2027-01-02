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

pub mod exit_recovery;
pub mod innocence;

use std::fs;
use std::path::Path;

use mastercoin_ledger_core::{
    shield_signing_bytes, LedgerNetwork, PrivateDeltaMode, PrivateTransfer, ShieldAuth,
    NOTE_TREE_CAPACITY,
};
use mastercoin_shielded::zeroize::zeroize_bytes;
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
    let d = derive_secret_key(network, &seed);
    zeroize_bytes(&mut seed);
    d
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

pub mod hardening;

#[derive(Clone)]
pub struct Note {
    pub asset: u32,
    pub amount: u64,
    pub salt: StarkDigest,
    pub leaf: usize,
    pub spent: bool,
    /// True once this note's commitment has been observed in a canonical WAL tree.
    /// Locally prepared outputs start unconfirmed until that observation.
    pub confirmed: bool,
}

impl std::fmt::Debug for Note {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Note")
            .field("asset", &self.asset)
            .field("amount", &self.amount)
            .field("salt", &"[redacted]")
            .field("leaf", &self.leaf)
            .field("spent", &self.spent)
            .field("confirmed", &self.confirmed)
            .finish()
    }
}

impl Drop for Note {
    fn drop(&mut self) {
        self.salt.0.fill(0);
        std::hint::black_box(&self.salt.0);
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

#[derive(Clone)]
pub struct Wallet {
    pub network: LedgerNetwork,
    seed: [u8; 32],
    pub shield_nonce: u64,
    pub leaves: Vec<[u8; 32]>,
    pub notes: Vec<Note>,
    /// Set when the canonical pool has reached full tree capacity
    /// (`NOTE_TREE_CAPACITY`): only zero-change `Unshield` drains are valid
    /// and new commitments are not inserted into `leaves`.
    pub terminal_drain_mode: bool,
    /// Nullifiers spent in canonical chain state (WAL sync, chain
    /// reconciliation, or seed recovery over accepted wires). Canonical
    /// sync **replaces** this set, so reorged-out spends stop blocking
    /// legitimate replacement transfers. Persisted compactly as one
    /// concatenated hex blob (see `serialize_plaintext`), never as
    /// one text line per nullifier; `canonical_nullifiers_known`
    /// distinguishes a populated empty set from a never-synced one.
    pub canonical_nullifiers: std::collections::BTreeSet<[u8; 32]>,
    /// Nullifiers from speculative local acceptances only (standalone
    /// scans and locally prepared, not yet canonical transfers).
    /// Cleared whenever canonical sync replaces chain state, for the
    /// same reorg reason as above.
    pub speculative_nullifiers: std::collections::BTreeSet<[u8; 32]>,
    /// Length of the canonical prefix of `leaves`. Only WAL sync,
    /// `reconcile_chain_leaves`, and seed/wire recovery advance it;
    /// `apply_prepared` / `import_packet` leaves beyond it stay
    /// unconfirmed, so `scan_transfer` may not confirm against them.
    pub canonical_leaf_len: usize,
    /// Whether `canonical_nullifiers` was populated in this session
    /// (WAL sync / reconcile / seed recovery / persisted blob) rather
    /// than being the empty default of a freshly loaded wallet.
    pub canonical_nullifiers_known: bool,
    /// Canonical per-account next shield nonce from WAL `next_nonces`.
    /// Scanning refuses any `Shield` with `nonce < next[from]`, even if
    /// this wallet never scanned the shield that consumed the nonce.
    pub canonical_next_shield_nonces: std::collections::BTreeMap<[u8; 33], u64>,
    /// Shield output pairs that justified a shield nonce, keyed by `(from, nonce)`.
    /// Populated from canonical WAL sync, seed recovery, and locally applied
    /// shields. `reconcile_chain_leaves` can only lower a recorded next nonce
    /// when every nonce below it is tracked here (fail-closed otherwise).
    pub canonical_shield_outputs: std::collections::BTreeMap<([u8; 33], u64), [[u8; 32]; 2]>,
    /// `(from, nonce)` pairs from speculative local acceptances only.
    pub speculative_shield_auths: std::collections::BTreeSet<([u8; 33], u64)>,
    /// Commitments from standalone scanned transfers that have not been
    /// observed in canonical chain state yet, in scan order. Quarantined
    /// outside `leaves` so an unauthenticated (e.g. unfunded or
    /// consensus-rejected) transfer can never change the canonical tree
    /// root that `prepare_*` proves against. The virtual scan tree is
    /// `leaves ++ pending_leaves`.
    pub pending_leaves: Vec<[u8; 32]>,
    /// Notes discovered by standalone scanning, quarantined outside the
    /// spendable `notes`: excluded from `unspent_balance`, selection and
    /// every `prepare_*` path until canonical sync promotes them.
    /// `leaf` indexes the virtual tree `leaves ++ pending_leaves`.
    pub pending_notes: Vec<Note>,
    /// Incremental prefix-root cache for scanning (rebuilt lazily).
    pub(crate) scan_root_cache: Option<hardening::ScanRootCache>,
}

impl std::fmt::Debug for Wallet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wallet")
            .field("network", &self.network)
            .field("seed", &"[redacted]")
            .field("shield_nonce", &self.shield_nonce)
            .field("leaves_len", &self.leaves.len())
            .field("notes_len", &self.notes.len())
            .field("terminal_drain_mode", &self.terminal_drain_mode)
            .finish()
    }
}

impl Drop for Wallet {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.seed);
        for n in &mut self.notes {
            n.salt.0.fill(0);
            std::hint::black_box(&n.salt.0);
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

impl Wallet {
    #[cfg(test)]
    pub(crate) fn from_seed_for_test(network: LedgerNetwork, seed: [u8; 32]) -> Wallet {
        Wallet::blank(network, seed)
    }
    fn blank(network: LedgerNetwork, seed: [u8; 32]) -> Wallet {
        Wallet {
            network,
            seed,
            shield_nonce: 0,
            leaves: Vec::new(),
            notes: Vec::new(),
            terminal_drain_mode: false,
            canonical_nullifiers: Default::default(),
            canonical_leaf_len: 0,
            canonical_nullifiers_known: false,
            speculative_nullifiers: Default::default(),
            canonical_next_shield_nonces: Default::default(),
            canonical_shield_outputs: Default::default(),
            speculative_shield_auths: Default::default(),
            pending_leaves: Vec::new(),
            pending_notes: Vec::new(),
            scan_root_cache: None,
        }
    }
    pub fn generate(network: LedgerNetwork) -> Wallet {
        let mut seed = [0u8; 32]; fill_os_random(&mut seed);
        let w = Wallet::blank(network, seed);
        zeroize_bytes(&mut seed);
        w
    }
    /// Construct a fresh wallet from an existing 32-byte master seed (used by
    /// seed-only chain recovery in [`exit_recovery::recover_wallet_from_seed_and_wires`]).
    pub fn from_seed(network: LedgerNetwork, mut seed: [u8; 32]) -> Wallet {
        let w = Wallet::blank(network, seed);
        zeroize_bytes(&mut seed);
        w
    }
    /// Record a transfer's nullifiers (and shield authorization, if any)
    /// as *speculatively* seen. Used by standalone scanning and locally
    /// prepared transfers; canonical sync replaces this state wholesale
    /// so a reorged or never-confirmed transfer cannot blackhole a
    /// legitimate replacement spend.
    pub(crate) fn record_seen_transfer(&mut self, pt: &PrivateTransfer) {
        for nf in &pt.statement.nullifiers {
            self.speculative_nullifiers.insert(*nf);
        }
        if let Some(auth) = &pt.shield_auth {
            self.speculative_shield_auths.insert((auth.from, auth.nonce));
        }
    }
    pub(crate) fn nullifier_seen(&self, nf: &[u8; 32]) -> bool {
        self.canonical_nullifiers.contains(nf) || self.speculative_nullifiers.contains(nf)
    }
    /// Mark any owned note whose nullifier is in the canonical spent set
    /// as spent. Never clears `spent`: a locally/spend-scanned note stays
    /// spent until canonical sync (`reconcile`/`sync_from_wal`) replaces
    /// the set and recomputes flags. Used on reload and after
    /// `import_packet`, where a note can arrive with `spent=false` even
    /// though its spend is already canonical — trusting that flag alone
    /// would resurrect a spent note after a restart.
    pub(crate) fn refresh_spent_from_canonical(&mut self) {
        if self.canonical_nullifiers.is_empty() {
            return;
        }
        let nfs: Vec<[u8; 32]> = self
            .notes
            .iter()
            .chain(self.pending_notes.iter())
            .map(|n| exit_recovery::note_nullifier(self, n))
            .collect();
        for (n, nf) in self.notes.iter_mut().chain(self.pending_notes.iter_mut()).zip(nfs.iter()) {
            if n.amount > 0 && self.canonical_nullifiers.contains(nf) {
                n.spent = true;
            }
        }
    }
    /// Length of the virtual scan tree `leaves ++ pending_leaves`.
    pub(crate) fn virtual_leaf_len(&self) -> usize {
        self.leaves.len() + self.pending_leaves.len()
    }
    pub(crate) fn virtual_leaf_at(&self, i: usize) -> Option<&[u8; 32]> {
        if i < self.leaves.len() { self.leaves.get(i) } else { self.pending_leaves.get(i - self.leaves.len()) }
    }
    /// Position of `cm` in the virtual tree, and whether it sits in the
    /// canonical `leaves` (vs the speculative `pending_leaves`).
    pub(crate) fn virtual_position(&self, cm: &[u8; 32]) -> Option<(usize, bool)> {
        if let Some(p) = self.leaves.iter().position(|l| l == cm) {
            Some((p, true))
        } else {
            self.pending_leaves.iter().position(|l| l == cm).map(|p| (self.leaves.len() + p, false))
        }
    }
    pub fn is_terminal_drain_mode(&self) -> bool {
        self.terminal_drain_mode || (self.leaves.len() as u64) > NOTE_TREE_CAPACITY - 2
    }
    pub fn seed_bytes(&self) -> &[u8; 32] { &self.seed }
    /// Spendable balance over canonical/locally prepared `notes` only.
    /// Quarantined `pending_notes` from standalone scans never count.
    pub fn unspent_balance(&self, asset: u32) -> u64 {
        self.notes.iter().filter(|n| !n.spent && n.asset == asset).fold(0u64, |acc, n| acc.saturating_add(n.amount))
    }
    pub fn stark_keypair(&self) -> (StarkDigest, StarkDigest) { keypair_from_seed(self.network, &self.seed) }
    pub fn private_address(&self) -> String { encode_private_address(self.network, &self.stark_keypair().1) }
    /// BTC key authorizing Shield (its P2PKH address holds the MSC
    /// tally) and signing every carrier input. Derived from the seed.
    pub fn btc_key(&self) -> SResult<SecretKey> {
        let mut pre = Vec::with_capacity(53);
        for counter in 0u8..=255 {
            pre.clear();
            pre.extend_from_slice(b"MCPT-SENDER-v1/btc"); pre.extend_from_slice(&self.seed); pre.push(counter);
            let mut digest = sha256(&pre);
            let res = SecretKey::from_bytes(digest, wire_network(self.network));
            zeroize_bytes(&mut digest);
            if let Ok(k) = res {
                zeroize_bytes(&mut pre);
                return Ok(k);
            }
        }
        zeroize_bytes(&mut pre);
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
    pub(crate) fn serialize_plaintext(&self) -> String {
        fn note_line(s: &mut String, key: &str, n: &Note) {
            let mut sb = n.salt.to_bytes();
            s.push_str(&format!("{key}={},{},{},{},{},{}\n", n.asset, n.amount, hex::encode(&sb), n.leaf, n.spent as u8, n.confirmed as u8));
            zeroize_bytes(&mut sb);
        }
        let mut s = String::new();
        // v2 splits canonical replay state from speculative state and
        // adds the pending quarantine. Canonical nullifiers persist as
        // one concatenated blob (never one line per nullifier, see B-4)
        // so a reload keeps canonical replay protection; v1 files stay
        // loadable below.
        s.push_str("version=2\n");
        s.push_str(&format!("network={}\nseed={}\nshield_nonce={}\n", self.network.tag_byte(), hex::encode(&self.seed), self.shield_nonce));
        s.push_str(&format!("canonical_leaf_len={}\ncanon_nullifiers_known={}\n", self.canonical_leaf_len, self.canonical_nullifiers_known as u8));
        if !self.canonical_nullifiers.is_empty() { let mut blob = String::with_capacity(self.canonical_nullifiers.len()*64); for nf in &self.canonical_nullifiers { blob.push_str(&hex::encode(nf)); } s.push_str(&format!("canon_nullifiers={blob}\n")); }
        for l in &self.leaves { s.push_str(&format!("leaf={}\n", hex::encode(l))); }
        for n in &self.notes { note_line(&mut s, "note", n); }
        for l in &self.pending_leaves { s.push_str(&format!("pending_leaf={}\n", hex::encode(l))); }
        for n in &self.pending_notes { note_line(&mut s, "pending_note", n); }
        for nf in &self.speculative_nullifiers { s.push_str(&format!("spec_nullifier={}\n", hex::encode(nf))); }
        for (from, nonce) in &self.speculative_shield_auths { s.push_str(&format!("spec_shield={},{}\n", hex::encode(from), nonce)); }
        for (from, next) in &self.canonical_next_shield_nonces { s.push_str(&format!("next_shield_nonce={},{}\n", hex::encode(from), next)); }
        for ((from, nonce), cms) in &self.canonical_shield_outputs { s.push_str(&format!("shield_output={},{},{},{}\n", hex::encode(from), nonce, hex::encode(&cms[0]), hex::encode(&cms[1]))); }
        s
    }
    pub(crate) fn parse_plaintext(text: &str) -> SResult<Wallet> {
        fn parse_note(v: &str) -> SResult<Note> {
            let p: Vec<&str> = v.split(',').collect();
            if p.len() != 5 && p.len() != 6 { return Err("bad note".into()); }
            let mut sb = hex::decode(p[2]).map_err(|_| "bad salt")?;
            let arr = <[u8; 32]>::try_from(&sb[..]).map_err(|_| "bad salt");
            zeroize_bytes(&mut sb);
            let mut salt_arr = arr?;
            let salt = StarkDigest::from_bytes(&salt_arr).map_err(|_| "non-canonical salt");
            zeroize_bytes(&mut salt_arr);
            // Legacy 5-field notes predate the confirmed bit; treat them as
            // previously observed so a vanished confirmed note still fails closed.
            // A present confirmed field must be exactly 0 or 1.
            let confirmed = match p.get(5) {
                None => true,
                Some(&"0") => false,
                Some(&"1") => true,
                Some(_) => return Err("bad note confirmed flag".into()),
            };
            Ok(Note { asset: p[0].parse().map_err(|_| "bad note")?,
                amount: p[1].parse().map_err(|_| "bad note")?,
                salt: salt?,
                leaf: p[3].parse().map_err(|_| "bad note")?, spent: p[4] == "1",
                confirmed })
        }
        fn parse_acct_nonce(v: &str, what: &str) -> SResult<([u8; 33], u64)> {
            let (acct, n) = v.split_once(',').ok_or_else(|| format!("bad {what}"))?;
            let b = hex::decode(acct).map_err(|_| format!("bad {what}"))?;
            Ok((<[u8; 33]>::try_from(&b[..]).map_err(|_| format!("bad {what}"))?,
                n.parse().map_err(|_| format!("bad {what}"))?))
        }
        let (mut network, mut seed, mut nonce) = (None, None, 0u64);
        let (mut leaves, mut notes) = (Vec::new(), Vec::new());
        let (mut pending_leaves, mut pending_notes) = (Vec::new(), Vec::new());
        let mut speculative_nullifiers = std::collections::BTreeSet::new();
        let mut speculative_shield_auths = std::collections::BTreeSet::new();
        let mut canonical_next_shield_nonces = std::collections::BTreeMap::new();
        let mut canonical_shield_outputs = std::collections::BTreeMap::new();
        let (mut canonical_leaf_len, mut canon_known) = (0usize, None::<bool>);
        let (mut canon_seen, mut canonical_nullifiers) = (false, std::collections::BTreeSet::new());
        for line in text.lines() {
            let (k, v) = line.split_once('=').ok_or("corrupt wallet line")?;
            match k {
                "version" => if v != "1" && v != "2" { return Err("unsupported wallet version".into()); },
                "network" => network = LedgerNetwork::from_tag_byte(v.parse().map_err(|_| "bad network")?),
                "seed" => {
                    let mut b = hex::decode(v).map_err(|_| "bad seed")?;
                    let arr = <[u8; 32]>::try_from(&b[..]).map_err(|_| "bad seed");
                    zeroize_bytes(&mut b);
                    seed = Some(arr?);
                }
                "shield_nonce" => nonce = v.parse().map_err(|_| "bad nonce")?,
                "leaf" => { let b = hex::decode(v).map_err(|_| "bad leaf")?; leaves.push(<[u8; 32]>::try_from(&b[..]).map_err(|_| "bad leaf")?); }
                "pending_leaf" => { let b = hex::decode(v).map_err(|_| "bad pending leaf")?; pending_leaves.push(<[u8; 32]>::try_from(&b[..]).map_err(|_| "bad pending leaf")?); }
                "note" => notes.push(parse_note(v)?),
                "pending_note" => pending_notes.push(parse_note(v)?),
                // v1 mixed canonical and speculative entries in one list;
                // load them as speculative (still replay-blocking, and
                // replaced by the next canonical sync).
                "seen_nullifier" | "spec_nullifier" => { let b = hex::decode(v).map_err(|_| "bad seen nullifier")?; speculative_nullifiers.insert(<[u8; 32]>::try_from(&b[..]).map_err(|_| "bad seen nullifier")?); }
                "seen_shield" | "spec_shield" => { speculative_shield_auths.insert(parse_acct_nonce(v, "seen shield")?); }
                "canonical_leaf_len" => canonical_leaf_len = v.parse().map_err(|_| "bad canonical leaf len")?,
                "canon_nullifiers_known" => canon_known = Some(match v { "0" => false, "1" => true, _ => return Err("bad canon_nullifiers_known flag".into()) }),
                "canon_nullifiers" => { canon_seen = true; let b = hex::decode(v).map_err(|_| "bad canon nullifiers")?; if b.len() % 32 != 0 { return Err("bad canon nullifiers".into()); } for c in b.chunks_exact(32) { canonical_nullifiers.insert(<[u8; 32]>::try_from(c).map_err(|_| "bad canon nullifiers")?); } },
                "next_shield_nonce" => { let (acct, next) = parse_acct_nonce(v, "next shield nonce")?; canonical_next_shield_nonces.insert(acct, next); }
                "shield_output" => { let p: Vec<&str> = v.split(',').collect(); if p.len() != 4 { return Err("bad shield output".into()); } let acct_b = hex::decode(p[0]).map_err(|_| "bad shield output")?; let acct = <[u8; 33]>::try_from(&acct_b[..]).map_err(|_| "bad shield output")?; let nonce: u64 = p[1].parse().map_err(|_| "bad shield output")?; let c0 = hex::decode(p[2]).map_err(|_| "bad shield output")?; let c1 = hex::decode(p[3]).map_err(|_| "bad shield output")?; canonical_shield_outputs.insert((acct, nonce), [<[u8; 32]>::try_from(&c0[..]).map_err(|_| "bad shield output")?, <[u8; 32]>::try_from(&c1[..]).map_err(|_| "bad shield output")?]); }
                _ => return Err(format!("unknown wallet key {k}")),
            }
        }
        if canonical_leaf_len > leaves.len() { return Err("bad canonical leaf len".into()); }
        let terminal_drain_mode = (leaves.len() as u64) > NOTE_TREE_CAPACITY - 2;
        let mut seed_val = seed.ok_or("wallet missing seed")?;
        let mut w = Wallet {
            network: network.ok_or("wallet missing network")?,
            seed: seed_val,
            shield_nonce: nonce,
            leaves,
            notes,
            terminal_drain_mode,
            canonical_nullifiers,
            canonical_leaf_len,
            canonical_nullifiers_known: canon_known.unwrap_or(canon_seen),
            speculative_nullifiers,
            canonical_next_shield_nonces,
            canonical_shield_outputs,
            speculative_shield_auths,
            pending_leaves,
            pending_notes,
            scan_root_cache: None,
        };
        // The persisted per-note `spent` flag can lag the canonical set
        // (e.g. a note imported after its spend became canonical). The
        // canonical set is authoritative on reload: never let a file
        // with `spent=0` resurrect a canonically spent note.
        w.refresh_spent_from_canonical();
        zeroize_bytes(&mut seed_val);
        Ok(w)
    }
    pub fn save(&self, path: &Path) -> SResult<()> {
        let mut bytes = self.serialize_plaintext().into_bytes();
        let res = write_secret_file(path, &bytes);
        zeroize_bytes(&mut bytes);
        res
    }
    pub fn load(path: &Path) -> SResult<Wallet> {
        let mut raw = fs::read(path).map_err(|e| format!("read wallet: {e}"))?;
        if raw.starts_with(&hardening::WALLET_ENC_MAGIC) {
            zeroize_bytes(&mut raw);
            return Err("wallet file is encrypted (MCPW1) — use Wallet::load_encrypted with passphrase".into());
        }
        let text = match String::from_utf8(raw) {
            Ok(t) => t,
            Err(e) => {
                let mut bad = e.into_bytes();
                zeroize_bytes(&mut bad);
                return Err("wallet file is not valid UTF-8".to_string());
            }
        };
        let res = Self::parse_plaintext(&text);
        let mut raw_text = text.into_bytes();
        zeroize_bytes(&mut raw_text);
        res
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
/// distinct recipient note and a writable output file path. A send
/// that creates a recipient note without `--out` fails closed:
/// encrypted memos are not populated, so the recipient salt exists
/// only in the exported packet and dropping it would burn the funds.
pub fn validate_packet_out(has_recipient_note: bool, out_path: Option<&Path>) -> SResult<()> {
    if has_recipient_note && out_path.is_none() {
        return Err(
            "sending to another private address requires --out <packet>: without it the recipient note salt is lost and the funds are burned"
                .into(),
        );
    }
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

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    )
))]
const O_NOFOLLOW_FLAG: i32 = 0o100_000;

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    ))
))]
const O_NOFOLLOW_FLAG: i32 = 0o400_000;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
const O_NOFOLLOW_FLAG: i32 = 0x0100;

#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))
))]
const O_NOFOLLOW_FLAG: i32 = 0;

/// Open an existing regular file for reading without following a final-component symlink.
pub fn open_nofollow_read(path: &Path) -> SResult<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        if O_NOFOLLOW_FLAG == 0 {
            return Err("O_NOFOLLOW unavailable on this Unix target (fail closed)".into());
        }
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(O_NOFOLLOW_FLAG);
    }
    let f = opts
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("stat {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    Ok(f)
}

/// Atomically create a brand-new `0o600` secret file (refusing symlinks and existing files)
/// and write `chunks` sequentially with zero heap reallocation.
pub fn write_secret_file_new(path: &Path, chunks: &[&[u8]]) -> SResult<()> {
    use std::io::Write;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        if O_NOFOLLOW_FLAG == 0 {
            return Err("O_NOFOLLOW unavailable on this Unix target (fail closed)".into());
        }
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(O_NOFOLLOW_FLAG);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("create secret file {}: {e}", path.display()))?;
    for c in chunks {
        f.write_all(c)
            .map_err(|e| format!("write secret file {}: {e}", path.display()))?;
    }
    f.sync_all()
        .map_err(|e| format!("sync secret file {}: {e}", path.display()))?;
    Ok(())
}

/// Stage `bytes` into a unique temp file in the destination directory (`O_NOFOLLOW`, `create_new`,
/// `sync_all`) and return the temp path for subsequent atomic `rename`.
pub fn stage_output_file(dest: &Path, bytes: &[u8]) -> SResult<std::path::PathBuf> {
    use std::io::Write;
    let parent = match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let mut nonce = [0u8; 8];
    fill_os_random(&mut nonce);
    let tmp = parent.join(format!(
        ".mcpt-tmp-{}-{}",
        std::process::id(),
        hex::encode(&nonce)
    ));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        if O_NOFOLLOW_FLAG == 0 {
            return Err("O_NOFOLLOW unavailable on this Unix target (fail closed)".into());
        }
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(O_NOFOLLOW_FLAG);
    }
    let mut f = opts
        .open(&tmp)
        .map_err(|e| format!("stage {}: {e}", dest.display()))?;
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(format!("write staged {}: {e}", dest.display()));
    }
    Ok(tmp)
}

/// Atomically write `bytes` to `dest` via same-directory staging temp file + `rename`.
pub fn atomic_write_file(dest: &Path, bytes: &[u8]) -> SResult<()> {
    let tmp = stage_output_file(dest, bytes)?;
    if let Err(e) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("rename {} into place: {e}", dest.display()));
    }
    Ok(())
}

pub fn write_secret_file(path: &Path, bytes: &[u8]) -> SResult<()> {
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

#[derive(Clone)]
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
        // Pick largest unspent notes first so early dust notes never block
        // a 2-input transfer or unshield.
        let mut candidates: Vec<(usize, u64)> = self
            .notes
            .iter()
            .enumerate()
            .filter(|(_, n)| !n.spent && n.asset == asset && n.amount > 0)
            .map(|(i, n)| (i, n.amount))
            .collect();
        candidates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let mut picked = Vec::new();
        let mut total = 0u64;
        for (i, amt) in candidates {
            picked.push(i);
            total = total.checked_add(amt).ok_or("note selection overflow")?;
            if total >= need || picked.len() == 2 {
                break;
            }
        }
        if total < need {
            return Err(format!(
                "insufficient 2-note private balance for asset {asset}: best 2 notes hold {total}, need {need} (use full-drain exit for 3+ fragmented notes)"
            ));
        }
        Ok(picked)
    }
    pub(crate) fn select_in_set(
        &self,
        asset: u32,
        need: u64,
        allowed_commitments: &std::collections::BTreeSet<[u8; 32]>,
    ) -> SResult<Vec<usize>> {
        let my_pk = self.stark_keypair().1;
        let mut candidates: Vec<(usize, u64)> = self
            .notes
            .iter()
            .enumerate()
            .filter(|(_, n)| {
                if n.spent || n.asset != asset || n.amount == 0 {
                    return false;
                }
                let cm = OutputNoteWitness {
                    amount: n.amount,
                    pk_hash: my_pk,
                    salt: n.salt,
                }
                .commitment(self.network, asset)
                .to_bytes();
                allowed_commitments.contains(&cm)
            })
            .map(|(i, n)| (i, n.amount))
            .collect();
        candidates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let mut picked = Vec::new();
        let mut total = 0u64;
        for (i, amt) in candidates {
            picked.push(i);
            total = total.checked_add(amt).ok_or("note selection overflow")?;
            if total >= need || picked.len() == 2 {
                break;
            }
        }
        if total < need {
            return Err(format!(
                "insufficient 2-note association-set balance for asset {asset}: best 2 clean notes hold {total}, need {need}"
            ));
        }
        Ok(picked)
    }
    pub(crate) fn prepare_with_inputs_and_witness(
        &self,
        mode: PrivateDeltaMode,
        asset: u32,
        amount: u64,
        to_pk: Option<StarkDigest>,
        unshield_to: Option<[u8; 33]>,
        explicit_inputs: Option<&[usize]>,
    ) -> SResult<(Prepared, TransferWitness)> {
        if self.network == LedgerNetwork::Mainnet { return Err("mainnet refused".into()); }
        if amount == 0 { return Err("amount must be positive".into()); }
        let net = self.network;
        let (sk, my_pk) = self.stark_keypair();
        let tree = self.tree();
        let root = tree.root().to_bytes();
        let dummy = |w: &Wallet| InputNoteWitness::dummy(random_digest(w.network), random_digest(w.network));
        let (inputs, spent, in_total): ([InputNoteWitness; 2], Vec<usize>, u64) = match mode {
            PrivateDeltaMode::Shield => ([dummy(self), dummy(self)], Vec::new(), 0),
            _ => {
                let idx: Vec<usize> = match explicit_inputs {
                    Some(slice) => {
                        if slice.is_empty() || slice.len() > 2 {
                            return Err("explicit input selection must contain 1 or 2 notes".into());
                        }
                        if slice.len() == 2 && slice[0] == slice[1] {
                            return Err("duplicate note index in explicit selection".into());
                        }
                        slice.to_vec()
                    }
                    None => self.select(asset, amount)?,
                };
                let mut ins = Vec::new();
                let mut tot = 0u64;
                for &i in &idx {
                    let n = self.notes.get(i).ok_or("note index out of bounds")?;
                    if n.spent || n.asset != asset || n.amount == 0 {
                        return Err(format!("note {i} is not an unspent positive note for asset {asset}"));
                    }
                    tot = tot.checked_add(n.amount).ok_or("input sum overflow")?;
                    let (bits, sibs) = tree.path(n.leaf);
                    ins.push(InputNoteWitness { is_dummy: false, amount: n.amount, secret_key: sk, salt: n.salt, path_bits: bits, siblings: sibs });
                }
                if tot < amount {
                    return Err(format!("selected notes hold {tot}, need {amount}"));
                }
                while ins.len() < 2 { ins.push(dummy(self)); }
                ([ins[0].clone(), ins[1].clone()], idx, tot)
            }
        };
        let salt0 = random_digest(net); let salt1 = random_digest(net);
        let (outputs, own, recipient_salt, bound, delta, self_recovery): (
            [OutputNoteWitness; 2],
            Vec<(u64, StarkDigest)>,
            Option<StarkDigest>,
            Option<[u8; 33]>,
            u64,
            Vec<(u8, u64, StarkDigest)>,
        ) = match mode {
            PrivateDeltaMode::Shield => {
                let pk = to_pk.unwrap_or(my_pk); let mine = pk == my_pk;
                ([OutputNoteWitness { amount, pk_hash: pk, salt: salt0 },
                  OutputNoteWitness { amount: 0, pk_hash: my_pk, salt: salt1 }],
                 if mine { vec![(amount, salt0), (0, salt1)] } else { vec![(0, salt1)] },
                 if mine { None } else { Some(salt0) },
                 Some(self.btc_key()?.compressed_pubkey()), amount,
                 if mine { vec![(0, amount, salt0)] } else { Vec::new() }) }
            PrivateDeltaMode::Transfer => {
                let pk = to_pk.ok_or("transfer needs a recipient")?; let mine = pk == my_pk;
                let change = in_total - amount;
                let mut self_rec = Vec::new();
                if mine {
                    self_rec.push((0, amount, salt0));
                }
                if change > 0 {
                    self_rec.push((1, change, salt1));
                }
                ([OutputNoteWitness { amount, pk_hash: pk, salt: salt0 },
                  OutputNoteWitness { amount: change, pk_hash: my_pk, salt: salt1 }],
                 if mine { vec![(amount, salt0), (change, salt1)] } else { vec![(change, salt1)] },
                 if mine { None } else { Some(salt0) }, None, 0, self_rec) }
            PrivateDeltaMode::Unshield => {
                let change = in_total - amount;
                let bound_to = unshield_to.ok_or("unshield needs a bound account pubkey")?;
                if self.is_terminal_drain_mode() {
                    if change > 0 {
                        return Err(
                            "terminal drain mode requires full-note Unshield (change == 0); use full-drain exit"
                                .into(),
                        );
                    }
                    // Consensus terminal-drain outputs are canonical zero-value
                    // commitments bound to each input's nullifier (`pk_hash = 0`,
                    // `salt = nf`), proving change == 0 without inserting leaves.
                    let nf0 = inputs[0].nullifier(net, asset);
                    let nf1 = inputs[1].nullifier(net, asset);
                    (
                        [
                            OutputNoteWitness {
                                amount: 0,
                                pk_hash: StarkDigest::zero(),
                                salt: nf0,
                            },
                            OutputNoteWitness {
                                amount: 0,
                                pk_hash: StarkDigest::zero(),
                                salt: nf1,
                            },
                        ],
                        Vec::new(),
                        None,
                        Some(bound_to),
                        amount,
                        Vec::new(),
                    )
                } else {
                    let self_rec = if change > 0 { vec![(0, change, salt0)] } else { Vec::new() };
                    (
                        [
                            OutputNoteWitness { amount: change, pk_hash: my_pk, salt: salt0 },
                            OutputNoteWitness { amount: 0, pk_hash: my_pk, salt: salt1 },
                        ],
                        vec![(change, salt0), (0, salt1)],
                        None,
                        Some(bound_to),
                        amount,
                        self_rec,
                    )
                }
            }
        };
        let witness = TransferWitness { inputs, outputs };
        let (stmt, proof) = prove_private_transfer(net, asset, mode, delta, bound, root, &witness)
            .map_err(|e| format!("proving failed: {e:?}"))?;
        let mut encrypted_memos = Vec::with_capacity(self_recovery.len() * exit_recovery::SELF_RECOVERY_MEMO_LEN);
        for (slot, note_amt, note_salt) in self_recovery {
            encrypted_memos.extend_from_slice(&exit_recovery::encrypt_self_recovery_memo(
                net,
                &self.seed,
                slot,
                asset,
                note_amt,
                &note_salt,
                &stmt.new_commitments[slot as usize],
            ));
        }
        let shield_auth = if mode == PrivateDeltaMode::Shield {
            let key = self.btc_key()?; let from = key.compressed_pubkey();
            let msg = shield_signing_bytes(net, &from, asset, delta, self.shield_nonce, &stmt.new_commitments);
            let der = key.sign_ecdsa_der(&sha256(&msg));
            Some(ShieldAuth { from, nonce: self.shield_nonce, signature: der_to_compact(&der)? })
        } else { None };
        let prepared = Prepared {
            pt: PrivateTransfer { statement: stmt, shield_auth, stark_proof: proof, encrypted_memos },
            spent,
            own_notes: own,
            recipient_amount: amount,
            recipient_salt,
            shield: mode == PrivateDeltaMode::Shield,
        };
        Ok((prepared, witness))
    }
    fn prepare_with_inputs(
        &self,
        mode: PrivateDeltaMode,
        asset: u32,
        amount: u64,
        to_pk: Option<StarkDigest>,
        unshield_to: Option<[u8; 33]>,
        explicit_inputs: Option<&[usize]>,
    ) -> SResult<Prepared> {
        Ok(self.prepare_with_inputs_and_witness(mode, asset, amount, to_pk, unshield_to, explicit_inputs)?.0)
    }
    pub(crate) fn prepare(
        &self,
        mode: PrivateDeltaMode,
        asset: u32,
        amount: u64,
        to: Option<StarkDigest>,
        unshield_to: Option<[u8; 33]>,
    ) -> SResult<Prepared> {
        self.prepare_with_inputs(mode, asset, amount, to, unshield_to, None)
    }
    pub fn prepare_shield(&self, asset: u32, amount: u64, to: Option<StarkDigest>) -> SResult<Prepared> {
        self.prepare_with_inputs(PrivateDeltaMode::Shield, asset, amount, to, None, None)
    }
    pub fn prepare_transfer(&self, asset: u32, amount: u64, to: StarkDigest) -> SResult<Prepared> {
        self.prepare_with_inputs(PrivateDeltaMode::Transfer, asset, amount, Some(to), None, None)
    }
    pub fn prepare_unshield(&self, asset: u32, amount: u64, to: [u8; 33]) -> SResult<Prepared> {
        self.prepare_with_inputs(PrivateDeltaMode::Unshield, asset, amount, None, Some(to), None)
    }
    pub fn prepare_unshield_with_poi(
        &self,
        asset: u32,
        amount: u64,
        to: [u8; 33],
        asp: &innocence::AssociationSetManifest,
        expected_asp_pubkey: &[u8; 32],
        now_unix: u64,
    ) -> SResult<(Prepared, innocence::ProofOfInnocence)> {
        innocence::prepare_spend_with_poi(
            self,
            PrivateDeltaMode::Unshield,
            asset,
            amount,
            None,
            Some(to),
            asp,
            expected_asp_pubkey,
            now_unix,
        )
    }
    pub fn prepare_transfer_with_poi(
        &self,
        asset: u32,
        amount: u64,
        to: StarkDigest,
        asp: &innocence::AssociationSetManifest,
        expected_asp_pubkey: &[u8; 32],
        now_unix: u64,
    ) -> SResult<(Prepared, innocence::ProofOfInnocence)> {
        innocence::prepare_spend_with_poi(
            self,
            PrivateDeltaMode::Transfer,
            asset,
            amount,
            Some(to),
            None,
            asp,
            expected_asp_pubkey,
            now_unix,
        )
    }
    pub fn prepare_unshield_exact_notes(
        &self,
        asset: u32,
        note_indices: &[usize],
        amount: u64,
        to: [u8; 33],
    ) -> SResult<Prepared> {
        self.prepare_with_inputs(
            PrivateDeltaMode::Unshield,
            asset,
            amount,
            None,
            Some(to),
            Some(note_indices),
        )
    }
    pub fn sync_from_wal(&mut self, wal_bytes: &[u8]) -> SResult<exit_recovery::WalSyncSummary> {
        exit_recovery::sync_wallet_from_wal(self, wal_bytes)
    }
    pub fn recover_from_seed_and_wires(
        network: LedgerNetwork,
        seed: [u8; 32],
        onchain_wires: &[Vec<u8>],
    ) -> SResult<Wallet> {
        exit_recovery::recover_wallet_from_seed_and_wires(network, seed, onchain_wires)
    }
    pub fn prepare_full_drain_unshields(&self, asset: u32, to: [u8; 33]) -> SResult<Vec<Prepared>> {
        exit_recovery::prepare_full_drain_unshields(self, asset, to)
    }
    /// Advance wallet state for a prepared transfer. Call only when
    /// the built transaction will be submitted; there is no reorg
    /// tracking in this first sender.
    pub(crate) fn reindex_pending_after_leaves_growth(&mut self, old_len: usize) {
        if self.leaves.len() > old_len {
            let d = self.leaves.len() - old_len;
            // A pending note's `leaf` is a virtual index into
            // `leaves ++ pending_leaves`. Only notes pointing into the
            // pending region (`leaf >= old_len`) shift when `leaves`
            // grows; a pending note pointing into `leaves` itself (a
            // pair already in `leaves` but beyond `canonical_leaf_len`)
            // keeps its absolute leaf index.
            for n in &mut self.pending_notes {
                if n.leaf >= old_len {
                    n.leaf = n.leaf.saturating_add(d);
                }
            }
            self.scan_root_cache = None;
        }
    }
    pub fn apply_prepared(&mut self, p: &Prepared) {
        self.record_seen_transfer(&p.pt);
        for &i in &p.spent { self.notes[i].spent = true; }
        let terminal_drain =
            p.pt.statement.mode == PrivateDeltaMode::Unshield && self.is_terminal_drain_mode();
        if !terminal_drain {
            let first_leaf = self.leaves.len();
            for cm in &p.pt.statement.new_commitments { self.leaves.push(*cm); }
            self.reindex_pending_after_leaves_growth(first_leaf);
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
                    self.notes.push(Note { asset, amount: *amt, salt: *salt, leaf: first_leaf + j, spent: false, confirmed: false });
                } }
            }
            if (self.leaves.len() as u64) > NOTE_TREE_CAPACITY - 2 {
                self.terminal_drain_mode = true;
            }
        }
        if p.shield {
            if let Some(auth) = &p.pt.shield_auth { self.canonical_shield_outputs.insert((auth.from, auth.nonce), p.pt.statement.new_commitments); }
            self.shield_nonce += 1;
        }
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
        let old_len = self.leaves.len();
        let canonical_leaf_len = self.canonical_leaf_len;
        let mut view = self.to_view_state()?;
        mastercoin_private_view::import_note_packet(&mut view, text, false)?;
        self.apply_view_state(&view);
        // Imported leaves are not canonical evidence: they must never
        // advance the canonical prefix, or a later scan could treat an
        // unfunded pair sitting in them as confirmed.
        self.canonical_leaf_len = canonical_leaf_len;
        self.refresh_spent_from_canonical();
        self.reindex_pending_after_leaves_growth(old_len);
        Ok(())
    }

    pub(crate) fn to_view_state(&self) -> SResult<mastercoin_private_view::PrivateViewState> {
        let mut view = mastercoin_private_view::PrivateViewState::from_seed(self.network, self.seed)?;
        view.leaves = self.leaves.clone();
        view.notes = self
            .notes
            .iter()
            .map(|n| mastercoin_private_view::PrivateNote {
                asset: n.asset,
                amount: n.amount,
                salt: n.salt,
                leaf: n.leaf,
                spent: n.spent,
                confirmed: n.confirmed,
            })
            .collect();
        view.terminal_drain_mode = self.terminal_drain_mode;
        Ok(view)
    }

    pub(crate) fn apply_view_state(&mut self, view: &mastercoin_private_view::PrivateViewState) {
        self.leaves = view.leaves.clone();
        self.notes = view
            .notes
            .iter()
            .map(|n| Note {
                asset: n.asset,
                amount: n.amount,
                salt: n.salt,
                leaf: n.leaf,
                spent: n.spent,
                confirmed: n.confirmed,
            })
            .collect();
        self.terminal_drain_mode = view.terminal_drain_mode;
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

    #[test]
    fn seed_only_recovery_and_full_drain_exit_across_fragmented_notes_and_other_users() {
        let net = LedgerNetwork::Regtest;
        let mut pool = mastercoin_consensus_ffi::Pool::new(net);
        let mut onchain_wires: Vec<Vec<u8>> = Vec::new();

        let mut alice = Wallet::generate(net);
        let alice_seed = *alice.seed_bytes();
        let mut bob = Wallet::generate(net);

        // Alice shields 3 separate notes (10, 20, 30 MSC = 60 MSC total), with Bob
        // shielding in between so Alice's local tree and indices are interleaved.
        let mut dep_seq = 1u8;
        let next_dep = |seq: &mut u8| {
            let mut id = [0u8; 36];
            id[0] = *seq;
            *seq += 1;
            Some(id)
        };

        // 1) Alice shields 10
        let a1 = alice.prepare_shield(ASSET_MSC, 10, None).expect("a1");
        let w = wire_of(net, &a1.pt);
        assert_eq!(pool.apply_wire(&w, next_dep(&mut dep_seq)), 0);
        alice.apply_prepared(&a1);
        onchain_wires.push(w);

        // 2) Bob syncs from WAL and shields 50
        bob.sync_from_wal(&pool.snapshot()).expect("bob sync 1");
        let b1 = bob.prepare_shield(ASSET_MSC, 50, None).expect("b1");
        let w = wire_of(net, &b1.pt);
        assert_eq!(pool.apply_wire(&w, next_dep(&mut dep_seq)), 0);
        bob.apply_prepared(&b1);
        onchain_wires.push(w);

        // 3) Alice syncs from WAL, shields 20, then shields 30
        alice.sync_from_wal(&pool.snapshot()).expect("alice sync");
        let a2 = alice.prepare_shield(ASSET_MSC, 20, None).expect("a2");
        let w = wire_of(net, &a2.pt);
        assert_eq!(pool.apply_wire(&w, next_dep(&mut dep_seq)), 0);
        alice.apply_prepared(&a2);
        onchain_wires.push(w);

        let a3 = alice.prepare_shield(ASSET_MSC, 30, None).expect("a3");
        let w = wire_of(net, &a3.pt);
        assert_eq!(pool.apply_wire(&w, next_dep(&mut dep_seq)), 0);
        alice.apply_prepared(&a3);
        onchain_wires.push(w);

        // 4) Alice does a self-transfer of 15 from her largest note (30 -> 15 + 15 change),
        // leaving 4 unspent notes (10, 20, 15, 15 = 60 total) so both MCSR1 slots are exercised.
        let a4 = alice
            .prepare_transfer(ASSET_MSC, 15, alice.stark_keypair().1)
            .expect("alice self-transfer");
        let w = wire_of(net, &a4.pt);
        assert_eq!(pool.apply_wire(&w, None), 0);
        alice.apply_prepared(&a4);
        onchain_wires.push(w);

        assert_eq!(pool.shielded_supply(ASSET_MSC), 110);

        // 5) Simulate total local wallet loss: recover Alice strictly from her 32-byte seed
        // + public on-chain MCPT wires!
        let recovered =
            Wallet::recover_from_seed_and_wires(net, alice_seed, &onchain_wires).expect("recover");
        assert_eq!(recovered.unspent_balance(ASSET_MSC), 60);
        assert_eq!(recovered.shield_nonce, 3);
        assert_eq!(recovered.leaves.as_slice(), pool.note_leaves());

        // 6) Full-drain exit: drains ALL 4 fragmented notes in 2 zero-change batches (60 total).
        let exit_pk = recovered.btc_key().expect("btc key").compressed_pubkey();
        let batches = recovered
            .prepare_full_drain_unshields(ASSET_MSC, exit_pk)
            .expect("full drain plan");
        assert_eq!(batches.len(), 2, "4 notes must drain in 2 zero-change 2-in batches");
        let mut exited_total = 0u64;
        for b in &batches {
            let w = wire_of(net, &b.pt);
            assert_eq!(pool.apply_wire(&w, None), 0, "pool must accept every drain batch");
            exited_total += b.pt.statement.delta_amount;
        }
        assert_eq!(exited_total, 60);
        assert_eq!(pool.shielded_supply(ASSET_MSC), 50, "only Bob's 50 remains shielded");

        // 7) Bob syncs from the updated WAL and cleanly exits his 50 too.
        let summary = bob.sync_from_wal(&pool.snapshot()).expect("bob final sync");
        assert_eq!(summary.unspent_notes, 1);
        let bob_exit = bob
            .prepare_unshield(ASSET_MSC, 50, bob.btc_key().unwrap().compressed_pubkey())
            .expect("bob unshield");
        assert_eq!(pool.apply_wire(&wire_of(net, &bob_exit.pt), None), 0);
        assert_eq!(pool.shielded_supply(ASSET_MSC), 0, "100% of shielded coins exited cleanly");
    }

    #[test]
    fn descending_note_selection_prevents_early_dust_from_blocking_unshield() {
        let net = LedgerNetwork::Regtest;
        let mut pool = mastercoin_consensus_ffi::Pool::new(net);
        let mut w = Wallet::generate(net);
        for (i, amt) in [1u64, 1, 50].into_iter().enumerate() {
            let p = w.prepare_shield(ASSET_MSC, amt, None).expect("shield");
            let mut dep = [0u8; 36];
            dep[0] = (i + 1) as u8;
            assert_eq!(pool.apply_wire(&wire_of(net, &p.pt), Some(dep)), 0);
            w.apply_prepared(&p);
        }
        // Previously failed because select() only checked the first two notes [1, 1].
        let un = w
            .prepare_unshield(ASSET_MSC, 50, w.btc_key().unwrap().compressed_pubkey())
            .expect("must pick the 50-unit note");
        assert_eq!(pool.apply_wire(&wire_of(net, &un.pt), None), 0);
        assert_eq!(pool.shielded_supply(ASSET_MSC), 2);
    }

    #[test]
    fn self_recovery_memo_rejects_wrong_seed_and_bit_flips() {
        let net = LedgerNetwork::Regtest;
        let alice_seed = [0x11u8; 32];
        let bob_seed = [0x22u8; 32];
        let salt = StarkDigest::from_bytes(&[0u8; 32]).unwrap();
        let cm = [0x33u8; 32];
        let memo = exit_recovery::encrypt_self_recovery_memo(net, &alice_seed, 0, 1, 42, &salt, &cm);
        assert_eq!(memo.len(), exit_recovery::SELF_RECOVERY_MEMO_LEN);

        // Correct seed + commitment decrypts.
        let rec = exit_recovery::decrypt_self_recovery_memo(net, &alice_seed, &memo, &cm)
            .expect("alice decrypts");
        assert_eq!(rec.amount, 42);
        assert_eq!(rec.asset, 1);

        // Wrong seed fails.
        assert!(exit_recovery::decrypt_self_recovery_memo(net, &bob_seed, &memo, &cm).is_none());
        // Wrong network fails.
        assert!(exit_recovery::decrypt_self_recovery_memo(
            LedgerNetwork::Signet,
            &alice_seed,
            &memo,
            &cm
        )
        .is_none());
        // Wrong commitment fails (prevents memo transplant).
        let mut wrong_cm = cm;
        wrong_cm[0] ^= 1;
        assert!(exit_recovery::decrypt_self_recovery_memo(net, &alice_seed, &memo, &wrong_cm).is_none());
        // Flipped ciphertext byte fails MAC.
        let mut tampered = memo.clone();
        tampered[25] ^= 0x80;
        assert!(exit_recovery::decrypt_self_recovery_memo(net, &alice_seed, &tampered, &cm).is_none());
    }

    #[test]
    fn terminal_drain_refuses_partial_unshield_and_drains_multi_batch_without_leaf_drift() {
        use mastercoin_ledger_core::PrivateProofVerifier;
        use mastercoin_stark::Plonky3PrivateVerifier;

        let net = LedgerNetwork::Regtest;
        let mut pool = mastercoin_consensus_ffi::Pool::new(net);
        let mut w = Wallet::generate(net);
        let exit_pk = w.btc_key().unwrap().compressed_pubkey();

        // Shield 3 fragmented notes (10 + 20 + 30 = 60 MSC).
        for (i, amt) in [10u64, 20, 30].into_iter().enumerate() {
            let p = w.prepare_shield(ASSET_MSC, amt, None).expect("shield");
            let mut dep = [0u8; 36];
            dep[0] = (i + 10) as u8;
            assert_eq!(pool.apply_wire(&wire_of(net, &p.pt), Some(dep)), 0);
            w.apply_prepared(&p);
        }
        let leaves_before = w.leaves.clone();
        let root_before = w.tree().root().to_bytes();

        // Enter terminal drain mode (full-tree state).
        w.terminal_drain_mode = true;
        assert!(w.is_terminal_drain_mode());

        // 1. Partial Unshield (change > 0) MUST be refused so change can never be burned!
        let partial_err = w.prepare_unshield(ASSET_MSC, 5, exit_pk);
        assert!(
            partial_err.is_err(),
            "partial Unshield must be refused in terminal drain mode"
        );

        // 2. Multi-batch full-drain exit across 3 notes (2 batches) MUST keep leaves
        //    and Merkle root 100% unchanged between batch 1 and batch 2, emit
        //    canonical zero-value terminal-drain commitments, and pass Plonky3 verification!
        let batches = w
            .prepare_full_drain_unshields(ASSET_MSC, exit_pk)
            .expect("multi-batch full drain in terminal drain mode");
        assert_eq!(batches.len(), 2);

        let mut total_drained = 0u64;
        for (idx, batch) in batches.iter().enumerate() {
            let st = &batch.pt.statement;
            assert_eq!(
                st.merkle_root, root_before,
                "batch {idx} must prove against the exact invariant full-tree root"
            );
            let exp0 = Plonky3PrivateVerifier
                .terminal_drain_zero_commitment(net, ASSET_MSC, &st.nullifiers[0])
                .expect("exp0");
            let exp1 = Plonky3PrivateVerifier
                .terminal_drain_zero_commitment(net, ASSET_MSC, &st.nullifiers[1])
                .expect("exp1");
            assert_eq!(st.new_commitments[0], exp0);
            assert_eq!(st.new_commitments[1], exp1);
            Plonky3PrivateVerifier
                .verify_private_transfer(net, st, &batch.pt.stark_proof)
                .expect("real Plonky3 STARK proof must verify");
            assert!(
                batch.pt.encrypted_memos.is_empty(),
                "zero-change terminal drain must emit no change recovery memo"
            );
            w.apply_prepared(batch);
            assert_eq!(
                w.leaves, leaves_before,
                "apply_prepared in terminal drain mode must NOT append leaves"
            );
            total_drained += st.delta_amount;
        }
        assert_eq!(total_drained, 60);
        assert_eq!(w.unspent_balance(ASSET_MSC), 0);
    }

    #[test]
    fn parse_private_pool_wal_input_handles_omnicored_dat_empty_and_tampered_checksum() {
        let net = LedgerNetwork::Regtest;
        let mut pool = mastercoin_consensus_ffi::Pool::new(net);
        let w = Wallet::generate(net);
        let p = w.prepare_shield(ASSET_MSC, 25, None).expect("shield");
        assert_eq!(pool.apply_wire(&wire_of(net, &p.pt), Some([0x55u8; 36])), 0);
        let raw_wal = pool.snapshot();
        assert!(!raw_wal.is_empty());

        // Helper matching src/omnicore/persistence.cpp: CHash256(line) reversed hex.
        let omnicored_hash = |line: &str| -> String {
            let mut h = sha256(&sha256(line.as_bytes()));
            h.reverse();
            hex::encode(&h)
        };

        // 1. Real omnicored non-empty privatepool-<blockhash>.dat (with CRLF & comment)
        let wal_hex = hex::encode(&raw_wal);
        let dat = format!("# omnicore privatepool\r\n{wal_hex}\r\n!{}\r\n", omnicored_hash(&wal_hex));
        let parsed = exit_recovery::parse_private_pool_wal_input(dat.as_bytes())
            .expect("must parse real omnicored privatepool.dat");
        assert_eq!(parsed, raw_wal);

        // 2. Real omnicored empty pool file: "-\n!<sha256d>\n"
        let empty_dat = format!("-\n!{}\n", omnicored_hash("-"));
        let parsed_empty = exit_recovery::parse_private_pool_wal_input(empty_dat.as_bytes())
            .expect("must parse empty omnicored privatepool.dat");
        assert!(parsed_empty.is_empty());

        // 3. Tampered checksum MUST fail closed!
        let mut bad_hash = omnicored_hash(&wal_hex);
        let flipped = if bad_hash.starts_with('0') { '1' } else { '0' };
        bad_hash.replace_range(0..1, &flipped.to_string());
        let tampered_dat = format!("{wal_hex}\n!{bad_hash}\n");
        assert!(
            exit_recovery::parse_private_pool_wal_input(tampered_dat.as_bytes()).is_err(),
            "tampered privatepool.dat checksum must fail closed"
        );

        // 4. Missing data line or extra data line MUST fail closed!
        let missing_line = format!("!{}\n", omnicored_hash("-"));
        assert!(exit_recovery::parse_private_pool_wal_input(missing_line.as_bytes()).is_err());
        let extra_line = format!("{wal_hex}\n{wal_hex}\n!{}\n", omnicored_hash(&wal_hex));
        assert!(exit_recovery::parse_private_pool_wal_input(extra_line.as_bytes()).is_err());

        // 5. Plain hex, plain "-", and raw binary WAL all remain supported.
        assert_eq!(
            exit_recovery::parse_private_pool_wal_input(wal_hex.as_bytes()).expect("plain hex"),
            raw_wal
        );
        assert!(exit_recovery::parse_private_pool_wal_input(b"-\n")
            .expect("plain dash")
            .is_empty());
        assert_eq!(
            exit_recovery::parse_private_pool_wal_input(&raw_wal).expect("raw binary"),
            raw_wal
        );
    }

    #[test]
    fn seed_recovery_deduplicates_duplicate_memos_and_rejects_replayed_nullifiers() {
        let net = LedgerNetwork::Regtest;
        let w = Wallet::generate(net);
        let seed = *w.seed_bytes();
        let mut p = w.prepare_shield(ASSET_MSC, 40, None).expect("shield");
        assert_eq!(p.pt.encrypted_memos.len(), exit_recovery::SELF_RECOVERY_MEMO_LEN);

        // Duplicate the valid 84-byte MCSR1 memo chunk inside encrypted_memos.
        let single_memo = p.pt.encrypted_memos.clone();
        p.pt.encrypted_memos.extend_from_slice(&single_memo);
        let dup_memo_wire = wire_of(net, &p.pt);

        // Recovery must deduplicate (leaf, commitment) and report exactly 40 (never 80!).
        let recovered = Wallet::recover_from_seed_and_wires(net, seed, &[dup_memo_wire.clone()])
            .expect("recover with duplicated memo");
        assert_eq!(recovered.unspent_balance(ASSET_MSC), 40);
        assert_eq!(recovered.notes.len(), 1);

        // Replaying the same wire (duplicate nullifiers) MUST fail closed!
        let replayed =
            Wallet::recover_from_seed_and_wires(net, seed, &[dup_memo_wire.clone(), dup_memo_wire]);
        assert!(
            replayed.is_err(),
            "replayed wire with duplicate nullifiers must be refused"
        );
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

        // Omitting --out is allowed only when there is no recipient
        // note. A recipient note without --out would drop the
        // recipient salt (encrypted memos are empty) and burn the
        // funds, so it must fail closed.
        assert!(validate_packet_out(false, None).is_ok());
        let err = validate_packet_out(true, None).unwrap_err();
        assert!(err.contains("--out"), "unexpected err: {err}");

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
        assert!(!bob.notes[0].confirmed);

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

    fn wallet_plaintext_with_note(confirmed_field: Option<&str>) -> String {
        let w = Wallet::from_seed(LedgerNetwork::Regtest, [0x5au8; 32]);
        let salt = hex::encode(&[0u8; 32]);
        let mut s = w.serialize_plaintext();
        match confirmed_field {
            Some(flag) => s.push_str(&format!("note=1,10,{salt},0,0,{flag}\n")),
            None => s.push_str(&format!("note=1,10,{salt},0,0\n")),
        }
        s
    }

    #[test]
    fn wallet_confirmed_flag_parses_strictly_as_zero_or_one() {
        let legacy = Wallet::parse_plaintext(&wallet_plaintext_with_note(None))
            .expect("legacy 5-field note");
        assert!(legacy.notes[0].confirmed, "legacy notes stay confirmed");

        let confirmed = Wallet::parse_plaintext(&wallet_plaintext_with_note(Some("1")))
            .expect("confirmed=1");
        assert!(confirmed.notes[0].confirmed);

        let unconfirmed = Wallet::parse_plaintext(&wallet_plaintext_with_note(Some("0")))
            .expect("confirmed=0");
        assert!(!unconfirmed.notes[0].confirmed);

        for garbage in ["x", "true", "2", ""] {
            let err = Wallet::parse_plaintext(&wallet_plaintext_with_note(Some(garbage)))
                .expect_err("garbage confirmed flag must be refused");
            assert!(
                err.contains("confirmed"),
                "garbage confirmed flag {garbage:?} should name the field, got: {err}"
            );
        }
    }

    #[test]
    fn imported_unlanded_note_does_not_wedge_sync_and_is_usable_before_sync() {
        let net = LedgerNetwork::Regtest;
        let mut pool = mastercoin_consensus_ffi::Pool::new(net);
        let mut alice = Wallet::generate(net);
        let mut bob = Wallet::generate(net);

        let shield = alice.prepare_shield(ASSET_MSC, 40, None).expect("alice shield");
        assert_eq!(pool.apply_wire(&wire_of(net, &shield.pt), Some([0x61u8; 36])), 0);
        alice.apply_prepared(&shield);
        alice.sync_from_wal(&pool.snapshot()).expect("alice sync after shield");

        let xfer = alice
            .prepare_transfer(ASSET_MSC, 15, bob.stark_keypair().1)
            .expect("alice transfer to bob");
        let packet = alice.packet(&xfer).expect("export packet");
        alice.apply_prepared(&xfer);

        bob.import_packet(&packet).expect("bob import");
        assert_eq!(bob.notes.len(), 1);
        assert!(!bob.notes[0].spent);
        assert!(
            !bob.notes[0].confirmed,
            "imported packet notes must start unconfirmed"
        );
        assert_eq!(bob.unspent_balance(ASSET_MSC), 15);
        let bob_spend = bob
            .prepare_transfer(ASSET_MSC, 15, bob.stark_keypair().1)
            .expect("freshly imported note must be locally spendable before sync");
        assert_eq!(bob_spend.pt.statement.delta_amount, 0);

        let pre_land = bob
            .sync_from_wal(&pool.snapshot())
            .expect("unlanded imported note must not wedge sync");
        assert_eq!(pre_land.unspent_notes, 0);
        assert!(
            bob.notes[0].spent,
            "absent unconfirmed import stays spent until it lands"
        );
        assert!(!bob.notes[0].confirmed);

        assert_eq!(pool.apply_wire(&wire_of(net, &xfer.pt), None), 0);
        let landed = bob
            .sync_from_wal(&pool.snapshot())
            .expect("landed import must sync");
        assert_eq!(landed.unspent_notes, 1);
        assert!(!bob.notes[0].spent);
        assert!(bob.notes[0].confirmed);
        assert_eq!(bob.unspent_balance(ASSET_MSC), 15);

        let exit = bob
            .prepare_unshield(ASSET_MSC, 15, bob.btc_key().unwrap().compressed_pubkey())
            .expect("confirmed imported note must unshield");
        assert_eq!(pool.apply_wire(&wire_of(net, &exit.pt), None), 0);
    }

    #[test]
    fn unified_private_addresses_v0_and_v1_roundtrip_and_refusals() {
        let cases = [
            (LedgerNetwork::Mainnet, "msc1", 63usize, 116usize),
            (LedgerNetwork::Signet, "smsc1", 64usize, 117usize),
            (LedgerNetwork::Testnet, "tmsc1", 64usize, 117usize),
            (LedgerNetwork::Regtest, "rmsc1", 64usize, 117usize),
        ];
        let mcqr_root = [0x42u8; 32];
        let mut generated = Vec::new();
        for (net, prefix, v0_len, v1_len) in cases {
            let w = Wallet::generate(net);
            let pk_hash = w.stark_keypair().1;

            let addr_v0 = w.private_address();
            assert!(
                addr_v0.starts_with(prefix),
                "{net:?} v0 {addr_v0} must start with {prefix}"
            );
            assert_eq!(addr_v0.len(), v0_len, "{net:?} v0 length");
            assert_eq!(decode_recipient(net, &addr_v0).expect("decode v0"), pk_hash);

            let addr_v1 = mastercoin_stark::encode_private_mcqr_address(
                net,
                &pk_hash,
                mastercoin_stark::McqrScheme::HashMerkleWotsSha256,
                &mcqr_root,
            )
            .expect("encode v1");
            assert!(
                addr_v1.starts_with(prefix),
                "{net:?} v1 {addr_v1} must start with {prefix}"
            );
            assert_eq!(addr_v1.len(), v1_len, "{net:?} v1 length");
            assert_eq!(decode_recipient(net, &addr_v1).expect("decode v1"), pk_hash);

            generated.push((net, addr_v0, addr_v1));
        }

        // All 12 ordered cross-network pairs refuse for both v0 and v1.
        for (minted, v0, v1) in &generated {
            for (presented, _, _, _) in cases {
                if presented != *minted {
                    assert!(
                        decode_recipient(presented, v0).is_err(),
                        "{minted:?} v0 must fail on {presented:?}"
                    );
                    assert!(
                        decode_recipient(presented, v1).is_err(),
                        "{minted:?} v1 must fail on {presented:?}"
                    );
                }
            }
        }

        // Legacy and internal pool prefixes fail closed.
        for legacy in [
            format!("smscp1{}", "q".repeat(59)),
            format!("mscp1{}", "q".repeat(59)),
            format!("tmscp1{}", "q".repeat(59)),
            format!("rmscp1{}", "q".repeat(59)),
            format!("mscq1{}", "q".repeat(59)),
            format!("mscpool1{}", "q".repeat(2007)),
        ] {
            assert!(
                decode_recipient(LedgerNetwork::Signet, &legacy).is_err(),
                "legacy/pool address {legacy} must be refused"
            );
        }
    }
}
