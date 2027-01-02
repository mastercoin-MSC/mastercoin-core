//! Production-hardening extensions for `mastercoin-private-sender` (#751):
//!
//! 1. **Passphrase-encrypted wallet persistence (`MCPW1`)**:
//!    `magic ("MCPW", 4 B) || version (1 B = 1) || kdf_rounds (u32 BE, 4 B) || salt (16 B) || mac (32 B) || ciphertext`
//!    Iterated domain-separated SHA3-256 KDF, SHAKE-256 stream XOR, constant-time
//!    SHA3-256 MAC, atomic `<path>.tmp` (`0600`) -> `sync_all()` -> rename, and
//!    volatile zeroization of all key/plaintext buffers.
//! 2. **On-chain encrypted note memos (`MCPM1`) + automatic chain scanner**:
//!    Packs up to 2 X25519-authenticated 117-byte memos (234 B <= `MAX_ENCRYPTED_MEMO_BYTES` = 512)
//!    inside `PrivateTransfer::encrypted_memos`, letting recipients discover notes
//!    directly from on-chain `PrivateTransfer` payloads without out-of-band packets.
//!    Every decrypted memo is cryptographically verified against `new_commitments[j]`.
//! 3. **Reorg-safe / crash-safe wallet reconciliation**:
//!    `Wallet::reconcile_chain_leaves` reconciles `leaves`, recomputes exact note
//!    nullifiers `H_nf(sk, cm)` to update `spent`, and prunes orphaned unconfirmed notes.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use mastercoin_ledger_core::{
    shield_signing_bytes, validate_canonical_digest, LedgerNetwork, PrivateDeltaMode,
    PrivateProofVerifier, PrivateTransfer, EMPTY_LEAF, MAX_ENCRYPTED_MEMO_BYTES,
    MAX_HISTORICAL_MERKLE_ROOTS, MAX_STARK_PROOF_BYTES, NOTE_TREE_CAPACITY, NOTE_TREE_DEPTH,
    NOTE_TREE_ENTRY_CAP,
};
use mastercoin_shielded::keccak::{sha3_256, shake256};
use mastercoin_shielded::pq_kem::{x25519, x25519_base};
use mastercoin_shielded::zeroize::{ct_eq_bytes, zeroize_bytes, SecretBytes};
use mastercoin_stark::poseidon2::{empty_subtree_hashes, hash_merkle_digest, hash_nullifier};
use mastercoin_stark::sha256::sha256;
use mastercoin_stark::{OutputNoteWitness, Plonky3PrivateVerifier, StarkDigest};

use crate::exit_recovery::{SELF_RECOVERY_MEMO_LEN, SELF_RECOVERY_MEMO_MAGIC};
use crate::{fill_os_random, Note, Prepared, SResult, Wallet};

/// Magic prefix for passphrase-encrypted `mastercoin-private-sender` wallet files.
pub const WALLET_ENC_MAGIC: [u8; 4] = *b"MCPW";
pub const WALLET_ENC_VERSION: u8 = 1;
pub const DEFAULT_KDF_ROUNDS: u32 = 100_000;
/// Upper bound on KDF rounds accepted when decrypting untrusted files (CPU DoS guard).
pub const MAX_KDF_ROUNDS: u32 = 5_000_000;
/// Upper bound on encrypted wallet payload. A full depth-20 tree is
/// `NOTE_TREE_CAPACITY` (2^20) leaves, and the v2 text format stores more
/// than the leaves: canonical and speculative nullifiers (64 hex chars
/// each), pending leaves, owned and pending notes, and shield-output
/// records. 96 MiB covered the leaves (~73.4 MB) but not a full tree plus
/// its canonical nullifier blob, so a legitimate large wallet could fail
/// to save. 2 GiB covers that worst case with headroom (see
/// `encrypted_wallet_cap_covers_full_tree_with_canonical_nullifiers`).
/// The cap is a read/write limit, not an allocation.
/// (The previous 8 MiB cap made saves fail at ~114k leaves, and at
/// ~55k once per-nullifier lines were also persisted.)
pub const MAX_WALLET_ENC_BYTES: usize = 2 * 1024 * 1024 * 1024;
pub const MIN_PASSPHRASE_LEN: usize = 8;

/// Magic prefix for one on-chain encrypted note memo (`MCPM1`, 117 bytes).
pub const MEMO_MAGIC: [u8; 4] = *b"MCPM";
pub const MEMO_VERSION: u8 = 1;
const MEMO_PLAINTEXT_LEN: usize = 48; // asset(4) || amount(8) || salt(32) || net(1) || pad(3)
pub const MEMO_RECORD_LEN: usize = 4 + 1 + 32 + 32 + MEMO_PLAINTEXT_LEN; // 117 bytes

fn derive_wallet_keys(
    passphrase: &str,
    salt: &[u8; 16],
    rounds: u32,
) -> ([u8; 32], [u8; 32]) {
    let mut state = {
        let mut pre = Vec::with_capacity(32 + salt.len() + passphrase.len());
        pre.extend_from_slice(b"Mastercoin:PrivateSenderWallet:KDF:v1:");
        pre.extend_from_slice(salt);
        pre.extend_from_slice(passphrase.as_bytes());
        let h = sha3_256(&pre);
        zeroize_bytes(&mut pre);
        h
    };
    let mut iter_buf = [0u8; 32 + 16 + 4];
    iter_buf[32..48].copy_from_slice(salt);
    for r in 0..rounds {
        iter_buf[..32].copy_from_slice(&state);
        iter_buf[48..52].copy_from_slice(&r.to_be_bytes());
        state = sha3_256(&iter_buf);
    }
    zeroize_bytes(&mut iter_buf);

    let mut enc_pre = [0u8; 32 + 4];
    enc_pre[..32].copy_from_slice(&state);
    enc_pre[32..36].copy_from_slice(b"ENC1");
    let enc_key = sha3_256(&enc_pre);

    let mut mac_pre = [0u8; 32 + 4];
    mac_pre[..32].copy_from_slice(&state);
    mac_pre[32..36].copy_from_slice(b"MAC1");
    let mac_key = sha3_256(&mac_pre);

    zeroize_bytes(&mut state);
    zeroize_bytes(&mut enc_pre);
    zeroize_bytes(&mut mac_pre);
    (enc_key, mac_key)
}

fn compute_mac(mac_key: &[u8; 32], domain: &[u8], aad: &[u8], ct: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(32 + domain.len() + aad.len() + ct.len());
    buf.extend_from_slice(domain);
    buf.extend_from_slice(mac_key);
    buf.extend_from_slice(aad);
    buf.extend_from_slice(ct);
    let tag = sha3_256(&buf);
    zeroize_bytes(&mut buf);
    tag
}

/// Encrypt serialized wallet plaintext bytes into the `MCPW1` container.
pub fn encrypt_wallet_payload(
    plaintext: &[u8],
    passphrase: &str,
    kdf_rounds: u32,
) -> SResult<Vec<u8>> {
    if passphrase.len() < MIN_PASSPHRASE_LEN || passphrase.len() > 512 {
        return Err(format!(
            "wallet passphrase must be {MIN_PASSPHRASE_LEN}..=512 characters"
        ));
    }
    if kdf_rounds == 0 || kdf_rounds > MAX_KDF_ROUNDS {
        return Err(format!("kdf_rounds must be in 1..={MAX_KDF_ROUNDS}"));
    }
    if plaintext.len() > MAX_WALLET_ENC_BYTES {
        return Err("wallet payload exceeds maximum size".into());
    }
    let mut salt = [0u8; 16];
    fill_os_random(&mut salt);
    let (mut enc_key, mut mac_key) = derive_wallet_keys(passphrase, &salt, kdf_rounds);

    let mut ks_input = [0u8; 32 + 16];
    ks_input[..32].copy_from_slice(&enc_key);
    ks_input[32..48].copy_from_slice(&salt);
    let mut keystream = shake256(&ks_input, plaintext.len());
    zeroize_bytes(&mut ks_input);

    let mut ct = Vec::with_capacity(plaintext.len());
    for (p, k) in plaintext.iter().zip(keystream.iter()) {
        ct.push(p ^ k);
    }
    zeroize_bytes(&mut keystream);

    let mut header = Vec::with_capacity(4 + 1 + 4 + 16);
    header.extend_from_slice(&WALLET_ENC_MAGIC);
    header.push(WALLET_ENC_VERSION);
    header.extend_from_slice(&kdf_rounds.to_be_bytes());
    header.extend_from_slice(&salt);

    let mac = compute_mac(&mac_key, b"Mastercoin:PrivateSenderWallet:MAC:v1:", &header, &ct);
    zeroize_bytes(&mut enc_key);
    zeroize_bytes(&mut mac_key);

    let mut out = Vec::with_capacity(header.len() + 32 + ct.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&mac);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt and authenticate an `MCPW1` encrypted wallet container.
pub fn decrypt_wallet_payload(data: &[u8], passphrase: &str) -> SResult<Vec<u8>> {
    const HDR_LEN: usize = 4 + 1 + 4 + 16;
    if data.len() < HDR_LEN + 32 {
        return Err("encrypted wallet file too short".into());
    }
    if data.len() > MAX_WALLET_ENC_BYTES {
        return Err("encrypted wallet file exceeds maximum size".into());
    }
    if &data[..4] != WALLET_ENC_MAGIC.as_slice() {
        return Err("not an MCPW1 encrypted wallet file".into());
    }
    if data[4] != WALLET_ENC_VERSION {
        return Err(format!("unsupported encrypted wallet version {}", data[4]));
    }
    let kdf_rounds = u32::from_be_bytes([data[5], data[6], data[7], data[8]]);
    if kdf_rounds == 0 || kdf_rounds > MAX_KDF_ROUNDS {
        return Err(format!("invalid kdf_rounds {kdf_rounds}"));
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&data[9..25]);
    let header = &data[..HDR_LEN];
    let mac = &data[HDR_LEN..HDR_LEN + 32];
    let ct = &data[HDR_LEN + 32..];

    let (mut enc_key, mut mac_key) = derive_wallet_keys(passphrase, &salt, kdf_rounds);
    let expected_mac =
        compute_mac(&mac_key, b"Mastercoin:PrivateSenderWallet:MAC:v1:", header, ct);
    zeroize_bytes(&mut mac_key);
    if !ct_eq_bytes(mac, &expected_mac) {
        zeroize_bytes(&mut enc_key);
        return Err("wrong passphrase or corrupted encrypted wallet (MAC mismatch)".into());
    }

    let mut ks_input = [0u8; 32 + 16];
    ks_input[..32].copy_from_slice(&enc_key);
    ks_input[32..48].copy_from_slice(&salt);
    zeroize_bytes(&mut enc_key);
    let mut keystream = shake256(&ks_input, ct.len());
    zeroize_bytes(&mut ks_input);

    let mut pt = Vec::with_capacity(ct.len());
    for (c, k) in ct.iter().zip(keystream.iter()) {
        pt.push(c ^ k);
    }
    zeroize_bytes(&mut keystream);
    Ok(pt)
}

fn atomic_write_0600(path: &Path, bytes: &[u8]) -> SResult<()> {
    let tmp = path.with_extension("mcw.tmp");
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("open {}: {e}", tmp.display()))?;
        f.write_all(bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
        f.sync_all().map_err(|e| format!("sync {}: {e}", tmp.display()))?;
    }
    #[cfg(not(unix))]
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)
            .map_err(|e| format!("open {}: {e}", tmp.display()))?;
        f.write_all(bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
        f.sync_all().map_err(|e| format!("sync {}: {e}", tmp.display()))?;
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename {} -> {}: {e}", tmp.display(), path.display())
    })
}

/// Decrypted on-chain note memo payload (`MCPM1`).
#[derive(Clone, PartialEq, Eq)]
pub struct DecryptedNoteMemo {
    pub network: LedgerNetwork,
    pub asset: u32,
    pub amount: u64,
    pub salt: StarkDigest,
}

impl std::fmt::Debug for DecryptedNoteMemo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecryptedNoteMemo")
            .field("network", &self.network)
            .field("asset", &self.asset)
            .field("amount", &self.amount)
            .field("salt", &"[redacted]")
            .finish()
    }
}

impl Drop for DecryptedNoteMemo {
    fn drop(&mut self) {
        self.salt.0.fill(0);
        std::hint::black_box(&self.salt.0);
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

fn derive_memo_keys(shared_secret: &[u8; 32], ephem_pk: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut enc_pre = Vec::with_capacity(96);
    enc_pre.extend_from_slice(b"Mastercoin:MCPT:Memo:ENC:v1:");
    enc_pre.extend_from_slice(shared_secret);
    enc_pre.extend_from_slice(ephem_pk);
    let enc_key = sha3_256(&enc_pre);
    zeroize_bytes(&mut enc_pre);

    let mut mac_pre = Vec::with_capacity(96);
    mac_pre.extend_from_slice(b"Mastercoin:MCPT:Memo:MAC:v1:");
    mac_pre.extend_from_slice(shared_secret);
    mac_pre.extend_from_slice(ephem_pk);
    let mac_key = sha3_256(&mac_pre);
    zeroize_bytes(&mut mac_pre);

    (enc_key, mac_key)
}

/// Encrypt one note `(network, asset, amount, salt)` to a recipient's X25519
/// viewing public key (`MCPM1`, 117 bytes).
pub fn encrypt_note_memo(
    network: LedgerNetwork,
    recipient_view_pk: &[u8; 32],
    asset: u32,
    amount: u64,
    salt: &StarkDigest,
) -> SResult<[u8; MEMO_RECORD_LEN]> {
    let mut ephem_sk = [0u8; 32];
    fill_os_random(&mut ephem_sk);
    let ephem_pk = x25519_base(&ephem_sk);
    let mut ss = x25519(&ephem_sk, recipient_view_pk);
    zeroize_bytes(&mut ephem_sk);
    if ss.iter().all(|&b| b == 0) {
        return Err("invalid low-order recipient viewing public key".into());
    }

    let (mut enc_key, mut mac_key) = derive_memo_keys(&ss, &ephem_pk);
    zeroize_bytes(&mut ss);

    let mut pt = [0u8; MEMO_PLAINTEXT_LEN];
    pt[0..4].copy_from_slice(&asset.to_be_bytes());
    pt[4..12].copy_from_slice(&amount.to_be_bytes());
    pt[12..44].copy_from_slice(&salt.to_bytes());
    pt[44] = network.tag_byte();

    let mut ks = shake256(&enc_key, MEMO_PLAINTEXT_LEN);
    zeroize_bytes(&mut enc_key);
    let mut ct = [0u8; MEMO_PLAINTEXT_LEN];
    for i in 0..MEMO_PLAINTEXT_LEN {
        ct[i] = pt[i] ^ ks[i];
    }
    zeroize_bytes(&mut pt);
    zeroize_bytes(&mut ks);

    let mut aad = [0u8; 4 + 1 + 32];
    aad[0..4].copy_from_slice(&MEMO_MAGIC);
    aad[4] = MEMO_VERSION;
    aad[5..37].copy_from_slice(&ephem_pk);
    let mac = compute_mac(&mac_key, b"Mastercoin:MCPT:Memo:TAG:v1:", &aad, &ct);
    zeroize_bytes(&mut mac_key);

    let mut out = [0u8; MEMO_RECORD_LEN];
    out[0..37].copy_from_slice(&aad);
    out[37..69].copy_from_slice(&mac);
    out[69..MEMO_RECORD_LEN].copy_from_slice(&ct);
    Ok(out)
}

/// Attempt to decrypt an `MCPM1` memo record using `view_sk`.
/// Returns `Ok(None)` when the memo is not addressed to this viewing key (MAC mismatch).
pub fn decrypt_note_memo(
    view_sk: &[u8; 32],
    record: &[u8],
) -> SResult<Option<DecryptedNoteMemo>> {
    if record.len() != MEMO_RECORD_LEN {
        return Err("invalid MCPM1 memo record length".into());
    }
    if &record[0..4] != MEMO_MAGIC.as_slice() || record[4] != MEMO_VERSION {
        return Err("invalid MCPM1 memo header".into());
    }
    let mut ephem_pk = [0u8; 32];
    ephem_pk.copy_from_slice(&record[5..37]);
    let mac = &record[37..69];
    let ct = &record[69..MEMO_RECORD_LEN];

    let mut ss = x25519(view_sk, &ephem_pk);
    if ss.iter().all(|&b| b == 0) {
        return Ok(None);
    }
    let (mut enc_key, mut mac_key) = derive_memo_keys(&ss, &ephem_pk);
    zeroize_bytes(&mut ss);

    let expected_mac = compute_mac(
        &mac_key,
        b"Mastercoin:MCPT:Memo:TAG:v1:",
        &record[0..37],
        ct,
    );
    zeroize_bytes(&mut mac_key);
    if !ct_eq_bytes(mac, &expected_mac) {
        zeroize_bytes(&mut enc_key);
        return Ok(None);
    }

    let mut ks = shake256(&enc_key, MEMO_PLAINTEXT_LEN);
    zeroize_bytes(&mut enc_key);
    let mut pt = [0u8; MEMO_PLAINTEXT_LEN];
    for i in 0..MEMO_PLAINTEXT_LEN {
        pt[i] = ct[i] ^ ks[i];
    }
    zeroize_bytes(&mut ks);

    let asset = u32::from_be_bytes([pt[0], pt[1], pt[2], pt[3]]);
    let amount = u64::from_be_bytes([
        pt[4], pt[5], pt[6], pt[7], pt[8], pt[9], pt[10], pt[11],
    ]);
    let mut salt_bytes = [0u8; 32];
    salt_bytes.copy_from_slice(&pt[12..44]);
    let net_tag = pt[44];
    zeroize_bytes(&mut pt);

    let network = LedgerNetwork::from_tag_byte(net_tag)
        .ok_or_else(|| "invalid network tag in memo".to_string())?;
    let salt = StarkDigest::from_bytes(&salt_bytes)
        .map_err(|_| "non-canonical salt in memo".to_string())?;
    zeroize_bytes(&mut salt_bytes);

    Ok(Some(DecryptedNoteMemo {
        network,
        asset,
        amount,
        salt,
    }))
}

/// Concatenate 1 or 2 `MCPM1` records into a `PrivateTransfer::encrypted_memos` payload.
pub fn encode_memo_bundle(records: &[[u8; MEMO_RECORD_LEN]]) -> SResult<Vec<u8>> {
    if records.len() > 2 {
        return Err("at most 2 memos per 2-out PrivateTransfer".into());
    }
    let total = records.len() * MEMO_RECORD_LEN;
    if total > MAX_ENCRYPTED_MEMO_BYTES {
        return Err("memo bundle exceeds MAX_ENCRYPTED_MEMO_BYTES".into());
    }
    let mut out = Vec::with_capacity(total);
    for r in records {
        out.extend_from_slice(r);
    }
    Ok(out)
}

/// Split an `encrypted_memos` payload into its `MCPM1` slices (returns empty if unused).
///
/// The on-chain memo field is a mixed bundle: `MCPM1` recipient/change memos
/// (117 B each) followed by any `MCSR1` seed self-recovery memos (84 B each)
/// created by `Wallet::prepare`. Walking both record kinds by magic keeps
/// seed recovery intact on memo sends instead of forcing one format to
/// overwrite the other.
pub fn decode_memo_bundle(bytes: &[u8]) -> SResult<Vec<&[u8]>> {
    if bytes.len() > MAX_ENCRYPTED_MEMO_BYTES {
        return Err("malformed MCPM1 memo bundle length".into());
    }
    let mut records = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        let rest = &bytes[offset..];
        if rest.len() >= MEMO_RECORD_LEN && &rest[..4] == MEMO_MAGIC.as_slice() {
            records.push(&rest[..MEMO_RECORD_LEN]);
            offset += MEMO_RECORD_LEN;
        } else if rest.len() >= SELF_RECOVERY_MEMO_LEN
            && &rest[..5] == SELF_RECOVERY_MEMO_MAGIC.as_slice()
        {
            // Seed self-recovery record: not an MCPM1 memo, skip over it.
            offset += SELF_RECOVERY_MEMO_LEN;
        } else {
            return Err("malformed MCPM1 memo bundle length".into());
        }
    }
    if records.len() > 2 {
        return Err("memo bundle has > 2 records".into());
    }
    Ok(records)
}

/// Verify a `Shield`'s ECDSA authorization exactly as consensus does
/// (`shield_signing_bytes` over SHA-256, strict low-S DER verifier).
fn verify_shield_auth(network: LedgerNetwork, pt: &PrivateTransfer) -> bool {
    let st = &pt.statement;
    let Some(auth) = &pt.shield_auth else {
        return false;
    };
    if st.bound_account != Some(auth.from) {
        return false;
    }
    let message = shield_signing_bytes(
        network,
        &auth.from,
        st.asset,
        st.delta_amount,
        auth.nonce,
        &st.new_commitments,
    );
    fn der_int(x: &[u8; 32], out: &mut Vec<u8>) {
        let mut i = 0;
        while i < 31 && x[i] == 0 && x[i + 1] < 0x80 {
            i += 1;
        }
        let body = &x[i..];
        let pad = body[0] >= 0x80;
        out.push(0x02);
        out.push((body.len() + usize::from(pad)) as u8);
        if pad {
            out.push(0);
        }
        out.extend_from_slice(body);
    }
    let (r, s): (&[u8; 32], &[u8; 32]) = (
        auth.signature[..32].try_into().expect("32-byte half"),
        auth.signature[32..].try_into().expect("32-byte half"),
    );
    let mut inner = Vec::with_capacity(72);
    der_int(r, &mut inner);
    der_int(s, &mut inner);
    let mut der = vec![0x30, inner.len() as u8];
    der.extend_from_slice(&inner);
    mastercoin_tx::verify_ecdsa_der(&auth.from, &sha256(&message), &der).unwrap_or(false)
}

/// Incremental sparse-Merkle frontier + every even-count prefix root of
/// the virtual scan tree (`leaves ++ pending_leaves`).
///
/// Appending a leaf costs `NOTE_TREE_DEPTH` Poseidon2 hashes and a
/// historical-root lookup is O(1), replacing the previous
/// `128 x O(N)` full `NoteTree` rebuilds per scanned transfer (a
/// zero-cost CPU/memory DoS). `built_for` snapshots the exact leaf
/// sequence the roots describe so any mutation of the wallet's leaf
/// vectors (canonical sync, reconcile, or direct field writes) is
/// detected by prefix comparison and extends or rebuilds the cache.
#[derive(Clone)]
pub(crate) struct ScanRootCache {
    built_for: Vec<[u8; 32]>,
    frontier: [StarkDigest; NOTE_TREE_DEPTH],
    empties: [StarkDigest; NOTE_TREE_DEPTH + 1],
    /// `roots[k]` is the root of the first `2k` leaves; `roots[0]` is
    /// the empty root.
    roots: Vec<[u8; 32]>,
}

impl ScanRootCache {
    fn new(network: LedgerNetwork) -> ScanRootCache {
        let empties = empty_subtree_hashes(network);
        ScanRootCache {
            built_for: Vec::new(),
            frontier: [StarkDigest::zero(); NOTE_TREE_DEPTH],
            empties,
            roots: vec![empties[NOTE_TREE_DEPTH].to_bytes()],
        }
    }

    /// Append one leaf; records the prefix root at even counts.
    fn push(&mut self, network: LedgerNetwork, leaf: StarkDigest) {
        let empties = self.empties;
        let mut cur = leaf;
        let mut idx = self.built_for.len();
        for lvl in 0..NOTE_TREE_DEPTH {
            if idx % 2 == 0 {
                self.frontier[lvl] = cur;
                cur = hash_merkle_digest(network, lvl as u8, &cur, &empties[lvl]);
            } else {
                cur = hash_merkle_digest(network, lvl as u8, &self.frontier[lvl], &cur);
            }
            idx >>= 1;
        }
        self.built_for.push(leaf.to_bytes());
        if self.built_for.len() % 2 == 0 {
            self.roots.push(cur.to_bytes());
        }
    }

    fn root_at(&self, count: usize) -> Option<[u8; 32]> {
        if count % 2 != 0 || count > self.built_for.len() {
            return None;
        }
        self.roots.get(count / 2).copied()
    }
}

impl Wallet {
    /// Bring the prefix-root cache in line with the current virtual
    /// tree. Returns `false` if a leaf is not a canonical digest (the
    /// cache then holds the longest valid prefix, so a retry fails
    /// fast at the same leaf instead of rebuilding).
    fn ensure_scan_root_cache(&mut self) -> bool {
        let vlen = self.virtual_leaf_len();
        let matches_prefix = |w: &Wallet, built: &[[u8; 32]]| -> bool {
            built.len() <= vlen
                && built.iter().enumerate().all(|(i, l)| w.virtual_leaf_at(i) == Some(l))
        };
        let reusable = self
            .scan_root_cache
            .as_ref()
            .is_some_and(|c| matches_prefix(self, &c.built_for));
        if !reusable {
            self.scan_root_cache = Some(ScanRootCache::new(self.network));
        }
        let network = self.network;
        let mut cache = self.scan_root_cache.take().expect("cache present");
        let mut ok = true;
        while cache.built_for.len() < vlen {
            let leaf = *self.virtual_leaf_at(cache.built_for.len()).expect("in range");
            match StarkDigest::from_bytes(&leaf) {
                Ok(d) => cache.push(network, d),
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        self.scan_root_cache = Some(cache);
        ok && self.scan_root_cache.as_ref().is_some_and(|c| c.built_for.len() == vlen)
    }
}

/// Cheap, locally checkable consensus-shape gate for a scanned transfer:
/// blob size caps, canonical digests, in-transfer nullifier/commitment
/// uniqueness, exact mode/delta/binding/authorization agreement (including
/// on-curve compressed pubkeys and the ECDSA shield authorization), and
/// the note-tree entry-cap / terminal-drain rules for a transfer whose
/// commitments are not already in the tree.
///
/// Returns `Some(terminal_drain)` if the shape is acceptable, `None` to
/// refuse. This is deliberately only the subset of consensus a standalone
/// `PrivateTransfer` can prove: it cannot show L1 funding for a `Shield`
/// or global nullifier freshness, so passing it never makes a note
/// confirmed (see `Wallet::scan_transfer`).
fn scanned_transfer_shape_ok(
    network: LedgerNetwork,
    leaves_len: usize,
    already_in_tree: bool,
    pt: &PrivateTransfer,
) -> Option<bool> {
    let st = &pt.statement;
    // Reject empty proofs here, before any root or proof work: a valid
    // Plonky3 proof is never empty, and a 200-byte forgery must not be
    // able to force Merkle work (see `ScanRootCache`).
    if pt.stark_proof.is_empty()
        || pt.stark_proof.len() > MAX_STARK_PROOF_BYTES
        || pt.encrypted_memos.len() > MAX_ENCRYPTED_MEMO_BYTES
    {
        return None;
    }
    for d in [
        &st.merkle_root,
        &st.nullifiers[0],
        &st.nullifiers[1],
        &st.new_commitments[0],
        &st.new_commitments[1],
    ] {
        if validate_canonical_digest(d).is_err() {
            return None;
        }
    }
    if st.nullifiers[0] == st.nullifiers[1]
        || st.new_commitments[0] == st.new_commitments[1]
        || st.new_commitments[0] == EMPTY_LEAF
        || st.new_commitments[1] == EMPTY_LEAF
    {
        return None;
    }
    let auth_ok = match st.mode {
        PrivateDeltaMode::Transfer => {
            st.delta_amount == 0 && st.bound_account.is_none() && pt.shield_auth.is_none()
        }
        PrivateDeltaMode::Shield => {
            st.delta_amount > 0
                && st.delta_amount <= i64::MAX as u64
                && pt.shield_auth.as_ref().is_some_and(|auth| {
                    // Consensus rejects nonce == u64::MAX (NonceExhausted).
                    auth.nonce != u64::MAX
                        && mastercoin_tx::validate_compressed_pubkey(&auth.from).is_ok()
                })
                && verify_shield_auth(network, pt)
        }
        PrivateDeltaMode::Unshield => {
            st.delta_amount > 0
                && st.delta_amount <= i64::MAX as u64
                && pt.shield_auth.is_none()
                && st.bound_account.as_ref().is_some_and(|to| {
                    mastercoin_tx::validate_compressed_pubkey(to).is_ok()
                })
        }
    };
    if !auth_ok {
        return None;
    }
    if already_in_tree {
        return Some(false);
    }
    let note_count = leaves_len as u64;
    if st.mode != PrivateDeltaMode::Unshield && note_count > NOTE_TREE_ENTRY_CAP - 2 {
        return None;
    }
    let terminal_drain =
        st.mode == PrivateDeltaMode::Unshield && note_count > NOTE_TREE_CAPACITY - 2;
    if terminal_drain {
        // Consensus inserts nothing in terminal drain mode and requires
        // both outputs to be the canonical zero-value commitments bound
        // to the spent nullifiers.
        let expected0 = Plonky3PrivateVerifier
            .terminal_drain_zero_commitment(network, st.asset, &st.nullifiers[0])
            .ok()?;
        let expected1 = Plonky3PrivateVerifier
            .terminal_drain_zero_commitment(network, st.asset, &st.nullifiers[1])
            .ok()?;
        if st.new_commitments[0] != expected0 || st.new_commitments[1] != expected1 {
            return None;
        }
    } else if note_count > NOTE_TREE_CAPACITY - 2 {
        return None;
    }
    Some(terminal_drain)
}

/// Proof gate for a scanned transfer: the statement must be proven against
/// a Merkle root this wallet actually knows (the root of the leaves
/// preceding this transfer, allowing the same
/// `MAX_HISTORICAL_MERKLE_ROOTS` historical window as the pool) and the
/// STARK proof must verify. Passing this gate proves the statement is
/// well-formed against a known root; it does not prove consensus accepted
/// the transfer (L1 funding and global nullifier freshness are not
/// observable from a standalone transfer).
impl Wallet {
    fn scanned_transfer_verified(&mut self, first_leaf: usize, pt: &PrivateTransfer) -> bool {
        if !self.ensure_scan_root_cache() {
            return false;
        }
        let st = &pt.statement;
        let cache = self.scan_root_cache.as_ref().expect("cache built");
        let mut count = first_leaf;
        let mut known_root = false;
        for _ in 0..MAX_HISTORICAL_MERKLE_ROOTS {
            if cache.root_at(count) == Some(st.merkle_root) {
                known_root = true;
                break;
            }
            if count < 2 {
                break;
            }
            count -= 2;
        }
        if !known_root {
            return false;
        }
        Plonky3PrivateVerifier
            .verify_private_transfer(self.network, st, &pt.stark_proof)
            .is_ok()
    }
}

impl Wallet {
    /// Deterministic X25519 viewing keypair `(view_sk, view_pk)` derived from `self.seed`.
    pub fn viewing_keypair(&self) -> ([u8; 32], [u8; 32]) {
        let mut pre = [0u8; 32 + 27];
        pre[..27].copy_from_slice(b"MCPT-SENDER-v1/view-x25519:");
        pre[27..59].copy_from_slice(self.seed_bytes());
        let sk = sha3_256(&pre);
        zeroize_bytes(&mut pre);
        let pk = x25519_base(&sk);
        (sk, pk)
    }

    /// Public 32-byte X25519 viewing key to share with senders for on-chain encrypted memos.
    pub fn viewing_pubkey(&self) -> [u8; 32] {
        let (mut sk, pk) = self.viewing_keypair();
        zeroize_bytes(&mut sk);
        pk
    }

    /// Save wallet atomically in passphrase-encrypted `MCPW1` format (`0600` perms).
    pub fn save_encrypted(&self, path: &Path, passphrase: &str) -> SResult<()> {
        self.save_encrypted_with_rounds(path, passphrase, DEFAULT_KDF_ROUNDS)
    }

    /// Save wallet in `MCPW1` format with explicit KDF rounds (tests can use smaller rounds).
    pub fn save_encrypted_with_rounds(
        &self,
        path: &Path,
        passphrase: &str,
        kdf_rounds: u32,
    ) -> SResult<()> {
        let mut plain = self.serialize_plaintext().into_bytes();
        let enc = encrypt_wallet_payload(&plain, passphrase, kdf_rounds);
        zeroize_bytes(&mut plain);
        atomic_write_0600(path, &enc?)
    }

    /// Load and authenticate an `MCPW1` encrypted wallet file.
    pub fn load_encrypted(path: &Path, passphrase: &str) -> SResult<Wallet> {
        let raw = fs::read(path).map_err(|e| format!("read encrypted wallet: {e}"))?;
        let mut pt = decrypt_wallet_payload(&raw, passphrase)?;
        let text = String::from_utf8(pt.clone())
            .map_err(|_| "decrypted wallet is not valid UTF-8".to_string());
        zeroize_bytes(&mut pt);
        let mut text = text?;
        let res = Wallet::parse_plaintext(&text);
        // SAFETY-free scrubbing of temporary plaintext string buffer.
        unsafe_free_zeroize_string(&mut text);
        res
    }

    /// Prepare a `PrivateTransfer` and attach on-chain `MCPM1` encrypted memos
    /// for the recipient (when `recipient_view_pk` is provided) and for our own change output.
    pub fn prepare_with_memos(
        &self,
        mode: PrivateDeltaMode,
        asset: u32,
        amount: u64,
        to_private: Option<&str>,
        recipient_view_pk: Option<&[u8; 32]>,
        unshield_to: Option<[u8; 33]>,
    ) -> SResult<Prepared> {
        let to_pk = match to_private {
            Some(addr) => Some(
                mastercoin_stark::decode_private_address_for(self.network, addr)
                    .map_err(|e| format!("invalid recipient private address: {e}"))?,
            ),
            None => None,
        };
        let mut prepared = self.prepare(mode, asset, amount, to_pk, unshield_to)?;
        // `prepare` already embedded the `MCSR1` seed self-recovery memos for
        // our own outputs. Keep them: overwriting `encrypted_memos` with only
        // the MCPM1 bundle would make every memo send unrecoverable from the
        // seed alone.
        let self_recovery_memos = std::mem::take(&mut prepared.pt.encrypted_memos);
        let mut memos: Vec<[u8; MEMO_RECORD_LEN]> = Vec::new();
        if let (Some(vpk), Some(salt)) = (recipient_view_pk, prepared.recipient_salt) {
            memos.push(encrypt_note_memo(
                self.network,
                vpk,
                asset,
                prepared.recipient_amount,
                &salt,
            )?);
        }
        let own_vpk = self.viewing_pubkey();
        for &(amt, salt) in &prepared.own_notes {
            if amt > 0 && memos.len() < 2 {
                memos.push(encrypt_note_memo(self.network, &own_vpk, asset, amt, &salt)?);
            }
        }
        let mut bundle = encode_memo_bundle(&memos)?;
        bundle.extend_from_slice(&self_recovery_memos);
        if bundle.len() > MAX_ENCRYPTED_MEMO_BYTES {
            return Err("memo bundle exceeds MAX_ENCRYPTED_MEMO_BYTES".into());
        }
        prepared.pt.encrypted_memos = bundle;
        Ok(prepared)
    }

    /// Scan an on-chain `PrivateTransfer` against the virtual scan tree
    /// (`leaves ++ pending_leaves`), decrypt any `MCPM1` memos addressed to
    /// this wallet, and verify each decrypted note hashes to one of
    /// `new_commitments`. Returns the number of newly discovered notes.
    ///
    /// A standalone transfer cannot prove consensus accepted it (L1
    /// `Shield` funding and global nullifier freshness need canonical
    /// chain state), so a *new* scanned pair and its notes are quarantined
    /// in `pending_leaves` / `pending_notes`: they never enter the
    /// canonical tree, `unspent_balance`, note selection, or any
    /// `prepare_*` root. Only a pair already present in canonical
    /// `leaves` (WAL/reconcile evidence) credits a `confirmed` spendable
    /// note directly, with `spent` taken from `canonical_nullifiers`.
    /// Canonical sync promotes or drops quarantined notes and replaces
    /// all speculative replay state, so reorged scans cannot blackhole
    /// replacement transfers.
    ///
    /// Untrusted input never makes this return `Err`: every refusal below
    /// is `Ok(0)`, so a forged transfer can neither credit a note nor DoS
    /// a scanner loop that propagates errors. Refusals, in order: a
    /// commitment collision that is not the exact even-aligned pair
    /// already in the virtual tree; an odd virtual leaf count; any
    /// locally checkable consensus-shape violation
    /// (`scanned_transfer_shape_ok`, including an empty proof); a
    /// nullifier seen canonically or speculatively, a shield nonce below
    /// the canonical next nonce, or a speculatively seen shield
    /// authorization; or a failed known-root + STARK proof check
    /// (prefix roots are served O(1) from the incremental
    /// `ScanRootCache`).
    pub fn scan_transfer(&mut self, pt: &PrivateTransfer) -> SResult<usize> {
        let cms = pt.statement.new_commitments;
        let pos0 = self.virtual_position(&cms[0]);
        let pos1 = self.virtual_position(&cms[1]);
        let (first_leaf, already_in_tree, canonical_pair) = match (pos0, pos1) {
            (Some((p, _)), Some((q, _))) if p % 2 == 0 && q == p + 1 => {
                (p, true, self.canonical_nullifiers_known && q < self.canonical_leaf_len)
            }
            (None, None) => (self.virtual_leaf_len(), false, false),
            _ => return Ok(0),
        };
        if !already_in_tree && self.virtual_leaf_len() % 2 != 0 {
            return Ok(0);
        }
        let Some(terminal_drain) = scanned_transfer_shape_ok(
            self.network,
            self.virtual_leaf_len(),
            already_in_tree,
            pt,
        ) else {
            return Ok(0);
        };
        if !already_in_tree {
            if pt.statement.nullifiers.iter().any(|nf| self.nullifier_seen(nf)) {
                return Ok(0);
            }
            if let Some(auth) = &pt.shield_auth {
                let canonical_next = self
                    .canonical_next_shield_nonces
                    .get(&auth.from)
                    .copied()
                    .unwrap_or(0);
                if auth.nonce < canonical_next
                    || self.speculative_shield_auths.contains(&(auth.from, auth.nonce))
                {
                    return Ok(0);
                }
                if let Ok(own) = self.btc_key() {
                    if auth.from == own.compressed_pubkey() && auth.nonce < self.shield_nonce {
                        return Ok(0);
                    }
                }
            }
        }

        if !self.scanned_transfer_verified(first_leaf, pt) {
            return Ok(0);
        }
        self.record_seen_transfer(pt);
        { let (sk2, pk2) = self.stark_keypair(); for n in self.notes.iter_mut().chain(self.pending_notes.iter_mut()) { if n.amount == 0 { continue; } let cm = OutputNoteWitness { amount: n.amount, pk_hash: pk2, salt: n.salt }.commitment(self.network, n.asset); let nf = hash_nullifier(self.network, &sk2, &cm).to_bytes(); if pt.statement.nullifiers.contains(&nf) { n.spent = true; } } }
        if terminal_drain {
            // Only canonical state may flip the wallet into drain mode;
            // a speculative scan records its nullifiers and stops.
            if (self.leaves.len() as u64) > NOTE_TREE_CAPACITY - 2 {
                self.terminal_drain_mode = true;
            }
            return Ok(0);
        }
        if !already_in_tree {
            self.pending_leaves.push(cms[0]);
            self.pending_leaves.push(cms[1]);
        }

        // `encrypted_memos` is untrusted opaque on-chain bytes (L1 consensus does not require
        // `MCPM1` framing). Skip unrecognized/malformed bundles cleanly so third-party
        // transactions can never DoS block scanning.
        let Ok(records) = decode_memo_bundle(&pt.encrypted_memos) else {
            return Ok(0);
        };
        if records.is_empty() {
            return Ok(0);
        }

        let (mut raw_view_sk, _) = self.viewing_keypair();
        let view_sk = SecretBytes::new(raw_view_sk);
        zeroize_bytes(&mut raw_view_sk);
        let (my_sk, my_pk_hash) = self.stark_keypair();
        let mut discovered = 0usize;

        for rec in records {
            // Skip malformed or foreign records without aborting remaining memos in the bundle.
            let Ok(Some(memo)) = decrypt_note_memo(view_sk.as_bytes(), rec) else {
                continue;
            };
            if memo.network != self.network
                || memo.asset != pt.statement.asset
                || memo.asset == 0
                || memo.amount == 0
                || memo.amount > i64::MAX as u64
            {
                continue;
            }
            let expected_digest = OutputNoteWitness {
                amount: memo.amount,
                pk_hash: my_pk_hash,
                salt: memo.salt,
            }
            .commitment(self.network, memo.asset);
            let expected_cm = expected_digest.to_bytes();

            let Some(slot) = cms.iter().position(|c| c == &expected_cm) else {
                // Reject spoofed memos that do not open an actual on-chain commitment!
                continue;
            };
            let leaf = first_leaf + slot;
            let already = self.notes.iter().chain(self.pending_notes.iter()).any(|n| {
                n.leaf == leaf
                    && n.asset == memo.asset
                    && n.amount == memo.amount
                    && n.salt == memo.salt
            });
            if !already {
                if canonical_pair {
                    // Canonical WAL/reconcile evidence: credit directly,
                    // spent exactly when the canonical set spends it.
                    let nf = hash_nullifier(self.network, &my_sk, &expected_digest).to_bytes();
                    let spent = self.canonical_nullifiers.contains(&nf);
                    self.notes.push(Note {
                        asset: memo.asset,
                        amount: memo.amount,
                        salt: memo.salt,
                        leaf,
                        spent,
                        confirmed: true,
                    });
                } else {
                    self.pending_notes.push(Note {
                        asset: memo.asset,
                        amount: memo.amount,
                        salt: memo.salt,
                        leaf,
                        spent: false,
                        confirmed: false,
                    });
                }
                discovered += 1;
            }
        }
        Ok(discovered)
    }

    /// Reconcile local wallet state against authoritative on-chain `chain_leaves`
    /// and `spent_nullifiers` (safe across reorgs and failed reveal broadcasts).
    /// Canonical replay state is **replaced** (never unioned) and every
    /// speculative scan artifact is dropped, so a reorged-out scanned
    /// transfer cannot blackhole its legitimate replacement. Kept notes
    /// are marked `confirmed` (canonical evidence), including notes
    /// promoted out of the pending quarantine.
    /// Returns `(pruned_orphans, newly_marked_spent, unmarked_after_reorg)`.
    pub fn reconcile_chain_leaves(
        &mut self,
        chain_leaves: &[[u8; 32]],
        spent_nullifiers: &[[u8; 32]],
    ) -> (usize, usize, usize) {
        self.reconcile_inner(chain_leaves, spent_nullifiers, None)
    }

    /// Reconcile with an authoritative canonical next-shield-nonce map
    /// (e.g. from a WAL). Use when the wallet has no tracked shield outputs
    /// for a recorded nonce; the plain form then keeps that nonce
    /// fail-closed instead of guessing from leaves alone.
    pub fn reconcile_chain_leaves_with_next_nonces(
        &mut self,
        chain_leaves: &[[u8; 32]],
        spent_nullifiers: &[[u8; 32]],
        next_nonces: &std::collections::BTreeMap<[u8; 33], u64>,
    ) -> (usize, usize, usize) {
        self.reconcile_inner(chain_leaves, spent_nullifiers, Some(next_nonces))
    }

    fn reconcile_inner(
        &mut self,
        chain_leaves: &[[u8; 32]],
        spent_nullifiers: &[[u8; 32]],
        authoritative_next: Option<&std::collections::BTreeMap<[u8; 33], u64>>,
    ) -> (usize, usize, usize) {
        let spent_set: std::collections::BTreeSet<[u8; 32]> =
            spent_nullifiers.iter().copied().collect();
        self.canonical_nullifiers = spent_set.clone();
        // Drop/lower stale shield-nonce replay state (DeepSeek #1044): a
        // recorded next nonce is lowered only when every nonce below it is
        // tracked in `canonical_shield_outputs` and its output pair is no
        // longer in `chain_leaves`; otherwise it is kept fail-closed. A
        // nonce whose pair remains on chain is never lowered.
        {
            let chain_set: std::collections::BTreeSet<[u8; 32]> = chain_leaves.iter().copied().collect();
            let present = |cms: &[[u8; 32]; 2]| chain_set.contains(&cms[0]) && chain_set.contains(&cms[1]);
            if let Some(map) = authoritative_next {
                self.canonical_next_shield_nonces = map.clone();
                if let Ok(own) = self.btc_key() {
                    self.shield_nonce = map.get(&own.compressed_pubkey()).copied().unwrap_or(0);
                }
            } else {
                let lowered_next = |wallet: &Self, acct: &[u8; 33], next: u64| -> Option<u64> {
                    if next == 0 || !(0..next).all(|n| wallet.canonical_shield_outputs.contains_key(&(*acct, n))) { return None; }
                    Some((0..next).rev().find(|n| present(&wallet.canonical_shield_outputs[&(*acct, *n)])).map(|m| m + 1).unwrap_or(0))
                };
                let mut new_map = std::collections::BTreeMap::new();
                for (acct, &next) in &self.canonical_next_shield_nonces {
                    match lowered_next(self, acct, next) { Some(0) => {}, Some(v) => { new_map.insert(*acct, v); }, None => { new_map.insert(*acct, next); } }
                }
                self.canonical_next_shield_nonces = new_map;
                if let Ok(own) = self.btc_key() {
                    let acct = own.compressed_pubkey();
                    if let Some(v) = lowered_next(self, &acct, self.shield_nonce) { self.shield_nonce = v; }
                }
            }
            self.canonical_shield_outputs.retain(|_, cms| present(cms));
        }
        self.canonical_nullifiers_known = true;
        self.speculative_nullifiers.clear();
        self.speculative_shield_auths.clear();
        self.pending_leaves.clear();
        for pn in std::mem::take(&mut self.pending_notes) {
            if !self.notes.iter().any(|n| n.asset == pn.asset && n.amount == pn.amount && n.salt == pn.salt) {
                self.notes.push(pn);
            }
        }
        self.leaves = chain_leaves.to_vec();
        self.canonical_leaf_len = self.leaves.len();
        self.terminal_drain_mode = (self.leaves.len() as u64) > NOTE_TREE_CAPACITY - 2;
        let (sk, pk_hash) = self.stark_keypair();
        let mut pruned = 0usize;
        let mut newly_spent = 0usize;
        let mut unmarked = 0usize;

        let mut kept = Vec::with_capacity(self.notes.len());
        for mut note in self.notes.drain(..) {
            let cm = OutputNoteWitness {
                amount: note.amount,
                pk_hash,
                salt: note.salt,
            }
            .commitment(self.network, note.asset);
            let cm_bytes = cm.to_bytes();
            let Some(actual_leaf) = chain_leaves.iter().position(|l| l == &cm_bytes) else {
                pruned += 1;
                continue;
            };
            note.leaf = actual_leaf;
            note.confirmed = true;
            let nf = hash_nullifier(self.network, &sk, &cm).to_bytes();
            let is_spent_on_chain = spent_set.contains(&nf);
            if is_spent_on_chain && !note.spent {
                newly_spent += 1;
            } else if !is_spent_on_chain && note.spent {
                unmarked += 1;
            }
            note.spent = is_spent_on_chain;
            kept.push(note);
        }
        self.notes = kept;
        (pruned, newly_spent, unmarked)
    }
}

fn unsafe_free_zeroize_string(s: &mut String) {
    // Clearing + filling spare bytes via zeroed Vec replacement keeps #![forbid(unsafe_code)].
    let mut bytes = std::mem::take(s).into_bytes();
    zeroize_bytes(&mut bytes);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ASSET_MSC;
    use mastercoin_consensus_ffi::{wire, Pool, MCPT_OK};
    use mastercoin_wire::hex;

    #[test]
    fn encrypted_wallet_roundtrip_and_tamper_refusal() {
        let mut w = Wallet::generate(LedgerNetwork::Signet);
        w.speculative_nullifiers.insert([0xabu8; 32]);
        w.speculative_shield_auths.insert(([0x02u8; 33], 7));
        w.canonical_next_shield_nonces.insert([0x03u8; 33], 9);
        w.canonical_nullifiers.insert([0xcdu8; 32]);
        w.pending_leaves.push([0x11u8; 32]);
        let dir = std::env::temp_dir().join(format!("mcpt-enc-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("wallet.mcw");

        // Short passphrase refused
        assert!(w.save_encrypted_with_rounds(&path, "short", 100).is_err());

        w.save_encrypted_with_rounds(&path, "correct-horse-battery", 100)
            .expect("save encrypted");

        // Plaintext loader refuses MCPW1 file explicitly
        let err = Wallet::load(&path).unwrap_err();
        assert!(err.contains("encrypted"), "unexpected err: {err}");

        // Wrong passphrase fails closed
        assert!(Wallet::load_encrypted(&path, "wrong-passphrase-123").is_err());

        // Correct passphrase restores identical keys & address
        let loaded = Wallet::load_encrypted(&path, "correct-horse-battery").expect("load");
        assert_eq!(loaded.private_address(), w.private_address());
        assert_eq!(loaded.viewing_pubkey(), w.viewing_pubkey());
        // Speculative replay state, canonical next-nonces and the pending
        // quarantine must survive persistence, or a restart would reopen
        // the double-spend replay window. The canonical nullifier *set*
        // is now persisted as one blob (not per-line, see B-4) for the
        // same reason; here it was inserted without a canonical sync, so
        // the `known` flag stays false and scans still cannot treat a
        // pair as canonical on its say-so alone.
        assert_eq!(loaded.speculative_nullifiers, w.speculative_nullifiers);
        assert_eq!(loaded.speculative_shield_auths, w.speculative_shield_auths);
        assert_eq!(loaded.canonical_next_shield_nonces, w.canonical_next_shield_nonces);
        assert_eq!(loaded.pending_leaves, w.pending_leaves);
        assert_eq!(loaded.canonical_nullifiers, w.canonical_nullifiers, "canonical nullifiers must survive an encrypted round-trip");
        assert!(!loaded.canonical_nullifiers_known, "known flag must round-trip as inserted (false without a canonical sync)");

        // Tampered ciphertext bit fails MAC check
        let mut raw = fs::read(&path).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        fs::write(&path, &raw).unwrap();
        assert!(Wallet::load_encrypted(&path, "correct-horse-battery").is_err());

        // Debug output redacts seed
        let dbg = format!("{loaded:?}");
        assert!(dbg.contains("[redacted]"), "Debug must redact seed: {dbg}");
        assert!(!dbg.contains(&hex::encode(loaded.seed_bytes())));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn onchain_encrypted_memo_scan_and_reorg_reconciliation_e2e() {
        let mut alice = Wallet::generate(LedgerNetwork::Regtest);
        let mut bob = Wallet::generate(LedgerNetwork::Regtest);
        let mut pool = Pool::new(LedgerNetwork::Regtest);

        // 1. Alice shields 100_000_000 MSC with an encrypted memo to herself
        let shield = alice
            .prepare_with_memos(
                PrivateDeltaMode::Shield,
                ASSET_MSC,
                100_000_000,
                None,
                None,
                None,
            )
            .expect("prepare shield");
        // MCPM1 self memo plus the preserved MCSR1 seed-recovery memo.
        assert_eq!(
            shield.pt.encrypted_memos.len(),
            MEMO_RECORD_LEN + SELF_RECOVERY_MEMO_LEN
        );
        let shield_wire = wire::encode(LedgerNetwork::Regtest, &shield.pt);
        assert_eq!(pool.apply_wire(&shield_wire, Some([0x11u8; 36])), MCPT_OK);
        alice.apply_prepared(&shield);

        // 2. Alice transfers 40_000_000 MSC privately to Bob with on-chain encrypted memos
        let bob_addr = bob.private_address();
        let bob_vpk = bob.viewing_pubkey();
        let transfer = alice
            .prepare_with_memos(
                PrivateDeltaMode::Transfer,
                ASSET_MSC,
                40_000_000,
                Some(&bob_addr),
                Some(&bob_vpk),
                None,
            )
            .expect("prepare transfer with memos");
        // Bob's note memo + Alice's 60_000_000 change memo + Alice's preserved
        // MCSR1 seed-recovery memo for the change (234 + 84 = 318 B <= 512 B).
        assert_eq!(
            transfer.pt.encrypted_memos.len(),
            2 * MEMO_RECORD_LEN + SELF_RECOVERY_MEMO_LEN
        );
        let transfer_wire = wire::encode(LedgerNetwork::Regtest, &transfer.pt);
        assert_eq!(pool.apply_wire(&transfer_wire, None), MCPT_OK);
        alice.apply_prepared(&transfer);

        // 3. Bob scans ONLY the on-chain PrivateTransfers (ZERO out-of-band packet!)
        assert_eq!(bob.scan_transfer(&shield.pt).expect("scan shield"), 0);
        assert_eq!(bob.scan_transfer(&transfer.pt).expect("scan transfer"), 1);
        // Standalone scans are quarantined: discovered, but not spendable
        // and not in the canonical tree until canonical sync promotes them.
        assert_eq!(bob.pending_notes.len(), 1);
        assert_eq!(bob.pending_notes[0].amount, 40_000_000);
        assert!(!bob.pending_notes[0].spent && !bob.pending_notes[0].confirmed);
        assert!(bob.notes.is_empty(), "scanned notes must not enter spendable notes");
        assert_eq!(bob.unspent_balance(ASSET_MSC), 0);
        assert_eq!(bob.leaves.len(), 0);
        assert_eq!(bob.pending_leaves.len(), 4);
        // Scanning again is idempotent
        assert_eq!(bob.scan_transfer(&transfer.pt).expect("rescan"), 0);
        assert_eq!(bob.pending_notes.len(), 1);

        // 4. Spoofed memo (encrypted to Bob with wrong amount) must be ignored
        let mut spoofed_pt = transfer.pt.clone();
        let fake_salt = StarkDigest([1, 2, 3, 4, 5, 6, 7, 8]);
        let bad_memo =
            encrypt_note_memo(LedgerNetwork::Regtest, &bob_vpk, ASSET_MSC, 999_999, &fake_salt)
                .unwrap();
        spoofed_pt.encrypted_memos = encode_memo_bundle(&[bad_memo]).unwrap();
        let mut bob_fresh = Wallet::from_seed_for_test(LedgerNetwork::Regtest, *bob.seed_bytes());
        assert_eq!(bob_fresh.scan_transfer(&shield.pt).unwrap(), 0);
        assert_eq!(bob_fresh.scan_transfer(&spoofed_pt).unwrap(), 0);
        assert!(bob_fresh.notes.is_empty() && bob_fresh.pending_notes.is_empty(), "spoofed memo must never credit wallet");

        // 4b. Untrusted arbitrary non-MCPM1 on-chain memo bytes must return Ok(0) (no scan DoS),
        //     and a malformed first record in a bundle must not prevent discovering a valid second record.
        let mut third_party_pt = transfer.pt.clone();
        third_party_pt.encrypted_memos = b"unrelated third-party opaque memo bytes!".to_vec();
        let mut bob_untrusted =
            Wallet::from_seed_for_test(LedgerNetwork::Regtest, *bob.seed_bytes());
        assert_eq!(bob_untrusted.scan_transfer(&shield.pt).unwrap(), 0);
        assert_eq!(
            bob_untrusted.scan_transfer(&third_party_pt).unwrap(),
            0,
            "non-MCPM1 on-chain memo bytes must be skipped cleanly without error"
        );
        assert_eq!(bob_untrusted.pending_leaves.len(), 4);
        assert_eq!(bob_untrusted.leaves.len(), 0);

        let mut mixed_pt = transfer.pt.clone();
        let mut bad_rec = [0u8; MEMO_RECORD_LEN];
        bad_rec[0..4].copy_from_slice(&MEMO_MAGIC);
        bad_rec[4] = MEMO_VERSION;
        // All-zero ephemeral pubkey triggers low-order rejection in decrypt_note_memo
        let valid_bob_rec: [u8; MEMO_RECORD_LEN] =
            transfer.pt.encrypted_memos[0..MEMO_RECORD_LEN].try_into().unwrap();
        mixed_pt.encrypted_memos = encode_memo_bundle(&[bad_rec, valid_bob_rec]).unwrap();
        let mut bob_mixed = Wallet::from_seed_for_test(LedgerNetwork::Regtest, *bob.seed_bytes());
        assert_eq!(bob_mixed.scan_transfer(&shield.pt).unwrap(), 0);
        assert_eq!(
            bob_mixed.scan_transfer(&mixed_pt).unwrap(),
            1,
            "malformed memo record must be skipped so valid sibling memo is still discovered"
        );
        assert_eq!(bob_mixed.pending_notes.len(), 1);
        assert_eq!(bob_mixed.pending_notes[0].amount, 40_000_000);
        assert!(bob_mixed.notes.is_empty());

        // 5. Reorg reconciliation: simulate the transfer tx being reorged out!
        // Only shield's 2 leaves survive on chain, with no spent nullifiers.
        let surviving_leaves = shield.pt.statement.new_commitments.to_vec();
        let (pruned, newly_spent, unmarked) =
            alice.reconcile_chain_leaves(&surviving_leaves, &[]);
        assert_eq!(pruned, 1, "orphaned 60M change note must be pruned");
        assert_eq!(newly_spent, 0);
        assert_eq!(unmarked, 1, "original 100M note must be unmarked spent after reorg");
        let spendable: Vec<&Note> = alice.notes.iter().filter(|n| n.amount > 0 && !n.spent).collect();
        assert_eq!(spendable.len(), 1);
        assert_eq!(spendable[0].amount, 100_000_000);
    }

    #[test]
    fn memo_payment_recoverable_from_seed_alone() {
        let net = LedgerNetwork::Regtest;
        let mut alice = Wallet::generate(net);
        let alice_seed = *alice.seed_bytes();
        let bob = Wallet::generate(net);
        let bob_seed = *bob.seed_bytes();
        let mut pool = Pool::new(net);
        let mut wires: Vec<Vec<u8>> = Vec::new();

        // Alice shields 100 with memos, then pays Bob 40 with memos.
        let shield = alice
            .prepare_with_memos(PrivateDeltaMode::Shield, ASSET_MSC, 100, None, None, None)
            .expect("prepare shield with memos");
        let w = wire::encode(net, &shield.pt);
        assert_eq!(pool.apply_wire(&w, Some([0x21u8; 36])), MCPT_OK);
        alice.apply_prepared(&shield);
        wires.push(w);

        let bob_addr = bob.private_address();
        let bob_vpk = bob.viewing_pubkey();
        let transfer = alice
            .prepare_with_memos(
                PrivateDeltaMode::Transfer,
                ASSET_MSC,
                40,
                Some(&bob_addr),
                Some(&bob_vpk),
                None,
            )
            .expect("prepare memo payment to Bob");
        let w = wire::encode(net, &transfer.pt);
        assert_eq!(pool.apply_wire(&w, None), MCPT_OK);
        alice.apply_prepared(&transfer);
        wires.push(w);

        // Seed alone (+ public wires) must recover Alice's 60 change...
        let alice_recovered = Wallet::recover_from_seed_and_wires(net, alice_seed, &wires)
            .expect("recover Alice from seed alone");
        assert_eq!(
            alice_recovered.unspent_balance(ASSET_MSC),
            60,
            "memo sends must keep seed recovery for the sender's change"
        );

        // ...and Bob's 40 memo payment.
        let bob_recovered = Wallet::recover_from_seed_and_wires(net, bob_seed, &wires)
            .expect("recover Bob from seed alone");
        assert_eq!(
            bob_recovered.unspent_balance(ASSET_MSC),
            40,
            "memo payment must be recoverable by the recipient from the seed alone"
        );
        assert_eq!(bob_recovered.notes.iter().filter(|n| !n.spent).count(), 1);
    }

    #[test]
    fn scan_transfer_refuses_forged_unverified_transfer() {
        let net = LedgerNetwork::Regtest;
        let mut alice = Wallet::generate(net);
        let mut bob = Wallet::generate(net);
        let mut pool = Pool::new(net);

        let shield = alice
            .prepare_with_memos(PrivateDeltaMode::Shield, ASSET_MSC, 100, None, None, None)
            .expect("prepare shield");
        assert_eq!(
            pool.apply_wire(&wire::encode(net, &shield.pt), Some([0x31u8; 36])),
            MCPT_OK
        );
        alice.apply_prepared(&shield);

        let bob_addr = bob.private_address();
        let bob_vpk = bob.viewing_pubkey();
        let transfer = alice
            .prepare_with_memos(
                PrivateDeltaMode::Transfer,
                ASSET_MSC,
                40,
                Some(&bob_addr),
                Some(&bob_vpk),
                None,
            )
            .expect("prepare transfer");
        assert_eq!(
            pool.apply_wire(&wire::encode(net, &transfer.pt), None),
            MCPT_OK
        );

        // Attack: the genuine memo/commitments, but a forged STARK proof.
        // An unverified transfer must not be credited at all (and must not
        // pollute Bob's leaf tree), let alone credited as confirmed.
        let mut forged = transfer.pt.clone();
        forged.stark_proof = b"forged-unverified-proof".to_vec();
        assert_eq!(bob.scan_transfer(&shield.pt).expect("scan shield"), 0);
        assert_eq!(
            bob.scan_transfer(&forged).expect("scan forged transfer"),
            0,
            "forged/unverified transfer must not be credited"
        );
        assert!(bob.notes.is_empty() && bob.pending_notes.is_empty(), "forged transfer must never credit a note");
        assert_eq!(bob.unspent_balance(ASSET_MSC), 0);
        assert_eq!(bob.pending_leaves.len(), 2, "forged transfer must not append leaves");
        assert_eq!(bob.leaves.len(), 0);

        // The genuine, verified transfer still discovers exactly one note.
        // A standalone scan cannot prove consensus acceptance, so it stays
        // quarantined until canonical WAL sync promotes it.
        assert_eq!(bob.scan_transfer(&transfer.pt).expect("scan genuine transfer"), 1);
        assert_eq!(bob.pending_notes.len(), 1);
        assert_eq!(bob.pending_notes[0].amount, 40);
        assert!(!bob.pending_notes[0].confirmed, "scanned note is unconfirmed before WAL sync");
        assert!(bob.notes.is_empty());
        assert_eq!(bob.pending_leaves.len(), 4);
        bob.sync_from_wal(&pool.snapshot()).expect("wal sync");
        assert_eq!(bob.notes.len(), 1);
        assert!(bob.notes[0].confirmed, "WAL sync promotes and confirms the scanned note");
        assert_eq!(bob.leaves.len(), 4);
        assert!(bob.pending_notes.is_empty() && bob.pending_leaves.is_empty());
        assert_eq!(bob.unspent_balance(ASSET_MSC), 40);
    }

    /// Attack (B-1a): an unfunded `Shield` from a throwaway wallet has a
    /// valid self-signed authorization and a valid dummy-input proof, but
    /// consensus rejects it for lack of L1 funding. Scanning it must never
    /// mint a confirmed note, and it must never wedge WAL sync.
    #[test]
    fn scan_transfer_unfunded_shield_never_confirmed_and_never_wedges_wal() {
        let net = LedgerNetwork::Regtest;
        let mut alice = Wallet::generate(net);
        let mut bob = Wallet::generate(net);
        let mut pool = Pool::new(net);

        let shield = alice
            .prepare_with_memos(PrivateDeltaMode::Shield, ASSET_MSC, 100, None, None, None)
            .expect("prepare genuine shield");
        assert_eq!(
            pool.apply_wire(&wire::encode(net, &shield.pt), Some([0x41u8; 36])),
            MCPT_OK
        );
        alice.apply_prepared(&shield);
        assert_eq!(bob.scan_transfer(&shield.pt).expect("scan shield"), 0);

        // Attacker with 0 MSC on L1 proves against the public known root.
        let mut attacker = Wallet::generate(net);
        attacker.leaves = shield.pt.statement.new_commitments.to_vec();
        let bob_addr = bob.private_address();
        let bob_vpk = bob.viewing_pubkey();
        let forged = attacker
            .prepare_with_memos(
                PrivateDeltaMode::Shield,
                ASSET_MSC,
                1_000_000_000,
                Some(&bob_addr),
                Some(&bob_vpk),
                None,
            )
            .expect("prepare unfunded shield");
        assert_ne!(
            pool.apply_wire(&wire::encode(net, &forged.pt), None),
            MCPT_OK,
            "consensus must reject the unfunded shield"
        );

        let discovered = bob.scan_transfer(&forged.pt).expect("scan unfunded shield");
        assert_eq!(discovered, 1, "memo is discovered into quarantine only");
        assert!(bob.notes.is_empty(), "unfunded shield must not enter spendable notes");
        assert!(
            bob.pending_notes.iter().all(|n| !n.confirmed),
            "a scanned shield can never be confirmed without canonical WAL evidence"
        );
        assert_eq!(bob.unspent_balance(ASSET_MSC), 0);
        assert_eq!(bob.leaves.len(), 0, "unfunded shield must not pollute canonical leaves");
        assert_eq!(bob.pending_leaves.len(), 4);
        // WAL sync against the canonical pool must succeed and must leave
        // the forged note unspendable with the canonical leaf count.
        bob.sync_from_wal(&pool.snapshot())
            .expect("unfunded scanned shield must not wedge WAL sync");
        assert_eq!(bob.leaves.len(), 2, "canonical WAL leaves replace scanned leaves");
        assert!(
            bob.notes.iter().all(|n| n.spent || !n.confirmed),
            "forged note must not survive WAL sync as confirmed unspent"
        );
        assert_eq!(
            bob.notes.iter().filter(|n| !n.spent && n.confirmed).count(),
            0
        );
    }

    /// Attack (B-1b): replaying transfers that spend an already-unshielded
    /// note (consensus: nullifier already spent) must not credit fresh
    /// confirmed balance each time, and must not wedge WAL sync.
    #[test]
    fn scan_transfer_double_spend_replay_never_confirmed_and_never_wedges_wal() {
        let net = LedgerNetwork::Regtest;
        let mut alice = Wallet::generate(net);
        let mut bob = Wallet::generate(net);
        let mut pool = Pool::new(net);

        let shield = alice
            .prepare_with_memos(PrivateDeltaMode::Shield, ASSET_MSC, 100, None, None, None)
            .expect("prepare shield");
        assert_eq!(
            pool.apply_wire(&wire::encode(net, &shield.pt), Some([0x51u8; 36])),
            MCPT_OK
        );
        alice.apply_prepared(&shield);
        let alice_before_unshield = alice.clone();

        // Alice legitimately unshields the full 100; pool supply is now 0.
        let alice_pk = alice.btc_key().expect("btc key").compressed_pubkey();
        let unshield = alice
            .prepare_with_memos(
                PrivateDeltaMode::Unshield,
                ASSET_MSC,
                100,
                None,
                None,
                Some(alice_pk),
            )
            .expect("prepare unshield");
        assert_eq!(pool.apply_wire(&wire::encode(net, &unshield.pt), None), MCPT_OK);
        alice.apply_prepared(&unshield);

        // Two conflicting replays of the spent note, each paying Bob 100.
        let bob_addr = bob.private_address();
        let bob_vpk = bob.viewing_pubkey();
        let mut replays = Vec::new();
        for _ in 0..2 {
            let replay = alice_before_unshield
                .prepare_with_memos(
                    PrivateDeltaMode::Transfer,
                    ASSET_MSC,
                    100,
                    Some(&bob_addr),
                    Some(&bob_vpk),
                    None,
                )
                .expect("prepare double-spend replay");
            assert_ne!(
                pool.apply_wire(&wire::encode(net, &replay.pt), None),
                MCPT_OK,
                "consensus must reject the double-spend replay"
            );
            replays.push(replay);
        }

        // Bob who scanned the genuine spend must refuse both replays outright.
        assert_eq!(bob.scan_transfer(&shield.pt).expect("scan shield"), 0);
        assert_eq!(bob.scan_transfer(&unshield.pt).expect("scan unshield"), 0);
        for replay in &replays {
            assert_eq!(
                bob.scan_transfer(&replay.pt).expect("scan replay"),
                0,
                "replay of an already-scanned nullifier must be refused"
            );
        }
        assert!(bob.notes.is_empty() && bob.pending_notes.is_empty(), "double-spend replays must credit nothing");
        assert_eq!(bob.pending_leaves.len(), 4);
        assert_eq!(bob.leaves.len(), 0);

        // Bob who missed the genuine spend may discover at most one
        // unconfirmed note from the replays, never a second replay credit,
        // and WAL sync must still succeed and neutralize it.
        let mut bob2 = Wallet::from_seed_for_test(net, *bob.seed_bytes());
        assert_eq!(bob2.scan_transfer(&shield.pt).expect("scan shield"), 0);
        let first = bob2.scan_transfer(&replays[0].pt).expect("scan replay 1");
        let second = bob2.scan_transfer(&replays[1].pt).expect("scan replay 2");
        assert!(first <= 1 && second == 0, "second replay must be refused ({first}, {second})");
        assert!(bob2.pending_notes.len() <= 1, "replays must not stack credits");
        assert!(bob2.notes.is_empty(), "replays must not enter spendable notes");
        assert!(
            bob2.pending_notes.iter().all(|n| !n.confirmed),
            "replay-discovered notes must stay unconfirmed until WAL sync"
        );
        bob2.sync_from_wal(&pool.snapshot())
            .expect("double-spend replay must not wedge WAL sync");
        assert_eq!(bob2.leaves.len(), 4);
        assert_eq!(
            bob2.notes.iter().filter(|n| !n.spent && n.confirmed).count(),
            0,
            "replay note must not survive WAL sync as confirmed unspent"
        );
    }

    /// Attacks (B-2a/B-2b): a garbage-proof commitment collision must be
    /// skipped with `Ok(0)` (never `Err`), and consensus-invalid transfers
    /// (oversized memo blob) must not append leaves.
    #[test]
    fn scan_transfer_collision_and_oversized_memo_are_skipped_without_mutation() {
        let net = LedgerNetwork::Regtest;
        let mut alice = Wallet::generate(net);
        let mut bob = Wallet::generate(net);
        let mut pool = Pool::new(net);

        let shield = alice
            .prepare_with_memos(PrivateDeltaMode::Shield, ASSET_MSC, 100, None, None, None)
            .expect("prepare shield");
        assert_eq!(
            pool.apply_wire(&wire::encode(net, &shield.pt), Some([0x61u8; 36])),
            MCPT_OK
        );
        alice.apply_prepared(&shield);
        let bob_addr = bob.private_address();
        let bob_vpk = bob.viewing_pubkey();
        let transfer = alice
            .prepare_with_memos(
                PrivateDeltaMode::Transfer,
                ASSET_MSC,
                40,
                Some(&bob_addr),
                Some(&bob_vpk),
                None,
            )
            .expect("prepare transfer");
        assert_eq!(pool.apply_wire(&wire::encode(net, &transfer.pt), None), MCPT_OK);

        assert_eq!(bob.scan_transfer(&shield.pt).expect("scan shield"), 0);

        // 0-cost forged collision: cms[0] reuses a known leaf, cms[1] differs.
        let mut collision = transfer.pt.clone();
        collision.statement.new_commitments = [
            shield.pt.statement.new_commitments[0],
            StarkDigest([7, 1, 1, 1, 1, 1, 1, 1]).to_bytes(),
        ];
        collision.stark_proof = b"garbage".to_vec();
        assert_eq!(
            bob.scan_transfer(&collision).expect("collision must not error (scanner DoS)"),
            0
        );
        assert_eq!(bob.pending_leaves.len(), 2, "collision must not mutate leaves");
        assert_eq!(bob.leaves.len(), 0);
        assert!(bob.notes.is_empty() && bob.pending_notes.is_empty());

        // 513-byte memo blob (consensus cap is 512): proof still verifies
        // because memos are outside the statement, so only the explicit
        // length gate can refuse it before leaf insertion.
        let mut oversized = transfer.pt.clone();
        oversized.encrypted_memos = vec![0u8; 513];
        assert_eq!(bob.scan_transfer(&oversized).expect("scan oversized"), 0);
        assert_eq!(bob.pending_leaves.len(), 2, "oversized-memo transfer must not append leaves");
        assert!(bob.notes.is_empty() && bob.pending_notes.is_empty());

        // The genuine transfer still scans and discovers Bob's note.
        assert_eq!(bob.scan_transfer(&transfer.pt).expect("scan genuine"), 1);
        assert_eq!(bob.pending_leaves.len(), 4);
        assert_eq!(bob.pending_notes.len(), 1);
        assert!(!bob.pending_notes[0].confirmed, "scanned notes stay quarantined until WAL sync");
        bob.sync_from_wal(&pool.snapshot()).expect("wal sync");
        assert_eq!(bob.leaves.len(), 4);
        assert!(bob.notes[0].confirmed, "WAL sync confirms the genuine note");
    }

    /// Attack (B-2b): an `Unshield` whose bound account is an off-curve
    /// compressed pubkey is rejected by consensus and must not append leaves.
    #[test]
    fn scan_transfer_off_curve_unshield_does_not_append_leaves() {
        let net = LedgerNetwork::Regtest;
        let mut alice = Wallet::generate(net);
        let mut bob = Wallet::generate(net);
        let mut pool = Pool::new(net);

        let shield = alice
            .prepare_with_memos(PrivateDeltaMode::Shield, ASSET_MSC, 100, None, None, None)
            .expect("prepare shield");
        assert_eq!(
            pool.apply_wire(&wire::encode(net, &shield.pt), Some([0x71u8; 36])),
            MCPT_OK
        );
        alice.apply_prepared(&shield);

        let mut off_curve = [0u8; 33];
        off_curve[0] = 0x02;
        assert!(mastercoin_tx::validate_compressed_pubkey(&off_curve).is_err());
        let bad_unshield = alice
            .prepare_with_memos(
                PrivateDeltaMode::Unshield,
                ASSET_MSC,
                40,
                None,
                None,
                Some(off_curve),
            )
            .expect("prepare off-curve unshield");
        assert_ne!(
            pool.apply_wire(&wire::encode(net, &bad_unshield.pt), None),
            MCPT_OK,
            "consensus must reject the off-curve unshield"
        );

        assert_eq!(bob.scan_transfer(&shield.pt).expect("scan shield"), 0);
        assert_eq!(bob.scan_transfer(&bad_unshield.pt).expect("scan bad unshield"), 0);
        assert_eq!(bob.pending_leaves.len(), 2, "off-curve unshield must not append leaves");
        assert_eq!(bob.leaves.len(), 0);
        assert!(bob.notes.is_empty() && bob.pending_notes.is_empty());
    }

    /// Capacity gates (B-2b): in exit-only mode a scanned `Transfer` must
    /// be refused before any root/proof work, and in terminal-drain mode a
    /// scanned `Unshield` with non-canonical commitments must be refused
    /// without inserting leaves.
    #[test]
    fn scan_transfer_refuses_entry_cap_and_terminal_drain_violations() {
        let net = LedgerNetwork::Regtest;
        let mut alice = Wallet::generate(net);
        let bob = Wallet::generate(net);
        let mut pool = Pool::new(net);

        let shield = alice
            .prepare_with_memos(PrivateDeltaMode::Shield, ASSET_MSC, 100, None, None, None)
            .expect("prepare shield");
        assert_eq!(
            pool.apply_wire(&wire::encode(net, &shield.pt), Some([0x81u8; 36])),
            MCPT_OK
        );
        alice.apply_prepared(&shield);
        let bob_addr = bob.private_address();
        let bob_vpk = bob.viewing_pubkey();
        let transfer = alice
            .prepare_with_memos(
                PrivateDeltaMode::Transfer,
                ASSET_MSC,
                40,
                Some(&bob_addr),
                Some(&bob_vpk),
                None,
            )
            .expect("prepare transfer");

        let filler = StarkDigest([3, 1, 4, 1, 5, 9, 2, 6]).to_bytes();
        // NOTE_TREE_ENTRY_CAP is 349_524 leaves: past it only Unshield may enter.
        let mut bob_full = Wallet::from_seed_for_test(net, *bob.seed_bytes());
        bob_full.leaves = vec![filler; 349_524];
        assert_eq!(bob_full.scan_transfer(&transfer.pt).expect("scan at entry cap"), 0);
        assert_eq!(bob_full.leaves.len(), 349_524, "entry-cap scan must not append leaves");
        assert!(bob_full.pending_leaves.is_empty());
        assert!(bob_full.notes.is_empty() && bob_full.pending_notes.is_empty());

        // Terminal drain (past 1_048_574 leaves): Unshield must carry the
        // canonical zero commitments and inserts nothing. A transfer-shaped
        // pair of commitments is not canonical, so it is refused as-is.
        let mut drain_pt = transfer.pt.clone();
        drain_pt.statement.mode = PrivateDeltaMode::Unshield;
        drain_pt.statement.delta_amount = 40;
        drain_pt.statement.bound_account =
            Some(alice.btc_key().expect("btc key").compressed_pubkey());
        let mut bob_drain = Wallet::from_seed_for_test(net, *bob.seed_bytes());
        bob_drain.leaves = vec![filler; 1_048_576];
        assert_eq!(bob_drain.scan_transfer(&drain_pt).expect("scan terminal drain"), 0);
        assert_eq!(bob_drain.leaves.len(), 1_048_576, "terminal drain must not append leaves");
        assert!(bob_drain.pending_leaves.is_empty());
        assert!(bob_drain.notes.is_empty() && bob_drain.pending_notes.is_empty());
    }

    /// Regression (Gemini B-1): a scanned transfer that is reorged out must
    /// not blackhole the legitimate replacement spend of the same note.
    #[test]
    fn regression_b1_reorg_clears_speculative_nullifier_blackhole() {
        let net = LedgerNetwork::Regtest;
        let mut alice = Wallet::generate(net);
        let mut bob = Wallet::generate(net);
        let mut pool = Pool::new(net);
        let shield = alice
            .prepare_with_memos(PrivateDeltaMode::Shield, ASSET_MSC, 100, None, None, None)
            .expect("shield");
        assert_eq!(pool.apply_wire(&wire::encode(net, &shield.pt), Some([0x91u8; 36])), MCPT_OK);
        alice.apply_prepared(&shield);
        let alice_pre_transfer = alice.clone();
        let bob_addr = bob.private_address();
        let bob_vpk = bob.viewing_pubkey();
        let t1 = alice
            .prepare_with_memos(PrivateDeltaMode::Transfer, ASSET_MSC, 40, Some(&bob_addr), Some(&bob_vpk), None)
            .expect("t1");
        assert_eq!(bob.scan_transfer(&shield.pt).unwrap(), 0);
        assert_eq!(bob.scan_transfer(&t1.pt).unwrap(), 1);
        // T1 is reorged out: canonical chain keeps only the shield pair.
        let surviving = shield.pt.statement.new_commitments.to_vec();
        bob.reconcile_chain_leaves(&surviving, &[]);
        // Alice re-spends the same (never canonically spent) note to Bob.
        let t2 = alice_pre_transfer
            .prepare_with_memos(PrivateDeltaMode::Transfer, ASSET_MSC, 40, Some(&bob_addr), Some(&bob_vpk), None)
            .expect("t2 replacement");
        assert_eq!(t2.pt.statement.nullifiers[0], t1.pt.statement.nullifiers[0]);
        assert_eq!(
            bob.scan_transfer(&t2.pt).unwrap(),
            1,
            "reorged speculative nullifier must not blackhole the replacement transfer"
        );
    }

    /// Regression (Gemini B-1): a reorged Shield nonce may be retried, but a
    /// Shield nonce already consumed canonically (per WAL next_nonces) must
    /// be refused even by a wallet that never scanned the original.
    #[test]
    fn regression_b1_shield_nonce_reorg_retry_and_canonical_replay() {
        let net = LedgerNetwork::Regtest;
        let alice = Wallet::generate(net);
        let mut bob = Wallet::generate(net);
        let bob_addr = bob.private_address();
        let bob_vpk = bob.viewing_pubkey();
        // S1 at nonce 0 is scanned by Bob, then reorged away (empty WAL).
        let s1 = alice
            .prepare_with_memos(PrivateDeltaMode::Shield, ASSET_MSC, 50, Some(&bob_addr), Some(&bob_vpk), None)
            .expect("s1");
        assert_eq!(bob.scan_transfer(&s1.pt).unwrap(), 1);
        let empty_pool = Pool::new(net);
        bob.sync_from_wal(&empty_pool.snapshot()).expect("sync empty wal");
        let s2 = alice
            .prepare_with_memos(PrivateDeltaMode::Shield, ASSET_MSC, 50, Some(&bob_addr), Some(&bob_vpk), None)
            .expect("s2 retry at nonce 0");
        assert_eq!(s2.pt.shield_auth.as_ref().unwrap().nonce, 0);
        assert_eq!(
            bob.scan_transfer(&s2.pt).unwrap(),
            1,
            "reorged shield nonce must not blackhole the legitimate retry"
        );
        // Canonical replay: WAL says Alice's next nonce is 1, so a fresh
        // nonce-0 Shield (fresh dummy nullifiers) must be refused.
        let mut alice2 = Wallet::generate(net);
        let mut pool = Pool::new(net);
        let funded = alice2
            .prepare_with_memos(PrivateDeltaMode::Shield, ASSET_MSC, 100, None, None, None)
            .expect("funded shield");
        assert_eq!(pool.apply_wire(&wire::encode(net, &funded.pt), Some([0xa1u8; 36])), MCPT_OK);
        alice2.apply_prepared(&funded);
        let mut bob2 = Wallet::from_seed_for_test(net, *bob.seed_bytes());
        bob2.sync_from_wal(&pool.snapshot()).expect("bob2 wal sync");
        let mut alice_replay = Wallet::from_seed_for_test(net, *alice2.seed_bytes());
        alice_replay.leaves = funded.pt.statement.new_commitments.to_vec();
        let replay = alice_replay
            .prepare_with_memos(PrivateDeltaMode::Shield, ASSET_MSC, 50, Some(&bob_addr), Some(&bob_vpk), None)
            .expect("replay shield at nonce 0");
        assert_eq!(replay.pt.shield_auth.as_ref().unwrap().nonce, 0);
        assert_eq!(
            bob2.scan_transfer(&replay.pt).unwrap(),
            0,
            "canonically consumed shield nonce must be refused after WAL sync"
        );
        assert_eq!(bob2.unspent_balance(ASSET_MSC), 0);
    }

    #[test]
    fn regression_deepseek_reconcile_reorg_shield_nonce_retry() {
        let net = LedgerNetwork::Regtest;
        let mut alice = Wallet::generate(net);
        let alice_seed = *alice.seed_bytes();
        let alice_acct = alice.btc_key().unwrap().compressed_pubkey();
        let mut bob = Wallet::generate(net);
        let bob_addr = bob.private_address(); let bob_vpk = bob.viewing_pubkey();
        let mut pool = Pool::new(net);
        let s1 = alice.prepare_with_memos(PrivateDeltaMode::Shield, ASSET_MSC, 50, Some(&bob_addr), Some(&bob_vpk), None).expect("s1");
        assert_eq!(pool.apply_wire(&wire::encode(net, &s1.pt), Some([0xd1u8; 36])), MCPT_OK);
        alice.apply_prepared(&s1);
        assert_eq!(alice.shield_nonce, 1);
        bob.sync_from_wal(&pool.snapshot()).expect("bob wal sync");
        assert_eq!(bob.canonical_next_shield_nonces.get(&alice_acct), Some(&1));
        // Alice's own nonce: still-canonical keeps it, reorged-out drops it.
        alice.reconcile_chain_leaves(&s1.pt.statement.new_commitments.to_vec(), &[]);
        assert_eq!(alice.shield_nonce, 1, "nonce still canonical must not be reusable");
        // Reorg: shield leaves gone. Reconcile (not WAL sync) must clear stale replay state.
        bob.reconcile_chain_leaves(&[], &[]);
        assert_eq!(bob.canonical_next_shield_nonces.get(&alice_acct), None, "stale canonical next nonce must be dropped after reorg reconcile");
        alice.reconcile_chain_leaves(&[], &[]);
        assert_eq!(alice.shield_nonce, 0, "own reorged shield nonce must be reusable");
        let retry_wallet = Wallet::from_seed_for_test(net, alice_seed);
        let s2 = retry_wallet.prepare_with_memos(PrivateDeltaMode::Shield, ASSET_MSC, 50, Some(&bob_addr), Some(&bob_vpk), None).expect("retry");
        assert_eq!(s2.pt.shield_auth.as_ref().unwrap().nonce, 0);
        assert_eq!(bob.scan_transfer(&s2.pt).unwrap(), 1, "legitimate nonce-0 retry must be scanned after reconcile");
    }

    #[test]
    fn regression_deepseek_reconcile_keeps_still_canonical_shield_nonce() {
        let net = LedgerNetwork::Regtest;
        let mut alice = Wallet::generate(net);
        let alice_seed = *alice.seed_bytes();
        let alice_acct = alice.btc_key().unwrap().compressed_pubkey();
        let mut bob = Wallet::generate(net);
        let bob_addr = bob.private_address(); let bob_vpk = bob.viewing_pubkey();
        let mut pool = Pool::new(net);
        let s1 = alice.prepare_with_memos(PrivateDeltaMode::Shield, ASSET_MSC, 50, Some(&bob_addr), Some(&bob_vpk), None).expect("s1");
        assert_eq!(pool.apply_wire(&wire::encode(net, &s1.pt), Some([0xd2u8; 36])), MCPT_OK);
        alice.apply_prepared(&s1);
        bob.sync_from_wal(&pool.snapshot()).expect("bob wal sync");
        bob.reconcile_chain_leaves(&s1.pt.statement.new_commitments.to_vec(), &[]);
        assert_eq!(bob.canonical_next_shield_nonces.get(&alice_acct), Some(&1), "still-canonical nonce must stay replay-protected");
        let replay_wallet = Wallet::from_seed_for_test(net, alice_seed);
        let replay = replay_wallet.prepare_with_memos(PrivateDeltaMode::Shield, ASSET_MSC, 50, Some(&bob_addr), Some(&bob_vpk), None).expect("replay");
        assert_eq!(replay.pt.shield_auth.as_ref().unwrap().nonce, 0);
        assert_eq!(bob.scan_transfer(&replay.pt).unwrap(), 0, "nonce still consumed on reconciled chain must be refused");
    }

    /// Regression (Gemini B-3): an unfunded scanned Shield must stay out of
    /// the canonical leaf tree, the spendable notes and the balance.
    #[test]
    fn regression_b3_unfunded_shield_quarantined_from_balance_and_tree() {
        let net = LedgerNetwork::Regtest;
        let mut alice = Wallet::generate(net);
        let mut bob = Wallet::generate(net);
        let mut pool = Pool::new(net);
        let shield = alice
            .prepare_with_memos(PrivateDeltaMode::Shield, ASSET_MSC, 100, None, None, None)
            .expect("genuine shield");
        assert_eq!(pool.apply_wire(&wire::encode(net, &shield.pt), Some([0xb1u8; 36])), MCPT_OK);
        alice.apply_prepared(&shield);
        bob.sync_from_wal(&pool.snapshot()).expect("bob canonical sync");
        assert_eq!(bob.leaves.len(), 2);
        let root_before = bob.tree().root().to_bytes();
        let mut attacker = Wallet::generate(net);
        attacker.leaves = shield.pt.statement.new_commitments.to_vec();
        let bob_addr = bob.private_address();
        let bob_vpk = bob.viewing_pubkey();
        let forged = attacker
            .prepare_with_memos(PrivateDeltaMode::Shield, ASSET_MSC, 1_000_000_000, Some(&bob_addr), Some(&bob_vpk), None)
            .expect("unfunded shield");
        assert_ne!(pool.apply_wire(&wire::encode(net, &forged.pt), None), MCPT_OK);
        let _ = bob.scan_transfer(&forged.pt).unwrap();
        assert_eq!(bob.unspent_balance(ASSET_MSC), 0, "unfunded shield must not inflate balance");
        assert!(bob.notes.is_empty(), "unfunded shield must not enter spendable notes");
        assert_eq!(bob.leaves.len(), 2, "unfunded shield must not pollute canonical leaves");
        assert_eq!(bob.tree().root().to_bytes(), root_before, "canonical tree root must be unchanged");
    }

    /// Regression (Gemini B-2): an empty STARK proof must be refused by the
    /// cheap shape gate, before any Merkle-root or proof work.
    #[test]
    fn regression_b2_empty_proof_refused_by_shape() {
        let net = LedgerNetwork::Regtest;
        let mut alice = Wallet::generate(net);
        let shield = alice
            .prepare_with_memos(PrivateDeltaMode::Shield, ASSET_MSC, 100, None, None, None)
            .expect("shield");
        alice.apply_prepared(&shield);
        let bob = Wallet::generate(net);
        let bob_addr = bob.private_address();
        let mut forged = alice
            .prepare_with_memos(PrivateDeltaMode::Transfer, ASSET_MSC, 40, Some(&bob_addr), None, None)
            .expect("transfer")
            .pt;
        forged.stark_proof = Vec::new();
        assert_eq!(
            scanned_transfer_shape_ok(net, 2, false, &forged),
            None,
            "empty stark_proof must fail the shape gate before any root work"
        );
    }

    /// The incremental frontier cache must reproduce `NoteTree` prefix
    /// roots exactly (the pre-existing, independent implementation),
    /// across extension by pending leaves and across a full rebuild.
    #[test]
    fn scan_root_cache_matches_note_tree_prefix_roots() {
        use mastercoin_stark::NoteTree;
        let net = LedgerNetwork::Regtest;
        let leaf = |i: u32| StarkDigest([i + 1, 2, 3, 4, 5, 6, 7, 8]).to_bytes();
        let mut w = Wallet::from_seed_for_test(net, [0x5au8; 32]);
        w.leaves = (0..10u32).map(&leaf).collect();
        let check = |w: &mut Wallet, total: usize| {
            assert!(w.ensure_scan_root_cache());
            let cache = w.scan_root_cache.as_ref().unwrap().clone();
            assert_eq!(cache.root_at(0), Some(NoteTree::new(net).root().to_bytes()));
            for count in (2..=total).step_by(2) {
                let mut oracle = NoteTree::new(net);
                for i in 0..count {
                    oracle.push(StarkDigest::from_bytes(w.virtual_leaf_at(i).unwrap()).unwrap());
                }
                assert_eq!(cache.root_at(count), Some(oracle.root().to_bytes()), "prefix {count}");
            }
        };
        check(&mut w, 10);
        // Extend through pending leaves (prefix reuse path).
        w.pending_leaves = (10..14u32).map(&leaf).collect();
        check(&mut w, 14);
        // Replace leaves wholesale (rebuild path).
        w.pending_leaves.clear();
        w.leaves = (100..106u32).map(&leaf).collect();
        assert!(w.ensure_scan_root_cache());
        let mut oracle2 = NoteTree::new(net);
        for i in 100..106u32 {
            oracle2.push(StarkDigest::from_bytes(&leaf(i)).unwrap());
        }
        let cache = w.scan_root_cache.as_ref().unwrap();
        assert_eq!(cache.root_at(6), Some(oracle2.root().to_bytes()));
        assert_eq!(cache.root_at(5), None, "odd counts have no recorded root");
        assert_eq!(cache.root_at(8), None, "counts past the built prefix are unknown");
    }

    /// Regression (Gemini B-4): canonical (WAL-synced) nullifiers must not be
    /// persisted as one text line each inside the encrypted wallet payload.
    #[test]
    fn regression_b4_canonical_nullifiers_not_persisted_as_text_lines() {
        let net = LedgerNetwork::Regtest;
        let mut alice = Wallet::generate(net);
        let mut bob = Wallet::generate(net);
        let mut pool = Pool::new(net);
        let shield = alice
            .prepare_with_memos(PrivateDeltaMode::Shield, ASSET_MSC, 100, None, None, None)
            .expect("shield");
        assert_eq!(pool.apply_wire(&wire::encode(net, &shield.pt), Some([0xc1u8; 36])), MCPT_OK);
        alice.apply_prepared(&shield);
        bob.sync_from_wal(&pool.snapshot()).expect("bob wal sync");
        let text = bob.serialize_plaintext();
        assert!(
            !text.contains("seen_nullifier="),
            "canonical WAL nullifiers are rebuilt from the WAL, not persisted per-line"
        );
    }

    /// Regression (Gemini B-1, PR #1044 follow-up): a canonically spent
    /// note must stay spent after a wallet reload, and a replay of its
    /// spend must be refused. Fails on b3b5a04b, where canonical
    /// nullifiers were not persisted at all.
    #[test]
    fn regression_b1_post_reload_spent_note_stays_spent_and_replay_refused() {
        let net = LedgerNetwork::Regtest;
        let mut alice = Wallet::generate(net);
        let mut bob = Wallet::generate(net);
        let mut pool = Pool::new(net);
        let shield = alice
            .prepare_with_memos(PrivateDeltaMode::Shield, ASSET_MSC, 100, None, None, None)
            .expect("shield");
        assert_eq!(pool.apply_wire(&wire::encode(net, &shield.pt), Some([0xe1u8; 36])), MCPT_OK);
        alice.apply_prepared(&shield);
        let bob_addr = bob.private_address();
        let bob_vpk = bob.viewing_pubkey();
        let transfer = alice
            .prepare_with_memos(PrivateDeltaMode::Transfer, ASSET_MSC, 40, Some(&bob_addr), Some(&bob_vpk), None)
            .expect("transfer to bob");
        assert_eq!(pool.apply_wire(&wire::encode(net, &transfer.pt), None), MCPT_OK);
        alice.apply_prepared(&transfer);
        assert_eq!(bob.scan_transfer(&shield.pt).unwrap(), 0);
        assert_eq!(bob.scan_transfer(&transfer.pt).unwrap(), 1);
        bob.sync_from_wal(&pool.snapshot()).expect("bob wal sync");
        assert_eq!(bob.notes.len(), 1);
        assert!(bob.notes[0].confirmed && !bob.notes[0].spent);
        let orig_nf = crate::exit_recovery::note_nullifier(&bob, &bob.notes[0]);
        assert!(!bob.canonical_nullifiers.contains(&orig_nf), "bob's note is not spent yet at this point");
        // A replay spend of the same note, prepared from the pre-spend
        // snapshot and paying Bob himself so its memo would credit him.
        let bob_before_spend = bob.clone();
        let replay = bob_before_spend
            .prepare_with_memos(PrivateDeltaMode::Transfer, ASSET_MSC, 40, Some(&bob_addr), Some(&bob_vpk), None)
            .expect("replay spend");
        // Bob's genuine spend: 30 to Alice, 10 change back to Bob.
        let alice_addr = alice.private_address();
        let alice_vpk = alice.viewing_pubkey();
        let spend = bob
            .prepare_with_memos(PrivateDeltaMode::Transfer, ASSET_MSC, 30, Some(&alice_addr), Some(&alice_vpk), None)
            .expect("bob spend");
        assert_eq!(spend.pt.statement.nullifiers[0], replay.pt.statement.nullifiers[0], "both spends consume the same note (second input is a random dummy)");
        assert_eq!(pool.apply_wire(&wire::encode(net, &spend.pt), None), MCPT_OK);
        bob.apply_prepared(&spend);
        bob.sync_from_wal(&pool.snapshot()).expect("bob wal sync after spend");
        assert_eq!(bob.unspent_balance(ASSET_MSC), 10, "only the 10 change note stays spendable");
        // Reload through the same serialization the encrypted file uses.
        let text = bob.serialize_plaintext();
        let mut reloaded = Wallet::parse_plaintext(&text).expect("reload wallet");
        assert!(reloaded.canonical_nullifiers_known, "canonical knowledge must survive reload");
        assert!(reloaded.canonical_nullifiers.contains(&orig_nf), "canonical spent set must survive reload");
        assert_eq!(reloaded.canonical_leaf_len, reloaded.leaves.len());
        let orig_idx = reloaded.notes.iter().position(|n| n.amount == 40).expect("original note present");
        assert!(reloaded.notes[orig_idx].spent, "spent note must stay spent after reload");
        assert_eq!(reloaded.unspent_balance(ASSET_MSC), 10);
        assert!(
            reloaded.prepare_unshield_exact_notes(ASSET_MSC, &[orig_idx], 40, reloaded.btc_key().unwrap().compressed_pubkey()).is_err(),
            "reloaded wallet must refuse to re-spend the spent note"
        );
        // Scanning the replay must credit nothing.
        let (notes_before, pending_before) = (reloaded.notes.len(), reloaded.pending_notes.len());
        assert_eq!(reloaded.scan_transfer(&replay.pt).unwrap(), 0, "canonically spent replay must be refused after reload");
        assert_eq!(reloaded.notes.len(), notes_before);
        assert_eq!(reloaded.pending_notes.len(), pending_before);
        assert_eq!(reloaded.unspent_balance(ASSET_MSC), 10);
        // The canonical set, not the per-note flag, is authoritative: a
        // file whose spent flag lagged the canonical set must still load
        // with the note spent.
        let mut lagged = reloaded.clone();
        lagged.notes[orig_idx].spent = false;
        let lagged = Wallet::parse_plaintext(&lagged.serialize_plaintext()).expect("reload lagged wallet");
        assert!(lagged.notes.iter().find(|n| n.amount == 40).unwrap().spent, "canonical nullifier must re-mark the note spent on reload");
        assert_eq!(lagged.unspent_balance(ASSET_MSC), 10);
    }

    /// Regression (Gemini B-2, PR #1044 follow-up): leaves grown by
    /// `import_packet` are not canonical evidence, so scanning an
    /// unfunded shield whose pair sits in those leaves must not confirm
    /// it. On b3b5a04b any pair in `leaves` counted as canonical.
    #[test]
    fn regression_b2_import_packet_leaves_do_not_confirm_unfunded_shield() {
        let net = LedgerNetwork::Regtest;
        let mut alice = Wallet::generate(net);
        let mut bob = Wallet::generate(net);
        let mut pool = Pool::new(net);
        let shield = alice
            .prepare_with_memos(PrivateDeltaMode::Shield, ASSET_MSC, 100, None, None, None)
            .expect("genuine shield");
        assert_eq!(pool.apply_wire(&wire::encode(net, &shield.pt), Some([0xe2u8; 36])), MCPT_OK);
        alice.apply_prepared(&shield);
        bob.sync_from_wal(&pool.snapshot()).expect("bob canonical sync");
        assert_eq!(bob.leaves.len(), 2);
        assert_eq!(bob.canonical_leaf_len, 2);
        let mut attacker = Wallet::generate(net);
        attacker.leaves = shield.pt.statement.new_commitments.to_vec();
        let bob_addr = bob.private_address();
        let bob_vpk = bob.viewing_pubkey();
        let forged = attacker
            .prepare_with_memos(PrivateDeltaMode::Shield, ASSET_MSC, 1_000_000_000, Some(&bob_addr), Some(&bob_vpk), None)
            .expect("unfunded shield");
        assert_ne!(pool.apply_wire(&wire::encode(net, &forged.pt), None), MCPT_OK, "consensus must reject the unfunded shield");
        // Import a small unrelated note whose packet tree happens to
        // carry the forged pair as leaves 2..3. This grows `leaves`
        // without any canonical evidence for the forged pair.
        let salt = StarkDigest([42, 1, 2, 3, 4, 5, 6, 7]);
        let small_cm = OutputNoteWitness { amount: 7, pk_hash: bob.stark_keypair().1, salt }
            .commitment(net, ASSET_MSC)
            .to_bytes();
        let mut packet = format!(
            "version=1\nnetwork={}\nasset={}\namount=7\nsalt={}\ncommitment={}\n",
            net.tag_byte(),
            ASSET_MSC,
            hex::encode(&salt.to_bytes()),
            hex::encode(&small_cm)
        );
        for leaf in shield.pt.statement.new_commitments.iter()
            .chain(forged.pt.statement.new_commitments.iter())
            .chain(std::iter::once(&small_cm))
        {
            packet.push_str(&format!("leaf={}\n", hex::encode(leaf)));
        }
        bob.import_packet(&packet).expect("import small note packet");
        assert_eq!(bob.leaves.len(), 5, "import must grow leaves");
        assert_eq!(bob.canonical_leaf_len, 2, "import_packet must not advance the canonical prefix");
        assert_eq!(bob.notes.len(), 1);
        assert!(!bob.notes[0].confirmed, "imported note starts unconfirmed");
        assert_eq!(bob.scan_transfer(&forged.pt).unwrap(), 1, "memo is discovered, into quarantine only");
        assert_eq!(bob.canonical_leaf_len, 2, "scan must not advance the canonical prefix");
        assert_eq!(bob.notes.len(), 1, "unfunded shield must not enter spendable notes");
        assert!(bob.notes.iter().all(|n| !n.confirmed), "no note may be confirmed by imported leaves");
        assert_eq!(bob.pending_notes.len(), 1);
        assert!(!bob.pending_notes[0].confirmed && !bob.pending_notes[0].spent);
        assert_eq!(bob.pending_notes[0].amount, 1_000_000_000);
        assert_eq!(bob.unspent_balance(ASSET_MSC), 7, "only the imported 7 may count, never the forged shield");
    }

    /// Regression (Gemini B-3, PR #1044 follow-up): `apply_prepared`
    /// growing `leaves` must reindex pending (quarantined) notes by
    /// their virtual index — pending-region notes shift, leaves-region
    /// notes do not — rescans stay idempotent, the canonical prefix
    /// does not move, and a later payment proven against the virtual
    /// tree is still found.
    #[test]
    fn regression_b3_apply_prepared_reindexes_pending_and_later_payment_found() {
        let net = LedgerNetwork::Regtest;
        let mut alice = Wallet::generate(net);
        let mut bob = Wallet::generate(net);
        let mut pool = Pool::new(net);
        let shield = alice
            .prepare_with_memos(PrivateDeltaMode::Shield, ASSET_MSC, 100, None, None, None)
            .expect("shield");
        assert_eq!(pool.apply_wire(&wire::encode(net, &shield.pt), Some([0xe3u8; 36])), MCPT_OK);
        alice.apply_prepared(&shield);
        let bob_addr = bob.private_address();
        let bob_vpk = bob.viewing_pubkey();
        let transfer = alice
            .prepare_with_memos(PrivateDeltaMode::Transfer, ASSET_MSC, 40, Some(&bob_addr), Some(&bob_vpk), None)
            .expect("transfer to bob");
        assert_eq!(pool.apply_wire(&wire::encode(net, &transfer.pt), None), MCPT_OK);
        alice.apply_prepared(&transfer);
        // Pending-region pending note: virtual leaf 2 (leaves is empty).
        assert_eq!(bob.scan_transfer(&shield.pt).unwrap(), 0);
        assert_eq!(bob.scan_transfer(&transfer.pt).unwrap(), 1);
        assert_eq!(bob.pending_notes.len(), 1);
        assert_eq!(bob.pending_notes[0].leaf, 2);
        let own_shield = bob
            .prepare_with_memos(PrivateDeltaMode::Shield, ASSET_MSC, 5, None, None, None)
            .expect("bob own shield");
        bob.apply_prepared(&own_shield);
        assert_eq!(bob.leaves.len(), 2);
        assert_eq!(bob.canonical_leaf_len, 0, "apply_prepared must not advance the canonical prefix");
        assert_eq!(bob.pending_notes.len(), 1);
        assert_eq!(bob.pending_notes[0].leaf, 4, "pending-region note must shift by the leaves growth (virtual index)");
        assert_eq!(bob.scan_transfer(&transfer.pt).unwrap(), 0, "rescan after apply_prepared must be idempotent");
        assert_eq!(bob.pending_notes.len(), 1, "rescan must not duplicate the pending note");
        // A later payment proven against Bob's exact virtual tree
        // (`leaves ++ pending_leaves`) is still discovered.
        let mut carol = Wallet::generate(net);
        carol.leaves = bob.leaves.iter().chain(bob.pending_leaves.iter()).copied().collect();
        let later = carol
            .prepare_with_memos(PrivateDeltaMode::Shield, ASSET_MSC, 9, Some(&bob_addr), Some(&bob_vpk), None)
            .expect("later payment to bob");
        assert_eq!(bob.scan_transfer(&later.pt).unwrap(), 1, "later payment against the virtual tree must be found");
        assert_eq!(bob.pending_notes.len(), 2);
        assert_eq!(bob.pending_notes[1].amount, 9);
        assert_eq!(bob.pending_notes[1].leaf, 6);
        // Leaves-region pending note: pair already in `leaves` beyond
        // the canonical prefix. Growing `leaves` again must not shift it.
        let mut bob2 = Wallet::from_seed_for_test(net, *bob.seed_bytes());
        bob2.reconcile_chain_leaves(&shield.pt.statement.new_commitments.to_vec(), &[]);
        assert_eq!(bob2.canonical_leaf_len, 2);
        let salt = StarkDigest([43, 1, 2, 3, 4, 5, 6, 7]);
        let small_cm = OutputNoteWitness { amount: 7, pk_hash: bob2.stark_keypair().1, salt }
            .commitment(net, ASSET_MSC)
            .to_bytes();
        let mut packet = format!(
            "version=1\nnetwork={}\nasset={}\namount=7\nsalt={}\ncommitment={}\n",
            net.tag_byte(),
            ASSET_MSC,
            hex::encode(&salt.to_bytes()),
            hex::encode(&small_cm)
        );
        for leaf in shield.pt.statement.new_commitments.iter()
            .chain(transfer.pt.statement.new_commitments.iter())
            .chain(std::iter::once(&small_cm))
        {
            packet.push_str(&format!("leaf={}\n", hex::encode(leaf)));
        }
        bob2.import_packet(&packet).expect("bob2 import");
        assert_eq!(bob2.leaves.len(), 5);
        assert_eq!(bob2.canonical_leaf_len, 2, "import must not advance the canonical prefix");
        assert_eq!(bob2.scan_transfer(&transfer.pt).unwrap(), 1);
        assert_eq!(bob2.pending_notes.len(), 1);
        assert_eq!(bob2.pending_notes[0].leaf, 2, "leaves-region pending note uses its absolute leaf");
        let own2 = bob2
            .prepare_with_memos(PrivateDeltaMode::Shield, ASSET_MSC, 5, None, None, None)
            .expect("bob2 own shield");
        bob2.apply_prepared(&own2);
        assert_eq!(bob2.leaves.len(), 7);
        assert_eq!(bob2.canonical_leaf_len, 2, "apply_prepared must not advance the canonical prefix");
        assert_eq!(bob2.pending_notes[0].leaf, 2, "leaves-region pending note must not shift when leaves grows");
        assert_eq!(bob2.scan_transfer(&transfer.pt).unwrap(), 0, "rescan must stay idempotent for a leaves-region pending note");
        assert_eq!(bob2.pending_notes.len(), 1, "rescan must not duplicate the leaves-region pending note");
    }

    #[test]
    fn encrypted_wallet_cap_covers_full_tree_with_canonical_nullifiers() {
        // Worst-case text sizes for a full depth-20 tree (C leaves).
        let c = mastercoin_ledger_core::NOTE_TREE_CAPACITY as usize;
        let leaf_lines = c * "leaf=".len() + c * (64 + 1);
        let pending_leaf_lines = c * ("pending_leaf=".len() + 64 + 1);
        // Each applied transfer records two nullifiers; terminal drains add
        // nullifiers without leaves, so bound the canonical set by 3C.
        let canon_nullifiers = "canon_nullifiers=".len() + 3 * c * 64 + 1;
        let spec_nullifiers = 3 * c * ("spec_nullifier=".len() + 64 + 1);
        // One shield-output record per shield; each shield adds two leaves.
        let shield_outputs = (c / 2) * ("shield_output=".len() + 66 + 1 + 20 + 1 + 64 + 1 + 64 + 1);
        // Owned and pending notes: at most one per leaf each.
        let note_line = "pending_note=".len() + 10 + 1 + 20 + 1 + 64 + 1 + 7 + 1 + 1 + 1 + 1 + 1;
        let notes = 2 * c * note_line;
        let header = 4096;
        let container_overhead = 4 + 1 + 4 + 16 + 32;
        let worst = leaf_lines
            + pending_leaf_lines
            + canon_nullifiers
            + spec_nullifiers
            + shield_outputs
            + notes
            + header
            + container_overhead;
        assert!(
            MAX_WALLET_ENC_BYTES >= worst,
            "encrypted wallet cap {MAX_WALLET_ENC_BYTES} is below worst-case payload {worst}"
        );
        assert!(
            worst > 96 * 1024 * 1024,
            "worst case {worst} should exceed the old 96 MiB cap"
        );
    }
}
