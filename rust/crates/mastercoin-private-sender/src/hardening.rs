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
    shield_signing_bytes, LedgerNetwork, PrivateDeltaMode, PrivateProofVerifier, PrivateTransfer,
    MAX_ENCRYPTED_MEMO_BYTES, MAX_HISTORICAL_MERKLE_ROOTS,
};
use mastercoin_shielded::keccak::{sha3_256, shake256};
use mastercoin_shielded::pq_kem::{x25519, x25519_base};
use mastercoin_shielded::zeroize::{ct_eq_bytes, zeroize_bytes, SecretBytes};
use mastercoin_stark::poseidon2::hash_nullifier;
use mastercoin_stark::sha256::sha256;
use mastercoin_stark::{NoteTree, OutputNoteWitness, Plonky3PrivateVerifier, StarkDigest};

use crate::exit_recovery::{SELF_RECOVERY_MEMO_LEN, SELF_RECOVERY_MEMO_MAGIC};
use crate::{fill_os_random, Note, Prepared, SResult, Wallet};

/// Magic prefix for passphrase-encrypted `mastercoin-private-sender` wallet files.
pub const WALLET_ENC_MAGIC: [u8; 4] = *b"MCPW";
pub const WALLET_ENC_VERSION: u8 = 1;
pub const DEFAULT_KDF_ROUNDS: u32 = 100_000;
/// Upper bound on KDF rounds accepted when decrypting untrusted files (CPU DoS guard).
pub const MAX_KDF_ROUNDS: u32 = 5_000_000;
/// Upper bound on encrypted wallet file size (8 MiB, plenty for depth-20 note history).
pub const MAX_WALLET_ENC_BYTES: usize = 8 * 1024 * 1024;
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

/// Merkle root of the first `count` wallet leaves, or `None` on a
/// non-canonical leaf.
fn prefix_root(network: LedgerNetwork, leaves: &[[u8; 32]], count: usize) -> Option<[u8; 32]> {
    let mut tree = NoteTree::new(network);
    for leaf in &leaves[..count] {
        tree.push(StarkDigest::from_bytes(leaf).ok()?);
    }
    Some(tree.root().to_bytes())
}

/// Full verification gate for a scanned transfer, mirroring what consensus
/// checks before accepting one: the statement must be proven against a
/// Merkle root this wallet actually knows (the root of the leaves preceding
/// this transfer, allowing the same `MAX_HISTORICAL_MERKLE_ROOTS` historical
/// window as the pool), the STARK proof must verify, and mode/`shield_auth`
/// must agree (with a valid ECDSA shield authorization for `Shield`).
/// Anything else is an unverified/forged transfer and must never be credited.
fn scanned_transfer_verified(
    network: LedgerNetwork,
    leaves: &[[u8; 32]],
    first_leaf: usize,
    pt: &PrivateTransfer,
) -> bool {
    let st = &pt.statement;
    let auth_ok = match st.mode {
        PrivateDeltaMode::Transfer | PrivateDeltaMode::Unshield => pt.shield_auth.is_none(),
        PrivateDeltaMode::Shield => verify_shield_auth(network, pt),
    };
    if !auth_ok {
        return false;
    }
    // Known-root check first: it is the cheap refusal for a proof honestly
    // generated against a fabricated tree this wallet never observed.
    let mut count = first_leaf;
    let mut known_root = false;
    for _ in 0..MAX_HISTORICAL_MERKLE_ROOTS {
        if prefix_root(network, leaves, count) == Some(st.merkle_root) {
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
        .verify_private_transfer(network, st, &pt.stark_proof)
        .is_ok()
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

    /// Scan an on-chain `PrivateTransfer`, append its commitments to `self.leaves`
    /// (idempotently), decrypt any `MCPM1` memos addressed to this wallet, verify
    /// each decrypted note hashes to one of `new_commitments`, and record discovered notes.
    /// Returns the number of newly discovered notes.
    ///
    /// The transfer itself is verified first (known Merkle root, STARK proof,
    /// and shield authorization; see `scanned_transfer_verified`). A forged or
    /// otherwise unverified transfer is skipped with `Ok(0)` and mutates
    /// neither `leaves` nor `notes`, so it can never be credited as confirmed
    /// and can never DoS block scanning.
    pub fn scan_transfer(&mut self, pt: &PrivateTransfer) -> SResult<usize> {
        let cms = pt.statement.new_commitments;
        let (first_leaf, already_in_tree) =
            if let Some(pos) = self.leaves.iter().position(|l| l == &cms[0]) {
                if self.leaves.get(pos + 1) != Some(&cms[1]) {
                    return Err("diverged note tree for existing commitment".into());
                }
                (pos, true)
            } else {
                (self.leaves.len(), false)
            };

        if !scanned_transfer_verified(self.network, &self.leaves, first_leaf, pt) {
            return Ok(0);
        }
        if !already_in_tree {
            self.leaves.push(cms[0]);
            self.leaves.push(cms[1]);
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
        let (_, my_pk_hash) = self.stark_keypair();
        let mut discovered = 0usize;

        for rec in records {
            // Skip malformed or foreign records without aborting remaining memos in the bundle.
            let Ok(Some(memo)) = decrypt_note_memo(view_sk.as_bytes(), rec) else {
                continue;
            };
            if memo.network != self.network || memo.asset != pt.statement.asset {
                continue;
            }
            let expected_cm = OutputNoteWitness {
                amount: memo.amount,
                pk_hash: my_pk_hash,
                salt: memo.salt,
            }
            .commitment(self.network, memo.asset)
            .to_bytes();

            let Some(slot) = cms.iter().position(|c| c == &expected_cm) else {
                // Reject spoofed memos that do not open an actual on-chain commitment!
                continue;
            };
            let leaf = first_leaf + slot;
            let already = self.notes.iter().any(|n| {
                n.leaf == leaf
                    && n.asset == memo.asset
                    && n.amount == memo.amount
                    && n.salt == memo.salt
            });
            if !already {
                self.notes.push(Note {
                    asset: memo.asset,
                    amount: memo.amount,
                    salt: memo.salt,
                    leaf,
                    spent: false,
                    confirmed: true,
                });
                discovered += 1;
            }
        }
        Ok(discovered)
    }

    /// Reconcile local wallet state against authoritative on-chain `chain_leaves`
    /// and `spent_nullifiers` (safe across reorgs and failed reveal broadcasts).
    /// Returns `(pruned_orphans, newly_marked_spent, unmarked_after_reorg)`.
    pub fn reconcile_chain_leaves(
        &mut self,
        chain_leaves: &[[u8; 32]],
        spent_nullifiers: &[[u8; 32]],
    ) -> (usize, usize, usize) {
        self.leaves = chain_leaves.to_vec();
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
            let nf = hash_nullifier(self.network, &sk, &cm).to_bytes();
            let is_spent_on_chain = spent_nullifiers.iter().any(|s| s == &nf);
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
        let w = Wallet::generate(LedgerNetwork::Signet);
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
        assert_eq!(bob.notes.len(), 1);
        assert_eq!(bob.notes[0].amount, 40_000_000);
        assert!(!bob.notes[0].spent);
        // Scanning again is idempotent
        assert_eq!(bob.scan_transfer(&transfer.pt).expect("rescan"), 0);
        assert_eq!(bob.notes.len(), 1);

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
        assert!(bob_fresh.notes.is_empty(), "spoofed memo must never credit wallet");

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
        assert_eq!(bob_untrusted.leaves.len(), 4);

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
        assert_eq!(bob_mixed.notes.len(), 1);
        assert_eq!(bob_mixed.notes[0].amount, 40_000_000);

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
        assert!(bob.notes.is_empty(), "forged transfer must never credit a note");
        assert_eq!(bob.unspent_balance(ASSET_MSC), 0);
        assert_eq!(bob.leaves.len(), 2, "forged transfer must not append leaves");

        // The genuine, verified transfer still credits exactly one confirmed note.
        assert_eq!(bob.scan_transfer(&transfer.pt).expect("scan genuine transfer"), 1);
        assert_eq!(bob.notes.len(), 1);
        assert_eq!(bob.notes[0].amount, 40);
        assert!(bob.notes[0].confirmed, "verified scanned note is confirmed");
        assert_eq!(bob.leaves.len(), 4);
    }
}
