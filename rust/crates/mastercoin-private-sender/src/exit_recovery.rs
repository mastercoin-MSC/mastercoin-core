//! Guaranteed-exit recovery, WAL Merkle-tree synchronization, and
//! multi-note full-drain unshield planning for L1 STARK private transfers.
//!
//! Design goals (zero external dependencies, 100% hash-only post-quantum):
//! 1. **Seed-only self-recovery (`MCSR1`):** every `Shield`, `Transfer`,
//!    and partial `Unshield` embeds an 84-byte authenticated encrypted memo
//!    encrypted under a SHA-256 key derived purely from the wallet's 32-byte
//!    seed and bound to the output note commitment. Even if the local wallet
//!    file is destroyed, scanning on-chain `MCPT` wires with the seed alone
//!    recovers every owned note, its exact leaf index, its spent status, and
//!    the Merkle tree needed to build `Unshield` exit proofs.
//! 2. **Stale-root WAL sync:** synchronizes local Merkle leaves, spent
//!    nullifiers, and `shield_nonce` against a node's `privatepool-*.dat`
//!    WAL snapshot so a holder can never get stuck on an evicted root
//!    (`MAX_HISTORICAL_MERKLE_ROOTS = 128`).
//! 3. **Multi-note full-drain exit:** drains 100% of all unspent notes for an
//!    asset in deterministic 2-in, zero-change `Unshield` batches so no user
//!    with 3+ fragmented notes or dust is ever stuck.

use std::collections::BTreeSet;

use mastercoin_consensus_ffi::wire;
use mastercoin_ledger_core::{
    extract_private_pool_sync_from_wal, LedgerNetwork, PrivateDeltaMode, NOTE_TREE_CAPACITY,
};
use mastercoin_shielded::zeroize::{ct_eq_bytes, zeroize_bytes};
use mastercoin_stark::poseidon2::hash_nullifier;
use mastercoin_stark::sha256::sha256;
use mastercoin_stark::{OutputNoteWitness, StarkDigest};
use mastercoin_wire::hex;

use crate::{fill_os_random, Note, Prepared, SResult, Wallet};

/// Fixed-size stack buffer scrubbed with volatile zero writes on drop so
/// early `?` / `None` returns can never skip secret zeroization.
struct ZeroizeBuf<const N: usize>([u8; N]);

impl<const N: usize> Drop for ZeroizeBuf<N> {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

/// Magic prefix for pure-hash self-recovery memos (`84` bytes total,
/// well under `MAX_ENCRYPTED_MEMO_BYTES = 512`).
pub const SELF_RECOVERY_MEMO_MAGIC: &[u8; 5] = b"MCSR1";
pub const SELF_RECOVERY_MEMO_LEN: usize = 5 + 16 + 47 + 16; // 84 bytes

const PLAINTEXT_LEN: usize = 47;

fn derive_memo_key(network: LedgerNetwork, seed: &[u8; 32]) -> ZeroizeBuf<32> {
    let mut pre = Vec::with_capacity(10 + 1 + 32);
    pre.extend_from_slice(b"MCSR1-KEY!");
    pre.push(network.tag_byte());
    pre.extend_from_slice(seed);
    let key = sha256(&pre);
    zeroize_bytes(&mut pre);
    ZeroizeBuf(key)
}

fn memo_keystream(key: &[u8; 32], nonce: &[u8; 16]) -> ZeroizeBuf<PLAINTEXT_LEN> {
    let mut block0_in = Vec::with_capacity(12 + 32 + 16 + 1);
    block0_in.extend_from_slice(b"MCSR1-STREAM");
    block0_in.extend_from_slice(key);
    block0_in.extend_from_slice(nonce);
    block0_in.push(0x00);
    let mut b0 = sha256(&block0_in);

    block0_in[12 + 32 + 16] = 0x01;
    let mut b1 = sha256(&block0_in);
    zeroize_bytes(&mut block0_in);

    let mut ks = ZeroizeBuf([0u8; PLAINTEXT_LEN]);
    ks.0[..32].copy_from_slice(&b0);
    ks.0[32..].copy_from_slice(&b1[..PLAINTEXT_LEN - 32]);
    zeroize_bytes(&mut b0);
    zeroize_bytes(&mut b1);
    ks
}

fn memo_mac(
    key: &[u8; 32],
    nonce: &[u8; 16],
    ciphertext: &[u8; PLAINTEXT_LEN],
    commitment: &[u8; 32],
) -> [u8; 16] {
    let mut pre = Vec::with_capacity(9 + 32 + 5 + 16 + PLAINTEXT_LEN + 32);
    pre.extend_from_slice(b"MCSR1-MAC");
    pre.extend_from_slice(key);
    pre.extend_from_slice(SELF_RECOVERY_MEMO_MAGIC);
    pre.extend_from_slice(nonce);
    pre.extend_from_slice(ciphertext);
    pre.extend_from_slice(commitment);
    let mut full = sha256(&pre);
    zeroize_bytes(&mut pre);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&full[..16]);
    zeroize_bytes(&mut full);
    tag
}

/// Encrypt a self-recovery note opening bound to `commitment` using only
/// SHA-256 derived from `(network, seed)`.
pub fn encrypt_self_recovery_memo(
    network: LedgerNetwork,
    seed: &[u8; 32],
    output_slot: u8,
    asset: u32,
    amount: u64,
    salt: &StarkDigest,
    commitment: &[u8; 32],
) -> Vec<u8> {
    let key = derive_memo_key(network, seed);
    let mut nonce = [0u8; 16];
    fill_os_random(&mut nonce);

    let mut pt = ZeroizeBuf([0u8; PLAINTEXT_LEN]);
    pt.0[0] = output_slot;
    pt.0[1..5].copy_from_slice(&asset.to_be_bytes());
    pt.0[5..13].copy_from_slice(&amount.to_be_bytes());
    let mut salt_bytes = salt.to_bytes();
    pt.0[13..45].copy_from_slice(&salt_bytes);
    zeroize_bytes(&mut salt_bytes);
    pt.0[45] = network.tag_byte();
    pt.0[46] = 0x00;

    let ks = memo_keystream(&key.0, &nonce);
    let mut ct = [0u8; PLAINTEXT_LEN];
    for i in 0..PLAINTEXT_LEN {
        ct[i] = pt.0[i] ^ ks.0[i];
    }
    let tag = memo_mac(&key.0, &nonce, &ct, commitment);

    let mut out = Vec::with_capacity(SELF_RECOVERY_MEMO_LEN);
    out.extend_from_slice(SELF_RECOVERY_MEMO_MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&tag);
    out
}

/// Decrypted self-recovery note payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredSelfMemo {
    pub output_slot: u8,
    pub asset: u32,
    pub amount: u64,
    pub salt: StarkDigest,
}

/// Try to authenticate and decrypt an `MCSR1` self-recovery memo against
/// `commitment` for `(network, seed)`. Returns `None` if the memo is absent,
/// belongs to a different wallet/network, or fails authentication.
pub fn decrypt_self_recovery_memo(
    network: LedgerNetwork,
    seed: &[u8; 32],
    memo: &[u8],
    commitment: &[u8; 32],
) -> Option<RecoveredSelfMemo> {
    if memo.len() != SELF_RECOVERY_MEMO_LEN || &memo[..5] != SELF_RECOVERY_MEMO_MAGIC {
        return None;
    }
    let key = derive_memo_key(network, seed);
    let nonce: [u8; 16] = memo[5..21].try_into().ok()?;
    let ct: [u8; PLAINTEXT_LEN] = memo[21..68].try_into().ok()?;
    let tag: [u8; 16] = memo[68..84].try_into().ok()?;
    let expected = memo_mac(&key.0, &nonce, &ct, commitment);
    if !ct_eq_bytes(&tag, &expected) {
        return None;
    }

    let ks = memo_keystream(&key.0, &nonce);
    let mut pt = ZeroizeBuf([0u8; PLAINTEXT_LEN]);
    for i in 0..PLAINTEXT_LEN {
        pt.0[i] = ct[i] ^ ks.0[i];
    }
    if pt.0[45] != network.tag_byte() || pt.0[46] != 0x00 {
        return None;
    }
    let output_slot = pt.0[0];
    if output_slot > 1 {
        return None;
    }
    let asset = u32::from_be_bytes(pt.0[1..5].try_into().ok()?);
    let amount = u64::from_be_bytes(pt.0[5..13].try_into().ok()?);
    let salt_bytes = ZeroizeBuf(<[u8; 32]>::try_from(&pt.0[13..45]).ok()?);
    let salt = StarkDigest::from_bytes(&salt_bytes.0).ok()?;
    Some(RecoveredSelfMemo {
        output_slot,
        asset,
        amount,
        salt,
    })
}

/// Parse a private-pool WAL input file from any supported source:
/// 1. `omnicored` `MP_persist` `privatepool-<blockhash>.dat` format:
///    optional `#` comment lines, exactly one data line (`<hex>` or `"-"` for
///    an empty pool), and a trailing `!<sha256d_display_hex>` integrity line
///    (verified strictly against `CHash256(data_line)` in Bitcoin display byte
///    order, failing closed on corruption or extra/missing lines).
/// 2. Plain hex-encoded WAL line or `"-"` marker.
/// 3. Raw binary WAL bytes (e.g. direct `Pool::snapshot()` dump).
pub fn parse_private_pool_wal_input(raw: &[u8]) -> SResult<Vec<u8>> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    // Any non-empty binary WAL record begins with a 4-byte big-endian length
    // (< 16 MiB) and therefore contains NUL bytes; text files never do.
    if !raw.contains(&0u8) {
        if let Ok(text) = std::str::from_utf8(raw) {
            let mut data_lines: Vec<&str> = Vec::new();
            let mut hash_lines: Vec<&str> = Vec::new();
            let mut saw_comment = false;
            for raw_line in text.split('\n') {
                let line = raw_line.trim_end_matches('\r');
                if line.is_empty() {
                    continue;
                }
                if line.starts_with('#') {
                    saw_comment = true;
                    continue;
                }
                if let Some(h) = line.strip_prefix('!') {
                    hash_lines.push(h);
                    continue;
                }
                data_lines.push(line);
            }
            if !hash_lines.is_empty() || saw_comment {
                if hash_lines.len() != 1 {
                    return Err(format!(
                        "privatepool.dat must contain exactly 1 checksum line, found {}",
                        hash_lines.len()
                    ));
                }
                if data_lines.len() != 1 {
                    return Err(format!(
                        "privatepool.dat must contain exactly 1 data line, found {}",
                        data_lines.len()
                    ));
                }
                let data_line = data_lines[0];
                let expected_hex = hash_lines[0];
                if expected_hex.len() != 64 || !expected_hex.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Err("privatepool.dat checksum line is not 64 hex chars".into());
                }
                let expected_bytes =
                    hex::decode(expected_hex).map_err(|_| "bad privatepool.dat checksum hex")?;
                // Match src/omnicore/persistence.cpp: CHash256(data_line) formatted
                // via uint256::ToString() (reversed / display byte order).
                let mut computed = sha256(&sha256(data_line.as_bytes()));
                computed.reverse();
                if !ct_eq_bytes(&computed, &expected_bytes) {
                    return Err("privatepool.dat checksum mismatch".into());
                }
                if data_line == "-" {
                    return Ok(Vec::new());
                }
                if data_line.len() % 2 != 0 || !data_line.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("privatepool.dat payload is not valid hex".into());
                }
                return hex::decode(data_line).map_err(|_| "bad WAL hex".into());
            }
            if data_lines.is_empty() {
                return Ok(Vec::new());
            }
            if data_lines.len() == 1 {
                let trimmed = data_lines[0].trim();
                if trimmed == "-" || trimmed.is_empty() {
                    return Ok(Vec::new());
                }
                if trimmed.len() % 2 == 0 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return hex::decode(trimmed).map_err(|_| "bad WAL hex".into());
                }
            }
        }
    }
    Ok(raw.to_vec())
}

/// Summary returned by [`Wallet::sync_from_wal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalSyncSummary {
    pub leaf_count: usize,
    pub unspent_notes: usize,
    pub newly_marked_spent: usize,
    pub exit_only_mode: bool,
    pub terminal_drain_mode: bool,
}

/// Derive the canonical consensus nullifier for one owned `Note`.
pub fn note_nullifier(wallet: &Wallet, note: &Note) -> [u8; 32] {
    let (sk, pk_hash) = wallet.stark_keypair();
    let cm = OutputNoteWitness {
        amount: note.amount,
        pk_hash,
        salt: note.salt,
    }
    .commitment(wallet.network, note.asset);
    hash_nullifier(wallet.network, &sk, &cm).to_bytes()
}

/// Synchronize a wallet's Merkle leaves, spent-note flags, and `shield_nonce`
/// from a canonical L1 `privatepool-*.dat` WAL snapshot.
///
/// Leaf positions and spent flags are reconciled from canonical WAL history
/// regardless of the wallet's previous `spent` bit. Presence is decided by
/// whether the note commitment exists in the canonical tree, not by the
/// locally predicted leaf. An unconfirmed locally prepared output whose
/// commitment is absent stays spent. A confirmed unspent note whose
/// commitment vanishes fails closed.
pub fn sync_wallet_from_wal(wallet: &mut Wallet, wal_bytes: &[u8]) -> SResult<WalSyncSummary> {
    let sync = extract_private_pool_sync_from_wal(wal_bytes)
        .map_err(|e| format!("invalid private-pool WAL: {e:?}"))?;

    let (_, my_pk) = wallet.stark_keypair();
    let mut relocated_leaves: Vec<(usize, usize)> = Vec::new();
    let mut newly_confirmed: Vec<usize> = Vec::new();
    let mut absent_spent_notes: Vec<usize> = Vec::new();
    for (idx, n) in wallet.notes.iter().enumerate() {
        if n.amount == 0 {
            continue;
        }
        let expected_cm = OutputNoteWitness {
            amount: n.amount,
            pk_hash: my_pk,
            salt: n.salt,
        }
        .commitment(wallet.network, n.asset)
        .to_bytes();
        let nf = note_nullifier(wallet, n);
        let canonical_spent = sync.spent_nullifiers.contains(&nf);
        if let Some(new_leaf) = sync.leaves.iter().position(|cm| *cm == expected_cm) {
            if n.leaf != new_leaf {
                relocated_leaves.push((idx, new_leaf));
            }
            if !n.confirmed {
                newly_confirmed.push(idx);
            }
        } else if canonical_spent {
            return Err(format!(
                "WAL reorg/divergence: spent nullifier for note at leaf {} is missing its canonical commitment",
                n.leaf
            ));
        } else if !n.confirmed || n.spent {
            // Locally prepared output that never landed, or a confirmed note
            // whose create+spend both left canonical history. Keep it spent so
            // it cannot resurrect as a phantom unspent note.
            absent_spent_notes.push(idx);
        } else {
            return Err(format!(
                "WAL reorg/divergence: confirmed unspent note at leaf {} is missing from canonical WAL",
                n.leaf
            ));
        }
    }

    for (idx, new_leaf) in relocated_leaves {
        wallet.notes[idx].leaf = new_leaf;
    }
    for idx in newly_confirmed {
        wallet.notes[idx].confirmed = true;
    }

    wallet.leaves = sync.leaves;
    wallet.terminal_drain_mode = sync.terminal_drain_mode;
    if let Ok(btc_key) = wallet.btc_key() {
        let acct = btc_key.compressed_pubkey();
        if let Some(&wal_nonce) = sync.next_nonces.get(&acct) {
            if wal_nonce > wallet.shield_nonce {
                wallet.shield_nonce = wal_nonce;
            }
        }
    }

    let mut newly_marked_spent = 0usize;
    let mut unspent_notes = 0usize;
    let mut spent_flags = Vec::with_capacity(wallet.notes.len());
    for (idx, n) in wallet.notes.iter().enumerate() {
        let nf = note_nullifier(wallet, n);
        // Canonical WAL truth, except a reorged-away locally spent note stays
        // spent until its commitment reappears in canonical history.
        let is_spent = absent_spent_notes.contains(&idx) || sync.spent_nullifiers.contains(&nf);
        if is_spent && !n.spent {
            newly_marked_spent += 1;
        }
        if !is_spent && n.amount > 0 {
            unspent_notes += 1;
        }
        spent_flags.push(is_spent);
    }
    for (n, flag) in wallet.notes.iter_mut().zip(spent_flags) {
        n.spent = flag;
    }

    Ok(WalSyncSummary {
        leaf_count: wallet.leaves.len(),
        unspent_notes,
        newly_marked_spent,
        exit_only_mode: sync.exit_only_mode,
        terminal_drain_mode: sync.terminal_drain_mode,
    })
}

/// Reconstruct a complete, exit-ready [`Wallet`] from ONLY the 32-byte master
/// seed and the ordered list of accepted on-chain `MCPT` wire blobs.
pub fn recover_wallet_from_seed_and_wires(
    network: LedgerNetwork,
    seed: [u8; 32],
    onchain_wires: &[Vec<u8>],
) -> SResult<Wallet> {
    let mut wallet = Wallet::from_seed(network, seed);
    let (sk, my_pk) = wallet.stark_keypair();
    let my_acct = wallet.btc_key()?.compressed_pubkey();
    let mut spent_nullifiers: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut seen_commitments: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut seen_notes: BTreeSet<(usize, [u8; 32])> = BTreeSet::new();

    for wire_bytes in onchain_wires {
        let (wire_net, pt) = match wire::decode(wire_bytes) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if wire_net != network {
            continue;
        }
        let st = &pt.statement;
        if st.nullifiers[0] == st.nullifiers[1]
            || !spent_nullifiers.insert(st.nullifiers[0])
            || !spent_nullifiers.insert(st.nullifiers[1])
        {
            return Err("duplicate or replayed nullifier in on-chain wire stream".into());
        }
        if st.new_commitments[0] == st.new_commitments[1]
            || !seen_commitments.insert(st.new_commitments[0])
            || !seen_commitments.insert(st.new_commitments[1])
        {
            return Err("duplicate note commitment in on-chain wire stream".into());
        }

        if st.mode == PrivateDeltaMode::Shield {
            if let Some(auth) = &pt.shield_auth {
                if auth.from == my_acct {
                    let next = auth.nonce.saturating_add(1);
                    if next > wallet.shield_nonce {
                        wallet.shield_nonce = next;
                    }
                }
            }
        }

        let terminal_drain = st.mode == PrivateDeltaMode::Unshield
            && (wallet.leaves.len() as u64) > NOTE_TREE_CAPACITY - 2;
        if terminal_drain {
            continue;
        }

        let base_leaf = wallet.leaves.len();
        wallet.leaves.push(st.new_commitments[0]);
        wallet.leaves.push(st.new_commitments[1]);

        if !pt.encrypted_memos.is_empty() && pt.encrypted_memos.len() % SELF_RECOVERY_MEMO_LEN == 0
        {
            for chunk in pt.encrypted_memos.chunks_exact(SELF_RECOVERY_MEMO_LEN) {
                for slot in 0u8..=1u8 {
                    let cm = &st.new_commitments[slot as usize];
                    if let Some(rec) = decrypt_self_recovery_memo(network, &seed, chunk, cm) {
                        if rec.output_slot == slot && rec.asset == st.asset && rec.amount > 0 {
                            let check_cm = OutputNoteWitness {
                                amount: rec.amount,
                                pk_hash: my_pk,
                                salt: rec.salt,
                            }
                            .commitment(network, rec.asset);
                            let leaf = base_leaf + slot as usize;
                            if check_cm.to_bytes() == *cm && seen_notes.insert((leaf, *cm)) {
                                let nf = hash_nullifier(network, &sk, &check_cm).to_bytes();
                                wallet.notes.push(Note {
                                    asset: rec.asset,
                                    amount: rec.amount,
                                    salt: rec.salt,
                                    leaf,
                                    spent: spent_nullifiers.contains(&nf),
                                    confirmed: true,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    wallet.terminal_drain_mode = (wallet.leaves.len() as u64) > NOTE_TREE_CAPACITY - 2;

    // Re-pass spent nullifiers in case a recovered note was spent in a later tx.
    let flags: Vec<bool> = wallet
        .notes
        .iter()
        .map(|n| {
            let nf = note_nullifier(&wallet, n);
            spent_nullifiers.contains(&nf)
        })
        .collect();
    for (n, spent) in wallet.notes.iter_mut().zip(flags) {
        n.spent = spent;
    }

    Ok(wallet)
}

fn unspent_drain_indices(wallet: &Wallet, asset: u32) -> Vec<usize> {
    wallet
        .notes
        .iter()
        .enumerate()
        .filter(|(_, n)| !n.spent && n.asset == asset && n.amount > 0)
        .map(|(i, _)| i)
        .collect()
}

/// Replay `batches` against a clone of `wallet` and refuse any chain that
/// does not spend every unspent note of `asset` exactly once, with each
/// batch proving against the Merkle root produced by the previous batch.
/// Never mutates `wallet`.
pub(crate) fn verify_full_drain_chain(
    wallet: &Wallet,
    asset: u32,
    batches: &[Prepared],
) -> SResult<()> {
    let expected = unspent_drain_indices(wallet, asset);
    if expected.is_empty() {
        return Err(format!("no unspent shielded notes for asset {asset}"));
    }
    if batches.is_empty() {
        return Err("drain chain is empty".into());
    }

    let expected_nfs: BTreeSet<[u8; 32]> = expected
        .iter()
        .map(|&i| note_nullifier(wallet, &wallet.notes[i]))
        .collect();
    let start_balance = wallet.unspent_balance(asset);

    let mut working = wallet.clone();
    let mut seen_nullifiers: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut spent_indices: BTreeSet<usize> = BTreeSet::new();
    let mut drained = 0u64;

    for (batch_idx, prep) in batches.iter().enumerate() {
        let st = &prep.pt.statement;
        if st.mode != PrivateDeltaMode::Unshield {
            return Err(format!("drain batch {batch_idx} is not an Unshield"));
        }
        if st.asset != asset {
            return Err(format!(
                "drain batch {batch_idx} asset {} does not match {asset}",
                st.asset
            ));
        }
        let expected_root = working.tree().root().to_bytes();
        if st.merkle_root != expected_root {
            return Err(format!(
                "drain batch {batch_idx} merkle root does not chain on previous note state"
            ));
        }
        if st.nullifiers[0] == st.nullifiers[1]
            || !seen_nullifiers.insert(st.nullifiers[0])
            || !seen_nullifiers.insert(st.nullifiers[1])
        {
            return Err(format!("drain batch {batch_idx} repeated a nullifier"));
        }
        if prep.spent.is_empty() || prep.spent.len() > 2 {
            return Err(format!(
                "drain batch {batch_idx} must spend 1 or 2 notes, got {}",
                prep.spent.len()
            ));
        }
        let mut batch_total = 0u64;
        for &idx in &prep.spent {
            if !spent_indices.insert(idx) {
                return Err(format!("drain batch {batch_idx} respent note {idx}"));
            }
            let note = working
                .notes
                .get(idx)
                .ok_or_else(|| format!("drain batch {batch_idx} note index {idx} out of bounds"))?;
            if note.spent || note.asset != asset || note.amount == 0 {
                return Err(format!(
                    "drain batch {batch_idx} note {idx} is not an unspent positive note for asset {asset}"
                ));
            }
            let nf = note_nullifier(&working, note);
            if nf != st.nullifiers[0] && nf != st.nullifiers[1] {
                return Err(format!(
                    "drain batch {batch_idx} omitted nullifier for note {idx}"
                ));
            }
            batch_total = batch_total
                .checked_add(note.amount)
                .ok_or("unshield batch amount overflow")?;
        }
        if st.delta_amount != batch_total {
            return Err(format!(
                "drain batch {batch_idx} amount {} does not match selected notes {batch_total}",
                st.delta_amount
            ));
        }
        drained = drained
            .checked_add(st.delta_amount)
            .ok_or("drain chain amount overflow")?;
        working.apply_prepared(prep);
        for &idx in &prep.spent {
            if !working.notes.get(idx).map(|n| n.spent).unwrap_or(false) {
                return Err(format!(
                    "drain batch {batch_idx} did not mark note {idx} spent"
                ));
            }
        }
    }

    if spent_indices.len() != expected.len() || expected.iter().any(|i| !spent_indices.contains(i))
    {
        return Err("drain chain left a gap in unspent notes".into());
    }
    for nf in &expected_nfs {
        if !seen_nullifiers.contains(nf) {
            return Err("drain chain omitted a note nullifier".into());
        }
    }
    if working.unspent_balance(asset) != 0 {
        return Err("drain chain left unspent balance".into());
    }
    if drained != start_balance {
        return Err(format!(
            "drain chain amount {drained} does not match wallet balance {start_balance}"
        ));
    }
    Ok(())
}

/// Plan and prove a complete sequence of 2-in, zero-change `Unshield`
/// transactions that drains **100%** of all unspent shielded notes for
/// `asset` to the on-curve L1 compressed public key `unshield_to`.
///
/// Works for any number of fragmented notes (1, 2, 3, 10, ...), validates
/// `unshield_to` on secp256k1 before proving, and advances a cloned working
/// copy of the wallet between batches so all generated proofs chain cleanly
/// against the live consensus pool (without mutating `wallet` if any step
/// fails). Each batch is checked against the working root and spent-note
/// state produced by the previous batch; an inconsistent chain is refused.
pub fn prepare_full_drain_unshields(
    wallet: &Wallet,
    asset: u32,
    unshield_to: [u8; 33],
) -> SResult<Vec<Prepared>> {
    mastercoin_tx::validate_compressed_pubkey(&unshield_to)
        .map_err(|e| format!("invalid unshield destination pubkey: {e}"))?;

    let unspent_indices = unspent_drain_indices(wallet, asset);

    if unspent_indices.is_empty() {
        return Err(format!("no unspent shielded notes for asset {asset}"));
    }

    let mut working = wallet.clone();
    let mut batches = Vec::with_capacity(unspent_indices.len().div_ceil(2));
    let mut seen_nullifiers: BTreeSet<[u8; 32]> = BTreeSet::new();
    for chunk in unspent_indices.chunks(2) {
        let expected_root = working.tree().root().to_bytes();
        let mut batch_total = 0u64;
        for &idx in chunk {
            let note = working
                .notes
                .get(idx)
                .ok_or_else(|| format!("drain batch note index {idx} out of bounds"))?;
            if note.spent || note.asset != asset || note.amount == 0 {
                return Err(format!(
                    "drain batch note {idx} is not an unspent positive note for asset {asset}"
                ));
            }
            batch_total = batch_total
                .checked_add(note.amount)
                .ok_or("unshield batch amount overflow")?;
        }
        let prep = working.prepare_unshield_exact_notes(asset, chunk, batch_total, unshield_to)?;
        let st = &prep.pt.statement;
        if st.merkle_root != expected_root {
            return Err("drain batch merkle root does not match working wallet tree".into());
        }
        if st.delta_amount != batch_total {
            return Err("drain batch amount does not match selected notes".into());
        }
        if prep.spent.as_slice() != chunk {
            return Err("drain batch spent set does not match selected notes".into());
        }
        if st.nullifiers[0] == st.nullifiers[1]
            || !seen_nullifiers.insert(st.nullifiers[0])
            || !seen_nullifiers.insert(st.nullifiers[1])
        {
            return Err("drain batches repeated a nullifier".into());
        }
        working.apply_prepared(&prep);
        for &idx in chunk {
            if !working.notes.get(idx).map(|n| n.spent).unwrap_or(false) {
                return Err(format!("drain batch did not mark note {idx} spent"));
            }
        }
        batches.push(prep);
    }
    if working.unspent_balance(asset) != 0 {
        return Err("drain plan left unspent notes for asset".into());
    }
    verify_full_drain_chain(wallet, asset, &batches)?;
    Ok(batches)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{wire_of, Wallet, ASSET_MSC};
    use mastercoin_consensus_ffi::Pool;
    use mastercoin_ledger_core::LedgerNetwork;

    fn wallet_view(w: &Wallet) -> (Vec<[u8; 32]>, Vec<(u32, u64, usize, bool)>, u64, bool) {
        (
            w.leaves.clone(),
            w.notes
                .iter()
                .map(|n| (n.asset, n.amount, n.leaf, n.spent))
                .collect(),
            w.shield_nonce,
            w.terminal_drain_mode,
        )
    }

    fn shielded_wallet(note_count: usize) -> (Wallet, Pool, u64) {
        let net = LedgerNetwork::Regtest;
        let mut pool = Pool::new(net);
        let mut wallet = Wallet::generate(net);
        let mut total = 0u64;
        for i in 0..note_count {
            let amt = (i as u64 + 1) * 10;
            total += amt;
            let prep = wallet.prepare_shield(ASSET_MSC, amt, None).expect("shield");
            let mut dep = [0u8; 36];
            dep[0] = (i as u8).saturating_add(1);
            assert_eq!(pool.apply_wire(&wire_of(net, &prep.pt), Some(dep)), 0);
            wallet.apply_prepared(&prep);
        }
        (wallet, pool, total)
    }

    fn assert_drain_applies(note_count: usize) {
        let (wallet, mut pool, total) = shielded_wallet(note_count);
        let before = wallet_view(&wallet);
        let exit_pk = wallet.btc_key().expect("btc key").compressed_pubkey();
        let batches = wallet
            .prepare_full_drain_unshields(ASSET_MSC, exit_pk)
            .unwrap_or_else(|e| panic!("{note_count}-note drain plan failed: {e}"));
        assert_eq!(
            wallet_view(&wallet),
            before,
            "planning a drain must not mutate the wallet"
        );
        assert_eq!(batches.len(), note_count.div_ceil(2));
        verify_full_drain_chain(&wallet, ASSET_MSC, &batches).expect("honest chain");

        let mut seen = BTreeSet::new();
        let mut drained = 0u64;
        for (i, batch) in batches.iter().enumerate() {
            assert_eq!(
                Some(batch.pt.statement.merkle_root),
                pool.current_note_root(),
                "{note_count}-note batch {i} must prove against the live pool root"
            );
            for nf in &batch.pt.statement.nullifiers {
                assert!(
                    seen.insert(*nf),
                    "{note_count}-note batch {i} repeated a nullifier"
                );
            }
            assert_eq!(
                pool.apply_wire(&wire_of(wallet.network, &batch.pt), None),
                0,
                "{note_count}-note batch {i} rejected by consensus pool"
            );
            drained += batch.pt.statement.delta_amount;
        }
        assert_eq!(drained, total);
        assert_eq!(pool.shielded_supply(ASSET_MSC), 0);
        assert_eq!(wallet_view(&wallet), before);
    }

    #[test]
    fn full_drain_one_note_applies_to_consensus_pool() {
        assert_drain_applies(1);
    }

    #[test]
    fn full_drain_two_notes_applies_to_consensus_pool() {
        assert_drain_applies(2);
    }

    #[test]
    fn full_drain_three_notes_applies_to_consensus_pool() {
        assert_drain_applies(3);
    }

    #[test]
    fn full_drain_five_notes_applies_to_consensus_pool() {
        assert_drain_applies(5);
    }

    #[test]
    fn full_drain_rejects_inconsistent_chaining_without_mutating_wallet() {
        let (wallet, mut pool, _) = shielded_wallet(3);
        let before = wallet_view(&wallet);
        let exit_pk = wallet.btc_key().expect("btc key").compressed_pubkey();
        let batches = wallet
            .prepare_full_drain_unshields(ASSET_MSC, exit_pk)
            .expect("3-note drain");
        assert_eq!(batches.len(), 2);

        let mut stale_root = batches.clone();
        stale_root[1].pt.statement.merkle_root = stale_root[0].pt.statement.merkle_root;
        let stale_err = verify_full_drain_chain(&wallet, ASSET_MSC, &stale_root).unwrap_err();
        assert!(
            stale_err.contains("merkle root does not chain"),
            "stale root must be refused, got {stale_err}"
        );

        let mut repeated = batches.clone();
        repeated[1].pt.statement.nullifiers = repeated[0].pt.statement.nullifiers;
        let repeated_err = verify_full_drain_chain(&wallet, ASSET_MSC, &repeated).unwrap_err();
        assert!(
            repeated_err.contains("repeated a nullifier")
                || repeated_err.contains("omitted nullifier"),
            "repeated nullifier must be refused, got {repeated_err}"
        );

        let gapped = vec![batches[0].clone()];
        let gap_err = verify_full_drain_chain(&wallet, ASSET_MSC, &gapped).unwrap_err();
        assert!(
            gap_err.contains("gap") || gap_err.contains("omitted") || gap_err.contains("unspent"),
            "gapped chain must be refused, got {gap_err}"
        );

        // Submitting the second batch first uses a root the pool has not
        // produced yet, so consensus must refuse it and leave supply intact.
        let supply_before = pool.shielded_supply(ASSET_MSC);
        assert_ne!(
            pool.apply_wire(&wire_of(wallet.network, &batches[1].pt), None),
            0,
            "out-of-order drain batch must be rejected by the consensus pool"
        );
        assert_eq!(pool.shielded_supply(ASSET_MSC), supply_before);
        assert_eq!(wallet_view(&wallet), before);

        let bad_pk = [0u8; 33];
        match wallet.prepare_full_drain_unshields(ASSET_MSC, bad_pk) {
            Ok(_) => panic!("invalid destination pubkey must be refused"),
            Err(plan_err) => assert!(plan_err.contains("invalid unshield destination")),
        }
        assert_eq!(wallet_view(&wallet), before);
    }
}
