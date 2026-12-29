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
use mastercoin_ledger_core::{LedgerNetwork, PrivateDeltaMode, NOTE_TREE_CAPACITY};
use mastercoin_shielded::zeroize::{ct_eq_bytes, zeroize_bytes};
use mastercoin_stark::poseidon2::hash_nullifier;
use mastercoin_stark::sha256::sha256;
use mastercoin_stark::{OutputNoteWitness, StarkDigest};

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
    mastercoin_private_view::parse_private_pool_wal_input(raw)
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
    mastercoin_private_view::note_nullifier(
        wallet.network,
        wallet.seed_bytes(),
        &mastercoin_private_view::PrivateNote {
            asset: note.asset,
            amount: note.amount,
            salt: note.salt,
            leaf: note.leaf,
            spent: note.spent,
            confirmed: note.confirmed,
        },
    )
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
    let mut view = wallet.to_view_state()?;
    let acct = wallet.btc_key().ok().map(|k| k.compressed_pubkey());
    let summary = mastercoin_private_view::sync_view_from_wal(
        &mut view,
        wal_bytes,
        acct,
        Some(&mut wallet.shield_nonce),
    )?;
    wallet.apply_view_state(&view);
    Ok(WalSyncSummary {
        leaf_count: summary.leaf_count,
        unspent_notes: summary.unspent_notes,
        newly_marked_spent: summary.newly_marked_spent,
        exit_only_mode: summary.exit_only_mode,
        terminal_drain_mode: summary.terminal_drain_mode,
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

        if !pt.encrypted_memos.is_empty()
            && pt.encrypted_memos.len() % SELF_RECOVERY_MEMO_LEN == 0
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

/// Plan and prove a complete sequence of 2-in, zero-change `Unshield`
/// transactions that drains **100%** of all unspent shielded notes for
/// `asset` to the on-curve L1 compressed public key `unshield_to`.
///
/// Works for any number of fragmented notes (1, 2, 3, 10, ...), validates
/// `unshield_to` on secp256k1 before proving, and advances a cloned working
/// copy of the wallet between batches so all generated proofs chain cleanly
/// against the live consensus pool (without mutating `wallet` if any step
/// fails).
pub fn prepare_full_drain_unshields(
    wallet: &Wallet,
    asset: u32,
    unshield_to: [u8; 33],
) -> SResult<Vec<Prepared>> {
    mastercoin_tx::validate_compressed_pubkey(&unshield_to)
        .map_err(|e| format!("invalid unshield destination pubkey: {e}"))?;

    let unspent_indices: Vec<usize> = wallet
        .notes
        .iter()
        .enumerate()
        .filter(|(_, n)| !n.spent && n.asset == asset && n.amount > 0)
        .map(|(i, _)| i)
        .collect();

    if unspent_indices.is_empty() {
        return Err(format!("no unspent shielded notes for asset {asset}"));
    }

    let mut working = wallet.clone();
    let mut batches = Vec::with_capacity(unspent_indices.len().div_ceil(2));
    for chunk in unspent_indices.chunks(2) {
        let mut batch_total = 0u64;
        for &idx in chunk {
            batch_total = batch_total
                .checked_add(working.notes[idx].amount)
                .ok_or("unshield batch amount overflow")?;
        }
        let prep = working.prepare_unshield_exact_notes(asset, chunk, batch_total, unshield_to)?;
        working.apply_prepared(&prep);
        batches.push(prep);
    }
    Ok(batches)
}
