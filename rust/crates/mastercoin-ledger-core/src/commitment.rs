//! State-commitment byte layout (LEDGER-CORE-SPEC §4), pinned by Slice B's
//! first commit with the test vectors at the bottom of this module — before
//! any `LedgerState` code consumes it. Changing any byte below is a spec
//! amendment: anchors committed under the old layout would no longer verify.
//!
//! Hash: SHA-256, vendored from the workspace's existing `std`-only
//! implementation in `mastercoin-wire::hash` (this crate stays
//! zero-dependency, so the ~100-line compression function is copied rather
//! than imported; vectors in `mastercoin-wire` pin the same algorithm).
//!
//! Canonical preimage (all integers big-endian, all sets in `BTree` sorted
//! order — account bytes ascending, then asset id ascending):
//!
//! ```text
//! "MCL1STATE1"                        domain + layout version (10 bytes)
//! network: u8                         LedgerNetwork tag byte
//! epoch: u64 BE                       current_epoch
//! balance_count: u64 BE               entries with balance > 0 only
//!   per entry: account(33) || asset(u32 BE) || balance(u64 BE)
//!              || next_nonce(account)(u64 BE)
//! nonce_count: u64 BE                 accounts with next_nonce > 0 only;
//!                                       binds nonces of fully-exited
//!                                       accounts with no live balance entry
//!   per entry: account(33) || next_nonce(u64 BE)
//! reserve_count: u64 BE               assets with reserve > 0 only
//!   per entry: asset(u32 BE) || reserve(u64 BE)
//! spent_deposit_root(32)              SHA256("MCL1DEP1" || count(u64 BE)
//!                                       || sorted deposit_id(36)…)
//! imported_l1_exit_root(32)           SHA256("MCL1IMP1" || count(u64 BE)
//!                                       || sorted exit_id(36)…)
//! precommitment_root(32)              SHA256("MCL1PRE1" || count(u64 BE)
//!                                       || per entry account(33)
//!                                       || asset(u32 BE) || dest(32)
//!                                       || exit_template_hash(32))
//! commitment = SHA256(preimage)
//! ```
//!
//! Zero balances/reserves and zero nonces are omitted so the commitment is a
//! function of the semantic state, not of which zero entries the maps happen
//! to retain. Anchors and payload commitments are deliberately not bound
//! (spec §4 lists what the commitment must bind; the anchor record itself
//! carries the payload commitment on L1).

use crate::types::{
    AccountId, Amount, AssetId, DepositId, EpochId, ExitId, ExitPrecommitment, LedgerNetwork,
    Nonce,
};
use std::collections::{BTreeMap, BTreeSet};

const DOMAIN: &[u8] = b"MCL1STATE1";
const DOMAIN_V2: &[u8] = b"MCL1STATE2";
const DOMAIN_DEPOSITS: &[u8] = b"MCL1DEP1";
const DOMAIN_IMPORTED: &[u8] = b"MCL1IMP1";
const DOMAIN_PRECOMMITMENTS: &[u8] = b"MCL1PRE1";
const DOMAIN_NULLIFIERS: &[u8] = b"MCL1NF1";

/// Private-pool inputs for the `"MCL1STATE2"` layout
/// (STARK-PRIVATE-TRANSFER-SPEC §3.2). The v2 preimage is the v1 body
/// under the v2 domain, with this tail appended after the
/// precommitment root:
///
/// ```text
/// shielded_count: u64 BE              assets with shielded supply > 0
///   per entry: asset(u32 BE) || shielded_supply(u64 BE)
/// note_count: u64 BE
/// current_note_merkle_root(32)
/// nullifier_root(32)                  SHA256("MCL1NF1" || count(u64 BE)
///                                       || sorted nullifier(32)...)
/// ```
pub(crate) struct PrivateCommitmentData<'a> {
    pub shielded_supply: &'a BTreeMap<AssetId, Amount>,
    pub note_count: u64,
    pub note_root: [u8; 32],
    pub nullifiers: &'a BTreeSet<[u8; 32]>,
}

/// One-shot SHA-256 over `data` (for `proof_sha256` in WAL records).
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

fn set_root(domain: &[u8], items: impl Iterator<Item = Vec<u8>>) -> [u8; 32] {
    let items: Vec<Vec<u8>> = items.collect();
    let mut h = Sha256::new();
    h.update(domain);
    h.update(&(items.len() as u64).to_be_bytes());
    for it in &items {
        h.update(it);
    }
    h.finalize()
}

/// Compute the state commitment over the canonical layout above. Pure: reads
/// the maps, mutates nothing.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compute(
    network: LedgerNetwork,
    epoch: EpochId,
    balances: &BTreeMap<(AccountId, AssetId), Amount>,
    next_nonce: &BTreeMap<AccountId, Nonce>,
    reserve: &BTreeMap<AssetId, Amount>,
    credited_deposits: &BTreeSet<DepositId>,
    imported_l1_exits: &BTreeSet<ExitId>,
    exit_precommitments: &BTreeMap<(AccountId, AssetId), ExitPrecommitment>,
) -> [u8; 32] {
    compute_inner(
        DOMAIN,
        network,
        epoch,
        balances,
        next_nonce,
        reserve,
        credited_deposits,
        imported_l1_exits,
        exit_precommitments,
        None,
    )
}

/// `"MCL1STATE2"` commitment (spec §3.2): emitted once any private note
/// has landed. While `note_count == 0` and no nullifier is spent,
/// callers emit the frozen v1 `compute` instead, so the four Slice B
/// vectors below keep passing byte-for-byte.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_with_private(
    network: LedgerNetwork,
    epoch: EpochId,
    balances: &BTreeMap<(AccountId, AssetId), Amount>,
    next_nonce: &BTreeMap<AccountId, Nonce>,
    reserve: &BTreeMap<AssetId, Amount>,
    credited_deposits: &BTreeSet<DepositId>,
    imported_l1_exits: &BTreeSet<ExitId>,
    exit_precommitments: &BTreeMap<(AccountId, AssetId), ExitPrecommitment>,
    private: &PrivateCommitmentData,
) -> [u8; 32] {
    compute_inner(
        DOMAIN_V2,
        network,
        epoch,
        balances,
        next_nonce,
        reserve,
        credited_deposits,
        imported_l1_exits,
        exit_precommitments,
        Some(private),
    )
}

#[allow(clippy::too_many_arguments)]
fn compute_inner(
    domain: &[u8],
    network: LedgerNetwork,
    epoch: EpochId,
    balances: &BTreeMap<(AccountId, AssetId), Amount>,
    next_nonce: &BTreeMap<AccountId, Nonce>,
    reserve: &BTreeMap<AssetId, Amount>,
    credited_deposits: &BTreeSet<DepositId>,
    imported_l1_exits: &BTreeSet<ExitId>,
    exit_precommitments: &BTreeMap<(AccountId, AssetId), ExitPrecommitment>,
    private: Option<&PrivateCommitmentData>,
) -> [u8; 32] {
    let live_balances: Vec<(&(AccountId, AssetId), &Amount)> =
        balances.iter().filter(|(_, v)| **v > 0).collect();
    let live_nonces: Vec<(&AccountId, &Nonce)> =
        next_nonce.iter().filter(|(_, v)| **v > 0).collect();
    let live_reserve: Vec<(&AssetId, &Amount)> =
        reserve.iter().filter(|(_, v)| **v > 0).collect();

    let mut h = Sha256::new();
    h.update(domain);
    h.update(&[network.tag_byte()]);
    h.update(&epoch.to_be_bytes());
    h.update(&(live_balances.len() as u64).to_be_bytes());
    for ((account, asset), balance) in &live_balances {
        h.update(account);
        h.update(&asset.to_be_bytes());
        h.update(&balance.to_be_bytes());
        let nn = next_nonce.get(account).copied().unwrap_or(0);
        h.update(&nn.to_be_bytes());
    }
    h.update(&(live_nonces.len() as u64).to_be_bytes());
    for (account, nn) in &live_nonces {
        h.update(*account);
        h.update(&nn.to_be_bytes());
    }
    h.update(&(live_reserve.len() as u64).to_be_bytes());
    for (asset, amount) in &live_reserve {
        h.update(&asset.to_be_bytes());
        h.update(&amount.to_be_bytes());
    }
    h.update(&set_root(
        DOMAIN_DEPOSITS,
        credited_deposits.iter().map(|d| d.to_vec()),
    ));
    h.update(&set_root(
        DOMAIN_IMPORTED,
        imported_l1_exits.iter().map(|d| d.to_vec()),
    ));
    h.update(&set_root(
        DOMAIN_PRECOMMITMENTS,
        exit_precommitments.values().map(|p| {
            let mut v = Vec::with_capacity(33 + 4 + 32 + 32);
            v.extend_from_slice(&p.account);
            v.extend_from_slice(&p.asset.to_be_bytes());
            v.extend_from_slice(&p.l1_destination);
            v.extend_from_slice(&p.exit_template_hash);
            v
        }),
    ));
    if let Some(p) = private {
        let live_shielded: Vec<(&AssetId, &Amount)> =
            p.shielded_supply.iter().filter(|(_, v)| **v > 0).collect();
        h.update(&(live_shielded.len() as u64).to_be_bytes());
        for (asset, amount) in &live_shielded {
            h.update(&asset.to_be_bytes());
            h.update(&amount.to_be_bytes());
        }
        h.update(&p.note_count.to_be_bytes());
        h.update(&p.note_root);
        h.update(&set_root(
            DOMAIN_NULLIFIERS,
            p.nullifiers.iter().map(|d| d.to_vec()),
        ));
    }
    h.finalize()
}

// --- SHA-256 (vendored from mastercoin-wire::hash, std-only) ---

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[derive(Clone)]
pub(crate) struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    pub(crate) fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub(crate) fn update(&mut self, mut data: &[u8]) {
        self.total_len += data.len() as u64;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub(crate) fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len * 8;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);
        let mut out = [0u8; 32];
        for (i, &w) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8; 32]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
    fn acct(seed: u8) -> AccountId {
        let mut a = [seed; 33];
        a[0] = 0x02;
        a
    }
    fn dep_id(salt: u8) -> DepositId {
        let mut d = [0u8; 36];
        d[0] = salt;
        d[1] = 0xDE;
        d
    }

    /// Test vectors computed independently of this Rust code (Python
    /// `hashlib.sha256` over the layout documented at the top of this
    /// module). They pin the byte layout: any layout drift fails here.
    #[test]
    fn state_commitment_vectors() {
        let (balances, nonces, reserve) = (
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
        );
        let empty = compute(
            LedgerNetwork::Mainnet,
            0,
            &balances,
            &nonces,
            &reserve,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        );
        assert_eq!(
            hex(&empty),
            "3eb1727c0520672f85bc9226e731ef75dc995faed9857fa58a4c4c1cc836f9d5"
        );

        let alice = acct(1);
        let mut balances = BTreeMap::new();
        balances.insert((alice, 31), 100u64);
        let mut reserve = BTreeMap::new();
        reserve.insert(31, 100u64);
        let mut deposits = BTreeSet::new();
        deposits.insert(dep_id(1));
        let one = compute(
            LedgerNetwork::Mainnet,
            0,
            &balances,
            &BTreeMap::new(),
            &reserve,
            &deposits,
            &BTreeSet::new(),
            &BTreeMap::new(),
        );
        assert_eq!(
            hex(&one),
            "dedb9ba85c5454bbc9261707a1a7290acec6ba819891a3fcddcdb05b208246bb"
        );

        let bob = acct(2);
        let mut balances = BTreeMap::new();
        balances.insert((alice, 31), 70u64);
        balances.insert((bob, 31), 30u64);
        let mut nonces = BTreeMap::new();
        nonces.insert(alice, 1u64);
        let mut pres = BTreeMap::new();
        pres.insert(
            (alice, 31),
            ExitPrecommitment {
                account: alice,
                asset: 31,
                l1_destination: [0xD0; 32],
                exit_template_hash: [0x41; 32],
            },
        );
        let two = compute(
            LedgerNetwork::Mainnet,
            1,
            &balances,
            &nonces,
            &reserve,
            &deposits,
            &BTreeSet::new(),
            &pres,
        );
        assert_eq!(
            hex(&two),
            "5b896b630637badc1416a178bfef5c9f78bf63b1153ad0f9ea3420a49a9955eb"
        );

        let mut balances = BTreeMap::new();
        balances.insert((bob, 7), 5u64);
        let mut reserve = BTreeMap::new();
        reserve.insert(7, 5u64);
        let mut deposits = BTreeSet::new();
        deposits.insert([9u8; 36]);
        let mut imported = BTreeSet::new();
        imported.insert([0xE2u8; 36]);
        let three = compute(
            LedgerNetwork::Regtest,
            2,
            &balances,
            &BTreeMap::new(),
            &reserve,
            &deposits,
            &imported,
            &BTreeMap::new(),
        );
        assert_eq!(
            hex(&three),
            "d1013d1d1f2c4b528246b460ba892710266217d355c846b3389fa1dfe518750a"
        );
    }

    #[test]
    fn sha256_known_vectors() {
        let mut h = Sha256::new();
        h.update(b"abc");
        assert_eq!(
            hex(&h.finalize()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
