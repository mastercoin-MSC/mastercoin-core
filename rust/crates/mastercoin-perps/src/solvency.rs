//! Phase 2C — Cryptographic Solvency Merkle-Sum Tree, Bitcoin L1 `MCPP1` Checkpoints,
//! and Unilateral Force-Exit Proofs for Mastercoin Private Perps (#816).
//!
//! Pure `std`-only, zero-external-dep implementation providing:
//! 1. **Privacy-Hardened Maxwell Merkle-Sum Tree (`SolvencyTree`):**
//!    - Every active account leaf is salted with a secret per-epoch 32-byte OS CSPRNG
//!      blinding key (`MC_PERPS_LEAF_SALT_V2 || epoch_secret || epoch || mark_price ||
//!      account_id`) so offline dictionary/hash-matching against neighbor `AccountId`s
//!      is infeasible.
//!    - Active leaves are permuted per epoch using an unbiased Fisher-Yates CSPRNG
//!      shuffle (`MC_PERPS_SHUFFLE_V1 || epoch_secret || epoch || counter`) so accounts
//!      are never placed in deterministic lexical `BTreeMap` order across epochs.
//!    - **Honest privacy trade-off:** A transparent Maxwell Merkle-Sum proof reveals
//!      aggregate sibling subtree sums (`proof_steps[0..]`) along the inclusion path;
//!      per-epoch CSPRNG leaf permutation prevents deterministic neighbor correlation
//!      by `AccountId` sort order, while hiding subtree sums completely requires
//!      zero-knowledge proofs (Phase 2D).
//!    - Uses Euclidean floor division (`div_euclid(SCALE)`) for mark-to-market equity
//!      so zero-sum markets satisfy `sum(equity) <= vault_reserves` unconditionally
//!      even when `mark_price` is not divisible by `SCALE` (preventing rounding-drift DoS).
//!    - Enforces at build time:
//!      * `PerpMarket::check_solvency_invariant()` passes
//!      * `root.sum_position == 0` (exact zero-sum open interest)
//!      * `root.sum_net_balance + insurance_fund == total_deposits - total_withdrawals`
//!      * `root.sum_equity <= vault_reserves_atomic` (100% full reserve)
//! 2. **Compact 76-Byte Bitcoin L1 `OP_RETURN` Checkpoint (`MCPP1`):**
//!    - Fits inside a single standard 80-byte Bitcoin `OP_RETURN` output.
//!    - Enforces the Zero-Tollman invariant (`protocol_fee_bps == 0`) on both
//!      encode and decode.
//! 3. **Unilateral Bitcoin L1 Force-Exit Proof (`ForceExitProof` + `ForceExitRegistry`):**
//!    - If the matching engine halts or censors withdrawals for `>= min_halt_blocks`
//!      L1 blocks past `l1_anchor_height`, any trader can prove their exact
//!      claimable equity offline against the L1-anchored `MCPP1` root.
//!    - Independently recomputes exact mark-to-market equity from leaf fields, verifies
//!      `sum_position == 0`, `sum_net_balance + insurance_fund == vault_reserves`,
//!      and `sum_equity <= vault_reserves`, enforces `INSURANCE_BACKSTOP_ACCOUNT`
//!      exclusion, bounds tree depth (`MAX_SOLVENCY_TREE_DEPTH`), and prevents
//!      double-exit replay via domain-separated `exit_nullifier`.

use std::collections::{BTreeMap, BTreeSet};

use mastercoin_wire::hash::sha256;
use mastercoin_wire::pq_hash::zeroize_bytes;

use crate::{AccountId, PerpMarket, INSURANCE_BACKSTOP_ACCOUNT, PROTOCOL_FEE_BPS, SCALE};

/// 5-byte magic prefix for Bitcoin L1 Mastercoin Private Perps checkpoints (`MCPP1`).
pub const PERPS_CHECKPOINT_MAGIC: [u8; 5] = *b"MCPP1";

/// Wire format version for `MCPP1`.
pub const PERPS_CHECKPOINT_VERSION: u8 = 1;

/// Exact encoded byte length of a `PerpsL1Checkpoint` (76 bytes <= 80-byte Bitcoin `OP_RETURN`).
pub const PERPS_CHECKPOINT_WIRE_BYTES: usize = 76;

/// Default L1 halt window before unilateral force-exit unlocks (~24 hours of Bitcoin blocks).
pub const DEFAULT_FORCE_EXIT_HALT_BLOCKS: u64 = 144;

/// Maximum Merkle-Sum tree depth accepted by the offline force-exit verifier.
pub const MAX_SOLVENCY_TREE_DEPTH: usize = 33;

const DOMAIN_LEAF_SALT: &[u8] = b"MC_PERPS_LEAF_SALT_V2";
const DOMAIN_SHUFFLE: &[u8] = b"MC_PERPS_SHUFFLE_V1";
const DOMAIN_SUM_LEAF: &[u8] = b"MC_PERPS_SUM_LEAF_V1";
const DOMAIN_SUM_NODE: &[u8] = b"MC_PERPS_SUM_NODE_V1";
const DOMAIN_EMPTY_ROOT: &[u8] = b"MC_PERPS_EMPTY_ROOT_V1";
const DOMAIN_FORCE_EXIT_NULLIFIER: &[u8] = b"MC_PERPS_FORCE_EXIT_NULLIFIER_V1";

#[cfg(windows)]
fn fill_os_random_bytes(buf: &mut [u8]) -> Result<(), String> {
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut core::ffi::c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }
    for chunk in buf.chunks_mut(u32::MAX as usize) {
        // SAFETY: `chunk` is a valid mutable slice whose length fits in `u32`.
        let status = unsafe {
            BCryptGenRandom(
                core::ptr::null_mut(),
                chunk.as_mut_ptr(),
                chunk.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status < 0 {
            return Err(format!("BCryptGenRandom failed with NTSTATUS 0x{:08x}", status as u32));
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn fill_os_random_bytes(buf: &mut [u8]) -> Result<(), String> {
    use std::fs::File;
    use std::io::Read;
    if buf.is_empty() {
        return Ok(());
    }
    let mut f = File::open("/dev/urandom").map_err(|e| format!("open /dev/urandom: {e}"))?;
    f.read_exact(buf)
        .map_err(|e| format!("read /dev/urandom: {e}"))
}

/// Compact 76-byte Bitcoin Class C `OP_RETURN` solvency checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerpsL1Checkpoint {
    pub epoch: u64,
    pub state_root: [u8; 32],
    pub mark_price: u64,
    pub vault_reserves_atomic: u64,
    pub insurance_fund_atomic: u64,
    pub account_count: u32,
    pub protocol_fee_bps: u16,
}

impl PerpsL1Checkpoint {
    /// Validate checkpoint invariants before encoding or after decoding.
    pub fn validate(&self) -> Result<(), String> {
        if self.epoch == 0 {
            return Err("checkpoint epoch must be >= 1".to_string());
        }
        if self.state_root == [0u8; 32] {
            return Err("checkpoint state_root must be non-zero".to_string());
        }
        if self.mark_price == 0 {
            return Err("checkpoint mark_price must be > 0".to_string());
        }
        if self.protocol_fee_bps != PROTOCOL_FEE_BPS as u16 {
            return Err(format!(
                "zero-tollman violation: checkpoint protocol_fee_bps={} != 0",
                self.protocol_fee_bps
            ));
        }
        if self.insurance_fund_atomic > self.vault_reserves_atomic {
            return Err(
                "checkpoint insurance_fund_atomic exceeds vault_reserves_atomic".to_string(),
            );
        }
        Ok(())
    }

    /// Encode into the canonical 76-byte `MCPP1` Bitcoin `OP_RETURN` payload.
    pub fn encode(&self) -> Result<[u8; PERPS_CHECKPOINT_WIRE_BYTES], String> {
        self.validate()?;
        let mut out = [0u8; PERPS_CHECKPOINT_WIRE_BYTES];
        out[0..5].copy_from_slice(&PERPS_CHECKPOINT_MAGIC);
        out[5] = PERPS_CHECKPOINT_VERSION;
        out[6..14].copy_from_slice(&self.epoch.to_be_bytes());
        out[14..46].copy_from_slice(&self.state_root);
        out[46..54].copy_from_slice(&self.mark_price.to_be_bytes());
        out[54..62].copy_from_slice(&self.vault_reserves_atomic.to_be_bytes());
        out[62..70].copy_from_slice(&self.insurance_fund_atomic.to_be_bytes());
        out[70..74].copy_from_slice(&self.account_count.to_be_bytes());
        out[74..76].copy_from_slice(&self.protocol_fee_bps.to_be_bytes());
        Ok(out)
    }

    /// Decode and strictly validate a 76-byte `MCPP1` payload.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != PERPS_CHECKPOINT_WIRE_BYTES {
            return Err(format!(
                "invalid MCPP1 checkpoint length: expected {} bytes, got {}",
                PERPS_CHECKPOINT_WIRE_BYTES,
                bytes.len()
            ));
        }
        if bytes[0..5] != PERPS_CHECKPOINT_MAGIC {
            return Err("invalid MCPP1 checkpoint magic".to_string());
        }
        if bytes[5] != PERPS_CHECKPOINT_VERSION {
            return Err(format!("unsupported MCPP1 checkpoint version {}", bytes[5]));
        }
        let mut state_root = [0u8; 32];
        state_root.copy_from_slice(&bytes[14..46]);
        let cp = Self {
            epoch: u64::from_be_bytes(bytes[6..14].try_into().unwrap()),
            state_root,
            mark_price: u64::from_be_bytes(bytes[46..54].try_into().unwrap()),
            vault_reserves_atomic: u64::from_be_bytes(bytes[54..62].try_into().unwrap()),
            insurance_fund_atomic: u64::from_be_bytes(bytes[62..70].try_into().unwrap()),
            account_count: u32::from_be_bytes(bytes[70..74].try_into().unwrap()),
            protocol_fee_bps: u16::from_be_bytes(bytes[74..76].try_into().unwrap()),
        };
        cp.validate()?;
        Ok(cp)
    }
}

/// Account leaf committed inside a [`SolvencyTree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolvencyLeaf {
    pub account_id: AccountId,
    pub collateral: i128,
    pub position_size: i64,
    pub open_notional: i128,
    /// Exact `collateral - open_notional` used in the zero-sum conservation law.
    pub net_balance: i128,
    /// Clamped non-negative mark-to-market equity (`max(0, collateral + upnl)`).
    pub equity: u128,
    /// Deterministic per-epoch salt blinding sibling hashes against neighbor inspection.
    pub leaf_salt: [u8; 32],
}

/// Internal or leaf node summary in the Merkle-Sum tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SolvencyNode {
    pub hash: [u8; 32],
    pub sum_equity: u128,
    pub sum_net_balance: i128,
    pub sum_position: i128,
}

/// Single sibling step along a Merkle-Sum inclusion path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForceExitStep {
    /// `true` if the sibling is on the right (`hash(current || sibling)`),
    /// `false` if the sibling is on the left (`hash(sibling || current)`).
    pub is_right_sibling: bool,
    pub sibling_hash: [u8; 32],
    pub sibling_sum_equity: u128,
    pub sibling_sum_net_balance: i128,
    pub sibling_sum_position: i128,
}

/// Self-verifying unilateral Bitcoin L1 force-exit proof for a single account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForceExitProof {
    pub checkpoint: PerpsL1Checkpoint,
    pub leaf: SolvencyLeaf,
    pub proof_steps: Vec<ForceExitStep>,
    pub claimable_atomic: u64,
}

impl ForceExitProof {
    /// Deterministic anti-replay nullifier binding `(epoch, state_root, account_id)`.
    pub fn exit_nullifier(&self) -> [u8; 32] {
        let mut pre = Vec::with_capacity(DOMAIN_FORCE_EXIT_NULLIFIER.len() + 8 + 32 + 32);
        pre.extend_from_slice(DOMAIN_FORCE_EXIT_NULLIFIER);
        pre.extend_from_slice(&self.checkpoint.epoch.to_be_bytes());
        pre.extend_from_slice(&self.checkpoint.state_root);
        pre.extend_from_slice(&self.leaf.account_id);
        sha256(&pre)
    }
}

/// Independently compute conservative mark-to-market equity at `mark_price` using
/// Euclidean floor division (`div_euclid(SCALE)`), guaranteeing `sum(floor(p_i * m / S)) <= 0`
/// for any zero-sum position set regardless of `mark_price` divisibility.
pub fn compute_leaf_equity_at_mark(
    collateral: i128,
    position_size: i64,
    open_notional: i128,
    mark_price: u64,
) -> Result<i128, String> {
    if mark_price == 0 {
        return Err("mark_price must be > 0".to_string());
    }
    if position_size == 0 {
        if open_notional != 0 {
            return Err("flat position must have open_notional == 0".to_string());
        }
        return Ok(collateral);
    }
    let mark_notional = (position_size as i128)
        .checked_mul(mark_price as i128)
        .ok_or_else(|| "mark_notional overflow".to_string())?
        .div_euclid(SCALE);
    let upnl = mark_notional
        .checked_sub(open_notional)
        .ok_or_else(|| "unrealized pnl underflow".to_string())?;
    collateral
        .checked_add(upnl)
        .ok_or_else(|| "account equity overflow".to_string())
}

fn derive_leaf_salt(
    epoch_secret: &[u8; 32],
    epoch: u64,
    mark_price: u64,
    account_id: &AccountId,
) -> [u8; 32] {
    let mut pre = Vec::with_capacity(DOMAIN_LEAF_SALT.len() + 32 + 8 + 8 + 32);
    pre.extend_from_slice(DOMAIN_LEAF_SALT);
    pre.extend_from_slice(epoch_secret);
    pre.extend_from_slice(&epoch.to_be_bytes());
    pre.extend_from_slice(&mark_price.to_be_bytes());
    pre.extend_from_slice(account_id);
    let out = sha256(&pre);
    zeroize_bytes(&mut pre);
    out
}

fn permute_leaves_csprng(leaves: &mut [SolvencyLeaf], epoch_secret: &[u8; 32], epoch: u64) {
    if leaves.len() <= 1 {
        return;
    }
    let mut pre = Vec::with_capacity(DOMAIN_SHUFFLE.len() + 32 + 8 + 8);
    pre.extend_from_slice(DOMAIN_SHUFFLE);
    pre.extend_from_slice(epoch_secret);
    pre.extend_from_slice(&epoch.to_be_bytes());
    let counter_offset = pre.len();
    pre.extend_from_slice(&0u64.to_be_bytes());

    let mut counter: u64 = 0;
    let mut next_u64 = || -> u64 {
        pre[counter_offset..counter_offset + 8].copy_from_slice(&counter.to_be_bytes());
        counter = counter.wrapping_add(1);
        let digest = sha256(&pre);
        u64::from_be_bytes(digest[0..8].try_into().unwrap())
    };

    for i in (1..leaves.len()).rev() {
        let bound = (i + 1) as u64;
        // Unbiased rejection sampling in [0, bound).
        let limit = u64::MAX - (u64::MAX % bound);
        let r = loop {
            let candidate = next_u64();
            if candidate < limit {
                break candidate;
            }
        };
        let j = (r % bound) as usize;
        leaves.swap(i, j);
    }

    zeroize_bytes(&mut pre);
}

fn hash_leaf(leaf: &SolvencyLeaf) -> [u8; 32] {
    let mut pre = Vec::with_capacity(DOMAIN_SUM_LEAF.len() + 32 + 32 + 16 + 8 + 16 + 16 + 16);
    pre.extend_from_slice(DOMAIN_SUM_LEAF);
    pre.extend_from_slice(&leaf.account_id);
    pre.extend_from_slice(&leaf.leaf_salt);
    pre.extend_from_slice(&leaf.collateral.to_be_bytes());
    pre.extend_from_slice(&leaf.position_size.to_be_bytes());
    pre.extend_from_slice(&leaf.open_notional.to_be_bytes());
    pre.extend_from_slice(&leaf.net_balance.to_be_bytes());
    pre.extend_from_slice(&leaf.equity.to_be_bytes());
    sha256(&pre)
}

fn combine_nodes(left: &SolvencyNode, right: &SolvencyNode) -> Result<SolvencyNode, String> {
    let sum_equity = left
        .sum_equity
        .checked_add(right.sum_equity)
        .ok_or_else(|| "solvency tree sum_equity overflow".to_string())?;
    let sum_net_balance = left
        .sum_net_balance
        .checked_add(right.sum_net_balance)
        .ok_or_else(|| "solvency tree sum_net_balance overflow".to_string())?;
    let sum_position = left
        .sum_position
        .checked_add(right.sum_position)
        .ok_or_else(|| "solvency tree sum_position overflow".to_string())?;

    let mut pre = Vec::with_capacity(DOMAIN_SUM_NODE.len() + 32 + 32 + 16 + 16 + 16);
    pre.extend_from_slice(DOMAIN_SUM_NODE);
    pre.extend_from_slice(&left.hash);
    pre.extend_from_slice(&right.hash);
    pre.extend_from_slice(&sum_equity.to_be_bytes());
    pre.extend_from_slice(&sum_net_balance.to_be_bytes());
    pre.extend_from_slice(&sum_position.to_be_bytes());

    Ok(SolvencyNode {
        hash: sha256(&pre),
        sum_equity,
        sum_net_balance,
        sum_position,
    })
}

/// Complete deterministic Merkle-Sum tree snapshot for one checkpoint epoch.
#[derive(Debug, Clone)]
pub struct SolvencyTree {
    pub checkpoint: PerpsL1Checkpoint,
    pub root: SolvencyNode,
    pub leaves: Vec<SolvencyLeaf>,
    index_by_account: BTreeMap<AccountId, usize>,
    levels: Vec<Vec<SolvencyNode>>,
}

impl SolvencyTree {
    /// Build a verified [`SolvencyTree`] and 76-byte [`PerpsL1Checkpoint`] from a live [`PerpMarket`]
    /// using fresh 32-byte OS CSPRNG blinding entropy for per-leaf salts and unbiased leaf permutation.
    pub fn build(market: &PerpMarket, epoch: u64) -> Result<Self, String> {
        let mut epoch_secret = [0u8; 32];
        fill_os_random_bytes(&mut epoch_secret)?;
        if epoch_secret == [0u8; 32] {
            return Err("OS CSPRNG returned all-zero blinding secret".to_string());
        }
        let res = Self::build_with_secret_salt(market, epoch, &epoch_secret);
        zeroize_bytes(&mut epoch_secret);
        res
    }

    /// Build a verified [`SolvencyTree`] with an explicit non-zero 32-byte secret blinding key.
    ///
    /// Fails closed if:
    /// - `epoch == 0` or `epoch_secret == [0u8; 32]`
    /// - `PerpMarket::check_solvency_invariant()` fails
    /// - net vault reserves `< 0` or exceed `u64::MAX`
    /// - `sum_position != 0`
    /// - `sum_net_balance + insurance_fund != total_deposits - total_withdrawals`
    /// - `sum_equity > vault_reserves` (any fractional reserve shortfall)
    pub fn build_with_secret_salt(
        market: &PerpMarket,
        epoch: u64,
        epoch_secret: &[u8; 32],
    ) -> Result<Self, String> {
        if epoch == 0 {
            return Err("checkpoint epoch must be >= 1".to_string());
        }
        if *epoch_secret == [0u8; 32] {
            return Err("epoch_secret must be non-zero CSPRNG entropy".to_string());
        }
        if market.protocol_fee_bps != PROTOCOL_FEE_BPS {
            return Err(format!(
                "zero-tollman violation: market protocol_fee_bps={} != 0",
                market.protocol_fee_bps
            ));
        }
        // First verify the core engine's own conservation invariant.
        let _engine_root = market.check_solvency_invariant()?;

        let net_reserves_i128 = market
            .total_deposits
            .checked_sub(market.total_withdrawals)
            .ok_or_else(|| "net vault reserves underflow".to_string())?;
        if net_reserves_i128 < 0 {
            return Err("vault reserves are negative".to_string());
        }
        let vault_reserves_atomic = u64::try_from(net_reserves_i128)
            .map_err(|_| "vault reserves exceed u64::MAX".to_string())?;

        if market.insurance_fund < 0 {
            return Err("insurance fund is negative".to_string());
        }
        let insurance_fund_atomic = u64::try_from(market.insurance_fund)
            .map_err(|_| "insurance fund exceeds u64::MAX".to_string())?;

        // Build salted leaves from active accounts, then apply an unbiased per-epoch
        // CSPRNG Fisher-Yates permutation so leaves are not placed in lexical BTreeMap order.
        let mut leaves = Vec::with_capacity(market.accounts.len());
        for (acct_id, st) in &market.accounts {
            let eq_i128 = compute_leaf_equity_at_mark(
                st.collateral,
                st.position_size,
                st.open_notional,
                market.mark_price,
            )?;
            let equity_u128 = if eq_i128 > 0 { eq_i128 as u128 } else { 0u128 };
            let net_balance = st
                .collateral
                .checked_sub(st.open_notional)
                .ok_or_else(|| "leaf net_balance underflow".to_string())?;
            let leaf_salt = derive_leaf_salt(epoch_secret, epoch, market.mark_price, acct_id);
            leaves.push(SolvencyLeaf {
                account_id: *acct_id,
                collateral: st.collateral,
                position_size: st.position_size,
                open_notional: st.open_notional,
                net_balance,
                equity: equity_u128,
                leaf_salt,
            });
        }
        permute_leaves_csprng(&mut leaves, epoch_secret, epoch);

        let mut index_by_account = BTreeMap::new();
        let mut leaf_nodes = Vec::with_capacity(leaves.len());
        for (idx, leaf) in leaves.iter().enumerate() {
            index_by_account.insert(leaf.account_id, idx);
            leaf_nodes.push(SolvencyNode {
                hash: hash_leaf(leaf),
                sum_equity: leaf.equity,
                sum_net_balance: leaf.net_balance,
                sum_position: leaf.position_size as i128,
            });
        }

        let (root, levels) = if leaf_nodes.is_empty() {
            let mut empty_pre = Vec::with_capacity(DOMAIN_EMPTY_ROOT.len() + 8 + 8);
            empty_pre.extend_from_slice(DOMAIN_EMPTY_ROOT);
            empty_pre.extend_from_slice(&epoch.to_be_bytes());
            empty_pre.extend_from_slice(&market.mark_price.to_be_bytes());
            let empty = SolvencyNode {
                hash: sha256(&empty_pre),
                sum_equity: 0,
                sum_net_balance: 0,
                sum_position: 0,
            };
            (empty, vec![])
        } else {
            let mut levels = Vec::new();
            let mut cur = leaf_nodes;
            while cur.len() > 1 {
                levels.push(cur.clone());
                let mut next = Vec::with_capacity(cur.len().div_ceil(2));
                let mut idx = 0usize;
                while idx < cur.len() {
                    if idx + 1 < cur.len() {
                        next.push(combine_nodes(&cur[idx], &cur[idx + 1])?);
                    } else {
                        // Odd trailing node promotes unchanged (RFC 9162 style: no duplicate leaf).
                        next.push(cur[idx]);
                    }
                    idx += 2;
                }
                cur = next;
            }
            let r = cur[0];
            levels.push(cur);
            (r, levels)
        };

        if root.sum_position != 0 {
            return Err(format!(
                "solvency tree open-interest imbalance: sum_position={}",
                root.sum_position
            ));
        }
        let conserved = root
            .sum_net_balance
            .checked_add(market.insurance_fund)
            .ok_or_else(|| "solvency conservation sum overflow".to_string())?;
        if conserved != net_reserves_i128 {
            return Err(format!(
                "solvency conservation mismatch: sum_net_balance({}) + insurance({}) != net_reserves({})",
                root.sum_net_balance, market.insurance_fund, net_reserves_i128
            ));
        }
        if root.sum_equity > vault_reserves_atomic as u128 {
            return Err(format!(
                "full-reserve violation: sum_equity({}) > vault_reserves({})",
                root.sum_equity, vault_reserves_atomic
            ));
        }

        let account_count = u32::try_from(leaves.len())
            .map_err(|_| "account_count exceeds u32::MAX".to_string())?;
        let checkpoint = PerpsL1Checkpoint {
            epoch,
            state_root: root.hash,
            mark_price: market.mark_price,
            vault_reserves_atomic,
            insurance_fund_atomic,
            account_count,
            protocol_fee_bps: PROTOCOL_FEE_BPS as u16,
        };
        checkpoint.validate()?;

        Ok(Self {
            checkpoint,
            root,
            leaves,
            index_by_account,
            levels,
        })
    }

    /// Generate a self-verifying unilateral [`ForceExitProof`] for `account_id`.
    ///
    /// Refuses `INSURANCE_BACKSTOP_ACCOUNT`, unknown accounts, and accounts with zero equity.
    pub fn generate_force_exit_proof(&self, account_id: &AccountId) -> Result<ForceExitProof, String> {
        if *account_id == INSURANCE_BACKSTOP_ACCOUNT {
            return Err(
                "SECURITY BLOCK: reserved INSURANCE_BACKSTOP_ACCOUNT cannot be force-exited"
                    .to_string(),
            );
        }
        let pos = *self
            .index_by_account
            .get(account_id)
            .ok_or_else(|| "account not present in solvency checkpoint".to_string())?;
        let leaf = self.leaves[pos].clone();
        if leaf.equity == 0 {
            return Err("account has zero claimable equity at checkpoint mark".to_string());
        }
        let claimable_atomic = u64::try_from(leaf.equity)
            .map_err(|_| "claimable equity exceeds u64::MAX".to_string())?;
        if claimable_atomic > self.checkpoint.vault_reserves_atomic {
            return Err("claimable equity exceeds checkpoint vault reserves".to_string());
        }

        let mut steps = Vec::new();
        let mut idx = pos;
        // Walk every level below the root (levels[0..levels.len()-1]).
        for lvl in self.levels.iter().take(self.levels.len().saturating_sub(1)) {
            if idx % 2 == 0 {
                if idx + 1 < lvl.len() {
                    let sib = lvl[idx + 1];
                    steps.push(ForceExitStep {
                        is_right_sibling: true,
                        sibling_hash: sib.hash,
                        sibling_sum_equity: sib.sum_equity,
                        sibling_sum_net_balance: sib.sum_net_balance,
                        sibling_sum_position: sib.sum_position,
                    });
                }
            } else {
                let sib = lvl[idx - 1];
                steps.push(ForceExitStep {
                    is_right_sibling: false,
                    sibling_hash: sib.hash,
                    sibling_sum_equity: sib.sum_equity,
                    sibling_sum_net_balance: sib.sum_net_balance,
                    sibling_sum_position: sib.sum_position,
                });
            }
            idx /= 2;
        }

        Ok(ForceExitProof {
            checkpoint: self.checkpoint.clone(),
            leaf,
            proof_steps: steps,
            claimable_atomic,
        })
    }
}

/// Offline verifier for a unilateral Bitcoin L1 [`ForceExitProof`].
///
/// Returns `(claimable_atomic, exit_nullifier)` iff EVERY cryptographic,
/// arithmetic, conservation, halt-window, and zero-tollman invariant holds.
pub fn verify_force_exit_proof(
    proof: &ForceExitProof,
    l1_anchor_height: u64,
    current_l1_height: u64,
    min_halt_blocks: u64,
) -> Result<(u64, [u8; 32]), String> {
    proof.checkpoint.validate()?;
    let encoded = proof.checkpoint.encode()?;
    let decoded = PerpsL1Checkpoint::decode(&encoded)?;
    if decoded != proof.checkpoint {
        return Err("checkpoint failed canonical MCPP1 roundtrip".to_string());
    }

    if min_halt_blocks == 0 {
        return Err("min_halt_blocks must be >= 1".to_string());
    }
    let unlock_height = l1_anchor_height
        .checked_add(min_halt_blocks)
        .ok_or_else(|| "l1_anchor_height + min_halt_blocks overflow".to_string())?;
    if current_l1_height < unlock_height {
        return Err(format!(
            "force-exit timelock not matured: current_l1_height={current_l1_height} < unlock_height={unlock_height}"
        ));
    }

    if proof.leaf.account_id == INSURANCE_BACKSTOP_ACCOUNT {
        return Err(
            "SECURITY BLOCK: reserved INSURANCE_BACKSTOP_ACCOUNT cannot be force-exited".to_string(),
        );
    }
    if proof.proof_steps.len() > MAX_SOLVENCY_TREE_DEPTH {
        return Err(format!(
            "proof_steps length {} exceeds MAX_SOLVENCY_TREE_DEPTH {}",
            proof.proof_steps.len(),
            MAX_SOLVENCY_TREE_DEPTH
        ));
    }

    // Independently recompute net_balance and mark-to-market equity from leaf fields.
    let expected_net = proof
        .leaf
        .collateral
        .checked_sub(proof.leaf.open_notional)
        .ok_or_else(|| "leaf net_balance underflow".to_string())?;
    if expected_net != proof.leaf.net_balance {
        return Err("leaf net_balance mismatch".to_string());
    }
    let expected_eq_i128 = compute_leaf_equity_at_mark(
        proof.leaf.collateral,
        proof.leaf.position_size,
        proof.leaf.open_notional,
        proof.checkpoint.mark_price,
    )?;
    if expected_eq_i128 <= 0 {
        return Err("account equity at checkpoint mark is not positive".to_string());
    }
    let expected_eq_u128 = expected_eq_i128 as u128;
    if proof.leaf.equity != expected_eq_u128 {
        return Err(format!(
            "leaf equity tampered: claimed {} != recomputed {}",
            proof.leaf.equity, expected_eq_u128
        ));
    }
    if proof.claimable_atomic == 0 || (proof.claimable_atomic as u128) != proof.leaf.equity {
        return Err("claimable_atomic does not match verified leaf equity".to_string());
    }
    if proof.claimable_atomic > proof.checkpoint.vault_reserves_atomic {
        return Err("claimable_atomic exceeds checkpoint vault_reserves_atomic".to_string());
    }

    let mut cur = SolvencyNode {
        hash: hash_leaf(&proof.leaf),
        sum_equity: proof.leaf.equity,
        sum_net_balance: proof.leaf.net_balance,
        sum_position: proof.leaf.position_size as i128,
    };
    for step in &proof.proof_steps {
        let sib = SolvencyNode {
            hash: step.sibling_hash,
            sum_equity: step.sibling_sum_equity,
            sum_net_balance: step.sibling_sum_net_balance,
            sum_position: step.sibling_sum_position,
        };
        cur = if step.is_right_sibling {
            combine_nodes(&cur, &sib)?
        } else {
            combine_nodes(&sib, &cur)?
        };
    }

    if cur.hash != proof.checkpoint.state_root {
        return Err("Merkle-Sum root mismatch against L1 checkpoint state_root".to_string());
    }
    if cur.sum_position != 0 {
        return Err(format!(
            "Merkle-Sum root open-interest imbalance: sum_position={}",
            cur.sum_position
        ));
    }
    let conserved = cur
        .sum_net_balance
        .checked_add(proof.checkpoint.insurance_fund_atomic as i128)
        .ok_or_else(|| "Merkle-Sum conservation sum overflow".to_string())?;
    if conserved != proof.checkpoint.vault_reserves_atomic as i128 {
        return Err(format!(
            "Merkle-Sum conservation mismatch: sum_net_balance({}) + insurance_fund({}) != vault_reserves({})",
            cur.sum_net_balance,
            proof.checkpoint.insurance_fund_atomic,
            proof.checkpoint.vault_reserves_atomic
        ));
    }
    if cur.sum_equity > proof.checkpoint.vault_reserves_atomic as u128 {
        return Err(format!(
            "Merkle-Sum root equity {} exceeds vault_reserves_atomic {}",
            cur.sum_equity, proof.checkpoint.vault_reserves_atomic
        ));
    }

    Ok((proof.claimable_atomic, proof.exit_nullifier()))
}

/// Stateful Bitcoin L1 force-exit settlement guard enforcing anti-replay nullifiers
/// and aggregate vault reserve bounds for a single halted checkpoint.
#[derive(Debug, Clone)]
pub struct ForceExitRegistry {
    pub checkpoint: PerpsL1Checkpoint,
    pub l1_anchor_height: u64,
    pub min_halt_blocks: u64,
    pub remaining_vault_reserves_atomic: u64,
    spent_nullifiers: BTreeSet<[u8; 32]>,
}

impl ForceExitRegistry {
    pub fn new(
        checkpoint: PerpsL1Checkpoint,
        l1_anchor_height: u64,
        min_halt_blocks: u64,
    ) -> Result<Self, String> {
        checkpoint.validate()?;
        if min_halt_blocks == 0 {
            return Err("min_halt_blocks must be >= 1".to_string());
        }
        let reserves = checkpoint.vault_reserves_atomic;
        Ok(Self {
            checkpoint,
            l1_anchor_height,
            min_halt_blocks,
            remaining_vault_reserves_atomic: reserves,
            spent_nullifiers: BTreeSet::new(),
        })
    }

    /// Verify and atomically record a unilateral force-exit payout.
    pub fn execute_force_exit(
        &mut self,
        proof: &ForceExitProof,
        current_l1_height: u64,
    ) -> Result<(u64, [u8; 32]), String> {
        if proof.checkpoint != self.checkpoint {
            return Err("force-exit proof checkpoint does not match anchored L1 checkpoint".to_string());
        }
        let (payout, nullifier) = verify_force_exit_proof(
            proof,
            self.l1_anchor_height,
            current_l1_height,
            self.min_halt_blocks,
        )?;
        if self.spent_nullifiers.contains(&nullifier) {
            return Err("force-exit nullifier already spent (double-exit replay refused)".to_string());
        }
        let new_remaining = self
            .remaining_vault_reserves_atomic
            .checked_sub(payout)
            .ok_or_else(|| "vault reserves exhausted".to_string())?;
        self.spent_nullifiers.insert(nullifier);
        self.remaining_vault_reserves_atomic = new_remaining;
        Ok((payout, nullifier))
    }

    pub fn is_nullifier_spent(&self, nullifier: &[u8; 32]) -> bool {
        self.spent_nullifiers.contains(nullifier)
    }
}
