//! Exact-integer conservation and dummy-input rules, mirroring AIR
//! constraints 1 and 5 of STARK-PRIVATE-TRANSFER-SPEC §2.2 as plain
//! `std` logic. Slice B enforces the same equations inside the
//! circuit; pinning them here lets Slice A attack tests prove that
//! mod-`p` and `u64` wrap mints are refused by construction (the
//! maximum limb sum `3 * 65535 + 2 = 196_607` is far below `p`, so
//! field equality and integer equality coincide).

use crate::digest::{join_u32_be, split_u64_be};
use mastercoin_ledger_core::{LedgerError, PrivateDeltaMode};

fn check_amount_limbs(limbs: &[u32; 4]) -> Result<(), LedgerError> {
    for limb in limbs {
        if *limb > 0xFFFF {
            return Err(LedgerError::InvalidStarkProof);
        }
    }
    Ok(())
}

/// Constraint 1: `is_dummy * amount_limb[k] == 0` for every limb — a
/// dummy input cannot contribute value.
pub fn check_dummy_amount(is_dummy: bool, amount_limbs: &[u32; 4]) -> Result<(), LedgerError> {
    check_amount_limbs(amount_limbs)?;
    if is_dummy && amount_limbs.iter().any(|l| *l != 0) {
        return Err(LedgerError::InvalidStarkProof);
    }
    Ok(())
}

/// The public `asset_id` must equal the asset bound inside every note
/// witness (§2.1/§2.2); a witness committed to another asset refuses.
pub fn check_note_asset_binding(
    statement_asset: u32,
    witness_asset_limbs: &[u32; 2],
) -> Result<(), LedgerError> {
    let witness_asset = join_u32_be(witness_asset_limbs)?;
    if witness_asset != statement_asset {
        return Err(LedgerError::InvalidStarkProof);
    }
    Ok(())
}

/// Constraint 5, carry-ripple form. All amounts are big-endian limb
/// arrays; the ripple runs least-significant limb first with carries
/// in `{-2, -1, 0, 1, 2}` and a forced zero top carry, so neither
/// mod-`p` nor `u64` overflow can satisfy it.
///
/// Slice B correction: the Slice A form restricted carries to
/// `{0, 1, 2}` and rejected `diff < 0`, which also refuses honest
/// transfers whose low output limbs exceed the low input limbs
/// (e.g. spending `65536` as `65535 + 1` borrows `65536` at limb 0).
/// Signed carries in `{-2..2}` are complete for honest transfers:
/// with three addends per side, the telescoped carry after limb `k`
/// is a difference of two values in `{0, 1, 2}`. The AIR mirrors
/// this with the range constraint `c(c-1)(c+1)(c-2)(c+2) == 0`.
pub fn check_conservation_limbs(
    in_amounts: &[[u32; 4]; 2],
    out_amounts: &[[u32; 4]; 2],
    mode: PrivateDeltaMode,
    delta_limbs: &[u32; 4],
) -> Result<(), LedgerError> {
    for limbs in in_amounts.iter().chain(out_amounts.iter()) {
        check_amount_limbs(limbs)?;
    }
    check_amount_limbs(delta_limbs)?;
    let mut carry: i64 = 0;
    for k in 0..4usize {
        // Big-endian limb index for the k-th least significant limb.
        let be = 3 - k;
        let shield = if mode == PrivateDeltaMode::Shield {
            i64::from(delta_limbs[be])
        } else {
            0
        };
        let unshield = if mode == PrivateDeltaMode::Unshield {
            i64::from(delta_limbs[be])
        } else {
            0
        };
        let lhs = i64::from(in_amounts[0][be])
            + i64::from(in_amounts[1][be])
            + shield
            + carry;
        let rhs = i64::from(out_amounts[0][be]) + i64::from(out_amounts[1][be]) + unshield;
        let diff = lhs - rhs;
        // diff must be exactly 65536 * c_k with c_k in {-2, .., 2}.
        if diff % 65_536 != 0 {
            return Err(LedgerError::InvalidStarkProof);
        }
        carry = diff / 65_536;
        if !(-2..=2).contains(&carry) {
            return Err(LedgerError::InvalidStarkProof);
        }
    }
    if carry != 0 {
        return Err(LedgerError::InvalidStarkProof);
    }
    Ok(())
}

/// `u64` convenience wrapper over `check_conservation_limbs`.
pub fn check_conservation_u64(
    in_amounts: [u64; 2],
    out_amounts: [u64; 2],
    mode: PrivateDeltaMode,
    delta_amount: u64,
) -> Result<(), LedgerError> {
    check_conservation_limbs(
        &[
            split_u64_be(in_amounts[0]),
            split_u64_be(in_amounts[1]),
        ],
        &[
            split_u64_be(out_amounts[0]),
            split_u64_be(out_amounts[1]),
        ],
        mode,
        &split_u64_be(delta_amount),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conservation_accepts_exact_balances() {
        assert!(check_conservation_u64([60, 40], [70, 30], PrivateDeltaMode::Transfer, 0).is_ok());
        assert!(check_conservation_u64([0, 0], [25, 15], PrivateDeltaMode::Shield, 40).is_ok());
        assert!(check_conservation_u64([100, 0], [85, 0], PrivateDeltaMode::Unshield, 15).is_ok());
        assert!(check_conservation_u64(
            [u64::MAX, 0],
            [u64::MAX - 1, 1],
            PrivateDeltaMode::Transfer,
            0
        )
        .is_ok());
    }

    #[test]
    fn conservation_accepts_borrow_across_limbs() {
        // Regression for the Slice A unsigned-carry lacuna: spending
        // 65536 as 65535 + 1 needs a -1 carry (borrow) at limb 0.
        assert!(
            check_conservation_u64([65_536, 0], [65_535, 1], PrivateDeltaMode::Transfer, 0).is_ok()
        );
        assert!(
            check_conservation_u64([131_072, 0], [65_535, 65_537], PrivateDeltaMode::Transfer, 0)
                .is_ok()
        );
        // The mirror image (carry +1 at limb 0) keeps passing too.
        assert!(
            check_conservation_u64([65_535, 1], [65_536, 0], PrivateDeltaMode::Transfer, 0).is_ok()
        );
    }

    #[test]
    fn conservation_refuses_mint_and_wrap() {
        // Plain mint: outputs exceed inputs.
        assert!(matches!(
            check_conservation_u64([100, 0], [101, 0], PrivateDeltaMode::Transfer, 0),
            Err(LedgerError::InvalidStarkProof)
        ));
        // u64 wrap: in = MAX, shield 1 more, out = 0 "wraps" only mod 2^64.
        assert!(matches!(
            check_conservation_u64([u64::MAX, 0], [0, 0], PrivateDeltaMode::Shield, 1),
            Err(LedgerError::InvalidStarkProof)
        ));
    }
}
