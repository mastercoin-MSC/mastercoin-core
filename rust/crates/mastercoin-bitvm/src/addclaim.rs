//! Disputed computation: one ADD of small integers for MSC claims.
//!
//! Operands `a` and `b` are committed as constants in the vault and Assert
//! scripts at setup. The operator opens only the claimed sum `c`. Script
//! recombines those Lamport bits and checks `a + b != c` using the committed
//! operands.
//!
//! This slice does not enforce any link to an L1 MSC burn. `property_id` is not
//! bound in Script. A watcher can only detect a mismatch off-chain. An
//! arithmetically true sum of the committed operands pays out even when the
//! operands are unrelated to a burn.

use crate::error::BitvmError;

pub const MSC_PROPERTY_ID: u32 = 1;
pub const A_BITS: usize = 3;
pub const B_BITS: usize = 4;
pub const C_BITS: usize = 5;
/// Lamport openings cover only the claimed sum. Operands are setup constants.
pub const CLAIM_BITS: usize = C_BITS;
pub const A_MAX: u8 = 7;
pub const B_MAX: u8 = 15;
pub const C_MAX: u8 = 31;

/// Operands fixed in the pre-signed graph. The operator cannot open other values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoundOperands {
    pub a: u8,
    pub b: u8,
}

impl BoundOperands {
    pub fn new(a: u8, b: u8) -> Result<Self, BitvmError> {
        if a > A_MAX || b > B_MAX {
            return Err(BitvmError::InvalidInput(
                "bound ADD operands exceed the 3/4-bit Script range".into(),
            ));
        }
        Ok(Self { a, b })
    }

    pub fn sum(self) -> u8 {
        self.a.saturating_add(self.b)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddClaim {
    pub property_id: u32,
    pub a: u8,
    pub b: u8,
    pub c: u8,
}

impl AddClaim {
    pub fn honest(operands: BoundOperands) -> Self {
        Self {
            property_id: MSC_PROPERTY_ID,
            a: operands.a,
            b: operands.b,
            c: operands.sum(),
        }
    }

    pub fn in_range(&self) -> bool {
        self.a <= A_MAX && self.b <= B_MAX && self.c <= C_MAX
    }

    pub fn matches_operands(&self, operands: BoundOperands) -> bool {
        self.a == operands.a && self.b == operands.b
    }

    pub fn is_correct_add(&self) -> bool {
        self.property_id == MSC_PROPERTY_ID
            && self.in_range()
            && self.c == self.a.saturating_add(self.b)
    }

    /// Bit 0 is the MSB of the claimed sum `c`. Operands are not opened.
    pub fn bits(&self) -> [usize; CLAIM_BITS] {
        let mut bits = [0usize; CLAIM_BITS];
        for i in 0..C_BITS {
            bits[i] = ((self.c >> (C_BITS - 1 - i)) & 1) as usize;
        }
        bits
    }
}
