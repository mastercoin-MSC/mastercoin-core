//! Disputed computation: one ADD of small integers for MSC claims.
//!
//! Script recombines Lamport-opened bits and checks `a + b != c`.
//! This slice does not enforce any link to an L1 MSC burn. `property_id` is not
//! bound in Script. A watcher can only detect a mismatch off-chain. An
//! arithmetically true but unrelated claim pays out.

pub const MSC_PROPERTY_ID: u32 = 1;
pub const A_BITS: usize = 4;
pub const B_BITS: usize = 4;
pub const C_BITS: usize = 5;
pub const CLAIM_BITS: usize = A_BITS + B_BITS + C_BITS;
pub const A_MAX: u8 = 15;
pub const B_MAX: u8 = 15;
pub const C_MAX: u8 = 31;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddClaim {
    pub property_id: u32,
    pub a: u8,
    pub b: u8,
    pub c: u8,
}

impl AddClaim {
    pub fn honest(a: u8, b: u8) -> Self {
        Self {
            property_id: MSC_PROPERTY_ID,
            a,
            b,
            c: a.saturating_add(b),
        }
    }

    pub fn in_range(&self) -> bool {
        self.a <= A_MAX && self.b <= B_MAX && self.c <= C_MAX
    }

    pub fn is_correct_add(&self) -> bool {
        self.property_id == MSC_PROPERTY_ID
            && self.in_range()
            && self.c == self.a.saturating_add(self.b)
    }

    /// Bit 0 is the MSB of `a`. Then `b`, then `c`.
    pub fn bits(&self) -> [usize; CLAIM_BITS] {
        let mut bits = [0usize; CLAIM_BITS];
        for i in 0..A_BITS {
            bits[i] = ((self.a >> (A_BITS - 1 - i)) & 1) as usize;
        }
        for i in 0..B_BITS {
            bits[A_BITS + i] = ((self.b >> (B_BITS - 1 - i)) & 1) as usize;
        }
        for i in 0..C_BITS {
            bits[A_BITS + B_BITS + i] = ((self.c >> (C_BITS - 1 - i)) & 1) as usize;
        }
        bits
    }
}
