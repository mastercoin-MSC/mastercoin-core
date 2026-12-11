//! Modeled BIP141 virtual-size and fee estimator ported from `contrib/mastercoin/size.py`.

use crate::error::WireError;
use crate::tx::compact_size_len;

/// Conservative 72-byte DER signature + sighash byte (same as `size.py`).
pub const DER_SIG_MAX_LEN: usize = 72;
pub const COMPRESSED_PUBKEY_LEN: usize = 33;
pub const P2PKH_REDEEM_LEN: usize = 25;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputType {
    P2pkh,
    P2shP2pkh,
    P2shP2wpkh,
    P2wpkh,
    P2tr,
}

impl InputType {
    /// Returns `(non_witness_bytes, witness_bytes_including_stack_count)` matching `size.py::IN`.
    pub fn byte_sizes(self) -> (usize, usize) {
        match self {
            InputType::P2pkh => (
                32 + 4 + 1 + (1 + DER_SIG_MAX_LEN + 1 + COMPRESSED_PUBKEY_LEN) + 4,
                0,
            ),
            InputType::P2shP2pkh => (
                32 + 4
                    + 1
                    + ((1 + DER_SIG_MAX_LEN) + (1 + COMPRESSED_PUBKEY_LEN) + (1 + P2PKH_REDEEM_LEN))
                    + 4,
                0,
            ),
            InputType::P2shP2wpkh => (
                32 + 4 + 1 + 23 + 4,
                1 + 1 + DER_SIG_MAX_LEN + 1 + COMPRESSED_PUBKEY_LEN,
            ),
            InputType::P2wpkh => (
                32 + 4 + 1 + 0 + 4,
                1 + 1 + DER_SIG_MAX_LEN + 1 + COMPRESSED_PUBKEY_LEN,
            ),
            InputType::P2tr => (32 + 4 + 1 + 0 + 4, 1 + 1 + 64),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputType {
    P2pkh,
    P2shP2pkh,
    P2shP2wpkh,
    P2wpkh,
    P2tr,
}

impl OutputType {
    /// Serialized `CTxOut` size in bytes (`size.py::OUT`).
    pub fn serialized_size(self) -> usize {
        match self {
            OutputType::P2pkh => 34,
            OutputType::P2shP2pkh | OutputType::P2shP2wpkh => 32,
            OutputType::P2wpkh => 31,
            OutputType::P2tr => 43,
        }
    }
}

pub fn push_header_len(data_len: usize) -> usize {
    if data_len <= 75 {
        1
    } else if data_len <= 255 {
        2
    } else {
        3
    }
}

/// Serialized `CTxOut` size for `OP_RETURN <data_len bytes>` (`size.py::opreturn_out_size`).
pub fn op_return_output_size(data_len: usize) -> usize {
    let script_len = 1 + push_header_len(data_len) + data_len;
    8 + compact_size_len(script_len) + script_len
}

/// Serialized `CTxOut` size for an arbitrary scriptPubKey.
pub fn output_size_for_script(script_len: usize) -> usize {
    8 + compact_size_len(script_len) + script_len
}

/// Modeled BIP141 virtual size (`ceil(weight / 4)`), matching `size.py::vsize`.
pub fn estimate_vsize(inputs: &[InputType], output_sizes: &[usize]) -> Result<usize, WireError> {
    if inputs.len() >= 253 || output_sizes.len() >= 253 {
        return Err(WireError::InvalidTransaction(
            "varint counts above 252 are not modeled".to_string(),
        ));
    }
    let in_base: usize = inputs.iter().map(|i| i.byte_sizes().0).sum();
    let in_wit: usize = inputs.iter().map(|i| i.byte_sizes().1).sum();
    let out_base: usize = output_sizes.iter().sum();

    let base = 4 + 4 + 1 + 1 + in_base + out_base;
    let weight = base * 4 + if in_wit > 0 { 2 + in_wit } else { 0 };
    Ok((weight + 3) / 4)
}

/// Compute fee in satoshis for `vsize` vB at `sat_per_vb` (ceiling division if fractional; exact here).
pub fn fee_sats(vsize: usize, sat_per_vb: u64) -> u64 {
    (vsize as u64).saturating_mul(sat_per_vb)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_matches_size_py_baseline_figures() {
        // OMNILAB-EVAL.md §1.7 & §2(b):
        // Simple Send OP_RETURN (20 bytes data = "omni" + 16 B payload) = 31 bytes serialized CTxOut.
        assert_eq!(op_return_output_size(20), 31);

        // 1 P2SH-P2WPKH input + OP_RETURN(31) + P2SH ref(32) + P2SH change(32) = 197 vB
        let v_p2sh = estimate_vsize(
            &[InputType::P2shP2wpkh],
            &[
                op_return_output_size(20),
                OutputType::P2shP2wpkh.serialized_size(),
                OutputType::P2shP2wpkh.serialized_size(),
            ],
        )
        .unwrap();
        assert_eq!(v_p2sh, 197);

        // 1 P2PKH input + OP_RETURN(31) + P2PKH ref(34) + P2PKH change(34) = 257 vB
        let v_p2pkh = estimate_vsize(
            &[InputType::P2pkh],
            &[
                op_return_output_size(20),
                OutputType::P2pkh.serialized_size(),
                OutputType::P2pkh.serialized_size(),
            ],
        )
        .unwrap();
        assert_eq!(v_p2pkh, 257);

        // RGB tapret anchor: 1 P2TR in + 2 P2TR out = 154 vB
        let v_p2tr = estimate_vsize(
            &[InputType::P2tr],
            &[
                OutputType::P2tr.serialized_size(),
                OutputType::P2tr.serialized_size(),
            ],
        )
        .unwrap();
        assert_eq!(v_p2tr, 154);
    }
}
