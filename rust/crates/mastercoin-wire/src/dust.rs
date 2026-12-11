//! Exact port of Bitcoin Core `GetDustThreshold` (`src/policy/policy.cpp:26-63`)
//! and Omni Core `OmniGetDustThreshold` (`src/omnicore/script.cpp:30-35`).

use crate::script::{is_unspendable, is_witness_program};
use crate::tx::compact_size_len;

/// Default Bitcoin Core `DUST_RELAY_TX_FEE` (3,000 sat/kvB).
pub const DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB: u64 = 3_000;

/// Default Bitcoin Core `DEFAULT_MIN_RELAY_TX_FEE` (1,000 sat/kvB).
pub const DEFAULT_MIN_RELAY_TX_FEE_SAT_PER_KVB: u64 = 1_000;

/// Matches `CFeeRate::GetFee(size_t nBytes)` in Bitcoin Core (`src/policy/feerate.cpp`).
pub fn fee_for_bytes(num_bytes: usize, sat_per_kvb: u64) -> u64 {
    let n = num_bytes as u64;
    let fee = (sat_per_kvb.saturating_mul(n)) / 1000;
    if fee == 0 && n != 0 && sat_per_kvb > 0 {
        1
    } else {
        fee
    }
}

/// Matches `GetDustThreshold(CTxOut(0, scriptPubKey), CFeeRate(dust_relay_sat_per_kvb))`.
pub fn get_dust_threshold(script_pubkey: &[u8], dust_relay_sat_per_kvb: u64) -> u64 {
    if is_unspendable(script_pubkey) {
        return 0;
    }
    // Serialized CTxOut size: 8-byte value + compact_size(script_len) + script_len
    let mut size = 8 + compact_size_len(script_pubkey.len()) + script_pubkey.len();
    if is_witness_program(script_pubkey) {
        // 32 + 4 + 1 + (107 / 4) + 4 = 67
        size += 32 + 4 + 1 + (107 / 4) + 4;
    } else {
        // 32 + 4 + 1 + 107 + 4 = 148
        size += 32 + 4 + 1 + 107 + 4;
    }
    fee_for_bytes(size, dust_relay_sat_per_kvb)
}

/// Matches `OmniGetDustThreshold(scriptPubKey)` = `3 * GetDustThreshold(...)`
/// (`src/omnicore/script.cpp:30-35`).
pub fn omni_dust_threshold(script_pubkey: &[u8], min_relay_sat_per_kvb: u64) -> u64 {
    get_dust_threshold(script_pubkey, min_relay_sat_per_kvb).saturating_mul(3)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    #[test]
    fn test_cpp_script_dust_golden_vectors() {
        // Mirrors all 6 test cases in src/omnicore/test/script_dust_tests.cpp at 1,000 sat/kvB.
        let cases: &[(&str, usize, u64)] = &[
            // P2PKH
            ("76a914946cb2e08075bcbaf157e47bcb67eb2b2339d24288ac", 25, 182),
            // P2SH
            ("a914da59767e81f4b019fe9f5984dbaa4f61bf19796787", 23, 180),
            // Bare multisig 2 compressed
            (
                "512102f3e471222bb57a7d416c82bf81c627bfcd2bdc47f36e763ae69935bba4601ece\
                 21021580b888e354feb27e17f08802ebea87058c23697d6a462d43fc13b565fda29052ae",
                71,
                228,
            ),
            // Bare multisig 1 uncompressed + 1 compressed
            (
                "514104fcf07bb1222f7925f2b7cc15183a40443c578e62ea17100aa3b44ba66905c95d\
                 4980aec4cd2f6eb426d1b1ec45d76724f26901099416b9265b76ba67c8b0b73d210202\
                 be80a0ca69c0e000b97d507f45b988d2f58fec6650b64ff70e6ffccc3e6df152ae",
                103,
                260,
            ),
            // Bare multisig 3 compressed
            (
                "512102619c30f643a4679ec2f690f3d6564df7df2ae23ae4a55393ae0bef22db9dbcaf\
                 21026766a63686d2cc5d82c929d339b7975010872aa6bf76f6fac69f28f8e293a91421\
                 02959b8e2f2e4fb67952cda291b467a1781641c94c37feaa0733a12782977da23b53ae",
                105,
                262,
            ),
            // Bare multisig 1 uncompressed + 2 compressed
            (
                "5141044ab250ef237ef1e96300f530fc9fded23e0aa93221f69f7f767e07872cf35e60\
                 77f0a000910705555f0c7b43597b0435b67b93e6888484aac85d3a630715699f2102de\
                 1e51c492851b0ffbaf8f3a66244977ddebf03a8962a45665a60daeea962c682102145f\
                 d8229247bb399b369de809f95139b65bd93a00b767286ac3101ac4cb49bc53ae",
                137,
                294,
            ),
        ];

        for &(script_hex, expected_len, expected_core_dust) in cases {
            let script = hex::decode(script_hex).unwrap();
            assert_eq!(script.len(), expected_len);
            assert_eq!(get_dust_threshold(&script, 1_000), expected_core_dust);
            assert_eq!(omni_dust_threshold(&script, 1_000), expected_core_dust * 3);
        }
    }

    #[test]
    fn test_omnilab_eval_dust_at_3000_sat_kvb() {
        // OMNILAB-EVAL.md §1.4 & §2(b): at 3,000 sat/kvB, P2SH-P2WPKH = 1,620 sat, P2PKH = 1,638 sat
        let p2sh = hex::decode("a914da59767e81f4b019fe9f5984dbaa4f61bf19796787").unwrap();
        let p2pkh = hex::decode("76a914946cb2e08075bcbaf157e47bcb67eb2b2339d24288ac").unwrap();
        assert_eq!(omni_dust_threshold(&p2sh, 3_000), 1_620);
        assert_eq!(omni_dust_threshold(&p2pkh, 3_000), 1_638);

        // OP_RETURN is unspendable -> dust threshold is 0
        let op_ret = hex::decode("6a146f6d6e6900000000000000010000000005f5e100").unwrap();
        assert_eq!(omni_dust_threshold(&op_ret, 3_000), 0);
    }
}
