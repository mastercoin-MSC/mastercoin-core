//! Legacy P2SH HTLC lock descriptor for the **Omni / Mastercoin property** swap leg.
//!
//! The Taproot P2TR Omni leg ([`crate::omni_leg::OmniPropertyLeg`]) cannot work on
//! mainnet today: `omnicored` never activates witness outputs there
//! (`WITNESS_V0_BLOCK` / `WITNESS_V1_BLOCK` are `NEVER_ACTIVATED_BLOCK` on mainnet
//! in `src/omnicore/rules.cpp`), while P2SH (`SCRIPTHASH_BLOCK = 0`) is accepted.
//! This module therefore locks the Omni property at a legacy P2SH address whose
//! redeem script is a hash-/time-locked contract (HTLC):
//!
//! ```text
//! OP_IF
//!     OP_SIZE <0x20> OP_EQUALVERIFY
//!     OP_SHA256 <sha256(preimage)> OP_EQUALVERIFY <taker_pubkey> OP_CHECKSIG
//! OP_ELSE
//!     <refund_locktime> OP_CHECKLOCKTIMEVERIFY OP_DROP <maker_pubkey> OP_CHECKSIG
//! OP_ENDIF
//! ```
//!
//! Part (a): redeem script, P2SH address, and lock descriptor only. Part (b) adds
//! the claim/refund spends.
//!
//! ## Why an absolute `OP_CHECKLOCKTIMEVERIFY` deadline, not `OP_CHECKSEQUENCEVERIFY`
//!
//! `OP_CHECKSEQUENCEVERIFY` (BIP-68/112) measures the age of **each coin**: it
//! passes once the *spent input's* UTXO is `csv_blocks` old. But the Omni balance
//! belongs to the **address**, not to any one coin. Once the keys and the hash are
//! known, the maker could send a small coin to the lock address, let it age, and
//! only then send the real token funding: a refund spending the *old* coin would be
//! valid at once and move the *whole* address balance back to the maker, while the
//! taker's claim — spending a different, younger coin — would still confirm, reveal
//! the preimage on-chain, and then fail inside Omni with insufficient balance. Any
//! head start shortens the delay by the same amount, so a relative delay cannot
//! protect an address-scoped balance.
//!
//! An absolute `OP_CHECKLOCKTIMEVERIFY` (BIP-65) deadline is the same for **every**
//! coin at the address, so ageing an older coin buys the maker nothing: no refund
//! of any coin at the lock address is valid before the deadline height.
//!
//! ## Refund rules for part (b) (BIP-65 consensus requirements)
//!
//! The refund branch pushes `<refund_locktime>` — an absolute **block height**
//! below `500000000` (`LOCKTIME_THRESHOLD`; heights and timestamps must not be
//! mixed) — and executes `OP_CHECKLOCKTIMEVERIFY`. For the refund spend to be
//! valid, part (b) MUST build the refund transaction with:
//!
//! - `nLockTime` set to `refund_locktime` (any value `>= refund_locktime` and
//!   still below `500000000` also satisfies the opcode, but exactly
//!   `refund_locktime` is the canonical choice), and
//! - the refund input's `nSequence` set to anything **other than** `0xffffffff`
//!   (a final sequence number makes `OP_CHECKLOCKTIMEVERIFY` a no-op for that
//!   input; `0xfffffffe` is the conventional value).
//!
//! The refund becomes valid — relayable and minable — once the active chain tip
//! reaches `refund_locktime`; before that height every node rejects the refund no
//! matter which coin at the lock address it spends.
//!
//! ## CP-02 type-fence: this leg is NOT a Monero adaptor counter-leg
//!
//! This module and [`crate::omni_p2sh_spend::OmniP2shSpend`] deliberately do
//! **not** implement [`crate::swap_leg::SwapLeg`], so they cannot be paired
//! with [`crate::monero_leg::MoneroAdapterLeg`] in a
//! [`crate::swap_leg::SwapSession`]. That is a safety fence, not an omission:
//!
//! 1. **Secret mismatch.** The HTLC claim secret is a uniform 256-bit SHA-256
//!    preimage (the script even pins it to 32 bytes with `OP_SIZE`). The
//!    Monero adaptor secret `t` must be a cross-curve DLEQ scalar
//!    (`crate::dleq::AdaptorSecret`, `< 2^192`, extracted scalars bounded by
//!    `2^250 + 2^192`): the same 32 bytes are not interchangeable secrets.
//! 2. **No 2-of-2 lock.** A Monero lock spend key is `x_a + t` (claim) or
//!    `t + s_maker` (refund) — two shares. Whoever generates an HTLC
//!    preimage knows the whole secret from the start, so treating the
//!    preimage as `t` against a single-share Monero lock would let the
//!    taker sweep the XMR unilaterally, without ever locking or claiming
//!    the Omni side.
//! 3. **No maker-share reveal.** The Monero refund path needs `s_maker`,
//!    revealed by the maker's *dual-key adaptor* refund on the Taproot leg.
//!    This leg's refund is a plain 1-key `OP_CHECKSIG`: it publishes an
//!    ordinary ECDSA signature and reveals no share at all, so a paired
//!    Monero lock could never be refunded and the XMR would be stranded.
//!
//! The fence is enforced by the type system — the following must not compile:
//!
//! ```compile_fail
//! use mastercoin_swap::swap_leg::SwapLeg;
//! fn assert_swap_leg<T: SwapLeg>() {}
//! assert_swap_leg::<mastercoin_swap::omni_p2sh_spend::OmniP2shSpend>();
//! ```
//!
//! The runtime side of each numbered point is covered by attack tests in
//! [`crate::omni_p2sh_spend`] (`cp02_*`). Pair a Monero leg only with the
//! Taproot adaptor legs, which reveal and extract a real DLEQ scalar.

use mastercoin_tx::crypto::validate_compressed_pubkey;
use mastercoin_wire::address::{Address, AddressKind, Network as WireNetwork};
use mastercoin_wire::hash::hash160;
use mastercoin_wire::script::{p2sh_script_pubkey, push_data};

use crate::swap_leg::SwapError;
use crate::taproot_leg::push_script_num;

/// Bitcoin network selector for the Base58Check P2SH address version byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OmniP2shNetwork {
    Mainnet,
    Testnet,
    Signet,
    Regtest,
}

impl OmniP2shNetwork {
    /// The `mastercoin-wire` network carrying this selector's address
    /// version bytes (signet shares testnet's Base58 versions).
    pub fn wire_network(self) -> WireNetwork {
        match self {
            OmniP2shNetwork::Mainnet => WireNetwork::Mainnet,
            // Testnet and signet share the 0xc4 P2SH version byte.
            OmniP2shNetwork::Testnet | OmniP2shNetwork::Signet => WireNetwork::Testnet,
            OmniP2shNetwork::Regtest => WireNetwork::Regtest,
        }
    }
}

/// `LOCKTIME_THRESHOLD`: locktime values at or above this are Unix timestamps.
/// The HTLC refund deadline must be a block height, so it must stay below this.
pub const LOCKTIME_THRESHOLD: u32 = 500_000_000;

/// Largest accepted absolute refund deadline: the greatest block height below
/// [`LOCKTIME_THRESHOLD`].
///
/// `OP_CHECKLOCKTIMEVERIFY` accepts script numbers of up to 5 bytes, and
/// `499_999_999` (`0x1DCD64FF`) encodes minimally in 4 bytes
/// (`04 ff 64 cd 1d`), so the bound fits the CLTV script-number rules with room
/// to spare. The old `0xffff` cap belonged to the BIP-68 relative-delay encoding
/// (only the low 16 bits count as a block count) and cannot express an absolute
/// height, so it is not reused here.
pub const MAX_REFUND_LOCKTIME: u32 = 499_999_999;

/// Consensus `MAX_SCRIPT_ELEMENT_SIZE`: redeem scripts must stay below this.
const MAX_REDEEM_SCRIPT_BYTES: usize = 520;

/// Full secp256k1 curve validation of a compressed pubkey, not a prefix sniff.
///
/// A `0x02`/`0x03` prefix alone does not make `x` a curve point: roughly half
/// of all `x` coordinates have no `y` with `y^2 = x^3 + 7 (mod p)`. The old
/// prefix-only check accepted e.g. `[0x02, 0x11, ...]`, which is not on the
/// curve at all. A lock built with such a maker key can never be refunded
/// (no signature can ever satisfy the `OP_ELSE ... OP_CHECKSIG` branch for a
/// non-point), and one built with such a taker key can never be claimed, so
/// both keys are validated as real points via `validate_compressed_pubkey`
/// before any script is built or funded.
fn check_compressed_pubkey(role: &str, pubkey: &[u8; 33]) -> Result<(), SwapError> {
    validate_compressed_pubkey(pubkey).map_err(|e| {
        SwapError::InvalidProof(format!(
            "{role} pubkey is not a valid compressed secp256k1 point: {e}"
        ))
    })
}

fn check_refund_locktime(refund_locktime: u32) -> Result<(), SwapError> {
    if refund_locktime == 0 || refund_locktime > MAX_REFUND_LOCKTIME {
        return Err(SwapError::InvalidProof(format!(
            "refund_locktime must be a block height in 1..=499999999, got {refund_locktime}"
        )));
    }
    Ok(())
}

/// Build the legacy P2SH HTLC redeem script for the Omni lock:
///
/// `OP_IF OP_SIZE <0x20> OP_EQUALVERIFY OP_SHA256 <preimage_hash> OP_EQUALVERIFY
///  <taker> OP_CHECKSIG OP_ELSE <refund_locktime> OP_CHECKLOCKTIMEVERIFY OP_DROP
///  <maker> OP_CHECKSIG OP_ENDIF`
///
/// Data pushes use [`push_data`]; `refund_locktime` uses minimal script-number
/// encoding. Both pubkeys must be compressed 33-byte keys that are actual
/// secp256k1 curve points (see `check_compressed_pubkey`), the preimage is
/// pinned to exactly 32 bytes by the `OP_SIZE <0x20> OP_EQUALVERIFY` prefix so
/// the counterparty leg never receives a secret it cannot use, and
/// `refund_locktime` must be a block height in `1..=499999999`.
pub fn build_htlc_redeem_script(
    preimage_hash: &[u8; 32],
    taker_pubkey: &[u8; 33],
    maker_pubkey: &[u8; 33],
    refund_locktime: u32,
) -> Result<Vec<u8>, SwapError> {
    check_compressed_pubkey("taker", taker_pubkey)?;
    check_compressed_pubkey("maker", maker_pubkey)?;
    check_refund_locktime(refund_locktime)?;
    let mut s = Vec::with_capacity(150);
    s.push(0x63); // OP_IF
    s.push(0x82); // OP_SIZE
    push_data(&mut s, &[0x20])
        .map_err(|e| SwapError::InvalidProof(format!("push preimage length 32: {e}")))?;
    s.push(0x88); // OP_EQUALVERIFY
    s.push(0xa8); // OP_SHA256
    push_data(&mut s, preimage_hash)
        .map_err(|e| SwapError::InvalidProof(format!("push preimage_hash: {e}")))?;
    s.push(0x88); // OP_EQUALVERIFY
    push_data(&mut s, taker_pubkey)
        .map_err(|e| SwapError::InvalidProof(format!("push taker_pubkey: {e}")))?;
    s.push(0xac); // OP_CHECKSIG
    s.push(0x67); // OP_ELSE
    s.extend_from_slice(&push_script_num(refund_locktime));
    s.push(0xb1); // OP_CHECKLOCKTIMEVERIFY
    s.push(0x75); // OP_DROP
    push_data(&mut s, maker_pubkey)
        .map_err(|e| SwapError::InvalidProof(format!("push maker_pubkey: {e}")))?;
    s.push(0xac); // OP_CHECKSIG
    s.push(0x68); // OP_ENDIF
    if s.len() >= MAX_REDEEM_SCRIPT_BYTES {
        return Err(SwapError::InvalidProof(format!(
            "redeem script {} bytes exceeds {}-byte limit",
            s.len(),
            MAX_REDEEM_SCRIPT_BYTES
        )));
    }
    Ok(s)
}

/// Deterministic legacy P2SH HTLC lock descriptor for an Omni property amount.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmniP2shLockDescriptor {
    pub network: OmniP2shNetwork,
    pub preimage_hash: [u8; 32],
    pub taker_pubkey: [u8; 33],
    pub maker_pubkey: [u8; 33],
    pub refund_locktime: u32,
    pub property_id: u32,
    pub property_amount: u64,
    pub redeem_script: Vec<u8>,
    pub script_hash: [u8; 20],
    pub script_pubkey: Vec<u8>,
    pub address: String,
}

impl OmniP2shLockDescriptor {
    /// Derive the P2SH HTLC lock descriptor from the swap parameters.
    ///
    /// Rejects `property_id == 0`, `property_amount == 0`, and
    /// `property_amount > i64::MAX` up front: Omni would reject the resulting
    /// send only after the preimage is public, so invalid amounts must never
    /// reach a funded lock.
    pub fn derive(
        network: OmniP2shNetwork,
        preimage_hash: &[u8; 32],
        taker_pubkey: &[u8; 33],
        maker_pubkey: &[u8; 33],
        refund_locktime: u32,
        property_id: u32,
        property_amount: u64,
    ) -> Result<Self, SwapError> {
        if property_id == 0 {
            return Err(SwapError::InvalidProof(
                "property_id must be non-zero for an Omni HTLC lock".to_string(),
            ));
        }
        if property_amount == 0 {
            return Err(SwapError::InvalidProof(
                "property_amount must be non-zero for an Omni HTLC lock".to_string(),
            ));
        }
        if property_amount > i64::MAX as u64 {
            return Err(SwapError::InvalidProof(format!(
                "property_amount {property_amount} exceeds Omni i64::MAX {}",
                i64::MAX
            )));
        }
        let redeem_script = build_htlc_redeem_script(
            preimage_hash,
            taker_pubkey,
            maker_pubkey,
            refund_locktime,
        )?;
        let script_hash = hash160(&redeem_script);
        let script_pubkey = p2sh_script_pubkey(&script_hash);
        let address = Address {
            network: network.wire_network(),
            kind: AddressKind::P2sh(script_hash),
        }
        .encode();
        Ok(Self {
            network,
            preimage_hash: *preimage_hash,
            taker_pubkey: *taker_pubkey,
            maker_pubkey: *maker_pubkey,
            refund_locktime,
            property_id,
            property_amount,
            redeem_script,
            script_hash,
            script_pubkey,
            address,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_wire::hash::sha256;

    fn pubkey_from_hex(hex_str: &str) -> [u8; 33] {
        let bytes = mastercoin_wire::hex::decode(hex_str).unwrap();
        let mut out = [0u8; 33];
        out.copy_from_slice(&bytes);
        out
    }

    fn fixed_params() -> ([u8; 32], [u8; 33], [u8; 33], u32) {
        let mut hash = [0u8; 32];
        for (i, b) in hash.iter_mut().enumerate() {
            *b = (i + 1) as u8;
        }
        // Real curve points with known secret keys: the secp256k1 generator
        // G (taker, secret 1) and 2*G (maker, secret 2). The previous taker
        // fixture (`0x02 || 0x11*32`) only had a plausible prefix: `x^3 + 7`
        // is a non-residue for that `x`, so it is not a curve point and a
        // lock built from it could never be claimed. The previous maker
        // fixture happened to land on the curve but with an unknown discrete
        // log, which is just as unspendable on the refund branch.
        let taker = pubkey_from_hex(
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        );
        let maker = pubkey_from_hex(
            "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
        );
        assert!(validate_compressed_pubkey(&taker).is_ok());
        assert!(validate_compressed_pubkey(&maker).is_ok());
        (hash, taker, maker, 900_000)
    }

    /// Parse the redeem script into its opcode sequence, skipping over data
    /// pushes (all pushes here are direct `0x01..=0x4b` pushes), so the layout
    /// assertion cannot be fooled by opcode-valued bytes inside pushed data.
    fn opcode_sequence(script: &[u8]) -> Vec<u8> {
        let mut ops = Vec::new();
        let mut i = 0;
        while i < script.len() {
            let b = script[i];
            if (0x01..=0x4b).contains(&b) {
                let len = b as usize;
                i += 1 + len;
                assert!(i <= script.len(), "push of {len} bytes overruns script");
            } else {
                ops.push(b);
                i += 1;
            }
        }
        ops
    }

    #[test]
    fn test_redeem_script_matches_hand_built_vector() {
        let (hash, taker, maker, locktime) = fixed_params();
        let script = build_htlc_redeem_script(&hash, &taker, &maker, locktime).unwrap();

        // Hand-built expected bytes:
        // OP_IF OP_SIZE <push 0x20> OP_EQUALVERIFY OP_SHA256 <32B hash>
        // OP_EQUALVERIFY <33B taker> OP_CHECKSIG OP_ELSE
        // <900000 = 0x0DBBA0 = 0x03 0xa0 0xbb 0x0d>
        // OP_CHECKLOCKTIMEVERIFY OP_DROP <33B maker> OP_CHECKSIG OP_ENDIF.
        let mut expected = vec![0x63, 0x82, 0x01, 0x20, 0x88, 0xa8, 0x20];
        expected.extend_from_slice(&hash);
        expected.push(0x88);
        expected.push(0x21);
        expected.extend_from_slice(&taker);
        expected.push(0xac);
        expected.push(0x67);
        expected.extend_from_slice(&[0x03, 0xa0, 0xbb, 0x0d]);
        expected.push(0xb1);
        expected.push(0x75);
        expected.push(0x21);
        expected.extend_from_slice(&maker);
        expected.push(0xac);
        expected.push(0x68);

        assert_eq!(script, expected);
        assert!(script.len() < MAX_REDEEM_SCRIPT_BYTES);
    }

    #[test]
    fn test_redeem_script_uses_cltv_not_csv() {
        let (hash, taker, maker, locktime) = fixed_params();
        let script = build_htlc_redeem_script(&hash, &taker, &maker, locktime).unwrap();
        // Full opcode layout pins the finding-1 fix: absolute CLTV refund, no CSV.
        assert_eq!(
            opcode_sequence(&script),
            vec![
                0x63, // OP_IF
                0x82, // OP_SIZE
                0x88, // OP_EQUALVERIFY
                0xa8, // OP_SHA256
                0x88, // OP_EQUALVERIFY
                0xac, // OP_CHECKSIG
                0x67, // OP_ELSE
                0xb1, // OP_CHECKLOCKTIMEVERIFY
                0x75, // OP_DROP
                0xac, // OP_CHECKSIG
                0x68, // OP_ENDIF
            ]
        );
        assert!(!opcode_sequence(&script).contains(&0xb2)); // no OP_CHECKSEQUENCEVERIFY
    }

    #[test]
    fn test_claim_branch_pins_32_byte_preimage() {
        let (hash, taker, maker, locktime) = fixed_params();
        let script = build_htlc_redeem_script(&hash, &taker, &maker, locktime).unwrap();
        // Literal claim-prefix bytes: OP_IF OP_SIZE <push 0x20> OP_EQUALVERIFY OP_SHA256.
        assert_eq!(&script[..7], &[0x63, 0x82, 0x01, 0x20, 0x88, 0xa8, 0x20]);
    }

    /// Evaluate the claim-branch prefix
    /// (`OP_SIZE <0x20> OP_EQUALVERIFY OP_SHA256 <H> OP_EQUALVERIFY`) against a
    /// candidate preimage with a minimal stack machine. CHECKSIG is out of scope
    /// here (no ECDSA in this crate); the size and hash checks are what pin the
    /// preimage, so they are what this evaluates.
    fn eval_claim_prefix(preimage: &[u8], preimage_hash: &[u8; 32]) -> Result<(), &'static str> {
        let mut stack: Vec<Vec<u8>> = vec![vec![0x30], preimage.to_vec()]; // [<dummy sig>, preimage]
        // OP_SIZE: push top length as a minimal script number.
        let top_len = stack.last().ok_or("empty stack")?.len();
        stack.push(if top_len <= 16 {
            vec![0x50 + top_len as u8]
        } else {
            vec![top_len as u8]
        });
        // <0x20> push then OP_EQUALVERIFY.
        stack.push(vec![0x20]);
        let (a, b) = (stack.pop().unwrap(), stack.pop().unwrap());
        if a != b {
            return Err("OP_SIZE OP_EQUALVERIFY failed: preimage is not 32 bytes");
        }
        // OP_SHA256 then <H> then OP_EQUALVERIFY.
        let top = stack.pop().ok_or("empty stack")?;
        stack.push(sha256(&top).to_vec());
        stack.push(preimage_hash.to_vec());
        let (a, b) = (stack.pop().unwrap(), stack.pop().unwrap());
        if a != b {
            return Err("OP_SHA256 OP_EQUALVERIFY failed: preimage hash mismatch");
        }
        Ok(())
    }

    #[test]
    fn test_33_byte_preimage_rejected_by_size_check() {
        let preimage32 = sha256(b"p2sh-htlc-claim-preimage-fixture");
        let preimage_hash = sha256(&preimage32);
        // 33-byte preimage whose first 32 bytes hash correctly must still fail:
        // OP_SIZE sees 33, not 32.
        let mut preimage33 = preimage32.to_vec();
        preimage33.push(0x00);
        assert_eq!(preimage33.len(), 33);
        assert_eq!(sha256(&preimage33[..32]), preimage_hash);
        assert!(eval_claim_prefix(&preimage33, &preimage_hash).is_err());
        // The exact 32-byte preimage passes the prefix.
        assert!(eval_claim_prefix(&preimage32, &preimage_hash).is_ok());
        // A wrong 32-byte preimage fails the hash check.
        let mut wrong = preimage32;
        wrong[0] ^= 1;
        assert!(eval_claim_prefix(&wrong, &preimage_hash).is_err());
    }

    #[test]
    fn test_refund_locktime_minimal_encoding_edges() {
        let (hash, taker, maker, _) = fixed_params();
        // Small heights use OP_N / minimal pushes (same CScriptNum rules as ever).
        for (locktime, num_bytes) in
            [(1u32, vec![0x51]), (16, vec![0x60]), (17, vec![0x01, 0x11])]
        {
            let script = build_htlc_redeem_script(&hash, &taker, &maker, locktime).unwrap();
            let else_pos = script
                .iter()
                .position(|&b| b == 0x67)
                .expect("OP_ELSE present");
            assert_eq!(&script[else_pos + 1..else_pos + 1 + num_bytes.len()], &num_bytes);
        }
        // Largest accepted height, literal: 499999999 = 0x1DCD64FF.
        let script = build_htlc_redeem_script(&hash, &taker, &maker, 499_999_999).unwrap();
        let else_pos = script
            .iter()
            .position(|&b| b == 0x67)
            .expect("OP_ELSE present");
        assert_eq!(
            &script[else_pos + 1..else_pos + 6],
            &[0x04, 0xff, 0x64, 0xcd, 0x1d]
        );
    }

    #[test]
    fn test_refund_locktime_literal_boundaries() {
        let (hash, taker, maker, _) = fixed_params();
        // Bound pins (literals, never the constant itself): 1 and 499999999 ok;
        // 0, the 500000000 timestamp threshold, and u32::MAX rejected.
        assert_eq!(MAX_REFUND_LOCKTIME, 499_999_999);
        assert_eq!(LOCKTIME_THRESHOLD, 500_000_000);
        assert!(build_htlc_redeem_script(&hash, &taker, &maker, 1).is_ok());
        assert!(build_htlc_redeem_script(&hash, &taker, &maker, 900_000).is_ok());
        assert!(build_htlc_redeem_script(&hash, &taker, &maker, 499_999_999).is_ok());
        assert!(build_htlc_redeem_script(&hash, &taker, &maker, 0).is_err());
        assert!(build_htlc_redeem_script(&hash, &taker, &maker, 500_000_000).is_err());
        assert!(build_htlc_redeem_script(&hash, &taker, &maker, u32::MAX).is_err());
    }

    #[test]
    fn test_p2sh_address_hash160_and_base58check() {
        let (hash, taker, maker, locktime) = fixed_params();
        let desc = OmniP2shLockDescriptor::derive(
            OmniP2shNetwork::Mainnet,
            &hash,
            &taker,
            &maker,
            locktime,
            1,
            100_000_000,
        )
        .unwrap();

        // Cross-check hash160 and scriptPubKey against mastercoin-wire directly.
        assert_eq!(desc.script_hash, hash160(&desc.redeem_script));
        assert_eq!(desc.script_pubkey, p2sh_script_pubkey(&desc.script_hash));
        assert_eq!(desc.script_pubkey.len(), 23);
        assert_eq!(desc.script_pubkey[0], 0xa9); // OP_HASH160
        assert_eq!(desc.script_pubkey[1], 20);
        assert_eq!(desc.script_pubkey[22], 0x87); // OP_EQUAL

        // Cross-check the address against an independently built wire address.
        let wire_addr = Address {
            network: WireNetwork::Mainnet,
            kind: AddressKind::P2sh(desc.script_hash),
        }
        .encode();
        assert_eq!(desc.address, wire_addr);
        assert!(desc.address.starts_with('3'));
        // Known-answer values for the CLTV redeem script (hash bytes 0x01..=0x20,
        // taker G, maker 2*G, refund_locktime 900000), independently verified
        // with Python hashlib + base58check (the same script reproduces the
        // pre-change known answers for the old off-curve-fixture script).
        let expected_hash =
            mastercoin_wire::hex::decode("a9e654d5a7ac85c5286e42229e9ea4858bd8dfd5").unwrap();
        assert_eq!(desc.script_hash.as_slice(), expected_hash.as_slice());
        assert_eq!(desc.address, "3HBN3fiQJeKbHhmovHhxUq91NotARKKxGv");
        // Round-trip through the address parser.
        assert_eq!(Address::parse(&desc.address).unwrap().encode(), desc.address);
    }

    #[test]
    fn test_p2sh_addresses_all_networks() {
        let (hash, taker, maker, locktime) = fixed_params();
        for network in [
            OmniP2shNetwork::Testnet,
            OmniP2shNetwork::Signet,
            OmniP2shNetwork::Regtest,
        ] {
            let desc =
                OmniP2shLockDescriptor::derive(network, &hash, &taker, &maker, locktime, 1, 1)
                    .unwrap();
            // Testnet / signet / regtest P2SH (version 0xc4) addresses start with '2'.
            assert!(
                desc.address.starts_with('2'),
                "unexpected {network:?} address {}",
                desc.address
            );
            let parsed = Address::parse(&desc.address).unwrap();
            assert!(parsed.is_p2sh());
            assert_eq!(parsed.script_pubkey(), desc.script_pubkey);
        }
    }

    #[test]
    fn test_rejects_uncompressed_pubkeys_and_bad_locktime() {
        let (hash, taker, maker, locktime) = fixed_params();
        let mut uncompressed = [0x11u8; 33];
        uncompressed[0] = 0x04;
        assert!(build_htlc_redeem_script(&hash, &uncompressed, &maker, locktime).is_err());
        assert!(build_htlc_redeem_script(&hash, &taker, &uncompressed, locktime).is_err());
        let mut zero_prefix = taker;
        zero_prefix[0] = 0x00;
        assert!(build_htlc_redeem_script(&hash, &zero_prefix, &maker, locktime).is_err());

        assert!(build_htlc_redeem_script(&hash, &taker, &maker, 0).is_err());
        assert!(build_htlc_redeem_script(&hash, &taker, &maker, 500_000_000).is_err());
        assert!(build_htlc_redeem_script(&hash, &taker, &maker, u32::MAX).is_err());
    }

    #[test]
    fn test_off_curve_pubkeys_refused_attack() {
        let (hash, taker, maker, locktime) = fixed_params();
        // Attack / foot-gun regression: a counterparty (or a buggy peer)
        // supplies a pubkey with a valid compressed prefix whose x is not on
        // secp256k1. The old prefix-only check built and funded the lock;
        // the branch naming that key could then never be spent, bricking
        // the maker's OP_ELSE refund (or the taker's claim). Every variant
        // must now be refused before a script or descriptor exists.
        let mut off_curve_taker = [0x11u8; 33];
        off_curve_taker[0] = 0x02; // the exact pre-fix fixture: x^3+7 non-residue
        let mut off_curve_x0 = [0u8; 33];
        off_curve_x0[0] = 0x02; // x = 0: y^2 = 7 has no root mod p
        let mut off_curve_odd = [0x11u8; 33];
        off_curve_odd[0] = 0x03; // same off-curve x, odd prefix
        for bad in [off_curve_taker, off_curve_x0, off_curve_odd] {
            assert!(
                validate_compressed_pubkey(&bad).is_err(),
                "fixture must really be off-curve"
            );
            // As taker: claim branch would be unspendable.
            assert!(build_htlc_redeem_script(&hash, &bad, &maker, locktime).is_err());
            // As maker: the OP_ELSE refund branch would be unspendable.
            assert!(build_htlc_redeem_script(&hash, &taker, &bad, locktime).is_err());
            assert!(OmniP2shLockDescriptor::derive(
                OmniP2shNetwork::Mainnet,
                &hash,
                &taker,
                &bad,
                locktime,
                1,
                100_000_000,
            )
            .is_err());
        }
        // Mutation pin: the same x with the roles' real keys still builds,
        // so the refusals above come from curve validation, not a blanket
        // rejection of 0x02/0x03 keys.
        assert!(build_htlc_redeem_script(&hash, &taker, &maker, locktime).is_ok());
    }

    #[test]
    fn test_derive_rejects_zero_or_overflowing_property() {
        let (hash, taker, maker, locktime) = fixed_params();
        // property_id 0 rejected.
        assert!(OmniP2shLockDescriptor::derive(
            OmniP2shNetwork::Mainnet,
            &hash,
            &taker,
            &maker,
            locktime,
            0,
            100_000_000,
        )
        .is_err());
        // amount 0 rejected.
        assert!(OmniP2shLockDescriptor::derive(
            OmniP2shNetwork::Mainnet,
            &hash,
            &taker,
            &maker,
            locktime,
            1,
            0,
        )
        .is_err());
        // i64::MAX + 1 rejected (literal: 9223372036854775808).
        assert!(OmniP2shLockDescriptor::derive(
            OmniP2shNetwork::Mainnet,
            &hash,
            &taker,
            &maker,
            locktime,
            1,
            9_223_372_036_854_775_808,
        )
        .is_err());
        // i64::MAX accepted (literal: 9223372036854775807).
        assert!(OmniP2shLockDescriptor::derive(
            OmniP2shNetwork::Mainnet,
            &hash,
            &taker,
            &maker,
            locktime,
            1,
            9_223_372_036_854_775_807,
        )
        .is_ok());
        // Normal amount accepted.
        assert!(OmniP2shLockDescriptor::derive(
            OmniP2shNetwork::Mainnet,
            &hash,
            &taker,
            &maker,
            locktime,
            1,
            100_000_000,
        )
        .is_ok());
    }
}
