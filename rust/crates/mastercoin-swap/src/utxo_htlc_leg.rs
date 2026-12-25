//! Chain-parameterized P2SH `OP_SHA256` + `OP_CHECKLOCKTIMEVERIFY` HTLC [`SwapLeg`]
//! adapter (`LegacyUtxoHtlcLeg`) for non-Taproot Bitcoin-family UTXO chains:
//! **Dogecoin (`DOGE`)**, **Bitcoin Cash (`BCH`)**, **Dash (`DASH`)**, and
//! **Zcash transparent (`ZEC`)** (Issue #779 PR 4). Zcash transparent fails
//! closed at every entry point until ZIP-244 is implemented.
//!
//! Zero external `crates.io` dependencies; reuses `mastercoin_wire` hashing,
//! Base58Check, and transaction serialization.

use mastercoin_wire::base58;
use mastercoin_wire::hash::{hash160, sha256, sha256d};
use mastercoin_wire::hex;
use mastercoin_wire::tx::{write_compact_size, OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE};

use crate::swap_leg::{ClaimArtifact, LockReceipt, RefundArtifact, SwapError, SwapLeg};
use crate::taproot_leg::push_script_num;

/// Non-Taproot UTXO chain parameters (P2SH Base58Check version bytes, ticker, sighash flag).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegacyUtxoChain {
    DogecoinMainnet,
    DogecoinTestnet,
    BitcoinCashMainnet,
    BitcoinCashTestnet,
    DashMainnet,
    DashTestnet,
    ZcashTransparentMainnet,
    ZcashTransparentTestnet,
}

impl LegacyUtxoChain {
    pub fn leg_id(&self) -> &'static str {
        match self {
            Self::DogecoinMainnet | Self::DogecoinTestnet => "doge-p2sh-htlc",
            Self::BitcoinCashMainnet | Self::BitcoinCashTestnet => "bch-p2sh-htlc",
            Self::DashMainnet | Self::DashTestnet => "dash-p2sh-htlc",
            Self::ZcashTransparentMainnet | Self::ZcashTransparentTestnet => "zec-t-p2sh-htlc",
        }
    }

    pub fn asset_symbol(&self) -> &'static str {
        match self {
            Self::DogecoinMainnet | Self::DogecoinTestnet => "DOGE",
            Self::BitcoinCashMainnet | Self::BitcoinCashTestnet => "BCH",
            Self::DashMainnet | Self::DashTestnet => "DASH",
            Self::ZcashTransparentMainnet | Self::ZcashTransparentTestnet => "ZEC",
        }
    }

    /// Base58Check P2SH version prefix bytes (1 byte for DOGE/BCH/DASH; 2 bytes for ZEC `t3`/`t2`).
    pub fn p2sh_version_prefix(&self) -> &'static [u8] {
        match self {
            Self::DogecoinMainnet => &[0x16],
            Self::DogecoinTestnet => &[0xc4],
            Self::BitcoinCashMainnet => &[0x05],
            Self::BitcoinCashTestnet => &[0xc4],
            Self::DashMainnet => &[0x10],
            Self::DashTestnet => &[0x13],
            Self::ZcashTransparentMainnet => &[0x1c, 0xbd],
            Self::ZcashTransparentTestnet => &[0x1c, 0xba],
        }
    }

    /// Default sighash type byte (`SIGHASH_ALL = 0x01`; BCH adds `SIGHASH_FORKID = 0x40`).
    pub fn sighash_type(&self) -> u8 {
        match self {
            Self::BitcoinCashMainnet | Self::BitcoinCashTestnet => 0x41,
            _ => 0x01,
        }
    }

    pub fn is_zcash_transparent(&self) -> bool {
        matches!(
            self,
            Self::ZcashTransparentMainnet | Self::ZcashTransparentTestnet
        )
    }

    /// Fail closed on Zcash transparent: this leg builds Bitcoin legacy
    /// serialization and has no ZIP-244 BLAKE2b sighash or Zcash v4/v5 tx
    /// encoding, so every artifact it could emit is unbroadcastable and the
    /// CLTV refund would be unreachable. Refuse before any address,
    /// receipt, claim, refund, or extracted secret can be produced.
    fn require_supported(&self) -> Result<(), SwapError> {
        if self.is_zcash_transparent() {
            return Err(SwapError::InvalidState(
                "Zcash transparent sighash not implemented: ZIP-244 BLAKE2b sighash required; refusing to emit a consensus-invalid SHA-256d digest".into(),
            ));
        }
        Ok(())
    }
}

/// Reject caller-supplied signature bytes that are empty or not bound to
/// this chain's sighash: the trailing byte must be exactly
/// `chain.sighash_type()` (`0x41` BCH FORKID, `0x01` DOGE/DASH).
fn check_sig_sighash(sig: &[u8], chain: LegacyUtxoChain, what: &str) -> Result<(), SwapError> {
    let Some(actual) = sig.last() else {
        return Err(SwapError::InvalidProof(format!(
            "{what} signature must not be empty"
        )));
    };
    let expected = chain.sighash_type();
    if *actual != expected {
        return Err(SwapError::InvalidProof(format!(
            "{what} signature sighash byte 0x{actual:02x} does not match required 0x{expected:02x} for {}",
            chain.asset_symbol()
        )));
    }
    Ok(())
}

/// Push data onto a Bitcoin Script using minimal push opcodes (`<76`, `OP_PUSHDATA1`, `OP_PUSHDATA2`).
fn push_script_data(out: &mut Vec<u8>, data: &[u8]) {
    let len = data.len();
    if len < 0x4c {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x4c); // OP_PUSHDATA1
        out.push(len as u8);
    } else {
        out.push(0x4d); // OP_PUSHDATA2
        out.extend_from_slice(&(len as u16).to_le_bytes());
    }
    out.extend_from_slice(data);
}

/// Build the canonical P2SH HTLC redeemScript:
/// `OP_IF OP_SHA256 <hashlock_32B> OP_EQUALVERIFY <claim_pk_33B> OP_CHECKSIG OP_ELSE <cltv> OP_CLTV OP_DROP <refund_pk_33B> OP_CHECKSIG OP_ENDIF`
pub fn build_htlc_redeem_script(
    hashlock: &[u8; 32],
    claim_pubkey_33: &[u8; 33],
    refund_pubkey_33: &[u8; 33],
    locktime_cltv: u32,
) -> Result<Vec<u8>, SwapError> {
    if locktime_cltv == 0 {
        return Err(SwapError::InvalidProof(
            "HTLC CLTV locktime must be > 0".into(),
        ));
    }
    if !(claim_pubkey_33[0] == 0x02 || claim_pubkey_33[0] == 0x03)
        || !(refund_pubkey_33[0] == 0x02 || refund_pubkey_33[0] == 0x03)
    {
        return Err(SwapError::InvalidProof(
            "HTLC pubkeys must be 33-byte compressed secp256k1 keys".into(),
        ));
    }
    let mut s = Vec::with_capacity(115);
    s.push(0x63); // OP_IF
    s.push(0xa8); // OP_SHA256
    push_script_data(&mut s, hashlock);
    s.push(0x88); // OP_EQUALVERIFY
    push_script_data(&mut s, claim_pubkey_33);
    s.push(0xac); // OP_CHECKSIG
    s.push(0x67); // OP_ELSE
    s.extend_from_slice(&push_script_num(locktime_cltv));
    s.push(0xb1); // OP_CHECKLOCKTIMEVERIFY
    s.push(0x75); // OP_DROP
    push_script_data(&mut s, refund_pubkey_33);
    s.push(0xac); // OP_CHECKSIG
    s.push(0x68); // OP_ENDIF
    Ok(s)
}

/// Deterministic P2SH HTLC lock descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyUtxoHtlcDescriptor {
    pub chain: LegacyUtxoChain,
    pub hashlock: [u8; 32],
    pub claim_pubkey_33: [u8; 33],
    pub refund_pubkey_33: [u8; 33],
    pub locktime_cltv: u32,
    pub redeem_script: Vec<u8>,
    pub script_hash: [u8; 20],
    pub script_pubkey: [u8; 23],
    pub address: String,
}

impl LegacyUtxoHtlcDescriptor {
    pub fn derive(
        chain: LegacyUtxoChain,
        hashlock: &[u8; 32],
        claim_pubkey_33: &[u8; 33],
        refund_pubkey_33: &[u8; 33],
        locktime_cltv: u32,
    ) -> Result<Self, SwapError> {
        // No ZEC funds may be locked to a leg this code cannot spend.
        chain.require_supported()?;
        let redeem_script =
            build_htlc_redeem_script(hashlock, claim_pubkey_33, refund_pubkey_33, locktime_cltv)?;
        let script_hash = hash160(&redeem_script);

        // P2SH scriptPubKey: OP_HASH160 <20B> OP_EQUAL
        let mut script_pubkey = [0u8; 23];
        script_pubkey[0] = 0xa9;
        script_pubkey[1] = 0x14;
        script_pubkey[2..22].copy_from_slice(&script_hash);
        script_pubkey[22] = 0x87;

        let prefix = chain.p2sh_version_prefix();
        let mut payload = Vec::with_capacity(prefix.len() + 20);
        payload.extend_from_slice(prefix);
        payload.extend_from_slice(&script_hash);
        let address = base58::encode_check(&payload);

        Ok(Self {
            chain,
            hashlock: *hashlock,
            claim_pubkey_33: *claim_pubkey_33,
            refund_pubkey_33: *refund_pubkey_33,
            locktime_cltv,
            redeem_script,
            script_hash,
            script_pubkey,
            address,
        })
    }
}

/// Pair-agnostic [`SwapLeg`] implementation for Dogecoin / BCH / Dash / ZEC-t P2SH HTLCs.
#[derive(Clone, Debug)]
pub struct LegacyUtxoHtlcLeg {
    pub descriptor: LegacyUtxoHtlcDescriptor,
    pub funding_outpoint: OutPoint,
    pub funding_amount_atomic: u64,
    pub funding_confirmations: u64,
    pub min_confs: u64,
    pub claim_dest_script_pubkey: Vec<u8>,
    pub refund_dest_script_pubkey: Vec<u8>,
    pub fee_atomic: u64,
    /// Pre-signed DER+sighash claim signature (or deterministic binding signature bytes).
    pub claim_sig_bytes: Vec<u8>,
    /// Pre-signed DER+sighash refund signature (or deterministic binding signature bytes).
    pub refund_sig_bytes: Vec<u8>,
}

impl LegacyUtxoHtlcLeg {
    /// Compute the P2SH sighash for this leg's single-input / single-output spend.
    ///
    /// - BCH: exact BIP-143 `SIGHASH_FORKID` (`0x41`) digest (QA finding B-1).
    /// - Zcash transparent: fail closed with `InvalidState` — ZIP-244 uses a
    ///   BLAKE2b sighash, so silently emitting a SHA-256d digest would be
    ///   consensus-invalid (QA finding B-1).
    /// - DOGE / DASH: legacy `SHA256d(tx_with_redeem_script || sighash_type_le32)`.
    pub fn legacy_sighash(&self, lock_time: u32, sequence: u32, dest_spk: &[u8]) -> Result<[u8; 32], SwapError> {
        self.descriptor.chain.require_supported()?;
        if self.funding_amount_atomic <= self.fee_atomic {
            return Err(SwapError::InvalidProof(
                "funding_amount_atomic must exceed fee_atomic".into(),
            ));
        }
        if matches!(
            self.descriptor.chain,
            LegacyUtxoChain::BitcoinCashMainnet | LegacyUtxoChain::BitcoinCashTestnet
        ) {
            return Ok(self.bip143_forkid_sighash(lock_time, sequence, dest_spk));
        }
        let tx = Transaction {
            version: 1,
            inputs: vec![TxIn {
                previous_output: self.funding_outpoint.clone(),
                script_sig: self.descriptor.redeem_script.clone(),
                sequence,
                witness: Vec::new(),
            }],
            outputs: vec![TxOut {
                value: self.funding_amount_atomic - self.fee_atomic,
                script_pubkey: dest_spk.to_vec(),
            }],
            lock_time,
        };
        let mut pre = tx.serialize();
        pre.extend_from_slice(&(self.descriptor.chain.sighash_type() as u32).to_le_bytes());
        Ok(sha256d(&pre))
    }

    /// BIP-143 digest with `SIGHASH_ALL | SIGHASH_FORKID` (`0x41`), as BCH requires:
    /// `SHA256d(nVersion || hashPrevouts || hashSequence || outpoint || scriptCode
    /// || value_le64 || nSequence || hashOutputs || nLocktime || sighash_type_le32)`.
    /// This leg has exactly one input and one output, so the BIP-143
    /// `hashPrevouts` / `hashSequence` / `hashOutputs` are over that single pair.
    fn bip143_forkid_sighash(&self, lock_time: u32, sequence: u32, dest_spk: &[u8]) -> [u8; 32] {
        let mut outpoint = Vec::with_capacity(36);
        outpoint.extend_from_slice(&self.funding_outpoint.txid);
        outpoint.extend_from_slice(&self.funding_outpoint.vout.to_le_bytes());
        let hash_prevouts = sha256d(&outpoint);
        let hash_sequence = sha256d(&sequence.to_le_bytes());
        let mut output = Vec::new();
        output.extend_from_slice(&(self.funding_amount_atomic - self.fee_atomic).to_le_bytes());
        write_compact_size(&mut output, dest_spk.len());
        output.extend_from_slice(dest_spk);
        let hash_outputs = sha256d(&output);

        let mut pre = Vec::new();
        pre.extend_from_slice(&1i32.to_le_bytes()); // nVersion
        pre.extend_from_slice(&hash_prevouts);
        pre.extend_from_slice(&hash_sequence);
        pre.extend_from_slice(&outpoint);
        // scriptCode: CompactSize-prefixed redeemScript (the P2SH script being spent).
        write_compact_size(&mut pre, self.descriptor.redeem_script.len());
        pre.extend_from_slice(&self.descriptor.redeem_script);
        pre.extend_from_slice(&self.funding_amount_atomic.to_le_bytes()); // value of the UTXO spent
        pre.extend_from_slice(&sequence.to_le_bytes()); // nSequence
        pre.extend_from_slice(&hash_outputs);
        pre.extend_from_slice(&lock_time.to_le_bytes()); // nLocktime
        pre.extend_from_slice(&(self.descriptor.chain.sighash_type() as u32).to_le_bytes());
        sha256d(&pre)
    }
}

impl SwapLeg for LegacyUtxoHtlcLeg {
    fn leg_id(&self) -> &'static str {
        self.descriptor.chain.leg_id()
    }

    fn asset_symbol(&self) -> &'static str {
        self.descriptor.chain.asset_symbol()
    }

    fn min_confirmations(&self) -> u64 {
        self.min_confs
    }

    fn lock_address(&self) -> Result<String, SwapError> {
        self.descriptor.chain.require_supported()?;
        Ok(self.descriptor.address.clone())
    }

    fn verify_lock(&self, expected_amount: u64) -> Result<LockReceipt, SwapError> {
        self.descriptor.chain.require_supported()?;
        // N-1: a lock is not verified until it reaches min_confs confirmations.
        if self.funding_confirmations < self.min_confs {
            return Err(SwapError::InvalidProof(format!(
                "{} HTLC under-confirmed: have {} confirmations, need {}",
                self.asset_symbol(),
                self.funding_confirmations,
                self.min_confs
            )));
        }
        if self.funding_amount_atomic < expected_amount {
            return Err(SwapError::InvalidProof(format!(
                "{} HTLC underfunded: have {}, expected {}",
                self.asset_symbol(),
                self.funding_amount_atomic,
                expected_amount
            )));
        }
        Ok(LockReceipt {
            txid: self.funding_outpoint.display_txid(),
            amount_atomic: self.funding_amount_atomic,
            confirmations: self.funding_confirmations,
            lock_address: self.descriptor.address.clone(),
        })
    }

    fn claim_with_secret(&self, preimage: &[u8; 32]) -> Result<ClaimArtifact, SwapError> {
        self.descriptor.chain.require_supported()?;
        check_sig_sighash(&self.claim_sig_bytes, self.descriptor.chain, "claim")?;
        if sha256(preimage) != self.descriptor.hashlock {
            return Err(SwapError::InvalidProof(
                "HTLC preimage SHA-256 does not match hashlock".into(),
            ));
        }
        if self.funding_amount_atomic <= self.fee_atomic {
            return Err(SwapError::InvalidProof(
                "funding_amount_atomic must exceed fee_atomic".into(),
            ));
        }
        let mut script_sig = Vec::with_capacity(self.claim_sig_bytes.len() + 36 + self.descriptor.redeem_script.len());
        push_script_data(&mut script_sig, &self.claim_sig_bytes);
        push_script_data(&mut script_sig, preimage);
        script_sig.push(0x51); // OP_TRUE -> select OP_IF claim branch
        push_script_data(&mut script_sig, &self.descriptor.redeem_script);

        let tx = Transaction {
            version: 1,
            inputs: vec![TxIn {
                previous_output: self.funding_outpoint.clone(),
                script_sig,
                sequence: DEFAULT_SEQUENCE,
                witness: Vec::new(),
            }],
            outputs: vec![TxOut {
                value: self.funding_amount_atomic - self.fee_atomic,
                script_pubkey: self.claim_dest_script_pubkey.clone(),
            }],
            lock_time: 0,
        };
        Ok(ClaimArtifact {
            txid_or_hex: hex::encode(&tx.serialize()),
            revealed_secret: Some(*preimage),
        })
    }

    fn extract_secret_from_claim(&self, claim: &ClaimArtifact) -> Result<[u8; 32], SwapError> {
        self.descriptor.chain.require_supported()?;
        let raw = hex::decode(&claim.txid_or_hex)
            .map_err(|e| SwapError::InvalidProof(format!("invalid HTLC claim tx hex: {e}")))?;
        let tx = Transaction::deserialize(&raw)
            .map_err(|e| SwapError::InvalidProof(format!("invalid HTLC claim tx: {e}")))?;
        let script_sig = &tx
            .inputs
            .first()
            .ok_or_else(|| SwapError::InvalidProof("HTLC claim tx missing input".into()))?
            .script_sig;

        // Parse push items in scriptSig: [sig, preimage_32B, OP_TRUE, redeem_script]
        let pushes = parse_script_pushes(script_sig)?;
        if pushes.len() < 2 || pushes[1].len() != 32 {
            return Err(SwapError::InvalidProof(
                "HTLC claim scriptSig missing 32-byte preimage push".into(),
            ));
        }
        let preimage: [u8; 32] = pushes[1].as_slice().try_into().unwrap();
        if sha256(&preimage) != self.descriptor.hashlock {
            return Err(SwapError::InvalidProof(
                "extracted HTLC preimage does not match hashlock".into(),
            ));
        }
        Ok(preimage)
    }

    fn build_refund(&self) -> Result<RefundArtifact, SwapError> {
        self.descriptor.chain.require_supported()?;
        check_sig_sighash(&self.refund_sig_bytes, self.descriptor.chain, "refund")?;
        if self.funding_amount_atomic <= self.fee_atomic {
            return Err(SwapError::InvalidProof(
                "funding_amount_atomic must exceed fee_atomic".into(),
            ));
        }
        let mut script_sig = Vec::with_capacity(self.refund_sig_bytes.len() + 4 + self.descriptor.redeem_script.len());
        push_script_data(&mut script_sig, &self.refund_sig_bytes);
        script_sig.push(0x00); // OP_FALSE -> select OP_ELSE CLTV refund branch
        push_script_data(&mut script_sig, &self.descriptor.redeem_script);

        let tx = Transaction {
            version: 1,
            inputs: vec![TxIn {
                previous_output: self.funding_outpoint.clone(),
                script_sig,
                // Non-final sequence enables BIP-65 OP_CHECKLOCKTIMEVERIFY.
                sequence: 0xffff_fffe,
                witness: Vec::new(),
            }],
            outputs: vec![TxOut {
                value: self.funding_amount_atomic - self.fee_atomic,
                script_pubkey: self.refund_dest_script_pubkey.clone(),
            }],
            lock_time: self.descriptor.locktime_cltv,
        };
        Ok(RefundArtifact {
            txid_or_hex: hex::encode(&tx.serialize()),
        })
    }
}

fn parse_script_pushes(script: &[u8]) -> Result<Vec<Vec<u8>>, SwapError> {
    let mut pushes = Vec::new();
    let mut i = 0usize;
    while i < script.len() {
        let op = script[i];
        i += 1;
        if op == 0x00 {
            pushes.push(Vec::new());
        } else if (1..0x4c).contains(&op) {
            let len = op as usize;
            if i + len > script.len() {
                return Err(SwapError::InvalidProof("truncated script push".into()));
            }
            pushes.push(script[i..i + len].to_vec());
            i += len;
        } else if op == 0x4c {
            if i >= script.len() {
                return Err(SwapError::InvalidProof("truncated OP_PUSHDATA1".into()));
            }
            let len = script[i] as usize;
            i += 1;
            if i + len > script.len() {
                return Err(SwapError::InvalidProof("truncated OP_PUSHDATA1 payload".into()));
            }
            pushes.push(script[i..i + len].to_vec());
            i += len;
        } else if op == 0x4d {
            if i + 2 > script.len() {
                return Err(SwapError::InvalidProof("truncated OP_PUSHDATA2".into()));
            }
            let len = u16::from_le_bytes([script[i], script[i + 1]]) as usize;
            i += 2;
            if i + len > script.len() {
                return Err(SwapError::InvalidProof("truncated OP_PUSHDATA2 payload".into()));
            }
            pushes.push(script[i..i + len].to_vec());
            i += len;
        } else if (0x51..=0x60).contains(&op) {
            pushes.push(vec![op - 0x50]);
        } else {
            return Err(SwapError::InvalidProof(format!(
                "unexpected non-push opcode 0x{op:02x} in HTLC scriptSig"
            )));
        }
    }
    Ok(pushes)
}
