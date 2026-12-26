//! Chain-parameterized P2SH `OP_SHA256` + `OP_CHECKLOCKTIMEVERIFY` HTLC [`SwapLeg`]
//! adapter (`LegacyUtxoHtlcLeg`) for non-Taproot Bitcoin-family UTXO chains:
//! **Dogecoin (`DOGE`)**, **Bitcoin Cash (`BCH`)**, **Dash (`DASH`)**, and
//! **Zcash transparent (`ZEC`)** (Issue #779 PR 4). Zcash transparent fails
//! closed at every entry point until ZIP-244 is implemented.
//!
//! Zero external `crates.io` dependencies; reuses `mastercoin_wire` hashing,
//! Base58Check, and transaction serialization.

use mastercoin_tx::crypto::{validate_compressed_pubkey, verify_ecdsa_der};
use mastercoin_wire::base58;
use mastercoin_wire::hash::{hash160, sha256, sha256d};
use mastercoin_wire::hex;
use mastercoin_wire::script::push_data as wire_push_data;
use mastercoin_wire::tx::{write_compact_size, OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE};

/// Bitcoin `MAX_SCRIPT_ELEMENT_SIZE`: no single pushed element may exceed this.
const MAX_SCRIPT_ELEMENT_SIZE: usize = 520;
/// Block-height CLTV values must stay below `LOCKTIME_THRESHOLD` (500_000_000).
const MAX_CLTV_LOCKTIME: u32 = 499_999_999;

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

    /// Standard dust floor in atomic units (DOGE 0.01 DOGE; BCH/DASH 546).
    pub fn dust_limit_atomic(&self) -> u64 {
        match self {
            Self::DogecoinMainnet | Self::DogecoinTestnet => 1_000_000,
            _ => 546,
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

/// Cryptographically verify a `DER || sighash_byte` signature: strict BIP-66
/// DER, BIP-62 low-S, and secp256k1 ECDSA against `pubkey` over `sighash`.
fn verify_sig(
    sig: &[u8],
    chain: LegacyUtxoChain,
    pubkey: &[u8; 33],
    sighash: &[u8; 32],
    what: &str,
) -> Result<(), SwapError> {
    check_sig_sighash(sig, chain, what)?;
    let der = &sig[..sig.len() - 1];
    if der.is_empty() {
        return Err(SwapError::InvalidProof(format!(
            "{what} signature has no DER bytes before the sighash byte"
        )));
    }
    match verify_ecdsa_der(pubkey, sighash, der) {
        Ok(true) => Ok(()),
        Ok(false) => Err(SwapError::InvalidProof(format!(
            "{what} signature does not verify against its HTLC pubkey over this leg's sighash"
        ))),
        Err(e) => Err(SwapError::InvalidProof(format!(
            "{what} signature is not strict DER / low-S ECDSA: {e}"
        ))),
    }
}

/// Checked script push: enforces `MAX_SCRIPT_ELEMENT_SIZE`, uses the checked
/// wire push encoder (no silent `u16` truncation), and emits minimal
/// `OP_1..OP_16` / `OP_1NEGATE` / `OP_0` for single-byte values (BCH
/// `SCRIPT_VERIFY_MINIMALDATA`).
fn push_script_data(out: &mut Vec<u8>, data: &[u8]) -> Result<(), SwapError> {
    if data.len() > MAX_SCRIPT_ELEMENT_SIZE {
        return Err(SwapError::InvalidProof(format!(
            "script push of {} bytes exceeds MAX_SCRIPT_ELEMENT_SIZE {MAX_SCRIPT_ELEMENT_SIZE}",
            data.len()
        )));
    }
    match data {
        [] => {
            out.push(0x00); // OP_0
            return Ok(());
        }
        [b] if (1..=16).contains(b) => {
            out.push(0x50 + b); // OP_1..OP_16
            return Ok(());
        }
        [0x81] => {
            out.push(0x4f); // OP_1NEGATE
            return Ok(());
        }
        _ => {}
    }
    wire_push_data(out, data)
        .map_err(|e| SwapError::InvalidProof(format!("script push error: {e}")))
}

/// Validate a claim/refund destination `scriptPubKey`: a standard P2PKH or
/// P2SH output, never empty (anyone-can-spend), never `OP_RETURN` (burn),
/// and never this HTLC's own `scriptPubKey` (re-locks into a spent HTLC
/// whose preimage is exposed).
fn validate_dest_script_pubkey(
    spk: &[u8],
    htlc_script_pubkey: &[u8; 23],
    what: &str,
) -> Result<(), SwapError> {
    if spk.is_empty() {
        return Err(SwapError::InvalidProof(format!(
            "{what} destination scriptPubKey must not be empty (anyone-can-spend)"
        )));
    }
    if spk[0] == 0x6a {
        return Err(SwapError::InvalidProof(format!(
            "{what} destination scriptPubKey must not be OP_RETURN (provable burn)"
        )));
    }
    if spk == htlc_script_pubkey.as_slice() {
        return Err(SwapError::InvalidProof(format!(
            "{what} destination scriptPubKey must not be the HTLC's own scriptPubKey (self re-lock)"
        )));
    }
    let is_p2pkh = spk.len() == 25
        && spk[0] == 0x76
        && spk[1] == 0xa9
        && spk[2] == 0x14
        && spk[23] == 0x88
        && spk[24] == 0xac;
    let is_p2sh = spk.len() == 23 && spk[0] == 0xa9 && spk[1] == 0x14 && spk[22] == 0x87;
    if !is_p2pkh && !is_p2sh {
        return Err(SwapError::InvalidProof(format!(
            "{what} destination scriptPubKey must be a standard P2PKH or P2SH script"
        )));
    }
    Ok(())
}

/// Build the canonical P2SH HTLC redeemScript:
/// `OP_IF OP_SIZE <0x20> OP_EQUALVERIFY OP_SHA256 <hashlock_32B> OP_EQUALVERIFY <claim_pk_33B> OP_CHECKSIG OP_ELSE <cltv> OP_CLTV OP_DROP <refund_pk_33B> OP_CHECKSIG OP_ENDIF`
///
/// `OP_SIZE <0x20> OP_EQUALVERIFY` pins the revealed preimage to exactly
/// 32 bytes on-chain, so a counterparty cannot claim with a non-32-byte
/// preimage that other swap legs (and [`SwapLeg::extract_secret_from_claim`])
/// cannot use.
pub fn build_htlc_redeem_script(
    hashlock: &[u8; 32],
    claim_pubkey_33: &[u8; 33],
    refund_pubkey_33: &[u8; 33],
    locktime_cltv: u32,
) -> Result<Vec<u8>, SwapError> {
    if locktime_cltv == 0 || locktime_cltv > MAX_CLTV_LOCKTIME {
        return Err(SwapError::InvalidProof(format!(
            "HTLC CLTV locktime {locktime_cltv} out of block-height range 1..={MAX_CLTV_LOCKTIME}"
        )));
    }
    validate_compressed_pubkey(claim_pubkey_33)
        .map_err(|e| SwapError::Crypto(format!("claim pubkey off-curve: {e}")))?;
    validate_compressed_pubkey(refund_pubkey_33)
        .map_err(|e| SwapError::Crypto(format!("refund pubkey off-curve: {e}")))?;
    if claim_pubkey_33 == refund_pubkey_33 {
        return Err(SwapError::InvalidProof(
            "HTLC claim and refund pubkeys must differ (one key controlling both branches defeats the HTLC)".into(),
        ));
    }
    let mut s = Vec::with_capacity(121);
    s.push(0x63); // OP_IF
    s.push(0x82); // OP_SIZE
    s.push(0x01); // push one byte...
    s.push(0x20); // ...the value 32
    s.push(0x88); // OP_EQUALVERIFY
    s.push(0xa8); // OP_SHA256
    push_script_data(&mut s, hashlock)?;
    s.push(0x88); // OP_EQUALVERIFY
    push_script_data(&mut s, claim_pubkey_33)?;
    s.push(0xac); // OP_CHECKSIG
    s.push(0x67); // OP_ELSE
    s.extend_from_slice(&push_script_num(locktime_cltv));
    s.push(0xb1); // OP_CHECKLOCKTIMEVERIFY
    s.push(0x75); // OP_DROP
    push_script_data(&mut s, refund_pubkey_33)?;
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
    /// Pre-signed `DER || sighash_byte` claim signature over [`Self::claim_sighash`]
    /// by `descriptor.claim_pubkey_33`; cryptographically verified before use.
    pub claim_sig_bytes: Vec<u8>,
    /// Pre-signed `DER || sighash_byte` refund signature over [`Self::refund_sighash`]
    /// by `descriptor.refund_pubkey_33`; cryptographically verified before use.
    pub refund_sig_bytes: Vec<u8>,
}

impl LegacyUtxoHtlcLeg {
    /// Cross-check every stored descriptor field against a fresh derivation
    /// from `(chain, hashlock, claim/refund pubkeys, locktime_cltv)`. The
    /// descriptor fields are `pub`, so a struct-literal leg bypassing
    /// `derive` must not smuggle a mismatched redeem script, script hash,
    /// scriptPubKey, address, or off-curve pubkey into any entry point.
    fn validate_descriptor(&self) -> Result<(), SwapError> {
        self.descriptor.chain.require_supported()?;
        let rebuilt = build_htlc_redeem_script(
            &self.descriptor.hashlock,
            &self.descriptor.claim_pubkey_33,
            &self.descriptor.refund_pubkey_33,
            self.descriptor.locktime_cltv,
        )?;
        if rebuilt != self.descriptor.redeem_script {
            return Err(SwapError::InvalidProof(
                "descriptor redeem_script does not match hashlock/pubkeys/CLTV".into(),
            ));
        }
        if hash160(&rebuilt) != self.descriptor.script_hash {
            return Err(SwapError::InvalidProof(
                "descriptor script_hash does not match redeem_script".into(),
            ));
        }
        let mut spk = [0u8; 23];
        spk[0] = 0xa9;
        spk[1] = 0x14;
        spk[2..22].copy_from_slice(&self.descriptor.script_hash);
        spk[22] = 0x87;
        if spk != self.descriptor.script_pubkey {
            return Err(SwapError::InvalidProof(
                "descriptor script_pubkey does not match script_hash".into(),
            ));
        }
        let prefix = self.descriptor.chain.p2sh_version_prefix();
        let mut payload = Vec::with_capacity(prefix.len() + 20);
        payload.extend_from_slice(prefix);
        payload.extend_from_slice(&self.descriptor.script_hash);
        if base58::encode_check(&payload) != self.descriptor.address {
            return Err(SwapError::InvalidProof(
                "descriptor address does not match chain prefix and script_hash".into(),
            ));
        }
        Ok(())
    }

    /// Output value (`funding - fee`) with bounds: funding must fit a signed
    /// `CAmount` (`i64::MAX`), exceed the fee, and leave at least the
    /// chain dust floor so claim/refund relay instead of stranding funds.
    fn validated_output_value(&self) -> Result<u64, SwapError> {
        if self.funding_amount_atomic > i64::MAX as u64 {
            return Err(SwapError::InvalidProof(format!(
                "funding_amount_atomic {} exceeds i64::MAX CAmount bound",
                self.funding_amount_atomic
            )));
        }
        let out = self
            .funding_amount_atomic
            .checked_sub(self.fee_atomic)
            .filter(|v| *v > 0)
            .ok_or_else(|| {
                SwapError::InvalidProof("funding_amount_atomic must exceed fee_atomic".into())
            })?;
        let dust = self.descriptor.chain.dust_limit_atomic();
        if out < dust {
            return Err(SwapError::InvalidProof(format!(
                "HTLC output value {out} below {} dust limit {dust}",
                self.descriptor.chain.asset_symbol()
            )));
        }
        Ok(out)
    }

    /// Sighash bound to the exact claim template `claim_with_secret` builds
    /// (`lock_time 0`, `DEFAULT_SEQUENCE`, `claim_dest_script_pubkey`).
    pub fn claim_sighash(&self) -> Result<[u8; 32], SwapError> {
        self.legacy_sighash(0, DEFAULT_SEQUENCE, &self.claim_dest_script_pubkey.clone())
    }

    /// Sighash bound to the exact refund template `build_refund` builds
    /// (`lock_time = locktime_cltv`, `0xffff_fffe`, `refund_dest_script_pubkey`).
    pub fn refund_sighash(&self) -> Result<[u8; 32], SwapError> {
        self.legacy_sighash(
            self.descriptor.locktime_cltv,
            0xffff_fffe,
            &self.refund_dest_script_pubkey.clone(),
        )
    }

    /// Compute the P2SH sighash for this leg's single-input / single-output spend.
    ///
    /// - BCH: exact BIP-143 `SIGHASH_FORKID` (`0x41`) digest (QA finding B-1).
    /// - Zcash transparent: fail closed with `InvalidState` — ZIP-244 uses a
    ///   BLAKE2b sighash, so silently emitting a SHA-256d digest would be
    ///   consensus-invalid (QA finding B-1).
    /// - DOGE / DASH: legacy `SHA256d(tx_with_redeem_script || sighash_type_le32)`.
    pub fn legacy_sighash(&self, lock_time: u32, sequence: u32, dest_spk: &[u8]) -> Result<[u8; 32], SwapError> {
        self.validate_descriptor()?;
        validate_dest_script_pubkey(dest_spk, &self.descriptor.script_pubkey, "sighash")?;
        self.validated_output_value()?;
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
        self.validate_descriptor()?;
        Ok(self.descriptor.address.clone())
    }

    fn verify_lock(&self, expected_amount: u64) -> Result<LockReceipt, SwapError> {
        self.validate_descriptor()?;
        if self.min_confs == 0 {
            return Err(SwapError::InvalidProof(
                "min_confs must be >= 1 (0-conf locks are double-spendable)".into(),
            ));
        }
        if expected_amount == 0 {
            return Err(SwapError::InvalidProof(
                "expected_amount must be > 0".into(),
            ));
        }
        // A lock that can never be claimed/refunded above dust must not
        // advance the session.
        self.validated_output_value()?;
        validate_dest_script_pubkey(
            &self.claim_dest_script_pubkey,
            &self.descriptor.script_pubkey,
            "claim",
        )?;
        validate_dest_script_pubkey(
            &self.refund_dest_script_pubkey,
            &self.descriptor.script_pubkey,
            "refund",
        )?;
        // Pre-verify the claim signature cryptographically before advancing:
        // a garbage claim sig would otherwise surface only after the secret
        // is revealed on the other leg.
        verify_sig(
            &self.claim_sig_bytes,
            self.descriptor.chain,
            &self.descriptor.claim_pubkey_33,
            &self.claim_sighash()?,
            "claim",
        )?;
        if self.funding_confirmations < self.min_confs {
            return Err(SwapError::InsufficientConfirmations {
                have: self.funding_confirmations,
                need: self.min_confs,
            });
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
        self.validate_descriptor()?;
        validate_dest_script_pubkey(
            &self.claim_dest_script_pubkey,
            &self.descriptor.script_pubkey,
            "claim",
        )?;
        let output_value = self.validated_output_value()?;
        verify_sig(
            &self.claim_sig_bytes,
            self.descriptor.chain,
            &self.descriptor.claim_pubkey_33,
            &self.claim_sighash()?,
            "claim",
        )?;
        if sha256(preimage) != self.descriptor.hashlock {
            return Err(SwapError::InvalidProof(
                "HTLC preimage SHA-256 does not match hashlock".into(),
            ));
        }
        let mut script_sig = Vec::with_capacity(self.claim_sig_bytes.len() + 36 + self.descriptor.redeem_script.len());
        push_script_data(&mut script_sig, &self.claim_sig_bytes)?;
        push_script_data(&mut script_sig, preimage)?;
        script_sig.push(0x51); // OP_TRUE -> select OP_IF claim branch
        push_script_data(&mut script_sig, &self.descriptor.redeem_script)?;

        let tx = Transaction {
            version: 1,
            inputs: vec![TxIn {
                previous_output: self.funding_outpoint.clone(),
                script_sig,
                sequence: DEFAULT_SEQUENCE,
                witness: Vec::new(),
            }],
            outputs: vec![TxOut {
                value: output_value,
                script_pubkey: self.claim_dest_script_pubkey.clone(),
            }],
            lock_time: 0,
        };
        // `revealed_secret: None`: callers already hold the preimage passed
        // in; echoing it in a Debug-printable artifact only risks log leaks
        // if broadcast of this tx fails.
        Ok(ClaimArtifact {
            txid_or_hex: hex::encode(&tx.serialize()),
            revealed_secret: None,
        })
    }

    fn extract_secret_from_claim(&self, claim: &ClaimArtifact) -> Result<[u8; 32], SwapError> {
        self.validate_descriptor()?;
        let raw = hex::decode(&claim.txid_or_hex)
            .map_err(|e| SwapError::InvalidProof(format!("invalid HTLC claim tx hex: {e}")))?;
        let tx = Transaction::deserialize(&raw)
            .map_err(|e| SwapError::InvalidProof(format!("invalid HTLC claim tx: {e}")))?;
        // Bind extraction to this leg: the claim must spend this leg's
        // funding outpoint (not merely have some input at index 0) and carry
        // this leg's redeem script as the final scriptSig push.
        let script_sig = &tx
            .inputs
            .iter()
            .find(|inp| inp.previous_output == self.funding_outpoint)
            .ok_or_else(|| {
                SwapError::InvalidProof(
                    "HTLC claim tx does not spend this leg's funding outpoint".into(),
                )
            })?
            .script_sig;

        // Parse push items in scriptSig, indexed from the end so extra
        // leading pushes cannot shift the preimage out of place:
        // [..., sig, preimage_32B, selector(truthy), redeem_script]
        let pushes = parse_script_pushes(script_sig)?;
        if pushes.len() < 4 {
            return Err(SwapError::InvalidProof(
                "HTLC claim scriptSig missing sig/preimage/selector/redeem pushes".into(),
            ));
        }
        if pushes.last() != Some(&self.descriptor.redeem_script) {
            return Err(SwapError::InvalidProof(
                "HTLC claim scriptSig final push is not this leg's redeem script".into(),
            ));
        }
        let selector = &pushes[pushes.len() - 2];
        // Bitcoin `CastToBool`: false iff empty, all-zero, or negative zero
        // (all-zero except a final 0x80 sign byte).
        let selector_falsy = selector.is_empty()
            || selector
                .iter()
                .enumerate()
                .all(|(i, b)| *b == 0 || (i == selector.len() - 1 && *b == 0x80));
        if selector_falsy {
            return Err(SwapError::InvalidProof(
                "HTLC claim scriptSig selector is falsy (refund branch, no preimage)".into(),
            ));
        }
        let preimage_push = &pushes[pushes.len() - 3];
        if preimage_push.len() != 32 {
            return Err(SwapError::InvalidProof(
                "HTLC claim scriptSig missing 32-byte preimage push".into(),
            ));
        }
        let preimage: [u8; 32] = preimage_push.as_slice().try_into().unwrap();
        if sha256(&preimage) != self.descriptor.hashlock {
            return Err(SwapError::InvalidProof(
                "extracted HTLC preimage does not match hashlock".into(),
            ));
        }
        Ok(preimage)
    }

    fn build_refund(&self) -> Result<RefundArtifact, SwapError> {
        self.validate_descriptor()?;
        validate_dest_script_pubkey(
            &self.refund_dest_script_pubkey,
            &self.descriptor.script_pubkey,
            "refund",
        )?;
        let output_value = self.validated_output_value()?;
        verify_sig(
            &self.refund_sig_bytes,
            self.descriptor.chain,
            &self.descriptor.refund_pubkey_33,
            &self.refund_sighash()?,
            "refund",
        )?;
        let mut script_sig = Vec::with_capacity(self.refund_sig_bytes.len() + 4 + self.descriptor.redeem_script.len());
        push_script_data(&mut script_sig, &self.refund_sig_bytes)?;
        script_sig.push(0x00); // OP_FALSE -> select OP_ELSE CLTV refund branch
        push_script_data(&mut script_sig, &self.descriptor.redeem_script)?;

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
                value: output_value,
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
        } else if op == 0x4e {
            if i + 4 > script.len() {
                return Err(SwapError::InvalidProof("truncated OP_PUSHDATA4".into()));
            }
            let len = u32::from_le_bytes([script[i], script[i + 1], script[i + 2], script[i + 3]])
                as usize;
            i += 4;
            // Bounds-check before slicing/allocating: the declared length is
            // untrusted and may exceed the remaining script.
            if len > script.len() - i {
                return Err(SwapError::InvalidProof("truncated OP_PUSHDATA4 payload".into()));
            }
            pushes.push(script[i..i + len].to_vec());
            i += len;
        } else if op == 0x4f {
            // OP_1NEGATE pushes -1 ([0x81]); standard push-only on DOGE/DASH
            // and truthy as an OP_IF selector.
            pushes.push(vec![0x81]);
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

#[cfg(test)]
mod tests {
    use super::*;

    // B-4: no silent u16 truncation and no oversized script elements; the
    // 65536-byte case is the exact value the old `len as u16` wrapped to 0.
    #[test]
    fn test_push_script_data_bounds_and_minimal() {
        let mut out = Vec::new();
        assert!(push_script_data(&mut out, &vec![0u8; 521]).is_err());
        assert!(push_script_data(&mut out, &vec![0u8; 65_536]).is_err());
        assert!(push_script_data(&mut out, &vec![0u8; 520]).is_ok());
        out.clear();
        push_script_data(&mut out, &[0x01]).unwrap();
        assert_eq!(out, vec![0x51]); // OP_1, minimal
        out.clear();
        push_script_data(&mut out, &[0x81]).unwrap();
        assert_eq!(out, vec![0x4f]); // OP_1NEGATE, minimal
        out.clear();
        push_script_data(&mut out, &[]).unwrap();
        assert_eq!(out, vec![0x00]); // OP_0
    }

    #[test]
    fn test_parse_script_pushes_pushdata4_bounds() {
        // Declared OP_PUSHDATA4 length beyond the script must error, not panic.
        assert!(parse_script_pushes(&[0x4e, 0xff, 0xff, 0xff, 0xff]).is_err());
        assert_eq!(parse_script_pushes(&[0x4f]).unwrap(), vec![vec![0x81]]);
    }
}
