//! Signet/Regtest BTC segregated-vault rehearsal, arbitrary-address
//! seed-only recovery, BIP-125 RBF exit bumping, cooperative unshield,
//! and Ruling-5 script verification for Milestone #1216.
//!
//! DESIGN & SAFETY BOUNDARIES:
//! - Strictly **non-mainnet**: [`RehearsalVaultDescriptor::new`] and
//!   [`recover_rehearsal_vaults_to_address`] return
//!   [`SignetDrillError::MainnetForbidden`] whenever
//!   `network == Network::Mainnet`. Production mainnet vaults MUST use
//!   `force_exit::VaultDescriptor` with its immutable 26,208-block
//!   (~6 month) `CLTV_INITIAL_DELAY`.
//! - Byte-for-byte compatible with `force_exit::VaultDescriptor`'s
//!   canonical P2WSH witness script (`OP_IF` holder + 2-of-3 operators;
//!   `OP_ELSE` CLTV + `OP_SHA256` preimage + holder; zero operator-only
//!   sweep path — Ruling 5).
//! - Deterministic seed derivation reuses the v1 domain tags from
//!   PR #1189 (`exit_wallet.rs` seed-only recovery) with explicit
//!   `zeroize_bytes` scrubbing on intermediate secret stack buffers, and
//!   extends recovery with arbitrary external destination address overrides
//!   (`custom_payout_address`, `custom_anchor_address`) plus
//!   `derive_drill_payout_secret` / `derive_drill_anchor_secret`.
//! - Unilateral exits set `nSequence = 0xFFFF_FFFD` (BIP-125 opt-in RBF +
//!   BIP-65 `nLockTime`, BIP-68 relative locktime disabled) and include a
//!   holder-controlled 1,000-sat CPFP anchor output.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use mastercoin_tx::{
    bip143_p2wsh_sighash, validate_compressed_pubkey, verify_ecdsa_der, SecretKey,
};
use mastercoin_wire::address::{Address, AddressKind, Network};
use mastercoin_wire::tx::{OutPoint as WireOutPoint, Transaction, TxIn, TxOut};

use crate::exit_l1::{is_standard_spendable_script, nullifier_opreturn_script, SIGHASH_ALL};
use crate::exit_wallet::MIN_PAYOUT_SATS;
use crate::force_exit::{
    derive_nullifier, Outpoint, CLTV_INITIAL_DELAY, CLTV_LOCKTIME_THRESHOLD, CPFP_ANCHOR_SATS,
    DENOMINATIONS_SATS, EXIT_TX_MAX_VSIZE_VB,
};
use crate::secp256k1::{mul_g_ct, Scalar};
use crate::sha256::{sha256, Sha256};
use crate::zeroize::{zeroize_bytes, SecretBytes};

/// Short CLTV delay (~1 hour on Public Signet) for live rehearsal drills.
/// Strictly refused on `Network::Mainnet`.
pub const SIGNET_REHEARSAL_CLTV_DELAY: u32 = 6;

/// Upper bound on rehearsal CLTV delay (matches production `CLTV_INITIAL_DELAY`).
pub const MAX_REHEARSAL_CLTV_DELAY: u32 = CLTV_INITIAL_DELAY;

/// Hard upper bound on `max_index` accepted by seed-only recovery to
/// prevent unbounded CPU DoS on untrusted inputs.
pub const MAX_DRILL_SCAN_INDEX: u32 = 100_000;

/// Hard upper bound on candidate UTXOs accepted by seed-only recovery to
/// prevent unbounded memory/CPU DoS on untrusted inputs.
pub const MAX_DRILL_UTXOS: usize = 10_000;

/// `nSequence` enabling both BIP-125 opt-in RBF (`<= 0xFFFF_FFFD`) and
/// BIP-65 `nLockTime` enforcement (`!= 0xFFFF_FFFF`), while keeping bit 31
/// set so BIP-68 relative locktime stays disabled.
pub const DRILL_EXIT_SEQUENCE: u32 = 0xFFFF_FFFD;

/// Minimum allowed `cltv_height` (17 guarantees canonical byte-slice
/// `MINIMALDATA` encoding in `push_script_num`, avoiding `OP_1..OP_16`).
pub const DRILL_CLTV_MIN_HEIGHT: u32 = 17;

/// Maximum number of CLTV delays accepted in a single recovery scan call.
pub const MAX_DRILL_CLTV_DELAYS: usize = 64;

/// Hard upper bound on total `(index × unique_funding_heights × unique_cltv_delays)`
/// probe iterations inside [`recover_rehearsal_vaults_to_address`] to prevent
/// multiplicative CPU-DoS amplification from untrusted recovery inputs.
pub const MAX_DRILL_RECOVERY_WORK: u64 = 1_000_000;

/// Errors returned by Signet/Regtest vault rehearsal & exit-drill helpers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignetDrillError {
    /// Operation is strictly forbidden on `Network::Mainnet`.
    MainnetForbidden,
    /// `cltv_delay_blocks` is 0 or exceeds `MAX_REHEARSAL_CLTV_DELAY`, or
    /// the delay slice is empty / too large.
    InvalidCltvDelay,
    /// Computed `cltv_height` is below `DRILL_CLTV_MIN_HEIGHT` or
    /// `>= CLTV_LOCKTIME_THRESHOLD` (timestamp mode).
    InvalidCltvHeight,
    /// Denomination is not in `DENOMINATIONS_SATS`.
    InvalidDenomination,
    /// Two or more operator pubkeys are identical.
    DegenerateQuorum,
    /// Compressed public key failed on-curve validation.
    InvalidPubkey(&'static str),
    /// Holder public key duplicates one of the operator pubkeys.
    HolderInQuorum,
    /// `exit_preimage_hash` is all zeros.
    ZeroPreimageHash,
    /// Provided exit preimage does not hash to `exit_preimage_hash`.
    BadPreimage,
    /// Address network does not match vault network.
    NetworkMismatch(&'static str),
    /// Script is not a standard spendable output script.
    NonStandardScript(&'static str),
    /// Recovery `max_index` exceeds `MAX_DRILL_SCAN_INDEX`.
    CountTooLarge,
    /// Fee rate or fee amount must be strictly positive.
    ZeroFeeRate,
    /// Current chain height has not reached `cltv_height` (or is timestamp mode).
    CltvNotMature,
    /// Fee leaves holder payout below `MIN_PAYOUT_SATS` (`5_460`).
    FeeEatsPayoutFloor { payout_sats: u64, floor_sats: u64 },
    /// RBF replacement did not strictly increase fee rate / absolute fee,
    /// or prior transaction did not signal BIP-125 RBF.
    RbfFeeNotIncreased,
    /// Cooperative unshield received duplicate or out-of-order operator indices.
    DuplicateOperator,
    /// Operator index is out of range (`>= 3`).
    OperatorNotInVault,
    /// Provided secret key does not correspond to the expected pubkey.
    KeyMismatch(&'static str),
    /// Generated or presented DER ECDSA signature failed verification.
    SignatureInvalid(&'static str),
    /// Wire encoding/decoding or sighash error.
    Wire(String),
    /// Script, output, witness, or round-trip audit check failed.
    AuditMismatch(&'static str),
    /// Checked arithmetic overflow or underflow.
    Overflow,
}

impl fmt::Display for SignetDrillError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for SignetDrillError {}

pub type DrillResult<T> = Result<T, SignetDrillError>;

fn push_bytes(script: &mut Vec<u8>, data: &[u8]) {
    assert!(data.len() < 0x4c);
    script.push(data.len() as u8);
    script.extend_from_slice(data);
}

fn push_script_num(script: &mut Vec<u8>, n: u32) {
    // Matches `force_exit::push_script_num` byte-for-byte.
    let mut v = Vec::new();
    let mut x = n;
    loop {
        v.push((x & 0xff) as u8);
        x >>= 8;
        if x == 0 {
            break;
        }
    }
    if v.last().map(|b| b & 0x80 != 0).unwrap_or(false) {
        v.push(0);
    }
    push_bytes(script, &v);
}

fn ensure_non_mainnet(network: Network) -> DrillResult<()> {
    if network == Network::Mainnet {
        return Err(SignetDrillError::MainnetForbidden);
    }
    Ok(())
}

fn validate_distinct_quorum(quorum_pks: &[[u8; 33]; 3]) -> DrillResult<()> {
    if quorum_pks[0] == quorum_pks[1]
        || quorum_pks[0] == quorum_pks[2]
        || quorum_pks[1] == quorum_pks[2]
    {
        return Err(SignetDrillError::DegenerateQuorum);
    }
    for op in quorum_pks {
        validate_compressed_pubkey(op)
            .map_err(|_| SignetDrillError::InvalidPubkey("operator pubkey"))?;
    }
    Ok(())
}

fn validate_destination_address(
    addr: &Address,
    expected_network: Network,
    label: &'static str,
) -> DrillResult<Vec<u8>> {
    ensure_non_mainnet(addr.network)?;
    if addr.network != expected_network {
        return Err(SignetDrillError::NetworkMismatch(label));
    }
    let spk = addr.script_pubkey();
    if !is_standard_spendable_script(&spk) {
        return Err(SignetDrillError::NonStandardScript(label));
    }
    Ok(spk)
}

/// Signet/Regtest rehearsal vault descriptor.
///
/// Produces a P2WSH `witnessScript` **byte-for-byte identical** to
/// `force_exit::VaultDescriptor::witness_script()`, while allowing short
/// CLTV delays (e.g., 6 blocks / ~1 hour) strictly off mainnet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RehearsalVaultDescriptor {
    network: Network,
    denomination_sats: u64,
    holder_pubkey: [u8; 33],
    operator_pubkeys: [[u8; 33]; 3],
    funding_height: u32,
    cltv_delay_blocks: u32,
    cltv_height: u32,
    exit_preimage_hash: [u8; 32],
}

impl RehearsalVaultDescriptor {
    /// Construct and validate a Signet/Regtest rehearsal vault descriptor.
    ///
    /// Fails closed with [`SignetDrillError::MainnetForbidden`] if
    /// `network == Network::Mainnet`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        network: Network,
        denomination_sats: u64,
        holder_pubkey: [u8; 33],
        operator_pubkeys: [[u8; 33]; 3],
        funding_height: u32,
        cltv_delay_blocks: u32,
        exit_preimage_hash: [u8; 32],
    ) -> DrillResult<Self> {
        ensure_non_mainnet(network)?;
        if !DENOMINATIONS_SATS.contains(&denomination_sats) {
            return Err(SignetDrillError::InvalidDenomination);
        }
        validate_compressed_pubkey(&holder_pubkey)
            .map_err(|_| SignetDrillError::InvalidPubkey("holder pubkey"))?;
        validate_distinct_quorum(&operator_pubkeys)?;
        if operator_pubkeys.contains(&holder_pubkey) {
            return Err(SignetDrillError::HolderInQuorum);
        }
        if cltv_delay_blocks == 0 || cltv_delay_blocks > MAX_REHEARSAL_CLTV_DELAY {
            return Err(SignetDrillError::InvalidCltvDelay);
        }
        let cltv_height = funding_height
            .checked_add(cltv_delay_blocks)
            .ok_or(SignetDrillError::Overflow)?;
        if !(DRILL_CLTV_MIN_HEIGHT..CLTV_LOCKTIME_THRESHOLD).contains(&cltv_height) {
            return Err(SignetDrillError::InvalidCltvHeight);
        }
        if exit_preimage_hash == [0u8; 32] {
            return Err(SignetDrillError::ZeroPreimageHash);
        }
        Ok(Self {
            network,
            denomination_sats,
            holder_pubkey,
            operator_pubkeys,
            funding_height,
            cltv_delay_blocks,
            cltv_height,
            exit_preimage_hash,
        })
    }

    pub fn network(&self) -> Network {
        self.network
    }
    pub fn denomination_sats(&self) -> u64 {
        self.denomination_sats
    }
    pub fn holder_pubkey(&self) -> &[u8; 33] {
        &self.holder_pubkey
    }
    pub fn operator_pubkeys(&self) -> &[[u8; 33]; 3] {
        &self.operator_pubkeys
    }
    pub fn funding_height(&self) -> u32 {
        self.funding_height
    }
    pub fn cltv_delay_blocks(&self) -> u32 {
        self.cltv_delay_blocks
    }
    pub fn cltv_height(&self) -> u32 {
        self.cltv_height
    }
    pub fn exit_preimage_hash(&self) -> &[u8; 32] {
        &self.exit_preimage_hash
    }

    /// Re-validate all descriptor invariants as defense in depth.
    pub fn validate(&self) -> DrillResult<()> {
        let rebuilt = Self::new(
            self.network,
            self.denomination_sats,
            self.holder_pubkey,
            self.operator_pubkeys,
            self.funding_height,
            self.cltv_delay_blocks,
            self.exit_preimage_hash,
        )?;
        if rebuilt.cltv_height != self.cltv_height {
            return Err(SignetDrillError::InvalidCltvHeight);
        }
        Ok(())
    }

    /// Canonical P2WSH `witnessScript`, byte-for-byte identical to
    /// `force_exit::VaultDescriptor::witness_script()`:
    ///
    /// `OP_IF <holder> CHECKSIGVERIFY OP_2 <op1><op2><op3> OP_3 CHECKMULTISIG`
    /// `OP_ELSE <cltv> CHECKLOCKTIMEVERIFY DROP SHA256 <hash> EQUALVERIFY`
    /// `<holder> CHECKSIG OP_ENDIF`
    pub fn witness_script(&self) -> Vec<u8> {
        let mut s = Vec::new();
        s.push(0x63); // OP_IF
        push_bytes(&mut s, &self.holder_pubkey);
        s.push(0xad); // OP_CHECKSIGVERIFY
        s.push(0x52); // OP_2
        for k in &self.operator_pubkeys {
            push_bytes(&mut s, k);
        }
        s.push(0x53); // OP_3
        s.push(0xae); // OP_CHECKMULTISIG
        s.push(0x67); // OP_ELSE
        push_script_num(&mut s, self.cltv_height);
        s.push(0xb1); // OP_CHECKLOCKTIMEVERIFY
        s.push(0x75); // OP_DROP
        s.push(0xa8); // OP_SHA256
        push_bytes(&mut s, &self.exit_preimage_hash);
        s.push(0x88); // OP_EQUALVERIFY
        push_bytes(&mut s, &self.holder_pubkey);
        s.push(0xac); // OP_CHECKSIG
        s.push(0x68); // OP_ENDIF
        s
    }

    /// `SHA256(witness_script)` — the 32-byte BIP-141 witness program.
    pub fn witness_script_hash(&self) -> [u8; 32] {
        sha256(&self.witness_script())
    }

    /// Canonical P2WSH `scriptPubKey` (`OP_0 <32-byte SHA256>`).
    pub fn script_pubkey(&self) -> Vec<u8> {
        let wsh = self.witness_script_hash();
        let mut spk = Vec::with_capacity(34);
        spk.push(0x00);
        spk.push(0x20);
        spk.extend_from_slice(&wsh);
        spk
    }

    /// Canonical Bech32 P2WSH address on the descriptor's non-mainnet network.
    pub fn p2wsh_address(&self) -> Address {
        Address {
            network: self.network,
            kind: AddressKind::P2wsh(self.witness_script_hash()),
        }
    }

    /// Ruling-5 client-side verification: confirms exact byte-for-byte
    /// equality of both `revealed_ws` and `presented_spk` against this
    /// validated canonical descriptor (proving holder key is mandatory on
    /// both paths and no operator-only sweep path exists).
    pub fn verify_ruling5_and_script(
        &self,
        presented_spk: &[u8],
        revealed_ws: &[u8],
    ) -> DrillResult<()> {
        self.validate()?;
        let expected_ws = self.witness_script();
        if revealed_ws != expected_ws.as_slice() {
            return Err(SignetDrillError::AuditMismatch("witness_script mismatch"));
        }
        let expected_spk = self.script_pubkey();
        if presented_spk != expected_spk.as_slice() {
            return Err(SignetDrillError::AuditMismatch("script_pubkey mismatch"));
        }
        Ok(())
    }
}

// --- Deterministic seed derivation (matching PR #1189 v1 domain tags) ---

fn domain_hash_index(domain: &[u8], seed: &[u8; 32], index: u32) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(seed);
    h.update(&index.to_be_bytes());
    h.finalize()
}

fn scalar_bytes_from_domain(domain: &[u8], seed: &[u8; 32], index: u32) -> [u8; 32] {
    let mut digest = domain_hash_index(domain, seed, index);
    let mut s = Scalar::from_be_bytes_mod_n(&digest);
    zeroize_bytes(&mut digest);
    if s.is_zero() {
        s = Scalar::from_u64(1);
    }
    s.to_be_bytes()
}

/// Derive the 32-byte holder secret key for vault `index` from a 32-byte seed.
pub fn derive_drill_holder_secret(seed: &[u8; 32], index: u32) -> [u8; 32] {
    scalar_bytes_from_domain(
        b"Mastercoin:ForceExit:SeedRecovery:HolderSecret:v1",
        seed,
        index,
    )
}

/// Derive the 33-byte compressed holder public key for vault `index`.
/// Scrubs intermediate secret bytes from the stack before returning.
pub fn derive_drill_holder_pubkey(seed: &[u8; 32], index: u32) -> [u8; 33] {
    let mut secret = derive_drill_holder_secret(seed, index);
    let pk = mul_g_ct(Scalar::from_be_bytes_mod_n(&secret)).to_bytes();
    zeroize_bytes(&mut secret);
    pk
}

/// Derive the 32-byte exit preimage for vault `index`.
pub fn derive_drill_exit_preimage(seed: &[u8; 32], index: u32) -> [u8; 32] {
    domain_hash_index(
        b"Mastercoin:ForceExit:SeedRecovery:ExitPreimage:v1",
        seed,
        index,
    )
}

/// Derive the 33-byte note commitment for vault `index`.
/// Scrubs intermediate secret bytes from the stack before returning.
pub fn derive_drill_note_commitment(seed: &[u8; 32], index: u32) -> [u8; 33] {
    let mut secret = scalar_bytes_from_domain(
        b"Mastercoin:ForceExit:SeedRecovery:NoteCommitment:v1",
        seed,
        index,
    );
    let cm = mul_g_ct(Scalar::from_be_bytes_mod_n(&secret)).to_bytes();
    zeroize_bytes(&mut secret);
    cm
}

/// Derive the 32-byte P2WPKH payout secret key for vault `index` (enabling
/// post-exit sweeping of default derived payout outputs).
pub fn derive_drill_payout_secret(seed: &[u8; 32], index: u32) -> [u8; 32] {
    scalar_bytes_from_domain(
        b"Mastercoin:ForceExit:SeedRecovery:PayoutKey:v1",
        seed,
        index,
    )
}

/// Derive the 32-byte P2WPKH CPFP-anchor secret key for vault `index`.
pub fn derive_drill_anchor_secret(seed: &[u8; 32], index: u32) -> [u8; 32] {
    scalar_bytes_from_domain(
        b"Mastercoin:ForceExit:SeedRecovery:AnchorKey:v1",
        seed,
        index,
    )
}

/// Derive the default P2WPKH payout address for vault `index`.
pub fn derive_drill_payout_address(seed: &[u8; 32], index: u32, network: Network) -> Address {
    let mut secret = derive_drill_payout_secret(seed, index);
    let pk = mul_g_ct(Scalar::from_be_bytes_mod_n(&secret)).to_bytes();
    zeroize_bytes(&mut secret);
    Address::p2wpkh_from_pubkey(&pk, network)
}

/// Derive the default P2WPKH CPFP-anchor address for vault `index`.
pub fn derive_drill_anchor_address(seed: &[u8; 32], index: u32, network: Network) -> Address {
    let mut secret = derive_drill_anchor_secret(seed, index);
    let pk = mul_g_ct(Scalar::from_be_bytes_mod_n(&secret)).to_bytes();
    zeroize_bytes(&mut secret);
    Address::p2wpkh_from_pubkey(&pk, network)
}

// --- Seed-only recovery with arbitrary destination address override ---

/// Candidate L1 P2WSH UTXO supplied to seed-only rehearsal recovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrillCandidateUtxo {
    pub outpoint: Outpoint,
    pub value_sats: u64,
    pub script_pubkey: Vec<u8>,
    pub funding_height: u32,
}

/// Recovered Signet/Regtest vault bound to either the derived payout/anchor
/// addresses or caller-supplied arbitrary external addresses.
///
/// `exit_preimage` is redacted in [`fmt::Debug`] and volatile-zeroized on [`Drop`].
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveredDrillVault {
    pub index: u32,
    pub cltv_delay_blocks: u32,
    pub outpoint: Outpoint,
    pub vault: RehearsalVaultDescriptor,
    pub exit_preimage: [u8; 32],
    pub note_commitment: [u8; 33],
    pub nullifier: [u8; 32],
    pub payout_address: Address,
    pub anchor_address: Address,
}

impl fmt::Debug for RecoveredDrillVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveredDrillVault")
            .field("index", &self.index)
            .field("cltv_delay_blocks", &self.cltv_delay_blocks)
            .field("outpoint", &self.outpoint)
            .field("vault", &self.vault)
            .field("exit_preimage", &"[redacted]")
            .field("note_commitment", &self.note_commitment)
            .field("nullifier", &self.nullifier)
            .field("payout_address", &self.payout_address)
            .field("anchor_address", &self.anchor_address)
            .finish()
    }
}

impl Drop for RecoveredDrillVault {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.exit_preimage);
    }
}

impl RecoveredDrillVault {
    /// Derive the matching 32-byte holder secret needed to sign the exit tx.
    pub fn holder_secret(&self, seed: &[u8; 32]) -> [u8; 32] {
        derive_drill_holder_secret(seed, self.index)
    }
}

/// Scan candidate L1 P2WSH UTXOs using only the 32-byte `seed` and 3-of-3
/// operator `quorum_pks`, routing recovered exits to `custom_payout_address`
/// and `custom_anchor_address` when supplied (or the seed-derived P2WPKH
/// addresses otherwise).
///
/// Strictly refuses `Network::Mainnet`.
#[allow(clippy::too_many_arguments)]
pub fn recover_rehearsal_vaults_to_address(
    seed: &[u8; 32],
    quorum_pks: &[[u8; 33]; 3],
    utxos: &[DrillCandidateUtxo],
    max_index: u32,
    cltv_delays: &[u32],
    network: Network,
    custom_payout_address: Option<&Address>,
    custom_anchor_address: Option<&Address>,
) -> DrillResult<Vec<RecoveredDrillVault>> {
    ensure_non_mainnet(network)?;
    if max_index > MAX_DRILL_SCAN_INDEX {
        return Err(SignetDrillError::CountTooLarge);
    }
    if utxos.len() > MAX_DRILL_UTXOS {
        return Err(SignetDrillError::CountTooLarge);
    }
    if cltv_delays.is_empty() || cltv_delays.len() > MAX_DRILL_CLTV_DELAYS {
        return Err(SignetDrillError::InvalidCltvDelay);
    }
    let mut unique_delays: BTreeSet<u32> = BTreeSet::new();
    for &delay in cltv_delays {
        if delay == 0 || delay > MAX_REHEARSAL_CLTV_DELAY {
            return Err(SignetDrillError::InvalidCltvDelay);
        }
        unique_delays.insert(delay);
    }
    validate_distinct_quorum(quorum_pks)?;
    if let Some(addr) = custom_payout_address {
        validate_destination_address(addr, network, "custom_payout_address")?;
    }
    if let Some(addr) = custom_anchor_address {
        validate_destination_address(addr, network, "custom_anchor_address")?;
    }

    let mut by_wsh_height: BTreeMap<([u8; 32], u32), Vec<&DrillCandidateUtxo>> = BTreeMap::new();
    let mut funding_heights: BTreeSet<u32> = BTreeSet::new();
    let mut seen_outpoints: BTreeSet<([u8; 32], u32)> = BTreeSet::new();
    for u in utxos {
        if !seen_outpoints.insert((u.outpoint.tx_hash, u.outpoint.vout)) {
            return Err(SignetDrillError::AuditMismatch("duplicate candidate outpoint"));
        }
        if u.script_pubkey.len() != 34
            || u.script_pubkey[0] != 0x00
            || u.script_pubkey[1] != 0x20
        {
            continue;
        }
        if !DENOMINATIONS_SATS.contains(&u.value_sats) {
            continue;
        }
        let mut wsh = [0u8; 32];
        wsh.copy_from_slice(&u.script_pubkey[2..34]);
        by_wsh_height
            .entry((wsh, u.funding_height))
            .or_default()
            .push(u);
        funding_heights.insert(u.funding_height);
    }

    if by_wsh_height.is_empty() {
        return Ok(Vec::new());
    }

    let work = (u64::from(max_index) + 1)
        .saturating_mul(funding_heights.len() as u64)
        .saturating_mul(unique_delays.len() as u64);
    if work > MAX_DRILL_RECOVERY_WORK {
        return Err(SignetDrillError::AuditMismatch(
            "recovery scan work exceeds MAX_DRILL_RECOVERY_WORK",
        ));
    }

    let mut recovered = Vec::new();
    for index in 0..=max_index {
        let holder_pk = derive_drill_holder_pubkey(seed, index);
        if quorum_pks.contains(&holder_pk) {
            continue;
        }
        let exit_preimage = SecretBytes::new(derive_drill_exit_preimage(seed, index));
        let preimage_hash = sha256(exit_preimage.as_bytes());

        for &funding_height in &funding_heights {
            for &delay in &unique_delays {
                let probe = match RehearsalVaultDescriptor::new(
                    network,
                    DENOMINATIONS_SATS[0],
                    holder_pk,
                    *quorum_pks,
                    funding_height,
                    delay,
                    preimage_hash,
                ) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let wsh = probe.witness_script_hash();
                if let Some(matches) = by_wsh_height.get(&(wsh, funding_height)) {
                    let note_commitment = derive_drill_note_commitment(seed, index);
                    let payout_address = match custom_payout_address {
                        Some(addr) => addr.clone(),
                        None => derive_drill_payout_address(seed, index, network),
                    };
                    let anchor_address = match custom_anchor_address {
                        Some(addr) => addr.clone(),
                        None => derive_drill_anchor_address(seed, index, network),
                    };
                    for u in matches {
                        let vault = RehearsalVaultDescriptor::new(
                            network,
                            u.value_sats,
                            holder_pk,
                            *quorum_pks,
                            funding_height,
                            delay,
                            preimage_hash,
                        )?;
                        let nullifier = derive_nullifier(&note_commitment, &u.outpoint);
                        recovered.push(RecoveredDrillVault {
                            index,
                            cltv_delay_blocks: delay,
                            outpoint: u.outpoint,
                            vault,
                            exit_preimage: *exit_preimage.as_bytes(),
                            note_commitment,
                            nullifier,
                            payout_address: payout_address.clone(),
                            anchor_address: anchor_address.clone(),
                        });
                    }
                }
            }
        }
    }

    Ok(recovered)
}

// --- Unilateral OP_ELSE exit, BIP-125 RBF replacement & cooperative unshield ---

/// Signed and audited exit or cooperative unshield transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedDrillExit {
    pub tx: Transaction,
    pub raw: Vec<u8>,
    pub txid_hex: String,
    pub payout_address: String,
    pub anchor_address: String,
    pub payout_sats: u64,
    pub anchor_sats: u64,
    pub fee_sats: u64,
    pub fee_rate_sat_per_vb: u64,
    pub vsize: u64,
    pub sequence: u32,
    pub locktime: u32,
    pub nullifier: [u8; 32],
}

fn wire_err(e: impl fmt::Display) -> SignetDrillError {
    SignetDrillError::Wire(e.to_string())
}

fn to_wire_outpoint(op: &Outpoint) -> WireOutPoint {
    WireOutPoint {
        txid: op.tx_hash,
        vout: op.vout,
    }
}

fn sign_and_verify_p2wsh(
    secret: &[u8; 32],
    expected_pubkey: &[u8; 33],
    network: Network,
    sighash: &[u8; 32],
    label: &'static str,
) -> DrillResult<Vec<u8>> {
    let key = SecretKey::from_bytes(*secret, network).map_err(|_| SignetDrillError::KeyMismatch(label))?;
    if key.compressed_pubkey() != *expected_pubkey {
        return Err(SignetDrillError::KeyMismatch(label));
    }
    let mut sig = key.sign_ecdsa_der(sighash);
    match verify_ecdsa_der(expected_pubkey, sighash, &sig) {
        Ok(true) => {}
        _ => return Err(SignetDrillError::SignatureInvalid(label)),
    }
    sig.push(SIGHASH_ALL);
    Ok(sig)
}

/// Build, sign, and self-audit a holder-authored unilateral `OP_ELSE` exit
/// transaction paying to `recovered.payout_address` (with `nSequence = 0xFFFF_FFFD`
/// for BIP-125 opt-in RBF + BIP-65 CLTV and a 1,000-sat CPFP anchor output).
pub fn build_and_sign_drill_exit(
    recovered: &RecoveredDrillVault,
    holder_secret: &[u8; 32],
    fee_rate_sat_per_vb: u64,
    at_height: u32,
) -> DrillResult<SignedDrillExit> {
    recovered.vault.validate()?;
    if sha256(&recovered.exit_preimage) != *recovered.vault.exit_preimage_hash() {
        return Err(SignetDrillError::BadPreimage);
    }
    if recovered.nullifier != derive_nullifier(&recovered.note_commitment, &recovered.outpoint) {
        return Err(SignetDrillError::AuditMismatch("nullifier mismatch"));
    }
    if fee_rate_sat_per_vb == 0 {
        return Err(SignetDrillError::ZeroFeeRate);
    }
    let cltv = recovered.vault.cltv_height();
    if at_height < cltv || at_height >= CLTV_LOCKTIME_THRESHOLD {
        return Err(SignetDrillError::CltvNotMature);
    }
    let payout_spk =
        validate_destination_address(&recovered.payout_address, recovered.vault.network(), "payout_address")?;
    let anchor_spk =
        validate_destination_address(&recovered.anchor_address, recovered.vault.network(), "anchor_address")?;

    let denomination = recovered.vault.denomination_sats();
    let fee_sats = EXIT_TX_MAX_VSIZE_VB
        .checked_mul(fee_rate_sat_per_vb)
        .ok_or(SignetDrillError::Overflow)?;
    let payout_sats = denomination
        .checked_sub(fee_sats)
        .and_then(|v| v.checked_sub(CPFP_ANCHOR_SATS))
        .ok_or(SignetDrillError::FeeEatsPayoutFloor {
            payout_sats: 0,
            floor_sats: MIN_PAYOUT_SATS,
        })?;
    if payout_sats < MIN_PAYOUT_SATS {
        return Err(SignetDrillError::FeeEatsPayoutFloor {
            payout_sats,
            floor_sats: MIN_PAYOUT_SATS,
        });
    }

    let opreturn_spk = nullifier_opreturn_script(&recovered.nullifier);
    let mut tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: to_wire_outpoint(&recovered.outpoint),
            script_sig: Vec::new(),
            sequence: DRILL_EXIT_SEQUENCE,
            witness: Vec::new(),
        }],
        outputs: vec![
            TxOut {
                value: payout_sats,
                script_pubkey: payout_spk,
            },
            TxOut {
                value: 0,
                script_pubkey: opreturn_spk,
            },
            TxOut {
                value: CPFP_ANCHOR_SATS,
                script_pubkey: anchor_spk,
            },
        ],
        lock_time: cltv,
    };

    let witness_script = recovered.vault.witness_script();
    let sighash = bip143_p2wsh_sighash(&tx, 0, &witness_script, denomination).map_err(wire_err)?;
    let sig = sign_and_verify_p2wsh(
        holder_secret,
        recovered.vault.holder_pubkey(),
        recovered.vault.network(),
        &sighash,
        "holder",
    )?;
    // OP_ELSE witness (bottom-first); empty vec is the MINIMALIF false selector.
    tx.inputs[0].witness = vec![sig, recovered.exit_preimage.to_vec(), Vec::new(), witness_script];

    let raw = tx.serialize();
    let vsize = tx.vsize() as u64;
    if vsize > EXIT_TX_MAX_VSIZE_VB {
        return Err(SignetDrillError::AuditMismatch(
            "measured vsize exceeds EXIT_TX_MAX_VSIZE_VB",
        ));
    }
    let min_fee = vsize
        .checked_mul(fee_rate_sat_per_vb)
        .ok_or(SignetDrillError::Overflow)?;
    if fee_sats < min_fee {
        return Err(SignetDrillError::AuditMismatch(
            "fee below measured vsize fee rate",
        ));
    }
    let txid_hex = tx.txid_hex();
    audit_drill_exit_tx(&raw, recovered)?;

    Ok(SignedDrillExit {
        tx,
        raw,
        txid_hex,
        payout_address: recovered.payout_address.encode(),
        anchor_address: recovered.anchor_address.encode(),
        payout_sats,
        anchor_sats: CPFP_ANCHOR_SATS,
        fee_sats,
        fee_rate_sat_per_vb,
        vsize,
        sequence: DRILL_EXIT_SEQUENCE,
        locktime: cltv,
        nullifier: recovered.nullifier,
    })
}

/// Build, sign, and audit a BIP-125 RBF replacement for an unconfirmed
/// unilateral exit transaction, strictly requiring a higher fee rate and
/// absolute fee than `previous`.
pub fn build_rbf_bumped_drill_exit(
    recovered: &RecoveredDrillVault,
    holder_secret: &[u8; 32],
    previous: &SignedDrillExit,
    new_fee_rate_sat_per_vb: u64,
    at_height: u32,
) -> DrillResult<SignedDrillExit> {
    if previous.sequence > 0xFFFF_FFFD {
        return Err(SignetDrillError::RbfFeeNotIncreased);
    }
    if new_fee_rate_sat_per_vb <= previous.fee_rate_sat_per_vb {
        return Err(SignetDrillError::RbfFeeNotIncreased);
    }
    let replacement =
        build_and_sign_drill_exit(recovered, holder_secret, new_fee_rate_sat_per_vb, at_height)?;
    if replacement.fee_sats <= previous.fee_sats {
        return Err(SignetDrillError::RbfFeeNotIncreased);
    }
    if replacement.tx.inputs.len() != 1
        || previous.tx.inputs.len() != 1
        || replacement.tx.inputs[0].previous_output != previous.tx.inputs[0].previous_output
    {
        return Err(SignetDrillError::AuditMismatch("rbf outpoint mismatch"));
    }
    if replacement.txid_hex == previous.txid_hex {
        return Err(SignetDrillError::AuditMismatch("rbf txid unchanged"));
    }
    Ok(replacement)
}

/// Independently parse and verify a raw BIP-141 unilateral `OP_ELSE` exit
/// transaction against `recovered` (version, outpoint, `EXIT_SEQUENCE`,
/// `nLockTime`, output scripts & amounts, payout floor, `MCEX` nullifier
/// OP_RETURN, witness stack structure, preimage hash, and holder ECDSA sig).
pub fn audit_drill_exit_tx(raw: &[u8], recovered: &RecoveredDrillVault) -> DrillResult<()> {
    recovered.vault.validate()?;
    validate_destination_address(
        &recovered.payout_address,
        recovered.vault.network(),
        "payout_address",
    )?;
    validate_destination_address(
        &recovered.anchor_address,
        recovered.vault.network(),
        "anchor_address",
    )?;
    let tx = Transaction::deserialize(raw).map_err(wire_err)?;
    if tx.version != 2 {
        return Err(SignetDrillError::AuditMismatch("version must be 2"));
    }
    if tx.inputs.len() != 1 {
        return Err(SignetDrillError::AuditMismatch("must have exactly 1 input"));
    }
    let inp = &tx.inputs[0];
    if inp.previous_output != to_wire_outpoint(&recovered.outpoint) {
        return Err(SignetDrillError::AuditMismatch("input outpoint mismatch"));
    }
    if !inp.script_sig.is_empty() {
        return Err(SignetDrillError::AuditMismatch("script_sig must be empty"));
    }
    if inp.sequence != DRILL_EXIT_SEQUENCE {
        return Err(SignetDrillError::AuditMismatch("nSequence must be 0xFFFF_FFFD"));
    }
    if tx.lock_time != recovered.vault.cltv_height() {
        return Err(SignetDrillError::AuditMismatch("lock_time mismatch"));
    }
    if tx.outputs.len() != 3 {
        return Err(SignetDrillError::AuditMismatch("must have exactly 3 outputs"));
    }

    let expected_payout_spk = recovered.payout_address.script_pubkey();
    let expected_anchor_spk = recovered.anchor_address.script_pubkey();
    let expected_opreturn = nullifier_opreturn_script(&recovered.nullifier);

    let out_payout = &tx.outputs[0];
    let out_nullifier = &tx.outputs[1];
    let out_anchor = &tx.outputs[2];

    if out_payout.script_pubkey != expected_payout_spk {
        return Err(SignetDrillError::AuditMismatch("payout scriptPubKey mismatch"));
    }
    if out_payout.value < MIN_PAYOUT_SATS {
        return Err(SignetDrillError::AuditMismatch("payout below MIN_PAYOUT_SATS"));
    }
    if out_nullifier.value != 0 || out_nullifier.script_pubkey != expected_opreturn {
        return Err(SignetDrillError::AuditMismatch("nullifier OP_RETURN mismatch"));
    }
    if out_anchor.script_pubkey != expected_anchor_spk || out_anchor.value != CPFP_ANCHOR_SATS {
        return Err(SignetDrillError::AuditMismatch("CPFP anchor mismatch"));
    }
    let spent = out_payout
        .value
        .checked_add(out_anchor.value)
        .ok_or(SignetDrillError::Overflow)?;
    let denomination = recovered.vault.denomination_sats();
    if spent >= denomination {
        return Err(SignetDrillError::AuditMismatch("fee must be positive"));
    }

    let expected_ws = recovered.vault.witness_script();
    if inp.witness.len() != 4 {
        return Err(SignetDrillError::AuditMismatch("OP_ELSE witness len must be 4"));
    }
    if !inp.witness[2].is_empty() {
        return Err(SignetDrillError::AuditMismatch("MINIMALIF selector must be empty"));
    }
    if inp.witness[3] != expected_ws {
        return Err(SignetDrillError::AuditMismatch("witness_script mismatch"));
    }
    if inp.witness[1].len() != 32 {
        return Err(SignetDrillError::AuditMismatch(
            "exit preimage must be 32 bytes",
        ));
    }
    if sha256(&inp.witness[1]) != *recovered.vault.exit_preimage_hash() {
        return Err(SignetDrillError::BadPreimage);
    }
    let sig_with_hash = &inp.witness[0];
    if sig_with_hash.last() != Some(&SIGHASH_ALL) {
        return Err(SignetDrillError::AuditMismatch("sig must use SIGHASH_ALL"));
    }
    let der = &sig_with_hash[..sig_with_hash.len() - 1];
    let sighash = bip143_p2wsh_sighash(&tx, 0, &expected_ws, denomination).map_err(wire_err)?;
    match verify_ecdsa_der(recovered.vault.holder_pubkey(), &sighash, der) {
        Ok(true) => Ok(()),
        _ => Err(SignetDrillError::SignatureInvalid("holder")),
    }
}

/// Build, sign, and self-verify a cooperative `OP_IF` unshield transaction
/// (holder + 2-of-3 operators) paying directly to any external Signet/Regtest
/// Bitcoin address.
///
/// Operators must be supplied in strictly ascending vault index order
/// (`op_a.0 < op_b.0 < 3`) to satisfy Bitcoin `OP_CHECKMULTISIG`.
pub fn build_and_sign_cooperative_unshield(
    vault: &RehearsalVaultDescriptor,
    vault_outpoint: Outpoint,
    holder_secret: &[u8; 32],
    op_a: (usize, &[u8; 32]),
    op_b: (usize, &[u8; 32]),
    payout_address: &Address,
    fee_sats: u64,
) -> DrillResult<SignedDrillExit> {
    vault.validate()?;
    if op_a.0 >= 3 || op_b.0 >= 3 {
        return Err(SignetDrillError::OperatorNotInVault);
    }
    if op_a.0 >= op_b.0 {
        return Err(SignetDrillError::DuplicateOperator);
    }
    let payout_spk = validate_destination_address(payout_address, vault.network(), "payout_address")?;
    if fee_sats == 0 {
        return Err(SignetDrillError::ZeroFeeRate);
    }
    let denomination = vault.denomination_sats();
    let payout_sats = denomination
        .checked_sub(fee_sats)
        .ok_or(SignetDrillError::FeeEatsPayoutFloor {
            payout_sats: 0,
            floor_sats: MIN_PAYOUT_SATS,
        })?;
    if payout_sats < MIN_PAYOUT_SATS {
        return Err(SignetDrillError::FeeEatsPayoutFloor {
            payout_sats,
            floor_sats: MIN_PAYOUT_SATS,
        });
    }

    let mut tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: to_wire_outpoint(&vault_outpoint),
            script_sig: Vec::new(),
            sequence: DRILL_EXIT_SEQUENCE,
            witness: Vec::new(),
        }],
        outputs: vec![TxOut {
            value: payout_sats,
            script_pubkey: payout_spk.clone(),
        }],
        lock_time: 0,
    };

    let witness_script = vault.witness_script();
    let sighash = bip143_p2wsh_sighash(&tx, 0, &witness_script, denomination).map_err(wire_err)?;
    let op_pks = vault.operator_pubkeys();
    let sig_op_a = sign_and_verify_p2wsh(op_a.1, &op_pks[op_a.0], vault.network(), &sighash, "op_a")?;
    let sig_op_b = sign_and_verify_p2wsh(op_b.1, &op_pks[op_b.0], vault.network(), &sighash, "op_b")?;
    let sig_holder =
        sign_and_verify_p2wsh(holder_secret, vault.holder_pubkey(), vault.network(), &sighash, "holder")?;

    // Exact OP_IF witness order matching `vault_tx.rs`:
    // [NULLDUMMY, op_sig_1, op_sig_2, holder_sig, MINIMALIF(0x01), witness_script]
    tx.inputs[0].witness = vec![
        Vec::new(),
        sig_op_a,
        sig_op_b,
        sig_holder,
        vec![0x01],
        witness_script,
    ];

    let raw = tx.serialize();
    let decoded = Transaction::deserialize(&raw).map_err(wire_err)?;
    if decoded.inputs.len() != 1
        || decoded.inputs[0].witness.len() != 6
        || decoded.outputs.len() != 1
        || decoded.outputs[0].script_pubkey != payout_spk
        || decoded.outputs[0].value != payout_sats
    {
        return Err(SignetDrillError::AuditMismatch("cooperative unshield round-trip mismatch"));
    }

    let vsize = tx.vsize() as u64;
    let fee_rate_sat_per_vb = if vsize == 0 {
        fee_sats
    } else {
        fee_sats.div_ceil(vsize)
    };
    Ok(SignedDrillExit {
        txid_hex: tx.txid_hex(),
        tx,
        raw,
        payout_address: payout_address.encode(),
        anchor_address: String::new(),
        payout_sats,
        anchor_sats: 0,
        fee_sats,
        fee_rate_sat_per_vb,
        vsize,
        sequence: DRILL_EXIT_SEQUENCE,
        locktime: 0,
        nullifier: [0u8; 32],
    })
}
