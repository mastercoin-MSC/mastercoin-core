#![forbid(unsafe_code)]

//! Redemption-Desk Privacy Pools Policy Gate (`mc_asp_v1` + `mc_poi_v1`).
//!
//! Pure-`std`, zero-external-dependency verifier (`mastercoin-wire` + `mastercoin-tx`
//! only) allowing proxy stablecoin issuers to gate unshielded token redemptions on
//! Association Set Provider (ASP) Proof-of-Innocence policies and double-redemption
//! nullifier tracking.
//!
//! # Cryptographic Boundary (Important)
//!
//! `mastercoin-issuer` deliberately carries **zero Plonky3 dependencies**. It
//! therefore **cannot** recompute Poseidon2 `NoteTree` Merkle roots, check BabyBear
//! field canonicality, decode on-chain `MCPT` proofs, or verify Plonky3 STARK proofs
//! in-process.
//!
//! - This module performs strict canonical flat JSON parsing, schema/bounds/freshness
//!   enforcement, pinned ASP key verification, domain-separated BIP-340 Schnorr
//!   signature verification (`MC_ASP_ROOT_V1`) over `asp_merkle_root` and
//!   `clean_commitments` (matching `mastercoin-private-sender/src/innocence.rs`
//!   bit-for-bit), redemption-desk policy checks, and fail-closed nullifier replay
//!   protection.
//! - Full Poseidon2 `NoteTree` root recomputation, BabyBear canonicality checks,
//!   on-chain `MCPT` statement binding, and Plonky3 STARK verification **must** be
//!   performed by invoking `mastercoin-private-sender pq-poi-verify` via
//!   [`verify_poi_via_sender_bin`].
//!
//! Mainnet is refused everywhere (`PRIVATE_TRANSFER` remains off on mainnet).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use mastercoin_tx::{tagged_hash, validate_compressed_pubkey, verify_bip340_schnorr};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

use crate::rpc_client::escape_json_str;

/// Canonical schema tag for Association Set Provider manifests.
pub const ASP_SCHEMA_V1: &str = "mc_asp_v1";
/// Canonical schema tag for Proof-of-Innocence bundles.
pub const POI_SCHEMA_V1: &str = "mc_poi_v1";
/// BIP-340 tagged-hash domain separator for ASP manifest signatures.
pub const ASP_SIGNING_TAG: &str = "MC_ASP_ROOT_V1";
/// Maximum allowed byte length of `asp_id`.
pub const MAX_ASP_ID_LEN: usize = 64;
/// Maximum allowed number of clean commitments in an ASP manifest.
pub const MAX_ASP_COMMITMENTS: usize = 65_536;
/// Maximum allowed byte size of an `mc_asp_v1` JSON manifest (8 MiB).
pub const MAX_ASP_MANIFEST_BYTES: usize = 8 * 1024 * 1024;
/// Maximum allowed byte size of an `mc_poi_v1` JSON bundle (2 MiB).
pub const MAX_POI_JSON_BYTES: usize = 2 * 1024 * 1024;
/// Maximum allowed decoded byte size of `poi_stark_proof` (256 KiB; matches `mastercoin-ledger-core`).
pub const MAX_STARK_PROOF_BYTES: usize = 262_144;
/// Safety cap on the persistent `spent_nullifiers` registry file (64 MiB).
pub const MAX_SPENT_NULLIFIERS_FILE_BYTES: u64 = 64 * 1024 * 1024;

static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Non-mainnet networks supported for Proof-of-Innocence verification.
///
/// Discriminant values match `mastercoin_ledger_core::LedgerNetwork::tag_byte()`
/// exactly (`Testnet = 0x01`, `Signet = 0x02`, `Regtest = 0x03`). Mainnet (`0x00`)
/// is unrepresentable and refused by [`PoiNetwork::parse`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum PoiNetwork {
    Testnet = 0x01,
    Signet = 0x02,
    Regtest = 0x03,
}

impl PoiNetwork {
    /// Parse network name matching `mastercoin-private-sender::parse_network`.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "signet" => Ok(Self::Signet),
            "regtest" => Ok(Self::Regtest),
            "test" | "testnet" => Ok(Self::Testnet),
            "main" | "mainnet" => {
                Err("mainnet refused: PRIVATE_TRANSFER is off on mainnet".to_string())
            }
            other => Err(format!("unknown network '{other}'")),
        }
    }

    /// Strict canonical lowercase network parser for `mc_asp_v1` / `mc_poi_v1` JSON.
    pub fn parse_canonical(s: &str) -> Result<Self, String> {
        match s {
            "signet" => Ok(Self::Signet),
            "regtest" => Ok(Self::Regtest),
            "testnet" => Ok(Self::Testnet),
            "main" | "mainnet" => {
                Err("mainnet refused: PRIVATE_TRANSFER is off on mainnet".to_string())
            }
            _ => Err("invalid canonical network: expected 'signet', 'regtest', or 'testnet'".to_string()),
        }
    }

    /// Canonical lowercase network name matching `mastercoin-private-sender::network_name`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Testnet => "testnet",
            Self::Signet => "signet",
            Self::Regtest => "regtest",
        }
    }

    /// Domain-separation byte matching `mastercoin_ledger_core::LedgerNetwork::tag_byte()`.
    pub fn tag_byte(self) -> u8 {
        self as u8
    }
}

/// Private transfer mode allowed in `mc_poi_v1` JSON (`shield` is forbidden).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoiMode {
    Transfer,
    Unshield,
}

impl PoiMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Transfer => "transfer",
            Self::Unshield => "unshield",
        }
    }
}

fn parse_poi_mode(s: &str) -> Result<PoiMode, String> {
    match s {
        "unshield" => Ok(PoiMode::Unshield),
        "transfer" => Ok(PoiMode::Transfer),
        other => Err(format!(
            "invalid POI mode '{other}': expected 'unshield' or 'transfer'"
        )),
    }
}

/// Parsed `mc_asp_v1` Association Set Provider manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssociationSetManifest {
    pub schema: String,
    pub network: PoiNetwork,
    pub asset: u32,
    pub asp_id: String,
    pub epoch: u64,
    pub issued_at_unix: u64,
    pub expiry_unix: u64,
    pub asp_merkle_root: [u8; 32],
    pub clean_commitments: Vec<[u8; 32]>,
    pub asp_pubkey_xonly: [u8; 32],
    pub asp_sig: [u8; 64],
}

/// Parsed `mc_poi_v1` Proof-of-Innocence bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofOfInnocence {
    pub schema: String,
    pub network: PoiNetwork,
    pub asp_id: String,
    pub asp_epoch: u64,
    pub asp_merkle_root: [u8; 32],
    pub asp_pubkey_xonly: [u8; 32],
    pub onchain_merkle_root: [u8; 32],
    pub asset: u32,
    pub mode: PoiMode,
    pub delta_amount: u64,
    pub bound_account: Option<[u8; 33]>,
    pub nullifiers: [[u8; 32]; 2],
    pub new_commitments: [[u8; 32]; 2],
    pub poi_stark_proof: Vec<u8>,
}

/// Redemption-desk policy enforced before honoring an unshielded token redemption.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedemptionPoiPolicy {
    pub network: PoiNetwork,
    pub property_id: u32,
    pub asp_pubkey_xonly: [u8; 32],
    pub redemption_desk_pubkey33: [u8; 33],
    pub min_redeem_willets: u64,
    pub expected_amount: Option<u64>,
}

/// Verified policy summary produced by [`evaluate_redemption_poi`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedemptionPoiDecision {
    pub network: PoiNetwork,
    pub asp_id: String,
    pub epoch: u64,
    pub property_id: u32,
    pub delta_amount: u64,
    pub asp_merkle_root: [u8; 32],
    pub onchain_merkle_root: [u8; 32],
    pub asp_pubkey_xonly: [u8; 32],
    pub bound_account: [u8; 33],
    pub nullifiers: [[u8; 32]; 2],
    pub new_commitments: [[u8; 32]; 2],
}

impl RedemptionPoiDecision {
    /// Render the structured CLI JSON output for `mastercoin-issuer poi-check`.
    pub fn to_json(&self, stark_verified: bool, spent_nullifiers_recorded: bool) -> String {
        format!(
            "{{\"ok\":true,\"stark_verified\":{},\"network\":\"{}\",\"mode\":\"unshield\",\"asp_id\":\"{}\",\"epoch\":{},\"property\":{},\"delta_amount\":{},\"asp_merkle_root\":\"{}\",\"onchain_merkle_root\":\"{}\",\"asp_pubkey_xonly\":\"{}\",\"bound_account\":\"{}\",\"nullifiers\":[\"{}\",\"{}\"],\"spent_nullifiers_recorded\":{}}}",
            stark_verified,
            self.network.name(),
            escape_json_str(&self.asp_id),
            self.epoch,
            self.property_id,
            self.delta_amount,
            hex::encode(&self.asp_merkle_root),
            hex::encode(&self.onchain_merkle_root),
            hex::encode(&self.asp_pubkey_xonly),
            hex::encode(&self.bound_account),
            hex::encode(&self.nullifiers[0]),
            hex::encode(&self.nullifiers[1]),
            spent_nullifiers_recorded,
        )
    }
}

/// Validate `asp_id` matches `1..=64` ASCII `[A-Za-z0-9._:-]`.
pub fn validate_asp_id(asp_id: &str) -> Result<(), String> {
    if asp_id.is_empty() || asp_id.len() > MAX_ASP_ID_LEN {
        return Err(format!(
            "invalid asp_id length {}: expected 1..={MAX_ASP_ID_LEN}",
            asp_id.len()
        ));
    }
    if !asp_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err("invalid asp_id characters: expected ASCII [A-Za-z0-9._:-]".to_string());
    }
    Ok(())
}

/// Compute the canonical BIP-340 signing digest for `mc_asp_v1`.
///
/// Matches `mastercoin-private-sender/src/innocence.rs::asp_manifest_signing_digest`
/// bit-for-bit.
pub fn asp_manifest_signing_digest(manifest: &AssociationSetManifest) -> [u8; 32] {
    let mut leaves_buf = Vec::with_capacity(manifest.clean_commitments.len() * 32);
    for cm in &manifest.clean_commitments {
        leaves_buf.extend_from_slice(cm);
    }
    let leaves_sha256 = sha256(&leaves_buf);

    let asp_id_bytes = manifest.asp_id.as_bytes();
    let mut preimage = Vec::with_capacity(
        9 + 1 + 4 + 2 + asp_id_bytes.len() + 8 + 8 + 8 + 32 + 4 + 32 + 32,
    );
    preimage.extend_from_slice(b"mc_asp_v1");
    preimage.push(manifest.network.tag_byte());
    preimage.extend_from_slice(&manifest.asset.to_be_bytes());
    preimage.extend_from_slice(&(asp_id_bytes.len() as u16).to_be_bytes());
    preimage.extend_from_slice(asp_id_bytes);
    preimage.extend_from_slice(&manifest.epoch.to_be_bytes());
    preimage.extend_from_slice(&manifest.issued_at_unix.to_be_bytes());
    preimage.extend_from_slice(&manifest.expiry_unix.to_be_bytes());
    preimage.extend_from_slice(&manifest.asp_merkle_root);
    preimage.extend_from_slice(&(manifest.clean_commitments.len() as u32).to_be_bytes());
    preimage.extend_from_slice(&leaves_sha256);
    preimage.extend_from_slice(&manifest.asp_pubkey_xonly);

    tagged_hash(ASP_SIGNING_TAG, &preimage)
}

/// Verify an `mc_asp_v1` manifest's schema, bounds, freshness, pinned ASP pubkey,
/// commitment uniqueness, and BIP-340 Schnorr signature.
///
/// NOTE: Does **not** recompute the Poseidon2 `NoteTree` root or check BabyBear
/// canonicality because `mastercoin-issuer` has zero Plonky3 dependencies; call
/// [`verify_poi_via_sender_bin`] for full Poseidon2 + STARK verification.
pub fn verify_asp_manifest_sig(
    manifest: &AssociationSetManifest,
    expected_network: PoiNetwork,
    expected_asset: u32,
    expected_asp_pubkey_xonly: &[u8; 32],
    now_unix: u64,
) -> Result<(), String> {
    if manifest.network != expected_network {
        return Err(format!(
            "ASP manifest network mismatch: got {}, expected {}",
            manifest.network.name(),
            expected_network.name()
        ));
    }
    if manifest.schema != ASP_SCHEMA_V1 {
        return Err(format!(
            "unsupported ASP manifest schema '{}': expected '{ASP_SCHEMA_V1}'",
            manifest.schema
        ));
    }
    if expected_asset == 0 || manifest.asset != expected_asset {
        return Err(format!(
            "ASP manifest asset mismatch: got {}, expected {expected_asset}",
            manifest.asset
        ));
    }
    validate_asp_id(&manifest.asp_id)?;
    if manifest.epoch == 0 {
        return Err("ASP manifest epoch must be >= 1".to_string());
    }
    if manifest.issued_at_unix == 0 || manifest.expiry_unix <= manifest.issued_at_unix {
        return Err("invalid ASP manifest time window: require 0 < issued_at < expiry".to_string());
    }
    if manifest.asp_pubkey_xonly != *expected_asp_pubkey_xonly {
        return Err("ASP manifest pubkey does not match pinned ASP pubkey".to_string());
    }
    if now_unix < manifest.issued_at_unix {
        return Err(format!(
            "ASP manifest not yet valid: now={now_unix} < issued_at={}",
            manifest.issued_at_unix
        ));
    }
    if now_unix > manifest.expiry_unix {
        return Err(format!(
            "ASP manifest expired: now={now_unix} > expiry={}",
            manifest.expiry_unix
        ));
    }
    if manifest.clean_commitments.is_empty() {
        return Err("association set must contain at least 1 clean commitment".to_string());
    }
    if manifest.clean_commitments.len() > MAX_ASP_COMMITMENTS {
        return Err(format!(
            "association set has {} commitments, exceeding cap {MAX_ASP_COMMITMENTS}",
            manifest.clean_commitments.len()
        ));
    }

    let digest = asp_manifest_signing_digest(manifest);
    let ok = verify_bip340_schnorr(&manifest.asp_pubkey_xonly, &digest, &manifest.asp_sig)
        .map_err(|e| format!("ASP BIP-340 verify error: {e}"))?;
    if !ok {
        return Err("invalid ASP manifest BIP-340 signature".to_string());
    }

    let mut seen = BTreeSet::new();
    for (idx, cm) in manifest.clean_commitments.iter().enumerate() {
        if *cm == [0u8; 32] {
            return Err(format!(
                "empty-leaf sentinel forbidden in association set at index {idx}"
            ));
        }
        if !seen.insert(*cm) {
            return Err(format!(
                "duplicate commitment in association set at index {idx}"
            ));
        }
    }
    Ok(())
}

/// Evaluate an `mc_asp_v1` manifest and `mc_poi_v1` bundle against a redemption-desk policy.
///
/// NOTE: Verifies ASP BIP-340 signature and all off-chain policy constraints only;
/// invoke [`verify_poi_via_sender_bin`] to verify Poseidon2 `NoteTree` root equality,
/// on-chain `MCPT` statement binding, and Plonky3 STARK proofs before releasing funds.
pub fn evaluate_redemption_poi(
    manifest: &AssociationSetManifest,
    poi: &ProofOfInnocence,
    policy: &RedemptionPoiPolicy,
    now_unix: u64,
) -> Result<RedemptionPoiDecision, String> {
    validate_compressed_pubkey(&policy.redemption_desk_pubkey33)
        .map_err(|e| format!("invalid redemption desk pubkey: {e}"))?;

    verify_asp_manifest_sig(
        manifest,
        policy.network,
        policy.property_id,
        &policy.asp_pubkey_xonly,
        now_unix,
    )?;

    if poi.schema != POI_SCHEMA_V1 {
        return Err(format!(
            "unsupported POI schema '{}': expected '{POI_SCHEMA_V1}'",
            poi.schema
        ));
    }
    if poi.network != policy.network {
        return Err(format!(
            "POI network mismatch: got {}, expected {}",
            poi.network.name(),
            policy.network.name()
        ));
    }
    if poi.mode != PoiMode::Unshield {
        return Err(format!(
            "redemption policy requires mode 'unshield', got '{}'",
            poi.mode.as_str()
        ));
    }
    if poi.asset != policy.property_id {
        return Err(format!(
            "POI asset mismatch: got {}, expected {}",
            poi.asset, policy.property_id
        ));
    }
    if poi.delta_amount == 0 {
        return Err("POI delta_amount must be > 0 for redemption".to_string());
    }
    if poi.delta_amount < policy.min_redeem_willets {
        return Err(format!(
            "POI delta_amount {} is below minimum redemption {}",
            poi.delta_amount, policy.min_redeem_willets
        ));
    }
    if let Some(expected) = policy.expected_amount {
        if poi.delta_amount != expected {
            return Err(format!(
                "POI delta_amount {} does not match expected redemption amount {expected}",
                poi.delta_amount
            ));
        }
    }
    let bound_account = poi
        .bound_account
        .ok_or("POI bound_account is required for unshield redemption")?;
    if bound_account != policy.redemption_desk_pubkey33 {
        return Err("POI bound_account does not match redemption desk pubkey".to_string());
    }
    if poi.asp_id != manifest.asp_id {
        return Err("POI asp_id does not match ASP manifest".to_string());
    }
    if poi.asp_epoch != manifest.epoch {
        return Err("POI asp_epoch does not match ASP manifest".to_string());
    }
    if poi.asp_merkle_root != manifest.asp_merkle_root {
        return Err("POI asp_merkle_root does not match ASP manifest".to_string());
    }
    if poi.asp_pubkey_xonly != manifest.asp_pubkey_xonly {
        return Err("POI asp_pubkey_xonly does not match ASP manifest".to_string());
    }
    if poi.nullifiers[0] == poi.nullifiers[1] {
        return Err("POI nullifiers must be distinct (nullifiers[0] == nullifiers[1])".to_string());
    }
    if poi.poi_stark_proof.is_empty() || poi.poi_stark_proof.len() > MAX_STARK_PROOF_BYTES {
        return Err(format!(
            "POI STARK proof length {} out of bounds (1..={MAX_STARK_PROOF_BYTES})",
            poi.poi_stark_proof.len()
        ));
    }

    Ok(RedemptionPoiDecision {
        network: policy.network,
        asp_id: manifest.asp_id.clone(),
        epoch: manifest.epoch,
        property_id: policy.property_id,
        delta_amount: poi.delta_amount,
        asp_merkle_root: manifest.asp_merkle_root,
        onchain_merkle_root: poi.onchain_merkle_root,
        asp_pubkey_xonly: manifest.asp_pubkey_xonly,
        bound_account,
        nullifiers: poi.nullifiers,
        new_commitments: poi.new_commitments,
    })
}

/// Strictly load a regular UTF-8 file up to `max_bytes`.
pub fn read_bounded_utf8_file(path: &Path, max_bytes: usize, label: &str) -> Result<String, String> {
    let meta = fs::metadata(path).map_err(|e| format!("stat {label}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{label} is not a regular file"));
    }
    if meta.len() > max_bytes as u64 {
        return Err(format!(
            "{label} size {} exceeds cap {max_bytes}",
            meta.len()
        ));
    }
    let file = File::open(path).map_err(|e| format!("open {label}: {e}"))?;
    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {label}: {e}"))?;
    if buf.len() > max_bytes {
        return Err(format!("{label} size exceeds cap {max_bytes}"));
    }
    String::from_utf8(buf).map_err(|_| format!("{label} is not valid UTF-8"))
}

/// Load a persistent double-redemption `spent_nullifiers` file strictly.
///
/// Missing file returns an empty set. Symlinks, directories, oversized files,
/// non-lowercase/malformed lines, trailing whitespace, and duplicate entries fail closed.
pub fn load_spent_nullifiers(path: &Path) -> Result<BTreeSet<[u8; 32]>, String> {
    let (set, _) = load_spent_nullifiers_with_lines(path)?;
    Ok(set)
}

fn load_spent_nullifiers_with_lines(
    path: &Path,
) -> Result<(BTreeSet<[u8; 32]>, Vec<String>), String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok((BTreeSet::new(), Vec::new())),
        Err(e) => return Err(format!("stat spent_nullifiers '{}': {e}", path.display())),
    };
    if !meta.file_type().is_file() {
        return Err(format!(
            "spent_nullifiers '{}' must be a regular file (symlinks/directories refused)",
            path.display()
        ));
    }
    if meta.len() > MAX_SPENT_NULLIFIERS_FILE_BYTES {
        return Err(format!(
            "spent_nullifiers size {} exceeds cap {MAX_SPENT_NULLIFIERS_FILE_BYTES}",
            meta.len()
        ));
    }
    let file = File::open(path)
        .map_err(|e| format!("open spent_nullifiers '{}': {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_SPENT_NULLIFIERS_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("read spent_nullifiers '{}': {e}", path.display()))?;
    if buf.len() as u64 > MAX_SPENT_NULLIFIERS_FILE_BYTES {
        return Err(format!(
            "spent_nullifiers size exceeds cap {MAX_SPENT_NULLIFIERS_FILE_BYTES}"
        ));
    }
    let content =
        String::from_utf8(buf).map_err(|_| "spent_nullifiers file is not valid UTF-8".to_string())?;

    let mut set = BTreeSet::new();
    let mut lines = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let nf = parse_lower_hex_fixed::<32>(line, &format!("spent_nullifiers[line {}]", idx + 1))?;
        if !set.insert(nf) {
            return Err(format!(
                "duplicate nullifier in spent_nullifiers at line {}",
                idx + 1
            ));
        }
        lines.push(line.to_string());
    }
    Ok((set, lines))
}

/// Fail closed if `nullifiers` collide with each other or already appear in `path`.
pub fn check_redemption_nullifiers_unused(
    path: &Path,
    nullifiers: &[[u8; 32]; 2],
) -> Result<(), String> {
    if nullifiers[0] == nullifiers[1] {
        return Err("POI nullifiers must be distinct (nullifiers[0] == nullifiers[1])".to_string());
    }
    let existing = load_spent_nullifiers(path)?;
    ensure_nullifiers_absent(&existing, nullifiers)
}

fn ensure_nullifiers_absent(
    existing: &BTreeSet<[u8; 32]>,
    nullifiers: &[[u8; 32]; 2],
) -> Result<(), String> {
    for (slot, nf) in nullifiers.iter().enumerate() {
        if existing.contains(nf) {
            return Err(format!(
                "double-redemption blocked: nullifiers[{slot}] ({}) already spent",
                hex::encode(nf)
            ));
        }
    }
    Ok(())
}

/// Atomically verify neither nullifier is recorded and persist both with mode `0600` (Unix).
///
/// Call ONLY after **all** policy checks AND Plonky3 STARK verification succeed.
/// Uses a same-directory temp file (`create_new`, `0600` on Unix) + `sync_all` + `rename`
/// so a crash never truncates existing entries or concatenates lines lacking a newline.
pub fn check_and_record_redemption_nullifiers(
    path: &Path,
    nullifiers: &[[u8; 32]; 2],
) -> Result<(), String> {
    if nullifiers[0] == nullifiers[1] {
        return Err("POI nullifiers must be distinct (nullifiers[0] == nullifiers[1])".to_string());
    }
    let (existing, mut lines) = load_spent_nullifiers_with_lines(path)?;
    ensure_nullifiers_absent(&existing, nullifiers)?;

    lines.push(hex::encode(&nullifiers[0]));
    lines.push(hex::encode(&nullifiers[1]));

    let mut payload = String::with_capacity(lines.len() * 65);
    for line in &lines {
        payload.push_str(line);
        payload.push('\n');
    }

    write_atomic_private_file(path, payload.as_bytes())
}

fn write_atomic_private_file(path: &Path, content: &[u8]) -> Result<(), String> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid spent_nullifiers path '{}'", path.display()))?;

    let pid = std::process::id();
    let mut created: Option<(PathBuf, File)> = None;
    for _ in 0..64 {
        let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp_path) {
            Ok(f) => {
                created = Some((tmp_path, f));
                break;
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "create temp file for spent_nullifiers '{}': {e}",
                    path.display()
                ));
            }
        }
    }

    let (tmp_path, mut tmp_file) =
        created.ok_or("could not allocate unique temp file for spent_nullifiers")?;

    let write_res = (|| -> Result<(), String> {
        tmp_file
            .write_all(content)
            .map_err(|e| format!("write temp spent_nullifiers: {e}"))?;
        tmp_file
            .sync_all()
            .map_err(|e| format!("fsync temp spent_nullifiers: {e}"))?;
        drop(tmp_file);
        fs::rename(&tmp_path, path)
            .map_err(|e| format!("rename spent_nullifiers '{}': {e}", path.display()))?;
        #[cfg(unix)]
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

/// Delegate full Poseidon2 `NoteTree` root recomputation, on-chain `MCPT` wire check,
/// and Plonky3 STARK verification to `mastercoin-private-sender pq-poi-verify`.
///
/// Uses explicit argv with zero shell invocation. Fails closed on non-zero exit status,
/// invalid UTF-8 stdout, unexpected stdout prefix (must start with `"valid mode=unshield "`),
/// or multi-line stdout.
pub fn verify_poi_via_sender_bin(
    sender_bin: &Path,
    manifest_path: &Path,
    poi_path: &Path,
    onchain_wire_path: &Path,
    asp_pubkey_hex: &str,
    network: PoiNetwork,
    now_unix: u64,
) -> Result<(), String> {
    parse_lower_hex_fixed::<32>(asp_pubkey_hex, "asp_pubkey_hex")?;
    let now_str = now_unix.to_string();

    let output = Command::new(sender_bin)
        .arg("pq-poi-verify")
        .arg("--manifest")
        .arg(manifest_path)
        .arg("--poi")
        .arg(poi_path)
        .arg("--asp-pubkey")
        .arg(asp_pubkey_hex)
        .arg("--onchain-wire")
        .arg(onchain_wire_path)
        .arg("--network")
        .arg(network.name())
        .arg("--now")
        .arg(&now_str)
        .output()
        .map_err(|e| {
            format!(
                "failed to execute sender verifier '{}': {e}",
                sender_bin.display()
            )
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "sender STARK verification failed ({}): {}",
            output.status,
            stderr.trim()
        ));
    }

    let stdout = std::str::from_utf8(&output.stdout)
        .map_err(|_| "sender STARK verifier stdout is not valid UTF-8".to_string())?;
    let trimmed = stdout.trim_end_matches(['\n', '\r']);
    if !trimmed.starts_with("valid mode=unshield ") || trimmed.contains(['\n', '\r']) {
        return Err(format!(
            "sender STARK verifier returned unexpected stdout: '{trimmed}'"
        ));
    }
    Ok(())
}

// --- Zero-dependency strict canonical flat JSON codec (matching innocence.rs) ---

enum JsonVal {
    Str(String),
    Num(u64),
    Null,
    StrArray(Vec<String>),
}

fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t' | b'\r' | b'\n') {
        *pos += 1;
    }
}

fn parse_json_str(bytes: &[u8], pos: &mut usize, max_len: usize) -> Result<String, String> {
    if bytes.get(*pos) != Some(&b'"') {
        return Err("expected JSON string".to_string());
    }
    *pos += 1;
    let start = *pos;
    while *pos < bytes.len() {
        let b = bytes[*pos];
        if b == b'"' {
            let s = std::str::from_utf8(&bytes[start..*pos])
                .map_err(|_| "JSON string is not valid UTF-8".to_string())?
                .to_string();
            *pos += 1;
            return Ok(s);
        }
        if b == b'\\' {
            return Err("backslash escapes are forbidden in canonical flat JSON".to_string());
        }
        if b < 0x20 || b == 0x7f {
            return Err("control characters are forbidden in JSON strings".to_string());
        }
        if b == 0xc2 && matches!(bytes.get(*pos + 1), Some(0x80..=0x9f)) {
            return Err("Unicode C1 control characters are forbidden in JSON strings".to_string());
        }
        if *pos - start >= max_len {
            return Err(format!("JSON string length exceeds cap {max_len}"));
        }
        *pos += 1;
    }
    Err("unterminated JSON string".to_string())
}

fn parse_json_u64(bytes: &[u8], pos: &mut usize) -> Result<u64, String> {
    let start = *pos;
    if bytes.get(*pos) == Some(&b'-') {
        return Err("negative integers are forbidden".to_string());
    }
    while *pos < bytes.len() && bytes[*pos].is_ascii_digit() {
        *pos += 1;
    }
    if *pos == start {
        return Err("expected unsigned integer".to_string());
    }
    let slice = &bytes[start..*pos];
    if slice.len() > 1 && slice[0] == b'0' {
        return Err("leading zeros are forbidden in JSON integers".to_string());
    }
    if let Some(&next) = bytes.get(*pos) {
        if matches!(next, b'.' | b'e' | b'E') {
            return Err("floating-point numbers are forbidden".to_string());
        }
    }
    let s = std::str::from_utf8(slice).map_err(|_| "bad integer bytes".to_string())?;
    s.parse::<u64>()
        .map_err(|_| "integer overflows u64".to_string())
}

struct JsonLimits {
    max_bytes: usize,
    max_keys: usize,
    max_key_len: usize,
    max_str_len: usize,
    max_array_len: usize,
}

fn parse_flat_json_object(
    input: &str,
    limits: JsonLimits,
) -> Result<BTreeMap<String, JsonVal>, String> {
    if input.len() > limits.max_bytes {
        return Err(format!(
            "JSON payload size {} exceeds cap {}",
            input.len(),
            limits.max_bytes
        ));
    }
    let bytes = input.as_bytes();
    let mut pos = 0usize;
    skip_ws(bytes, &mut pos);
    if bytes.get(pos) != Some(&b'{') {
        return Err("expected JSON object".to_string());
    }
    pos += 1;
    let mut map = BTreeMap::new();
    skip_ws(bytes, &mut pos);
    if bytes.get(pos) == Some(&b'}') {
        pos += 1;
        skip_ws(bytes, &mut pos);
        if pos != bytes.len() {
            return Err("trailing bytes after JSON object".to_string());
        }
        return Ok(map);
    }
    loop {
        skip_ws(bytes, &mut pos);
        if map.len() >= limits.max_keys {
            return Err(format!("JSON object exceeds max key count {}", limits.max_keys));
        }
        let key = parse_json_str(bytes, &mut pos, limits.max_key_len)?;
        if map.contains_key(&key) {
            return Err(format!("duplicate JSON key '{key}'"));
        }
        skip_ws(bytes, &mut pos);
        if bytes.get(pos) != Some(&b':') {
            return Err(format!("expected ':' after key '{key}'"));
        }
        pos += 1;
        skip_ws(bytes, &mut pos);
        let val = match bytes.get(pos) {
            Some(b'"') => JsonVal::Str(parse_json_str(bytes, &mut pos, limits.max_str_len)?),
            Some(b'n') => {
                if bytes.get(pos..).and_then(|s| s.get(..4)) != Some(b"null") {
                    return Err("invalid literal in JSON".to_string());
                }
                pos += 4;
                JsonVal::Null
            }
            Some(b'[') => {
                pos += 1;
                let mut arr = Vec::new();
                skip_ws(bytes, &mut pos);
                if bytes.get(pos) == Some(&b']') {
                    pos += 1;
                } else {
                    loop {
                        skip_ws(bytes, &mut pos);
                        if arr.len() >= limits.max_array_len {
                            return Err(format!(
                                "JSON array exceeds max length {}",
                                limits.max_array_len
                            ));
                        }
                        arr.push(parse_json_str(bytes, &mut pos, limits.max_str_len)?);
                        skip_ws(bytes, &mut pos);
                        match bytes.get(pos) {
                            Some(b',') => pos += 1,
                            Some(b']') => {
                                pos += 1;
                                break;
                            }
                            _ => return Err("expected ',' or ']' in JSON string array".to_string()),
                        }
                    }
                }
                JsonVal::StrArray(arr)
            }
            Some(b) if b.is_ascii_digit() || *b == b'-' => {
                JsonVal::Num(parse_json_u64(bytes, &mut pos)?)
            }
            _ => return Err(format!("unsupported JSON value for key '{key}'")),
        };
        map.insert(key, val);
        skip_ws(bytes, &mut pos);
        match bytes.get(pos) {
            Some(b',') => pos += 1,
            Some(b'}') => {
                pos += 1;
                break;
            }
            _ => return Err("expected ',' or '}' in JSON object".to_string()),
        }
    }
    skip_ws(bytes, &mut pos);
    if pos != bytes.len() {
        return Err("trailing bytes after JSON object".to_string());
    }
    Ok(map)
}

fn req_str(map: &mut BTreeMap<String, JsonVal>, key: &str) -> Result<String, String> {
    match map.remove(key) {
        Some(JsonVal::Str(s)) => Ok(s),
        Some(_) => Err(format!("field '{key}' must be a string")),
        None => Err(format!("missing required field '{key}'")),
    }
}

fn req_u64(map: &mut BTreeMap<String, JsonVal>, key: &str) -> Result<u64, String> {
    match map.remove(key) {
        Some(JsonVal::Num(n)) => Ok(n),
        Some(_) => Err(format!("field '{key}' must be an unsigned integer")),
        None => Err(format!("missing required field '{key}'")),
    }
}

fn req_u32(map: &mut BTreeMap<String, JsonVal>, key: &str) -> Result<u32, String> {
    let n = req_u64(map, key)?;
    u32::try_from(n).map_err(|_| format!("field '{key}' overflows u32"))
}

fn req_str_array(map: &mut BTreeMap<String, JsonVal>, key: &str) -> Result<Vec<String>, String> {
    match map.remove(key) {
        Some(JsonVal::StrArray(a)) => Ok(a),
        Some(_) => Err(format!("field '{key}' must be a string array")),
        None => Err(format!("missing required field '{key}'")),
    }
}

fn req_opt_str(map: &mut BTreeMap<String, JsonVal>, key: &str) -> Result<Option<String>, String> {
    match map.remove(key) {
        Some(JsonVal::Null) => Ok(None),
        Some(JsonVal::Str(s)) => Ok(Some(s)),
        Some(_) => Err(format!("field '{key}' must be a string or null")),
        None => Err(format!("missing required field '{key}'")),
    }
}

fn ensure_no_extra_keys(map: &BTreeMap<String, JsonVal>) -> Result<(), String> {
    if let Some(k) = map.keys().next() {
        return Err(format!("unknown JSON field '{k}'"));
    }
    Ok(())
}

fn parse_lower_hex_vec(s: &str, label: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err(format!("field '{label}' has odd hex length"));
    }
    if !s
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!("field '{label}' must be strict lowercase hex"));
    }
    hex::decode(s).map_err(|_| format!("field '{label}' is invalid hex"))
}

pub(crate) fn parse_lower_hex_fixed<const N: usize>(
    s: &str,
    label: &str,
) -> Result<[u8; N], String> {
    if s.len() != N * 2 {
        return Err(format!(
            "field '{label}' must be {} lowercase hex chars, got {}",
            N * 2,
            s.len()
        ));
    }
    let bytes = parse_lower_hex_vec(s, label)?;
    <[u8; N]>::try_from(bytes.as_slice()).map_err(|_| format!("field '{label}' bad byte length"))
}

impl AssociationSetManifest {
    /// Serialize into canonical `mc_asp_v1` JSON matching `mastercoin-private-sender`.
    pub fn to_canonical_json(&self) -> Result<String, String> {
        if self.schema != ASP_SCHEMA_V1 {
            return Err(format!("invalid ASP schema '{}'", self.schema));
        }
        validate_asp_id(&self.asp_id)?;
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str(&format!("  \"schema\": \"{}\",\n", self.schema));
        out.push_str(&format!("  \"network\": \"{}\",\n", self.network.name()));
        out.push_str(&format!("  \"asset\": {},\n", self.asset));
        out.push_str(&format!("  \"asp_id\": \"{}\",\n", self.asp_id));
        out.push_str(&format!("  \"epoch\": {},\n", self.epoch));
        out.push_str(&format!("  \"issued_at_unix\": {},\n", self.issued_at_unix));
        out.push_str(&format!("  \"expiry_unix\": {},\n", self.expiry_unix));
        out.push_str(&format!(
            "  \"asp_merkle_root\": \"{}\",\n",
            hex::encode(&self.asp_merkle_root)
        ));
        out.push_str("  \"clean_commitments\": [");
        for (i, cm) in self.clean_commitments.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("\n    \"");
            out.push_str(&hex::encode(cm));
            out.push('"');
        }
        if !self.clean_commitments.is_empty() {
            out.push_str("\n  ");
        }
        out.push_str("],\n");
        out.push_str(&format!(
            "  \"asp_pubkey_xonly\": \"{}\",\n",
            hex::encode(&self.asp_pubkey_xonly)
        ));
        out.push_str(&format!("  \"asp_sig\": \"{}\"\n", hex::encode(&self.asp_sig)));
        out.push_str("}\n");
        if out.len() > MAX_ASP_MANIFEST_BYTES {
            return Err(format!(
                "ASP manifest JSON size {} exceeds cap {MAX_ASP_MANIFEST_BYTES}",
                out.len()
            ));
        }
        Ok(out)
    }

    /// Strictly parse an `mc_asp_v1` JSON manifest.
    pub fn from_json(input: &str) -> Result<Self, String> {
        let mut map = parse_flat_json_object(
            input,
            JsonLimits {
                max_bytes: MAX_ASP_MANIFEST_BYTES,
                max_keys: 16,
                max_key_len: 32,
                max_str_len: 128,
                max_array_len: MAX_ASP_COMMITMENTS,
            },
        )?;
        let schema = req_str(&mut map, "schema")?;
        if schema != ASP_SCHEMA_V1 {
            return Err(format!(
                "unsupported ASP manifest schema '{schema}': expected '{ASP_SCHEMA_V1}'"
            ));
        }
        let network = PoiNetwork::parse_canonical(&req_str(&mut map, "network")?)?;
        let asset = req_u32(&mut map, "asset")?;
        let asp_id = req_str(&mut map, "asp_id")?;
        validate_asp_id(&asp_id)?;
        let epoch = req_u64(&mut map, "epoch")?;
        let issued_at_unix = req_u64(&mut map, "issued_at_unix")?;
        let expiry_unix = req_u64(&mut map, "expiry_unix")?;
        let asp_merkle_root =
            parse_lower_hex_fixed::<32>(&req_str(&mut map, "asp_merkle_root")?, "asp_merkle_root")?;
        let raw_cms = req_str_array(&mut map, "clean_commitments")?;
        let mut clean_commitments = Vec::with_capacity(raw_cms.len());
        for (i, s) in raw_cms.iter().enumerate() {
            clean_commitments.push(parse_lower_hex_fixed::<32>(
                s,
                &format!("clean_commitments[{i}]"),
            )?);
        }
        let asp_pubkey_xonly = parse_lower_hex_fixed::<32>(
            &req_str(&mut map, "asp_pubkey_xonly")?,
            "asp_pubkey_xonly",
        )?;
        let asp_sig = parse_lower_hex_fixed::<64>(&req_str(&mut map, "asp_sig")?, "asp_sig")?;
        ensure_no_extra_keys(&map)?;
        Ok(Self {
            schema,
            network,
            asset,
            asp_id,
            epoch,
            issued_at_unix,
            expiry_unix,
            asp_merkle_root,
            clean_commitments,
            asp_pubkey_xonly,
            asp_sig,
        })
    }
}

impl ProofOfInnocence {
    /// Serialize into canonical `mc_poi_v1` JSON matching `mastercoin-private-sender`.
    pub fn to_canonical_json(&self) -> Result<String, String> {
        if self.schema != POI_SCHEMA_V1 {
            return Err(format!("invalid POI schema '{}'", self.schema));
        }
        validate_asp_id(&self.asp_id)?;
        if self.poi_stark_proof.is_empty() || self.poi_stark_proof.len() > MAX_STARK_PROOF_BYTES {
            return Err(format!(
                "POI STARK proof length {} out of bounds",
                self.poi_stark_proof.len()
            ));
        }
        let bound_json = match &self.bound_account {
            Some(pk) => format!("\"{}\"", hex::encode(pk)),
            None => "null".to_string(),
        };
        let out = format!(
            "{{\n  \"schema\": \"{}\",\n  \"network\": \"{}\",\n  \"asp_id\": \"{}\",\n  \"asp_epoch\": {},\n  \"asp_merkle_root\": \"{}\",\n  \"asp_pubkey_xonly\": \"{}\",\n  \"onchain_merkle_root\": \"{}\",\n  \"asset\": {},\n  \"mode\": \"{}\",\n  \"delta_amount\": {},\n  \"bound_account\": {},\n  \"nullifiers\": [\n    \"{}\",\n    \"{}\"\n  ],\n  \"new_commitments\": [\n    \"{}\",\n    \"{}\"\n  ],\n  \"poi_stark_proof\": \"{}\"\n}}\n",
            self.schema,
            self.network.name(),
            self.asp_id,
            self.asp_epoch,
            hex::encode(&self.asp_merkle_root),
            hex::encode(&self.asp_pubkey_xonly),
            hex::encode(&self.onchain_merkle_root),
            self.asset,
            self.mode.as_str(),
            self.delta_amount,
            bound_json,
            hex::encode(&self.nullifiers[0]),
            hex::encode(&self.nullifiers[1]),
            hex::encode(&self.new_commitments[0]),
            hex::encode(&self.new_commitments[1]),
            hex::encode(&self.poi_stark_proof),
        );
        if out.len() > MAX_POI_JSON_BYTES {
            return Err(format!(
                "POI JSON size {} exceeds cap {MAX_POI_JSON_BYTES}",
                out.len()
            ));
        }
        Ok(out)
    }

    /// Strictly parse an `mc_poi_v1` JSON bundle.
    pub fn from_json(input: &str) -> Result<Self, String> {
        let mut map = parse_flat_json_object(
            input,
            JsonLimits {
                max_bytes: MAX_POI_JSON_BYTES,
                max_keys: 16,
                max_key_len: 32,
                max_str_len: MAX_STARK_PROOF_BYTES * 2,
                max_array_len: 2,
            },
        )?;
        let schema = req_str(&mut map, "schema")?;
        if schema != POI_SCHEMA_V1 {
            return Err(format!(
                "unsupported POI schema '{schema}': expected '{POI_SCHEMA_V1}'"
            ));
        }
        let network = PoiNetwork::parse_canonical(&req_str(&mut map, "network")?)?;
        let asp_id = req_str(&mut map, "asp_id")?;
        validate_asp_id(&asp_id)?;
        let asp_epoch = req_u64(&mut map, "asp_epoch")?;
        let asp_merkle_root =
            parse_lower_hex_fixed::<32>(&req_str(&mut map, "asp_merkle_root")?, "asp_merkle_root")?;
        let asp_pubkey_xonly = parse_lower_hex_fixed::<32>(
            &req_str(&mut map, "asp_pubkey_xonly")?,
            "asp_pubkey_xonly",
        )?;
        let onchain_merkle_root = parse_lower_hex_fixed::<32>(
            &req_str(&mut map, "onchain_merkle_root")?,
            "onchain_merkle_root",
        )?;
        let asset = req_u32(&mut map, "asset")?;
        let mode = parse_poi_mode(&req_str(&mut map, "mode")?)?;
        let delta_amount = req_u64(&mut map, "delta_amount")?;
        let bound_account = match req_opt_str(&mut map, "bound_account")? {
            Some(s) => Some(parse_lower_hex_fixed::<33>(&s, "bound_account")?),
            None => None,
        };
        let raw_nfs = req_str_array(&mut map, "nullifiers")?;
        if raw_nfs.len() != 2 {
            return Err("field 'nullifiers' must contain exactly 2 entries".to_string());
        }
        let nullifiers = [
            parse_lower_hex_fixed::<32>(&raw_nfs[0], "nullifiers[0]")?,
            parse_lower_hex_fixed::<32>(&raw_nfs[1], "nullifiers[1]")?,
        ];
        let raw_cms = req_str_array(&mut map, "new_commitments")?;
        if raw_cms.len() != 2 {
            return Err("field 'new_commitments' must contain exactly 2 entries".to_string());
        }
        let new_commitments = [
            parse_lower_hex_fixed::<32>(&raw_cms[0], "new_commitments[0]")?,
            parse_lower_hex_fixed::<32>(&raw_cms[1], "new_commitments[1]")?,
        ];
        let proof_hex = req_str(&mut map, "poi_stark_proof")?;
        if proof_hex.is_empty() || proof_hex.len() > MAX_STARK_PROOF_BYTES * 2 {
            return Err(format!(
                "POI STARK proof hex length {} out of bounds (2..={})",
                proof_hex.len(),
                MAX_STARK_PROOF_BYTES * 2
            ));
        }
        let poi_stark_proof = parse_lower_hex_vec(&proof_hex, "poi_stark_proof")?;
        ensure_no_extra_keys(&map)?;
        Ok(Self {
            schema,
            network,
            asp_id,
            asp_epoch,
            asp_merkle_root,
            asp_pubkey_xonly,
            onchain_merkle_root,
            asset,
            mode,
            delta_amount,
            bound_account,
            nullifiers,
            new_commitments,
            poi_stark_proof,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_tx::SecretKey;
    use mastercoin_wire::Network;

    const TEST_ASSET: u32 = 2_147_483_651;
    const T0: u64 = 1_767_300_000;
    const T_NOW: u64 = 1_767_300_100;
    const T_EXP: u64 = 1_767_386_400;

    fn test_sk(seed: u8) -> SecretKey {
        SecretKey::from_bytes([seed; 32], Network::Testnet).expect("valid test key")
    }

    fn sign_manifest(
        network: PoiNetwork,
        asset: u32,
        asp_id: &str,
        epoch: u64,
        issued_at_unix: u64,
        expiry_unix: u64,
        asp_merkle_root: [u8; 32],
        clean_commitments: Vec<[u8; 32]>,
        sk: &SecretKey,
    ) -> AssociationSetManifest {
        let mut m = AssociationSetManifest {
            schema: ASP_SCHEMA_V1.to_string(),
            network,
            asset,
            asp_id: asp_id.to_string(),
            epoch,
            issued_at_unix,
            expiry_unix,
            asp_merkle_root,
            clean_commitments,
            asp_pubkey_xonly: sk.xonly_pubkey(),
            asp_sig: [0u8; 64],
        };
        let digest = asp_manifest_signing_digest(&m);
        m.asp_sig = sk.sign_bip340(&digest).expect("sign asp manifest");
        m
    }

    fn valid_fixture() -> (
        SecretKey,
        [u8; 33],
        AssociationSetManifest,
        ProofOfInnocence,
        RedemptionPoiPolicy,
    ) {
        let asp_sk = test_sk(0x22);
        let desk_pk = test_sk(0x33).compressed_pubkey();
        let asp_root = [0x1a; 32];
        let cm0 = [0x1b; 32];
        let cm1 = [0x1c; 32];
        let manifest = sign_manifest(
            PoiNetwork::Signet,
            TEST_ASSET,
            "asp.mastercoin.test:v1",
            3,
            T0,
            T_EXP,
            asp_root,
            vec![cm0, cm1],
            &asp_sk,
        );
        let poi = ProofOfInnocence {
            schema: POI_SCHEMA_V1.to_string(),
            network: PoiNetwork::Signet,
            asp_id: manifest.asp_id.clone(),
            asp_epoch: manifest.epoch,
            asp_merkle_root: manifest.asp_merkle_root,
            asp_pubkey_xonly: manifest.asp_pubkey_xonly,
            onchain_merkle_root: [0x21; 32],
            asset: TEST_ASSET,
            mode: PoiMode::Unshield,
            delta_amount: 100_000,
            bound_account: Some(desk_pk),
            nullifiers: [[0x31; 32], [0x32; 32]],
            new_commitments: [[0x41; 32], [0x42; 32]],
            poi_stark_proof: vec![0x5a; 16],
        };
        let policy = RedemptionPoiPolicy {
            network: PoiNetwork::Signet,
            property_id: TEST_ASSET,
            asp_pubkey_xonly: asp_sk.xonly_pubkey(),
            redemption_desk_pubkey33: desk_pk,
            min_redeem_willets: 50_000,
            expected_amount: Some(100_000),
        };
        (asp_sk, desk_pk, manifest, poi, policy)
    }

    fn temp_dir(label: &str) -> PathBuf {
        let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mc-issuer-poigate-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn network_tag_bytes_match_ledger_network_and_refuse_mainnet() {
        assert_eq!(PoiNetwork::Testnet.tag_byte(), 0x01);
        assert_eq!(PoiNetwork::Signet.tag_byte(), 0x02);
        assert_eq!(PoiNetwork::Regtest.tag_byte(), 0x03);
        assert_eq!(PoiNetwork::parse("signet").unwrap(), PoiNetwork::Signet);
        assert_eq!(PoiNetwork::parse("SIGNET").unwrap(), PoiNetwork::Signet);
        assert_eq!(PoiNetwork::parse("regtest").unwrap(), PoiNetwork::Regtest);
        assert_eq!(PoiNetwork::parse("testnet").unwrap(), PoiNetwork::Testnet);
        assert_eq!(PoiNetwork::parse("test").unwrap(), PoiNetwork::Testnet);
        assert_eq!(PoiNetwork::Testnet.name(), "testnet");
        assert_eq!(PoiNetwork::Signet.name(), "signet");
        assert_eq!(PoiNetwork::Regtest.name(), "regtest");
        assert!(PoiNetwork::parse("mainnet").is_err());
        assert!(PoiNetwork::parse("MAINNET").is_err());
        assert!(PoiNetwork::parse("main").is_err());
        assert!(PoiNetwork::parse("unknown").is_err());
    }

    #[test]
    fn asp_signing_digest_and_bip340_parity() {
        let (asp_sk, _, manifest, poi, policy) = valid_fixture();

        // Build exact preimage independently per innocence.rs specification.
        let mut leaves = Vec::new();
        leaves.extend_from_slice(&manifest.clean_commitments[0]);
        leaves.extend_from_slice(&manifest.clean_commitments[1]);
        let leaves_hash = sha256(&leaves);

        let mut expected_preimage = Vec::new();
        expected_preimage.extend_from_slice(b"mc_asp_v1");
        expected_preimage.push(0x02); // Signet
        expected_preimage.extend_from_slice(&TEST_ASSET.to_be_bytes());
        expected_preimage.extend_from_slice(&(manifest.asp_id.len() as u16).to_be_bytes());
        expected_preimage.extend_from_slice(manifest.asp_id.as_bytes());
        expected_preimage.extend_from_slice(&3u64.to_be_bytes());
        expected_preimage.extend_from_slice(&T0.to_be_bytes());
        expected_preimage.extend_from_slice(&T_EXP.to_be_bytes());
        expected_preimage.extend_from_slice(&manifest.asp_merkle_root);
        expected_preimage.extend_from_slice(&2u32.to_be_bytes());
        expected_preimage.extend_from_slice(&leaves_hash);
        expected_preimage.extend_from_slice(&manifest.asp_pubkey_xonly);
        let expected_digest = tagged_hash("MC_ASP_ROOT_V1", &expected_preimage);
        assert_eq!(asp_manifest_signing_digest(&manifest), expected_digest);

        // Wrong domain tag must never verify.
        let mut wrong_tag = manifest.clone();
        wrong_tag.asp_sig = asp_sk
            .sign_bip340(&tagged_hash("MC_ASP_ROOT_V2", &expected_preimage))
            .unwrap();
        assert!(verify_asp_manifest_sig(
            &wrong_tag,
            PoiNetwork::Signet,
            TEST_ASSET,
            &asp_sk.xonly_pubkey(),
            T_NOW,
        )
        .is_err());

        // Round-trip both JSON codecs and evaluate policy.
        let m_json = manifest.to_canonical_json().unwrap();
        let parsed_m = AssociationSetManifest::from_json(&m_json).unwrap();
        assert_eq!(parsed_m, manifest);
        let p_json = poi.to_canonical_json().unwrap();
        let parsed_p = ProofOfInnocence::from_json(&p_json).unwrap();
        assert_eq!(parsed_p, poi);

        let decision = evaluate_redemption_poi(&parsed_m, &parsed_p, &policy, T_NOW).unwrap();
        assert_eq!(decision.asp_id, "asp.mastercoin.test:v1");
        assert_eq!(decision.epoch, 3);
        assert_eq!(decision.property_id, TEST_ASSET);
        assert_eq!(decision.delta_amount, 100_000);
        let out_json = decision.to_json(false, false);
        assert!(out_json.contains("\"ok\":true"));
        assert!(out_json.contains("\"stark_verified\":false"));
        assert!(out_json.contains("\"spent_nullifiers_recorded\":false"));

        // Tampered commitment, epoch, merkle root, empty, and duplicate commitments fail.
        let mut bad_cm = manifest.clone();
        bad_cm.clean_commitments[0][0] ^= 0x01;
        assert!(verify_asp_manifest_sig(
            &bad_cm,
            PoiNetwork::Signet,
            TEST_ASSET,
            &asp_sk.xonly_pubkey(),
            T_NOW
        )
        .is_err());

        let mut bad_epoch = manifest.clone();
        bad_epoch.epoch += 1;
        assert!(verify_asp_manifest_sig(
            &bad_epoch,
            PoiNetwork::Signet,
            TEST_ASSET,
            &asp_sk.xonly_pubkey(),
            T_NOW
        )
        .is_err());

        let mut bad_root = manifest.clone();
        bad_root.asp_merkle_root[0] ^= 0x01;
        assert!(verify_asp_manifest_sig(
            &bad_root,
            PoiNetwork::Signet,
            TEST_ASSET,
            &asp_sk.xonly_pubkey(),
            T_NOW
        )
        .is_err());

        let dup_m = sign_manifest(
            PoiNetwork::Signet,
            TEST_ASSET,
            "asp-dup",
            1,
            T0,
            T_EXP,
            [0x11; 32],
            vec![[0x12; 32], [0x12; 32]],
            &asp_sk,
        );
        assert!(verify_asp_manifest_sig(
            &dup_m,
            PoiNetwork::Signet,
            TEST_ASSET,
            &asp_sk.xonly_pubkey(),
            T_NOW
        )
        .is_err());

        let empty_m = sign_manifest(
            PoiNetwork::Signet,
            TEST_ASSET,
            "asp-empty",
            1,
            T0,
            T_EXP,
            [0x11; 32],
            vec![],
            &asp_sk,
        );
        assert!(verify_asp_manifest_sig(
            &empty_m,
            PoiNetwork::Signet,
            TEST_ASSET,
            &asp_sk.xonly_pubkey(),
            T_NOW
        )
        .is_err());

        // Verify regtest and testnet domains succeed with distinct signatures.
        for net in [PoiNetwork::Regtest, PoiNetwork::Testnet] {
            let m_net = sign_manifest(
                net,
                TEST_ASSET,
                "asp-net",
                1,
                T0,
                T_EXP,
                [0x11; 32],
                vec![[0x12; 32]],
                &asp_sk,
            );
            assert!(verify_asp_manifest_sig(
                &m_net,
                net,
                TEST_ASSET,
                &asp_sk.xonly_pubkey(),
                T_NOW
            )
            .is_ok());
            assert!(verify_asp_manifest_sig(
                &m_net,
                PoiNetwork::Signet,
                TEST_ASSET,
                &asp_sk.xonly_pubkey(),
                T_NOW
            )
            .is_err());
        }
    }

    #[test]
    fn policy_rejects_wrong_desk_mode_amount_nullifiers_freshness_and_pin() {
        let (asp_sk, _desk_pk, manifest, poi, policy) = valid_fixture();
        let other_sk = test_sk(0x44);

        // Freshness boundaries: exact issued_at & expiry allowed; outside rejected.
        assert!(evaluate_redemption_poi(&manifest, &poi, &policy, T0).is_ok());
        assert!(evaluate_redemption_poi(&manifest, &poi, &policy, T_EXP).is_ok());
        assert!(evaluate_redemption_poi(&manifest, &poi, &policy, T0 - 1).is_err());
        assert!(evaluate_redemption_poi(&manifest, &poi, &policy, T_EXP + 1).is_err());

        // Wrong pinned pubkey, wrong network, wrong asset.
        let mut bad_pin = policy.clone();
        bad_pin.asp_pubkey_xonly = other_sk.xonly_pubkey();
        assert!(evaluate_redemption_poi(&manifest, &poi, &bad_pin, T_NOW).is_err());

        let mut bad_net = policy.clone();
        bad_net.network = PoiNetwork::Regtest;
        assert!(evaluate_redemption_poi(&manifest, &poi, &bad_net, T_NOW).is_err());

        let mut bad_asset = policy.clone();
        bad_asset.property_id = TEST_ASSET + 1;
        assert!(evaluate_redemption_poi(&manifest, &poi, &bad_asset, T_NOW).is_err());

        // Zero asset / zero epoch / invalid window rejected.
        let zero_asset_m = sign_manifest(
            PoiNetwork::Signet,
            0,
            "asp-zero",
            1,
            T0,
            T_EXP,
            [0x11; 32],
            vec![[0x12; 32]],
            &asp_sk,
        );
        assert!(verify_asp_manifest_sig(
            &zero_asset_m,
            PoiNetwork::Signet,
            0,
            &asp_sk.xonly_pubkey(),
            T_NOW
        )
        .is_err());
        let zero_epoch_m = sign_manifest(
            PoiNetwork::Signet,
            TEST_ASSET,
            "asp-zero",
            0,
            T0,
            T_EXP,
            [0x11; 32],
            vec![[0x12; 32]],
            &asp_sk,
        );
        assert!(verify_asp_manifest_sig(
            &zero_epoch_m,
            PoiNetwork::Signet,
            TEST_ASSET,
            &asp_sk.xonly_pubkey(),
            T_NOW
        )
        .is_err());
        let bad_win_m = sign_manifest(
            PoiNetwork::Signet,
            TEST_ASSET,
            "asp-win",
            1,
            T_EXP,
            T_EXP,
            [0x11; 32],
            vec![[0x12; 32]],
            &asp_sk,
        );
        assert!(verify_asp_manifest_sig(
            &bad_win_m,
            PoiNetwork::Signet,
            TEST_ASSET,
            &asp_sk.xonly_pubkey(),
            T_EXP
        )
        .is_err());

        // Wrong desk pubkey, None bound_account, off-curve desk pubkey.
        let mut wrong_desk = poi.clone();
        wrong_desk.bound_account = Some(other_sk.compressed_pubkey());
        assert!(evaluate_redemption_poi(&manifest, &wrong_desk, &policy, T_NOW).is_err());

        let mut none_desk = poi.clone();
        none_desk.bound_account = None;
        assert!(evaluate_redemption_poi(&manifest, &none_desk, &policy, T_NOW).is_err());

        let mut offcurve_policy = policy.clone();
        offcurve_policy.redemption_desk_pubkey33 = [0u8; 33];
        assert!(evaluate_redemption_poi(&manifest, &poi, &offcurve_policy, T_NOW).is_err());

        // Transfer mode rejected.
        let mut transfer_poi = poi.clone();
        transfer_poi.mode = PoiMode::Transfer;
        assert!(evaluate_redemption_poi(&manifest, &transfer_poi, &policy, T_NOW).is_err());

        // Duplicate nullifiers rejected.
        let mut dup_nf = poi.clone();
        dup_nf.nullifiers[1] = dup_nf.nullifiers[0];
        assert!(evaluate_redemption_poi(&manifest, &dup_nf, &policy, T_NOW).is_err());

        // Zero delta, below min_redeem, expected_amount mismatch.
        let mut zero_amt = poi.clone();
        zero_amt.delta_amount = 0;
        let mut open_policy = policy.clone();
        open_policy.min_redeem_willets = 0;
        open_policy.expected_amount = None;
        assert!(evaluate_redemption_poi(&manifest, &zero_amt, &open_policy, T_NOW).is_err());

        let mut low_policy = policy.clone();
        low_policy.min_redeem_willets = 100_001;
        low_policy.expected_amount = None;
        assert!(evaluate_redemption_poi(&manifest, &poi, &low_policy, T_NOW).is_err());

        let mut eq_min_policy = policy.clone();
        eq_min_policy.min_redeem_willets = 100_000;
        eq_min_policy.expected_amount = None;
        assert!(evaluate_redemption_poi(&manifest, &poi, &eq_min_policy, T_NOW).is_ok());

        let mut mismatch_exp = policy.clone();
        mismatch_exp.expected_amount = Some(99_999);
        assert!(evaluate_redemption_poi(&manifest, &poi, &mismatch_exp, T_NOW).is_err());

        // POI/manifest binding mismatches.
        let mut bad_poi = poi.clone();
        bad_poi.asp_id = "other-asp".to_string();
        assert!(evaluate_redemption_poi(&manifest, &bad_poi, &policy, T_NOW).is_err());
        bad_poi = poi.clone();
        bad_poi.asp_epoch += 1;
        assert!(evaluate_redemption_poi(&manifest, &bad_poi, &policy, T_NOW).is_err());
        bad_poi = poi.clone();
        bad_poi.asp_merkle_root[0] ^= 1;
        assert!(evaluate_redemption_poi(&manifest, &bad_poi, &policy, T_NOW).is_err());
        bad_poi = poi.clone();
        bad_poi.asp_pubkey_xonly[0] ^= 1;
        assert!(evaluate_redemption_poi(&manifest, &bad_poi, &policy, T_NOW).is_err());
        bad_poi = poi.clone();
        bad_poi.asset += 1;
        assert!(evaluate_redemption_poi(&manifest, &bad_poi, &policy, T_NOW).is_err());
        bad_poi = poi.clone();
        bad_poi.network = PoiNetwork::Regtest;
        assert!(evaluate_redemption_poi(&manifest, &bad_poi, &policy, T_NOW).is_err());
        bad_poi = poi.clone();
        bad_poi.schema = "mc_poi_v2".to_string();
        assert!(evaluate_redemption_poi(&manifest, &bad_poi, &policy, T_NOW).is_err());

        // Empty or oversized STARK proof rejected.
        bad_poi = poi.clone();
        bad_poi.poi_stark_proof = vec![];
        assert!(evaluate_redemption_poi(&manifest, &bad_poi, &policy, T_NOW).is_err());
        bad_poi = poi;
        bad_poi.poi_stark_proof = vec![0xaa; MAX_STARK_PROOF_BYTES + 1];
        assert!(evaluate_redemption_poi(&manifest, &bad_poi, &policy, T_NOW).is_err());
    }

    #[test]
    fn strict_json_parser_rejects_malformed_and_oversized_inputs() {
        let (_sk, _desk, manifest, poi, _policy) = valid_fixture();
        let m_json = manifest.to_canonical_json().unwrap();
        let p_json = poi.to_canonical_json().unwrap();

        let pk_hex = hex::encode(&manifest.asp_pubkey_xonly);
        let root_hex = hex::encode(&manifest.asp_merkle_root);
        let sig_hex = hex::encode(&manifest.asp_sig);

        let bad_manifests = vec![
            format!("{m_json} trailing"),
            m_json.replace("\"epoch\": 3,", "\"epoch\": 3, \"extra\": \"x\","),
            m_json.replace("\"epoch\": 3,", "\"epoch\": 3, \"epoch\": 3,"),
            m_json.replace("\"epoch\": 3,", ""),
            m_json.replace("\"epoch\": 3,", "\"epoch\": 03,"),
            m_json.replace("\"epoch\": 3,", "\"epoch\": -3,"),
            m_json.replace("\"epoch\": 3,", "\"epoch\": +3,"),
            m_json.replace("\"epoch\": 3,", "\"epoch\": 3.0,"),
            m_json.replace("\"epoch\": 3,", "\"epoch\": 3e1,"),
            m_json.replace("\"epoch\": 3,", "\"epoch\": true,"),
            m_json.replace("\"epoch\": 3,", "\"epoch\": {},"),
            m_json.replace(&format!("\"{}\"", manifest.asp_sig.iter().map(|b| format!("{b:02x}")).collect::<String>()), &format!("\"{}\",", sig_hex)),
            m_json.replace("\"asp_id\": \"asp.mastercoin.test:v1\"", "\"asp_id\": \"bad\\nid\""),
            m_json.replace("\"asp_id\": \"asp.mastercoin.test:v1\"", "\"asp_id\": \"bad\nid\""),
            m_json.replace("\"asp_id\": \"asp.mastercoin.test:v1\"", "\"asp_id\": \"bad id\""),
            m_json.replace("\"asp_id\": \"asp.mastercoin.test:v1\"", &format!("\"asp_id\": \"{}\"", "a".repeat(MAX_ASP_ID_LEN + 1))),
            m_json.replace(&pk_hex, &pk_hex.to_ascii_uppercase()),
            m_json.replace(&root_hex, &root_hex.to_ascii_uppercase()),
            m_json.replace(&sig_hex, &sig_hex.to_ascii_uppercase()),
            m_json.replace("\"network\": \"signet\"", "\"network\": \"mainnet\""),
            m_json.replace("\"schema\": \"mc_asp_v1\"", "\"schema\": \"mc_asp_v9\""),
            m_json.replace(&format!("\"asset\": {}", TEST_ASSET), "\"asset\": 4294967296"),
            m_json.replace(&format!("\"{}\"", hex::encode(&manifest.clean_commitments[1])), &format!("\"{}\",", hex::encode(&manifest.clean_commitments[1]))),
            " ".repeat(MAX_ASP_MANIFEST_BYTES + 1),
        ];
        for (idx, bad) in bad_manifests.iter().enumerate() {
            assert!(
                AssociationSetManifest::from_json(bad).is_err(),
                "bad_manifests[{idx}] must fail"
            );
        }

        let bad_pois = vec![
            p_json.replace("\"mode\": \"unshield\"", "\"mode\": \"shield\""),
            p_json.replace("\"mode\": \"unshield\"", "\"mode\": \"bogus\""),
            p_json.replace("\"poi_stark_proof\": \"5a", "\"poi_stark_proof\": \"5A"),
            p_json.replace(&hex::encode(&poi.poi_stark_proof), "abc"),
            p_json.replace(&hex::encode(&poi.poi_stark_proof), ""),
            p_json.replace(
                &format!(
                    "    \"{}\",\n    \"{}\"\n  ],\n  \"new_commitments\"",
                    hex::encode(&poi.nullifiers[0]),
                    hex::encode(&poi.nullifiers[1])
                ),
                &format!(
                    "    \"{}\"\n  ],\n  \"new_commitments\"",
                    hex::encode(&poi.nullifiers[0])
                ),
            ),
            p_json.replace(&hex::encode(&poi.bound_account.unwrap()), &hex::encode(&poi.bound_account.unwrap()).to_ascii_uppercase()),
            format!("{p_json}[]"),
            " ".repeat(MAX_POI_JSON_BYTES + 1),
        ];
        for (idx, bad) in bad_pois.iter().enumerate() {
            assert!(
                ProofOfInnocence::from_json(bad).is_err(),
                "bad_pois[{idx}] must fail"
            );
        }

        // Array > MAX_ASP_COMMITMENTS rejected before pushing element 65_537.
        let mut huge_arr = String::from("{\"a\":[");
        for i in 0..=MAX_ASP_COMMITMENTS {
            if i > 0 {
                huge_arr.push(',');
            }
            huge_arr.push_str("\"00\"");
        }
        huge_arr.push_str("]}");
        assert!(parse_flat_json_object(
            &huge_arr,
            JsonLimits {
                max_bytes: MAX_ASP_MANIFEST_BYTES,
                max_keys: 16,
                max_key_len: 32,
                max_str_len: 128,
                max_array_len: MAX_ASP_COMMITMENTS,
            },
        )
        .is_err());

        // Bad asp_id direct checks.
        assert!(validate_asp_id("").is_err());
        assert!(validate_asp_id(&"x".repeat(MAX_ASP_ID_LEN + 1)).is_err());
        assert!(validate_asp_id("bad/slash").is_err());
        assert!(validate_asp_id("bad space").is_err());
    }

    #[test]
    fn spent_nullifiers_blocks_replay_and_validates_format() {
        let dir = temp_dir("nf");
        let nf_path = dir.join("spent.txt");
        let nf0 = [0xaa; 32];
        let nf1 = [0xbb; 32];
        let nf2 = [0xcc; 32];
        let nf3 = [0xdd; 32];

        // Missing file loads empty.
        assert!(load_spent_nullifiers(&nf_path).unwrap().is_empty());
        assert!(check_redemption_nullifiers_unused(&nf_path, &[nf0, nf1]).is_ok());

        // Record [nf0, nf1].
        check_and_record_redemption_nullifiers(&nf_path, &[nf0, nf1]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&nf_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "spent_nullifiers file must have mode 0600");
        }

        // Replaying nullifiers[0] or nullifiers[1] in either slot fails closed.
        assert!(check_and_record_redemption_nullifiers(&nf_path, &[nf0, nf2]).is_err());
        assert!(check_and_record_redemption_nullifiers(&nf_path, &[nf2, nf0]).is_err());
        assert!(check_and_record_redemption_nullifiers(&nf_path, &[nf1, nf2]).is_err());
        assert!(check_and_record_redemption_nullifiers(&nf_path, &[nf2, nf1]).is_err());
        assert!(check_and_record_redemption_nullifiers(&nf_path, &[nf2, nf2]).is_err());

        // Verify failed checks did not append nf2.
        let loaded = load_spent_nullifiers(&nf_path).unwrap();
        assert_eq!(loaded.len(), 2);
        assert!(!loaded.contains(&nf2));

        // Fresh pair succeeds even if existing file lacked trailing newline.
        let mut raw = fs::read_to_string(&nf_path).unwrap();
        raw = raw.trim_end().to_string();
        fs::write(&nf_path, raw).unwrap();
        check_and_record_redemption_nullifiers(&nf_path, &[nf2, nf3]).unwrap();
        let loaded = load_spent_nullifiers(&nf_path).unwrap();
        assert_eq!(loaded.len(), 4);

        // Strict format validation rejects malformed files.
        for bad in [
            format!("{}\n", "AA".repeat(32)),
            format!("{}\n", "aa".repeat(31)),
            format!(" {}\n", "aa".repeat(32)),
            format!("{}\n{}\n", "aa".repeat(32), "aa".repeat(32)),
            "not-hex\n".to_string(),
        ] {
            let bad_path = dir.join("bad.txt");
            fs::write(&bad_path, bad).unwrap();
            assert!(load_spent_nullifiers(&bad_path).is_err());
        }

        // Directory refused.
        assert!(load_spent_nullifiers(&dir).is_err());

        // Symlink refused.
        #[cfg(unix)]
        {
            let link_path = dir.join("link.txt");
            std::os::unix::fs::symlink(&nf_path, &link_path).unwrap();
            assert!(load_spent_nullifiers(&link_path).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn subprocess_stark_verifier_enforces_exit_code_and_stdout_prefix() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("subproc");
        let manifest = dir.join("asp.json");
        let poi = dir.join("poi.json");
        let wire = dir.join("wire.mcpt");
        fs::write(&manifest, "{}").unwrap();
        fs::write(&poi, "{}").unwrap();
        fs::write(&wire, "MCPT").unwrap();
        let pk_hex = hex::encode(&[0x1a; 32]);

        let write_stub = |name: &str, script: &str| -> PathBuf {
            let p = dir.join(name);
            fs::write(&p, script).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
            p
        };

        let ok_stub = write_stub(
            "ok.sh",
            "#!/bin/sh\nprintf 'valid mode=unshield asset=1 delta=50 asp_id=a epoch=1\\n'\nexit 0\n",
        );
        assert!(verify_poi_via_sender_bin(
            &ok_stub,
            &manifest,
            &poi,
            &wire,
            &pk_hex,
            PoiNetwork::Signet,
            T_NOW,
        )
        .is_ok());

        let fail_stub = write_stub("fail.sh", "#!/bin/sh\necho 'bad proof' >&2\nexit 1\n");
        let err = verify_poi_via_sender_bin(
            &fail_stub,
            &manifest,
            &poi,
            &wire,
            &pk_hex,
            PoiNetwork::Signet,
            T_NOW,
        )
        .unwrap_err();
        assert!(err.contains("bad proof"), "err={err}");

        let wrong_mode_stub = write_stub(
            "transfer.sh",
            "#!/bin/sh\nprintf 'valid mode=transfer asset=1 delta=0 asp_id=a epoch=1\\n'\nexit 0\n",
        );
        assert!(verify_poi_via_sender_bin(
            &wrong_mode_stub,
            &manifest,
            &poi,
            &wire,
            &pk_hex,
            PoiNetwork::Signet,
            T_NOW,
        )
        .is_err());

        let multiline_stub = write_stub(
            "multi.sh",
            "#!/bin/sh\nprintf 'valid mode=unshield ok\\nspoofed\\n'\nexit 0\n",
        );
        assert!(verify_poi_via_sender_bin(
            &multiline_stub,
            &manifest,
            &poi,
            &wire,
            &pk_hex,
            PoiNetwork::Signet,
            T_NOW,
        )
        .is_err());

        let leading_ws_stub = write_stub(
            "ws.sh",
            "#!/bin/sh\nprintf ' valid mode=unshield ok\\n'\nexit 0\n",
        );
        assert!(verify_poi_via_sender_bin(
            &leading_ws_stub,
            &manifest,
            &poi,
            &wire,
            &pk_hex,
            PoiNetwork::Signet,
            T_NOW,
        )
        .is_err());

        // Missing binary and uppercase pubkey fail closed.
        assert!(verify_poi_via_sender_bin(
            &dir.join("missing-bin"),
            &manifest,
            &poi,
            &wire,
            &pk_hex,
            PoiNetwork::Signet,
            T_NOW,
        )
        .is_err());
        assert!(verify_poi_via_sender_bin(
            &ok_stub,
            &manifest,
            &poi,
            &wire,
            &pk_hex.to_ascii_uppercase(),
            PoiNetwork::Signet,
            T_NOW,
        )
        .is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
