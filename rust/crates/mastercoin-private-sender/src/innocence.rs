//! Client-side Plonky3 STARK Proof-of-Innocence / Privacy Pools (`mc_asp_v1` + `mc_poi_v1`).
//!
//! Reuses the frozen, unmodified `mastercoin-stark` `TransferAir` circuit so an
//! Association Set Provider (ASP) can sign a clean-deposit Poseidon2 `NoteTree`
//! root and users can prove — completely off-chain, without changing L1 consensus
//! or weakening the permissionless pool — that every non-dummy input note spent
//! by an `Unshield` or `Transfer` belongs to that clean association set.
//!
//! Mainnet is refused everywhere (`PRIVATE_TRANSFER` remains off on mainnet).

use std::collections::{BTreeMap, BTreeSet};
#[cfg(test)]
use std::fs;
use std::io::Read;
use std::path::Path;

use mastercoin_ledger_core::{
    LedgerNetwork, PrivateDeltaMode, PrivateProofVerifier, PrivateTransfer,
    PrivateTransferStatement, EMPTY_LEAF, MAX_ENCRYPTED_MEMO_BYTES, MAX_STARK_PROOF_BYTES,
    NOTE_TREE_CAPACITY,
};
use mastercoin_shielded::zeroize::zeroize_bytes;
use mastercoin_stark::digest::StarkDigest;
use mastercoin_stark::{
    prove_private_transfer, verify_stark_proof, InputNoteWitness, NoteTree, OutputNoteWitness,
    Plonky3PrivateVerifier, TransferWitness,
};
use mastercoin_tx::{tagged_hash, validate_compressed_pubkey, verify_bip340_schnorr, SecretKey};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::{hex, Network};

use crate::{fill_os_random, network_name, open_nofollow_read, Prepared, SResult, Wallet};

pub const ASP_SCHEMA_V1: &str = "mc_asp_v1";
pub const POI_SCHEMA_V1: &str = "mc_poi_v1";
pub const ASP_SIGNING_TAG: &str = "MC_ASP_ROOT_V1";
pub const MAX_ASP_ID_LEN: usize = 64;
pub const MAX_ASP_COMMITMENTS: usize = 65_536;
pub const MAX_ASP_MANIFEST_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_POI_JSON_BYTES: usize = 2 * 1024 * 1024;
const MAX_WIF_FILE_BYTES: u64 = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssociationSetManifest {
    pub schema: String,
    pub network: LedgerNetwork,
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofOfInnocence {
    pub schema: String,
    pub network: LedgerNetwork,
    pub asp_id: String,
    pub asp_epoch: u64,
    pub asp_merkle_root: [u8; 32],
    pub asp_pubkey_xonly: [u8; 32],
    pub onchain_merkle_root: [u8; 32],
    pub asset: u32,
    pub mode: PrivateDeltaMode,
    pub delta_amount: u64,
    pub bound_account: Option<[u8; 33]>,
    pub nullifiers: [[u8; 32]; 2],
    pub new_commitments: [[u8; 32]; 2],
    pub poi_stark_proof: Vec<u8>,
}

fn refuse_mainnet(network: LedgerNetwork) -> SResult<()> {
    if network == LedgerNetwork::Mainnet {
        return Err("mainnet refused: PRIVATE_TRANSFER is off on mainnet".into());
    }
    Ok(())
}

/// Strict canonical lowercase network parser for `mc_asp_v1` / `mc_poi_v1` JSON.
/// Rejects `"mainnet"`/`"main"`, legacy `"test"` alias, and mixed/uppercase names.
pub fn parse_canonical_network(s: &str) -> SResult<LedgerNetwork> {
    match s {
        "signet" => Ok(LedgerNetwork::Signet),
        "regtest" => Ok(LedgerNetwork::Regtest),
        "testnet" => Ok(LedgerNetwork::Testnet),
        "mainnet" | "main" => Err("mainnet refused: PRIVATE_TRANSFER is off on mainnet".into()),
        _ => Err(format!(
            "invalid canonical network '{}': expected 'signet', 'regtest', or 'testnet'",
            sanitize_preview(s)
        )),
    }
}

fn sanitize_preview(s: &str) -> String {
    let mut out = String::new();
    for ch in s.chars().take(64) {
        if ch.is_ascii_graphic() || ch == ' ' {
            out.push(ch);
        } else {
            out.extend(ch.escape_default());
        }
    }
    if s.chars().count() > 64 {
        out.push_str("...");
    }
    out
}

pub fn validate_asp_id(asp_id: &str) -> SResult<()> {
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
        return Err("invalid asp_id characters: expected ASCII [A-Za-z0-9._:-]".into());
    }
    Ok(())
}

pub fn build_asp_note_tree(
    network: LedgerNetwork,
    clean_commitments: &[[u8; 32]],
) -> SResult<NoteTree> {
    refuse_mainnet(network)?;
    if clean_commitments.is_empty() {
        return Err("association set must contain at least 1 clean commitment".into());
    }
    if clean_commitments.len() > MAX_ASP_COMMITMENTS
        || clean_commitments.len() as u64 > NOTE_TREE_CAPACITY
    {
        return Err(format!(
            "association set has {} commitments, exceeding cap {MAX_ASP_COMMITMENTS}",
            clean_commitments.len()
        ));
    }
    let mut seen = BTreeSet::new();
    let mut tree = NoteTree::new(network);
    for (idx, cm) in clean_commitments.iter().enumerate() {
        if *cm == EMPTY_LEAF {
            return Err(format!(
                "empty-leaf sentinel forbidden in association set at index {idx}"
            ));
        }
        if !seen.insert(*cm) {
            return Err(format!("duplicate commitment in association set at index {idx}"));
        }
        let digest = StarkDigest::from_bytes(cm)
            .map_err(|e| format!("non-canonical commitment at index {idx}: {e:?}"))?;
        tree.push(digest);
    }
    Ok(tree)
}

pub fn asp_manifest_signing_digest(manifest: &AssociationSetManifest) -> SResult<[u8; 32]> {
    refuse_mainnet(manifest.network)?;
    if manifest.schema != ASP_SCHEMA_V1 {
        return Err(format!(
            "unsupported ASP manifest schema '{}': expected '{ASP_SCHEMA_V1}'",
            sanitize_preview(&manifest.schema)
        ));
    }
    validate_asp_id(&manifest.asp_id)?;
    let asp_id_bytes = manifest.asp_id.as_bytes();
    let asp_id_len = u16::try_from(asp_id_bytes.len())
        .map_err(|_| "asp_id length overflows u16")?;
    let cm_count = u32::try_from(manifest.clean_commitments.len())
        .map_err(|_| "clean_commitments count overflows u32")?;
    let leaves_cap = manifest
        .clean_commitments
        .len()
        .checked_mul(32)
        .ok_or("clean_commitments byte length overflow")?;
    let mut leaves_buf = Vec::with_capacity(leaves_cap);
    for cm in &manifest.clean_commitments {
        leaves_buf.extend_from_slice(cm);
    }
    let leaves_sha256 = sha256(&leaves_buf);

    let mut preimage = Vec::with_capacity(
        9 + 1 + 4 + 2 + asp_id_bytes.len() + 8 + 8 + 8 + 32 + 4 + 32 + 32,
    );
    preimage.extend_from_slice(b"mc_asp_v1");
    preimage.push(manifest.network.tag_byte());
    preimage.extend_from_slice(&manifest.asset.to_be_bytes());
    preimage.extend_from_slice(&asp_id_len.to_be_bytes());
    preimage.extend_from_slice(asp_id_bytes);
    preimage.extend_from_slice(&manifest.epoch.to_be_bytes());
    preimage.extend_from_slice(&manifest.issued_at_unix.to_be_bytes());
    preimage.extend_from_slice(&manifest.expiry_unix.to_be_bytes());
    preimage.extend_from_slice(&manifest.asp_merkle_root);
    preimage.extend_from_slice(&cm_count.to_be_bytes());
    preimage.extend_from_slice(&leaves_sha256);
    preimage.extend_from_slice(&manifest.asp_pubkey_xonly);

    Ok(tagged_hash(ASP_SIGNING_TAG, &preimage))
}

#[allow(clippy::too_many_arguments)]
pub fn sign_asp_manifest(
    network: LedgerNetwork,
    asset: u32,
    asp_id: &str,
    epoch: u64,
    issued_at_unix: u64,
    expiry_unix: u64,
    clean_commitments: Vec<[u8; 32]>,
    asp_sk: &SecretKey,
) -> SResult<AssociationSetManifest> {
    refuse_mainnet(network)?;
    if asp_sk.network == Network::Mainnet {
        return Err("mainnet ASP signing key refused".into());
    }
    if asset == 0 {
        return Err("asset must be >= 1".into());
    }
    validate_asp_id(asp_id)?;
    if epoch == 0 {
        return Err("epoch must be >= 1".into());
    }
    if issued_at_unix == 0 || expiry_unix <= issued_at_unix {
        return Err("invalid ASP manifest time window: require 0 < issued_at < expiry".into());
    }
    let tree = build_asp_note_tree(network, &clean_commitments)?;
    let asp_merkle_root = tree.root().to_bytes();
    let asp_pubkey_xonly = asp_sk.xonly_pubkey();

    let mut manifest = AssociationSetManifest {
        schema: ASP_SCHEMA_V1.to_string(),
        network,
        asset,
        asp_id: asp_id.to_string(),
        epoch,
        issued_at_unix,
        expiry_unix,
        asp_merkle_root,
        clean_commitments,
        asp_pubkey_xonly,
        asp_sig: [0u8; 64],
    };
    let digest = asp_manifest_signing_digest(&manifest)?;
    manifest.asp_sig = asp_sk
        .sign_bip340(&digest)
        .map_err(|e| format!("ASP BIP-340 sign failed: {e}"))?;
    Ok(manifest)
}

pub fn verify_asp_manifest(
    manifest: &AssociationSetManifest,
    expected_network: LedgerNetwork,
    expected_asset: u32,
    expected_asp_pubkey_xonly: &[u8; 32],
    now_unix: u64,
) -> SResult<NoteTree> {
    refuse_mainnet(expected_network)?;
    refuse_mainnet(manifest.network)?;
    if manifest.network != expected_network {
        return Err(format!(
            "ASP manifest network mismatch: got {}, expected {}",
            network_name(manifest.network),
            network_name(expected_network)
        ));
    }
    if manifest.schema != ASP_SCHEMA_V1 {
        return Err(format!(
            "unsupported ASP manifest schema '{}': expected '{ASP_SCHEMA_V1}'",
            sanitize_preview(&manifest.schema)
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
        return Err("ASP manifest epoch must be >= 1".into());
    }
    if manifest.issued_at_unix == 0 || manifest.expiry_unix <= manifest.issued_at_unix {
        return Err("invalid ASP manifest time window: require 0 < issued_at < expiry".into());
    }
    if manifest.asp_pubkey_xonly != *expected_asp_pubkey_xonly {
        return Err("ASP manifest pubkey does not match pinned ASP pubkey".into());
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
    if manifest.clean_commitments.is_empty()
        || manifest.clean_commitments.len() > MAX_ASP_COMMITMENTS
        || manifest.clean_commitments.len() as u64 > NOTE_TREE_CAPACITY
    {
        return Err(format!(
            "association set commitment count {} out of bounds (1..={MAX_ASP_COMMITMENTS})",
            manifest.clean_commitments.len()
        ));
    }
    StarkDigest::from_bytes(&manifest.asp_merkle_root)
        .map_err(|e| format!("non-canonical asp_merkle_root: {e:?}"))?;

    // Verify the BIP-340 signature BEFORE running up to 65,535 Poseidon2 permutations
    // so unauthenticated forged manifests fail in microseconds.
    let digest = asp_manifest_signing_digest(manifest)?;
    let ok = verify_bip340_schnorr(&manifest.asp_pubkey_xonly, &digest, &manifest.asp_sig)
        .map_err(|e| format!("ASP BIP-340 verify error: {e}"))?;
    if !ok {
        return Err("invalid ASP manifest BIP-340 signature".into());
    }

    let tree = build_asp_note_tree(expected_network, &manifest.clean_commitments)?;
    if tree.root().to_bytes() != manifest.asp_merkle_root {
        return Err("ASP manifest merkle root does not match clean_commitments".into());
    }
    Ok(tree)
}

#[allow(clippy::too_many_arguments)]
pub fn prepare_spend_with_poi(
    wallet: &Wallet,
    mode: PrivateDeltaMode,
    asset: u32,
    amount: u64,
    to_pk: Option<StarkDigest>,
    unshield_to: Option<[u8; 33]>,
    asp: &AssociationSetManifest,
    expected_asp_pubkey_xonly: &[u8; 32],
    now_unix: u64,
) -> SResult<(Prepared, ProofOfInnocence)> {
    refuse_mainnet(wallet.network)?;
    if mode == PrivateDeltaMode::Shield {
        return Err("Proof-of-Innocence is only valid for Unshield or Transfer, not Shield".into());
    }
    let asp_tree = verify_asp_manifest(
        asp,
        wallet.network,
        asset,
        expected_asp_pubkey_xonly,
        now_unix,
    )?;

    let mut cm_to_asp_leaf: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    let mut allowed: BTreeSet<[u8; 32]> = BTreeSet::new();
    for (idx, cm) in asp.clean_commitments.iter().enumerate() {
        cm_to_asp_leaf.insert(*cm, idx);
        allowed.insert(*cm);
    }

    let clean_indices = wallet.select_in_set(asset, amount, &allowed)?;
    let (prepared, onchain_witness) = wallet.prepare_with_inputs_and_witness(
        mode,
        asset,
        amount,
        to_pk,
        unshield_to,
        Some(&clean_indices),
    )?;

    let my_pk = wallet.stark_keypair().1;
    let map_input = |inp: &InputNoteWitness| -> SResult<InputNoteWitness> {
        if inp.is_dummy {
            return Ok(inp.clone());
        }
        let cm = OutputNoteWitness {
            amount: inp.amount,
            pk_hash: my_pk,
            salt: inp.salt,
        }
        .commitment(wallet.network, asset)
        .to_bytes();
        let asp_leaf = *cm_to_asp_leaf
            .get(&cm)
            .ok_or("selected input note missing from association set")?;
        let (path_bits, siblings) = asp_tree.path(asp_leaf);
        Ok(InputNoteWitness {
            is_dummy: false,
            amount: inp.amount,
            secret_key: inp.secret_key,
            salt: inp.salt,
            path_bits,
            siblings,
        })
    };

    let poi_witness = TransferWitness {
        inputs: [
            map_input(&onchain_witness.inputs[0])?,
            map_input(&onchain_witness.inputs[1])?,
        ],
        outputs: onchain_witness.outputs,
    };

    let (poi_stmt, poi_proof) = prove_private_transfer(
        wallet.network,
        asset,
        mode,
        prepared.pt.statement.delta_amount,
        prepared.pt.statement.bound_account,
        asp.asp_merkle_root,
        &poi_witness,
    )
    .map_err(|e| format!("POI proving failed: {e:?}"))?;

    if poi_stmt.nullifiers != prepared.pt.statement.nullifiers
        || poi_stmt.new_commitments != prepared.pt.statement.new_commitments
    {
        return Err("internal error: POI statement diverged from on-chain statement".into());
    }

    let poi = ProofOfInnocence {
        schema: POI_SCHEMA_V1.to_string(),
        network: wallet.network,
        asp_id: asp.asp_id.clone(),
        asp_epoch: asp.epoch,
        asp_merkle_root: asp.asp_merkle_root,
        asp_pubkey_xonly: asp.asp_pubkey_xonly,
        onchain_merkle_root: prepared.pt.statement.merkle_root,
        asset: prepared.pt.statement.asset,
        mode: prepared.pt.statement.mode,
        delta_amount: prepared.pt.statement.delta_amount,
        bound_account: prepared.pt.statement.bound_account,
        nullifiers: prepared.pt.statement.nullifiers,
        new_commitments: prepared.pt.statement.new_commitments,
        poi_stark_proof: poi_proof,
    };

    verify_proof_of_innocence_fields(
        wallet.network,
        asp,
        &prepared.pt.statement,
        &poi,
    )?;

    Ok((prepared, poi))
}

fn verify_proof_of_innocence_fields(
    expected_network: LedgerNetwork,
    asp_manifest: &AssociationSetManifest,
    onchain_statement: &PrivateTransferStatement,
    poi: &ProofOfInnocence,
) -> SResult<()> {
    if poi.schema != POI_SCHEMA_V1 {
        return Err(format!(
            "unsupported POI schema '{}': expected '{POI_SCHEMA_V1}'",
            sanitize_preview(&poi.schema)
        ));
    }
    refuse_mainnet(poi.network)?;
    if poi.network != expected_network {
        return Err(format!(
            "POI network mismatch: got {}, expected {}",
            network_name(poi.network),
            network_name(expected_network)
        ));
    }
    if onchain_statement.mode == PrivateDeltaMode::Shield || poi.mode == PrivateDeltaMode::Shield {
        return Err("Shield statements cannot carry Proof-of-Innocence".into());
    }
    if poi.asp_id != asp_manifest.asp_id {
        return Err("POI asp_id does not match ASP manifest".into());
    }
    if poi.asp_epoch != asp_manifest.epoch {
        return Err("POI asp_epoch does not match ASP manifest".into());
    }
    if poi.asp_merkle_root != asp_manifest.asp_merkle_root {
        return Err("POI asp_merkle_root does not match ASP manifest".into());
    }
    if poi.asp_pubkey_xonly != asp_manifest.asp_pubkey_xonly {
        return Err("POI asp_pubkey_xonly does not match ASP manifest".into());
    }
    if poi.onchain_merkle_root != onchain_statement.merkle_root {
        return Err("POI onchain_merkle_root does not match on-chain statement".into());
    }
    if poi.asset != onchain_statement.asset {
        return Err("POI asset does not match on-chain statement".into());
    }
    if poi.mode != onchain_statement.mode {
        return Err("POI mode does not match on-chain statement".into());
    }
    if poi.delta_amount != onchain_statement.delta_amount {
        return Err("POI delta_amount does not match on-chain statement".into());
    }
    if poi.bound_account != onchain_statement.bound_account {
        return Err("POI bound_account does not match on-chain statement".into());
    }
    if poi.nullifiers != onchain_statement.nullifiers {
        return Err("POI nullifiers do not match on-chain statement".into());
    }
    if poi.new_commitments != onchain_statement.new_commitments {
        return Err("POI new_commitments do not match on-chain statement".into());
    }
    if poi.poi_stark_proof.is_empty() || poi.poi_stark_proof.len() > MAX_STARK_PROOF_BYTES {
        return Err(format!(
            "POI STARK proof length {} out of bounds (1..={MAX_STARK_PROOF_BYTES})",
            poi.poi_stark_proof.len()
        ));
    }

    let poi_statement = PrivateTransferStatement {
        asset: onchain_statement.asset,
        mode: onchain_statement.mode,
        delta_amount: onchain_statement.delta_amount,
        bound_account: onchain_statement.bound_account,
        merkle_root: asp_manifest.asp_merkle_root,
        nullifiers: onchain_statement.nullifiers,
        new_commitments: onchain_statement.new_commitments,
    };
    verify_stark_proof(expected_network, &poi_statement, &poi.poi_stark_proof)
        .map_err(|e| format!("POI STARK verification failed: {e:?}"))
}

pub fn verify_proof_of_innocence(
    expected_network: LedgerNetwork,
    asp_manifest: &AssociationSetManifest,
    expected_asp_pubkey_xonly: &[u8; 32],
    onchain_statement: &PrivateTransferStatement,
    poi: &ProofOfInnocence,
    now_unix: u64,
) -> SResult<()> {
    refuse_mainnet(expected_network)?;
    let _tree = verify_asp_manifest(
        asp_manifest,
        expected_network,
        onchain_statement.asset,
        expected_asp_pubkey_xonly,
        now_unix,
    )?;
    verify_proof_of_innocence_fields(expected_network, asp_manifest, onchain_statement, poi)
}

pub fn verify_proof_of_innocence_against_transfer(
    expected_network: LedgerNetwork,
    asp_manifest: &AssociationSetManifest,
    expected_asp_pubkey_xonly: &[u8; 32],
    onchain_transfer: &PrivateTransfer,
    poi: &ProofOfInnocence,
    now_unix: u64,
) -> SResult<()> {
    refuse_mainnet(expected_network)?;
    let st = &onchain_transfer.statement;
    if st.mode == PrivateDeltaMode::Shield {
        return Err("Shield statements cannot carry Proof-of-Innocence".into());
    }
    if onchain_transfer.shield_auth.is_some() {
        return Err("non-Shield transfer must not carry shield_auth".into());
    }
    if onchain_transfer.encrypted_memos.len() > MAX_ENCRYPTED_MEMO_BYTES {
        return Err(format!(
            "encrypted_memos length {} exceeds cap {MAX_ENCRYPTED_MEMO_BYTES}",
            onchain_transfer.encrypted_memos.len()
        ));
    }
    if st.mode == PrivateDeltaMode::Unshield {
        if st.delta_amount > i64::MAX as u64 {
            return Err("Unshield delta_amount exceeds MAX_INT_8_BYTES".into());
        }
        let to = st
            .bound_account
            .ok_or("Unshield statement missing bound_account")?;
        validate_compressed_pubkey(&to)
            .map_err(|_| "Unshield bound_account is not a valid compressed secp256k1 pubkey")?;
    }
    verify_stark_proof(expected_network, st, &onchain_transfer.stark_proof)
        .map_err(|e| format!("on-chain transfer STARK verification failed: {e:?}"))?;
    verify_proof_of_innocence(
        expected_network,
        asp_manifest,
        expected_asp_pubkey_xonly,
        st,
        poi,
        now_unix,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn asp_admit_spend(
    current_manifest: &AssociationSetManifest,
    asp_sk: &SecretKey,
    onchain_transfer: &PrivateTransfer,
    poi: &ProofOfInnocence,
    new_issued_at_unix: u64,
    new_expiry_unix: u64,
    now_unix: u64,
) -> SResult<AssociationSetManifest> {
    if asp_sk.network == Network::Mainnet {
        return Err("mainnet ASP signing key refused".into());
    }
    refuse_mainnet(current_manifest.network)?;
    let asp_pubkey = asp_sk.xonly_pubkey();
    verify_proof_of_innocence_against_transfer(
        current_manifest.network,
        current_manifest,
        &asp_pubkey,
        onchain_transfer,
        poi,
        now_unix,
    )?;
    if new_issued_at_unix < current_manifest.issued_at_unix
        || new_expiry_unix <= new_issued_at_unix
        || new_expiry_unix < now_unix
    {
        return Err(
            "invalid renewed ASP manifest time window: require new_issued_at >= current issued_at, new_expiry > new_issued_at, and new_expiry >= now"
                .into(),
        );
    }
    if onchain_transfer.statement.mode == PrivateDeltaMode::Unshield {
        let verifier = Plonky3PrivateVerifier;
        let expected0 = verifier
            .terminal_drain_zero_commitment(
                current_manifest.network,
                onchain_transfer.statement.asset,
                &onchain_transfer.statement.nullifiers[0],
            )
            .map_err(|e| format!("terminal-drain commitment check failed: {e:?}"))?;
        let expected1 = verifier
            .terminal_drain_zero_commitment(
                current_manifest.network,
                onchain_transfer.statement.asset,
                &onchain_transfer.statement.nullifiers[1],
            )
            .map_err(|e| format!("terminal-drain commitment check failed: {e:?}"))?;
        if onchain_transfer.statement.new_commitments == [expected0, expected1] {
            return Err(
                "terminal-drain Unshield produces deterministic tombstone commitments and cannot be admitted into an association set"
                    .into(),
            );
        }
    }
    let next_epoch = current_manifest
        .epoch
        .checked_add(1)
        .ok_or("ASP epoch overflow")?;

    let mut seen: BTreeSet<[u8; 32]> = current_manifest.clean_commitments.iter().copied().collect();
    let mut updated = current_manifest.clean_commitments.clone();
    let mut added = 0usize;
    for cm in &onchain_transfer.statement.new_commitments {
        if *cm == EMPTY_LEAF {
            return Err("empty-leaf sentinel commitment cannot be admitted".into());
        }
        StarkDigest::from_bytes(cm)
            .map_err(|e| format!("non-canonical output commitment in transfer: {e:?}"))?;
        if seen.insert(*cm) {
            updated.push(*cm);
            added += 1;
        }
    }
    if added == 0 {
        return Err("all output commitments are already admitted in this association set".into());
    }
    if updated.len() > MAX_ASP_COMMITMENTS {
        return Err(format!(
            "updated association set has {} commitments, exceeding cap {MAX_ASP_COMMITMENTS}",
            updated.len()
        ));
    }

    sign_asp_manifest(
        current_manifest.network,
        current_manifest.asset,
        &current_manifest.asp_id,
        next_epoch,
        new_issued_at_unix,
        new_expiry_unix,
        updated,
        asp_sk,
    )
}

pub fn generate_asp_key(network: LedgerNetwork) -> SResult<SecretKey> {
    refuse_mainnet(network)?;
    let mut buf = [0u8; 32];
    for _ in 0..256 {
        fill_os_random(&mut buf);
        let res = SecretKey::from_bytes(buf, Network::Testnet);
        zeroize_bytes(&mut buf);
        if let Ok(sk) = res {
            return Ok(sk);
        }
    }
    Err("could not generate valid ASP secp256k1 key".into())
}

pub fn load_asp_wif_file(path: &Path) -> SResult<SecretKey> {
    let f = open_nofollow_read(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = f
            .metadata()
            .map_err(|e| format!("stat ASP WIF file: {e}"))?
            .permissions()
            .mode()
            & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "ASP WIF file permissions {mode:04o} are too broad: require owner-only (e.g. 0600)"
            ));
        }
    }
    let mut raw = Vec::new();
    f.take(MAX_WIF_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read ASP WIF file: {e}"))?;
    if raw.is_empty() || raw.len() as u64 > MAX_WIF_FILE_BYTES {
        zeroize_bytes(&mut raw);
        return Err("invalid ASP WIF file size".into());
    }
    let res = (|| -> SResult<SecretKey> {
        let s = std::str::from_utf8(&raw).map_err(|_| "ASP WIF file is not valid UTF-8")?;
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err("ASP WIF file is empty".into());
        }
        // Redact inner base58 error details so invalid characters from a secret file never echo.
        let sk = SecretKey::from_wif(trimmed).map_err(|_| "invalid ASP WIF".to_string())?;
        if sk.network == Network::Mainnet {
            return Err("mainnet ASP WIF refused: PRIVATE_TRANSFER is off on mainnet".into());
        }
        Ok(sk)
    })();
    zeroize_bytes(&mut raw);
    res
}

// --- Zero-dependency strict canonical flat JSON codec ---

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

fn parse_json_str(bytes: &[u8], pos: &mut usize, max_len: usize) -> SResult<String> {
    if bytes.get(*pos) != Some(&b'"') {
        return Err("expected JSON string".into());
    }
    *pos += 1;
    let start = *pos;
    while *pos < bytes.len() {
        let b = bytes[*pos];
        if b == b'"' {
            let s = std::str::from_utf8(&bytes[start..*pos])
                .map_err(|_| "JSON string is not valid UTF-8")?
                .to_string();
            *pos += 1;
            return Ok(s);
        }
        if b == b'\\' {
            return Err("backslash escapes are forbidden in canonical flat JSON".into());
        }
        if b < 0x20 || b == 0x7f {
            return Err("control characters are forbidden in JSON strings".into());
        }
        if b == 0xc2 && matches!(bytes.get(*pos + 1), Some(0x80..=0x9f)) {
            return Err("Unicode C1 control characters are forbidden in JSON strings".into());
        }
        if *pos - start >= max_len {
            return Err(format!("JSON string length exceeds cap {max_len}"));
        }
        *pos += 1;
    }
    Err("unterminated JSON string".into())
}

fn parse_json_u64(bytes: &[u8], pos: &mut usize) -> SResult<u64> {
    let start = *pos;
    if bytes.get(*pos) == Some(&b'-') {
        return Err("negative integers are forbidden".into());
    }
    while *pos < bytes.len() && bytes[*pos].is_ascii_digit() {
        *pos += 1;
    }
    if *pos == start {
        return Err("expected unsigned integer".into());
    }
    let slice = &bytes[start..*pos];
    if slice.len() > 1 && slice[0] == b'0' {
        return Err("leading zeros are forbidden in JSON integers".into());
    }
    if let Some(&next) = bytes.get(*pos) {
        if matches!(next, b'.' | b'e' | b'E') {
            return Err("floating-point numbers are forbidden".into());
        }
    }
    let s = std::str::from_utf8(slice).map_err(|_| "bad integer bytes")?;
    s.parse::<u64>().map_err(|_| "integer overflows u64".into())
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
) -> SResult<BTreeMap<String, JsonVal>> {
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
        return Err("expected JSON object".into());
    }
    pos += 1;
    let mut map = BTreeMap::new();
    skip_ws(bytes, &mut pos);
    if bytes.get(pos) == Some(&b'}') {
        pos += 1;
        skip_ws(bytes, &mut pos);
        if pos != bytes.len() {
            return Err("trailing bytes after JSON object".into());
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
            return Err(format!("duplicate JSON key '{}'", sanitize_preview(&key)));
        }
        skip_ws(bytes, &mut pos);
        if bytes.get(pos) != Some(&b':') {
            return Err(format!("expected ':' after key '{}'", sanitize_preview(&key)));
        }
        pos += 1;
        skip_ws(bytes, &mut pos);
        let val = match bytes.get(pos) {
            Some(b'"') => JsonVal::Str(parse_json_str(bytes, &mut pos, limits.max_str_len)?),
            Some(b'n') => {
                if bytes.get(pos..pos + 4) != Some(b"null") {
                    return Err("invalid literal in JSON".into());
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
                            _ => return Err("expected ',' or ']' in JSON string array".into()),
                        }
                    }
                }
                JsonVal::StrArray(arr)
            }
            Some(b) if b.is_ascii_digit() || *b == b'-' => JsonVal::Num(parse_json_u64(bytes, &mut pos)?),
            _ => {
                return Err(format!(
                    "unsupported JSON value for key '{}'",
                    sanitize_preview(&key)
                ))
            }
        };
        map.insert(key, val);
        skip_ws(bytes, &mut pos);
        match bytes.get(pos) {
            Some(b',') => pos += 1,
            Some(b'}') => {
                pos += 1;
                break;
            }
            _ => return Err("expected ',' or '}' in JSON object".into()),
        }
    }
    skip_ws(bytes, &mut pos);
    if pos != bytes.len() {
        return Err("trailing bytes after JSON object".into());
    }
    Ok(map)
}

fn req_str(map: &mut BTreeMap<String, JsonVal>, key: &str) -> SResult<String> {
    match map.remove(key) {
        Some(JsonVal::Str(s)) => Ok(s),
        Some(_) => Err(format!("field '{key}' must be a string")),
        None => Err(format!("missing required field '{key}'")),
    }
}

fn req_u64(map: &mut BTreeMap<String, JsonVal>, key: &str) -> SResult<u64> {
    match map.remove(key) {
        Some(JsonVal::Num(n)) => Ok(n),
        Some(_) => Err(format!("field '{key}' must be an unsigned integer")),
        None => Err(format!("missing required field '{key}'")),
    }
}

fn req_u32(map: &mut BTreeMap<String, JsonVal>, key: &str) -> SResult<u32> {
    let n = req_u64(map, key)?;
    u32::try_from(n).map_err(|_| format!("field '{key}' overflows u32"))
}

fn req_str_array(map: &mut BTreeMap<String, JsonVal>, key: &str) -> SResult<Vec<String>> {
    match map.remove(key) {
        Some(JsonVal::StrArray(a)) => Ok(a),
        Some(_) => Err(format!("field '{key}' must be a string array")),
        None => Err(format!("missing required field '{key}'")),
    }
}

fn req_opt_str(map: &mut BTreeMap<String, JsonVal>, key: &str) -> SResult<Option<String>> {
    match map.remove(key) {
        Some(JsonVal::Null) => Ok(None),
        Some(JsonVal::Str(s)) => Ok(Some(s)),
        Some(_) => Err(format!("field '{key}' must be a string or null")),
        None => Err(format!("missing required field '{key}'")),
    }
}

fn ensure_no_extra_keys(map: &BTreeMap<String, JsonVal>) -> SResult<()> {
    if let Some(k) = map.keys().next() {
        return Err(format!("unknown JSON field '{}'", sanitize_preview(k)));
    }
    Ok(())
}

fn parse_lower_hex_vec(s: &str, label: &str) -> SResult<Vec<u8>> {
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

fn parse_lower_hex_fixed<const N: usize>(s: &str, label: &str) -> SResult<[u8; N]> {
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

fn mode_to_str(mode: PrivateDeltaMode) -> SResult<&'static str> {
    match mode {
        PrivateDeltaMode::Unshield => Ok("unshield"),
        PrivateDeltaMode::Transfer => Ok("transfer"),
        PrivateDeltaMode::Shield => Err("Shield mode cannot be serialized in mc_poi_v1".into()),
    }
}

fn parse_poi_mode(s: &str) -> SResult<PrivateDeltaMode> {
    match s {
        "unshield" => Ok(PrivateDeltaMode::Unshield),
        "transfer" => Ok(PrivateDeltaMode::Transfer),
        other => Err(format!(
            "invalid POI mode '{other}': expected 'unshield' or 'transfer'"
        )),
    }
}

impl AssociationSetManifest {
    pub fn to_canonical_json(&self) -> SResult<String> {
        refuse_mainnet(self.network)?;
        if self.schema != ASP_SCHEMA_V1 {
            return Err(format!("invalid ASP schema '{}'", self.schema));
        }
        validate_asp_id(&self.asp_id)?;
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str(&format!("  \"schema\": \"{}\",\n", self.schema));
        out.push_str(&format!("  \"network\": \"{}\",\n", network_name(self.network)));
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

    pub fn from_json(input: &str) -> SResult<Self> {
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
                "unsupported ASP manifest schema '{}': expected '{ASP_SCHEMA_V1}'",
                sanitize_preview(&schema)
            ));
        }
        let network = parse_canonical_network(&req_str(&mut map, "network")?)?;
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
    pub fn to_canonical_json(&self) -> SResult<String> {
        refuse_mainnet(self.network)?;
        if self.schema != POI_SCHEMA_V1 {
            return Err(format!("invalid POI schema '{}'", sanitize_preview(&self.schema)));
        }
        validate_asp_id(&self.asp_id)?;
        let mode_s = mode_to_str(self.mode)?;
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
            network_name(self.network),
            self.asp_id,
            self.asp_epoch,
            hex::encode(&self.asp_merkle_root),
            hex::encode(&self.asp_pubkey_xonly),
            hex::encode(&self.onchain_merkle_root),
            self.asset,
            mode_s,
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

    pub fn from_json(input: &str) -> SResult<Self> {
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
                "unsupported POI schema '{}': expected '{POI_SCHEMA_V1}'",
                sanitize_preview(&schema)
            ));
        }
        let network = parse_canonical_network(&req_str(&mut map, "network")?)?;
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
            return Err("field 'nullifiers' must contain exactly 2 entries".into());
        }
        let nullifiers = [
            parse_lower_hex_fixed::<32>(&raw_nfs[0], "nullifiers[0]")?,
            parse_lower_hex_fixed::<32>(&raw_nfs[1], "nullifiers[1]")?,
        ];
        let raw_cms = req_str_array(&mut map, "new_commitments")?;
        if raw_cms.len() != 2 {
            return Err("field 'new_commitments' must contain exactly 2 entries".into());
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
    use crate::write_secret_file;

    const TEST_ASSET: u32 = 2_147_483_651;
    const T0: u64 = 1_767_300_000;
    const T_NOW: u64 = 1_767_300_100;
    const T_EXP: u64 = 1_767_386_400;

    fn test_wallet(seed_byte: u8) -> Wallet {
        Wallet::from_seed(LedgerNetwork::Signet, [seed_byte; 32])
    }

    fn test_asp_key(byte: u8) -> SecretKey {
        SecretKey::from_bytes([byte; 32], Network::Testnet).expect("valid test ASP key")
    }

    fn sync_global_leaves(wallets: &mut [&mut Wallet], cms: &[[u8; 32]; 2]) {
        for w in wallets.iter_mut() {
            w.leaves.extend_from_slice(cms);
        }
    }

    #[test]
    fn constants_within_note_tree_capacity() {
        assert!((MAX_ASP_COMMITMENTS as u64) <= NOTE_TREE_CAPACITY);
    }

    #[test]
    fn e2e_honest_shield_asp_unshield_poi_verifies() {
        let mut alice = test_wallet(0x11);
        let asp_sk = test_asp_key(0x22);
        let asp_pk = asp_sk.xonly_pubkey();

        let shield = alice.prepare_shield(TEST_ASSET, 100_000, None).unwrap();
        let alice_cm = shield.pt.statement.new_commitments[0];
        alice.apply_prepared(&shield);

        let asp_v1 = sign_asp_manifest(
            LedgerNetwork::Signet,
            TEST_ASSET,
            "asp.mastercoin.test:v1",
            1,
            T0,
            T_EXP,
            vec![alice_cm],
            &asp_sk,
        )
        .unwrap();
        let json = asp_v1.to_canonical_json().unwrap();
        let parsed_asp = AssociationSetManifest::from_json(&json).unwrap();
        assert_eq!(parsed_asp, asp_v1);

        let desk_pk = test_asp_key(0x33).compressed_pubkey();
        let (unshield, poi) = alice
            .prepare_unshield_with_poi(TEST_ASSET, 100_000, desk_pk, &parsed_asp, &asp_pk, T_NOW)
            .unwrap();
        assert_ne!(unshield.pt.statement.merkle_root, parsed_asp.asp_merkle_root);
        let poi_json = poi.to_canonical_json().unwrap();
        let parsed_poi = ProofOfInnocence::from_json(&poi_json).unwrap();
        assert_eq!(parsed_poi, poi);

        verify_proof_of_innocence_against_transfer(
            LedgerNetwork::Signet,
            &parsed_asp,
            &asp_pk,
            &unshield.pt,
            &parsed_poi,
            T_NOW,
        )
        .expect("honest POI must verify");
    }

    #[test]
    fn e2e_multihop_transfer_asp_renewal_and_unlinkable_bob_unshield() {
        let mut alice = test_wallet(0x12);
        let mut bob = test_wallet(0x13);
        let asp_sk = test_asp_key(0x23);
        let asp_pk = asp_sk.xonly_pubkey();

        // Alice shields clean funds; Hacker shields tainted funds into the same global pool.
        let s_alice = alice.prepare_shield(TEST_ASSET, 100_000, None).unwrap();
        let alice_cm = s_alice.pt.statement.new_commitments[0];
        alice.apply_prepared(&s_alice);
        bob.leaves.extend_from_slice(&s_alice.pt.statement.new_commitments);

        let mut hacker = test_wallet(0x99);
        hacker.leaves = alice.leaves.clone();
        let s_hacker = hacker.prepare_shield(TEST_ASSET, 50_000, None).unwrap();
        hacker.apply_prepared(&s_hacker);
        sync_global_leaves(
            &mut [&mut alice, &mut bob],
            &s_hacker.pt.statement.new_commitments,
        );

        let asp_v1 = sign_asp_manifest(
            LedgerNetwork::Signet,
            TEST_ASSET,
            "asp-renewal-test",
            1,
            T0,
            T_EXP,
            vec![alice_cm],
            &asp_sk,
        )
        .unwrap();

        // Alice privately transfers 60_000 to Bob with POI against asp_v1.
        let (t1, poi_t1) = alice
            .prepare_transfer_with_poi(
                TEST_ASSET,
                60_000,
                bob.stark_keypair().1,
                &asp_v1,
                &asp_pk,
                T_NOW,
            )
            .unwrap();
        let pkt = alice.packet(&t1).unwrap();
        alice.apply_prepared(&t1);
        bob.import_packet(&pkt).unwrap();

        // ASP verifies T1's POI and admits T1's outputs into asp_v2.
        let asp_v2 = asp_admit_spend(&asp_v1, &asp_sk, &t1.pt, &poi_t1, T_NOW, T_EXP + 60, T_NOW)
            .expect("ASP admits clean transfer");
        assert_eq!(asp_v2.epoch, 2);
        assert_eq!(asp_v2.clean_commitments.len(), 3);

        // Both output commitments of T1 are now admitted inside asp_v2.
        assert!(asp_v2.clean_commitments.contains(&t1.pt.statement.new_commitments[0]));
        assert!(asp_v2.clean_commitments.contains(&t1.pt.statement.new_commitments[1]));

        // Replaying T1 with poi_t1 against asp_v2 must fail closed (epoch/root mismatch).
        let replay_err =
            asp_admit_spend(&asp_v2, &asp_sk, &t1.pt, &poi_t1, T_NOW, T_EXP + 120, T_NOW)
                .unwrap_err();
        assert!(
            replay_err.contains("already admitted") || replay_err.contains("asp_epoch"),
            "unexpected replay err: {replay_err}"
        );

        // Bob unshields directly against asp_v2 in ONE STARK proof with zero link to Alice.
        let desk_pk = test_asp_key(0x44).compressed_pubkey();
        let (bob_exit, bob_poi) = bob
            .prepare_unshield_with_poi(TEST_ASSET, 60_000, desk_pk, &asp_v2, &asp_pk, T_NOW)
            .unwrap();
        verify_proof_of_innocence_against_transfer(
            LedgerNetwork::Signet,
            &asp_v2,
            &asp_pk,
            &bob_exit.pt,
            &bob_poi,
            T_NOW,
        )
        .expect("Bob's renewed POI must verify");
    }

    #[test]
    fn e2e_partial_unshield_change_admitted_for_subsequent_exit() {
        let mut alice = test_wallet(0x14);
        let asp_sk = test_asp_key(0x24);
        let asp_pk = asp_sk.xonly_pubkey();
        let desk_pk = test_asp_key(0x34).compressed_pubkey();

        let s = alice.prepare_shield(TEST_ASSET, 100_000, None).unwrap();
        let cm0 = s.pt.statement.new_commitments[0];
        alice.apply_prepared(&s);

        let asp_v1 = sign_asp_manifest(
            LedgerNetwork::Signet,
            TEST_ASSET,
            "asp-partial-exit",
            1,
            T0,
            T_EXP,
            vec![cm0],
            &asp_sk,
        )
        .unwrap();

        let (exit1, poi1) = alice
            .prepare_unshield_with_poi(TEST_ASSET, 40_000, desk_pk, &asp_v1, &asp_pk, T_NOW)
            .unwrap();
        alice.apply_prepared(&exit1);

        let asp_v2 = asp_admit_spend(&asp_v1, &asp_sk, &exit1.pt, &poi1, T_NOW, T_EXP + 60, T_NOW)
            .expect("ASP admits partial-unshield change note");
        assert_eq!(asp_v2.epoch, 2);

        let (exit2, poi2) = alice
            .prepare_unshield_with_poi(TEST_ASSET, 60_000, desk_pk, &asp_v2, &asp_pk, T_NOW)
            .unwrap();
        verify_proof_of_innocence_against_transfer(
            LedgerNetwork::Signet,
            &asp_v2,
            &asp_pk,
            &exit2.pt,
            &poi2,
            T_NOW,
        )
        .expect("subsequent exit of admitted change note must verify");
    }

    #[test]
    fn attack_tainted_bad_apple_cannot_prove_or_replay_onchain_proof() {
        let mut alice = test_wallet(0x21);
        let mut hacker = test_wallet(0x91);
        let asp_sk = test_asp_key(0x25);
        let asp_pk = asp_sk.xonly_pubkey();
        let desk_pk = test_asp_key(0x35).compressed_pubkey();

        let s_alice = alice.prepare_shield(TEST_ASSET, 100_000, None).unwrap();
        let alice_cm = s_alice.pt.statement.new_commitments[0];
        alice.apply_prepared(&s_alice);
        hacker.leaves = alice.leaves.clone();

        let s_hacker = hacker.prepare_shield(TEST_ASSET, 80_000, None).unwrap();
        hacker.apply_prepared(&s_hacker);
        sync_global_leaves(&mut [&mut alice], &s_hacker.pt.statement.new_commitments);

        let asp_v1 = sign_asp_manifest(
            LedgerNetwork::Signet,
            TEST_ASSET,
            "asp-bad-apple",
            1,
            T0,
            T_EXP,
            vec![alice_cm],
            &asp_sk,
        )
        .unwrap();

        // Hacker cannot generate a POI.
        let err = hacker
            .prepare_unshield_with_poi(TEST_ASSET, 80_000, desk_pk, &asp_v1, &asp_pk, T_NOW)
            .err()
            .expect("tainted note must be rejected");
        assert!(err.contains("insufficient 2-note association-set balance"), "err={err}");

        // Hacker performs a permissionless L1 unshield (still allowed by L1 pool).
        let hacker_exit = hacker.prepare_unshield(TEST_ASSET, 80_000, desk_pk).unwrap();

        // Attack 1: Hacker replays their valid on-chain STARK proof as poi_stark_proof.
        let fake_poi_replay = ProofOfInnocence {
            schema: POI_SCHEMA_V1.to_string(),
            network: LedgerNetwork::Signet,
            asp_id: asp_v1.asp_id.clone(),
            asp_epoch: asp_v1.epoch,
            asp_merkle_root: asp_v1.asp_merkle_root,
            asp_pubkey_xonly: asp_v1.asp_pubkey_xonly,
            onchain_merkle_root: hacker_exit.pt.statement.merkle_root,
            asset: TEST_ASSET,
            mode: PrivateDeltaMode::Unshield,
            delta_amount: 80_000,
            bound_account: Some(desk_pk),
            nullifiers: hacker_exit.pt.statement.nullifiers,
            new_commitments: hacker_exit.pt.statement.new_commitments,
            poi_stark_proof: hacker_exit.pt.stark_proof.clone(),
        };
        assert!(verify_proof_of_innocence_against_transfer(
            LedgerNetwork::Signet,
            &asp_v1,
            &asp_pk,
            &hacker_exit.pt,
            &fake_poi_replay,
            T_NOW,
        )
        .is_err());

        // Attack 2: Hacker swaps Alice's valid POI onto Hacker's on-chain statement.
        let (_alice_exit, alice_poi) = alice
            .prepare_unshield_with_poi(TEST_ASSET, 80_000, desk_pk, &asp_v1, &asp_pk, T_NOW)
            .unwrap();
        assert!(verify_proof_of_innocence_against_transfer(
            LedgerNetwork::Signet,
            &asp_v1,
            &asp_pk,
            &hacker_exit.pt,
            &alice_poi,
            T_NOW,
        )
        .is_err());
    }

    #[test]
    fn attack_mixed_wallet_selects_only_clean_notes_and_blocks_tainted_mixing() {
        let mut wallet = test_wallet(0x31);
        let asp_sk = test_asp_key(0x26);
        let asp_pk = asp_sk.xonly_pubkey();
        let desk_pk = test_asp_key(0x36).compressed_pubkey();

        // Shield 100 (tainted, excluded) and 60 (clean, included).
        let s_tainted = wallet.prepare_shield(TEST_ASSET, 100_000, None).unwrap();
        wallet.apply_prepared(&s_tainted);
        let s_clean = wallet.prepare_shield(TEST_ASSET, 60_000, None).unwrap();
        let clean_cm = s_clean.pt.statement.new_commitments[0];
        wallet.apply_prepared(&s_clean);

        let asp_v1 = sign_asp_manifest(
            LedgerNetwork::Signet,
            TEST_ASSET,
            "asp-mixed",
            1,
            T0,
            T_EXP,
            vec![clean_cm],
            &asp_sk,
        )
        .unwrap();

        // Asking for 80 cannot mix tainted 100 + clean 60.
        let err = wallet
            .prepare_unshield_with_poi(TEST_ASSET, 80_000, desk_pk, &asp_v1, &asp_pk, T_NOW)
            .err()
            .expect("must refuse mixing tainted note");
        assert!(err.contains("best 2 clean notes hold 60000"), "err={err}");

        // Asking for 50 succeeds using ONLY the clean 60 note.
        let (exit, poi) = wallet
            .prepare_unshield_with_poi(TEST_ASSET, 50_000, desk_pk, &asp_v1, &asp_pk, T_NOW)
            .unwrap();
        assert_eq!(exit.spent, vec![2], "must pick clean note index 2, never tainted note 0");
        verify_proof_of_innocence_against_transfer(
            LedgerNetwork::Signet,
            &asp_v1,
            &asp_pk,
            &exit.pt,
            &poi,
            T_NOW,
        )
        .expect("clean-only selection must verify");
    }

    #[test]
    fn attack_tampered_poi_bindings_fail_closed() {
        let mut alice = test_wallet(0x41);
        let asp_sk = test_asp_key(0x27);
        let asp_pk = asp_sk.xonly_pubkey();
        let desk_pk = test_asp_key(0x37).compressed_pubkey();
        let attacker_pk = test_asp_key(0x97).compressed_pubkey();

        let s = alice.prepare_shield(TEST_ASSET, 100_000, None).unwrap();
        let cm = s.pt.statement.new_commitments[0];
        alice.apply_prepared(&s);
        let asp = sign_asp_manifest(
            LedgerNetwork::Signet,
            TEST_ASSET,
            "asp-tamper",
            1,
            T0,
            T_EXP,
            vec![cm],
            &asp_sk,
        )
        .unwrap();
        let (exit, poi) = alice
            .prepare_unshield_with_poi(TEST_ASSET, 100_000, desk_pk, &asp, &asp_pk, T_NOW)
            .unwrap();

        let cases: Vec<(&str, ProofOfInnocence, PrivateTransfer)> = vec![
            (
                "bound_account",
                {
                    let mut p = poi.clone();
                    p.bound_account = Some(attacker_pk);
                    p
                },
                exit.pt.clone(),
            ),
            (
                "delta_amount",
                {
                    let mut p = poi.clone();
                    p.delta_amount = 99_999;
                    p
                },
                exit.pt.clone(),
            ),
            (
                "nullifier",
                {
                    let mut p = poi.clone();
                    p.nullifiers[0][0] ^= 0x01;
                    p
                },
                exit.pt.clone(),
            ),
            (
                "new_commitment",
                {
                    let mut p = poi.clone();
                    p.new_commitments[0][0] ^= 0x01;
                    p
                },
                exit.pt.clone(),
            ),
            (
                "onchain_merkle_root",
                {
                    let mut p = poi.clone();
                    p.onchain_merkle_root[0] ^= 0x01;
                    p
                },
                exit.pt.clone(),
            ),
            (
                "asp_merkle_root",
                {
                    let mut p = poi.clone();
                    p.asp_merkle_root[0] ^= 0x01;
                    p
                },
                exit.pt.clone(),
            ),
            (
                "asp_epoch",
                {
                    let mut p = poi.clone();
                    p.asp_epoch += 1;
                    p
                },
                exit.pt.clone(),
            ),
            (
                "asp_id",
                {
                    let mut p = poi.clone();
                    p.asp_id = "other-asp".into();
                    p
                },
                exit.pt.clone(),
            ),
            (
                "corrupted_poi_proof",
                {
                    let mut p = poi.clone();
                    let mid = p.poi_stark_proof.len() / 2;
                    p.poi_stark_proof[mid] ^= 0x01;
                    p
                },
                exit.pt.clone(),
            ),
            (
                "corrupted_onchain_proof",
                poi.clone(),
                {
                    let mut pt = exit.pt.clone();
                    let mid = pt.stark_proof.len() / 2;
                    pt.stark_proof[mid] ^= 0x01;
                    pt
                },
            ),
        ];

        for (name, bad_poi, bad_pt) in cases {
            assert!(
                verify_proof_of_innocence_against_transfer(
                    LedgerNetwork::Signet,
                    &asp,
                    &asp_pk,
                    &bad_pt,
                    &bad_poi,
                    T_NOW
                )
                .is_err(),
                "tamper case {name} must fail closed"
            );
        }
    }

    #[test]
    fn attack_shield_mode_and_mainnet_refused() {
        let alice = test_wallet(0x51);
        let asp_sk = test_asp_key(0x28);
        let asp_pk = asp_sk.xonly_pubkey();

        let shield = alice.prepare_shield(TEST_ASSET, 100_000, None).unwrap();
        let cm = shield.pt.statement.new_commitments[0];
        let asp = sign_asp_manifest(
            LedgerNetwork::Signet,
            TEST_ASSET,
            "asp-shield-refuse",
            1,
            T0,
            T_EXP,
            vec![cm],
            &asp_sk,
        )
        .unwrap();

        assert!(alice
            .prepare_unshield_with_poi(TEST_ASSET, 100_000, [0x02; 33], &asp, &asp_pk, T_NOW)
            .is_err());
        let shield_poi = ProofOfInnocence {
            schema: POI_SCHEMA_V1.to_string(),
            network: LedgerNetwork::Signet,
            asp_id: asp.asp_id.clone(),
            asp_epoch: asp.epoch,
            asp_merkle_root: asp.asp_merkle_root,
            asp_pubkey_xonly: asp.asp_pubkey_xonly,
            onchain_merkle_root: shield.pt.statement.merkle_root,
            asset: TEST_ASSET,
            mode: PrivateDeltaMode::Shield,
            delta_amount: 100_000,
            bound_account: shield.pt.statement.bound_account,
            nullifiers: shield.pt.statement.nullifiers,
            new_commitments: shield.pt.statement.new_commitments,
            poi_stark_proof: shield.pt.stark_proof.clone(),
        };
        assert!(verify_proof_of_innocence(
            LedgerNetwork::Signet,
            &asp,
            &asp_pk,
            &shield.pt.statement,
            &shield_poi,
            T_NOW,
        )
        .is_err());
        assert!(asp_admit_spend(&asp, &asp_sk, &shield.pt, &shield_poi, T_NOW, T_EXP + 60, T_NOW).is_err());
        assert!(shield_poi.to_canonical_json().is_err());

        // Mainnet refusals everywhere.
        let main_sk = SecretKey::from_bytes([0x55; 32], Network::Mainnet).unwrap();
        assert!(generate_asp_key(LedgerNetwork::Mainnet).is_err());
        assert!(sign_asp_manifest(
            LedgerNetwork::Mainnet,
            TEST_ASSET,
            "asp-main",
            1,
            T0,
            T_EXP,
            vec![cm],
            &asp_sk,
        )
        .is_err());
        assert!(sign_asp_manifest(
            LedgerNetwork::Signet,
            TEST_ASSET,
            "asp-main-key",
            1,
            T0,
            T_EXP,
            vec![cm],
            &main_sk,
        )
        .is_err());
        assert!(verify_asp_manifest(&asp, LedgerNetwork::Mainnet, TEST_ASSET, &asp_pk, T_NOW).is_err());

        let wif = main_sk.to_wif();
        let dir = std::env::temp_dir().join(format!("mc-poi-mainwif-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let wif_path = dir.join("main.wif");
        write_secret_file(&wif_path, wif.as_bytes()).unwrap();
        let mut wif_bytes = wif.into_bytes();
        zeroize_bytes(&mut wif_bytes);
        assert!(load_asp_wif_file(&wif_path).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn attack_manifest_expiry_key_root_and_json_parser_hardening() {
        let alice = test_wallet(0x61);
        let asp_sk = test_asp_key(0x29);
        let other_sk = test_asp_key(0x2a);
        let asp_pk = asp_sk.xonly_pubkey();

        let s = alice.prepare_shield(TEST_ASSET, 100_000, None).unwrap();
        let cm = s.pt.statement.new_commitments[0];
        let asp = sign_asp_manifest(
            LedgerNetwork::Signet,
            TEST_ASSET,
            "asp-json-hardening",
            1,
            T0,
            T_EXP,
            vec![cm],
            &asp_sk,
        )
        .unwrap();

        // Expiry, not-yet-valid, wrong pinned pubkey, wrong asset, wrong root.
        assert!(verify_asp_manifest(&asp, LedgerNetwork::Signet, TEST_ASSET, &asp_pk, T_EXP + 1).is_err());
        assert!(verify_asp_manifest(&asp, LedgerNetwork::Signet, TEST_ASSET, &asp_pk, T0 - 1).is_err());
        assert!(verify_asp_manifest(&asp, LedgerNetwork::Signet, TEST_ASSET, &other_sk.xonly_pubkey(), T_NOW).is_err());
        assert!(verify_asp_manifest(&asp, LedgerNetwork::Signet, TEST_ASSET + 1, &asp_pk, T_NOW).is_err());

        let mut bad_root = asp.clone();
        bad_root.asp_merkle_root[0] ^= 1;
        assert!(verify_asp_manifest(&bad_root, LedgerNetwork::Signet, TEST_ASSET, &asp_pk, T_NOW).is_err());

        // Duplicate, empty, and non-canonical BabyBear commitments.
        assert!(sign_asp_manifest(LedgerNetwork::Signet, TEST_ASSET, "a", 1, T0, T_EXP, vec![], &asp_sk).is_err());
        assert!(sign_asp_manifest(LedgerNetwork::Signet, TEST_ASSET, "a", 1, T0, T_EXP, vec![cm, cm], &asp_sk).is_err());
        assert!(sign_asp_manifest(LedgerNetwork::Signet, TEST_ASSET, "a", 1, T0, T_EXP, vec![[0xff; 32]], &asp_sk).is_err());

        // Bad asp_id.
        assert!(validate_asp_id("").is_err());
        assert!(validate_asp_id(&"a".repeat(MAX_ASP_ID_LEN + 1)).is_err());
        assert!(validate_asp_id("bad id with spaces").is_err());
        assert!(validate_asp_id("bad\"quote").is_err());

        // Strict JSON parser negatives.
        let valid_json = asp.to_canonical_json().unwrap();
        let cm_hex = hex::encode(&cm);
        let root_hex = hex::encode(&asp.asp_merkle_root);
        let pk_hex = hex::encode(&asp_pk);
        let sig_hex = hex::encode(&asp.asp_sig);

        let bad_jsons = vec![
            format!("{valid_json} extra"),
            valid_json.replace("\"epoch\": 1,", "\"epoch\": 1, \"extra\": \"x\","),
            valid_json.replace("\"epoch\": 1,", "\"epoch\": 1, \"epoch\": 1,"),
            valid_json.replace("\"epoch\": 1,", "\"epoch\": 01,"),
            valid_json.replace(&pk_hex, &pk_hex.to_ascii_uppercase()),
            valid_json.replace(&format!("\"{cm_hex}\""), &format!("\"{}\"", "a".repeat(64))),
            valid_json.replace("\"asp_id\": \"asp-json-hardening\"", "\"asp_id\": \"bad\\nid\""),
            valid_json.replace("\"asset\": 2147483651", "\"asset\": -1"),
            valid_json.replace("\"schema\": \"mc_asp_v1\"", "\"schema\": \"mc_asp_v9\""),
            valid_json.replace("\"network\": \"signet\"", "\"network\": \"mainnet\""),
        ];
        for (i, j) in bad_jsons.iter().enumerate() {
            let res = AssociationSetManifest::from_json(j);
            if i == 5 {
                // Structurally valid hex, must fail signature/root verification instead.
                let m = res.expect("valid hex parses");
                assert!(verify_asp_manifest(&m, LedgerNetwork::Signet, TEST_ASSET, &asp_pk, T_NOW).is_err());
            } else {
                assert!(res.is_err(), "bad_json[{i}] must fail parse");
            }
        }
        // Oversized payload rejected before parsing.
        assert!(AssociationSetManifest::from_json(&" ".repeat(MAX_ASP_MANIFEST_BYTES + 1)).is_err());
        assert!(ProofOfInnocence::from_json(&" ".repeat(MAX_POI_JSON_BYTES + 1)).is_err());
        // Uppercase root and sig rejected.
        let upper_root = valid_json.replace(&root_hex, &root_hex.to_ascii_uppercase());
        assert!(AssociationSetManifest::from_json(&upper_root).is_err());
        let upper_sig = valid_json.replace(&sig_hex, &sig_hex.to_ascii_uppercase());
        assert!(AssociationSetManifest::from_json(&upper_sig).is_err());
    }

    #[test]
    fn regression_redteam_hardening() {
        let mut alice = test_wallet(0x71);
        let asp_sk = test_asp_key(0x72);
        let asp_pk = asp_sk.xonly_pubkey();
        let desk_pk = test_asp_key(0x73).compressed_pubkey();

        // 1. EMPTY_LEAF forbidden in ASP set.
        assert!(sign_asp_manifest(
            LedgerNetwork::Signet,
            TEST_ASSET,
            "asp-rt",
            1,
            T0,
            T_EXP,
            vec![EMPTY_LEAF],
            &asp_sk,
        )
        .is_err());

        // 2. Non-canonical network aliases/case forbidden.
        assert!(parse_canonical_network("test").is_err());
        assert!(parse_canonical_network("SIGNET").is_err());
        assert!(parse_canonical_network("main").is_err());
        assert!(parse_canonical_network("mainnet").is_err());

        // 3. Control chars (0x7f, C1 U+0085), key flood, and array flood rejected.
        let s = alice.prepare_shield(TEST_ASSET, 100_000, None).unwrap();
        let cm = s.pt.statement.new_commitments[0];
        alice.apply_prepared(&s);
        let asp = sign_asp_manifest(
            LedgerNetwork::Signet,
            TEST_ASSET,
            "asp-rt",
            1,
            T0,
            T_EXP,
            vec![cm],
            &asp_sk,
        )
        .unwrap();
        let j = asp.to_canonical_json().unwrap();
        assert!(AssociationSetManifest::from_json(&j.replace("asp-rt", "a\x7fb")).is_err());
        assert!(AssociationSetManifest::from_json(&j.replace("asp-rt", "a\u{0085}b")).is_err());
        let many_keys = (0..20)
            .map(|i| format!("\"k{i}\":0"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(AssociationSetManifest::from_json(&format!("{{{many_keys}}}")).is_err());

        // 4. Consensus-shape checks in verify_proof_of_innocence_against_transfer.
        let (exit, poi) = alice
            .prepare_unshield_with_poi(TEST_ASSET, 100_000, desk_pk, &asp, &asp_pk, T_NOW)
            .unwrap();
        let mut with_auth = exit.pt.clone();
        with_auth.shield_auth = Some(mastercoin_ledger_core::ShieldAuth {
            from: desk_pk,
            nonce: 0,
            signature: [0u8; 64],
        });
        assert!(verify_proof_of_innocence_against_transfer(
            LedgerNetwork::Signet,
            &asp,
            &asp_pk,
            &with_auth,
            &poi,
            T_NOW
        )
        .is_err());
        let mut big_memo = exit.pt.clone();
        big_memo.encrypted_memos = vec![0u8; MAX_ENCRYPTED_MEMO_BYTES + 1];
        assert!(verify_proof_of_innocence_against_transfer(
            LedgerNetwork::Signet,
            &asp,
            &asp_pk,
            &big_memo,
            &poi,
            T_NOW
        )
        .is_err());
        let mut bad_pk = exit.pt.clone();
        bad_pk.statement.bound_account = Some([0xff; 33]);
        assert!(verify_proof_of_innocence_against_transfer(
            LedgerNetwork::Signet,
            &asp,
            &asp_pk,
            &bad_pk,
            &poi,
            T_NOW
        )
        .is_err());

        // 5. asp_admit_spend rejects new_expiry_unix < now_unix.
        assert!(asp_admit_spend(
            &asp,
            &asp_sk,
            &exit.pt,
            &poi,
            T0,
            T_NOW - 1,
            T_NOW
        )
        .is_err());

        // 6. asp_manifest_signing_digest rejects mainnet & bad schema directly.
        let mut m_main = asp.clone();
        m_main.network = LedgerNetwork::Mainnet;
        assert!(asp_manifest_signing_digest(&m_main).is_err());
        let mut m_schema = asp.clone();
        m_schema.schema = "mc_asp_v9".into();
        assert!(asp_manifest_signing_digest(&m_schema).is_err());

        // 7. load_asp_wif_file rejects loose permissions and symlinks on Unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};
            let dir = std::env::temp_dir().join(format!("mc-poi-wif-rt-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let wif_path = dir.join("asp.wif");
            let mut wb = asp_sk.to_wif().into_bytes();
            crate::write_secret_file_new(&wif_path, &[&wb, b"\n"]).unwrap();
            zeroize_bytes(&mut wb);
            assert!(load_asp_wif_file(&wif_path).is_ok());

            // Refuse symlink.
            let link_path = dir.join("asp.link");
            symlink(&wif_path, &link_path).unwrap();
            assert!(load_asp_wif_file(&link_path).is_err());

            // Refuse 0o644 permissions.
            fs::set_permissions(&wif_path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(load_asp_wif_file(&wif_path).is_err());
            let _ = fs::remove_dir_all(&dir);
        }
    }
}
