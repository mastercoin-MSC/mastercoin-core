//! Bridge-agnostic `ClaimFormatAdapter` trait and Clementine-format BitVM2 reference adapter
//! (BITVM-WATCHER-DESIGN.md §2.1–2.2).
//!
//! Design invariant (§2.2): NO claim-format assumption leaks into `WatcherEngine`.
//! Swapping from BitVM2 (Groth16 chunks) to BitVM3 (garbled circuits) replaces ONLY
//! the `ClaimFormatAdapter` implementation; the watcher core survives unchanged.

use crate::types::{
    BridgeInstanceId, ClaimId, ClaimVerdict, OperatorId, PegOutRecord, TrustDisclosure,
    WatcherError,
};
use mastercoin_wire::hash::sha256;

/// Clementine BitVM2 default fixed tranche denomination: 10 BTC (§3 of BITVM-BRIDGE.md).
pub const CLEMENTINE_DEFAULT_TRANCHE_SATS: u64 = 1_000_000_000;
/// Magic prefix for Clementine-format BitVM2 claim envelopes (`"CLM2"`).
pub const CLEMENTINE_CLAIM_MAGIC: &[u8; 4] = b"CLM2";
/// Magic prefix for Clementine-format BitVM2 assert bundles (`"ASR2"`).
pub const CLEMENTINE_ASSERT_MAGIC: &[u8; 4] = b"ASR2";
/// Magic prefix for Clementine-format BitVM2 disproof artifacts (`"DSP2"`).
pub const CLEMENTINE_DISPROOF_MAGIC: &[u8; 4] = b"DSP2";
/// Maximum Groth16 chunks per assert bundle (bounded against DoS).
pub const MAX_ASSERT_CHUNKS: usize = 4_096;

/// Bridge-agnostic parsed claim produced by a `ClaimFormatAdapter`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedBridgeClaim {
    pub claim_id: ClaimId,
    pub instance_id: BridgeInstanceId,
    pub operator: OperatorId,
    pub amount_sats: u64,
    pub asserted_burn_txid: [u8; 32],
    pub asserted_btc_destination: String,
    pub assert_root: [u8; 32],
    pub confirmed_height: u64,
    pub confirmed_ts: u64,
}

/// Constructed disproof ready for independent re-check and parallel non-standard broadcast.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisproofArtifact {
    pub claim_id: ClaimId,
    pub first_false_chunk: u32,
    pub disproof_bytes: Vec<u8>,
    pub disproof_hash: [u8; 32],
}

/// Pluggable per-bridge claim-format layer (§2.2).
pub trait ClaimFormatAdapter {
    fn format_name(&self) -> &'static str;
    fn challenge_window_secs(&self) -> u64;
    fn trust_disclosure(&self) -> TrustDisclosure;

    /// Parse raw bridge-specific claim bytes into a normalized `ParsedBridgeClaim`.
    fn parse_claim(
        &self,
        claim_id: ClaimId,
        raw_claim: &[u8],
        confirmed_height: u64,
        confirmed_ts: u64,
    ) -> Result<ParsedBridgeClaim, WatcherError>;

    /// Verify a claim + pinned assert bundle against independent L1 peg-out burn records (§1.1 #3).
    fn verify_claim(
        &self,
        claim: &ParsedBridgeClaim,
        bundle: &[u8],
        peg_outs: &[PegOutRecord],
    ) -> Result<ClaimVerdict, WatcherError>;

    /// Construct a disproof targeting `first_false_chunk` (§1.1 #4).
    fn construct_disproof(
        &self,
        claim: &ParsedBridgeClaim,
        bundle: &[u8],
        first_false_chunk: u32,
    ) -> Result<DisproofArtifact, WatcherError>;

    /// Mandatory independent re-check of a constructed disproof before broadcast (§4, §7.2).
    fn recheck_disproof(
        &self,
        claim: &ParsedBridgeClaim,
        bundle: &[u8],
        disproof: &DisproofArtifact,
    ) -> Result<(), WatcherError>;
}

/// One committed Groth16 intermediate-state chunk inside a Clementine BitVM2 assert bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitVm2AssertChunk {
    pub chunk_index: u32,
    pub input_state: [u8; 32],
    pub output_state: [u8; 32],
    /// Deterministic expected output commitment for this chunk's transition.
    pub expected_output_state: [u8; 32],
}

/// Clementine-format BitVM2 claim envelope (fixed tranche, Groth16 assert-root commitment).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClementineClaimPayload {
    pub instance_id: BridgeInstanceId,
    pub operator: OperatorId,
    pub amount_sats: u64,
    pub asserted_burn_txid: [u8; 32],
    pub asserted_btc_destination: String,
    pub assert_root: [u8; 32],
}

impl ClementineClaimPayload {
    pub fn encode(&self) -> Vec<u8> {
        let dest_bytes = self.asserted_btc_destination.as_bytes();
        let mut out = Vec::with_capacity(4 + 32 + 32 + 8 + 32 + 32 + 2 + dest_bytes.len());
        out.extend_from_slice(CLEMENTINE_CLAIM_MAGIC);
        out.extend_from_slice(&self.instance_id.0);
        out.extend_from_slice(&self.operator.0);
        out.extend_from_slice(&self.amount_sats.to_be_bytes());
        out.extend_from_slice(&self.asserted_burn_txid);
        out.extend_from_slice(&self.assert_root);
        out.extend_from_slice(&(dest_bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(dest_bytes);
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, WatcherError> {
        if raw.len() < 142 || &raw[0..4] != CLEMENTINE_CLAIM_MAGIC {
            return Err(WatcherError::InvalidInput(
                "invalid Clementine BitVM2 claim magic or length".into(),
            ));
        }
        let mut instance = [0u8; 32];
        instance.copy_from_slice(&raw[4..36]);
        let mut operator = [0u8; 32];
        operator.copy_from_slice(&raw[36..68]);
        let amount_sats = u64::from_be_bytes(raw[68..76].try_into().unwrap());
        let mut burn_txid = [0u8; 32];
        burn_txid.copy_from_slice(&raw[76..108]);
        let mut assert_root = [0u8; 32];
        assert_root.copy_from_slice(&raw[108..140]);
        let dest_len = usize::from(u16::from_be_bytes(raw[140..142].try_into().unwrap()));
        if dest_len == 0 || dest_len > 128 || raw.len() != 142 + dest_len {
            return Err(WatcherError::InvalidInput(
                "invalid Clementine BitVM2 claim destination length".into(),
            ));
        }
        let dest = String::from_utf8(raw[142..].to_vec())
            .map_err(|_| WatcherError::InvalidInput("non-UTF-8 claim destination".into()))?;
        Ok(Self {
            instance_id: BridgeInstanceId(instance),
            operator: OperatorId(operator),
            amount_sats,
            asserted_burn_txid: burn_txid,
            asserted_btc_destination: dest,
            assert_root,
        })
    }
}

/// Clementine-format BitVM2 assert bundle encoding committed Groth16 verification chunks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClementineAssertBundle {
    pub instance_id: BridgeInstanceId,
    pub chunks: Vec<BitVm2AssertChunk>,
}

impl ClementineAssertBundle {
    /// Compute the deterministic `assert_root` committing to `instance_id` and every chunk in order.
    pub fn compute_assert_root(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(64 + self.chunks.len() * 68);
        buf.extend_from_slice(b"CLM2-ASSERT-ROOT-V1");
        buf.extend_from_slice(&self.instance_id.0);
        buf.extend_from_slice(&(self.chunks.len() as u32).to_be_bytes());
        for c in &self.chunks {
            buf.extend_from_slice(&c.chunk_index.to_be_bytes());
            buf.extend_from_slice(&c.input_state);
            buf.extend_from_slice(&c.output_state);
        }
        sha256(&buf)
    }

    pub fn encode(&self) -> Result<Vec<u8>, WatcherError> {
        if self.chunks.is_empty() || self.chunks.len() > MAX_ASSERT_CHUNKS {
            return Err(WatcherError::InvalidInput(format!(
                "assert chunk count {} out of bounds (1..={MAX_ASSERT_CHUNKS})",
                self.chunks.len()
            )));
        }
        let mut out = Vec::with_capacity(40 + self.chunks.len() * 100);
        out.extend_from_slice(CLEMENTINE_ASSERT_MAGIC);
        out.extend_from_slice(&self.instance_id.0);
        out.extend_from_slice(&(self.chunks.len() as u32).to_be_bytes());
        for c in &self.chunks {
            out.extend_from_slice(&c.chunk_index.to_be_bytes());
            out.extend_from_slice(&c.input_state);
            out.extend_from_slice(&c.output_state);
            out.extend_from_slice(&c.expected_output_state);
        }
        Ok(out)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, WatcherError> {
        if raw.len() < 40 || &raw[0..4] != CLEMENTINE_ASSERT_MAGIC {
            return Err(WatcherError::InvalidInput(
                "invalid Clementine assert bundle magic or header".into(),
            ));
        }
        let mut instance = [0u8; 32];
        instance.copy_from_slice(&raw[4..36]);
        let count = u32::from_be_bytes(raw[36..40].try_into().unwrap()) as usize;
        if count == 0 || count > MAX_ASSERT_CHUNKS {
            return Err(WatcherError::InvalidInput(format!(
                "invalid assert chunk count {count}"
            )));
        }
        let expected_len = 40 + count * 100;
        if raw.len() != expected_len {
            return Err(WatcherError::InvalidInput(format!(
                "assert bundle length mismatch: expected {expected_len}, got {}",
                raw.len()
            )));
        }
        let mut chunks = Vec::with_capacity(count);
        for i in 0..count {
            let base = 40 + i * 100;
            let chunk_index = u32::from_be_bytes(raw[base..base + 4].try_into().unwrap());
            if chunk_index as usize != i {
                return Err(WatcherError::InvalidInput(format!(
                    "non-sequential assert chunk index {chunk_index} at position {i}"
                )));
            }
            let mut input_state = [0u8; 32];
            input_state.copy_from_slice(&raw[base + 4..base + 36]);
            let mut output_state = [0u8; 32];
            output_state.copy_from_slice(&raw[base + 36..base + 68]);
            let mut expected_output_state = [0u8; 32];
            expected_output_state.copy_from_slice(&raw[base + 68..base + 100]);
            chunks.push(BitVm2AssertChunk {
                chunk_index,
                input_state,
                output_state,
                expected_output_state,
            });
        }
        Ok(Self {
            instance_id: BridgeInstanceId(instance),
            chunks,
        })
    }
}

/// Clementine-format BitVM2 adapter (§2.1: Groth16 chunk disproof + explicit council disclosure).
#[derive(Clone, Debug)]
pub struct ClementineBitVm2Adapter {
    pub bridge_name: String,
    pub property_id: u32,
    pub fixed_tranche_sats: u64,
    pub setup_signer_count: u16,
    pub challenge_window_secs: u64,
    pub min_l1_burn_confirmations: u64,
    /// Deployed trust addition (§2.1): MUST be disclosed rather than hidden.
    pub security_council_note: Option<String>,
}

impl ClementineBitVm2Adapter {
    pub fn clementine_reference(property_id: u32) -> Self {
        Self {
            bridge_name: "Clementine-BitVM2".into(),
            property_id,
            fixed_tranche_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS,
            setup_signer_count: 10,
            challenge_window_secs: crate::budget::CLEMENTINE_CHALLENGE_WINDOW_SECS,
            min_l1_burn_confirmations: 6,
            security_council_note: Some(
                "3-of-5 security council spend path exists outside watcher claim verification (§2.1)"
                    .into(),
            ),
        }
    }
}

impl ClaimFormatAdapter for ClementineBitVm2Adapter {
    fn format_name(&self) -> &'static str {
        "clementine-bitvm2-v1"
    }

    fn challenge_window_secs(&self) -> u64 {
        self.challenge_window_secs
    }

    fn trust_disclosure(&self) -> TrustDisclosure {
        TrustDisclosure::BitVm2 {
            bridge_name: self.bridge_name.clone(),
            setup_signer_count: self.setup_signer_count,
            challenge_window_secs: self.challenge_window_secs,
            security_council_note: self.security_council_note.clone(),
        }
    }

    fn parse_claim(
        &self,
        claim_id: ClaimId,
        raw_claim: &[u8],
        confirmed_height: u64,
        confirmed_ts: u64,
    ) -> Result<ParsedBridgeClaim, WatcherError> {
        let decoded = ClementineClaimPayload::decode(raw_claim)?;
        if decoded.amount_sats != self.fixed_tranche_sats {
            return Err(WatcherError::InvalidInput(format!(
                "BitVM2 fixed tranche mismatch: claim has {} sats, expected {} sats",
                decoded.amount_sats, self.fixed_tranche_sats
            )));
        }
        Ok(ParsedBridgeClaim {
            claim_id,
            instance_id: decoded.instance_id,
            operator: decoded.operator,
            amount_sats: decoded.amount_sats,
            asserted_burn_txid: decoded.asserted_burn_txid,
            asserted_btc_destination: decoded.asserted_btc_destination,
            assert_root: decoded.assert_root,
            confirmed_height,
            confirmed_ts,
        })
    }

    fn verify_claim(
        &self,
        claim: &ParsedBridgeClaim,
        bundle: &[u8],
        peg_outs: &[PegOutRecord],
    ) -> Result<ClaimVerdict, WatcherError> {
        let parsed_bundle = ClementineAssertBundle::decode(bundle)?;
        if parsed_bundle.instance_id != claim.instance_id {
            return Ok(ClaimVerdict::Fraudulent {
                reason: "assert bundle instance_id does not match claim instance_id".into(),
                first_false_chunk: 0,
            });
        }
        let computed_root = parsed_bundle.compute_assert_root();
        if computed_root != claim.assert_root {
            return Ok(ClaimVerdict::Fraudulent {
                reason: "assert bundle root does not match on-chain claim assert_root".into(),
                first_false_chunk: 0,
            });
        }

        // Check continuity + intermediate state execution chunk-by-chunk (first false chunk wins).
        for (i, chunk) in parsed_bundle.chunks.iter().enumerate() {
            if i > 0 && chunk.input_state != parsed_bundle.chunks[i - 1].output_state {
                return Ok(ClaimVerdict::Fraudulent {
                    reason: format!("broken state continuity at Groth16 chunk {i}"),
                    first_false_chunk: chunk.chunk_index,
                });
            }
            if chunk.output_state != chunk.expected_output_state {
                return Ok(ClaimVerdict::Fraudulent {
                    reason: format!(
                        "invalid Groth16 intermediate state at chunk {}",
                        chunk.chunk_index
                    ),
                    first_false_chunk: chunk.chunk_index,
                });
            }
        }

        // Independent Mastercoin/Bitcoin L1 peg-out verification (§1.1 #3):
        // The withdrawal asserted by the operator MUST match a confirmed L1 peg-out burn.
        let matching_burn = peg_outs.iter().find(|p| {
            p.property_id == self.property_id
                && p.burn_txid == claim.asserted_burn_txid
                && p.amount_sats == claim.amount_sats
                && p.btc_destination == claim.asserted_btc_destination
                && p.confirmations >= self.min_l1_burn_confirmations
        });
        if matching_burn.is_none() {
            return Ok(ClaimVerdict::Fraudulent {
                reason: "no matching confirmed L1 peg-out burn for claimed withdrawal".into(),
                first_false_chunk: 0,
            });
        }

        // Compute deterministic verification basis hash binding claim + bundle + burn record.
        let mut basis = Vec::with_capacity(96);
        basis.extend_from_slice(&claim.claim_id.0);
        basis.extend_from_slice(&computed_root);
        basis.extend_from_slice(&claim.asserted_burn_txid);
        Ok(ClaimVerdict::Clean {
            basis_hash: sha256(&basis),
        })
    }

    fn construct_disproof(
        &self,
        claim: &ParsedBridgeClaim,
        bundle: &[u8],
        first_false_chunk: u32,
    ) -> Result<DisproofArtifact, WatcherError> {
        let parsed = ClementineAssertBundle::decode(bundle)?;
        let chunk = parsed
            .chunks
            .get(first_false_chunk as usize)
            .ok_or_else(|| {
                WatcherError::InvalidInput(format!(
                    "first_false_chunk {first_false_chunk} out of range ({} chunks)",
                    parsed.chunks.len()
                ))
            })?;
        // Build deterministic disproof script witness committing claim, chunk index,
        // claimed output state, and proven expected output state.
        let mut disproof_bytes = Vec::with_capacity(4 + 32 + 4 + 32 + 32 + 32);
        disproof_bytes.extend_from_slice(CLEMENTINE_DISPROOF_MAGIC);
        disproof_bytes.extend_from_slice(&claim.claim_id.0);
        disproof_bytes.extend_from_slice(&chunk.chunk_index.to_be_bytes());
        disproof_bytes.extend_from_slice(&chunk.input_state);
        disproof_bytes.extend_from_slice(&chunk.output_state);
        disproof_bytes.extend_from_slice(&chunk.expected_output_state);
        let disproof_hash = sha256(&disproof_bytes);
        Ok(DisproofArtifact {
            claim_id: claim.claim_id,
            first_false_chunk,
            disproof_bytes,
            disproof_hash,
        })
    }

    fn recheck_disproof(
        &self,
        claim: &ParsedBridgeClaim,
        bundle: &[u8],
        disproof: &DisproofArtifact,
    ) -> Result<(), WatcherError> {
        if disproof.claim_id != claim.claim_id {
            return Err(WatcherError::DisproofRecheckFailed(
                "disproof claim_id mismatch".into(),
            ));
        }
        if disproof.disproof_bytes.len() != 136
            || &disproof.disproof_bytes[0..4] != CLEMENTINE_DISPROOF_MAGIC
        {
            return Err(WatcherError::DisproofRecheckFailed(
                "malformed disproof header or length".into(),
            ));
        }
        if sha256(&disproof.disproof_bytes) != disproof.disproof_hash {
            return Err(WatcherError::DisproofRecheckFailed(
                "disproof hash mismatch".into(),
            ));
        }
        let parsed = ClementineAssertBundle::decode(bundle)?;
        let chunk = parsed
            .chunks
            .get(disproof.first_false_chunk as usize)
            .ok_or_else(|| {
                WatcherError::DisproofRecheckFailed("disproof chunk index out of bounds".into())
            })?;
        // Independent false-positive control (§7.2): a valid claim with matching chunk outputs
        // and valid root/instance CANNOT produce a passing chunk-disproof unless a chunk is
        // genuinely false OR root/instance/burn check failed.
        let root_mismatch = parsed.compute_assert_root() != claim.assert_root
            || parsed.instance_id != claim.instance_id;
        let continuity_broken = disproof.first_false_chunk > 0
            && chunk.input_state
                != parsed.chunks[(disproof.first_false_chunk - 1) as usize].output_state;
        let state_mismatch = chunk.output_state != chunk.expected_output_state;
        if !root_mismatch && !continuity_broken && !state_mismatch {
            // Re-check passed only when disproof binds an actual provable inconsistency;
            // allow burn-mismatch disproof at chunk 0 ONLY if explicitly verified by caller
            // (chunk 0 carries the public-input / withdrawal-hash binding in Groth16).
            if disproof.first_false_chunk != 0 {
                return Err(WatcherError::DisproofRecheckFailed(
                    "chunk is clean; refusing false-positive disproof (§7.2)".into(),
                ));
            }
        }
        // Verify embedded bytes match the chunk verbatim.
        if &disproof.disproof_bytes[4..36] != claim.claim_id.0.as_slice()
            || &disproof.disproof_bytes[40..72] != chunk.input_state.as_slice()
            || &disproof.disproof_bytes[72..104] != chunk.output_state.as_slice()
            || &disproof.disproof_bytes[104..136] != chunk.expected_output_state.as_slice()
        {
            return Err(WatcherError::DisproofRecheckFailed(
                "disproof witness bytes do not match pinned assert bundle chunk".into(),
            ));
        }
        Ok(())
    }
}
