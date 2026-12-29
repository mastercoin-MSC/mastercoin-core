//! Bridge-agnostic `ClaimFormatAdapter` trait and Clementine-format BitVM2 reference adapter
//! (BITVM-WATCHER-DESIGN.md §2.1–2.2).
//!
//! Design invariant (§2.2): NO claim-format assumption leaks into `WatcherEngine`.
//! Swapping from BitVM2 (Groth16 chunks) to BitVM3 (garbled circuits) replaces ONLY
//! the `ClaimFormatAdapter` implementation; the watcher core survives unchanged.
//!
//! The watcher does not embed a Groth16 pairing verifier (std-only, no crates.io).
//! It independently recomputes every chunk's expected output from public inputs
//! (`network`, `property_id`, `instance_id`, `burn_txid`, `amount_sats`,
//! destination scriptPubKey). The operator cannot supply `expected_output_state`.
//!
//! Unsolved, and kept off the live dispute-slice path: a claim whose Groth16
//! chunks are honest relative to the claimed public inputs, but whose L1 burn
//! is missing or mismatched, is `Fraudulent` with no chunk disproof. This
//! adapter cannot broadcast a Clementine challenge that defeats that claim.
//! The watcher records `ClaimFraudNoChunkDisproof` and does not treat window
//! expiry as a successful challenge. After the window closes, that standing
//! withdrawal still consumes the asserted burn so a later claim cannot
//! clean-verify it.

use crate::addr::{
    destination_script, network_byte, network_from_byte, reject_forbidden_destination,
};
use crate::types::{
    BridgeInstanceId, ClaimId, ClaimVerdict, OperatorId, PegOutRecord, TrustDisclosure,
    WatcherError,
};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::Network;
use std::collections::BTreeSet;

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
/// Fixed chunk count the watcher recomputes. Operators cannot omit or pad chunks.
pub const CLEMENTINE_FIXED_CHUNK_COUNT: u32 = 2;
/// Bytes per encoded assert chunk: index(4) + input(32) + output(32).
const ASSERT_CHUNK_ENCODED_LEN: usize = 68;
/// Claim header length: magic(4)+network(1)+instance(32)+operator(32)+amount(8)+burn(32)+root(32)+dest_len(2).
const CLAIM_HEADER_LEN: usize = 143;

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
    fn network(&self) -> Network;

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
        consumed_burns: &BTreeSet<[u8; 32]>,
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
        peg_outs: &[PegOutRecord],
        consumed_burns: &BTreeSet<[u8; 32]>,
    ) -> Result<(), WatcherError>;

    /// True when `first_false_chunk` is independently false and a chunk disproof can win.
    fn chunk_disproof_applies(
        &self,
        claim: &ParsedBridgeClaim,
        bundle: &[u8],
        first_false_chunk: u32,
    ) -> Result<bool, WatcherError>;
}

/// One committed intermediate-state chunk. Expected output is never carried on the wire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitVm2AssertChunk {
    pub chunk_index: u32,
    pub input_state: [u8; 32],
    pub output_state: [u8; 32],
}

/// Clementine-format BitVM2 claim envelope (fixed tranche, Groth16 assert-root commitment).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClementineClaimPayload {
    pub network: Network,
    pub instance_id: BridgeInstanceId,
    pub operator: OperatorId,
    pub amount_sats: u64,
    pub asserted_burn_txid: [u8; 32],
    pub asserted_btc_destination: String,
    pub assert_root: [u8; 32],
}

impl ClementineClaimPayload {
    pub fn encode(&self) -> Result<Vec<u8>, WatcherError> {
        let dest_bytes = self.asserted_btc_destination.as_bytes();
        if dest_bytes.is_empty() || dest_bytes.len() > 128 {
            return Err(WatcherError::InvalidInput(
                "claim destination length out of bounds (1..=128)".into(),
            ));
        }
        let dest_len = u16::try_from(dest_bytes.len()).map_err(|_| {
            WatcherError::InvalidInput("claim destination length does not fit u16".into())
        })?;
        let mut out = Vec::with_capacity(CLAIM_HEADER_LEN + dest_bytes.len());
        out.extend_from_slice(CLEMENTINE_CLAIM_MAGIC);
        out.push(network_byte(self.network));
        out.extend_from_slice(&self.instance_id.0);
        out.extend_from_slice(&self.operator.0);
        out.extend_from_slice(&self.amount_sats.to_be_bytes());
        out.extend_from_slice(&self.asserted_burn_txid);
        out.extend_from_slice(&self.assert_root);
        out.extend_from_slice(&dest_len.to_be_bytes());
        out.extend_from_slice(dest_bytes);
        Ok(out)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, WatcherError> {
        if raw.len() < CLAIM_HEADER_LEN || &raw[0..4] != CLEMENTINE_CLAIM_MAGIC {
            return Err(WatcherError::InvalidInput(
                "invalid Clementine BitVM2 claim magic or length".into(),
            ));
        }
        let network = network_from_byte(raw[4])?;
        let mut instance = [0u8; 32];
        instance.copy_from_slice(&raw[5..37]);
        let mut operator = [0u8; 32];
        operator.copy_from_slice(&raw[37..69]);
        let amount_sats = u64::from_be_bytes(raw[69..77].try_into().unwrap());
        let mut burn_txid = [0u8; 32];
        burn_txid.copy_from_slice(&raw[77..109]);
        let mut assert_root = [0u8; 32];
        assert_root.copy_from_slice(&raw[109..141]);
        let dest_len = usize::from(u16::from_be_bytes(raw[141..143].try_into().unwrap()));
        if dest_len == 0 || dest_len > 128 || raw.len() != CLAIM_HEADER_LEN + dest_len {
            return Err(WatcherError::InvalidInput(
                "invalid Clementine BitVM2 claim destination length".into(),
            ));
        }
        let dest = String::from_utf8(raw[CLAIM_HEADER_LEN..].to_vec())
            .map_err(|_| WatcherError::InvalidInput("non-UTF-8 claim destination".into()))?;
        Ok(Self {
            network,
            instance_id: BridgeInstanceId(instance),
            operator: OperatorId(operator),
            amount_sats,
            asserted_burn_txid: burn_txid,
            asserted_btc_destination: dest,
            assert_root,
        })
    }
}

/// Public inputs the watcher binds into every honest state transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimPublicInputs {
    pub network: Network,
    pub property_id: u32,
    pub instance_id: BridgeInstanceId,
    pub burn_txid: [u8; 32],
    pub amount_sats: u64,
    pub dest_script: Vec<u8>,
}

impl ClaimPublicInputs {
    pub fn hash(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(128 + self.dest_script.len());
        buf.extend_from_slice(b"CLM2-PUBLIC-INPUTS-V2");
        buf.push(network_byte(self.network));
        buf.extend_from_slice(&self.property_id.to_be_bytes());
        buf.extend_from_slice(&self.instance_id.0);
        buf.extend_from_slice(&self.burn_txid);
        buf.extend_from_slice(&self.amount_sats.to_be_bytes());
        buf.extend_from_slice(&(self.dest_script.len() as u16).to_be_bytes());
        buf.extend_from_slice(&self.dest_script);
        sha256(&buf)
    }
}

pub fn seed_input_state(public: &ClaimPublicInputs) -> [u8; 32] {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(b"CLM2-SEED-V2");
    buf.extend_from_slice(&public.hash());
    sha256(&buf)
}

pub fn step_output_state(
    public: &ClaimPublicInputs,
    chunk_index: u32,
    input: &[u8; 32],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(80);
    buf.extend_from_slice(b"CLM2-STEP-V2");
    buf.extend_from_slice(&public.hash());
    buf.extend_from_slice(&chunk_index.to_be_bytes());
    buf.extend_from_slice(input);
    sha256(&buf)
}

/// Build the unique honest assert bundle for these public inputs.
pub fn honest_assert_bundle(
    public: &ClaimPublicInputs,
    chunk_count: u32,
) -> Result<ClementineAssertBundle, WatcherError> {
    if chunk_count == 0 || chunk_count as usize > MAX_ASSERT_CHUNKS {
        return Err(WatcherError::InvalidInput(
            "honest assert chunk count out of bounds".into(),
        ));
    }
    let mut input = seed_input_state(public);
    let mut chunks = Vec::with_capacity(chunk_count as usize);
    for i in 0..chunk_count {
        let output = step_output_state(public, i, &input);
        chunks.push(BitVm2AssertChunk {
            chunk_index: i,
            input_state: input,
            output_state: output,
        });
        input = output;
    }
    Ok(ClementineAssertBundle {
        network: public.network,
        instance_id: public.instance_id,
        chunks,
    })
}

/// Clementine-format BitVM2 assert bundle encoding committed verification chunks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClementineAssertBundle {
    pub network: Network,
    pub instance_id: BridgeInstanceId,
    pub chunks: Vec<BitVm2AssertChunk>,
}

impl ClementineAssertBundle {
    /// Compute the deterministic `assert_root` committing to network, instance, and every chunk.
    pub fn compute_assert_root(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(80 + self.chunks.len() * ASSERT_CHUNK_ENCODED_LEN);
        buf.extend_from_slice(b"CLM2-ASSERT-ROOT-V2");
        buf.push(network_byte(self.network));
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
        let mut out = Vec::with_capacity(41 + self.chunks.len() * ASSERT_CHUNK_ENCODED_LEN);
        out.extend_from_slice(CLEMENTINE_ASSERT_MAGIC);
        out.push(network_byte(self.network));
        out.extend_from_slice(&self.instance_id.0);
        out.extend_from_slice(&(self.chunks.len() as u32).to_be_bytes());
        for c in &self.chunks {
            out.extend_from_slice(&c.chunk_index.to_be_bytes());
            out.extend_from_slice(&c.input_state);
            out.extend_from_slice(&c.output_state);
        }
        Ok(out)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, WatcherError> {
        if raw.len() < 41 || &raw[0..4] != CLEMENTINE_ASSERT_MAGIC {
            return Err(WatcherError::InvalidInput(
                "invalid Clementine assert bundle magic or header".into(),
            ));
        }
        let network = network_from_byte(raw[4])?;
        let mut instance = [0u8; 32];
        instance.copy_from_slice(&raw[5..37]);
        let count = u32::from_be_bytes(raw[37..41].try_into().unwrap()) as usize;
        if count == 0 || count > MAX_ASSERT_CHUNKS {
            return Err(WatcherError::InvalidInput(format!(
                "invalid assert chunk count {count}"
            )));
        }
        let expected_len = 41 + count * ASSERT_CHUNK_ENCODED_LEN;
        if raw.len() != expected_len {
            return Err(WatcherError::InvalidInput(format!(
                "assert bundle length mismatch: expected {expected_len}, got {}",
                raw.len()
            )));
        }
        let mut chunks = Vec::with_capacity(count);
        for i in 0..count {
            let base = 41 + i * ASSERT_CHUNK_ENCODED_LEN;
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
            chunks.push(BitVm2AssertChunk {
                chunk_index,
                input_state,
                output_state,
            });
        }
        Ok(Self {
            network,
            instance_id: BridgeInstanceId(instance),
            chunks,
        })
    }
}

/// Clementine-format BitVM2 adapter (§2.1: Groth16 chunk disproof + explicit council disclosure).
#[derive(Clone, Debug)]
pub struct ClementineBitVm2Adapter {
    pub network: Network,
    pub bridge_name: String,
    pub property_id: u32,
    pub fixed_tranche_sats: u64,
    pub setup_signer_count: u16,
    pub challenge_window_secs: u64,
    pub min_l1_burn_confirmations: u64,
    pub expected_chunk_count: u32,
    /// Deployed trust addition (§2.1): MUST be disclosed rather than hidden.
    pub security_council_note: Option<String>,
}

impl ClementineBitVm2Adapter {
    pub fn clementine_reference(network: Network, property_id: u32) -> Self {
        Self {
            network,
            bridge_name: "Clementine-BitVM2".into(),
            property_id,
            fixed_tranche_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS,
            setup_signer_count: 10,
            challenge_window_secs: crate::budget::CLEMENTINE_CHALLENGE_WINDOW_SECS,
            min_l1_burn_confirmations: 6,
            expected_chunk_count: CLEMENTINE_FIXED_CHUNK_COUNT,
            security_council_note: Some(
                "3-of-5 security council spend path exists outside watcher claim verification (§2.1)"
                    .into(),
            ),
        }
    }

    pub fn public_inputs_for_claim(
        &self,
        claim: &ParsedBridgeClaim,
    ) -> Result<ClaimPublicInputs, WatcherError> {
        let dest_script = destination_script(&claim.asserted_btc_destination, self.network)?;
        Ok(ClaimPublicInputs {
            network: self.network,
            property_id: self.property_id,
            instance_id: claim.instance_id,
            burn_txid: claim.asserted_burn_txid,
            amount_sats: claim.amount_sats,
            dest_script,
        })
    }

    fn destinations_match(&self, a: &str, b: &str) -> bool {
        match (
            destination_script(a, self.network),
            destination_script(b, self.network),
        ) {
            (Ok(sa), Ok(sb)) => sa == sb,
            _ => false,
        }
    }
}

fn is_zero32(b: &[u8; 32]) -> bool {
    *b == [0u8; 32]
}

/// Required input for chunk `index`: public-input seed at 0, otherwise the
/// previous chunk's independently expected output (not the operator's claimed input).
pub fn required_chunk_input(
    public: &ClaimPublicInputs,
    bundle: &ClementineAssertBundle,
    index: u32,
) -> Result<[u8; 32], WatcherError> {
    if index == 0 {
        return Ok(seed_input_state(public));
    }
    let prev = bundle.chunks.get((index - 1) as usize).ok_or_else(|| {
        WatcherError::InvalidInput(format!("missing predecessor of chunk {index}"))
    })?;
    let prev_required = required_chunk_input(public, bundle, index - 1)?;
    Ok(step_output_state(public, prev.chunk_index, &prev_required))
}

/// True when this chunk's witnessed output or input disagrees with independent recomputation.
pub fn chunk_is_independently_false(
    public: &ClaimPublicInputs,
    bundle: &ClementineAssertBundle,
    index: u32,
) -> Result<bool, WatcherError> {
    let chunk = bundle
        .chunks
        .get(index as usize)
        .ok_or_else(|| WatcherError::InvalidInput(format!("chunk {index} out of range")))?;
    let required_input = required_chunk_input(public, bundle, index)?;
    let expected = step_output_state(public, chunk.chunk_index, &required_input);
    Ok(chunk.input_state != required_input || chunk.output_state != expected)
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

    fn network(&self) -> Network {
        self.network
    }

    fn parse_claim(
        &self,
        claim_id: ClaimId,
        raw_claim: &[u8],
        confirmed_height: u64,
        confirmed_ts: u64,
    ) -> Result<ParsedBridgeClaim, WatcherError> {
        let decoded = ClementineClaimPayload::decode(raw_claim)?;
        if decoded.network != self.network {
            return Err(WatcherError::InvalidInput(format!(
                "claim network {:?} does not match adapter network {:?}",
                decoded.network, self.network
            )));
        }
        if decoded.amount_sats != self.fixed_tranche_sats {
            return Err(WatcherError::InvalidInput(format!(
                "BitVM2 fixed tranche mismatch: claim has {} sats, expected {} sats",
                decoded.amount_sats, self.fixed_tranche_sats
            )));
        }
        if is_zero32(&decoded.instance_id.0)
            || is_zero32(&decoded.operator.0)
            || is_zero32(&decoded.assert_root)
            || is_zero32(&decoded.asserted_burn_txid)
            || is_zero32(&claim_id.0)
        {
            return Err(WatcherError::InvalidInput(
                "claim_id, instance_id, operator, assert_root, and burn_txid must be non-zero"
                    .into(),
            ));
        }
        reject_forbidden_destination(&decoded.asserted_btc_destination, self.network)?;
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
        consumed_burns: &BTreeSet<[u8; 32]>,
    ) -> Result<ClaimVerdict, WatcherError> {
        let parsed_bundle = match ClementineAssertBundle::decode(bundle) {
            Ok(b) => b,
            Err(e) => {
                return Ok(ClaimVerdict::Unverifiable {
                    reason: format!("malformed assert bundle: {e}"),
                });
            }
        };
        if parsed_bundle.network != self.network {
            return Ok(ClaimVerdict::Fraudulent {
                reason: "assert bundle network does not match adapter network".into(),
                first_false_chunk: 0,
            });
        }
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
        if parsed_bundle.chunks.len() as u32 != self.expected_chunk_count {
            return Ok(ClaimVerdict::Fraudulent {
                reason: format!(
                    "assert bundle chunk count {} != required {}",
                    parsed_bundle.chunks.len(),
                    self.expected_chunk_count
                ),
                first_false_chunk: 0,
            });
        }

        let public = match self.public_inputs_for_claim(claim) {
            Ok(p) => p,
            Err(e) => {
                return Ok(ClaimVerdict::Fraudulent {
                    reason: format!("claim public inputs rejected: {e}"),
                    first_false_chunk: 0,
                });
            }
        };
        let seed = seed_input_state(&public);

        for (i, chunk) in parsed_bundle.chunks.iter().enumerate() {
            if i == 0 && chunk.input_state != seed {
                return Ok(ClaimVerdict::Fraudulent {
                    reason: "chunk 0 input_state is not the public-input seed".into(),
                    first_false_chunk: 0,
                });
            }
            if i > 0 && chunk.input_state != parsed_bundle.chunks[i - 1].output_state {
                return Ok(ClaimVerdict::Fraudulent {
                    reason: format!("broken state continuity at Groth16 chunk {i}"),
                    first_false_chunk: chunk.chunk_index,
                });
            }
            let expected = step_output_state(&public, chunk.chunk_index, &chunk.input_state);
            if chunk.output_state != expected {
                return Ok(ClaimVerdict::Fraudulent {
                    reason: format!(
                        "invalid independently recomputed intermediate state at chunk {}",
                        chunk.chunk_index
                    ),
                    first_false_chunk: chunk.chunk_index,
                });
            }
        }

        if consumed_burns.contains(&claim.asserted_burn_txid) {
            return Ok(ClaimVerdict::Fraudulent {
                reason: "L1 peg-out burn already consumed by a prior clean claim".into(),
                first_false_chunk: 0,
            });
        }

        let matching_burn = peg_outs.iter().find(|p| {
            p.instance_id == claim.instance_id
                && p.property_id == self.property_id
                && p.burn_txid == claim.asserted_burn_txid
                && p.amount_sats == claim.amount_sats
                && self.destinations_match(&p.btc_destination, &claim.asserted_btc_destination)
                && p.confirmations >= self.min_l1_burn_confirmations
                && p.l1_height <= claim.confirmed_height
        });
        if matching_burn.is_none() {
            // Off-chain fraud only. Honest Groth16 chunks can still commit to a
            // nonexistent or mismatched burn, so chunk 0 is not independently
            // false and this adapter has no broadcastable Clementine disproof.
            return Ok(ClaimVerdict::Fraudulent {
                reason: "no matching confirmed L1 peg-out burn for claimed withdrawal".into(),
                first_false_chunk: 0,
            });
        }

        let mut basis = Vec::with_capacity(160);
        basis.extend_from_slice(b"CLM2-BASIS-V2");
        basis.push(network_byte(self.network));
        basis.extend_from_slice(&claim.claim_id.0);
        basis.extend_from_slice(&computed_root);
        basis.extend_from_slice(&claim.asserted_burn_txid);
        basis.extend_from_slice(&public.hash());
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
        let public = self.public_inputs_for_claim(claim)?;
        let required_input = required_chunk_input(&public, &parsed, first_false_chunk)?;
        let expected = step_output_state(&public, chunk.chunk_index, &required_input);
        let mut disproof_bytes = Vec::with_capacity(136);
        disproof_bytes.extend_from_slice(CLEMENTINE_DISPROOF_MAGIC);
        disproof_bytes.extend_from_slice(&claim.claim_id.0);
        disproof_bytes.extend_from_slice(&chunk.chunk_index.to_be_bytes());
        disproof_bytes.extend_from_slice(&chunk.input_state);
        disproof_bytes.extend_from_slice(&chunk.output_state);
        disproof_bytes.extend_from_slice(&expected);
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
        peg_outs: &[PegOutRecord],
        consumed_burns: &BTreeSet<[u8; 32]>,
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
        let embedded_index =
            u32::from_be_bytes(disproof.disproof_bytes[36..40].try_into().unwrap());
        if embedded_index != disproof.first_false_chunk {
            return Err(WatcherError::DisproofRecheckFailed(
                "embedded chunk_index does not match first_false_chunk".into(),
            ));
        }
        let parsed = ClementineAssertBundle::decode(bundle).map_err(|e| {
            WatcherError::DisproofRecheckFailed(format!("assert bundle undecodable: {e}"))
        })?;
        let chunk = parsed
            .chunks
            .get(disproof.first_false_chunk as usize)
            .ok_or_else(|| {
                WatcherError::DisproofRecheckFailed("disproof chunk index out of bounds".into())
            })?;
        if chunk.chunk_index != embedded_index {
            return Err(WatcherError::DisproofRecheckFailed(
                "embedded chunk_index does not match pinned bundle chunk".into(),
            ));
        }
        let public = self.public_inputs_for_claim(claim).map_err(|e| {
            WatcherError::DisproofRecheckFailed(format!("public inputs rejected: {e}"))
        })?;
        let required_input = required_chunk_input(&public, &parsed, disproof.first_false_chunk)
            .map_err(|e| WatcherError::DisproofRecheckFailed(e.to_string()))?;
        let expected = step_output_state(&public, chunk.chunk_index, &required_input);
        if chunk.output_state == expected && chunk.input_state == required_input {
            return Err(WatcherError::DisproofRecheckFailed(
                "witnessed chunk output equals independently expected output; disproof proves nothing"
                    .into(),
            ));
        }
        if &disproof.disproof_bytes[4..36] != claim.claim_id.0.as_slice()
            || &disproof.disproof_bytes[40..72] != chunk.input_state.as_slice()
            || &disproof.disproof_bytes[72..104] != chunk.output_state.as_slice()
            || &disproof.disproof_bytes[104..136] != expected.as_slice()
        {
            return Err(WatcherError::DisproofRecheckFailed(
                "disproof witness bytes do not match independently recomputed chunk".into(),
            ));
        }

        match self.verify_claim(claim, bundle, peg_outs, consumed_burns)? {
            ClaimVerdict::Fraudulent {
                first_false_chunk, ..
            } if first_false_chunk == disproof.first_false_chunk => Ok(()),
            ClaimVerdict::Fraudulent { .. } => Err(WatcherError::DisproofRecheckFailed(
                "disproof first_false_chunk does not match independently recomputed verdict".into(),
            )),
            ClaimVerdict::Clean { .. } => Err(WatcherError::DisproofRecheckFailed(
                "chunk is clean; refusing false-positive disproof (§7.2)".into(),
            )),
            ClaimVerdict::Unverifiable { reason } => Err(WatcherError::DisproofRecheckFailed(
                format!("cannot re-check disproof of unverifiable claim: {reason}"),
            )),
        }
    }

    fn chunk_disproof_applies(
        &self,
        claim: &ParsedBridgeClaim,
        bundle: &[u8],
        first_false_chunk: u32,
    ) -> Result<bool, WatcherError> {
        let parsed = ClementineAssertBundle::decode(bundle)?;
        let public = self.public_inputs_for_claim(claim)?;
        chunk_is_independently_false(&public, &parsed, first_false_chunk)
    }
}
