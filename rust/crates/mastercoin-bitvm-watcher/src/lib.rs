//! `mastercoin-bitvm-watcher` — zero-dependency BitVM2/BitVM3 bridge-agnostic
//! watcher/challenger core, Clementine BitVM2 claim-format adapter, and
//! Federation `m-of-n` + BitVM2 `mBTC` wrapped-BTC backing verifier.
//!
//! Implements `doc/mastercoin/BITVM-WATCHER-DESIGN.md` (§§1–8) and
//! `doc/mastercoin/BITVM-BRIDGE.md` (§§3–4) with zero external `crates.io`
//! dependencies and `#![forbid(unsafe_code)]`.
//!
//! Standing trust-language rule: a BitVM bridge is **trust-minimized under a
//! 1-of-n honesty assumption** — never "trustless." A Federation `m-of-n`
//! bridge is **custodial on the `m-of-n` signer quorum**. Both disclosures are
//! emitted explicitly in every public status report and verification receipt.
//!
//! The live regtest path is `dispute_slice`: observe a confirmed Assert from
//! the `mastercoin-bitvm` pre-signed graph and broadcast Disprove for a false
//! ADD. The Clementine adapter still cannot produce an on-chain disproof for a
//! claim whose chunks are honest and whose L1 burn is missing. That gap is
//! unsolved here and is not wired to a real node.
//!
//! Consumed-burn snapshots are a caller API (`save_consumed_burns` /
//! `load_consumed_burns`). A new `WatcherEngine` starts empty; the drill
//! binary does not persist that set across process restarts.

#![forbid(unsafe_code)]

pub mod addr;
pub mod budget;
pub mod bundle;
pub mod capital;
pub mod claim_format;
pub mod dispute_slice;
pub mod ledger;
pub mod mbtc_bridge;
pub mod rpc;
pub mod types;
pub mod watcher;

pub use addr::{
    destination_script, parse_address_for_network, reject_forbidden_destination,
    vault_address_commits_to_script_hash,
};
pub use budget::{
    broadcast_parallel, evaluate_step_budget, BudgetAlert, ClaimScheduleEntry, DeadlineScheduler,
    FeeRelayPolicy, MinerRelayPath, NonStandardRelay, ParallelRelayReport, PipelineStep,
    BITVM2_PAPER_WINDOW_SECS, BROADCAST_BUDGET_SECS, BUMP_INTERVAL_BLOCKS,
    CLEMENTINE_CHALLENGE_WINDOW_SECS, DETECT_BUDGET_SECS, DISPROOF_BUDGET_SECS,
    FETCH_PIN_BUDGET_SECS, MIN_INDEPENDENT_RELAY_PATHS, TOTAL_WORST_CASE_BUDGET_SECS,
    VERIFY_BUDGET_SECS,
};
pub use bundle::{
    BundleStore, PinnedBundle, RetentionPolicy, MAX_BUNDLE_BYTES, MAX_BUNDLE_COUNT,
    MAX_BUNDLE_STORE_BYTES, RETENTION_VERIFIED_EXTRA_SECS,
};
pub use capital::{
    CapitalAccountingSnapshot, CapitalLedger, DEFAULT_CONCURRENCY, DEFAULT_DISPUTE_BUDGET_SATS,
    DEFAULT_OPERATING_FLOAT_SATS, LOW_FLOAT_ALERT_SATS,
};
pub use claim_format::{
    chunk_is_independently_false, honest_assert_bundle, required_chunk_input, seed_input_state,
    step_output_state, BitVm2AssertChunk, ClaimFormatAdapter, ClaimPublicInputs,
    ClementineAssertBundle, ClementineBitVm2Adapter, ClementineClaimPayload, DisproofArtifact,
    ParsedBridgeClaim, CLEMENTINE_ASSERT_MAGIC, CLEMENTINE_CLAIM_MAGIC,
    CLEMENTINE_DEFAULT_TRANCHE_SATS, CLEMENTINE_DISPROOF_MAGIC, CLEMENTINE_FIXED_CHUNK_COUNT,
    MAX_ASSERT_CHUNKS,
};
pub use dispute_slice::{
    decode_asserted_claim, prepare_disprove_tx, ChallengeOutcome, DisputeSliceWatcher,
    ObservedAssertion, MAX_ASSERTION_SCAN_BLOCKS,
};
pub use ledger::{
    escape_json, ClaimLedger, DataUnavailableFlag, GracefulExitManager, GracefulExitNotice,
    LedgerEntry, LedgerEvent, PublicStatusPayload, SignedStatusReport, DEAD_MAN_SILENCE_SECS,
    GRACEFUL_EXIT_MIN_WINDOWS, MCBW_ANCHOR_LEN, MCBW_ANCHOR_MAGIC, MCBW_ANCHOR_VERSION,
    STATUS_SIG_TAG,
};
pub use mbtc_bridge::{
    FederationMbtcController, MbtcBackingMode, MbtcGrantOrder, MbtcPegoutOrder, MbtcPorSnapshot,
    MbtcPropertyProfile, MbtcVerificationReceipt, FULL_BACKING_BPS, MAX_FEDERATION_SIGNERS,
    MIN_FEDERATION_THRESHOLD,
};
pub use rpc::LoopbackRpc;
pub use types::{
    BridgeInstanceId, BundleHash, BundleProvenance, ClaimId, ClaimState, ClaimVerdict,
    DataEscalationStage, KeyDomainConfig, OperatorId, PegOutRecord, TrustDisclosure, WatcherError,
};
pub use watcher::{
    TrackedClaim, WatcherEngine, CONSUMED_BURN_SNAPSHOT_MAGIC, CONSUMED_BURN_SNAPSHOT_VERSION,
    MAX_MISSING_DETAIL_BYTES, MAX_PEG_OUT_RECORDS, MIN_OBSERVE_CONFIRMATIONS,
};
