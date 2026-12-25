//! # mastercoin-pqsb — clean-room PQSB-SegWit prototype (issue #65)
//!
//! ## SECURITY LEVEL, UP FRONT
//!
//! A lock built from this crate's design targets **80–96 bits of classical
//! forgery resistance while a spend is unconfirmed in the mempool**
//! (the configured [`SecurityProfile`]), and **~150-bit classical
//! security at rest** before anything is revealed. The in-flight window
//! is the deliberate price of standard P2WSH mempool relay. This crate is
//! the *operational-spend* line; **Config A QSB remains Mastercoin's
//! high-assurance treasury line** and is not superseded by anything here.
//! Full derivation: `doc/mastercoin/PQSB-SEGWIT-DESIGN.md` section 4 and
//! `contrib/mastercoin/tools/pqsb_gate2_math.py`.
//!
//! ## Status (full on-chain 2,526-byte / 201-op `PQSB-SegWit` + pure-hash prototype)
//!
//! - [`segwit_v0`]: **Full on-chain 2,526-byte, 201-counted-op, 44-witness-item,
//!   33-ECDSA-check `PQSB-SegWit` (`P2SH-P2WSH`) implementation** derived cleanly
//!   from the published specifications:
//!   - 105-bucketed BIP 62 Low-S hemisphere keygen (`s_j in [1, (q-1)/2]`,
//!     all 210 acceptance intervals `W_{L_59} +/- s_j` pairwise disjoint,
//!     keyed Fisher-Yates shuffled, redacted `Debug`, zeroized on `Drop`);
//!   - `c = 3` multi-position pins (`p_1 = j_2 - j_1 + 51`, `p_2 = |j_4 - j_3|`,
//!     `p_3 = j_5 + j_6 - j_7`) reproducing `P_VAL ≈ 0.4351` and `F_MU1 ≈ 0.5722`;
//!   - 8 chained paired-`OP_CHECKSIGVERIFY` ECDSA distance blocks across
//!     8 `OP_CODESEPARATOR`s (`z_0..z_8`) + hybrid 33-byte co-signer check;
//!   - BIP 113-safe (`500_000_000 <= nLockTime < MTP`) and BIP 68-disabled
//!     (`vin[0].nSequence >= 0x8000_0000`) CPU grinder leaving the single
//!     `OP_RETURN` free for Omni Class C payloads;
//!   - Full ECDSA + `MINIMALDATA` + `CLEANSTACK` off-chain verifier mirror
//!     ([`script_eval::eval_segwit_witness_script`], [`segwit_v0::verify_segwit_spend`]),
//!     proven end-to-end on live `omnicored -regtest -acceptnonstdtxn=0`
//!     (`contrib/mastercoin/tools/regtest_pqsb_gate1.py`).
//! - [`distance`], [`u256`], [`keygen`], [`sighash`], [`grinder`], [`nonce`],
//!   [`template`], [`lock`]: Shared modular arithmetic, sorted-target solver,
//!   chained BIP 143 digests, burn-first one-time lock (in-memory [`OneTimeLock`]
//!   + [`burn_lock_once`]), and Class C
//!   recipient/Exodus/self-reuse discipline. The persistent burn lives in
//!   the OS-locked SR-1 `SingleUseStore` registry canonical to the lock's
//!   co-signer key; there is no caller-supplied lock-file path.
//! - [`script`], [`prover`], [`verifier`]: Earlier small-parameter `schedule-v0`
//!   pure-hash membership prototype and sub-job 1 fail-closed `Skeleton*` stubs,
//!   retained so existing unit/E2E consumers stay source-compatible.
//! - Nothing in this library opens network sockets or broadcasts transactions.
//!   The CLI (`mastercoin-pqsb`) refuses `Network::Mainnet` spends by default;
//!   a mainnet spend may proceed only through the guarded opt-in in
//!   [`mainnet_guard`] (explicit `--enable-mainnet` flag + typed confirmation,
//!   `bits80`+ profile, existing lock registry, classical P2PKH/P2SH outputs
//!   for `spend-class-c` or standard P2PKH/P2SH/P2WPKH/P2WSH/P2TR non-Exodus
//!   outputs for `spend-btc`, bounded fee) and still only ever builds hex.
//!
//! ## Clean-room provenance (Gate 3 hard rule)
//!
//! Licence: MIT (workspace), zero external `crates.io` dependencies. Upstream
//! `EspressoSystems/PQSB` source carries **no licence** and was **never opened,
//! browsed, searched, read, translated, copied, or paraphrased** at any stage
//! of this work. Every equation, stack depth, multi-position pin schedule,
//! bucketed Low-S keygen rule, and paired-`OP_CHECKSIGVERIFY` block was derived
//! from first principles from the published specifications cited in
//! `doc/mastercoin/PQSB-SEGWIT-DESIGN.md` section 6:
//!
//! 1. gets, Fisch, Buenz (Espresso Systems), "Practical Quantum Safe Bitcoin",
//!    Delving Bitcoin topic 3228, 2026-12-05.
//! 2. gets, Fisch, Buenz, "Practical Quantum-Safe Bitcoin Without Soft Forks"
//!    (published paper linked from source 1).
//! 3. Decentralized Thoughts, "Post-Quantum Bitcoin Without a Soft Fork:
//!    Introspection Signatures and the Distance Puzzle", 2026-12-07.
//! 4. BIPs 62, 66, 68, 113, 125, 141, 143, 146; in-repo QSB design record.

pub mod distance;
pub mod error;
pub mod grinder;
pub mod keygen;
pub mod lock;
pub mod mainnet_guard;
pub mod nonce;
pub mod params;
pub mod prover;
pub mod script;
pub mod script_eval;
pub mod segwit_v0;
pub mod sighash;
pub mod template;
pub mod u256;
pub mod verifier;

pub use error::PqsbError;
pub use grinder::{grind_transaction, nonce_at, persist_hit_record, PrototypeGrindHit};
pub use keygen::{intervals_disjoint, SecretPool, SolverTable};
pub use lock::{
    burn_lock_once, create_lock_registry, create_lock_registry_in, lock_registry_dir,
    lock_registry_path, lock_registry_path_in, open_lock_registry, open_lock_registry_in,
    LockState, OneTimeLock,
};
pub use mainnet_guard::{
    mainnet_btc_min_fee_floor_sats, mainnet_min_fee_floor_sats, profile_is_mainnet_eligible,
    serialized_btc_spend_vsize_upper_bound, serialized_spend_vsize_upper_bound,
    validate_existing_lock_registry, validate_mainnet_btc_spend,
    validate_mainnet_grind_nonce_space, validate_mainnet_omni_payload, validate_mainnet_spend,
    MainnetSpendRequest, MAINNET_CONFIRMATION_PHRASE, MAINNET_DUST_SATS, MAINNET_MAX_FEE_SATS,
    MAINNET_MAX_TRIALS_EXPECTED_MULTIPLE, MAINNET_MIN_FEE_SATS, MAINNET_MIN_IN_FLIGHT_BITS,
    MAINNET_MIN_RELAY_FEE_RATE_SATS_PER_KVB,
};
pub use params::{PqsbParams, PuzzleParams, SecurityProfile};
pub use prover::{DistanceProver, PositionSelection, Prover, SpendWitness};
pub use script::{
    build_prototype_witness_script, build_witness_script, wrap_p2sh_p2wsh, CommitmentPool,
    P2shP2wshWrapper,
};
pub use script_eval::{
    decode_minimal_scriptnum, encode_minimal_scriptnum, eval_segwit_witness_script,
};
pub use segwit_v0::{
    build_published_witness_script, count_pin_permutation_mu, default_grind_threads,
    derive_ephemeral_block_pubkeys, exact_der_len_scalar_band, finalize_segwit_btc_spend,
    finalize_segwit_spend, grind_segwit_transaction, grind_segwit_transaction_with_options,
    resolve_live_depths_and_pins, verify_segwit_spend, PinResolution, SegwitGrindHit,
    SegwitGrindOptions, SegwitKeyMaterial, SegwitPositionCatch, SegwitProver, SegwitPublicLock,
    SegwitSelection, ThresholdSchedule, FIXED_R_BE32,
};
pub use sighash::{chained_bip143_digests, PreparedBip143Chain, TrialDigestContext};
pub use template::{
    build_btc_template, build_class_c_template, finalize_spend, validate_btc_recipient_address,
    validate_btc_recipient_script, validate_prevout_against_raw_tx, BtcTemplateArgs,
    ClassCTemplateArgs,
};
pub use u256::U256;
pub use verifier::{verify_prototype_spend, verify_with_script, DistanceVerifier, Verifier};
