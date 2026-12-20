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
//! ## Status (sub-job 2 of 3: pure-hash prototype)
//!
//! Implemented and unit-tested at low difficulty (runs in seconds):
//! the Distance Puzzle predicate as exact 256-bit modular integer
//! comparison ([`distance`], [`u256`]); deterministic + bucketed key
//! generation and an original sorted-target solver ([`keygen`]); the
//! pure-hash prover with distinctness backtracking and the mu
//! permutation audit, behind the burn-first one-time lock
//! ([`prover`], [`lock`]); the off-chain verifier mirror
//! ([`verifier`]); BIP 143 chained digests over OP_CODESEPARATOR
//! suffixes ([`sighash`]); a CPU grinder over `nLockTime` /
//! `vin[0].nSequence` that leaves the single Omni OP_RETURN free for
//! the Class C payload ([`grinder`], [`nonce`]); prototype
//! schedule-v0 witness-script construction plus exact BIP 141
//! P2SH-P2WSH wrapping ([`script`]) with a minimal stack interpreter
//! for the emitted opcode subset ([`script_eval`]); and Class C
//! template/finalization with recipient discipline ([`template`]).
//!
//! Explicitly *not* claimed (see the milestone doc
//! `doc/mastercoin/PQSB-PROTOTYPE-MILESTONE.md`): schedule v0 is our
//! own small-parameter membership script, **not** the published
//! 2,526-byte pool-depth/pin schedule — at published parameters
//! (N=105, h=8) the builder computes 2,552 counted ops and refuses
//! with `ScriptPolicy` rather than emitting a nonstandard script.
//! Openings are the 32-byte scalars (not yet ECDSA Sigma values), so
//! the distance relation is enforced by the off-chain mirror, while
//! on-chain script enforces pool membership. Closing those gaps is
//! the published-schedule transcription and Gate 1 regtest work
//! (sub-job 3). The sub-job 1 fail-closed skeleton types
//! (`SkeletonProver`, `SkeletonGrinder`, `SkeletonVerifier`) are
//! retained for consumers that must be unable to produce a spend.
//! Nothing here broadcasts anything or can move mainnet funds.
//!
//! ## Clean-room provenance (Gate 3 hard rule)
//!
//! Licence: MIT (workspace). This crate is original work written for
//! Mastercoin. Upstream EspressoSystems PQSB source carries **no
//! licence** and was **not opened, read, translated, copied, or
//! paraphrased** for this code — in particular not the solver's
//! secret-scalar table or search loop. The solver here was derived
//! from the published predicate definition plus the specification's
//! own statement that the signer sorts its scalars and binary
//! searches them; the stack schedule is an original small-parameter
//! design whose genesis is documented in [`script`]. Published
//! specification sources used (see the design doc, section 6, for
//! full citations):
//!
//! 1. gets, Fisch, Buenz (Espresso Systems), "Practical Quantum Safe
//!    Bitcoin", Delving Bitcoin topic 3228, 2026-12-05.
//! 2. gets, Fisch, Buenz, "Practical Quantum-Safe Bitcoin Without Soft
//!    Forks" (paper linked from source 1).
//! 3. Decentralized Thoughts, "Post-Quantum Bitcoin Without a Soft Fork:
//!    Introspection Signatures and the Distance Puzzle", 2026-12-07.
//! 4. BIP 141/143/68/125; in-repo QSB design record (context only).
//!
//! If a behavior turns out to be knowable only from Espresso source, the
//! rule is to stop and report the gap — never to read the source. The one
//! known such-shaped gap is documented on [`script`]: the exact
//! published witness-script stack schedule must be transcribed from the
//! paper's section 6.4 text (a published source) by later work; this
//! prototype ships its own schedule instead and labels it everywhere.

pub mod distance;
pub mod error;
pub mod grinder;
pub mod keygen;
pub mod lock;
pub mod nonce;
pub mod params;
pub mod prover;
pub mod script;
pub mod script_eval;
pub mod sighash;
pub mod template;
pub mod u256;
pub mod verifier;

pub use error::PqsbError;
pub use grinder::{grind_transaction, nonce_at, persist_hit_record, PrototypeGrindHit};
pub use keygen::{intervals_disjoint, SecretPool, SolverTable};
pub use lock::{LockState, OneTimeLock};
pub use params::{PqsbParams, PuzzleParams, SecurityProfile};
pub use prover::{DistanceProver, PositionSelection, Prover, SpendWitness};
pub use script::{
    build_prototype_witness_script, build_witness_script, wrap_p2sh_p2wsh, CommitmentPool,
    P2shP2wshWrapper,
};
pub use sighash::chained_bip143_digests;
pub use template::{build_class_c_template, finalize_spend, ClassCTemplateArgs};
pub use u256::U256;
pub use verifier::{verify_prototype_spend, verify_with_script, DistanceVerifier, Verifier};
