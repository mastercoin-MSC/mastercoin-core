//! One-time lock lifecycle (security checklist items 4 and 9).
//!
//! A PQSB lock is a HORS-class one-time object: its security numbers are
//! void after a second spend reveals more openings. The state machine is
//! therefore deliberately one-way and burn-first:
//!
//!   Unused --begin_spend()--> Burned   (material handed out exactly once)
//!   Unused --burn()---------> Burned   (owner aborts)
//!   Burned --anything-------> Err(LockAlreadyUsed)
//!
//! The transition happens *before* any spend material is returned, so a
//! crash, a failed grind, or a lost broadcast can never leave the pool
//! reusable (reserve before broadcast, never release on error). There is
//! deliberately no method that moves Burned back to Unused.

use std::path::{Path, PathBuf};

use mastercoin_wire::hash::Sha256;
use mastercoin_wire::single_use::{NoncePoint33, SingleUseStore};
use mastercoin_wire::Network;

use crate::error::PqsbError;
use crate::params::PqsbParams;
use crate::segwit_v0::SegwitPublicLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockState {
    Unused,
    Burned,
}

/// Owner-side handle on one lock's secret material slot. Sub-job 1 has no
/// secret material to hold (keygen is sub-job 2); the handle exists now
/// so the one-time discipline is part of the API from the first commit,
/// not bolted on after the prover exists.
#[derive(Debug)]
pub struct OneTimeLock {
    params: PqsbParams,
    state: LockState,
}

impl OneTimeLock {
    pub fn new(params: PqsbParams) -> Self {
        Self {
            params,
            state: LockState::Unused,
        }
    }

    pub fn params(&self) -> &PqsbParams {
        &self.params
    }

    pub fn state(&self) -> LockState {
        self.state
    }

    /// Begins the lock's single spend, burning it in the same step.
    /// Returns the params the prover must honor. Any later call — after
    /// success, failure, or an explicit burn — is refused.
    ///
    /// Mutation anchor (checklist item 12): deleting the state assignment
    /// below must redden `second_spend_attempt_is_refused`.
    pub fn begin_spend(&mut self) -> Result<PqsbParams, PqsbError> {
        match self.state {
            LockState::Unused => {
                self.state = LockState::Burned;
                Ok(self.params)
            }
            LockState::Burned => Err(PqsbError::LockAlreadyUsed),
        }
    }

    /// Explicit retirement without spending (e.g. pool suspected exposed).
    pub fn burn(&mut self) {
        self.state = LockState::Burned;
    }
}

fn store_err(e: mastercoin_wire::WireError) -> PqsbError {
    PqsbError::InvalidParams(format!("one-time lock registry: {e}"))
}

/// Canonical registry directory for PQSB one-time locks: `$HOME/.mastercoin-pqsb`
/// (`USERPROFILE` on Windows). It is derived from the OS user profile only —
/// never from a caller-supplied path or flag — so a spend cannot be steered at
/// a fresh, empty registry by repointing a `--lock-state` argument (no such
/// flag exists anymore).
pub fn lock_registry_dir() -> Result<PathBuf, PqsbError> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|h| !h.is_empty())
        .ok_or_else(|| {
            PqsbError::InvalidParams(
                "cannot locate the one-time lock registry: neither HOME nor USERPROFILE is set; \
                 refusing to guess a location"
                    .into(),
            )
        })?;
    Ok(PathBuf::from(home).join(".mastercoin-pqsb"))
}

/// Canonical registry path for one lock, keyed by its co-signer pubkey (the
/// lock's stable public identity, deterministically derived from its seed).
pub fn lock_registry_path_in(dir: &Path, cosigner_pubkey: &[u8; 33]) -> PathBuf {
    SingleUseStore::issuer_registry_path(dir, cosigner_pubkey)
}

/// Canonical registry path for one lock under [`lock_registry_dir`].
pub fn lock_registry_path(cosigner_pubkey: &[u8; 33]) -> Result<PathBuf, PqsbError> {
    Ok(lock_registry_path_in(&lock_registry_dir()?, cosigner_pubkey))
}

/// Explicitly create a lock's single-use registry (bound to its co-signer key)
/// in `dir`, or open the existing one. The spend path uses
/// [`open_lock_registry_in`] and never creates, so deleting a registry makes
/// later spends fail closed instead of resurrecting the pool. This legacy
/// entry point records no `(network, profile, script)` binding, so CLI lock
/// creation uses [`create_lock_registry_for_lock_in`] and the spend path
/// refuses unbound registries via [`verify_lock_binding`].
pub fn create_lock_registry_in(
    dir: &Path,
    cosigner_pubkey: [u8; 33],
) -> Result<SingleUseStore, PqsbError> {
    std::fs::create_dir_all(dir)
        .map_err(|e| PqsbError::InvalidParams(format!("create lock registry dir: {e}")))?;
    let path = lock_registry_path_in(dir, &cosigner_pubkey);
    if path.exists() {
        SingleUseStore::open_for_issuer(&path, cosigner_pubkey).map_err(store_err)
    } else {
        SingleUseStore::create_for_issuer(&path, cosigner_pubkey).map_err(store_err)
    }
}

/// Explicitly create (or reopen) a lock's registry at the canonical location.
pub fn create_lock_registry(cosigner_pubkey: [u8; 33]) -> Result<SingleUseStore, PqsbError> {
    create_lock_registry_in(&lock_registry_dir()?, cosigner_pubkey)
}

/// Open a lock's *existing* registry in `dir`. A missing registry is an error
/// and is never recreated here: an empty registry would resurrect a burned
/// one-time pool (SR-1/SR-2).
pub fn open_lock_registry_in(
    dir: &Path,
    cosigner_pubkey: [u8; 33],
) -> Result<SingleUseStore, PqsbError> {
    let path = lock_registry_path_in(dir, &cosigner_pubkey);
    SingleUseStore::open_for_issuer(&path, cosigner_pubkey).map_err(store_err)
}

/// Open a lock's *existing* registry at the canonical location.
pub fn open_lock_registry(cosigner_pubkey: [u8; 33]) -> Result<SingleUseStore, PqsbError> {
    open_lock_registry_in(&lock_registry_dir()?, cosigner_pubkey)
}

/// Digest binding one lock registry to exactly one public lock:
/// `(network, threshold schedule, witness program, funding
/// scriptPubKey)` under its co-signer key. The co-signer key alone
/// does not determine any of these (it is seed-derived only), so
/// without this binding a wrong `--profile` or a registry created on
/// another network would satisfy the spend path and burn the funded
/// lock for an unspendable transaction.
pub fn lock_binding_digest(lock: &SegwitPublicLock) -> [u8; 32] {
    let network_tag: u8 = match lock.network {
        Network::Mainnet => 0,
        Network::Testnet => 1,
        Network::Regtest => 2,
    };
    let mut h = Sha256::new();
    h.update(b"mastercoin-pqsb/lock-binding/v1");
    h.update(&[network_tag]);
    h.update(lock.schedule.der_lengths());
    h.update(&lock.schedule.max_mu().to_be_bytes());
    h.update(&lock.schedule.nominal_in_flight_bits().to_be_bytes());
    h.update(&lock.cosigner_pubkey);
    h.update(&lock.wrapper.witness_program);
    h.update(&(lock.wrapper.script_pubkey.len() as u32).to_be_bytes());
    h.update(&lock.wrapper.script_pubkey);
    h.finalize()
}

/// Create (or reopen) a lock registry in `dir` and bind it to `lock`'s
/// `(network, profile, script)` identity. The binding is immutable:
/// reopening with the same lock is idempotent, a different network,
/// profile, or lock script refuses, and an already-burned lock
/// refuses with [`PqsbError::LockAlreadyUsed`] — callers must not
/// hand out a funding address after any of these refusals.
pub fn create_lock_registry_for_lock_in(
    dir: &Path,
    lock: &SegwitPublicLock,
) -> Result<SingleUseStore, PqsbError> {
    let store = create_lock_registry_in(dir, lock.cosigner_pubkey)?;
    if lock_is_burned(&store, &lock.cosigner_pubkey)? {
        return Err(PqsbError::LockAlreadyUsed);
    }
    store
        .claim_bind_context(&lock.cosigner_pubkey, lock_binding_digest(lock))
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("already burned") {
                PqsbError::LockAlreadyUsed
            } else if msg.contains("different context") {
                PqsbError::InvalidParams(
                    "one-time lock registry is bound to a different (network, profile, \
                     lock script) than requested; refusing (check --network/--profile)"
                        .into(),
                )
            } else {
                store_err(e)
            }
        })?;
    Ok(store)
}

/// [`create_lock_registry_for_lock_in`] at the canonical location.
pub fn create_lock_registry_for_lock(
    lock: &SegwitPublicLock,
) -> Result<SingleUseStore, PqsbError> {
    create_lock_registry_for_lock_in(&lock_registry_dir()?, lock)
}

/// Verify, before any burn, that `store` was created for exactly this
/// public lock. An unbound registry (created before bindings were
/// recorded, or by the legacy unbound creation path) and a registry
/// bound to another network/profile/script both fail closed.
pub fn verify_lock_binding(
    store: &SingleUseStore,
    lock: &SegwitPublicLock,
) -> Result<(), PqsbError> {
    if store.issuer() != Some(lock.cosigner_pubkey) {
        return Err(PqsbError::InvalidParams(
            "one-time lock registry is not bound to this lock's co-signer key; refusing".into(),
        ));
    }
    match store
        .bound_context_digest(&lock.cosigner_pubkey)
        .map_err(store_err)?
    {
        Some(digest) if digest == lock_binding_digest(lock) => Ok(()),
        Some(_) => Err(PqsbError::InvalidParams(
            "one-time lock registry is bound to a different (network, profile, lock script) \
             than this request; refusing before burn (check --network/--profile)"
                .into(),
        )),
        None => Err(PqsbError::InvalidParams(
            "one-time lock registry has no (network, profile, lock script) binding \
             (created before binding was recorded or by an unbound path); refusing"
                .into(),
        )),
    }
}

/// Whether this lock's burn record is already in `store`.
pub fn lock_is_burned(
    store: &SingleUseStore,
    cosigner_pubkey: &[u8; 33],
) -> Result<bool, PqsbError> {
    if store.issuer() != Some(*cosigner_pubkey) {
        return Err(PqsbError::InvalidParams(
            "one-time lock registry is not bound to this lock's co-signer key; refusing".into(),
        ));
    }
    let claim = NoncePoint33::from_array(*cosigner_pubkey).map_err(store_err)?;
    store.is_burned(claim).map_err(store_err)
}

/// Burn a one-time lock in its OS-locked [`SingleUseStore`] registry *before*
/// any grind/prove path releases witness material (checklist items 4 and 9).
///
/// The burn claim is the lock's co-signer point itself, and the registry must
/// be bound to that same key, so neither a different lock's registry nor a
/// fresh empty one can authorize the spend. A lock already burned — by an
/// earlier broadcast, an aborted grind, or a crashed process — returns
/// `Err(PqsbError::LockAlreadyUsed)`.
pub fn burn_lock_once(
    store: &SingleUseStore,
    cosigner_pubkey: &[u8; 33],
) -> Result<(), PqsbError> {
    if store.issuer() != Some(*cosigner_pubkey) {
        return Err(PqsbError::InvalidParams(
            "one-time lock registry is not bound to this lock's co-signer key; refusing".into(),
        ));
    }
    let claim = NoncePoint33::from_array(*cosigner_pubkey).map_err(store_err)?;
    match store.claim_burn_once(claim) {
        Ok(()) => Ok(()),
        Err(e) if e.to_string().contains("already burned") => Err(PqsbError::LockAlreadyUsed),
        Err(e) => Err(store_err(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::SecurityProfile;
    use mastercoin_wire::Network;

    fn test_lock() -> OneTimeLock {
        OneTimeLock::new(
            PqsbParams::new(SecurityProfile::Bits88, Network::Regtest).unwrap(),
        )
    }

    #[test]
    fn second_spend_attempt_is_refused() {
        // The replay attack of checklist item 4, at skeleton level:
        // reuse the same lock for a second spend. Refused.
        let mut lock = test_lock();
        assert!(lock.begin_spend().is_ok());
        assert_eq!(lock.begin_spend(), Err(PqsbError::LockAlreadyUsed));
    }

    #[test]
    fn burned_lock_cannot_spend() {
        let mut lock = test_lock();
        lock.burn();
        assert_eq!(lock.state(), LockState::Burned);
        assert_eq!(lock.begin_spend(), Err(PqsbError::LockAlreadyUsed));
    }

    fn cosigner(fill: u8) -> [u8; 33] {
        let mut pk = [fill; 33];
        pk[0] = 0x02;
        pk
    }

    fn uniq_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("mastercoin-pqsb-lock-{tag}-{nanos}"))
    }

    #[test]
    fn delete_lock_registry_then_spend_is_refused() {
        // Canonical SR-2 attack: burn the lock, delete the registry file,
        // then try to spend again. The spend-side open must fail closed and
        // must not recreate an empty registry.
        let dir = uniq_dir("delete");
        let pk = cosigner(0x41);
        let store = create_lock_registry_in(&dir, pk).unwrap();
        burn_lock_once(&store, &pk).unwrap();
        assert_eq!(burn_lock_once(&store, &pk), Err(PqsbError::LockAlreadyUsed));
        drop(store);

        let path = lock_registry_path_in(&dir, &pk);
        std::fs::remove_file(&path).unwrap();
        assert!(open_lock_registry_in(&dir, pk).is_err());
        assert!(!path.exists(), "spend-side open must never recreate the registry");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fresh_empty_registry_of_another_lock_cannot_authorize_spend() {
        // Repointing attack at library level: a registry bound to a different
        // lock refuses both open-for-this-lock and burn-for-this-lock.
        let dir = uniq_dir("repoint");
        let mine = cosigner(0x51);
        let other = cosigner(0x52);
        let other_store = create_lock_registry_in(&dir, other).unwrap();
        assert!(burn_lock_once(&other_store, &mine).is_err());
        assert!(open_lock_registry_in(&dir, mine).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn registry_binding_refuses_wrong_profile_network_and_burned_recreate() {
        // Attack set for the (network, profile, script) binding: the
        // co-signer key is identical for every lock below (same
        // seed), so only the recorded binding can tell them apart.
        use crate::segwit_v0::{SegwitKeyMaterial, ThresholdSchedule};
        let dir = uniq_dir("binding");
        let keys = SegwitKeyMaterial::from_seed_105(&[0x61u8; 32], Network::Regtest).unwrap();
        let lock_rehearsal = keys.public_lock(ThresholdSchedule::rehearsal_56()).unwrap();
        let lock_bits88 = keys
            .public_lock(ThresholdSchedule::from_profile(SecurityProfile::Bits88))
            .unwrap();
        assert_eq!(lock_rehearsal.cosigner_pubkey, lock_bits88.cosigner_pubkey);
        assert_ne!(
            lock_binding_digest(&lock_rehearsal),
            lock_binding_digest(&lock_bits88)
        );

        let store = create_lock_registry_for_lock_in(&dir, &lock_rehearsal).unwrap();
        // Reopening for the same lock is idempotent.
        let _ = create_lock_registry_for_lock_in(&dir, &lock_rehearsal).unwrap();
        assert!(verify_lock_binding(&store, &lock_rehearsal).is_ok());
        // Wrong profile under the same seed: refused, before any burn.
        let err = verify_lock_binding(&store, &lock_bits88).unwrap_err();
        assert!(err.to_string().contains("different (network, profile"), "{err}");
        assert!(create_lock_registry_for_lock_in(&dir, &lock_bits88).is_err());
        assert!(!lock_is_burned(&store, &lock_rehearsal.cosigner_pubkey).unwrap());

        // Wrong network under the same seed and profile: also refused.
        let main_keys =
            SegwitKeyMaterial::from_seed_105(&[0x61u8; 32], Network::Mainnet).unwrap();
        let lock_main = main_keys
            .public_lock(ThresholdSchedule::from_profile(SecurityProfile::Bits88))
            .unwrap();
        assert_eq!(lock_main.cosigner_pubkey, lock_rehearsal.cosigner_pubkey);
        assert!(verify_lock_binding(&store, &lock_main).is_err());

        // After the burn, recreating the registry for a funding
        // address fails closed instead of silently reopening.
        burn_lock_once(&store, &lock_rehearsal.cosigner_pubkey).unwrap();
        assert!(lock_is_burned(&store, &lock_rehearsal.cosigner_pubkey).unwrap());
        match create_lock_registry_for_lock_in(&dir, &lock_rehearsal) {
            Err(e) => assert_eq!(e, PqsbError::LockAlreadyUsed),
            Ok(_) => panic!("burned lock registry must not be recreated for funding"),
        }
        let _ = std::fs::remove_dir_all(&dir);

        // A legacy unbound registry never satisfies binding verification.
        let dir2 = uniq_dir("unbound");
        let unbound = create_lock_registry_in(&dir2, lock_rehearsal.cosigner_pubkey).unwrap();
        let err = verify_lock_binding(&unbound, &lock_rehearsal).unwrap_err();
        assert!(err.to_string().contains("has no (network, profile"), "{err}");
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn burn_is_sticky_after_failed_attempts() {
        // Error paths never un-burn (checklist item 9): repeated refused
        // attempts leave the state exactly where the first one put it.
        let mut lock = test_lock();
        let _ = lock.begin_spend();
        for _ in 0..3 {
            assert!(lock.begin_spend().is_err());
            assert_eq!(lock.state(), LockState::Burned);
        }
    }
}
