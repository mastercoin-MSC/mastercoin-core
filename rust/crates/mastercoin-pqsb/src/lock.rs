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

use crate::error::PqsbError;
use crate::params::PqsbParams;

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

/// Atomically reserve and burn a persistent one-time lock marker on disk
/// (`O_CREAT | O_EXCL` via `create_new(true)` + `sync_all()`) *before* any
/// grind/prove path releases witness material (checklist items 4 and 9).
///
/// If `path` already exists — whether from an earlier broadcast spend, an
/// aborted grind, or a mid-flight process crash — this immediately returns
/// `Err(PqsbError::LockAlreadyUsed)` without touching or overwriting the
/// existing burn record.
pub fn burn_lock_file_once(path: &std::path::Path, context_tag: &str) -> Result<(), PqsbError> {
    use std::fs::OpenOptions;
    use std::io::{ErrorKind, Write};

    let mut file = match OpenOptions::new().write(true).create_new(true).open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            return Err(PqsbError::LockAlreadyUsed);
        }
        Err(e) => {
            return Err(PqsbError::InvalidParams(format!(
                "failed to create burn-lock file {}: {e}",
                path.display()
            )));
        }
    };
    let record = format!("BURNED {context_tag}\n");
    file.write_all(record.as_bytes()).map_err(|e| {
        PqsbError::InvalidParams(format!(
            "failed to write burn-lock file {}: {e}",
            path.display()
        ))
    })?;
    file.sync_all().map_err(|e| {
        PqsbError::InvalidParams(format!(
            "failed to fsync burn-lock file {}: {e}",
            path.display()
        ))
    })?;
    Ok(())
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
