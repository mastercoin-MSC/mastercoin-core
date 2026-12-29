//! Explicit dispute state machine for the MSC BitVM slice.

use mastercoin_wire::tx::OutPoint;

use crate::error::BitvmError;
use crate::hashchain::{MscClaim, STATE_COUNT};

/// Terminal settlement of one vault instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settlement {
    OperatorPaid,
    Disproved,
    ChallengeTimeout,
    VaultRecovered,
}

/// Live state of one pre-signed vault graph.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DisputeState {
    Idle,
    Funded {
        vault: OutPoint,
        value_sats: u64,
    },
    Asserted {
        assert_out: OutPoint,
        value_sats: u64,
        claim: MscClaim,
        commits: [[u8; 32]; STATE_COUNT],
        claimed_sn: [u8; 32],
    },
    Challenged {
        challenge_out: OutPoint,
        value_sats: u64,
        claim: MscClaim,
        commits: [[u8; 32]; STATE_COUNT],
        claimed_sn: [u8; 32],
    },
    Settled(Settlement),
}

/// Events the machine accepts. Transaction bytes live in [`crate::txgraph`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DisputeEvent {
    Fund {
        vault: OutPoint,
        value_sats: u64,
    },
    Assert {
        assert_out: OutPoint,
        value_sats: u64,
        claim: MscClaim,
        commits: [[u8; 32]; STATE_COUNT],
        claimed_sn: [u8; 32],
    },
    Payout,
    Challenge {
        challenge_out: OutPoint,
        value_sats: u64,
    },
    Disprove,
    ChallengeTimeout,
    Recover,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisputeMachine {
    pub state: DisputeState,
}

impl DisputeMachine {
    pub fn new() -> Self {
        Self {
            state: DisputeState::Idle,
        }
    }

    pub fn apply(&mut self, event: DisputeEvent) -> Result<&DisputeState, BitvmError> {
        let next = match (&self.state, event) {
            (DisputeState::Idle, DisputeEvent::Fund { vault, value_sats }) => {
                DisputeState::Funded { vault, value_sats }
            }
            (
                DisputeState::Funded { .. },
                DisputeEvent::Assert {
                    assert_out,
                    value_sats,
                    claim,
                    commits,
                    claimed_sn,
                },
            ) => DisputeState::Asserted {
                assert_out,
                value_sats,
                claim,
                commits,
                claimed_sn,
            },
            (DisputeState::Funded { .. }, DisputeEvent::Recover) => {
                DisputeState::Settled(Settlement::VaultRecovered)
            }
            (DisputeState::Asserted { .. }, DisputeEvent::Payout) => {
                DisputeState::Settled(Settlement::OperatorPaid)
            }
            (
                DisputeState::Asserted {
                    claim,
                    commits,
                    claimed_sn,
                    ..
                },
                DisputeEvent::Challenge {
                    challenge_out,
                    value_sats,
                },
            ) => DisputeState::Challenged {
                challenge_out,
                value_sats,
                claim: claim.clone(),
                commits: *commits,
                claimed_sn: *claimed_sn,
            },
            (DisputeState::Asserted { .. }, DisputeEvent::Disprove)
            | (DisputeState::Challenged { .. }, DisputeEvent::Disprove) => {
                DisputeState::Settled(Settlement::Disproved)
            }
            (DisputeState::Challenged { .. }, DisputeEvent::Payout) => {
                DisputeState::Settled(Settlement::OperatorPaid)
            }
            (DisputeState::Challenged { .. }, DisputeEvent::ChallengeTimeout) => {
                DisputeState::Settled(Settlement::ChallengeTimeout)
            }
            (state, event) => {
                return Err(BitvmError::InvalidInput(format!(
                    "illegal transition from {state:?} via {event:?}"
                )));
            }
        };
        self.state = next;
        Ok(&self.state)
    }
}

impl Default for DisputeMachine {
    fn default() -> Self {
        Self::new()
    }
}
