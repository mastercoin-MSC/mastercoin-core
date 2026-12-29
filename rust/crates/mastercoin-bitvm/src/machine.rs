//! Explicit dispute state machine for the MSC BitVM slice.

use mastercoin_wire::tx::OutPoint;

use crate::error::BitvmError;
use crate::hashchain::{MscClaim, STATE_COUNT};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settlement {
    OperatorPaid,
    Disproved,
    VaultRecovered,
}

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
    Settled(Settlement),
}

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
    Disprove,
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
            (DisputeState::Asserted { .. }, DisputeEvent::Disprove) => {
                DisputeState::Settled(Settlement::Disproved)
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
