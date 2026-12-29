//! Explicit dispute state machine for the MSC BitVM slice.

use mastercoin_wire::tx::OutPoint;

use crate::addclaim::AddClaim;
use crate::error::BitvmError;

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
        claim: AddClaim,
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
        claim: AddClaim,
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
                },
            ) => DisputeState::Asserted {
                assert_out,
                value_sats,
                claim,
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
