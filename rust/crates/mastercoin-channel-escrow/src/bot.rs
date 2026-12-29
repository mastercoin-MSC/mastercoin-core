//! Chat-channel coordinator: command parser, unsigned PSBT / attestation builder,
//! and a mockable transport. Tests never open a network socket.
//!
//! Text commands are unsigned. Wallets remain the final check before any spend.

use crate::arbiter::ArbiterRegistry;
use crate::codec::{hex_decode_exact, hex_encode};
use crate::error::{ChannelEscrowError, Result};
use crate::escrow::{ChannelEscrow, ChannelEscrowState, RulingOutcome};
use crate::psbt::psbt_is_unsigned_and_secret_free;

pub const MAX_COMMAND_BYTES: usize = 4096;

/// Mockable outbound transport. Implementations used in tests must not touch the network.
pub trait ChannelTransport {
    fn send(&mut self, channel_id: &str, payload: &str) -> Result<()>;
}

/// In-memory transport that records messages. Zero sockets.
#[derive(Debug, Default, Clone)]
pub struct MockTransport {
    pub sent: Vec<(String, String)>,
}

impl ChannelTransport for MockTransport {
    fn send(&mut self, channel_id: &str, payload: &str) -> Result<()> {
        if payload.len() > MAX_COMMAND_BYTES * 4 {
            return Err(ChannelEscrowError::InvalidCommand(
                "outbound payload too large".into(),
            ));
        }
        self.sent
            .push((channel_id.to_string(), payload.to_string()));
        Ok(())
    }
}

/// Parsed coordinator command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelCommand {
    Propose {
        escrow_id: [u8; 32],
        amount: u64,
        buyer_pubkey: [u8; 33],
        seller_pubkey: [u8; 33],
        arbiter_pubkey: [u8; 33],
    },
    Fund {
        escrow_id: [u8; 32],
        txid: [u8; 32],
        vout: u32,
    },
    Milestone {
        escrow_id: [u8; 32],
        milestone_id: u32,
    },
    Release {
        escrow_id: [u8; 32],
        nonce: [u8; 32],
    },
    Dispute {
        escrow_id: [u8; 32],
        party_pubkey: [u8; 33],
    },
    Rule {
        escrow_id: [u8; 32],
        outcome: RulingOutcome,
        nonce: [u8; 32],
    },
    Refund {
        escrow_id: [u8; 32],
        nonce: [u8; 32],
    },
    ArbiterStatus {
        arbiter_pubkey: [u8; 33],
    },
}

/// Coordinator response: status text, optional unsigned PSBT, optional policy proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoordinatorPayload {
    pub status: String,
    pub unsigned_psbt_base64: Option<String>,
    pub attestation_hex: Option<String>,
}

impl CoordinatorPayload {
    pub fn encode_line(&self) -> String {
        let mut line = self.status.clone();
        if let Some(psbt) = &self.unsigned_psbt_base64 {
            line.push_str(" psbt=");
            line.push_str(psbt);
        }
        if let Some(att) = &self.attestation_hex {
            line.push_str(" attestation=");
            line.push_str(att);
        }
        line
    }
}

/// Parse a single channel command. Oversized, unknown, or malformed input fails closed.
pub fn parse_command(line: &str) -> Result<ChannelCommand> {
    if line.len() > MAX_COMMAND_BYTES {
        return Err(ChannelEscrowError::InvalidCommand(
            "command exceeds MAX_COMMAND_BYTES".into(),
        ));
    }
    if line.bytes().any(|b| b == 0) {
        return Err(ChannelEscrowError::InvalidCommand(
            "command contains NUL".into(),
        ));
    }
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.is_empty() {
        return Err(ChannelEscrowError::InvalidCommand("empty command".into()));
    }
    match parts[0] {
        "/escrow" => parse_escrow(&parts[1..]),
        "/arbiter" => parse_arbiter(&parts[1..]),
        other => Err(ChannelEscrowError::InvalidCommand(format!(
            "unknown verb '{other}'"
        ))),
    }
}

fn parse_escrow(parts: &[&str]) -> Result<ChannelCommand> {
    if parts.is_empty() {
        return Err(ChannelEscrowError::InvalidCommand(
            "missing /escrow subcommand".into(),
        ));
    }
    match parts[0] {
        "propose" => {
            if parts.len() != 6 {
                return Err(ChannelEscrowError::InvalidCommand(
                    "usage: /escrow propose <escrow_hex> <amount> <buyer_pk> <seller_pk> <arbiter_pk>"
                        .into(),
                ));
            }
            let amount = parts[2]
                .parse::<u64>()
                .map_err(|_| ChannelEscrowError::InvalidCommand("amount must be a u64".into()))?;
            Ok(ChannelCommand::Propose {
                escrow_id: hex_decode_exact("escrow_id", parts[1])?,
                amount,
                buyer_pubkey: hex_decode_exact("buyer_pk", parts[3])?,
                seller_pubkey: hex_decode_exact("seller_pk", parts[4])?,
                arbiter_pubkey: hex_decode_exact("arbiter_pk", parts[5])?,
            })
        }
        "fund" => {
            if parts.len() != 4 {
                return Err(ChannelEscrowError::InvalidCommand(
                    "usage: /escrow fund <escrow_hex> <txid_hex> <vout>".into(),
                ));
            }
            let vout = parts[3]
                .parse::<u32>()
                .map_err(|_| ChannelEscrowError::InvalidCommand("vout must be a u32".into()))?;
            Ok(ChannelCommand::Fund {
                escrow_id: hex_decode_exact("escrow_id", parts[1])?,
                txid: hex_decode_exact("txid", parts[2])?,
                vout,
            })
        }
        "milestone" => {
            if parts.len() != 3 {
                return Err(ChannelEscrowError::InvalidCommand(
                    "usage: /escrow milestone <escrow_hex> <milestone_id>".into(),
                ));
            }
            let milestone_id = parts[2].parse::<u32>().map_err(|_| {
                ChannelEscrowError::InvalidCommand("milestone_id must be a u32".into())
            })?;
            Ok(ChannelCommand::Milestone {
                escrow_id: hex_decode_exact("escrow_id", parts[1])?,
                milestone_id,
            })
        }
        "release" => {
            if parts.len() != 3 {
                return Err(ChannelEscrowError::InvalidCommand(
                    "usage: /escrow release <escrow_hex> <nonce_hex>".into(),
                ));
            }
            Ok(ChannelCommand::Release {
                escrow_id: hex_decode_exact("escrow_id", parts[1])?,
                nonce: hex_decode_exact("nonce", parts[2])?,
            })
        }
        "dispute" => {
            if parts.len() != 3 {
                return Err(ChannelEscrowError::InvalidCommand(
                    "usage: /escrow dispute <escrow_hex> <party_pk>".into(),
                ));
            }
            Ok(ChannelCommand::Dispute {
                escrow_id: hex_decode_exact("escrow_id", parts[1])?,
                party_pubkey: hex_decode_exact("party_pk", parts[2])?,
            })
        }
        "rule" => {
            if parts.len() != 4 {
                return Err(ChannelEscrowError::InvalidCommand(
                    "usage: /escrow rule <escrow_hex> <outcome> <nonce_hex>".into(),
                ));
            }
            Ok(ChannelCommand::Rule {
                escrow_id: hex_decode_exact("escrow_id", parts[1])?,
                outcome: RulingOutcome::parse(parts[2])?,
                nonce: hex_decode_exact("nonce", parts[3])?,
            })
        }
        "refund" => {
            if parts.len() != 3 {
                return Err(ChannelEscrowError::InvalidCommand(
                    "usage: /escrow refund <escrow_hex> <nonce_hex>".into(),
                ));
            }
            Ok(ChannelCommand::Refund {
                escrow_id: hex_decode_exact("escrow_id", parts[1])?,
                nonce: hex_decode_exact("nonce", parts[2])?,
            })
        }
        other => Err(ChannelEscrowError::InvalidCommand(format!(
            "unknown /escrow subcommand '{other}'"
        ))),
    }
}

fn parse_arbiter(parts: &[&str]) -> Result<ChannelCommand> {
    if parts.len() != 2 || parts[0] != "status" {
        return Err(ChannelEscrowError::InvalidCommand(
            "usage: /arbiter status <arbiter_pk>".into(),
        ));
    }
    Ok(ChannelCommand::ArbiterStatus {
        arbiter_pubkey: hex_decode_exact("arbiter_pk", parts[1])?,
    })
}

/// Coordinator that never holds keys. It only inspects public escrow state.
pub struct ChannelCoordinator<'a> {
    pub registry: &'a ArbiterRegistry,
    pub now_unix: u64,
}

impl<'a> ChannelCoordinator<'a> {
    pub fn handle(
        &self,
        command: &ChannelCommand,
        escrow: Option<&ChannelEscrow>,
    ) -> Result<CoordinatorPayload> {
        match command {
            ChannelCommand::ArbiterStatus { arbiter_pubkey } => {
                self.registry
                    .verify_registered_eligible(arbiter_pubkey, 1, self.now_unix)?;
                Ok(CoordinatorPayload {
                    status: format!("arbiter {} eligible", hex_encode(arbiter_pubkey)),
                    unsigned_psbt_base64: None,
                    attestation_hex: self
                        .registry
                        .get(arbiter_pubkey)
                        .map(|p| hex_encode(&p.attestation.attestation_ref)),
                })
            }
            ChannelCommand::Propose {
                escrow_id,
                amount,
                buyer_pubkey,
                seller_pubkey,
                arbiter_pubkey,
            } => {
                self.registry
                    .verify_registered_eligible(arbiter_pubkey, *amount, self.now_unix)?;
                if buyer_pubkey == seller_pubkey
                    || buyer_pubkey == arbiter_pubkey
                    || seller_pubkey == arbiter_pubkey
                {
                    return Err(ChannelEscrowError::RoleCollision(
                        "propose keys must be pairwise distinct",
                    ));
                }
                Ok(CoordinatorPayload {
                    status: format!(
                        "unsigned propose intent for escrow {} amount {}; coordinator did not open escrow",
                        hex_encode(escrow_id),
                        amount
                    ),
                    unsigned_psbt_base64: None,
                    attestation_hex: Some(hex_encode(escrow_id)),
                })
            }
            ChannelCommand::Fund {
                escrow_id,
                txid,
                vout,
            } => {
                let escrow = require_escrow(escrow, escrow_id)?;
                if escrow.state != ChannelEscrowState::Proposed {
                    return Err(ChannelEscrowError::InvalidStateTransition {
                        from: escrow.state.as_str(),
                        event: "fund",
                    });
                }
                escrow.ensure_funding_script_allowed()?;
                Ok(CoordinatorPayload {
                    status: format!(
                        "unsigned fund intent for escrow {} outpoint {}: {}; state remains Proposed",
                        hex_encode(escrow_id),
                        hex_encode(txid),
                        vout
                    ),
                    unsigned_psbt_base64: None,
                    attestation_hex: Some(hex_encode(&escrow.lock.output_xonly)),
                })
            }
            ChannelCommand::Milestone {
                escrow_id,
                milestone_id,
            } => {
                let escrow = require_escrow(escrow, escrow_id)?;
                if escrow.state != ChannelEscrowState::Funded {
                    return Err(ChannelEscrowError::InvalidStateTransition {
                        from: escrow.state.as_str(),
                        event: "milestone",
                    });
                }
                if *milestone_id != 0 {
                    return Err(ChannelEscrowError::Policy(
                        "only milestone index 0 exists in this crate".into(),
                    ));
                }
                Ok(CoordinatorPayload {
                    status: format!(
                        "unsigned milestone {} intent for escrow {}; state remains Funded",
                        milestone_id,
                        hex_encode(escrow_id)
                    ),
                    unsigned_psbt_base64: None,
                    attestation_hex: None,
                })
            }
            ChannelCommand::Release { escrow_id, nonce } => {
                let escrow = require_escrow(escrow, escrow_id)?;
                if escrow.state != ChannelEscrowState::MilestonePending {
                    return Err(ChannelEscrowError::InvalidStateTransition {
                        from: escrow.state.as_str(),
                        event: "release",
                    });
                }
                let psbt = escrow.release_psbt()?;
                if psbt.unsigned_tx.outputs[0].script_pubkey != escrow.terms.seller_payout_spk {
                    return Err(ChannelEscrowError::InvalidPsbt(
                        "release PSBT must pay the seller payout script".into(),
                    ));
                }
                if !psbt_is_unsigned_and_secret_free(&psbt.bytes) {
                    return Err(ChannelEscrowError::InvalidPsbt(
                        "coordinator produced a non-clean PSBT".into(),
                    ));
                }
                Ok(CoordinatorPayload {
                    status: format!(
                        "unsigned release psbt for escrow {} nonce {}; wallets must sign",
                        hex_encode(escrow_id),
                        hex_encode(nonce)
                    ),
                    unsigned_psbt_base64: Some(psbt.base64),
                    attestation_hex: None,
                })
            }
            ChannelCommand::Dispute {
                escrow_id,
                party_pubkey,
            } => {
                let escrow = require_escrow(escrow, escrow_id)?;
                if escrow.state != ChannelEscrowState::Funded
                    && escrow.state != ChannelEscrowState::MilestonePending
                {
                    return Err(ChannelEscrowError::InvalidStateTransition {
                        from: escrow.state.as_str(),
                        event: "dispute",
                    });
                }
                if party_pubkey != &escrow.terms.buyer_pubkey
                    && party_pubkey != &escrow.terms.seller_pubkey
                {
                    return Err(ChannelEscrowError::UnauthorizedParty);
                }
                Ok(CoordinatorPayload {
                    status: format!(
                        "unsigned dispute intent for escrow {} by {}; state remains {}",
                        hex_encode(escrow_id),
                        hex_encode(party_pubkey),
                        escrow.state.as_str()
                    ),
                    unsigned_psbt_base64: None,
                    attestation_hex: None,
                })
            }
            ChannelCommand::Rule {
                escrow_id,
                outcome,
                nonce,
            } => {
                let escrow = require_escrow(escrow, escrow_id)?;
                if escrow.state != ChannelEscrowState::Disputed {
                    return Err(ChannelEscrowError::UnauthorizedArbiterRuling);
                }
                self.registry.verify_registered_eligible(
                    &escrow.terms.arbiter_pubkey,
                    escrow.terms.amount_atomic,
                    self.now_unix,
                )?;
                let psbt = escrow.ruling_psbt(*outcome)?;
                let expected = match outcome {
                    RulingOutcome::ReleaseToSeller => &escrow.terms.seller_payout_spk,
                    RulingOutcome::RefundToBuyer => &escrow.terms.buyer_payout_spk,
                };
                if psbt.unsigned_tx.outputs[0].script_pubkey != *expected {
                    return Err(ChannelEscrowError::InvalidPsbt(
                        "ruling PSBT paid the wrong recipient".into(),
                    ));
                }
                Ok(CoordinatorPayload {
                    status: format!(
                        "unsigned ruling psbt for escrow {} nonce {}; wallets must sign",
                        hex_encode(escrow_id),
                        hex_encode(nonce)
                    ),
                    unsigned_psbt_base64: Some(psbt.base64),
                    attestation_hex: Some(hex_encode(&escrow.terms.arbiter_pubkey)),
                })
            }
            ChannelCommand::Refund { escrow_id, nonce } => {
                let escrow = require_escrow(escrow, escrow_id)?;
                if !matches!(
                    escrow.state,
                    ChannelEscrowState::Proposed
                        | ChannelEscrowState::Funded
                        | ChannelEscrowState::MilestonePending
                        | ChannelEscrowState::Disputed
                ) {
                    return Err(ChannelEscrowError::InvalidStateTransition {
                        from: escrow.state.as_str(),
                        event: "refund",
                    });
                }
                if escrow.state == ChannelEscrowState::Proposed {
                    return Ok(CoordinatorPayload {
                        status: format!(
                            "unsigned cancel intent for escrow {} nonce {}; no funds moved",
                            hex_encode(escrow_id),
                            hex_encode(nonce)
                        ),
                        unsigned_psbt_base64: None,
                        attestation_hex: None,
                    });
                }
                let psbt = escrow.refund_psbt()?;
                if psbt.unsigned_tx.outputs[0].script_pubkey != escrow.terms.buyer_payout_spk {
                    return Err(ChannelEscrowError::InvalidPsbt(
                        "refund PSBT must pay the buyer payout script".into(),
                    ));
                }
                Ok(CoordinatorPayload {
                    status: format!(
                        "unsigned refund psbt for escrow {} nonce {}; wallets must sign",
                        hex_encode(escrow_id),
                        hex_encode(nonce)
                    ),
                    unsigned_psbt_base64: Some(psbt.base64),
                    attestation_hex: None,
                })
            }
        }
    }

    pub fn dispatch<T: ChannelTransport>(
        &self,
        transport: &mut T,
        channel_id: &str,
        line: &str,
        escrow: Option<&ChannelEscrow>,
    ) -> Result<CoordinatorPayload> {
        let command = parse_command(line)?;
        let payload = self.handle(&command, escrow)?;
        transport.send(channel_id, &payload.encode_line())?;
        Ok(payload)
    }
}

fn require_escrow<'b>(
    escrow: Option<&'b ChannelEscrow>,
    escrow_id: &[u8; 32],
) -> Result<&'b ChannelEscrow> {
    let escrow = escrow.ok_or_else(|| {
        ChannelEscrowError::Policy("escrow instance is required for this command".into())
    })?;
    if &escrow.terms.escrow_id() != escrow_id {
        return Err(ChannelEscrowError::Policy("escrow_id mismatch".into()));
    }
    Ok(escrow)
}
