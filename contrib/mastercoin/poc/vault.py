"""Mastercoin Whitepaper Feature: Savings / Rate-Limited Guardian Vaults (Milestone 3).

Implements J.R. Willett's original "Saving Addresses & Guardian" concept natively
inside the Mastercoin shielded Confidential Assets + Hybrid PQ (ML-KEM-768 + X25519)
privacy layer, with zero L1 Omni consensus changes:

  - Owner deposits into a Vault committed to `(owner_spend_pk, guardian_pk, delay_epochs, epoch_limit)`.
  - Normal withdrawal: Owner proves spend authority (Schnorr) to queue a Pending-Exit
    bounded by `epoch_limit` and timelocked until `unlock_epoch = current_epoch + delay_epochs`.
  - Guardian clawback: Before `unlock_epoch`, `guardian_pk` can sign a Clawback cancelling
    any pending theft and sweeping the vault to a fresh Hybrid PQ recovery stealth address.
  - Finalization: Once `current_epoch >= unlock_epoch`, owner finalizes the pending withdrawal
    into a fresh Hybrid PQ stealth note in the shielded pool.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from . import crypto
from .v2 import (
    HybridPQEnvelope,
    HybridShieldedAddress,
    derive_stealth_output_pq,
    pedersen_commit_asset,
)


@dataclass(frozen=True)
class VaultPolicy:
    vault_id: bytes         # 32-byte unique identifier
    asset_id: int           # Omni property ID
    owner_spend_pk: bytes   # 33-byte compressed secp256k1 pubkey
    guardian_pk: bytes      # 33-byte compressed secp256k1 pubkey
    delay_epochs: int       # Guardian intervention window (epochs)
    epoch_limit: int        # Max withdrawal amount per epoch (base units)

    def commitment_hash(self) -> bytes:
        h = hashlib.sha256()
        h.update(b"Mastercoin:VaultPolicy:v1")
        h.update(self.vault_id)
        h.update(struct.pack(">IQQ", self.asset_id, self.delay_epochs, self.epoch_limit))
        h.update(self.owner_spend_pk)
        h.update(self.guardian_pk)
        return h.digest()


@dataclass
class PendingWithdrawal:
    withdrawal_id: bytes    # 32 bytes
    vault_id: bytes
    amount: int
    recipient: HybridShieldedAddress
    memo: bytes
    initiated_epoch: int
    unlock_epoch: int
    finalized: bool = False
    clawed_back: bool = False


@dataclass
class VaultRecord:
    policy: VaultPolicy
    balance: int
    blinding: int
    commitment: bytes       # 33-byte Confidential Asset Pedersen C = balance*H_asset + blinding*G
    frozen: bool = False
    withdrawn_by_epoch: Dict[int, int] = field(default_factory=dict)
    pending: Dict[bytes, PendingWithdrawal] = field(default_factory=dict)


@dataclass
class SettledVaultNote:
    """Fresh Hybrid PQ stealth output minted on withdrawal finalization or guardian clawback."""
    commitment: bytes       # 33-byte Confidential Asset commitment
    note_pk: bytes          # 33-byte stealth one-time pubkey
    envelope: HybridPQEnvelope
    reason: str             # "withdrawal" | "guardian_clawback"


class SavingsVaultEngine:
    """Stateful engine managing Savings / Rate-Limited Guardian Vaults."""

    def __init__(self, initial_epoch: int = 1) -> None:
        self.current_epoch = initial_epoch
        self.vaults: Dict[bytes, VaultRecord] = {}
        self.minted_notes: List[SettledVaultNote] = []

    def advance_epoch(self, delta: int = 1) -> int:
        if delta < 0:
            raise ValueError("epoch cannot move backwards")
        self.current_epoch += delta
        return self.current_epoch

    def create_vault(self, policy: VaultPolicy, initial_amount: int) -> VaultRecord:
        if policy.vault_id in self.vaults:
            raise ValueError("vault_id already exists")
        if initial_amount <= 0:
            raise ValueError("initial_amount must be positive")
        if policy.delay_epochs <= 0:
            raise ValueError("delay_epochs must be >= 1 for guardian protection")
        if policy.epoch_limit <= 0:
            raise ValueError("epoch_limit must be positive")

        blinding = crypto.random_scalar()
        c_pt = pedersen_commit_asset(initial_amount, blinding, policy.asset_id)
        rec = VaultRecord(
            policy=policy,
            balance=initial_amount,
            blinding=blinding,
            commitment=crypto.point_to_bytes(c_pt),
        )
        self.vaults[policy.vault_id] = rec
        return rec

    @staticmethod
    def withdraw_auth_context(
        policy: VaultPolicy,
        amount: int,
        recipient_spend_pk: bytes,
        epoch: int,
    ) -> bytes:
        return (
            b"Mastercoin:VaultWithdraw:v1"
            + policy.commitment_hash()
            + struct.pack(">QQ", amount, epoch)
            + recipient_spend_pk
        )

    @staticmethod
    def clawback_auth_context(
        policy: VaultPolicy,
        recovery_spend_pk: bytes,
        epoch: int,
    ) -> bytes:
        return (
            b"Mastercoin:VaultClawback:v1"
            + policy.commitment_hash()
            + struct.pack(">Q", epoch)
            + recovery_spend_pk
        )

    def initiate_withdrawal(
        self,
        vault_id: bytes,
        amount: int,
        recipient: HybridShieldedAddress,
        owner_sig: crypto.SchnorrProof,
        memo: bytes = b"vault-withdraw",
    ) -> PendingWithdrawal:
        rec = self.vaults.get(vault_id)
        if rec is None:
            raise KeyError("unknown vault_id")
        if rec.frozen:
            raise PermissionError("Vault is frozen by Guardian")
        if amount <= 0 or amount > rec.balance:
            raise ValueError(f"Invalid withdrawal amount {amount} (balance={rec.balance})")

        # Enforce per-epoch rate limit
        used = rec.withdrawn_by_epoch.get(self.current_epoch, 0)
        if used + amount > rec.policy.epoch_limit:
            raise PermissionError(
                f"Epoch rate limit exceeded: used={used} + requested={amount} > limit={rec.policy.epoch_limit}"
            )

        # Verify owner Schnorr authorization
        ctx = self.withdraw_auth_context(
            rec.policy, amount, recipient.spend_pk, self.current_epoch
        )
        owner_pt = crypto.bytes_to_point(rec.policy.owner_spend_pk)
        if not crypto.verify_schnorr(owner_pt, owner_sig, ctx):
            raise PermissionError("Invalid owner Schnorr signature")

        # Reserve balance & record epoch usage
        rec.balance -= amount
        rec.withdrawn_by_epoch[self.current_epoch] = used + amount
        rec.blinding = crypto.random_scalar()
        rec.commitment = crypto.point_to_bytes(
            pedersen_commit_asset(rec.balance, rec.blinding, rec.policy.asset_id)
        )

        w_id = hashlib.sha256(
            ctx + struct.pack(">I", len(rec.pending))
        ).digest()
        pw = PendingWithdrawal(
            withdrawal_id=w_id,
            vault_id=vault_id,
            amount=amount,
            recipient=recipient,
            memo=memo,
            initiated_epoch=self.current_epoch,
            unlock_epoch=self.current_epoch + rec.policy.delay_epochs,
        )
        rec.pending[w_id] = pw
        return pw

    def finalize_withdrawal(self, vault_id: bytes, withdrawal_id: bytes) -> SettledVaultNote:
        rec = self.vaults.get(vault_id)
        if rec is None:
            raise KeyError("unknown vault_id")
        pw = rec.pending.get(withdrawal_id)
        if pw is None:
            raise KeyError("unknown withdrawal_id")
        if pw.clawed_back:
            raise PermissionError("Withdrawal was clawed back by Guardian")
        if pw.finalized:
            raise ValueError("Withdrawal already finalized")
        if rec.frozen:
            raise PermissionError("Vault is frozen by Guardian")
        if self.current_epoch < pw.unlock_epoch:
            raise PermissionError(
                f"Withdrawal timelocked until epoch {pw.unlock_epoch} (current={self.current_epoch})"
            )

        pw.finalized = True
        c_pt, p_pt, _, pq_env = derive_stealth_output_pq(
            recipient=pw.recipient,
            amount=pw.amount,
            asset_id=rec.policy.asset_id,
            memo=pw.memo,
        )
        note = SettledVaultNote(
            commitment=crypto.point_to_bytes(c_pt),
            note_pk=crypto.point_to_bytes(p_pt),
            envelope=pq_env,
            reason="withdrawal",
        )
        self.minted_notes.append(note)
        return note

    def guardian_clawback(
        self,
        vault_id: bytes,
        recovery_address: HybridShieldedAddress,
        guardian_sig: crypto.SchnorrProof,
        memo: bytes = b"guardian-recovery",
    ) -> Tuple[int, SettledVaultNote]:
        """Guardian cancels all unfinalized pending withdrawals, freezes the vault,
        and sweeps the full remaining + pending balance to a fresh Hybrid PQ recovery address."""
        rec = self.vaults.get(vault_id)
        if rec is None:
            raise KeyError("unknown vault_id")

        ctx = self.clawback_auth_context(
            rec.policy, recovery_address.spend_pk, self.current_epoch
        )
        guardian_pt = crypto.bytes_to_point(rec.policy.guardian_pk)
        if not crypto.verify_schnorr(guardian_pt, guardian_sig, ctx):
            raise PermissionError("Invalid Guardian Schnorr signature")

        recovered = rec.balance
        for pw in rec.pending.values():
            if not pw.finalized and not pw.clawed_back:
                pw.clawed_back = True
                recovered += pw.amount

        if recovered <= 0:
            raise ValueError("No funds left to recover")

        rec.balance = 0
        rec.frozen = True
        rec.blinding = crypto.random_scalar()
        rec.commitment = crypto.point_to_bytes(
            pedersen_commit_asset(0, rec.blinding, rec.policy.asset_id)
        )

        c_pt, p_pt, _, pq_env = derive_stealth_output_pq(
            recipient=recovery_address,
            amount=recovered,
            asset_id=rec.policy.asset_id,
            memo=memo,
        )
        note = SettledVaultNote(
            commitment=crypto.point_to_bytes(c_pt),
            note_pk=crypto.point_to_bytes(p_pt),
            envelope=pq_env,
            reason="guardian_clawback",
        )
        self.minted_notes.append(note)
        return recovered, note
