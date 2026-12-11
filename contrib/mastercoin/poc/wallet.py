"""Shielded wallet (seed + scanner) and read-only auditor view-key scanner.

EXPERIMENTAL PROTOTYPE — NOT FOR MAINNET USE.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass
from typing import List, Optional, Tuple

from . import crypto
from .bridge import FederationPool


@dataclass
class OwnedNote:
    index: int
    amount: int
    asset_id: int
    blinding: int
    memo: bytes
    note_sk: int
    note_pk: crypto.Point
    nullifier: bytes
    spent: bool = False


class ShieldedWallet:
    """Seed-derived shielded wallet with incremental and full-history scanning."""

    def __init__(self, name: str, seed: bytes):
        self.name = name
        self.seed = seed
        self.spend_sk = crypto.hash_scalar(b"Mastercoin:Wallet:SpendSK:v1", seed)
        self.view_sk = crypto.hash_scalar(b"Mastercoin:Wallet:ViewSK:v1", seed)
        self.spend_pk_pt = crypto.mul_G(self.spend_sk)
        self.view_pk_pt = crypto.mul_G(self.view_sk)
        self.address = crypto.ShieldedAddress(
            spend_pk=crypto.point_to_bytes(self.spend_pk_pt),
            view_pk=crypto.point_to_bytes(self.view_pk_pt),
        )
        self.notes: List[OwnedNote] = []
        self._last_scanned: int = 0

    def export_incoming_view_key(self) -> Tuple[bytes, int]:
        """Export (spend_pk, view_sk) for an auditor — cannot spend."""
        return (self.address.spend_pk, self.view_sk)

    def scan(self, pool: FederationPool, from_genesis: bool = False) -> Tuple[int, float]:
        """Scan pool notes for owned outputs and update spent status.

        Returns (newly_found_count, elapsed_seconds).
        """
        t0 = time.perf_counter()
        if from_genesis:
            self.notes.clear()
            self._last_scanned = 0

        found = 0
        for rec in pool.notes[self._last_scanned :]:
            c_pt = crypto.bytes_to_point(rec.commitment)
            p_pt = crypto.bytes_to_point(rec.note_pk)
            dec = crypto.try_decrypt_envelope(
                self.view_sk, self.spend_pk_pt, c_pt, p_pt, rec.envelope
            )
            if dec is not None:
                amount, asset_id, blinding, memo, tweak = dec
                note_sk = (self.spend_sk + tweak) % crypto.N
                nf = crypto.point_to_bytes(crypto.compute_nullifier(note_sk, p_pt))
                self.notes.append(
                    OwnedNote(
                        index=rec.index,
                        amount=amount,
                        asset_id=asset_id,
                        blinding=blinding,
                        memo=memo,
                        note_sk=note_sk,
                        note_pk=p_pt,
                        nullifier=nf,
                        spent=(nf in pool.nullifiers),
                    )
                )
                found += 1
        self._last_scanned = len(pool.notes)

        for n in self.notes:
            if not n.spent and n.nullifier in pool.nullifiers:
                n.spent = True

        elapsed = time.perf_counter() - t0
        return found, elapsed

    def unspent_notes(self) -> List[OwnedNote]:
        return [n for n in self.notes if not n.spent]

    def balance(self) -> int:
        return sum(n.amount for n in self.notes if not n.spent)

    def _select_note(self, amount: int) -> OwnedNote:
        candidates = [n for n in self.unspent_notes() if n.amount >= amount]
        if not candidates:
            raise ValueError(
                f"{self.name}: no single unspent note >= {amount} "
                f"(unspent={[n.amount for n in self.unspent_notes()]})"
            )
        candidates.sort(key=lambda n: n.amount)
        return candidates[0]

    def build_transfer(
        self,
        pool: FederationPool,
        recipient: crypto.ShieldedAddress,
        amount: int,
        memo: bytes = b"",
    ) -> Tuple[crypto.ShieldedTransfer, float]:
        """Build a fixed 2-output shielded in-pool transfer (0 vB on-chain).

        Always emits exactly 2 outputs (padding with a 0-value dummy stealth note
        to self when change == 0) so 1-recipient sweeps and 2-output sends have
        identical arity.
        """
        note = self._select_note(amount)
        change = note.amount - amount
        recipients = [
            (recipient, amount, memo),
            (self.address, change, b"change" if change > 0 else b"dummy0"),
        ]

        ring = pool.ring_snapshot()
        t0 = time.perf_counter()
        tx = crypto.build_shielded_transfer(
            ring=ring,
            secret_index=note.index,
            input_amount=note.amount,
            input_blinding=note.blinding,
            note_sk=note.note_sk,
            recipients=recipients,
            asset_id=pool.property_id,
            exit_amount=0,
            exit_address="",
        )
        prove_secs = time.perf_counter() - t0
        return tx, prove_secs

    def build_pegout(
        self,
        pool: FederationPool,
        exit_omni_address: str,
        amount: int,
    ) -> Tuple[crypto.ShieldedTransfer, float]:
        """Build a shielded burn proof for an Omni peg-out."""
        note = self._select_note(amount)
        recipients = []
        change = note.amount - amount
        if change > 0:
            recipients.append((self.address, change, b"pegout-change"))

        ring = pool.ring_snapshot()
        t0 = time.perf_counter()
        tx = crypto.build_shielded_transfer(
            ring=ring,
            secret_index=note.index,
            input_amount=note.amount,
            input_blinding=note.blinding,
            note_sk=note.note_sk,
            recipients=recipients,
            asset_id=pool.property_id,
            exit_amount=amount,
            exit_address=exit_omni_address,
        )
        prove_secs = time.perf_counter() - t0
        return tx, prove_secs


@dataclass
class AuditedNote:
    index: int
    amount: int
    asset_id: int
    memo: bytes
    source: str


class AuditorScanner:
    """Read-only auditor holding only an incoming view key (spend_pk, view_sk)."""

    def __init__(self, spend_pk: bytes, view_sk: int):
        self.spend_pk_pt = crypto.bytes_to_point(spend_pk)
        self.view_sk = view_sk

    def audit_pool(self, pool: FederationPool) -> List[AuditedNote]:
        found: List[AuditedNote] = []
        for rec in pool.notes:
            c_pt = crypto.bytes_to_point(rec.commitment)
            p_pt = crypto.bytes_to_point(rec.note_pk)
            dec = crypto.try_decrypt_envelope(
                self.view_sk, self.spend_pk_pt, c_pt, p_pt, rec.envelope
            )
            if dec is not None:
                amount, asset_id, _blinding, memo, _tweak = dec
                found.append(
                    AuditedNote(
                        index=rec.index,
                        amount=amount,
                        asset_id=asset_id,
                        memo=memo,
                        source=rec.source,
                    )
                )
        return found
