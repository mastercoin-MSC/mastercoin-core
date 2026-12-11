"""Mastercoin Whitepaper Feature: Fixed & Managed Smart Properties + Issuer Compliance (Milestone 6).

Implements J.R. Willett's original "Smart Properties (User-Issued Currencies)" natively
on top of the Mastercoin Privacy Foundation (Confidential Assets + FIPS 203 ML-KEM-768/X25519
Hybrid PQ envelopes), with zero L1 Omni consensus changes:

  - Fixed-supply properties: mint entire supply at creation into a Blinded Confidential Asset
    + Hybrid PQ stealth note and permanently lock issuance.
  - Managed-supply properties: issuer authenticates Grant (mint) and Revoke (burn) transitions
    with Schnorr signatures (`issuer_pk`), maintaining a publicly auditable supply ledger
    (`total_granted - total_revoked == circulating_supply <= max_supply`) while keeping
    holder identities and note amounts private.
  - Compliance without freezing the bridge: issuer-signed Freeze/Unfreeze blocks peg-outs to
    specific L1 destination addresses while leaving the bridge reserve address unfrozen.
  - Selective disclosure: read-only Hybrid PQ auditor view keys (`spend_pk, pq_view_sk`)
    decrypt a holder's incoming property notes without holding `spend_sk`.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from . import crypto, pq_kem
from .dex_relay import BlindedOutputSpecM2, derive_blinded_pq_output
from .v2 import (
    HybridPQEnvelope,
    HybridShieldedAddress,
    try_decrypt_envelope_pq,
)


@dataclass(frozen=True)
class SmartPropertySpec:
    property_id: int        # Omni / L2 property ID (> 2 for user-issued)
    name: str
    ticker: str
    divisible: bool
    managed: bool           # True = issuer may Grant/Revoke; False = fixed supply
    issuer_pk: bytes        # 33-byte compressed secp256k1 pubkey
    max_supply: int = 0     # 0 = uncapped (for managed); > 0 = hard cap
    freeze_enabled: bool = True

    def spec_hash(self) -> bytes:
        h = hashlib.sha256()
        h.update(b"Mastercoin:SmartPropertySpec:v1")
        h.update(struct.pack(">I???Q", self.property_id, self.divisible, self.managed, self.freeze_enabled, self.max_supply))
        h.update(self.name.encode("utf-8"))
        h.update(b"|")
        h.update(self.ticker.encode("utf-8"))
        h.update(self.issuer_pk)
        return h.digest()


@dataclass
class IssuedPropertyNote:
    property_id: int
    commitment: bytes       # 33-byte Blinded Confidential Asset Pedersen C
    note_pk: bytes          # 33-byte stealth one-time pubkey
    envelope: HybridPQEnvelope
    spec: BlindedOutputSpecM2
    seq: int


@dataclass
class SmartPropertyState:
    spec: SmartPropertySpec
    total_granted: int = 0
    total_revoked: int = 0
    nonce: int = 0          # monotonic issuer action counter (prevents replay)
    frozen_l1_addresses: Set[str] = field(default_factory=set)
    issued_notes: List[IssuedPropertyNote] = field(default_factory=list)

    @property
    def circulating_supply(self) -> int:
        return self.total_granted - self.total_revoked


@dataclass(frozen=True)
class AuditedPropertyNote:
    property_id: int
    seq: int
    amount: int
    memo: bytes


class SmartPropertyRegistry:
    """Registry managing fixed & managed Smart Properties, issuer controls, and PQ auditing."""

    def __init__(self, bridge_reserve_address: str = "") -> None:
        self.bridge_reserve_address = bridge_reserve_address
        self.properties: Dict[int, SmartPropertyState] = {}

    @staticmethod
    def grant_context(spec: SmartPropertySpec, amount: int, recipient_spend_pk: bytes, nonce: int) -> bytes:
        return (
            b"Mastercoin:SP:Grant:v1"
            + spec.spec_hash()
            + struct.pack(">QQ", amount, nonce)
            + recipient_spend_pk
        )

    @staticmethod
    def revoke_context(spec: SmartPropertySpec, amount: int, nonce: int) -> bytes:
        return b"Mastercoin:SP:Revoke:v1" + spec.spec_hash() + struct.pack(">QQ", amount, nonce)

    @staticmethod
    def freeze_context(spec: SmartPropertySpec, target_l1_address: str, frozen: bool, nonce: int) -> bytes:
        return (
            b"Mastercoin:SP:Freeze:v1"
            + spec.spec_hash()
            + struct.pack(">?Q", frozen, nonce)
            + target_l1_address.encode("utf-8")
        )

    def register_fixed(
        self,
        spec: SmartPropertySpec,
        initial_recipient: HybridShieldedAddress,
        total_supply: int,
        memo: bytes = b"sp-genesis",
    ) -> Tuple[SmartPropertyState, IssuedPropertyNote]:
        if spec.managed:
            raise ValueError("Use register_managed for managed properties")
        if spec.property_id in self.properties:
            raise ValueError(f"property_id {spec.property_id} already registered")
        if total_supply <= 0:
            raise ValueError("Fixed property total_supply must be positive")
        if spec.max_supply > 0 and total_supply > spec.max_supply:
            raise ValueError("total_supply exceeds max_supply")

        c_pt, p_pt, out_spec = derive_blinded_pq_output(
            initial_recipient, total_supply, spec.property_id, memo
        )
        note = IssuedPropertyNote(
            property_id=spec.property_id,
            commitment=crypto.point_to_bytes(c_pt),
            note_pk=crypto.point_to_bytes(p_pt),
            envelope=out_spec.envelope,
            spec=out_spec,
            seq=0,
        )
        state = SmartPropertyState(spec=spec, total_granted=total_supply, nonce=1, issued_notes=[note])
        self.properties[spec.property_id] = state
        return state, note

    def register_managed(self, spec: SmartPropertySpec) -> SmartPropertyState:
        if not spec.managed:
            raise ValueError("Use register_fixed for fixed-supply properties")
        if spec.property_id in self.properties:
            raise ValueError(f"property_id {spec.property_id} already registered")
        state = SmartPropertyState(spec=spec)
        self.properties[spec.property_id] = state
        return state

    def issuer_grant(
        self,
        property_id: int,
        amount: int,
        recipient: HybridShieldedAddress,
        issuer_sig: crypto.SchnorrProof,
        memo: bytes = b"sp-grant",
    ) -> IssuedPropertyNote:
        state = self.properties.get(property_id)
        if state is None:
            raise KeyError(f"unknown property_id {property_id}")
        if not state.spec.managed:
            raise PermissionError("Cannot grant additional tokens on a fixed-supply property")
        if amount <= 0:
            raise ValueError("Grant amount must be positive")
        if state.spec.max_supply > 0 and state.circulating_supply + amount > state.spec.max_supply:
            raise ValueError(
                f"Grant exceeds max_supply ({state.circulating_supply + amount} > {state.spec.max_supply})"
            )

        ctx = self.grant_context(state.spec, amount, recipient.spend_pk, state.nonce)
        issuer_pt = crypto.bytes_to_point(state.spec.issuer_pk)
        if not crypto.verify_schnorr(issuer_pt, issuer_sig, ctx):
            raise PermissionError("Invalid issuer Schnorr signature for grant")

        c_pt, p_pt, out_spec = derive_blinded_pq_output(recipient, amount, property_id, memo)
        note = IssuedPropertyNote(
            property_id=property_id,
            commitment=crypto.point_to_bytes(c_pt),
            note_pk=crypto.point_to_bytes(p_pt),
            envelope=out_spec.envelope,
            spec=out_spec,
            seq=len(state.issued_notes),
        )
        state.total_granted += amount
        state.nonce += 1
        state.issued_notes.append(note)
        return note

    def issuer_revoke(
        self,
        property_id: int,
        amount: int,
        issuer_sig: crypto.SchnorrProof,
    ) -> int:
        state = self.properties.get(property_id)
        if state is None:
            raise KeyError(f"unknown property_id {property_id}")
        if not state.spec.managed:
            raise PermissionError("Cannot revoke tokens on a fixed-supply property")
        if amount <= 0 or amount > state.circulating_supply:
            raise ValueError(f"Invalid revoke amount {amount} (circulating={state.circulating_supply})")

        ctx = self.revoke_context(state.spec, amount, state.nonce)
        issuer_pt = crypto.bytes_to_point(state.spec.issuer_pk)
        if not crypto.verify_schnorr(issuer_pt, issuer_sig, ctx):
            raise PermissionError("Invalid issuer Schnorr signature for revoke")

        state.total_revoked += amount
        state.nonce += 1
        return state.circulating_supply

    def set_freeze(
        self,
        property_id: int,
        target_l1_address: str,
        frozen: bool,
        issuer_sig: crypto.SchnorrProof,
    ) -> None:
        state = self.properties.get(property_id)
        if state is None:
            raise KeyError(f"unknown property_id {property_id}")
        if not state.spec.freeze_enabled:
            raise PermissionError("Freezing is disabled for this property")
        if self.bridge_reserve_address and target_l1_address == self.bridge_reserve_address:
            raise PermissionError("Cannot freeze the pooled bridge reserve address")

        ctx = self.freeze_context(state.spec, target_l1_address, frozen, state.nonce)
        issuer_pt = crypto.bytes_to_point(state.spec.issuer_pk)
        if not crypto.verify_schnorr(issuer_pt, issuer_sig, ctx):
            raise PermissionError("Invalid issuer Schnorr signature for freeze/unfreeze")

        if frozen:
            state.frozen_l1_addresses.add(target_l1_address)
        else:
            state.frozen_l1_addresses.discard(target_l1_address)
        state.nonce += 1

    def can_pegout(self, property_id: int, destination_l1_address: str) -> Tuple[bool, str]:
        state = self.properties.get(property_id)
        if state is None:
            return False, f"unknown property_id {property_id}"
        if destination_l1_address in state.frozen_l1_addresses:
            return False, f"Peg-out refused: {destination_l1_address} is frozen by issuer"
        return True, "ok"

    def audit_property_with_pq_view_key(
        self,
        property_id: int,
        holder_spend_pk: bytes,
        pq_view_sk: pq_kem.HybridPQSecretKey,
    ) -> List[AuditedPropertyNote]:
        """Read-only PQ auditor scans all issued notes for `property_id` without holding `spend_sk`."""
        state = self.properties.get(property_id)
        if state is None:
            raise KeyError(f"unknown property_id {property_id}")
        spend_pt = crypto.bytes_to_point(holder_spend_pk)
        found: List[AuditedPropertyNote] = []
        for note in state.issued_notes:
            dec = try_decrypt_envelope_pq(
                pq_view_sk,
                spend_pt,
                crypto.bytes_to_point(note.commitment),
                crypto.bytes_to_point(note.note_pk),
                note.envelope,
            )
            if dec is not None:
                amount, aid, _bl, memo, _tweak = dec
                if aid == property_id:
                    found.append(
                        AuditedPropertyNote(
                            property_id=aid, seq=note.seq, amount=amount, memo=memo
                        )
                    )
        return found
