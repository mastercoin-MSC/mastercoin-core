"""Mastercoin Whitepaper Feature: Oracle-Attested Bets / CFDs (Milestone 3).

Implements J.R. Willett's original "Distributed Bets & Price-Backed Currencies (CFDs)"
as DLC-style conditional escrow notes inside the Mastercoin shielded layer:

  - Long and Short lock collateral into a shielded Confidential Asset escrow note
    whose contract hash commits to the documented tuple
    `(oracle_pk, contract_id, expiry_epoch, payout_curve_hash, long_view_pk, short_view_pk)`
    (PRIVACY-FOUNDATION.md §3.4; asset_id and timeout_epoch are bound as extra fields).
  - At or after `expiry_epoch`, the Oracle publishes a Schnorr price attestation
    `Sign(oracle_sk, "Mastercoin:OraclePrice:v1" || contract_id || price_e8)`
    (the attestation epoch is carried as unsigned metadata and checked against
    the contract's expiry at settlement time).
  - Settlement verifies the Oracle signature, evaluates the bounded linear CFD payout
    curve (`payout_long + payout_short == collateral_long + collateral_short`), and
    mints fresh Hybrid PQ (ML-KEM-768 + X25519) stealth notes to Long and Short.
  - Mutual cooperative close: at any time before settlement, Long and Short can
    both sign the close context and unwind at exactly their locked collateral.
  - If the oracle disappears past `timeout_epoch`, collateral refunds cleanly to both parties.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from . import crypto
from .v2 import (
    HybridPQEnvelope,
    HybridShieldedAddress,
    derive_stealth_output_pq,
    pedersen_commit_asset,
)


@dataclass(frozen=True)
class OracleAttestation:
    contract_id: bytes      # 32 bytes
    epoch: int              # Settlement epoch
    price_e8: int           # Fixed-point price scaled by 10^8 (e.g. $100,000 -> 100000_00000000)
    signature: crypto.SchnorrProof


class OracleFeed:
    """Independent price oracle signing deterministic Schnorr attestations."""

    def __init__(self, oracle_id: str, seed: bytes) -> None:
        self.oracle_id = oracle_id
        self.oracle_sk = crypto.hash_scalar(b"Mastercoin:OracleSK:v1", seed)
        self.oracle_pk_pt = crypto.mul_G(self.oracle_sk)
        self.oracle_pk = crypto.point_to_bytes(self.oracle_pk_pt)

    @staticmethod
    def price_context(contract_id: bytes, epoch: int, price_e8: int) -> bytes:
        """Documented attestation message (§3.4): the signature commits to
        `contract_id || price_e8` only. `epoch` is accepted for call-site
        symmetry and carried in the attestation as unsigned metadata —
        settlement enforces `attestation.epoch >= expiry_epoch` separately,
        so omitting it from the signed bytes cannot backdate a settlement."""
        return (
            b"Mastercoin:OraclePrice:v1"
            + contract_id
            + struct.pack(">Q", price_e8)
        )

    def sign_price(self, contract_id: bytes, epoch: int, price_e8: int) -> OracleAttestation:
        if price_e8 <= 0:
            raise ValueError("price_e8 must be positive")
        ctx = self.price_context(contract_id, epoch, price_e8)
        sig = crypto.prove_schnorr(self.oracle_sk, ctx)
        return OracleAttestation(
            contract_id=contract_id,
            epoch=epoch,
            price_e8=price_e8,
            signature=sig,
        )


@dataclass(frozen=True)
class CFDContractSpec:
    contract_id: bytes      # 32 bytes
    asset_id: int           # Collateral Omni property ID
    collateral_long: int    # Long's locked collateral (base units)
    collateral_short: int   # Short's locked collateral (base units)
    strike_price_e8: int    # Reference strike price (scaled by 10^8)
    expiry_epoch: int       # Earliest epoch for oracle settlement
    timeout_epoch: int      # Refund epoch if oracle disappears
    oracle_pk: bytes        # 33-byte compressed oracle pubkey
    long_address: HybridShieldedAddress
    short_address: HybridShieldedAddress

    @property
    def total_collateral(self) -> int:
        return self.collateral_long + self.collateral_short

    def payout_curve_hash(self) -> bytes:
        """Hash of the canonical payout-curve descriptor: the bounded 1x
        linear curve, fully determined by (strike, collateral_long,
        collateral_short) under `evaluate_linear_cfd_payout`."""
        h = hashlib.sha256()
        h.update(b"Mastercoin:CFDPayoutCurve:v1")
        h.update(b"linear-1x-bounded")
        h.update(
            struct.pack(
                ">QQQ",
                self.strike_price_e8,
                self.collateral_long,
                self.collateral_short,
            )
        )
        return h.digest()

    @staticmethod
    def _view_pk_bytes(addr: HybridShieldedAddress) -> bytes:
        """Canonical view-pubkey bytes for a Hybrid PQ address:
        x25519_pk (32 B) || mlkem768_ek (1,184 B)."""
        return addr.pq_view_pk.x25519_pk + addr.pq_view_pk.mlkem768_ek

    def contract_hash(self) -> bytes:
        """Contract commitment over the documented §3.4 tuple
        `(oracle_pk, contract_id, expiry_epoch, payout_curve_hash,
        long_view_pk, short_view_pk)`. The strike and both collaterals are
        bound through payout_curve_hash; asset_id and timeout_epoch are
        bound as additional fields (binding more cannot weaken the
        commitment). Previously this hashed the parties' *spend* pubkeys
        and omitted the payout curve entirely."""
        h = hashlib.sha256()
        h.update(b"Mastercoin:CFDContract:v2")
        h.update(self.oracle_pk)
        h.update(self.contract_id)
        h.update(struct.pack(">Q", self.expiry_epoch))
        h.update(self.payout_curve_hash())
        h.update(self._view_pk_bytes(self.long_address))
        h.update(self._view_pk_bytes(self.short_address))
        h.update(struct.pack(">IQ", self.asset_id, self.timeout_epoch))
        return h.digest()


@dataclass
class CFDEscrowRecord:
    spec: CFDContractSpec
    blinding: int
    escrow_commitment: bytes    # 33-byte Confidential Asset Pedersen C = total_collateral*H_a + r*G
    settled: bool = False
    settlement_price_e8: Optional[int] = None


@dataclass
class CFDSettlementOutput:
    role: str                   # "long" | "short"
    commitment: bytes           # 33-byte Confidential Asset Pedersen C
    note_pk: bytes              # 33-byte stealth one-time pubkey
    envelope: HybridPQEnvelope


def evaluate_linear_cfd_payout(spec: CFDContractSpec, settlement_price_e8: int) -> Tuple[int, int]:
    """Evaluate a 1x linear CFD payout curve bounded strictly in [0, total_collateral].

    - If settlement_price == strike_price: Long gets collateral_long, Short gets collateral_short.
    - If price rises by +p%: Long gains p% of collateral_long (capped at total_collateral).
    - If price falls by -p%: Short gains p% of collateral_long (capped at total_collateral).
    Always satisfies: payout_long >= 0, payout_short >= 0, payout_long + payout_short == total_collateral.
    """
    total = spec.total_collateral
    # Integer math: delta = collateral_long * (settlement - strike) // strike
    delta = (spec.collateral_long * (settlement_price_e8 - spec.strike_price_e8)) // spec.strike_price_e8
    payout_long = max(0, min(total, spec.collateral_long + delta))
    payout_short = total - payout_long
    return payout_long, payout_short


class ShieldedCFDEngine:
    """Engine managing DLC-style Oracle-Attested CFDs inside the shielded pool."""

    def __init__(self, initial_epoch: int = 1) -> None:
        self.current_epoch = initial_epoch
        self.contracts: Dict[bytes, CFDEscrowRecord] = {}

    def advance_epoch(self, delta: int = 1) -> int:
        if delta < 0:
            raise ValueError("epoch cannot move backwards")
        self.current_epoch += delta
        return self.current_epoch

    def open_contract(self, spec: CFDContractSpec) -> CFDEscrowRecord:
        if spec.contract_id in self.contracts:
            raise ValueError("contract_id already exists")
        if spec.collateral_long <= 0 or spec.collateral_short <= 0:
            raise ValueError("both parties must lock positive collateral")
        if spec.strike_price_e8 <= 0:
            raise ValueError("strike_price_e8 must be positive")
        if spec.timeout_epoch <= spec.expiry_epoch:
            raise ValueError("timeout_epoch must be > expiry_epoch")

        blinding = crypto.random_scalar()
        c_escrow = pedersen_commit_asset(spec.total_collateral, blinding, spec.asset_id)
        rec = CFDEscrowRecord(
            spec=spec,
            blinding=blinding,
            escrow_commitment=crypto.point_to_bytes(c_escrow),
        )
        self.contracts[spec.contract_id] = rec
        return rec

    def _mint_settlement_outputs(
        self,
        spec: CFDContractSpec,
        payout_long: int,
        payout_short: int,
        memo_prefix: bytes,
    ) -> List[CFDSettlementOutput]:
        outputs: List[CFDSettlementOutput] = []
        if payout_long > 0:
            c_l, p_l, _, env_l = derive_stealth_output_pq(
                spec.long_address, payout_long, spec.asset_id, memo_prefix + b":long"
            )
            outputs.append(
                CFDSettlementOutput(
                    role="long",
                    commitment=crypto.point_to_bytes(c_l),
                    note_pk=crypto.point_to_bytes(p_l),
                    envelope=env_l,
                )
            )
        if payout_short > 0:
            c_s, p_s, _, env_s = derive_stealth_output_pq(
                spec.short_address, payout_short, spec.asset_id, memo_prefix + b":short"
            )
            outputs.append(
                CFDSettlementOutput(
                    role="short",
                    commitment=crypto.point_to_bytes(c_s),
                    note_pk=crypto.point_to_bytes(p_s),
                    envelope=env_s,
                )
            )
        return outputs

    def settle_with_oracle(
        self,
        attestation: OracleAttestation,
    ) -> Tuple[Tuple[int, int], List[CFDSettlementOutput]]:
        rec = self.contracts.get(attestation.contract_id)
        if rec is None:
            raise KeyError("unknown contract_id")
        if rec.settled:
            raise ValueError("CFD contract already settled")
        if self.current_epoch < rec.spec.expiry_epoch:
            raise PermissionError(
                f"Cannot settle before expiry_epoch {rec.spec.expiry_epoch} (current={self.current_epoch})"
            )
        if attestation.epoch < rec.spec.expiry_epoch:
            raise PermissionError("Oracle attestation epoch precedes contract expiry")

        ctx = OracleFeed.price_context(
            attestation.contract_id, attestation.epoch, attestation.price_e8
        )
        oracle_pt = crypto.bytes_to_point(rec.spec.oracle_pk)
        if not crypto.verify_schnorr(oracle_pt, attestation.signature, ctx):
            raise PermissionError("Invalid Oracle Schnorr signature")

        payout_long, payout_short = evaluate_linear_cfd_payout(rec.spec, attestation.price_e8)
        assert payout_long + payout_short == rec.spec.total_collateral

        rec.settled = True
        rec.settlement_price_e8 = attestation.price_e8
        outputs = self._mint_settlement_outputs(
            rec.spec, payout_long, payout_short, b"cfd-settle"
        )
        return (payout_long, payout_short), outputs

    @staticmethod
    def close_auth_context(spec: CFDContractSpec, epoch: int) -> bytes:
        """Message both parties sign to cooperatively close a contract:
        bound to the contract hash (hence to oracle, expiry, payout curve
        and both view keys) and to the epoch at which the close occurs."""
        return (
            b"Mastercoin:CFDCoopClose:v1"
            + spec.contract_hash()
            + struct.pack(">Q", epoch)
        )

    def cooperative_close(
        self,
        contract_id: bytes,
        long_sig: crypto.SchnorrProof,
        short_sig: crypto.SchnorrProof,
    ) -> List[CFDSettlementOutput]:
        """Mutual cooperative close (§3.4): with valid Schnorr signatures
        from BOTH Long and Short over `close_auth_context`, the contract
        unwinds immediately — at any epoch, even before expiry — refunding
        each party exactly their locked collateral. Complements (does not
        replace) oracle settlement and the timeout refund."""
        rec = self.contracts.get(contract_id)
        if rec is None:
            raise KeyError("unknown contract_id")
        if rec.settled:
            raise ValueError("CFD contract already settled")
        ctx = self.close_auth_context(rec.spec, self.current_epoch)
        long_pt = crypto.bytes_to_point(rec.spec.long_address.spend_pk)
        if not crypto.verify_schnorr(long_pt, long_sig, ctx):
            raise PermissionError("Invalid Long signature for cooperative close")
        short_pt = crypto.bytes_to_point(rec.spec.short_address.spend_pk)
        if not crypto.verify_schnorr(short_pt, short_sig, ctx):
            raise PermissionError("Invalid Short signature for cooperative close")
        rec.settled = True
        return self._mint_settlement_outputs(
            rec.spec, rec.spec.collateral_long, rec.spec.collateral_short, b"cfd-coop-close"
        )

    def refund_on_timeout(self, contract_id: bytes) -> List[CFDSettlementOutput]:
        rec = self.contracts.get(contract_id)
        if rec is None:
            raise KeyError("unknown contract_id")
        if rec.settled:
            raise ValueError("CFD contract already settled")
        if self.current_epoch < rec.spec.timeout_epoch:
            raise PermissionError(
                f"Timeout refund unavailable until epoch {rec.spec.timeout_epoch} (current={self.current_epoch})"
            )
        rec.settled = True
        return self._mint_settlement_outputs(
            rec.spec, rec.spec.collateral_long, rec.spec.collateral_short, b"cfd-refund"
        )
