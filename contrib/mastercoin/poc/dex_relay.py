"""Privacy-Preserving Shielded DEX Intent/RFQ Matching Relay (Milestone 5).

Matches Maker and Taker swap intents off-chain (OMNI <-> USDT <-> Smart Properties)
and assembles a single 2-input, 2+ output **Blinded Milestone 2 Atomic Shielded Swap**
(`ShieldedTransferM2` via Rust `prove-m2` / `verify-m2`):

  - Outputs use **Blinded Confidential Asset tags** (`A_out = H_a + r_a * G`) + 1-of-K
    Asset Surjection Proofs + 64-bit Bulletproofs, hiding BOTH amounts AND which Omni
    property moved!
  - Outputs use **FIPS 203 ML-KEM-768 + X25519 Hybrid PQ Envelopes** (`1,229 B` fixed)
    so neither Maker's nor Taker's settlement note can be retroactively decrypted.
  - Inputs use **$O(1)$ decoy rings** so swap size is independent of total pool size N.
  - Settlement is strictly atomic (both legs settle or neither does) at 0 vB on L1.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import struct
import subprocess
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from . import crypto, pq_kem
from .v2 import (
    BULLETPROOF_BYTE_LEN,
    PQ_ENVELOPE_CIPHERTEXT_LEN,
    PQ_ENVELOPE_PLAINTEXT_LEN,
    PQ_ENVELOPE_TOTAL_BYTES,
    ExitSpecV2,
    HybridPQEnvelope,
    HybridShieldedAddress,
    asset_generator,
    default_rust_bin,
    pack_exit_specs,
    parse_exit_specs,
    pedersen_commit_asset,
    pq_padded_plaintext_len,
)

WIRE_VERSION_M2 = 0x23  # encrypted exits; legacy 0x22 plaintext-exit bytes fail closed


# ---------------------------------------------------------------------------
# Blinded Confidential Asset + Hybrid PQ Output Builder (matches shielded_m2.rs)
# ---------------------------------------------------------------------------
@dataclass
class BlindedOutputSpecM2:
    amount: int
    asset_id: int
    r_a: int                # asset tag blinding scalar
    r_v: int                # value commitment blinding scalar
    note_pk: bytes          # 33 bytes
    envelope: HybridPQEnvelope


@dataclass
class DecoyInputWitnessM2:
    ring_indices: List[int]
    secret_pos_in_ring: int
    amount: int
    asset_id: int
    blinding: int           # effective G-blinding of C_k = amount*H_asset + blinding*G
    note_sk: int


def derive_blinded_pq_output(
    recipient: HybridShieldedAddress,
    amount: int,
    asset_id: int,
    memo: bytes = b"",
) -> Tuple[crypto.Point, crypto.Point, BlindedOutputSpecM2]:
    """Create a Blinded Confidential Asset output with a Hybrid PQ (ML-KEM-768 + X25519) envelope.

    Uses exact algebraic identity:
        A_out = H_asset + r_a * G
        C_out = v * A_out + r_v * G = v * H_asset + (v * r_a + r_v) * G
    Encrypts `total_blinding = (v * r_a + r_v) % N` inside the Hybrid PQ envelope so the
    recipient verifies `pedersen_commit_asset(v, total_blinding, asset_id) == C_out` and
    can immediately spend the note in future M2 transfers.
    """
    if len(memo) > 0xFFFF:
        raise ValueError("Memo exceeds the u16 length field (65,535 B)")

    spend_pk = crypto.bytes_to_point(recipient.spend_pk)
    ss_hybrid, eph_x25519_pk, mlkem_ct = pq_kem.hybrid_encaps(recipient.pq_view_pk)

    tweak = crypto.hash_scalar(b"Mastercoin:StealthTweak:v2", ss_hybrid)
    p_out = crypto.point_add(spend_pk, crypto.mul_G(tweak))

    r_a = crypto.random_scalar()
    r_v = crypto.random_scalar()
    total_blinding = (amount * r_a + r_v) % crypto.N
    c_out = pedersen_commit_asset(amount, total_blinding, asset_id)

    raw_payload = (
        struct.pack(">QI", amount, asset_id)
        + total_blinding.to_bytes(32, "big")
        + struct.pack(">H", len(memo))
        + memo
    )
    padded_payload = raw_payload + b"\x00" * (
        pq_padded_plaintext_len(len(raw_payload)) - len(raw_payload)
    )
    nonce = os.urandom(12)
    aead = ChaCha20Poly1305(ss_hybrid)
    aad = (
        bytes([pq_kem.ENVELOPE_VERSION_HYBRID_PQ])
        + crypto.point_to_bytes(c_out)
        + crypto.point_to_bytes(p_out)
    )
    ciphertext = aead.encrypt(nonce, padded_payload, aad)
    env = HybridPQEnvelope(
        eph_x25519_pk=eph_x25519_pk,
        mlkem768_ct=mlkem_ct,
        nonce=nonce,
        ciphertext=ciphertext,
    )
    spec = BlindedOutputSpecM2(
        amount=amount,
        asset_id=asset_id,
        r_a=r_a,
        r_v=r_v,
        note_pk=crypto.point_to_bytes(p_out),
        envelope=env,
    )
    return c_out, p_out, spec


def select_decoy_ring(pool_size: int, secret_index: int, ring_k: int) -> Tuple[List[int], int]:
    """Select a strictly ascending decoy ring of size `min(pool_size, ring_k)` containing `secret_index`."""
    if not (0 <= secret_index < pool_size):
        raise ValueError("secret_index out of bounds")
    k = min(pool_size, max(1, ring_k))
    chosen = {secret_index}
    while len(chosen) < k:
        chosen.add(secrets.randbelow(pool_size))
    indices = sorted(chosen)
    return indices, indices.index(secret_index)


# ---------------------------------------------------------------------------
# Rust M2 CLI Bridge (`prove-m2`, `verify-m2`, `merkle-root`)
# ---------------------------------------------------------------------------
def rust_prove_m2(
    pool_id: bytes,
    allowed_assets: Sequence[int],
    pool_notes: Sequence[Tuple[bytes, bytes]],
    inputs: Sequence[DecoyInputWitnessM2],
    outputs: Sequence[BlindedOutputSpecM2],
    exits: Sequence[ExitSpecV2] = (),
    rust_bin: Optional[str] = None,
) -> bytes:
    bin_path = rust_bin or default_rust_bin()
    buf = bytearray()
    buf.extend(pool_id)
    buf.extend(struct.pack(">H", len(allowed_assets)))
    for aid in allowed_assets:
        buf.extend(struct.pack(">I", aid))
    buf.extend(struct.pack(">I", len(pool_notes)))
    for c_b, p_b in pool_notes:
        buf.extend(c_b)
        buf.extend(p_b)

    buf.extend(struct.pack(">H", len(inputs)))
    for w in inputs:
        buf.extend(struct.pack(">H", len(w.ring_indices)))
        for idx in w.ring_indices:
            buf.extend(struct.pack(">I", idx))
        buf.extend(struct.pack(">HQI", w.secret_pos_in_ring, w.amount, w.asset_id))
        buf.extend((w.blinding % crypto.N).to_bytes(32, "big"))
        buf.extend((w.note_sk % crypto.N).to_bytes(32, "big"))

    buf.extend(struct.pack(">H", len(outputs)))
    for o in outputs:
        ev_bytes = o.envelope.serialize()
        buf.extend(struct.pack(">QI", o.amount, o.asset_id))
        buf.extend((o.r_a % crypto.N).to_bytes(32, "big"))
        buf.extend((o.r_v % crypto.N).to_bytes(32, "big"))
        buf.extend(o.note_pk)
        buf.extend(struct.pack(">I", len(ev_bytes)))
        buf.extend(ev_bytes)

    buf.extend(struct.pack(">H", len(exits)))
    buf.extend(pack_exit_specs(exits))

    proc = subprocess.run([bin_path, "prove-m2"], input=bytes(buf), capture_output=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"rust prove-m2 failed: {proc.stderr.decode('utf-8', errors='replace').strip()}")
    return proc.stdout


def rust_verify_m2(
    pool_id: bytes,
    allowed_assets: Sequence[int],
    pool_notes: Sequence[Tuple[bytes, bytes]],
    tx_bytes: bytes,
    rust_bin: Optional[str] = None,
) -> Tuple[bool, str]:
    bin_path = rust_bin or default_rust_bin()
    buf = bytearray()
    buf.extend(pool_id)
    buf.extend(struct.pack(">H", len(allowed_assets)))
    for aid in allowed_assets:
        buf.extend(struct.pack(">I", aid))
    buf.extend(struct.pack(">I", len(pool_notes)))
    for c_b, p_b in pool_notes:
        buf.extend(c_b)
        buf.extend(p_b)
    buf.extend(struct.pack(">I", len(tx_bytes)))
    buf.extend(tx_bytes)

    proc = subprocess.run([bin_path, "verify-m2"], input=bytes(buf), capture_output=True, check=False)
    if proc.returncode == 0:
        return True, proc.stdout.decode("utf-8", errors="replace").strip()
    return False, proc.stderr.decode("utf-8", errors="replace").strip()


def rust_merkle_root(
    pool_notes: Sequence[Tuple[bytes, bytes]],
    rust_bin: Optional[str] = None,
) -> bytes:
    """Compute the depth-32 incremental Merkle root in Rust for cross-implementation parity."""
    import json

    bin_path = rust_bin or default_rust_bin()
    buf = bytearray(struct.pack(">I", len(pool_notes)))
    for c_b, p_b in pool_notes:
        buf.extend(c_b)
        buf.extend(p_b)
    proc = subprocess.run([bin_path, "merkle-root"], input=bytes(buf), capture_output=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"rust merkle-root failed: {proc.stderr.decode('utf-8', errors='replace').strip()}")
    obj = json.loads(proc.stdout.decode("utf-8"))
    return bytes.fromhex(obj["root"])


@dataclass
class ParsedTransferM2:
    version: int
    pool_id: bytes
    nullifiers: List[bytes]
    outputs: List[Tuple[bytes, bytes, bytes, HybridPQEnvelope]]  # (C, blinded_asset_tag, P, env)
    exits: List[ExitSpecV2] = field(default_factory=list)


def parse_transfer_m2(data: bytes) -> ParsedTransferM2:
    if not data:
        raise ValueError("Expected M2 transfer, got empty bytes")
    pos = 0
    version = data[pos]
    pos += 1
    if version != WIRE_VERSION_M2:
        raise ValueError(f"Expected M2 version 0x23, got {hex(version)}")
    pool_id = data[pos : pos + 32]
    pos += 32

    (n_in,) = struct.unpack_from(">H", data, pos)
    pos += 2
    nullifiers: List[bytes] = []
    for _ in range(n_in):
        (k,) = struct.unpack_from(">H", data, pos)
        pos += 2 + k * 4 + 33
        nf = data[pos : pos + 33]
        pos += 33
        (rp_len,) = struct.unpack_from(">I", data, pos)
        pos += 4 + rp_len
        nullifiers.append(nf)

    (n_out,) = struct.unpack_from(">H", data, pos)
    pos += 2
    outputs: List[Tuple[bytes, bytes, bytes, HybridPQEnvelope]] = []
    for _ in range(n_out):
        c_out = data[pos : pos + 33]
        pos += 33
        a_tag = data[pos : pos + 33]
        pos += 33
        p_out = data[pos : pos + 33]
        pos += 33
        (ev_len,) = struct.unpack_from(">I", data, pos)
        pos += 4
        ev_bytes = data[pos : pos + ev_len]
        pos += ev_len
        env = HybridPQEnvelope.deserialize(ev_bytes)
        pos += BULLETPROOF_BYTE_LEN
        (sp_len,) = struct.unpack_from(">I", data, pos)
        pos += 4 + sp_len
        outputs.append((c_out, a_tag, p_out, env))

    exits, pos = parse_exit_specs(data, pos)

    return ParsedTransferM2(
        version=version, pool_id=pool_id, nullifiers=nullifiers, outputs=outputs, exits=exits
    )


# ---------------------------------------------------------------------------
# Off-Chain Shielded DEX Intent / RFQ Matching Relay
# ---------------------------------------------------------------------------
@dataclass
class SwapIntent:
    intent_id: bytes
    party_name: str
    sell_asset: int
    sell_amount: int
    buy_asset: int
    buy_amount: int
    receive_address: HybridShieldedAddress
    change_address: HybridShieldedAddress
    # Secret input note witness (held client-side in production; bundled here for atomic assembly)
    note_index: int
    note_amount: int
    note_blinding: int
    note_sk: int


@dataclass
class MatchedSwap:
    maker: SwapIntent
    taker: SwapIntent
    tx_bytes: bytes
    parsed: ParsedTransferM2


class ShieldedDEXRelay:
    """Off-chain Intent/RFQ order matcher that pairs complementary swap intents
    and builds a single Blinded M2 Atomic Shielded Swap transaction."""

    def __init__(self, decoy_ring_size: int = 16) -> None:
        self.decoy_ring_size = decoy_ring_size
        self.open_intents: List[SwapIntent] = []

    def post_intent(self, intent: SwapIntent) -> None:
        if intent.sell_asset == intent.buy_asset:
            raise ValueError("sell_asset and buy_asset must differ")
        if intent.sell_amount <= 0 or intent.buy_amount <= 0:
            raise ValueError("swap amounts must be positive")
        if intent.note_amount < intent.sell_amount:
            raise ValueError("input note balance insufficient for sell_amount")
        self.open_intents.append(intent)

    def match_and_build_blinded_swap(
        self,
        pool_id: bytes,
        allowed_assets: Sequence[int],
        pool_notes: Sequence[Tuple[bytes, bytes]],
        rust_bin: Optional[str] = None,
    ) -> Optional[MatchedSwap]:
        """Find the first exact complementary pair of intents and construct an atomic
        Blinded M2 swap (hiding both amounts and asset IDs, with Hybrid PQ envelopes)."""
        for i, maker in enumerate(self.open_intents):
            for j in range(i + 1, len(self.open_intents)):
                taker = self.open_intents[j]
                if (
                    maker.sell_asset == taker.buy_asset
                    and maker.buy_asset == taker.sell_asset
                    and maker.sell_amount == taker.buy_amount
                    and maker.buy_amount == taker.sell_amount
                ):
                    # Remove matched pair from open book
                    self.open_intents.pop(j)
                    self.open_intents.pop(i)

                    m_ring, m_pos = select_decoy_ring(
                        len(pool_notes), maker.note_index, self.decoy_ring_size
                    )
                    t_ring, t_pos = select_decoy_ring(
                        len(pool_notes), taker.note_index, self.decoy_ring_size
                    )
                    inputs = [
                        DecoyInputWitnessM2(
                            ring_indices=m_ring,
                            secret_pos_in_ring=m_pos,
                            amount=maker.note_amount,
                            asset_id=maker.sell_asset,
                            blinding=maker.note_blinding,
                            note_sk=maker.note_sk,
                        ),
                        DecoyInputWitnessM2(
                            ring_indices=t_ring,
                            secret_pos_in_ring=t_pos,
                            amount=taker.note_amount,
                            asset_id=taker.sell_asset,
                            blinding=taker.note_blinding,
                            note_sk=taker.note_sk,
                        ),
                    ]

                    outputs: List[BlindedOutputSpecM2] = []
                    # Maker receives buy_amount of buy_asset
                    _, _, spec_m_buy = derive_blinded_pq_output(
                        maker.receive_address, maker.buy_amount, maker.buy_asset, b"dex-fill:maker"
                    )
                    outputs.append(spec_m_buy)
                    # Taker receives buy_amount of buy_asset
                    _, _, spec_t_buy = derive_blinded_pq_output(
                        taker.receive_address, taker.buy_amount, taker.buy_asset, b"dex-fill:taker"
                    )
                    outputs.append(spec_t_buy)

                    # Optional change outputs
                    m_chg = maker.note_amount - maker.sell_amount
                    if m_chg > 0:
                        _, _, spec_m_chg = derive_blinded_pq_output(
                            maker.change_address, m_chg, maker.sell_asset, b"dex-chg:maker"
                        )
                        outputs.append(spec_m_chg)
                    t_chg = taker.note_amount - taker.sell_amount
                    if t_chg > 0:
                        _, _, spec_t_chg = derive_blinded_pq_output(
                            taker.change_address, t_chg, taker.sell_asset, b"dex-chg:taker"
                        )
                        outputs.append(spec_t_chg)

                    tx_bytes = rust_prove_m2(
                        pool_id=pool_id,
                        allowed_assets=allowed_assets,
                        pool_notes=pool_notes,
                        inputs=inputs,
                        outputs=outputs,
                        rust_bin=rust_bin,
                    )
                    parsed = parse_transfer_m2(tx_bytes)
                    return MatchedSwap(maker=maker, taker=taker, tx_bytes=tx_bytes, parsed=parsed)
        return None
