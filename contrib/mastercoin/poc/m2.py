"""Mastercoin Privacy Foundation Milestone 2 (Python):
- Incremental Depth-32 SHA-256 Merkle Note Tree (byte-for-byte compatible with poc-rs/src/merkle.rs)
- Multi-Asset L1 Peg-Out Decorrelation (fixed denominations + shuffled exit rounds + no key reuse)
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

MERKLE_DEPTH = 32
DEFAULT_PEGOUT_DENOMS = (10_000, 100_000, 1_000_000, 10_000_000, 100_000_000)


# ---------------------------------------------------------------------------
# Depth-32 Incremental SHA-256 Merkle Tree (matches poc-rs/src/merkle.rs)
# ---------------------------------------------------------------------------
def hash_note_leaf(commitment: bytes, note_pk: bytes) -> bytes:
    if len(commitment) != 33 or len(note_pk) != 33:
        raise ValueError("commitment and note_pk must be 33 bytes each")
    return hashlib.sha256(b"\x00" + commitment + note_pk).digest()


def hash_merkle_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _build_zero_hashes() -> List[bytes]:
    zeros = [hashlib.sha256(b"Mastercoin:MerkleEmptyLeaf:v2").digest()]
    for _ in range(MERKLE_DEPTH):
        zeros.append(hash_merkle_node(zeros[-1], zeros[-1]))
    return zeros


ZERO_HASHES: List[bytes] = _build_zero_hashes()


@dataclass(frozen=True)
class MerkleProof:
    index: int
    siblings: List[bytes]  # 32 x 32-byte sibling hashes


def verify_merkle_proof(leaf: bytes, proof: MerkleProof, expected_root: bytes) -> bool:
    if len(proof.siblings) != MERKLE_DEPTH:
        return False
    cur = leaf
    idx = proof.index
    for level in range(MERKLE_DEPTH):
        sib = proof.siblings[level]
        if (idx & 1) == 0:
            cur = hash_merkle_node(cur, sib)
        else:
            cur = hash_merkle_node(sib, cur)
        idx >>= 1
    return cur == expected_root


class IncrementalMerkleTree:
    """Append-only depth-32 Merkle tree with O(log N) frontier updates and inclusion proofs."""

    def __init__(self) -> None:
        self.leaves: List[bytes] = []
        self._frontier: List[bytes] = list(ZERO_HASHES[:MERKLE_DEPTH])

    def append(self, leaf: bytes) -> int:
        if len(leaf) != 32:
            raise ValueError("leaf must be 32 bytes")
        index = len(self.leaves)
        self.leaves.append(leaf)
        cur = leaf
        idx = index
        for level in range(MERKLE_DEPTH):
            if (idx & 1) == 0:
                self._frontier[level] = cur
                break
            cur = hash_merkle_node(self._frontier[level], cur)
            idx >>= 1
        return index

    def root(self) -> bytes:
        cur = ZERO_HASHES[0]
        n = len(self.leaves)
        for level in range(MERKLE_DEPTH):
            if (n & 1) == 1:
                cur = hash_merkle_node(self._frontier[level], cur)
            else:
                cur = hash_merkle_node(cur, ZERO_HASHES[level])
            n >>= 1
        return cur

    def prove(self, index: int) -> MerkleProof:
        if not (0 <= index < len(self.leaves)):
            raise IndexError(f"Merkle leaf index {index} out of range")
        siblings: List[bytes] = []
        layer = list(self.leaves)
        idx = index
        for level in range(MERKLE_DEPTH):
            sib_idx = idx ^ 1
            siblings.append(layer[sib_idx] if sib_idx < len(layer) else ZERO_HASHES[level])
            next_layer: List[bytes] = []
            for p in range(0, len(layer), 2):
                left = layer[p]
                right = layer[p + 1] if p + 1 < len(layer) else ZERO_HASHES[level]
                next_layer.append(hash_merkle_node(left, right))
            layer = next_layer
            idx >>= 1
        return MerkleProof(index=index, siblings=siblings)


# ---------------------------------------------------------------------------
# Multi-Asset L1 Peg-Out Decorrelation (Fixed Denoms + Shuffled Exit Rounds)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class PendingPegout:
    asset_id: int
    denomination: int
    exit_address: str
    nullifier_hex: str


@dataclass
class ShuffledExitRound:
    round_id: int
    asset_id: int
    denomination: int
    payouts: List[Tuple[str, int]]  # shuffled (exit_address, denomination) pairs
    nullifiers: List[str]


class MultiAssetPegoutBatcher:
    """Decorrelates L2 shielded burns from L1 Omni SimpleSend peg-outs via:
      1. Fixed denominations per asset (prevents unique-amount linking).
      2. Cryptographically shuffled batch rounds (breaks timing/ordering correlation).
      3. Fresh destination address tracking (reduces L1 ECDSA key-reuse exposure).
    """

    def __init__(
        self,
        allowed_denoms: Sequence[int] = DEFAULT_PEGOUT_DENOMS,
        min_batch_size: int = 3,
        enforce_no_address_reuse: bool = True,
    ) -> None:
        self.allowed_denoms: Set[int] = set(allowed_denoms)
        self.min_batch_size = min_batch_size
        self.enforce_no_address_reuse = enforce_no_address_reuse
        self._buckets: Dict[Tuple[int, int], List[PendingPegout]] = {}
        self._used_exit_addresses: Set[str] = set()
        self._round_counter = 0

    def enqueue(self, req: PendingPegout) -> int:
        if req.denomination not in self.allowed_denoms:
            raise ValueError(
                f"Amount {req.denomination} not in allowed fixed denominations {sorted(self.allowed_denoms)}"
            )
        if self.enforce_no_address_reuse and req.exit_address in self._used_exit_addresses:
            raise ValueError(
                f"L1 address reuse rejected for PQ/privacy hygiene: {req.exit_address}"
            )
        self._used_exit_addresses.add(req.exit_address)
        key = (req.asset_id, req.denomination)
        bucket = self._buckets.setdefault(key, [])
        bucket.append(req)
        return len(bucket)

    def flush_ready_rounds(self, force: bool = False) -> List[ShuffledExitRound]:
        rounds: List[ShuffledExitRound] = []
        for (asset_id, denom), bucket in list(self._buckets.items()):
            if not bucket:
                continue
            if not force and len(bucket) < self.min_batch_size:
                continue
            # CSPRNG Fisher-Yates shuffle to break submission-order correlation
            items = list(bucket)
            for i in range(len(items) - 1, 0, -1):
                j = secrets.randbelow(i + 1)
                items[i], items[j] = items[j], items[i]
            self._round_counter += 1
            rounds.append(
                ShuffledExitRound(
                    round_id=self._round_counter,
                    asset_id=asset_id,
                    denomination=denom,
                    payouts=[(x.exit_address, x.denomination) for x in items],
                    nullifiers=[x.nullifier_hex for x in items],
                )
            )
            bucket.clear()
        return rounds
