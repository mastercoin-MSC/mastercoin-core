#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Reproducible Post-Quantum Covenant Benchmark & Test-Vector Harness.

Computes exact Bitcoin transaction serializations, SegWit weights (WU),
virtual bytes (vB), BIP-446 OP_TEMPLATEHASH tagged digests, and pure-SHA-256
P2MR-CCV ("Hash-CCV") state-carrying Merkle roots across four workloads:

  1. Institutional 3-of-5 Cold Vault (Unvault + Quantum-Panic Clawback Sweep)
  2. N-of-N Hybrid STARK/BABE Bridge Graph (N=10 and N=20 Non-Aggregation Cliff)
  3. 1,000-BTC Omnibus Shared Pool Partial Withdrawal (TEMPLATEHASH vs P2MR-CCV)
  4. 500 sat/vB Fee-War Rescue (Fixed-Fee Pinning vs TRUC v3 + BIP-433 P2A CPFP)

Zero external dependencies (Python 3 stdlib only).

Usage:
  python3 contrib/mastercoin/tools/pq_covenant_bench.py
  python3 contrib/mastercoin/tools/pq_covenant_bench.py --json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import struct
import sys
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional, Tuple

# Consensus / policy constants (Bitcoin Core 28+ / BIP-141 / BIP-431 TRUC / BIP-433 P2A)
MAX_BLOCK_WEIGHT_WU = 4_000_000
MAX_STANDARD_TX_WEIGHT_WU = 400_000       # 100,000 vB standardness ceiling
MAX_TRUC_V3_PARENT_WEIGHT_WU = 40_000     # 10,000 vB BIP-431 TRUC parent ceiling
MAX_TRUC_V3_CHILD_WEIGHT_WU = 4_000       # 1,000 vB BIP-431 TRUC child ceiling

# Opcodes
OP_0 = 0x00
OP_1 = 0x51
OP_2 = 0x52
OP_CHECKSIG = 0xAC
OP_CHECKSIGVERIFY = 0xAD
OP_CHECKSIGADD = 0xBA
OP_CHECKCONTRACTVERIFY = 0xBB  # BIP-443 (OP_SUCCESS187); adapted here as keyless P2MR-CCV
OP_CHECKSEQUENCEVERIFY = 0xB2
OP_DROP = 0x75
OP_EQUAL = 0x87
OP_EQUALVERIFY = 0x88
OP_NUMEQUAL = 0x9C
OP_SHA256 = 0xA8
OP_TEMPLATEHASH = 0xCE         # BIP-446 (OP_SUCCESS206)

# Signature / key profile byte lengths (exact Waystone t/3789 & BIP-363 SHRINCS specs)
SCHNORR_SIG_BYTES = 64
XONLY_PUBKEY_BYTES = 32
# BIP-363 SHRINCS stateful minimum (q=1 / single-use / first UXMSS leaf): 548 bytes
SHRINCS_STATEFUL_Q1_SIG_BYTES = 548
# Exact 1-fee-input P2A CPFP break-even & cliff for BIP-431 TRUC_CHILD_MAX_WEIGHT (4,000 WU):
SHRINCS_STATEFUL_Q_BREAKEVEN_SIG_BYTES = 3_399
SHRINCS_STATEFUL_Q_CLIFF_SIG_BYTES = 3_400
# BIP-363 SHRINCS unbalanced (UXMSS) upper stateful signature bound (~16-17 B/sig growth): 4,615 bytes
SHRINCS_STATEFUL_MAX_SIG_BYTES = 4_615
# Shipped in mastercoin-wire::pq_hash (WOTS+-SHA256 HashMerkle at height h=6): 2,373 bytes
WOTS_MERKLE_H6_SIG_BYTES = 2_373
# BIP-363 SHRINCS stateless signature (mandatory on static-seed restore / multi-device): 5,777 bytes
SHRINCS_STATELESS_SIG_BYTES = 5_777
# NIST FIPS 205 stateless hash-based signature (SLH-DSA-SHA2-128s): 7,856 bytes
SLH_DSA_128S_SIG_BYTES = 7_856

# Waystone / Hashstone secp521r1 (P-521) Schnorr parameters (Delving t/3789, t/3835, t/3967)
P521_SCHNORR_SIG_BYTES = 131
P521_PUBKEY_BYTES = 66

# Waystone P2MR CHECKSIGMUX key lengths:
#   - Standalone SHRINCS: 1B type prefix + 48B BIP-363 SHRINCS pk = 49B (32B for WOTS+/SLH root)
#   - Hybrid P-521 + SHRINCS: 1B type prefix + 66B P-521 pk + 48B SHRINCS pk = 115B
WAYSTONE_SHRINCS_MUX_PK_BYTES = 49
WAYSTONE_HYBRID_P521_SHRINCS_MUX_PK_BYTES = 1 + P521_PUBKEY_BYTES + 48
SHRINCS_HYBRID_P521_STATELESS_SIG_BYTES = P521_SCHNORR_SIG_BYTES + SHRINCS_STATELESS_SIG_BYTES
PQ_HASH_ROOT_PK_BYTES = 32

PQ_PROFILES: Dict[str, Tuple[int, int]] = {
    "shrincs_stateful_q1": (SHRINCS_STATEFUL_Q1_SIG_BYTES, WAYSTONE_SHRINCS_MUX_PK_BYTES),
    "wots_merkle_h6": (WOTS_MERKLE_H6_SIG_BYTES, PQ_HASH_ROOT_PK_BYTES),
    "shrincs_stateless": (SHRINCS_STATELESS_SIG_BYTES, WAYSTONE_SHRINCS_MUX_PK_BYTES),
    "slh_dsa_128s": (SLH_DSA_128S_SIG_BYTES, PQ_HASH_ROOT_PK_BYTES),
}


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def tagged_hash(tag: str, msg: bytes) -> bytes:
    tag_digest = sha256(tag.encode("utf-8"))
    return sha256(tag_digest + tag_digest + msg)


def compact_size(n: int) -> bytes:
    if n < 0:
        raise ValueError("compact_size requires non-negative integer")
    if n < 253:
        return struct.pack("<B", n)
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def push_bytes(data: bytes) -> bytes:
    length = len(data)
    if length < 0x4C:
        return bytes([length]) + data
    if length <= 0xFF:
        return b"\x4c" + struct.pack("<B", length) + data
    if length <= 0xFFFF:
        return b"\x4d" + struct.pack("<H", length) + data
    return b"\x4e" + struct.pack("<I", length) + data


@dataclass(frozen=True)
class TxOut:
    amount_sats: int
    script_pubkey: bytes

    def serialize(self) -> bytes:
        return struct.pack("<q", self.amount_sats) + compact_size(len(self.script_pubkey)) + self.script_pubkey


@dataclass(frozen=True)
class TxIn:
    prev_txid: bytes          # 32 bytes
    prev_vout: int
    sequence: int
    witness_items: Tuple[bytes, ...]
    script_sig: bytes = b""

    def serialize_base(self) -> bytes:
        if len(self.prev_txid) != 32:
            raise ValueError("prev_txid must be 32 bytes")
        return (
            self.prev_txid
            + struct.pack("<I", self.prev_vout)
            + compact_size(len(self.script_sig))
            + self.script_sig
            + struct.pack("<I", self.sequence)
        )

    def serialize_witness(self) -> bytes:
        out = [compact_size(len(self.witness_items))]
        for item in self.witness_items:
            out.append(compact_size(len(item)) + item)
        return b"".join(out)


@dataclass(frozen=True)
class Transaction:
    version: int
    inputs: Tuple[TxIn, ...]
    outputs: Tuple[TxOut, ...]
    locktime: int = 0

    def serialize_base(self) -> bytes:
        parts = [struct.pack("<i", self.version), compact_size(len(self.inputs))]
        parts.extend(txin.serialize_base() for txin in self.inputs)
        parts.append(compact_size(len(self.outputs)))
        parts.extend(txout.serialize() for txout in self.outputs)
        parts.append(struct.pack("<I", self.locktime))
        return b"".join(parts)

    def has_witness(self) -> bool:
        return any(len(txin.witness_items) > 0 for txin in self.inputs)

    def serialize_witness_section(self) -> bytes:
        if not self.has_witness():
            return b""
        # marker 0x00 + flag 0x01 + witness stack per input
        return b"\x00\x01" + b"".join(txin.serialize_witness() for txin in self.inputs)

    def weight_wu(self) -> int:
        base_len = len(self.serialize_base())
        wit_len = len(self.serialize_witness_section())
        return base_len * 4 + wit_len

    def vbytes(self) -> int:
        return math.ceil(self.weight_wu() / 4)

    def txid(self) -> bytes:
        return sha256(sha256(self.serialize_base()))


def p2tr_spk(xonly_key: bytes) -> bytes:
    if len(xonly_key) != 32:
        raise ValueError("P2TR requires 32-byte x-only key")
    return bytes([OP_1, 0x20]) + xonly_key


def p2mr_spk(merkle_root: bytes) -> bytes:
    """Waystone / BIP-360 SegWit v2 keyless Pay-to-Merkle-Root (bc1z...)."""
    if len(merkle_root) != 32:
        raise ValueError("P2MR requires 32-byte Merkle root")
    return bytes([OP_2, 0x20]) + merkle_root


def p2a_spk() -> bytes:
    """BIP-433 Pay-to-Anchor (0-sat ephemeral anchor output: OP_1 <0x4e73>)."""
    return bytes([OP_1, 0x02, 0x4E, 0x73])


def p2mr_control_block(merkle_depth: int, leaf_version: int = 0xC0) -> bytes:
    """Keyless P2MR control block: 1-byte leaf version + 32B * depth (no 32B EC internal key)."""
    if merkle_depth < 0:
        raise ValueError("merkle_depth must be >= 0")
    path = b"".join(sha256(f"merkle-sibling-{i}".encode("utf-8")) for i in range(merkle_depth))
    return bytes([leaf_version]) + path


def p2tr_control_block(merkle_depth: int, leaf_version: int = 0xC0) -> bytes:
    """Standard BIP-341 P2TR control block: 1B version/parity + 32B internal key + 32B * depth."""
    internal_key = sha256(b"nums-internal-key")
    path = b"".join(sha256(f"merkle-sibling-{i}".encode("utf-8")) for i in range(merkle_depth))
    return bytes([leaf_version]) + internal_key + path


def compute_bip446_template_hash(
    tx: Transaction,
    input_index: int,
    annex: Optional[bytes] = None,
) -> bytes:
    """Exact BIP-446 OP_TEMPLATEHASH tagged digest ('TemplateHash')."""
    if not (0 <= input_index < len(tx.inputs)):
        raise ValueError("input_index out of range")
    sha_sequences = sha256(b"".join(struct.pack("<I", txin.sequence) for txin in tx.inputs))
    sha_outputs = sha256(b"".join(txout.serialize() for txout in tx.outputs))
    annex_present = 1 if annex is not None else 0
    preimage = [
        struct.pack("<i", tx.version),
        struct.pack("<I", tx.locktime),
        sha_sequences,
        sha_outputs,
        struct.pack("<B", annex_present),
        struct.pack("<I", input_index),
    ]
    if annex is not None:
        preimage.append(sha256(compact_size(len(annex)) + annex))
    return tagged_hash("TemplateHash", b"".join(preimage))


def compute_p2mr_ccv_root(script_merkle_root: bytes, state_data: bytes) -> bytes:
    """Post-quantum pure-SHA-256 contract commitment for P2MR-CCV ('Hash-CCV').

    Replaces BIP-443's quantum-vulnerable secp256k1 point tweak
    (P_data = pk + sha256(pk || data)*G, then BIP-341 TapTweak with taptree)
    with a keyless SHA-256 tagged commitment.
    """
    if len(script_merkle_root) != 32:
        raise ValueError("script_merkle_root must be 32 bytes")
    if len(state_data) == 0:
        return script_merkle_root
    return tagged_hash("P2MRContractData", script_merkle_root + sha256(state_data))


def build_pq_threshold_script(threshold: int, total: int, pk_bytes: int = 32) -> bytes:
    """Keyless P2MR script checking `threshold` of `total` PQ public keys (`pk_bytes` each)."""
    if not (1 <= threshold <= total):
        raise ValueError("invalid threshold/total")
    chunks: List[bytes] = []
    for idx in range(total):
        raw = sha256(f"pq-signer-root-{idx}".encode("utf-8")) + sha256(f"pq-ext-{idx}".encode("utf-8"))
        pk_blob = raw[:pk_bytes]
        chunks.append(push_bytes(pk_blob))
        chunks.append(bytes([OP_CHECKSIG if idx == 0 else OP_CHECKSIGADD]))
    # Minimal numeric push for small integers (OP_1..OP_16 or scriptnum)
    if 1 <= threshold <= 16:
        chunks.append(bytes([0x50 + threshold, OP_NUMEQUAL]))
    else:
        chunks.append(push_bytes(struct.pack("<B", threshold)) + bytes([OP_NUMEQUAL]))
    return b"".join(chunks)


def build_templatehash_script(expected_template_hash: bytes, csv_blocks: Optional[int] = None) -> bytes:
    """Keyless P2MR leaf enforcing BIP-446 OP_TEMPLATEHASH (+ optional CSV delay)."""
    if len(expected_template_hash) != 32:
        raise ValueError("expected_template_hash must be 32 bytes")
    parts: List[bytes] = []
    if csv_blocks is not None:
        parts.append(push_bytes(struct.pack("<H", csv_blocks)))
        parts.append(bytes([OP_CHECKSEQUENCEVERIFY, OP_DROP]))
    parts.append(bytes([OP_TEMPLATEHASH]))
    parts.append(push_bytes(expected_template_hash))
    parts.append(bytes([OP_EQUAL]))
    return b"".join(parts)


@dataclass(frozen=True)
class CaseResult:
    name: str
    weight_wu: int
    vbytes: int
    witness_bytes: int
    standard_tx_ok: bool
    truc_v3_parent_ok: bool
    fee_sats_at_10_sat_vb: int
    fee_sats_at_500_sat_vb: int
    max_txs_per_block: int
    quantum_tier_survival: str
    notes: str


def summarize_tx(name: str, tx: Transaction, tier: str, notes: str) -> CaseResult:
    wu = tx.weight_wu()
    vb = tx.vbytes()
    wit = len(tx.serialize_witness_section())
    return CaseResult(
        name=name,
        weight_wu=wu,
        vbytes=vb,
        witness_bytes=wit,
        standard_tx_ok=wu <= MAX_STANDARD_TX_WEIGHT_WU,
        truc_v3_parent_ok=wu <= MAX_TRUC_V3_PARENT_WEIGHT_WU,
        fee_sats_at_10_sat_vb=vb * 10,
        fee_sats_at_500_sat_vb=vb * 500,
        max_txs_per_block=MAX_BLOCK_WEIGHT_WU // wu if wu > 0 else 0,
        quantum_tier_survival=tier,
        notes=notes,
    )


def bench_workload_1_institutional_vault(sig_profile: str = "shrincs_stateless") -> Dict[str, object]:
    """Workload 1: Institutional 3-of-5 Cold Vault Reactive PQ Clawback Sweep."""
    sig_len, pk_len = PQ_PROFILES[sig_profile]
    prev_txid = sha256(b"w1-unvault-staging-utxo")
    cold_pq_dest = TxOut(10_000_000_000, p2mr_spk(sha256(b"institutional-cold-pq-root")))
    anchor_out = TxOut(0, p2a_spk())

    # Baseline A: P2MR + 3-of-5 PQ Multisig pre-signed clawback (no covenants)
    msig_script = build_pq_threshold_script(3, 5, pk_len)
    # 5 witness items for CHECKSIGADD (3 valid sigs, 2 empty vectors) + script + control block (depth 1)
    msig_witness = (
        b"",
        b"\x42" * sig_len,
        b"",
        b"\x42" * sig_len,
        b"\x42" * sig_len,
        msig_script,
        p2mr_control_block(merkle_depth=1),
    )
    tx_no_cov = Transaction(
        version=3,
        inputs=(TxIn(prev_txid, 0, 0xFFFFFFFE, msig_witness),),
        outputs=(cold_pq_dest, anchor_out),
    )

    # Covenant B: P2MR + OP_TEMPLATEHASH keyless reactive clawback + TRUC P2A anchor
    skeleton = Transaction(
        version=3,
        inputs=(TxIn(prev_txid, 0, 0xFFFFFFFE, ()),),
        outputs=(cold_pq_dest, anchor_out),
    )
    thash = compute_bip446_template_hash(skeleton, input_index=0)
    cov_script = build_templatehash_script(thash)
    cov_witness = (cov_script, p2mr_control_block(merkle_depth=1))
    tx_cov = Transaction(
        version=3,
        inputs=(TxIn(prev_txid, 0, 0xFFFFFFFE, cov_witness),),
        outputs=(cold_pq_dest, anchor_out),
    )

    res_no_cov = summarize_tx(
        f"P2MR 3-of-5 PQ Multisig Clawback ({sig_profile}, no covenant)",
        tx_no_cov,
        "Tier 3 (SHA-256)",
        "Requires interactive per-UTXO pre-signing & storing 3 PQ sigs per vault UTXO",
    )
    res_cov = summarize_tx(
        "P2MR + OP_TEMPLATEHASH Keyless Clawback + P2A Anchor",
        tx_cov,
        "Tier 3 (SHA-256)",
        "Zero signatures in emergency sweep; rebindable across deposits; non-interactive",
    )
    return {
        "workload": "1. Institutional 3-of-5 Cold Vault Reactive Clawback Sweep",
        "pq_signature_profile": sig_profile,
        "template_hash_hex": thash.hex(),
        "vbyte_reduction_factor": round(res_no_cov.vbytes / res_cov.vbytes, 2),
        "cases": [asdict(res_no_cov), asdict(res_cov)],
    }


def bench_workload_2_bridge_committee_cliff() -> Dict[str, object]:
    """Workload 2: N-of-N Hybrid STARK/BABE Bridge Covenant-Emulation Hop (Deposit -> Assert)."""
    prev_txid = sha256(b"w2-bridge-vault-deposit")
    assert_out = TxOut(1_000_000_000, p2mr_spk(sha256(b"bridge-assert-dispute-tree")))
    anchor_out = TxOut(0, p2a_spk())

    cases: List[CaseResult] = []

    # 1. Classical P2TR MuSig2 10-of-10 (64B key-path or 1-sig script leaf)
    tx_musig2 = Transaction(
        version=3,
        inputs=(TxIn(prev_txid, 0, 0xFFFFFFFE, (b"\x11" * SCHNORR_SIG_BYTES,)),),
        outputs=(assert_out, anchor_out),
    )
    cases.append(
        summarize_tx(
            "Classical P2TR 10-of-10 MuSig2 Pre-Signed Hop",
            tx_musig2,
            "BROKEN at Tier 1 (at rest) & Tier 2 (mempool)",
            "64B aggregated Schnorr signature; exposed secp256k1 point on-chain",
        )
    )

    # 2. Post-Quantum P2MR N-of-N without covenants (non-aggregatable hash signatures!)
    # Includes single-use fresh-key per edge stateful q=1 (548B) AND multi-branch / seed-backup stateless (5,777B)
    cases_spec = [
        (10, "shrincs_stateful_q1"),
        (10, "shrincs_stateless"),
        (10, "slh_dsa_128s"),
        (20, "shrincs_stateless"),
        (20, "slh_dsa_128s"),
    ]
    for n_signers, profile_name in cases_spec:
        sig_len, pk_len = PQ_PROFILES[profile_name]
        script_n = build_pq_threshold_script(n_signers, n_signers, pk_len)
        wit_n = tuple(b"\x33" * sig_len for _ in range(n_signers)) + (
            script_n,
            p2mr_control_block(merkle_depth=1),
        )
        tx_pq_n = Transaction(
            version=3,
            inputs=(TxIn(prev_txid, 0, 0xFFFFFFFE, wit_n),),
            outputs=(assert_out, anchor_out),
        )
        cases.append(
            summarize_tx(
                f"P2MR {n_signers}-of-{n_signers} Pre-Signed PQ Committee ({profile_name}, no covenant)",
                tx_pq_n,
                "Tier 3 (SHA-256)",
                "Non-aggregatable PQ committee; stateless fallback blows 40k WU TRUC parent cap",
            )
        )

    # 3. Post-Quantum P2MR + OP_TEMPLATEHASH (N = 0 setup committee!)
    skel = Transaction(
        version=3,
        inputs=(TxIn(prev_txid, 0, 0xFFFFFFFE, ()),),
        outputs=(assert_out, anchor_out),
    )
    thash = compute_bip446_template_hash(skel, input_index=0)
    th_script = build_templatehash_script(thash)
    tx_th = Transaction(
        version=3,
        inputs=(TxIn(prev_txid, 0, 0xFFFFFFFE, (th_script, p2mr_control_block(merkle_depth=1))),),
        outputs=(assert_out, anchor_out),
    )
    cases.append(
        summarize_tx(
            "P2MR + OP_TEMPLATEHASH Keyless Covenant Hop (N=0 committee)",
            tx_th,
            "Tier 3 (SHA-256)",
            "Replaces N-of-N PQ committee with 32B SHA-256 template hash & 0 setup trust",
        )
    )

    return {
        "workload": "2. N-of-N Hybrid STARK/BABE Vault Covenant-Emulation Cliff",
        "template_hash_hex": thash.hex(),
        "cases": [asdict(c) for c in cases],
    }


def bench_workload_3_omnibus_partial_withdrawal() -> Dict[str, object]:
    """Workload 3: 1,000-BTC Omnibus Shared Vault — 0.37 BTC Dynamic Withdrawal to Fresh Address."""
    pool_sats = 100_000_000_000  # 1,000 BTC
    withdraw_sats = 37_000_000   # 0.37 BTC
    residual_sats = pool_sats - withdraw_sats

    script_tree_root = sha256(b"omnibus-peg-vault-merkle-program")
    old_state = sha256(b"mastercoin-epoch-104-nullifier-root")
    new_state = sha256(b"mastercoin-epoch-105-nullifier-root")
    new_vault_root = compute_p2mr_ccv_root(script_tree_root, new_state)

    # P2MR-CCV ("Hash-CCV") script enforcing:
    #   1) input state commitment check (mode = -1)
    #   2) residual amount preserved back into updated P2MR contract root at output 0 (mode = 2 deduct)
    #   3) operator/prover WOTS+-SHA256 HashMerkle attestation over the STARK/BABE claim
    ccv_script = (
        push_bytes(old_state)
        + bytes([0x4F, OP_0, OP_0, 0x4F, OP_CHECKCONTRACTVERIFY])  # check input state
        + push_bytes(new_state)
        + bytes([OP_0, OP_0])
        + push_bytes(script_tree_root)
        + bytes([OP_2, OP_CHECKCONTRACTVERIFY])                    # deduct & preserve residual in vout[0]
        + push_bytes(sha256(b"prover-wots-merkle-root"))
        + bytes([OP_CHECKSIG])
    )
    tx_hash_ccv = Transaction(
        version=3,
        inputs=(
            TxIn(
                sha256(b"omnibus-vault-prevout"),
                0,
                0xFFFFFFFE,
                (b"\x55" * WOTS_MERKLE_H6_SIG_BYTES, ccv_script, p2mr_control_block(merkle_depth=2)),
            ),
        ),
        outputs=(
            TxOut(residual_sats, p2mr_spk(new_vault_root)),
            TxOut(withdraw_sats, p2mr_spk(sha256(b"alice-fresh-bc1z-recipient"))),
            TxOut(0, p2a_spk()),
        ),
    )

    # Contrast with BIP-443 as currently drafted (P2TR secp256k1 tweaked output key)
    tx_bip443_p2tr = Transaction(
        version=3,
        inputs=(
            TxIn(
                sha256(b"omnibus-p2tr-prevout"),
                0,
                0xFFFFFFFE,
                (b"\x55" * SCHNORR_SIG_BYTES, ccv_script, p2tr_control_block(merkle_depth=2)),
            ),
        ),
        outputs=(
            TxOut(residual_sats, p2tr_spk(sha256(b"tweaked-secp256k1-point"))),
            TxOut(withdraw_sats, p2tr_spk(sha256(b"alice-bc1p"))),
            TxOut(0, p2a_spk()),
        ),
    )

    res_bip443 = summarize_tx(
        "Current BIP-443 OP_CCV on P2TR (EC key-tweak state)",
        tx_bip443_p2tr,
        "BROKEN at Tier 1 (Shor solves tweaked P2TR output key & bypasses taptree)",
        "NUMS internal key does NOT disable P2TR key-path spend against a quantum solver",
    )
    res_p2mr_ccv = summarize_tx(
        "Proposed P2MR-CCV ('Hash-CCV') + WOTS+-Merkle PQ Auth",
        tx_hash_ccv,
        "Tier 3 (100% SHA-256)",
        "Direct 0.37 BTC withdrawal from 1,000-BTC shared pool with 0 operator fronting",
    )

    return {
        "workload": "3. 1,000-BTC Omnibus Shared Pool Dynamic Partial Withdrawal (0.37 BTC)",
        "p2mr_ccv_new_root_hex": new_vault_root.hex(),
        "templatehash_only_note": (
            "OP_TEMPLATEHASH alone fixes outputs at deposit time, requiring fixed-denomination "
            "tranches or operator-fronted 2-tx peg-outs; opt-in P2MR-CCV unlocks 1-tx omnibus pools."
        ),
        "cases": [asdict(res_bip443), asdict(res_p2mr_ccv)],
    }


def _build_truc_cpfp_child_row(
    parent_txid: bytes,
    parent_wu: int,
    profile_name: str,
    sig_len: int,
    pk_len: int,
    fee_inputs: int = 1,
) -> Dict[str, object]:
    """Serialize a v3 TRUC CPFP child spending parent's P2A anchor + `fee_inputs` PQ fee UTXOs."""
    if fee_inputs < 1:
        raise ValueError("fee_inputs must be >= 1")
    raw_pk = b"".join(sha256(f"fee-sponsor-pk-{i}".encode("utf-8")) for i in range(4))[:pk_len]
    fee_wallet_script = push_bytes(raw_pk) + bytes([OP_CHECKSIG])
    inputs: List[TxIn] = [
        TxIn(parent_txid, 1, 0xFFFFFFFE, ()),  # P2A spend needs 0 witness bytes!
    ]
    for idx in range(fee_inputs):
        inputs.append(
            TxIn(
                sha256(f"fee-wallet-pq-utxo-{idx}".encode("utf-8")),
                0,
                0xFFFFFFFE,
                (b"\x77" * sig_len, fee_wallet_script, p2mr_control_block(merkle_depth=0)),
            )
        )
    child_tx = Transaction(
        version=3,
        inputs=tuple(inputs),
        outputs=(TxOut(10_000_000, p2mr_spk(sha256(b"fee-wallet-fresh-pq-change"))),),
    )
    c_wu = child_tx.weight_wu()
    pkg_vb = math.ceil((parent_wu + c_wu) / 4)
    return {
        "pq_fee_input_profile": profile_name,
        "fee_inputs": fee_inputs,
        "sig_bytes": sig_len,
        "pk_bytes": pk_len,
        "child_weight_wu": c_wu,
        "child_vbytes": child_tx.vbytes(),
        "fits_current_truc_4000_wu": c_wu <= MAX_TRUC_V3_CHILD_WEIGHT_WU,
        "fits_proposed_pq_truc_12000_wu": c_wu <= 12_000,
        "fits_proposed_pq_truc_16000_wu": c_wu <= 16_000,
        "package_total_vbytes": pkg_vb,
        "package_fee_sats_at_500_sat_vb": pkg_vb * 500,
    }


def bench_workload_4_fee_war_truc_cpfp() -> Dict[str, object]:
    """Workload 4: 500 sat/vB Quantum-Panic Fee War — TRUC v3 Parent + BIP-433 P2A CPFP Child."""
    prev_txid = sha256(b"w4-vault-utxo")
    dest_out = TxOut(500_000_000, p2mr_spk(sha256(b"safe-pq-vault")))
    anchor_out = TxOut(0, p2a_spk())

    parent_skel = Transaction(
        version=3,
        inputs=(TxIn(prev_txid, 0, 0xFFFFFFFE, ()),),
        outputs=(dest_out, anchor_out),
    )
    thash = compute_bip446_template_hash(parent_skel, input_index=0)
    th_script = build_templatehash_script(thash)
    parent_tx = Transaction(
        version=3,
        inputs=(TxIn(prev_txid, 0, 0xFFFFFFFE, (th_script, p2mr_control_block(merkle_depth=1))),),
        outputs=(dest_out, anchor_out),
    )

    # Child CPFP spends: consumes parent's 0-sat P2A anchor (empty witness!) + PQ fee-wallet UTXO(s)
    parent_txid = parent_tx.txid()
    parent_wu = parent_tx.weight_wu()
    child_profiles: List[Dict[str, object]] = [
        _build_truc_cpfp_child_row(parent_txid, parent_wu, profile_name, sig_len, pk_len, fee_inputs=1)
        for profile_name, (sig_len, pk_len) in PQ_PROFILES.items()
    ]

    # Additional TRUC child cliff boundaries:
    #   - BIP-363 stateful counter q growth (exact 4,000 WU ceiling at 3,399 B, rejected at 3,400..4,615 B)
    #   - Waystone/Waycover hybrid P-521 + SHRINCS stateless spend (115 B mux pk, 5,908 B sig)
    #   - 2-fee-input consolidation during a 500 sat/vB fee war (stateless SHRINCS breaks 12,000 WU -> 16,000 WU)
    edge_specs: List[Tuple[str, int, int, int]] = [
        ("shrincs_stateful_breakeven_1in", SHRINCS_STATEFUL_Q_BREAKEVEN_SIG_BYTES, WAYSTONE_SHRINCS_MUX_PK_BYTES, 1),
        ("shrincs_stateful_cliff_1in", SHRINCS_STATEFUL_Q_CLIFF_SIG_BYTES, WAYSTONE_SHRINCS_MUX_PK_BYTES, 1),
        ("shrincs_stateful_max_q_1in", SHRINCS_STATEFUL_MAX_SIG_BYTES, WAYSTONE_SHRINCS_MUX_PK_BYTES, 1),
        (
            "waystone_hybrid_p521_shrincs_stateless_1in",
            SHRINCS_HYBRID_P521_STATELESS_SIG_BYTES,
            WAYSTONE_HYBRID_P521_SHRINCS_MUX_PK_BYTES,
            1,
        ),
        ("shrincs_stateful_max_q_2in", SHRINCS_STATEFUL_MAX_SIG_BYTES, WAYSTONE_SHRINCS_MUX_PK_BYTES, 2),
        ("shrincs_stateless_2in", SHRINCS_STATELESS_SIG_BYTES, WAYSTONE_SHRINCS_MUX_PK_BYTES, 2),
        (
            "waystone_hybrid_p521_shrincs_stateless_2in",
            SHRINCS_HYBRID_P521_STATELESS_SIG_BYTES,
            WAYSTONE_HYBRID_P521_SHRINCS_MUX_PK_BYTES,
            2,
        ),
        ("slh_dsa_128s_2in", SLH_DSA_128S_SIG_BYTES, PQ_HASH_ROOT_PK_BYTES, 2),
    ]
    child_edge_cases: List[Dict[str, object]] = [
        _build_truc_cpfp_child_row(parent_txid, parent_wu, name, sig_len, pk_len, fee_inputs=fee_in)
        for name, sig_len, pk_len, fee_in in edge_specs
    ]

    return {
        "workload": "4. 500 sat/vB Quantum-Panic Fee War (TRUC v3 + BIP-433 P2A Package)",
        "parent_weight_wu": parent_wu,
        "parent_vbytes": parent_tx.vbytes(),
        "truc_v3_parent_limit_wu": MAX_TRUC_V3_PARENT_WEIGHT_WU,
        "truc_v3_child_limit_wu": MAX_TRUC_V3_CHILD_WEIGHT_WU,
        "child_profiles": child_profiles,
        "child_edge_cases": child_edge_cases,
    }


def run_all_benchmarks() -> Dict[str, object]:
    return {
        "benchmark_suite": "Mastercoin PQ-Covenant & Waystone (P2MR / BIP-363 SHRINCS) Evaluation",
        "workloads": [
            bench_workload_1_institutional_vault("shrincs_stateful_q1"),
            bench_workload_1_institutional_vault("shrincs_stateless"),
            bench_workload_1_institutional_vault("slh_dsa_128s"),
            bench_workload_2_bridge_committee_cliff(),
            bench_workload_3_omnibus_partial_withdrawal(),
            bench_workload_4_fee_war_truc_cpfp(),
        ],
    }


def format_markdown_report(report: Dict[str, object]) -> str:
    lines: List[str] = [f"# {report['benchmark_suite']}\n"]
    for wl in report["workloads"]:
        lines.append(f"## {wl['workload']}")
        if "pq_signature_profile" in wl:
            lines.append(
                f"- Profile: `{wl['pq_signature_profile']}` | "
                f"vByte reduction: **`{wl['vbyte_reduction_factor']}x`**"
            )
        if "cases" in wl:
            lines.append("")
            lines.append("| Construction | Weight (WU) | vBytes | Weight <=400k? | TRUC v3? | Max/Block | PQ Survival |")
            lines.append("| --- | ---: | ---: | :---: | :---: | ---: | --- |")
            for c in wl["cases"]:
                std = "YES" if c["standard_tx_ok"] else "**NO (>400k WU)**"
                truc = "YES" if c["truc_v3_parent_ok"] else "**NO (>40k WU)**"
                lines.append(
                    f"| {c['name']} | {c['weight_wu']:,} | {c['vbytes']:,} | {std} | {truc} | "
                    f"{c['max_txs_per_block']:,} | {c['quantum_tier_survival']} |"
                )
            lines.append("")
        else:
            lines.append("")
            lines.append(
                f"- Parent (`P2MR + OP_TEMPLATEHASH + P2A`): `{wl['parent_weight_wu']:,} WU` "
                f"(`{wl['parent_vbytes']} vB`, limit `{wl['truc_v3_parent_limit_wu']:,} WU`)"
            )
            lines.append("")
            lines.append(
                "| CPFP Fee-Wallet PQ Sig | Fee Ins | Child WU | Child vB | Fits 4k WU? | "
                "Fits 12k WU? | Fits 16k WU? | 1P1C Fee @ 500 sat/vB |"
            )
            lines.append("| --- | ---: | ---: | ---: | :---: | :---: | :---: | ---: |")
            for cp in wl["child_profiles"] + wl.get("child_edge_cases", []):
                ok4 = "YES" if cp["fits_current_truc_4000_wu"] else "**NO**"
                ok12 = "YES" if cp["fits_proposed_pq_truc_12000_wu"] else "**NO**"
                ok16 = "YES" if cp["fits_proposed_pq_truc_16000_wu"] else "**NO**"
                lines.append(
                    f"| `{cp['pq_fee_input_profile']}` ({cp['sig_bytes']:,} B) | {cp['fee_inputs']} | "
                    f"{cp['child_weight_wu']:,} | {cp['child_vbytes']:,} | {ok4} | {ok12} | {ok16} | "
                    f"{cp['package_fee_sats_at_500_sat_vb']:,} sats |"
                )
            lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Post-Quantum Covenant Benchmark & Test-Vector Harness")
    parser.add_argument("--json", action="store_true", help="Emit deterministic JSON report")
    args = parser.parse_args()

    report = run_all_benchmarks()
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(format_markdown_report(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
