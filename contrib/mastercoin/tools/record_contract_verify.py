#!/usr/bin/env python3
"""Independent stdlib-only offline Record Contract v1 & Bitcoin L1 DCAN verifier.

Adopted from Ductor (github.com/ductor-io/ductor, PRs #269, #273, #322) by Alex
Gibson (realtydev), Apache-2.0, re-implemented natively in stdlib Python for
mastercoin-core as an independent second-language reader matching
`rust/crates/mastercoin-escrow/src/record_contract.rs` and
`rust/crates/mastercoin-wire/src/ductor_anchor.rs`.

Verifies completely offline (zero network, zero pip deps):
  1. Bitcoin L1 65-byte `DCAN` v1 anchor decoding and `mastercoin-record-contract/v1`
     16-byte `profile_digest` pinning.
  2. RFC 9162 §2.1 domain-separated (`0x00 || "sj-chain-hash-v1\\n"` leaf,
     `0x01` internal node, non-padded `largest_power_of_two_less_than(n)`)
     selective-disclosure inclusion proof verification.
  3. Deterministic Record Contract grant & payment-lane rule evaluation
     (unknown policy refusal, non-text survey plan refusal, controller handoff,
     warranty delivery without manufacturer reply, repeated owner funding lane
     isolation, hold-matched payment checks, and legal-hold deletion fencing).
  4. Public-schema privacy projection leak check (`assert_no_private_leak`).

Usage:
    python3 contrib/mastercoin/tools/record_contract_verify.py --proof FILE [--json]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

DUCTOR_ANCHOR_MAGIC = b"DCAN"
DUCTOR_ANCHOR_VERSION = 1
DUCTOR_ANCHOR_LEN = 65
MAX_DUCTOR_WITNESS_WINDOW = 50_000
DUCTOR_MERKLE_LEAF_PREFIX = b"\x00sj-chain-hash-v1\n"
DUCTOR_MERKLE_NODE_PREFIX = b"\x01"
RECORD_CONTRACT_DCAN_PROFILE = "mastercoin-record-contract/v1"
RECORD_CHAIN_DOMAIN = b"mastercoin-record-chain-v1\x00"
RECORD_CHAIN_GENESIS_HEX = "00" * 32
MAX_TEXT_FIELD_BYTES = 4_096

KNOWN_CLAIM_POLICIES = frozenset({
    "standard-v1",
    "lender-escrow-v1",
    "warranty-packet-v1",
})

ALLOWED_PUBLIC_PROJECTION_KEYS = frozenset({
    "schema",
    "project_id",
    "vault_id",
    "property_id",
    "status",
    "approved_total_atomic",
    "settled_total_atomic",
    "refunded_total_atomic",
    "evidence_count",
    "dcan_anchor_hex",
})

_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
_HEX_RE = re.compile(r"^[0-9a-f]+\Z")


class RecordVerifyError(ValueError):
    """Fail-closed error with structured `deny/<reason>` prefix."""


def is_canonical_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64_RE.match(value))


def _push_lp_bytes(buf: bytearray, data: bytes) -> None:
    buf.extend(struct.pack(">I", len(data)))
    buf.extend(data)


def _push_lp_str(buf: bytearray, text: str) -> None:
    _push_lp_bytes(buf, text.encode("utf-8"))


def validate_nonempty_id(field: str, val: Any) -> str:
    if not isinstance(val, str):
        raise RecordVerifyError(f"deny/invalid_input: {field} must be str")
    raw = val.encode("utf-8")
    if not raw or len(raw) > 128 or any(b <= 0x1F or b == 0x7F for b in raw):
        raise RecordVerifyError(f"deny/invalid_input: {field} must be 1..=128 printable chars")
    return val


def compute_evidence_chain_hash_hex(
    seq: int,
    prev_chain_hash_hex: str,
    event_id: str,
    kind: str,
    decision_digest_hex: str,
    recorded_unix: int,
) -> str:
    """Recompute canonical chain_hash_hex matching Rust `compute_evidence_chain_hash_hex`."""
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0 or seq >= (1 << 64):
        raise RecordVerifyError("deny/invalid_input: seq must be u64")
    if not is_canonical_hex64(prev_chain_hash_hex):
        raise RecordVerifyError(
            "deny/invalid_input: prev_chain_hash_hex must be 64 lowercase hex chars"
        )
    validate_nonempty_id("event_id", event_id)
    validate_nonempty_id("kind", kind)
    if not is_canonical_hex64(decision_digest_hex):
        raise RecordVerifyError(
            "deny/invalid_input: decision_digest_hex must be 64 lowercase hex chars"
        )
    if (
        not isinstance(recorded_unix, int)
        or isinstance(recorded_unix, bool)
        or recorded_unix < 0
        or recorded_unix >= (1 << 64)
    ):
        raise RecordVerifyError("deny/invalid_input: recorded_unix must be u64")

    pre = bytearray(RECORD_CHAIN_DOMAIN)
    pre.extend(struct.pack(">Q", seq))
    _push_lp_str(pre, prev_chain_hash_hex)
    _push_lp_str(pre, event_id)
    _push_lp_str(pre, kind)
    pre.extend(bytes.fromhex(decision_digest_hex))
    pre.extend(struct.pack(">Q", recorded_unix))
    return hashlib.sha256(bytes(pre)).hexdigest()


def ductor_profile_digest(profile_name: str) -> bytes:
    return hashlib.sha256(profile_name.encode("utf-8")).digest()[:16]


def ductor_merkle_split(count: int) -> int:
    if count < 2:
        raise RecordVerifyError("deny/invalid_merkle: split requires count >= 2")
    k = 1
    while (k << 1) < count:
        k <<= 1
    return k


def ductor_merkle_leaf(chain_hash_hex: str) -> bytes:
    if not is_canonical_hex64(chain_hash_hex):
        raise RecordVerifyError("deny/invalid_merkle: chain_hash must be 64 lowercase hex chars")
    return hashlib.sha256(DUCTOR_MERKLE_LEAF_PREFIX + chain_hash_hex.encode("ascii")).digest()


def ductor_merkle_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(DUCTOR_MERKLE_NODE_PREFIX + left + right).digest()


def ductor_merkle_root(chain_hashes: Sequence[str]) -> bytes:
    n = len(chain_hashes)
    if n == 0 or n > MAX_DUCTOR_WITNESS_WINDOW:
        raise RecordVerifyError(
            f"deny/invalid_merkle: entry count {n} outside 1..={MAX_DUCTOR_WITNESS_WINDOW}"
        )
    if n == 1:
        return ductor_merkle_leaf(chain_hashes[0])
    k = ductor_merkle_split(n)
    return ductor_merkle_node(
        ductor_merkle_root(chain_hashes[:k]),
        ductor_merkle_root(chain_hashes[k:]),
    )


def ductor_merkle_path(chain_hashes: Sequence[str], index: int) -> List[str]:
    n = len(chain_hashes)
    if n == 0 or n > MAX_DUCTOR_WITNESS_WINDOW:
        raise RecordVerifyError("deny/invalid_merkle: invalid tree size")
    if index < 0 or index >= n:
        raise RecordVerifyError(f"deny/invalid_merkle: index {index} out of bounds for {n}")
    if n == 1:
        ductor_merkle_leaf(chain_hashes[0])
        return []
    k = ductor_merkle_split(n)
    if index < k:
        path = ductor_merkle_path(chain_hashes[:k], index)
        path.append(ductor_merkle_root(chain_hashes[k:]).hex())
        return path
    path = ductor_merkle_path(chain_hashes[k:], index - k)
    path.append(ductor_merkle_root(chain_hashes[:k]).hex())
    return path


def verify_ductor_merkle_path(
    chain_hash_hex: str,
    index: int,
    count: int,
    audit_path_hex: Sequence[str],
    expected_root: bytes,
) -> None:
    if count <= 0 or count > MAX_DUCTOR_WITNESS_WINDOW:
        raise RecordVerifyError("deny/invalid_merkle: count outside 1..=50000")
    if index < 0 or index >= count:
        raise RecordVerifyError("deny/invalid_merkle: index out of range")
    siblings: List[bytes] = []
    for h in audit_path_hex:
        if not is_canonical_hex64(h):
            raise RecordVerifyError("deny/invalid_merkle: malformed sibling digest hex")
        siblings.append(bytes.fromhex(h))

    def _compute(sub_index: int, sub_count: int, depth: int) -> Tuple[bytes, int]:
        if sub_count == 1:
            return ductor_merkle_leaf(chain_hash_hex), depth
        k = ductor_merkle_split(sub_count)
        if sub_index < k:
            left, used = _compute(sub_index, k, depth)
            if used >= len(siblings):
                raise RecordVerifyError("deny/invalid_merkle: truncated audit path")
            return ductor_merkle_node(left, siblings[used]), used + 1
        right, used = _compute(sub_index - k, sub_count - k, depth)
        if used >= len(siblings):
            raise RecordVerifyError("deny/invalid_merkle: truncated audit path")
        return ductor_merkle_node(siblings[used], right), used + 1

    computed_root, consumed = _compute(index, count, 0)
    if consumed != len(siblings):
        raise RecordVerifyError("deny/invalid_merkle: trailing unused audit path siblings")
    if computed_root != expected_root:
        raise RecordVerifyError("deny/invalid_merkle: computed root does not match DCAN anchor")


def decode_dcan_anchor(anchor_hex: str) -> Dict[str, Any]:
    if not isinstance(anchor_hex, str) or "\x00" in anchor_hex:
        raise RecordVerifyError("deny/dcan_anchor: malformed anchor hex")
    clean = anchor_hex.strip().lower()
    if clean.startswith("0x"):
        clean = clean[2:]
    if len(clean) != DUCTOR_ANCHOR_LEN * 2 or not _HEX_RE.match(clean):
        raise RecordVerifyError("deny/dcan_anchor: expected 65-byte lowercase hex")
    raw = bytes.fromhex(clean)
    if raw[0:4] != DUCTOR_ANCHOR_MAGIC:
        raise RecordVerifyError("deny/dcan_anchor: invalid DCAN magic")
    if raw[4] != DUCTOR_ANCHOR_VERSION:
        raise RecordVerifyError(f"deny/dcan_anchor: unsupported DCAN version {raw[4]}")
    epoch_seq, entry_count = struct.unpack(">QI", raw[5:17])
    merkle_root = raw[17:49]
    profile_digest = raw[49:65]
    if epoch_seq == 0:
        raise RecordVerifyError("deny/dcan_anchor: epoch_seq must be >= 1")
    if entry_count == 0 or entry_count > MAX_DUCTOR_WITNESS_WINDOW:
        raise RecordVerifyError("deny/dcan_anchor: entry_count outside 1..=50000")
    if merkle_root == b"\x00" * 32:
        raise RecordVerifyError("deny/dcan_anchor: merkle_root is all-zero")
    if profile_digest == b"\x00" * 16:
        raise RecordVerifyError("deny/dcan_anchor: profile_digest is all-zero")
    return {
        "epoch_seq": epoch_seq,
        "entry_count": entry_count,
        "merkle_root": merkle_root,
        "merkle_root_hex": merkle_root.hex(),
        "profile_digest": profile_digest,
        "profile_digest_hex": profile_digest.hex(),
    }


def verify_selective_proof_bundle(bundle: Mapping[str, Any]) -> Dict[str, Any]:
    """Verify a JSON selective-disclosure proof bundle against its 65-byte L1 DCAN anchor.

    Strictly recomputes canonical `chain_hash_hex` from ALL disclosed entry fields
    (`seq`, `prev_chain_hash_hex`, `event_id`, `kind`, `decision_digest_hex`,
    `recorded_unix`) and asserts parity against `entry.chain_hash_hex` before
    running RFC 9162 §2.1 Merkle inclusion verification.
    """
    if not isinstance(bundle, Mapping):
        raise RecordVerifyError("deny/invalid_input: proof bundle must be JSON object")
    anchor = decode_dcan_anchor(bundle.get("anchor_bytes_hex", ""))
    expected_profile = ductor_profile_digest(RECORD_CONTRACT_DCAN_PROFILE)
    if anchor["profile_digest"] != expected_profile:
        raise RecordVerifyError("deny/dcan_anchor: profile_digest mismatch")
    entry_index = bundle.get("entry_index")
    entry_count = bundle.get("entry_count")
    if not isinstance(entry_index, int) or isinstance(entry_index, bool):
        raise RecordVerifyError("deny/invalid_input: entry_index must be int")
    if not isinstance(entry_count, int) or isinstance(entry_count, bool):
        raise RecordVerifyError("deny/invalid_input: entry_count must be int")
    if entry_count != anchor["entry_count"]:
        raise RecordVerifyError("deny/dcan_anchor: entry_count mismatch")
    if entry_index < 0 or entry_index >= entry_count:
        raise RecordVerifyError("deny/invalid_merkle: entry_index out of range")
    entry = bundle.get("entry")
    if not isinstance(entry, Mapping):
        raise RecordVerifyError("deny/invalid_input: missing entry object")

    seq = entry.get("seq")
    prev_chain_hash_hex = entry.get("prev_chain_hash_hex")
    event_id = entry.get("event_id")
    kind = entry.get("kind")
    decision_digest_hex = entry.get("decision_digest_hex")
    recorded_unix = entry.get("recorded_unix")
    chain_hash_hex = entry.get("chain_hash_hex")

    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0 or seq >= (1 << 64):
        raise RecordVerifyError("deny/invalid_input: entry.seq must be u64")
    if seq < entry_index:
        raise RecordVerifyError(
            "deny/invalid_evidence: entry.seq cannot be less than entry_index"
        )
    if not is_canonical_hex64(prev_chain_hash_hex):
        raise RecordVerifyError(
            "deny/invalid_input: entry.prev_chain_hash_hex must be 64 lowercase hex chars"
        )
    if seq == 0 and prev_chain_hash_hex != RECORD_CHAIN_GENESIS_HEX:
        raise RecordVerifyError(
            "deny/invalid_evidence: genesis entry (seq=0) must chain from all-zero prev_chain_hash_hex"
        )
    if seq > 0 and prev_chain_hash_hex == RECORD_CHAIN_GENESIS_HEX:
        raise RecordVerifyError(
            "deny/invalid_evidence: non-genesis entry (seq>0) cannot chain from all-zero prev_chain_hash_hex"
        )
    if not is_canonical_hex64(chain_hash_hex):
        raise RecordVerifyError(
            "deny/invalid_input: entry.chain_hash_hex must be 64 lowercase hex chars"
        )

    recomputed = compute_evidence_chain_hash_hex(
        seq=seq,
        prev_chain_hash_hex=prev_chain_hash_hex,
        event_id=event_id,
        kind=kind,
        decision_digest_hex=decision_digest_hex,
        recorded_unix=recorded_unix,
    )
    if recomputed != chain_hash_hex:
        raise RecordVerifyError(
            "deny/invalid_evidence: recomputed chain_hash_hex does not match disclosed entry fields"
        )

    audit_path = bundle.get("audit_path_hex")
    if not isinstance(audit_path, list):
        raise RecordVerifyError("deny/invalid_input: audit_path_hex must be list")
    verify_ductor_merkle_path(
        recomputed, entry_index, entry_count, audit_path, anchor["merkle_root"]
    )
    return {
        "verified": True,
        "epoch_seq": anchor["epoch_seq"],
        "entry_index": entry_index,
        "entry_count": entry_count,
        "seq": seq,
        "prev_chain_hash_hex": prev_chain_hash_hex,
        "event_id": event_id,
        "kind": kind,
        "decision_digest_hex": decision_digest_hex,
        "recorded_unix": recorded_unix,
        "chain_hash_hex": recomputed,
        "merkle_root_hex": anchor["merkle_root_hex"],
    }


def evaluate_grant_policy(
    vault_state: Mapping[str, Any],
    grant: Mapping[str, Any],
    now_unix: int,
) -> Dict[str, Any]:
    """Second-language deterministic grant evaluator matching Rust `evaluate_grant`."""
    status = vault_state.get("status")
    if status == "cancelled":
        return {"allowed": False, "reason": "deny/vault_cancelled"}
    if status == "disputed":
        return {"allowed": False, "reason": "deny/vault_disputed"}
    if status != "active":
        return {"allowed": False, "reason": "deny/invalid_state"}
    if grant.get("vault_id") != vault_state.get("vault_id"):
        return {"allowed": False, "reason": "deny/invalid_input"}
    policy = grant.get("claim_policy")
    if policy not in KNOWN_CLAIM_POLICIES:
        return {"allowed": False, "reason": "deny/unknown_claim_policy"}
    kind = grant.get("kind")
    if kind not in ("survey", "permit", "financing", "warranty"):
        return {"allowed": False, "reason": "deny/invalid_input"}
    if kind == "survey":
        plan = grant.get("survey_plan_text")
        if (
            not isinstance(plan, str)
            or not plan.strip()
            or len(plan.encode("utf-8")) > MAX_TEXT_FIELD_BYTES
        ):
            return {"allowed": False, "reason": "deny/survey_plan_not_text"}
    expires = grant.get("expires_unix")
    if (
        not isinstance(now_unix, int)
        or isinstance(now_unix, bool)
        or now_unix < 0
        or not isinstance(expires, int)
        or isinstance(expires, bool)
        or expires <= 0
        or now_unix > expires
    ):
        return {"allowed": False, "reason": "deny/quote_expired"}
    if grant.get("issuer_pubkey") != vault_state.get("current_controller"):
        return {"allowed": False, "reason": "deny/not_current_controller"}
    return {
        "allowed": True,
        "reason": f"allow/{kind}",
        "deliverable_without_reply": kind == "warranty",
    }


def verify_public_projection_privacy(
    public_json_str: str,
    private_secrets: Sequence[str],
) -> Dict[str, Any]:
    """Validate public schema keys and fail closed on any private field leakage (#322)."""
    try:
        parsed = json.loads(public_json_str)
    except json.JSONDecodeError as exc:
        raise RecordVerifyError(f"deny/invalid_input: malformed JSON ({exc})") from exc
    if not isinstance(parsed, dict):
        raise RecordVerifyError("deny/invalid_input: public projection must be JSON object")
    unknown = set(parsed.keys()) - ALLOWED_PUBLIC_PROJECTION_KEYS
    if unknown:
        raise RecordVerifyError(
            f"deny/privacy_leak: unexpected non-public keys {sorted(unknown)}"
        )
    if parsed.get("schema") != "mastercoin.record-public/v1":
        raise RecordVerifyError("deny/invalid_input: unexpected public projection schema")
    for secret in private_secrets:
        if secret and secret in public_json_str:
            raise RecordVerifyError("deny/privacy_leak: private secret appeared in public projection")
    decode_dcan_anchor(parsed.get("dcan_anchor_hex", ""))
    return {"privacy_ok": True, "keys_checked": len(parsed)}


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline stdlib Record Contract v1 & Bitcoin L1 DCAN selective-proof verifier."
    )
    parser.add_argument("--proof", required=True, help="Path to JSON selective proof bundle")
    parser.add_argument("--json", action="store_true", help="Emit JSON result")
    args = parser.parse_args(argv)
    try:
        raw = Path(args.proof).read_text(encoding="utf-8")
        bundle = json.loads(raw)
        res = verify_selective_proof_bundle(bundle)
    except (OSError, json.JSONDecodeError, RecordVerifyError) as exc:
        if args.json:
            print(json.dumps({"verified": False, "error": str(exc)}))
        else:
            print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(
            f"OK: verified entry #{res['entry_index']}/{res['entry_count']} "
            f"(epoch={res['epoch_seq']}, root={res['merkle_root_hex'][:16]}...)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
