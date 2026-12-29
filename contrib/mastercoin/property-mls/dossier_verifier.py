#!/usr/bin/env python3
"""PropertyDossier offline verifier (stdlib only, fail-closed).

Verifies ``mastercoin-property-dossier/v1`` hash chains, the 65-byte L1
DCAN anchor codec, RFC 9162 ordered Merkle inclusion proofs, the hard
PersonalRecord privacy firewall, PropertyHealthReport scoring, insurer
discount tiers, and DisasterRecoveryManifest replacement-value rollups.
"""
from __future__ import annotations

import hashlib
import json

SCHEMA = "mastercoin-property-dossier/v1"
ANCHOR_VERSION = 0x01
ANCHOR_LENGTH = 65  # 1 version byte + 32-byte chain head + 32-byte Merkle root
MAX_AMOUNT = (1 << 63) - 1

FORBIDDEN_PERSONAL_TYPES = frozenset({
    "BirthRecord", "MedicalSummary", "EducationCredential", "EstateDirective",
})
PROTECTED_CONTEXTS = frozenset({"underwriting", "sale", "sale_handoff", "underwriting_handoff"})
ZERO_SCORE_VAULT_STATES = frozenset({"LegalHold", "Disputed"})


class VerificationError(ValueError):
    """Raised when verification fails (fail-closed)."""


class PrivacyFirewallError(VerificationError):
    """Raised when a PersonalRecord type reaches a protected handoff."""


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def canonical_json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


# ---------------------------------------------------------------- hash chain
GENESIS_HASH = "0" * 64


def record_hash(prev_hash_hex: str, record: dict) -> str:
    body = {k: v for k, v in record.items() if k != "record_hash"}
    return hashlib.sha256(bytes.fromhex(prev_hash_hex) + canonical_json(body)).hexdigest()


def build_chain(records: list) -> list:
    """Return copies of records with seq/prev_hash/record_hash filled in."""
    out, prev = [], GENESIS_HASH
    for i, rec in enumerate(records):
        item = dict(rec)
        item["seq"] = i
        item["prev_hash"] = prev
        item["record_hash"] = record_hash(prev, item)
        prev = item["record_hash"]
        out.append(item)
    return out


def verify_chain(records) -> bool:
    """Verify a PropertyDossier hash chain. Any defect returns False."""
    if not isinstance(records, list) or not records:
        return False
    prev = GENESIS_HASH
    for i, item in enumerate(records):
        if not isinstance(item, dict):
            return False
        if item.get("seq") != i or item.get("prev_hash") != prev:
            return False
        claimed = item.get("record_hash")
        if not isinstance(claimed, str) or claimed != record_hash(prev, item):
            return False
        prev = claimed
    return True


def chain_head(records) -> str:
    if not verify_chain(records):
        raise VerificationError("hash chain does not verify")
    return records[-1]["record_hash"]


# ------------------------------------------------------------------- anchors
def encode_anchor(chain_head_hex: str, merkle_root_hex: str) -> bytes:
    """Encode the 65-byte L1 DCAN anchor: version || head || root."""
    try:
        head = bytes.fromhex(chain_head_hex)
        root = bytes.fromhex(merkle_root_hex)
    except Exception as exc:
        raise VerificationError(f"anchor fields must be hex: {exc}") from exc
    if len(head) != 32 or len(root) != 32:
        raise VerificationError("anchor hashes must be 32 bytes each")
    return bytes([ANCHOR_VERSION]) + head + root


def decode_anchor(anchor: bytes) -> dict:
    if not isinstance(anchor, (bytes, bytearray)) or len(anchor) != ANCHOR_LENGTH:
        raise VerificationError("anchor must be exactly 65 bytes")
    if anchor[0] != ANCHOR_VERSION:
        raise VerificationError("unsupported anchor version")
    return {
        "schema": SCHEMA,
        "version": anchor[0],
        "chain_head": bytes(anchor[1:33]).hex(),
        "merkle_root": bytes(anchor[33:65]).hex(),
    }


def anchor_from_hex(text: str) -> dict:
    try:
        raw = bytes.fromhex(text.strip())
    except Exception as exc:
        raise VerificationError(f"anchor is not hex: {exc}") from exc
    return decode_anchor(raw)


def verify_anchor(records, anchor: bytes) -> bool:
    try:
        decoded = decode_anchor(anchor)
    except VerificationError:
        return False
    if not verify_chain(records):
        return False
    leaves = [bytes.fromhex(r["record_hash"]) for r in records]
    return (decoded["chain_head"] == records[-1]["record_hash"]
            and decoded["merkle_root"] == merkle_root(leaves).hex())


# ------------------------------------------------------------- RFC 9162 tree
def _leaf_hash(leaf: bytes) -> bytes:
    return _sha256(b"\x00" + leaf)


def _node_hash(left: bytes, right: bytes) -> bytes:
    return _sha256(b"\x01" + left + right)


def _split_point(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def merkle_root(leaves: list) -> bytes:
    if not leaves:
        return _sha256(b"")
    if len(leaves) == 1:
        return _leaf_hash(leaves[0])
    k = _split_point(len(leaves))
    return _node_hash(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def inclusion_proof(leaves: list, index: int) -> list:
    if not (0 <= index < len(leaves)):
        raise VerificationError("leaf index out of range")
    if len(leaves) == 1:
        return []
    k = _split_point(len(leaves))
    if index < k:
        return inclusion_proof(leaves[:k], index) + [merkle_root(leaves[k:])]
    return inclusion_proof(leaves[k:], index - k) + [merkle_root(leaves[:k])]


def verify_inclusion(leaf: bytes, index: int, tree_size: int, proof: list, root: bytes) -> bool:
    """RFC 9162 section 2.1.1 inclusion-proof verification."""
    if tree_size <= 0 or not (0 <= index < tree_size):
        return False
    fn, sn = index, tree_size - 1
    r = _leaf_hash(leaf)
    for p in proof:
        if not isinstance(p, (bytes, bytearray)) or len(p) != 32:
            return False
        if sn == 0:
            return False
        if fn % 2 == 1 or fn == sn:
            r = _node_hash(bytes(p), r)
            while fn % 2 == 0 and fn != 0:
                fn //= 2
                sn //= 2
        else:
            r = _node_hash(r, bytes(p))
        fn //= 2
        sn //= 2
    return sn == 0 and r == root


# ---------------------------------------------------------- privacy firewall
def check_handoff(context: str, record_types) -> bool:
    """Hard PersonalRecord privacy firewall.

    PersonalRecord types (BirthRecord, MedicalSummary, EducationCredential,
    EstateDirective) are strictly rejected in underwriting or sale handoffs.
    Returns True when the handoff is clean; raises otherwise (fail-closed).
    """
    if not isinstance(context, str) or not context:
        raise PrivacyFirewallError("handoff context is required")
    if record_types is None:
        raise PrivacyFirewallError("record type list is required")
    types = list(record_types)
    if context in PROTECTED_CONTEXTS:
        for t in types:
            if t in FORBIDDEN_PERSONAL_TYPES or (
                    isinstance(t, str) and t.startswith("PersonalRecord")):
                raise PrivacyFirewallError(
                    f"PersonalRecord type {t!r} is forbidden in {context} handoffs")
    return True


def filter_public_records(records) -> list:
    """Return only records whose type is not a forbidden PersonalRecord."""
    return [r for r in records if r.get("type") not in FORBIDDEN_PERSONAL_TYPES]


# ------------------------------------------------------------- health report
def insurer_discount_bps(score_bps: int) -> int:
    """Insurer discount tier for a PropertyHealthReport score (bps)."""
    if score_bps >= 9000:
        return 2000
    if score_bps >= 7500:
        return 1000
    if score_bps >= 5000:
        return 500
    return 0


def score_health_report(report: dict) -> dict:
    """Score a PropertyHealthReport on 0..=10000 bps.

    An active LegalHold or Disputed vault zeroes the score unconditionally.
    Otherwise start at 10000 and deduct per defect category.
    """
    if not isinstance(report, dict):
        raise VerificationError("health report must be an object")
    vault = report.get("vault_status", "Clear")
    if vault in ZERO_SCORE_VAULT_STATES:
        return {"schema": SCHEMA, "score_bps": 0,
                "insurer_discount_bps": 0, "vault_status": vault,
                "reason": f"vault {vault} zeroes the score"}
    score = 10_000
    deductions = (
        ("roof_defects", 400), ("plumbing_defects", 300),
        ("electrical_defects", 300), ("structural_defects", 800),
        ("hvac_defects", 200), ("environmental_flags", 500),
    )
    for field, per_item in deductions:
        count = report.get(field, 0)
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise VerificationError(f"{field} must be a non-negative integer")
        score -= per_item * count
    score = max(0, min(10_000, score))
    return {"schema": SCHEMA, "score_bps": score,
            "insurer_discount_bps": insurer_discount_bps(score),
            "vault_status": vault, "reason": "scored"}


# --------------------------------------------------- disaster recovery rollup
def disaster_recovery_rollup(manifest: dict) -> dict:
    """Replacement-value rollup for a DisasterRecoveryManifest."""
    if not isinstance(manifest, dict):
        raise VerificationError("manifest must be an object")
    items = manifest.get("items")
    if not isinstance(items, list):
        raise VerificationError("manifest items must be a list")
    total = 0
    for item in items:
        if not isinstance(item, dict):
            raise VerificationError("manifest item must be an object")
        value = item.get("replacement_value")
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise VerificationError("replacement_value must be a non-negative integer")
        if value > MAX_AMOUNT:
            raise VerificationError("replacement_value exceeds (1<<63)-1")
        total += value
        if total > MAX_AMOUNT:
            raise VerificationError("replacement-value rollup overflows (1<<63)-1")
    return {"schema": SCHEMA, "item_count": len(items),
            "total_replacement_value": total}


# ------------------------------------------------------------ dossier verify
def verify_dossier(dossier: dict, context: str = "underwriting") -> dict:
    """Full offline verification of a PropertyDossier document."""
    if not isinstance(dossier, dict):
        raise VerificationError("dossier must be an object")
    if dossier.get("schema") not in (None, SCHEMA):
        raise VerificationError("unsupported dossier schema")
    records = dossier.get("records")
    if not verify_chain(records):
        raise VerificationError("hash chain does not verify")
    check_handoff(context, [r.get("type") for r in records])
    leaves = [bytes.fromhex(r["record_hash"]) for r in records]
    result = {"schema": SCHEMA, "valid": True, "records": len(records),
              "chain_head": records[-1]["record_hash"],
              "merkle_root": merkle_root(leaves).hex()}
    anchor_hex = dossier.get("anchor")
    if anchor_hex is not None:
        decoded = anchor_from_hex(anchor_hex)
        if decoded["chain_head"] != result["chain_head"] or decoded["merkle_root"] != result["merkle_root"]:
            raise VerificationError("anchor does not match dossier")
        result["anchor_verified"] = True
    return result
