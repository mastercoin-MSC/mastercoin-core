#!/usr/bin/env python3
"""Offline verifier and CLI for Mastercoin Bitcoin L1 OP_RETURN anchors.

Supports all three canonical `AnyData` (Type 200) Bitcoin L1 anchor payloads
with zero third-party dependencies (Python stdlib only):

1. `MCPP1` (76 bytes) — Mastercoin Private Perps L1 Solvency Checkpoint
   [0..5]   magic             = b"MCPP1"
   [5]      version           = 1
   [6..14]  epoch             = u64 BE (>= 1)
   [14..46] state_root        = 32-byte non-zero root
   [46..54] mark_price        = u64 BE (> 0)
   [54..62] vault_reserves    = u64 BE
   [62..70] insurance_fund    = u64 BE (<= vault_reserves)
   [70..74] account_count     = u32 BE
   [74..76] protocol_fee_bps  = u16 BE (MUST equal 0; zero-tollman invariant)

2. `MCPR1` (72 bytes) — Mastercoin Issuer Proof-of-Reserve Anchor
   [0..5]   magic             = b"MCPR1"
   [5]      version           = 1
   [6..10]  property_id       = u32 BE (>= 1)
   [10..18] epoch             = u64 BE (>= 1)
   [18..26] l1_circulating    = u64 BE
   [26..34] offchain_reserves = u64 BE (>= l1_circulating; 100% full reserve)
   [34..40] expiry_unix       = u48 BE (>= 1)
   [40..72] attestation_digest= 32-byte non-zero SHA-256 digest

3. `DCAN` (65 bytes) — Ductor RFC 9162 STH Witness Anchor
   [0..4]   magic             = b"DCAN"
   [4]      version           = 1
   [5..13]  epoch_seq         = u64 BE (>= 1)
   [13..17] entry_count       = u32 BE (1..=50_000)
   [17..49] merkle_root       = 32-byte non-zero SHA-256 root
   [49..65] profile_digest    = 16-byte non-zero SHA-256 prefix

Also supports unwrapping full Bitcoin Core standard Class C `OP_RETURN`
`scriptPubKey` hex (`6a <push> 6f6d6e69 000000c8 <anchor>`) and evaluating
unilateral force-exit halt status for `MCPP1` checkpoints.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from typing import Any, Dict, Optional

OMNI_CLASS_C_PREFIX = b"omni"
OMNI_ANYDATA_HEADER = struct.pack(">HH", 0, 200)  # version=0, type=200 (AnyData)
MAX_STANDARD_OP_RETURN_SCRIPT_BYTES = 83
MAX_DUCTOR_WITNESS_WINDOW = 50_000
DEFAULT_PERPS_HALT_THRESHOLD_BLOCKS = 144


class AnchorVerificationError(ValueError):
    """Raised when an anchor payload or Class C envelope violates invariants."""


def _parse_hex(raw_hex: str) -> bytes:
    if not isinstance(raw_hex, str) or "\x00" in raw_hex:
        raise AnchorVerificationError("hex input must be a string without NUL bytes")
    clean = raw_hex.strip().lower()
    if clean.startswith("0x"):
        clean = clean[2:]
    if not clean or len(clean) > 512 or len(clean) % 2 != 0:
        raise AnchorVerificationError("hex input must be non-empty even-length hex <= 256 bytes")
    try:
        return bytes.fromhex(clean)
    except ValueError as exc:
        raise AnchorVerificationError(f"invalid hex encoding: {exc}") from exc


def unwrap_omni_anydata_script(script_bytes: bytes) -> bytes:
    """Unwrap a standard Bitcoin Class C OP_RETURN AnyData (type 200) scriptPubKey."""
    if len(script_bytes) > MAX_STANDARD_OP_RETURN_SCRIPT_BYTES:
        raise AnchorVerificationError(
            f"OP_RETURN scriptPubKey length {len(script_bytes)} exceeds Bitcoin Core "
            f"MAX_OP_RETURN_RELAY ({MAX_STANDARD_OP_RETURN_SCRIPT_BYTES} B)"
        )
    if len(script_bytes) < 2 or script_bytes[0] != 0x6A:
        raise AnchorVerificationError("scriptPubKey must start with OP_RETURN (0x6a)")

    op = script_bytes[1]
    if 1 <= op <= 75:
        push_len = op
        offset = 2
    elif op == 0x4C:
        if len(script_bytes) < 3:
            raise AnchorVerificationError("truncated OP_PUSHDATA1 in OP_RETURN")
        push_len = script_bytes[2]
        if push_len <= 75:
            raise AnchorVerificationError("non-minimal OP_PUSHDATA1 encoding")
        offset = 3
    else:
        raise AnchorVerificationError(f"unsupported OP_RETURN push opcode 0x{op:02x}")

    if offset + push_len != len(script_bytes):
        raise AnchorVerificationError(
            f"OP_RETURN push length mismatch: header={push_len}, remaining={len(script_bytes) - offset}"
        )

    pushed = script_bytes[offset:]
    if len(pushed) < 8 or pushed[:4] != OMNI_CLASS_C_PREFIX:
        raise AnchorVerificationError("OP_RETURN push missing 'omni' Class C prefix")
    if pushed[4:8] != OMNI_ANYDATA_HEADER:
        ver, tx_type = struct.unpack(">HH", pushed[4:8])
        raise AnchorVerificationError(
            f"expected Omni AnyData header (ver=0, type=200), got ver={ver}, type={tx_type}"
        )
    return pushed[8:]


def _is_all_zero(buf: bytes) -> bool:
    return all(b == 0 for b in buf)


def decode_mcpp1(data: bytes) -> Dict[str, Any]:
    """Decode and verify a 76-byte `MCPP1` Private Perps solvency checkpoint."""
    if len(data) != 76 or data[:5] != b"MCPP1":
        raise AnchorVerificationError("expected 76-byte MCPP1 payload")
    version = data[5]
    if version != 1:
        raise AnchorVerificationError(f"unsupported MCPP1 version {version}")

    epoch = struct.unpack(">Q", data[6:14])[0]
    state_root = data[14:46]
    mark_price = struct.unpack(">Q", data[46:54])[0]
    vault_reserves = struct.unpack(">Q", data[54:62])[0]
    insurance_fund = struct.unpack(">Q", data[62:70])[0]
    account_count = struct.unpack(">I", data[70:74])[0]
    protocol_fee_bps = struct.unpack(">H", data[74:76])[0]

    if epoch == 0:
        raise AnchorVerificationError("MCPP1 epoch must be >= 1")
    if _is_all_zero(state_root):
        raise AnchorVerificationError("MCPP1 state_root must be non-zero")
    if mark_price == 0:
        raise AnchorVerificationError("MCPP1 mark_price must be > 0")
    if protocol_fee_bps != 0:
        raise AnchorVerificationError(
            f"MCPP1 zero-tollman violation: protocol_fee_bps={protocol_fee_bps} != 0"
        )
    if insurance_fund > vault_reserves:
        raise AnchorVerificationError(
            f"MCPP1 insurance_fund ({insurance_fund}) exceeds vault_reserves ({vault_reserves})"
        )

    return {
        "kind": "MCPP1",
        "version": version,
        "epoch": str(epoch),
        "state_root_hex": state_root.hex(),
        "mark_price": str(mark_price),
        "vault_reserves_atomic": str(vault_reserves),
        "insurance_fund_atomic": str(insurance_fund),
        "account_count": account_count,
        "protocol_fee_bps": protocol_fee_bps,
    }


def decode_mcpr1(data: bytes, now_unix: Optional[int] = None) -> Dict[str, Any]:
    """Decode and verify a 72-byte `MCPR1` Issuer Proof-of-Reserve anchor."""
    if len(data) != 72 or data[:5] != b"MCPR1":
        raise AnchorVerificationError("expected 72-byte MCPR1 payload")
    version = data[5]
    if version != 1:
        raise AnchorVerificationError(f"unsupported MCPR1 version {version}")

    property_id = struct.unpack(">I", data[6:10])[0]
    epoch = struct.unpack(">Q", data[10:18])[0]
    l1_circulating = struct.unpack(">Q", data[18:26])[0]
    offchain_reserves = struct.unpack(">Q", data[26:34])[0]
    expiry_unix = int.from_bytes(data[34:40], "big")
    attestation_digest = data[40:72]

    if property_id == 0:
        raise AnchorVerificationError("MCPR1 property_id must be >= 1")
    if epoch == 0:
        raise AnchorVerificationError("MCPR1 epoch must be >= 1")
    if offchain_reserves < l1_circulating:
        raise AnchorVerificationError(
            f"MCPR1 under-collateralized: offchain_reserves ({offchain_reserves}) < l1_circulating ({l1_circulating})"
        )
    if expiry_unix == 0:
        raise AnchorVerificationError("MCPR1 expiry_unix must be >= 1")
    if _is_all_zero(attestation_digest):
        raise AnchorVerificationError("MCPR1 attestation_digest must be non-zero")
    if now_unix is not None and now_unix > expiry_unix:
        raise AnchorVerificationError(
            f"MCPR1 attestation expired: now_unix ({now_unix}) > expiry_unix ({expiry_unix})"
        )

    return {
        "kind": "MCPR1",
        "version": version,
        "property_id": property_id,
        "epoch": str(epoch),
        "l1_circulating_atomic": str(l1_circulating),
        "offchain_reserves_atomic": str(offchain_reserves),
        "reserve_surplus_atomic": str(offchain_reserves - l1_circulating),
        "expiry_unix": str(expiry_unix),
        "attestation_digest_hex": attestation_digest.hex(),
    }


def decode_dcan(data: bytes) -> Dict[str, Any]:
    """Decode and verify a 65-byte `DCAN` Ductor RFC 9162 STH witness anchor."""
    if len(data) != 65 or data[:4] != b"DCAN":
        raise AnchorVerificationError("expected 65-byte DCAN payload")
    version = data[4]
    if version != 1:
        raise AnchorVerificationError(f"unsupported DCAN version {version}")

    epoch_seq = struct.unpack(">Q", data[5:13])[0]
    entry_count = struct.unpack(">I", data[13:17])[0]
    merkle_root = data[17:49]
    profile_digest = data[49:65]

    if epoch_seq == 0:
        raise AnchorVerificationError("DCAN epoch_seq must be >= 1")
    if entry_count == 0 or entry_count > MAX_DUCTOR_WITNESS_WINDOW:
        raise AnchorVerificationError(
            f"DCAN entry_count {entry_count} outside 1..={MAX_DUCTOR_WITNESS_WINDOW}"
        )
    if _is_all_zero(merkle_root):
        raise AnchorVerificationError("DCAN merkle_root must be non-zero")
    if _is_all_zero(profile_digest):
        raise AnchorVerificationError("DCAN profile_digest must be non-zero")

    return {
        "kind": "DCAN",
        "version": version,
        "epoch_seq": str(epoch_seq),
        "entry_count": entry_count,
        "merkle_root_hex": merkle_root.hex(),
        "profile_digest_hex": profile_digest.hex(),
    }


def verify_l1_anchor_hex(
    raw_hex: str,
    *,
    unwrap_class_c: bool = False,
    now_unix: Optional[int] = None,
) -> Dict[str, Any]:
    """Decode and verify an `MCPP1`, `MCPR1`, or `DCAN` anchor from hex."""
    data = _parse_hex(raw_hex)
    was_unwrapped = False
    if unwrap_class_c or (len(data) >= 10 and data[0] == 0x6A):
        data = unwrap_omni_anydata_script(data)
        was_unwrapped = True

    if len(data) == 76 and data[:5] == b"MCPP1":
        res = decode_mcpp1(data)
    elif len(data) == 72 and data[:5] == b"MCPR1":
        res = decode_mcpr1(data, now_unix=now_unix)
    elif len(data) == 65 and data[:4] == b"DCAN":
        res = decode_dcan(data)
    else:
        raise AnchorVerificationError(
            "unrecognized or malformed Bitcoin L1 anchor payload "
            "(expected MCPP1 76B, MCPR1 72B, or DCAN 65B)"
        )

    res["unwrapped_class_c"] = was_unwrapped
    return res


def evaluate_perps_halt_status(
    *,
    last_checkpoint_height: int,
    current_tip_height: int,
    equivocation_detected: bool = False,
    halt_threshold_blocks: int = DEFAULT_PERPS_HALT_THRESHOLD_BLOCKS,
) -> Dict[str, Any]:
    """Evaluate Private Perps unilateral force-exit halt status from L1 heights."""
    if last_checkpoint_height < 0 or current_tip_height < 0 or halt_threshold_blocks <= 0:
        raise AnchorVerificationError("heights must be >= 0 and halt_threshold_blocks > 0")
    if current_tip_height < last_checkpoint_height:
        raise AnchorVerificationError("current_tip_height cannot precede last_checkpoint_height")

    blocks_since = current_tip_height - last_checkpoint_height
    stalled = blocks_since >= halt_threshold_blocks
    force_exit_open = equivocation_detected or stalled
    reasons = []
    if equivocation_detected:
        reasons.append("operator_equivocation")
    if stalled:
        reasons.append(f"checkpoint_stalled_{blocks_since}_blocks")

    return {
        "last_checkpoint_height": last_checkpoint_height,
        "current_tip_height": current_tip_height,
        "blocks_since_checkpoint": blocks_since,
        "halt_threshold_blocks": halt_threshold_blocks,
        "equivocation_detected": equivocation_detected,
        "force_exit_open": force_exit_open,
        "reasons": reasons,
    }


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify Mastercoin Bitcoin L1 OP_RETURN anchors (MCPP1, MCPR1, DCAN)."
    )
    parser.add_argument("payload_hex", help="Raw anchor hex or full Class C OP_RETURN scriptPubKey hex")
    parser.add_argument(
        "--unwrap-class-c",
        action="store_true",
        help="Require and unwrap a standard Bitcoin Class C OP_RETURN AnyData scriptPubKey",
    )
    parser.add_argument(
        "--now-unix",
        type=int,
        default=None,
        help="Optional current UNIX timestamp for checking MCPR1 attestation expiry",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output",
    )
    args = parser.parse_args(argv)

    try:
        result = verify_l1_anchor_hex(
            args.payload_hex,
            unwrap_class_c=args.unwrap_class_c,
            now_unix=args.now_unix,
        )
    except AnchorVerificationError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"INVALID ANCHOR: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps({"ok": True, "anchor": result}, indent=2))
    else:
        print(f"VALID {result['kind']} v{result['version']} ANCHOR")
        for key, val in result.items():
            if key not in ("kind", "version"):
                print(f"  {key}: {val}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
