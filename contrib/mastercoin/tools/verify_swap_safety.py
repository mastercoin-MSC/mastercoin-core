#!/usr/bin/env python3
"""Offline Zero-Trust Atomic Swap Pre-Flight & Timelock Safety Verifier.

Stdlib-only Python 3.9+ verifier for Mastercoin non-custodial cross-chain
atomic swap parameter sheets (BTC Taproot <-> EVM ERC-20/native and
BTC/LTC/DOGE UTXO dual-secret swaps).

Enforces fail-closed invariants before any wallet signs a funding transaction:
  1. Strict non-tautological EVM escrow bytecode pin on mainnet: requires BOTH
     `expected_escrow_code_hash` AND independently observed
     `observed_escrow_code_hash` (never defaulted from expected), rejecting
     empty/EOA code hashes (`keccak256("")`) and any mismatch.
  2. Taproot / adaptor rogue-key & key-doubling guard: rejects `P_maker == P_taker`,
     `P_maker == T`, `P_taker == T`, all-zero keys, and x-only keys >= secp256k1 p.
  3. Asymmetric timelock & confirmation floor safety:
     - Bitcoin mainnet requires `btc_min_confs >= 6` (0-conf always rejected).
     - Enforces minimum maker/taker timelock margin (`btc_timelock_blocks >= 24`
       on mainnet, `margin_blocks >= 12` or `margin_secs >= 7200` on BTC<->EVM).
  4. Exact integer atomic amounts (`> 0`, no floats) and zero protocol toll
     (`protocol_fee_bps == 0`).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
KECCAK256_EMPTY_HEX = "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
HEX64_RE = re.compile(r"^(?:0x)?([0-9a-fA-F]{64})$")
EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")

MAINNET_BTC_MIN_CONFS = 6
MAINNET_BTC_MIN_TIMELOCK_BLOCKS = 24
MIN_TIMELOCK_MARGIN_SECS = 7200  # 2 hours (~12 BTC blocks)
BTC_BLOCK_SECS = 600


@dataclass
class SwapSafetyReport:
    safe_to_sign: bool
    rail: str
    network: str
    errors: List[str]
    warnings: List[str]
    checked_invariants: List[str]


def _normalize_hex32(val: Any, field: str, errors: List[str]) -> Optional[str]:
    if not isinstance(val, str):
        errors.append(f"{field}: expected 32-byte hex string")
        return None
    m = HEX64_RE.match(val.strip())
    if not m:
        errors.append(f"{field}: must be exactly 64 hex characters (32 bytes)")
        return None
    h = m.group(1).lower()
    if h == "00" * 32:
        errors.append(f"{field}: all-zero 32-byte value is forbidden")
        return None
    return h


def _check_xonly_pubkey(val: Any, field: str, errors: List[str]) -> Optional[str]:
    h = _normalize_hex32(val, field, errors)
    if h is None:
        return None
    x = int(h, 16)
    if x >= SECP256K1_P:
        errors.append(f"{field}: x-only pubkey is not a canonical secp256k1 field element (< p)")
        return None
    rhs = (pow(x, 3, SECP256K1_P) + 7) % SECP256K1_P
    if rhs != 0 and pow(rhs, (SECP256K1_P - 1) // 2, SECP256K1_P) != 1:
        errors.append(f"{field}: x-only pubkey is not on the secp256k1 curve")
        return None
    return h


def _require_bool(val: Any, field: str, errors: List[str], default: bool) -> Optional[bool]:
    if val is None:
        return default
    if not isinstance(val, bool):
        errors.append(f"{field}: must be a JSON boolean")
        return None
    return val


def _reject_duplicate_keys(pairs: List[tuple]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key {key}")
        out[key] = value
    return out


def _require_pos_int(val: Any, field: str, errors: List[str]) -> Optional[int]:
    if isinstance(val, bool) or not isinstance(val, int):
        errors.append(f"{field}: must be an exact integer (booleans and floats forbidden)")
        return None
    if val <= 0:
        errors.append(f"{field}: must be > 0, got {val}")
        return None
    return val


def _require_nonneg_int(val: Any, field: str, errors: List[str]) -> Optional[int]:
    if isinstance(val, bool) or not isinstance(val, int):
        errors.append(f"{field}: must be an exact non-negative integer")
        return None
    if val < 0:
        errors.append(f"{field}: must be >= 0, got {val}")
        return None
    return val


def verify_swap_sheet(sheet: Dict[str, Any]) -> SwapSafetyReport:
    errors: List[str] = []
    warnings: List[str] = []
    checked: List[str] = []

    if not isinstance(sheet, dict):
        return SwapSafetyReport(False, "unknown", "unknown", ["swap sheet must be a JSON object"], [], [])

    rail = str(sheet.get("rail", "")).strip().lower()
    if rail not in ("btc_evm", "btc_utxo"):
        errors.append(f"rail: expected 'btc_evm' or 'btc_utxo', got {rail!r}")

    network = str(sheet.get("network", "")).strip().lower()
    if network not in ("mainnet", "testnet", "signet", "regtest"):
        errors.append(f"network: expected mainnet|testnet|signet|regtest, got {network!r}")
    is_mainnet = network == "mainnet"

    # Zero protocol toll invariant
    fee_bps = _require_nonneg_int(sheet.get("protocol_fee_bps", 0), "protocol_fee_bps", errors)
    if fee_bps is not None and fee_bps != 0:
        errors.append(f"protocol_fee_bps: Mastercoin atomic swaps enforce 0 bps protocol toll, got {fee_bps}")
    checked.append("zero_protocol_toll")

    # Amounts (exact positive integers)
    _require_pos_int(sheet.get("btc_amount_sats"), "btc_amount_sats", errors)
    _require_pos_int(sheet.get("counter_amount_atomic"), "counter_amount_atomic", errors)
    checked.append("exact_integer_amounts")

    # Confirmation floor
    btc_min_confs = _require_nonneg_int(sheet.get("btc_min_confs"), "btc_min_confs", errors)
    if btc_min_confs is not None:
        if btc_min_confs == 0:
            errors.append("btc_min_confs: 0-conf BTC claim/sweep is forbidden (RBF theft vector)")
        elif is_mainnet and btc_min_confs < MAINNET_BTC_MIN_CONFS:
            errors.append(
                f"btc_min_confs: Bitcoin mainnet requires >= {MAINNET_BTC_MIN_CONFS} confirmations, got {btc_min_confs}"
            )
    checked.append("btc_confirmation_floor")

    # Taproot / adaptor rogue-key & key-doubling guards
    p_maker = _check_xonly_pubkey(sheet.get("maker_xonly_pubkey"), "maker_xonly_pubkey", errors)
    p_taker = _check_xonly_pubkey(sheet.get("taker_xonly_pubkey"), "taker_xonly_pubkey", errors)
    adaptor_t = _check_xonly_pubkey(sheet.get("adaptor_point_t"), "adaptor_point_t", errors)
    if p_maker and p_taker and p_maker == p_taker:
        errors.append("rogue_key: maker_xonly_pubkey == taker_xonly_pubkey (key-doubling attack)")
    if p_maker and adaptor_t and p_maker == adaptor_t:
        errors.append("rogue_key: maker_xonly_pubkey == adaptor_point_t (single-party P_agg=2P attack)")
    if p_taker and adaptor_t and p_taker == adaptor_t:
        errors.append("rogue_key: taker_xonly_pubkey == adaptor_point_t (single-party P_agg=2P attack)")
    checked.append("taproot_rogue_key_guard")

    # Timelock safety
    btc_lock_blocks = _require_pos_int(sheet.get("btc_timelock_blocks"), "btc_timelock_blocks", errors)
    if btc_lock_blocks is not None and is_mainnet and btc_lock_blocks < MAINNET_BTC_MIN_TIMELOCK_BLOCKS:
        errors.append(
            f"btc_timelock_blocks: mainnet requires >= {MAINNET_BTC_MIN_TIMELOCK_BLOCKS} blocks, got {btc_lock_blocks}"
        )

    if rail == "btc_evm":
        escrow_addr = sheet.get("escrow_contract_address")
        if not isinstance(escrow_addr, str) or not EVM_ADDR_RE.match(escrow_addr.strip()):
            errors.append("escrow_contract_address: must be a 20-byte 0x-prefixed EVM address")

        exp_hash = _normalize_hex32(
            sheet.get("expected_escrow_code_hash"), "expected_escrow_code_hash", errors
        )
        obs_raw = sheet.get("observed_escrow_code_hash")
        if obs_raw is None:
            if is_mainnet:
                errors.append(
                    "observed_escrow_code_hash: missing on mainnet (fail-closed; never default from expected)"
                )
            else:
                warnings.append("observed_escrow_code_hash omitted on non-mainnet test sheet")
            obs_hash = None
        else:
            obs_hash = _normalize_hex32(obs_raw, "observed_escrow_code_hash", errors)

        if exp_hash == KECCAK256_EMPTY_HEX:
            errors.append("expected_escrow_code_hash: cannot pin empty EOA bytecode hash")
        if obs_hash == KECCAK256_EMPTY_HEX:
            errors.append("observed_escrow_code_hash: target address is an EOA / selfdestructed (empty bytecode)")
        if exp_hash and obs_hash and exp_hash != obs_hash:
            errors.append(
                f"escrow_bytecode_pin_mismatch: expected {exp_hash}, observed {obs_hash}"
            )
        checked.append("evm_escrow_bytecode_pin")

        evm_lock_secs = _require_pos_int(sheet.get("evm_timelock_secs"), "evm_timelock_secs", errors)
        btc_locks_first = _require_bool(sheet.get("btc_locks_first"), "btc_locks_first", errors, True)
        if btc_lock_blocks is not None and evm_lock_secs is not None and btc_locks_first is not None:
            btc_lock_secs = btc_lock_blocks * BTC_BLOCK_SECS
            if btc_locks_first:
                margin = btc_lock_secs - evm_lock_secs
                if margin < MIN_TIMELOCK_MARGIN_SECS:
                    errors.append(
                        f"timelock_margin: BTC-first swap requires btc_timelock_secs - evm_timelock_secs >= {MIN_TIMELOCK_MARGIN_SECS}s, got {margin}s"
                    )
            else:
                margin = evm_lock_secs - btc_lock_secs
                if margin < MIN_TIMELOCK_MARGIN_SECS:
                    errors.append(
                        f"timelock_margin: EVM-first swap requires evm_timelock_secs - btc_timelock_secs >= {MIN_TIMELOCK_MARGIN_SECS}s, got {margin}s"
                    )
        checked.append("asymmetric_timelock_margin")

    elif rail == "btc_utxo":
        counter_chain = str(sheet.get("counter_chain", "")).strip().lower()
        if counter_chain not in ("ltc", "doge", "btc"):
            errors.append(f"counter_chain: expected ltc|doge|btc, got {counter_chain!r}")
        counter_lock_blocks = _require_pos_int(
            sheet.get("counter_timelock_blocks"), "counter_timelock_blocks", errors
        )
        counter_block_secs = _require_pos_int(
            sheet.get("counter_block_secs"), "counter_block_secs", errors
        )
        btc_locks_first = _require_bool(sheet.get("btc_locks_first"), "btc_locks_first", errors, True)
        if (
            btc_lock_blocks is not None
            and counter_lock_blocks is not None
            and counter_block_secs is not None
            and btc_locks_first is not None
        ):
            btc_secs = btc_lock_blocks * BTC_BLOCK_SECS
            counter_secs = counter_lock_blocks * counter_block_secs
            margin = (btc_secs - counter_secs) if btc_locks_first else (counter_secs - btc_secs)
            if margin < MIN_TIMELOCK_MARGIN_SECS:
                errors.append(
                    f"timelock_margin: UTXO swap requires >= {MIN_TIMELOCK_MARGIN_SECS}s safety buffer, got {margin}s"
                )
        _normalize_hex32(sheet.get("secret_hash_sha256"), "secret_hash_sha256", errors)
        if sheet.get("adaptor_point_t") and sheet.get("secret_hash_sha256"):
            errors.append(
                "th_correspondence: adaptor point T and SHA-256 hash H are both present, but public sheet fields cannot prove sha256(t)==H; refusing SAFE_TO_SIGN"
            )
        checked.append("utxo_hashlock_and_timelock_margin")
        checked.append("th_correspondence")

    return SwapSafetyReport(
        safe_to_sign=(len(errors) == 0),
        rail=rail or "unknown",
        network=network or "unknown",
        errors=errors,
        warnings=warnings,
        checked_invariants=checked,
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify Mastercoin cross-chain atomic swap pre-flight safety sheet offline."
    )
    parser.add_argument("sheet_path", type=Path, help="Path to JSON swap parameter sheet (or '-' for stdin).")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON report.")
    args = parser.parse_args(argv)

    try:
        raw = sys.stdin.read() if str(args.sheet_path) == "-" else args.sheet_path.read_text(encoding="utf-8")
        data = json.loads(raw, object_pairs_hook=_reject_duplicate_keys)
    except Exception as exc:
        err = {"safe_to_sign": False, "errors": [f"failed to parse JSON sheet: {exc}"]}
        print(json.dumps(err, indent=2) if args.json else f"UNSAFE_TO_SIGN: {exc}")
        return 1

    report = verify_swap_sheet(data)
    if args.json:
        print(json.dumps(asdict(report), indent=2))
    else:
        verdict = "SAFE_TO_SIGN" if report.safe_to_sign else "UNSAFE_TO_SIGN"
        print(f"{verdict} ({report.rail} on {report.network})")
        for w in report.warnings:
            print(f"  WARN:  {w}")
        for e in report.errors:
            print(f"  ERROR: {e}")

    return 0 if report.safe_to_sign else 1


if __name__ == "__main__":
    raise SystemExit(main())
