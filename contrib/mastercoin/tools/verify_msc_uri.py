#!/usr/bin/env python3
"""Offline Adversarial-Hardened Mastercoin / BIP-21 Payment URI Verifier CLI.

Zero-dependency stdlib Python 3.9+ parser with exact integer willet arithmetic
matching the Flutter (`msc_uri_parser.dart`) and Browser Extension
(`uri_parser.js`) parsers:
  - Supports `mastercoin:` and `bitcoin:` schemes (rejects authority `//`).
  - Exact integer 8-decimal willet math (`1..=u64::MAX`, zero floats).
  - Rejects duplicate query keys (parameter pollution), unknown BIP-21 `req-*`
    critical keys, control characters, and oversized `label`/`message` fields.
  - Rejects mainnet and testnet Exodus addresses (`1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P`,
    `mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv`) because `omnicored` skips Exodus when
    resolving Class C recipient outputs.
  - Rejects mixed-case Bech32/Bech32m and enforces optional `--network`.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.parse
from dataclasses import asdict, dataclass
from typing import Optional, Sequence

MAINNET_EXODUS_ADDRESS = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P"
TESTNET_EXODUS_ADDRESS = "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv"
MAX_URI_LENGTH = 2048
MAX_TEXT_FIELD_LENGTH = 256
MAX_U64 = (1 << 64) - 1
WILLETS_PER_UNIT = 100_000_000

AMOUNT_RE = re.compile(r"^\d+(?:\.\d{1,8})?$")
MAINNET_B58_RE = re.compile(r"^[13][1-9A-HJ-NP-Za-km-z]{25,34}$")
TESTNET_B58_RE = re.compile(r"^[mn2][1-9A-HJ-NP-Za-km-z]{25,34}$")


@dataclass
class ParsedMastercoinUri:
    scheme: str
    address: str
    inferred_network: str
    property_id: Optional[int]
    amount_atomic: Optional[str]
    label: Optional[str]
    message: Optional[str]


def _assert_no_control_chars(text: str, field: str) -> None:
    for ch in text:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            raise ValueError(f"{field} contains forbidden control character")


def parse_exact_willets(raw: str) -> int:
    s = raw.strip()
    if not AMOUNT_RE.match(s):
        raise ValueError(f"invalid positive 8-decimal amount: {raw!r}")
    if "." in s:
        whole_s, frac_s = s.split(".", 1)
    else:
        whole_s, frac_s = s, ""
    total = int(whole_s) * WILLETS_PER_UNIT + int(frac_s.ljust(8, "0"))
    if total <= 0:
        raise ValueError("amount must be strictly greater than zero")
    if total > MAX_U64:
        raise ValueError("amount exceeds u64::MAX atomic units")
    return total


def _infer_address_network(addr: str) -> str:
    lower = addr.lower()
    if lower.startswith(("bc1q", "bc1p")):
        if addr != lower and addr != addr.upper():
            raise ValueError("mixed-case Bech32/Bech32m address rejected")
        if not (42 <= len(addr) <= 90):
            raise ValueError("invalid mainnet Bech32 address length")
        return "mainnet"
    if lower.startswith(("tb1q", "tb1p")):
        if addr != lower and addr != addr.upper():
            raise ValueError("mixed-case Bech32/Bech32m address rejected")
        if not (42 <= len(addr) <= 90):
            raise ValueError("invalid testnet/signet Bech32 address length")
        return "testnet_or_signet"
    if lower.startswith(("bcrt1q", "bcrt1p")):
        if addr != lower and addr != addr.upper():
            raise ValueError("mixed-case Bech32/Bech32m address rejected")
        if not (44 <= len(addr) <= 90):
            raise ValueError("invalid regtest Bech32 address length")
        return "regtest"
    if MAINNET_B58_RE.match(addr):
        return "mainnet"
    if TESTNET_B58_RE.match(addr):
        return "testnet_or_signet"
    raise ValueError(f"unsupported or malformed Bitcoin/Mastercoin address: {addr!r}")


def parse_mastercoin_uri(
    raw_uri: str, expected_network: Optional[str] = None
) -> ParsedMastercoinUri:
    if not isinstance(raw_uri, str) or not raw_uri or len(raw_uri) > MAX_URI_LENGTH:
        raise ValueError("URI is empty or exceeds 2048-byte limit")
    _assert_no_control_chars(raw_uri, "URI")
    trimmed = raw_uri.strip()
    if ":" not in trimmed:
        raise ValueError("missing URI scheme")
    scheme_raw, rest = trimmed.split(":", 1)
    scheme = scheme_raw.lower()
    if scheme not in ("mastercoin", "bitcoin"):
        raise ValueError(f"unsupported URI scheme: {scheme!r}")
    if rest.startswith("//"):
        raise ValueError("authority prefix (//) is forbidden in payment URIs")

    if "?" in rest:
        address_raw, raw_query = rest.split("?", 1)
    else:
        address_raw, raw_query = rest, ""
    address = address_raw.strip()
    if not address:
        raise ValueError("missing recipient address in URI")
    if address in (MAINNET_EXODUS_ADDRESS, TESTNET_EXODUS_ADDRESS):
        raise ValueError("Exodus address cannot be used as a Class C payment recipient")

    inferred = _infer_address_network(address)
    if expected_network is not None:
        exp = expected_network.strip().lower()
        ok = (
            (exp == "mainnet" and inferred == "mainnet")
            or (exp in ("testnet", "signet") and inferred == "testnet_or_signet")
            or (exp == "regtest" and inferred in ("regtest", "testnet_or_signet"))
        )
        if not ok:
            raise ValueError(
                f"address network ({inferred}) mismatches expected wallet network ({exp})"
            )

    seen_keys = set()
    property_id: Optional[int] = None
    amount_atomic: Optional[str] = None
    label: Optional[str] = None
    message: Optional[str] = None

    if raw_query:
        for pair in raw_query.split("&"):
            if not pair:
                raise ValueError("empty query segment in URI")
            if "=" not in pair:
                raise ValueError(f"malformed query parameter: {pair!r}")
            k_raw, v_raw = pair.split("=", 1)
            if not k_raw:
                raise ValueError(f"malformed query parameter: {pair!r}")
            key = urllib.parse.unquote_plus(k_raw)
            val = urllib.parse.unquote_plus(v_raw)
            _assert_no_control_chars(key, "query key")
            _assert_no_control_chars(val, "query value")

            key_lower = key.lower()
            if key_lower in seen_keys:
                raise ValueError(f"duplicate query parameter rejected: {key!r}")
            seen_keys.add(key_lower)

            if key_lower.startswith("req-"):
                raise ValueError(f"unsupported required BIP-21 parameter: {key!r}")

            if key_lower == "property":
                if not val.isdigit():
                    raise ValueError(f"invalid property ID: {val!r}")
                pid = int(val)
                if not (1 <= pid <= 0xFFFFFFFF):
                    raise ValueError(f"property ID out of u32 range: {val!r}")
                property_id = pid
            elif key_lower == "amount":
                amount_atomic = str(parse_exact_willets(val))
            elif key_lower == "label":
                if len(val) > MAX_TEXT_FIELD_LENGTH:
                    raise ValueError("label exceeds 256 characters")
                label = val
            elif key_lower == "message":
                if len(val) > MAX_TEXT_FIELD_LENGTH:
                    raise ValueError("message exceeds 256 characters")
                message = val

    return ParsedMastercoinUri(
        scheme=scheme,
        address=address,
        inferred_network=inferred,
        property_id=property_id,
        amount_atomic=amount_atomic,
        label=label,
        message=message,
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate and parse a mastercoin: or bitcoin: BIP-21 payment URI offline."
    )
    parser.add_argument("uri", help="Payment URI string to validate.")
    parser.add_argument(
        "--network",
        choices=("mainnet", "testnet", "signet", "regtest"),
        default=None,
        help="Optional expected wallet network.",
    )
    args = parser.parse_args(argv)
    try:
        parsed = parse_mastercoin_uri(args.uri, expected_network=args.network)
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        return 1
    print(json.dumps({"ok": True, "uri": asdict(parsed)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
