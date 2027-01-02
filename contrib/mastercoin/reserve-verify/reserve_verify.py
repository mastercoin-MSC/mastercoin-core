#!/usr/bin/env python3
"""USDT liabilities snapshot, Merkle root, MCPR1 anchor payload, verify command.

Python 3 standard library only. NOT an audit. Not affiliated with Tether.
Experimental, not audited. See README.md "Limits".

Source labels: every value carries one of "chain", "tether-published",
"third-party-index", "input". A "chain" value must match the saved raw
chain response; the verifier recomputes it and fails otherwise.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
import time
import urllib.parse
import urllib.request
import urllib.error

try:
    import btc_balances as btc
except ImportError:  # running as a script from this directory
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import btc_balances as btc

FORMAT = "mastercoin-reserve-verify/v1"
ALLOWED_SOURCES = {"chain", "tether-published", "third-party-index", "input"}
CHAINS = ["ethereum", "omni", "tron"]  # sorted; leaves ordered by chain name
ETH_USDT = "0xdAC17F958D2ee523a2206206994597C13D831ec7"
TRON_USDT = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
OMNI_PROPERTY = 31
DEFAULT_ETH_ENDPOINT = "https://ethereum-rpc.publicnode.com"
DEFAULT_TRON_ENDPOINT = "https://api.trongrid.io"
TOTAL_SUPPLY_SELECTOR = "0x18160ddd"
LEAF_TYPES = {"chain_supply", "btc_address_balance"}
# A "chain" label is used for BTC only from the user's own node;
# explorer-derived BTC values are labelled "third-party-index".
BTC_SOURCE_LABELS = {btc.SOURCE_NODE: "chain", btc.SOURCE_EXPLORER: "third-party-index"}

class VerifyError(ValueError):
    pass

# ---------------------------------------------------------------- amounts
def parse_amount(value, field="amount"):
    """Return int base units. Reject floats/bools/non-integer strings."""
    if isinstance(value, bool) or isinstance(value, float):
        raise VerifyError(f"{field}: float/bool amount rejected: {value!r}")
    if isinstance(value, int):
        if value < 0:
            raise VerifyError(f"{field}: negative amount")
        return value
    if isinstance(value, str):
        s = value.strip()
        if not s or not s.isdigit():
            raise VerifyError(f"{field}: non-integer amount rejected: {value!r}")
        return int(s)
    raise VerifyError(f"{field}: non-integer amount rejected: {value!r}")

def amount_str(value, field="amount"):
    return str(parse_amount(value, field))

def _parse_block_height(value, field="block height"):
    """Strict block height: only a non-negative int (no bool/float/str coercion)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise VerifyError(f"{field}: height must be a non-negative int, got {value!r}")
    if value < 0:
        raise VerifyError(f"{field}: negative height rejected: {value!r}")
    return value

def _effective_now(now_unix):
    if now_unix is None:
        return int(time.time())
    if isinstance(now_unix, bool) or not isinstance(now_unix, int):
        raise VerifyError(f"now_unix must be an int, got {now_unix!r}")
    if now_unix < 0:
        raise VerifyError(f"now_unix must be non-negative, got {now_unix!r}")
    return now_unix

def _check_freshness(expiry_unix, now_unix=None, field="expiry_unix"):
    """Fail closed per L1-ANCHOR-SPEC MCPR1: expiry >= 1 and now <= expiry."""
    if isinstance(expiry_unix, bool) or not isinstance(expiry_unix, int):
        raise VerifyError(f"{field}: expiry must be an int, got {expiry_unix!r}")
    if expiry_unix < 1:
        raise VerifyError(f"{field}: expiry must be >= 1, got {expiry_unix!r}")
    now = _effective_now(now_unix)
    if now > expiry_unix:
        raise VerifyError(f"reserve attestation expired at {expiry_unix} (now={now})")
    return now

def parse_decimal_to_base_units(text, decimals, field="amount"):
    """Parse a non-negative decimal string (no exponent, no float) to base units."""
    if not isinstance(text, str):
        raise VerifyError(f"{field}: expected decimal string, got {type(text).__name__}")
    s = text.strip()
    if not s or s.startswith(("+", "-", ".")) or s.endswith(".") or "e" in s.lower():
        raise VerifyError(f"{field}: invalid decimal {text!r}")
    if s.count(".") > 1 or not all(c.isdigit() or c == "." for c in s):
        raise VerifyError(f"{field}: invalid decimal {text!r}")
    whole, _, frac = s.partition(".")
    if len(frac) > decimals:
        raise VerifyError(f"{field}: too many decimal places in {text!r}")
    return int(whole or "0") * (10 ** decimals) + int((frac + "0" * decimals)[:decimals] or "0")

# ---------------------------------------------------------------- canonical / merkle
def canonical_bytes(obj) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def leaf_hash(leaf) -> bytes:
    return hashlib.sha256(b"\x00" + canonical_bytes(leaf)).digest()

def merkle_root(leaves) -> str:
    """Leaves ordered by chain name. leaf=SHA256(0x00||leaf), node=SHA256(0x01||L||R),
    odd node promoted unchanged."""
    ordered = sorted(leaves, key=lambda x: x["chain"])
    if not ordered:
        return "0" * 64
    level = [leaf_hash(x) for x in ordered]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(hashlib.sha256(b"\x01" + level[i] + level[i + 1]).digest())
            else:
                nxt.append(level[i])
        level = nxt
    return level[0].hex()

BALANCEOF_SELECTOR = "0x70a08231"
MAX_READ_ATTEMPTS = 3
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

def field(value, source):
    if source not in ALLOWED_SOURCES:
        raise VerifyError(f"invalid source label {source!r}")
    return {"value": value, "source": source}

def _is_eth_address(addr):
    return isinstance(addr, str) and len(addr) == 42 and addr[:2] == "0x" and all(c in "0123456789abcdefABCDEF" for c in addr[2:])

def _b58check_payload(text):
    """Return Base58Check payload or raise VerifyError (checksum verified)."""
    if not isinstance(text, str) or not text or any(c not in _B58 for c in text):
        raise VerifyError(f"invalid base58check address: {text!r}")
    raw = _b58decode(text)
    if len(raw) < 5:
        raise VerifyError(f"invalid base58check address: {text!r}")
    payload, checksum = raw[:-4], raw[-4:]
    expect = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    if checksum != expect:
        raise VerifyError(f"base58check checksum mismatch: {text!r}")
    return payload

_B32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

def _bech32_valid(addr):
    """Verify Bech32/Bech32m checksum (BIP173/BIP350)."""
    if not isinstance(addr, str) or not (addr == addr.lower() or addr == addr.upper()):
        return False
    a = addr.lower()
    if len(a) > 90 or len(a) < 8:
        return False
    pos = a.rfind("1")
    if pos < 1 or pos + 7 > len(a):
        return False
    hrp = a[:pos]
    if hrp not in ("bc", "tb"):
        return False
    try:
        data = [_B32.index(c) for c in a[pos + 1:]]
    except ValueError:
        return False
    # polymod
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    values = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp] + data
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= gen[i]
    return chk in (1, 0x2BC830A3)

def _tron_payload(addr):
    """Return 21-byte Tron payload (0x41 + 20 bytes) or raise VerifyError."""
    if not isinstance(addr, str):
        raise VerifyError(f"invalid tron address {addr!r}")
    a = addr.strip()
    if a.startswith("T"):
        payload = _b58check_payload(a)
        if len(payload) != 21 or payload[:1] != b"\x41":
            raise VerifyError(f"invalid tron address (version byte must be 0x41): {addr!r}")
        return payload
    if len(a) == 42 and all(c in "0123456789abcdefABCDEF" for c in a):
        raw = bytes.fromhex(a)
        if len(raw) != 21 or raw[:1] != b"\x41":
            raise VerifyError(f"invalid tron address (version byte must be 0x41): {addr!r}")
        return raw
    raise VerifyError(f"invalid tron address {addr!r}")

def _is_tron_address(addr):
    if not isinstance(addr, str):
        return False
    try:
        _tron_payload(addr)
        return True
    except Exception:
        return False

def _is_omni_address(addr):
    if not isinstance(addr, str) or not (26 <= len(addr) <= 62):
        return False
    low = addr.lower()
    if low.startswith(("bc1", "tb1")):
        return _bech32_valid(addr)
    try:
        payload = _b58check_payload(addr)
    except Exception:
        return False
    return len(payload) == 21

def _parse_hex_nonnegative(value, field="hex value"):
    """Parse hex string/int to non-negative int; reject negative hex strings."""
    if isinstance(value, bool):
        raise VerifyError(f"{field}: negative/invalid hex rejected: {value!r}")
    if isinstance(value, int):
        if value < 0:
            raise VerifyError(f"{field}: negative hex rejected: {value!r}")
        return value
    if isinstance(value, str):
        s = value.strip()
        if not s or "-" in s or s.startswith("+"):
            raise VerifyError(f"{field}: negative/invalid hex rejected: {value!r}")
        try:
            n = int(s, 16)
        except ValueError:
            raise VerifyError(f"{field}: invalid hex: {value!r}") from None
        if n < 0:
            raise VerifyError(f"{field}: negative hex rejected: {value!r}")
        return n
    raise VerifyError(f"{field}: invalid hex: {value!r}")

def validate_address(chain, addr):
    ok = {"ethereum": _is_eth_address, "tron": _is_tron_address, "omni": _is_omni_address}[chain](addr) if chain in CHAINS else False
    if not ok:
        raise VerifyError(f"invalid {chain} treasury address: {addr!r}")
    return addr.strip() if isinstance(addr, str) else addr

def normalize_address(chain, addr):
    """Key for duplicate detection where case-insensitive forms are equivalent."""
    if not isinstance(addr, str):
        return addr
    a = addr.strip()
    if chain == "ethereum":
        return a.lower()
    if chain == "tron":
        try:
            return _tron_payload(a).hex()
        except Exception:
            return a.lower()
    if chain == "omni" and a.lower().startswith(("bc1", "tb1")):
        return a.lower()
    return a

def validate_treasury_input(chain, treasury):
    """Treasury input may contain only a source and an address list. No balances."""
    if not isinstance(treasury, dict):
        raise VerifyError("treasury input must be an object with source and addresses")
    extra = set(treasury) - {"source", "addresses"}
    if extra:
        raise VerifyError(f"treasury input must contain only source and addresses (balances are read from chain); rejected keys: {sorted(extra)}")
    source = treasury.get("source")
    if not isinstance(source, str) or not source.strip():
        raise VerifyError("treasury input missing source")
    addrs = treasury.get("addresses")
    if not isinstance(addrs, list) or not addrs:
        raise VerifyError("treasury input addresses must be a non-empty list")
    seen = set()
    out = []
    for addr in addrs:
        validate_address(chain, addr)
        key = normalize_address(chain, addr)
        if key in seen:
            raise VerifyError(f"duplicate treasury address: {addr}")
        seen.add(key)
        out.append(addr.strip())
    return {"source": source, "addresses": out}

# ---------------------------------------------------------------- raw parsers
def _rpc_result(raw, key):
    obj = raw.get(key) if isinstance(raw, dict) else None
    if not isinstance(obj, dict) or "result" not in obj:
        raise VerifyError(f"raw response missing result for {key}")
    if obj.get("error"):
        raise VerifyError(f"raw response error for {key}: {obj['error']}")
    return obj["result"]

def parse_ethereum_raw(raw):
    block = _rpc_result(raw, "block")
    block_after = _rpc_result(raw, "block_after")
    supply_hex = _rpc_result(raw, "total_supply_call")
    if not isinstance(block, dict) or not isinstance(block_after, dict):
        raise VerifyError("ethereum raw block not an object")
    if block.get("hash") != block_after.get("hash"):
        raise VerifyError("ethereum block hash changed between reads (reorg/check failed)")
    if block.get("number") != block_after.get("number"):
        raise VerifyError("ethereum block number changed between reads")
    height = _parse_hex_nonnegative(block.get("number"), "ethereum block number")
    total = _parse_hex_nonnegative(supply_hex, "ethereum totalSupply")
    return {"chain": "ethereum", "block_height": height, "block_hash": block["hash"],
            "block_time": _parse_hex_nonnegative(block["timestamp"], "ethereum block timestamp") if block.get("timestamp") else None,
            "total_supply_base_units": str(total)}

def _tron_surface_error(obj, what="tron call"):
    """Raise with the endpoint's own error text if a Tron response is an error."""
    if not isinstance(obj, dict):
        return
    if obj.get("Error"):
        raise VerifyError(f"{what}: endpoint error: {obj['Error']}")
    res = obj.get("result")
    if isinstance(res, dict) and res.get("result") is False:
        raise VerifyError(f"{what}: endpoint error: {res.get('code', 'OTHER_ERROR')}: {res.get('message', '')}")
    if obj.get("code") and obj.get("code") not in ("SUCCESS",):
        raise VerifyError(f"{what}: endpoint error: {obj.get('code')}: {obj.get('message', '')}")

def _tron_block_parts(block):
    if isinstance(block, dict) and "result" in block and isinstance(block["result"], dict):
        block = block["result"]
    if not isinstance(block, dict):
        raise VerifyError("tron raw block not an object")
    try:
        raw_data = block["block_header"]["raw_data"]
        number = raw_data["number"]
        block_id = block["blockID"]
        timestamp = raw_data.get("timestamp")
    except Exception as exc:
        raise VerifyError(f"tron raw block shape invalid: {exc}") from exc
    height = _parse_block_height(number, "tron block number")
    if timestamp is not None and (isinstance(timestamp, bool) or not isinstance(timestamp, int)):
        raise VerifyError(f"tron block timestamp must be an int, got {timestamp!r}")
    return height, block_id, timestamp

def parse_tron_raw(raw):
    _tron_surface_error(raw.get("total_supply_call"), "tron totalSupply call")
    block = raw.get("block")
    call = raw.get("total_supply_call")
    if isinstance(call, dict) and isinstance(call.get("result"), dict) and "constant_result" in call["result"]:
        call = call["result"]
    if not isinstance(call, dict):
        raise VerifyError("tron raw missing block/call objects")
    height, block_id, ts = _tron_block_parts(block)
    if not isinstance(raw, dict) or raw.get("block_after") is None:
        raise VerifyError("tron raw missing block_after (tip must be rechecked after read)")
    h2, id2, _ = _tron_block_parts(raw["block_after"])
    if h2 != height or id2 != block_id:
        raise VerifyError("tron block changed between reads (tip moved during read)")
    results = call.get("constant_result") or []
    if not results:
        raise VerifyError("tron raw missing constant_result")
    total = _parse_hex_nonnegative(results[0], "tron totalSupply")
    return {"chain": "tron", "block_height": height, "block_hash": block_id,
            "block_time": int(ts) // 1000 if ts else None,
            "total_supply_base_units": str(total)}

def parse_omni_raw(raw):
    prop = _rpc_result(raw, "property")
    height = _rpc_result(raw, "blockcount")
    block_hash = _rpc_result(raw, "blockhash")
    if not isinstance(prop, dict):
        raise VerifyError("omni raw property not an object")
    if isinstance(prop.get("propertyid"), bool) or prop.get("propertyid") != OMNI_PROPERTY:
        raise VerifyError(f"omni raw property is {prop.get('propertyid')}, expected {OMNI_PROPERTY}")
    if prop.get("divisible") is not True:
        raise VerifyError("omni raw property 31 must be divisible (divisible must be true)")
    height = _parse_block_height(height, "omni blockcount")
    if not isinstance(raw, dict) or raw.get("blockcount_after") is None:
        raise VerifyError("omni raw missing blockcount_after (tip must be rechecked after read)")
    after = _parse_block_height(_rpc_result(raw, "blockcount_after"), "omni blockcount_after")
    if after != height:
        raise VerifyError("omni blockcount changed between reads (tip moved during read)")
    if raw.get("blockhash_after") is None:
        raise VerifyError("omni raw missing blockhash_after (block hash must be rechecked after read)")
    block_hash_after = _rpc_result(raw, "blockhash_after")
    if block_hash_after != block_hash:
        raise VerifyError("omni block hash changed between reads (reorg/check failed)")
    # totaltokens are token units (8 decimals for divisible property 31), including
    # whole numbers with no decimal point: "123" means 123 tokens, not 123 base units.
    total_raw = prop.get("totaltokens")
    if isinstance(total_raw, bool) or isinstance(total_raw, float):
        raise VerifyError("omni totaltokens: float/bool rejected")
    if isinstance(total_raw, int):
        total = total_raw * (10 ** 8)
    elif isinstance(total_raw, str):
        total = parse_decimal_to_base_units(total_raw, 8, "omni totaltokens")
    else:
        raise VerifyError("omni totaltokens: expected decimal string")
    if total < 0:
        raise VerifyError("omni total negative")
    return {"chain": "omni", "block_height": height, "block_hash": block_hash,
            "block_time": None, "total_supply_base_units": str(total)}

def _b58decode(text):
    n = 0
    for c in text:
        n = n * 58 + _B58.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(text) - len(text.lstrip("1"))
    return b"\x00" * pad + raw

def _tron_abi_address(addr):
    """ABI-encode a Tron address argument as 32-byte hex (no 0x)."""
    payload = _tron_payload(addr)  # 0x41 + 20 bytes, checksum/version verified
    out = (b"\x00" * 12 + payload[1:]).hex()
    if len(out) != 64:
        raise VerifyError(f"invalid tron ABI address encoding for {addr!r}")
    return out

def parse_treasury_balances(chain, raw, addresses):
    """Recompute treasury balances from saved raw chain responses. Returns {address: str}."""
    calls = raw.get("treasury_calls") if isinstance(raw, dict) else None
    if not isinstance(calls, list):
        raise VerifyError(f"{chain}: treasury balances requested but no saved raw treasury_calls (chain read missing)")
    by_norm = {}
    for entry in calls:
        if not isinstance(entry, dict) or "address" not in entry or "response" not in entry:
            raise VerifyError(f"{chain}: treasury_calls entry missing address/response")
        addr, resp = entry["address"], entry["response"]
        validate_address(chain, addr)
        key = normalize_address(chain, addr)
        if key in by_norm:
            raise VerifyError(f"{chain}: duplicate treasury call for {addr}")
        if chain == "ethereum":
            result = _rpc_result({"x": resp}, "x")
            if not isinstance(result, str):
                raise VerifyError("ethereum treasury balance result not hex string")
            bal = _parse_hex_nonnegative(result, "ethereum treasury balance")
        elif chain == "tron":
            _tron_surface_error(resp, f"tron balanceOf call for {addr}")
            c = resp.get("result") if isinstance(resp, dict) and isinstance(resp.get("result"), dict) and "constant_result" in resp["result"] else resp
            results = (c or {}).get("constant_result") or []
            if not results:
                raise VerifyError(f"tron treasury balance for {addr} missing constant_result")
            bal = _parse_hex_nonnegative(results[0], "tron treasury balance")
        elif chain == "omni":
            result = _rpc_result({"x": resp}, "x")
            if not isinstance(result, dict) or "balance" not in result:
                raise VerifyError(f"omni treasury balance for {addr} missing balance")
            b = result["balance"]
            if isinstance(b, int) and not isinstance(b, bool) and b < 0:
                raise VerifyError("omni treasury balance: negative rejected")
            bal = b * (10 ** 8) if isinstance(b, int) and not isinstance(b, bool) else parse_decimal_to_base_units(b, 8, "omni treasury balance") if isinstance(b, str) else (_ for _ in ()).throw(VerifyError("omni treasury balance type rejected"))
        else:
            raise VerifyError(chain)
        by_norm[key] = (addr, str(bal))
    out = {}
    for addr in addresses:
        key = normalize_address(chain, addr)
        if key not in by_norm:
            raise VerifyError(f"{chain}: treasury address {addr} has no saved chain-read balance (missing balance)")
        out[addr] = by_norm[key][1]
    return out

PARSERS = {"ethereum": parse_ethereum_raw, "tron": parse_tron_raw, "omni": parse_omni_raw}

def build_leaf(chain, raw, raw_ref, endpoint, synthetic=False, treasury=None):
    if chain not in CHAINS:
        raise VerifyError(f"unknown chain {chain}")
    if raw is None:
        if treasury:
            raise VerifyError(f"{chain}: treasury balances cannot be labelled chain without a chain read (chain NOT READ)")
        leaf = {
            "leaf_type": "chain_supply", "chain": chain,
            "read_status": field("NOT READ", "input"),
            "block_height": field(None, "input"),
            "block_hash": field(None, "input"),
            "total_supply_base_units": field(None, "input"),
            "raw_response_ref": field(raw_ref, "input"),
            "endpoint": field(endpoint, "input"),
        }
        if chain == "omni":
            leaf["property_id"] = field(OMNI_PROPERTY, "input")
        return leaf
    parsed = PARSERS[chain](raw)
    leaf = {
        "leaf_type": "chain_supply", "chain": chain,
        "read_status": field("READ", "chain"),
        "block_height": field(parsed["block_height"], "chain"),
        "block_hash": field(parsed["block_hash"], "chain"),
        "total_supply_base_units": field(parsed["total_supply_base_units"], "chain"),
        "raw_response_ref": field(raw_ref, "input"),
        "endpoint": field(endpoint, "input"),
        "synthetic_fixture": field(bool(synthetic), "input"),
    }
    if parsed.get("block_time") is not None:
        leaf["block_time_unix"] = field(parsed["block_time"], "chain")
    if chain == "ethereum":
        leaf["contract"] = field(ETH_USDT, "input")
    elif chain == "tron":
        leaf["contract"] = field(TRON_USDT, "input")
    elif chain == "omni":
        leaf["property_id"] = field(OMNI_PROPERTY, "input")
    if treasury:
        # Treasury input holds only the address list and its source. Every balance
        # is recomputed here from the saved raw chain responses in `raw`.
        t = validate_treasury_input(chain, treasury)
        balances = parse_treasury_balances(chain, raw, t["addresses"])
        total_treasury = 0
        recorded = []
        for addr in t["addresses"]:
            bal = parse_amount(balances[addr], "treasury balance")
            total_treasury += bal
            recorded.append({"address": field(addr, "input"),
                             "balance_base_units": field(str(bal), "chain")})
        total_supply = parse_amount(parsed["total_supply_base_units"])
        if total_treasury > total_supply:
            raise VerifyError(f"{chain}: treasury total {total_treasury} exceeds total supply {total_supply}")
        leaf["treasury"] = {
            "source": field(t["source"], "input"),
            "addresses": recorded,
            "treasury_total_base_units": field(str(total_treasury), "chain"),
            "authorized_minus_treasury_base_units": field(str(total_supply - total_treasury), "chain"),
        }
    return leaf

def build_btc_leaf(address_source, entries, raw, raw_ref, endpoint, source_type, synthetic=False):
    """One btc_address_balance leaf. Amounts are satoshis, kept
    separate from USDT totals; no solvency or control claim."""
    if source_type not in BTC_SOURCE_LABELS:
        raise VerifyError(f"unknown btc source_type {source_type!r}")
    if raw is None:
        raise VerifyError("btc leaf requires a raw response (NOT READ is not recorded for BTC)")
    label = BTC_SOURCE_LABELS[source_type]
    try:
        parsed = btc.parse_btc_raw(raw, entries)
    except btc.BtcError as exc:
        raise VerifyError(str(exc)) from exc
    if parsed["source_type"] != source_type:
        raise VerifyError("btc raw source_type does not match leaf source_type")
    if parsed["endpoint"] is not None and parsed["endpoint"] != endpoint:
        raise VerifyError("btc raw endpoint does not match leaf endpoint")
    recorded = [{"address": field(e["address"], "input"),
                 "address_type": field(e["address_type"], "input"),
                 "balance_satoshis": field(str(parsed["balances"][e["address"]]), label)}
                for e in entries]
    return {
        "leaf_type": "btc_address_balance", "chain": "bitcoin",
        "read_status": field("READ", "input"),
        "block_height": field(parsed["block_height"], label),
        "block_hash": field(parsed["block_hash"], label),
        "total_balance_satoshis": field(str(parsed["total_balance_satoshis"]), label),
        "addresses": recorded,
        "address_list_source": field(address_source, "input"),
        "btc_source_type": field(source_type, "input"),
        "endpoint": field(endpoint, "input"),
        "raw_response_ref": field(raw_ref, "input"),
        "synthetic_fixture": field(bool(synthetic), "input"),
    }

_BTC_LEAF_KEYS = {"leaf_type", "chain", "read_status", "block_height", "block_hash",
                  "total_balance_satoshis", "addresses", "address_list_source",
                  "btc_source_type", "endpoint", "raw_response_ref", "synthetic_fixture"}
_BTC_ITEM_KEYS = {"address", "address_type", "balance_satoshis"}

def verify_btc_leaf(leaf, raw_by_ref):
    if not isinstance(leaf, dict):
        raise VerifyError("bitcoin: btc leaf is not an object")
    if set(leaf.keys()) != _BTC_LEAF_KEYS:
        raise VerifyError(f"bitcoin: btc leaf has unexpected/missing fields {sorted(set(leaf.keys()) ^ _BTC_LEAF_KEYS)}")
    for name in ("read_status", "block_height", "block_hash", "total_balance_satoshis",
                 "address_list_source", "btc_source_type", "endpoint", "raw_response_ref",
                 "synthetic_fixture"):
        _check_field(leaf, name)
    for name in ("read_status", "address_list_source", "btc_source_type", "endpoint", "raw_response_ref"):
        if leaf[name]["source"] != "input":
            raise VerifyError(f"bitcoin: {name} must be labelled input")
    syn = leaf["synthetic_fixture"]
    if syn["source"] != "input":
        raise VerifyError("bitcoin: synthetic_fixture must be labelled input")
    if not isinstance(syn["value"], bool):
        raise VerifyError("bitcoin: synthetic_fixture value must be a bool")
    for name in ("address_list_source", "endpoint"):
        _v = leaf[name]["value"]
        if not isinstance(_v, str) or not _v.strip():
            raise VerifyError(f"bitcoin: {name} must be a non-empty string")
    if not isinstance(leaf["raw_response_ref"]["value"], str) or not leaf["raw_response_ref"]["value"]:
        raise VerifyError("bitcoin: raw_response_ref must be a non-empty string")
    _ep_parsed = urllib.parse.urlparse(leaf["endpoint"]["value"])
    if _ep_parsed.username is not None or _ep_parsed.password is not None:
        raise VerifyError("bitcoin: endpoint URL userinfo is not allowed")
    if not _is_valid_block_hash(leaf["block_hash"]["value"]) or len(leaf["block_hash"]["value"]) != 64:
        raise VerifyError("bitcoin: block_hash must be a valid 32-byte hex hash")
    if leaf["read_status"]["value"] != "READ":
        raise VerifyError("bitcoin: btc leaf must be READ")
    source_type = leaf["btc_source_type"]["value"]
    if source_type not in BTC_SOURCE_LABELS:
        raise VerifyError(f"bitcoin: unknown btc_source_type {source_type!r}")
    label = BTC_SOURCE_LABELS[source_type]
    for name in ("block_height", "block_hash", "total_balance_satoshis"):
        if leaf[name]["source"] != label:
            raise VerifyError(f"bitcoin: {name} must be labelled {label} for source {source_type}")
    bh = leaf["block_height"]["value"]
    if isinstance(bh, bool) or not isinstance(bh, int) or bh < 0:
        raise VerifyError("bitcoin: block_height must be a non-negative int")
    total_value = leaf["total_balance_satoshis"]["value"]
    if not isinstance(total_value, str):
        raise VerifyError("bitcoin: total_balance_satoshis must be a decimal string")
    addresses = leaf.get("addresses")
    if not isinstance(addresses, list) or not addresses:
        raise VerifyError("bitcoin: addresses must be a non-empty list")
    if len(addresses) > btc.MAX_ADDRESSES:
        raise VerifyError("bitcoin: address list exceeds bound")
    entries, seen_keys = [], set()
    leaf_total = 0
    for item in addresses:
        if not isinstance(item, dict):
            raise VerifyError("bitcoin: address entry is not an object")
        if set(item.keys()) != _BTC_ITEM_KEYS:
            raise VerifyError(f"bitcoin: address entry has unexpected/missing fields {sorted(set(item.keys()) ^ _BTC_ITEM_KEYS)}")
        for name in ("address", "address_type", "balance_satoshis"):
            _check_field(item, name)
        if item["address"]["source"] != "input" or item["address_type"]["source"] != "input":
            raise VerifyError("bitcoin: address/address_type must be labelled input")
        if item["balance_satoshis"]["source"] != label:
            raise VerifyError("bitcoin: balance_satoshis source label mismatch")
        try:
            decoded = btc.decode_address(item["address"]["value"])
            sats = btc.parse_satoshis(item["balance_satoshis"]["value"], "balance_satoshis")
        except btc.BtcError as exc:
            raise VerifyError(str(exc)) from exc
        if decoded["address"] != item["address"]["value"]:
            raise VerifyError("bitcoin: address is not in normalized form")
        if decoded["address_type"] != item["address_type"]["value"]:
            raise VerifyError("bitcoin: address_type does not match decoded address")
        if decoded["key"] in seen_keys:
            raise VerifyError("bitcoin: duplicate address (equivalent spelling) in leaf")
        seen_keys.add(decoded["key"])
        leaf_total += sats
        if leaf_total > btc.MAX_SATOSHIS:
            raise VerifyError("bitcoin: sum exceeds 21,000,000 BTC in satoshis")
        entries.append(decoded)
    if [e["address"] for e in entries] != sorted(e["address"] for e in entries):
        raise VerifyError("bitcoin: addresses not in deterministic (sorted normalized) order")
    try:
        leaf_total_checked = btc.parse_satoshis(total_value, "total_balance_satoshis")
    except btc.BtcError as exc:
        raise VerifyError(str(exc)) from exc
    if leaf_total_checked != leaf_total:
        raise VerifyError("bitcoin: total_balance_satoshis does not equal the sum of per-address balances")
    ref = leaf["raw_response_ref"]["value"]
    raw = raw_by_ref.get(ref)
    if raw is None:
        raise VerifyError(f"bitcoin: saved raw response {ref} missing")
    meta = raw.get("_meta") if isinstance(raw, dict) else None
    if not isinstance(meta, dict):
        raise VerifyError("bitcoin: raw response missing _meta")
    if meta.get("source_type") != source_type:
        raise VerifyError("bitcoin: raw _meta source_type does not match leaf")
    if meta.get("source") != label:
        raise VerifyError(f"bitcoin: raw _meta.source is {meta.get('source')!r}, not {label!r} for source {source_type}")
    if bool(syn["value"]) != bool(meta.get("synthetic", False)):
        raise VerifyError(f"bitcoin: synthetic flag disagrees with raw data (leaf {syn['value']!r} vs raw synthetic {meta.get('synthetic')!r})")
    if meta.get("endpoint") != leaf["endpoint"]["value"]:
        raise VerifyError("bitcoin: raw _meta endpoint does not match leaf endpoint")
    try:
        parsed = btc.parse_btc_raw(raw, sorted(entries, key=lambda e: e["address"]))
    except btc.BtcError as exc:
        raise VerifyError(str(exc)) from exc
    if meta.get("height") != parsed["block_height"] or meta.get("hash") != parsed["block_hash"]:
        raise VerifyError("bitcoin: raw _meta height/hash does not match raw tip")
    if parsed["block_height"] != bh:
        raise VerifyError("bitcoin: block height mismatch vs raw")
    if parsed["block_hash"] != leaf["block_hash"]["value"]:
        raise VerifyError("bitcoin: block hash mismatch vs raw")
    if str(parsed["total_balance_satoshis"]) != total_value:
        raise VerifyError("bitcoin: total does not match saved raw response")
    for item in addresses:
        addr = item["address"]["value"]
        if str(parsed["balances"][addr]) != item["balance_satoshis"]["value"]:
            raise VerifyError(f"bitcoin: balance for {addr} does not match saved raw response")

def compare_published(leaves, published):
    """published: {retrieved_at, source_url, values:{chain:{total_...: str}}, explanations:{chain:str}}"""
    diffs = []
    vals = (published or {}).get("values") or {}
    explanations = (published or {}).get("explanations") or {}
    for leaf in sorted(leaves, key=lambda x: x["chain"]):
        chain = leaf["chain"]
        if leaf.get("leaf_type") != "chain_supply" or chain not in vals:
            continue
        # Chain provenance only for an actual READ pinned to a block; a NOT READ
        # leaf keeps its truthful input/unavailable provenance.
        is_read = isinstance(leaf.get("read_status"), dict) and leaf["read_status"].get("value") == "READ"
        chain_total = leaf["total_supply_base_units"]["value"]
        chain_source = "chain" if is_read else "input"
        if is_read and leaf["total_supply_base_units"].get("source") != "chain":
            raise VerifyError(f"{chain}: READ leaf total must be labelled chain before comparison")
        if not is_read and chain_total is not None:
            raise VerifyError(f"{chain}: NOT READ leaf must have null total before comparison")
        pub_total = vals[chain].get("total_supply_base_units")
        if pub_total is not None:
            pub_total = amount_str(pub_total, "published total")
        if chain_total is None or pub_total is None:
            diff = None
        else:
            diff = str(int(chain_total) - int(pub_total))
        entry = {
            "chain": field(chain, "input"),
            "chain_total_supply_base_units": field(chain_total, chain_source),
            "published_total_supply_base_units": field(pub_total, "tether-published"),
            "difference_base_units": field(diff, "tether-published"),
            "published_source_url": field((published or {}).get("source_url"), "tether-published"),
            "published_retrieved_at": field((published or {}).get("retrieved_at"), "tether-published"),
        }
        if diff not in (None, "0"):
            entry["label"] = field(explanations.get(chain) or "unexplained", "input")
        else:
            entry["label"] = field("match" if diff == "0" else "not-comparable", "input")
        diffs.append(entry)
    return diffs

def build_snapshot(leaves, published=None):
    ordered = sorted(leaves, key=lambda x: x["chain"])
    chains = [x["chain"] for x in ordered]
    if len(set(chains)) != len(chains):
        raise VerifyError("duplicate chain leaf")
    snap = {
        "format": FORMAT,
        "asset": "USDT",
        "note": "NOT an audit; no affiliation with Tether; experimental, not audited.",
        "chains": chains,
        "leaf_types_reserved": ["chain_supply", "btc_address_balance"],
        "merkle_root": merkle_root(ordered),
        "leaves": ordered,
    }
    if published is not None:
        snap["published_comparison"] = compare_published(ordered, published)
    return snap

# ---------------------------------------------------------------- HTTP readers (live)
def _post_json(url, payload, timeout=30):
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - user-chosen endpoint
        return json.loads(resp.read().decode())

def _get_json(url, timeout=30):
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return json.loads(resp.read().decode())

def read_ethereum(endpoint, height=None):
    last_exc = None
    for _attempt in range(MAX_READ_ATTEMPTS):
        tag = hex(height) if height is not None else "latest"
        block = _post_json(endpoint, {"jsonrpc": "2.0", "id": 1, "method": "eth_getBlockByNumber", "params": [tag, False]})
        if not block.get("result"):
            raise VerifyError("ethereum eth_getBlockByNumber returned no result")
        num = block["result"]["number"]
        call = _post_json(endpoint, {"jsonrpc": "2.0", "id": 2, "method": "eth_call",
                                     "params": [{"to": ETH_USDT, "data": TOTAL_SUPPLY_SELECTOR}, num]})
        block_after = _post_json(endpoint, {"jsonrpc": "2.0", "id": 3, "method": "eth_getBlockByNumber", "params": [num, False]})
        raw = {"block": block, "total_supply_call": call, "block_after": block_after}
        try:
            return raw, parse_ethereum_raw(raw)
        except VerifyError as exc:
            if "changed between reads" not in str(exc) and "hash changed" not in str(exc):
                raise
            last_exc = exc
    raise VerifyError(f"ethereum block kept changing after {MAX_READ_ATTEMPTS} attempts: {last_exc}")

def _eth_call(endpoint, data, block_tag, call_id=2):
    return _post_json(endpoint, {"jsonrpc": "2.0", "id": call_id, "method": "eth_call",
                                 "params": [{"to": ETH_USDT, "data": data}, block_tag]})

def read_ethereum_treasury(endpoint, addresses, height):
    if height is None:
        raise VerifyError("ethereum treasury read requires the recorded block height")
    tag = hex(int(height))
    calls = []
    for addr in addresses:
        validate_address("ethereum", addr)
        data = BALANCEOF_SELECTOR + "0" * 24 + addr[2:].lower()
        calls.append({"address": addr, "response": _eth_call(endpoint, data, tag, 10)})
    return calls

def read_tron(endpoint, height=None):
    base = endpoint.rstrip("/")
    last_exc = None
    for _attempt in range(MAX_READ_ATTEMPTS):
        block = _post_json(base + "/wallet/getnowblock", {})
        cur_height, _, _ = _tron_block_parts(block)
        if height is not None and _parse_block_height(height, "tron block height") != cur_height:
            raise VerifyError(f"tron historical refetch unsupported: requested height {height} but current tip is {cur_height}; triggerconstantcontract reads current state only, so current state cannot be compared to the recorded block")
        call = _post_json(base + "/wallet/triggerconstantcontract", {
            "owner_address": "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb", "contract_address": TRON_USDT,
            "function_selector": "totalSupply()", "parameter": "", "visible": True})
        _tron_surface_error(call, "tron totalSupply call")
        block_after = _post_json(base + "/wallet/getnowblock", {})
        raw = {"block": block, "total_supply_call": call, "block_after": block_after}
        try:
            return raw, parse_tron_raw(raw)
        except VerifyError as exc:
            if "changed between reads" not in str(exc):
                raise
            last_exc = exc
    raise VerifyError(f"tron block kept changing after {MAX_READ_ATTEMPTS} attempts: {last_exc}")

def read_tron_treasury(endpoint, addresses, height=None):
    base = endpoint.rstrip("/")
    last_exc = None
    for _attempt in range(MAX_READ_ATTEMPTS):
        block = _post_json(base + "/wallet/getnowblock", {})
        cur_height, _, _ = _tron_block_parts(block)
        if height is not None and _parse_block_height(height, "tron block height") != cur_height:
            raise VerifyError(f"tron historical refetch unsupported: requested height {height} but current tip is {cur_height}; triggerconstantcontract reads current state only")
        calls = []
        for addr in addresses:
            validate_address("tron", addr)
            resp = _post_json(base + "/wallet/triggerconstantcontract", {
                "owner_address": "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb", "contract_address": TRON_USDT,
                "function_selector": "balanceOf(address)", "parameter": _tron_abi_address(addr), "visible": True})
            _tron_surface_error(resp, f"tron balanceOf call for {addr}")
            calls.append({"address": addr, "response": resp})
        block_after = _post_json(base + "/wallet/getnowblock", {})
        h2, id2, _ = _tron_block_parts(block_after)
        h1, id1, _ = _tron_block_parts(block)
        if (h2, id2) != (h1, id1):
            last_exc = VerifyError("tron block changed between reads (tip moved during read)")
            continue
        return calls
    raise VerifyError(f"tron block kept changing after {MAX_READ_ATTEMPTS} attempts: {last_exc}")

def read_omni(endpoint, height=None):
    def rpc(method, params):
        return _post_json(endpoint, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    last_exc = None
    for _attempt in range(MAX_READ_ATTEMPTS):
        count = rpc("getblockcount", [])
        h = _parse_block_height(count.get("result") if isinstance(count, dict) else None, "omni blockcount")  # actual tip; never overwritten with a requested height
        if height is not None and _parse_block_height(height, "omni block height") != h:
            raise VerifyError(f"omni historical refetch unsupported: requested height {height} but current tip is {h}; omni_getproperty reads current tip state only, so current state cannot be compared to the recorded block")
        raw = {"property": rpc("omni_getproperty", [OMNI_PROPERTY]),
               "blockcount": {"result": h},
               "blockhash": rpc("getblockhash", [h]),
               "blockcount_after": rpc("getblockcount", []),
               "blockhash_after": rpc("getblockhash", [h])}
        try:
            return raw, parse_omni_raw(raw)
        except VerifyError as exc:
            if "changed between reads" not in str(exc):
                raise
            last_exc = exc
    raise VerifyError(f"omni block kept changing after {MAX_READ_ATTEMPTS} attempts: {last_exc}")

def read_omni_treasury(endpoint, addresses, height=None):
    def rpc(method, params):
        return _post_json(endpoint, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    last_exc = None
    for _attempt in range(MAX_READ_ATTEMPTS):
        h = _parse_block_height(rpc("getblockcount", []).get("result"), "omni blockcount")
        if height is not None and _parse_block_height(height, "omni block height") != h:
            raise VerifyError(f"omni historical refetch unsupported: requested height {height} but current tip is {h}; omni_getbalance reads current tip state only")
        hash_before = rpc("getblockhash", [h])["result"]
        calls = []
        for addr in addresses:
            validate_address("omni", addr)
            calls.append({"address": addr, "response": rpc("omni_getbalance", [addr, OMNI_PROPERTY])})
        h_after = _parse_block_height(rpc("getblockcount", []).get("result"), "omni blockcount_after")
        if h_after != h:
            last_exc = VerifyError("omni blockcount changed between reads (tip moved during read)")
            continue
        hash_after = rpc("getblockhash", [h])["result"]
        if hash_after != hash_before:
            last_exc = VerifyError("omni block hash changed between reads (tip moved during read)")
            continue
        return calls
    raise VerifyError(f"omni block kept changing after {MAX_READ_ATTEMPTS} attempts: {last_exc}")

def _is_tip_moved(exc):
    s = str(exc)
    return any(t in s for t in ("changed between reads", "tip moved", "historical refetch unsupported", "block kept changing", "hash changed"))

def read_with_treasury(chain, endpoint, addresses):
    """Read supply+treasury as one pair; if tip moves between them retry pair together, bounded."""
    last = None
    for _ in range(MAX_READ_ATTEMPTS):
        if chain == "ethereum": raw, parsed = read_ethereum(endpoint)
        elif chain == "tron": raw, parsed = read_tron(endpoint)
        else: raw, parsed = read_omni(endpoint)
        if not addresses:
            return raw, parsed
        try:
            if chain == "ethereum": calls = read_ethereum_treasury(endpoint, addresses, parsed["block_height"])
            elif chain == "tron": calls = read_tron_treasury(endpoint, addresses, parsed["block_height"])
            else: calls = read_omni_treasury(endpoint, addresses, parsed["block_height"])
        except VerifyError as exc:
            if not _is_tip_moved(exc): raise
            last = exc; continue
        raw = dict(raw); raw["treasury_calls"] = calls
        return raw, parsed
    raise VerifyError(f"{chain}: tip kept moving between supply and treasury reads after {MAX_READ_ATTEMPTS} attempts: {last}")

def refetch_leaf(leaf, endpoints):
    chain = leaf["chain"]
    height = leaf["block_height"]["value"]
    if leaf["read_status"]["value"] != "READ" or height is None:
        return
    ep = endpoints.get(chain)
    if not ep:
        raise VerifyError(f"--refetch: no endpoint for {chain}")
    if chain == "ethereum":
        _, parsed = read_ethereum(ep, height)
    elif chain == "tron":
        _, parsed = read_tron(ep, height)  # raises clear error on historical height
    elif chain == "omni":
        _, parsed = read_omni(ep, height)  # raises clear error on historical height
    else:
        raise VerifyError(chain)
    if parsed["block_hash"] != leaf["block_hash"]["value"]:
        raise VerifyError(f"--refetch {chain}: block hash mismatch at height {height}")
    if parsed["total_supply_base_units"] != leaf["total_supply_base_units"]["value"]:
        raise VerifyError(f"--refetch {chain}: total supply mismatch at height {height}")
    treasury = leaf.get("treasury")
    if treasury:
        addrs = [x["address"]["value"] for x in treasury["addresses"]]
        if chain == "ethereum":
            calls = read_ethereum_treasury(ep, addrs, height)
        elif chain == "tron":
            calls = read_tron_treasury(ep, addrs, height)
        else:
            calls = read_omni_treasury(ep, addrs, height)
        fresh = parse_treasury_balances(chain, {"treasury_calls": calls}, addrs)
        for entry in treasury["addresses"]:
            addr = entry["address"]["value"]
            if fresh.get(addr) != entry["balance_base_units"]["value"]:
                raise VerifyError(f"--refetch {chain}: treasury balance mismatch for {addr} at height {height}")

# ---------------------------------------------------------------- secp256k1 / BIP340 (pure python, stdlib)
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

def _point_add(p, q):
    if p is None: return q
    if q is None: return p
    if p[0] == q[0] and p[1] != q[1]: return None
    if p == q:
        lam = (3 * p[0] * p[0]) * pow(2 * p[1], -1, _P) % _P
    else:
        lam = (q[1] - p[1]) * pow(q[0] - p[0], -1, _P) % _P
    x = (lam * lam - p[0] - q[0]) % _P
    return (x, (lam * (p[0] - x) - p[1]) % _P)

def _point_mul(p, k):
    r = None
    while k:
        if k & 1: r = _point_add(r, p)
        p = _point_add(p, p); k >>= 1
    return r

def _tagged_hash(tag: str, data: bytes) -> bytes:
    th = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(th + th + data).digest()

def _lift_x(x):
    if x >= _P: raise VerifyError("x out of range")
    y_sq = (pow(x, 3, _P) + 7) % _P
    y = pow(y_sq, (_P + 1) // 4, _P)
    if pow(y, 2, _P) != y_sq: raise VerifyError("x not on curve")
    return (x, y if y % 2 == 0 else _P - y)

def xonly_pubkey(secret: int) -> bytes:
    if not (1 <= secret < _N): raise VerifyError("secret key out of range")
    return _point_mul(_G, secret)[0].to_bytes(32, "big")

def bip340_sign(secret: int, msg32: bytes, aux: bytes) -> bytes:
    if len(msg32) != 32 or len(aux) != 32: raise VerifyError("bip340 sign input length")
    d0 = secret
    pt = _point_mul(_G, d0)
    d = d0 if pt[1] % 2 == 0 else _N - d0
    pk = pt[0].to_bytes(32, "big")
    t = bytes(a ^ b for a, b in zip(d.to_bytes(32, "big"), _tagged_hash("BIP0340/aux", aux)))
    rand = _tagged_hash("BIP0340/nonce", t + pk + msg32)
    k0 = int.from_bytes(rand, "big") % _N
    if k0 == 0: raise VerifyError("bip340 nonce zero")
    rp = _point_mul(_G, k0)
    k = k0 if rp[1] % 2 == 0 else _N - k0
    r = rp[0].to_bytes(32, "big")
    e = int.from_bytes(_tagged_hash("BIP0340/challenge", r + pk + msg32), "big") % _N
    sig = r + ((k + e * d) % _N).to_bytes(32, "big")
    if not bip340_verify(pk, msg32, sig): raise VerifyError("bip340 self-verify failed")
    return sig

def bip340_verify(pubkey32: bytes, msg32: bytes, sig64: bytes) -> bool:
    try:
        if len(pubkey32) != 32 or len(msg32) != 32 or len(sig64) != 64: return False
        p = _lift_x(int.from_bytes(pubkey32, "big"))
        r = int.from_bytes(sig64[:32], "big"); s = int.from_bytes(sig64[32:], "big")
        if r >= _P or s >= _N: return False
        e = int.from_bytes(_tagged_hash("BIP0340/challenge", sig64[:32] + pubkey32 + msg32), "big") % _N
        # R = s*G - e*P
        rpt = _point_add(_point_mul(_G, s), _point_mul(p, _N - e))
        return rpt is not None and rpt[1] % 2 == 0 and rpt[0] == r
    except Exception:
        return False

# ---------------------------------------------------------------- MCPR1
def signing_digest(claim) -> bytes:
    # Mirrors rust/crates/mastercoin-issuer/src/proof_of_reserve.rs signing_digest()
    tag = claim["network_tag"].encode()
    pre = struct.pack(">I", len(tag)) + tag
    pre += struct.pack(">I", claim["property_id"])
    pre += struct.pack(">Q", claim["epoch"])
    pre += struct.pack(">Q", claim["l1_circulating_atomic"])
    pre += struct.pack(">Q", claim["l2_shielded_locked_atomic"])
    pre += struct.pack(">Q", claim["offchain_reserves_atomic"])
    pre += bytes.fromhex(claim["issuer_pubkey"])
    pre += bytes.fromhex(claim["auditor_pubkey"])
    pre += bytes.fromhex(claim["report_sha256"])
    pre += bytes.fromhex(claim["attestation_uri_sha256"])
    pre += struct.pack(">Q", claim["timestamp_unix"])
    pre += struct.pack(">Q", claim["expiry_unix"])
    return _tagged_hash("MC_ISSUER_POR_V1", pre)

def validate_claim(claim):
    if not isinstance(claim, dict):
        raise VerifyError("claim must be a JSON object")
    tag = claim.get("network_tag")
    if not isinstance(tag, str) or not (1 <= len(tag) <= 32) or not all(c.isalnum() and c.isascii() or c in "-_" for c in tag):
        raise VerifyError("network_tag must be 1..=32 chars [A-Za-z0-9_-]")
    _U64 = (1 << 64) - 1
    _bounds = {"property_id": (1, (1 << 32) - 1), "epoch": (1, _U64),
               "l1_circulating_atomic": (0, _U64), "l2_shielded_locked_atomic": (0, _U64),
               "offchain_reserves_atomic": (0, _U64), "timestamp_unix": (0, _U64),
               "expiry_unix": (1, (1 << 48) - 1)}
    for _k, (_lo, _hi) in _bounds.items():
        _v = claim.get(_k)
        if not isinstance(_v, int) or isinstance(_v, bool): raise VerifyError(f"{_k} must be int")
        if not (_lo <= _v <= _hi): raise VerifyError(f"{_k} out of range [{_lo}, {_hi}]: {_v}")
    _require_hex32(claim.get("issuer_pubkey"), "issuer_pubkey")
    _require_hex32(claim.get("auditor_pubkey"), "auditor_pubkey")
    _require_hex32(claim.get("report_sha256"), "report_sha256")
    _require_hex32(claim.get("attestation_uri_sha256"), "attestation_uri_sha256", allow_zero=True)
    if claim["offchain_reserves_atomic"] < claim["l1_circulating_atomic"]:
        raise VerifyError("offchain_reserves < l1_circulating (MCPR1 solvency check)")
    if claim["l2_shielded_locked_atomic"] > claim["l1_circulating_atomic"]:
        raise VerifyError("l2_shielded_locked > l1_circulating")
    # Compare decoded bytes: the same key in lower/UPPER hex must not pass.
    if bytes.fromhex(claim["issuer_pubkey"]) == bytes.fromhex(claim["auditor_pubkey"]):
        raise VerifyError("issuer and auditor keys must differ")
    if bytes.fromhex(claim["report_sha256"]) == b"\x00" * 32: raise VerifyError("report_sha256 must be non-zero")
    if claim["expiry_unix"] <= claim["timestamp_unix"] or claim["timestamp_unix"] == 0:
        raise VerifyError("expiry must be > non-zero timestamp")

def encode_mcpr1(claim, digest: bytes) -> bytes:
    validate_claim(claim)
    if len(digest) != 32 or digest == b"\x00" * 32: raise VerifyError("attestation_digest must be non-zero 32B")
    out = b"MCPR1" + bytes([1])
    out += struct.pack(">I", claim["property_id"])
    out += struct.pack(">Q", claim["epoch"])
    out += struct.pack(">Q", claim["l1_circulating_atomic"])
    out += struct.pack(">Q", claim["offchain_reserves_atomic"])
    out += struct.pack(">Q", claim["expiry_unix"])[2:]
    out += digest
    assert len(out) == 72
    return out

def decode_mcpr1(data: bytes, now_unix=None):
    if len(data) != 72 or data[:5] != b"MCPR1" or data[5] != 1:
        raise VerifyError("invalid MCPR1 payload")
    d = {"property_id": struct.unpack(">I", data[6:10])[0], "epoch": struct.unpack(">Q", data[10:18])[0],
         "l1_circulating_atomic": struct.unpack(">Q", data[18:26])[0],
         "offchain_reserves_atomic": struct.unpack(">Q", data[26:34])[0],
         "expiry_unix": struct.unpack(">Q", b"\x00\x00" + data[34:40])[0],
         "attestation_digest": data[40:72].hex()}
    if d["expiry_unix"] < 1: raise VerifyError("MCPR1 expiry_unix must be >= 1")
    if now_unix is not None:
        _check_freshness(d["expiry_unix"], now_unix)
    if d["property_id"] < 1 or d["epoch"] < 1: raise VerifyError("MCPR1 property/epoch <1")
    if d["offchain_reserves_atomic"] < d["l1_circulating_atomic"]: raise VerifyError("MCPR1 solvency violation")
    if d["attestation_digest"] == "0" * 64: raise VerifyError("MCPR1 digest zero")
    return d

def wrap_class_c(anchor72: bytes) -> bytes:
    pushed = b"omni" + struct.pack(">HH", 0, 200) + anchor72
    if len(pushed) <= 75:
        script = b"\x6a" + bytes([len(pushed)]) + pushed
    else:
        script = b"\x6a\x4c" + bytes([len(pushed)]) + pushed
    if len(script) > 83: raise VerifyError("Class C script exceeds 83 bytes")
    return script

def unwrap_class_c(script: bytes) -> bytes:
    if len(script) > 83 or len(script) < 2 or script[0] != 0x6A: raise VerifyError("invalid OP_RETURN script")
    op = script[1]
    if 1 <= op <= 75: push_len, off = op, 2
    elif op == 0x4C:
        if len(script) < 3 or script[2] <= 75: raise VerifyError("non-minimal OP_PUSHDATA1")
        push_len, off = script[2], 3
    else: raise VerifyError("unsupported push opcode")
    if off + push_len != len(script): raise VerifyError("push length mismatch")
    pushed = script[off:]
    if pushed[:4] != b"omni" or pushed[4:8] != struct.pack(">HH", 0, 200):
        raise VerifyError("missing omni AnyData header")
    return pushed[8:]

def make_attestation(snapshot_bytes: bytes, issuer_secret: int, auditor_secret: int,
                     epoch=1, timestamp_unix=1767225600, expiry_unix=1893456000, network_tag="mainnet"):
    """Neutral amounts 0/0: no solvency claim (see README). report_sha256 binds snapshot."""
    if issuer_secret == auditor_secret: raise VerifyError("issuer/auditor secrets must differ")
    claim = {
        "network_tag": network_tag, "property_id": OMNI_PROPERTY, "epoch": int(epoch),
        "l1_circulating_atomic": 0, "l2_shielded_locked_atomic": 0, "offchain_reserves_atomic": 0,
        "issuer_pubkey": xonly_pubkey(issuer_secret).hex(),
        "auditor_pubkey": xonly_pubkey(auditor_secret).hex(),
        "report_sha256": sha256_hex(snapshot_bytes),
        "attestation_uri_sha256": "0" * 64,
        "timestamp_unix": int(timestamp_unix), "expiry_unix": int(expiry_unix),
        "amounts_note": "0/0 neutral: MCPR1 requires offchain>=l1; 0/0 makes no solvency claim about USDT.",
    }
    validate_claim(claim)
    digest = signing_digest(claim)
    import secrets as _secrets
    att = dict(claim)
    att["attestation_digest"] = digest.hex()
    att["issuer_sig"] = bip340_sign(issuer_secret, digest, _secrets.token_bytes(32)).hex()
    att["auditor_sig"] = bip340_sign(auditor_secret, digest, _secrets.token_bytes(32)).hex()
    anchor = encode_mcpr1(claim, digest)
    att["mcpr1_anchor_hex"] = anchor.hex()
    att["mcpr1_class_c_script_hex"] = wrap_class_c(anchor).hex()
    return att

_CLAIM_KEYS = ["network_tag", "property_id", "epoch", "l1_circulating_atomic",
               "l2_shielded_locked_atomic", "offchain_reserves_atomic", "issuer_pubkey",
               "auditor_pubkey", "report_sha256", "attestation_uri_sha256",
               "timestamp_unix", "expiry_unix"]

def _decode_hex_field(value, name):
    if not isinstance(value, str) or len(value) % 2 or not all(c in "0123456789abcdefABCDEF" for c in value):
        raise VerifyError(f"{name} must be even-length hex")
    return bytes.fromhex(value)

def expected_mcpr1(att, digest: bytes) -> bytes:
    """MCPR1 anchor recomputed from the attestation claim + digest (never trusted from file)."""
    if not isinstance(att, dict):
        raise VerifyError("attestation must be a JSON object")
    try:
        claim = {k: att[k] for k in _CLAIM_KEYS}
    except KeyError as exc:
        raise VerifyError(f"attestation missing claim field {exc}") from exc
    return encode_mcpr1(claim, digest)

def _check_attestation_anchor_fields(att, digest: bytes) -> bytes:
    expected = expected_mcpr1(att, digest)
    if att.get("mcpr1_anchor_hex") is not None:
        if _decode_hex_field(att["mcpr1_anchor_hex"], "mcpr1_anchor_hex") != expected:
            raise VerifyError("attestation mcpr1_anchor_hex mismatch vs recomputed MCPR1 from attestation")
    if att.get("mcpr1_class_c_script_hex") is not None:
        if _decode_hex_field(att["mcpr1_class_c_script_hex"], "mcpr1_class_c_script_hex") != wrap_class_c(expected):
            raise VerifyError("attestation mcpr1_class_c_script_hex mismatch vs recomputed MCPR1 from attestation")
    return expected

def verify_attestation(att, snapshot_bytes: bytes, now_unix=None):
    if not isinstance(att, dict):
        raise VerifyError("attestation must be a JSON object")
    try:
        claim = {k: att[k] for k in _CLAIM_KEYS}
    except KeyError as exc:
        raise VerifyError(f"attestation missing claim field {exc}") from exc
    validate_claim(claim)
    _check_freshness(claim["expiry_unix"], now_unix)
    # Canonical (decoded-byte) key comparison, defence in depth beside validate_claim.
    if bytes.fromhex(claim["issuer_pubkey"]) == bytes.fromhex(claim["auditor_pubkey"]):
        raise VerifyError("issuer and auditor keys must differ")
    if bytes.fromhex(claim["report_sha256"]) != hashlib.sha256(snapshot_bytes).digest():
        raise VerifyError("attestation report_sha256 mismatch with snapshot SHA-256")
    digest = signing_digest(claim)
    if _decode_hex_field(att.get("attestation_digest"), "attestation_digest") != digest:
        raise VerifyError("attestation digest mismatch (recomputed signing digest)")
    if not bip340_verify(bytes.fromhex(claim["issuer_pubkey"]), digest, _decode_hex_field(att.get("issuer_sig"), "issuer_sig")):
        raise VerifyError("issuer BIP340 signature invalid")
    if not bip340_verify(bytes.fromhex(claim["auditor_pubkey"]), digest, _decode_hex_field(att.get("auditor_sig"), "auditor_sig")):
        raise VerifyError("auditor BIP340 signature invalid")
    _check_attestation_anchor_fields(att, digest)
    return digest

# ---------------------------------------------------------------- verify
def _reject_floats(text):
    def _bad(x): raise VerifyError(f"float amount/value in JSON rejected: {x}")
    return json.loads(text, parse_float=_bad)

def _check_field(obj, name):
    f = obj.get(name)
    if not isinstance(f, dict) or set(f.keys()) != {"value", "source"} or f.get("source") not in ALLOWED_SOURCES:
        raise VerifyError(f"field {name} missing source label/value or has unexpected keys")
    return f

def _hex_bytes_ok(v, n):
    return isinstance(v, str) and len(v) == 2 * n and all(c in "0123456789abcdefABCDEF" for c in v)

def _require_hex32(v, name, allow_zero=False):
    if not _hex_bytes_ok(v, 32):
        raise VerifyError(f"{name} must be exact 32-byte hex (64 chars)")
    if not allow_zero and v.lower() == "0" * 64:
        raise VerifyError(f"{name} must be non-zero")

def _parse_tx_anchor_payloads(tx_bytes):
    """Return MCPR1 payloads from OP_RETURN output scripts; no substring search."""
    if not isinstance(tx_bytes, (bytes, bytearray)) or not tx_bytes:
        raise VerifyError("empty transaction")
    tx_bytes = bytes(tx_bytes)
    if tx_bytes[0] == 0x6A:
        return [unwrap_class_c(tx_bytes)]
    # Parse raw Bitcoin tx (legacy or segwit) and unwrap each OP_RETURN output.
    pos = 0
    def take(n):
        nonlocal pos
        if pos + n > len(tx_bytes): raise VerifyError("malformed transaction (truncated)")
        b = tx_bytes[pos:pos+n]; pos += n; return b
    def varint():
        nonlocal pos
        if pos >= len(tx_bytes): raise VerifyError("malformed transaction (truncated varint)")
        first = tx_bytes[pos]; pos += 1
        if first < 0xFD: return first
        if first == 0xFD:
            v = struct.unpack("<H", take(2))[0]
            if v < 0xFD: raise VerifyError("malformed transaction (non-canonical CompactSize)")
            return v
        if first == 0xFE:
            v = struct.unpack("<I", take(4))[0]
            if v <= 0xFFFF: raise VerifyError("malformed transaction (non-canonical CompactSize)")
            return v
        v = struct.unpack("<Q", take(8))[0]
        if v <= 0xFFFFFFFF: raise VerifyError("malformed transaction (non-canonical CompactSize)")
        return v
    take(4)
    segwit = False
    if pos < len(tx_bytes) and tx_bytes[pos] == 0:
        if pos + 1 >= len(tx_bytes): raise VerifyError("malformed transaction (truncated segwit marker/flag)")
        if tx_bytes[pos + 1] != 1: raise VerifyError("malformed transaction (SegWit flag must be 1)")
        segwit = True; pos += 2
    n_in = varint()
    if n_in == 0: raise VerifyError("malformed transaction (no inputs)")
    for _ in range(n_in):
        take(32); take(4); take(varint()); take(4)
    payloads = []
    n_out = varint()
    if n_out == 0: raise VerifyError("malformed transaction (no outputs)")
    for _ in range(n_out):
        take(8); slen = varint(); script = take(slen)
        if script and script[0] == 0x6A:
            payloads.append(unwrap_class_c(script))
    if segwit:
        for _ in range(n_in):
            for _item in range(varint()):
                take(varint())
    take(4)
    if pos != len(tx_bytes): raise VerifyError("malformed transaction (trailing bytes)")
    if not payloads:
        raise VerifyError("anchor bytes not in transaction (no OP_RETURN output)")
    return payloads

def _verify_published(snapshot, leaves):
    if "published_comparison" not in snapshot: return
    pc = snapshot.get("published_comparison")
    if not isinstance(pc, list): raise VerifyError("published_comparison must be a list")
    by_chain = {x["chain"]: x for x in leaves if x.get("leaf_type") == "chain_supply"}
    seen = set(); order = []
    for e in pc:
        if not isinstance(e, dict) or set(e.keys()) != {"chain","chain_total_supply_base_units","published_total_supply_base_units","difference_base_units","published_source_url","published_retrieved_at","label"}:
            raise VerifyError("published_comparison entry has unexpected/missing fields")
        for n in ("chain","chain_total_supply_base_units","published_total_supply_base_units","difference_base_units","published_source_url","published_retrieved_at","label"): _check_field(e, n)
        if e["chain"]["source"] != "input" or e["published_total_supply_base_units"]["source"] != "tether-published" or e["difference_base_units"]["source"] != "tether-published" or e["published_source_url"]["source"] != "tether-published" or e["published_retrieved_at"]["source"] != "tether-published" or e["label"]["source"] != "input":
            raise VerifyError("published_comparison source labels invalid")
        chain = e["chain"]["value"]; order.append(chain)
        if chain not in by_chain or chain in seen: raise VerifyError(f"published_comparison unknown/duplicate chain {chain!r}")
        seen.add(chain)
        # Chain provenance requires a corresponding READ leaf pinned to a block.
        leaf_for_chain = by_chain[chain]
        is_read = isinstance(leaf_for_chain.get("read_status"), dict) and leaf_for_chain["read_status"].get("value") == "READ"
        expected_chain_source = "chain" if is_read else "input"
        if e["chain_total_supply_base_units"]["source"] == "chain" and not is_read:
            raise VerifyError(f"published_comparison claims chain provenance for {chain} without a corresponding READ leaf")
        if e["chain_total_supply_base_units"]["source"] != expected_chain_source:
            raise VerifyError(f"published_comparison chain_total source for {chain} must be {expected_chain_source!r} (leaf is {'READ' if is_read else 'NOT READ'})")
        leaf_total = by_chain[chain]["total_supply_base_units"]["value"]
        if e["chain_total_supply_base_units"]["value"] != leaf_total: raise VerifyError(f"published_comparison chain_total mismatch for {chain}")
        pub = e["published_total_supply_base_units"]["value"]
        if pub is not None:
            if not isinstance(pub, str): raise VerifyError("published total must be decimal string or null")
            parse_amount(pub, "published total")
        diff = e["difference_base_units"]["value"]
        expected = None if (leaf_total is None or pub is None) else str(int(leaf_total) - int(pub))
        if diff != expected: raise VerifyError(f"published_comparison difference mismatch for {chain}: {diff!r} != {expected!r}")
        label = e["label"]["value"]
        if expected is None:
            if label != "not-comparable": raise VerifyError(f"published_comparison label must be not-comparable for {chain}")
        elif expected == "0":
            if label != "match": raise VerifyError(f"published_comparison label must be match for {chain}")
        else:
            if not isinstance(label, str) or not label or label in ("match", "not-comparable"): raise VerifyError(f"published_comparison label invalid for non-zero difference on {chain}")
    if order != sorted(order): raise VerifyError("published_comparison not ordered by chain")

def _is_valid_block_hash(v):
    if not isinstance(v, str): return False
    h = v[2:] if v.lower().startswith("0x") else v
    return len(h) == 64 and all(c in "0123456789abcdefABCDEF" for c in h)

def verify_snapshot(snapshot, raw_by_ref: dict, attestation=None, anchor_bytes=None, tx_bytes=None, now_unix=None):
    if not isinstance(snapshot, dict): raise VerifyError("snapshot must be a JSON object")
    if not isinstance(raw_by_ref, dict): raise VerifyError("raw responses must be a JSON object")
    if attestation is not None and not isinstance(attestation, dict): raise VerifyError("attestation must be a JSON object")
    if snapshot.get("format") != FORMAT: raise VerifyError("snapshot format mismatch")
    leaves = snapshot.get("leaves")
    if not isinstance(leaves, list) or not leaves: raise VerifyError("snapshot has no leaves")
    chains = [x.get("chain") for x in leaves]
    if chains != sorted(chains): raise VerifyError("leaves not ordered by chain name")
    if snapshot.get("chains") != chains: raise VerifyError("snapshot chains header does not match leaves (leaf added/removed?)")
    if len(set(chains)) != len(chains): raise VerifyError("duplicate chain leaf")
    btc_leaves = [x for x in leaves if x.get("leaf_type") == "btc_address_balance"]
    if len(btc_leaves) > 1: raise VerifyError("more than one btc_address_balance leaf")
    if btc_leaves and btc_leaves[0].get("chain") != "bitcoin": raise VerifyError("btc_address_balance leaf must have chain 'bitcoin'")
    _supply_chains = [x.get("chain") for x in leaves if x.get("leaf_type") != "btc_address_balance"]
    if _supply_chains != CHAINS: raise VerifyError(f"chains must equal expected chain set {CHAINS} plus optional bitcoin leaf (chain dropped or unknown chain added)")
    for leaf in leaves:
        if not isinstance(leaf, dict): raise VerifyError("leaf not an object")
        if leaf.get("leaf_type") not in LEAF_TYPES: raise VerifyError(f"unknown leaf_type {leaf.get('leaf_type')}")
        if leaf.get("leaf_type") == "btc_address_balance":
            verify_btc_leaf(leaf, raw_by_ref)
            continue
        if leaf.get("chain") not in CHAINS: raise VerifyError(f"unknown chain {leaf.get('chain')!r}")
        _allowed_common = {"leaf_type","chain","read_status","block_height","block_hash","total_supply_base_units","raw_response_ref","endpoint"}
        _is_read = isinstance(leaf.get("read_status"), dict) and leaf["read_status"].get("value") == "READ"
        _allowed = set(_allowed_common)
        if _is_read:
            _allowed |= {"synthetic_fixture"}
            if leaf.get("chain") in ("ethereum","tron"): _allowed |= {"block_time_unix","contract"}
            if leaf.get("chain") == "omni": _allowed |= {"property_id"}
            _allowed |= {"treasury"}
        else:
            if leaf.get("chain") == "omni": _allowed |= {"property_id"}
        if set(leaf.keys()) - _allowed: raise VerifyError(f"{leaf.get('chain')}: unexpected leaf fields {sorted(set(leaf.keys()) - _allowed)}")
        if _is_read and not (_allowed - {"treasury", "block_time_unix"}).issubset(set(leaf.keys())): raise VerifyError(f"{leaf.get('chain')}: READ leaf missing fields {sorted((_allowed - {'treasury','block_time_unix'}) - set(leaf.keys()))}")
        for name in ("read_status", "block_height", "block_hash", "total_supply_base_units", "raw_response_ref", "endpoint"):
            _check_field(leaf, name)
        # amounts must be decimal strings or null, never floats/ints-in-json (checked via type)
        for name in ("total_supply_base_units",):
            v = leaf[name]["value"]
            if v is not None:
                if not isinstance(v, str): raise VerifyError(f"{leaf['chain']} {name} must be decimal string")
                parse_amount(v, name)
        bh = leaf["block_height"]["value"]
        if bh is not None and (isinstance(bh, bool) or not isinstance(bh, int)): raise VerifyError("block_height must be int or null")
        # chain-labelled values must match saved raw response
        if leaf["read_status"]["value"] == "READ":
            if not _is_valid_block_hash(leaf["block_hash"]["value"]): raise VerifyError(f"{leaf['chain']}: READ block_hash must be a valid 32-byte hex hash")
            if isinstance(bh, bool) or not isinstance(bh, int) or bh < 0: raise VerifyError(f"{leaf['chain']}: READ block_height must be a non-negative int")
            if leaf["read_status"]["source"] != "chain": raise VerifyError(f"{leaf['chain']}: READ read_status must be labelled chain")
            ref = leaf["raw_response_ref"]["value"]
            raw = raw_by_ref.get(ref)
            if raw is None: raise VerifyError(f"{leaf['chain']}: saved raw response {ref} missing")
            parsed = PARSERS[leaf["chain"]](raw)
            # Provenance: raw must carry _meta with source exactly "chain".
            meta = raw.get("_meta") if isinstance(raw, dict) else None
            if not isinstance(meta, dict): raise VerifyError(f"{leaf['chain']}: raw response missing _meta provenance")
            if meta.get("source") != "chain": raise VerifyError(f"{leaf['chain']}: raw _meta.source is {meta.get('source')!r}, not 'chain' (unconfirmed/user input must not be labelled chain)")
            if meta.get("height") != parsed["block_height"]: raise VerifyError(f"{leaf['chain']}: raw _meta height does not match raw block height")
            if meta.get("hash") != parsed["block_hash"]: raise VerifyError(f"{leaf['chain']}: raw _meta hash does not match raw block hash (block hash not matching height)")
            if "endpoint" in meta and leaf["endpoint"]["value"] != meta["endpoint"]: raise VerifyError(f"{leaf['chain']}: leaf endpoint does not match raw _meta endpoint")
            # Synthetic flag must agree with raw data.
            syn = leaf.get("synthetic_fixture")
            if not isinstance(syn, dict) or syn.get("source") != "input" or "value" not in syn:
                raise VerifyError(f"{leaf['chain']}: READ leaf missing synthetic_fixture label")
            if bool(syn["value"]) != bool(meta.get("synthetic", False)):
                raise VerifyError(f"{leaf['chain']}: synthetic flag disagrees with raw data (leaf {syn['value']!r} vs raw synthetic {meta.get('synthetic')!r})")
            if leaf["block_height"]["source"] != "chain" or leaf["block_hash"]["source"] != "chain" or leaf["total_supply_base_units"]["source"] != "chain":
                raise VerifyError(f"{leaf['chain']}: READ leaf fields must be labelled chain")
            if leaf["endpoint"]["source"] != "input" or leaf["raw_response_ref"]["source"] != "input":
                raise VerifyError(f"{leaf['chain']}: endpoint/raw_response_ref must be labelled input, not chain")
            if parsed["block_height"] != bh: raise VerifyError(f"{leaf['chain']}: block height mismatch vs raw (leaf {bh} != raw {parsed['block_height']})")
            if parsed["block_hash"] != leaf["block_hash"]["value"]: raise VerifyError(f"{leaf['chain']}: block hash mismatch vs raw")
            if parsed["total_supply_base_units"] != leaf["total_supply_base_units"]["value"]:
                raise VerifyError(f"{leaf['chain']}: chain-labelled total supply does not match saved raw chain response (tether-published figure in chain field?)")
            # block_time / contract / property_id against recorded raw data
            if parsed.get("block_time") is not None:
                if "block_time_unix" not in leaf: raise VerifyError(f"{leaf['chain']}: READ leaf missing block_time_unix")
                _check_field(leaf, "block_time_unix")
                if leaf["block_time_unix"]["source"] != "chain" or leaf["block_time_unix"]["value"] != parsed["block_time"]: raise VerifyError(f"{leaf['chain']}: block_time_unix mismatch vs raw")
            elif "block_time_unix" in leaf: raise VerifyError(f"{leaf['chain']}: unexpected block_time_unix")
            if leaf["chain"] == "ethereum":
                _check_field(leaf, "contract")
                if leaf["contract"]["value"] != ETH_USDT or leaf["contract"]["source"] != "input": raise VerifyError("ethereum contract mismatch vs recorded USDT contract")
            elif leaf["chain"] == "tron":
                _check_field(leaf, "contract")
                if leaf["contract"]["value"] != TRON_USDT or leaf["contract"]["source"] != "input": raise VerifyError("tron contract mismatch vs recorded USDT contract")
            elif leaf["chain"] == "omni":
                _check_field(leaf, "property_id")
                if leaf["property_id"]["value"] != OMNI_PROPERTY or leaf["property_id"]["source"] != "input": raise VerifyError("omni property_id must be 31")
            # Treasury: recompute every balance and derived value from saved raw data.
            if "treasury" in leaf:
                treas = leaf["treasury"]
                if not isinstance(treas, dict): raise VerifyError(f"{leaf['chain']}: treasury not an object")
                for fname in ("source", "treasury_total_base_units", "authorized_minus_treasury_base_units"):
                    _check_field(treas, fname)
                if treas["source"]["source"] != "input": raise VerifyError(f"{leaf['chain']}: treasury source must be labelled input")
                if treas["treasury_total_base_units"]["source"] != "chain" or treas["authorized_minus_treasury_base_units"]["source"] != "chain":
                    raise VerifyError(f"{leaf['chain']}: treasury derived totals must be labelled chain")
                entries = treas.get("addresses")
                if not isinstance(entries, list) or not entries: raise VerifyError(f"{leaf['chain']}: treasury addresses missing")
                addrs, seen = [], set()
                for e in entries:
                    _check_field(e, "address"); _check_field(e, "balance_base_units")
                    if e["address"]["source"] != "input": raise VerifyError(f"{leaf['chain']}: treasury address must be labelled input")
                    if e["balance_base_units"]["source"] != "chain": raise VerifyError(f"{leaf['chain']}: treasury balance must be labelled chain")
                    validate_address(leaf["chain"], e["address"]["value"])
                    key = normalize_address(leaf["chain"], e["address"]["value"])
                    if key in seen: raise VerifyError(f"{leaf['chain']}: duplicate treasury address {e['address']['value']}")
                    seen.add(key); addrs.append(e["address"]["value"])
                recomputed = parse_treasury_balances(leaf["chain"], raw, addrs)
                total_t = 0
                for e in entries:
                    addr = e["address"]["value"]
                    if recomputed.get(addr) != e["balance_base_units"]["value"]:
                        raise VerifyError(f"{leaf['chain']}: treasury balance for {addr} does not match saved raw chain response (altered/user-supplied balance?)")
                    total_t += parse_amount(e["balance_base_units"]["value"], "treasury balance")
                supply = parse_amount(parsed["total_supply_base_units"])
                if total_t > supply: raise VerifyError(f"{leaf['chain']}: treasury total exceeds total supply")
                if treas["treasury_total_base_units"]["value"] != str(total_t): raise VerifyError(f"{leaf['chain']}: treasury total does not match recomputed balances")
                if treas["authorized_minus_treasury_base_units"]["value"] != str(supply - total_t): raise VerifyError(f"{leaf['chain']}: authorized_minus_treasury does not match recomputed value")
        elif leaf["read_status"]["value"] == "NOT READ":
            if "treasury" in leaf: raise VerifyError(f"{leaf['chain']}: NOT READ leaf must not carry treasury balances labelled chain")
            if leaf["total_supply_base_units"]["value"] is not None: raise VerifyError(f"{leaf['chain']}: NOT READ leaf must have null total")
            if leaf["block_height"]["value"] is not None: raise VerifyError(f"{leaf['chain']}: NOT READ leaf must have null block_height")
            if leaf["block_hash"]["value"] is not None: raise VerifyError(f"{leaf['chain']}: NOT READ leaf must have null block_hash")
            if leaf["raw_response_ref"]["value"] is not None: raise VerifyError(f"{leaf['chain']}: NOT READ leaf must have null raw_response_ref")
            if leaf["chain"] == "omni":
                _check_field(leaf, "property_id")
                if leaf["property_id"]["value"] != OMNI_PROPERTY or leaf["property_id"]["source"] != "input": raise VerifyError("omni NOT READ property_id must be 31")
            for name in ("read_status", "block_height", "block_hash", "total_supply_base_units", "endpoint", "raw_response_ref"):
                if leaf[name]["source"] != "input": raise VerifyError(f"{leaf['chain']}: NOT READ field {name} must be labelled input, not chain")
        else:
            raise VerifyError(f"{leaf['chain']}: read_status must be READ or NOT READ")
    if merkle_root(leaves) != snapshot.get("merkle_root"): raise VerifyError("Merkle root mismatch (leaf tampered/added/removed?)")
    _verify_published(snapshot, leaves)
    effective_now = _effective_now(now_unix)
    digest = None; decoded_anchor = None; expected_anchor = None
    if anchor_bytes is not None:
        decoded_anchor = decode_mcpr1(bytes(anchor_bytes), now_unix=effective_now)
    if attestation is not None:
        _require_hex32(attestation.get("attestation_digest"), "attestation_digest")
        if not _hex_bytes_ok(attestation.get("issuer_sig"), 64) or not _hex_bytes_ok(attestation.get("auditor_sig"), 64): raise VerifyError("attestation signatures must be exact 64-byte hex")
        digest = verify_attestation(attestation, canonical_bytes(snapshot), now_unix=effective_now)
        # Always recompute the expected MCPR1; never trust supplied anchor bytes.
        expected_anchor = _check_attestation_anchor_fields(attestation, digest)
        if anchor_bytes is not None and bytes(anchor_bytes) != expected_anchor:
            raise VerifyError("anchor bytes mismatch vs recomputed MCPR1 from attestation")
    if tx_bytes is not None:
        payloads = _parse_tx_anchor_payloads(bytes(tx_bytes))
        for _p in payloads: decode_mcpr1(_p, now_unix=effective_now)
        _bound = expected_anchor if expected_anchor is not None else (bytes(anchor_bytes) if anchor_bytes is not None else None)
        if _bound is not None:
            for _p in payloads:
                if _p != _bound: raise VerifyError("transaction MCPR1 payload mismatch vs attestation/anchor (tx not bound to attestation)")
    return True

# ---------------------------------------------------------------- IO helpers
def load_json_strict(path):
    with open(path, "r", encoding="utf-8") as fh:
        obj = _reject_floats(fh.read())
    if not isinstance(obj, dict):
        raise VerifyError(f"{path}: JSON root must be an object, got {type(obj).__name__}")
    return obj

def write_canonical(path, obj):
    data = canonical_bytes(obj)
    with open(path, "wb") as fh: fh.write(data)
    return data

def write_sha256sums(outdir, filenames):
    lines = []
    for name in sorted(filenames):
        with open(os.path.join(outdir, name), "rb") as fh: data = fh.read()
        lines.append(f"{sha256_hex(data)}  {name}\n")
    with open(os.path.join(outdir, "SHA256SUMS"), "w", encoding="utf-8", newline="\n") as fh:
        fh.writelines(lines)

# ---------------------------------------------------------------- CLI
def _btc_entries_from_args(args):
    try:
        return btc.load_address_input(load_json_strict(args.btc_addresses))
    except btc.BtcError as exc:
        raise VerifyError(str(exc)) from exc

def _add_btc_leaf(args, leaves, raw_files, rawdir):
    """Append the optional btc leaf; returns nothing. Fixture mode
    reads fixtures/bitcoin_raw.json; live mode reads the chosen source."""
    address_source, entries = _btc_entries_from_args(args)
    source_type = args.btc_source_type
    if getattr(args, "btc_endpoint", None):
        try:
            btc.validate_endpoint(args.btc_endpoint, "--btc-endpoint")
        except btc.BtcError as exc:
            raise VerifyError(str(exc)) from exc
    if args.fixtures:
        fpath = os.path.join(args.fixtures, "bitcoin_raw.json")
        if not os.path.exists(fpath):
            raise VerifyError("--btc-addresses given but fixtures/bitcoin_raw.json is missing")
        raw = load_json_strict(fpath)
        meta = raw.get("_meta") or {}
        endpoint = args.btc_endpoint or meta.get("endpoint")
        if meta.get("source_type"):
            source_type = meta["source_type"]
        write_canonical(os.path.join(rawdir, "bitcoin_raw.json"), raw)
        raw_files.append("raw/bitcoin_raw.json")
        leaves.append(build_btc_leaf(address_source, entries, raw, "bitcoin_raw.json",
                                     endpoint, source_type, synthetic=bool(meta.get("synthetic"))))
        return
    endpoint = args.btc_endpoint or (btc.DEFAULT_EXPLORER_ENDPOINT if source_type == btc.SOURCE_EXPLORER else None)
    if not endpoint:
        raise VerifyError("--btc-endpoint is required for a bitcoin-node-rpc read")
    try:
        user, password = btc.rpc_credentials(args.btc_rpc_user_env, args.btc_rpc_pass_env)
        raw, parsed = btc.read_btc(endpoint, source_type, entries, user=user, password=password)
    except btc.BtcError as exc:
        raise VerifyError(str(exc)) from exc
    raw = dict(raw, _meta={"endpoint": endpoint, "height": parsed["block_height"],
                           "hash": parsed["block_hash"], "source_type": source_type,
                           "source": BTC_SOURCE_LABELS[source_type], "synthetic": False})
    write_canonical(os.path.join(rawdir, "bitcoin_raw.json"), raw)
    raw_files.append("raw/bitcoin_raw.json")
    leaves.append(build_btc_leaf(address_source, entries, raw, "bitcoin_raw.json",
                                 endpoint, source_type))

def cmd_snapshot(args):
    outdir = args.out; os.makedirs(outdir, exist_ok=True)
    rawdir = os.path.join(outdir, "raw"); os.makedirs(rawdir, exist_ok=True)
    leaves, raw_files = [], []
    published = load_json_strict(args.published) if args.published else None
    treasury_all = load_json_strict(args.treasury) if args.treasury else {}
    if args.fixtures:
        for chain in CHAINS:
            fpath = os.path.join(args.fixtures, f"{chain}_raw.json")
            if os.path.exists(fpath):
                raw = load_json_strict(fpath)
                meta = raw.get("_meta") or {}
                synthetic = bool(meta.get("synthetic"))
                rawname = f"{chain}_raw.json"
                write_canonical(os.path.join(rawdir, rawname), raw); raw_files.append(f"raw/{rawname}")
                leaves.append(build_leaf(chain, raw, rawname, meta.get("endpoint", "fixture"), synthetic=synthetic,
                                         treasury=treasury_all.get(chain)))
            else:
                if treasury_all.get(chain):
                    raise VerifyError(f"{chain}: treasury input supplied but chain is NOT READ in fixture mode; treasury balances cannot be labelled chain")
                leaves.append(build_leaf(chain, None, None, None))
    else:
        # live reads: every chain-labelled value, treasury balances included, is
        # read from chain and the raw responses are saved with the snapshot.
        eth_ep, tron_ep = args.eth_endpoint, args.tron_endpoint
        _eth_addrs = validate_treasury_input("ethereum", treasury_all["ethereum"])["addresses"] if treasury_all.get("ethereum") else None
        raw, parsed = read_with_treasury("ethereum", eth_ep, _eth_addrs)
        write_canonical(os.path.join(rawdir, "ethereum_raw.json"),
            dict(raw, _meta={"endpoint": eth_ep, "height": parsed["block_height"], "hash": parsed["block_hash"], "source": "chain", "synthetic": False}))
        raw_files.append("raw/ethereum_raw.json")
        leaves.append(build_leaf("ethereum", raw, "ethereum_raw.json", eth_ep, treasury=treasury_all.get("ethereum")))
        _tron_addrs = validate_treasury_input("tron", treasury_all["tron"])["addresses"] if treasury_all.get("tron") else None
        raw, parsed = read_with_treasury("tron", tron_ep, _tron_addrs)
        write_canonical(os.path.join(rawdir, "tron_raw.json"),
            dict(raw, _meta={"endpoint": tron_ep, "height": parsed["block_height"], "hash": parsed["block_hash"], "source": "chain", "synthetic": False}))
        raw_files.append("raw/tron_raw.json")
        leaves.append(build_leaf("tron", raw, "tron_raw.json", tron_ep, treasury=treasury_all.get("tron")))
        if args.omni_endpoint:
            _omni_addrs = validate_treasury_input("omni", treasury_all["omni"])["addresses"] if treasury_all.get("omni") else None
            raw, parsed = read_with_treasury("omni", args.omni_endpoint, _omni_addrs)
            write_canonical(os.path.join(rawdir, "omni_raw.json"),
                dict(raw, _meta={"endpoint": args.omni_endpoint, "height": parsed["block_height"], "hash": parsed["block_hash"], "source": "chain", "synthetic": False}))
            raw_files.append("raw/omni_raw.json")
            leaves.append(build_leaf("omni", raw, "omni_raw.json", args.omni_endpoint, treasury=treasury_all.get("omni")))
        else:
            if treasury_all.get("omni"):
                raise VerifyError("omni: treasury input supplied but Omni is NOT READ (no --omni-endpoint); treasury balances cannot be labelled chain")
            leaves.append(build_leaf("omni", None, None, None))
    if getattr(args, "btc_addresses", None):
        _add_btc_leaf(args, leaves, raw_files, rawdir)
    snap = build_snapshot(leaves, published)
    write_canonical(os.path.join(outdir, "snapshot.json"), snap)
    write_sha256sums(outdir, ["snapshot.json"] + raw_files)
    print(f"snapshot written to {outdir} merkle_root={snap['merkle_root']}")
    return 0

def cmd_anchor(args):
    with open(args.snapshot, "rb") as fh: snap_bytes = fh.read()
    # keys via env var names to avoid shell history; never printed
    def secret_from(spec):
        if spec.startswith("env:"):
            v = os.environ.get(spec[4:]);
            if not v: raise VerifyError(f"env var {spec[4:]} not set")
            return int(v, 16) if all(c in "0123456789abcdefABCDEF" for c in v.strip()) else int(v)
        if spec.startswith("file:"):
            with open(spec[5:], encoding="utf-8") as fh: return int(fh.read().strip(), 16)
        raise VerifyError("key spec must be env:VAR or file:PATH (never commit keys)")
    att = make_attestation(snap_bytes, secret_from(args.issuer_key), secret_from(args.auditor_key),
                           epoch=args.epoch, timestamp_unix=args.timestamp, expiry_unix=args.expiry)
    outdir = args.out; os.makedirs(outdir, exist_ok=True)
    write_canonical(os.path.join(outdir, "attestation.json"), att)
    with open(os.path.join(outdir, "anchor_payload.hex"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(att["mcpr1_anchor_hex"] + "\n")
    with open(os.path.join(outdir, "anchor_class_c_script.hex"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(att["mcpr1_class_c_script_hex"] + "\n")
    print("unsigned anchor payload written (NOT broadcast); Signet anchoring is NOT DONE")
    print(f"report_sha256={att['report_sha256']} attestation_digest={att['attestation_digest']}")
    return 0

def _load_bundle(snapshot_path):
    snap = load_json_strict(snapshot_path)
    base = os.path.dirname(os.path.abspath(snapshot_path))
    raw_by_ref = {}
    for leaf in snap.get("leaves", []):
        ref = (leaf.get("raw_response_ref") or {}).get("value")
        if ref is not None:
            if not isinstance(ref, str) or not ref or ref in (".", "..") or ".." in ref.replace("\\", "/").split("/") or "/" in ref or "\\" in ref or os.path.isabs(ref) or os.path.splitdrive(ref)[0]:
                raise VerifyError(f"raw_response_ref must be a bare basename (no .., separators or absolute paths): {ref!r}")
            cand = os.path.join(base, "raw", ref)
            if os.path.exists(cand):
                raw_by_ref[ref] = load_json_strict(cand)
    return snap, raw_by_ref, base

def cmd_verify(args):
    snap, raw_by_ref, base = _load_bundle(args.snapshot)
    with open(args.snapshot, "rb") as fh: snap_bytes = fh.read()
    # snapshot bytes must be canonical for report_sha256 binding
    if canonical_bytes(snap) != snap_bytes:
        raise VerifyError("snapshot file is not canonical JSON")
    att = load_json_strict(args.attestation) if args.attestation else None
    def _hex_file(path):
        with open(path, encoding="utf-8") as fh: text = fh.read().strip()
        return _decode_hex_field(text, path)
    anchor = None
    if args.anchor:
        anchor = _hex_file(args.anchor)
    elif att and att.get("mcpr1_anchor_hex") is not None:
        anchor = _decode_hex_field(att["mcpr1_anchor_hex"], "mcpr1_anchor_hex")
    tx = _hex_file(args.tx) if args.tx else None
    verify_snapshot(snap, raw_by_ref, att, anchor, tx)
    if args.refetch:
        endpoints = {}
        if args.eth_endpoint: endpoints["ethereum"] = args.eth_endpoint
        if args.tron_endpoint: endpoints["tron"] = args.tron_endpoint
        if args.omni_endpoint: endpoints["omni"] = args.omni_endpoint
        for leaf in snap["leaves"]:
            if leaf.get("leaf_type") == "btc_address_balance":
                source_type = leaf["btc_source_type"]["value"]
                endpoint = args.btc_endpoint or leaf["endpoint"]["value"]
                if getattr(args, "btc_source_type", None) and args.btc_source_type != source_type:
                    raise VerifyError("--refetch bitcoin: --btc-source-type does not match leaf source type")
                try:
                    entries = [btc.decode_address(x["address"]["value"]) for x in leaf["addresses"]]
                    entries = sorted(entries, key=lambda e: e["address"])
                    user, password = btc.rpc_credentials(args.btc_rpc_user_env, args.btc_rpc_pass_env)
                    parsed = btc.refetch_btc(endpoint, source_type, entries,
                                              leaf["block_height"]["value"], leaf["block_hash"]["value"],
                                              user=user, password=password)
                except btc.BtcError as exc:
                    raise VerifyError(str(exc)) from exc
                for item in leaf["addresses"]:
                    if str(parsed["balances"][item["address"]["value"]]) != item["balance_satoshis"]["value"]:
                        raise VerifyError(f"--refetch bitcoin: balance mismatch for {item['address']['value']}")
                if str(parsed["total_balance_satoshis"]) != leaf["total_balance_satoshis"]["value"]:
                    raise VerifyError("--refetch bitcoin: total balance mismatch")
            else:
                refetch_leaf(leaf, endpoints)
        print("refetch check passed (public endpoint trusted for what it returns unless you run your own node)")
    print("VERIFY OK merkle_root=" + snap["merkle_root"])
    return 0

def main(argv=None):
    p = argparse.ArgumentParser(description="USDT liabilities snapshot / Merkle / MCPR1 anchor / verify (NOT an audit)")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("snapshot"); s.add_argument("--out", required=True)
    s.add_argument("--fixtures"); s.add_argument("--eth-endpoint", default=DEFAULT_ETH_ENDPOINT)
    s.add_argument("--tron-endpoint", default=DEFAULT_TRON_ENDPOINT); s.add_argument("--omni-endpoint")
    s.add_argument("--treasury"); s.add_argument("--published")
    s.add_argument("--btc-addresses", help='JSON {"source": str, "addresses": [..]} (user-supplied list)')
    s.add_argument("--btc-source-type", choices=sorted(btc.SOURCE_TYPES), default=btc.SOURCE_EXPLORER)
    s.add_argument("--btc-endpoint", help="BTC node RPC URL or explorer API base (configurable, no API key)")
    s.add_argument("--btc-rpc-user-env"); s.add_argument("--btc-rpc-pass-env")
    s.set_defaults(fn=cmd_snapshot)
    a = sub.add_parser("anchor"); a.add_argument("--snapshot", required=True); a.add_argument("--out", required=True)
    a.add_argument("--issuer-key", required=True, help="env:VAR or file:PATH (hex secret, never committed)")
    a.add_argument("--auditor-key", required=True, help="env:VAR or file:PATH (distinct from issuer)")
    a.add_argument("--epoch", type=int, default=1); a.add_argument("--timestamp", type=int, default=1767225600)
    a.add_argument("--expiry", type=int, default=1893456000); a.set_defaults(fn=cmd_anchor)
    v = sub.add_parser("verify"); v.add_argument("--snapshot", required=True); v.add_argument("--attestation")
    v.add_argument("--anchor"); v.add_argument("--tx"); v.add_argument("--refetch", action="store_true")
    v.add_argument("--eth-endpoint"); v.add_argument("--tron-endpoint"); v.add_argument("--omni-endpoint")
    v.add_argument("--btc-endpoint"); v.add_argument("--btc-source-type", choices=sorted(btc.SOURCE_TYPES))
    v.add_argument("--btc-rpc-user-env"); v.add_argument("--btc-rpc-pass-env")
    v.set_defaults(fn=cmd_verify)
    args = p.parse_args(argv)
    try:
        return args.fn(args)
    except (VerifyError, KeyError, ValueError, OSError, urllib.error.URLError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
