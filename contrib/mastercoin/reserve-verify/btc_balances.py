#!/usr/bin/env python3
"""BTC address balances for reserve verification (MB-140-b).

Isolated module: Bitcoin address decoding/validation, raw-response
parsing, and live readers. Python 3 standard library only.

This shows coins existed at the listed addresses at a block height.
It does NOT prove who controls those addresses (no signed messages;
out of scope), does NOT prove any address belongs to Tether, and is
NOT an audit. BTC amounts are kept separate from USDT totals and make
no solvency claim.

Source types (recorded exactly in the leaf and raw `_meta`):
- "bitcoin-node-rpc": the user's own Bitcoin node JSON-RPC
  (`getblockcount`/`getbestblockhash`/`getblockhash` + `scantxoutset`
  with `addr()` descriptors). Values from this source may be labelled
  "chain" by the caller.
- "explorer": a public explorer API (Esplora/mempool.space shape:
  integer-satoshi `chain_stats`) returning actual address data.
  Values from this source are explorer-derived data from a
  third party; they must be labelled "third-party-index", never
  presented as a read from the user's own node.

Both sources are tip-only: they read at the current tip, recheck the
tip afterwards, and retry a bounded number of times if it changed.
Neither can read an older height, so `verify --refetch` fails clearly
when the recorded height is no longer the tip.
"""
from __future__ import annotations

import hashlib
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from decimal import Decimal, DecimalException, InvalidOperation

MAX_ADDRESSES = 1000
SATOSHIS_PER_BTC = 100_000_000
MAX_SATOSHIS = 21_000_000 * SATOSHIS_PER_BTC
SOURCE_NODE = "bitcoin-node-rpc"
SOURCE_EXPLORER = "explorer"
SOURCE_TYPES = {SOURCE_NODE, SOURCE_EXPLORER}
DEFAULT_EXPLORER_ENDPOINT = "https://mempool.space/api"
MAX_TIP_RETRIES = 3


class BtcError(ValueError):
    pass


# ---------------------------------------------------------------- amounts
_ASCII_DIGITS = "0123456789"
_HEX_DIGITS = "0123456789abcdefABCDEF"
MAX_BTC_WHOLE = 21_000_000


def _is_valid_block_hash(value):
    """Strict 64-char ASCII hex block hash (no whitespace, no 0x prefix)."""
    return (isinstance(value, str) and len(value) == 64
            and all(c in _HEX_DIGITS for c in value))


def validate_endpoint(endpoint, field="btc endpoint"):
    """Reject endpoints carrying URL userinfo (credentials in URL)."""
    if not isinstance(endpoint, str) or not endpoint.strip():
        raise BtcError(f"{field}: endpoint must be a non-empty string")
    parsed = urllib.parse.urlparse(endpoint)
    if parsed.username is not None or parsed.password is not None:
        raise BtcError(f"{field}: URL userinfo is not allowed; pass RPC credentials via environment variables")
    return endpoint


def _is_canonical_int_str(s):
    return (bool(s) and all(c in _ASCII_DIGITS for c in s)
            and (s == "0" or not s.startswith("0")))


def parse_satoshis(value, field="balance_satoshis"):
    """Return int satoshis. Reject bools, floats, negatives, overflow.

    Strings must be strict ASCII canonical decimal integers (no sign,
    no whitespace, no leading zeros except "0" itself, no non-ASCII
    digits). The length bound is checked before any int conversion.
    """
    if isinstance(value, bool) or isinstance(value, float):
        raise BtcError(f"{field}: float/bool amount rejected: {value!r}")
    if isinstance(value, Decimal):
        raise BtcError(f"{field}: non-integer amount rejected: {value!r}")
    if isinstance(value, int):
        result = value
        if result < 0:
            raise BtcError(f"{field}: negative amount")
        if result > MAX_SATOSHIS:
            raise BtcError(f"{field}: amount exceeds 21,000,000 BTC in satoshis")
        return result
    if isinstance(value, str):
        if not _is_canonical_int_str(value):
            raise BtcError(f"{field}: non-integer amount rejected: {value!r}")
        if len(value) > len(str(MAX_SATOSHIS)):
            raise BtcError(f"{field}: amount exceeds 21,000,000 BTC in satoshis")
        result = int(value)
        if result > MAX_SATOSHIS:
            raise BtcError(f"{field}: amount exceeds 21,000,000 BTC in satoshis")
        return result
    raise BtcError(f"{field}: non-integer amount rejected: {value!r}")


def _decimal_to_satoshis(dec, field, original):
    try:
        if dec.is_nan() or dec.is_infinite():
            raise BtcError(f"{field}: invalid BTC decimal {original!r}")
        if dec.is_signed():
            raise BtcError(f"{field}: invalid BTC decimal {original!r}")
        if dec > MAX_BTC_WHOLE:
            raise BtcError(f"{field}: amount exceeds 21,000,000 BTC in satoshis")
        sign, digits, exponent = dec.as_tuple()
        if sign:
            raise BtcError(f"{field}: invalid BTC decimal {original!r}")
        if exponent < -8:
            extra = -exponent - 8
            if any(digits):
                if extra >= len(digits) or any(d != 0 for d in digits[len(digits) - extra:]):
                    raise BtcError(f"{field}: BTC decimal has more than 8 decimal places: {original!r}")
        sats_dec = dec * SATOSHIS_PER_BTC
        if sats_dec != sats_dec.to_integral_value():
            raise BtcError(f"{field}: BTC decimal has more than 8 decimal places: {original!r}")
        if sats_dec > MAX_SATOSHIS:
            raise BtcError(f"{field}: amount exceeds 21,000,000 BTC in satoshis")
        return int(sats_dec)
    except BtcError:
        raise
    except (DecimalException, InvalidOperation, ValueError, ArithmeticError, OverflowError) as exc:
        raise BtcError(f"{field}: invalid BTC decimal {original!r}") from exc


def parse_btc_decimal_to_satoshis(value, field="amount"):
    """Parse a BTC decimal (string, as stored; JSON floats never reach
    here because the snapshot loader rejects them) to satoshis.

    Strings must be strict ASCII canonical decimals: an integer part
    that is "0" or has no leading zero, optionally followed by "."
    and 1-8 ASCII digits. Signs, exponents, whitespace and non-ASCII
    digits are rejected. Bounds are checked before int conversion.
    """
    if isinstance(value, bool) or isinstance(value, float):
        raise BtcError(f"{field}: float/bool amount rejected: {value!r}")
    if isinstance(value, int):
        if value < 0 or value > MAX_BTC_WHOLE:
            raise BtcError(f"{field}: amount exceeds 21,000,000 BTC in satoshis"
                           if value > MAX_BTC_WHOLE else f"{field}: invalid BTC decimal {value!r}")
        return value * SATOSHIS_PER_BTC
    if isinstance(value, Decimal):
        return _decimal_to_satoshis(value, field, value)
    if isinstance(value, str):
        whole, dot, frac = value.partition(".")
        if value.count(".") > 1 or not _is_canonical_int_str(whole):
            raise BtcError(f"{field}: invalid BTC decimal {value!r}")
        if dot and (not (1 <= len(frac) <= 8) or not all(c in _ASCII_DIGITS for c in frac)):
            raise BtcError(f"{field}: invalid BTC decimal {value!r}")
        if len(whole) > 8:
            raise BtcError(f"{field}: amount exceeds 21,000,000 BTC in satoshis")
        whole_int = int(whole)
        if whole_int > MAX_BTC_WHOLE:
            raise BtcError(f"{field}: amount exceeds 21,000,000 BTC in satoshis")
        frac_int = int((frac + "0" * 8)[:8]) if frac else 0
        result = whole_int * SATOSHIS_PER_BTC + frac_int
        if result > MAX_SATOSHIS:
            raise BtcError(f"{field}: amount exceeds 21,000,000 BTC in satoshis")
        return result
    raise BtcError(f"{field}: invalid BTC amount {value!r}")


# ---------------------------------------------------------------- base58check
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {c: i for i, c in enumerate(_B58)}


def _sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _b58decode(text: str) -> bytes:
    num = 0
    for ch in text:
        if ch not in _B58_INDEX:
            raise BtcError(f"invalid base58 character {ch!r}")
        num = num * 58 + _B58_INDEX[ch]
    body = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    pad = len(text) - len(text.lstrip("1"))
    return b"\x00" * pad + body


def _b58encode(data: bytes) -> str:
    pad = len(data) - len(data.lstrip(b"\x00"))
    num = int.from_bytes(data, "big") if data.strip(b"\x00") else 0
    out = ""
    while num:
        num, rem = divmod(num, 58)
        out = _B58[rem] + out
    return "1" * pad + out


def _b58check_decode(text: str) -> bytes:
    raw = _b58decode(text)
    if len(raw) < 5:
        raise BtcError("base58check value too short")
    payload, checksum = raw[:-4], raw[-4:]
    if _sha256d(payload)[:4] != checksum:
        raise BtcError("base58check checksum mismatch")
    return payload


def _b58check_encode(payload: bytes) -> str:
    return _b58encode(payload + _sha256d(payload)[:4])


# ---------------------------------------------------------------- bech32 (BIP173/350)
_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_INDEX = {c: i for i, c in enumerate(_BECH32_CHARSET)}


def _bech32_polymod(values):
    chk = 1
    generators = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i, gen in enumerate(generators):
            if (top >> i) & 1:
                chk ^= gen
    return chk


def _bech32_hrp_expand(hrp):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _bech32_decode(text):
    """Return (hrp, data values without checksum, encoding)."""
    if any(ord(c) < 33 or ord(c) > 126 for c in text):
        raise BtcError("bech32: invalid character range")
    if text.lower() != text and text.upper() != text:
        raise BtcError("bech32: mixed case rejected")
    lowered = text.lower()
    pos = lowered.rfind("1")
    if pos < 1 or pos + 7 > len(lowered) or len(lowered) > 90:
        raise BtcError("bech32: invalid separator/length")
    hrp = lowered[:pos]
    try:
        data = [_BECH32_INDEX[c] for c in lowered[pos + 1:]]
    except KeyError as exc:
        raise BtcError(f"bech32: invalid data character {exc}") from exc
    polymod = _bech32_polymod(_bech32_hrp_expand(hrp) + data)
    if polymod == 1:
        encoding = "bech32"
    elif polymod == 0x2BC830A3:
        encoding = "bech32m"
    else:
        raise BtcError("bech32: checksum mismatch")
    return hrp, data[:-6], encoding


def _bech32_encode(hrp, data, encoding):
    const = 1 if encoding == "bech32" else 0x2BC830A3
    values = _bech32_hrp_expand(hrp) + data
    polymod = _bech32_polymod(values + [0] * 6) ^ const
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in data + checksum)


def _convertbits(data, frombits, tobits, pad=True):
    acc, bits, out = 0, 0, []
    maxv = (1 << tobits) - 1
    for value in data:
        if value < 0 or value >> frombits:
            raise BtcError("convertbits: value out of range")
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & maxv)
    if pad:
        if bits:
            out.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise BtcError("convertbits: invalid padding")
    return out


# ---------------------------------------------------------------- addresses
def decode_address(address):
    """Decode a mainnet address.

    Returns {"address": normalized, "address_type": ..., "key": hex}
    where `key` identifies the decoded payload for duplicate detection
    (equivalent spellings, e.g. upper/lowercase bech32, share a key).
    Raises BtcError for invalid or unsupported addresses.
    """
    if not isinstance(address, str):
        raise BtcError(f"address must be a string: {address!r}")
    text = address.strip()
    if not text or text != address and address.strip() != address:
        pass  # stripped below; surrounding whitespace is not part of an address
    if not text:
        raise BtcError("empty address")
    if text.lower().startswith("bc1"):
        hrp, data, encoding = _bech32_decode(text)
        if hrp != "bc":
            raise BtcError(f"unsupported bech32 hrp {hrp!r} (mainnet bc only)")
        if not data:
            raise BtcError("bech32: missing witness version")
        version = data[0]
        program = bytes(_convertbits(data[1:], 5, 8, pad=False))
        if version == 0:
            if encoding != "bech32":
                raise BtcError("witness v0 must use bech32")
            if len(program) == 20:
                addr_type = "P2WPKH"
            elif len(program) == 32:
                addr_type = "P2WSH"
            else:
                raise BtcError("witness v0 program must be 20 or 32 bytes")
        elif version == 1:
            if encoding != "bech32m":
                raise BtcError("witness v1 (Taproot) must use bech32m")
            if len(program) != 32:
                raise BtcError("witness v1 program must be 32 bytes")
            addr_type = "P2TR"
        else:
            raise BtcError(f"unsupported witness version {version}")
        normalized = _encode_segwit(version, program)
        return {"address": normalized, "address_type": addr_type,
                "key": f"{addr_type}:{program.hex()}"}
    # base58check (also rejects testnet prefixes by version byte)
    payload = _b58check_decode(text)
    if len(payload) != 21:
        raise BtcError("base58check payload must be 21 bytes")
    version, body = payload[0], payload[1:]
    if version == 0x00:
        addr_type = "P2PKH"
    elif version == 0x05:
        addr_type = "P2SH"
    else:
        raise BtcError(f"unsupported base58 version byte 0x{version:02x} (mainnet P2PKH/P2SH only)")
    normalized = _b58check_encode(payload)
    if normalized != text:
        raise BtcError("non-canonical base58check address")
    return {"address": normalized, "address_type": addr_type,
            "key": f"{addr_type}:{body.hex()}"}


def _encode_segwit(version, program: bytes) -> str:
    encoding = "bech32" if version == 0 else "bech32m"
    return _bech32_encode("bc", [version] + _convertbits(program, 8, 5), encoding)


def address_from_script(script_hex):
    """Normalized mainnet address for a standard output script, else BtcError."""
    if not isinstance(script_hex, str):
        raise BtcError("scriptPubKey must be hex string")
    try:
        script = bytes.fromhex(script_hex)
    except ValueError as exc:
        raise BtcError("scriptPubKey is not valid hex") from exc
    if len(script) == 25 and script[:3] == b"\x76\xa9\x14" and script[23:] == b"\x88\xac":
        return _b58check_encode(b"\x00" + script[3:23])
    if len(script) == 23 and script[:2] == b"\xa9\x14" and script[22:] == b"\x87":
        return _b58check_encode(b"\x05" + script[2:22])
    if len(script) == 22 and script[:2] == b"\x00\x14":
        return _encode_segwit(0, script[2:])
    if len(script) == 34 and script[:2] == b"\x00\x20":
        return _encode_segwit(0, script[2:])
    if len(script) == 34 and script[:2] == b"\x51\x20":
        return _encode_segwit(1, script[2:])
    raise BtcError("unsupported/non-standard output script")


def validate_address_list(addresses):
    """Validate + normalize an input address list.

    Rejects duplicates (including equivalent spellings via decoded
    payload), invalid/unsupported addresses, and unbounded lists.
    Returns entries sorted by normalized address (deterministic).
    """
    if not isinstance(addresses, list) or not addresses:
        raise BtcError("bitcoin address list must be a non-empty JSON list")
    if len(addresses) > MAX_ADDRESSES:
        raise BtcError(f"bitcoin address list exceeds bound of {MAX_ADDRESSES}")
    seen = {}
    entries = []
    for raw_addr in addresses:
        decoded = decode_address(raw_addr)
        if decoded["key"] in seen:
            raise BtcError(f"duplicate bitcoin address (equivalent spelling): {raw_addr!r}")
        seen[decoded["key"]] = decoded["address"]
        entries.append(decoded)
    return sorted(entries, key=lambda e: e["address"])


def descriptor_for(address_entry):
    return f"addr({address_entry['address']})"


# ---------------------------------------------------------------- raw parsing
def _check_tip(raw):
    before, after = raw.get("tip_before"), raw.get("tip_after")
    if not isinstance(before, dict) or not isinstance(after, dict):
        raise BtcError("btc raw missing tip_before/tip_after")
    for tip in (before, after):
        height, block_hash = tip.get("height"), tip.get("hash")
        if isinstance(height, bool) or not isinstance(height, int) or height < 0:
            raise BtcError("btc raw tip height must be a non-negative int")
        if not _is_valid_block_hash(block_hash):
            raise BtcError("btc raw tip hash must be 64 hex chars")
    if before != after:
        raise BtcError("bitcoin tip changed between reads (tip recheck failed)")
    return before["height"], before["hash"]


def _sum_checked(balances: dict, field="total_balance_satoshis") -> int:
    total = 0
    for addr, sats in balances.items():
        total += sats
        if total > MAX_SATOSHIS:
            raise BtcError(f"{field}: sum exceeds 21,000,000 BTC in satoshis")
    return total


def parse_node_raw(raw, addresses):
    """Recompute per-address satoshis from a scantxoutset raw response."""
    scan = raw.get("scan")
    if not isinstance(scan, dict):
        raise BtcError("btc node raw missing scan object")
    if scan.get("error") is not None:
        raise BtcError("btc node raw scan has an error")
    result = scan.get("result", scan)
    if not isinstance(result, dict):
        raise BtcError("btc node raw scan has an error")
    if isinstance(result, dict) and result.get("error") is not None:
        raise BtcError("btc node raw scan has an error")
    if result.get("success") is not True:
        raise BtcError("scantxoutset did not report success")
    height, block_hash = _check_tip(raw)
    if result.get("height") != height or result.get("bestblock") != block_hash:
        raise BtcError("scantxoutset height/bestblock does not match rechecked tip")
    unspents = result.get("unspents")
    if not isinstance(unspents, list):
        raise BtcError("scantxoutset unspents missing/not a list")
    wanted = {e["address"] for e in addresses}
    balances = {addr: 0 for addr in wanted}
    all_total = 0
    seen_utxos = set()
    for utxo in unspents:
        if not isinstance(utxo, dict):
            raise BtcError("scantxoutset unspent is not an object")
        txid = utxo.get("txid")
        if not _is_valid_block_hash(txid):
            raise BtcError("scantxoutset unspent txid must be 64 hex chars")
        vout = utxo.get("vout")
        if isinstance(vout, bool) or not isinstance(vout, int) or vout < 0:
            raise BtcError("scantxoutset unspent vout must be a non-negative int")
        utxo_key = (txid.lower(), vout)
        if utxo_key in seen_utxos:
            raise BtcError("scantxoutset duplicate unspent (txid, vout)")
        seen_utxos.add(utxo_key)
        uheight = utxo.get("height")
        if isinstance(uheight, bool) or not isinstance(uheight, int) or not (0 <= uheight <= height):
            raise BtcError("scantxoutset unspent height must be an int within [0, tip height]")
        sats = parse_btc_decimal_to_satoshis(utxo.get("amount"), "scantxoutset amount")
        all_total += sats
        if all_total > MAX_SATOSHIS:
            raise BtcError("scantxoutset total exceeds 21,000,000 BTC in satoshis")
        addr = address_from_script(utxo.get("scriptPubKey"))
        if addr not in balances:
            raise BtcError(f"scantxoutset unspent address {addr} is not in the requested address list")
        balances[addr] += sats
    if "total_amount" not in result or result.get("total_amount") is None:
        raise BtcError("scantxoutset total_amount is mandatory")
    if parse_btc_decimal_to_satoshis(result["total_amount"], "scantxoutset total_amount") != all_total:
        raise BtcError("scantxoutset total_amount does not match its unspents")
    return {"block_height": height, "block_hash": block_hash,
            "balances": balances, "total_balance_satoshis": _sum_checked(balances)}


def parse_explorer_raw(raw, addresses):
    """Recompute per-address satoshis from Esplora-shaped raw responses."""
    height, block_hash = _check_tip(raw)
    by_addr = raw.get("addresses")
    if not isinstance(by_addr, dict):
        raise BtcError("btc explorer raw missing addresses object")
    wanted = {e["address"] for e in addresses}
    if set(by_addr) != wanted:
        raise BtcError("explorer raw address set does not match the requested address list "
                       "(address the source cannot parse, or extra/missing address)")
    balances = {}
    for addr in sorted(wanted):
        entry = by_addr[addr]
        if not isinstance(entry, dict):
            raise BtcError(f"explorer response for {addr} is not an object")
        stats = entry.get("chain_stats")
        if not isinstance(stats, dict):
            raise BtcError(f"explorer response for {addr} missing chain_stats")
        funded = parse_satoshis(stats.get("funded_txo_sum"), "funded_txo_sum")
        spent = parse_satoshis(stats.get("spent_txo_sum"), "spent_txo_sum")
        balance = funded - spent
        if balance < 0:
            raise BtcError(f"explorer balance for {addr} is negative")
        balances[addr] = balance
    return {"block_height": height, "block_hash": block_hash,
            "balances": balances, "total_balance_satoshis": _sum_checked(balances)}


def parse_btc_raw(raw, addresses):
    """Dispatch on the recorded source type. `addresses` is the
    validated (normalized, sorted) entry list."""
    if not isinstance(raw, dict):
        raise BtcError("btc raw response is not an object")
    meta = raw.get("_meta") or {}
    source_type = meta.get("source_type") or raw.get("source_type")
    if source_type == SOURCE_NODE:
        parsed = parse_node_raw(raw, addresses)
    elif source_type == SOURCE_EXPLORER:
        parsed = parse_explorer_raw(raw, addresses)
    else:
        raise BtcError(f"unknown btc source_type {source_type!r}")
    parsed["source_type"] = source_type
    parsed["endpoint"] = meta.get("endpoint")
    return parsed


# ---------------------------------------------------------------- live readers
def _post_json(url, payload, timeout=120, user=None, password=None):
    data = json.dumps(payload).encode()
    headers = {"Content-Type": "application/json"}
    req = urllib.request.Request(url, data=data, headers=headers)
    if user is not None:
        import base64
        token = base64.b64encode(f"{user}:{password or ''}".encode()).decode()
        req.add_header("Authorization", f"Basic {token}")
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - user-chosen endpoint
        # parse_float=Decimal: node BTC amounts must never become binary floats
        return json.loads(resp.read().decode(), parse_float=Decimal)


def _get_json(url, timeout=30):
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return _stringify_decimals(json.loads(resp.read().decode(), parse_float=Decimal))


def _get_text(url, timeout=30):
    req = urllib.request.Request(url, headers={"Accept": "text/plain"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return resp.read().decode().strip()


def _rpc(endpoint, method, params, user=None, password=None):
    resp = _post_json(endpoint, {"jsonrpc": "1.0", "id": 1, "method": method, "params": params},
                      user=user, password=password)
    if not isinstance(resp, dict) or resp.get("error"):
        raise BtcError(f"bitcoin node RPC {method} error: {(resp or {}).get('error')}")
    return resp["result"]


def _node_tip(endpoint, user, password):
    height = _rpc(endpoint, "getblockcount", [], user, password)
    block_hash = _rpc(endpoint, "getbestblockhash", [], user, password)
    if _rpc(endpoint, "getblockhash", [height], user, password) != block_hash:
        raise BtcError("bitcoin node tip hash does not match tip height")
    return {"height": int(height), "hash": block_hash}


def _stringify_decimals(obj):
    """Store Decimal BTC amounts as decimal strings (no float loss);
    the offline parser reads those strings back exactly."""
    if isinstance(obj, Decimal):
        return format(obj, "f")
    if isinstance(obj, dict):
        return {k: _stringify_decimals(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_stringify_decimals(v) for v in obj]
    return obj


def read_node(endpoint, entries, user=None, password=None):
    """Tip-only scantxoutset read with bounded tip-change retries."""
    validate_endpoint(endpoint)
    descriptors = [{"desc": descriptor_for(e), "range": 1000} for e in entries]
    for _attempt in range(MAX_TIP_RETRIES):
        before = _node_tip(endpoint, user, password)
        scan = _rpc(endpoint, "scantxoutset", ["start", descriptors], user, password)
        after = _node_tip(endpoint, user, password)
        if before == after:
            raw = {"tip_before": before, "tip_after": after,
                   "scan": {"result": _stringify_decimals(scan)}}
            return raw, parse_node_raw(raw, entries)
    raise BtcError(f"bitcoin tip kept changing after {MAX_TIP_RETRIES} bounded retries")


def _explorer_tip(endpoint):
    base = endpoint.rstrip("/")
    height = int(_get_text(base + "/blocks/tip/height"))
    block_hash = _get_text(base + "/blocks/tip/hash")
    return {"height": height, "hash": block_hash}


def read_explorer(endpoint, entries):
    """Tip-only explorer read with bounded tip-change retries."""
    validate_endpoint(endpoint)
    base = endpoint.rstrip("/")
    for _attempt in range(MAX_TIP_RETRIES):
        before = _explorer_tip(base)
        by_addr = {}
        for entry in entries:
            by_addr[entry["address"]] = _get_json(f"{base}/address/{entry['address']}")
        after = _explorer_tip(base)
        if before == after:
            raw = {"tip_before": before, "tip_after": after, "addresses": by_addr}
            return raw, parse_explorer_raw(raw, entries)
    raise BtcError(f"bitcoin tip kept changing after {MAX_TIP_RETRIES} bounded retries")


def read_btc(endpoint, source_type, entries, user=None, password=None):
    validate_endpoint(endpoint)
    if source_type == SOURCE_NODE:
        return read_node(endpoint, entries, user=user, password=password)
    if source_type == SOURCE_EXPLORER:
        return read_explorer(endpoint, entries)
    raise BtcError(f"unknown btc source_type {source_type!r}")


def refetch_btc(endpoint, source_type, entries, recorded_height, recorded_hash,
                user=None, password=None):
    """Tip-only refetch: fails clearly for an older (non-tip) height."""
    validate_endpoint(endpoint)
    if source_type == SOURCE_NODE:
        tip = _node_tip(endpoint, user, password)
    elif source_type == SOURCE_EXPLORER:
        tip = _explorer_tip(endpoint)
    else:
        raise BtcError(f"unknown btc source_type {source_type!r}")
    if tip["height"] != recorded_height:
        raise BtcError(
            f"--refetch bitcoin: recorded height {recorded_height} is not the current tip "
            f"{tip['height']}; this source is tip-only and cannot read an older height")
    if tip["hash"] != recorded_hash:
        raise BtcError(f"--refetch bitcoin: tip hash at height {recorded_height} changed (reorg?)")
    _raw, parsed = read_btc(endpoint, source_type, entries, user=user, password=password)
    if parsed["block_height"] != recorded_height or parsed["block_hash"] != recorded_hash:
        raise BtcError("--refetch bitcoin: tip changed during refetch")
    return parsed


def load_address_input(obj):
    """Input file shape: {"source": str, "addresses": [..]}.
    Returns (source_str, validated sorted entries)."""
    if isinstance(obj, dict):
        source = obj.get("source")
        addresses = obj.get("addresses")
    else:
        raise BtcError('bitcoin address input must be an object with "source" and "addresses"')
    if not isinstance(source, str) or not source.strip():
        raise BtcError("bitcoin address input must record its list source (non-empty \"source\")")
    return source, validate_address_list(addresses)


def rpc_credentials(user_env=None, pass_env=None):
    """RPC credentials come only from named environment variables;
    never from the repo or the command line, and never printed."""
    user = os.environ.get(user_env) if user_env else None
    password = os.environ.get(pass_env) if pass_env else None
    if user_env and user is None:
        raise BtcError(f"env var {user_env} named for bitcoin RPC user is not set")
    if pass_env and password is None:
        raise BtcError(f"env var {pass_env} named for bitcoin RPC password is not set")
    return user, password
