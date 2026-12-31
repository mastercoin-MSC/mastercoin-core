#!/usr/bin/env python3
"""Merchant Bridge: import real merchant exports into Mastercoin Commerce.

Stdlib-only (Python 3.12). Converts Shopify / WooCommerce / Square / Google
Merchant Center exports into three canonical artifacts:

(a) Universal Shopping SKU offers (JSON + CSV) with GS1-validated GTIN-14
    (rejecting all-zero GTINs), exact integer atomic USD pricing (no float,
    no Decimal rounding), explicit unsigned-draft metadata (``signed: false``,
    ``is_draft: true``), and ``mastercoin-draft://pay?pk=...&asset=...&amt=...
    &net=...&rails=...&exp=...&memo=...&cs=...`` draft URIs matching the
    canonical parameter order, token rules, and 4-byte checksum of
    ``rust/crates/mastercoin-escrow/src/commerce_link.rs``:
    ``SHA256("Mastercoin:CommerceLinkCS:v1\\0" || payload_without_cs)[:4]``.
(b) Decentralized Prime ZIP-3 Local POS availability feed (strict 3 ASCII
    digits, no street PII).
(c) Freebay storefront import bundle compatible with
    ``contrib/mastercoin/freebay/freebay_node.py`` ``create_listing``
    (collision-free listing IDs, out-of-stock items excluded).

Draft URIs use the distinct ``mastercoin-draft://pay?`` scheme and carry no
signature so they can never be confused with seller-signed ``mastercoin://pay?``
URIs. A seller must set a real pubkey/expiry and sign before publishing.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import hmac
import io
import json
import re
import sys
import unicodedata
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path

MAX_IMPORT_BYTES = 10 * 1024 * 1024  # 10 MiB
MAX_ROWS = 10_000
MAX_ATOMIC = 9_223_372_036_854_775_807
MIN_ATOMIC = 1
MAX_U64 = (1 << 64) - 1
MAX_URI_LEN = 2048
MAX_FIELD_LEN = 4096
MAX_TITLE_LEN = 300
MAX_DESC_LEN = 5000
MAX_SKU_LEN = 128
MAX_CATEGORY_LEN = 64
CS_DOMAIN = b"Mastercoin:CommerceLinkCS:v1\0"
DRAFT_SCHEME_PREFIX = "mastercoin-draft://pay?"
DEFAULT_DRAFT_PK = "00" * 33  # Explicit all-zero unsigned draft placeholder
DEFAULT_DRAFT_NET = "mainnet"
DEFAULT_DRAFT_RAILS = ("btc-ln", "msc-shielded")
DEFAULT_DRAFT_EXP = 1  # Expired sentinel; seller sets real expiry before signing
VALID_NETWORKS = ("mainnet", "signet", "regtest")
FORMATS = ("shopify", "woocommerce", "square", "gmc")

_GTIN_LENGTHS = (8, 12, 13, 14)
_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F

_ASCII_DIGITS_RE = re.compile(r"\A[0-9]+\Z", re.ASCII)
_ZIP3_RE = re.compile(r"\A[0-9]{3}\Z", re.ASCII)
_PRICE_NUM_RE = re.compile(r"\A[0-9]{1,17}(?:\.[0-9]{1,2})?\Z", re.ASCII)
_PRICE_GROUPED_RE = re.compile(r"\A[0-9]{1,3}(?:,[0-9]{3})+(?:\.[0-9]{1,2})?\Z", re.ASCII)
_TRAILING_ISO_RE = re.compile(r"\A(.+?)[ ]+([A-Za-z]{3})\Z", re.ASCII)
_LEADING_ISO_RE = re.compile(r"\A([A-Za-z]{3})[ ]+(.+?)\Z", re.ASCII)
_ATTACHED_ISO_RE = re.compile(r"[A-Za-z]{3}", re.ASCII)
_STOCK_QTY_RE = re.compile(r"\A[0-9]{1,19}\Z", re.ASCII)
_LOWER_HEX_RE = re.compile(r"\A[0-9a-f]+\Z", re.ASCII)
_URI_TOKEN_RE = re.compile(r"\A[A-Za-z0-9._:\-]+\Z", re.ASCII)
_CANONICAL_DEC_RE = re.compile(r"\A(?:0|[1-9][0-9]*)\Z", re.ASCII)
_ONION_STEM_RE = re.compile(r"\A[a-z2-7]{56}\Z", re.ASCII)
_FORMULA_PREFIXES = ("=", "+", "-", "@", "|", "%")
_FOREIGN_CURRENCY_SYMBOLS = ("€", "£", "¥", "₹", "₩", "₽", "¢", "₣", "₤", "₺", "₴", "₪", "₫", "₱")
_KNOWN_NON_USD_CODES = frozenset({
    "EUR", "GBP", "CAD", "AUD", "NZD", "JPY", "CHF", "CNY", "RMB", "HKD",
    "SGD", "SEK", "NOK", "DKK", "INR", "KRW", "MXN", "BRL", "ZAR", "RUB",
    "PLN", "TRY", "THB", "TWD", "ILS", "AED", "SAR", "BTC", "ETH", "XMR",
})


# ---------------------------------------------------------------- GTIN (GS1)
def gtin_check_digit(data_digits: str) -> int:
    """GS1 check digit for the data digits (all digits except the check)."""
    if not isinstance(data_digits, str) or not _ASCII_DIGITS_RE.fullmatch(data_digits):
        raise ValueError(f"GTIN data digits must be ASCII digits: {data_digits!r}")
    total = 0
    weight = 3
    for ch in reversed(data_digits):
        total += (ord(ch) - 48) * weight
        weight = 1 if weight == 3 else 3
    return (10 - (total % 10)) % 10


def clean_gtin_raw(raw) -> str:
    if raw is None or isinstance(raw, bool):
        return ""
    s = str(raw).strip(" \t")
    if s.endswith(".0") and len(s) > 2 and _ASCII_DIGITS_RE.fullmatch(s[:-2]):
        s = s[:-2]
    return re.sub(r"[ \-]+", "", s)


def validate_gtin(raw) -> bool:
    try:
        normalize_gtin(raw)
        return True
    except (ValueError, TypeError):
        return False


def normalize_gtin(raw) -> str:
    """Validate strict ASCII GS1 GTIN check digit and reject all-zero GTINs."""
    if raw is None or isinstance(raw, (bool, float)):
        raise ValueError(f"invalid GTIN type: {raw!r}")
    s = clean_gtin_raw(raw)
    if not s or not _ASCII_DIGITS_RE.fullmatch(s):
        raise ValueError(f"invalid GTIN (must be ASCII digits only): {raw!r}")
    if len(s) not in _GTIN_LENGTHS:
        raise ValueError(f"invalid GTIN length {len(s)}: {raw!r}")
    gtin14 = s.zfill(14)
    if gtin14 == "0" * 14:
        raise ValueError(f"invalid GTIN (all zeros rejected): {raw!r}")
    if gtin_check_digit(s[:-1]) != (ord(s[-1]) - 48):
        raise ValueError(f"invalid GTIN check digit: {raw!r}")
    return gtin14


def gtin_type(raw) -> str:
    s = clean_gtin_raw(raw)
    return {8: "GTIN-8", 12: "UPC-A", 13: "EAN-13/ISBN-13", 14: "GTIN-14"}.get(len(s), "unknown")


# ------------------------------------------------------------------- pricing
def parse_price_atomic(raw) -> int:
    """Exact USD decimal-string -> integer atomic cents (x100).

    Strictly integer arithmetic (no float, no Decimal rounding, no scientific
    notation). Accepts optional leading ``$`` and/or trailing ``USD`` only;
    explicitly rejects foreign currencies, non-ASCII digits, signs, exponents,
    sub-cent precision (>2 decimals), zero/negative values, and overflow beyond
    ``1..=9223372036854775807``.
    """
    if raw is None or isinstance(raw, (bool, float)):
        raise ValueError(f"invalid price: {raw!r}")
    if isinstance(raw, int):
        if raw <= 0 or raw > MAX_ATOMIC // 100:
            raise ValueError(f"price atomic out of range 1..{MAX_ATOMIC}: {raw!r}")
        return raw * 100
    if not isinstance(raw, str):
        raise ValueError(f"invalid price: {raw!r}")
    if len(raw) > 64:
        raise ValueError(f"price string too long: {raw[:32]!r}...")

    s = raw.strip(" ")
    if not s:
        raise ValueError("empty price")

    # Reject foreign currency symbols explicitly before ASCII check.
    for sym in _FOREIGN_CURRENCY_SYMBOLS:
        if sym in s:
            raise ValueError(f"unsupported non-USD currency symbol {sym!r} in price: {raw!r}")

    if not s.isascii():
        raise ValueError(f"invalid non-ASCII price: {raw!r}")

    # Strip optional trailing ISO currency code (accept USD only; reject others explicitly).
    m_trail = _TRAILING_ISO_RE.fullmatch(s)
    if m_trail:
        body, code = m_trail.group(1).rstrip(" "), m_trail.group(2).upper()
        if code != "USD":
            raise ValueError(f"unsupported non-USD currency {code!r} in price: {raw!r}")
        s = body
    else:
        m_lead = _LEADING_ISO_RE.fullmatch(s)
        if m_lead:
            code = m_lead.group(1).upper()
            if code != "USD":
                raise ValueError(f"unsupported non-USD currency {code!r} in price: {raw!r}")
            raise ValueError(f"leading ISO currency code not allowed (use leading '$' or trailing 'USD'): {raw!r}")

    # Check for attached non-USD currency codes like "100.00EUR" or "CAD$10.00".
    for m_iso in _ATTACHED_ISO_RE.finditer(s):
        tok = m_iso.group(0).upper()
        if tok in _KNOWN_NON_USD_CODES:
            raise ValueError(f"unsupported non-USD currency {tok!r} in price: {raw!r}")

    # Strip at most one optional leading '$'.
    if s.startswith("$"):
        s = s[1:].lstrip(" ")
        if not s:
            raise ValueError("empty price")

    # Optional ASCII comma thousands grouping (validated strictly before stripping).
    if "," in s:
        if not _PRICE_GROUPED_RE.fullmatch(s):
            raise ValueError(f"invalid thousands grouping in price: {raw!r}")
        s = s.replace(",", "")

    if not _PRICE_NUM_RE.fullmatch(s):
        raise ValueError(f"invalid price (expected positive USD decimal with <=2 decimal places): {raw!r}")

    if "." in s:
        dollars_s, frac_s = s.split(".", 1)
        cents = int(frac_s.ljust(2, "0"))
    else:
        dollars_s = s
        cents = 0

    atomic = int(dollars_s) * 100 + cents
    if atomic < MIN_ATOMIC or atomic > MAX_ATOMIC:
        raise ValueError(f"price atomic out of range 1..{MAX_ATOMIC}: {raw!r}")
    return atomic


parse_atomic_price = parse_price_atomic


def parse_stock_qty(raw) -> int:
    """Parse non-negative ASCII integer stock quantity in ``0..=MAX_ATOMIC``."""
    if raw is None:
        return 0
    if isinstance(raw, (bool, float)):
        raise ValueError(f"invalid stock qty: {raw!r}")
    if isinstance(raw, int):
        if 0 <= raw <= MAX_ATOMIC:
            return raw
        raise ValueError(f"stock qty out of range 0..{MAX_ATOMIC}: {raw!r}")
    if not isinstance(raw, str):
        raise ValueError(f"invalid stock qty: {raw!r}")
    if len(raw) > 64:
        raise ValueError(f"stock qty string too long: {raw[:32]!r}...")
    s = raw.strip(" ")
    if s == "":
        return 0
    if not _STOCK_QTY_RE.fullmatch(s):
        raise ValueError(f"invalid stock qty (expected ASCII non-negative integer): {raw!r}")
    qty = int(s)
    if qty < 0 or qty > MAX_ATOMIC:
        raise ValueError(f"stock qty out of range 0..{MAX_ATOMIC}: {raw!r}")
    return qty


# --------------------------------------------------------------- text hygiene
class _TextExtractor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self._parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1
        elif tag in ("br", "p", "div", "li", "tr"):
            self._parts.append(" ")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if not self._skip:
            self._parts.append(data)

    def text(self) -> str:
        return "".join(self._parts)


def strip_html(text) -> str:
    """Strip HTML to plain text via HTMLParser (no regex backtracking)."""
    if not text:
        return ""
    p = _TextExtractor()
    try:
        p.feed(str(text))
        p.close()
    except Exception:
        return clean_field(str(text))
    return " ".join(p.text().split())


def clean_field(value, max_len: int = MAX_FIELD_LEN) -> str:
    if value is None:
        return ""
    parts: list[str] = []
    for ch in str(value):
        cat = unicodedata.category(ch)
        if ord(ch) < 0x20 or ord(ch) == 0x7F or cat == "Cc":
            parts.append(" ")
        elif cat.startswith("C"):
            continue
        else:
            parts.append(ch)
    return " ".join("".join(parts).split())[:max_len].strip()


def normalize_category(raw) -> str:
    """Normalize category slug to lowercase ASCII ``[a-z0-9_-]`` (1..=64 chars)."""
    s = clean_field(raw, 128).lower()
    s = re.sub(r"[^a-z0-9_\-]+", "-", s, flags=re.ASCII)
    s = re.sub(r"-{2,}", "-", s).strip("-_")
    return s[:MAX_CATEGORY_LEN] or "general"


def sanitize_csv_cell(value) -> str:
    """Neutralize spreadsheet formula injection including Unicode C* bypasses.

    Collapses ASCII/Cc control & newline whitespace to spaces, strips Unicode
    format/control chars (category ``C*``, including BOM ``\\ufeff`` and ZWSP
    ``\\u200b``), then checks the first remaining non-whitespace char against
    ``= + - @ | %`` and prepends ``'`` when triggered.
    """
    text = "" if value is None else str(value)
    parts: list[str] = []
    for ch in text:
        cat = unicodedata.category(ch)
        if ch in "\r\n\t\x0b\x0c" or ord(ch) < 0x20 or ord(ch) == 0x7F or cat == "Cc":
            parts.append(" ")
        elif cat.startswith("C"):
            continue
        else:
            parts.append(ch)
    collapsed = "".join(parts)
    trimmed = collapsed.lstrip()
    if trimmed[:1] in _FORMULA_PREFIXES:
        return "'" + collapsed
    return collapsed


def json_dumps(obj) -> str:
    return json.dumps(obj, allow_nan=False, ensure_ascii=False, indent=2, sort_keys=True)


# ------------------------------------------------------------- commerce link
def _valid_uri_token(s: str, max_len: int = 32) -> bool:
    return isinstance(s, str) and 1 <= len(s) <= max_len and bool(_URI_TOKEN_RE.fullmatch(s))


def _is_canonical_decimal(s: str) -> bool:
    return isinstance(s, str) and bool(_CANONICAL_DEC_RE.fullmatch(s))


def _is_valid_v3_onion_ep(ep: str) -> bool:
    if not isinstance(ep, str) or ":" not in ep:
        return False
    host, port_s = ep.rsplit(":", 1)
    if not _is_canonical_decimal(port_s):
        return False
    port = int(port_s)
    if port < 1 or port > 65535:
        return False
    if not host.endswith(".onion"):
        return False
    stem = host[:-6]
    return bool(_ONION_STEM_RE.fullmatch(stem))


def is_valid_compressed_pubkey_hex(pk_hex: str) -> bool:
    """Return True iff ``pk_hex`` is a valid 33-byte compressed secp256k1 pubkey."""
    if not isinstance(pk_hex, str) or len(pk_hex) != 66 or not _LOWER_HEX_RE.fullmatch(pk_hex):
        return False
    if pk_hex[:2] not in ("02", "03"):
        return False
    x = int(pk_hex[2:], 16)
    if x == 0 or x >= _SECP256K1_P:
        return False
    rhs = (pow(x, 3, _SECP256K1_P) + 7) % _SECP256K1_P
    return rhs != 0 and pow(rhs, (_SECP256K1_P - 1) // 2, _SECP256K1_P) == 1


def _is_valid_draft_pk(pk_hex: str) -> bool:
    return pk_hex == DEFAULT_DRAFT_PK or is_valid_compressed_pubkey_hex(pk_hex)


def commerce_link_checksum(payload_without_cs: str) -> str:
    """4-byte cs (8 lowercase hex) matching commerce_link.rs uri_checksum."""
    if not isinstance(payload_without_cs, str) or not payload_without_cs.isascii():
        raise ValueError("commerce link payload must be ASCII")
    h = hashlib.sha256(CS_DOMAIN + payload_without_cs.encode("ascii")).digest()
    return h[:4].hex()


def compute_memo_hash(gtin14: str, sku: str) -> str:
    """Deterministic 32-byte memo commitment: ``sha256(gtin14 + ":" + sku)``."""
    return hashlib.sha256(f"{gtin14}:{sku}".encode("utf-8")).hexdigest()


def build_draft_pay_uri(
    *,
    sku: str,
    gtin14: str,
    amount_atomic: int,
    asset: str = "USD",
    pk: str = DEFAULT_DRAFT_PK,
    net: str = DEFAULT_DRAFT_NET,
    rails: tuple[str, ...] | list[str] = DEFAULT_DRAFT_RAILS,
    exp: int = DEFAULT_DRAFT_EXP,
) -> str:
    """Build an unsigned ``mastercoin-draft://pay?`` URI matching ``commerce_link.rs``.

    Canonical parameter order: ``pk, asset, amt, net, rails, exp, memo, cs``.
    ``memo`` commits ``sha256(gtin14 + ":" + sku)`` (64 lowercase hex chars),
    eliminating query injection from merchant SKUs while preserving full
    ``commerce_link.rs`` key order, token rules, ``MAX_URI_LEN``, and checksum.
    """
    if not isinstance(sku, str) or not sku or len(sku) > MAX_SKU_LEN:
        raise ValueError("sku must be a non-empty string within MAX_SKU_LEN")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in sku):
        raise ValueError("sku must not contain control characters")
    if not isinstance(gtin14, str) or len(gtin14) != 14 or normalize_gtin(gtin14) != gtin14:
        raise ValueError(f"gtin14 must be a valid canonical 14-digit GTIN-14: {gtin14!r}")
    if (
        not isinstance(amount_atomic, int)
        or isinstance(amount_atomic, bool)
        or not (MIN_ATOMIC <= amount_atomic <= MAX_ATOMIC)
    ):
        raise ValueError("amount_atomic must be an int in 1..MAX_ATOMIC (not bool)")
    if not _valid_uri_token(asset, 32):
        raise ValueError(f"invalid asset token: {asset!r}")
    if not _is_valid_draft_pk(pk):
        raise ValueError(f"invalid draft pk (expected 33-byte compressed secp256k1 pubkey or all-zero draft placeholder): {pk!r}")
    if not isinstance(net, str) or net not in VALID_NETWORKS:
        raise ValueError(f"unsupported network {net!r} (expected one of {VALID_NETWORKS})")
    if not isinstance(rails, (tuple, list)) or not (1 <= len(rails) <= 16):
        raise ValueError("rails must be a sequence of 1..=16 rail tokens")
    rail_list: list[str] = []
    for r in rails:
        if not _valid_uri_token(r, 32):
            raise ValueError(f"invalid rail token: {r!r}")
        rail_list.append(r)
    if (
        not isinstance(exp, int)
        or isinstance(exp, bool)
        or not (1 <= exp <= MAX_U64)
    ):
        raise ValueError("exp must be an int in 1..u64::MAX (not bool)")

    memo_hash = compute_memo_hash(gtin14, sku)
    payload = (
        f"{DRAFT_SCHEME_PREFIX}"
        f"pk={pk}"
        f"&asset={asset}"
        f"&amt={amount_atomic}"
        f"&net={net}"
        f"&rails={','.join(rail_list)}"
        f"&exp={exp}"
        f"&memo={memo_hash}"
    )
    uri = f"{payload}&cs={commerce_link_checksum(payload)}"
    if len(uri) > MAX_URI_LEN:
        raise ValueError(f"draft URI exceeds MAX_URI_LEN ({MAX_URI_LEN})")
    return uri


_DRAFT_PARAM_RANKS = {
    "pk": 0,
    "asset": 1,
    "amt": 2,
    "net": 3,
    "rails": 4,
    "exp": 5,
    "onion": 6,
    "memo": 7,
    "cs": 8,
}


def verify_draft_pay_uri(uri: str) -> bool:
    """Strictly verify a ``mastercoin-draft://pay?`` URI.

    Enforces scheme, ``MAX_URI_LEN``, printable ASCII without whitespace or
    fragment/extra ``?``, canonical ``commerce_link.rs`` parameter order
    (``pk, asset, amt, net, rails, exp, [onion], [memo], cs``), per-field
    syntax/bounds, no ``sig`` parameter, canonical round-trip form, and exact
    4-byte ``cs`` checksum.
    """
    if not isinstance(uri, str):
        return False
    if len(uri) > MAX_URI_LEN or not uri.isascii():
        return False
    if any(ord(c) <= 0x20 or ord(c) == 0x7F for c in uri):
        return False
    if not uri.startswith(DRAFT_SCHEME_PREFIX):
        return False
    query = uri[len(DRAFT_SCHEME_PREFIX):]
    if not query or "?" in query or "#" in query:
        return False
    if "&cs=" not in uri:
        return False
    without_cs, cs_hex = uri.rsplit("&cs=", 1)
    if len(cs_hex) != 8 or not _LOWER_HEX_RE.fullmatch(cs_hex):
        return False
    if not hmac.compare_digest(cs_hex, commerce_link_checksum(without_cs)):
        return False

    seen: list[str] = []
    parsed: dict[str, str] = {}
    last_rank = -1
    for pair in query.split("&"):
        if "=" not in pair:
            return False
        k, v = pair.split("=", 1)
        if not k or not v or "=" in v:
            return False
        rank = _DRAFT_PARAM_RANKS.get(k)
        if rank is None or rank <= last_rank:
            return False
        last_rank = rank
        seen.append(k)
        parsed[k] = v

    if not seen or seen[-1] != "cs":
        return False
    for req in ("pk", "asset", "amt", "net", "rails", "exp", "cs"):
        if req not in parsed:
            return False

    pk = parsed["pk"]
    if not _is_valid_draft_pk(pk):
        return False
    asset = parsed["asset"]
    if not _valid_uri_token(asset, 32):
        return False
    amt_s = parsed["amt"]
    if not _is_canonical_decimal(amt_s):
        return False
    amt = int(amt_s)
    if not (MIN_ATOMIC <= amt <= MAX_ATOMIC):
        return False
    net = parsed["net"]
    if net not in VALID_NETWORKS:
        return False
    rails_parts = parsed["rails"].split(",")
    if not (1 <= len(rails_parts) <= 16) or any(not _valid_uri_token(r, 32) for r in rails_parts):
        return False
    exp_s = parsed["exp"]
    if not _is_canonical_decimal(exp_s):
        return False
    exp = int(exp_s)
    if not (1 <= exp <= MAX_U64):
        return False

    rebuilt = (
        f"{DRAFT_SCHEME_PREFIX}"
        f"pk={pk}&asset={asset}&amt={amt}&net={net}"
        f"&rails={','.join(rails_parts)}&exp={exp}"
    )
    if "onion" in parsed:
        if not _is_valid_v3_onion_ep(parsed["onion"]):
            return False
        rebuilt += f"&onion={parsed['onion']}"
    if "memo" in parsed:
        memo = parsed["memo"]
        if len(memo) != 64 or not _LOWER_HEX_RE.fullmatch(memo):
            return False
        rebuilt += f"&memo={memo}"
    rebuilt += f"&cs={cs_hex}"
    return rebuilt == uri


# ------------------------------------------------------------------- product
@dataclass
class Product:
    sku: str = ""
    title: str = ""
    description: str = ""
    gtin_raw: str = ""
    price_raw: str = ""
    stock_qty: int = 0
    brand: str = ""
    mpn: str = ""
    condition: str = "new"
    category: str = "general"
    availability_raw: str = ""
    source_format: str = ""
    stock_qty_raw: str | None = None
    source_row: int | None = None


def _get(row: dict, *names: str) -> str:
    lower = {
        str(k).strip().lower(): (v if v is not None else "")
        for k, v in row.items()
        if k is not None
    }
    for n in names:
        key = n.lower()
        if key in lower and str(lower[key]).strip() != "":
            return str(lower[key])
    return ""


def parse_shopify_row(row: dict) -> Product:
    return Product(
        sku=clean_field(_get(row, "Variant SKU", "SKU") or _get(row, "Handle"), MAX_SKU_LEN),
        title=clean_field(_get(row, "Title"), MAX_TITLE_LEN),
        description=clean_field(strip_html(_get(row, "Body (HTML)")), MAX_DESC_LEN),
        gtin_raw=_get(row, "Variant Barcode", "Barcode", "GTIN"),
        price_raw=_get(row, "Variant Price", "Price"),
        stock_qty=0,
        stock_qty_raw=_get(row, "Variant Inventory Qty", "Inventory Qty"),
        category=normalize_category(_get(row, "Type", "Product Category") or "general"),
        availability_raw=_get(row, "Status"),
        source_format="shopify",
    )


def parse_woocommerce_row(row: dict) -> Product:
    price = _get(row, "Sale price") or _get(row, "Regular price", "Price")
    return Product(
        sku=clean_field(_get(row, "SKU"), MAX_SKU_LEN),
        title=clean_field(_get(row, "Name", "Title"), MAX_TITLE_LEN),
        description=clean_field(strip_html(_get(row, "Short description", "Description")), MAX_DESC_LEN),
        gtin_raw=_get(row, "GTIN", "UPC", "EAN", "ISBN", "GTIN/UPC/EAN/ISBN"),
        price_raw=price,
        stock_qty=0,
        stock_qty_raw=_get(row, "Stock", "Stock quantity"),
        category=normalize_category((_get(row, "Categories", "Category") or "general").split(",")[0]),
        brand=clean_field(_get(row, "Brand"), 128),
        source_format="woocommerce",
    )


def parse_square_row(row: dict) -> Product:
    return Product(
        sku=clean_field(_get(row, "SKU"), MAX_SKU_LEN),
        title=clean_field(_get(row, "Item Name", "Name"), MAX_TITLE_LEN),
        description=clean_field(strip_html(_get(row, "Description")), MAX_DESC_LEN),
        gtin_raw=_get(row, "GTIN", "UPC"),
        price_raw=_get(row, "Price"),
        stock_qty=0,
        stock_qty_raw=_get(row, "Current Quantity", "Quantity", "Stock"),
        category=normalize_category(_get(row, "Category") or "general"),
        source_format="square",
    )


def parse_gmc_row(row: dict) -> Product:
    avail_raw = _get(row, "availability")
    avail_norm = re.sub(r"[\s_\-]+", "_", avail_raw.strip().lower())
    in_stock = avail_norm == "in_stock"
    return Product(
        sku=clean_field(_get(row, "id", "SKU"), MAX_SKU_LEN),
        title=clean_field(_get(row, "title", "Title"), MAX_TITLE_LEN),
        description=clean_field(strip_html(_get(row, "description")), MAX_DESC_LEN),
        gtin_raw=_get(row, "gtin", "GTIN"),
        price_raw=_get(row, "price", "Price"),
        stock_qty=1 if in_stock else 0,
        brand=clean_field(_get(row, "brand"), 128),
        mpn=clean_field(_get(row, "mpn"), 128),
        condition=clean_field(_get(row, "condition") or "new", 32),
        category=normalize_category(_get(row, "google_product_category", "product_type", "category") or "general"),
        availability_raw=avail_raw,
        source_format="gmc",
    )


ROW_PARSERS = {
    "shopify": parse_shopify_row,
    "woocommerce": parse_woocommerce_row,
    "square": parse_square_row,
    "gmc": parse_gmc_row,
}


# -------------------------------------------------------------------- import
def read_import_bytes(path) -> bytes:
    """Bounded read of at most ``MAX_IMPORT_BYTES + 1`` bytes before checking cap."""
    with open(path, "rb") as fh:
        data = fh.read(MAX_IMPORT_BYTES + 1)
    if len(data) > MAX_IMPORT_BYTES:
        raise ValueError(f"import file exceeds MAX_IMPORT_BYTES ({MAX_IMPORT_BYTES})")
    return data


def parse_import_text(text: str, fmt: str) -> list[Product]:
    if not isinstance(text, str):
        raise ValueError("import text must be a string")
    if len(text) > MAX_IMPORT_BYTES or len(text.encode("utf-8")) > MAX_IMPORT_BYTES:
        raise ValueError(f"import text exceeds MAX_IMPORT_BYTES ({MAX_IMPORT_BYTES})")
    if fmt not in ROW_PARSERS:
        raise ValueError(f"unsupported format: {fmt!r} (expected one of {FORMATS})")
    if text.startswith("\ufeff"):
        text = text[1:]
    delim = "\t" if fmt == "gmc" else ","
    reader = csv.DictReader(io.StringIO(text), delimiter=delim)
    if reader.fieldnames is None:
        raise ValueError("empty import (no header row)")
    products: list[Product] = []
    for i, row in enumerate(reader):
        if i >= MAX_ROWS:
            raise ValueError(f"import exceeds MAX_ROWS ({MAX_ROWS})")
        # Skip fully-empty rows while preserving exact 1-indexed CSV line numbers.
        if not any(str(v).strip() for k, v in row.items() if k is not None and v is not None):
            continue
        prod = ROW_PARSERS[fmt](row)
        prod.source_row = reader.line_num
        products.append(prod)
    return products


def load_products(path, fmt: str) -> list[Product]:
    return parse_import_text(read_import_bytes(path).decode("utf-8-sig"), fmt)


# ------------------------------------------------------------------ artifacts
def product_to_offer(p: Product) -> dict:
    if not p.sku:
        raise ValueError("missing SKU/id")
    if not p.title:
        raise ValueError(f"missing title for SKU {p.sku!r}")
    gtin14 = normalize_gtin(p.gtin_raw)  # raises on bad check digit or all-zero
    atomic = parse_price_atomic(p.price_raw)
    if p.stock_qty_raw is not None:
        stock_qty = parse_stock_qty(p.stock_qty_raw)
    else:
        stock_qty = parse_stock_qty(p.stock_qty)
    avail = "in_stock" if stock_qty > 0 else "out_of_stock"
    if p.availability_raw:
        avail_tokens = re.sub(r"[\s_\-]+", "_", p.availability_raw.strip().lower()).split("_")
        if "out" in avail_tokens:
            avail = "out_of_stock"
    category = normalize_category(p.category or "general")
    offer = {
        "sku": p.sku,
        "title": p.title,
        "description": p.description,
        "gtin14": gtin14,
        "gtin_type": gtin_type(p.gtin_raw),
        "price_atomic": atomic,
        "currency": "USD",
        "availability": avail,
        "stock_qty": stock_qty,
        "condition": p.condition or "new",
        "category": category,
        "pay_uri": build_draft_pay_uri(sku=p.sku, gtin14=gtin14, amount_atomic=atomic),
        "signed": False,
        "is_draft": True,
        "source_format": p.source_format,
    }
    if p.brand:
        offer["brand"] = p.brand
    if p.mpn:
        offer["mpn"] = p.mpn
    return offer


def build_offers(products: list[Product]) -> tuple[dict, dict]:
    offers, errors = [], []
    for idx, p in enumerate(products, start=2):  # fallback row 1 = header
        row_num = p.source_row if p.source_row is not None else idx
        try:
            offers.append(product_to_offer(p))
        except ValueError as e:
            errors.append({"row": row_num, "sku": p.sku, "reason": str(e)})
    report = {
        "total_rows": len(products),
        "accepted": len(offers),
        "rejected": len(errors),
        "errors": errors,
    }
    return {
        "schema": "mastercoin/universal-shopping-sku/v1",
        "offers": offers,
        "validation_report": report,
    }, report


def build_pos_feed(offers: list[dict], zip3: str, same_day_cutoff_hour: int = 14) -> dict:
    if not isinstance(zip3, str) or not _ZIP3_RE.fullmatch(zip3):
        raise ValueError("zip3 must be exactly 3 ASCII digits")
    if (
        not isinstance(same_day_cutoff_hour, int)
        or isinstance(same_day_cutoff_hour, bool)
        or not (0 <= same_day_cutoff_hour <= 23)
    ):
        raise ValueError("same_day_cutoff_hour must be an int in 0..23")
    entries = [{
        "sku": o["sku"],
        "gtin14": o["gtin14"],
        "zip3": zip3,
        "same_day_cutoff_hour": same_day_cutoff_hour,
        "stock_qty": o["stock_qty"],
        "availability": o["availability"],
    } for o in offers]
    return {
        "schema": "mastercoin/zip3-pos/v1",
        "zip3": zip3,
        "same_day_cutoff_hour": same_day_cutoff_hour,
        "entries": entries,
    }


_PII_KEYS = ("address", "street", "city", "state", "zip", "zipcode", "postal", "location", "phone", "email")


def assert_no_pii(obj) -> None:
    """Raise if any key looks like street-address / contact PII (zip3 allowed)."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            lk = str(k).lower()
            if lk != "zip3" and any(tok in lk for tok in _PII_KEYS):
                raise ValueError(f"PII-like key in POS feed: {k!r}")
            assert_no_pii(v)
    elif isinstance(obj, list):
        for v in obj:
            assert_no_pii(v)


def _freebay_listing_id(raw_sku: str, used_ids: set[str]) -> str:
    """Generate a deterministic, collision-free Freebay listing ID (1..=128 chars)."""
    sanitized = re.sub(r"[^A-Za-z0-9_\-\.]", "-", raw_sku)
    base = sanitized.strip("-")[:128] or "item"
    if base != raw_sku or not sanitized.strip("-"):
        h = hashlib.sha256(raw_sku.encode("utf-8")).hexdigest()[:8]
        candidate = f"{base[:119]}-{h}"
    else:
        candidate = base
    if candidate in used_ids:
        seq = 2
        while True:
            h = hashlib.sha256(f"{raw_sku}\0{seq}".encode("utf-8")).hexdigest()[:8]
            alt = f"{base[:119]}-{h}"
            if alt not in used_ids:
                candidate = alt
                break
            seq += 1
    used_ids.add(candidate)
    return candidate


def build_freebay_bundle(offers: list[dict], seller: str = "merchant") -> dict:
    """Build Freebay active listings bundle, skipping out-of-stock offers."""
    seller_c = clean_field(seller, 128) or "merchant"
    listings = []
    used_ids: set[str] = set()
    skipped_out_of_stock = 0
    for o in offers:
        qty = parse_stock_qty(o.get("stock_qty", 0))
        if qty <= 0 or o.get("availability") == "out_of_stock":
            skipped_out_of_stock += 1
            continue
        lid = _freebay_listing_id(str(o["sku"]), used_ids)
        title = clean_field(o["title"], 160)
        if not title:
            continue
        listings.append({
            "id": lid,
            "seller": seller_c,
            "title": title,
            "description": clean_field(o.get("description", ""), 2000),
            "category": normalize_category(o.get("category") or "general"),
            "price_atomic": o["price_atomic"],
            "quantity": qty,
        })
    return {
        "schema": "mastercoin/freebay-bundle/v1",
        "listings": listings,
        "skipped_out_of_stock": skipped_out_of_stock,
    }


def offers_to_csv(offers: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["sku", "title", "gtin14", "price_atomic", "currency", "availability", "stock_qty", "pay_uri"])
    for o in offers:
        w.writerow([
            sanitize_csv_cell(o["sku"]),
            sanitize_csv_cell(o["title"]),
            o["gtin14"],
            o["price_atomic"],
            sanitize_csv_cell(o["currency"]),
            sanitize_csv_cell(o["availability"]),
            o["stock_qty"],
            sanitize_csv_cell(o["pay_uri"]),
        ])
    return buf.getvalue()


def convert(
    path,
    fmt: str,
    *,
    zip3: str = "000",
    same_day_cutoff_hour: int = 14,
    seller: str = "merchant",
) -> dict:
    products = load_products(path, fmt)
    offers_doc, report = build_offers(products)
    offers = offers_doc["offers"]
    pos = build_pos_feed(offers, zip3, same_day_cutoff_hour)
    assert_no_pii(pos)
    return {
        "offers": offers_doc,
        "pos_feed": pos,
        "freebay_bundle": build_freebay_bundle(offers, seller),
        "validation_report": report,
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="merchant_bridge", description=__doc__)
    ap.add_argument("--format", required=True, choices=FORMATS, dest="fmt")
    ap.add_argument("--input", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--zip3", default="000")
    ap.add_argument("--same-day-cutoff-hour", type=int, default=14)
    ap.add_argument("--seller", default="merchant")
    args = ap.parse_args(argv)
    try:
        result = convert(
            args.input,
            args.fmt,
            zip3=args.zip3,
            same_day_cutoff_hour=args.same_day_cutoff_hour,
            seller=args.seller,
        )
    except (ValueError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "universal_offers.json").write_text(json_dumps(result["offers"]), encoding="utf-8")
    (out / "universal_offers.csv").write_text(offers_to_csv(result["offers"]["offers"]), encoding="utf-8")
    (out / "pos_feed.json").write_text(json_dumps(result["pos_feed"]), encoding="utf-8")
    (out / "freebay_bundle.json").write_text(json_dumps(result["freebay_bundle"]), encoding="utf-8")
    (out / "validation_report.json").write_text(json_dumps(result["validation_report"]), encoding="utf-8")
    r = result["validation_report"]
    print(f"accepted={r['accepted']} rejected={r['rejected']} total={r['total_rows']} -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
