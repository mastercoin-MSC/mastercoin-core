#!/usr/bin/env python3
"""Merchant Bridge: import real merchant exports into Mastercoin Commerce.

Stdlib-only (Python 3.12). Converts Shopify / WooCommerce / Square / Google
Merchant Center exports into three canonical artifacts:

(a) Universal Shopping SKU offers (JSON + CSV) with GS1-validated GTIN-14,
    exact integer atomic pricing (no float), and ``mastercoin://pay?...&cs=...``
    draft URIs whose 4-byte checksum matches
    ``rust/crates/mastercoin-escrow/src/commerce_link.rs``:
    ``SHA256("Mastercoin:CommerceLinkCS:v1\\0" || payload_without_cs)[:4]``.
(b) Decentralized Prime ZIP-3 Local POS availability feed (no street PII).
(c) Freebay storefront import bundle compatible with
    ``contrib/mastercoin/freebay/freebay_node.py`` ``create_listing``.

Draft URIs are unsigned drafts (no seller key/signature); a seller signs the
final link with their own key before publishing. See README.md.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import re
import sys
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from html.parser import HTMLParser
from pathlib import Path

MAX_IMPORT_BYTES = 10 * 1024 * 1024  # 10 MiB
MAX_ROWS = 10_000
MAX_ATOMIC = 9_223_372_036_854_775_807
MIN_ATOMIC = 1
MAX_FIELD_LEN = 4096
MAX_TITLE_LEN = 300
MAX_DESC_LEN = 5000
MAX_SKU_LEN = 128
CS_DOMAIN = b"Mastercoin:CommerceLinkCS:v1\0"
FORMATS = ("shopify", "woocommerce", "square", "gmc")
_DANGEROUS_LEADING = ("=", "+", "-", "@", "|", "\t", "\r", "\n")
_GTIN_LENGTHS = (8, 12, 13, 14)


# ---------------------------------------------------------------- GTIN (GS1)
def gtin_check_digit(data_digits: str) -> int:
    """GS1 check digit for the data digits (all digits except the check)."""
    total = 0
    weight = 3
    for ch in reversed(data_digits):
        total += int(ch) * weight
        weight = 1 if weight == 3 else 3
    return (10 - (total % 10)) % 10


def clean_gtin_raw(raw) -> str:
    if raw is None:
        return ""
    s = str(raw).strip()
    if s.endswith(".0") and s[:-2].isdigit():
        s = s[:-2]
    return re.sub(r"[\s\-]+", "", s)


def validate_gtin(raw) -> bool:
    try:
        normalize_gtin(raw)
        return True
    except (ValueError, TypeError):
        return False


def normalize_gtin(raw) -> str:
    """Validate GS1 check digit; return canonical 14-digit GTIN-14."""
    s = clean_gtin_raw(raw)
    if not s or not s.isascii() or not s.isdigit():
        raise ValueError(f"invalid GTIN (non-numeric): {raw!r}")
    if len(s) not in _GTIN_LENGTHS:
        raise ValueError(f"invalid GTIN length {len(s)}: {raw!r}")
    if gtin_check_digit(s[:-1]) != int(s[-1]):
        raise ValueError(f"invalid GTIN check digit: {raw!r}")
    return s.zfill(14)


def gtin_type(raw) -> str:
    s = clean_gtin_raw(raw)
    return {8: "GTIN-8", 12: "UPC-A", 13: "EAN-13/ISBN-13", 14: "GTIN-14"}.get(len(s), "unknown")


# ------------------------------------------------------------------- pricing
def parse_price_atomic(raw) -> int:
    """Exact decimal-string -> integer atomic (cents, x100). No float ever.

    Rejects empty, non-finite, zero/negative, >2 decimal places (would need
    rounding), and overflow beyond ``1..=9223372036854775807``.
    """
    if raw is None or isinstance(raw, bool) or isinstance(raw, float):
        raise ValueError(f"invalid price: {raw!r}")
    s = str(raw).strip()
    # GMC style: "19.99 USD" / "USD 19.99"
    s = re.sub(r"(?i)\b(USD|EUR|GBP|CAD|AUD)\b", "", s).strip().strip("$£€").strip()
    if not s:
        raise ValueError("empty price")
    try:
        d = Decimal(s)
    except InvalidOperation:
        raise ValueError(f"invalid price: {raw!r}") from None
    if not d.is_finite():
        raise ValueError(f"non-finite price: {raw!r}")
    if d <= 0:
        raise ValueError(f"price must be > 0: {raw!r}")
    # Exactness: at most 2 decimal places, no rounding.
    cents = d * 100
    if cents != cents.to_integral_value():
        raise ValueError(f"price has sub-cent precision (would require rounding): {raw!r}")
    atomic = int(cents)
    if atomic < MIN_ATOMIC or atomic > MAX_ATOMIC:
        raise ValueError(f"price atomic out of range 1..{MAX_ATOMIC}: {raw!r}")
    return atomic


parse_atomic_price = parse_price_atomic


def parse_stock_qty(raw) -> int:
    if raw is None or str(raw).strip() == "":
        return 0
    s = str(raw).strip()
    try:
        d = Decimal(s)
    except InvalidOperation:
        raise ValueError(f"invalid stock qty: {raw!r}") from None
    if not d.is_finite() or d != d.to_integral_value():
        raise ValueError(f"invalid stock qty: {raw!r}")
    return max(0, int(d))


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
    s = "".join(" " if (ord(c) < 0x20 or ord(c) == 0x7F) else c for c in str(value))
    return " ".join(s.split())[:max_len].strip()


def sanitize_csv_cell(value) -> str:
    """Neutralize spreadsheet formula injection on leading = + - @ | tab/CR/LF."""
    text = "" if value is None else str(value)
    collapsed = "".join(
        " " if (c in "\r\n\t\x0b\x0c" or ord(c) < 0x20 or ord(c) == 0x7F) else c
        for c in text
    )
    stripped = text.lstrip(" \t\r\n")
    # Check the *original* leading char too (tab/CR/LF collapse would hide it).
    if text[:1] in _DANGEROUS_LEADING or collapsed.lstrip()[:1] in _DANGEROUS_LEADING:
        return "'" + collapsed
    if stripped[:1] in _DANGEROUS_LEADING:
        return "'" + collapsed
    return collapsed


def json_dumps(obj) -> str:
    return json.dumps(obj, allow_nan=False, ensure_ascii=False, indent=2, sort_keys=True)


# ------------------------------------------------------------- commerce link
def commerce_link_checksum(payload_without_cs: str) -> str:
    """4-byte cs (8 lowercase hex) matching commerce_link.rs uri_checksum."""
    h = hashlib.sha256(CS_DOMAIN + payload_without_cs.encode("utf-8")).digest()
    return h[:4].hex()


def build_draft_pay_uri(*, sku: str, gtin14: str, amount_atomic: int, asset: str = "USD") -> str:
    if not (MIN_ATOMIC <= int(amount_atomic) <= MAX_ATOMIC):
        raise ValueError("amount_atomic out of range")
    payload = f"mastercoin://pay?gtin={gtin14}&sku={sku}&amt={int(amount_atomic)}&asset={asset}"
    return f"{payload}&cs={commerce_link_checksum(payload)}"


def verify_draft_pay_uri(uri: str) -> bool:
    if not isinstance(uri, str) or "&cs=" not in uri:
        return False
    payload, cs = uri.rsplit("&cs=", 1)
    if len(cs) != 8 or any(c not in "0123456789abcdef" for c in cs):
        return False
    return cs == commerce_link_checksum(payload)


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


def _get(row: dict, *names: str) -> str:
    lower = {str(k).strip().lower(): (v if v is not None else "") for k, v in row.items()}
    for n in names:
        if n.lower() in lower and str(lower[n.lower()]).strip() != "":
            return str(lower[n.lower()])
    return ""


def parse_shopify_row(row: dict) -> Product:
    return Product(
        sku=clean_field(_get(row, "Variant SKU", "SKU") or _get(row, "Handle"), MAX_SKU_LEN),
        title=clean_field(_get(row, "Title"), MAX_TITLE_LEN),
        description=clean_field(strip_html(_get(row, "Body (HTML)")), MAX_DESC_LEN),
        gtin_raw=_get(row, "Variant Barcode", "Barcode", "GTIN"),
        price_raw=_get(row, "Variant Price", "Price"),
        stock_qty=parse_stock_qty(_get(row, "Variant Inventory Qty", "Inventory Qty")),
        category=clean_field(_get(row, "Type", "Product Category") or "general", 64),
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
        stock_qty=parse_stock_qty(_get(row, "Stock", "Stock quantity")),
        category=clean_field((_get(row, "Categories", "Category") or "general").split(",")[0], 64),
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
        stock_qty=parse_stock_qty(_get(row, "Current Quantity", "Quantity", "Stock")),
        category=clean_field(_get(row, "Category") or "general", 64),
        source_format="square",
    )


def parse_gmc_row(row: dict) -> Product:
    return Product(
        sku=clean_field(_get(row, "id", "SKU"), MAX_SKU_LEN),
        title=clean_field(_get(row, "title", "Title"), MAX_TITLE_LEN),
        description=clean_field(strip_html(_get(row, "description")), MAX_DESC_LEN),
        gtin_raw=_get(row, "gtin", "GTIN"),
        price_raw=_get(row, "price", "Price"),
        stock_qty=1 if "in stock" in _get(row, "availability").lower() else 0,
        brand=clean_field(_get(row, "brand"), 128),
        mpn=clean_field(_get(row, "mpn"), 128),
        condition=clean_field(_get(row, "condition") or "new", 32),
        availability_raw=_get(row, "availability"),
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
    data = Path(path).read_bytes()
    if len(data) > MAX_IMPORT_BYTES:
        raise ValueError(f"import file exceeds MAX_IMPORT_BYTES ({MAX_IMPORT_BYTES})")
    return data


def parse_import_text(text: str, fmt: str) -> list[Product]:
    if fmt not in ROW_PARSERS:
        raise ValueError(f"unsupported format: {fmt!r} (expected one of {FORMATS})")
    delim = "\t" if fmt == "gmc" else ","
    reader = csv.DictReader(io.StringIO(text), delimiter=delim)
    if reader.fieldnames is None:
        raise ValueError("empty import (no header row)")
    products: list[Product] = []
    for i, row in enumerate(reader):
        if i >= MAX_ROWS:
            raise ValueError(f"import exceeds MAX_ROWS ({MAX_ROWS})")
        # Skip fully-empty trailing rows.
        if not any(str(v).strip() for v in row.values() if v is not None):
            continue
        products.append(ROW_PARSERS[fmt](row))
    return products


def load_products(path, fmt: str) -> list[Product]:
    return parse_import_text(read_import_bytes(path).decode("utf-8-sig"), fmt)


# ------------------------------------------------------------------ artifacts
def product_to_offer(p: Product) -> dict:
    if not p.sku:
        raise ValueError("missing SKU/id")
    if not p.title:
        raise ValueError(f"missing title for SKU {p.sku!r}")
    gtin14 = normalize_gtin(p.gtin_raw)  # raises on bad check digit
    atomic = parse_price_atomic(p.price_raw)
    avail = "in_stock" if p.stock_qty > 0 else "out_of_stock"
    if p.availability_raw and "out" in p.availability_raw.lower():
        avail = "out_of_stock"
    offer = {
        "sku": p.sku,
        "title": p.title,
        "description": p.description,
        "gtin14": gtin14,
        "gtin_type": gtin_type(p.gtin_raw),
        "price_atomic": atomic,
        "currency": "USD",
        "availability": avail,
        "stock_qty": p.stock_qty,
        "condition": p.condition or "new",
        "category": p.category or "general",
        "pay_uri": build_draft_pay_uri(sku=p.sku, gtin14=gtin14, amount_atomic=atomic),
        "source_format": p.source_format,
    }
    if p.brand:
        offer["brand"] = p.brand
    if p.mpn:
        offer["mpn"] = p.mpn
    return offer


def build_offers(products: list[Product]) -> tuple[dict, dict]:
    offers, errors = [], []
    for idx, p in enumerate(products, start=2):  # row 1 = header
        try:
            offers.append(product_to_offer(p))
        except ValueError as e:
            errors.append({"row": idx, "sku": p.sku, "reason": str(e)})
    report = {
        "total_rows": len(products),
        "accepted": len(offers),
        "rejected": len(errors),
        "errors": errors,
    }
    return {"schema": "mastercoin/universal-shopping-sku/v1", "offers": offers,
            "validation_report": report}, report


def build_pos_feed(offers: list[dict], zip3: str, same_day_cutoff_hour: int = 14) -> dict:
    z = str(zip3).strip()
    if not (len(z) == 3 and z.isdigit()):
        raise ValueError("zip3 must be exactly 3 digits")
    if not (0 <= int(same_day_cutoff_hour) <= 23):
        raise ValueError("same_day_cutoff_hour must be 0..23")
    entries = [{
        "sku": o["sku"], "gtin14": o["gtin14"], "zip3": z,
        "same_day_cutoff_hour": int(same_day_cutoff_hour),
        "stock_qty": o["stock_qty"], "availability": o["availability"],
    } for o in offers]
    return {"schema": "mastercoin/zip3-pos/v1", "zip3": z,
            "same_day_cutoff_hour": int(same_day_cutoff_hour), "entries": entries}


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


def build_freebay_bundle(offers: list[dict], seller: str = "merchant") -> dict:
    seller_c = clean_field(seller, 128) or "merchant"
    listings = []
    for o in offers:
        lid = re.sub(r"[^A-Za-z0-9_\-\.]", "-", o["sku"])[:128] or "item"
        listings.append({
            "id": lid,
            "seller": seller_c,
            "title": o["title"][:160],
            "description": o["description"][:2000],
            "category": (o.get("category") or "general")[:64],
            "price_atomic": o["price_atomic"],
            "quantity": max(1, int(o["stock_qty"])),
        })
    return {"schema": "mastercoin/freebay-bundle/v1", "listings": listings}


def offers_to_csv(offers: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["sku", "title", "gtin14", "price_atomic", "currency", "availability", "stock_qty", "pay_uri"])
    for o in offers:
        w.writerow([sanitize_csv_cell(o["sku"]), sanitize_csv_cell(o["title"]), o["gtin14"],
                    o["price_atomic"], o["currency"], o["availability"], o["stock_qty"],
                    sanitize_csv_cell(o["pay_uri"])])
    return buf.getvalue()


def convert(path, fmt: str, *, zip3: str = "000", same_day_cutoff_hour: int = 14,
            seller: str = "merchant") -> dict:
    products = load_products(path, fmt)
    offers_doc, report = build_offers(products)
    offers = offers_doc["offers"]
    pos = build_pos_feed(offers, zip3, same_day_cutoff_hour)
    assert_no_pii(pos)
    return {"offers": offers_doc, "pos_feed": pos,
            "freebay_bundle": build_freebay_bundle(offers, seller),
            "validation_report": report}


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
        result = convert(args.input, args.fmt, zip3=args.zip3,
                           same_day_cutoff_hour=args.same_day_cutoff_hour, seller=args.seller)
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
