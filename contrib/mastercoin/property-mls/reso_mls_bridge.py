#!/usr/bin/env python3
"""Open MLS RESO/IDX feed importer (stdlib only, fail-closed).

Converts RESO Web API Property JSON and MLS IDX CSV exports into normalized
Open MLS listings under schema ``mastercoin-open-mls/v1``.

Validation is fail-closed: any malformed record rejects the whole import.
Post-NAR settlement rules are enforced: transparent offered buyer-broker
compensation, hard caps, and a 0% MLS cartel cut in closing splits.
"""
from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import asdict, dataclass

SCHEMA = "mastercoin-open-mls/v1"
MAX_INPUT_BYTES = 10 * 1024 * 1024
MAX_ROWS = 10_000
MAX_PRICE = (1 << 63) - 1
MAX_BUYER_BROKER_BPS = 500
MAX_LISTING_BROKER_BPS = 500
MAX_TITLE_FEE_BPS = 300
MLS_CUT_BPS = 0  # 0% MLS cartel cut, always.
BPS_DENOMINATOR = 10_000

GEOHASH_ALPHABET = frozenset("0123456789bcdefghjkmnpqrstuvwxyz")
PARCEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9\-]{2,63}$")
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


class ImportRejected(ValueError):
    """Raised when an import fails validation (fail-closed)."""


def _fail(msg: str) -> None:
    raise ImportRejected(msg)


def _check_size(text: str) -> None:
    if not isinstance(text, str):
        _fail("input must be text")
    if len(text.encode("utf-8")) > MAX_INPUT_BYTES:
        _fail("input exceeds maximum size")


def validate_parcel_id(value) -> str:
    if not isinstance(value, str) or not PARCEL_RE.match(value):
        _fail(f"invalid parcel_id: {value!r}")
    return value


def validate_geohash(value) -> str:
    if not isinstance(value, str):
        _fail("geohash must be a string")
    gh = value.lower()
    if not (4 <= len(gh) <= 12):
        _fail("geohash length must be 4..=12")
    if any(c not in GEOHASH_ALPHABET for c in gh):
        _fail("geohash contains non-base32 characters")
    return gh


def _pos_int(value, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        _fail(f"{field} must be an integer")
    return value


def validate_sqft(value) -> int:
    v = _pos_int(value, "sqft")
    if v <= 0:
        _fail("sqft must be > 0")
    return v


def validate_price(value) -> int:
    v = _pos_int(value, "asking_price")
    if v <= 0:
        _fail("asking_price must be > 0")
    if v > MAX_PRICE:
        _fail("asking_price exceeds (1<<63)-1")
    return v


def validate_bps(value, field: str, cap: int) -> int:
    v = _pos_int(value, field)
    if v < 0:
        _fail(f"{field} must be >= 0")
    if v > cap:
        _fail(f"{field}={v} exceeds post-NAR cap {cap} bps")
    return v


def neutralize_formula(value: str) -> str:
    """Neutralize spreadsheet formula injection in a text field.

    A leading formula trigger character is escaped with a leading single
    quote so spreadsheet applications render the value as inert text.
    """
    if not isinstance(value, str):
        _fail("text field must be a string")
    stripped = value.lstrip(" ")
    if stripped[:1] in _FORMULA_PREFIXES:
        return "'" + value
    return value


@dataclass(frozen=True)
class OpenMlsListing:
    schema: str
    parcel_id: str
    geohash: str
    sqft: int
    asking_price: int
    offered_buyer_broker_bps: int
    listing_broker_bps: int
    title_fee_bps: int
    address: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _listing_from_fields(f: dict) -> OpenMlsListing:
    try:
        return OpenMlsListing(
            schema=SCHEMA,
            parcel_id=validate_parcel_id(f.get("parcel_id")),
            geohash=validate_geohash(f.get("geohash")),
            sqft=validate_sqft(f.get("sqft")),
            asking_price=validate_price(f.get("asking_price")),
            offered_buyer_broker_bps=validate_bps(
                f.get("offered_buyer_broker_bps", 0),
                "offered_buyer_broker_bps", MAX_BUYER_BROKER_BPS),
            listing_broker_bps=validate_bps(
                f.get("listing_broker_bps", 0),
                "listing_broker_bps", MAX_LISTING_BROKER_BPS),
            title_fee_bps=validate_bps(
                f.get("title_fee_bps", 0),
                "title_fee_bps", MAX_TITLE_FEE_BPS),
            address=neutralize_formula(str(f.get("address", ""))),
        )
    except ImportRejected:
        raise
    except Exception as exc:  # fail closed on anything unexpected
        raise ImportRejected(str(exc)) from exc


# RESO Web API Property field names -> normalized field names.
_RESO_MAP = {
    "ParcelNumber": "parcel_id",
    "parcel_id": "parcel_id",
    "Geohash": "geohash",
    "geohash": "geohash",
    "LivingArea": "sqft",
    "sqft": "sqft",
    "ListPrice": "asking_price",
    "asking_price": "asking_price",
    "BuyerBrokerCompensationBps": "offered_buyer_broker_bps",
    "offered_buyer_broker_bps": "offered_buyer_broker_bps",
    "ListingBrokerCompensationBps": "listing_broker_bps",
    "listing_broker_bps": "listing_broker_bps",
    "TitleFeeBps": "title_fee_bps",
    "title_fee_bps": "title_fee_bps",
    "UnparsedAddress": "address",
    "address": "address",
}


def import_reso_json(text: str) -> list:
    """Import a RESO Web API Property JSON payload. Fail-closed."""
    _check_size(text)
    try:
        data = json.loads(text)
    except Exception as exc:
        raise ImportRejected(f"invalid JSON: {exc}") from exc
    if isinstance(data, dict):
        rows = data.get("value")
        if rows is None:
            rows = [data]
    elif isinstance(data, list):
        rows = data
    else:
        _fail("RESO payload must be an object or array")
    if not isinstance(rows, list) or not rows:
        _fail("RESO payload contains no records")
    if len(rows) > MAX_ROWS:
        _fail("too many records")
    out = []
    for row in rows:
        if not isinstance(row, dict):
            _fail("RESO record must be an object")
        fields = {}
        for key, val in row.items():
            norm = _RESO_MAP.get(key)
            if norm is not None:
                fields[norm] = val
        out.append(_listing_from_fields(fields))
    return out


def _csv_int(raw, field: str) -> int:
    if raw is None or str(raw).strip() == "":
        _fail(f"missing {field}")
    s = str(raw).strip()
    if s.startswith("'"):
        _fail(f"formula-injection value rejected for numeric field {field}")
    try:
        return int(s, 10)
    except ValueError:
        _fail(f"{field} is not an integer: {raw!r}")


def import_idx_csv(text: str) -> list:
    """Import an MLS IDX CSV export. Fail-closed; text fields are
    formula-neutralized, formula values in numeric fields are rejected."""
    _check_size(text)
    reader = csv.DictReader(io.StringIO(text))
    if reader.fieldnames is None:
        _fail("CSV has no header row")
    header = {(_RESO_MAP.get(h.strip(), h.strip())): h for h in reader.fieldnames}
    required = {"parcel_id", "geohash", "sqft", "asking_price"}
    if not required.issubset(set(header)):
        _fail(f"CSV missing required columns: {sorted(required - set(header))}")
    out = []
    for raw_row in reader:
        if len(out) >= MAX_ROWS:
            _fail("too many rows")
        if raw_row is None or all(v is None or str(v).strip() == "" for v in raw_row.values()):
            continue
        fields = {}
        for norm, orig in header.items():
            val = raw_row.get(orig)
            if norm in ("sqft", "asking_price", "offered_buyer_broker_bps",
                        "listing_broker_bps", "title_fee_bps"):
                if val is not None and str(val).strip() != "":
                    fields[norm] = _csv_int(val, norm)
            elif norm == "address":
                fields[norm] = neutralize_formula(val or "")
            elif norm in ("parcel_id", "geohash"):
                fields[norm] = (val or "").strip()
        out.append(_listing_from_fields(fields))
    if not out:
        _fail("CSV contains no records")
    return out


def calc_closing_split(asking_price: int, offered_buyer_broker_bps: int = 0,
                       listing_broker_bps: int = 0, title_fee_bps: int = 0) -> dict:
    """Exact closing payout split. Integer floor per leg; every remainder
    cent stays with the seller, so the legs conserve the price exactly.
    The MLS cut is hard-wired to 0 bps (0% cartel cut)."""
    price = validate_price(asking_price)
    b = validate_bps(offered_buyer_broker_bps, "offered_buyer_broker_bps", MAX_BUYER_BROKER_BPS)
    l = validate_bps(listing_broker_bps, "listing_broker_bps", MAX_LISTING_BROKER_BPS)
    t = validate_bps(title_fee_bps, "title_fee_bps", MAX_TITLE_FEE_BPS)
    buyer_amt = price * b // BPS_DENOMINATOR
    listing_amt = price * l // BPS_DENOMINATOR
    title_amt = price * t // BPS_DENOMINATOR
    mls_amt = price * MLS_CUT_BPS // BPS_DENOMINATOR
    seller_net = price - buyer_amt - listing_amt - title_amt - mls_amt
    split = {
        "schema": SCHEMA,
        "asking_price": price,
        "buyer_broker_amount": buyer_amt,
        "listing_broker_amount": listing_amt,
        "title_fee_amount": title_amt,
        "mls_cut_amount": mls_amt,
        "mls_cut_bps": MLS_CUT_BPS,
        "seller_net": seller_net,
    }
    total = buyer_amt + listing_amt + title_amt + mls_amt + seller_net
    if total != price:  # conservation invariant; unreachable by construction
        raise ImportRejected("closing split does not conserve the price")
    split["total"] = total
    return split


class OpenMlsRegistry:
    """In-memory registry of normalized Open MLS listings, keyed by parcel."""

    def __init__(self) -> None:
        self._by_parcel: dict = {}

    def add(self, listing: OpenMlsListing) -> None:
        if listing.parcel_id in self._by_parcel:
            _fail(f"duplicate parcel_id: {listing.parcel_id}")
        self._by_parcel[listing.parcel_id] = listing

    def add_all(self, listings) -> None:
        for item in listings:
            self.add(item)

    def get(self, parcel_id: str):
        return self._by_parcel.get(parcel_id)

    def __len__(self) -> int:
        return len(self._by_parcel)

    def to_dict(self) -> dict:
        return {"schema": SCHEMA,
                "listings": [self._by_parcel[k].to_dict() for k in sorted(self._by_parcel)]}
