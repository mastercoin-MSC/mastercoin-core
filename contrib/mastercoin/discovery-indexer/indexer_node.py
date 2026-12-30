#!/usr/bin/env python3
"""Sharded HTTP/JSON Mastercoin Discovery Indexer (stdlib only).

Hardening: strict Content-Length, no Transfer-Encoding, HTTP/1.1 error
connection-close anti-smuggling, process_request BoundedSemaphore before
thread spawn, 5 s socket timeout, RLock, allow_nan=False, deep JSON bounds,
RFC 8259 application/json Content-Type, strict same-origin CSRF checks,
UTF-8 bytes hmac.compare_digest admin-token auth, domain-separated PoW
anti-replay, (seller, listing_id) composite keys, origin-to-merchant
binding, and atomic two-phase manifest ingestion.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import hmac
import ipaddress
import json
import math
import re
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

try:
    from catalog_crawler import (
        ManifestError,
        canonical_origin,
        compute_merkle_root,
        gtin_shard_bucket,
        parse_manifest_bytes,
        validate_geohash,
        validate_gtin14,
        validate_manifest,
        validate_zip3,
    )
except ImportError:  # package / test import via relative path insertion
    from .catalog_crawler import (  # type: ignore
        ManifestError,
        canonical_origin,
        compute_merkle_root,
        gtin_shard_bucket,
        parse_manifest_bytes,
        validate_geohash,
        validate_gtin14,
        validate_manifest,
        validate_zip3,
    )

MAX_BODY_BYTES = 65_536
MAX_UNVERIFIED_PER_SELLER = 3
MAX_RESULTS_PER_QUERY = 100
MAX_LIMIT = 100
MAX_TOTAL_LISTINGS = 4_096
MAX_TOTAL_TOMBSTONES = 4_096
MAX_MANIFEST_REVISIONS = 1_024
MAX_INGEST_BATCH = 128
MAX_QUERY_FIELDS = 64
MAX_JSON_DEPTH = 16
MAX_JSON_NODES = 16_384
MAX_STRING_LEN = 4_096
MAX_ID_LEN = 128
MAX_USED_POW_STAMPS = 8_192
I64_MAX = 9_223_372_036_854_775_807
SOCKET_TIMEOUT = 5.0
MAX_CONCURRENT = 32
POW_DIFFICULTY_BITS = 8
CURATOR_FEE_BPS_MAX = 250
POW_DOMAIN_TAG = b"Mastercoin/DiscoveryPoW/v1\0"

_ASCII_DIGITS_RE = re.compile(r"\A[0-9]+\Z", re.ASCII)


def _reject_constant(x):
    raise ValueError(f"non-finite constant {x!r}")


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _has_control_chars(s):
    return any(ord(c) < 0x20 or ord(c) == 0x7F for c in s)


def _is_loopback_bind(bind):
    if not isinstance(bind, str):
        return False
    host = bind.strip().lower()
    if not host:
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _validate_json_value(obj, max_depth=MAX_JSON_DEPTH, max_str_len=MAX_STRING_LEN,
                         max_nodes=MAX_JSON_NODES):
    """Iterative deep JSON validator (zero recursion -> no RecursionError)."""
    stack = [(obj, 0)]
    nodes = 0
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise ValueError("json nesting depth exceeded")
        nodes += 1
        if nodes > max_nodes:
            raise ValueError("json structure too large")
        if isinstance(cur, str):
            if len(cur) > max_str_len:
                raise ValueError("string too long")
            if _has_control_chars(cur):
                raise ValueError("control char in string")
        elif isinstance(cur, float):
            if not math.isfinite(cur):
                raise ValueError("non-finite number")
        elif isinstance(cur, dict):
            for k, v in cur.items():
                if not isinstance(k, str):
                    raise ValueError("object key must be string")
                if len(k) > max_str_len:
                    raise ValueError("key too long")
                if _has_control_chars(k):
                    raise ValueError("control char in key")
                stack.append((v, depth + 1))
        elif isinstance(cur, list):
            for v in cur:
                stack.append((v, depth + 1))
        elif cur is None or isinstance(cur, (bool, int)):
            continue
        else:
            raise ValueError(f"unsupported value type: {type(cur).__name__}")


def _canonical(obj):
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def _len_prefixed_bytes(data: bytes) -> bytes:
    if len(data) > 0xFFFFFFFF:
        raise ValueError("field too large for u32 length prefix")
    return len(data).to_bytes(4, "big") + data


def _pow_preimage(payload_obj, nonce, epoch_id=None) -> bytes:
    """Build 1-to-1 injective domain-separated binary preimage for Discovery PoW."""
    if not isinstance(payload_obj, dict):
        raise ValueError("pow payload must be object")
    if not isinstance(nonce, str) or not nonce or len(nonce) > 128 or _has_control_chars(nonce):
        raise ValueError("invalid pow nonce")

    seller = payload_obj.get("seller") or payload_obj.get("merchant_pubkey")
    lid = payload_obj.get("listing_id") or payload_obj.get("id")
    if not isinstance(seller, str) or not seller or len(seller) > MAX_ID_LEN or _has_control_chars(seller):
        raise ValueError("invalid seller for pow")
    if not isinstance(lid, str) or not lid or len(lid) > MAX_ID_LEN or _has_control_chars(lid):
        raise ValueError("invalid listing_id for pow")

    rev = payload_obj.get("revision", 1)
    if not _is_int(rev) or not (1 <= rev <= I64_MAX):
        raise ValueError("invalid revision for pow")

    ep = payload_obj.get("pow_epoch", 0) if epoch_id is None else epoch_id
    if not _is_int(ep) or not (0 <= ep <= I64_MAX):
        raise ValueError("invalid pow_epoch for pow")

    base = {k: v for k, v in payload_obj.items() if k not in ("pow_nonce", "shard")}
    payload_digest = hashlib.sha256(_canonical(base)).digest()

    seller_b = seller.encode("utf-8")
    lid_b = lid.encode("utf-8")
    nonce_b = nonce.encode("utf-8")

    return (
        POW_DOMAIN_TAG
        + ep.to_bytes(8, "big")
        + _len_prefixed_bytes(seller_b)
        + _len_prefixed_bytes(lid_b)
        + rev.to_bytes(8, "big")
        + payload_digest
        + _len_prefixed_bytes(nonce_b)
    )


def pow_stamp_digest(payload_obj, nonce, epoch_id=None) -> bytes:
    """Return 32-byte domain-separated SHA-256 digest of a PoW admission stamp."""
    return hashlib.sha256(_pow_preimage(payload_obj, nonce, epoch_id=epoch_id)).digest()


def verify_pow(payload_obj, nonce, difficulty_bits=POW_DIFFICULTY_BITS, epoch_id=None):
    """Verify domain-separated Discovery PoW stamp has >= difficulty_bits leading zero bits."""
    if not _is_int(difficulty_bits) or not (0 <= difficulty_bits <= 256):
        return False
    try:
        digest = pow_stamp_digest(payload_obj, nonce, epoch_id=epoch_id)
    except (ValueError, TypeError):
        return False
    bits = 0
    for byte in digest:
        if byte == 0:
            bits += 8
            continue
        bits += 8 - byte.bit_length()
        break
    return bits >= difficulty_bits


def find_pow(payload_obj, difficulty_bits=POW_DIFFICULTY_BITS, limit=200_000, epoch_id=None):
    for i in range(limit):
        nonce = str(i)
        if verify_pow(payload_obj, nonce, difficulty_bits=difficulty_bits, epoch_id=epoch_id):
            return nonce
    return None


class IndexerState:
    def __init__(
        self,
        supported_shards=None,
        trusted_sellers=None,
        curator_fee_bps=0,
        max_total_listings=MAX_TOTAL_LISTINGS,
        max_total_tombstones=MAX_TOTAL_TOMBSTONES,
        max_manifest_revisions=MAX_MANIFEST_REVISIONS,
        max_used_pow_stamps=MAX_USED_POW_STAMPS,
    ):
        if curator_fee_bps is None:
            curator_fee_bps = 0
        if not _is_int(curator_fee_bps) or not (0 <= curator_fee_bps <= CURATOR_FEE_BPS_MAX):
            raise ValueError("curator_fee_bps <= 250 required")
        self.curator_fee_bps = curator_fee_bps
        self.supported_shards = (
            sorted(supported_shards) if supported_shards is not None else list(range(256))
        )
        for s in self.supported_shards:
            if not _is_int(s) or not (0 <= s <= 255):
                raise ValueError("shard 0..255")
        if not _is_int(max_total_listings) or max_total_listings < 1:
            raise ValueError("max_total_listings >= 1 required")
        if not _is_int(max_total_tombstones) or max_total_tombstones < 1:
            raise ValueError("max_total_tombstones >= 1 required")
        if not _is_int(max_manifest_revisions) or max_manifest_revisions < 1:
            raise ValueError("max_manifest_revisions >= 1 required")
        if not _is_int(max_used_pow_stamps) or max_used_pow_stamps < 1:
            raise ValueError("max_used_pow_stamps >= 1 required")
        self.max_total_listings = max_total_listings
        self.max_total_tombstones = max_total_tombstones
        self.max_manifest_revisions = max_manifest_revisions
        self.max_used_pow_stamps = max_used_pow_stamps

        self.trusted_sellers = set(trusted_sellers or [])
        self.listings = {}           # (seller, listing_id) -> listing dict
        self.tombstones = {}         # (seller, listing_id) -> tombstone dict (highest revision)
        self.manifest_revisions = {} # merchant_pubkey -> revision
        self.origin_owners = {}      # canonical_origin -> merchant_pubkey
        self.used_pow_stamps = set() # set[bytes] of consumed 32-byte PoW digests
        self._pow_stamp_epochs = {}  # dict[bytes, int] stamp -> epoch_id
        self.min_epoch_id = 0
        self.lock = threading.RLock()

    def advance_min_epoch(self, new_min_epoch):
        """Monotonically advance `min_epoch_id` and prune PoW stamps from older epochs."""
        if not _is_int(new_min_epoch) or not (0 <= new_min_epoch <= I64_MAX):
            raise ValueError("new_min_epoch must be non-negative int")
        with self.lock:
            if new_min_epoch < self.min_epoch_id:
                raise ValueError("min_epoch_id must be monotonic")
            self.min_epoch_id = new_min_epoch
            expired = [st for st, ep in self._pow_stamp_epochs.items() if ep < new_min_epoch]
            for st in expired:
                self._pow_stamp_epochs.pop(st, None)
                self.used_pow_stamps.discard(st)
            return len(expired)

    def _seller_of(self, listing, default_seller=None):
        return listing.get("seller") or listing.get("merchant_pubkey") or default_seller

    def _prepare_listing_locked(
        self,
        raw_listing,
        staged_listings,
        staged_pow_stamps,
        default_seller=None,
        enforce_seller=None,
    ):
        """Validate a single listing without mutating IndexerState; record into staging maps."""
        if not isinstance(raw_listing, dict):
            raise ValueError("listing must be object")
        _validate_json_value(raw_listing)
        listing = copy.deepcopy(raw_listing)

        lid = listing.get("listing_id") or listing.get("id")
        if not isinstance(lid, str) or not lid or len(lid) > MAX_ID_LEN or _has_control_chars(lid):
            raise ValueError("listing_id required (1..128 chars, no control chars)")

        seller = self._seller_of(listing, default_seller)
        if not isinstance(seller, str) or not seller or len(seller) > MAX_ID_LEN or _has_control_chars(seller):
            raise ValueError("seller required (1..128 chars, no control chars)")

        if enforce_seller is not None and seller != enforce_seller:
            raise ValueError("manifest item seller does not match merchant_pubkey")

        listing["listing_id"] = lid
        listing["seller"] = seller

        if "gtin14" in listing and listing["gtin14"] is not None:
            validate_gtin14(listing["gtin14"])
            listing["shard"] = gtin_shard_bucket(listing["gtin14"])
        if "zip3" in listing and listing["zip3"] is not None:
            validate_zip3(listing["zip3"])
        if "geohash" in listing and listing["geohash"] is not None:
            validate_geohash(listing["geohash"])
        if "price_atomic" in listing and listing["price_atomic"] is not None:
            if not _is_int(listing["price_atomic"]) or not (1 <= listing["price_atomic"] <= I64_MAX):
                raise ValueError("price_atomic must be int 1..=i64::MAX")

        rev = listing.get("revision", 1)
        if not _is_int(rev) or not (1 <= rev <= I64_MAX):
            raise ValueError("listing revision >= 1 required")
        listing["revision"] = rev

        key = (seller, lid)

        # Tombstone suppresses resurrection at <= tombstone revision
        tomb = self.tombstones.get(key)
        if tomb is not None and rev <= tomb.get("revision", 0):
            raise ValueError("listing suppressed by tombstone revision")

        # Monotonic revision enforcement against existing & staged listings for (seller, lid)
        existing = staged_listings.get(key)
        if existing is None:
            existing = self.listings.get(key)
        if existing is not None:
            existing_rev = existing.get("revision", 1)
            if rev <= existing_rev:
                raise ValueError("listing revision downgrade/replay rejected")

        # Total listings capacity check (counting new keys in staged_listings)
        is_new_key = key not in self.listings and key not in staged_listings
        if is_new_key:
            new_staged_count = sum(1 for k in staged_listings if k not in self.listings)
            if len(self.listings) + new_staged_count >= self.max_total_listings:
                raise ValueError("MAX_TOTAL_LISTINGS exceeded")

        # Server-bound trusted seller check (never trust client-supplied `verified`)
        is_verified = seller in self.trusted_sellers
        pow_entry = None
        if not is_verified:
            if is_new_key:
                active_keys = set(k for k in self.listings if k[0] == seller)
                active_keys.update(k for k in staged_listings if k[0] == seller)
                if len(active_keys) >= MAX_UNVERIFIED_PER_SELLER:
                    raise ValueError("MAX_UNVERIFIED_PER_SELLER exceeded")

            # Unverified sellers MUST provide fresh valid PoW on BOTH creates AND updates!
            epoch_id = listing.get("pow_epoch", 0)
            if not _is_int(epoch_id) or not (0 <= epoch_id <= I64_MAX):
                raise ValueError("pow_epoch must be non-negative int")
            if epoch_id < self.min_epoch_id:
                raise ValueError("pow_epoch below min_epoch_id")

            nonce = listing.get("pow_nonce")
            base = {k: v for k, v in listing.items() if k not in ("pow_nonce", "shard")}
            if not nonce or not verify_pow(base, nonce, epoch_id=epoch_id):
                raise ValueError("PoW admission required for unverified seller")

            stamp = pow_stamp_digest(base, nonce, epoch_id=epoch_id)
            if stamp in self.used_pow_stamps or stamp in staged_pow_stamps:
                raise ValueError("PoW stamp already consumed (replay rejected)")
            pow_entry = (stamp, epoch_id)

        staged_listings[key] = listing
        if pow_entry is not None:
            staged_pow_stamps[pow_entry[0]] = pow_entry[1]
        return listing

    def _plan_pow_commit_locked(self, staged_pow_stamps):
        """Ensure bounded PoW stamp table can accommodate staged stamps without dropping active epochs.

        Returns `(new_min_epoch_id, stamps_to_prune)` or raises `ValueError` fail-closed.
        """
        if not staged_pow_stamps:
            return self.min_epoch_id, []

        needed = len(self.used_pow_stamps) + len(staged_pow_stamps)
        if needed <= self.max_used_pow_stamps:
            return self.min_epoch_id, []

        # Attempt monotonic epoch pruning while keeping all staged stamps valid
        min_staged_epoch = min(staged_pow_stamps.values())
        candidate_epochs = sorted(set(self._pow_stamp_epochs.values()))
        new_min = self.min_epoch_id
        prunable = []
        remaining = len(self.used_pow_stamps)

        for ep in candidate_epochs:
            if remaining + len(staged_pow_stamps) <= self.max_used_pow_stamps:
                break
            if ep >= min_staged_epoch:
                break
            # Prune everything <= ep by advancing min_epoch_id to ep + 1
            next_min = ep + 1
            batch = [st for st, e in self._pow_stamp_epochs.items() if e <= ep and e >= new_min]
            prunable.extend(batch)
            remaining -= len(batch)
            new_min = next_min

        if remaining + len(staged_pow_stamps) > self.max_used_pow_stamps:
            raise ValueError("PoW replay table capacity exceeded")
        return new_min, prunable

    def _commit_staged_locked(self, staged_listings, staged_pow_stamps, new_min_epoch, prunable):
        if new_min_epoch > self.min_epoch_id:
            self.min_epoch_id = new_min_epoch
        for st in prunable:
            self._pow_stamp_epochs.pop(st, None)
            self.used_pow_stamps.discard(st)
        for st, ep in staged_pow_stamps.items():
            self.used_pow_stamps.add(st)
            self._pow_stamp_epochs[st] = ep
        for key, listing in staged_listings.items():
            self.listings[key] = listing

    # ---------- ingest ----------
    def ingest_manifest(self, manifest, source_url=None):
        """Two-phase atomic manifest ingestion: validate 100% before mutating any state."""
        validate_manifest(manifest, source_url=source_url)
        pub = manifest["merchant_pubkey"]
        rev = manifest["revision"]

        origin = None
        if manifest.get("catalog_url") is not None:
            origin = canonical_origin(manifest["catalog_url"])
        elif source_url is not None:
            origin = canonical_origin(source_url)

        with self.lock:
            prev = self.manifest_revisions.get(pub)
            if prev is not None and rev <= prev:
                raise ValueError("revision not monotonic")
            if prev is None and len(self.manifest_revisions) >= self.max_manifest_revisions:
                raise ValueError("MAX_MANIFEST_REVISIONS exceeded")

            if origin is not None:
                owner = self.origin_owners.get(origin)
                if owner is not None and owner != pub:
                    raise ValueError(f"origin {origin} already bound to another merchant_pubkey")
                if owner is None and len(self.origin_owners) >= self.max_manifest_revisions:
                    raise ValueError("origin registry capacity exceeded")

            # Phase 1: validate and stage ALL items before mutating state
            staged_listings = {}
            staged_pow_stamps = {}
            ingested_count = 0
            for it in manifest.get("items", []) or []:
                if isinstance(it, dict) and ("listing_id" in it or "id" in it):
                    self._prepare_listing_locked(
                        it,
                        staged_listings,
                        staged_pow_stamps,
                        default_seller=pub,
                        enforce_seller=pub,
                    )
                    ingested_count += 1

            new_min_epoch, prunable = self._plan_pow_commit_locked(staged_pow_stamps)

            # Phase 2: atomic commit (cannot fail)
            self.manifest_revisions[pub] = rev
            if origin is not None:
                self.origin_owners[origin] = pub
            self._commit_staged_locked(staged_listings, staged_pow_stamps, new_min_epoch, prunable)

            return {"manifest_revision": rev, "listings_ingested": ingested_count}

    def ingest_listing(self, listing):
        if not isinstance(listing, dict):
            raise ValueError("listing must be object")
        with self.lock:
            staged_listings = {}
            staged_pow_stamps = {}
            prepared = self._prepare_listing_locked(listing, staged_listings, staged_pow_stamps)
            new_min_epoch, prunable = self._plan_pow_commit_locked(staged_pow_stamps)
            self._commit_staged_locked(staged_listings, staged_pow_stamps, new_min_epoch, prunable)
            return copy.deepcopy(prepared)

    def ingest_tombstone(self, tomb):
        if not isinstance(tomb, dict):
            raise ValueError("tombstone must be object")
        _validate_json_value(tomb)
        ttype = tomb.get("type") or tomb.get("kind")
        if ttype not in ("SoldOut", "Delisted"):
            raise ValueError("tombstone type must be SoldOut/Delisted")
        lid = tomb.get("listing_id") or tomb.get("id")
        if not isinstance(lid, str) or not lid or len(lid) > MAX_ID_LEN or _has_control_chars(lid):
            raise ValueError("tombstone listing_id required (1..128 chars, no control chars)")
        seller = tomb.get("seller") or tomb.get("merchant_pubkey")
        if not isinstance(seller, str) or not seller or len(seller) > MAX_ID_LEN or _has_control_chars(seller):
            raise ValueError("tombstone seller required (1..128 chars, no control chars)")
        rev = tomb.get("revision")
        if not _is_int(rev) or not (1 <= rev <= I64_MAX):
            raise ValueError("tombstone revision >= 1 required")

        norm = copy.deepcopy(tomb)
        norm["type"] = ttype
        norm["listing_id"] = lid
        norm["seller"] = seller
        norm["revision"] = rev
        key = (seller, lid)

        with self.lock:
            existing_listing = self.listings.get(key)
            if existing_listing is not None and rev < existing_listing.get("revision", 1):
                raise ValueError("tombstone revision lower than active listing revision")
            prev = self.tombstones.get(key)
            if prev is not None and rev <= prev.get("revision", 0):
                raise ValueError("tombstone revision not monotonic")
            if prev is None and len(self.tombstones) >= self.max_total_tombstones:
                raise ValueError("MAX_TOTAL_TOMBSTONES exceeded")
            self.tombstones[key] = norm
            self.listings.pop(key, None)
            return copy.deepcopy(norm)

    def ingest(self, payload):
        if not isinstance(payload, dict):
            raise ValueError("payload must be object")
        _validate_json_value(payload)
        if len(payload) > MAX_QUERY_FIELDS:
            raise ValueError("too many top-level fields")
        if len(_canonical(payload)) > MAX_BODY_BYTES * 4:
            raise ValueError("payload too large")

        # Validate batch container types and bounds BEFORE mutating anything
        listings_batch = payload.get("listings")
        if listings_batch is not None:
            if not isinstance(listings_batch, list):
                raise ValueError("listings must be list")
            if len(listings_batch) > MAX_INGEST_BATCH:
                raise ValueError("listings batch exceeds MAX_INGEST_BATCH")

        tombstones_batch = payload.get("tombstones")
        if tombstones_batch is not None:
            if not isinstance(tombstones_batch, list):
                raise ValueError("tombstones must be list")
            if len(tombstones_batch) > MAX_INGEST_BATCH:
                raise ValueError("tombstones batch exceeds MAX_INGEST_BATCH")

        if "listing" in payload and payload["listing"] is not None and not isinstance(payload["listing"], dict):
            raise ValueError("listing must be object")
        if "manifest" in payload and payload["manifest"] is not None and not isinstance(payload["manifest"], dict):
            raise ValueError("manifest must be object")

        out = {"listings": 0, "tombstones": 0, "manifests": 0}
        with self.lock:
            if payload.get("manifest") is not None:
                self.ingest_manifest(payload["manifest"])
                out["manifests"] += 1
            if payload.get("version") == 1 and "merchant_pubkey" in payload:
                self.ingest_manifest(payload)
                out["manifests"] += 1
            for item in listings_batch or []:
                self.ingest_listing(item)
                out["listings"] += 1
            if payload.get("listing") is not None:
                self.ingest_listing(payload["listing"])
                out["listings"] += 1
            if payload.get("type") in ("SoldOut", "Delisted"):
                self.ingest_tombstone(payload)
                out["tombstones"] += 1
            for tomb in tombstones_batch or []:
                self.ingest_tombstone(tomb)
                out["tombstones"] += 1
        return out

    # ---------- query ----------
    def query(self, q):
        if not isinstance(q, dict):
            raise ValueError("query must be object")
        if len(q) > MAX_QUERY_FIELDS:
            raise ValueError("too many query fields")
        _validate_json_value(q)

        limit = q.get("limit", 20)
        if not _is_int(limit) or limit < 1:
            raise ValueError("limit must be positive int")
        limit = min(limit, MAX_LIMIT)

        max_price = q.get("max_price_atomic")
        if max_price is not None:
            if not _is_int(max_price) or not (1 <= max_price <= I64_MAX):
                raise ValueError("max_price_atomic must be int 1..=i64::MAX")

        zip3 = q.get("zip3")
        if zip3 is not None:
            validate_zip3(zip3)

        geohash = q.get("geohash")
        if geohash is not None:
            validate_geohash(geohash)

        gtin = q.get("gtin14")
        if gtin is not None:
            validate_gtin14(gtin)

        kw_raw = q.get("keyword")
        q_raw = q.get("q")
        if kw_raw is not None:
            if not isinstance(kw_raw, str) or len(kw_raw) > 256 or _has_control_chars(kw_raw):
                raise ValueError("keyword invalid")
        if q_raw is not None:
            if not isinstance(q_raw, str) or len(q_raw) > 256 or _has_control_chars(q_raw):
                raise ValueError("keyword invalid")
        keyword = kw_raw if kw_raw is not None else q_raw

        category = q.get("category")
        if category is not None:
            if not isinstance(category, str) or len(category) > 128 or _has_control_chars(category):
                raise ValueError("category invalid")

        seller_filter = q.get("seller")
        if seller_filter is not None:
            if (
                not isinstance(seller_filter, str)
                or not seller_filter
                or len(seller_filter) > MAX_ID_LEN
                or _has_control_chars(seller_filter)
            ):
                raise ValueError("seller filter invalid")

        shard_filter = gtin_shard_bucket(gtin) if gtin is not None else None

        with self.lock:
            results = []
            for key, listing in self.listings.items():
                tomb = self.tombstones.get(key)
                if tomb is not None and tomb.get("revision", 0) >= listing.get("revision", 1):
                    continue
                if seller_filter and listing.get("seller") != seller_filter:
                    continue
                if keyword:
                    hay = " ".join(
                        str(listing.get(f, "")) for f in ("title", "name", "description", "category")
                    ).lower()
                    if keyword.lower() not in hay:
                        continue
                if category and listing.get("category") != category:
                    continue
                if zip3 and listing.get("zip3") != zip3:
                    continue
                if geohash and not str(listing.get("geohash", "")).startswith(geohash):
                    continue
                if gtin and listing.get("gtin14") != gtin:
                    continue
                if (
                    shard_filter is not None
                    and listing.get("gtin14")
                    and gtin_shard_bucket(listing["gtin14"]) != shard_filter
                ):
                    continue
                if max_price is not None:
                    p = listing.get("price_atomic")
                    if not _is_int(p) or p > max_price:
                        continue
                results.append(copy.deepcopy(listing))
                if len(results) >= limit:
                    break
            tombs = [copy.deepcopy(t) for t in list(self.tombstones.values())[:MAX_LIMIT]]
            return {
                "results": results,
                "listings": copy.deepcopy(results),
                "tombstones": tombs,
                "count": len(results),
            }

    def announce(self):
        with self.lock:
            return {
                "type": "RelayAnnouncement",
                "protocol": "mastercoin-discovery/1",
                "supported_shards": list(self.supported_shards),
                "shards": list(self.supported_shards),
                "max_results_per_query": MAX_RESULTS_PER_QUERY,
                "curator_fee_bps": self.curator_fee_bps,
                "paid_ad_slots": 0,
                "paid_ads": 0,
                "max_unverified_per_seller": MAX_UNVERIFIED_PER_SELLER,
            }


# Alias expected by some clients
DiscoveryState = IndexerState


class DiscoveryIndexerServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = MAX_CONCURRENT

    def __init__(
        self,
        server_address,
        handler_class=None,
        state=None,
        admin_token=None,
        trusted_sellers=None,
        supported_shards=None,
        curator_fee_bps=0,
        max_concurrent=MAX_CONCURRENT,
        request_timeout=SOCKET_TIMEOUT,
    ):
        self.state = state or IndexerState(
            supported_shards=supported_shards,
            trusted_sellers=trusted_sellers,
            curator_fee_bps=curator_fee_bps,
        )
        if admin_token is not None:
            if not isinstance(admin_token, str) or _has_control_chars(admin_token):
                raise ValueError("invalid admin_token")
        self.admin_token = admin_token if admin_token else None
        self._bind_host = server_address[0] if server_address else ""
        self.request_timeout = float(request_timeout)
        self._conn_sem = threading.BoundedSemaphore(max(1, int(max_concurrent)))
        self.semaphore = self._conn_sem
        super().__init__(server_address, handler_class or DiscoveryRequestHandler)

    @property
    def is_loopback_bind(self):
        if not _is_loopback_bind(self._bind_host):
            return False
        bound_host = self.server_address[0] if self.server_address else ""
        return _is_loopback_bind(bound_host)

    def read_only(self):
        # Non-loopback without admin token => fail-closed read-only
        return (not self.is_loopback_bind) and not self.admin_token

    def process_request(self, request, client_address):
        if not self._conn_sem.acquire(blocking=False):
            try:
                request.settimeout(1.0)
                body = b'{"error":"busy"}'
                resp = (
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: application/json\r\n"
                    b"X-Content-Type-Options: nosniff\r\n"
                    b"X-Frame-Options: DENY\r\n"
                    b"Referrer-Policy: no-referrer\r\n"
                    b"Content-Length: "
                    + str(len(body)).encode("ascii")
                    + b"\r\nConnection: close\r\n\r\n"
                    + body
                )
                request.sendall(resp)
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            request.settimeout(self.request_timeout)
            super().process_request(request, client_address)
        except Exception:
            self._conn_sem.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_sem.release()

    def handle_error(self, request, client_address):
        _, exc, _ = sys.exc_info()
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, TimeoutError, socket.timeout)):
            return
        super().handle_error(request, client_address)


class DiscoveryRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def setup(self):
        timeout = getattr(self.server, "request_timeout", SOCKET_TIMEOUT)
        try:
            self.request.settimeout(timeout)
        except OSError:
            pass
        super().setup()

    # ---- helpers ----
    def _send_security_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")

    def _send_json(self, code, obj, force_close=False):
        body = json.dumps(obj, allow_nan=False, separators=(",", ":")).encode("utf-8")
        should_close = force_close or code >= 400 or self.close_connection
        if should_close:
            self.close_connection = True
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self._send_security_headers()
            if should_close:
                self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
            self.close_connection = True

    def _error(self, code, msg):
        self.close_connection = True
        self._send_json(code, {"error": msg}, force_close=True)

    def send_error(self, code, message=None, explain=None):
        """Ensure even stdlib-generated errors close the HTTP/1.1 connection cleanly."""
        self.close_connection = True
        self._send_json(int(code), {"error": message or "request error"}, force_close=True)

    def _header_list(self, name):
        if hasattr(self.headers, "get_all"):
            return self.headers.get_all(name) or []
        v = self.headers.get(name)
        return [v] if v is not None else []

    def _check_host_header(self):
        """Validate single non-empty Host header (RFC 9112 + CSRF anchor)."""
        hosts = self._header_list("Host")
        if len(hosts) != 1:
            return None
        host = hosts[0].strip().lower()
        if not host or any(c.isspace() for c in host) or _has_control_chars(host):
            return None
        return host

    def _check_csrf(self):
        host = self._check_host_header()
        if host is None:
            return False

        sfs_vals = self._header_list("Sec-Fetch-Site")
        if len(sfs_vals) > 1:
            return False
        if len(sfs_vals) == 1:
            sfs = sfs_vals[0].strip().lower()
            if sfs not in ("same-origin", "none"):
                return False

        origin_vals = self._header_list("Origin")
        if len(origin_vals) > 1:
            return False
        if len(origin_vals) == 1:
            origin_str = origin_vals[0].strip()
            if not origin_str or origin_str.lower() == "null" or _has_control_chars(origin_str):
                return False
            try:
                p = urlparse(origin_str)
            except ValueError:
                return False
            if (
                p.scheme.lower() not in ("http", "https")
                or not p.netloc
                or "@" in p.netloc
                or p.path != ""
                or p.params
                or p.query
                or p.fragment
                or p.netloc.lower() != host
            ):
                return False
        return True

    def _check_auth(self):
        srv = self.server  # DiscoveryIndexerServer
        if srv.read_only():
            return False
        token = getattr(srv, "admin_token", None)
        if not token:
            return True  # loopback dev mode without token

        auth_vals = self._header_list("Authorization")
        xadm_vals = self._header_list("X-Admin-Token")
        if len(auth_vals) > 1 or len(xadm_vals) > 1:
            return False

        cand = None
        if auth_vals:
            hdr = auth_vals[0]
            if hdr.startswith("Bearer "):
                cand = hdr[7:]
            else:
                return False
        elif xadm_vals:
            cand = xadm_vals[0]
        else:
            return False

        if not cand or not cand.isascii() or _has_control_chars(cand):
            return False
        return hmac.compare_digest(cand.encode("utf-8"), token.encode("utf-8"))

    def _read_json_body(self):
        """Returns (obj, error_code, error_msg). Enforces strict HTTP/1.1 framing."""
        if self._header_list("Transfer-Encoding"):
            return None, 400, "Transfer-Encoding rejected"

        cls = self._header_list("Content-Length")
        if len(cls) == 0:
            return None, 411, "Content-Length required"
        if len(cls) > 1:
            return None, 400, "duplicate Content-Length"
        raw_cl = cls[0].strip()
        if not _ASCII_DIGITS_RE.fullmatch(raw_cl):
            return None, 400, "invalid Content-Length"
        length = int(raw_cl)
        if length > MAX_BODY_BYTES:
            return None, 413, "body too large"

        ct_vals = self._header_list("Content-Type")
        if len(ct_vals) == 0:
            return None, 415, "Content-Type must be application/json"
        if len(ct_vals) > 1:
            return None, 400, "duplicate Content-Type"
        parts = [p.strip() for p in ct_vals[0].split(";")]
        if parts[0].lower() != "application/json":
            return None, 415, "Content-Type must be application/json"
        for param in parts[1:]:
            if not param:
                continue
            k, sep, v = param.partition("=")
            if not sep or k.strip().lower() != "charset":
                return None, 415, "unsupported Content-Type parameter"
            if v.strip().strip('"').lower() not in ("utf-8", "utf8"):
                return None, 415, "unsupported Content-Type charset"

        try:
            data = self.rfile.read(length) if length else b""
        except (TimeoutError, socket.timeout):
            return None, 408, "request timeout"
        except Exception:
            return None, 408, "request timeout"
        if len(data) != length:
            return None, 400, "incomplete body"
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return None, 400, "invalid utf-8"
        try:
            obj = json.loads(text, parse_constant=_reject_constant)
        except RecursionError:
            return None, 400, "json nesting depth exceeded"
        except Exception as e:
            return None, 400, f"invalid json: {e}"
        try:
            _validate_json_value(obj)
        except ValueError as e:
            return None, 400, str(e)
        return obj, None, None

    def _handle_mutating(self, kind):
        if not self._check_csrf():
            return self._error(403, "CSRF check failed")
        if not self._check_auth():
            return self._error(403, "unauthorized / read-only")
        obj, code, msg = self._read_json_body()
        if code is not None:
            return self._error(code, msg)
        if not isinstance(obj, dict):
            return self._error(400, "json object required")
        if len(obj) > MAX_QUERY_FIELDS:
            return self._error(400, "too many fields")
        try:
            if kind == "ingest":
                res = self.server.state.ingest(obj)
                return self._send_json(200, {"ok": True, **res})
            res = self.server.state.query(obj)
            return self._send_json(200, res)
        except Exception as e:
            return self._error(400, str(e))

    # ---- routing ----
    def do_GET(self):
        if self._check_host_header() is None:
            return self._error(400, "invalid Host header")
        if self.path.split("?", 1)[0] == "/api/v1/announce":
            return self._send_json(200, self.server.state.announce())
        return self._error(404, "not found")

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path == "/api/v1/ingest":
            return self._handle_mutating("ingest")
        if path == "/api/v1/query":
            if not self._check_csrf():
                return self._error(403, "CSRF check failed")
            obj, code, msg = self._read_json_body()
            if code is not None:
                return self._error(code, msg)
            if not isinstance(obj, dict):
                return self._error(400, "json object required")
            try:
                return self._send_json(200, self.server.state.query(obj))
            except Exception as e:
                return self._error(400, str(e))
        return self._error(404, "not found")

    def do_PUT(self):
        return self._error(405, "method not allowed")

    do_DELETE = do_PUT
    do_PATCH = do_PUT
    do_OPTIONS = do_PUT


def main(argv=None):
    ap = argparse.ArgumentParser(description="Mastercoin Discovery Indexer")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--admin-token", default=None)
    args = ap.parse_args(argv)
    srv = DiscoveryIndexerServer((args.host, args.port), admin_token=args.admin_token)
    print(f"listening on {args.host}:{args.port} read_only={srv.read_only()}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
