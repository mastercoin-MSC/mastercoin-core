"""Independent 3PL & Local Retail Hub node ('Unbundled FBA Node').

Self-hosted, Python-stdlib-only hub daemon and state store:
hub registration, barcode/POS stock attestations, and SLA scorecard
tracking with an auto-revoking 'Fast & Verified' badge.

Tor-ready: binds localhost by default and makes no outbound calls.
State is a single JSON document persisted atomically (unique tmp + fsync + replace)
with owner-only (0600) permissions.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import re
import socket
import sys
import tempfile
import threading
import unicodedata
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

MAX_BODY_BYTES = 16_384  # strict request body cap for the HTTP daemon
REQUEST_TIMEOUT_SECONDS = 5.0
MAX_CONCURRENT_REQUESTS = 32

BADGE_NAME = "Fast & Verified"
PRIME_MIN_SLA_BPS = 9_700
PRIME_MAX_OMNI_ATOMIC = 9_223_372_036_854_775_807  # i64::MAX (Omni MAX_INT_8_BYTES)
PRIME_MAX_UNIT_WEIGHT_GRAMS = 500_000  # 500 kg protocol ceiling
MAX_HUB_ZONE_PREFIXES = 256
MAX_STOCK_SKUS = 1024
MAX_ATTESTATIONS = 4096
MAX_DISPATCHES = 4096
MAX_RETURNS = 4096
MAX_STRING_LEN = 128

_ZIP3_RE = re.compile(r"\A[0-9]{3}\Z", re.ASCII)
_CUTOFF_RE = re.compile(r"\A(?:[01][0-9]|2[0-3]):[0-5][0-9]\Z", re.ASCII)
_PUBKEY_RE = re.compile(r"\A0[23][0-9a-f]{64}\Z", re.ASCII)
_GTIN14_RE = re.compile(r"\A[0-9]{14}\Z", re.ASCII)
_SKU_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9\-_]{2,63}\Z", re.ASCII)
_SERIAL_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9\-_.:]{0,127}\Z", re.ASCII)
_ASCII_DIGITS_RE = re.compile(r"\A[0-9]+\Z", re.ASCII)


class HubError(ValueError):
    """Fail-closed validation, state, or policy error for the 3PL hub."""


class _HttpError(Exception):
    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status = status
        self.code = code


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON constant not allowed: {value}")


def json_dumps_strict(obj, **kwargs) -> str:
    kwargs["allow_nan"] = False
    return json.dumps(obj, **kwargs)


def json_loads_strict(raw: str):
    return json.loads(raw, parse_constant=_reject_json_constant)


def _is_loopback_host(host: str) -> bool:
    if not isinstance(host, str):
        return False
    return host.strip().lower() in ("127.0.0.1", "::1", "localhost")


def _has_control_chars(text: str) -> bool:
    for ch in text:
        cp = ord(ch)
        if cp < 0x20 or cp == 0x7F or unicodedata.category(ch).startswith("C"):
            return True
    return False


def validate_strict_int(
    value,
    field: str,
    *,
    min_val: int | None = None,
    max_val: int | None = None,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise HubError(f"{field} must be an integer")
    if min_val is not None and value < min_val:
        raise HubError(f"{field} must be >= {min_val}")
    if max_val is not None and value > max_val:
        raise HubError(f"{field} must be <= {max_val}")
    return value


def validate_strict_bool(value, field: str) -> bool:
    if not isinstance(value, bool):
        raise HubError(f"{field} must be a boolean")
    return value


def validate_safe_string(
    value,
    field: str,
    *,
    max_len: int = MAX_STRING_LEN,
    allow_empty: bool = False,
) -> str:
    if not isinstance(value, str):
        raise HubError(f"{field} must be a string")
    if len(value) > max_len:
        raise HubError(f"{field} exceeds maximum length {max_len}")
    if _has_control_chars(value):
        raise HubError(f"{field} must not contain control characters")
    if not allow_empty and not value.strip():
        raise HubError(f"{field} is required")
    return value


def validate_pubkey(pubkey) -> str:
    if not isinstance(pubkey, str) or not _PUBKEY_RE.match(pubkey):
        raise HubError(
            "operator_pubkey must be a 66-char lowercase compressed secp256k1 hex key (02/03...)"
        )
    return pubkey


def validate_zip3(value, field: str) -> str:
    if not isinstance(value, str) or not _ZIP3_RE.match(value):
        raise HubError(f"{field} must be exactly 3 ASCII digits")
    return value


def validate_cutoff(value, field: str) -> str:
    if not isinstance(value, str) or not _CUTOFF_RE.match(value):
        raise HubError(f"{field} must be HH:MM (24h ASCII)")
    return value


def validate_sku(sku) -> str:
    if not isinstance(sku, str) or len(sku) > MAX_STRING_LEN:
        raise HubError("sku must be a GTIN-14 or canonical ASCII SKU token")
    if not (_GTIN14_RE.match(sku) or _SKU_RE.match(sku)):
        raise HubError("sku must be a GTIN-14 or canonical ASCII SKU token")
    return sku


def validate_serial(serial) -> str:
    if not isinstance(serial, str) or len(serial) > MAX_STRING_LEN:
        raise HubError("serial must be a valid ASCII serial token (1..128 chars)")
    if not _SERIAL_RE.match(serial):
        raise HubError("serial must be a valid ASCII serial token (1..128 chars)")
    return serial


def _atomic_write_json(path: str, data: dict) -> None:
    abs_path = os.path.abspath(path)
    parent = os.path.dirname(abs_path) or "."
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=parent,
            prefix=".hub_state_",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = fh.name
            try:
                os.fchmod(fh.fileno(), 0o600)
            except (AttributeError, OSError):
                os.chmod(tmp_path, 0o600)
            json.dump(data, fh, indent=2, sort_keys=True, allow_nan=False)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, abs_path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _validate_loaded_state(loaded) -> tuple[dict, set[tuple[str, str]]]:
    if not isinstance(loaded, dict):
        raise HubError("corrupted hub state: top-level JSON must be an object")
    hub = loaded.get("hub")
    stock = loaded.get("stock")
    dispatches = loaded.get("dispatches")
    returns = loaded.get("returns")
    if hub is not None and not isinstance(hub, dict):
        raise HubError("corrupted hub state: 'hub' must be an object or null")
    if not isinstance(stock, dict):
        raise HubError("corrupted hub state: 'stock' must be an object")
    if not isinstance(dispatches, list):
        raise HubError("corrupted hub state: 'dispatches' must be a list")
    if not isinstance(returns, list):
        raise HubError("corrupted hub state: 'returns' must be a list")
    processed: set[tuple[str, str]] = set()
    for item in returns:
        if not isinstance(item, dict):
            raise HubError("corrupted hub state: return entry must be an object")
        sku = item.get("sku")
        serial = item.get("serial")
        if not isinstance(sku, str) or not isinstance(serial, str):
            raise HubError("corrupted hub state: return entry missing string sku/serial")
        processed.add((sku, serial))
    normalized = {
        "hub": hub,
        "stock": stock,
        "dispatches": dispatches,
        "returns": returns,
    }
    return normalized, processed


class HubState:
    """Thread-safe, JSON-backed hub state: registration, stock, dispatches, returns."""

    def __init__(self, path: str):
        self.path = path
        self._lock = threading.RLock()
        self._processed_returns: set[tuple[str, str]] = set()
        if os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as fh:
                    loaded = json_loads_strict(fh.read())
            except (OSError, ValueError, UnicodeDecodeError) as exc:
                raise HubError(f"failed to load hub state: {exc}") from exc
            self.data, self._processed_returns = _validate_loaded_state(loaded)
        else:
            self.data = {"hub": None, "stock": {}, "dispatches": [], "returns": []}

    def save(self) -> None:
        with self._lock:
            _atomic_write_json(self.path, self.data)

    def is_registered(self) -> bool:
        with self._lock:
            return self.data["hub"] is not None

    def get_hub(self) -> dict | None:
        with self._lock:
            return copy.deepcopy(self.data["hub"])

    def has_return(self, sku: str, serial: str) -> bool:
        validate_sku(sku)
        validate_serial(serial)
        with self._lock:
            return (sku, serial) in self._processed_returns

    # -- registration ---------------------------------------------------
    def register_hub(
        self,
        operator_pubkey: str,
        sla_bond_ref: str,
        origin_zip3: str,
        zone_prefixes,
        daily_cutoff: str,
    ) -> dict:
        validate_pubkey(operator_pubkey)
        validate_safe_string(sla_bond_ref, "sla_bond_ref", max_len=MAX_STRING_LEN)
        validate_zip3(origin_zip3, "origin_zip3")
        if not isinstance(zone_prefixes, list):
            raise HubError("zone_prefixes must be a list of 3-digit ASCII ZIP prefixes")
        if not zone_prefixes or len(zone_prefixes) > MAX_HUB_ZONE_PREFIXES:
            raise HubError(
                f"zone_prefixes must contain 1..{MAX_HUB_ZONE_PREFIXES} 3-digit ASCII ZIP prefixes"
            )
        seen_zones: set[str] = set()
        validated_zones: list[str] = []
        for idx, prefix in enumerate(zone_prefixes):
            validate_zip3(prefix, f"zone_prefixes[{idx}]")
            if prefix in seen_zones:
                raise HubError(f"duplicate zone prefix: {prefix}")
            seen_zones.add(prefix)
            validated_zones.append(prefix)
        validate_cutoff(daily_cutoff, "daily_cutoff")

        with self._lock:
            existing = self.data["hub"]
            if existing is not None and existing.get("operator_pubkey") != operator_pubkey:
                raise HubError("hub already registered to a different operator_pubkey")
            self.data["hub"] = {
                "operator_pubkey": operator_pubkey,
                "sla_bond_ref": sla_bond_ref,
                "origin_zip3": origin_zip3,
                "zone_prefixes": validated_zones,
                "daily_cutoff": daily_cutoff,
                "badge": existing.get("badge") if existing is not None else None,
            }
            # Preserve dispatch SLA history and recompute badge deterministically.
            self._refresh_badge_locked()
            self.save()
            return copy.deepcopy(self.data["hub"])

    # -- stock attestations ----------------------------------------------
    def attest_stock(
        self,
        sku: str,
        qty_delta: int,
        unit_weight_g: int,
        warehouse_inspected: bool,
        attested_at: str,
    ) -> dict:
        validate_sku(sku)
        qty_delta = validate_strict_int(
            qty_delta,
            "qty_delta",
            min_val=-PRIME_MAX_OMNI_ATOMIC,
            max_val=PRIME_MAX_OMNI_ATOMIC,
        )
        unit_weight_g = validate_strict_int(
            unit_weight_g,
            "unit_weight_g",
            min_val=1,
            max_val=PRIME_MAX_UNIT_WEIGHT_GRAMS,
        )
        warehouse_inspected = validate_strict_bool(warehouse_inspected, "warehouse_inspected")
        attested_at = validate_safe_string(
            attested_at, "attested_at", max_len=MAX_STRING_LEN, allow_empty=True
        )

        with self._lock:
            if self.data["hub"] is None:
                raise HubError("hub not registered")
            stock = self.data["stock"]
            existing = stock.get(sku)
            current_qty = existing["qty"] if existing is not None else 0
            new_qty = current_qty + qty_delta
            if new_qty < 0:
                raise HubError("stock depletion below zero")
            if new_qty > PRIME_MAX_OMNI_ATOMIC:
                raise HubError("stock quantity exceeds PRIME_MAX_OMNI_ATOMIC")
            if existing is None and len(stock) >= MAX_STOCK_SKUS:
                raise HubError(f"stock SKU capacity exceeded ({MAX_STOCK_SKUS})")
            total_attestations = sum(len(item["attestations"]) for item in stock.values())
            if total_attestations >= MAX_ATTESTATIONS:
                raise HubError(f"attestations capacity exceeded ({MAX_ATTESTATIONS})")

            attestation = {
                "qty_delta": qty_delta,
                "unit_weight_g": unit_weight_g,
                "warehouse_inspected": warehouse_inspected,
                "at": attested_at,
            }
            if existing is None:
                entry = {
                    "qty": new_qty,
                    "unit_weight_g": unit_weight_g,
                    "warehouse_inspected": warehouse_inspected,
                    "attestations": [attestation],
                }
                stock[sku] = entry
            else:
                existing["qty"] = new_qty
                existing["unit_weight_g"] = unit_weight_g
                existing["warehouse_inspected"] = warehouse_inspected
                existing["attestations"].append(attestation)
                entry = existing
            self.save()
            return copy.deepcopy(entry)

    def stock_level(self, sku: str) -> int:
        validate_sku(sku)
        with self._lock:
            return int(self.data["stock"].get(sku, {}).get("qty", 0))

    # -- SLA scorecard -----------------------------------------------------
    def record_dispatch(self, dispatched_at_hhmm: str, recorded_at: str) -> dict:
        validate_cutoff(dispatched_at_hhmm, "dispatched_at")
        recorded_at = validate_safe_string(
            recorded_at, "recorded_at", max_len=MAX_STRING_LEN, allow_empty=True
        )
        with self._lock:
            hub = self.data["hub"]
            if hub is None:
                raise HubError("hub not registered")
            if len(self.data["dispatches"]) >= MAX_DISPATCHES:
                raise HubError(f"dispatch log capacity exceeded ({MAX_DISPATCHES})")
            on_time = dispatched_at_hhmm <= hub["daily_cutoff"]
            self.data["dispatches"].append(
                {"dispatched_at": dispatched_at_hhmm, "on_time": on_time, "at": recorded_at}
            )
            self._refresh_badge_locked()
            self.save()
            return self._sla_report_locked()

    def _refresh_badge_locked(self) -> None:
        hub = self.data["hub"]
        if hub is None:
            return
        disp = self.data["dispatches"]
        total = len(disp)
        on_time = sum(1 for d in disp if d["on_time"])
        # Exact integer cross-multiplication matching fulfillment_routing.rs:554-563, 588.
        if total > 0 and on_time * 10_000 >= total * PRIME_MIN_SLA_BPS:
            hub["badge"] = BADGE_NAME
        else:
            hub["badge"] = None  # auto-revoked below 9700 bps (or zero dispatches)

    def _sla_report_locked(self) -> dict:
        disp = self.data["dispatches"]
        total = len(disp)
        on_time = sum(1 for d in disp if d["on_time"])
        on_time_bps = ((on_time * 10_000) // total) if total > 0 else 0
        return {
            "total": total,
            "on_time": on_time,
            "on_time_bps": on_time_bps,
            "on_time_rate": on_time_bps / 10_000,
            "badge": (self.data["hub"] or {}).get("badge"),
        }

    def sla_report(self) -> dict:
        with self._lock:
            return self._sla_report_locked()

    # -- returns -----------------------------------------------------------
    def record_return(self, receipt: dict) -> dict:
        if not isinstance(receipt, dict):
            raise HubError("receipt must be a dict")
        sku = validate_sku(receipt.get("sku"))
        serial = validate_serial(receipt.get("serial"))
        with self._lock:
            if self.data["hub"] is None:
                raise HubError("hub not registered")
            if (sku, serial) in self._processed_returns:
                raise HubError(f"duplicate return for sku={sku} serial={serial}")
            if len(self.data["returns"]) >= MAX_RETURNS:
                raise HubError(f"returns log capacity exceeded ({MAX_RETURNS})")
            stored = copy.deepcopy(receipt)
            self.data["returns"].append(stored)
            self._processed_returns.add((sku, serial))
            self.save()
            return copy.deepcopy(stored)


def state_digest(state: HubState) -> str:
    with state._lock:
        blob = json_dumps_strict(state.data, sort_keys=True).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


class HubHTTPServer(ThreadingHTTPServer):
    """Hardened ThreadingHTTPServer with socket timeout, bounded concurrency, and auth state."""

    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = MAX_CONCURRENT_REQUESTS

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls,
        *,
        state: HubState,
        admin_token: str | None = None,
        read_only: bool = False,
        receipt_mac_key: bytes | str | None = None,
        inspection_hooks=None,
        max_concurrent: int = MAX_CONCURRENT_REQUESTS,
        request_timeout: float = REQUEST_TIMEOUT_SECONDS,
    ):
        if admin_token is not None:
            validate_safe_string(admin_token, "admin_token", max_len=256)
        self.state = state
        self.admin_token = admin_token if admin_token else None
        self.read_only = bool(read_only)
        self.receipt_mac_key = receipt_mac_key
        self.inspection_hooks = inspection_hooks
        self.max_concurrent = max(1, int(max_concurrent))
        self.request_timeout = float(request_timeout)
        self._conn_sem = threading.BoundedSemaphore(self.max_concurrent)
        super().__init__(server_address, handler_cls)

    def process_request(self, request, client_address):
        if not self._conn_sem.acquire(blocking=False):
            try:
                request.settimeout(1.0)
                body = b'{"error":"server_busy"}'
                resp = (
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: application/json\r\n"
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


class HubRequestHandler(BaseHTTPRequestHandler):
    server_version = "MastercoinHubNode/1.0"

    def setup(self):
        timeout = getattr(self.server, "request_timeout", REQUEST_TIMEOUT_SECONDS)
        try:
            self.request.settimeout(timeout)
        except OSError:
            pass
        super().setup()

    def log_message(self, *args):  # quiet
        pass

    def handle_one_request(self):
        try:
            self.raw_requestline = self.rfile.readline(65537)
            if len(self.raw_requestline) > 65536:
                self.requestline = ""
                self.request_version = "HTTP/1.1"
                self.command = ""
                self._reply(414, {"error": "uri_too_long"}, close=True)
                return
            if not self.raw_requestline:
                self.close_connection = True
                return
            if not self.parse_request():
                return
            mname = "do_" + self.command
            if not hasattr(self, mname):
                self._reply(405, {"error": "method_not_allowed"}, close=True)
                return
            method = getattr(self, mname)
            method()
            self.wfile.flush()
        except (socket.timeout, TimeoutError):
            self.request_version = "HTTP/1.1"
            self.close_connection = True
            try:
                self._reply(408, {"error": "request_timeout"}, close=True)
            except OSError:
                pass
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True

    def _reply(self, code: int, payload: dict, *, close: bool = False):
        body = json_dumps_strict(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        if close:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _validate_framing_and_length(self) -> int:
        if self.headers.get_all("Transfer-Encoding"):
            raise _HttpError(400, "transfer_encoding_not_supported")
        cl_values = self.headers.get_all("Content-Length") or []
        if len(cl_values) == 0:
            raise _HttpError(411, "length_required")
        if len(cl_values) > 1:
            raise _HttpError(400, "duplicate_content_length")
        raw_cl = cl_values[0].strip()
        if not _ASCII_DIGITS_RE.match(raw_cl):
            raise _HttpError(400, "invalid_content_length")
        length = int(raw_cl)
        if length > MAX_BODY_BYTES:
            raise _HttpError(413, "request_body_too_large")
        return length

    def _check_csrf(self) -> None:
        ct_values = self.headers.get_all("Content-Type") or []
        if len(ct_values) != 1:
            raise _HttpError(415, "unsupported_media_type")
        ct = ct_values[0]
        parts = [p.strip() for p in ct.split(";")]
        if parts[0].lower() != "application/json":
            raise _HttpError(415, "unsupported_media_type")
        for param in parts[1:]:
            if not param:
                continue
            k, sep, v = param.partition("=")
            if not sep or k.strip().lower() != "charset":
                raise _HttpError(415, "unsupported_media_type")
            if v.strip().strip('"').lower() not in ("utf-8", "utf8"):
                raise _HttpError(415, "unsupported_media_type")

        sfs_values = self.headers.get_all("Sec-Fetch-Site") or []
        if len(sfs_values) > 1:
            raise _HttpError(403, "csrf_cross_origin_rejected")
        if len(sfs_values) == 1:
            if sfs_values[0].strip().lower() not in ("same-origin", "none"):
                raise _HttpError(403, "csrf_cross_origin_rejected")

        origin_values = self.headers.get_all("Origin") or []
        if len(origin_values) > 1:
            raise _HttpError(403, "csrf_origin_mismatch")
        if len(origin_values) == 1:
            origin_str = origin_values[0].strip()
            if not origin_str or origin_str.lower() == "null":
                raise _HttpError(403, "csrf_origin_mismatch")
            parsed_origin = urlparse(origin_str)
            host_values = self.headers.get_all("Host") or []
            host = host_values[0].strip().lower() if len(host_values) == 1 else ""
            if (
                parsed_origin.scheme not in ("http", "https")
                or not parsed_origin.netloc
                or parsed_origin.path != ""
                or parsed_origin.params
                or parsed_origin.query
                or parsed_origin.fragment
                or not host
                or parsed_origin.netloc.lower() != host
            ):
                raise _HttpError(403, "csrf_origin_mismatch")

    def _read_json_body(self, length: int) -> dict:
        if length == 0:
            return {}
        try:
            raw = self.rfile.read(length)
        except (socket.timeout, TimeoutError):
            raise _HttpError(408, "request_timeout")
        if len(raw) > MAX_BODY_BYTES:
            raise _HttpError(413, "request_body_too_large")
        if len(raw) != length:
            raise _HttpError(400, "incomplete_body")
        try:
            data = json_loads_strict(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise _HttpError(400, "invalid_json")
        if not isinstance(data, dict):
            raise _HttpError(400, "json_object_required")
        return data

    def _require_admin(self) -> None:
        if getattr(self.server, "read_only", False):
            raise _HttpError(403, "read_only_mode")
        expected = getattr(self.server, "admin_token", None)
        if not expected:
            raise _HttpError(403, "admin_auth_not_configured")
        token_headers = self.headers.get_all("X-Hub-Admin-Token") or []
        auth_headers = self.headers.get_all("Authorization") or []
        if len(token_headers) > 1 or len(auth_headers) > 1:
            raise _HttpError(401, "admin_auth_required")
        provided = token_headers[0] if token_headers else None
        if provided is None and auth_headers:
            auth = auth_headers[0]
            if auth.startswith("Bearer "):
                provided = auth[7:]
        if not provided or not hmac.compare_digest(
            provided.encode("utf-8"), expected.encode("utf-8")
        ):
            raise _HttpError(401, "admin_auth_required")

    def do_GET(self):
        path = urlparse(self.path).path
        state = self.server.state
        if path == "/health":
            self._reply(
                200,
                {
                    "ok": True,
                    "read_only": self.server.read_only,
                    "admin_auth_configured": bool(self.server.admin_token),
                    "max_body_bytes": MAX_BODY_BYTES,
                    "max_concurrent_requests": self.server.max_concurrent,
                },
            )
        elif path == "/sla":
            self._reply(200, state.sla_report())
        else:
            self._reply(404, {"error": "not_found"})

    def _handle_mutating(self):
        path = urlparse(self.path).path
        state = self.server.state
        try:
            if self.command in ("POST", "PUT", "PATCH"):
                length = self._validate_framing_and_length()
            else:
                if self.headers.get_all("Transfer-Encoding"):
                    raise _HttpError(400, "transfer_encoding_not_supported")
                length = 0
            self._check_csrf()
            body = self._read_json_body(length) if self.command in ("POST", "PUT", "PATCH") else {}

            if self.command != "POST":
                raise _HttpError(405, "method_not_allowed")

            if path == "/register":
                self._require_admin()
                out = state.register_hub(
                    body["operator_pubkey"],
                    body["sla_bond_ref"],
                    body["origin_zip3"],
                    body["zone_prefixes"],
                    body["daily_cutoff"],
                )
            elif path == "/stock":
                self._require_admin()
                out = state.attest_stock(
                    body["sku"],
                    body["qty_delta"],
                    body["unit_weight_g"],
                    body.get("warehouse_inspected", False),
                    body.get("at", ""),
                )
            elif path == "/dispatch":
                self._require_admin()
                out = state.record_dispatch(body["dispatched_at"], body.get("at", ""))
            elif path == "/returns":
                self._require_admin()
                from return_intake import process_return

                out = process_return(
                    state,
                    body["sku"],
                    body["serial"],
                    body["expected_weight_g"],
                    body["actual_weight_g"],
                    body["refund_amount_cents"],
                    body.get("received_at", body.get("at", "")),
                    receipt_mac_key=self.server.receipt_mac_key,
                    hooks=self.server.inspection_hooks,
                )
            else:
                raise _HttpError(404, "not_found")
        except _HttpError as exc:
            should_close = exc.status in (400, 408, 411, 413, 415)
            self._reply(exc.status, {"error": exc.code}, close=should_close)
            return
        except HubError as exc:
            self._reply(400, {"error": str(exc)})
            return
        except KeyError as exc:
            self._reply(400, {"error": f"missing field {exc}"})
            return
        self._reply(200, out)

    do_POST = _handle_mutating
    do_PUT = _handle_mutating
    do_PATCH = _handle_mutating
    do_DELETE = _handle_mutating


def make_handler(state: HubState):
    """Return request handler class (state is bound directly on HubHTTPServer)."""
    _ = state
    return HubRequestHandler


def serve(
    state: HubState,
    host: str = "127.0.0.1",
    port: int = 8790,
    *,
    admin_token: str | None = None,
    read_only: bool | None = None,
    receipt_mac_key: bytes | str | None = None,
    inspection_hooks=None,
    max_concurrent: int = MAX_CONCURRENT_REQUESTS,
    request_timeout: float = REQUEST_TIMEOUT_SECONDS,
) -> HubHTTPServer:
    if read_only is None:
        # Fail closed: non-loopback bind without an explicit admin token starts read-only.
        read_only = (not _is_loopback_host(host)) and (not admin_token)
    return HubHTTPServer(
        (host, port),
        HubRequestHandler,
        state=state,
        admin_token=admin_token,
        read_only=read_only,
        receipt_mac_key=receipt_mac_key,
        inspection_hooks=inspection_hooks,
        max_concurrent=max_concurrent,
        request_timeout=request_timeout,
    )
