"""Independent 3PL & Local Retail Hub node ('Unbundled FBA Node').

Self-hosted, Python-stdlib-only hub daemon and state store:
hub registration, barcode/POS stock attestations, and SLA scorecard
tracking with an auto-revoking 'Fast & Verified' badge.

Tor-ready: binds localhost by default and makes no outbound calls.
State is a single JSON document persisted atomically (tmp + replace).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY_BYTES = 16_384  # strict request body cap for the HTTP daemon
BADGE_NAME = "Fast & Verified"
BADGE_MIN_RATE = 0.97

_ZIP3_RE = re.compile(r"^\d{3}$")
_CUTOFF_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


class HubError(ValueError):
    pass


def _atomic_write_json(path: str, data: dict) -> None:
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
    os.replace(tmp, path)


class HubState:
    """JSON-backed hub state: registration, stock, dispatches, returns."""

    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                self.data = json.load(fh)
        else:
            self.data = {"hub": None, "stock": {}, "dispatches": [], "returns": []}

    def save(self) -> None:
        with self._lock:
            _atomic_write_json(self.path, self.data)

    # -- registration ---------------------------------------------------
    def register_hub(self, operator_pubkey: str, sla_bond_ref: str,
                     origin_zip3: str, zone_prefixes, daily_cutoff: str) -> dict:
        if not operator_pubkey or len(operator_pubkey) < 16:
            raise HubError("operator_pubkey too short")
        if not sla_bond_ref:
            raise HubError("sla_bond_ref required")
        if not _ZIP3_RE.match(origin_zip3 or ""):
            raise HubError("origin_zip3 must be exactly 3 digits")
        if not zone_prefixes or not all(isinstance(p, str) and p for p in zone_prefixes):
            raise HubError("zone_prefixes must be a non-empty list of prefixes")
        if not _CUTOFF_RE.match(daily_cutoff or ""):
            raise HubError("daily_cutoff must be HH:MM (24h)")
        self.data["hub"] = {
            "operator_pubkey": operator_pubkey,
            "sla_bond_ref": sla_bond_ref,
            "origin_zip3": origin_zip3,
            "zone_prefixes": list(zone_prefixes),
            "daily_cutoff": daily_cutoff,
            "badge": None,
        }
        self.save()
        return self.data["hub"]

    # -- stock attestations ----------------------------------------------
    def attest_stock(self, sku: str, qty_delta: int, unit_weight_g: int,
                     warehouse_inspected: bool, attested_at: str) -> dict:
        if self.data["hub"] is None:
            raise HubError("hub not registered")
        if not sku or not re.match(r"^\d{14}$", sku) and not re.match(r"^[A-Za-z0-9][A-Za-z0-9\-_]{2,63}$", sku):
            raise HubError("sku must be a GTIN-14 or canonical SKU token")
        if unit_weight_g <= 0:
            raise HubError("unit_weight_g must be positive")
        entry = self.data["stock"].setdefault(
            sku, {"qty": 0, "unit_weight_g": unit_weight_g,
                  "warehouse_inspected": bool(warehouse_inspected), "attestations": []})
        new_qty = entry["qty"] + int(qty_delta)
        if new_qty < 0:
            raise HubError("stock depletion below zero")
        entry["qty"] = new_qty
        entry["unit_weight_g"] = int(unit_weight_g)
        entry["warehouse_inspected"] = bool(warehouse_inspected)
        entry["attestations"].append(
            {"qty_delta": int(qty_delta), "unit_weight_g": int(unit_weight_g),
             "warehouse_inspected": bool(warehouse_inspected), "at": attested_at})
        self.save()
        return entry

    def stock_level(self, sku: str) -> int:
        return int(self.data["stock"].get(sku, {}).get("qty", 0))

    # -- SLA scorecard -----------------------------------------------------
    def record_dispatch(self, dispatched_at_hhmm: str, recorded_at: str) -> dict:
        hub = self.data["hub"]
        if hub is None:
            raise HubError("hub not registered")
        if not _CUTOFF_RE.match(dispatched_at_hhmm or ""):
            raise HubError("dispatched_at must be HH:MM (24h)")
        on_time = dispatched_at_hhmm <= hub["daily_cutoff"]
        self.data["dispatches"].append(
            {"dispatched_at": dispatched_at_hhmm, "on_time": on_time, "at": recorded_at})
        self._refresh_badge()
        self.save()
        return self.sla_report()

    def _refresh_badge(self) -> None:
        report = self.sla_report()
        hub = self.data["hub"]
        if report["total"] > 0 and report["on_time_rate"] >= BADGE_MIN_RATE:
            hub["badge"] = BADGE_NAME
        else:
            hub["badge"] = None  # auto-revoked below 97% (or no dispatches)

    def sla_report(self) -> dict:
        disp = self.data["dispatches"]
        total = len(disp)
        on_time = sum(1 for d in disp if d["on_time"])
        rate = (on_time / total) if total else 0.0
        return {"total": total, "on_time": on_time,
                "on_time_rate": round(rate, 4),
                "badge": (self.data["hub"] or {}).get("badge")}

    # -- returns -----------------------------------------------------------
    def record_return(self, receipt: dict) -> None:
        self.data["returns"].append(receipt)
        self.save()


def state_digest(state: HubState) -> str:
    blob = json.dumps(state.data, sort_keys=True).encode()
    return hashlib.sha256(blob).hexdigest()


def make_handler(state: HubState):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # quiet
            pass

        def _reply(self, code: int, payload: dict):
            body = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _body(self):
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY_BYTES:
                return None  # oversized
            raw = self.rfile.read(length) if length else b"{}"
            return json.loads(raw.decode() or "{}")

        def do_GET(self):
            if self.path == "/health":
                self._reply(200, {"ok": True})
            elif self.path == "/sla":
                self._reply(200, state.sla_report())
            else:
                self._reply(404, {"error": "not found"})

        def do_POST(self):
            try:
                body = self._body()
            except Exception as exc:  # malformed JSON
                self._reply(400, {"error": f"bad json: {exc}"})
                return
            if body is None:
                self._reply(413, {"error": "request body too large"})
                return
            try:
                if self.path == "/register":
                    out = state.register_hub(body["operator_pubkey"], body["sla_bond_ref"],
                                             body["origin_zip3"], body["zone_prefixes"],
                                             body["daily_cutoff"])
                elif self.path == "/stock":
                    out = state.attest_stock(body["sku"], body["qty_delta"],
                                             body["unit_weight_g"],
                                             body.get("warehouse_inspected", False),
                                             body.get("at", ""))
                elif self.path == "/dispatch":
                    out = state.record_dispatch(body["dispatched_at"], body.get("at", ""))
                else:
                    self._reply(404, {"error": "not found"})
                    return
            except HubError as exc:
                self._reply(422, {"error": str(exc)})
                return
            except KeyError as exc:
                self._reply(400, {"error": f"missing field {exc}"})
                return
            self._reply(200, out)

    return Handler


def serve(state: HubState, host: str = "127.0.0.1", port: int = 8790) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(state))
