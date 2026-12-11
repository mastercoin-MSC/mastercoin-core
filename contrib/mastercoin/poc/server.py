"""Minimal HTTP JSON federation daemon and remote wallet client.

EXPERIMENTAL PROTOTYPE — NOT FOR MAINNET USE.
Exposes a FederationPool over localhost HTTP with:
  - Explicit route allowlist (GET /status, GET /notes, POST /transfer, POST /pegout)
  - Optional Bearer-token client auth (no default credentials)
  - Per-client token-bucket rate limiting on state-mutating POST endpoints
  - Live Rust verification via FederationPool._verify_transfer (~55 ms/tx)

M4.1: when a v2 `MultiAssetShieldedPool` is attached (`pool_v2`), the same
daemon also serves the v2 pool under /v2/* (GET /v2/status, GET
/v2/checkpoint, POST /v2/transfer) — previously /checkpoint served only the
v1 pool's state under a synthetic pool_id. The v1 routes are unchanged.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from . import crypto
from .bridge import FederationPool, NoteRecord


class _TokenBucket:
    def __init__(self, rate_per_sec: float, burst: float):
        self.rate = rate_per_sec
        self.burst = burst
        self.tokens = burst
        self.last = time.monotonic()

    def allow(self) -> bool:
        now = time.monotonic()
        self.tokens = min(self.burst, self.tokens + (now - self.last) * self.rate)
        self.last = now
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False


class FederationHTTPServer:
    """Thread-safe HTTP server wrapping a FederationPool."""

    def __init__(
        self,
        pool: FederationPool,
        host: str = "127.0.0.1",
        port: int = 0,
        auth_token: Optional[str] = None,
        post_rate_per_sec: float = 10.0,
        post_burst: float = 20.0,
        pool_v2: Optional[object] = None,
        quorum_coordinator: Optional[object] = None,
    ):
        self.pool = pool
        self.pool_v2 = pool_v2  # Optional[MultiAssetShieldedPool]
        self.quorum_coordinator = quorum_coordinator  # Optional[QuorumCoordinator]
        self.auth_token = auth_token
        self._lock = threading.Lock()
        self._buckets: Dict[str, _TokenBucket] = {}
        self._post_rate = post_rate_per_sec
        self._post_burst = post_burst

        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return  # keep test output clean

            def _send_json(self, code: int, obj: Dict[str, Any]) -> None:
                body = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _check_auth(self) -> bool:
                if not parent.auth_token:
                    return True
                hdr = self.headers.get("Authorization", "")
                expected = f"Bearer {parent.auth_token}"
                if not hmac.compare_digest(hdr, expected):
                    self._send_json(401, {"error": "unauthorized"})
                    return False
                return True

            def _check_rate_limit(self) -> bool:
                key = self.headers.get("Authorization") or self.client_address[0]
                with parent._lock:
                    bucket = parent._buckets.get(key)
                    if bucket is None:
                        bucket = _TokenBucket(parent._post_rate, parent._post_burst)
                        parent._buckets[key] = bucket
                    ok = bucket.allow()
                if not ok:
                    self._send_json(429, {"error": "rate limit exceeded"})
                return ok

            def do_GET(self) -> None:
                if not self._check_auth():
                    return
                parsed = urlparse(self.path)
                if parsed.path == "/status":
                    with parent._lock:
                        self._send_json(
                            200,
                            {
                                "property_id": parent.pool.property_id,
                                "bridge_address": parent.pool.bridge_address,
                                "notes": len(parent.pool.notes),
                                "nullifiers": len(parent.pool.nullifiers),
                                "live_operators": len(parent.pool.live_operators()),
                                "quorum": parent.pool.quorum,
                                "rust_verifier_active": parent.pool.rust_verifier_bin is not None,
                                "state_root": parent.pool.compute_state_root().hex(),
                            },
                        )
                    return

                if parsed.path == "/notes":
                    qs = parse_qs(parsed.query)
                    since = int(qs.get("since", ["0"])[0])
                    with parent._lock:
                        notes_json = [
                            {
                                "index": n.index,
                                "commitment": n.commitment.hex(),
                                "note_pk": n.note_pk.hex(),
                                "ephemeral_pk": n.envelope.ephemeral_pk.hex(),
                                "nonce": n.envelope.nonce.hex(),
                                "ciphertext": n.envelope.ciphertext.hex(),
                                "source": n.source,
                            }
                            for n in parent.pool.notes[since:]
                        ]
                        nullifiers_hex = [nf.hex() for nf in sorted(parent.pool.nullifiers)]
                    self._send_json(
                        200,
                        {
                            "since": since,
                            "notes": notes_json,
                            "nullifiers": nullifiers_hex,
                        },
                    )
                    return

                if parsed.path == "/checkpoint":
                    from .v2 import PoolCheckpoint
                    with parent._lock:
                        root = parent.pool.compute_state_root()
                        pool_id = hashlib.sha256(
                            f"Mastercoin:PoolV1:{parent.pool.property_id}:{parent.pool.bridge_address}".encode()
                        ).digest()
                        cp = PoolCheckpoint(
                            pool_id=pool_id,
                            epoch=len(parent.pool.events),
                            state_root=root,
                        )
                        ctx = cp.signing_context()
                        for op in parent.pool.operators:
                            if op.online:
                                sig = crypto.prove_schnorr(op.attest_sk, ctx)
                                cp.attestations[op.operator_id] = sig.serialize().hex()
                        self._send_json(200, cp.to_dict())
                    return

                if parsed.path == "/v2/status":
                    if parent.pool_v2 is None:
                        self._send_json(404, {"error": "no v2 pool attached"})
                        return
                    with parent._lock:
                        p2 = parent.pool_v2
                        self._send_json(
                            200,
                            {
                                "pool_id": p2.pool_id.hex(),  # type: ignore[attr-defined]
                                "allowed_assets": list(p2.allowed_assets),  # type: ignore[attr-defined]
                                "notes": len(p2.notes),  # type: ignore[attr-defined]
                                "nullifiers": len(p2.nullifiers),  # type: ignore[attr-defined]
                                "epoch": p2.epoch,  # type: ignore[attr-defined]
                                "pegged_in_by_asset": {
                                    str(k): v for k, v in p2.pegged_in_by_asset.items()  # type: ignore[attr-defined]
                                },
                                "pegged_out_by_asset": {
                                    str(k): v for k, v in p2.pegged_out_by_asset.items()  # type: ignore[attr-defined]
                                },
                                "state_root": p2.compute_state_root().hex(),  # type: ignore[attr-defined]
                            },
                        )
                    return

                if parsed.path == "/v2/checkpoint":
                    if parent.pool_v2 is None:
                        self._send_json(404, {"error": "no v2 pool attached"})
                        return
                    try:
                        with parent._lock:
                            p2 = parent.pool_v2
                            if parent.quorum_coordinator is not None:
                                epoch = p2.epoch + 1  # type: ignore[attr-defined]
                                root = p2.compute_state_root()  # type: ignore[attr-defined]
                                cp, responded = parent.quorum_coordinator.collect_checkpoint(  # type: ignore[attr-defined]
                                    p2.pool_id, epoch, root  # type: ignore[attr-defined]
                                )
                                p2.epoch = epoch  # type: ignore[attr-defined]
                                body = cp.to_dict()
                                body["operators_responded"] = responded
                                self._send_json(200, body)
                            else:
                                cp = p2.create_checkpoint()  # type: ignore[attr-defined]
                                self._send_json(200, cp.to_dict())
                    except Exception as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                    return

                if parsed.path == "/transcript":
                    with parent._lock:
                        raw = parent.pool.serialize_transcript()
                        self._send_json(
                            200,
                            {
                                "property_id": parent.pool.property_id,
                                "events": len(parent.pool.events),
                                "transcript_bytes": len(raw),
                                "transcript_hex": raw.hex(),
                            },
                        )
                    return

                self._send_json(404, {"error": "not found"})

            def do_POST(self) -> None:
                if not self._check_auth():
                    return
                if not self._check_rate_limit():
                    return
                parsed = urlparse(self.path)
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 2_000_000:
                    self._send_json(400, {"error": "invalid content length"})
                    return
                try:
                    req_obj = json.loads(self.rfile.read(length).decode("utf-8"))
                except Exception:
                    self._send_json(400, {"error": "invalid JSON"})
                    return

                if parsed.path == "/v2/transfer":
                    if parent.pool_v2 is None:
                        self._send_json(404, {"error": "no v2 pool attached"})
                        return
                    try:
                        tx_bytes = bytes.fromhex(req_obj["tx_hex"])
                        with parent._lock:
                            res = parent.pool_v2.submit_transfer_v2(tx_bytes)  # type: ignore[attr-defined]
                        self._send_json(200, res)
                    except Exception as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                    return

                if parsed.path == "/transfer":
                    try:
                        tx = crypto.ShieldedTransfer.deserialize(bytes.fromhex(req_obj["tx_hex"]))
                        with parent._lock:
                            t0 = time.perf_counter()
                            ev = parent.pool.submit_shielded_transfer(tx)
                            ms = round((time.perf_counter() - t0) * 1000.0, 2)
                        self._send_json(
                            200,
                            {
                                "ok": True,
                                "seq": ev.seq,
                                "note_indices": ev.note_indices,
                                "state_root": ev.state_root_hex,
                                "verify_and_accept_ms": ms,
                            },
                        )
                    except Exception as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                    return

                if parsed.path == "/pegout":
                    try:
                        tx = crypto.ShieldedTransfer.deserialize(bytes.fromhex(req_obj["tx_hex"]))
                        fee_sats = int(req_obj.get("btc_fee_sats", 600))
                        with parent._lock:
                            ev, _, dec = parent.pool.submit_pegout(tx, btc_fee_sats=fee_sats)
                        self._send_json(
                            200,
                            {
                                "ok": True,
                                "seq": ev.seq,
                                "txid": ev.txid,
                                "vsize_vb": dec["vsize"],
                                "state_root": ev.state_root_hex,
                            },
                        )
                    except PermissionError as exc:
                        self._send_json(403, {"ok": False, "error": str(exc)})
                    except Exception as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                    return

                if parsed.path == "/epoch/submit":
                    try:
                        tx = crypto.ShieldedTransfer.deserialize(bytes.fromhex(req_obj["tx_hex"]))
                        with parent._lock:
                            staged_count = parent.pool.stage_transfer(tx)
                        self._send_json(200, {"ok": True, "staged_count": staged_count})
                    except Exception as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                    return

                if parsed.path == "/epoch/flush":
                    try:
                        with parent._lock:
                            res = parent.pool.flush_epoch()
                        self._send_json(200, {"ok": True, **res})
                    except Exception as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                    return

                if parsed.path == "/pegout/stage":
                    try:
                        tx = crypto.ShieldedTransfer.deserialize(bytes.fromhex(req_obj["tx_hex"]))
                        enforce = bool(req_obj.get("enforce_standard_denom", True))
                        with parent._lock:
                            queued = parent.pool.stage_pegout(tx, enforce_standard_denom=enforce)
                        self._send_json(200, {"ok": True, "queued_pegouts": queued})
                    except PermissionError as exc:
                        self._send_json(403, {"ok": False, "error": str(exc)})
                    except Exception as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                    return

                if parsed.path == "/pegout/flush":
                    try:
                        min_batch = int(req_obj.get("min_batch_size", 2))
                        fee_sats = int(req_obj.get("btc_fee_sats", 600))
                        with parent._lock:
                            res = parent.pool.flush_pegout_round(
                                min_batch_size=min_batch, btc_fee_sats=fee_sats
                            )
                        self._send_json(200, {"ok": True, **res})
                    except Exception as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                    return

                self._send_json(404, {"error": "not found"})

        self._httpd = ThreadingHTTPServer((host, port), Handler)
        self.host, self.port = self._httpd.server_address
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


class RemotePoolClient:
    """HTTP client exposing a FederationPool-like view for remote ShieldedWallets."""

    def __init__(self, base_url: str, auth_token: Optional[str] = None):
        self.base_url = base_url.rstrip("/")
        self.auth_token = auth_token
        self.property_id: int = 0
        self.notes: List[NoteRecord] = []
        self.nullifiers: set[bytes] = set()

    def _request(self, method: str, path: str, body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        headers = {"Content-Type": "application/json"}
        if self.auth_token:
            headers["Authorization"] = f"Bearer {self.auth_token}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(self.base_url + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {exc.code}: {raw}")

    def sync(self) -> Dict[str, Any]:
        status = self._request("GET", "/status")
        self.property_id = int(status["property_id"])
        data = self._request("GET", f"/notes?since={len(self.notes)}")
        for item in data["notes"]:
            self.notes.append(
                NoteRecord(
                    index=item["index"],
                    commitment=bytes.fromhex(item["commitment"]),
                    note_pk=bytes.fromhex(item["note_pk"]),
                    envelope=crypto.EncryptedEnvelope(
                        ephemeral_pk=bytes.fromhex(item["ephemeral_pk"]),
                        nonce=bytes.fromhex(item["nonce"]),
                        ciphertext=bytes.fromhex(item["ciphertext"]),
                    ),
                    created_at=0.0,
                    source=item["source"],
                )
            )
        self.nullifiers = {bytes.fromhex(h) for h in data["nullifiers"]}
        return status

    def ring_snapshot(self) -> List[Tuple[crypto.Point, crypto.Point]]:
        return [
            (crypto.bytes_to_point(n.commitment), crypto.bytes_to_point(n.note_pk))
            for n in self.notes
        ]

    def submit_transfer(self, tx: crypto.ShieldedTransfer) -> Dict[str, Any]:
        return self._request("POST", "/transfer", {"tx_hex": tx.serialize().hex()})

    def stage_transfer(self, tx: crypto.ShieldedTransfer) -> Dict[str, Any]:
        return self._request("POST", "/epoch/submit", {"tx_hex": tx.serialize().hex()})

    def flush_epoch(self) -> Dict[str, Any]:
        return self._request("POST", "/epoch/flush", {})

    def stage_pegout(self, tx: crypto.ShieldedTransfer, enforce_standard_denom: bool = True) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/pegout/stage",
            {"tx_hex": tx.serialize().hex(), "enforce_standard_denom": enforce_standard_denom},
        )

    def flush_pegout_round(self, min_batch_size: int = 2) -> Dict[str, Any]:
        return self._request("POST", "/pegout/flush", {"min_batch_size": min_batch_size})
