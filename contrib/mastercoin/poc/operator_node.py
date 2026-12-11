"""Split Multi-Process Federation Operator Signer Daemon & Quorum Coordinator (Milestone 3).

Eliminates the single-process key-custody limitation of the PR #15 prototype:
  - Each `OperatorSignerServer` runs as an isolated HTTP service holding ONLY its own
    secp256k1 attestation secret key (`attest_sk`), authenticated with a per-operator
    Bearer token.
  - `QuorumCoordinator` requests Schnorr checkpoint attestations over the v2 signing
    context `b"Mastercoin:Checkpoint:v2" || pool_id || be32(epoch) || state_root`
    (see `PoolCheckpoint.signing_context` in poc/v2.py — the actual bytes every
    operator signs; the "MSC1" magic belongs to the L1 OP_RETURN payload, not the
    signature context) from each remote operator endpoint, tolerates up to
    (N - M) halted operators, verifies every returned signature before accepting,
    and fails cleanly if fewer than M respond.
"""

from __future__ import annotations

import hmac
import json
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

from . import crypto
from .v2 import PoolCheckpoint


class OperatorSignerServer:
    """Isolated HTTP signer daemon holding a single operator's attestation key."""

    def __init__(
        self,
        operator_id: str,
        attest_sk: int,
        auth_token: str,
        host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        if not auth_token:
            raise ValueError("OperatorSignerServer requires a non-empty auth_token")
        self.operator_id = operator_id
        self._attest_sk = attest_sk
        self.attest_pk = crypto.point_to_bytes(crypto.mul_G(attest_sk))
        self._auth_token = auth_token

        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _send_json(self, code: int, obj: Dict[str, Any]) -> None:
                body = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _check_auth(self) -> bool:
                hdr = self.headers.get("Authorization", "")
                if not hmac.compare_digest(hdr, f"Bearer {parent._auth_token}"):
                    self._send_json(401, {"error": "unauthorized"})
                    return False
                return True

            def do_GET(self) -> None:
                if not self._check_auth():
                    return
                if self.path == "/health":
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "operator_id": parent.operator_id,
                            "attest_pk": parent.attest_pk.hex(),
                        },
                    )
                    return
                self._send_json(404, {"error": "not found"})

            def do_POST(self) -> None:
                if not self._check_auth():
                    return
                if self.path != "/sign-checkpoint":
                    self._send_json(404, {"error": "not found"})
                    return
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 65_536:
                    self._send_json(400, {"error": "invalid content length"})
                    return
                try:
                    req = json.loads(self.rfile.read(length).decode("utf-8"))
                    pool_id = bytes.fromhex(req["pool_id"])
                    epoch = int(req["epoch"])
                    state_root = bytes.fromhex(req["state_root"])
                    if len(pool_id) != 32 or len(state_root) != 32 or epoch < 0:
                        raise ValueError("invalid checkpoint fields")
                except Exception as exc:
                    self._send_json(400, {"error": str(exc)})
                    return

                cp = PoolCheckpoint(pool_id=pool_id, epoch=epoch, state_root=state_root)
                sig = crypto.prove_schnorr(parent._attest_sk, cp.signing_context())
                self._send_json(
                    200,
                    {
                        "operator_id": parent.operator_id,
                        "attest_pk": parent.attest_pk.hex(),
                        "signature": sig.serialize().hex(),
                    },
                )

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


@dataclass(frozen=True)
class RemoteOperatorEndpoint:
    operator_id: str
    base_url: str
    auth_token: str
    attest_pk: bytes        # 33-byte expected pubkey


class QuorumCoordinator:
    """Collects and verifies M-of-N checkpoint attestations across independent operator daemons."""

    def __init__(
        self,
        endpoints: List[RemoteOperatorEndpoint],
        quorum: int = 2,
        timeout_sec: float = 3.0,
    ) -> None:
        self.endpoints = endpoints
        self.quorum = quorum
        self.timeout_sec = timeout_sec

    def collect_checkpoint(
        self,
        pool_id: bytes,
        epoch: int,
        state_root: bytes,
    ) -> Tuple[PoolCheckpoint, List[str]]:
        """Contact all remote operators, verify returned Schnorr signatures, and enforce M-of-N quorum."""
        cp = PoolCheckpoint(pool_id=pool_id, epoch=epoch, state_root=state_root)
        ctx = cp.signing_context()
        payload = json.dumps(
            {
                "pool_id": pool_id.hex(),
                "epoch": epoch,
                "state_root": state_root.hex(),
            }
        ).encode("utf-8")

        errors: List[str] = []
        for ep in self.endpoints:
            req = urllib.request.Request(
                ep.base_url.rstrip("/") + "/sign-checkpoint",
                data=payload,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {ep.auth_token}",
                },
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                sig_hex = data["signature"]
                sig_raw = bytes.fromhex(sig_hex)
                if len(sig_raw) != 65:
                    raise ValueError("malformed signature length")
                proof = crypto.SchnorrProof(
                    r_point=sig_raw[:33],
                    s=int.from_bytes(sig_raw[33:65], "big"),
                )
                if not crypto.verify_schnorr(crypto.bytes_to_point(ep.attest_pk), proof, ctx):
                    raise ValueError("invalid Schnorr signature from operator")
                cp.attestations[ep.operator_id] = sig_hex
            except Exception as exc:
                errors.append(f"{ep.operator_id}: {exc}")

        op_pks = {ep.operator_id: ep.attest_pk for ep in self.endpoints}
        if not cp.verify_quorum(op_pks, self.quorum):
            raise RuntimeError(
                f"Quorum failed: {len(cp.attestations)}/{self.quorum} valid attestations "
                f"(errors={errors})"
            )
        return cp, errors
