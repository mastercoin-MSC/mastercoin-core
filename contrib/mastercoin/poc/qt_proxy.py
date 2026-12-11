"""Mastercoin-Qt Local Shielded Wallet Proxy Daemon (Milestone 4).

Exposes a hardened, localhost-only (`127.0.0.1`), Bearer-authenticated JSON API
that Mastercoin-Qt (or CLI clients) can call to manage:
  - Hybrid PQ (ML-KEM-768 + X25519) receiving addresses & read-only auditor view keys
  - Savings / Rate-Limited Guardian Vaults (create, withdraw, finalize, guardian clawback)
  - Oracle-Attested CFDs (open, settle with oracle attestation, cooperative close)
  - L1 48-byte pool-bound OP_RETURN checkpoint quorum & anti-equivocation
    verification (optionally refreshed by scanning a node's JSON-RPC)

Zero changes to `src/qt/` or Omni Core consensus; secret spend keys never leave the proxy.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional

from . import crypto, pq_kem
from .cfd import CFDContractSpec, OracleAttestation, ShieldedCFDEngine
from .l1_anchor import L1AnchorVerifier
from .v2 import (
    HybridShieldedAddress,
    PoolCheckpoint,
    try_decrypt_envelope_pq,
)
from .vault import SavingsVaultEngine, VaultPolicy
from .wallet import ShieldedWallet


def _parse_schnorr_hex(sig_hex: str) -> crypto.SchnorrProof:
    """Parse a serialized SchnorrProof (33 B R point || 32 B s, big-endian)."""
    raw = bytes.fromhex(sig_hex)
    if len(raw) != 65:
        raise ValueError(f"serialized Schnorr proof must be 65 bytes, got {len(raw)}")
    return crypto.SchnorrProof(r_point=raw[:33], s=int.from_bytes(raw[33:], "big"))


class MastercoinQtProxy:
    """Localhost JSON proxy bridging Mastercoin-Qt to the shielded privacy layer."""

    def __init__(
        self,
        wallet_name: str,
        seed: bytes,
        auth_token: str,
        host: str = "127.0.0.1",
        port: int = 0,
        initial_epoch: int = 1,
        pool: Optional[object] = None,
        l1_rpc: Optional[object] = None,
    ) -> None:
        if not auth_token:
            raise ValueError("MastercoinQtProxy requires a non-empty auth_token")
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError("MastercoinQtProxy must bind to localhost only")

        self.wallet = ShieldedWallet(wallet_name, seed)
        self.pq_sk = pq_kem.derive_hybrid_pq_keypair(seed)
        self.pq_addr = HybridShieldedAddress(
            spend_pk=self.wallet.address.spend_pk,
            pq_view_pk=self.pq_sk.public_key(),
        )
        self.vault_engine = SavingsVaultEngine(initial_epoch=initial_epoch)
        if pool is not None:
            # M4.1: vault settlements consume pool nullifiers via
            # ShieldedTransferV2 when a pool is attached.
            self.vault_engine.attach_pool(pool)
        self.cfd_engine = ShieldedCFDEngine(initial_epoch=initial_epoch)
        self.l1_verifier = L1AnchorVerifier()
        # M4.1: optional OmniRPC handle; when present, checkpoint
        # verification first refreshes the anchor set by scanning the
        # node's blocks (L1AnchorVerifier.scan_new_blocks).
        self.l1_rpc = l1_rpc
        self._auth_token = auth_token
        self._lock = threading.Lock()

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

            def _read_json(self) -> Optional[Dict[str, Any]]:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 1_000_000:
                    self._send_json(400, {"error": "invalid content length"})
                    return None
                try:
                    return json.loads(self.rfile.read(length).decode("utf-8"))
                except Exception:
                    self._send_json(400, {"error": "invalid JSON"})
                    return None

            def do_GET(self) -> None:
                if not self._check_auth():
                    return
                if self.path == "/wallet/info":
                    with parent._lock:
                        self._send_json(
                            200,
                            {
                                "wallet_name": parent.wallet.name,
                                "spend_pk": parent.pq_addr.spend_pk.hex(),
                                "x25519_view_pk": parent.pq_addr.pq_view_pk.x25519_pk.hex(),
                                "mlkem768_ek_sha256": hashlib.sha256(
                                    parent.pq_addr.pq_view_pk.mlkem768_ek
                                ).hexdigest(),
                                "mlkem768_ek_bytes": len(parent.pq_addr.pq_view_pk.mlkem768_ek),
                                "epoch": parent.vault_engine.current_epoch,
                                "vault_count": len(parent.vault_engine.vaults),
                                "cfd_count": len(parent.cfd_engine.contracts),
                            },
                        )
                    return

                if self.path == "/wallet/audit-key":
                    # Read-only Hybrid PQ incoming view key (never exposes spend_sk!)
                    with parent._lock:
                        self._send_json(
                            200,
                            {
                                "read_only": True,
                                "spend_pk": parent.pq_addr.spend_pk.hex(),
                                "x25519_view_sk": parent.pq_sk.x25519_sk.hex(),
                                # M4.1: return the actual ML-KEM-768 decapsulation
                                # key (hex) so an auditor can reconstruct the
                                # HybridPQSecretKey and run
                                # try_decrypt_envelope_pq() from this response —
                                # previously only its length was exposed.
                                "mlkem768_dk": parent.pq_sk.mlkem768_dk.hex(),
                                "mlkem768_dk_bytes": len(parent.pq_sk.mlkem768_dk),
                            },
                        )
                    return

                if self.path == "/wallet/vaults":
                    with parent._lock:
                        vaults = [
                            {
                                "vault_id": vid.hex(),
                                "asset_id": rec.policy.asset_id,
                                "balance": rec.balance,
                                "epoch_limit": rec.policy.epoch_limit,
                                "delay_epochs": rec.policy.delay_epochs,
                                "frozen": rec.frozen,
                                "pending_count": len(rec.pending),
                            }
                            for vid, rec in parent.vault_engine.vaults.items()
                        ]
                        self._send_json(200, {"vaults": vaults})
                    return

                if self.path == "/wallet/cfds":
                    with parent._lock:
                        contracts = [
                            {
                                "contract_id": cid.hex(),
                                "asset_id": rec.spec.asset_id,
                                "collateral_long": rec.spec.collateral_long,
                                "collateral_short": rec.spec.collateral_short,
                                "strike_price_e8": rec.spec.strike_price_e8,
                                "expiry_epoch": rec.spec.expiry_epoch,
                                "timeout_epoch": rec.spec.timeout_epoch,
                                "contract_hash": rec.spec.contract_hash().hex(),
                                "settled": rec.settled,
                            }
                            for cid, rec in parent.cfd_engine.contracts.items()
                        ]
                        self._send_json(200, {"contracts": contracts})
                    return

                self._send_json(404, {"error": "not found"})

            def do_POST(self) -> None:
                if not self._check_auth():
                    return
                req = self._read_json()
                if req is None:
                    return

                if self.path == "/wallet/vault/create":
                    try:
                        with parent._lock:
                            vid = hashlib.sha256(str(req["label"]).encode("utf-8")).digest()
                            policy = VaultPolicy(
                                vault_id=vid,
                                asset_id=int(req["asset_id"]),
                                owner_spend_pk=parent.pq_addr.spend_pk,
                                guardian_pk=bytes.fromhex(req["guardian_pk"]),
                                delay_epochs=int(req["delay_epochs"]),
                                epoch_limit=int(req["epoch_limit"]),
                            )
                            rec = parent.vault_engine.create_vault(policy, int(req["initial_amount"]))
                            self._send_json(
                                200,
                                {
                                    "ok": True,
                                    "vault_id": vid.hex(),
                                    "commitment": rec.commitment.hex(),
                                    "balance": rec.balance,
                                },
                            )
                    except Exception as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                    return

                if self.path == "/wallet/vault/withdraw":
                    try:
                        with parent._lock:
                            vid = bytes.fromhex(req["vault_id"])
                            amount = int(req["amount"])
                            memo = str(req.get("memo", "qt-withdraw")).encode("utf-8")
                            rec = parent.vault_engine.vaults[vid]
                            ctx = parent.vault_engine.withdraw_auth_context(
                                rec.policy,
                                amount,
                                parent.pq_addr.spend_pk,
                                parent.vault_engine.current_epoch,
                            )
                            sig = crypto.prove_schnorr(parent.wallet.spend_sk, ctx)
                            pw = parent.vault_engine.initiate_withdrawal(
                                vid, amount, parent.pq_addr, sig, memo
                            )
                            self._send_json(
                                200,
                                {
                                    "ok": True,
                                    "withdrawal_id": pw.withdrawal_id.hex(),
                                    "unlock_epoch": pw.unlock_epoch,
                                },
                            )
                    except PermissionError as exc:
                        self._send_json(403, {"ok": False, "error": str(exc)})
                    except Exception as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                    return

                if self.path == "/wallet/epoch/advance":
                    try:
                        with parent._lock:
                            delta = int(req.get("delta", 1))
                            epoch = parent.vault_engine.advance_epoch(delta)
                            parent.cfd_engine.advance_epoch(delta)
                            self._send_json(200, {"ok": True, "epoch": epoch})
                    except Exception as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                    return

                if self.path == "/wallet/vault/finalize":
                    try:
                        with parent._lock:
                            note = parent.vault_engine.finalize_withdrawal(
                                bytes.fromhex(req["vault_id"]),
                                bytes.fromhex(req["withdrawal_id"]),
                            )
                            self._send_json(
                                200,
                                {
                                    "ok": True,
                                    "commitment": note.commitment.hex(),
                                    "note_pk": note.note_pk.hex(),
                                    "reason": note.reason,
                                },
                            )
                    except PermissionError as exc:
                        self._send_json(403, {"ok": False, "error": str(exc)})
                    except Exception as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                    return

                if self.path == "/wallet/vault/clawback":
                    try:
                        with parent._lock:
                            # The guardian is an external party: it signs the
                            # clawback context off-proxy and submits the
                            # serialized proof; recovery goes to this wallet.
                            sig = _parse_schnorr_hex(str(req["guardian_sig_hex"]))
                            recovered, note = parent.vault_engine.guardian_clawback(
                                bytes.fromhex(req["vault_id"]),
                                parent.pq_addr,
                                sig,
                            )
                            self._send_json(
                                200,
                                {
                                    "ok": True,
                                    "recovered": recovered,
                                    "commitment": note.commitment.hex(),
                                    "note_pk": note.note_pk.hex(),
                                    "reason": note.reason,
                                },
                            )
                    except PermissionError as exc:
                        self._send_json(403, {"ok": False, "error": str(exc)})
                    except Exception as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                    return

                if self.path == "/wallet/cfd/open":
                    try:
                        with parent._lock:
                            if "contract_id" in req:
                                cid = bytes.fromhex(req["contract_id"])
                            else:
                                cid = hashlib.sha256(
                                    str(req["label"]).encode("utf-8")
                                ).digest()
                            short_addr = HybridShieldedAddress(
                                spend_pk=bytes.fromhex(req["short_spend_pk"]),
                                pq_view_pk=pq_kem.HybridPQPublicKey(
                                    x25519_pk=bytes.fromhex(req["short_x25519_pk"]),
                                    mlkem768_ek=bytes.fromhex(req["short_mlkem768_ek"]),
                                ),
                            )
                            spec = CFDContractSpec(
                                contract_id=cid,
                                asset_id=int(req["asset_id"]),
                                collateral_long=int(req["collateral_long"]),
                                collateral_short=int(req["collateral_short"]),
                                strike_price_e8=int(req["strike_price_e8"]),
                                expiry_epoch=int(req["expiry_epoch"]),
                                timeout_epoch=int(req["timeout_epoch"]),
                                oracle_pk=bytes.fromhex(req["oracle_pk"]),
                                long_address=parent.pq_addr,
                                short_address=short_addr,
                            )
                            rec = parent.cfd_engine.open_contract(spec)
                            self._send_json(
                                200,
                                {
                                    "ok": True,
                                    "contract_id": cid.hex(),
                                    "contract_hash": spec.contract_hash().hex(),
                                    "escrow_commitment": rec.escrow_commitment.hex(),
                                },
                            )
                    except Exception as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                    return

                if self.path == "/wallet/cfd/settle":
                    try:
                        with parent._lock:
                            att = OracleAttestation(
                                contract_id=bytes.fromhex(req["contract_id"]),
                                epoch=int(req["epoch"]),
                                price_e8=int(req["price_e8"]),
                                signature=_parse_schnorr_hex(str(req["oracle_sig_hex"])),
                            )
                            (payout_long, payout_short), outputs = (
                                parent.cfd_engine.settle_with_oracle(att)
                            )
                            self._send_json(
                                200,
                                {
                                    "ok": True,
                                    "payout_long": payout_long,
                                    "payout_short": payout_short,
                                    "outputs": [
                                        {
                                            "role": o.role,
                                            "commitment": o.commitment.hex(),
                                            "note_pk": o.note_pk.hex(),
                                        }
                                        for o in outputs
                                    ],
                                },
                            )
                    except PermissionError as exc:
                        self._send_json(403, {"ok": False, "error": str(exc)})
                    except Exception as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                    return

                if self.path == "/wallet/cfd/close":
                    try:
                        with parent._lock:
                            outputs = parent.cfd_engine.cooperative_close(
                                bytes.fromhex(req["contract_id"]),
                                _parse_schnorr_hex(str(req["long_sig_hex"])),
                                _parse_schnorr_hex(str(req["short_sig_hex"])),
                            )
                            self._send_json(
                                200,
                                {
                                    "ok": True,
                                    "outputs": [
                                        {
                                            "role": o.role,
                                            "commitment": o.commitment.hex(),
                                            "note_pk": o.note_pk.hex(),
                                        }
                                        for o in outputs
                                    ],
                                },
                            )
                    except PermissionError as exc:
                        self._send_json(403, {"ok": False, "error": str(exc)})
                    except Exception as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                    return

                if self.path == "/wallet/checkpoint/scan":
                    try:
                        with parent._lock:
                            if parent.l1_rpc is None:
                                self._send_json(
                                    400,
                                    {"ok": False, "error": "no L1 RPC configured on this proxy"},
                                )
                                return
                            found = parent.l1_verifier.scan_new_blocks(parent.l1_rpc)  # type: ignore[arg-type]
                            self._send_json(
                                200,
                                {
                                    "ok": True,
                                    "anchors_found": found,
                                    "last_scanned_height": parent.l1_verifier.last_scanned_height,
                                    "anchors_tracked": len(parent.l1_verifier.anchored),
                                },
                            )
                    except Exception as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                    return

                if self.path == "/wallet/checkpoint/verify":
                    try:
                        with parent._lock:
                            if parent.l1_rpc is not None:
                                # Refresh anchors from the chain before
                                # verifying (M4.1 RPC block scanning).
                                parent.l1_verifier.scan_new_blocks(parent.l1_rpc)  # type: ignore[arg-type]
                            cp = PoolCheckpoint(
                                pool_id=bytes.fromhex(req["pool_id"]),
                                epoch=int(req["epoch"]),
                                state_root=bytes.fromhex(req["state_root"]),
                                attestations=dict(req["attestations"]),
                            )
                            op_pks = {
                                k: bytes.fromhex(v) for k, v in req["operator_pubkeys"].items()
                            }
                            quorum = int(req.get("quorum", 2))
                            quorum_ok = cp.verify_quorum(op_pks, quorum)
                            l1_ok = parent.l1_verifier.verify_checkpoint_matches_l1(cp)
                            self._send_json(
                                200,
                                {
                                    "ok": quorum_ok and l1_ok,
                                    "quorum_verified": quorum_ok,
                                    "l1_anchor_verified": l1_ok,
                                    "opreturn_hex": cp.encode_opreturn_payload().hex(),
                                },
                            )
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


class QtProxyClient:
    """Minimal HTTP client mirroring how Mastercoin-Qt talks to MastercoinQtProxy."""

    def __init__(self, base_url: str, auth_token: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.auth_token = auth_token

    def request(self, method: str, path: str, body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.auth_token}",
        }
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(self.base_url + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {exc.code}: {raw}")
