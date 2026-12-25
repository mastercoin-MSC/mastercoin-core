#!/usr/bin/env python3
"""Mastercoin Easy QSB + Private Quantum-Safe Haven — Local Web Wallet Prototype.

Zero external dependencies (Python 3.12 stdlib only).
Loopback-only (127.0.0.1), per-session CSRF token, strict CSP, Signet dry-run default.
Never auto-broadcasts and never exposes seeds/private keys to browser storage or logs.
"""

from __future__ import annotations

import argparse
import json
import secrets
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from haven_core.guards import (
    MAINNET_CONFIRMATION_PHRASE,
    PQSB_PROFILES,
    PQSB_SECURITY_BANNER,
    VAULT_BRIDGE_ASSET_ID,
    VAULT_BRIDGE_MIN_CONFIRMATIONS,
    assert_no_secret_in_argv_or_text,
)
from haven_core.pqsb_adapter import PqsbVaultManager
from haven_core.private_haven_adapter import PrivateHavenManager
from haven_core.vault_bridge_adapter import VaultBridgeManager

STATIC_DIR = Path(__file__).resolve().parent / "static"


class HavenAppState:
    def __init__(
        self,
        data_dir: Path,
        mode: str = "dry-run",
        pqsb_bin: Optional[str] = None,
        sender_bin: Optional[str] = None,
        cli_bin: Optional[str] = None,
    ) -> None:
        self.mode = mode
        self.data_dir = data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.session_token = secrets.token_hex(24)
        self.pqsb = PqsbVaultManager(data_dir, mode=mode, pqsb_bin=pqsb_bin, cli_bin=cli_bin)
        self.haven = PrivateHavenManager(data_dir, mode=mode, sender_bin=sender_bin)
        self.bridge = VaultBridgeManager(data_dir, pqsb=self.pqsb, haven=self.haven, mode=mode, default_network="signet")

    def all_known_secrets(self) -> list[str]:
        return self.pqsb.known_secrets() + self.haven.known_secrets() + self.bridge.known_secrets()


def build_handler(app: HavenAppState):
    class HavenHandler(BaseHTTPRequestHandler):
        server_version = "MastercoinHavenLocal/0.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Silence verbose default stdout logging and prevent accidental secret echo
            return

        def _send_headers(self, status: int, content_type: str, length: int) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(length))
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
            )
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()

        def _send_json(self, status: int, obj: Dict[str, Any]) -> None:
            raw = json.dumps(obj, ensure_ascii=False)
            # Defense-in-depth: never allow any known seed/secret to leave over HTTP
            assert_no_secret_in_argv_or_text(None, raw, app.all_known_secrets())
            encoded = raw.encode("utf-8")
            self._send_headers(status, "application/json; charset=utf-8", len(encoded))
            self.wfile.write(encoded)

        def _read_json_body(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0:
                return {}
            if length > 512 * 1024:
                raise ValueError("request body exceeds 512 KiB limit")
            data = self.rfile.read(length)
            return json.loads(data.decode("utf-8"))

        def _check_csrf(self) -> bool:
            token = self.headers.get("X-Haven-Token", "")
            return secrets.compare_digest(token, app.session_token)

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/" or path == "/index.html":
                html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
                html = html.replace("__HAVEN_TOKEN__", app.session_token)
                body = html.encode("utf-8")
                self._send_headers(HTTPStatus.OK, "text/html; charset=utf-8", len(body))
                self.wfile.write(body)
                return
            if path == "/styles.css":
                body = (STATIC_DIR / "styles.css").read_bytes()
                self._send_headers(HTTPStatus.OK, "text/css; charset=utf-8", len(body))
                self.wfile.write(body)
                return
            if path == "/app.js":
                body = (STATIC_DIR / "app.js").read_bytes()
                self._send_headers(HTTPStatus.OK, "application/javascript; charset=utf-8", len(body))
                self.wfile.write(body)
                return
            if path == "/api/v1/status":
                self._send_json(HTTPStatus.OK, {
                    "ok": True,
                    "mode": app.mode,
                    "default_network": "signet",
                    "mainnet_locked_by_default": True,
                    "private_haven_mainnet_supported": False,
                    "vault_bridge_mainnet_supported": False,
                    "vault_bridge_min_confirmations": VAULT_BRIDGE_MIN_CONFIRMATIONS,
                    "vault_bridge_asset_id": VAULT_BRIDGE_ASSET_ID,
                    "pqsb_security_banner": PQSB_SECURITY_BANNER,
                    "mainnet_confirmation_phrase_hint": MAINNET_CONFIRMATION_PHRASE,
                    "profiles": {
                        k: {
                            "name": p.name,
                            "in_flight_bits": p.in_flight_bits,
                            "at_rest_bits": p.at_rest_bits,
                            "mu_max": p.mu_max,
                            "recommended_max_trials": p.recommended_max_trials,
                            "is_rehearsal": p.is_rehearsal,
                            "mainnet_allowed": p.mainnet_allowed,
                            "plain_summary": p.plain_summary,
                        }
                        for k, p in PQSB_PROFILES.items()
                    },
                    "vaults": app.pqsb.list_vaults(),
                    "haven": app.haven.get_overview(),
                    "vault_bridge": app.bridge.get_overview(),
                    "qsb_audit_log": app.pqsb.audit_log(),
                })
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"not found: {path}"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._check_csrf():
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "missing or invalid X-Haven-Token"})
                return
            path = self.path.split("?", 1)[0]
            try:
                body = self._read_json_body()
                if path == "/api/v1/qsb/create":
                    vault = app.pqsb.create_vault(
                        label=str(body.get("label", "My Quantum-Safe Vault")),
                        network=str(body.get("network", "signet")),
                        profile=str(body.get("profile", "rehearsal56")),
                        suggested_btc=str(body.get("suggested_btc", "0.001")),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "vault": vault})
                elif path == "/api/v1/qsb/fund":
                    vault = app.pqsb.record_funding(
                        vault_id=str(body["vault_id"]),
                        prev_sats=int(body.get("prev_sats", 100_000)),
                        confirmations=int(body.get("confirmations", 0)),
                        prev_txid=body.get("prev_txid"),
                        prev_vout=int(body.get("prev_vout", 0)),
                        mtp=body.get("mtp"),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "vault": vault})
                elif path == "/api/v1/qsb/confirm":
                    vault = app.pqsb.confirm_funding(
                        vault_id=str(body["vault_id"]),
                        confirmations=int(body.get("confirmations", 1)),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "vault": vault})
                elif path == "/api/v1/qsb/bench":
                    res = app.pqsb.grind_bench(
                        profile=str(body.get("profile", "rehearsal56")),
                        trials=int(body.get("trials", 2000)),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "bench": res})
                elif path == "/api/v1/qsb/preview-spend":
                    preview = app.pqsb.preview_spend(body)
                    self._send_json(HTTPStatus.OK, {"ok": True, "preview": preview})
                elif path == "/api/v1/qsb/spend":
                    vault = app.pqsb.spend_vault(body)
                    self._send_json(HTTPStatus.OK, {"ok": True, "vault": vault})
                elif path == "/api/v1/qsb/audit-bundle":
                    res = app.pqsb.audit_delegated_bundle(body.get("bundle", {}))
                    self._send_json(HTTPStatus.OK, {"ok": True, "audit": res})
                elif path == "/api/v1/haven/keygen":
                    wallet = app.haven.create_wallet(
                        label=str(body.get("label", "My Private Haven")),
                        network=str(body.get("network", "signet")),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "wallet": wallet})
                elif path == "/api/v1/haven/backup":
                    bak = app.haven.create_backup(str(body["wallet_id"]))
                    self._send_json(HTTPStatus.OK, {"ok": True, "backup": bak})
                elif path == "/api/v1/haven/shield":
                    res = app.haven.shield(
                        wallet_id=str(body["wallet_id"]),
                        amount=int(body["amount"]),
                        asset_id=int(body.get("asset_id", 1)),
                        fee_rate=int(body.get("fee_rate", 2)),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, **res})
                elif path == "/api/v1/haven/transfer":
                    res = app.haven.private_transfer(
                        wallet_id=str(body["wallet_id"]),
                        to_private_address=str(body["to_private_address"]),
                        amount=int(body["amount"]),
                        asset_id=int(body.get("asset_id", 1)),
                        fee_rate=int(body.get("fee_rate", 2)),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, **res})
                elif path == "/api/v1/haven/unshield":
                    res = app.haven.unshield(
                        wallet_id=str(body["wallet_id"]),
                        unshield_pubkey33=str(body["unshield_pubkey33"]),
                        amount=int(body["amount"]),
                        acknowledge_privacy_downgrade=bool(body.get("acknowledge_privacy_downgrade", False)),
                        asset_id=int(body.get("asset_id", 1)),
                        fee_rate=int(body.get("fee_rate", 2)),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, **res})
                elif path == "/api/v1/haven/confirm-commit":
                    s = app.haven.confirm_commit(
                        settlement_id=str(body["settlement_id"]),
                        confirmations=int(body.get("confirmations", 1)),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "settlement": s})
                elif path == "/api/v1/haven/settle-reveal":
                    s = app.haven.preflight_and_settle_reveal(str(body["settlement_id"]))
                    self._send_json(HTTPStatus.OK, {"ok": True, "settlement": s})
                elif path == "/api/v1/haven/import-note":
                    w = app.haven.import_note_packet(str(body["wallet_id"]), body["packet"])
                    self._send_json(HTTPStatus.OK, {"ok": True, "wallet": w})
                elif path == "/api/v1/bridge/create-tranche":
                    tranche = app.bridge.create_tranche(
                        label=str(body.get("label", "Signet 0.1 BTC Vault Tranche")),
                        network=str(body.get("network", "signet")),
                        amount_sats=int(body.get("amount_sats", 10_000_000)),
                        source_pqsb_vault_id=body.get("source_pqsb_vault_id") or None,
                        reuse_pubkeys_from=body.get("reuse_pubkeys_from") or None,
                        role_pubkeys_override=body.get("role_pubkeys_override") or None,
                        h_arb_override_hex=body.get("h_arb_override_hex") or None,
                        h_iss_override_hex=body.get("h_iss_override_hex") or None,
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "tranche": tranche})
                elif path == "/api/v1/bridge/verify-tranche":
                    res = app.bridge.verify_external_tranche_commitment(
                        network=str(body.get("network", "signet")),
                        tranche_id=str(body["tranche_id"]),
                        issuer_pubkey_hex=str(body["issuer_pubkey_hex"]),
                        arbiter_pubkeys_hex=list(body["arbiter_pubkeys_hex"]),
                        watchtower_pubkey_hex=str(body["watchtower_pubkey_hex"]),
                        arbiter_threshold=int(body.get("arbiter_threshold", 3)),
                        funding_height=int(body.get("funding_height", 200_000)),
                        h_arb_hex=str(body["h_arb_hex"]),
                        h_iss_hex=str(body["h_iss_hex"]),
                        onchain_script_pubkey_hex=str(body["onchain_script_pubkey_hex"]),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "verification": res})
                elif path == "/api/v1/bridge/deposit-tranche":
                    tranche = app.bridge.deposit_tranche(
                        tranche_id=str(body["tranche_id"]),
                        confirmations=int(body.get("confirmations", 0)),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "tranche": tranche})
                elif path == "/api/v1/bridge/confirm-tranche":
                    tranche = app.bridge.confirm_tranche(
                        tranche_id=str(body["tranche_id"]),
                        confirmations=int(body.get("confirmations", 6)),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "tranche": tranche})
                elif path == "/api/v1/bridge/enter-haven":
                    res = app.bridge.mint_and_enter_haven(
                        tranche_id=str(body["tranche_id"]),
                        wallet_id=str(body["wallet_id"]),
                        amount_sats=int(body["amount_sats"]) if body.get("amount_sats") is not None else None,
                        auto_shield=bool(body.get("auto_shield", True)),
                        fee_rate=int(body.get("fee_rate", 2)),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, **res})
                elif path == "/api/v1/bridge/exit-to-cold-vault":
                    res = app.bridge.start_exit_to_cold_vault(
                        wallet_id=str(body["wallet_id"]),
                        amount_sats=int(body["amount_sats"]),
                        acknowledge_privacy_downgrade=bool(body.get("acknowledge_privacy_downgrade", False)),
                        destination_vault_id=body.get("destination_vault_id") or None,
                        pqsb_profile=str(body.get("pqsb_profile", "rehearsal56")),
                        new_vault_label=str(body.get("new_vault_label", "Redeemed Quantum-Safe Cold Vault")),
                        fee_rate=int(body.get("fee_rate", 2)),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, **res})
                elif path == "/api/v1/bridge/execute-payout":
                    res = app.bridge.execute_redemption_payout(
                        epoch_id=int(body["epoch_id"]),
                        path=str(body.get("path", "l1_coop")),
                        tranche_id=body.get("tranche_id") or None,
                        advance_csv_blocks=bool(body.get("advance_csv_blocks", False)),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, **res})
                elif path == "/api/v1/bridge/complete-l2-release":
                    res = app.bridge.complete_l2_release(
                        epoch_id=int(body["epoch_id"]),
                        advance_blocks=int(body.get("advance_blocks", 0)),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, **res})
                elif path == "/api/v1/bridge/watchtower-drill":
                    res = app.bridge.simulate_watchtower_clawback(str(body["tranche_id"]))
                    self._send_json(HTTPStatus.OK, {"ok": True, **res})
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"unknown endpoint: {path}"})
            except (KeyError, ValueError, RuntimeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})

    return HavenHandler


def create_server(
    host: str = "127.0.0.1",
    port: int = 8787,
    data_dir: Optional[Path] = None,
    mode: str = "dry-run",
    pqsb_bin: Optional[str] = None,
    sender_bin: Optional[str] = None,
    cli_bin: Optional[str] = None,
) -> Tuple[ThreadingHTTPServer, HavenAppState]:
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError(
            f"refusing non-loopback host '{host}'; Easy QSB + Private Haven UI binds to loopback only"
        )
    target_dir = data_dir or (Path(__file__).resolve().parent / ".haven_data")
    app = HavenAppState(
        data_dir=target_dir,
        mode=mode,
        pqsb_bin=pqsb_bin,
        sender_bin=sender_bin,
        cli_bin=cli_bin,
    )
    httpd = ThreadingHTTPServer((host, port), build_handler(app))
    return httpd, app


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Mastercoin Easy QSB + Private Quantum-Safe Haven Local Web UI (Signet dry-run default)"
    )
    parser.add_argument("--host", default="127.0.0.1", help="Loopback host only (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8787, help="Port to listen on (default: 8787)")
    parser.add_argument("--mode", choices=["dry-run", "live-signet"], default="dry-run")
    parser.add_argument("--data-dir", type=Path, default=None, help="Local state directory")
    parser.add_argument("--pqsb-bin", default=None, help="Path to compiled mastercoin-pqsb binary")
    parser.add_argument("--sender-bin", default=None, help="Path to compiled mastercoin-private-sender binary")
    parser.add_argument("--cli-bin", default=None, help="Path to mastercoin-cli binary")
    args = parser.parse_args(argv)

    httpd, _ = create_server(
        host=args.host,
        port=args.port,
        data_dir=args.data_dir,
        mode=args.mode,
        pqsb_bin=args.pqsb_bin,
        sender_bin=args.sender_bin,
        cli_bin=args.cli_bin,
    )
    bound_host, bound_port = httpd.server_address[:2]
    print(f"Mastercoin Easy QSB + Private Haven UI running at http://{bound_host}:{bound_port}/ (mode={args.mode}, mainnet=LOCKED)")
    print("Zero cloud dependencies. Press Ctrl+C to stop.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down cleanly.")
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
