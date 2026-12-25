"""HTTP integration tests for the 3-tab Signet dry-run Vault Bridge + Private Haven UI flow."""

from __future__ import annotations

import json
import re
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Tuple

from max_btc_sim.bond_vault import HardenedP2wshVault, TrancheKeySet
from max_btc_sim.crypto_l1 import sha256

from haven_core.guards import VAULT_BRIDGE_ASSET_ID
from server import create_server


class TestVaultBridgeHttpE2E(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self._tmp.name)
        self.httpd, self.app = create_server(host="127.0.0.1", port=0, data_dir=self.data_dir, mode="dry-run")
        self.port = self.httpd.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()

        html, headers = self._raw_get("/")
        self.html = html
        self.headers = headers
        m = re.search(r'<meta name="haven-token" content="([^"]+)">', html)
        assert m is not None, "haven-token meta missing"
        self.token = m.group(1)

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self._thread.join(timeout=3)
        self._tmp.cleanup()

    def _raw_get(self, path: str) -> Tuple[str, Dict[str, str]]:
        with urllib.request.urlopen(self.base + path, timeout=5) as resp:
            return resp.read().decode("utf-8"), dict(resp.headers.items())

    def _post(self, path: str, payload: Dict[str, Any], token: str | None = None) -> Tuple[int, Dict[str, Any]]:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.base + path,
            data=data,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-Haven-Token": self.token if token is None else token,
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read().decode("utf-8"))

    def test_3_tab_ui_assets_csrf_and_mainnet_lock(self) -> None:
        # 3-tab flow present in served HTML
        self.assertIn("1. Enter Haven", self.html)
        self.assertIn("2. Pay Privately", self.html)
        self.assertIn("3. Exit to Cold Vault", self.html)

        # Bridge endpoints enforce CSRF
        code, body = self._post("/api/v1/bridge/create-tranche", {"network": "signet"}, token="wrong")
        self.assertEqual(code, 403)
        self.assertFalse(body["ok"])

        # Mainnet refused on vault bridge
        code, err_main = self._post("/api/v1/bridge/create-tranche", {"network": "mainnet", "amount_sats": 10_000_000})
        self.assertEqual(code, 400)
        self.assertIn("mainnet", err_main["error"].lower())

        # Status confirms Signet dry-run default and mainnet locked
        status_raw, _ = self._raw_get("/api/v1/status")
        status = json.loads(status_raw)
        self.assertEqual(status["mode"], "dry-run")
        self.assertEqual(status["default_network"], "signet")
        self.assertFalse(status["vault_bridge_mainnet_supported"])
        self.assertFalse(status["vault_bridge"]["broadcast_allowed"])
        self.assertEqual(status["vault_bridge"]["regime"], "OPEN")

    def test_full_3_tab_signet_dry_run_enter_pay_exit_l1_coop(self) -> None:
        # --- TAB 1: ENTER HAVEN ---
        code, created = self._post("/api/v1/bridge/create-tranche", {
            "label": "E2E 0.1 BTC Tranche",
            "network": "signet",
            "amount_sats": 10_000_000,
        })
        self.assertEqual(code, 200)
        tranche = created["tranche"]
        tid = tranche["tranche_id"]
        self.assertTrue(tranche["p2wsh_address"].startswith("tb1q"))
        self.assertEqual(tranche["witness_script_bytes"], 327)
        self.assertEqual(tranche["pubkeys_exposed_at_rest"], 0)
        self.assertFalse(tranche["broadcast"])

        # Cross-tranche pubkey reuse refused over HTTP
        code, err_reuse = self._post("/api/v1/bridge/create-tranche", {
            "label": "Reused Keys",
            "network": "signet",
            "reuse_pubkeys_from": tid,
        })
        self.assertEqual(code, 400)
        self.assertIn("pubkey reuse", err_reuse["error"])

        # Create Alice & Bob Signet Haven wallets
        code, alice_res = self._post("/api/v1/haven/keygen", {"label": "Alice", "network": "signet"})
        self.assertEqual(code, 200)
        alice = alice_res["wallet"]
        code, bob_res = self._post("/api/v1/haven/keygen", {"label": "Bob", "network": "signet"})
        self.assertEqual(code, 200)
        bob = bob_res["wallet"]

        # Deposit at 0/6 and confirm 5/6 -> Mint MUST be refused (< 6 confirmations)
        code, _ = self._post("/api/v1/bridge/deposit-tranche", {"tranche_id": tid, "confirmations": 0})
        self.assertEqual(code, 200)
        code, _ = self._post("/api/v1/bridge/confirm-tranche", {"tranche_id": tid, "confirmations": 5})
        self.assertEqual(code, 200)
        code, err_5 = self._post("/api/v1/bridge/enter-haven", {
            "tranche_id": tid,
            "wallet_id": alice["wallet_id"],
            "auto_shield": True,
        })
        self.assertEqual(code, 400)
        self.assertIn("6 confirmations", err_5["error"])

        # Confirm 6/6 -> Vault Verified
        code, conf6 = self._post("/api/v1/bridge/confirm-tranche", {"tranche_id": tid, "confirmations": 6})
        self.assertEqual(code, 200)
        self.assertEqual(conf6["tranche"]["status"], "VERIFIED_ACTIVE")
        self.assertIn("Watchtower Armed", conf6["tranche"]["verification_badge"])

        # Refuse Shield without verified backup!
        code, err_bak = self._post("/api/v1/bridge/enter-haven", {
            "tranche_id": tid,
            "wallet_id": alice["wallet_id"],
            "auto_shield": True,
        })
        self.assertEqual(code, 400)
        self.assertIn("BACKUP_REQUIRED", err_bak["error"])

        # Take verified backup -> Enter Haven (Mint + Shield) succeeds
        code, _ = self._post("/api/v1/haven/backup", {"wallet_id": alice["wallet_id"]})
        self.assertEqual(code, 200)
        code, entered = self._post("/api/v1/bridge/enter-haven", {
            "tranche_id": tid,
            "wallet_id": alice["wallet_id"],
            "auto_shield": True,
        })
        self.assertEqual(code, 200)
        self.assertFalse(entered["broadcast"])
        self.assertEqual(entered["wallet"]["sbtc_shielded_balance"], 10_000_000)
        self.assertTrue(entered["conservation"]["conservation_invariant_ok"])

        # Taproot Commit -> 1-conf -> Reveal pre-flight (never auto-broadcasts)
        sid = entered["settlement"]["settlement_id"]
        code, _ = self._post("/api/v1/haven/confirm-commit", {"settlement_id": sid, "confirmations": 1})
        self.assertEqual(code, 200)
        code, rev = self._post("/api/v1/haven/settle-reveal", {"settlement_id": sid})
        self.assertEqual(code, 200)
        self.assertFalse(rev["settlement"]["reveal_tx"]["testmempoolaccept"]["broadcast"])

        # --- TAB 2: PAY PRIVATELY (Alice -> Bob 6,000,000 sBTC-MC) ---
        code, _ = self._post("/api/v1/haven/backup", {"wallet_id": alice["wallet_id"]})
        self.assertEqual(code, 200)
        code, xfer = self._post("/api/v1/haven/transfer", {
            "wallet_id": alice["wallet_id"],
            "asset_id": VAULT_BRIDGE_ASSET_ID,
            "to_private_address": bob["private_address"],
            "amount": 6_000_000,
        })
        self.assertEqual(code, 200)
        packet = xfer["settlement"]["note_packet"]
        self.assertEqual(packet["asset"], VAULT_BRIDGE_ASSET_ID)
        self.assertEqual(packet["amount"], 6_000_000)

        code, bob_after = self._post("/api/v1/haven/import-note", {
            "wallet_id": bob["wallet_id"],
            "packet": packet,
        })
        self.assertEqual(code, 200)
        self.assertEqual(bob_after["wallet"]["sbtc_shielded_balance"], 6_000_000)

        # --- TAB 3: EXIT TO COLD VAULT (Bob unshields -> Redemption Epoch -> L1 COOP -> Fresh #65 PQSB Vault) ---
        code, err_bob_bak = self._post("/api/v1/bridge/exit-to-cold-vault", {
            "wallet_id": bob["wallet_id"],
            "amount_sats": 6_000_000,
            "acknowledge_privacy_downgrade": True,
        })
        self.assertEqual(code, 400)
        self.assertIn("BACKUP_REQUIRED", err_bob_bak["error"])

        code, _ = self._post("/api/v1/haven/backup", {"wallet_id": bob["wallet_id"]})
        self.assertEqual(code, 200)

        code, err_ack = self._post("/api/v1/bridge/exit-to-cold-vault", {
            "wallet_id": bob["wallet_id"],
            "amount_sats": 6_000_000,
            "acknowledge_privacy_downgrade": False,
        })
        self.assertEqual(code, 400)
        self.assertIn("Privacy Downgrade", err_ack["error"])

        code, exit_res = self._post("/api/v1/bridge/exit-to-cold-vault", {
            "wallet_id": bob["wallet_id"],
            "amount_sats": 6_000_000,
            "acknowledge_privacy_downgrade": True,
            "new_vault_label": "Bob Redeemed Cold Vault",
        })
        self.assertEqual(code, 200)
        self.assertFalse(exit_res["broadcast"])
        epoch_id = exit_res["epoch"]["epoch_id"]
        dest_vault = exit_res["destination_vault"]
        self.assertTrue(dest_vault["p2sh_address"].startswith("2"))
        self.assertNotIn("seed_file", dest_vault)

        # Execute L1 COOP payout (Script-VM verified, zero auto-broadcast, auto-registers 4M fresh change vault!)
        code, paid = self._post("/api/v1/bridge/execute-payout", {
            "epoch_id": epoch_id,
            "path": "l1_coop",
        })
        self.assertEqual(code, 200)
        self.assertEqual(paid["epoch"]["status"], "PAID_L1_COOP")
        self.assertTrue(paid["epoch"]["paid"])
        self.assertFalse(paid["broadcast"])
        self.assertTrue(paid["epoch"]["testmempoolaccept"]["allowed"])
        self.assertFalse(paid["epoch"]["testmempoolaccept"]["broadcast"])
        self.assertIsNotNone(paid["epoch"]["change_tranche_id"])
        self.assertEqual(paid["destination_vault"]["funding"]["prev_sats"], 6_000_000)

        # Final conservation & zero-secret leakage check across entire /api/v1/status payload
        status_raw, _ = self._raw_get("/api/v1/status")
        status = json.loads(status_raw)
        c = status["vault_bridge"]["conservation"]
        self.assertTrue(c["conservation_invariant_ok"])
        self.assertEqual(c["verified_locked_sats"], 4_000_000)
        self.assertEqual(c["total_minted_sats"], 4_000_000)
        self.assertEqual(c["shielded_pool_supply"], 4_000_000)
        for sec in self.app.all_known_secrets():
            self.assertNotIn(sec, status_raw)

    def test_http_verify_tranche_l2_fallback_and_watchtower_drill(self) -> None:
        # External tranche commitment verification endpoint
        ext_keys = TrancheKeySet.derive("http:ext-tranche", m=3, k=5)
        h_arb = sha256(b"http:ext:arb")
        h_iss = sha256(b"http:ext:iss")
        v = HardenedP2wshVault.build("t-http-ext", ext_keys.roles(), 200_000, h_arb, h_iss)
        code, ver = self._post("/api/v1/bridge/verify-tranche", {
            "network": "signet",
            "tranche_id": "t-http-ext",
            "issuer_pubkey_hex": ext_keys.issuer.pubkey_compressed.hex(),
            "arbiter_pubkeys_hex": [a.pubkey_compressed.hex() for a in ext_keys.arbiters],
            "watchtower_pubkey_hex": ext_keys.watchtower.pubkey_compressed.hex(),
            "arbiter_threshold": 3,
            "funding_height": 200_000,
            "h_arb_hex": h_arb.hex(),
            "h_iss_hex": h_iss.hex(),
            "onchain_script_pubkey_hex": v.script_pubkey.hex(),
        })
        self.assertEqual(code, 200)
        self.assertTrue(ver["verification"]["verified"])

        # L2 issuer-absent fallback + watchtower clawback drill over HTTP
        _, w_res = self._post("/api/v1/haven/keygen", {"label": "L2User", "network": "signet"})
        wid = w_res["wallet"]["wallet_id"]
        self._post("/api/v1/haven/backup", {"wallet_id": wid})

        _, t_res = self._post("/api/v1/bridge/create-tranche", {"network": "signet", "amount_sats": 10_000_000})
        tid = t_res["tranche"]["tranche_id"]
        self._post("/api/v1/bridge/deposit-tranche", {"tranche_id": tid, "confirmations": 6})
        self._post("/api/v1/bridge/enter-haven", {"tranche_id": tid, "wallet_id": wid, "auto_shield": True})
        self._post("/api/v1/haven/backup", {"wallet_id": wid})
        _, ex = self._post("/api/v1/bridge/exit-to-cold-vault", {
            "wallet_id": wid,
            "amount_sats": 5_000_000,
            "acknowledge_privacy_downgrade": True,
        })
        eid = ex["epoch"]["epoch_id"]

        code, staged = self._post("/api/v1/bridge/execute-payout", {
            "epoch_id": eid,
            "path": "l2_arb_fallback",
            "advance_csv_blocks": False,
        })
        self.assertEqual(code, 200)
        self.assertEqual(staged["epoch"]["status"], "STAGED_AWAITING_CSV")
        self.assertFalse(staged["broadcast"])

        # Early release refused before 1008 CSV
        code, err_csv = self._post("/api/v1/bridge/complete-l2-release", {"epoch_id": eid, "advance_blocks": 200})
        self.assertEqual(code, 400)
        self.assertIn("Script VM", err_csv["error"])

        # Complete release after remaining 808 blocks (total 1008)
        code, done = self._post("/api/v1/bridge/complete-l2-release", {"epoch_id": eid, "advance_blocks": 808})
        self.assertEqual(code, 200)
        self.assertEqual(done["epoch"]["status"], "PAID_L2_ARB_FALLBACK")
        self.assertFalse(done["broadcast"])

        # Watchtower drill on a second active tranche
        _, t2_res = self._post("/api/v1/bridge/create-tranche", {"network": "signet", "amount_sats": 10_000_000})
        tid2 = t2_res["tranche"]["tranche_id"]
        self._post("/api/v1/bridge/deposit-tranche", {"tranche_id": tid2, "confirmations": 6})
        code, drill = self._post("/api/v1/bridge/watchtower-drill", {"tranche_id": tid2})
        self.assertEqual(code, 200)
        self.assertEqual(drill["regime_during_stage"], "FROZEN_STAGING")
        self.assertEqual(drill["regime_after_clawback"], "OPEN")
        self.assertFalse(drill["broadcast"])


if __name__ == "__main__":
    unittest.main()
