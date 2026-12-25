"""End-to-end HTTP smoke & guardrail tests for qsb-haven-ui server."""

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

from haven_core.guards import MAINNET_CONFIRMATION_PHRASE, make_classical_address
from server import create_server


class TestFlowsEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self._tmp.name)
        self.httpd, self.app = create_server(host="127.0.0.1", port=0, data_dir=self.data_dir, mode="dry-run")
        self.port = self.httpd.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()

        # Fetch session CSRF token from served HTML (just like the browser does)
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
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read().decode("utf-8"))

    def test_http_security_headers_csp_csrf_and_loopback_lock(self) -> None:
        # Strict CSP & no-store headers present
        csp = self.headers.get("Content-Security-Policy", "")
        self.assertIn("default-src 'self'", csp)
        self.assertEqual(self.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(self.headers.get("Cache-Control"), "no-store")
        # Browser JS never uses localStorage or sessionStorage, and zero external cloud URLs exist
        app_js, _ = self._raw_get("/app.js")
        styles_css, _ = self._raw_get("/styles.css")
        self.assertNotIn("localStorage.", app_js)
        self.assertNotIn("sessionStorage.", app_js)
        for asset in (self.html, app_js, styles_css):
            self.assertNotIn("https://", asset)
            self.assertNotIn("http://", asset)
        # Config A bundle audit endpoint passes clean bundle & rejects secret field
        code, ok_audit = self._post("/api/v1/qsb/audit-bundle", {
            "bundle": {
                "network": "signet",
                "contains_preimages": False,
                "tx_template_hex": "0200000001",
                "witness_commitments_hash": "abcd",
            }
        })
        self.assertEqual(code, 200)
        self.assertTrue(ok_audit["audit"]["audit_passed"])
        code, bad_audit = self._post("/api/v1/qsb/audit-bundle", {
            "bundle": {
                "network": "signet",
                "contains_preimages": False,
                "tx_template_hex": "0200000001",
                "witness_commitments_hash": "abcd",
                "seed_hex": "11" * 32,
            }
        })
        self.assertEqual(code, 400)
        self.assertIn("SECURITY STOP", bad_audit["error"])
        # Missing/wrong CSRF token rejected with 403
        code, body = self._post("/api/v1/qsb/create", {"label": "x"}, token="bad-token")
        self.assertEqual(code, 403)
        self.assertFalse(body["ok"])
        # Non-loopback host refused by create_server
        with self.assertRaisesRegex(ValueError, "non-loopback"):
            create_server(host="0.0.0.0", port=0, data_dir=self.data_dir)

    def test_easy_qsb_vault_3_step_e2e_and_burn_guardrails(self) -> None:
        # Step 1: Create Signet vault
        code, created = self._post("/api/v1/qsb/create", {
            "label": "E2E Signet Vault",
            "network": "signet",
            "profile": "rehearsal56",
        })
        self.assertEqual(code, 200)
        vault = created["vault"]
        vid = vault["vault_id"]
        self.assertTrue(vault["p2sh_address"].startswith("2"))
        self.assertEqual(vault["witness_script_len"], 2526)
        self.assertEqual(vault["witness_script_ops"], 201)
        self.assertIn("<svg ", vault["funding_qr_svg"])
        self.assertNotIn("seed_file", vault)

        # Non-burning grind benchmark
        code, bench = self._post("/api/v1/qsb/bench", {"profile": "rehearsal56"})
        self.assertEqual(code, 200)
        self.assertFalse(bench["bench"]["lock_burned"])

        # Step 2: Fund at 0 conf -> Step 3 MUST remain blocked
        recipient = make_classical_address("signet", "p2pkh", b"\x77" * 20)
        code, _ = self._post("/api/v1/qsb/fund", {"vault_id": vid, "prev_sats": 100_000, "confirmations": 0})
        self.assertEqual(code, 200)

        code, err0 = self._post("/api/v1/qsb/preview-spend", {
            "vault_id": vid,
            "recipient_address": recipient,
            "recipient_sats": 10_000,
            "change_address": "AUTO",
            "change_sats": 85_000,
        })
        self.assertEqual(code, 400)
        self.assertIn("confirmations", err0["error"])

        # Confirm 1 block -> Step 3 unlocks
        code, _ = self._post("/api/v1/qsb/confirm", {"vault_id": vid, "confirmations": 1})
        self.assertEqual(code, 200)

        # Guardrail 1: Delegated PQSB-SegWit grind is blocked without burning lock
        code, err_del = self._post("/api/v1/qsb/spend", {
            "vault_id": vid,
            "recipient_address": recipient,
            "recipient_sats": 10_000,
            "change_address": "AUTO",
            "change_sats": 85_000,
            "grind_mode": "delegated_pqsb_segwit",
            "confirm_irreversible_burn": True,
        })
        self.assertEqual(code, 400)
        self.assertIn("GUARDRAIL 1", err_del["error"])

        # Explicit burn confirmation required
        code, err_ack = self._post("/api/v1/qsb/spend", {
            "vault_id": vid,
            "recipient_address": recipient,
            "recipient_sats": 10_000,
            "change_address": "AUTO",
            "change_sats": 85_000,
            "confirm_irreversible_burn": False,
        })
        self.assertEqual(code, 400)
        self.assertIn("confirmation", err_ack["error"])

        # Step 3: Valid spend burns lock, writes --hit-out + backup, runs testmempoolaccept, never broadcasts
        code, spent_res = self._post("/api/v1/qsb/spend", {
            "vault_id": vid,
            "recipient_address": recipient,
            "recipient_sats": 10_000,
            "change_address": "AUTO",
            "change_sats": 85_000,
            "confirm_irreversible_burn": True,
        })
        self.assertEqual(code, 200)
        spent_vault = spent_res["vault"]
        self.assertEqual(spent_vault["status"], "BURNED")
        self.assertIsNone(spent_vault["funding_qr_svg"])
        self.assertTrue(spent_vault["spend"]["testmempoolaccept"]["allowed"])
        self.assertFalse(spent_vault["spend"]["broadcast"])
        self.assertTrue(Path(spent_vault["spend"]["hit_out_path"]).exists())
        self.assertTrue(Path(spent_vault["spend"]["stdout_backup_path"]).exists())

        # Second spend on BURNED vault MUST fail
        code, err_reuse = self._post("/api/v1/qsb/spend", {
            "vault_id": vid,
            "recipient_address": recipient,
            "recipient_sats": 10_000,
            "change_address": "AUTO",
            "change_sats": 85_000,
            "confirm_irreversible_burn": True,
        })
        self.assertEqual(code, 400)
        self.assertIn("BURNED", err_reuse["error"])

    def test_private_haven_3_step_e2e_backup_commit_reveal_and_turnstile(self) -> None:
        # Mainnet unconditionally refused on Private Haven
        code, err_main = self._post("/api/v1/haven/keygen", {"label": "bad", "network": "mainnet"})
        self.assertEqual(code, 400)
        self.assertIn("mainnet", err_main["error"].lower())

        # Create Alice & Bob Signet wallets
        code, w1_res = self._post("/api/v1/haven/keygen", {"label": "Alice", "network": "signet"})
        self.assertEqual(code, 200)
        alice = w1_res["wallet"]
        self.assertTrue(alice["private_address"].startswith("smscp1"))
        code, w2_res = self._post("/api/v1/haven/keygen", {"label": "Bob", "network": "signet"})
        self.assertEqual(code, 200)
        bob = w2_res["wallet"]

        # Step 1: Shield MUST fail before taking verified backup
        code, err_bak = self._post("/api/v1/haven/shield", {"wallet_id": alice["wallet_id"], "amount": 200_000_000})
        self.assertEqual(code, 400)
        self.assertIn("BACKUP_REQUIRED", err_bak["error"])

        # Take backup -> Shield succeeds -> Taproot commit+reveal created
        code, bak = self._post("/api/v1/haven/backup", {"wallet_id": alice["wallet_id"]})
        self.assertEqual(code, 200)
        self.assertTrue(Path(bak["backup"]["backup_path"]).exists())

        code, sh = self._post("/api/v1/haven/shield", {"wallet_id": alice["wallet_id"], "amount": 200_000_000})
        self.assertEqual(code, 200)
        sid = sh["settlement"]["settlement_id"]
        self.assertFalse(sh["settlement"]["stark_telemetry"]["grinding_required"])
        self.assertTrue(sh["settlement"]["commit_tx"]["testmempoolaccept"]["allowed"])

        # Reveal MUST stay locked before commit_tx reaches >= 1 confirmation
        code, err_rev = self._post("/api/v1/haven/settle-reveal", {"settlement_id": sid})
        self.assertEqual(code, 400)
        self.assertIn("commit_tx", err_rev["error"])

        # Confirm commit -> Reveal pre-flight succeeds
        code, _ = self._post("/api/v1/haven/confirm-commit", {"settlement_id": sid, "confirmations": 1})
        self.assertEqual(code, 200)
        code, rev = self._post("/api/v1/haven/settle-reveal", {"settlement_id": sid})
        self.assertEqual(code, 200)
        self.assertEqual(rev["settlement"]["status"], "REVEAL_PREFLIGHT_PASSED")

        # Step 2: Private Transfer requires fresh backup after state version advanced!
        code, err_bak2 = self._post("/api/v1/haven/transfer", {
            "wallet_id": alice["wallet_id"],
            "to_private_address": bob["private_address"],
            "amount": 75_000_000,
        })
        self.assertEqual(code, 400)
        self.assertIn("BACKUP_REQUIRED", err_bak2["error"])

        code, _ = self._post("/api/v1/haven/backup", {"wallet_id": alice["wallet_id"]})
        self.assertEqual(code, 200)
        code, xfer = self._post("/api/v1/haven/transfer", {
            "wallet_id": alice["wallet_id"],
            "to_private_address": bob["private_address"],
            "amount": 75_000_000,
        })
        self.assertEqual(code, 200)
        packet = xfer["settlement"]["note_packet"]
        self.assertEqual(packet["amount"], 75_000_000)

        # Bob imports the note packet
        code, bob_after = self._post("/api/v1/haven/import-note", {
            "wallet_id": bob["wallet_id"],
            "packet": packet,
        })
        self.assertEqual(code, 200)
        self.assertEqual(bob_after["wallet"]["shielded_balance"], 75_000_000)

        # Step 3: Unshield requires backup AND privacy downgrade acknowledgement
        code, _ = self._post("/api/v1/haven/backup", {"wallet_id": alice["wallet_id"]})
        self.assertEqual(code, 200)
        pk33 = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        code, err_ack = self._post("/api/v1/haven/unshield", {
            "wallet_id": alice["wallet_id"],
            "unshield_pubkey33": pk33,
            "amount": 25_000_000,
            "acknowledge_privacy_downgrade": False,
        })
        self.assertEqual(code, 400)
        self.assertIn("Privacy Downgrade", err_ack["error"])

        code, unsh = self._post("/api/v1/haven/unshield", {
            "wallet_id": alice["wallet_id"],
            "unshield_pubkey33": pk33,
            "amount": 25_000_000,
            "acknowledge_privacy_downgrade": True,
        })
        self.assertEqual(code, 200)
        self.assertEqual(unsh["settlement"]["mode"], "UNSHIELD")

        # Verify turnstile conservation invariant & zero secret leaks in /api/v1/status
        status_raw, _ = self._raw_get("/api/v1/status")
        status_json = json.loads(status_raw)
        ts = status_json["haven"]["turnstile"]
        self.assertTrue(ts["conservation_invariant_ok"])
        self.assertEqual(ts["transparent_total"] + ts["shielded_supply"], ts["reserve"])
        for sec in self.app.all_known_secrets():
            self.assertNotIn(sec, status_raw)

    def test_mainnet_qsb_explicit_unlock_only_no_broadcast(self) -> None:
        # rehearsal56 on mainnet refused at create time
        code, _ = self._post("/api/v1/qsb/create", {
            "label": "Mainnet Bad",
            "network": "mainnet",
            "profile": "rehearsal56",
        })
        self.assertEqual(code, 400)

        # bits80 on mainnet can be created & previewed ONLY with exact phrase, never broadcasts
        code, res = self._post("/api/v1/qsb/create", {
            "label": "Mainnet Preview",
            "network": "mainnet",
            "profile": "bits80",
        })
        self.assertEqual(code, 200)
        vid = res["vault"]["vault_id"]
        self.assertTrue(res["vault"]["p2sh_address"].startswith("3"))
        self._post("/api/v1/qsb/fund", {"vault_id": vid, "prev_sats": 100_000, "confirmations": 2})

        rec = make_classical_address("mainnet", "p2pkh", b"\x88" * 20)
        # Blocked without unlock
        code, _ = self._post("/api/v1/qsb/preview-spend", {
            "vault_id": vid,
            "recipient_address": rec,
            "recipient_sats": 10_000,
            "change_address": "AUTO",
            "change_sats": 85_000,
        })
        self.assertEqual(code, 400)
        # Passes preview with exact phrase
        code, prev = self._post("/api/v1/qsb/preview-spend", {
            "vault_id": vid,
            "recipient_address": rec,
            "recipient_sats": 10_000,
            "change_address": "AUTO",
            "change_sats": 85_000,
            "mainnet_unlocked": True,
            "mainnet_confirmation": MAINNET_CONFIRMATION_PHRASE,
        })
        self.assertEqual(code, 200)
        self.assertTrue(prev["preview"]["ok"])


if __name__ == "__main__":
    unittest.main()
