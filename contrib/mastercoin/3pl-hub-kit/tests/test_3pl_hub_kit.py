"""Exhaustive unittest suite for the 3PL Hub Operator Kit (stdlib only)."""
import http.client
import json
import os
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from hub_node import BADGE_NAME, MAX_BODY_BYTES, HubError, HubState, serve
import operator_cli
from return_intake import process_return, register_inspection_hook, INSPECTION_HOOKS

PUBKEY = "ed25519:hub-operator-pubkey-0001"


class HubKitCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "state.json")
        self.state = HubState(self.path)
        INSPECTION_HOOKS.clear()

    def tearDown(self):
        self.tmp.cleanup()

    def register(self, cutoff="15:00"):
        return self.state.register_hub(PUBKEY, "bond-123", "460", ["460", "461"], cutoff)


class RegistrationTests(HubKitCase):
    def test_register_ok(self):
        hub = self.register()
        self.assertEqual(hub["origin_zip3"], "460")
        self.assertEqual(hub["zone_prefixes"], ["460", "461"])

    def test_register_rejects_bad_zip3(self):
        with self.assertRaises(HubError):
            self.state.register_hub(PUBKEY, "bond-123", "46037", ["460"], "15:00")

    def test_register_rejects_bad_cutoff(self):
        with self.assertRaises(HubError):
            self.state.register_hub(PUBKEY, "bond-123", "460", ["460"], "25:00")

    def test_register_rejects_short_pubkey(self):
        with self.assertRaises(HubError):
            self.state.register_hub("short", "bond-123", "460", ["460"], "15:00")

    def test_state_persists_atomically(self):
        self.register()
        again = HubState(self.path)
        self.assertEqual(again.data["hub"]["operator_pubkey"], PUBKEY)


class StockTests(HubKitCase):
    def test_attest_and_deplete(self):
        self.register()
        self.state.attest_stock("4006381333931", 10, 500, True, "t0")
        self.assertEqual(self.state.stock_level("4006381333931"), 10)
        self.state.attest_stock("4006381333931", -4, 500, True, "t1")
        self.assertEqual(self.state.stock_level("4006381333931"), 6)

    def test_deplete_below_zero_rejected(self):
        self.register()
        self.state.attest_stock("SKU-1", 2, 100, False, "t0")
        with self.assertRaises(HubError):
            self.state.attest_stock("SKU-1", -3, 100, False, "t1")

    def test_stock_requires_registration(self):
        with self.assertRaises(HubError):
            self.state.attest_stock("SKU-1", 1, 100, False, "t0")

    def test_attestation_recorded(self):
        self.register()
        entry = self.state.attest_stock("SKU-9", 5, 250, True, "t0")
        self.assertEqual(len(entry["attestations"]), 1)
        self.assertTrue(entry["warehouse_inspected"])


class SlaTests(HubKitCase):
    def test_cutoff_pass_and_miss(self):
        self.register(cutoff="15:00")
        report = self.state.record_dispatch("14:59", "t0")
        self.assertEqual(report["on_time"], 1)
        report = self.state.record_dispatch("15:01", "t1")
        self.assertEqual(report["on_time"], 1)
        self.assertEqual(report["total"], 2)

    def test_badge_granted_at_or_above_97(self):
        self.register()
        for _ in range(97):
            self.state.record_dispatch("10:00", "t")
        for _ in range(3):
            self.state.record_dispatch("23:59", "t")
        report = self.state.sla_report()
        self.assertEqual(report["on_time_rate"], 0.97)
        self.assertEqual(report["badge"], BADGE_NAME)

    def test_badge_auto_revoked_below_97(self):
        self.register()
        for _ in range(97):
            self.state.record_dispatch("10:00", "t")
        for _ in range(3):
            self.state.record_dispatch("23:59", "t")
        self.assertEqual(self.state.sla_report()["badge"], BADGE_NAME)
        self.state.record_dispatch("23:59", "t")  # 97/101 = 96.03% < 97%
        self.assertLess(self.state.sla_report()["on_time_rate"], 0.97)
        self.assertIsNone(self.state.sla_report()["badge"])


class ReturnTests(HubKitCase):
    def test_return_within_tolerance_authorized(self):
        self.register()
        receipt = process_return(self.state, "SKU-1", "SER-1", 1000, 1040, 2599, "t0")
        self.assertTrue(receipt["refund_authorized"])
        self.assertTrue(receipt["receipt_id"].startswith("RMA-"))

    def test_return_min_tolerance_floor(self):
        self.register()
        # expected 100 g -> tolerance is max(25, 5) = 25 g; 124 g passes, 126 g fails
        ok = process_return(self.state, "SKU-1", "SER-2", 100, 124, 100, "t0")
        self.assertTrue(ok["refund_authorized"])

    def test_return_brick_weight_mismatch_rejected(self):
        self.register()
        receipt = process_return(self.state, "SKU-1", "SER-3", 100, 400, 100, "t0")
        self.assertFalse(receipt["refund_authorized"])
        self.assertEqual(receipt["status"], "rejected_weight_mismatch")

    def test_inspection_hook_hold(self):
        self.register()
        register_inspection_hook("SER-4", lambda record: False)
        receipt = process_return(self.state, "SKU-1", "SER-4", 500, 500, 100, "t0")
        self.assertEqual(receipt["status"], "held_inspection")
        self.assertFalse(receipt["refund_authorized"])


class HttpTests(HubKitCase):
    def setUp(self):
        super().setUp()
        self.register()
        self.server = serve(self.state, "127.0.0.1", 0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        super().tearDown()

    def _post(self, path, body: bytes):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("POST", path, body=body, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        resp.read()
        conn.close()
        return resp.status

    def test_http_stock_roundtrip(self):
        status = self._post("/stock", json.dumps(
            {"sku": "SKU-2", "qty_delta": 3, "unit_weight_g": 10,
             "warehouse_inspected": True, "at": "t0"}).encode())
        self.assertEqual(status, 200)
        self.assertEqual(self.state.stock_level("SKU-2"), 3)

    def test_http_oversized_body_rejected(self):
        big = b"x" * (MAX_BODY_BYTES + 1)
        status = self._post("/stock", big)
        self.assertEqual(status, 413)


class CliTests(HubKitCase):
    def run_cli(self, *argv):
        return operator_cli.main(["--state", self.path, *argv])

    def test_cli_end_to_end(self):
        self.assertEqual(self.run_cli(
            "init-hub", "--pubkey", PUBKEY, "--bond-ref", "bond-123",
            "--zip3", "460", "--zones", "460,461", "--cutoff", "15:00"), 0)
        self.assertEqual(self.run_cli(
            "scan-stock", "--sku", "SKU-7", "--qty", "5",
            "--weight-g", "100", "--inspected"), 0)
        self.assertEqual(self.run_cli("dispatch-check", "--at", "14:00"), 0)
        self.assertEqual(self.run_cli(
            "intake-return", "--sku", "SKU-7", "--serial", "SER-9",
            "--expected-weight-g", "100", "--actual-weight-g", "100",
            "--refund-cents", "500"), 0)
        self.assertEqual(self.run_cli("sla-report"), 0)
        state = HubState(self.path)
        self.assertEqual(state.stock_level("SKU-7"), 5)
        self.assertEqual(len(state.data["returns"]), 1)

    def test_csv_export_is_formula_safe(self):
        self.register()
        text = operator_cli.sla_csv(self.state)
        self.assertIn("metric,value", text)
        self.assertEqual(operator_cli._csv_safe("=2+5"), "'=2+5")
        self.assertEqual(operator_cli._csv_safe("@cmd"), "'@cmd")


if __name__ == "__main__":
    unittest.main()
