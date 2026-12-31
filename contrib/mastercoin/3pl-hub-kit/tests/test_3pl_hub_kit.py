"""Exhaustive unittest suite for the 3PL Hub Operator Kit (stdlib only)."""
import http.client
import json
import os
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import hub_node
from hub_node import (
    BADGE_NAME,
    MAX_BODY_BYTES,
    MAX_HUB_ZONE_PREFIXES,
    PRIME_MAX_OMNI_ATOMIC,
    PRIME_MAX_UNIT_WEIGHT_GRAMS,
    HubError,
    HubState,
    serve,
    state_digest,
)
import operator_cli
import return_intake
from return_intake import (
    InspectionHookRegistry,
    clear_inspection_hooks,
    process_return,
    register_inspection_hook,
    verify_return_receipt,
    weight_tolerance_g,
)

PUBKEY = "02" + "11" * 32
PUBKEY_OTHER = "03" + "22" * 32
ADMIN_TOKEN = "hub-operator-secret-token-0123456789"
MAC_KEY_BYTES = bytes.fromhex("ab" * 32)
MAC_KEY_HEX = "cd" * 32


def _raw_http_exchange(host: str, port: int, payload: bytes, *, shutdown_write: bool = False, timeout: float = 5.0) -> tuple[int, bytes]:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(payload)
        if shutdown_write:
            sock.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            try:
                data = sock.recv(4096)
            except socket.timeout:
                break
            if not data:
                break
            chunks.append(data)
    raw = b"".join(chunks)
    header_part, _, body_part = raw.partition(b"\r\n\r\n")
    status_line = header_part.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
    parts = status_line.split()
    status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    return status, body_part


class HubKitCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "state.json")
        self.state = HubState(self.path)
        clear_inspection_hooks()

    def tearDown(self):
        clear_inspection_hooks()
        self.tmp.cleanup()

    def register(self, cutoff="15:00", pubkey=PUBKEY):
        return self.state.register_hub(pubkey, "bond-123", "460", ["460", "461"], cutoff)


class RegistrationTests(HubKitCase):
    def test_register_ok(self):
        hub = self.register()
        self.assertEqual(hub["origin_zip3"], "460")
        self.assertEqual(hub["zone_prefixes"], ["460", "461"])
        self.assertEqual(hub["operator_pubkey"], PUBKEY)

    def test_register_rejects_bad_zip3(self):
        for bad in ("46037", "46", "460\n", "٤٦٠", "123 Main St", "", 460, None):
            with self.assertRaises(HubError, msg=f"origin_zip3={bad!r}"):
                self.state.register_hub(PUBKEY, "bond-123", bad, ["460"], "15:00")

    def test_register_rejects_bad_zone_prefixes(self):
        # String instead of list, empty, duplicates, non-ZIP3, trailing newline, Unicode digits, PII, >256
        bad_zones = [
            "460",
            ("460",),
            [],
            ["460", "460"],
            ["460\n"],
            ["٤٦٠"],
            ["46037"],
            ["123 Main St"],
            [460],
            [f"{i:03d}" for i in range(MAX_HUB_ZONE_PREFIXES + 1)],
        ]
        for zones in bad_zones:
            with self.assertRaises(HubError, msg=f"zone_prefixes={zones!r}"):
                self.state.register_hub(PUBKEY, "bond-123", "460", zones, "15:00")

    def test_register_rejects_bad_cutoff(self):
        for bad in ("25:00", "15:60", "15:00\n", "١٥:٠٠", "5:00", "", 1500, None):
            with self.assertRaises(HubError, msg=f"cutoff={bad!r}"):
                self.state.register_hub(PUBKEY, "bond-123", "460", ["460"], bad)

    def test_register_rejects_bad_pubkey(self):
        for bad in (
            "short",
            "ed25519:hub-operator-pubkey-0001",
            "04" + "11" * 32,
            "02" + "AA" * 32,
            "02" + "11" * 31,
            PUBKEY + "\n",
            12345,
            None,
        ):
            with self.assertRaises(HubError, msg=f"pubkey={bad!r}"):
                self.state.register_hub(bad, "bond-123", "460", ["460"], "15:00")

    def test_register_rejects_bad_bond_ref(self):
        for bad in ("", "   ", "bond\x001", "bond\n1", "b" * 129, 123, None):
            with self.assertRaises(HubError, msg=f"bond_ref={bad!r}"):
                self.state.register_hub(PUBKEY, bad, "460", ["460"], "15:00")

    def test_register_rejects_cross_operator_hijack(self):
        self.register()
        with self.assertRaises(HubError):
            self.state.register_hub(PUBKEY_OTHER, "bond-evil", "460", ["460"], "16:00")
        self.assertEqual(self.state.get_hub()["operator_pubkey"], PUBKEY)
        self.assertEqual(self.state.get_hub()["sla_bond_ref"], "bond-123")

    def test_register_same_operator_update_preserves_sla_history(self):
        self.register(cutoff="15:00")
        for _ in range(97):
            self.state.record_dispatch("14:00", "t")
        for _ in range(3):
            self.state.record_dispatch("16:00", "t")
        self.assertEqual(self.state.sla_report()["badge"], BADGE_NAME)

        updated = self.state.register_hub(PUBKEY, "bond-456", "461", ["461", "462"], "16:00")
        self.assertEqual(updated["sla_bond_ref"], "bond-456")
        self.assertEqual(updated["badge"], BADGE_NAME)
        report = self.state.sla_report()
        self.assertEqual(report["total"], 100)
        self.assertEqual(report["on_time"], 97)
        self.assertEqual(report["on_time_bps"], 9700)
        self.assertEqual(report["badge"], BADGE_NAME)

    def test_state_persists_atomically_with_0600_mode(self):
        self.register()
        mode = stat.S_IMODE(os.stat(self.path).st_mode)
        self.assertEqual(mode, 0o600)
        again = HubState(self.path)
        self.assertEqual(again.data["hub"]["operator_pubkey"], PUBKEY)

    def test_corrupted_state_json_raises_hub_error(self):
        for bad_text in (
            "{not-json",
            '{"hub": null, "stock": {"a": NaN}, "dispatches": [], "returns": []}',
            "[]",
            '{"hub": null, "stock": [], "dispatches": [], "returns": []}',
            '{"hub": null, "stock": {}, "dispatches": [], "returns": [{"sku": 1}]}',
        ):
            with open(self.path, "w", encoding="utf-8") as fh:
                fh.write(bad_text)
            with self.assertRaises(HubError, msg=f"bad_text={bad_text!r}"):
                HubState(self.path)


class StockTests(HubKitCase):
    def test_attest_and_deplete(self):
        self.register()
        gtin14 = "04006381333931"  # exact 14-digit GTIN-14
        self.state.attest_stock(gtin14, 10, 500, True, "t0")
        self.assertEqual(self.state.stock_level(gtin14), 10)
        self.state.attest_stock(gtin14, -4, 500, True, "t1")
        self.assertEqual(self.state.stock_level(gtin14), 6)

    def test_deplete_below_zero_rejected_without_ghost_sku(self):
        self.register()
        with self.assertRaises(HubError):
            self.state.attest_stock("GHOST-SKU", -1, 100, False, "t0")
        self.assertNotIn("GHOST-SKU", self.state.data["stock"])

        self.state.attest_stock("SKU-1", 2, 100, False, "t0")
        with self.assertRaises(HubError):
            self.state.attest_stock("SKU-1", -3, 100, False, "t1")
        self.assertEqual(self.state.stock_level("SKU-1"), 2)
        self.assertEqual(len(self.state.data["stock"]["SKU-1"]["attestations"]), 1)

    def test_stock_requires_registration(self):
        with self.assertRaises(HubError):
            self.state.attest_stock("SKU-1", 1, 100, False, "t0")

    def test_stock_rejects_bool_float_nan_and_bounds(self):
        self.register()
        for bad_qty in (True, False, 1.5, float("nan"), float("inf"), "1", PRIME_MAX_OMNI_ATOMIC + 1):
            with self.assertRaises(HubError, msg=f"qty={bad_qty!r}"):
                self.state.attest_stock("SKU-1", bad_qty, 100, True, "t0")
        for bad_w in (0, -10, True, False, 100.0, float("nan"), float("inf"), PRIME_MAX_UNIT_WEIGHT_GRAMS + 1, "100"):
            with self.assertRaises(HubError, msg=f"weight={bad_w!r}"):
                self.state.attest_stock("SKU-1", 1, bad_w, True, "t0")
        for bad_insp in (1, 0, "true", None):
            with self.assertRaises(HubError, msg=f"insp={bad_insp!r}"):
                self.state.attest_stock("SKU-1", 1, 100, bad_insp, "t0")
        for bad_sku in ("SKU-1\n", "SK", "SKU 1", 123, None, "A" * 65):
            with self.assertRaises(HubError, msg=f"sku={bad_sku!r}"):
                self.state.attest_stock(bad_sku, 1, 100, True, "t0")
        for bad_at in ("t0\n", "t0\x00", "t" * 129, 123, None):
            with self.assertRaises(HubError, msg=f"at={bad_at!r}"):
                self.state.attest_stock("SKU-1", 1, 100, True, bad_at)

        # Overflow on cumulative qty > PRIME_MAX_OMNI_ATOMIC
        self.state.attest_stock("SKU-MAX", PRIME_MAX_OMNI_ATOMIC, 100, True, "t0")
        with self.assertRaises(HubError):
            self.state.attest_stock("SKU-MAX", 1, 100, True, "t1")

    def test_stock_collection_caps(self):
        self.register()
        with mock.patch.object(hub_node, "MAX_STOCK_SKUS", 2):
            self.state.attest_stock("SKU-1", 1, 100, True, "t0")
            self.state.attest_stock("SKU-2", 1, 100, True, "t1")
            with self.assertRaises(HubError):
                self.state.attest_stock("SKU-3", 1, 100, True, "t2")
        with mock.patch.object(hub_node, "MAX_ATTESTATIONS", 3):
            self.state.attest_stock("SKU-1", 1, 100, True, "t3")
            with self.assertRaises(HubError):
                self.state.attest_stock("SKU-1", 1, 100, True, "t4")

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
        self.assertEqual(report["on_time_bps"], 5000)

    def test_badge_granted_at_or_above_97(self):
        self.register()
        for _ in range(97):
            self.state.record_dispatch("10:00", "t")
        for _ in range(3):
            self.state.record_dispatch("23:59", "t")
        report = self.state.sla_report()
        self.assertEqual(report["on_time_bps"], 9700)
        self.assertEqual(report["on_time_rate"], 0.97)
        self.assertEqual(report["badge"], BADGE_NAME)

    def test_badge_auto_revoked_below_97(self):
        self.register()
        for _ in range(97):
            self.state.record_dispatch("10:00", "t")
        for _ in range(3):
            self.state.record_dispatch("23:59", "t")
        self.assertEqual(self.state.sla_report()["badge"], BADGE_NAME)
        self.state.record_dispatch("23:59", "t")  # 97/101 = 9603 bps < 9700
        report = self.state.sla_report()
        self.assertEqual(report["on_time_bps"], 9603)
        self.assertLess(report["on_time_rate"], 0.97)
        self.assertIsNone(report["badge"])

    def test_badge_exact_integer_floor_bps_1939_of_1999(self):
        """1939/1999 = 0.96998499... rounds to 0.9700 in float, but exact floor bps is 9699 < 9700."""
        self.register()
        with self.state._lock:
            self.state.data["dispatches"] = (
                [{"dispatched_at": "10:00", "on_time": True, "at": "t"}] * 1939
                + [{"dispatched_at": "23:59", "on_time": False, "at": "t"}] * 59
            )
            self.state._refresh_badge_locked()
        # 1939/1998 = 9704 bps -> earns badge
        self.assertEqual(self.state.sla_report()["badge"], BADGE_NAME)
        # 1939/1999 = 9699 bps -> MUST lose badge!
        report = self.state.record_dispatch("23:59", "t")
        self.assertEqual(report["total"], 1999)
        self.assertEqual(report["on_time"], 1939)
        self.assertEqual(report["on_time_bps"], 9699)
        self.assertIsNone(report["badge"])

    def test_dispatch_rejects_bad_inputs_and_capacity(self):
        self.register()
        for bad in ("14:00\n", "١٤:٠٠", "24:00", 1400, None):
            with self.assertRaises(HubError):
                self.state.record_dispatch(bad, "t0")
        with self.assertRaises(HubError):
            self.state.record_dispatch("14:00", "t0\n")
        with mock.patch.object(hub_node, "MAX_DISPATCHES", 2):
            self.state.record_dispatch("14:00", "t0")
            self.state.record_dispatch("14:00", "t1")
            with self.assertRaises(HubError):
                self.state.record_dispatch("14:00", "t2")


class ReturnTests(HubKitCase):
    def test_return_within_tolerance_authorized_and_mac_verified(self):
        self.register()
        receipt = process_return(
            self.state,
            "SKU-1",
            "SER-1",
            1000,
            1040,
            2599,
            "t0",
            receipt_mac_key=MAC_KEY_BYTES,
        )
        self.assertTrue(receipt["refund_authorized"])
        self.assertTrue(receipt["receipt_id"].startswith("RMA-"))
        self.assertTrue(receipt["authenticated"])
        self.assertEqual(receipt["mac_alg"], "HMAC-SHA256")
        self.assertTrue(verify_return_receipt(receipt, MAC_KEY_BYTES))
        self.assertTrue(verify_return_receipt(receipt, MAC_KEY_BYTES.hex()))

        # Wrong key fails verification
        self.assertFalse(verify_return_receipt(receipt, MAC_KEY_HEX))

        # Tampering with any field invalidates MAC
        for field, bad_val in (
            ("refund_amount_cents", 2600),
            ("actual_weight_g", 1041),
            ("sku", "SKU-2"),
            ("serial", "SER-2"),
            ("receipt_id", "RMA-0000000000000000"),
            ("status", "held_inspection"),
            ("refund_authorized", False),
            ("receipt_mac", "0" * 64),
        ):
            tampered = dict(receipt)
            tampered[field] = bad_val
            self.assertFalse(verify_return_receipt(tampered, MAC_KEY_BYTES), msg=f"field={field}")

    def test_return_unsigned_preview_marked_unauthenticated(self):
        self.register()
        receipt = process_return(self.state, "SKU-1", "SER-PREVIEW", 1000, 1000, 500, "t0")
        self.assertFalse(receipt["authenticated"])
        self.assertIsNone(receipt["receipt_mac"])
        self.assertFalse(verify_return_receipt(receipt, MAC_KEY_BYTES))
        with self.assertRaises(HubError):
            process_return(
                self.state, "SKU-1", "SER-REQ", 1000, 1000, 500, "t0", require_mac_key=True
            )

    def test_return_rejects_short_or_invalid_mac_key(self):
        self.register()
        for bad_key in (b"short", "aa" * 31, "zz" * 32, "abc", 12345):
            with self.assertRaises(HubError, msg=f"bad_key={bad_key!r}"):
                process_return(
                    self.state, "SKU-1", "SER-BADKEY", 500, 500, 100, "t0", receipt_mac_key=bad_key
                )

    def test_return_exact_integer_ceil_5pct_tolerance(self):
        """Parity with fulfillment_routing.rs: expected=501 -> ceil(501*500/10000) = 26 -> 527 passes."""
        self.assertIs(type(weight_tolerance_g(501)), int)
        self.assertEqual(weight_tolerance_g(501), 26)
        self.register()
        ok = process_return(self.state, "SKU-1", "SER-501-OK", 501, 527, 100, "t0")
        self.assertTrue(ok["refund_authorized"])
        self.assertEqual(ok["tolerance_g"], 26)
        self.assertEqual(ok["weight_diff_g"], 26)

        bad = process_return(self.state, "SKU-1", "SER-501-BAD", 501, 528, 100, "t0")
        self.assertFalse(bad["refund_authorized"])
        self.assertEqual(bad["status"], "rejected_weight_mismatch")

    def test_return_min_tolerance_floor(self):
        self.register()
        ok = process_return(self.state, "SKU-1", "SER-2", 100, 125, 100, "t0")
        self.assertTrue(ok["refund_authorized"])
        self.assertEqual(ok["tolerance_g"], 25)
        bad = process_return(self.state, "SKU-1", "SER-2B", 100, 126, 100, "t0")
        self.assertFalse(bad["refund_authorized"])

    def test_return_brick_weight_mismatch_rejected(self):
        self.register()
        receipt = process_return(
            self.state, "SKU-1", "SER-3", 100, 400, 100, "t0", receipt_mac_key=MAC_KEY_HEX
        )
        self.assertFalse(receipt["refund_authorized"])
        self.assertEqual(receipt["status"], "rejected_weight_mismatch")
        self.assertTrue(verify_return_receipt(receipt, MAC_KEY_HEX))

    def test_return_requires_registered_hub(self):
        with self.assertRaises(HubError):
            process_return(self.state, "SKU-1", "SER-NOHUB", 500, 500, 100, "t0")

    def test_return_duplicate_anti_replay_in_memory_and_after_reload(self):
        self.register()
        first = process_return(self.state, "SKU-1", "SER-DUP", 500, 500, 100, "t0")
        self.assertTrue(first["refund_authorized"])
        with self.assertRaises(HubError):
            process_return(self.state, "SKU-1", "SER-DUP", 500, 500, 100, "t1")

        # Reload from disk and confirm anti-replay persists
        reloaded = HubState(self.path)
        with self.assertRaises(HubError):
            process_return(reloaded, "SKU-1", "SER-DUP", 500, 500, 100, "t2")

        # Even a rejected weight mismatch locks out replay probing on the same (sku, serial)
        rejected = process_return(reloaded, "SKU-1", "SER-PROBE", 100, 400, 100, "t3")
        self.assertFalse(rejected["refund_authorized"])
        with self.assertRaises(HubError):
            process_return(reloaded, "SKU-1", "SER-PROBE", 100, 100, 100, "t4")

    def test_return_rejects_nan_bool_float_bounds_and_bad_strings(self):
        self.register()
        for bad_w in (
            float("nan"),
            float("inf"),
            float("-inf"),
            True,
            False,
            100.0,
            0,
            -1,
            PRIME_MAX_UNIT_WEIGHT_GRAMS + 1,
            "100",
            None,
        ):
            with self.assertRaises(HubError, msg=f"expected_w={bad_w!r}"):
                process_return(self.state, "SKU-1", "SER-W1", bad_w, 100, 100, "t0")
            with self.assertRaises(HubError, msg=f"actual_w={bad_w!r}"):
                process_return(self.state, "SKU-1", "SER-W2", 100, bad_w, 100, "t0")

        for bad_refund in (0, -1, True, False, 100.0, float("nan"), PRIME_MAX_OMNI_ATOMIC + 1, "100"):
            with self.assertRaises(HubError, msg=f"refund={bad_refund!r}"):
                process_return(self.state, "SKU-1", "SER-R1", 100, 100, bad_refund, "t0")

        for bad_serial in ("", "SER-1\n", "SER 1", "S" * 129, 123, None):
            with self.assertRaises(HubError, msg=f"serial={bad_serial!r}"):
                process_return(self.state, "SKU-1", bad_serial, 100, 100, 100, "t0")

        for bad_sku in ("", "SKU-1\n", "SK", 123, None):
            with self.assertRaises(HubError, msg=f"sku={bad_sku!r}"):
                process_return(self.state, bad_sku, "SER-S1", 100, 100, 100, "t0")

        for bad_at in ("t0\n", "t0\x00", "t" * 129, 123, None):
            with self.assertRaises(HubError, msg=f"at={bad_at!r}"):
                process_return(self.state, "SKU-1", "SER-T1", 100, 100, 100, bad_at)

    def test_inspection_hook_hold_and_isolated_registry(self):
        self.register()
        register_inspection_hook("SER-4", lambda record: False)
        receipt = process_return(self.state, "SKU-1", "SER-4", 500, 500, 100, "t0")
        self.assertEqual(receipt["status"], "held_inspection")
        self.assertFalse(receipt["refund_authorized"])

        # Instance-scoped registry isolates hooks and prevents receipt mutation by hook
        isolated = InspectionHookRegistry()
        def tamper_and_approve(rec):
            rec["refund_amount_cents"] = 999_999
            return True
        isolated.register("SER-5", tamper_and_approve)
        receipt2 = process_return(
            self.state, "SKU-1", "SER-5", 500, 500, 100, "t0", hooks=isolated
        )
        self.assertTrue(receipt2["refund_authorized"])
        self.assertEqual(receipt2["refund_amount_cents"], 100)

        # Non-bool truthy return from hook fails closed (held_inspection)
        isolated.register("SER-6", lambda rec: "yes")
        receipt3 = process_return(
            self.state, "SKU-1", "SER-6", 500, 500, 100, "t0", hooks=isolated
        )
        self.assertEqual(receipt3["status"], "held_inspection")

    def test_returns_capacity_cap(self):
        self.register()
        with mock.patch.object(hub_node, "MAX_RETURNS", 2), mock.patch.object(
            return_intake, "MAX_RETURNS", 2
        ):
            process_return(self.state, "SKU-1", "SER-C1", 500, 500, 100, "t0")
            process_return(self.state, "SKU-1", "SER-C2", 500, 500, 100, "t1")
            with self.assertRaises(HubError):
                process_return(self.state, "SKU-1", "SER-C3", 500, 500, 100, "t2")


class ConcurrencyTests(HubKitCase):
    def test_concurrent_state_mutations_and_duplicate_return_race(self):
        self.register()
        errors = []
        return_successes = []
        return_duplicates = []
        lock = threading.Lock()
        barrier = threading.Barrier(8)

        def worker(idx: int):
            try:
                barrier.wait(timeout=5)
                self.state.attest_stock("SKU-RACE", 1, 200, True, f"t{idx}")
                self.state.record_dispatch("14:00", f"d{idx}")
                _ = self.state.sla_report()
                _ = state_digest(self.state)
                try:
                    r = process_return(
                        self.state,
                        "SKU-RACE",
                        "SER-SINGLE",
                        200,
                        200,
                        500,
                        f"r{idx}",
                        receipt_mac_key=MAC_KEY_BYTES,
                    )
                    with lock:
                        return_successes.append(r)
                except HubError:
                    with lock:
                        return_duplicates.append(idx)
            except Exception as exc:  # pragma: no cover
                with lock:
                    errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        self.assertEqual(errors, [])
        self.assertEqual(self.state.stock_level("SKU-RACE"), 8)
        self.assertEqual(self.state.sla_report()["total"], 8)
        self.assertEqual(len(return_successes), 1)
        self.assertEqual(len(return_duplicates), 7)
        self.assertTrue(verify_return_receipt(return_successes[0], MAC_KEY_BYTES))
        reloaded = HubState(self.path)
        self.assertEqual(reloaded.stock_level("SKU-RACE"), 8)


class HttpTests(HubKitCase):
    def setUp(self):
        super().setUp()
        self.register()
        self.server = serve(
            self.state,
            "127.0.0.1",
            0,
            admin_token=ADMIN_TOKEN,
            receipt_mac_key=MAC_KEY_HEX,
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        super().tearDown()

    def _request(self, method: str, path: str, body: bytes | None = None, headers: dict | None = None):
        hdrs = dict(headers or {})
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            return resp.status, json.loads(raw.decode("utf-8"))
        finally:
            conn.close()

    def _post(self, path: str, body: bytes, extra_headers: dict | None = None, include_auth: bool = True):
        headers = {"Content-Type": "application/json"}
        if include_auth:
            headers["X-Hub-Admin-Token"] = ADMIN_TOKEN
        if extra_headers:
            headers.update(extra_headers)
        return self._request("POST", path, body=body, headers=headers)

    def test_http_health_and_sla(self):
        status, payload = self._request("GET", "/health")
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])
        self.assertFalse(payload["read_only"])
        self.assertTrue(payload["admin_auth_configured"])

        status, sla = self._request("GET", "/sla")
        self.assertEqual(status, 200)
        self.assertEqual(sla["total"], 0)
        self.assertEqual(sla["on_time_bps"], 0)

    def test_http_stock_dispatch_and_returns_roundtrip(self):
        status, out = self._post(
            "/stock",
            json.dumps(
                {
                    "sku": "SKU-2",
                    "qty_delta": 3,
                    "unit_weight_g": 501,
                    "warehouse_inspected": True,
                    "at": "t0",
                }
            ).encode(),
        )
        self.assertEqual(status, 200)
        self.assertEqual(out["qty"], 3)
        self.assertEqual(self.state.stock_level("SKU-2"), 3)

        # Bearer token auth on /dispatch
        status, sla = self._post(
            "/dispatch",
            json.dumps({"dispatched_at": "14:00", "at": "t1"}).encode(),
            extra_headers={"Authorization": f"Bearer {ADMIN_TOKEN}"},
            include_auth=False,
        )
        self.assertEqual(status, 200)
        self.assertEqual(sla["on_time_bps"], 10000)

        # /returns endpoint issues HMAC-authenticated receipt and rejects replay
        ret_body = json.dumps(
            {
                "sku": "SKU-2",
                "serial": "SER-HTTP-1",
                "expected_weight_g": 501,
                "actual_weight_g": 527,
                "refund_amount_cents": 1500,
                "received_at": "t2",
            }
        ).encode()
        status, receipt = self._post("/returns", ret_body)
        self.assertEqual(status, 200)
        self.assertTrue(receipt["refund_authorized"])
        self.assertTrue(verify_return_receipt(receipt, MAC_KEY_HEX))

        # Replay rejected with 400
        status, err = self._post("/returns", ret_body)
        self.assertEqual(status, 400)
        self.assertIn("duplicate", err["error"])

    def test_http_register_update_and_hijack_rejected(self):
        # Same operator update over HTTP succeeds and preserves SLA
        self.state.record_dispatch("14:00", "t0")
        status, out = self._post(
            "/register",
            json.dumps(
                {
                    "operator_pubkey": PUBKEY,
                    "sla_bond_ref": "bond-http-2",
                    "origin_zip3": "460",
                    "zone_prefixes": ["460", "461"],
                    "daily_cutoff": "16:00",
                }
            ).encode(),
        )
        self.assertEqual(status, 200)
        self.assertEqual(out["sla_bond_ref"], "bond-http-2")
        self.assertEqual(self.state.sla_report()["total"], 1)

        # Different operator hijack over HTTP rejected with 400
        status, err = self._post(
            "/register",
            json.dumps(
                {
                    "operator_pubkey": PUBKEY_OTHER,
                    "sla_bond_ref": "bond-evil",
                    "origin_zip3": "460",
                    "zone_prefixes": ["460"],
                    "daily_cutoff": "16:00",
                }
            ).encode(),
        )
        self.assertEqual(status, 400)
        self.assertIn("different operator_pubkey", err["error"])

    def test_http_auth_required_and_wrong_token_rejected(self):
        payload = json.dumps({"dispatched_at": "14:00"}).encode()
        status, err = self._post("/dispatch", payload, include_auth=False)
        self.assertEqual(status, 401)
        self.assertEqual(err["error"], "admin_auth_required")

        status, err = self._post(
            "/dispatch", payload, extra_headers={"X-Hub-Admin-Token": "wrong-token"}, include_auth=False
        )
        self.assertEqual(status, 401)
        self.assertEqual(err["error"], "admin_auth_required")

    def test_http_loopback_no_admin_and_non_loopback_read_only(self):
        # Loopback without admin_token fails closed with 403 admin_auth_not_configured
        srv_local = serve(self.state, "127.0.0.1", 0)
        t_local = threading.Thread(target=srv_local.serve_forever, daemon=True)
        t_local.start()
        try:
            self.assertFalse(srv_local.read_only)
            status, body = _raw_http_exchange(
                "127.0.0.1",
                srv_local.server_address[1],
                (
                    f"POST /dispatch HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{srv_local.server_address[1]}\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Content-Length: 25\r\n\r\n"
                    f'{{"dispatched_at":"14:00"}}'
                ).encode(),
            )
            self.assertEqual(status, 403)
            self.assertEqual(json.loads(body)["error"], "admin_auth_not_configured")
        finally:
            srv_local.shutdown()
            srv_local.server_close()
            t_local.join(timeout=5)

        # Non-loopback host without admin_token MUST default to read_only=True (403 read_only_mode)
        srv_ro = serve(self.state, "0.0.0.0", 0)
        t_ro = threading.Thread(target=srv_ro.serve_forever, daemon=True)
        t_ro.start()
        try:
            self.assertTrue(srv_ro.read_only)
            status, body = _raw_http_exchange(
                "127.0.0.1",
                srv_ro.server_address[1],
                (
                    f"POST /dispatch HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{srv_ro.server_address[1]}\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Content-Length: 25\r\n\r\n"
                    f'{{"dispatched_at":"14:00"}}'
                ).encode(),
            )
            self.assertEqual(status, 403)
            self.assertEqual(json.loads(body)["error"], "read_only_mode")
        finally:
            srv_ro.shutdown()
            srv_ro.server_close()
            t_ro.join(timeout=5)

    def test_http_csrf_checks(self):
        payload = json.dumps({"dispatched_at": "14:00"}).encode()
        # Wrong Content-Type -> 415
        status, _ = self._post(
            "/dispatch", payload, extra_headers={"Content-Type": "text/plain"}
        )
        self.assertEqual(status, 415)
        status, _ = self._post(
            "/dispatch", payload, extra_headers={"Content-Type": "application/json; charset=latin-1"}
        )
        self.assertEqual(status, 415)

        # Cross-site Sec-Fetch-Site -> 403
        status, _ = self._post(
            "/dispatch", payload, extra_headers={"Sec-Fetch-Site": "cross-site"}
        )
        self.assertEqual(status, 403)

        # Origin mismatch / null / non-empty path -> 403
        for bad_origin in (
            "https://evil.example",
            "null",
            f"http://127.0.0.1:{self.port}/extra",
            f"ftp://127.0.0.1:{self.port}",
        ):
            status, _ = self._post(
                "/dispatch", payload, extra_headers={"Origin": bad_origin}
            )
            self.assertEqual(status, 403, msg=f"Origin={bad_origin!r}")

        # Matching Origin + same-origin Sec-Fetch-Site -> 200
        status, _ = self._post(
            "/dispatch",
            payload,
            extra_headers={
                "Origin": f"http://127.0.0.1:{self.port}",
                "Sec-Fetch-Site": "same-origin",
                "Content-Type": "application/json; charset=utf-8",
            },
        )
        self.assertEqual(status, 200)

    def test_http_oversized_body_rejected(self):
        big = b"x" * (MAX_BODY_BYTES + 1)
        status, _ = self._post("/stock", big)
        self.assertEqual(status, 413)

    def test_http_strict_framing_content_length_and_transfer_encoding(self):
        host_hdr = f"Host: 127.0.0.1:{self.port}\r\nContent-Type: application/json\r\nX-Hub-Admin-Token: {ADMIN_TOKEN}\r\n"

        # Negative, signed, non-digit, duplicate Content-Length -> 400
        for bad_cl in (
            "Content-Length: -1\r\n",
            "Content-Length: +5\r\n",
            "Content-Length: abc\r\n",
            "Content-Length: 2\r\nContent-Length: 2\r\n",
        ):
            req = f"POST /dispatch HTTP/1.1\r\n{host_hdr}{bad_cl}\r\n{{}}".encode()
            status, _ = _raw_http_exchange("127.0.0.1", self.port, req)
            self.assertEqual(status, 400, msg=f"cl={bad_cl!r}")

        # Missing Content-Length on POST, PUT, PATCH -> 411
        for method in ("POST", "PUT", "PATCH"):
            req = f"{method} /dispatch HTTP/1.1\r\n{host_hdr}\r\n".encode()
            status, _ = _raw_http_exchange("127.0.0.1", self.port, req)
            self.assertEqual(status, 411, msg=f"method={method}")

        # Transfer-Encoding -> 400
        req = f"POST /dispatch HTTP/1.1\r\n{host_hdr}Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n".encode()
        status, _ = _raw_http_exchange("127.0.0.1", self.port, req)
        self.assertEqual(status, 400)

        # Truncated body -> 400
        req = f"POST /dispatch HTTP/1.1\r\n{host_hdr}Content-Length: 50\r\n\r\n{{}}".encode()
        status, _ = _raw_http_exchange("127.0.0.1", self.port, req, shutdown_write=True)
        self.assertEqual(status, 400)

    def test_http_strict_json_rejects_nan_infinity_and_non_dict(self):
        for raw_body in (
            b'{"sku":"SKU-1","qty_delta":1,"unit_weight_g":NaN}',
            b'{"sku":"SKU-1","qty_delta":1,"unit_weight_g":Infinity}',
            b'{"sku":"SKU-1","qty_delta":1,"unit_weight_g":-Infinity}',
            b"[]",
            b'"just-a-string"',
            b"123",
            b"{bad",
        ):
            status, _ = self._post("/stock", raw_body)
            self.assertEqual(status, 400, msg=f"body={raw_body!r}")

    def test_http_slowloris_timeout_returns_408(self):
        srv = serve(self.state, "127.0.0.1", 0, admin_token=ADMIN_TOKEN, request_timeout=0.2)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            # Stall mid-body
            req = (
                f"POST /dispatch HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Content-Type: application/json\r\n"
                f"X-Hub-Admin-Token: {ADMIN_TOKEN}\r\n"
                f"Content-Length: 50\r\n\r\n"
                f'{{"dispatched_at":'
            ).encode()
            status, body = _raw_http_exchange("127.0.0.1", port, req, timeout=2.0)
            self.assertEqual(status, 408)
            self.assertEqual(json.loads(body)["error"], "request_timeout")

            # Stall mid-headers
            req2 = f"POST /dispatch HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n".encode()
            status2, body2 = _raw_http_exchange("127.0.0.1", port, req2, timeout=2.0)
            self.assertEqual(status2, 408)
            self.assertEqual(json.loads(body2)["error"], "request_timeout")
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=5)

    def test_http_bounded_concurrency_returns_503(self):
        srv = serve(
            self.state,
            "127.0.0.1",
            0,
            admin_token=ADMIN_TOKEN,
            max_concurrent=1,
            request_timeout=1.5,
        )
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as hog:
                # Hold the single concurrency slot open with partial headers
                hog.sendall(f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n".encode())
                time.sleep(0.05)
                status, body = _raw_http_exchange(
                    "127.0.0.1",
                    port,
                    f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode(),
                    timeout=2.0,
                )
                self.assertEqual(status, 503)
                self.assertEqual(json.loads(body)["error"], "server_busy")
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=5)


class CliTests(HubKitCase):
    def run_cli(self, *argv):
        return operator_cli.main(["--state", self.path, *argv])

    def test_cli_end_to_end(self):
        self.assertEqual(
            self.run_cli(
                "init-hub",
                "--pubkey",
                PUBKEY,
                "--bond-ref",
                "bond-123",
                "--zip3",
                "460",
                "--zones",
                "460,461",
                "--cutoff",
                "15:00",
            ),
            0,
        )
        self.assertEqual(
            self.run_cli(
                "scan-stock", "--sku", "SKU-7", "--qty", "5", "--weight-g", "100", "--inspected"
            ),
            0,
        )
        self.assertEqual(self.run_cli("dispatch-check", "--at", "14:00"), 0)
        self.assertEqual(
            self.run_cli(
                "intake-return",
                "--sku",
                "SKU-7",
                "--serial",
                "SER-9",
                "--expected-weight-g",
                "100",
                "--actual-weight-g",
                "100",
                "--refund-cents",
                "500",
                "--receipt-mac-key",
                MAC_KEY_HEX,
            ),
            0,
        )
        self.assertEqual(self.run_cli("sla-report"), 0)
        self.assertEqual(self.run_cli("sla-report", "--format", "csv"), 0)
        state = HubState(self.path)
        self.assertEqual(state.stock_level("SKU-7"), 5)
        self.assertEqual(len(state.data["returns"]), 1)
        self.assertTrue(verify_return_receipt(state.data["returns"][0], MAC_KEY_HEX))

    def test_csv_export_is_formula_safe(self):
        self.register()
        text = operator_cli.sla_csv(self.state)
        self.assertIn("metric,value", text)
        self.assertIn("on_time_bps,0", text)
        self.assertEqual(operator_cli._csv_safe("=2+5"), "'=2+5")
        self.assertEqual(operator_cli._csv_safe("@cmd"), "'@cmd")
        self.assertEqual(operator_cli._csv_safe("+1+1"), "'+1+1")
        self.assertEqual(operator_cli._csv_safe("-2"), "'-2")
        self.assertEqual(operator_cli._csv_safe("|cmd"), "'|cmd")
        # Leading whitespace / newlines / control chars MUST be collapsed BEFORE formula check
        self.assertEqual(operator_cli._csv_safe("\n=cmd|'/C calc'!A0"), "' =cmd|'/C calc'!A0")
        self.assertEqual(operator_cli._csv_safe("\r\n\t +SUM(A1:A2)"), "'    +SUM(A1:A2)")
        self.assertEqual(operator_cli._csv_safe("   -2+3"), "'   -2+3")
        self.assertEqual(operator_cli._csv_safe("\x0b@evil"), "' @evil")
        self.assertEqual(operator_cli._csv_safe("\x0c|pipe"), "' |pipe")
        self.assertNotIn("\n", operator_cli._csv_safe("line1\nline2"))
        self.assertNotIn("\r", operator_cli._csv_safe("line1\r\nline2"))

    def test_cli_corrupted_state_returns_exit_2(self):
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write("{corrupt")
        self.assertEqual(self.run_cli("sla-report"), 2)


if __name__ == "__main__":
    unittest.main()
