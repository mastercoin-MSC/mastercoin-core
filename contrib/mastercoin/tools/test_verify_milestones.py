#!/usr/bin/env python3
"""Unit tests (including negative & security cases) for contrib/mastercoin/tools/verify_milestones.py."""

from __future__ import annotations

import io
import json
import ssl
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import verify_milestones as vm  # noqa: E402


def _cp(returncode: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


def _make_qsb_witness(items: int = vm.QSB_WITNESS_ITEMS, script_bytes: int = vm.QSB_WITNESS_SCRIPT_BYTES):
    stack = ["aa" * 32 for _ in range(items - 1)]
    stack.append("bb" * script_bytes)
    return stack


def _valid_mainnet_65_tx() -> dict:
    return {
        "txid": vm.QSB_MAINNET_TXID,
        "locktime": vm.QSB_MAINNET_LOCKTIME,
        "size": 4348,
        "weight": vm.QSB_MAINNET_WEIGHT_WU,
        "fee": vm.QSB_MAINNET_FEE_SATS,
        "status": {
            "confirmed": True,
            "block_height": vm.QSB_MAINNET_BLOCK,
            "block_hash": vm.QSB_MAINNET_BLOCK_HASH,
            "block_time": 1798350244,
        },
        "vin": [
            {
                "txid": vm.QSB_MAINNET_FUNDING_TXID,
                "vout": vm.QSB_MAINNET_FUNDING_VOUT,
                "sequence": vm.QSB_MAINNET_SEQUENCE,
                "scriptsig": "22" + ("00" * (vm.QSB_P2SH_SCRIPTSIG_BYTES - 1)),
                "witness": _make_qsb_witness(),
                "prevout": {
                    "scriptpubkey": "a9146f9d6a464f43de793dc761657965d55f13c4ab7487",
                    "scriptpubkey_type": "p2sh",
                    "scriptpubkey_address": vm.QSB_MAINNET_LOCK_ADDR,
                    "value": vm.QSB_MAINNET_INPUT_SATS,
                },
            }
        ],
        "vout": [
            {
                "scriptpubkey": "76a914c697f4aa59eea0a9c6a085e4f0427b8eaf83da7788ac",
                "scriptpubkey_type": "p2pkh",
                "scriptpubkey_address": vm.QSB_MAINNET_RECIPIENT_ADDR,
                "value": vm.QSB_MAINNET_OUTPUT_SATS,
            }
        ],
    }


def _valid_signet_65_tx() -> dict:
    return {
        "txid": vm.QSB_SIGNET_TXID,
        "locktime": 1798298871,
        "size": 4385,
        "weight": vm.QSB_SIGNET_WEIGHT_WU,
        "fee": vm.QSB_SIGNET_FEE_SATS,
        "status": {
            "confirmed": True,
            "block_height": vm.QSB_SIGNET_BLOCK,
            "block_hash": vm.QSB_SIGNET_BLOCK_HASH,
            "block_time": 1798302632,
        },
        "vin": [
            {
                "txid": "88347a06e1ebf989407d04670a1058e46158f1821dd84a894420bc6f8387ffec",
                "vout": 1,
                "sequence": 4294967256,
                "scriptsig": "22" + ("00" * (vm.QSB_P2SH_SCRIPTSIG_BYTES - 1)),
                "witness": _make_qsb_witness(),
                "prevout": {
                    "scriptpubkey": "a914fae1889af5954d7db7c35484f1cbb3f2e28cea8487",
                    "scriptpubkey_type": "p2sh",
                    "scriptpubkey_address": vm.QSB_SIGNET_LOCK_ADDR,
                    "value": vm.QSB_SIGNET_INPUT_SATS,
                },
            }
        ],
        "vout": [
            {
                "scriptpubkey": "76a914f7ff96658d77c38c125086687b008c3a12038a3188ac",
                "scriptpubkey_type": "p2pkh",
                "scriptpubkey_address": "n48FNxz6PJgxC1vZpxeoRK9NcYPnumyBzE",
                "value": 7454,
            },
            {
                "scriptpubkey": "76a914f7ff96658d77c38c125086687b008c3a12038a3188ac",
                "scriptpubkey_type": "p2pkh",
                "scriptpubkey_address": "n48FNxz6PJgxC1vZpxeoRK9NcYPnumyBzE",
                "value": 546,
            },
        ],
    }


def _valid_swap_30_responses() -> dict:
    return {
        f"{vm.MEMPOOL_SIGNET_API_BASE}/tx/{vm.SWAP_SIGNET_LOCK_TXID}": {
            "txid": vm.SWAP_SIGNET_LOCK_TXID,
            "status": {"confirmed": True, "block_height": vm.SWAP_SIGNET_LOCK_BLOCK},
            "vout": [
                {
                    "scriptpubkey_type": "v1_p2tr",
                    "scriptpubkey_address": vm.SWAP_SIGNET_LOCK_ADDR,
                    "value": vm.SWAP_SIGNET_LOCK_SATS,
                }
            ],
        },
        f"{vm.MEMPOOL_SIGNET_API_BASE}/tx/{vm.SWAP_SIGNET_LOCK_TXID}/outspends": [
            {
                "spent": True,
                "txid": vm.SWAP_SIGNET_CLAIM_TXID,
                "vin": 0,
                "status": {"confirmed": True, "block_height": vm.SWAP_SIGNET_CLAIM_BLOCK},
            }
        ],
        f"{vm.MEMPOOL_SIGNET_API_BASE}/tx/{vm.SWAP_SIGNET_CLAIM_TXID}": {
            "txid": vm.SWAP_SIGNET_CLAIM_TXID,
            "status": {"confirmed": True, "block_height": vm.SWAP_SIGNET_CLAIM_BLOCK},
            "vin": [{"witness": ["ab" * vm.SWAP_SIGNET_CLAIM_WITNESS_SIG_BYTES]}],
            "vout": [{"scriptpubkey_type": "v1_p2tr", "value": 19500}],
        },
    }


class TestMilestone65Live(unittest.TestCase):
    def test_mainnet_65_valid_passes_with_full_metrics(self) -> None:
        tx = _valid_mainnet_65_tx()
        res = vm.check_milestone_65_mainnet_live(fetch=lambda url, t: (200, json.dumps(tx)))
        self.assertTrue(res.ok, res.detail)
        self.assertEqual(res.milestone, "65")
        self.assertEqual(res.metrics["block_height"], 981797)
        self.assertEqual(res.metrics["input_sats"], 101600)
        self.assertEqual(res.metrics["output_sats_total"], 91600)
        self.assertEqual(res.metrics["fee_sats"], 10000)
        self.assertEqual(res.metrics["weight_wu"], 4708)
        self.assertEqual(res.metrics["op_return_outputs"], 0)
        self.assertEqual(res.metrics["witness_script_bytes"], 2526)

    def test_signet_65_valid_passes_with_full_metrics(self) -> None:
        tx = _valid_signet_65_tx()
        res = vm.check_milestone_65_signet_live(fetch=lambda url, t: (200, json.dumps(tx)))
        self.assertTrue(res.ok, res.detail)
        self.assertEqual(res.metrics["block_height"], 336864)
        self.assertEqual(res.metrics["fee_sats"], 2000)
        self.assertEqual(res.metrics["weight_wu"], 4847)
        self.assertEqual(res.metrics["op_return_outputs"], 0)

    def test_mainnet_65_rejects_unconfirmed_tx(self) -> None:
        tx = _valid_mainnet_65_tx()
        tx["status"]["confirmed"] = False
        res = vm.check_milestone_65_mainnet_live(fetch=lambda url, t: (200, json.dumps(tx)))
        self.assertFalse(res.ok)
        self.assertIn("not confirmed", res.detail)

    def test_mainnet_65_rejects_wrong_block_height_and_hash(self) -> None:
        tx = _valid_mainnet_65_tx()
        tx["status"]["block_height"] = 981798
        res = vm.check_milestone_65_mainnet_live(fetch=lambda url, t: (200, json.dumps(tx)))
        self.assertFalse(res.ok)
        self.assertIn("block_height mismatch", res.detail)

        tx2 = _valid_mainnet_65_tx()
        tx2["status"]["block_hash"] = "0" * 64
        res2 = vm.check_milestone_65_mainnet_live(fetch=lambda url, t: (200, json.dumps(tx2)))
        self.assertFalse(res2.ok)
        self.assertIn("block_hash mismatch", res2.detail)

    def test_mainnet_65_rejects_op_return_by_type_or_raw_opcode(self) -> None:
        tx = _valid_mainnet_65_tx()
        tx["vout"].append({"scriptpubkey_type": "op_return", "scriptpubkey": "6a046f6d6e69", "value": 0})
        res = vm.check_milestone_65_mainnet_live(fetch=lambda url, t: (200, json.dumps(tx)))
        self.assertFalse(res.ok)
        self.assertIn("OP_RETURN", res.detail)

        # Even if scriptpubkey_type is spoofed, raw 0x6a opcode must be rejected.
        tx2 = _valid_mainnet_65_tx()
        tx2["vout"][0]["scriptpubkey"] = "6a14deadbeef"
        res2 = vm.check_milestone_65_mainnet_live(fetch=lambda url, t: (200, json.dumps(tx2)))
        self.assertFalse(res2.ok)
        self.assertIn("OP_RETURN", res2.detail)

    def test_mainnet_65_rejects_wrong_amounts_fee_weight_or_addresses(self) -> None:
        # Wrong lock address
        tx = _valid_mainnet_65_tx()
        tx["vin"][0]["prevout"]["scriptpubkey_address"] = "3OtherLockAddress"
        res = vm.check_milestone_65_mainnet_live(fetch=lambda url, t: (200, json.dumps(tx)))
        self.assertFalse(res.ok)
        self.assertIn("prevout mismatch", res.detail)

        # Wrong recipient address
        tx2 = _valid_mainnet_65_tx()
        tx2["vout"][0]["scriptpubkey_address"] = "1WrongRecipient"
        res2 = vm.check_milestone_65_mainnet_live(fetch=lambda url, t: (200, json.dumps(tx2)))
        self.assertFalse(res2.ok)
        self.assertIn("recipient mismatch", res2.detail)

        # Wrong fee
        tx3 = _valid_mainnet_65_tx()
        tx3["fee"] = 9999
        res3 = vm.check_milestone_65_mainnet_live(fetch=lambda url, t: (200, json.dumps(tx3)))
        self.assertFalse(res3.ok)
        self.assertIn("fee mismatch", res3.detail)

        # Wrong weight
        tx4 = _valid_mainnet_65_tx()
        tx4["weight"] = 4700
        res4 = vm.check_milestone_65_mainnet_live(fetch=lambda url, t: (200, json.dumps(tx4)))
        self.assertFalse(res4.ok)
        self.assertIn("weight mismatch", res4.detail)

    def test_mainnet_65_rejects_bad_witness_script_size_and_http_error(self) -> None:
        tx = _valid_mainnet_65_tx()
        tx["vin"][0]["witness"] = _make_qsb_witness(script_bytes=2525)
        res = vm.check_milestone_65_mainnet_live(fetch=lambda url, t: (200, json.dumps(tx)))
        self.assertFalse(res.ok)
        self.assertIn("witness script length mismatch", res.detail)

        res_404 = vm.check_milestone_65_mainnet_live(fetch=lambda url, t: (404, "not found"))
        self.assertFalse(res_404.ok)
        self.assertIn("HTTP 404", res_404.detail)

        res_nan = vm.check_milestone_65_mainnet_live(fetch=lambda url, t: (200, '{"fee": NaN}'))
        self.assertFalse(res_nan.ok)
        self.assertIn("non-standard JSON", res_nan.detail)


class TestMilestone30(unittest.TestCase):
    def test_signet_30_live_passes_for_valid_lock_and_schnorr_claim(self) -> None:
        responses = _valid_swap_30_responses()
        res = vm.check_milestone_30_signet_live(
            fetch=lambda url, t: (200, json.dumps(responses[url])) if url in responses else (404, "{}")
        )
        self.assertTrue(res.ok, res.detail)
        self.assertEqual(res.metrics["signet_lock_block"], 335944)
        self.assertEqual(res.metrics["signet_claim_block"], 335945)
        self.assertEqual(res.metrics["signet_claim_witness_bytes"], 64)

    def test_signet_30_live_rejects_unspent_or_non_schnorr_witness(self) -> None:
        responses = _valid_swap_30_responses()
        responses[f"{vm.MEMPOOL_SIGNET_API_BASE}/tx/{vm.SWAP_SIGNET_LOCK_TXID}/outspends"] = [
            {"spent": False}
        ]
        res = vm.check_milestone_30_signet_live(
            fetch=lambda url, t: (200, json.dumps(responses[url]))
        )
        self.assertFalse(res.ok)
        self.assertIn("not spent by expected claim tx", res.detail)

        responses2 = _valid_swap_30_responses()
        responses2[f"{vm.MEMPOOL_SIGNET_API_BASE}/tx/{vm.SWAP_SIGNET_CLAIM_TXID}"]["vin"][0]["witness"] = [
            "ab" * 65
        ]
        res2 = vm.check_milestone_30_signet_live(
            fetch=lambda url, t: (200, json.dumps(responses2[url]))
        )
        self.assertFalse(res2.ok)
        self.assertIn("64-byte Schnorr", res2.detail)

    def test_milestone_30_offline_rejects_external_cargo_dep(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for rel in (
                "rust/crates/mastercoin-swap/src/dleq.rs",
                "rust/crates/mastercoin-swap/src/taproot_leg.rs",
                "rust/crates/mastercoin-swap/src/monero_leg.rs",
                "rust/crates/mastercoin-swap/src/live.rs",
                "rust/crates/mastercoin-swap/tests/live_btc_xmr_swap_e2e.rs",
                "rust/crates/mastercoin-swap/tests/stage_e_live_and_recovery.rs",
            ):
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("// stub\n", encoding="utf-8")
            (root / "rust/crates/mastercoin-swap/Cargo.toml").write_text(
                '[package]\nname = "mastercoin-swap"\n\n[dependencies]\nserde = "1.0"\n',
                encoding="utf-8",
            )
            doc = root / "doc/mastercoin/CLEARINGHOUSE-AND-PRIVATE-LINK.md"
            doc.parent.mkdir(parents=True, exist_ok=True)
            doc.write_text(
                f"{vm.SWAP_SIGNET_LOCK_TXID} {vm.SWAP_SIGNET_LOCK_ADDR} "
                f"{vm.SWAP_STAGENET_REGTEST_LOCK_TXID} {vm.SWAP_STAGENET_REGTEST_SWEEP_TXID}\n",
                encoding="utf-8",
            )
            res = vm.check_milestone_30_offline(repo_root=root)
            self.assertFalse(res.ok)
            self.assertIn("unexpected external dep", res.detail)

    def test_milestone_30_rust_tests_runner_handles_pass_and_fail(self) -> None:
        ok_res = vm.check_milestone_30_rust_tests(
            run_cmd=lambda cmd, **kw: _cp(0, stdout="test result: ok. 3 passed; 0 failed; 0 ignored;\n")
        )
        self.assertTrue(ok_res.ok, ok_res.detail)
        self.assertEqual(ok_res.metrics["passed"], 3)

        fail_res = vm.check_milestone_30_rust_tests(
            run_cmd=lambda cmd, **kw: _cp(101, stderr="error: test failed\n")
        )
        self.assertFalse(fail_res.ok)
        self.assertIn("cargo test failed", fail_res.detail)

        def _missing(*args, **kwargs):
            raise FileNotFoundError("cargo not found")

        missing_res = vm.check_milestone_30_rust_tests(run_cmd=_missing)
        self.assertFalse(missing_res.ok)
        self.assertIn("could not execute cargo", missing_res.detail)


class TestMilestone751Wrapper(unittest.TestCase):
    def test_wraps_signet_pq_try_it_online_probes_pass_and_fail(self) -> None:
        tx_s, tx_t, tx_u = "a" * 64, "b" * 64, "c" * 64
        summary = {
            "tip_height": 336981,
            "mastercoin_core": {"available": True, "synced": True, "blocks": 336596, "build": "#767"},
            "shielded_pool": {"applied_total": 3, "applied_by_mode": {"Shield": 1, "Private Transfer": 1, "Unshield": 1}},
            "featured": {
                "shielded": [
                    {"label": "Shield", "txid": tx_s, "block": 336583},
                    {"label": "Private Transfer", "txid": tx_t, "block": 336585},
                    {"label": "Unshield", "txid": tx_u, "block": 336587},
                ]
            },
        }
        mode_map = {tx_s: "Shield", tx_t: "Private Transfer", tx_u: "Unshield"}

        def fake_fetch(url: str, timeout: float):
            if url == vm.signet_pq_try_it.FAUCET_URL:
                return 200, "<title>Mastercoin Public Signet Faucet</title><p>Drip: 50,000 sats</p>"
            if url.endswith("/summary"):
                return 200, json.dumps(summary)
            if url.endswith("/blocks/tip/height"):
                return 200, "336981"
            for txid, mode in mode_map.items():
                if url.endswith(f"/tx/{txid}"):
                    return 200, json.dumps(
                        {
                            "txid": txid,
                            "block_height": 336583,
                            "confirmations": 300,
                            "mastercoin": {
                                "shielded_mcpt_carrier": {
                                    "mode_name": mode,
                                    "canonical": True,
                                    "wire_bytes": 239204,
                                    "consensus_verdict": "valid: applied by Mastercoin Core #767 consensus",
                                }
                            },
                        }
                    )
            return 404, "{}"

        results = vm.run_milestone_751_live(fetch=fake_fetch)
        self.assertEqual(len(results), 2)
        self.assertTrue(all(r.ok and r.milestone == "751" for r in results), results)

        # Negative case: faucet 503 fails closed
        def broken_faucet(url: str, timeout: float):
            if url == vm.signet_pq_try_it.FAUCET_URL:
                return 503, "maintenance"
            return fake_fetch(url, timeout)

        bad_results = vm.run_milestone_751_live(fetch=broken_faucet)
        self.assertFalse(bad_results[0].ok)
        self.assertTrue(bad_results[1].ok)


class TestSecurityAndCli(unittest.TestCase):
    def test_default_http_fetch_refuses_non_https_and_oversized_response(self) -> None:
        for bad_url in ("http://mempool.space/api/tx/1", "file:///etc/passwd", "ftp://example.com/x"):
            with self.assertRaises(ValueError):
                vm.default_http_fetch(bad_url)

        class _BigResp:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, n=-1):
                return b"z" * (vm.MAX_HTTP_RESPONSE_BYTES + 1)

        with mock.patch.object(vm.urllib.request, "urlopen", return_value=_BigResp()):
            with self.assertRaises(ValueError):
                vm.default_http_fetch("https://mempool.space/api/tx/test")

    def test_offline_cli_json_passes_on_live_repo_with_honest_framing(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = vm.main(["--offline", "--json"])
        self.assertEqual(rc, 0, buf.getvalue())
        data = json.loads(buf.getvalue())
        self.assertTrue(data["ok"])
        self.assertEqual(data["mode"], "offline")
        self.assertEqual(data["milestones"], ["30", "65", "751"])
        self.assertIn("bits80", data["framing"]["bits80_security_framing"])
        self.assertIn("MCQR", data["framing"]["everyday_workhorse_vs_l1_vault"])
        self.assertIn("NEVER_ACTIVATED_BLOCK", data["framing"]["milestone_status"]["751"])

    def test_only_65_offline_runs_only_milestone_65(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = vm.main(["--only", "65", "--offline", "--json"])
        self.assertEqual(rc, 0, buf.getvalue())
        data = json.loads(buf.getvalue())
        self.assertEqual(data["milestones"], ["65"])
        self.assertTrue(all(c["milestone"] == "65" for c in data["checks"]))

    def test_cli_rejects_conflicting_and_invalid_arguments(self) -> None:
        for bad_argv in (
            ["--live", "--offline"],
            ["--only", "999"],
            ["--verify-txid", "not-a-txid"],
            ["--timeout", "0"],
        ):
            with self.assertRaises(SystemExit) as ctx:
                with mock.patch("sys.stderr", io.StringIO()):
                    vm.main(bad_argv)
            self.assertEqual(ctx.exception.code, 2, f"expected exit 2 for {bad_argv}")

    def test_doc_documents_macos_libressl_fallback(self) -> None:
        doc = vm.REPO_ROOT / "doc/mastercoin/VERIFY-MILESTONES.md"
        self.assertTrue(doc.is_file(), f"missing {doc}")
        text = doc.read_text(encoding="utf-8")
        for needle in (
            "LibreSSL 2.8.3",
            "TLSv1_ALERT_PROTOCOL_VERSION",
            "/usr/bin/curl",
            "brew install python",
            "macOS",
        ):
            self.assertIn(needle, text, f"VERIFY-MILESTONES.md missing {needle!r}")

    def test_verify_milestones_doc_exists_with_required_framing_and_txids(self) -> None:
        doc = vm.REPO_ROOT / "doc/mastercoin/VERIFY-MILESTONES.md"
        self.assertTrue(doc.is_file(), f"missing {doc}")
        text = doc.read_text(encoding="utf-8")
        for needle in (
            vm.QSB_MAINNET_TXID,
            vm.QSB_SIGNET_TXID,
            vm.SWAP_SIGNET_LOCK_TXID,
            vm.SWAP_SIGNET_CLAIM_TXID,
            "981,797",
            "336,864",
            "bits80",
            "MCQR",
            "signet.mastercoin.org",
            "faucet.mastercoin.org",
            "NEVER_ACTIVATED_BLOCK",
            "#306",
        ):
            self.assertIn(needle, text, f"VERIFY-MILESTONES.md missing {needle!r}")


class TestCurlFallback(unittest.TestCase):
    """LibreSSL (macOS system Python) TLS fallback tests for default_http_fetch."""

    def test_is_libressl_legacy_detects_2x_not_3x_or_openssl(self) -> None:
        self.assertTrue(vm.is_libressl_legacy("LibreSSL 2.8.3"))
        self.assertTrue(vm.is_libressl_legacy("LibreSSL 2.8.3 (macOS system Python)"))
        self.assertFalse(vm.is_libressl_legacy("LibreSSL 3.5.0"))
        self.assertFalse(vm.is_libressl_legacy("LibreSSL 4.3.0"))
        self.assertFalse(vm.is_libressl_legacy("OpenSSL 3.0.16 11 Feb 2025"))
        self.assertFalse(vm.is_libressl_legacy("OpenSSL 1.1.1w  11 Sep 2023"))

    def test_is_ssl_tls_error_detects_protocol_version_and_rejects_non_tls(self) -> None:
        self.assertTrue(
            vm.is_ssl_tls_error(
                urllib.error.URLError(ssl.SSLError("TLSv1_ALERT_PROTOCOL_VERSION"))
            )
        )
        self.assertTrue(
            vm.is_ssl_tls_error(
                urllib.error.URLError("TLSv1_ALERT_PROTOCOL_VERSION")
            )
        )
        self.assertTrue(vm.is_ssl_tls_error(ssl.SSLError("handshake failure")))
        self.assertTrue(vm.is_ssl_tls_error(ssl.SSLError("SSL: CERTIFICATE_VERIFY_FAILED")))
        self.assertFalse(vm.is_ssl_tls_error(urllib.error.URLError("Connection refused")))
        self.assertFalse(vm.is_ssl_tls_error(ValueError("bad request")))

    def test_urllib_ssl_error_falls_back_to_curl(self) -> None:
        seen: dict = {}

        def fake_run(cmd, **kwargs):
            seen["cmd"] = cmd
            return _cp(0, stdout='{"tip_height": 336981}')

        ssl_error = urllib.error.URLError(ssl.SSLError("TLSv1_ALERT_PROTOCOL_VERSION"))
        with mock.patch.object(vm.urllib.request, "urlopen", side_effect=ssl_error):
            with mock.patch.object(vm, "find_curl", return_value="/usr/bin/curl"):
                with mock.patch.object(vm, "is_libressl_legacy", return_value=False):
                    status, body = vm.default_http_fetch(
                        "https://faucet.mastercoin.org/", 15.0, run_cmd=fake_run
                    )
        self.assertEqual(status, 200)
        self.assertEqual(body, '{"tip_height": 336981}')
        assert_in = self.assertIn
        assert_in("/usr/bin/curl", seen["cmd"])
        assert_in("-fsSL", seen["cmd"])
        assert_in("--max-time", seen["cmd"])
        self.assertEqual(seen["cmd"][seen["cmd"].index("--max-time") + 1], "15")
        self.assertEqual(seen["cmd"][-1], "https://faucet.mastercoin.org/")

    def test_urllib_non_tls_error_does_not_fallback(self) -> None:
        def fake_run(cmd, **kwargs):  # pragma: no cover — must not run
            raise AssertionError("curl fallback must not run for non-TLS errors")

        conn_error = urllib.error.URLError("Connection refused")
        with mock.patch.object(vm.urllib.request, "urlopen", side_effect=conn_error):
            with mock.patch.object(vm, "find_curl", return_value="/usr/bin/curl"):
                with mock.patch.object(vm, "is_libressl_legacy", return_value=False):
                    with self.assertRaises(urllib.error.URLError) as ctx:
                        vm.default_http_fetch(
                            "https://mempool.space/api/tx/test", 15.0, run_cmd=fake_run
                        )
        self.assertIn("Connection refused", str(ctx.exception))
        self.assertNotIn("brew install python", str(ctx.exception))

    def test_both_fail_raises_actionable_libressl_hint(self) -> None:
        def fake_run(cmd, **kwargs):
            return _cp(35, stderr="curl: (35) error:1408F10F:SSL routines:ssl3_get_record:wrong version number")

        ssl_error = urllib.error.URLError(ssl.SSLError("TLSv1_ALERT_PROTOCOL_VERSION"))
        err_buf = io.StringIO()
        with mock.patch.object(vm.urllib.request, "urlopen", side_effect=ssl_error):
            with mock.patch.object(vm, "find_curl", return_value="/usr/bin/curl"):
                with mock.patch.object(vm, "is_libressl_legacy", return_value=False):
                    with redirect_stderr(err_buf):
                        with self.assertRaises(urllib.error.URLError) as ctx:
                            vm.default_http_fetch(
                                "https://faucet.mastercoin.org/", 15.0, run_cmd=fake_run
                            )
        msg = str(ctx.exception)
        self.assertIn("LibreSSL", msg)
        self.assertIn("2.8.3", msg)
        self.assertIn("brew install python", msg)
        self.assertIn("curl", msg)
        self.assertIn("brew install python", err_buf.getvalue())

    def test_libressl_legacy_prefers_curl_without_calling_urllib(self) -> None:
        def fake_run(cmd, **kwargs):
            return _cp(0, stdout="legacy-libressl-ok")

        def _exploding_urlopen(*args, **kwargs):  # pragma: no cover — must not run
            raise AssertionError("urllib must not be tried first under legacy LibreSSL")

        with mock.patch.object(vm.urllib.request, "urlopen", _exploding_urlopen):
            with mock.patch.object(vm, "find_curl", return_value="/usr/bin/curl"):
                with mock.patch.object(vm, "is_libressl_legacy", return_value=True):
                    status, body = vm.default_http_fetch(
                        "https://signet.mastercoin.org/", 10.0, run_cmd=fake_run
                    )
        self.assertEqual(status, 200)
        self.assertEqual(body, "legacy-libressl-ok")

    def test_libressl_legacy_curl_failure_falls_through_to_urllib_success(self) -> None:
        class _OkResp:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, n=-1):
                return b"urllib-second-chance"

        def fake_run(cmd, **kwargs):
            return _cp(1, stderr="curl: (6) Could not resolve host")

        with mock.patch.object(vm.urllib.request, "urlopen", return_value=_OkResp()):
            with mock.patch.object(vm, "find_curl", return_value="/usr/bin/curl"):
                with mock.patch.object(vm, "is_libressl_legacy", return_value=True):
                    status, body = vm.default_http_fetch(
                        "https://mempool.space/api/tx/test", 15.0, run_cmd=fake_run
                    )
        self.assertEqual(status, 200)
        self.assertEqual(body, "urllib-second-chance")

    def test_no_curl_available_raises_hint(self) -> None:
        ssl_error = urllib.error.URLError(ssl.SSLError("TLSv1_ALERT_PROTOCOL_VERSION"))
        err_buf = io.StringIO()
        with mock.patch.object(vm.urllib.request, "urlopen", side_effect=ssl_error):
            with mock.patch.object(vm, "find_curl", return_value=None):
                with mock.patch.object(vm, "is_libressl_legacy", return_value=False):
                    with redirect_stderr(err_buf):
                        with self.assertRaises(urllib.error.URLError) as ctx:
                            vm.default_http_fetch("https://faucet.mastercoin.org/", 15.0)
        msg = str(ctx.exception)
        self.assertIn("LibreSSL", msg)
        self.assertIn("brew install python", msg)
        self.assertIn("no curl fallback", msg)

    def test_curl_http_fetch_rejects_non_https_without_spawning(self) -> None:
        def fake_run(cmd, **kwargs):  # pragma: no cover — must not run
            raise AssertionError("non-HTTPS must never reach curl")

        with self.assertRaises(ValueError):
            vm.curl_http_fetch("http://mempool.space/api/tx/1", 15.0, run_cmd=fake_run)
        with self.assertRaises(ValueError):
            vm.curl_http_fetch("file:///etc/passwd", 15.0, run_cmd=fake_run)

    def test_curl_http_fetch_rejects_oversized_body(self) -> None:
        def fake_run(cmd, **kwargs):
            return _cp(0, stdout="z" * (vm.MAX_HTTP_RESPONSE_BYTES + 1))

        with self.assertRaises(ValueError):
            vm.curl_http_fetch(
                "https://mempool.space/api/tx/test",
                15.0,
                run_cmd=fake_run,
                curl_path="/usr/bin/curl",
            )

    def test_curl_http_fetch_nonzero_exit_becomes_url_error(self) -> None:
        def fake_run(cmd, **kwargs):
            return _cp(22, stderr="curl: (22) The requested URL returned error: 404")

        with self.assertRaises(urllib.error.URLError):
            vm.curl_http_fetch(
                "https://mempool.space/api/tx/missing", 15.0, run_cmd=fake_run,
                curl_path="/usr/bin/curl",
            )

    def test_curl_timeout_arg_floors_at_one(self) -> None:
        self.assertEqual(vm._curl_timeout_arg(15.0), 15)
        self.assertEqual(vm._curl_timeout_arg(0.2), 1)
        self.assertEqual(vm._curl_timeout_arg(10.9), 10)


if __name__ == "__main__":
    unittest.main()
