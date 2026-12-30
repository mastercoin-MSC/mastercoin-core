import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOLS_DIR = Path(__file__).resolve().parents[1]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import signet_pq_try_it as tool  # noqa: E402


def _cp(returncode: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


class TestTmsc1Addresses(unittest.TestCase):
    def test_generates_verifies_and_rejects_mainnet_cross_network(self) -> None:
        alice_addr = "tmsc1" + "q" * 2045
        bob_addr = "tmsc1" + "p" * 2045
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            subcmd = cmd[1]
            if subcmd == "subaddress":
                idx = cmd[cmd.index("--index") + 1]
                addr = alice_addr if idx == "1" else bob_addr
                return _cp(
                    0,
                    stdout=json.dumps(
                        {
                            "version": 2,
                            "network": "signet",
                            "account": 0,
                            "index": int(idx),
                            "address": addr,
                            "spend_pk": "02" + ("ab" * 32),
                            "view_pk": "03" + ("cd" * 32),
                        }
                    ),
                )
            if subcmd == "subaddress-verify":
                net = cmd[cmd.index("--network") + 1]
                if net == "signet":
                    return _cp(0, stdout='{"ok":true}')
                return _cp(1, stderr="error: shielded address network mismatch")
            raise AssertionError(f"unexpected cmd: {cmd}")

        res = tool.check_tmsc1_addresses(Path("/fake/mastercoin-shielded-wallet"), run_cmd=fake_run)
        self.assertTrue(res.ok, res.detail)
        self.assertEqual(res.metrics["alice_length"], 2050)
        self.assertEqual(res.metrics["bob_length"], 2050)
        self.assertTrue(res.metrics["mainnet_cross_network_rejected"])
        self.assertEqual(len(calls), 5)

    def test_fails_if_mainnet_cross_network_is_accepted(self) -> None:
        alice_addr = "tmsc1" + "q" * 2045
        bob_addr = "tmsc1" + "p" * 2045

        def fake_run(cmd, **kwargs):
            if cmd[1] == "subaddress":
                idx = cmd[cmd.index("--index") + 1]
                addr = alice_addr if idx == "1" else bob_addr
                return _cp(0, stdout=json.dumps({"version": 2, "network": "signet", "address": addr}))
            return _cp(0, stdout='{"ok":true}')

        res = tool.check_tmsc1_addresses(Path("/fake/mastercoin-shielded-wallet"), run_cmd=fake_run)
        self.assertFalse(res.ok)
        self.assertIn("cross-network", res.detail)


class TestStarkLoop(unittest.TestCase):
    def _run_loop_with_addresses(self, alice_addr: str, bob_addr: str) -> tool.CheckResult:
        bob_spent = {"val": False}

        def fake_run(cmd, **kwargs):
            sub = cmd[1]
            if sub == "pq-shielded-keygen":
                w = cmd[cmd.index("--wallet") + 1]
                addr = alice_addr if w.endswith("alice.wallet") else bob_addr
                Path(w).write_text("version=1\n", encoding="utf-8")
                return _cp(
                    0,
                    stdout=(
                        f"private_address={addr}\n"
                        "shield_address=mtestaddr\n"
                        "carrier_address=tb1qtestaddr\n"
                    ),
                )
            if sub == "pq-shielded-send":
                if "--out" in cmd:
                    Path(cmd[cmd.index("--out") + 1]).write_text("version=1\n", encoding="utf-8")
                if "--unshield-to" in cmd:
                    bob_spent["val"] = True
                return _cp(
                    0,
                    stdout=f"commit_tx={'aa' * 120}\nreveal_tx={'bb' * 400}\n",
                    stderr="consumed_utxos=1 wire_bytes=239204 commit_txid=00 reveal_txid=11\n",
                )
            if sub == "pq-shielded-import-note":
                return _cp(0, stdout="imported\n")
            if sub == "pq-shielded-notes":
                spent_str = "true" if bob_spent["val"] else "false"
                return _cp(0, stdout=f"asset=1 amount=60000000 leaf=2 spent={spent_str}\n")
            raise AssertionError(f"unexpected cmd: {cmd}")

        return tool.check_stark_shield_transfer_unshield(
            Path("/fake/mastercoin-private-sender"),
            run_cmd=fake_run,
        )

    def test_offline_shield_transfer_unshield_loop_succeeds(self) -> None:
        alice_smsc = "smsc1" + "q" * 59  # 64 chars (v0 Signet)
        bob_smsc = "smsc1" + "p" * 59
        res = self._run_loop_with_addresses(alice_smsc, bob_smsc)
        self.assertTrue(res.ok, res.detail)
        self.assertEqual(res.metrics["broadcast"], False)
        self.assertEqual(res.metrics["shield_wire_bytes"], 239204)
        self.assertEqual(res.metrics["alice_smsc1"], alice_smsc)
        self.assertEqual(res.metrics["bob_smsc1"], bob_smsc)

    def test_offline_loop_accepts_v1_unified_smsc1_address(self) -> None:
        alice_v1 = "smsc1" + "q" * 112  # 117 chars (v1 Signet Shielded + MCQR)
        bob_v1 = "smsc1" + "p" * 112
        res = self._run_loop_with_addresses(alice_v1, bob_v1)
        self.assertTrue(res.ok, res.detail)
        self.assertEqual(res.metrics["alice_smsc1"], alice_v1)
        self.assertEqual(res.metrics["bob_smsc1"], bob_v1)

    def test_offline_loop_rejects_legacy_smscp1_and_wrong_length(self) -> None:
        for bad_addr in (
            "smscp1" + "q" * 59,  # legacy 65-char smscp1
            "smsc1" + "q" * 60,   # invalid 65-char smsc1
            "msc1" + "q" * 59,    # wrong network HRP
        ):
            res = self._run_loop_with_addresses(bad_addr, "smsc1" + "p" * 59)
            self.assertFalse(res.ok, f"expected refusal for {bad_addr!r}")
            self.assertIn("unexpected smsc1 address", res.detail)

    def test_rejects_invalid_unshield_pubkey(self) -> None:
        res = tool.check_stark_shield_transfer_unshield(
            Path("/fake/mastercoin-private-sender"),
            unshield_pubkey="not-a-pubkey",
        )
        self.assertFalse(res.ok)
        self.assertIn("unshield-pubkey", res.detail)


class TestOnlineProbes(unittest.TestCase):
    def test_faucet_probe_parses_live_html(self) -> None:
        html = (
            "<title>Mastercoin Public Signet Faucet</title>"
            "<p class='muted'>Drip: 50,000 sats per address/IP per 24h. "
            "Daily cap: 100,000 sats.</p>"
        )
        res = tool.check_faucet_online(fetch=lambda url, t: (200, html))
        self.assertTrue(res.ok, res.detail)
        self.assertIn("50,000 sats", res.detail)

    def test_verifier_probe_verifies_all_three_applied_modes(self) -> None:
        tx_shield = "a" * 64
        tx_xfer = "b" * 64
        tx_unshield = "c" * 64
        tx_fund = "d" * 64

        summary = {
            "tip_height": 336869,
            "mastercoin_core": {"available": True, "synced": True, "blocks": 336596, "build": "#767"},
            "shielded_pool": {"applied_total": 3, "applied_by_mode": {"Shield": 1, "Private Transfer": 1, "Unshield": 1}},
            "featured": {
                "shielded": [
                    {"label": "Shield 0.10 MSC (reveal)", "txid": tx_shield, "block": 336583},
                    {"label": "Private Transfer 0.06 MSC (reveal)", "txid": tx_xfer, "block": 336585},
                    {"label": "Unshield 0.06 MSC (reveal)", "txid": tx_unshield, "block": 336587},
                    {"label": "Funding: Simple Send 0.20 MSC", "txid": tx_fund, "block": 336580},
                ]
            },
        }
        tx_map = {
            tx_shield: ("Shield", 336583),
            tx_xfer: ("Private Transfer", 336585),
            tx_unshield: ("Unshield", 336587),
        }

        def fake_fetch(url: str, timeout: float):
            if url.endswith("/summary"):
                return 200, json.dumps(summary)
            if url.endswith("/blocks/tip/height"):
                return 200, "336869"
            for txid, (mode, blk) in tx_map.items():
                if url.endswith(f"/tx/{txid}"):
                    return 200, json.dumps(
                        {
                            "txid": txid,
                            "block_height": blk,
                            "confirmations": 200,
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

        res = tool.check_signet_verifier_online(fetch=fake_fetch)
        self.assertTrue(res.ok, res.detail)
        self.assertEqual(res.metrics["tip_height"], 336869)
        self.assertEqual(res.metrics["mempool_tip_height"], 336869)
        self.assertEqual(set(res.metrics["verified_featured_loop"].keys()), {"Shield", "Private Transfer", "Unshield"})

    def test_verifier_rejects_refused_verdict(self) -> None:
        tx_shield = "a" * 64
        summary = {
            "tip_height": 336869,
            "featured": {"shielded": [{"label": "Shield", "txid": tx_shield, "block": 336583}]},
        }

        def fake_fetch(url: str, timeout: float):
            if url.endswith("/summary"):
                return 200, json.dumps(summary)
            if url.endswith(f"/tx/{tx_shield}"):
                return 200, json.dumps(
                    {
                        "txid": tx_shield,
                        "mastercoin": {
                            "shielded_mcpt_carrier": {
                                "mode_name": "Shield",
                                "canonical": True,
                                "consensus_verdict": "refused: invalid proof",
                            }
                        },
                    }
                )
            return 404, "{}"

        res = tool.check_signet_verifier_online(fetch=fake_fetch)
        self.assertFalse(res.ok)
        self.assertIn("not applied", res.detail)

    def test_verifier_rejects_bad_verify_txid(self) -> None:
        res = tool.check_signet_verifier_online(verify_txid="not-a-txid")
        self.assertFalse(res.ok)
        self.assertIn("invalid --verify-txid", res.detail)


class TestRepoAndCli(unittest.TestCase):
    def test_guide_exists_and_contains_honest_framing(self) -> None:
        guide = tool.REPO_ROOT / "doc/mastercoin/SIGNET-PQ-TRY-IT.md"
        self.assertTrue(guide.is_file(), f"missing {guide}")
        text = guide.read_text(encoding="utf-8")
        for needle in (
            "https://faucet.mastercoin.org/",
            "https://signet.mastercoin.org/",
            "tmsc1",
            "smsc1",
            "#65",
            "#306",
            "#751",
            "NEVER_ACTIVATED_BLOCK",
        ):
            self.assertIn(needle, text)

    def test_ensure_binaries_reports_missing_when_no_build(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(tool.shutil, "which", return_value=None):
                _, err = tool.ensure_binaries(
                    ("mastercoin-shielded-wallet",),
                    bin_dir=Path(td),
                    repo_root=Path(td),
                    allow_build=False,
                )
        self.assertIsNotNone(err)
        self.assertIn("missing binary", err)

    def test_consensus_pool_test_uses_resolved_cargo_path(self) -> None:
        seen_cmds = []

        def fake_run(cmd, **kwargs):
            seen_cmds.append(cmd)
            return _cp(0, stdout="test result: ok. 1 passed; 0 failed; 0 ignored;\n")

        with mock.patch.object(tool.shutil, "which", return_value="/custom/bin/cargo.cmd"):
            res = tool.check_consensus_pool_test(run_cmd=fake_run)
        self.assertTrue(res.ok, res.detail)
        self.assertEqual(seen_cmds[0][0], "/custom/bin/cargo.cmd")
        self.assertEqual(res.metrics["passed"], 1)

    def test_default_http_fetch_rejects_non_https_and_oversized_response(self) -> None:
        for bad_url in ("file:///etc/passwd", "http://faucet.mastercoin.org/", "ftp://example.com/a"):
            with self.assertRaises(ValueError):
                tool.default_http_fetch(bad_url)

        class _OversizedResp:
            status = 200
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def read(self, n=-1):
                return b"x" * (tool.MAX_HTTP_RESPONSE_BYTES + 1)

        with mock.patch.object(tool.urllib.request, "urlopen", return_value=_OversizedResp()):
            with self.assertRaises(ValueError):
                tool.default_http_fetch("https://faucet.mastercoin.org/")


if __name__ == "__main__":
    unittest.main()
