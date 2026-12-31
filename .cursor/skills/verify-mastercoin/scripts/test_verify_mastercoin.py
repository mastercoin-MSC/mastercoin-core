#!/usr/bin/env python3
"""Regression tests for verify-mastercoin harness hardening."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parent / "verify-mastercoin"


def load_helper():
    loader = importlib.machinery.SourceFileLoader("verify_mastercoin", str(SCRIPT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


HELPER = load_helper()


class TestSanitizeInstanceId(unittest.TestCase):
    def test_accepts_documented_ids(self) -> None:
        for value in ("default", "a", "b", "run_1", "Node.2"):
            self.assertEqual(HELPER.sanitize_instance_id(value), value)
            path = HELPER.instance_dir(value)
            self.assertEqual(path, HELPER.INSTANCE_ROOT / value)
            self.assertTrue(
                str(path.resolve()).startswith(str(HELPER.INSTANCE_ROOT.resolve()))
            )

    def test_rejects_path_escape_and_empty(self) -> None:
        bad = (
            "",
            ".",
            "..",
            "../escape",
            "a/b",
            "/tmp/evil",
            "foo/../../etc",
            "has space",
            "-leading",
            "x" * 65,
        )
        for value in bad:
            with self.subTest(value=value):
                with redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit):
                        HELPER.sanitize_instance_id(value)
                    with self.assertRaises(SystemExit):
                        HELPER.instance_dir(value)

    def test_cli_rejects_unsanitized_id(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "cleanup", "--id", "../escape"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("invalid --id", proc.stderr)


class TestPasswordRedaction(unittest.TestCase):
    def test_redact_cmd_and_auth(self) -> None:
        cmd = [
            "omnicore-cli",
            "-rpcuser=verify",
            "-rpcpassword=super-secret-pass",
            "getblockchaininfo",
        ]
        redacted = HELPER.redact_obj(cmd, extra_secrets=["super-secret-pass"])
        blob = json.dumps(redacted)
        self.assertNotIn("super-secret-pass", blob)
        self.assertIn("-rpcpassword=***", redacted)
        self.assertEqual(
            HELPER.redact_text("mastercoin-swap --auth verify:super-secret-pass"),
            "mastercoin-swap --auth ***",
        )

    def test_cli_evidence_omits_rpc_password(self) -> None:
        password = "unit-test-rpc-password"
        state = {
            "id": "default",
            "datadir": "/tmp/verify-mastercoin/default/datadir",
            "rpc_port": 18443,
            "rpc_user": "verify",
            "rpc_pass": password,
        }
        fake = mock.Mock(returncode=0, stdout="ok\n", stderr="")
        with tempfile.TemporaryDirectory() as evidence:
            with mock.patch.dict(os.environ, {"VERIFY_MASTERCOIN_EVIDENCE": evidence}):
                with mock.patch.object(HELPER, "omnicore_cli_bin", return_value=Path("/bin/true")):
                    with mock.patch.object(HELPER.subprocess, "run", return_value=fake) as run:
                        out = HELPER.cli(state, "getblockchaininfo")
            self.assertEqual(out, "ok")
            recorded_cmd = run.call_args[0][0]
            self.assertTrue(any(password in str(part) for part in recorded_cmd))
            files = list(Path(evidence).joinpath("cli").glob("*.json"))
            self.assertEqual(len(files), 1)
            payload = json.loads(files[0].read_text())
            dumped = json.dumps(payload)
            self.assertNotIn(password, dumped)
            self.assertTrue(any(part == "-rpcpassword=***" for part in payload["cmd"]))


class TestPidIdentity(unittest.TestCase):
    def _spawn(self, *args: str) -> subprocess.Popen:
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)", *args],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.addCleanup(self._reap, proc)
        deadline = time.time() + 2
        while time.time() < deadline:
            if HELPER.proc_cmdline(proc.pid):
                break
            time.sleep(0.05)
        return proc

    def _reap(self, proc: subprocess.Popen) -> None:
        if proc.poll() is None:
            proc.send_signal(signal.SIGKILL)
            proc.wait(timeout=5)

    def test_identity_requires_cmdline_and_starttime(self) -> None:
        proc = self._spawn("-datadir=/tmp/verify-mastercoin/idcheck/datadir", "-rpcport=19999")
        start = HELPER.proc_starttime(proc.pid)
        self.assertIsNotNone(start)
        self.assertTrue(
            HELPER.identity_matches(
                proc.pid,
                starttime=start,
                required_args=["-datadir=/tmp/verify-mastercoin/idcheck/datadir", "-rpcport=19999"],
            )
        )
        self.assertFalse(
            HELPER.identity_matches(
                proc.pid,
                starttime=start,
                required_args=["-datadir=/tmp/other", "-rpcport=19999"],
            )
        )
        self.assertFalse(
            HELPER.identity_matches(
                proc.pid,
                starttime=(start or 0) + 1,
                required_args=["-datadir=/tmp/verify-mastercoin/idcheck/datadir", "-rpcport=19999"],
            )
        )

    def test_cleanup_does_not_kill_reused_pid(self) -> None:
        victim = self._spawn("unrelated-process")
        start = HELPER.proc_starttime(victim.pid)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "instances"
            evidence = Path(td) / "evidence"
            inst = root / "stale"
            inst.mkdir(parents=True)
            (inst / "state.json").write_text(
                json.dumps(
                    {
                        "id": "stale",
                        "pid": victim.pid,
                        "pid_starttime": start,
                        "datadir": str(inst / "datadir"),
                        "rpc_port": 19998,
                        "children": [
                            {
                                "name": "pool",
                                "pid": victim.pid,
                                "pid_starttime": start,
                                "cmd": ["mastercoin-shielded-pool", "--bind", "127.0.0.1:1"],
                            }
                        ],
                    }
                )
                + "\n"
            )
            with mock.patch.object(HELPER, "INSTANCE_ROOT", root):
                with mock.patch.dict(os.environ, {"VERIFY_MASTERCOIN_EVIDENCE": str(evidence)}):
                    HELPER.cmd_cleanup("stale")
            self.assertIsNone(victim.poll(), "cleanup killed a pid that failed identity")
            self.assertFalse(inst.exists())

    def test_cleanup_kills_matching_recorded_pid(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "instances"
            evidence = Path(td) / "evidence"
            inst = root / "live"
            datadir = inst / "datadir"
            datadir.mkdir(parents=True)
            proc = self._spawn(f"-datadir={datadir}", "-rpcport=19997")
            start = HELPER.proc_starttime(proc.pid)
            (inst / "state.json").write_text(
                json.dumps(
                    {
                        "id": "live",
                        "pid": proc.pid,
                        "pid_starttime": start,
                        "datadir": str(datadir),
                        "rpc_port": 19997,
                        "children": [],
                    }
                )
                + "\n"
            )
            with mock.patch.object(HELPER, "INSTANCE_ROOT", root):
                with mock.patch.dict(os.environ, {"VERIFY_MASTERCOIN_EVIDENCE": str(evidence)}):
                    HELPER.cmd_cleanup("live")
            deadline = time.time() + 3
            while time.time() < deadline and proc.poll() is None:
                time.sleep(0.05)
            self.assertIsNotNone(proc.poll(), "cleanup left a matching recorded pid running")
            self.assertFalse(inst.exists())


if __name__ == "__main__":
    unittest.main()
