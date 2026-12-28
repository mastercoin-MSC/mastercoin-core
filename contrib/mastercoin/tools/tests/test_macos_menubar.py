#!/usr/bin/env python3
"""Tests for the macOS menu bar companion (contrib/mastercoin/macos/).

Stdlib-only. The bundle-build test runs for real on macOS with swiftc
and is skipped cleanly on Linux CI.
"""

from __future__ import annotations

import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[4]
MACOS_DIR = REPO_ROOT / "contrib" / "mastercoin" / "macos"
SWIFT_SRC = MACOS_DIR / "MastercoinMenuBar.swift"
BUILD_SH = MACOS_DIR / "build_menubar.sh"


class MacOSMenuBarSourceTests(unittest.TestCase):
    def test_build_script_bash_syntax_and_help(self) -> None:
        proc = subprocess.run(
            ["bash", "-n", str(BUILD_SH)], capture_output=True, text=True, check=False
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        help_proc = subprocess.run(
            ["bash", str(BUILD_SH), "--help"], capture_output=True, text=True, check=False
        )
        self.assertEqual(help_proc.returncode, 0, help_proc.stdout + help_proc.stderr)
        self.assertIn("Usage:", help_proc.stdout)
        self.assertIn("--out", help_proc.stdout)

    def test_swift_loopback_only_invariants(self) -> None:
        swift = SWIFT_SRC.read_text(encoding="utf-8")
        build = BUILD_SH.read_text(encoding="utf-8")

        # Loopback-only probes for the three local services.
        self.assertIn("127.0.0.1", swift)
        for port in ("18700", "18900", "8080"):
            self.assertIn(port, swift)
        ip_literals = set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", swift))
        self.assertEqual(ip_literals, {"127.0.0.1"}, f"non-loopback IP literal: {ip_literals}")
        self.assertNotIn("0.0.0.0", swift)

        # Menu-bar-only presentation: accessory policy in Swift and
        # LSUIElement=true in the generated bundle (build script + Swift note).
        self.assertIn(".accessory", swift)
        self.assertIn("LSUIElement", swift)
        self.assertIn("LSUIElement", build)

        # Crisp template emblem + status bar presence.
        self.assertIn("isTemplate", swift)
        self.assertIn("NSStatusBar", swift)
        self.assertIn("circle.fill", swift)

        # Menu contract.
        for title in (
            "Mastercoin Status (Experimental)",
            "Shielded Pool",
            "Zero-Fee Batcher",
            "Desktop Bridge",
            "Refresh Now",
            "Open Mastercoin Wallet",
            "Open Logs Folder",
            "Quit Mastercoin Menu Bar",
        ):
            self.assertIn(title, swift)
        self.assertIn("/Applications/Mastercoin.app", swift)
        self.assertIn("mastercoin://", swift)
        self.assertIn("Library/Logs/Mastercoin", swift)

        # Auto-refresh every 15s + refresh on menu open, off the main thread.
        self.assertIn("15.0", swift)
        self.assertIn("menuWillOpen", swift)
        self.assertIn("NWConnection", swift)
        self.assertIn("DispatchQueue", swift)


class MacOSMenuBarBuildTests(unittest.TestCase):
    @unittest.skipUnless(
        sys.platform == "darwin" and shutil.which("swiftc"),
        "macOS swiftc required",
    )
    def test_builds_and_verifies_app_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                ["bash", str(BUILD_SH), "--out", tmp],
                capture_output=True,
                text=True,
                check=False,
                timeout=600,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

            app = Path(tmp) / "MastercoinMenuBar.app"
            exe = app / "Contents" / "MacOS" / "MastercoinMenuBar"
            plist_path = app / "Contents" / "Info.plist"
            self.assertTrue(app.is_dir(), f"missing bundle: {app}")
            self.assertTrue(exe.is_file() and exe.stat().st_mode & 0o111, "missing executable")
            self.assertTrue(plist_path.is_file(), "missing Info.plist")

            with plist_path.open("rb") as fh:
                plist = plistlib.load(fh)
            self.assertIs(plist.get("LSUIElement"), True)
            self.assertEqual(plist.get("CFBundleExecutable"), "MastercoinMenuBar")

            verify = subprocess.run(
                ["codesign", "--verify", "--deep", "--strict", str(app)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(verify.returncode, 0, verify.stdout + verify.stderr)


if __name__ == "__main__":
    unittest.main()
