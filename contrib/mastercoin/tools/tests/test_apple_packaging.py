#!/usr/bin/env python3
"""Tests for Apple packaging: privacy manifest, LaunchAgent plist, bundle script, guide."""
import plistlib
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
PRIVACY = ROOT / "mobile/mastercoin_wallet/ios/Runner/PrivacyInfo.xcprivacy"
LAUNCH_AGENT = ROOT / "contrib/mastercoin/macos/org.mastercoin.desktop.plist"
BUNDLE = ROOT / "contrib/mastercoin/tools/bundle_macos_release.sh"
GUIDE = ROOT / "doc/mastercoin/APPLE-MACOS-IOS-GUIDE.md"


def load_plist(path):
    with path.open("rb") as fh:
        return plistlib.load(fh)


class TestPrivacyInfo(unittest.TestCase):
    def test_valid_plist_and_no_tracking(self):
        data = load_plist(PRIVACY)
        self.assertIs(data["NSPrivacyTracking"], False)
        self.assertEqual(data["NSPrivacyTrackingDomains"], [])
        self.assertEqual(data["NSPrivacyCollectedDataTypes"], [])

    def test_accessed_api_types(self):
        types = {e["NSPrivacyAccessedAPIType"]: e["NSPrivacyAccessedAPITypeReasons"]
                 for e in load_plist(PRIVACY)["NSPrivacyAccessedAPITypes"]}
        self.assertIn("NSPrivacyAccessedAPICategoryUserDefaults", types)
        self.assertIn("CA92.1", types["NSPrivacyAccessedAPICategoryUserDefaults"])
        self.assertIn("NSPrivacyAccessedAPICategoryFileTimestamp", types)
        self.assertTrue(types["NSPrivacyAccessedAPICategoryFileTimestamp"])

    @unittest.skipUnless(shutil.which("plutil"), "plutil is only available on macOS")
    def test_plutil_lint(self):
        self.assertEqual(subprocess.run(["plutil", "-lint", str(PRIVACY)]).returncode, 0)


class TestLaunchAgent(unittest.TestCase):
    def test_fields(self):
        data = load_plist(LAUNCH_AGENT)
        self.assertEqual(data["Label"], "org.mastercoin.desktop")
        self.assertIs(data["RunAtLoad"], True)
        self.assertIs(data["KeepAlive"], True)
        args = data["ProgramArguments"]
        self.assertTrue(any("127.0.0.1" in a for a in args), "must bind loopback")
        for key in ("StandardOutPath", "StandardErrorPath"):
            self.assertIn("Library/Logs/Mastercoin", data[key])

    @unittest.skipUnless(shutil.which("plutil"), "plutil is only available on macOS")
    def test_plutil_lint(self):
        self.assertEqual(subprocess.run(["plutil", "-lint", str(LAUNCH_AGENT)]).returncode, 0)


class TestBundleScript(unittest.TestCase):
    def run_script(self, *args):
        return subprocess.run(["bash", str(BUNDLE), *args], capture_output=True, text=True)

    def test_bash_n(self):
        self.assertEqual(subprocess.run(["bash", "-n", str(BUNDLE)]).returncode, 0)

    def test_flags_documented(self):
        text = BUNDLE.read_text()
        for needle in ("--sign-identity", "--notarize-profile", "--flutter-app",
                       "notarytool submit", "--wait", "stapler staple",
                       "--options runtime", "codesign"):
            self.assertIn(needle, text)

    def test_missing_values_rejected(self):
        for flag in ("--sign-identity", "--notarize-profile", "--flutter-app"):
            self.assertNotEqual(self.run_script(flag).returncode, 0)

    def test_notarize_requires_sign_identity(self):
        result = self.run_script("--notarize-profile", "some-profile")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--sign-identity", result.stderr)

    def test_flutter_app_validation(self):
        self.assertNotEqual(self.run_script("--flutter-app", "/nonexistent/Mastercoin.app").returncode, 0)
        self.assertNotEqual(self.run_script("--flutter-app", "/tmp").returncode, 0)

    def test_unknown_arg_rejected(self):
        self.assertNotEqual(self.run_script("--bogus-flag").returncode, 0)

    def test_help(self):
        result = self.run_script("--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn("--sign-identity", result.stdout + result.stderr)


class TestGuide(unittest.TestCase):
    def test_contents(self):
        text = GUIDE.read_text()
        for needle in ("notarytool", "stapler", "TestFlight", "Simulator",
                       "Face ID", "AVFoundation", "PrivacyInfo.xcprivacy",
                       "LaunchAgent", "experimental", "unaudited"):
            self.assertIn(needle, text)

    def test_doc_links(self):
        result = subprocess.run(
            [sys.executable, str(ROOT / "contrib/mastercoin/tools/check_doc_links.py")],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
