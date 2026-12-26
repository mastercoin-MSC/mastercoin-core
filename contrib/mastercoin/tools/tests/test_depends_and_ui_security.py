"""Regression tests for depends/ hash integrity, macOS release bundler, and standalone UI security."""

from __future__ import annotations

import glob
import os
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
DEPENDS_PKGS = ROOT / "depends" / "packages"
DEPENDS_PATCHES = ROOT / "depends" / "patches"
MACOS_BUNDLER = ROOT / "contrib" / "mastercoin" / "tools" / "bundle_macos_release.sh"
UI_DIR = ROOT / "contrib" / "mastercoin" / "ui"


class DependsIntegrityTests(unittest.TestCase):
    def test_all_depends_sha256_hashes_are_exact_64_hex_or_native_ref(self) -> None:
        mk_files = sorted(DEPENDS_PKGS.glob("*.mk"))
        self.assertGreater(len(mk_files), 20)
        checked = 0
        for mk in mk_files:
            text = mk.read_text(encoding="utf-8")
            for lineno, line in enumerate(text.splitlines(), 1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                m = re.match(r"^\s*([^=]+sha256_hash\S*)\s*[:+?]?=\s*(\S*)\s*$", line)
                if not m:
                    continue
                checked += 1
                var, val = m.group(1).strip(), m.group(2).strip()
                if val.startswith("$(native_") and val.endswith("_sha256_hash)"):
                    native_pkg = f"native_{mk.stem}.mk"
                    self.assertTrue(
                        (DEPENDS_PKGS / native_pkg).is_file(),
                        f"{mk}:{lineno} references {val} but {native_pkg} is missing",
                    )
                else:
                    self.assertRegex(
                        val,
                        r"^[0-9a-fA-F]{64}$",
                        f"{mk}:{lineno} {var} is not a 64-char hex SHA-256 hash: {val!r}",
                    )
        self.assertGreaterEqual(checked, 30)

    def test_no_missing_depends_patches_or_cleartext_download_paths(self) -> None:
        for mk in sorted(DEPENDS_PKGS.glob("*.mk")):
            pkg = mk.stem
            text = mk.read_text(encoding="utf-8")
            unfolded = re.sub(r"\\\n", " ", text)
            for m in re.finditer(r"^\s*\$\(package\)_patches\s*[:+]?=\s*(.+)$", unfolded, re.M):
                for tok in m.group(1).split():
                    if tok.startswith("$") or not tok.strip():
                        continue
                    patch_path = DEPENDS_PATCHES / pkg / tok
                    self.assertTrue(
                        patch_path.is_file(),
                        f"{mk} references missing patch file {patch_path}",
                    )
            for lineno, line in enumerate(text.splitlines(), 1):
                if "_download_path" in line and not line.strip().startswith("#"):
                    self.assertNotIn(
                        "http://",
                        line,
                        f"{mk}:{lineno} uses cleartext http:// download path",
                    )


class MacOsReleaseBundlerTests(unittest.TestCase):
    def test_bash_syntax_and_security_invariants(self) -> None:
        res = subprocess.run(["bash", "-n", str(MACOS_BUNDLER)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        src = MACOS_BUNDLER.read_text(encoding="utf-8")
        self.assertIn("set -euo pipefail", src)
        self.assertIn("rm -rf Mastercoin-Qt.app", src)
        self.assertIn('codesign --verify --strict "${dylib}"', src)

    def test_rejects_path_traversal_tag_and_arch(self) -> None:
        for bad_args in (
            ["--tag", "../evil"],
            ["--tag", "v1/2"],
            ["--tag"],
            ["--arch", "../x86"],
            ["--arch"],
            ["--out-dir", ""],
        ):
            res = subprocess.run(
                ["bash", str(MACOS_BUNDLER), *bad_args],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0, f"expected failure for {bad_args}")


class StandaloneUiSecurityTests(unittest.TestCase):
    def test_index_html_has_strict_csp_and_no_token_autocomplete(self) -> None:
        html = (UI_DIR / "index.html").read_text(encoding="utf-8")
        self.assertIn('http-equiv="Content-Security-Policy"', html)
        self.assertIn("script-src 'self'", html)
        self.assertIn("object-src 'none'", html)
        self.assertIn("connect-src 'self' http://127.0.0.1:* http://localhost:* http://[::1]:*", html)
        self.assertIn('id="sh-wallet-token"', html)
        self.assertIn('autocomplete="off"', html)

    def test_app_js_zero_xss_sinks_zero_parsefloat_and_strict_loopback(self) -> None:
        app_js = (UI_DIR / "app.js").read_text(encoding="utf-8")
        for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "localStorage", "sessionStorage", "parseFloat("):
            self.assertNotIn(forbidden, app_js, f"forbidden sink/pattern {forbidden!r} found in contrib/mastercoin/ui/app.js")
        self.assertIn("validateLoopbackWalletUrl", app_js)
        self.assertIn("/^[0-9a-fA-F]{64}$/", app_js)

        if subprocess.run(["which", "node"], capture_output=True).returncode == 0:
            chk = subprocess.run(["node", "--check", str(UI_DIR / "app.js")], capture_output=True, text=True)
            self.assertEqual(chk.returncode, 0, chk.stderr)


if __name__ == "__main__":
    unittest.main()
