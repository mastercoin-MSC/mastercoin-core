#!/usr/bin/env python3
"""Unit tests for contrib/mastercoin/tools/audit_codebase_cohesion.py."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = TOOLS_DIR.parents[2]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import audit_codebase_cohesion as acc  # type: ignore[import-not-found]


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


class AuditCodebaseCohesionTests(unittest.TestCase):
    def test_full_audit_passes_on_live_repo(self) -> None:
        checks = acc.run_audit(REPO_ROOT, include_subtools=True)
        self.assertGreaterEqual(len(checks), 7)
        for check in checks:
            self.assertTrue(check.ok, f"{check.name} failed: {check.detail} {check.findings}")

    def test_cli_json_output_exits_zero_on_repo(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(TOOLS_DIR / "audit_codebase_cohesion.py"), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["ok"])
        names = {c["name"] for c in data["checks"]}
        self.assertIn("workspace_crate_inventory", names)
        self.assertIn("ui_static_security_hygiene", names)
        self.assertIn("shielded_mirror_parity", names)

    def test_rejects_external_dep_in_zero_dep_crate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root / "rust/Cargo.toml",
                '[workspace]\nmembers = ["crates/mastercoin-demo"]\n[workspace.package]\nlicense = "MIT"\nedition = "2021"\n',
            )
            _write(
                root / "rust/crates/mastercoin-demo/Cargo.toml",
                '[package]\nname = "mastercoin-demo"\nversion = "0.1.0"\nedition.workspace = true\nlicense.workspace = true\n\n[dependencies]\nserde = "1.0"\n',
            )
            res = acc.check_workspace_crates(root)
            self.assertFalse(res.ok)
            self.assertTrue(any("external crates.io dependency forbidden: serde" in f for f in res.findings))

    def test_rejects_plonky3_boundary_leak_into_zero_dep_crate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root / "rust/Cargo.toml",
                '[workspace]\nmembers = ["crates/mastercoin-demo", "crates/mastercoin-stark"]\n[workspace.package]\nlicense = "MIT"\nedition = "2021"\n',
            )
            _write(
                root / "rust/crates/mastercoin-stark/Cargo.toml",
                '[package]\nname = "mastercoin-stark"\nversion = "0.1.0"\nedition = "2021"\nlicense = "MIT"\n',
            )
            _write(
                root / "rust/crates/mastercoin-demo/Cargo.toml",
                '[package]\nname = "mastercoin-demo"\nversion = "0.1.0"\nedition = "2021"\nlicense = "MIT"\n\n[dependencies]\nmastercoin-stark = { path = "../mastercoin-stark" }\n',
            )
            res = acc.check_workspace_crates(root)
            self.assertFalse(res.ok)
            self.assertTrue(any("Plonky3 boundary crate" in f for f in res.findings))

    def test_rejects_orphaned_crate_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root / "rust/Cargo.toml",
                '[workspace]\nmembers = ["crates/mastercoin-a"]\n[workspace.package]\nlicense = "MIT"\nedition = "2021"\n',
            )
            _write(
                root / "rust/crates/mastercoin-a/Cargo.toml",
                '[package]\nname = "mastercoin-a"\nversion = "0.1.0"\nedition = "2021"\nlicense = "MIT"\n',
            )
            _write(
                root / "rust/crates/mastercoin-orphan/Cargo.toml",
                '[package]\nname = "mastercoin-orphan"\nversion = "0.1.0"\nedition = "2021"\nlicense = "MIT"\n',
            )
            res = acc.check_workspace_crates(root)
            self.assertFalse(res.ok)
            self.assertTrue(any("orphaned crate" in f for f in res.findings))

    def test_ui_hygiene_catches_xss_inline_script_and_localstorage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in acc.UI_AUDIT_DIRS:
                _write(
                    root / rel / "index.html",
                    '<!doctype html><meta http-equiv="Content-Security-Policy" content="default-src \'self\'">',
                )
            _write(root / "web/mastercoin-wallet/bad.js", "el.innerHTML = x; localStorage.setItem('seed', '123');")
            _write(root / "contrib/mastercoin/ui/index.html", '<button onclick="boom()">x</button><script>alert(1)</script>')
            res = acc.check_ui_static_hygiene(root)
            self.assertFalse(res.ok)
            joined = "\n".join(res.findings)
            self.assertIn("innerHTML", joined)
            self.assertIn("localStorage", joined)
            self.assertIn("inline <script>", joined)
            self.assertIn("inline HTML on* event handler", joined)
            self.assertIn("missing Content-Security-Policy", joined)

    def test_classifies_rustcrypto_custody_honestly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root / "rust/Cargo.toml",
                '[workspace]\nmembers = [\n'
                '  "crates/mastercoin-pure",\n'
                '  "crates/mastercoin-shielded",\n'
                '  "crates/mastercoin-dependent",\n'
                '  "crates/mastercoin-stark",\n'
                '  "crates/mastercoin-ledger-core",\n'
                ']\n[workspace.package]\nlicense = "MIT"\nedition = "2021"\n',
            )
            _write(
                root / "rust/crates/mastercoin-pure/Cargo.toml",
                '[package]\nname = "mastercoin-pure"\nversion = "0.1.0"\nedition = "2021"\nlicense = "MIT"\n',
            )
            _write(
                root / "rust/crates/mastercoin-shielded/Cargo.toml",
                '[package]\nname = "mastercoin-shielded"\nversion = "0.1.0"\nedition = "2021"\nlicense = "MIT"\n\n'
                '[dependencies]\nchacha20poly1305 = "=0.11.0"\nargon2 = "=0.6.0"\n',
            )
            _write(
                root / "rust/crates/mastercoin-dependent/Cargo.toml",
                '[package]\nname = "mastercoin-dependent"\nversion = "0.1.0"\nedition = "2021"\nlicense = "MIT"\n\n'
                '[dependencies]\nmastercoin-shielded = { path = "../mastercoin-shielded" }\n',
            )
            _write(
                root / "rust/crates/mastercoin-stark/Cargo.toml",
                '[package]\nname = "mastercoin-stark"\nversion = "0.1.0"\nedition = "2021"\nlicense = "MIT"\n\n'
                '[dependencies]\np3-baby-bear = "0.2"\n',
            )
            _write(
                root / "rust/crates/mastercoin-ledger-core/Cargo.toml",
                '[package]\nname = "mastercoin-ledger-core"\nversion = "0.1.0"\nedition = "2021"\nlicense = "MIT"\n',
            )
            res = acc.check_workspace_crates(root)
            self.assertTrue(res.ok, res.findings)
            self.assertIn("1 pure-std zero-crates.io", res.detail)
            self.assertIn("1 direct RustCrypto-custody", res.detail)
            self.assertIn("1 transitive RustCrypto-custody", res.detail)
            self.assertIn("2 Plonky3-boundary [1 with external deps, 1 currently zero-dep]", res.detail)

    def test_rejects_custody_crate_outside_mastercoin_shielded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root / "rust/Cargo.toml",
                '[workspace]\nmembers = ["crates/mastercoin-other"]\n[workspace.package]\nlicense = "MIT"\nedition = "2021"\n',
            )
            _write(
                root / "rust/crates/mastercoin-other/Cargo.toml",
                '[package]\nname = "mastercoin-other"\nversion = "0.1.0"\nedition = "2021"\nlicense = "MIT"\n\n'
                '[dependencies]\nchacha20poly1305 = "=0.11.0"\n',
            )
            res = acc.check_workspace_crates(root)
            self.assertFalse(res.ok)
            self.assertNotIn("1 pure-std zero-crates.io", res.detail)
            self.assertTrue(
                any("external crates.io dependency forbidden: chacha20poly1305" in f for f in res.findings)
            )


if __name__ == "__main__":
    unittest.main()
