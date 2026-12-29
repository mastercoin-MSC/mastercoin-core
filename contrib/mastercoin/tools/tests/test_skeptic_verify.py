import tempfile
import unittest
from pathlib import Path
from unittest import mock

from contrib.mastercoin.tools import skeptic_verify as sv


def _make_clean_crates_dir(root: Path) -> None:
    for name in sv.CORE_ZERO_DEP_CRATES:
        cdir = root / name
        cdir.mkdir(parents=True)
        (cdir / "Cargo.toml").write_text(
            f'[package]\nname = "{name}"\n[dependencies]\n',
            encoding="utf-8",
        )


class TestSkepticVerify(unittest.TestCase):
    def test_zero_crates_io_passes_on_repo(self) -> None:
        res = sv.check_zero_crates_io()
        self.assertTrue(res.ok, res.detail)
        # Also verify the Python <3.11 stdlib fallback parser directly on the real repo.
        res_fb = sv.check_zero_crates_io(parser=sv._parse_toml_fallback)
        self.assertTrue(res_fb.ok, res_fb.detail)

    def test_zero_crates_io_rejects_inline_external_dep(self) -> None:
        for parser in (sv._parse_toml, sv._parse_toml_fallback):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                _make_clean_crates_dir(root)
                (root / "mastercoin-wire/Cargo.toml").write_text(
                    '[package]\nname = "mastercoin-wire"\n[dependencies]\nserde = "1.0"\n',
                    encoding="utf-8",
                )
                res = sv.check_zero_crates_io(root, parser=parser)
                self.assertFalse(res.ok)
                self.assertIn("mastercoin-wire:dependencies.serde", res.detail)

    def test_zero_crates_io_rejects_table_form_and_target_specific_deps(self) -> None:
        cases = [
            (
                "mastercoin-wire",
                '[package]\nname = "mastercoin-wire"\n[dependencies.serde]\nversion = "1.0"\n',
                "mastercoin-wire:dependencies.serde",
            ),
            (
                "mastercoin-tx",
                '[package]\nname = "mastercoin-tx"\n[target.\'cfg(unix)\'.dependencies]\nlibc = "0.2"\n',
                "mastercoin-tx:target[cfg(unix)].dependencies.libc",
            ),
            (
                "mastercoin-tx",
                '[package]\nname = "mastercoin-tx"\n[target.\'cfg(unix)\'.dependencies.libc]\nversion = "0.2"\n',
                "mastercoin-tx:target[cfg(unix)].dependencies.libc",
            ),
            (
                "mastercoin-mcp",
                '[package]\nname = "mastercoin-mcp"\n[dev-dependencies.tokio]\nversion = "1"\n',
                "mastercoin-mcp:dev-dependencies.tokio",
            ),
            (
                "mastercoin-wire",
                '[package]\nname = "mastercoin-wire"\n[build-dependencies]\ncc = "1.0"\n',
                "mastercoin-wire:build-dependencies.cc",
            ),
        ]
        for parser in (sv._parse_toml, sv._parse_toml_fallback):
            for crate, body, expected in cases:
                with tempfile.TemporaryDirectory() as td:
                    root = Path(td)
                    _make_clean_crates_dir(root)
                    (root / crate / "Cargo.toml").write_text(body, encoding="utf-8")
                    res = sv.check_zero_crates_io(root, parser=parser)
                    self.assertFalse(res.ok, f"expected failure for {expected}")
                    self.assertIn(expected, res.detail)

    def test_zero_crates_io_rejects_path_escape_to_non_core_crate(self) -> None:
        for parser in (sv._parse_toml, sv._parse_toml_fallback):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                _make_clean_crates_dir(root)
                (root / "mastercoin-stark").mkdir()
                (root / "mastercoin-wire/Cargo.toml").write_text(
                    '[package]\nname = "mastercoin-wire"\n'
                    '[dependencies]\n'
                    'mastercoin-stark = { path = "../mastercoin-stark" }\n',
                    encoding="utf-8",
                )
                res = sv.check_zero_crates_io(root, parser=parser)
                self.assertFalse(res.ok)
                self.assertIn("mastercoin-wire:dependencies.mastercoin-stark", res.detail)

    def test_zero_crates_io_rejects_workspace_and_git_deps(self) -> None:
        cases = [
            'serde = { workspace = true }\n',
            'foo = { git = "https://example.com/foo.git" }\n',
            'mastercoin-wire = { path = "../mastercoin-wire", version = "0.1" }\n',
        ]
        for parser in (sv._parse_toml, sv._parse_toml_fallback):
            for dep_line in cases:
                with tempfile.TemporaryDirectory() as td:
                    root = Path(td)
                    _make_clean_crates_dir(root)
                    (root / "mastercoin-tx/Cargo.toml").write_text(
                        f'[package]\nname = "mastercoin-tx"\n[dependencies]\n{dep_line}',
                        encoding="utf-8",
                    )
                    res = sv.check_zero_crates_io(root, parser=parser)
                    self.assertFalse(res.ok, f"expected failure for {dep_line.strip()}")

    def test_guix_manifest_passes_on_repo(self) -> None:
        res = sv.check_guix_manifest()
        self.assertTrue(res.ok, res.detail)

    def test_guix_manifest_rejects_malformed_hash(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "SHA256SUMS"
            p.write_text("not-a-hash  foo.tar.gz\n", encoding="utf-8")
            res = sv.check_guix_manifest(p)
            self.assertFalse(res.ok)

    def test_shielded_mirror_passes_and_reports_script_output(self) -> None:
        res = sv.check_shielded_mirror()
        self.assertTrue(res.ok, res.detail)
        self.assertIn("mirrored shielded modules", res.detail)


class TestEscapedTomlKeys(unittest.TestCase):
    """Fix 1: the <3.11 fallback parser must decode TOML basic-string escapes
    in quoted keys exactly like tomllib, and fail closed on malformed escapes.
    Regression: ["dep\\u0065ndencies"] used to decode to "depu0065ndencies",
    so the section was never audited and external deps passed silently."""

    def test_key_path_decodes_unicode_escapes(self) -> None:
        self.assertEqual(sv._parse_toml_key_path(r'"dep\u0065ndencies"'), ["dependencies"])
        self.assertEqual(sv._parse_toml_key_path(r'"a\U0001F600b"'), ["a\U0001F600b"])
        self.assertEqual(sv._parse_toml_key_path(r'"a\tb"'), ["a\tb"])
        self.assertEqual(sv._parse_toml_key_path(r'"a\"b"'), ['a"b'])

    def test_key_path_rejects_malformed_escapes(self) -> None:
        for raw in (r'"dep\u00zz"', r'"dep\u041"', r'"a\qb"', r'"a\U00110000"', '"a\\'):
            with self.assertRaises(ValueError, msg=raw):
                sv._parse_toml_key_path(raw)

    def test_fallback_parser_parity_with_tomllib_on_escaped_keys(self) -> None:
        if sv.tomllib is None:
            self.skipTest("tomllib unavailable on this interpreter")
        docs = [
            '["dep\\u0065ndencies"]\nserde = "1.0"\n',
            '[dependencies]\n"ser\\u0064e" = "1.0"\n',
            '["\\U0001F600"]\nx = "1"\n',
        ]
        for doc in docs:
            self.assertEqual(sv._parse_toml_fallback(doc), sv.tomllib.loads(doc), doc)

    def test_fallback_flags_external_dep_under_escaped_section(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_clean_crates_dir(root)
            (root / "mastercoin-wire/Cargo.toml").write_text(
                '[package]\nname = "mastercoin-wire"\n["dep\\u0065ndencies"]\nserde = "1.0"\n',
                encoding="utf-8",
            )
            res = sv.check_zero_crates_io(root, parser=sv._parse_toml_fallback)
            self.assertFalse(res.ok)
            self.assertIn("mastercoin-wire:dependencies.serde", res.detail)

    def test_fallback_fails_closed_on_malformed_escape_in_cargo_toml(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_clean_crates_dir(root)
            (root / "mastercoin-wire/Cargo.toml").write_text(
                '[package]\nname = "mastercoin-wire"\n["dep\\u00zzndencies"]\nserde = "1.0"\n',
                encoding="utf-8",
            )
            res = sv.check_zero_crates_io(root, parser=sv._parse_toml_fallback)
            self.assertFalse(res.ok)
            self.assertIn("invalid TOML", res.detail)


class TestGuixDuplicates(unittest.TestCase):
    """Fix 3: duplicate manifest lines / artifact filenames must be rejected."""

    def _write_manifest(self, root: Path, lines: list) -> Path:
        p = root / "SHA256SUMS"
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return p

    def test_duplicate_filename_rejected_at_expected_count(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lines = [f"{i:064x}  artifact-{i}.tar.gz" for i in range(12)]
            lines.append(f"{99:064x}  artifact-0.tar.gz")  # 13 lines, one filename twice
            res = sv.check_guix_manifest(self._write_manifest(Path(td), lines))
            self.assertFalse(res.ok)
            self.assertIn("duplicate", res.detail)

    def test_exact_duplicate_line_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lines = [f"{i:064x}  artifact-{i}.tar.gz" for i in range(12)]
            lines.append(lines[3])
            res = sv.check_guix_manifest(self._write_manifest(Path(td), lines))
            self.assertFalse(res.ok)
            self.assertIn("duplicate", res.detail)


class TestRustCoreTestsMissingCargo(unittest.TestCase):
    """Fix 2: a missing cargo must be a clean FAIL result, not a traceback."""

    def test_missing_cargo_returns_clean_fail(self) -> None:
        with mock.patch.object(sv.shutil, "which", return_value=None):
            res = sv.check_rust_core_tests()
        self.assertFalse(res.ok)
        self.assertIn("cargo not found", res.detail)

    def test_vanishing_cargo_returns_clean_fail(self) -> None:
        with mock.patch.object(sv.shutil, "which", return_value="/nonexistent/cargo"):
            with mock.patch.object(
                sv.subprocess, "run", side_effect=FileNotFoundError("no cargo")
            ):
                res = sv.check_rust_core_tests()
        self.assertFalse(res.ok)
        self.assertIn("could not execute cargo", res.detail)


class TestVerifiedTodayGating(unittest.TestCase):
    """Fix 4: 'Verified Today' claims print only when this run's checks back them."""

    def _res(self, name: str, ok: bool) -> sv.CheckResult:
        return sv.CheckResult(name, ok, "x")

    def test_claims_appear_only_with_passing_backing_check(self) -> None:
        results = [
            self._res("zero_crates_io_core", True),
            self._res("guix_manifest", True),
            self._res("signet_qsb_tx_65", True),
        ]
        verified = sv.verified_today_for(results)
        self.assertTrue(any("Guix" in c for c in verified))
        self.assertTrue(any("Zero external crates.io" in c for c in verified))
        self.assertTrue(any("QSB" in c for c in verified))
        # Claims with no backing check in this tool are never auto-verified.
        self.assertFalse(any("atomic swap" in c for c in verified))
        self.assertFalse(any("replay" in c for c in verified))

    def test_failed_or_absent_check_unverifies_its_claim(self) -> None:
        results = [self._res("zero_crates_io_core", True), self._res("guix_manifest", False)]
        verified = sv.verified_today_for(results)
        self.assertFalse(any("Guix" in c for c in verified))
        # No --online run => the QSB claim is not verified by this run.
        self.assertFalse(any("QSB" in c for c in verified))
        unverified = sv.unverified_claims_for(results)
        self.assertTrue(any("Guix" in c for c in unverified))

    def test_zero_dep_claim_states_actual_crate_count(self) -> None:
        claim = next(c for c in sv.HONEST_STATUS["verified_today"] if "Zero external" in c)
        self.assertIn(f"all {len(sv.CORE_ZERO_DEP_CRATES)} core", claim)
        self.assertEqual(len(sv.CORE_ZERO_DEP_CRATES), 18)


if __name__ == "__main__":
    unittest.main()
