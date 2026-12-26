import tempfile
import unittest
from pathlib import Path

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


if __name__ == "__main__":
    unittest.main()
