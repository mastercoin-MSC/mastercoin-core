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

    def test_zero_crates_io_rejects_inline_external_dep(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_clean_crates_dir(root)
            (root / "mastercoin-wire/Cargo.toml").write_text(
                '[package]\nname = "mastercoin-wire"\n[dependencies]\nserde = "1.0"\n',
                encoding="utf-8",
            )
            res = sv.check_zero_crates_io(root)
            self.assertFalse(res.ok)
            self.assertIn("mastercoin-wire:dependencies.serde", res.detail)

    def test_zero_crates_io_rejects_table_form_and_target_specific_deps(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_clean_crates_dir(root)
            (root / "mastercoin-wire/Cargo.toml").write_text(
                '[package]\nname = "mastercoin-wire"\n[dependencies.serde]\nversion = "1.0"\n',
                encoding="utf-8",
            )
            res = sv.check_zero_crates_io(root)
            self.assertFalse(res.ok)
            self.assertIn("mastercoin-wire:dependencies.serde", res.detail)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_clean_crates_dir(root)
            (root / "mastercoin-tx/Cargo.toml").write_text(
                '[package]\nname = "mastercoin-tx"\n[target.\'cfg(unix)\'.dependencies]\nlibc = "0.2"\n',
                encoding="utf-8",
            )
            res = sv.check_zero_crates_io(root)
            self.assertFalse(res.ok)
            self.assertIn("mastercoin-tx:target[cfg(unix)].dependencies.libc", res.detail)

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
