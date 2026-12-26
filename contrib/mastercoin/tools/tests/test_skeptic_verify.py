import tempfile
import unittest
from pathlib import Path

from contrib.mastercoin.tools import skeptic_verify as sv


class TestSkepticVerify(unittest.TestCase):
    def test_zero_crates_io_passes_on_repo_lockfile(self) -> None:
        res = sv.check_zero_crates_io()
        self.assertTrue(res.ok, res.detail)

    def test_zero_crates_io_rejects_external_dep_in_core_crate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for name in sv.CORE_ZERO_DEP_CRATES:
                cdir = root / name
                cdir.mkdir(parents=True)
                body = '[package]\nname = "' + name + '"\n[dependencies]\n'
                if name == "mastercoin-wire":
                    body += 'serde = "1.0"\n'
                (cdir / "Cargo.toml").write_text(body, encoding="utf-8")
            res = sv.check_zero_crates_io(root)
            self.assertFalse(res.ok)
            self.assertIn("mastercoin-wire:serde", res.detail)

    def test_guix_manifest_passes_on_repo(self) -> None:
        res = sv.check_guix_manifest()
        self.assertTrue(res.ok, res.detail)

    def test_guix_manifest_rejects_malformed_hash(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "SHA256SUMS"
            p.write_text("not-a-hash  foo.tar.gz\n", encoding="utf-8")
            res = sv.check_guix_manifest(p)
            self.assertFalse(res.ok)

    def test_shielded_mirror_passes(self) -> None:
        res = sv.check_shielded_mirror()
        self.assertTrue(res.ok, res.detail)


if __name__ == "__main__":
    unittest.main()
