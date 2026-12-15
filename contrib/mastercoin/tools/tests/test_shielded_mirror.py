"""Unit tests for check_shielded_mirror.py on a synthetic tree."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_shielded_mirror as mirror  # noqa: E402


class MirrorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.poc = self.root / mirror.POC_DIR
        self.shielded = self.root / mirror.SHIELDED_DIR
        self.poc.mkdir(parents=True)
        self.shielded.mkdir(parents=True)

    def tearDown(self):
        self.tmp.cleanup()

    def write_all(self, content=b"shared"):
        for name in mirror.MIRRORED:
            (self.poc / name).write_bytes(content)
            (self.shielded / name).write_bytes(content)

    def test_all_matching_passes(self):
        self.write_all()
        self.assertEqual(mirror.compare(self.root), [])
        self.assertEqual(mirror.main(["--repo-root", str(self.root)]), 0)

    def test_a_drifted_file_is_reported(self):
        self.write_all()
        (self.shielded / "secp256k1.rs").write_bytes(b"drifted")
        self.assertEqual(mirror.compare(self.root), [("secp256k1.rs", "differs")])
        self.assertEqual(mirror.main(["--repo-root", str(self.root)]), 1)

    def test_a_missing_file_is_reported(self):
        self.write_all()
        (self.poc / "wal.rs").unlink()
        problems = mirror.compare(self.root)
        self.assertEqual(len(problems), 1)
        self.assertEqual(problems[0][0], "wal.rs")
        self.assertIn("missing", problems[0][1])

    def test_only_the_shared_names_are_checked(self):
        self.write_all()
        (self.poc / "not_shared.rs").write_bytes(b"one")
        (self.shielded / "not_shared.rs").write_bytes(b"two")
        self.assertEqual(mirror.compare(self.root), [])


if __name__ == "__main__":
    unittest.main()
