"""Regression tests verifying SECURITY.md release & security GPG key alignment."""

from pathlib import Path
import shutil
import subprocess
import unittest


REPO_ROOT = Path(__file__).resolve().parents[4]
SECURITY_MD = REPO_ROOT / "SECURITY.md"
PGP_UPDATES_ASC = REPO_ROOT / "web" / "mastercoin-org" / "public" / "pgp-updates.asc"

PRIMARY_FPR = "1507 464E 0565 3535 9A5A B43F 3A9B F5AC 2D33 12B6"
PRIMARY_FPR_COMPACT = PRIMARY_FPR.replace(" ", "")
PRIMARY_UID = "Antony Vo <antonyvo@mastercoin.org>"

SECONDARY_FPR = "5E2B CEFB ED00 B4FE 2F58 0628 11C9 6EA5 94D5 694D"
SECONDARY_FPR_COMPACT = SECONDARY_FPR.replace(" ", "")
SECONDARY_UID = "Antony Vo <security@antonyvo.com>"


class TestSecurityGpgKey(unittest.TestCase):
    def setUp(self) -> None:
        self.security_text = SECURITY_MD.read_text(encoding="utf-8")
        self.updates_asc_block = PGP_UPDATES_ASC.read_text(encoding="utf-8").strip()

    def test_contains_exact_primary_armored_key_block(self) -> None:
        self.assertTrue(
            self.updates_asc_block.startswith("-----BEGIN PGP PUBLIC KEY BLOCK-----")
        )
        self.assertTrue(
            self.updates_asc_block.endswith("-----END PGP PUBLIC KEY BLOCK-----")
        )
        self.assertIn(self.updates_asc_block, self.security_text)

    def test_contains_primary_and_preserved_secondary_fingerprints(self) -> None:
        self.assertIn(PRIMARY_FPR, self.security_text)
        self.assertIn(PRIMARY_UID, self.security_text)
        self.assertIn(SECONDARY_FPR, self.security_text)
        self.assertIn(SECONDARY_UID, self.security_text)
        self.assertLess(
            self.security_text.index(PRIMARY_FPR),
            self.security_text.index(SECONDARY_FPR),
            "Primary active release-signing key must appear before secondary key",
        )

    def test_gpg_parses_both_keys_from_security_md(self) -> None:
        if shutil.which("gpg") is None:
            self.skipTest("gpg executable not available on PATH")
        proc = subprocess.run(
            ["gpg", "--show-keys", "--with-colons", "--with-fingerprint", str(SECURITY_MD)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        fprs = [
            line.split(":")[9]
            for line in proc.stdout.splitlines()
            if line.startswith("fpr:")
        ]
        self.assertIn(PRIMARY_FPR_COMPACT, fprs)
        self.assertIn(SECONDARY_FPR_COMPACT, fprs)
        self.assertEqual(fprs[0], PRIMARY_FPR_COMPACT)


if __name__ == "__main__":
    unittest.main()
