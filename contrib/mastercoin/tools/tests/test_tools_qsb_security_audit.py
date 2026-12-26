"""Adversarial security regression tests for release verification, activation manifests, and QSB tooling."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import stat
import sys
import tarfile
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parents[1]
QSB_DIR = Path(__file__).resolve().parents[2] / "qsb"
for p in (str(TOOLS_DIR), str(QSB_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import activation_approval_manifest as aam  # noqa: E402
import qsb_cloud_gpu as qcg  # noqa: E402
import verify_release_artifacts as vra  # noqa: E402
from tests.test_verify_release_artifacts import (  # noqa: E402
    FAKE_ASC,
    VERSION,
    _bin_bytes,
    make_release_dir,
)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class TestReleaseVerifierSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name) / "release"
        self.dir.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_rel_sec1_tar_rejects_non_alias_symlink_hardlink_and_duplicate_member(self) -> None:
        # 1. Non-alias symlink (e.g. README.md -> /etc/passwd) rejected
        bundle = self.dir / f"mastercoin-core-{VERSION}-x86_64-linux-gnu.tar.gz"
        prefix = f"mastercoin-core-{VERSION}-x86_64-linux-gnu"
        with tarfile.open(bundle, "w:gz") as tf:
            for name in vra.expected_bins("linux"):
                data = _bin_bytes(name)
                ti = tarfile.TarInfo(f"{prefix}/bin/{name}")
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            for alias, primary in vra.ALIASES:
                ti = tarfile.TarInfo(f"{prefix}/bin/{alias}")
                ti.type = tarfile.SYMTYPE
                ti.linkname = primary
                tf.addfile(ti)
            # Malicious non-alias symlink
            sym = tarfile.TarInfo(f"{prefix}/README.md")
            sym.type = tarfile.SYMTYPE
            sym.linkname = "/etc/passwd"
            tf.addfile(sym)
            for doc in ("COPYING", "SECURITY.md"):
                data = f"{doc}\n".encode()
                ti = tarfile.TarInfo(f"{prefix}/{doc}")
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))

        rep = vra.Report()
        vra.check_tar_contents(bundle, "linux", rep)
        self.assertFalse(rep.ok)
        self.assertTrue(any("disallowed non-alias symlink" in e for e in rep.errors), rep.errors)

        # 2. Hardlink rejected even for an alias
        with tarfile.open(bundle, "w:gz") as tf:
            ti = tarfile.TarInfo(f"{prefix}/bin/mastercoind")
            ti.type = tarfile.LNKTYPE
            ti.linkname = f"{prefix}/bin/omnicored"
            tf.addfile(ti)
        rep2 = vra.Report()
        vra.check_tar_contents(bundle, "linux", rep2)
        self.assertFalse(rep2.ok)
        self.assertTrue(any("disallowed hardlink" in e for e in rep2.errors), rep2.errors)

        # 3. Duplicate member shadowing rejected
        with tarfile.open(bundle, "w:gz") as tf:
            for payload in (b"good", b"evil"):
                ti = tarfile.TarInfo(f"{prefix}/bin/omnicored")
                ti.size = len(payload)
                tf.addfile(ti, io.BytesIO(payload))
        rep3 = vra.Report()
        vra.check_tar_contents(bundle, "linux", rep3)
        self.assertFalse(rep3.ok)
        self.assertTrue(any("duplicate member" in e for e in rep3.errors), rep3.errors)

    def test_rel_sec2_zip_rejects_backslash_traversal_symlinks_and_duplicate_members(self) -> None:
        zpath = self.dir / f"mastercoin-core-{VERSION}-win64.zip"
        prefix = f"mastercoin-core-{VERSION}-win64"
        with zipfile.ZipFile(zpath, "w") as zf:
            # Backslash traversal
            zf.writestr(f"{prefix}/bin\\..\\..\\evil.exe", b"evil")
            # Duplicate member
            zf.writestr(f"{prefix}/README.md", b"first")
            zf.writestr(f"{prefix}/README.md", b"second")
            # Embedded Unix symlink in zip
            zi = zipfile.ZipInfo(f"{prefix}/COPYING")
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(zi, b"/etc/passwd")

        rep = vra.Report()
        vra.check_zip_contents(zpath, "windows", rep)
        self.assertFalse(rep.ok)
        self.assertTrue(any("unsafe member" in e for e in rep.errors), rep.errors)
        self.assertTrue(any("duplicate member" in e for e in rep.errors), rep.errors)
        self.assertTrue(any("disallowed zip symlink" in e for e in rep.errors), rep.errors)

    def test_rel_sec3_per_bundle_sha256_rejects_foreign_entry(self) -> None:
        names = make_release_dir(self.dir, platforms=("linux",))
        bundle_name = names[0]
        # Replace per-bundle .sha256 with a foreign filename entry
        (self.dir / f"{bundle_name}.sha256").write_text(
            f"{'0' * 64}  foreign.tar.gz\n", encoding="utf-8"
        )
        rep = vra.verify(self.dir, platform="linux")
        self.assertFalse(rep.ok)
        self.assertTrue(any("must list only" in e for e in rep.errors), rep.errors)


class TestActivationManifestSecurity(unittest.TestCase):
    def test_rel_sec4_rejects_duplicate_json_keys_and_nonstandard_constants(self) -> None:
        dup_json = '{"network":"regtest","network":"mainnet"}'
        with self.assertRaises(aam.ManifestValidationError) as ctx:
            aam.parse_manifest_json(dup_json)
        self.assertIn("duplicate JSON key", str(ctx.exception))

        nan_json = '{"activation_block": NaN}'
        with self.assertRaises(aam.ManifestValidationError) as ctx2:
            aam.parse_manifest_json(nan_json)
        self.assertIn("non-standard JSON constant", str(ctx2.exception))


class TestQsbCloudGpuSecurity(unittest.TestCase):
    def test_qsb_sec1_decode_bundle_token_blocks_zlib_zip_bomb(self) -> None:
        # 10 MiB of zeros compresses to ~10 KiB, exceeding MAX_BUNDLE_JSON_BYTES (4 MiB)
        bomb = b"\x00" * (10 * 1024 * 1024)
        token = "QSB1:" + base64.urlsafe_b64encode(zlib.compress(bomb, level=9)).decode("ascii")
        self.assertLess(len(token), 30_000)
        with self.assertRaises(ValueError) as ctx:
            qcg.decode_bundle_token(token)
        self.assertIn("safety cap", str(ctx.exception))

    def test_qsb_sec2_audit_public_bundle_rejects_camelcase_and_hyphen_secrets(self) -> None:
        base = {
            "funding_txid": "a" * 64,
            "funding_vout": 0,
            "dest_address": "bcrt1qtest",
            "pin_sig": "300602010102010101",
            "sig_r1": "300602010102010101",
            "sig_r2": "300602010102010101",
            "txin0_preimage_hex": "00",
        }
        ok, errs = qcg.audit_public_bundle(base)
        self.assertTrue(ok, errs)

        for evil_key in ("privateKey", "private-key", "horsSk", "spend-sk", "apiKey"):
            bad = dict(base)
            bad[evil_key] = "deadbeef"
            ok_bad, errs_bad = qcg.audit_public_bundle(bad)
            self.assertFalse(ok_bad, f"expected {evil_key!r} to be refused")
            self.assertTrue(any("REFUSED" in e for e in errs_bad), errs_bad)

    def test_qsb_sec4_fleet_server_emits_no_store_and_rejects_nan_json(self) -> None:
        import secrets
        import threading
        import urllib.error
        import urllib.request

        with tempfile.TemporaryDirectory() as td:
            bundle = {
                "funding_txid": "a" * 64,
                "funding_vout": 0,
                "dest_address": "bcrt1qtest",
                "pin_sig": "300602010102010101",
                "sig_r1": "300602010102010101",
                "sig_r2": "300602010102010101",
            }
            tok = secrets.token_hex(16)
            coord = qcg.FleetCoordinator(bundle, Path(td) / "ckpt.json", token=tok, verify_hits=False)
            srv = qcg.create_fleet_server(coord, bind="127.0.0.1", port=0, quiet=True)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                # 1. Unauthorized -> 401 with no-store & nosniff
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/status", timeout=5)
                self.assertEqual(ctx.exception.code, 401)
                self.assertEqual(ctx.exception.headers.get("Cache-Control"), "no-store")
                self.assertEqual(ctx.exception.headers.get("X-Content-Type-Options"), "nosniff")

                # 2. NaN in JSON body -> 400
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/v1/lease",
                    data=b'{"worker":"w1","size":NaN}',
                    headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx2:
                    urllib.request.urlopen(req, timeout=5)
                self.assertEqual(ctx2.exception.code, 400)
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
