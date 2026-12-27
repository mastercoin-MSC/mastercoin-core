"""Unit tests for verify_release_artifacts.py (#448 dry-run verifier)."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile

TOOLS_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS_DIR))
import verify_release_artifacts as vra  # noqa: E402

VERSION = "v24.1.0"
FAKE_ASC = ("-----BEGIN PGP SIGNATURE-----\n\nZm9v\n"
            "-----END PGP SIGNATURE-----\n")


def _bin_bytes(name: str) -> bytes:
    return f"fake-binary:{name}\n".encode()


def make_bundle_file(directory: Path, version: str, platform: str,
                     omit: frozenset[str] = frozenset(),
                     omit_docs: frozenset[str] = frozenset(),
                     alias_mode: str = "symlink",
                     tamper_alias: bool = False,
                     extra_members: tuple[str, ...] = ()) -> str:
    stem = f"mastercoin-core-{version}"
    if platform == "windows":
        filename = f"{stem}-win64.zip"
        prefix = f"{stem}-win64"
    else:
        suffix = vra._SUFFIX[platform]
        filename = f"{stem}-{suffix}"
        prefix = f"{stem}-{suffix[:-len('.tar.gz')]}"
    bins = vra.expected_bins(platform)
    aliases = {f"{a}{vra._ext(platform)}": f"{p}{vra._ext(platform)}"
               for a, p in vra.ALIASES}
    target = directory / filename
    if platform == "windows":
        with zipfile.ZipFile(target, "w") as zf:
            for name in bins:
                if name not in omit:
                    zf.writestr(f"{prefix}/bin/{name}", _bin_bytes(name))
            for alias, primary in aliases.items():
                if alias in omit:
                    continue
                data = _bin_bytes(primary)
                if tamper_alias and alias == "mastercoind.exe":
                    data = b"tampered-alias\n"
                zf.writestr(f"{prefix}/bin/{alias}", data)
            for doc in vra.BUNDLE_DOCS:
                if doc not in omit_docs:
                    zf.writestr(f"{prefix}/{doc}", f"{doc}\n")
            for extra in extra_members:
                zf.writestr(extra, "evil\n")
    else:
        with tarfile.open(target, "w:gz") as tf:
            def add_file(arcname: str, data: bytes) -> None:
                info = tarfile.TarInfo(arcname)
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))

            for name in bins:
                if name not in omit:
                    add_file(f"{prefix}/bin/{name}", _bin_bytes(name))
            for alias, primary in aliases.items():
                if alias in omit:
                    continue
                arcname = f"{prefix}/bin/{alias}"
                if alias_mode == "symlink":
                    info = tarfile.TarInfo(arcname)
                    info.type = tarfile.SYMTYPE
                    info.linkname = primary
                    tf.addfile(info)
                elif alias_mode == "wronglink":
                    info = tarfile.TarInfo(arcname)
                    info.type = tarfile.SYMTYPE
                    info.linkname = "bitcoin-tx"
                    tf.addfile(info)
                else:  # regular-file copy where a symlink is required
                    add_file(arcname, _bin_bytes(primary))
            for doc in vra.BUNDLE_DOCS:
                if doc not in omit_docs:
                    add_file(f"{prefix}/{doc}", f"{doc}\n".encode())
            for extra in extra_members:
                add_file(extra, b"evil\n")
    return filename


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_release_dir(directory: Path, version: str = VERSION,
                     platforms: tuple[str, ...] = ("linux", "macos",
                                                    "windows"),
                     omit: dict[str, frozenset[str]] | None = None,
                     omit_docs: frozenset[str] = frozenset(),
                     alias_mode: str = "symlink",
                     tamper_alias: bool = False,
                     extra_members: tuple[str, ...] = (),
                     asc: str = "valid", per_bundle: bool = True,
                     sums_exclude: frozenset[str] = frozenset(),
                     sums_extra: dict[str, str] | None = None) -> list[str]:
    omit = omit or {}
    sums_extra = sums_extra or {}
    directory.mkdir(parents=True, exist_ok=True)
    names: list[str] = []
    for platform in platforms:
        names.append(make_bundle_file(
            directory, version, platform,
            omit=omit.get(platform, frozenset()), omit_docs=omit_docs,
            alias_mode=alias_mode, tamper_alias=tamper_alias,
            extra_members=extra_members))
        if platform == "windows":
            setup = f"mastercoin-core-{version}-win64-setup.exe"
            (directory / setup).write_bytes(b"fake-nsis-installer\n")
            names.append(setup)
    lines = []
    for name in sorted(names):
        if name in sums_exclude:
            continue
        digest = _sha256((directory / name).read_bytes())
        lines.append(f"{digest}  {name}\n")
        if per_bundle:
            (directory / f"{name}.sha256").write_text(
                f"{digest}  {name}\n", encoding="utf-8")
    for name, digest in sums_extra.items():
        lines.append(f"{digest}  {name}\n")
    (directory / "SHA256SUMS").write_text("".join(lines), encoding="utf-8")
    if asc == "valid":
        (directory / "SHA256SUMS.asc").write_text(FAKE_ASC, encoding="utf-8")
    elif asc == "garbage":
        (directory / "SHA256SUMS.asc").write_text("not a signature\n",
                                                  encoding="utf-8")
    return names


def make_extracted(directory: Path, omit_alias: bool = False) -> None:
    bindir = directory / "bin"
    bindir.mkdir(parents=True, exist_ok=True)
    for name in vra.expected_bins("linux"):
        (bindir / name).write_bytes(_bin_bytes(name))
    for alias, primary in vra.ALIASES:
        if omit_alias and alias == "mastercoind":
            continue
        (bindir / alias).write_bytes(_bin_bytes(primary))
    for doc in vra.BUNDLE_DOCS:
        (directory / doc).write_text(f"{doc}\n", encoding="utf-8")


class ReleaseDirTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name) / "release"
        self.dir.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def verify(self, **kwargs) -> vra.Report:
        return vra.verify(self.dir, **kwargs)

    def assertErrorContains(self, rep: vra.Report, needle: str) -> None:
        self.assertFalse(rep.ok, f"expected failure, got ok: {rep.errors}")
        self.assertTrue(any(needle in e for e in rep.errors),
                        f"{needle!r} not in errors: {rep.errors}")


class TestValidRelease(ReleaseDirTestCase):
    def test_valid_release_all_platforms(self) -> None:
        names = make_release_dir(self.dir)
        rep = self.verify()
        self.assertTrue(rep.ok, rep.errors)
        self.assertEqual(rep.version, VERSION)
        self.assertEqual(sorted(rep.bundles), sorted(names))
        self.assertEqual(sorted(rep.hashed), sorted(names))
        self.assertEqual(len(rep.contents_checked), 3)
        self.assertEqual(rep.warnings, [])

    def test_valid_single_platform_linux(self) -> None:
        make_release_dir(self.dir, platforms=("linux",))
        rep = self.verify(platform="linux")
        self.assertTrue(rep.ok, rep.errors)
        self.assertEqual(rep.bundles,
                         [f"mastercoin-core-{VERSION}-x86_64-linux-gnu"
                          ".tar.gz"])

    def test_missing_platform_bundle_fails(self) -> None:
        make_release_dir(self.dir, platforms=("linux",))
        rep = self.verify(platform="all")
        self.assertErrorContains(rep, "missing expected bundle")

    def test_skip_contents_ignores_missing_binary(self) -> None:
        make_release_dir(self.dir,
                         omit={"linux": frozenset({"mastercoin-wot"})})
        rep = self.verify(skip_contents=True)
        self.assertTrue(rep.ok, rep.errors)

    def test_dev_label_requires_allow_dev(self) -> None:
        make_release_dir(self.dir, version="dev-0123abc",
                         platforms=("linux",))
        rep = self.verify(platform="linux")
        self.assertErrorContains(rep, "dev label")
        rep_ok = self.verify(platform="linux", allow_dev=True)
        self.assertTrue(rep_ok.ok, rep_ok.errors)


class TestSha256Sums(ReleaseDirTestCase):
    def test_hash_mismatch_fails(self) -> None:
        make_release_dir(self.dir, platforms=("linux",))
        bundle = self.dir / f"mastercoin-core-{VERSION}-x86_64-linux-gnu.tar.gz"
        bundle.write_bytes(b"tampered after signing\n")
        rep = self.verify(platform="linux")
        self.assertErrorContains(rep, "hash mismatch")

    def test_unlisted_bundle_fails(self) -> None:
        bundle = f"mastercoin-core-{VERSION}-x86_64-linux-gnu.tar.gz"
        make_release_dir(self.dir, platforms=("linux",),
                         sums_exclude=frozenset({bundle}))
        rep = self.verify(platform="linux")
        self.assertErrorContains(rep, "no entry")

    def test_listed_missing_file_fails(self) -> None:
        make_release_dir(self.dir, platforms=("linux",),
                         sums_extra={"ghost.tar.gz": "0" * 64})
        rep = self.verify(platform="linux")
        self.assertErrorContains(rep, "unexpected entry")

    def test_missing_sha256sums_fails(self) -> None:
        make_release_dir(self.dir, platforms=("linux",))
        (self.dir / "SHA256SUMS").unlink()
        rep = self.verify(platform="linux")
        self.assertErrorContains(rep, "SHA256SUMS: file is missing")

    def test_malformed_line_fails(self) -> None:
        make_release_dir(self.dir, platforms=("linux",))
        sums = self.dir / "SHA256SUMS"
        sums.write_text(sums.read_text() + "not-a-hash  whatever\n")
        rep = self.verify(platform="linux")
        self.assertErrorContains(rep, "malformed line")

    def test_uppercase_hash_fails(self) -> None:
        make_release_dir(self.dir, platforms=("linux",))
        sums = self.dir / "SHA256SUMS"
        text = sums.read_text()
        sums.write_text(text[:64].upper() + text[64:])
        rep = self.verify(platform="linux")
        self.assertErrorContains(rep, "malformed line")

    def test_duplicate_entry_fails(self) -> None:
        make_release_dir(self.dir, platforms=("linux",))
        sums = self.dir / "SHA256SUMS"
        sums.write_text(sums.read_text() + sums.read_text())
        rep = self.verify(platform="linux")
        self.assertErrorContains(rep, "duplicate entry")

    def test_traversal_entry_fails(self) -> None:
        make_release_dir(self.dir, platforms=("linux",),
                         sums_extra={"../evil": "0" * 64})
        rep = self.verify(platform="linux")
        self.assertErrorContains(rep, "unsafe entry name")

    def test_oversize_sha256sums_fails(self) -> None:
        make_release_dir(self.dir, platforms=("linux",))
        (self.dir / "SHA256SUMS").write_bytes(
            b"x" * (vra.MAX_SHA256SUMS_BYTES + 1))
        rep = self.verify(platform="linux")
        self.assertErrorContains(rep, "exceeding")

    def test_per_bundle_sha256_disagreement_fails(self) -> None:
        make_release_dir(self.dir, platforms=("linux",))
        per = self.dir / (f"mastercoin-core-{VERSION}-x86_64-linux-gnu"
                          ".tar.gz.sha256")
        per.write_text("0" * 64 + "  " +
                       f"mastercoin-core-{VERSION}-x86_64-linux-gnu.tar.gz\n")
        rep = self.verify(platform="linux")
        self.assertErrorContains(rep, "disagrees")


class TestSignature(ReleaseDirTestCase):
    def test_unsigned_rejected_by_default(self) -> None:
        make_release_dir(self.dir, platforms=("linux",), asc="absent")
        rep = self.verify(platform="linux")
        self.assertErrorContains(rep, "SHA256SUMS.asc is missing")

    def test_unsigned_allowed_with_flag(self) -> None:
        make_release_dir(self.dir, platforms=("linux",), asc="absent")
        rep = self.verify(platform="linux", allow_unsigned=True)
        self.assertTrue(rep.ok, rep.errors)
        self.assertTrue(any("unsigned" in w for w in rep.warnings))

    def test_garbage_signature_fails(self) -> None:
        make_release_dir(self.dir, platforms=("linux",), asc="garbage")
        rep = self.verify(platform="linux", allow_unsigned=True)
        self.assertErrorContains(rep, "PGP signature armor")


class TestVersionConsistency(ReleaseDirTestCase):
    def test_inconsistent_bundle_versions_fail(self) -> None:
        make_bundle_file(self.dir, VERSION, "linux")
        make_bundle_file(self.dir, "v24.1.1", "macos")
        rep = self.verify()
        self.assertErrorContains(rep, "inconsistent labels")

    def test_tag_mismatch_fails(self) -> None:
        make_release_dir(self.dir, platforms=("linux",))
        rep = self.verify(platform="linux", tag="v9.9.9")
        self.assertErrorContains(rep, "embeds")

    def test_bad_tag_pattern_fails(self) -> None:
        make_release_dir(self.dir, platforms=("linux",))
        rep = self.verify(platform="linux", tag="not-a-tag")
        self.assertErrorContains(rep, "tag pattern")


class TestBundleContents(ReleaseDirTestCase):
    def test_missing_alias_inside_bundle_fails(self) -> None:
        make_release_dir(self.dir, platforms=("linux",),
                         omit={"linux": frozenset({"mastercoind"})})
        rep = self.verify(platform="linux")
        self.assertErrorContains(rep, "missing alias bin/mastercoind")

    def test_missing_binary_inside_bundle_fails(self) -> None:
        make_release_dir(self.dir, platforms=("linux",),
                         omit={"linux": frozenset({"mastercoin-wot"})})
        rep = self.verify(platform="linux")
        self.assertErrorContains(rep, "missing bin/mastercoin-wot")

    def test_missing_doc_inside_bundle_fails(self) -> None:
        make_release_dir(self.dir, platforms=("linux",),
                         omit_docs=frozenset({"COPYING"}))
        rep = self.verify(platform="linux")
        self.assertErrorContains(rep, "missing COPYING")

    def test_unix_alias_regular_file_fails(self) -> None:
        make_release_dir(self.dir, platforms=("linux",),
                         alias_mode="file")
        rep = self.verify(platform="linux")
        self.assertErrorContains(rep, "not a symlink")

    def test_unix_alias_wrong_target_fails(self) -> None:
        make_release_dir(self.dir, platforms=("linux",),
                         alias_mode="wronglink")
        rep = self.verify(platform="linux")
        self.assertErrorContains(rep, "points to")

    def test_windows_alias_copy_must_match_primary(self) -> None:
        make_release_dir(self.dir, platforms=("windows",),
                         tamper_alias=True)
        rep = self.verify(platform="windows")
        self.assertErrorContains(rep, "differs from")

    def test_traversal_member_fails(self) -> None:
        make_release_dir(self.dir, platforms=("linux",),
                         extra_members=("../evil",))
        rep = self.verify(platform="linux")
        self.assertErrorContains(rep, "unsafe member")

    def test_windows_zip_root_dir_entry_is_accepted(self) -> None:
        make_release_dir(self.dir, platforms=("windows",))
        zip_path = self.dir / f"mastercoin-core-{VERSION}-win64.zip"
        prefix = zip_path.name[:-len(".zip")]
        with zipfile.ZipFile(zip_path, "a") as zf:
            zf.writestr(f"{prefix}/", b"")
            zf.writestr(f"{prefix}/bin/", b"")
        digest = _sha256(zip_path.read_bytes())
        sums_path = self.dir / "SHA256SUMS"
        lines = [
            f"{digest}  {zip_path.name}" if ln.endswith(zip_path.name) else ln
            for ln in sums_path.read_text().splitlines()
        ]
        sums_path.write_text("\n".join(lines) + "\n")
        per = self.dir / f"{zip_path.name}.sha256"
        if per.exists():
            per.write_text(f"{digest}  {zip_path.name}\n")
        rep = self.verify(platform="windows")
        self.assertTrue(rep.ok, rep.errors)

    def test_corrupt_bundle_fails_cleanly(self) -> None:
        name = make_bundle_file(self.dir, VERSION, "linux")
        (self.dir / name).write_bytes(b"not a gzip tarball at all\n")
        digest = _sha256((self.dir / name).read_bytes())
        (self.dir / "SHA256SUMS").write_text(f"{digest}  {name}\n")
        (self.dir / "SHA256SUMS.asc").write_text(FAKE_ASC)
        rep = self.verify(platform="linux")
        self.assertErrorContains(rep, "cannot read")


class TestExtractedLayout(ReleaseDirTestCase):
    def test_valid_extracted_layout(self) -> None:
        make_extracted(self.dir)
        rep = self.verify(tag=VERSION)
        self.assertTrue(rep.ok, rep.errors)
        self.assertEqual(rep.version, VERSION)

    def test_extracted_missing_alias_fails(self) -> None:
        make_extracted(self.dir, omit_alias=True)
        rep = self.verify(tag=VERSION)
        self.assertErrorContains(rep, "missing bin/mastercoind")


class TestEdgeCases(ReleaseDirTestCase):
    def test_empty_directory_fails(self) -> None:
        rep = self.verify()
        self.assertErrorContains(rep, "no release bundles")

    def test_missing_directory_fails(self) -> None:
        rep = vra.verify(self.dir / "nope")
        self.assertErrorContains(rep, "not a directory")

    def test_cli_exit_codes_and_json(self) -> None:
        make_release_dir(self.dir, platforms=("linux",))
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            rc = vra.main([str(self.dir), "--platform", "linux"])
        self.assertEqual(rc, 0)
        self.assertIn("OK:", out.getvalue())

        json_out = io.StringIO()
        with mock.patch("sys.stdout", json_out):
            rc_json = vra.main([str(self.dir), "--platform", "linux",
                                "--json"])
        self.assertEqual(rc_json, 0)
        payload = json.loads(json_out.getvalue())
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["version"], VERSION)

        bad_out = io.StringIO()
        with mock.patch("sys.stdout", bad_out):
            rc_bad = vra.main([str(self.dir / "missing")])
        self.assertEqual(rc_bad, 1)
        self.assertIn("FAIL:", bad_out.getvalue())

    def test_rust_bins_include_pqsb_and_private_sender(self) -> None:
        self.assertIn("mastercoin-pqsb", vra.RUST_BINS)
        self.assertIn("mastercoin-private-sender", vra.RUST_BINS)

    def test_macos_optional_dmg_verified_when_present(self) -> None:
        make_release_dir(self.dir, platforms=("macos",))
        dmg_name = f"mastercoin-core-{VERSION}-arm64-apple-darwin.dmg"
        dmg_bytes = b"fake-macos-dmg-payload\n"
        (self.dir / dmg_name).write_bytes(dmg_bytes)
        dmg_hash = _sha256(dmg_bytes)
        (self.dir / f"{dmg_name}.sha256").write_text(f"{dmg_hash}  {dmg_name}\n")
        sums = (self.dir / "SHA256SUMS").read_text()
        (self.dir / "SHA256SUMS").write_text(sums + f"{dmg_hash}  {dmg_name}\n")
        rep = vra.verify(self.dir, platform="macos")
        self.assertTrue(rep.ok, rep.errors)
        self.assertIn(dmg_name, rep.hashed)

    def test_gpg_verify_rejects_forged_sig_and_checks_pinned_fpr(self) -> None:
        make_release_dir(self.dir, platforms=("linux",))
        # Forged FAKE_ASC fails real gpg --verify against SECURITY.md
        rep_bad = vra.verify(self.dir, platform="linux", gpg_verify=True)
        self.assertErrorContains(rep_bad, "gpg:")

        # Mocked VALIDSIG with matching pinned fingerprint succeeds; mismatched fails
        ok_imp = mock.Mock(returncode=0, stdout="", stderr="")
        ok_ver = mock.Mock(
            returncode=0,
            stdout=f"[GNUPG:] VALIDSIG {vra.RELEASE_GPG_FPR} 2026-12-26 1798329600 0 4 0 22 8 00 {vra.RELEASE_GPG_FPR}\n",
            stderr="",
        )
        with mock.patch.object(vra.subprocess, "run", side_effect=[ok_imp, ok_ver]):
            rep_ok = vra.verify(self.dir, platform="linux", gpg_verify=True)
        self.assertTrue(rep_ok.ok, rep_ok.errors)

        wrong_ver = mock.Mock(
            returncode=0,
            stdout="[GNUPG:] VALIDSIG " + ("A" * 40) + " 2026-12-26 1798329600 0 4 0 22 8 00 " + ("A" * 40) + "\n",
            stderr="",
        )
        with mock.patch.object(vra.subprocess, "run", side_effect=[ok_imp, wrong_ver]):
            rep_wrong = vra.verify(self.dir, platform="linux", gpg_verify=True)
        self.assertErrorContains(rep_wrong, "did not match pinned key")


if __name__ == "__main__":
    unittest.main()
