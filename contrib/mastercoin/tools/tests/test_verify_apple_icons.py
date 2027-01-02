#!/usr/bin/env python3
"""Unit tests for contrib/mastercoin/tools/verify_apple_icons.py."""

from __future__ import annotations

import json
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parents[1]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import verify_apple_icons as vai  # type: ignore[import-not-found]

SCRIPT = TOOLS_DIR / "verify_apple_icons.py"
CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}


def _chunk(tag: bytes, payload: bytes) -> bytes:
    return (
        struct.pack(">I", len(payload))
        + tag
        + payload
        + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)
    )


def make_png(
    path: Path, width: int, height: int, color_type: int = 2, trns: bool = False
) -> Path:
    ihdr = struct.pack(">IIBBBBB", width, height, 8, color_type, 0, 0, 0)
    raw = b"".join(
        b"\x00" + b"\x7f" * (width * CHANNELS[color_type]) for _ in range(height)
    )
    parts = [b"\x89PNG\r\n\x1a\n", _chunk(b"IHDR", ihdr)]
    if color_type == 3:
        parts.append(_chunk(b"PLTE", b"\x00\x00\x00" * 2))
    if trns:
        parts.append(_chunk(b"tRNS", b"\x00\x00"))
    parts.append(_chunk(b"IDAT", zlib.compress(raw)))
    parts.append(_chunk(b"IEND", b""))
    path.write_bytes(b"".join(parts))
    return path


def make_iconset(
    base: Path,
    entries: list,
    *,
    platform_dir: str = "ios",
) -> Path:
    iconset = (
        base
        / "mobile/mastercoin_wallet"
        / platform_dir
        / "Runner/Assets.xcassets/AppIcon.appiconset"
    )
    iconset.mkdir(parents=True, exist_ok=True)
    (iconset / "Contents.json").write_text(
        json.dumps({"images": entries, "info": {"version": 1, "author": "xcode"}}),
        encoding="utf-8",
    )
    return iconset


def entry(filename: str, size: str = "20x20", scale: str = "2x") -> dict:
    return {"size": size, "idiom": "iphone", "filename": filename, "scale": scale}


class PngParsingTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_reads_rgb_and_rgba_headers(self) -> None:
        rgb = make_png(self.dir / "rgb.png", 40, 40, color_type=2)
        info = vai.read_png_info(rgb)
        self.assertEqual((info.width, info.height, info.color_type), (40, 40, 2))
        self.assertFalse(info.has_trns)
        rgba = make_png(self.dir / "rgba.png", 10, 12, color_type=6)
        info = vai.read_png_info(rgba)
        self.assertEqual((info.width, info.height, info.color_type), (10, 12, 6))

    def test_detects_trns_chunk(self) -> None:
        path = make_png(self.dir / "trns.png", 8, 8, color_type=2, trns=True)
        self.assertTrue(vai.read_png_info(path).has_trns)

    def test_rejects_bad_signature_and_truncation(self) -> None:
        bad = self.dir / "bad.png"
        bad.write_bytes(b"not a png at all")
        with self.assertRaises(ValueError):
            vai.read_png_info(bad)
        truncated = self.dir / "trunc.png"
        truncated.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 4)
        with self.assertRaises(ValueError):
            vai.read_png_info(truncated)

    def test_expected_pixels_including_fractional_ipad_size(self) -> None:
        self.assertEqual(vai.parse_expected_pixels("20x20", "2x"), (40, 40))
        self.assertEqual(vai.parse_expected_pixels("83.5x83.5", "2x"), (167, 167))
        self.assertEqual(vai.parse_expected_pixels("1024x1024", "1x"), (1024, 1024))
        with self.assertRaises(ValueError):
            vai.parse_expected_pixels("bogus", "2x")
        with self.assertRaises(ValueError):
            vai.parse_expected_pixels("20x20", "bogus")


class IconsetTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_valid_rgb_iconset_passes_with_and_without_opaque(self) -> None:
        iconset = make_iconset(self.root, [entry("a.png")])
        make_png(iconset / "a.png", 40, 40, color_type=2)
        self.assertTrue(vai.verify_iconset(iconset).ok)
        report = vai.verify_iconset(iconset, require_opaque=True, label="iOS")
        self.assertTrue(report.ok, report.errors)
        self.assertEqual(report.icons_checked, 1)

    def test_grayscale_passes_opaque_but_rgba_and_gray_alpha_fail(self) -> None:
        for color_type, ok in ((0, True), (6, False), (4, False)):
            with self.subTest(color_type=color_type):
                iconset = make_iconset(
                    self.root / f"case{color_type}", [entry("a.png")]
                )
                make_png(iconset / "a.png", 40, 40, color_type=color_type)
                report = vai.verify_iconset(iconset, require_opaque=True)
                self.assertEqual(report.ok, ok, report.errors)
                # Without the flag, alpha is tolerated.
                self.assertTrue(vai.verify_iconset(iconset).ok)

    def test_palette_and_trns_fail_opaque_with_clear_error(self) -> None:
        iconset = make_iconset(self.root, [entry("p.png"), entry("t.png", "29x29", "1x")])
        make_png(iconset / "p.png", 40, 40, color_type=3)
        make_png(iconset / "t.png", 29, 29, color_type=2, trns=True)
        report = vai.verify_iconset(iconset, require_opaque=True)
        self.assertFalse(report.ok)
        self.assertTrue(any("alpha" in e for e in report.errors), report.errors)

    def test_wrong_dimensions_and_missing_file_are_errors(self) -> None:
        iconset = make_iconset(
            self.root, [entry("wrong.png"), entry("gone.png", "29x29", "1x")]
        )
        make_png(iconset / "wrong.png", 39, 40, color_type=2)
        report = vai.verify_iconset(iconset)
        self.assertFalse(report.ok)
        self.assertTrue(any("expected 40x40" in e for e in report.errors))
        self.assertTrue(any("missing icon file" in e for e in report.errors))
        self.assertEqual(report.icons_checked, 1)

    def test_missing_or_malformed_contents_json(self) -> None:
        empty = self.root / "empty.appiconset"
        empty.mkdir()
        self.assertFalse(vai.verify_iconset(empty).ok)
        (empty / "Contents.json").write_text("{not json", encoding="utf-8")
        self.assertFalse(vai.verify_iconset(empty).ok)


class PlistAndTreeTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_plist(self, rel: str, payload) -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("wb") as handle:
            plistlib.dump(payload, handle)
        return path

    def test_valid_and_invalid_plists(self) -> None:
        good = self._write_plist(
            "mobile/mastercoin_wallet/ios/Runner/Info.plist", {"CFBundleName": "X"}
        )
        self.assertIsNone(vai.verify_plist_file(good, use_plutil=False))
        privacy = self.root / "mobile/mastercoin_wallet/ios/PrivacyInfo.xcprivacy"
        with privacy.open("wb") as handle:
            plistlib.dump({"NSPrivacyAccessedAPITypes": []}, handle)
        self.assertIsNone(vai.verify_plist_file(privacy, use_plutil=False))
        bad = self.root / "mobile/mastercoin_wallet/ios/Bad.plist"
        bad.write_bytes(b"<plist><broken")
        self.assertIsNotNone(vai.verify_plist_file(bad, use_plutil=False))

    @unittest.skipIf(shutil.which("plutil") is None, "plutil not available")
    def test_plutil_lint_path(self) -> None:
        good = self._write_plist(
            "contrib/mastercoin/macos/Info.plist", {"CFBundleName": "X"}
        )
        self.assertIsNone(vai.verify_plist_file(good, use_plutil=True))

    def test_verify_tree_ios_macos_and_plists(self) -> None:
        ios = make_iconset(self.root, [entry("a.png")])
        make_png(ios / "a.png", 40, 40, color_type=2)
        macos = make_iconset(self.root, [entry("m.png", "16x16", "1x")], platform_dir="macos")
        # macOS icons may keep alpha; opaque rule is iOS-only.
        make_png(macos / "m.png", 16, 16, color_type=6)
        self._write_plist("mobile/mastercoin_wallet/ios/Runner/Info.plist", {"A": 1})
        report = vai.verify_tree(self.root, require_opaque_ios=True, use_plutil=False)
        self.assertTrue(report.ok, report.errors)
        self.assertEqual(report.icons_checked, 2)
        self.assertEqual(report.plists_checked, 1)

    def test_verify_tree_without_macos_dir_is_fine(self) -> None:
        ios = make_iconset(self.root, [entry("a.png")])
        make_png(ios / "a.png", 40, 40, color_type=2)
        report = vai.verify_tree(self.root, use_plutil=False)
        self.assertTrue(report.ok, report.errors)


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        iconset = make_iconset(self.root, [entry("a.png")])
        make_png(iconset / "a.png", 40, 40, color_type=6)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run(self, *extra: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(SCRIPT), "--root", str(self.root), "--no-plutil", *extra],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_cli_passes_without_opaque_and_fails_with_it(self) -> None:
        proc = self._run()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("OK:", proc.stdout)
        proc = self._run("--require-opaque-ios")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("alpha", proc.stderr)

    def test_cli_missing_tree_fails(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--root", str(self.root / "nope")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1)


class RealRepoTests(unittest.TestCase):
    def test_checked_in_ios_icons_match_contents_json(self) -> None:
        # Dimension/signature check only: checked-in icons include palette
        # PNGs, so --require-opaque-ios is intentionally not asserted here.
        report = vai.verify_tree(vai.default_root(), use_plutil=False)
        self.assertTrue(report.ok, report.errors)
        self.assertGreater(report.icons_checked, 0)


if __name__ == "__main__":
    unittest.main()
