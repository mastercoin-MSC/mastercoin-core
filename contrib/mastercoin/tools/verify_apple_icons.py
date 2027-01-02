#!/usr/bin/env python3
"""Verify Apple AppIcon assets and plist/xcprivacy files (stdlib only).

Parses ``Contents.json`` in iOS (and, when present, macOS)
``AppIcon.appiconset`` directories, reads PNG IHDR headers directly with
``struct``/``zlib`` (no PIL/Pillow), and checks that every referenced icon
exists at exactly ``size * scale`` pixels. With ``--require-opaque-ios``,
iOS icons must additionally have no alpha channel (color types 2/RGB or
0/grayscale, and no ``tRNS`` chunk), per App Store Connect rules.

Also parses every ``*.plist`` / ``*.xcprivacy`` file under
``mobile/mastercoin_wallet/{ios,macos}`` and ``contrib/mastercoin/macos``
with ``plistlib`` (plus ``plutil -lint`` when available).

Exit code is 0 when everything checks out, 1 on any error.
"""

from __future__ import annotations

import argparse
import json
import plistlib
import shutil
import struct
import subprocess
import sys
import zlib
from dataclasses import dataclass, field
from fractions import Fraction
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
# PNG color types: 0 grayscale, 2 RGB, 3 palette, 4 gray+alpha, 6 RGBA.
OPAQUE_COLOR_TYPES = (0, 2)
ALPHA_COLOR_TYPES = (4, 6)

IOS_ICONSET = Path(
    "mobile/mastercoin_wallet/ios/Runner/Assets.xcassets/AppIcon.appiconset"
)
MACOS_ICONSET = Path(
    "mobile/mastercoin_wallet/macos/Runner/Assets.xcassets/AppIcon.appiconset"
)
PLIST_ROOTS = (
    Path("mobile/mastercoin_wallet/ios"),
    Path("mobile/mastercoin_wallet/macos"),
    Path("contrib/mastercoin/macos"),
)
PLIST_SUFFIXES = (".plist", ".xcprivacy")


@dataclass
class PngInfo:
    width: int
    height: int
    bit_depth: int
    color_type: int
    has_trns: bool = False
    chunk_types: Tuple[str, ...] = ()


@dataclass
class Report:
    errors: List[str] = field(default_factory=list)
    icons_checked: int = 0
    plists_checked: int = 0

    @property
    def ok(self) -> bool:
        return not self.errors


def read_png_info(path: Path) -> PngInfo:
    """Parse a PNG's IHDR (and scan chunk headers) without any imaging lib."""
    data = path.read_bytes()
    if len(data) < 8 or data[:8] != PNG_SIGNATURE:
        raise ValueError(f"{path}: invalid PNG signature")
    if len(data) < 8 + 8 + 13:
        raise ValueError(f"{path}: truncated PNG (missing IHDR)")

    offset = 8
    length, chunk_type = struct.unpack(">I4s", data[offset : offset + 8])
    if chunk_type != b"IHDR" or length != 13:
        raise ValueError(f"{path}: first chunk is not a 13-byte IHDR")
    ihdr = data[offset + 8 : offset + 8 + 13]
    stored_crc = struct.unpack(">I", data[offset + 8 + 13 : offset + 8 + 17])[0]
    if zlib.crc32(b"IHDR" + ihdr) & 0xFFFFFFFF != stored_crc:
        raise ValueError(f"{path}: IHDR CRC mismatch")
    width, height, bit_depth, color_type = struct.unpack(">IIBB", ihdr[:10])
    if width <= 0 or height <= 0:
        raise ValueError(f"{path}: non-positive PNG dimensions {width}x{height}")

    chunk_types = ["IHDR"]
    has_trns = False
    offset += 8 + 13 + 4
    while offset + 8 <= len(data):
        length, chunk_type = struct.unpack(">I4s", data[offset : offset + 8])
        name = chunk_type.decode("ascii", errors="replace")
        chunk_types.append(name)
        if chunk_type == b"tRNS":
            has_trns = True
        offset += 8 + length + 4
        if chunk_type == b"IEND":
            break
    return PngInfo(
        width=width,
        height=height,
        bit_depth=bit_depth,
        color_type=color_type,
        has_trns=has_trns,
        chunk_types=tuple(chunk_types),
    )


def parse_expected_pixels(size: str, scale: str) -> Tuple[int, int]:
    """Return exact expected (width, height) for e.g. '83.5x83.5' at '2x'."""
    try:
        width_s, height_s = size.lower().split("x", 1)
        scale_f = Fraction(scale.lower().rstrip("x"))
        width = Fraction(width_s) * scale_f
        height = Fraction(height_s) * scale_f
    except (ValueError, ZeroDivisionError) as exc:
        raise ValueError(f"unparseable size/scale {size!r} @ {scale!r}: {exc}") from exc
    if width.denominator != 1 or height.denominator != 1:
        raise ValueError(f"non-integral expected pixels for {size!r} @ {scale!r}")
    return int(width), int(height)


def verify_iconset(
    iconset_dir: Path,
    *,
    require_opaque: bool = False,
    label: str = "iOS",
) -> Report:
    """Verify one AppIcon.appiconset directory against its Contents.json."""
    report = Report()
    contents_path = iconset_dir / "Contents.json"
    if not contents_path.is_file():
        report.errors.append(f"{label}: missing Contents.json at {contents_path}")
        return report
    try:
        contents = json.loads(contents_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        report.errors.append(f"{label}: cannot parse {contents_path}: {exc}")
        return report

    images = contents.get("images")
    if not isinstance(images, list) or not images:
        report.errors.append(f"{label}: {contents_path} has no 'images' entries")
        return report

    for entry in images:
        if not isinstance(entry, dict):
            report.errors.append(f"{label}: non-object image entry in {contents_path}")
            continue
        filename = entry.get("filename")
        if not filename:
            continue  # Unreferenced slot; nothing on disk to verify.
        icon_path = iconset_dir / filename
        try:
            expected = parse_expected_pixels(
                str(entry.get("size", "")), str(entry.get("scale", "1x"))
            )
        except ValueError as exc:
            report.errors.append(f"{label}: {filename}: {exc}")
            continue
        if not icon_path.is_file():
            report.errors.append(f"{label}: missing icon file {icon_path}")
            continue
        try:
            info = read_png_info(icon_path)
        except (OSError, ValueError) as exc:
            report.errors.append(str(exc))
            continue
        report.icons_checked += 1
        if (info.width, info.height) != expected:
            report.errors.append(
                f"{label}: {icon_path} is {info.width}x{info.height}, "
                f"expected {expected[0]}x{expected[1]} "
                f"(size {entry.get('size')} @ {entry.get('scale')})"
            )
        if require_opaque:
            if info.color_type in ALPHA_COLOR_TYPES or info.has_trns:
                report.errors.append(
                    f"{label}: {icon_path} has an alpha channel "
                    f"(color_type={info.color_type}, tRNS={info.has_trns}); "
                    "App Store Connect rejects iOS icons with transparency "
                    "-- flatten to opaque RGB/grayscale (color_type 2 or 0, no tRNS)"
                )
            elif info.color_type not in OPAQUE_COLOR_TYPES:
                report.errors.append(
                    f"{label}: {icon_path} color_type={info.color_type} is not "
                    "opaque RGB/grayscale (2 or 0) as required by "
                    "--require-opaque-ios; re-export without alpha/palette "
                    "transparency"
                )
    return report


def find_plist_files(roots: Sequence[Path]) -> List[Path]:
    found: List[Path] = []
    for root in roots:
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*")):
            if path.is_file() and path.suffix in PLIST_SUFFIXES:
                found.append(path)
    return found


def verify_plist_file(path: Path, *, use_plutil: bool = True) -> Optional[str]:
    """Return an error string, or None when the plist parses cleanly."""
    try:
        with path.open("rb") as handle:
            plistlib.load(handle)
    except Exception as exc:  # plistlib raises several ValueError subclasses
        return f"plist: {path} fails plistlib.load: {exc}"
    if use_plutil:
        plutil = shutil.which("plutil")
        if plutil is not None:
            proc = subprocess.run(
                [plutil, "-lint", str(path)],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                detail = (proc.stdout + proc.stderr).strip()
                return f"plist: {path} fails plutil -lint: {detail}"
    return None


def verify_plists(roots: Sequence[Path], *, use_plutil: bool = True) -> Report:
    report = Report()
    for path in find_plist_files(roots):
        report.plists_checked += 1
        error = verify_plist_file(path, use_plutil=use_plutil)
        if error:
            report.errors.append(error)
    return report


def default_root() -> Path:
    # contrib/mastercoin/tools/verify_apple_icons.py -> repo root
    return Path(__file__).resolve().parents[3]


def verify_tree(
    root: Path,
    *,
    require_opaque_ios: bool = False,
    use_plutil: bool = True,
) -> Report:
    """Verify iOS icons, macOS icons (when present), and plist files."""
    combined = Report()

    ios = verify_iconset(
        root / IOS_ICONSET, require_opaque=require_opaque_ios, label="iOS"
    )
    combined.errors.extend(ios.errors)
    combined.icons_checked += ios.icons_checked

    macos_iconset = root / MACOS_ICONSET
    if macos_iconset.is_dir():
        macos = verify_iconset(macos_iconset, require_opaque=False, label="macOS")
        combined.errors.extend(macos.errors)
        combined.icons_checked += macos.icons_checked

    plists = verify_plists(
        [root / rel for rel in PLIST_ROOTS], use_plutil=use_plutil
    )
    combined.errors.extend(plists.errors)
    combined.plists_checked += plists.plists_checked
    return combined


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=default_root(),
        help="repository root (default: inferred from this script's location)",
    )
    parser.add_argument(
        "--require-opaque-ios",
        action="store_true",
        help="reject iOS icons with alpha (color_type 6/4 or tRNS); "
        "only color_type 2 (RGB) or 0 (grayscale) pass",
    )
    parser.add_argument(
        "--no-plutil",
        action="store_true",
        help="skip plutil -lint even when plutil is available",
    )
    args = parser.parse_args(argv)

    report = verify_tree(
        args.root,
        require_opaque_ios=args.require_opaque_ios,
        use_plutil=not args.no_plutil,
    )
    for error in report.errors:
        print(f"error: {error}", file=sys.stderr)
    if report.ok:
        print(
            f"OK: {report.icons_checked} icon(s), "
            f"{report.plists_checked} plist(s) verified under {args.root}"
        )
        return 0
    print(
        f"FAILED: {len(report.errors)} error(s); "
        f"{report.icons_checked} icon(s), {report.plists_checked} plist(s) checked",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
