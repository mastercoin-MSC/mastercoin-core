#!/usr/bin/env python3
"""Dry-run verifier for a Mastercoin Core release artifact directory (#448).

Validates the directory a release seat downloads before the signing
ceremony (checklist Step 5 in `doc/mastercoin/release/24.1-RELEASE-CHECKLIST.md`):

1. Expected bundles for the requested platform(s) are present:
   `mastercoin-core-<tag>-x86_64-linux-gnu.tar.gz`,
   `mastercoin-core-<tag>-arm64-apple-darwin.tar.gz`, and
   `mastercoin-core-<tag>-win64.zip` plus the NSIS
   `mastercoin-core-<tag>-win64-setup.exe` (the `publish` job layout in
   `.github/workflows/release.yml`). A single extracted bundle (`bin/`
   alongside `README.md`/`COPYING`/`SECURITY.md`) is also accepted.
2. `SHA256SUMS` integrity: every expected bundle is listed exactly once,
   every listed file exists, and each file's SHA-256 matches. Per-bundle
   `.sha256` files, when present, must agree with `SHA256SUMS`.
3. Version consistency: every bundle embeds the same version label, the
   label matches the workflow tag pattern
   `^v[0-9]+\\.[0-9]+\\.[0-9]+(rc[0-9]+|([.-][0-9A-Za-z.-]+))?$` (or `--tag`), and
   `dev-<short-sha>` dry-run labels are rejected unless `--allow-dev`.
4. Bundle contents: each archive contains the expected C++ binaries
   (`omnicored`, `omnicore-cli`, `bitcoin-tx`, `bitcoin-wallet`,
   `omnicore-qt`; Windows additionally `bitcoin-util.exe`), the Rust
   suite (the `poc-rs` `mastercoin-shielded` plus the 14 `rust/`
   binaries), the `mastercoin-*` aliases (`mastercoind`, `mastercoin-cli`,
   `mastercoin-qt` — symlinks to the `omnicore-*` primaries on Unix,
   copies on Windows), and `README.md`/`COPYING`/`SECURITY.md`.
5. Signature presence: `SHA256SUMS.asc` must exist and carry PGP armor.
   Cryptographic verification is external (`gpg --verify` against the
   key in `SECURITY.md`); the stdlib cannot verify OpenPGP, so this
   dry-run check is presence/well-formedness only. `--allow-unsigned`
   downgrades a missing signature to a warning for rehearsing the
   not-yet-signed CI output.

All archive and sums input is treated as untrusted: sizes and member
counts are bounded, path-traversal entries are rejected, and corrupt
archives are reported as errors instead of raising.

Exit status: 0 when every check passes, 1 on any failure, 2 on usage
error. Zero external dependencies (Python 3 stdlib only).

Usage:
    python3 contrib/mastercoin/tools/verify_release_artifacts.py RELEASE_DIR
    python3 contrib/mastercoin/tools/verify_release_artifacts.py RELEASE_DIR --allow-unsigned
    python3 contrib/mastercoin/tools/verify_release_artifacts.py RELEASE_DIR --tag v24.1.0 --json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_SECURITY_MD = REPO_ROOT / "SECURITY.md"
RELEASE_GPG_FPR = "5E2BCEFBED00B4FE2F58062811C96EA594D5694D"

TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+(rc[0-9]+|([.-][0-9A-Za-z.-]+))?\Z")
DEV_RE = re.compile(r"^dev-[0-9a-f]{7,40}\Z")
_SHA_LINE_RE = re.compile(r"^([0-9a-f]{64})[ ]([ *])([^ \t\r\n][^\r\n]*)\Z")
_BUNDLE_RE = re.compile(
    r"^mastercoin-core-(.+)-(x86_64-linux-gnu\.tar\.gz"
    r"|arm64-apple-darwin\.tar\.gz|arm64-apple-darwin\.dmg"
    r"|win64\.zip|win64-setup\.exe)\Z"
)
_DIR_VERSION_RE = re.compile(r"mastercoin-core-(v[0-9][^/\\]*)-")

CPP_BINS = ("omnicored", "omnicore-cli", "bitcoin-tx", "bitcoin-wallet",
            "omnicore-qt")
WINDOWS_EXTRA_BINS = ("bitcoin-util",)
# poc-rs binary first, then the 16 rust/ binaries packaged by release.yml.
RUST_BINS = ("mastercoin-shielded", "mastercoin-desktop", "mastercoin-dlc",
             "mastercoin-indexer", "mastercoin-issuer", "mastercoin-mcp",
             "mastercoin-pqsb", "mastercoin-private-sender",
             "mastercoin-proxy", "mastercoin-shielded-bridge",
             "mastercoin-shielded-operator", "mastercoin-shielded-pool",
             "mastercoin-shielded-wallet", "mastercoin-sponsor",
             "mastercoin-swap", "mastercoin-tx", "mastercoin-wot")
ALIASES = (("mastercoind", "omnicored"), ("mastercoin-cli", "omnicore-cli"),
           ("mastercoin-qt", "omnicore-qt"))
BUNDLE_DOCS = ("README.md", "COPYING", "SECURITY.md")
PLATFORMS = ("linux", "macos", "windows")
_SUFFIX = {"linux": "x86_64-linux-gnu.tar.gz",
           "macos": "arm64-apple-darwin.tar.gz",
           "windows": "win64.zip"}
_SETUP_SUFFIX = "win64-setup.exe"
_MACOS_DMG_SUFFIX = "arm64-apple-darwin.dmg"

MAX_SHA256SUMS_BYTES = 1_048_576
MAX_MEMBERS = 4096
MAX_NAME_LEN = 512
CHUNK = 1024 * 1024
PGP_ARMOR_BEGIN = "-----BEGIN PGP SIGNATURE-----"
PGP_ARMOR_END = "-----END PGP SIGNATURE-----"


@dataclass
class Report:
    ok: bool = True
    directory: str = ""
    version: str | None = None
    platform: str = "all"
    bundles: list[str] = field(default_factory=list)
    hashed: list[str] = field(default_factory=list)
    contents_checked: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def error(self, message: str) -> None:
        self.ok = False
        self.errors.append(message)

    def warn(self, message: str) -> None:
        self.warnings.append(message)


def _ext(platform: str) -> str:
    return ".exe" if platform == "windows" else ""


def expected_bins(platform: str) -> list[str]:
    names = [f"{b}{_ext(platform)}" for b in (*CPP_BINS, *RUST_BINS)]
    if platform == "windows":
        names += [f"{b}.exe" for b in WINDOWS_EXTRA_BINS]
    return names


def expected_bundle_names(version: str,
                          platforms: list[str]) -> dict[str, str]:
    """Map bundle filename -> platform for the requested version."""
    out: dict[str, str] = {}
    stem = f"mastercoin-core-{version}"
    for plat in platforms:
        out[f"{stem}-{_SUFFIX[plat]}"] = plat
        if plat == "windows":
            out[f"{stem}-{_SETUP_SUFFIX}"] = plat
    return out


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _valid_entry_name(name: str) -> bool:
    return (bool(name) and len(name) <= MAX_NAME_LEN
            and "/" not in name and "\\" not in name and name != ".."
            and not Path(name).is_absolute())


def parse_sha256sums(path: Path, rep: Report) -> dict[str, str]:
    """Parse a sha256sum-format file; record errors, never raise."""
    entries: dict[str, str] = {}
    try:
        size = path.stat().st_size
    except OSError as exc:
        rep.error(f"SHA256SUMS: cannot stat {path.name}: {exc}")
        return entries
    if size > MAX_SHA256SUMS_BYTES:
        rep.error(f"SHA256SUMS: {path.name} is {size} bytes, exceeding the "
                  f"{MAX_SHA256SUMS_BYTES}-byte limit")
        return entries
    try:
        text = path.read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeDecodeError) as exc:
        rep.error(f"SHA256SUMS: cannot read {path.name}: {exc}")
        return entries
    lines = [ln.rstrip("\r") for ln in text.split("\n")]
    while lines and lines[-1] == "":
        lines.pop()
    if not lines:
        rep.error(f"SHA256SUMS: {path.name} is empty")
        return entries
    for lineno, line in enumerate(lines, start=1):
        match = _SHA_LINE_RE.match(line)
        if match is None:
            rep.error(f"SHA256SUMS: malformed line {lineno} in {path.name}: "
                      f"{line[:80]!r}")
            continue
        expected_hash, _mode, name = match.groups()
        if not _valid_entry_name(name):
            rep.error(f"SHA256SUMS: unsafe entry name on line {lineno} in "
                      f"{path.name}: {name!r}")
            continue
        if name in entries:
            rep.error(f"SHA256SUMS: duplicate entry for {name} in "
                      f"{path.name} (line {lineno})")
            continue
        entries[name] = expected_hash
    return entries


def _is_bundle_root_dir(prefix: str, name: str) -> bool:
    """True only for the archive's own top-level bundle directory entry (e.g. `zip -r` root)."""
    cleaned = name[2:] if name.startswith("./") else name
    return cleaned in (prefix, prefix + "/")


def _rel_member(prefix: str, name: str) -> str | None:
    """Member path relative to the bundle root, or None if unsafe/foreign."""
    if "\x00" in name or "\\" in name:
        return None
    cleaned = name[2:] if name.startswith("./") else name
    if cleaned.startswith(prefix + "/"):
        cleaned = cleaned[len(prefix) + 1:]
    parts = cleaned.split("/")
    if (not cleaned or cleaned.startswith("/") or ".." in parts
            or "." in parts or ":" in parts[0]
            or len(cleaned) > MAX_NAME_LEN):
        return None
    return cleaned


def _zip_entry_sha256(zf: zipfile.ZipFile, info: zipfile.ZipInfo) -> str:
    digest = hashlib.sha256()
    with zf.open(info, "r") as handle:
        for chunk in iter(lambda: handle.read(CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _check_member_set(rep: Report, bundle: str, prefix_label: str,
                      present: set[str], platform: str) -> None:
    ext = _ext(platform)
    for doc in BUNDLE_DOCS:
        if doc not in present:
            rep.error(f"contents: {bundle} is missing {prefix_label}{doc}")
    for name in expected_bins(platform):
        if f"bin/{name}" not in present:
            rep.error(f"contents: {bundle} is missing bin/{name}")


def check_tar_contents(path: Path, platform: str, rep: Report) -> None:
    prefix = path.name[:-len(".tar.gz")]
    ext = _ext(platform)
    allowed_alias_paths = {f"bin/{alias}{ext}" for alias, _ in ALIASES}
    present: set[str] = set()
    alias_links: dict[str, str] = {}
    try:
        with tarfile.open(path, "r:gz") as tf:
            count = 0
            for member in tf:
                count += 1
                if count > MAX_MEMBERS:
                    rep.error(f"contents: {path.name} exceeds "
                              f"{MAX_MEMBERS} members")
                    return
                if member.isdir() and _is_bundle_root_dir(prefix, member.name):
                    continue
                rel = _rel_member(prefix, member.name)
                if rel is None:
                    rep.error(f"contents: {path.name} has unsafe member "
                              f"name {member.name[:80]!r}")
                    continue
                if member.isdir():
                    continue
                if rel in present:
                    rep.error(f"contents: {path.name} has duplicate member "
                              f"{rel!r}")
                    continue
                if member.islnk():
                    rep.error(f"contents: {path.name} contains disallowed "
                              f"hardlink {rel!r} -> {member.linkname!r}")
                    continue
                if member.issym():
                    if rel not in allowed_alias_paths:
                        rep.error(f"contents: {path.name} contains disallowed "
                                  f"non-alias symlink {rel!r} -> "
                                  f"{member.linkname!r}")
                        continue
                    present.add(rel)
                    alias_links[rel] = member.linkname
                    continue
                if not member.isreg():
                    rep.error(f"contents: {path.name} contains non-regular "
                              f"special member {rel!r}")
                    continue
                present.add(rel)
    except (tarfile.TarError, OSError, EOFError) as exc:
        rep.error(f"contents: cannot read {path.name} as a tar.gz: {exc}")
        return
    _check_member_set(rep, path.name, "", present, platform)
    for alias, primary in ALIASES:
        rel = f"bin/{alias}{ext}"
        if rel not in present:
            rep.error(f"contents: {path.name} is missing alias {rel}")
        elif rel not in alias_links:
            rep.error(f"contents: {path.name} alias {rel} is not a symlink "
                      f"to {primary}{ext} (release.yml uses ln -sf)")
        elif rel in alias_links and alias_links[rel] != f"{primary}{ext}":
            rep.error(f"contents: {path.name} alias {rel} points to "
                      f"{alias_links[rel]!r}, expected {primary}{ext!r}")


def check_zip_contents(path: Path, platform: str, rep: Report) -> None:
    prefix = path.name[:-len(".zip")]
    present: set[str] = set()
    infos_by_rel: dict[str, zipfile.ZipInfo] = {}
    alias_hashes: dict[str, str] = {}
    alias_watch = {
        f"bin/{name}.exe"
        for pair in ALIASES
        for name in pair
    }
    try:
        with zipfile.ZipFile(path) as zf:
            infos = zf.infolist()
            if len(infos) > MAX_MEMBERS:
                rep.error(f"contents: {path.name} exceeds {MAX_MEMBERS} "
                          f"members")
                return
            for info in infos:
                if info.is_dir() and _is_bundle_root_dir(prefix, info.filename):
                    continue
                rel = _rel_member(prefix, info.filename)
                if rel is None:
                    rep.error(f"contents: {path.name} has unsafe member "
                              f"name {info.filename[:80]!r}")
                    continue
                if info.is_dir():
                    continue
                if rel in present:
                    rep.error(f"contents: {path.name} has duplicate member "
                              f"{rel!r}")
                    continue
                mode = info.external_attr >> 16
                if mode and stat.S_ISLNK(mode):
                    rep.error(f"contents: {path.name} contains disallowed "
                              f"zip symlink {rel!r}")
                    continue
                present.add(rel)
                infos_by_rel[rel] = info
                if rel in alias_watch:
                    alias_hashes[rel] = _zip_entry_sha256(zf, info)
    except (zipfile.BadZipFile, OSError, EOFError) as exc:
        rep.error(f"contents: cannot read {path.name} as a zip: {exc}")
        return
    _check_member_set(rep, path.name, "", present, platform)
    for alias, primary in ALIASES:
        alias_rel, primary_rel = f"bin/{alias}.exe", f"bin/{primary}.exe"
        if alias_rel not in infos_by_rel:
            rep.error(f"contents: {path.name} is missing alias {alias_rel}")
        elif primary_rel in infos_by_rel \
                and alias_hashes.get(alias_rel) != alias_hashes.get(primary_rel):
            rep.error(f"contents: {path.name} alias {alias_rel} differs "
                      f"from {primary_rel} (Windows aliases are copies)")


def check_extracted_layout(directory: Path, rep: Report) -> None:
    bindir = directory / "bin"
    present = {p.name for p in bindir.iterdir() if p.is_file()}
    platform = "windows" if any(n.endswith(".exe") for n in present) \
        else "linux"
    ext = _ext(platform)
    for doc in BUNDLE_DOCS:
        if not (directory / doc).is_file():
            rep.error(f"contents: extracted bundle is missing {doc}")
    for name in expected_bins(platform):
        if name not in present:
            rep.error(f"contents: extracted bundle is missing bin/{name}")
    for alias, primary in ALIASES:
        alias_path = bindir / f"{alias}{ext}"
        primary_path = bindir / f"{primary}{ext}"
        if not alias_path.is_file() and not alias_path.is_symlink():
            rep.error(f"contents: extracted bundle is missing "
                      f"bin/{alias}{ext}")
            continue
        if alias_path.is_symlink():
            try:
                resolved_alias = alias_path.resolve(strict=True)
                resolved_primary = primary_path.resolve(strict=True)
            except OSError:
                resolved_alias = None
                resolved_primary = None
            if (resolved_alias is None or resolved_primary is None
                    or primary_path.is_symlink()
                    or resolved_alias != resolved_primary):
                rep.error(f"contents: alias bin/{alias}{ext} resolves outside "
                          f"bin/{primary}{ext}")
        elif primary_path.is_file():
            try:
                if sha256_file(alias_path) != sha256_file(primary_path):
                    rep.error(f"contents: alias bin/{alias}{ext} differs "
                              f"from bin/{primary}{ext}")
            except OSError as exc:
                rep.error(f"contents: cannot hash extracted alias "
                          f"bin/{alias}{ext}: {exc}")
    rep.contents_checked.append("bin/ (extracted layout)")


def _verify_gpg_signature(directory: Path, rep: Report,
                          security_md: Path, expected_fpr: str) -> None:
    norm_fpr = re.sub(r"\s+", "", expected_fpr).upper()
    if not re.fullmatch(r"[0-9A-F]{40}", norm_fpr):
        rep.error(f"gpg: invalid --expected-fpr {expected_fpr!r} (need 40 hex chars)")
        return
    if not security_md.is_file():
        rep.error(f"gpg: SECURITY.md key source not found: {security_md}")
        return
    sums_path = directory / "SHA256SUMS"
    asc_path = directory / "SHA256SUMS.asc"
    with tempfile.TemporaryDirectory(prefix="msc-gpg-verify-") as tmpdir:
        os.chmod(tmpdir, 0o700)
        env = {k: v for k, v in os.environ.items() if k != "GNUPGHOME"}
        env["GNUPGHOME"] = tmpdir
        try:
            imp = subprocess.run(
                ["gpg", "--batch", "--quiet", "--import", str(security_md)],
                env=env, capture_output=True, text=True, check=False,
            )
        except FileNotFoundError:
            rep.error("gpg: `gpg` executable not found on PATH")
            return
        if imp.returncode != 0:
            rep.error(f"gpg: failed to import key from {security_md}: "
                      f"{imp.stderr.strip()}")
            return
        ver = subprocess.run(
            ["gpg", "--batch", "--status-fd=1", "--verify",
             str(asc_path), str(sums_path)],
            env=env, capture_output=True, text=True, check=False,
        )
        if ver.returncode != 0:
            rep.error("gpg: cryptographic verification of SHA256SUMS.asc FAILED")
            return
        matched_fpr = False
        for line in ver.stdout.splitlines():
            if line.startswith("[GNUPG:] VALIDSIG "):
                parts = line.split()
                # VALIDSIG <sig_fpr> ... [<primary_fpr> at index 11]
                fprs = {p.upper() for p in parts[2:] if re.fullmatch(r"[0-9A-Fa-f]{40}", p)}
                if norm_fpr in fprs:
                    matched_fpr = True
                    break
        if not matched_fpr:
            rep.error(f"gpg: valid signature did not match pinned key {norm_fpr}")


def _check_signature(directory: Path, rep: Report,
                     allow_unsigned: bool,
                     gpg_verify: bool = False,
                     security_md: Path = DEFAULT_SECURITY_MD,
                     expected_fpr: str = RELEASE_GPG_FPR) -> None:
    asc = directory / "SHA256SUMS.asc"
    if not asc.is_file():
        message = "signature: SHA256SUMS.asc is missing (unsigned release)"
        if allow_unsigned and not gpg_verify:
            rep.warn(message + "; --allow-unsigned given (dry run)")
        else:
            rep.error(message + "; run the signing ceremony or pass "
                      "--allow-unsigned for a rehearsal")
        return
    try:
        with asc.open("rb") as handle:
            raw = handle.read(MAX_SHA256SUMS_BYTES + 1)
    except OSError as exc:
        rep.error(f"signature: cannot read SHA256SUMS.asc: {exc}")
        return
    if len(raw) > MAX_SHA256SUMS_BYTES:
        rep.error("signature: SHA256SUMS.asc exceeds the size limit")
        return
    text = raw.decode("utf-8", errors="replace")
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines or lines[0] != PGP_ARMOR_BEGIN \
            or PGP_ARMOR_END not in lines:
        rep.error("signature: SHA256SUMS.asc does not carry a complete "
                  "PGP signature armor block")
        return
    if gpg_verify:
        _verify_gpg_signature(directory, rep, security_md, expected_fpr)


def verify(directory: Path, tag: str | None = None, platform: str = "all",
           allow_unsigned: bool = False, allow_dev: bool = False,
           skip_contents: bool = False,
           gpg_verify: bool = False,
           security_md: Path = DEFAULT_SECURITY_MD,
           expected_fpr: str = RELEASE_GPG_FPR) -> Report:
    rep = Report(directory=str(directory), platform=platform)
    directory = Path(directory)
    if not directory.is_dir():
        rep.error(f"directory not found or not a directory: {directory}")
        return rep
    platforms = list(PLATFORMS) if platform == "all" else [platform]

    detected: dict[str, str] = {}
    try:
        names = sorted(p.name for p in directory.iterdir() if p.is_file())
    except OSError as exc:
        rep.error(f"cannot list directory {directory}: {exc}")
        return rep
    for name in names:
        match = _BUNDLE_RE.match(name)
        if match:
            detected[name] = match.group(1)
    versions = sorted(set(detected.values()))

    if tag is not None:
        if not TAG_RE.match(tag) and not DEV_RE.match(tag):
            rep.error(f"version: --tag {tag!r} does not match the release "
                      f"tag pattern")
        elif DEV_RE.match(tag) and not allow_dev:
            rep.error(f"version: --tag {tag!r} is a dev label; pass "
                      f"--allow-dev for a dry run")
        rep.version = tag
        for name, found in detected.items():
            if found != tag:
                rep.error(f"version: {name} embeds {found!r}, expected "
                          f"--tag {tag!r}")
    elif len(versions) == 1:
        rep.version = versions[0]
        if DEV_RE.match(versions[0]) and not allow_dev:
            rep.error(f"version: bundles carry dev label "
                      f"{versions[0]!r}; pass --allow-dev for a dry run")
        elif not TAG_RE.match(versions[0]) and not DEV_RE.match(versions[0]):
            rep.error(f"version: bundle label {versions[0]!r} does not "
                      f"match the release tag pattern")
    elif len(versions) > 1:
        rep.error(f"version: bundles embed inconsistent labels "
                  f"{versions}; all bundles must share one version")
        rep.version = versions[0]

    bindir = directory / "bin"
    if not detected and bindir.is_dir():
        if rep.version is None:
            match = _DIR_VERSION_RE.search(str(directory.resolve()))
            if match:
                rep.version = match.group(1)
            else:
                rep.warn("version: no bundle filenames or --tag to check "
                         "the version against")
        if not skip_contents:
            try:
                check_extracted_layout(directory, rep)
            except OSError as exc:
                rep.error(f"contents: cannot inspect extracted bin/: {exc}")
        return rep
    if not detected:
        rep.error("bundles: no release bundles (mastercoin-core-<tag>-*) "
                  "and no extracted bin/ directory found")
        return rep

    if rep.version is None:
        rep.error("version: cannot determine the bundle version")
        return rep
    expected = expected_bundle_names(rep.version, platforms)
    if "macos" in platforms:
        dmg_name = f"mastercoin-core-{rep.version}-{_MACOS_DMG_SUFFIX}"
        if dmg_name in detected:
            expected[dmg_name] = "macos"
    rep.bundles = sorted(expected)
    for name in expected:
        if name not in detected:
            rep.error(f"bundles: missing expected bundle {name} "
                      f"for platform {platform}")
    for name, found in detected.items():
        if found == rep.version and name not in expected:
            rep.error(f"bundles: unexpected bundle {name} for platform "
                      f"{platform}")

    sums_path = directory / "SHA256SUMS"
    if not sums_path.is_file():
        rep.error("SHA256SUMS: file is missing from the release directory")
        return rep
    entries = parse_sha256sums(sums_path, rep)
    for name in expected:
        if name not in entries:
            rep.error(f"SHA256SUMS: no entry for {name} (unlisted bundle)")
    for name in sorted(entries):
        if name not in expected:
            rep.error(f"SHA256SUMS: unexpected entry {name}")
    for name, wanted in sorted(entries.items()):
        target = directory / name
        if not target.is_file():
            rep.error(f"SHA256SUMS: listed file {name} does not exist")
            continue
        try:
            actual = sha256_file(target)
        except OSError as exc:
            rep.error(f"SHA256SUMS: cannot hash {name}: {exc}")
            continue
        if actual != wanted:
            rep.error(f"SHA256SUMS: hash mismatch for {name} "
                      f"(listed {wanted[:12]}..., computed {actual[:12]}...)")
        else:
            rep.hashed.append(name)
    for name in expected:
        per_bundle = directory / f"{name}.sha256"
        if not per_bundle.is_file():
            rep.warn(f"SHA256SUMS: per-bundle {name}.sha256 not present")
            continue
        sub = parse_sha256sums(per_bundle, rep)
        if set(sub.keys()) != {name}:
            rep.error(f"SHA256SUMS: {name}.sha256 must list only {name}")
        elif name in entries and sub[name] != entries[name]:
            rep.error(f"SHA256SUMS: {name}.sha256 disagrees with SHA256SUMS")

    _check_signature(directory, rep, allow_unsigned, gpg_verify=gpg_verify,
                     security_md=security_md, expected_fpr=expected_fpr)

    if not skip_contents:
        for name, plat in sorted(expected.items()):
            target = directory / name
            if not target.is_file():
                continue
            if name.endswith(".tar.gz"):
                check_tar_contents(target, plat, rep)
                rep.contents_checked.append(name)
            elif name.endswith(".zip"):
                check_zip_contents(target, plat, rep)
                rep.contents_checked.append(name)
    return rep


def _render(rep: Report) -> str:
    lines = [f"ERROR {e}" for e in rep.errors]
    lines += [f"WARN {w}" for w in rep.warnings]
    if rep.ok:
        version = rep.version or "unknown"
        lines.append(
            f"OK: verified {len(rep.bundles)} bundle(s) for {version} "
            f"({rep.platform}): {len(rep.hashed)} hash(es) matched, "
            f"{len(rep.contents_checked)} archive(s) inspected")
    else:
        lines.append(f"FAIL: {len(rep.errors)} error(s) in "
                     f"{rep.directory}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("directory", type=Path,
                    help="release artifact directory to verify")
    ap.add_argument("--tag", default=None,
                    help="expected version label (e.g. v24.1.0)")
    ap.add_argument("--platform", default="all", choices=(*PLATFORMS, "all"),
                    help="platform(s) required (default: all)")
    ap.add_argument("--allow-unsigned", action="store_true",
                    help="warn instead of failing when SHA256SUMS.asc "
                         "is missing (pre-ceremony dry run)")
    ap.add_argument("--allow-dev", action="store_true",
                    help="accept dev-<short-sha> bundle labels")
    ap.add_argument("--skip-contents", action="store_true",
                    help="hash/metadata checks only; do not open archives")
    ap.add_argument("--gpg-verify", action="store_true",
                    help="cryptographically verify SHA256SUMS.asc in an "
                         "isolated temp keyring seeded from --security-md")
    ap.add_argument("--security-md", type=Path, default=DEFAULT_SECURITY_MD,
                    help="path to SECURITY.md containing the release PGP key")
    ap.add_argument("--expected-fpr", default=RELEASE_GPG_FPR,
                    help="expected 40-hex GPG signing fingerprint")
    ap.add_argument("--json", action="store_true",
                    help="emit a JSON report")
    args = ap.parse_args(argv)

    rep = verify(args.directory, tag=args.tag, platform=args.platform,
                 allow_unsigned=args.allow_unsigned,
                 allow_dev=args.allow_dev,
                 skip_contents=args.skip_contents,
                 gpg_verify=args.gpg_verify,
                 security_md=args.security_md,
                 expected_fpr=args.expected_fpr)
    print(json.dumps(asdict(rep), indent=2) if args.json else _render(rep))
    return 0 if rep.ok else 1


if __name__ == "__main__":
    sys.exit(main())


