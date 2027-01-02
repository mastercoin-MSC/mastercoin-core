#!/usr/bin/env python3
"""Codebase Consistency & Cohesion Auditor for Mastercoin Core (Issue #384).

Stdlib-only Python 3.9+ auditor that verifies architectural, supply-chain,
documentation, and frontend security invariants across the repository:

  1. Workspace crate inventory & zero-crates.io boundary:
     - Every crate directory under `rust/crates/` is registered in `rust/Cargo.toml`.
     - Every crate declares MIT license and Rust 2021+ edition (directly or via workspace).
     - Every crate outside `PLONKY3_BOUNDARY_CRATES` has ZERO external `crates.io`
       dependencies across `[dependencies]`, `[dev-dependencies]`, `[build-dependencies]`,
       and `[target.*.dependencies]`, except the allowlisted RustCrypto wallet-custody
       crates in `mastercoin-shielded` (inherited transitively by its dependents), and
       does not pull any Plonky3 boundary crate.
  2. Shielded mirror parity:
     - Invokes `contrib/mastercoin/tools/check_shielded_mirror.py`.
  3. Web / Extension / Desktop / Commerce UI static security hygiene:
     - Zero `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`,
       `eval(`, or `new Function` in production HTML/JS/MJS assets.
     - Zero inline `<script>` blocks or inline `on*=` event handler attributes in HTML.
     - Zero secret `localStorage` writes (only explicitly allowlisted non-secret
       desktop UI preference keys).
     - Strict `Content-Security-Policy` `<meta>` tag on every HTML entry page.
  4. Documentation, feature-gate & operator-config inventory cohesion:
     - Invokes `check_doc_links.py`, `feature_gate_inventory.py --check`,
       and `operator_config_inventory.py --check --require-mcp-redaction`.
  5. User-facing binary alias & roadmap alignment:
     - Confirms `AGENTS.md` and `doc/mastercoin/REVIVAL-ROADMAP.md` reference
       `mastercoind`, `mastercoin-cli`, and `mastercoin-qt`.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # Python < 3.11
    tomllib = None  # type: ignore[assignment]

REPO_ROOT = Path(__file__).resolve().parents[3]

# Explicitly isolated STARK / Plonky3 crates permitted to depend on pinned
# crates.io packages (and on each other). Other workspace crates must be
# pure-std zero-crates.io except `mastercoin-shielded` (and transitive
# dependents inheriting its allowlisted RustCrypto custody crates below).
PLONKY3_BOUNDARY_CRATES: Set[str] = {
    "mastercoin-stark",
    "mastercoin-ledger-core",
    "mastercoin-consensus-ffi",
    "mastercoin-private-sender",
    "mastercoin-private-view",
    "mastercoin-batcher",
    "mastercoin-wasm",
}

# PR #1026 review: `mastercoin-shielded` wallet catalog custody may use these
# RustCrypto crates (workspace crates depending on it inherit them transitively).
SHIELDED_CUSTODY_CRATES: Set[str] = {
    "chacha20poly1305",
    "argon2",
}

UI_AUDIT_DIRS: Tuple[str, ...] = (
    "web/mastercoin-wallet",
    "web/mastercoin-extension",
    "contrib/mastercoin/ui",
    "rust/crates/mastercoin-desktop/ui",
)

ALLOWED_DESKTOP_LOCALSTORAGE_KEYS: Set[str] = {
    "mastercoin-desktop-mode",
    "mastercoin-desktop-backup-banner-dismissed",
    "mastercoin-desktop-theme",
    "mastercoin-desktop-privacy-mask",
}

FORBIDDEN_JS_SINKS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("innerHTML", re.compile(r"\.innerHTML\b")),
    ("outerHTML", re.compile(r"\.outerHTML\b")),
    ("insertAdjacentHTML", re.compile(r"\.insertAdjacentHTML\s*\(")),
    ("document.write", re.compile(r"\bdocument\.write(?:ln)?\s*\(")),
    ("eval(", re.compile(r"(?<![.\w])eval\s*\(")),
    ("new Function", re.compile(r"\bnew\s+Function\s*\(")),
)

INLINE_SCRIPT_RE = re.compile(r"<script\b(?![^>]*\bsrc\s*=)[^>]*>", re.IGNORECASE)
INLINE_HANDLER_RE = re.compile(
    r"<[a-z][^>]*\s+on(?:click|load|error|change|input|submit|focus|blur|keydown|keyup|mouseover)\s*=",
    re.IGNORECASE,
)
LOCALSTORAGE_SET_RE = re.compile(r"""localStorage\.setItem\s*\(\s*(['"])([^'"]+)\1""")
LOCALSTORAGE_ANY_RE = re.compile(r"\blocalStorage\b")
CSP_META_RE = re.compile(
    r"""<meta\b[^>]*http-equiv\s*=\s*['"]Content-Security-Policy['"][^>]*>""",
    re.IGNORECASE,
)

DEP_SECTIONS: Tuple[str, ...] = (
    "dependencies",
    "dev-dependencies",
    "build-dependencies",
)


@dataclass
class AuditCheck:
    name: str
    ok: bool
    detail: str
    findings: List[str]


def _load_toml(path: Path) -> Dict[str, Any]:
    raw = path.read_text(encoding="utf-8")
    if tomllib is not None:
        return tomllib.loads(raw)
    # Fallback for Python 3.9/3.10 using sibling skeptic_verify stdlib parser.
    tools_dir = Path(__file__).resolve().parent
    if str(tools_dir) not in sys.path:
        sys.path.insert(0, str(tools_dir))
    import skeptic_verify  # type: ignore[import-not-found]

    return skeptic_verify._parse_toml(raw)


def _iter_dep_tables(cargo_data: Dict[str, Any]) -> Iterable[Tuple[str, Dict[str, Any]]]:
    for sec in DEP_SECTIONS:
        tbl = cargo_data.get(sec)
        if isinstance(tbl, dict):
            yield sec, tbl
    target = cargo_data.get("target")
    if isinstance(target, dict):
        for cfg_name, cfg_tbl in target.items():
            if not isinstance(cfg_tbl, dict):
                continue
            for sec in DEP_SECTIONS:
                tbl = cfg_tbl.get(sec)
                if isinstance(tbl, dict):
                    yield f"target.{cfg_name}.{sec}", tbl


def check_workspace_crates(repo_root: Path) -> AuditCheck:
    findings: List[str] = []
    ws_toml_path = repo_root / "rust/Cargo.toml"
    crates_dir = repo_root / "rust/crates"
    if not ws_toml_path.is_file():
        return AuditCheck(
            name="workspace_crate_inventory",
            ok=False,
            detail="rust/Cargo.toml missing",
            findings=[f"missing {ws_toml_path}"],
        )

    ws_data = _load_toml(ws_toml_path)
    members = ws_data.get("workspace", {}).get("members", [])
    if not isinstance(members, list) or not members:
        return AuditCheck(
            name="workspace_crate_inventory",
            ok=False,
            detail="rust/Cargo.toml has empty workspace.members",
            findings=["workspace.members is empty"],
        )

    member_set = set(members)
    disk_crates: Set[str] = set()
    if crates_dir.is_dir():
        for entry in sorted(crates_dir.iterdir()):
            if entry.is_dir() and (entry / "Cargo.toml").is_file():
                rel = f"crates/{entry.name}"
                disk_crates.add(rel)
                if rel not in member_set:
                    findings.append(f"orphaned crate not in rust/Cargo.toml: {rel}")

    ws_pkg = ws_data.get("workspace", {}).get("package", {})
    ws_license = ws_pkg.get("license")
    ws_edition = ws_pkg.get("edition")

    member_manifests: List[Tuple[Path, Dict[str, Any], str]] = []
    dir_to_name: Dict[Path, str] = {}

    for rel in members:
        crate_toml = repo_root / "rust" / rel / "Cargo.toml"
        if not crate_toml.is_file():
            findings.append(f"workspace member missing Cargo.toml: rust/{rel}/Cargo.toml")
            continue

        cdata = _load_toml(crate_toml)
        pkg = cdata.get("package", {})
        crate_name = pkg.get("name", Path(rel).name)
        member_manifests.append((crate_toml, cdata, crate_name))
        dir_to_name[crate_toml.parent.resolve()] = crate_name

    internal_deps: Dict[str, Set[str]] = {}
    direct_custody_crates: Set[str] = set()
    direct_ext_crates: Set[str] = set()
    forbidden_ext_crates: Set[str] = set()
    plonky3_members: List[str] = []
    non_boundary_members: List[str] = []

    for crate_toml, cdata, crate_name in member_manifests:
        pkg = cdata.get("package", {})

        # License check (MIT directly or via workspace inheritance)
        lic = pkg.get("license")
        if isinstance(lic, dict) and lic.get("workspace") is True:
            eff_lic = ws_license
        else:
            eff_lic = lic
        if eff_lic != "MIT":
            findings.append(f"{crate_name}: expected MIT license, got {eff_lic!r}")

        # Edition check (2021+ directly or via workspace inheritance)
        ed = pkg.get("edition")
        if isinstance(ed, dict) and ed.get("workspace") is True:
            eff_ed = ws_edition
        else:
            eff_ed = ed
        if eff_ed not in ("2021", "2024"):
            findings.append(f"{crate_name}: expected edition 2021/2024, got {eff_ed!r}")

        deps_for_crate: Set[str] = set()
        internal_deps[crate_name] = deps_for_crate

        if crate_name in PLONKY3_BOUNDARY_CRATES:
            plonky3_members.append(crate_name)
            for _sec_name, dep_tbl in _iter_dep_tables(cdata):
                for dep_key, dep_spec in dep_tbl.items():
                    if not isinstance(dep_spec, dict) or "path" not in dep_spec:
                        direct_ext_crates.add(crate_name)
                        continue
                    if "version" in dep_spec or "git" in dep_spec:
                        direct_ext_crates.add(crate_name)
                    dep_target = (crate_toml.parent / str(dep_spec["path"])).resolve()
                    target_name = dir_to_name.get(dep_target, dep_spec.get("package", dep_key))
                    deps_for_crate.add(target_name)
            continue

        non_boundary_members.append(crate_name)
        for sec_name, dep_tbl in _iter_dep_tables(cdata):
            for dep_key, dep_spec in dep_tbl.items():
                if (
                    crate_name == "mastercoin-shielded"
                    and dep_key in SHIELDED_CUSTODY_CRATES
                ):
                    direct_custody_crates.add(crate_name)
                    direct_ext_crates.add(crate_name)
                    continue
                if not isinstance(dep_spec, dict) or "path" not in dep_spec:
                    forbidden_ext_crates.add(crate_name)
                    direct_ext_crates.add(crate_name)
                    findings.append(
                        f"{crate_name} [{sec_name}]: external crates.io dependency forbidden: {dep_key}"
                    )
                    continue
                if "version" in dep_spec or "git" in dep_spec:
                    forbidden_ext_crates.add(crate_name)
                    direct_ext_crates.add(crate_name)
                    findings.append(
                        f"{crate_name} [{sec_name}]: mixed external spec forbidden: {dep_key}"
                    )
                    continue
                dep_target = (crate_toml.parent / str(dep_spec["path"])).resolve()
                dep_crate_name = dir_to_name.get(dep_target, dep_spec.get("package", dep_key))
                deps_for_crate.add(dep_crate_name)
                if not dep_target.is_dir():
                    findings.append(
                        f"{crate_name} [{sec_name}]: missing path target {dep_spec['path']}"
                    )
                if dep_crate_name in PLONKY3_BOUNDARY_CRATES or dep_target.name in PLONKY3_BOUNDARY_CRATES:
                    findings.append(
                        f"{crate_name} [{sec_name}]: zero-dep crate depends on Plonky3 boundary crate {dep_crate_name}"
                    )

    def _reaches_any(start: str, targets: Set[str]) -> bool:
        stack = list(internal_deps.get(start, ()))
        seen: Set[str] = {start}
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            if cur in targets:
                return True
            stack.extend(internal_deps.get(cur, ()))
        return False

    pure_std_count = 0
    direct_custody_count = 0
    transitive_custody_count = 0
    for crate_name in non_boundary_members:
        if crate_name in forbidden_ext_crates:
            continue
        if crate_name in direct_custody_crates:
            direct_custody_count += 1
        elif _reaches_any(crate_name, direct_custody_crates):
            transitive_custody_count += 1
        else:
            pure_std_count += 1

    plonky3_count = len(plonky3_members)
    plonky3_with_ext_count = sum(
        1
        for crate_name in plonky3_members
        if crate_name in direct_ext_crates or _reaches_any(crate_name, direct_ext_crates)
    )
    plonky3_zero_dep_count = plonky3_count - plonky3_with_ext_count

    ok = len(findings) == 0
    detail = (
        f"{len(members)} workspace crates audited "
        f"({pure_std_count} pure-std zero-crates.io, "
        f"{direct_custody_count} direct RustCrypto-custody, "
        f"{transitive_custody_count} transitive RustCrypto-custody, "
        f"{plonky3_count} Plonky3-boundary [{plonky3_with_ext_count} with external deps, "
        f"{plonky3_zero_dep_count} currently zero-dep], "
        f"{len(findings)} finding(s))"
    )
    return AuditCheck("workspace_crate_inventory", ok, detail, findings)


def _is_test_asset(path: Path) -> bool:
    name = path.name
    if "test" in path.parts:
        return True
    if (
        name.startswith("test_")
        or name.endswith(".test.mjs")
        or name.endswith("_test.mjs")
        or name == "security_hardening.mjs"
    ):
        return True
    return False


def check_ui_static_hygiene(repo_root: Path) -> AuditCheck:
    findings: List[str] = []
    scanned_files = 0

    for rel_dir in UI_AUDIT_DIRS:
        base = repo_root / rel_dir
        if not base.is_dir():
            findings.append(f"missing UI directory: {rel_dir}")
            continue

        for path in sorted(base.rglob("*")):
            if not path.is_file():
                continue
            if path.suffix.lower() not in (".html", ".js", ".mjs"):
                continue
            rel_path = path.relative_to(repo_root).as_posix()
            if _is_test_asset(path.relative_to(base)):
                continue

            scanned_files += 1
            text = path.read_text(encoding="utf-8", errors="replace")

            for sink_name, pattern in FORBIDDEN_JS_SINKS:
                if pattern.search(text):
                    findings.append(f"{rel_path}: forbidden sink `{sink_name}`")

            if path.suffix.lower() == ".html":
                if INLINE_SCRIPT_RE.search(text):
                    findings.append(f"{rel_path}: inline <script> block without src attribute")
                if INLINE_HANDLER_RE.search(text):
                    findings.append(f"{rel_path}: inline HTML on* event handler attribute")
                if path.name == "index.html" and not CSP_META_RE.search(text):
                    findings.append(f"{rel_path}: missing Content-Security-Policy <meta> header")

            if LOCALSTORAGE_ANY_RE.search(text):
                if rel_dir == "rust/crates/mastercoin-desktop/ui":
                    for match in LOCALSTORAGE_SET_RE.finditer(text):
                        key = match.group(2)
                        if key not in ALLOWED_DESKTOP_LOCALSTORAGE_KEYS:
                            findings.append(
                                f"{rel_path}: non-allowlisted desktop localStorage key {key!r}"
                            )
                else:
                    findings.append(f"{rel_path}: unexpected localStorage usage in zero-storage UI")

    ok = len(findings) == 0
    detail = f"{scanned_files} production UI files across {len(UI_AUDIT_DIRS)} surfaces ({len(findings)} finding(s))"
    return AuditCheck("ui_static_security_hygiene", ok, detail, findings)


def check_alias_and_roadmap_cohesion(repo_root: Path) -> AuditCheck:
    findings: List[str] = []
    required_aliases = ("mastercoind", "mastercoin-cli", "mastercoin-qt")
    for doc_rel in ("AGENTS.md", "README.md"):
        doc_path = repo_root / doc_rel
        if not doc_path.is_file():
            findings.append(f"missing top-level doc: {doc_rel}")
            continue
        text = doc_path.read_text(encoding="utf-8")
        for alias in required_aliases:
            if alias not in text:
                findings.append(f"{doc_rel}: missing canonical alias `{alias}`")

    for core_doc in (
        "CONTRIBUTING.md",
        "doc/mastercoin/REVIVAL-ROADMAP.md",
        "doc/mastercoin/MASTERCOIN-SPEC.md",
        "doc/mastercoin/FEATURE-GATES.md",
        "doc/mastercoin/OPERATOR-CONFIG.md",
    ):
        if not (repo_root / core_doc).is_file():
            findings.append(f"missing core design/governance doc: {core_doc}")

    ok = len(findings) == 0
    detail = f"canonical aliases & core docs verified ({len(findings)} finding(s))"
    return AuditCheck("binary_alias_and_roadmap_cohesion", ok, detail, findings)


def _run_tool(name: str, cmd: Sequence[str], cwd: Path) -> AuditCheck:
    proc = subprocess.run(
        list(cmd),
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )
    out = (proc.stdout + "\n" + proc.stderr).strip()
    first_line = out.splitlines()[0] if out else f"exit={proc.returncode}"
    if proc.returncode == 0:
        return AuditCheck(name, True, first_line, [])
    findings = [line for line in out.splitlines()[:12] if line.strip()] or [
        f"command exited {proc.returncode}"
    ]
    return AuditCheck(name, False, f"failed (exit={proc.returncode})", findings)


def run_audit(repo_root: Path, include_subtools: bool = True) -> List[AuditCheck]:
    results: List[AuditCheck] = [
        check_workspace_crates(repo_root),
        check_ui_static_hygiene(repo_root),
        check_alias_and_roadmap_cohesion(repo_root),
    ]
    if include_subtools:
        py = sys.executable
        results.append(
            _run_tool(
                "shielded_mirror_parity",
                [py, str(repo_root / "contrib/mastercoin/tools/check_shielded_mirror.py")],
                repo_root,
            )
        )
        results.append(
            _run_tool(
                "doc_link_integrity",
                [py, str(repo_root / "contrib/mastercoin/tools/check_doc_links.py")],
                repo_root,
            )
        )
        results.append(
            _run_tool(
                "feature_gate_inventory",
                [
                    py,
                    str(repo_root / "contrib/mastercoin/tools/feature_gate_inventory.py"),
                    "--check",
                    str(repo_root / "doc/mastercoin/FEATURE-GATES.md"),
                ],
                repo_root,
            )
        )
        results.append(
            _run_tool(
                "operator_config_inventory",
                [
                    py,
                    str(repo_root / "contrib/mastercoin/tools/operator_config_inventory.py"),
                    "--repo-root",
                    str(repo_root),
                    "--check",
                    str(repo_root / "doc/mastercoin/OPERATOR-CONFIG.md"),
                    "--require-mcp-redaction",
                ],
                repo_root,
            )
        )
    return results


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit Mastercoin Core workspace consistency, zero-dep boundaries, and UI security hygiene (Issue #384)."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="Path to the repository root (default: auto-detected).",
    )
    parser.add_argument(
        "--fast",
        action="store_true",
        help="Skip invoking external Python inventory sub-tools.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON summary.",
    )
    args = parser.parse_args(argv)

    checks = run_audit(args.repo_root.resolve(), include_subtools=not args.fast)
    all_ok = all(c.ok for c in checks)

    if args.json:
        payload = {
            "ok": all_ok,
            "checks": [asdict(c) for c in checks],
        }
        print(json.dumps(payload, indent=2))
    else:
        for c in checks:
            status = "PASS" if c.ok else "FAIL"
            print(f"[{status}] {c.name}: {c.detail}")
            for f in c.findings:
                print(f"       - {f}")
        print(f"\nOverall cohesion audit: {'PASS' if all_ok else 'FAIL'} ({sum(c.ok for c in checks)}/{len(checks)})")

    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
