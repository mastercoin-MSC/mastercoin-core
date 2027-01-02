#!/usr/bin/env python3
"""Swap-garden offline integrity verifier and live PR-stack readiness reporter.

Pure Python 3 standard library only (zero external imports).

Offline mode (default) scans the repository working tree (or ``--repo-root``)
and runs five checks:
  1. ``unsafe_audit_swap_crate`` — fails on any ``unsafe fn`` / ``unsafe impl`` /
     ``unsafe trait`` in ``rust/crates/mastercoin-swap/src/``, brace-matches
     every ``unsafe { ... }`` block (comment-stripped, string-aware), verifies
     every statement inside every block belongs to the narrow audited allowlist
     (``write_volatile`` zeroization, ``as_bytes_mut`` secret-buffer scrubbing,
     or Windows ``BCryptGenRandom``), and enforces the baseline ratchet ceiling
     (``<= 42`` blocks on ``origin/main``).
  2. ``zero_external_crates_in_swap`` — verifies
     ``rust/crates/mastercoin-swap/Cargo.toml`` declares only local
     ``path = ...`` dependencies across all dependency sections (including
     ``[target.*]`` tables).
  3. ``desktop_ui_no_xss_sinks`` — verifies zero ``.innerHTML``,
     ``.outerHTML``, or ``insertAdjacentHTML`` sinks in
     ``rust/crates/mastercoin-desktop/ui/app.js`` after stripping comments.
  4. ``evm_escrow_contract_present`` — inspects
     ``contracts/evm/MastercoinXmrEvmSwap.sol`` (comment-stripped) for
     ``nonReentrant`` and ``MAX_LOCK_DURATION``: returns ``HARDENED`` when both
     are present, ``PENDING_PR`` (non-failing) when the file exists without
     them (open PR #1244), or ``FAIL`` if the contract file is missing.
  5. ``ct_disasm_gate`` — if ``contrib/mastercoin/tools/check_swap_ct_disasm.py``
     and ``rust/target/release/mastercoin-swap`` both exist, executes the CT
     disassembly gate and reports its verdict; otherwise reports ``SKIPPED``
     (``PENDING_PR`` if script absent, ``NO_BINARY`` if release binary absent),
     or ``FAIL`` when ``--require-ct`` is passed.

Live mode (``--live-prs``) queries ``gh pr view`` across the tracked swap PR
stack and prints a readiness table (state, head SHA, CI rollup summary, latest
QA verdict lines, and AGENTS.md tier class ``1-of-1`` vs ``2-of-2``).

Exit status is 0 when no check has status ``FAIL`` (``PASS``, ``HARDENED``,
``PENDING_PR``, and ``SKIPPED`` are non-failing), and 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tomllib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

REPO_SLUG = "mastercoin-MSC/mastercoin-core"
DEFAULT_REPO_ROOT = Path(__file__).resolve().parents[3]

# Baseline ratchet for audited `unsafe { ... }` blocks in
# `rust/crates/mastercoin-swap/src/` on origin/main. Lower this number whenever
# a block is removed; never raise it without an explicit security review.
MAX_UNSAFE_BLOCKS = 42

TRACKED_SWAP_PRS: tuple[int, ...] = (
    947,
    977,
    1050,
    1051,
    1069,
    1109,
    1202,
    1225,
    1228,
    1240,
    1241,
    1243,
    1244,
    1245,
    1258,
    1265,
    1266,
)

# Strict full-statement patterns allowed inside `unsafe { ... }` blocks.
_WRITE_VOLATILE_RE = re.compile(
    r"^(?:core|std)::ptr::write_volatile\(\s*[A-Za-z_][A-Za-z0-9_]*\s*,\s*0(?:u8|u16|u32|u64|usize)?\s*\)$"
)
_AS_BYTES_MUT_CALL_RE = re.compile(
    r"^(?:scrub_bytes|zeroize_bytes|zeroize_slice)\(\s*[A-Za-z_][A-Za-z0-9_.]*\.as_bytes_mut\(\)\s*\)$"
)
_AS_BYTES_MUT_BARE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*\.as_bytes_mut\(\)$")
_NON_VOLATILE_ZEROIZE_LOOP_RE = re.compile(
    r"^for\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+[A-Za-z_][A-Za-z0-9_.]*\.as_bytes_mut\(\)\s*"
    r"\{\s*\*\s*\1\s*=\s*0(?:u8)?\s*;?\s*\}$"
)
_BCRYPT_GEN_RANDOM_RE = re.compile(
    r"^BCryptGenRandom\(\s*core::ptr::null_mut\(\)\s*,\s*"
    r"[A-Za-z_][A-Za-z0-9_]*\.as_mut_ptr\(\)\s*,\s*"
    r"[A-Za-z_][A-Za-z0-9_]*\.len\(\)\s+as\s+u32\s*,\s*"
    r"BCRYPT_USE_SYSTEM_PREFERRED_RNG\s*,?\s*\)$"
)

_UNSAFE_DECL_RE = re.compile(r"\bunsafe\s+(fn|impl|trait|extern)\b")
_UNSAFE_BLOCK_RE = re.compile(r"\bunsafe\s*\{")
_XSS_SINK_RE = re.compile(r"\.(?:innerHTML|outerHTML)\b|\binsertAdjacentHTML\b")
_NON_REENTRANT_RE = re.compile(r"\bnonReentrant\b")
_MAX_LOCK_DURATION_RE = re.compile(r"\bMAX_LOCK_DURATION\b")

_TWO_OF_TWO_PREFIXES: tuple[str, ...] = (
    "src/",
    "depends/",
    ".github/",
    "contracts/",
    "rust/crates/mastercoin-shielded/",
    "rust/crates/mastercoin-stark/",
    "rust/crates/mastercoin-swap/",
    "rust/crates/mastercoin-perps/",
    "rust/crates/mastercoin-pqsb/",
    "rust/crates/mastercoin-ledger-core/",
    "rust/crates/mastercoin-consensus-ffi/",
    "rust/crates/mastercoin-badge/",
    "rust/crates/mastercoin-desktop/src/swap_",
)

_VERDICT_LINE_RE = re.compile(
    r"\b(?:QA|VERDICT|PASS|FAIL|BLOCK|BLOCKER|APPROVED|CHANGES[_ ]REQUESTED)\b",
    re.IGNORECASE,
)


@dataclass
class CheckResult:
    name: str
    status: str  # PASS | HARDENED | PENDING_PR | SKIPPED | FAIL
    summary: str
    details: dict[str, Any] = field(default_factory=dict)


def _match_rust_raw_string_start(src: str, i: int) -> int | None:
    """If ``src[i:]`` starts a Rust raw (byte) string, return hash count."""
    n = len(src)
    j = i
    if j < n and src[j] == "b":
        j += 1
    if j >= n or src[j] != "r":
        return None
    j += 1
    hashes = 0
    while j < n and src[j] == "#":
        hashes += 1
        j += 1
    if j < n and src[j] == '"':
        return hashes
    return None


def _consume_rust_raw_string(src: str, i: int, hashes: int) -> int:
    """Return index immediately after closing delimiter of a Rust raw string."""
    n = len(src)
    j = i + (1 if src[i] == "b" else 0) + 1 + hashes + 1
    closing = '"' + ("#" * hashes)
    end = src.find(closing, j)
    return n if end == -1 else end + len(closing)


def _consume_rust_char_literal(src: str, i: int) -> int | None:
    """If ``src[i:]`` is a Rust char literal (not a lifetime), return end index."""
    n = len(src)
    if i + 2 >= n or src[i] != "'":
        return None
    if src[i + 1] == "\\":
        j = i + 2
        if j >= n:
            return None
        if src[j] == "u" and j + 1 < n and src[j + 1] == "{":
            close = src.find("}", j + 2)
            if close != -1 and close + 1 < n and src[close + 1] == "'":
                return close + 2
            return None
        if src[j] == "x" and j + 3 < n and src[j + 3] == "'":
            return j + 4
        if j + 1 < n and src[j + 1] == "'":
            return j + 2
        return None
    if src[i + 1] not in ("\n", "\r") and src[i + 2] == "'":
        return i + 3
    return None


def _scan_rust(src: str, *, blank_literals: bool = False) -> str:
    """Strip Rust ``//`` and nested ``/* */`` comments, preserving newlines.

    When ``blank_literals`` is True, string and char literal contents are
    replaced with spaces (newlines preserved) so token scans ignore text inside
    literals while keeping offsets and line numbers aligned.
    """
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        # Line comment
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        # Nested block comment
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            out.append(" ")
            continue
        # Raw string or raw byte string
        raw_hashes = _match_rust_raw_string_start(src, i)
        if raw_hashes is not None:
            end = _consume_rust_raw_string(src, i, raw_hashes)
            seg = src[i:end]
            if blank_literals:
                out.append("".join("\n" if c == "\n" else " " for c in seg))
            else:
                out.append(seg)
            i = end
            continue
        # Normal string or byte string
        if ch == '"' or (ch == "b" and i + 1 < n and src[i + 1] == '"'):
            start = i
            i += 2 if ch == "b" else 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if src[i] == '"':
                    i += 1
                    break
                i += 1
            seg = src[start:i]
            if blank_literals:
                out.append("".join("\n" if c == "\n" else " " for c in seg))
            else:
                out.append(seg)
            continue
        # Byte char literal b'...'
        if ch == "b" and i + 1 < n and src[i + 1] == "'":
            end = _consume_rust_char_literal(src, i + 1)
            if end is not None:
                seg = src[i:end]
                out.append(" " * len(seg) if blank_literals else seg)
                i = end
                continue
        # Char literal (avoiding lifetimes like 'a / 'static)
        if ch == "'":
            end = _consume_rust_char_literal(src, i)
            if end is not None:
                seg = src[i:end]
                out.append(" " * len(seg) if blank_literals else seg)
                i = end
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_c_style_comments(src: str, *, allow_backtick: bool) -> str:
    """Strip ``//`` and ``/* */`` comments while preserving strings and newlines."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            i += 2
            while i < n:
                if src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    i += 2
                    break
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            out.append(" ")
            continue
        if ch in ('"', "'") or (allow_backtick and ch == "`"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = src[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(src[i + 1])
                    i += 2
                    continue
                if c == quote:
                    i += 1
                    break
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _find_matching_brace_rust(src_no_comments: str, open_brace_idx: int) -> int | None:
    """Return index of matching ``}`` respecting Rust string/char literals."""
    n = len(src_no_comments)
    i = open_brace_idx + 1
    depth = 1
    while i < n and depth > 0:
        ch = src_no_comments[i]
        raw_hashes = _match_rust_raw_string_start(src_no_comments, i)
        if raw_hashes is not None:
            i = _consume_rust_raw_string(src_no_comments, i, raw_hashes)
            continue
        if ch == '"' or (ch == "b" and i + 1 < n and src_no_comments[i + 1] == '"'):
            i += 2 if ch == "b" else 1
            while i < n:
                if src_no_comments[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if src_no_comments[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        if ch == "b" and i + 1 < n and src_no_comments[i + 1] == "'":
            end = _consume_rust_char_literal(src_no_comments, i + 1)
            if end is not None:
                i = end
                continue
        if ch == "'":
            end = _consume_rust_char_literal(src_no_comments, i)
            if end is not None:
                i = end
                continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return None


def _classify_unsafe_block(body: str) -> tuple[bool, list[str], bool]:
    """Validate an ``unsafe { ... }`` body against the narrow audited allowlist.

    Returns ``(allowed, categories, has_non_volatile_zeroize)``.
    """
    norm = " ".join(body.split())
    if not norm:
        return False, ["empty"], False
    if _NON_VOLATILE_ZEROIZE_LOOP_RE.fullmatch(norm):
        return True, ["as_bytes_mut", "non_volatile_zeroize"], True

    stmts = [s.strip() for s in norm.split(";") if s.strip()]
    if not stmts:
        return False, ["empty"], False

    categories: list[str] = []
    for stmt in stmts:
        if _WRITE_VOLATILE_RE.fullmatch(stmt):
            categories.append("write_volatile")
        elif _AS_BYTES_MUT_CALL_RE.fullmatch(stmt) or _AS_BYTES_MUT_BARE_RE.fullmatch(stmt):
            categories.append("as_bytes_mut")
        elif _BCRYPT_GEN_RANDOM_RE.fullmatch(stmt):
            categories.append("BCryptGenRandom")
        else:
            return False, ["unallowlisted"], False
    return True, categories, False


def check_unsafe_audit_swap_crate(repo_root: Path) -> CheckResult:
    swap_src = repo_root / "rust" / "crates" / "mastercoin-swap" / "src"
    if not swap_src.is_dir():
        return CheckResult(
            name="unsafe_audit_swap_crate",
            status="FAIL",
            summary=f"missing directory: {swap_src.relative_to(repo_root)}",
        )

    forbidden_decls: list[str] = []
    unallowlisted_blocks: list[dict[str, Any]] = []
    non_volatile_zeroize_notes: list[str] = []
    per_file: dict[str, int] = {}
    category_counts: dict[str, int] = {
        "write_volatile": 0,
        "as_bytes_mut": 0,
        "BCryptGenRandom": 0,
        "non_volatile_zeroize": 0,
    }
    total_blocks = 0

    for rs_path in sorted(swap_src.rglob("*.rs")):
        rel = str(rs_path.relative_to(swap_src)).replace("\\", "/")
        raw = rs_path.read_text(encoding="utf-8", errors="replace")
        no_comments = _scan_rust(raw, blank_literals=False)
        no_comments_or_lits = _scan_rust(raw, blank_literals=True)

        for match in _UNSAFE_DECL_RE.finditer(no_comments_or_lits):
            line = no_comments_or_lits.count("\n", 0, match.start()) + 1
            forbidden_decls.append(f"{rel}:{line}: unsafe {match.group(1)}")

        file_blocks = 0
        for match in _UNSAFE_BLOCK_RE.finditer(no_comments_or_lits):
            line = no_comments_or_lits.count("\n", 0, match.start()) + 1
            open_idx = match.end() - 1
            close_idx = _find_matching_brace_rust(no_comments, open_idx)
            if close_idx is None:
                unallowlisted_blocks.append(
                    {"location": f"{rel}:{line}", "body": "<unclosed unsafe block>"}
                )
                file_blocks += 1
                total_blocks += 1
                continue
            body = no_comments[open_idx + 1 : close_idx]
            norm = " ".join(body.split())
            allowed, cats, has_non_vol = _classify_unsafe_block(body)
            file_blocks += 1
            total_blocks += 1
            if not allowed:
                unallowlisted_blocks.append(
                    {"location": f"{rel}:{line}", "body": norm[:160]}
                )
            else:
                for cat in dict.fromkeys(cats):
                    category_counts[cat] = category_counts.get(cat, 0) + 1
                if has_non_vol:
                    non_volatile_zeroize_notes.append(f"{rel}:{line}: {norm}")

        if file_blocks:
            per_file[rel] = file_blocks

    ratchet_exceeded = total_blocks > MAX_UNSAFE_BLOCKS
    failed = bool(forbidden_decls or unallowlisted_blocks or ratchet_exceeded)

    reasons: list[str] = []
    if forbidden_decls:
        reasons.append(f"{len(forbidden_decls)} forbidden unsafe fn/impl/trait/extern")
    if unallowlisted_blocks:
        reasons.append(f"{len(unallowlisted_blocks)} non-allowlisted unsafe block(s)")
    if ratchet_exceeded:
        reasons.append(f"block count {total_blocks} exceeds ratchet {MAX_UNSAFE_BLOCKS}")

    if failed:
        summary = "FAIL: " + "; ".join(reasons)
    else:
        summary = (
            f"0 unsafe fn/impl/trait/extern; {total_blocks}/{MAX_UNSAFE_BLOCKS} allowlisted "
            f"unsafe {{}} block(s) across {len(per_file)} file(s)"
        )
        if non_volatile_zeroize_notes:
            summary += f" ({len(non_volatile_zeroize_notes)} non-volatile zeroize note)"

    return CheckResult(
        name="unsafe_audit_swap_crate",
        status="FAIL" if failed else "PASS",
        summary=summary,
        details={
            "total_blocks": total_blocks,
            "ratchet_ceiling": MAX_UNSAFE_BLOCKS,
            "forbidden_decls": forbidden_decls,
            "unallowlisted_blocks": unallowlisted_blocks,
            "categories": category_counts,
            "per_file": per_file,
            "non_volatile_zeroize_notes": non_volatile_zeroize_notes,
        },
    )


def _iter_cargo_dep_tables(data: dict[str, Any]):
    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        table = data.get(section)
        if isinstance(table, dict):
            yield section, table
    targets = data.get("target")
    if isinstance(targets, dict):
        for target_name, target_cfg in targets.items():
            if not isinstance(target_cfg, dict):
                continue
            for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                table = target_cfg.get(section)
                if isinstance(table, dict):
                    yield f"target.{target_name}.{section}", table


def check_zero_external_crates_in_swap(repo_root: Path) -> CheckResult:
    cargo_toml = repo_root / "rust" / "crates" / "mastercoin-swap" / "Cargo.toml"
    if not cargo_toml.is_file():
        return CheckResult(
            name="zero_external_crates_in_swap",
            status="FAIL",
            summary=f"missing file: {cargo_toml.relative_to(repo_root)}",
        )

    try:
        data = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return CheckResult(
            name="zero_external_crates_in_swap",
            status="FAIL",
            summary=f"failed to parse Cargo.toml: {exc}",
        )

    local_deps: list[str] = []
    violations: list[str] = []

    for section, table in _iter_cargo_dep_tables(data):
        for dep_name, spec in sorted(table.items()):
            label = f"[{section}] {dep_name}"
            if isinstance(spec, dict):
                raw_path = spec.get("path")
                has_path = isinstance(raw_path, str) and bool(raw_path.strip())
                disallowed_keys = [
                    k
                    for k in ("git", "registry", "registry-index", "workspace", "version")
                    if k in spec
                ]
                if disallowed_keys:
                    violations.append(f"{label} (disallowed keys {disallowed_keys})")
                elif not has_path:
                    violations.append(f"{label} (missing non-empty path)")
                else:
                    assert isinstance(raw_path, str)
                    dep_path = Path(raw_path)
                    resolved_dep = (cargo_toml.parent / dep_path).resolve()
                    if dep_path.is_absolute() or not resolved_dep.is_relative_to(
                        repo_root.resolve()
                    ):
                        violations.append(
                            f"{label} (path escapes repository root: {raw_path!r})"
                        )
                    else:
                        local_deps.append(f"{label} -> path={raw_path}")
            else:
                violations.append(f"{label} (non-path spec: {spec!r})")

    status = "FAIL" if violations else "PASS"
    summary = (
        f"{len(violations)} external/non-path dependency violation(s)"
        if violations
        else f"0 external crates.io deps ({len(local_deps)} local path dep(s))"
    )
    return CheckResult(
        name="zero_external_crates_in_swap",
        status=status,
        summary=summary,
        details={"local_deps": local_deps, "violations": violations},
    )


def check_desktop_ui_no_xss_sinks(repo_root: Path) -> CheckResult:
    app_js = repo_root / "rust" / "crates" / "mastercoin-desktop" / "ui" / "app.js"
    if not app_js.is_file():
        return CheckResult(
            name="desktop_ui_no_xss_sinks",
            status="FAIL",
            summary=f"missing file: {app_js.relative_to(repo_root)}",
        )

    raw = app_js.read_text(encoding="utf-8", errors="replace")
    stripped = _strip_c_style_comments(raw, allow_backtick=True)
    hits: list[str] = []
    for match in _XSS_SINK_RE.finditer(stripped):
        line = stripped.count("\n", 0, match.start()) + 1
        hits.append(f"app.js:{line}: {match.group(0)}")

    status = "FAIL" if hits else "PASS"
    summary = (
        f"{len(hits)} XSS sink(s) found in app.js"
        if hits
        else "0 .innerHTML/.outerHTML/insertAdjacentHTML sinks in app.js"
    )
    return CheckResult(
        name="desktop_ui_no_xss_sinks",
        status=status,
        summary=summary,
        details={"hits": hits},
    )


def check_evm_escrow_contract_present(repo_root: Path) -> CheckResult:
    sol_path = repo_root / "contracts" / "evm" / "MastercoinXmrEvmSwap.sol"
    if not sol_path.is_file():
        return CheckResult(
            name="evm_escrow_contract_present",
            status="FAIL",
            summary=f"missing file: {sol_path.relative_to(repo_root)}",
        )

    raw = sol_path.read_text(encoding="utf-8", errors="replace")
    stripped = _strip_c_style_comments(raw, allow_backtick=False)
    has_non_reentrant = bool(_NON_REENTRANT_RE.search(stripped))
    has_max_lock = bool(_MAX_LOCK_DURATION_RE.search(stripped))

    missing: list[str] = []
    if not has_non_reentrant:
        missing.append("nonReentrant")
    if not has_max_lock:
        missing.append("MAX_LOCK_DURATION")

    if not missing:
        return CheckResult(
            name="evm_escrow_contract_present",
            status="HARDENED",
            summary="MastercoinXmrEvmSwap.sol contains nonReentrant and MAX_LOCK_DURATION",
            details={
                "nonReentrant": True,
                "MAX_LOCK_DURATION": True,
                "missing": [],
            },
        )
    return CheckResult(
        name="evm_escrow_contract_present",
        status="PENDING_PR",
        summary=(
            f"contract present; missing {', '.join(missing)} "
            "(pending open PR #1244)"
        ),
        details={
            "nonReentrant": has_non_reentrant,
            "MAX_LOCK_DURATION": has_max_lock,
            "missing": missing,
            "pending_pr": 1244,
        },
    )


def check_ct_disasm_gate(repo_root: Path, *, require_ct: bool) -> CheckResult:
    script = repo_root / "contrib" / "mastercoin" / "tools" / "check_swap_ct_disasm.py"
    binary = repo_root / "rust" / "target" / "release" / "mastercoin-swap"

    if not script.is_file():
        return CheckResult(
            name="ct_disasm_gate",
            status="FAIL" if require_ct else "SKIPPED",
            summary="PENDING_PR: check_swap_ct_disasm.py not present (open PR #1265)",
            details={"reason": "PENDING_PR", "pending_pr": 1265, "require_ct": require_ct},
        )
    if not binary.is_file():
        return CheckResult(
            name="ct_disasm_gate",
            status="FAIL" if require_ct else "SKIPPED",
            summary="NO_BINARY: rust/target/release/mastercoin-swap not built",
            details={"reason": "NO_BINARY", "require_ct": require_ct},
        )

    try:
        proc = subprocess.run(
            [sys.executable, str(script), str(binary)],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return CheckResult(
            name="ct_disasm_gate",
            status="FAIL",
            summary=f"failed to execute check_swap_ct_disasm.py: {exc}",
            details={"error": str(exc)},
        )

    output_lines = [
        line.strip()
        for line in (proc.stdout + "\n" + proc.stderr).splitlines()
        if line.strip()
    ]
    verdict = output_lines[0][:200] if output_lines else f"exit {proc.returncode}"
    return CheckResult(
        name="ct_disasm_gate",
        status="PASS" if proc.returncode == 0 else "FAIL",
        summary=verdict,
        details={"returncode": proc.returncode, "output_tail": output_lines[-5:]},
    )


def run_offline_checks(repo_root: Path, *, require_ct: bool = False) -> list[CheckResult]:
    return [
        check_unsafe_audit_swap_crate(repo_root),
        check_zero_external_crates_in_swap(repo_root),
        check_desktop_ui_no_xss_sinks(repo_root),
        check_evm_escrow_contract_present(repo_root),
        check_ct_disasm_gate(repo_root, require_ct=require_ct),
    ]


def classify_pr_tier(file_paths: list[str] | None) -> str:
    if file_paths is None:
        return "unknown"
    for path in file_paths:
        if any(path.startswith(prefix) for prefix in _TWO_OF_TWO_PREFIXES):
            return "2-of-2"
    return "1-of-1"


def summarize_ci_rollup(rollup: Any) -> str:
    if not isinstance(rollup, list) or not rollup:
        return "none"
    passed = failed = pending = 0
    for item in rollup:
        if not isinstance(item, dict):
            continue
        conclusion = str(item.get("conclusion") or "").upper()
        status = str(item.get("status") or item.get("state") or "").upper()
        if conclusion in ("SUCCESS", "NEUTRAL", "SKIPPED") or status == "SUCCESS":
            passed += 1
        elif conclusion in ("FAILURE", "TIMED_OUT", "CANCELLED", "ACTION_REQUIRED", "STARTUP_FAILURE") or status in ("FAILURE", "ERROR"):
            failed += 1
        else:
            pending += 1
    return f"{passed} pass / {failed} fail / {pending} pending"


def extract_latest_qa_lines(comments: Any, reviews: Any, *, limit: int = 2) -> list[str]:
    entries: list[tuple[str, str]] = []
    if isinstance(reviews, list):
        for rev in reviews:
            if not isinstance(rev, dict):
                continue
            ts = str(rev.get("submittedAt") or "")
            body = str(rev.get("body") or "")
            state = str(rev.get("state") or "")
            if body.strip():
                entries.append((ts, body))
            elif state and state.upper() != "COMMENTED":
                entries.append((ts, f"review: {state}"))
    if isinstance(comments, list):
        for c in comments:
            if not isinstance(c, dict):
                continue
            ts = str(c.get("createdAt") or "")
            body = str(c.get("body") or "")
            if body.strip():
                entries.append((ts, body))
    entries.sort(key=lambda pair: pair[0], reverse=True)

    verdicts: list[str] = []
    for _ts, body in entries:
        for line in body.splitlines():
            clean = " ".join(line.split())
            if clean and _VERDICT_LINE_RE.search(clean):
                verdicts.append(clean[:140])
                if len(verdicts) >= limit:
                    return verdicts
    return verdicts


def fetch_live_prs(
    pr_numbers: tuple[int, ...] = TRACKED_SWAP_PRS,
    *,
    repo: str = REPO_SLUG,
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    fields = "number,state,title,headRefOid,statusCheckRollup,comments,reviews,files"
    for pr in pr_numbers:
        try:
            proc = subprocess.run(
                ["gh", "pr", "view", str(pr), "--repo", repo, "--json", fields],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            rows.append(
                {
                    "number": pr,
                    "state": "ERROR",
                    "head_sha": "-",
                    "tier": "unknown",
                    "ci": "-",
                    "qa_verdicts": [],
                    "title": f"gh error: {exc}",
                }
            )
            continue
        if proc.returncode != 0:
            err = " ".join(proc.stderr.split())[:120] or f"exit {proc.returncode}"
            rows.append(
                {
                    "number": pr,
                    "state": "ERROR",
                    "head_sha": "-",
                    "tier": "unknown",
                    "ci": "-",
                    "qa_verdicts": [],
                    "title": f"gh failed: {err}",
                }
            )
            continue
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            rows.append(
                {
                    "number": pr,
                    "state": "ERROR",
                    "head_sha": "-",
                    "tier": "unknown",
                    "ci": "-",
                    "qa_verdicts": [],
                    "title": f"invalid JSON: {exc}",
                }
            )
            continue
        raw_files = data.get("files")
        file_paths = (
            [str(f.get("path", "")) for f in raw_files if isinstance(f, dict)]
            if isinstance(raw_files, list)
            else None
        )
        head_oid = str(data.get("headRefOid") or "")
        rows.append(
            {
                "number": int(data.get("number", pr)),
                "state": str(data.get("state") or "UNKNOWN"),
                "head_sha": head_oid[:12] if head_oid else "-",
                "tier": classify_pr_tier(file_paths),
                "ci": summarize_ci_rollup(data.get("statusCheckRollup")),
                "qa_verdicts": extract_latest_qa_lines(
                    data.get("comments"), data.get("reviews")
                ),
                "title": str(data.get("title") or ""),
            }
        )
    return rows


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def format_markdown(
    checks: list[CheckResult] | None,
    prs: list[dict[str, Any]] | None,
    *,
    repo_root: Path,
) -> str:
    lines: list[str] = []
    if checks is not None:
        fail_count = sum(1 for c in checks if c.status == "FAIL")
        overall = "FAIL" if fail_count else "OK"
        lines.append(f"## Swap Garden Offline Verifier — {overall}")
        lines.append("")
        lines.append(f"Repo root: `{repo_root}`")
        lines.append("")
        lines.append("| Check | Status | Summary |")
        lines.append("| --- | --- | --- |")
        for c in checks:
            lines.append(f"| `{c.name}` | `{c.status}` | {_md_escape(c.summary)} |")

        unsafe_check = next((c for c in checks if c.name == "unsafe_audit_swap_crate"), None)
        if unsafe_check and unsafe_check.details.get("per_file"):
            lines.append("")
            lines.append("### `mastercoin-swap` `unsafe {}` Inventory")
            lines.append("")
            cats = unsafe_check.details.get("categories", {})
            lines.append(
                f"Categories: `write_volatile`={cats.get('write_volatile', 0)}, "
                f"`as_bytes_mut`={cats.get('as_bytes_mut', 0)}, "
                f"`BCryptGenRandom`={cats.get('BCryptGenRandom', 0)}, "
                f"`non_volatile_zeroize`={cats.get('non_volatile_zeroize', 0)}"
            )
            lines.append("")
            lines.append("| File | `unsafe {}` blocks |")
            lines.append("| --- | ---: |")
            for fname, count in sorted(unsafe_check.details["per_file"].items()):
                lines.append(f"| `{fname}` | {count} |")
            notes = unsafe_check.details.get("non_volatile_zeroize_notes") or []
            if notes:
                lines.append("")
                lines.append("Audit notes (non-volatile zeroization):")
                for note in notes:
                    lines.append(f"- `{note}`")

    if prs is not None:
        if lines:
            lines.append("")
        lines.append("## Tracked Swap PR Readiness")
        lines.append("")
        lines.append("| PR | State | Head | Tier | CI Rollup | Latest QA Verdict |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for row in prs:
            qa = " ; ".join(row["qa_verdicts"]) if row["qa_verdicts"] else "-"
            lines.append(
                f"| #{row['number']} | `{row['state']}` | `{row['head_sha']}` | "
                f"`{row['tier']}` | {_md_escape(row['ci'])} | {_md_escape(qa)} |"
            )

    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify swap-garden offline invariants and optionally inspect tracked PRs."
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Run offline working-tree checks (default when --live-prs is not set).",
    )
    parser.add_argument(
        "--live-prs",
        action="store_true",
        help="Query GitHub via `gh pr view` for the tracked swap PR stack.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=DEFAULT_REPO_ROOT,
        help="Repository root to inspect (defaults to enclosing repo).",
    )
    parser.add_argument(
        "--require-ct",
        action="store_true",
        help="Fail ct_disasm_gate if script or release binary is missing.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON output.",
    )
    parser.add_argument(
        "--markdown",
        action="store_true",
        help="Emit Markdown table output (default human-readable format).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    run_offline = args.offline or not args.live_prs
    repo_root = args.repo_root.resolve()

    checks: list[CheckResult] | None = None
    prs: list[dict[str, Any]] | None = None

    if run_offline:
        checks = run_offline_checks(repo_root, require_ct=args.require_ct)
    if args.live_prs:
        prs = fetch_live_prs()

    has_fail = bool(checks and any(c.status == "FAIL" for c in checks))

    if args.json:
        payload: dict[str, Any] = {
            "repo_root": str(repo_root),
            "overall": "FAIL" if has_fail else "OK",
        }
        if checks is not None:
            payload["checks"] = [asdict(c) for c in checks]
        if prs is not None:
            payload["live_prs"] = prs
        print(json.dumps(payload, indent=2))
    else:
        print(format_markdown(checks, prs, repo_root=repo_root))

    return 1 if has_fail else 0


if __name__ == "__main__":
    raise SystemExit(main())
