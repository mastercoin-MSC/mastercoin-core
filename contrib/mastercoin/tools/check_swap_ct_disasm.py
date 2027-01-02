#!/usr/bin/env python3
"""Constant-time disassembly audit for compiled Mastercoin swap binaries.

Runs `objdump -d -C` on a compiled ELF binary (default
`rust/target/release/mastercoin-swap`) and enforces machine-code invariants
against LLVM branchification and hardware division regressions:

  1. Zero hardware division instructions (`div`/`idiv` on x86_64,
     `udiv`/`sdiv` on aarch64) across all `secp340`, `dleq`, and `monero_leg`
     symbols.
  2. Strict zero conditional branches (`fwd == 0` and `bwd == 0`) on every
     required straight-line CT primitive (`Fe::mul`, `Scalar::add/sub/neg/mul`,
     `Scalar::from_be_bytes_mod_n`, `JacPoint::add_ct/double_ct/to_affine_ct`,
     `EdFe::mul`).
  3. Fixed-loop-only branch bounds on `secp340::scalar_mul_ct` (`fwd == 0`,
     `bwd <= 2`), `secp340::mul_g_ct` (`fwd == 0`, `bwd <= 2`), and
     `dleq::ed_mul_g_ct` (`fwd <= 1` for OnceLock init, `bwd <= 2`).
  4. Fail-closed presence check: every required standalone symbol must exist
     in the disassembly (prevents silent pass on stripped/inlined binaries).

Zero external dependencies (Python 3 stdlib only).
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

DEFAULT_BIN = Path("rust/target/release/mastercoin-swap")

SWAP_CRYPTO_SUBSTRINGS = (
    "mastercoin_swap::secp340::",
    "mastercoin_swap::dleq::",
    "mastercoin_swap::monero_leg::",
)

# Normalized suffixes for straight-line CT symbols that MUST have 0 conditional
# jumps (0 fwd, 0 bwd) and 0 hardware division instructions.
STRICT_ZERO_BRANCH_SUFFIXES = (
    "mastercoin_swap::secp340::Fe::mul",
    "mastercoin_swap::secp340::Scalar::add",
    "mastercoin_swap::secp340::Scalar::sub",
    "mastercoin_swap::secp340::Scalar::neg",
    "mastercoin_swap::secp340::Scalar::mul",
    "mastercoin_swap::secp340::Scalar::from_be_bytes_mod_n",
    "mastercoin_swap::secp340::JacPoint::add_ct",
    "mastercoin_swap::secp340::JacPoint::double_ct",
    "mastercoin_swap::secp340::JacPoint::to_affine_ct",
    "mastercoin_swap::dleq::EdFe::mul",
)

# Fixed-loop multipliers: suffix -> (max_fwd_jcc, max_bwd_jcc).
BOUNDED_LOOP_LIMITS: Dict[str, Tuple[int, int]] = {
    "mastercoin_swap::secp340::scalar_mul_ct": (0, 2),
    "mastercoin_swap::secp340::mul_g_ct": (0, 2),
    "mastercoin_swap::dleq::ed_mul_g_ct": (1, 2),
}

HEADER_RE = re.compile(r"^[0-9a-fA-F]+\s+<(.+)>:\s*$")
ADDR_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s+")
# x86_64 division mnemonics (excludes `fdiv` floating-point if ever seen, still checks div/idiv).
X86_DIV_RE = re.compile(r"^(?:i?div[qlwb]?)$")
# aarch64 division mnemonics.
ARM64_DIV_RE = re.compile(r"^(?:u?s?div)$")
# x86_64 conditional jumps (excludes unconditional `jmp`/`jmpq`).
X86_JCC_RE = re.compile(r"^(j[a-z]+)\s+([0-9a-fA-F]+)")
# aarch64 conditional branches: b.eq, b.ne, ..., cbz, cbnz, tbz, tbnz.
ARM64_BCC_RE = re.compile(r"^(b\.[a-z]{2}|cbn?z|tbn?z)\s+.*?([0-9a-fA-F]+)")


@dataclass
class SymbolMetrics:
    symbol: str
    normalized: str
    insns: int
    divs: int
    fwd_jcc: int
    bwd_jcc: int


@dataclass
class AuditReport:
    binary: str
    passed: bool
    symbols_audited: int
    required_found: List[str]
    required_missing: List[str]
    violations: List[str]
    metrics: List[SymbolMetrics]


def normalize_symbol(sym: str) -> str:
    """Normalize legacy (`a::T::m`) and Rust v0 (`<a::T>::m`) demangled forms.

    Also strips trailing legacy hash suffixes like `::h0123456789abcdef`.
    """
    s = re.sub(r"::h[0-9a-f]{16}$", "", sym.strip())
    # Convert `<path::Type>::method` -> `path::Type::method` (skip trait impls containing ` as `).
    if s.startswith("<") and " as " not in s:
        s = re.sub(r"^<([^>]+)>::", r"\1::", s)
    return s


def _extract_mnemonic_and_operands(line: str) -> Optional[Tuple[int, str]]:
    am = ADDR_RE.match(line)
    if not am:
        return None
    pc = int(am.group(1), 16)
    parts = line.split("\t")
    if len(parts) >= 3:
        asm = parts[2].strip()
    elif len(parts) == 2:
        asm = parts[1].strip()
    else:
        return None
    # Strip trailing comment (`# ...` or `<symbol+0x...>`).
    asm = re.sub(r"\s*#.*$", "", asm)
    asm = re.sub(r"\s*<[^>]*>\s*$", "", asm).strip()
    if not asm:
        return None
    return pc, asm


def _count_symbol_instructions(raw_sym: str, norm_sym: str, lines: List[str]) -> SymbolMetrics:
    insns = 0
    divs = 0
    fwd = 0
    bwd = 0
    for line in lines:
        parsed = _extract_mnemonic_and_operands(line)
        if parsed is None:
            continue
        pc, asm = parsed
        insns += 1
        tokens = asm.split(None, 1)
        mn = tokens[0].lower()
        if X86_DIV_RE.match(mn) or ARM64_DIV_RE.match(mn):
            divs += 1
            continue
        xm = X86_JCC_RE.match(asm.lower())
        if xm and xm.group(1) not in ("jmp", "jmpq"):
            tgt = int(xm.group(2), 16)
            if tgt > pc:
                fwd += 1
            else:
                bwd += 1
            continue
        am = ARM64_BCC_RE.match(asm.lower())
        if am:
            tgt = int(am.group(2), 16)
            if tgt > pc:
                fwd += 1
            else:
                bwd += 1
    return SymbolMetrics(
        symbol=raw_sym,
        normalized=norm_sym,
        insns=insns,
        divs=divs,
        fwd_jcc=fwd,
        bwd_jcc=bwd,
    )


def audit_disassembly_text(disasm: str, binary_label: str = "<disasm>") -> AuditReport:
    cur_raw: Optional[str] = None
    cur_norm: Optional[str] = None
    cur_lines: List[str] = []
    grouped: List[SymbolMetrics] = []

    def flush() -> None:
        nonlocal cur_raw, cur_norm, cur_lines
        if cur_raw is not None and cur_norm is not None:
            grouped.append(_count_symbol_instructions(cur_raw, cur_norm, cur_lines))
        cur_raw = None
        cur_norm = None
        cur_lines = []

    for line in disasm.splitlines():
        hm = HEADER_RE.match(line)
        if hm:
            flush()
            raw = hm.group(1)
            norm = normalize_symbol(raw)
            if any(sub in norm for sub in SWAP_CRYPTO_SUBSTRINGS):
                cur_raw = raw
                cur_norm = norm
                cur_lines = []
        elif cur_raw is not None:
            cur_lines.append(line)
    flush()

    violations: List[str] = []
    # 1. Zero hardware division across all swap crypto symbols.
    for m in grouped:
        if m.divs > 0:
            violations.append(
                f"hardware_div: {m.normalized} contains {m.divs} division instruction(s)"
            )

    found_strict: Dict[str, List[SymbolMetrics]] = {s: [] for s in STRICT_ZERO_BRANCH_SUFFIXES}
    found_bounded: Dict[str, List[SymbolMetrics]] = {s: [] for s in BOUNDED_LOOP_LIMITS}

    for m in grouped:
        for suf in STRICT_ZERO_BRANCH_SUFFIXES:
            if m.normalized == suf or m.normalized.endswith(f"::{suf}"):
                found_strict[suf].append(m)
        for suf in BOUNDED_LOOP_LIMITS:
            if m.normalized == suf or m.normalized.endswith(f"::{suf}"):
                found_bounded[suf].append(m)

    required_found: List[str] = []
    required_missing: List[str] = []

    # 2. Strict zero conditional branches.
    for suf in STRICT_ZERO_BRANCH_SUFFIXES:
        matches = found_strict[suf]
        if not matches:
            required_missing.append(suf)
            violations.append(f"missing_required_symbol: {suf} not emitted standalone")
            continue
        required_found.append(suf)
        for m in matches:
            if m.fwd_jcc != 0 or m.bwd_jcc != 0:
                violations.append(
                    f"forbidden_branch: {m.normalized} has fwd_jcc={m.fwd_jcc}, bwd_jcc={m.bwd_jcc} (expected 0/0)"
                )

    # 3. Fixed-loop-only branch bounds.
    for suf, (max_fwd, max_bwd) in BOUNDED_LOOP_LIMITS.items():
        matches = found_bounded[suf]
        if not matches:
            required_missing.append(suf)
            violations.append(f"missing_required_symbol: {suf} not emitted standalone")
            continue
        required_found.append(suf)
        for m in matches:
            if m.fwd_jcc > max_fwd or m.bwd_jcc > max_bwd:
                violations.append(
                    f"loop_branch_bound: {m.normalized} has fwd_jcc={m.fwd_jcc}, bwd_jcc={m.bwd_jcc} (max {max_fwd}/{max_bwd})"
                )

    if not grouped:
        violations.append("no_swap_crypto_symbols_found: disassembly matched zero mastercoin_swap symbols")

    return AuditReport(
        binary=binary_label,
        passed=len(violations) == 0,
        symbols_audited=len(grouped),
        required_found=required_found,
        required_missing=required_missing,
        violations=violations,
        metrics=[m for m in grouped if m.normalized in required_found or m.divs > 0],
    )


def audit_binary(bin_path: Path) -> AuditReport:
    if not bin_path.is_file():
        raise FileNotFoundError(f"binary not found: {bin_path}")
    objdump = shutil.which("objdump") or shutil.which("llvm-objdump")
    if objdump is None:
        raise RuntimeError("objdump / llvm-objdump not found on PATH")
    proc = subprocess.run(
        [objdump, "-d", "-C", str(bin_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"objdump failed ({proc.returncode}): {proc.stderr.strip()}")
    return audit_disassembly_text(proc.stdout, binary_label=str(bin_path))


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Constant-time disassembly audit for mastercoin-swap")
    parser.add_argument("--bin", dest="bin_path", default=str(DEFAULT_BIN), help="Path to compiled ELF binary")
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    args = parser.parse_args(argv)

    try:
        report = audit_binary(Path(args.bin_path))
    except (FileNotFoundError, RuntimeError) as e:
        print(f"[FAIL] {e}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(asdict(report), indent=2, sort_keys=True))
    else:
        status = "PASS" if report.passed else "FAIL"
        print(
            f"[{status}] check_swap_ct_disasm: {report.binary} — "
            f"{report.symbols_audited} swap crypto symbol(s) audited, "
            f"{len(report.required_found)}/{len(STRICT_ZERO_BRANCH_SUFFIXES) + len(BOUNDED_LOOP_LIMITS)} required present"
        )
        for m in report.metrics:
            print(
                f"  - {m.normalized}: insns={m.insns} divs={m.divs} fwd_jcc={m.fwd_jcc} bwd_jcc={m.bwd_jcc}"
            )
        for v in report.violations:
            print(f"  [VIOLATION] {v}", file=sys.stderr)

    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
