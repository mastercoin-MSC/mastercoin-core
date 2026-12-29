"""Unit tests and live-binary CI gate for `check_ct_disasm.py` (Issue #262)."""

import os
import re
import shutil
import sys
import unittest
from pathlib import Path
from unittest import mock

from contrib.mastercoin.tools.check_ct_disasm import (
    audit_disassembly,
    normalize_symbol_name,
    run_objdump,
)

REPO_ROOT = Path(__file__).resolve().parents[4]
POC_RS_RELEASE_BIN = (
    REPO_ROOT / "contrib" / "mastercoin" / "poc-rs" / "target" / "release" / "mastercoin-shielded"
)

_CT_GATE_ENV = "MASTERCOIN_REQUIRE_CT_DISASM"


def _strip_yaml_comment(line: str) -> str:
    """Remove a YAML comment from one line, respecting single/double quotes.

    A ``#`` starts a comment only outside quotes and when it is at the
    start of the line or preceded by whitespace (the YAML rule). Inside a
    ``run: |`` block the same stripping also removes shell comments, which
    is what we want: commented text must never satisfy the CI gate check.
    """
    in_single = False
    in_double = False
    i = 0
    while i < len(line):
        ch = line[i]
        if in_double:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
                return line[:i].rstrip()
        i += 1
    return line.rstrip()


def _indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _yaml_key_of(content: str):
    """Return ``(key, value)`` if *content* (already dedented) is ``key: value``."""
    m = re.match(r"^([A-Za-z][A-Za-z0-9_-]*)\s*:(?:\s+(.*\S))?\s*$", content)
    if m is None:
        return None
    return m.group(1), (m.group(2) or "")


def _is_tools_test_command(cmd: str) -> bool:
    """True if *cmd* actually runs the contrib tools test suite."""
    if re.match(r"^(?:python3?|py)\s+-m\s+unittest\s+", cmd):
        if re.search(
            r"\bdiscover\b.*(?:^|\s)-s\s+[\"']?contrib/mastercoin/tools/tests[\"']?(?:\s|$)",
            cmd,
        ):
            return True
        if "contrib.mastercoin.tools.tests.test_check_ct_disasm" in cmd:
            return True
        return False
    if re.match(r"^(?:python3?\s+-m\s+pytest|pytest)\s+", cmd):
        return "contrib/mastercoin/tools/tests" in cmd
    return False


def _check_shielded_ci_gate(text: str) -> None:
    """Raise AssertionError unless *text* (shielded-ci.yml) mandates the CT gate.

    Fail-closed structural check on comment-stripped lines: the job must
    run on a literal ``ubuntu-*`` runner, and an active step must really
    invoke the tools test suite with a step-level ``env:`` block mapping
    containing exactly ``MASTERCOIN_REQUIRE_CT_DISASM: "1"``. Steps/jobs
    carrying ``if:`` or ``continue-on-error:`` are rejected outright, as
    is a test command that swallows its exit status with ``||``.
    """
    raw_lines = text.splitlines()
    for line in raw_lines:
        if line.startswith("\t"):
            raise AssertionError("shielded-ci.yml uses tab indentation; refusing to guess structure")
    lines = [_strip_yaml_comment(line) for line in raw_lines]

    # Locate every `steps:` block and its step segments. A step segment
    # starts at any `- ` list item at the steps' item indent (whether it
    # begins with `- name:`, `- uses:`, `- run:` ...) and ends at the
    # next such item or at the first line dedented to/below `steps:`.
    candidates = []  # (segment_lines, job_prop_lines, steps_indent)
    for steps_idx, line in enumerate(lines):
        m = re.match(r"^(\s*)steps:\s*$", line)
        if m is None:
            continue
        steps_indent = len(m.group(1))
        job_indent = steps_indent - 2
        if job_indent < 0:
            raise AssertionError("shielded-ci.yml `steps:` at unexpected indent")

        # Job-level properties are the lines between the job key (one
        # level above `steps:`) and the `steps:` line itself.
        job_start = None
        for j in range(steps_idx - 1, -1, -1):
            if lines[j].strip() and _indent_of(lines[j]) == job_indent and _yaml_key_of(lines[j].strip()):
                job_start = j
                break
            if lines[j].strip() and _indent_of(lines[j]) < job_indent:
                break
        if job_start is None:
            raise AssertionError("could not locate the job owning `steps:` in shielded-ci.yml")
        job_props = []
        for j in range(job_start + 1, steps_idx):
            if not lines[j].strip() or _indent_of(lines[j]) != steps_indent:
                continue
            kv = _yaml_key_of(lines[j].strip())
            if kv:
                job_props.append(kv)

        starts = []
        step_indent = None
        j = steps_idx + 1
        while j < len(lines):
            cur = lines[j]
            if not cur.strip():
                j += 1
                continue
            ind = _indent_of(cur)
            if ind <= steps_indent:
                break
            if step_indent is None:
                if not re.match(r"^\s*-\s+\S", cur):
                    raise AssertionError("shielded-ci.yml `steps:` block does not start with a step item")
                step_indent = ind
            if ind == step_indent and re.match(r"^\s*-\s+\S", cur):
                starts.append(j)
            j += 1
        block_end = j
        for pos, start in enumerate(starts):
            end = starts[pos + 1] if pos + 1 < len(starts) else block_end
            segment = lines[start:end]
            prop_indent = step_indent + 2

            # Collect step property keys: the first key rides on the
            # `- ` dash line, the rest sit at prop_indent.
            props = []  # (segment_offset, key, value)
            dash = re.match(r"^\s*-\s+(.*\S)\s*$", lines[start])
            if dash:
                kv = _yaml_key_of(dash.group(1))
                if kv:
                    props.append((0, kv[0], kv[1]))
            for off in range(1, len(segment)):
                cur = segment[off]
                if not cur.strip() or _indent_of(cur) != prop_indent:
                    continue
                kv = _yaml_key_of(cur.strip())
                if kv:
                    props.append((off, kv[0], kv[1]))

            # Extract commands from each `run:` property.
            commands = []
            for off, key, value in props:
                if key != "run":
                    continue
                if value and value not in ("|", "|-", "|+", ">", ">-", ">+"):
                    commands.append(value)
                else:  # block scalar (or empty): deeper-indented lines
                    for k in range(off + 1, len(segment)):
                        cur = segment[k]
                        if not cur.strip():
                            continue
                        if _indent_of(cur) <= prop_indent:
                            break
                        commands.append(cur.strip())

            if any(_is_tools_test_command(c) for c in commands):
                candidates.append((segment, props, commands, job_props, prop_indent))

    if not candidates:
        raise AssertionError(
            "shielded-ci.yml has no active (uncommented) step that runs "
            "contrib/mastercoin/tools/tests"
        )

    for segment, props, commands, job_props, prop_indent in candidates:
        # --- job level: must be a literal Linux runner, never disabled ---
        job_keys = [k for k, _ in job_props]
        for banned in ("if", "continue-on-error"):
            if banned in job_keys:
                raise AssertionError(
                    f"shielded-ci.yml job running the tools tests carries `{banned}:`"
                )
        runs_on = [v for k, v in job_props if k == "runs-on"]
        if len(runs_on) != 1:
            raise AssertionError("shielded-ci.yml job must set exactly one `runs-on:`")
        runner = runs_on[0].strip().strip("\"'")
        if not re.fullmatch(r"ubuntu-[A-Za-z0-9._-]+", runner):
            raise AssertionError(
                f"shielded-ci.yml job must run on a literal ubuntu-* runner, got {runs_on[0]!r}"
            )

        # --- step level: never disabled, one real `run:`, no `uses:` ---
        keys = [k for _, k, _ in props]
        for banned in ("if", "continue-on-error"):
            if banned in keys:
                raise AssertionError(
                    f"shielded-ci.yml tools-test step carries `{banned}:`, "
                    "so the CT gate could be skipped or its failure ignored"
                )
        if "uses" in keys:
            raise AssertionError("shielded-ci.yml tools-test step mixes `uses:` with `run:`")
        if keys.count("run") != 1:
            raise AssertionError("shielded-ci.yml tools-test step must have exactly one `run:`")
        for cmd in commands:
            if _is_tools_test_command(cmd) and "||" in cmd:
                raise AssertionError(
                    "shielded-ci.yml tools-test command swallows failures with `||`"
                )

        # --- env: exactly one block mapping with exactly the gate on ---
        env_props = [(off, v) for off, k, v in props if k == "env"]
        if len(env_props) != 1:
            raise AssertionError(
                "shielded-ci.yml tools-test step must set MASTERCOIN_REQUIRE_CT_DISASM "
                "via exactly one step-level `env:` block"
            )
        env_off, env_value = env_props[0]
        if env_value:
            raise AssertionError(
                "shielded-ci.yml tools-test step `env:` must be a block mapping"
            )
        entry_indent = prop_indent + 2
        gate_lines = []
        for off in range(env_off + 1, len(segment)):
            cur = segment[off]
            if not cur.strip():
                continue
            if _indent_of(cur) <= prop_indent:
                break
            if _indent_of(cur) != entry_indent:
                raise AssertionError("shielded-ci.yml `env:` entries at unexpected indent")
            m = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.*\S)\s*$", cur)
            if m is None:
                raise AssertionError(f"unparsable `env:` entry in shielded-ci.yml: {cur.strip()!r}")
            if m.group(1) == _CT_GATE_ENV:
                gate_lines.append((off, m.group(2)))
        if len(gate_lines) != 1 or not re.fullmatch(r'"1"|\'1\'|1', gate_lines[0][1].strip()):
            raise AssertionError(
                'shielded-ci.yml must set MASTERCOIN_REQUIRE_CT_DISASM: "1" exactly once '
                "in the tools-test step `env:` block"
            )
        gate_off = gate_lines[0][0]

        # Any other YAML key in the step that merely *ends* with the gate
        # name (prefixed, duplicated outside `env:`, ...) is an attempt
        # to look compliant while leaving the real variable unset.
        for off, cur in enumerate(segment):
            if off == gate_off or not cur.strip():
                continue
            m = re.match(r"^\s*(?:-\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*:", cur)
            if m and m.group(1).endswith(_CT_GATE_ENV):
                raise AssertionError(
                    f"unexpected key {m.group(1)!r} resembling {_CT_GATE_ENV} "
                    "in shielded-ci.yml tools-test step"
                )

CLEAN_SYNTHETIC_X86_DISASM = """\
0000000000001000 <mastercoin_shielded::secp256k1::Fe::mul>:
    1000: 48 89 f8              mov    %rdi,%rax
    1003: 48 f7 e6              mul    %rsi
    1006: c3                    ret

0000000000001100 <mastercoin_shielded::secp256k1::Scalar::mul>:
    1100: 48 89 f8              mov    %rdi,%rax
    1103: 48 f7 e6              mul    %rsi
    1106: c3                    ret

0000000000001200 <mastercoin_shielded::secp256k1::JacPoint::add_ct>:
    1200: 48 31 c0              xor    %rax,%rax
    1203: c3                    ret

0000000000001300 <mastercoin_shielded::secp256k1::JacPoint::double_ct>:
    1300: 48 31 c0              xor    %rax,%rax
    1303: c3                    ret

0000000000001400 <mastercoin_shielded::secp256k1::scalar_mul_ct>:
    1400: 31 c9                 xor    %ecx,%ecx
    1402: 48 ff c1              inc    %rcx
    1405: 75 fb                 jne    1402 <mastercoin_shielded::secp256k1::scalar_mul_ct+0x2>
    1407: 75 f7                 jne    1400 <mastercoin_shielded::secp256k1::scalar_mul_ct>
    1409: c3                    ret

0000000000001500 <mastercoin_shielded::secp256k1::mul_g_ct>:
    1500: 85 ff                 test   %edi,%edi
    1502: 75 0a                 jne    150e <mastercoin_shielded::secp256k1::mul_g_ct+0xe>
    1504: 48 ff c1              inc    %rcx
    1507: 75 fb                 jne    1504 <mastercoin_shielded::secp256k1::mul_g_ct+0x4>
    1509: 75 f9                 jne    1504 <mastercoin_shielded::secp256k1::mul_g_ct+0x4>
    150b: c3                    ret
    150e: c3                    ret

0000000000001600 <mastercoin_shielded::pq_kem::ntt>:
    1600: 48 69 c0 01 0d 00 00  imul   $0xd01,%rax,%rax
    1607: c3                    ret
"""

# Same symbols in newer rustc v0 demangled format (`<crate::mod::Type>::method`)
CLEAN_SYNTHETIC_V0_DISASM = (
    CLEAN_SYNTHETIC_X86_DISASM
    .replace("<mastercoin_shielded::secp256k1::Fe::mul>", "<<mastercoin_shielded::secp256k1::Fe>::mul>")
    .replace("<mastercoin_shielded::secp256k1::Scalar::mul>", "<<mastercoin_shielded::secp256k1::Scalar>::mul>")
    .replace("<mastercoin_shielded::secp256k1::JacPoint::add_ct>", "<<mastercoin_shielded::secp256k1::JacPoint>::add_ct>")
    .replace("<mastercoin_shielded::secp256k1::JacPoint::double_ct>", "<<mastercoin_shielded::secp256k1::JacPoint>::double_ct>")
)


class TestCheckCtDisasm(unittest.TestCase):
    def test_normalize_symbol_name_handles_legacy_and_v0(self) -> None:
        self.assertEqual(
            normalize_symbol_name("mastercoin_shielded::secp256k1::Fe::mul"),
            "mastercoin_shielded::secp256k1::Fe::mul",
        )
        self.assertEqual(
            normalize_symbol_name("<mastercoin_shielded::secp256k1::Fe>::mul"),
            "mastercoin_shielded::secp256k1::Fe::mul",
        )
        self.assertEqual(
            normalize_symbol_name("<mastercoin_shielded::secp256k1::JacPoint>::add_ct::h0123456789abcdef"),
            "mastercoin_shielded::secp256k1::JacPoint::add_ct",
        )
        # Trait impls keep `<T as Trait>::fn` intact
        self.assertEqual(
            normalize_symbol_name("<mastercoin_shielded::secp256k1::AffinePoint as core::cmp::PartialEq>::eq"),
            "<mastercoin_shielded::secp256k1::AffinePoint as core::cmp::PartialEq>::eq",
        )

    def test_clean_legacy_and_v0_disasm_pass(self) -> None:
        violations_legacy, audits_legacy = audit_disassembly(CLEAN_SYNTHETIC_X86_DISASM)
        self.assertEqual(violations_legacy, [])
        self.assertEqual(len(audits_legacy), 7)

        violations_v0, audits_v0 = audit_disassembly(CLEAN_SYNTHETIC_V0_DISASM)
        self.assertEqual(violations_v0, [])
        self.assertEqual(len(audits_v0), 7)

    def test_rejects_jne_in_both_legacy_and_v0_demangled_helpers(self) -> None:
        helpers = [
            ("mastercoin_shielded::secp256k1::Fe::mul", "<mastercoin_shielded::secp256k1::Fe>::mul"),
            ("mastercoin_shielded::secp256k1::Scalar::mul", "<mastercoin_shielded::secp256k1::Scalar>::mul"),
            ("mastercoin_shielded::secp256k1::JacPoint::add_ct", "<mastercoin_shielded::secp256k1::JacPoint>::add_ct"),
            ("mastercoin_shielded::secp256k1::JacPoint::double_ct", "<mastercoin_shielded::secp256k1::JacPoint>::double_ct"),
            ("mastercoin_shielded::secp256k1::JacPoint::to_affine_ct", "<mastercoin_shielded::secp256k1::JacPoint>::to_affine_ct"),
            ("mastercoin_shielded::zeroize::ct_eq_u64s", "mastercoin_shielded::zeroize::ct_eq_u64s::h0123456789abcdef"),
        ]
        for legacy_name, v0_name in helpers:
            for sym_name in (legacy_name, v0_name):
                disasm = CLEAN_SYNTHETIC_X86_DISASM + f"""
0000000000002000 <{sym_name}>:
    2000: 85 ff                 test   %edi,%edi
    2002: 75 02                 jne    2006 <{sym_name}+0x6>
    2004: 31 c0                 xor    %eax,%eax
    2006: c3                    ret
"""
                violations, _ = audit_disassembly(disasm)
                self.assertTrue(
                    any("unexpected conditional branch" in v and sym_name in v for v in violations),
                    f"expected jne violation for {sym_name}, got {violations}",
                )

    def test_rejects_kyberslash_idiv_in_pq_kem(self) -> None:
        bad = CLEAN_SYNTHETIC_X86_DISASM + """
0000000000001700 <mastercoin_shielded::pq_kem::mlkem768_decaps>:
    1700: 99                    cltd
    1701: f7 f9                 idiv   %ecx
    1703: c3                    ret
"""
        violations, _ = audit_disassembly(bad)
        self.assertTrue(
            any("hardware division" in v and "mlkem768_decaps" in v for v in violations),
            f"expected idiv violation, got {violations}",
        )

    def test_rejects_div_in_surjection_provers_keccak_and_zeroize(self) -> None:
        for sym in (
            "mastercoin_shielded::surjection::prove_asset_surjection",
            "mastercoin_shielded::shielded::prove_ring_spend",
            "mastercoin_shielded::shielded_v2::prove_transfer_v2",
            "mastercoin_shielded::shielded_m2::prove_transfer_m2",
            "mastercoin_shielded::keccak::keccak_f1600",
            "mastercoin_shielded::zeroize::ct_eq_bytes",
        ):
            bad = CLEAN_SYNTHETIC_X86_DISASM + f"""
0000000000001900 <{sym}>:
    1900: 48 f7 f1              div    %rcx
    1903: c3                    ret
"""
            violations, _ = audit_disassembly(bad)
            self.assertTrue(
                any("hardware division" in v and sym in v for v in violations),
                f"expected div violation in {sym}, got {violations}",
            )

    def test_rejects_aarch64_udiv_in_pq_kem(self) -> None:
        bad = CLEAN_SYNTHETIC_X86_DISASM + """
0000000000001800 <mastercoin_shielded::pq_kem::inv_ntt>:
    1800: 1ac10800      udiv    w0, w0, w1
    1804: d65f03c0      ret
"""
        violations, _ = audit_disassembly(bad)
        self.assertTrue(
            any("hardware division" in v and "inv_ntt" in v for v in violations),
            f"expected aarch64 udiv violation, got {violations}",
        )

    def test_rejects_forward_branch_in_scalar_mul_ct(self) -> None:
        bad = CLEAN_SYNTHETIC_X86_DISASM.replace(
            "1400: 31 c9                 xor    %ecx,%ecx",
            "1400: 85 ff                 test   %edi,%edi\n"
            "    1402: 74 09                 je     140d <mastercoin_shielded::secp256k1::scalar_mul_ct+0xd>",
        )
        violations, _ = audit_disassembly(bad)
        self.assertTrue(
            any("scalar_mul_ct" in v and "forward conditional" in v for v in violations),
            f"expected forward branch violation in scalar_mul_ct, got {violations}",
        )

    def test_fails_closed_on_stripped_binary(self) -> None:
        violations, _ = audit_disassembly("0000000000001000 <main>:\n    1000: c3 ret\n")
        self.assertTrue(violations)

    def test_rejects_dead_store_eliminated_zeroize_stub(self) -> None:
        for sym in (
            "mastercoin_shielded::zeroize::zeroize_bytes",
            "mastercoin_shielded::zeroize::zeroize_u64s",
            "mastercoin_shielded::pq_kem::zeroize_bytes_local",
        ):
            elided = CLEAN_SYNTHETIC_X86_DISASM + f"""
0000000000002200 <{sym}>:
    2200: c3                    ret
"""
            violations, _ = audit_disassembly(elided)
            self.assertTrue(
                any("appears elided" in v and sym in v for v in violations),
                f"expected dead-store-elision violation for {sym}, got {violations}",
            )

    def test_inlined_helpers_pass_only_when_not_called_externally_and_scalar_mul_required(self) -> None:
        inlined_clean = """\
0000000000001100 <<mastercoin_shielded::secp256k1::Scalar>::mul>:
    1100: 48 89 f8              mov    %rdi,%rax
    1103: 48 f7 e6              mul    %rsi
    1106: c3                    ret

0000000000001400 <mastercoin_shielded::secp256k1::scalar_mul_ct>:
    1400: 31 c9                 xor    %ecx,%ecx
    1402: 48 ff c1              inc    %rcx
    1405: 75 fb                 jne    1402 <mastercoin_shielded::secp256k1::scalar_mul_ct+0x2>
    1407: 75 f7                 jne    1400 <mastercoin_shielded::secp256k1::scalar_mul_ct>
    1409: c3                    ret

0000000000001500 <mastercoin_shielded::secp256k1::mul_g_ct>:
    1500: 85 ff                 test   %edi,%edi
    1502: 75 0a                 jne    150e <mastercoin_shielded::secp256k1::mul_g_ct+0xe>
    1504: 48 ff c1              inc    %rcx
    1507: 75 fb                 jne    1504 <mastercoin_shielded::secp256k1::mul_g_ct+0x4>
    1509: 75 f9                 jne    1504 <mastercoin_shielded::secp256k1::mul_g_ct+0x4>
    150b: c3                    ret
    150e: c3                    ret

0000000000001600 <mastercoin_shielded::pq_kem::ntt>:
    1600: 48 69 c0 01 0d 00 00  imul   $0xd01,%rax,%rax
    1607: c3                    ret
"""
        violations, _ = audit_disassembly(inlined_clean)
        self.assertEqual(violations, [])

        # Missing standalone Scalar::mul MUST fail closed even if prove_triptych is present
        no_scalar_mul = inlined_clean.replace(
            "<<mastercoin_shielded::secp256k1::Scalar>::mul>",
            "<mastercoin_shielded::triptych::prove_triptych>",
        )
        v_missing_smul, _ = audit_disassembly(no_scalar_mul)
        self.assertTrue(
            any("Scalar::mul" in v for v in v_missing_smul),
            f"expected missing Scalar::mul failure, got {v_missing_smul}",
        )

        # If scalar_mul_ct calls Fe::mul externally while Fe::mul is absent from audited symbols, MUST fail!
        missing_external = inlined_clean.replace(
            "1402: 48 ff c1              inc    %rcx",
            "1402: e8 00 00 00 00        call   9000 <<mastercoin_shielded::secp256k1::Fe>::mul>",
        )
        violations2, _ = audit_disassembly(missing_external)
        self.assertTrue(
            any("Fe::mul" in v and "called externally" in v for v in violations2),
            f"expected external-call failure for missing Fe::mul, got {violations2}",
        )

    def test_live_rustc_forced_inlined_div_in_shielded_m2_is_caught(self) -> None:
        if not sys.platform.startswith("linux") or shutil.which("rustc") is None or shutil.which("objdump") is None:
            msg = "live rustc+objdump forced-division check runs on Linux with rustc & objdump"
            if os.environ.get("MASTERCOIN_REQUIRE_CT_DISASM") == "1":
                self.fail(msg + " (required by MASTERCOIN_REQUIRE_CT_DISASM=1)")
            self.skipTest(msg)
        import subprocess
        import tempfile

        src = """\
pub mod surjection {
    #[inline(always)]
    pub fn wrap_bad(idx: usize, k: usize) -> usize {
        idx % core::hint::black_box(k)
    }
}
pub mod shielded_m2 {
    #[inline(never)]
    pub fn prove_transfer_m2(i: usize, k: usize) -> usize {
        crate::surjection::wrap_bad(i, k)
    }
}
fn main() {
    std::process::exit(shielded_m2::prove_transfer_m2(7, 3) as i32);
}
"""
        with tempfile.TemporaryDirectory() as td:
            rs_path = Path(td) / "mastercoin_shielded.rs"
            bin_path = Path(td) / "mastercoin_shielded"
            rs_path.write_text(src, encoding="utf-8")
            subprocess.run(
                ["rustc", "-C", "opt-level=3", "--crate-name", "mastercoin_shielded", str(rs_path), "-o", str(bin_path)],
                check=True,
            )
            disasm = run_objdump(bin_path)
            violations, audits = audit_disassembly(disasm, require_core_symbols=False)
            self.assertGreaterEqual(len(audits), 1)
            self.assertTrue(
                any("hardware division" in v and "shielded_m2::prove_transfer_m2" in v for v in violations),
                f"expected forced inlined division in shielded_m2::prove_transfer_m2 to be caught, got {violations}",
            )

    def test_shielded_ci_requires_ct_disasm_gate(self) -> None:
        shielded_ci = REPO_ROOT / ".github" / "workflows" / "shielded-ci.yml"
        self.assertTrue(shielded_ci.is_file(), f"missing {shielded_ci}")
        # The step that runs the contrib tools tests must opt into the
        # mandatory gate, otherwise the live gate could be silently
        # dropped. The check is structural and comment-aware: a
        # commented-out `env:`/step, a prefixed key, a look-alike string
        # in a `run:` comment, an unnamed `- uses:` neighbour step, or
        # `if:`/`continue-on-error:` on the step or job must not pass,
        # and the job must run on a literal ubuntu-* (Linux) runner.
        _check_shielded_ci_gate(shielded_ci.read_text(encoding="utf-8"))

    def test_live_poc_rs_release_binary_disassembly(self) -> None:
        require_gate = os.environ.get("MASTERCOIN_REQUIRE_CT_DISASM") == "1"
        has_objdump = shutil.which("objdump") is not None
        has_bin = POC_RS_RELEASE_BIN.is_file()

        if not sys.platform.startswith("linux"):
            msg = "live ELF objdump CI gate runs on Linux"
            if require_gate:
                self.fail(
                    "CT disassembly gate requires Linux ELF objdump when "
                    f"MASTERCOIN_REQUIRE_CT_DISASM=1 (platform={sys.platform!r})"
                )
            self.skipTest(msg)

        if not has_objdump or not has_bin:
            msg = (
                f"CT disassembly gate prerequisites missing on Linux "
                f"(objdump={has_objdump}, binary={POC_RS_RELEASE_BIN} exists={has_bin})"
            )
            if require_gate:
                self.fail(msg)
            self.skipTest(msg)

        disasm = run_objdump(POC_RS_RELEASE_BIN)
        violations, audits = audit_disassembly(disasm, require_core_symbols=True)
        self.assertGreaterEqual(len(audits), 20)
        self.assertEqual(
            violations,
            [],
            f"CT disassembly audit failed on {POC_RS_RELEASE_BIN}:\n" + "\n".join(violations),
        )

    # -- Gate-disabling mutation tests for the CI guard -----------------
    # Each mutation below disables or neuters the mandatory CT gate in
    # shielded-ci.yml while leaving look-alike text behind. Every one
    # must make the guard fail; if a mutation passes, the guard fails
    # open and the live gate can be silently dropped.

    _VALID_SHIELDED_CI = """\
name: Shielded Layer CI
on:
  pull_request:
jobs:
  shielded-tests:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    steps:
      - name: Checkout
        uses: actions/checkout@0123456789abcdef0123456789abcdef01234567 # v7
      - name: Python contrib/mastercoin/tools tests
        env:
          MASTERCOIN_REQUIRE_CT_DISASM: "1"
        run: python3 -m unittest discover -s contrib/mastercoin/tools/tests -t . -p 'test_*.py' -v
      - name: Later step
        run: echo done
"""

    def _mutated_ci(self, old: str, new: str) -> str:
        mutated = self._VALID_SHIELDED_CI.replace(old, new)
        self.assertNotEqual(mutated, self._VALID_SHIELDED_CI, f"mutation did not apply: {old!r}")
        return mutated

    def test_shielded_ci_gate_accepts_valid_variants(self) -> None:
        _check_shielded_ci_gate(self._VALID_SHIELDED_CI)
        # A trailing comment on the gate line is legitimate YAML.
        _check_shielded_ci_gate(
            self._mutated_ci(
                'MASTERCOIN_REQUIRE_CT_DISASM: "1"',
                'MASTERCOIN_REQUIRE_CT_DISASM: "1" # mandatory CT gate',
            )
        )
        # An unnamed `- uses:` step after the tools-test step is fine
        # as long as the tools-test step itself carries the gate.
        _check_shielded_ci_gate(
            self._mutated_ci(
                "      - name: Later step\n        run: echo done",
                "      - uses: actions/upload-artifact@0123456789abcdef0123456789abcdef01234567",
            )
        )

    def test_shielded_ci_gate_rejects_gate_disabling_mutations(self) -> None:
        step = (
            "      - name: Python contrib/mastercoin/tools tests\n"
            "        env:\n"
            '          MASTERCOIN_REQUIRE_CT_DISASM: "1"\n'
            "        run: python3 -m unittest discover -s contrib/mastercoin/tools/tests -t . -p 'test_*.py' -v"
        )
        mutations = {
            "commented-out env block": self._mutated_ci(
                '        env:\n          MASTERCOIN_REQUIRE_CT_DISASM: "1"',
                '        # env:\n        #   MASTERCOIN_REQUIRE_CT_DISASM: "1"',
            ),
            "entire tools-test step commented out": self._mutated_ci(
                step,
                "      # - name: Python contrib/mastercoin/tools tests\n"
                "      #   env:\n"
                '      #     MASTERCOIN_REQUIRE_CT_DISASM: "1"\n'
                "      #   run: python3 -m unittest discover -s contrib/mastercoin/tools/tests -t . -p 'test_*.py' -v",
            ),
            "prefixed env key": self._mutated_ci(
                'MASTERCOIN_REQUIRE_CT_DISASM: "1"',
                'DISABLE_MASTERCOIN_REQUIRE_CT_DISASM: "1"',
            ),
            "gate string only in run shell comment": self._mutated_ci(
                '        env:\n          MASTERCOIN_REQUIRE_CT_DISASM: "1"\n'
                "        run: python3 -m unittest discover -s contrib/mastercoin/tools/tests -t . -p 'test_*.py' -v",
                "        run: |\n"
                '          # TODO restore MASTERCOIN_REQUIRE_CT_DISASM: "1"\n'
                "          python3 -m unittest discover -s contrib/mastercoin/tools/tests -t . -p 'test_*.py' -v",
            ),
            "env moved to following unnamed -uses step": self._mutated_ci(
                step + "\n      - name: Later step\n        run: echo done",
                "      - name: Python contrib/mastercoin/tools tests\n"
                "        run: python3 -m unittest discover -s contrib/mastercoin/tools/tests -t . -p 'test_*.py' -v\n"
                "      - uses: actions/upload-artifact@0123456789abcdef0123456789abcdef01234567\n"
                "        env:\n"
                '          MASTERCOIN_REQUIRE_CT_DISASM: "1"',
            ),
            "step if: false": self._mutated_ci(
                "      - name: Python contrib/mastercoin/tools tests\n",
                "      - name: Python contrib/mastercoin/tools tests\n        if: false\n",
            ),
            "step continue-on-error: true": self._mutated_ci(
                "      - name: Python contrib/mastercoin/tools tests\n",
                "      - name: Python contrib/mastercoin/tools tests\n        continue-on-error: true\n",
            ),
            "job if: false": self._mutated_ci(
                "    runs-on: ubuntu-24.04\n",
                "    runs-on: ubuntu-24.04\n    if: false\n",
            ),
            "env block removed": self._mutated_ci(
                '        env:\n          MASTERCOIN_REQUIRE_CT_DISASM: "1"\n', ""
            ),
            "gate value 0": self._mutated_ci(
                'MASTERCOIN_REQUIRE_CT_DISASM: "1"', 'MASTERCOIN_REQUIRE_CT_DISASM: "0"'
            ),
            "gate value 11": self._mutated_ci(
                'MASTERCOIN_REQUIRE_CT_DISASM: "1"', 'MASTERCOIN_REQUIRE_CT_DISASM: "11"'
            ),
            "gate value true": self._mutated_ci(
                'MASTERCOIN_REQUIRE_CT_DISASM: "1"', 'MASTERCOIN_REQUIRE_CT_DISASM: "true"'
            ),
            "duplicate gate key overriding to 0": self._mutated_ci(
                '          MASTERCOIN_REQUIRE_CT_DISASM: "1"\n',
                '          MASTERCOIN_REQUIRE_CT_DISASM: "1"\n'
                '          MASTERCOIN_REQUIRE_CT_DISASM: "0"\n',
            ),
            "windows runner": self._mutated_ci(
                "runs-on: ubuntu-24.04", "runs-on: windows-latest"
            ),
            "matrix runner expression": self._mutated_ci(
                "runs-on: ubuntu-24.04", "runs-on: ${{ matrix.os }}"
            ),
            "test command swallows failure with || true": self._mutated_ci(
                "-p 'test_*.py' -v", "-p 'test_*.py' -v || true"
            ),
            "test command only echoed, not run": self._mutated_ci(
                "run: python3 -m unittest discover", "run: echo python3 -m unittest discover"
            ),
        }
        for label, mutated in mutations.items():
            with self.subTest(mutation=label):
                with self.assertRaises(AssertionError, msg=f"guard passed on mutation: {label}"):
                    _check_shielded_ci_gate(mutated)

    def _run_live_gate(self, *, platform: str, env: dict, has_objdump: bool, has_bin: bool):
        case = TestCheckCtDisasm("test_live_poc_rs_release_binary_disassembly")
        bin_path = POC_RS_RELEASE_BIN if has_bin else REPO_ROOT / "nonexistent-mastercoin-shielded-bin"
        clean_env = {k: v for k, v in os.environ.items() if k != "MASTERCOIN_REQUIRE_CT_DISASM"}
        clean_env.update(env)
        with (
            mock.patch.object(sys, "platform", platform),
            mock.patch.dict(os.environ, clean_env, clear=True),
            mock.patch.object(shutil, "which", return_value="/usr/bin/objdump" if has_objdump else None),
            mock.patch(f"{__name__}.POC_RS_RELEASE_BIN", bin_path),
        ):
            return case.test_live_poc_rs_release_binary_disassembly()

    def test_live_gate_fails_closed_on_nonlinux_when_required(self) -> None:
        for platform in ("win32", "darwin"):
            with self.subTest(platform=platform):
                with self.assertRaises(AssertionError):
                    self._run_live_gate(
                        platform=platform,
                        env={"MASTERCOIN_REQUIRE_CT_DISASM": "1"},
                        has_objdump=False,
                        has_bin=False,
                    )

    def test_live_gate_skips_on_nonlinux_when_not_required(self) -> None:
        try:
            self._run_live_gate(platform="win32", env={}, has_objdump=False, has_bin=False)
        except unittest.SkipTest:
            return
        self.fail("expected SkipTest on non-Linux without MASTERCOIN_REQUIRE_CT_DISASM=1")

    def test_live_gate_fails_on_linux_when_required_and_binary_missing(self) -> None:
        with self.assertRaises(AssertionError):
            self._run_live_gate(
                platform="linux",
                env={"MASTERCOIN_REQUIRE_CT_DISASM": "1"},
                has_objdump=True,
                has_bin=False,
            )


if __name__ == "__main__":
    unittest.main()
