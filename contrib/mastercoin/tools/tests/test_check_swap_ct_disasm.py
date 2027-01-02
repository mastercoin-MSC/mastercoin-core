"""Unit tests for contrib/mastercoin/tools/check_swap_ct_disasm.py (stdlib unittest)."""

from __future__ import annotations

import importlib.util
import os
import pathlib
import sys
import unittest

TOOL_PATH = pathlib.Path(__file__).resolve().parents[1] / "check_swap_ct_disasm.py"
SPEC = importlib.util.spec_from_file_location("check_swap_ct_disasm", TOOL_PATH)
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
sys.modules["check_swap_ct_disasm"] = MOD
SPEC.loader.exec_module(MOD)


def _make_clean_x86_disasm() -> str:
    blocks = []
    addr = 0x1000
    for sym in MOD.STRICT_ZERO_BRANCH_SUFFIXES:
        parts = sym.rsplit("::", 1)
        v0 = f"<{parts[0]}>::{parts[1]}"
        blocks.append(
            f"{addr:016x} <{v0}>:\n"
            f"    {addr:x}:\t48 01 f7             \tadd    %rsi,%rdi\n"
            f"    {addr+3:x}:\tc3                   \tret\n"
        )
        addr += 0x20
    # Bounded multipliers: scalar_mul_ct (0 fwd, 1 bwd), mul_g_ct (0 fwd, 0 bwd), ed_mul_g_ct (1 fwd, 1 bwd)
    blocks.append(
        f"{addr:016x} <mastercoin_swap::secp340::scalar_mul_ct>:\n"
        f"    {addr:x}:\t48 ff c8             \tdec    %rax\n"
        f"    {addr+3:x}:\t75 fb                \tjne    {addr:x} <loop>\n"
        f"    {addr+5:x}:\tc3                   \tret\n"
    )
    addr += 0x20
    blocks.append(
        f"{addr:016x} <mastercoin_swap::secp340::mul_g_ct>:\n"
        f"    {addr:x}:\te9 00 00 00 00       \tjmp    {addr+5:x} <scalar_mul_ct>\n"
        f"    {addr+5:x}:\tc3                   \tret\n"
    )
    addr += 0x20
    blocks.append(
        f"{addr:016x} <mastercoin_swap::dleq::ed_mul_g_ct>:\n"
        f"    {addr:x}:\t85 c0                \ttest   %eax,%eax\n"
        f"    {addr+2:x}:\t74 05                \tje     {addr+9:x} <init>\n"
        f"    {addr+4:x}:\t48 ff c8             \tdec    %rax\n"
        f"    {addr+7:x}:\t75 fb                \tjne    {addr+4:x} <loop>\n"
        f"    {addr+9:x}:\tc3                   \tret\n"
    )
    return "\n".join(blocks)


class TestCheckSwapCtDisasm(unittest.TestCase):
    def test_symbol_normalization_legacy_and_v0(self) -> None:
        self.assertEqual(
            MOD.normalize_symbol("<mastercoin_swap::secp340::Scalar>::mul"),
            "mastercoin_swap::secp340::Scalar::mul",
        )
        self.assertEqual(
            MOD.normalize_symbol("mastercoin_swap::secp340::Fe::mul::h0123456789abcdef"),
            "mastercoin_swap::secp340::Fe::mul",
        )
        self.assertEqual(
            MOD.normalize_symbol("<mastercoin_swap::secp340::Scalar as core::fmt::Debug>::fmt"),
            "<mastercoin_swap::secp340::Scalar as core::fmt::Debug>::fmt",
        )

    def test_clean_synthetic_x86_disasm_passes(self) -> None:
        report = MOD.audit_disassembly_text(_make_clean_x86_disasm(), "synthetic-x86")
        self.assertTrue(report.passed, report.violations)
        self.assertEqual(report.required_missing, [])
        self.assertEqual(report.violations, [])

    def test_clean_synthetic_arm64_disasm_passes(self) -> None:
        lines = []
        addr = 0x2000
        for sym in MOD.STRICT_ZERO_BRANCH_SUFFIXES:
            lines.append(
                f"{addr:016x} <{sym}>:\n"
                f"    {addr:x}:\t8b010000 \tadd\tx0, x0, x1\n"
                f"    {addr+4:x}:\td65f03c0 \tret\n"
            )
            addr += 0x20
        lines.append(
            f"{addr:016x} <mastercoin_swap::secp340::scalar_mul_ct>:\n"
            f"    {addr:x}:\tf1000400 \tsubs\tx0, x0, #1\n"
            f"    {addr+4:x}:\t54ffffe1 \tb.ne\t{addr:x} <loop>\n"
            f"    {addr+8:x}:\td65f03c0 \tret\n"
        )
        addr += 0x20
        lines.append(
            f"{addr:016x} <mastercoin_swap::secp340::mul_g_ct>:\n"
            f"    {addr:x}:\td65f03c0 \tret\n"
        )
        addr += 0x20
        lines.append(
            f"{addr:016x} <mastercoin_swap::dleq::ed_mul_g_ct>:\n"
            f"    {addr:x}:\tb4000060 \tcbz\tx0, {addr+12:x} <init>\n"
            f"    {addr+4:x}:\tf1000400 \tsubs\tx0, x0, #1\n"
            f"    {addr+8:x}:\t54ffffe1 \tb.ne\t{addr+4:x} <loop>\n"
            f"    {addr+12:x}:\td65f03c0 \tret\n"
        )
        report = MOD.audit_disassembly_text("\n".join(lines), "synthetic-arm64")
        self.assertTrue(report.passed, report.violations)

    def test_detects_hardware_division_x86_and_arm64(self) -> None:
        bad_x86 = _make_clean_x86_disasm().replace(
            "add    %rsi,%rdi",
            "divq   %rsi",
            1,
        )
        rep = MOD.audit_disassembly_text(bad_x86)
        self.assertFalse(rep.passed)
        self.assertTrue(any("hardware_div" in v for v in rep.violations), rep.violations)

        bad_arm = _make_clean_x86_disasm().replace(
            "add    %rsi,%rdi",
            "udiv   x0, x0, x1",
            1,
        )
        rep2 = MOD.audit_disassembly_text(bad_arm)
        self.assertFalse(rep2.passed)
        self.assertTrue(any("hardware_div" in v for v in rep2.violations), rep2.violations)

    def test_detects_forbidden_branch_in_straight_line_and_scalar_mul(self) -> None:
        bad_mul = _make_clean_x86_disasm().replace(
            "0000000000001080 <<mastercoin_swap::secp340::Scalar>::mul>:\n"
            "    1080:\t48 01 f7             \tadd    %rsi,%rdi",
            "0000000000001080 <<mastercoin_swap::secp340::Scalar>::mul>:\n"
            "    1080:\t74 02                \tje     1084 <branch>",
        )
        rep = MOD.audit_disassembly_text(bad_mul)
        self.assertFalse(rep.passed)
        self.assertTrue(
            any("forbidden_branch" in v and "Scalar::mul" in v for v in rep.violations),
            rep.violations,
        )

        bad_ladder = _make_clean_x86_disasm().replace(
            "48 ff c8             \tdec    %rax",
            "74 05                \tje     1200 <leak>",
            1,
        )
        rep2 = MOD.audit_disassembly_text(bad_ladder)
        self.assertFalse(rep2.passed)
        self.assertTrue(
            any("loop_branch_bound" in v and "scalar_mul_ct" in v for v in rep2.violations),
            rep2.violations,
        )

    def test_fails_closed_when_required_symbol_missing(self) -> None:
        disasm = _make_clean_x86_disasm().replace("to_affine_ct", "other_fn")
        rep = MOD.audit_disassembly_text(disasm)
        self.assertFalse(rep.passed)
        self.assertIn(
            "mastercoin_swap::secp340::JacPoint::to_affine_ct", rep.required_missing
        )

    def test_live_release_binary_when_present(self) -> None:
        repo_root = pathlib.Path(__file__).resolve().parents[4]
        bin_path = repo_root / "rust" / "target" / "release" / "mastercoin-swap"
        require = os.environ.get("MASTERCOIN_REQUIRE_SWAP_CT_DISASM") == "1"
        if not bin_path.is_file():
            if require:
                self.fail(f"MASTERCOIN_REQUIRE_SWAP_CT_DISASM=1 but {bin_path} is missing")
            self.skipTest(f"{bin_path} not built in this environment")
        rep = MOD.audit_binary(bin_path)
        self.assertTrue(rep.passed, f"CT disassembly audit failed: {rep.violations}")


if __name__ == "__main__":
    unittest.main()
