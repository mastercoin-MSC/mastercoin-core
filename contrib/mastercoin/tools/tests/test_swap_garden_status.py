#!/usr/bin/env python3
"""Stdlib unittest suite for contrib/mastercoin/tools/swap_garden_status.py."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOLS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[4]
SCRIPT = TOOLS_DIR / "swap_garden_status.py"

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import swap_garden_status as sgs  # type: ignore[import-not-found]


def _make_minimal_repo(
    base: Path,
    *,
    swap_rs: str = "pub fn safe_add(a: u64, b: u64) -> u64 { a + b }\n",
    swap_cargo: str = (
        '[package]\nname = "mastercoin-swap"\nversion = "0.1.0"\nedition = "2021"\n\n'
        '[dependencies]\nmastercoin-wire = { path = "../mastercoin-wire" }\n'
    ),
    app_js: str = "export function render(el, txt) { el.textContent = txt; }\n",
    sol_src: str = "pragma solidity ^0.8.24;\ncontract MastercoinXmrEvmSwap {}\n",
) -> Path:
    swap_src_dir = base / "rust" / "crates" / "mastercoin-swap" / "src"
    swap_src_dir.mkdir(parents=True, exist_ok=True)
    (swap_src_dir / "lib.rs").write_text(swap_rs, encoding="utf-8")

    (base / "rust" / "crates" / "mastercoin-swap" / "Cargo.toml").write_text(
        swap_cargo, encoding="utf-8"
    )

    ui_dir = base / "rust" / "crates" / "mastercoin-desktop" / "ui"
    ui_dir.mkdir(parents=True, exist_ok=True)
    (ui_dir / "app.js").write_text(app_js, encoding="utf-8")

    evm_dir = base / "contracts" / "evm"
    evm_dir.mkdir(parents=True, exist_ok=True)
    (evm_dir / "MastercoinXmrEvmSwap.sol").write_text(sol_src, encoding="utf-8")
    return base


class SwapGardenStatusTests(unittest.TestCase):
    def test_offline_real_repo_json_and_markdown_exit_zero(self) -> None:
        proc_json = subprocess.run(
            [sys.executable, str(SCRIPT), "--offline", "--repo-root", str(REPO_ROOT), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_json.returncode, 0, proc_json.stdout + proc_json.stderr)
        payload = json.loads(proc_json.stdout)
        self.assertEqual(payload["overall"], "OK")
        by_name = {c["name"]: c for c in payload["checks"]}
        self.assertEqual(by_name["unsafe_audit_swap_crate"]["status"], "PASS")
        self.assertEqual(by_name["unsafe_audit_swap_crate"]["details"]["total_blocks"], 42)
        self.assertEqual(by_name["unsafe_audit_swap_crate"]["details"]["forbidden_decls"], [])
        self.assertEqual(by_name["zero_external_crates_in_swap"]["status"], "PASS")
        self.assertEqual(by_name["desktop_ui_no_xss_sinks"]["status"], "PASS")
        self.assertIn(by_name["evm_escrow_contract_present"]["status"], ("PENDING_PR", "HARDENED"))
        self.assertIn(by_name["ct_disasm_gate"]["status"], ("SKIPPED", "PASS"))

        proc_md = subprocess.run(
            [sys.executable, str(SCRIPT), "--offline", "--repo-root", str(REPO_ROOT), "--markdown"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_md.returncode, 0, proc_md.stdout + proc_md.stderr)
        self.assertIn("Swap Garden Offline Verifier", proc_md.stdout)
        self.assertIn("`unsafe_audit_swap_crate`", proc_md.stdout)
        self.assertIn("`zero_external_crates_in_swap`", proc_md.stdout)

    def test_unsafe_fn_fails_and_comment_only_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = _make_minimal_repo(Path(tmp) / "bad", swap_rs="pub unsafe fn boom() {}\n")
            res_bad = sgs.check_unsafe_audit_swap_crate(bad)
            self.assertEqual(res_bad.status, "FAIL")
            self.assertEqual(len(res_bad.details["forbidden_decls"]), 1)

            bad_extern = _make_minimal_repo(
                Path(tmp) / "bad_extern",
                swap_rs='unsafe extern "C" { fn ext(); }\n',
            )
            res_extern = sgs.check_unsafe_audit_swap_crate(bad_extern)
            self.assertEqual(res_extern.status, "FAIL")
            self.assertEqual(len(res_extern.details["forbidden_decls"]), 1)

            good = _make_minimal_repo(
                Path(tmp) / "good",
                swap_rs=(
                    "// unsafe fn commented_out() {}\n"
                    '/* nested /* unsafe impl Send for Foo {} */ unsafe trait Bar {} unsafe extern "C" {} */\n'
                    "pub fn msg<'a>(s: &'a str) -> &'a str { \"unsafe fn in string\" }\n"
                ),
            )
            res_good = sgs.check_unsafe_audit_swap_crate(good)
            self.assertEqual(res_good.status, "PASS", res_good.summary)

    def test_unsafe_block_allowlist_and_smuggled_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = _make_minimal_repo(
                Path(tmp) / "bad",
                swap_rs="pub fn f(a: *const u8, b: *mut u8) { unsafe { std::ptr::copy(a, b, 1); } }\n",
            )
            res_bad = sgs.check_unsafe_audit_swap_crate(bad)
            self.assertEqual(res_bad.status, "FAIL")
            self.assertEqual(len(res_bad.details["unallowlisted_blocks"]), 1)

            smuggled = _make_minimal_repo(
                Path(tmp) / "smuggled",
                swap_rs=(
                    "pub fn f(a: *const u8, b: *mut u8) {\n"
                    "    unsafe { core::ptr::write_volatile(b, 0); std::ptr::copy(a, b, 1); }\n"
                    "}\n"
                ),
            )
            res_smuggled = sgs.check_unsafe_audit_swap_crate(smuggled)
            self.assertEqual(res_smuggled.status, "FAIL")
            self.assertEqual(len(res_smuggled.details["unallowlisted_blocks"]), 1)

            brace_in_str = _make_minimal_repo(
                Path(tmp) / "brace",
                swap_rs=(
                    "pub fn f(a: *const u8, b: *mut u8) {\n"
                    '    unsafe { let _ = "}"; std::ptr::copy(a, b, 1); }\n'
                    "}\n"
                ),
            )
            res_brace = sgs.check_unsafe_audit_swap_crate(brace_in_str)
            self.assertEqual(res_brace.status, "FAIL")
            self.assertEqual(len(res_brace.details["unallowlisted_blocks"]), 1)

            allowlisted = _make_minimal_repo(
                Path(tmp) / "ok",
                swap_rs="pub fn wipe(b: &mut u8) { unsafe { core::ptr::write_volatile(b, 0); } }\n",
            )
            res_ok = sgs.check_unsafe_audit_swap_crate(allowlisted)
            self.assertEqual(res_ok.status, "PASS", res_ok.summary)
            self.assertEqual(res_ok.details["categories"]["write_volatile"], 1)

    def test_unsafe_block_ratchet_ceiling_enforced(self) -> None:
        blocks = "\n".join(
            f"pub fn w{i}(b: &mut u8) {{ unsafe {{ core::ptr::write_volatile(b, 0); }} }}"
            for i in range(sgs.MAX_UNSAFE_BLOCKS + 1)
        )
        with tempfile.TemporaryDirectory() as tmp:
            over = _make_minimal_repo(Path(tmp) / "over", swap_rs=blocks + "\n")
            res = sgs.check_unsafe_audit_swap_crate(over)
            self.assertEqual(res.status, "FAIL")
            self.assertEqual(res.details["total_blocks"], sgs.MAX_UNSAFE_BLOCKS + 1)
            self.assertIn("exceeds ratchet", res.summary)

    def test_zero_external_crates_in_swap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ext = _make_minimal_repo(
                Path(tmp) / "ext",
                swap_cargo='[package]\nname = "mastercoin-swap"\n\n[dependencies]\nserde = "1.0"\n',
            )
            res_ext = sgs.check_zero_external_crates_in_swap(ext)
            self.assertEqual(res_ext.status, "FAIL")
            self.assertEqual(len(res_ext.details["violations"]), 1)

            target_ext = _make_minimal_repo(
                Path(tmp) / "target_ext",
                swap_cargo=(
                    '[package]\nname = "mastercoin-swap"\n\n'
                    '[target."cfg(unix)".dependencies]\nlibc = { version = "0.2" }\n'
                ),
            )
            res_target = sgs.check_zero_external_crates_in_swap(target_ext)
            self.assertEqual(res_target.status, "FAIL")

            for name, cargo in (
                (
                    "reg_idx",
                    '[package]\nname = "mastercoin-swap"\n\n'
                    '[dependencies]\nfoo = { path = "../foo", registry-index = "https://example.invalid" }\n',
                ),
                (
                    "ver_plus_path",
                    '[package]\nname = "mastercoin-swap"\n\n'
                    '[dependencies]\nfoo = { path = "../foo", version = "1.0" }\n',
                ),
                (
                    "abs_path",
                    '[package]\nname = "mastercoin-swap"\n\n'
                    '[dependencies]\nfoo = { path = "/tmp/external-crate" }\n',
                ),
                (
                    "escape_path",
                    '[package]\nname = "mastercoin-swap"\n\n'
                    '[dependencies]\nfoo = { path = "../../../../outside-crate" }\n',
                ),
            ):
                bad_dep = _make_minimal_repo(Path(tmp) / name, swap_cargo=cargo)
                res_bad_dep = sgs.check_zero_external_crates_in_swap(bad_dep)
                self.assertEqual(res_bad_dep.status, "FAIL", f"{name}: {res_bad_dep.summary}")

            local = _make_minimal_repo(
                Path(tmp) / "local",
                swap_cargo=(
                    '[package]\nname = "mastercoin-swap"\n\n'
                    '[dependencies]\nfoo = { path = "../foo" }\n'
                    '[dev-dependencies]\nmastercoin-swap = { path = ".", features = ["test-clock"] }\n'
                ),
            )
            res_local = sgs.check_zero_external_crates_in_swap(local)
            self.assertEqual(res_local.status, "PASS", res_local.summary)
            self.assertEqual(len(res_local.details["local_deps"]), 2)

    def test_desktop_ui_no_xss_sinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = _make_minimal_repo(
                Path(tmp) / "bad",
                app_js="export function f(el, s) { el.innerHTML = s; }\n",
            )
            res_bad = sgs.check_desktop_ui_no_xss_sinks(bad)
            self.assertEqual(res_bad.status, "FAIL")
            self.assertEqual(len(res_bad.details["hits"]), 1)

            good = _make_minimal_repo(
                Path(tmp) / "good",
                app_js=(
                    "// el.innerHTML = s;\n"
                    "/* el.outerHTML = s; el.insertAdjacentHTML('beforeend', s); */\n"
                    "export function f(el, s) { el.textContent = s; }\n"
                ),
            )
            res_good = sgs.check_desktop_ui_no_xss_sinks(good)
            self.assertEqual(res_good.status, "PASS", res_good.summary)

    def test_evm_escrow_hardened_pending_and_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            hardened = _make_minimal_repo(
                Path(tmp) / "hardened",
                sol_src=(
                    "pragma solidity ^0.8.24;\n"
                    "contract MastercoinXmrEvmSwap {\n"
                    "    uint256 public constant MAX_LOCK_DURATION = 7 days;\n"
                    "    modifier nonReentrant() { _; }\n"
                    "}\n"
                ),
            )
            self.assertEqual(
                sgs.check_evm_escrow_contract_present(hardened).status, "HARDENED"
            )

            pending = _make_minimal_repo(
                Path(tmp) / "pending",
                sol_src=(
                    "pragma solidity ^0.8.24;\n"
                    "// TODO: add nonReentrant and MAX_LOCK_DURATION\n"
                    "contract MastercoinXmrEvmSwap {}\n"
                ),
            )
            res_pending = sgs.check_evm_escrow_contract_present(pending)
            self.assertEqual(res_pending.status, "PENDING_PR")

            missing = _make_minimal_repo(Path(tmp) / "missing")
            (missing / "contracts" / "evm" / "MastercoinXmrEvmSwap.sol").unlink()
            self.assertEqual(
                sgs.check_evm_escrow_contract_present(missing).status, "FAIL"
            )

    def test_ct_disasm_gate_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _make_minimal_repo(Path(tmp) / "repo")
            res_pending = sgs.check_ct_disasm_gate(repo, require_ct=False)
            self.assertEqual(res_pending.status, "SKIPPED")
            self.assertEqual(res_pending.details["reason"], "PENDING_PR")
            self.assertEqual(sgs.check_ct_disasm_gate(repo, require_ct=True).status, "FAIL")

            script = repo / "contrib" / "mastercoin" / "tools" / "check_swap_ct_disasm.py"
            script.parent.mkdir(parents=True, exist_ok=True)
            script.write_text("import sys; print('OK'); sys.exit(0)\n", encoding="utf-8")
            res_no_bin = sgs.check_ct_disasm_gate(repo, require_ct=False)
            self.assertEqual(res_no_bin.status, "SKIPPED")
            self.assertEqual(res_no_bin.details["reason"], "NO_BINARY")

            binary = repo / "rust" / "target" / "release" / "mastercoin-swap"
            binary.parent.mkdir(parents=True, exist_ok=True)
            binary.write_bytes(b"\x7fELF")
            res_pass = sgs.check_ct_disasm_gate(repo, require_ct=True)
            self.assertEqual(res_pass.status, "PASS")

    def test_live_prs_handles_gh_error_gracefully(self) -> None:
        with mock.patch.object(
            sgs.subprocess, "run", side_effect=FileNotFoundError("gh not installed")
        ):
            rows = sgs.fetch_live_prs((1243, 1244))
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["state"], "ERROR")
        self.assertEqual(rows[0]["tier"], "unknown")
        self.assertEqual(sgs.classify_pr_tier(["doc/mastercoin/SWAP-AUDIT-BRIEF.md"]), "1-of-1")
        self.assertEqual(sgs.classify_pr_tier(["contracts/evm/MastercoinXmrEvmSwap.sol"]), "2-of-2")


if __name__ == "__main__":
    unittest.main()
