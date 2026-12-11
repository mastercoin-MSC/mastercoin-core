"""Milestone 7 integration test: unified MastercoinQtProxy + full-stack M1-M6 runner + Rust merkle-prove."""

from __future__ import annotations

import unittest

from .run_full_stack import run_full_stack_demo


class TestMilestone7FullStack(unittest.TestCase):
    def test_unified_full_stack_end_to_end(self) -> None:
        report = run_full_stack_demo()
        self.assertTrue(report["ok"])
        self.assertEqual(report["qt_proxy_mlkem768_ek_bytes"], 1184)
        self.assertEqual(report["smart_property_musd_supply"], 50_000_000_000)
        self.assertTrue(report["issuer_freeze_blocks_target"])
        self.assertTrue(report["merkle_root_rust_eq_python"])
        self.assertEqual(report["vault_guardian_clawback_recovered"], 20_000_000_000)
        self.assertEqual(report["cfd_payout_long_short"], [12_000_000_000, 8_000_000_000])
        self.assertEqual(report["operators_halted"], 1)
        self.assertTrue(report["quorum_checkpoint_verified"])
        self.assertEqual(report["l1_opreturn_bytes"], 40)


if __name__ == "__main__":
    unittest.main()
