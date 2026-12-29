#!/usr/bin/env python3
# Copyright (c) 2026 The Mastercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Stdlib unittest + pytest suite for contrib/mastercoin/tools/pq_covenant_bench.py."""

from __future__ import annotations

import hashlib
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pq_covenant_bench as bench  # noqa: E402


class TestPqCovenantBench(unittest.TestCase):
    def test_bip446_template_hash_invariance_to_prevout_and_sensitivity_to_outputs(self):
        """BIP-446 OP_TEMPLATEHASH omits prevouts (rebindable) and commits to outputs/sequences/annex."""
        out0 = bench.TxOut(50_000_000, bench.p2mr_spk(b"\xaa" * 32))
        out1 = bench.TxOut(0, bench.p2a_spk())

        tx_a = bench.Transaction(
            version=3,
            inputs=(bench.TxIn(b"\x01" * 32, 0, 0xFFFFFFFE, ()),),
            outputs=(out0, out1),
        )
        tx_b = bench.Transaction(
            version=3,
            inputs=(bench.TxIn(b"\x99" * 32, 7, 0xFFFFFFFE, (b"ignored-witness",)),),
            outputs=(out0, out1),
        )
        self.assertEqual(
            bench.compute_bip446_template_hash(tx_a, 0),
            bench.compute_bip446_template_hash(tx_b, 0),
        )

        tx_diff_amt = bench.Transaction(
            version=3,
            inputs=(bench.TxIn(b"\x01" * 32, 0, 0xFFFFFFFE, ()),),
            outputs=(bench.TxOut(49_999_999, bench.p2mr_spk(b"\xaa" * 32)), out1),
        )
        self.assertNotEqual(
            bench.compute_bip446_template_hash(tx_a, 0),
            bench.compute_bip446_template_hash(tx_diff_amt, 0),
        )
        self.assertNotEqual(
            bench.compute_bip446_template_hash(tx_a, 0),
            bench.compute_bip446_template_hash(tx_a, 0, annex=b"\x50\x01"),
        )

    def test_p2mr_ccv_root_domain_separation_and_empty_data_passthrough(self):
        """P2MR-CCV returns bare script root when data is empty and tagged SHA-256 commitment otherwise."""
        root = hashlib.sha256(b"script-tree").digest()
        self.assertEqual(bench.compute_p2mr_ccv_root(root, b""), root)

        r1 = bench.compute_p2mr_ccv_root(root, b"state-v1")
        r2 = bench.compute_p2mr_ccv_root(root, b"state-v2")
        self.assertEqual(len(r1), 32)
        self.assertNotEqual(r1, root)
        self.assertNotEqual(r1, r2)

    def test_benchmark_policy_cliffs_and_reductions(self):
        """Verify 10-of-10 stateless SHRINCS breaks TRUC parent 40k WU and stateless SHRINCS breaks TRUC child 4k WU."""
        w1_stateful = bench.bench_workload_1_institutional_vault("shrincs_stateful_q1")
        w1_stateless = bench.bench_workload_1_institutional_vault("shrincs_stateless")
        self.assertGreater(w1_stateful["vbyte_reduction_factor"], 4.5)
        self.assertGreater(w1_stateless["vbyte_reduction_factor"], 35.0)
        self.assertEqual(w1_stateless["cases"][1]["vbytes"], 126)

        w2 = bench.bench_workload_2_bridge_committee_cliff()
        by_name = {c["name"]: c for c in w2["cases"]}
        self.assertFalse(
            by_name["P2MR 10-of-10 Pre-Signed PQ Committee (shrincs_stateless, no covenant)"]["truc_v3_parent_ok"]
        )
        self.assertTrue(
            by_name["P2MR + OP_TEMPLATEHASH Keyless Covenant Hop (N=0 committee)"]["truc_v3_parent_ok"]
        )
        self.assertEqual(
            by_name["P2MR + OP_TEMPLATEHASH Keyless Covenant Hop (N=0 committee)"]["vbytes"], 126
        )

        w4 = bench.bench_workload_4_fee_war_truc_cpfp()
        by_prof = {c["pq_fee_input_profile"]: c for c in w4["child_profiles"]}
        self.assertTrue(by_prof["shrincs_stateful_q1"]["fits_current_truc_4000_wu"])
        self.assertTrue(by_prof["wots_merkle_h6"]["fits_current_truc_4000_wu"])
        self.assertFalse(by_prof["shrincs_stateless"]["fits_current_truc_4000_wu"])
        self.assertFalse(by_prof["slh_dsa_128s"]["fits_current_truc_4000_wu"])
        self.assertTrue(all(c["fits_proposed_pq_truc_12000_wu"] for c in w4["child_profiles"]))
        self.assertTrue(all(c["fits_proposed_pq_truc_16000_wu"] for c in w4["child_profiles"]))

        by_edge = {c["pq_fee_input_profile"]: c for c in w4["child_edge_cases"]}
        # Exact 4,000 WU break-even & cliff for stateful SHRINCS as leaf counter q advances
        self.assertEqual(by_edge["shrincs_stateful_breakeven_1in"]["child_weight_wu"], 4_000)
        self.assertTrue(by_edge["shrincs_stateful_breakeven_1in"]["fits_current_truc_4000_wu"])
        self.assertEqual(by_edge["shrincs_stateful_cliff_1in"]["child_weight_wu"], 4_001)
        self.assertFalse(by_edge["shrincs_stateful_cliff_1in"]["fits_current_truc_4000_wu"])
        self.assertEqual(by_edge["shrincs_stateful_max_q_1in"]["child_weight_wu"], 5_216)
        self.assertFalse(by_edge["shrincs_stateful_max_q_1in"]["fits_current_truc_4000_wu"])

        # Waystone/Waycover hybrid P-521 + SHRINCS stateless spend
        self.assertEqual(by_edge["waystone_hybrid_p521_shrincs_stateless_1in"]["child_weight_wu"], 6_576)
        self.assertFalse(by_edge["waystone_hybrid_p521_shrincs_stateless_1in"]["fits_current_truc_4000_wu"])
        self.assertTrue(by_edge["waystone_hybrid_p521_shrincs_stateless_1in"]["fits_proposed_pq_truc_12000_wu"])

        # 2-fee-input consolidation during a 500 sat/vB fee war: breaks 12,000 WU, fits 16,000 WU
        self.assertEqual(by_edge["shrincs_stateful_max_q_2in"]["child_weight_wu"], 10_053)
        self.assertTrue(by_edge["shrincs_stateful_max_q_2in"]["fits_proposed_pq_truc_12000_wu"])
        self.assertEqual(by_edge["shrincs_stateless_2in"]["child_weight_wu"], 12_377)
        self.assertFalse(by_edge["shrincs_stateless_2in"]["fits_proposed_pq_truc_12000_wu"])
        self.assertTrue(by_edge["shrincs_stateless_2in"]["fits_proposed_pq_truc_16000_wu"])
        self.assertEqual(by_edge["waystone_hybrid_p521_shrincs_stateless_2in"]["child_weight_wu"], 12_773)
        self.assertFalse(by_edge["waystone_hybrid_p521_shrincs_stateless_2in"]["fits_proposed_pq_truc_12000_wu"])
        self.assertTrue(by_edge["waystone_hybrid_p521_shrincs_stateless_2in"]["fits_proposed_pq_truc_16000_wu"])
        self.assertEqual(by_edge["slh_dsa_128s_2in"]["child_weight_wu"], 16_501)
        self.assertFalse(by_edge["slh_dsa_128s_2in"]["fits_proposed_pq_truc_16000_wu"])


if __name__ == "__main__":
    unittest.main()
