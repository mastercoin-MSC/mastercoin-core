#!/usr/bin/env python3
"""Tests for contrib/mastercoin/batch_fee_model.py.

Pins the exact Taproot carrier model of STARK-BATCHING-DESIGN.md §2
(including the V3 standardness boundary and the V4 PR #767 anchor)
and the measured Phase 2A `P3B2` proof sizes of §7 verbatim.
"""

import math
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import batch_fee_model as m


class TestExactCarrierModel(unittest.TestCase):
    def test_v1_shield_anchor_exact(self):
        # Frozen vector V4: 238,958 B wire -> 240,375 B leaf -> 60,203 vB.
        self.assertEqual(m.carrier_leaf_len(238_958), 240_375)
        self.assertEqual(m.taproot_reveal_weight(238_958), 240_810)
        self.assertEqual(m.taproot_reveal_vbytes(238_958), 60_203)
        self.assertEqual(m.taproot_reveal_vbytes(238_820), 60_168)

    def test_standardness_boundary_exact(self):
        # Frozen vector V3: 397,235 B is the largest standard wire.
        self.assertEqual(m.taproot_reveal_weight(397_235), 399_999)
        self.assertLess(m.taproot_reveal_weight(397_235), m.MAX_STANDARD_TX_WEIGHT)
        self.assertTrue(m.is_standard_weight(m.taproot_reveal_weight(397_235)))
        self.assertEqual(m.taproot_reveal_weight(397_236), 400_000)
        self.assertFalse(m.is_standard_weight(m.taproot_reveal_weight(397_236)))
        self.assertEqual(m.MAX_STANDARD_WIRE_BYTES, 397_235)
        self.assertEqual(m.MAX_STANDARD_TX_WEIGHT, 400_000)
        self.assertEqual(m.MAX_STANDARD_VBYTES, 100_000)

    def test_compact_size_and_leaf_edges(self):
        self.assertEqual(m.compact_size_len(252), 1)
        self.assertEqual(m.compact_size_len(253), 3)
        self.assertEqual(m.compact_size_len(65_535), 3)
        self.assertEqual(m.compact_size_len(65_536), 5)
        # One full 520-byte slice, and a 521-byte two-slice wire.
        self.assertEqual(m.carrier_leaf_len(520), 2 + 523 + 35)
        self.assertEqual(m.carrier_leaf_len(521), 2 + 523 + 2 + 35)

    def test_phase2a_analytical_table_exact(self):
        # §2.3 phase2a_compact pure-transfer reveals (proof sizes
        # 75,114 / 88,975 / 95,517 / 118,544 are the analytical
        # estimates; the exact formula reproduces the table).
        self.assertEqual(m.estimate_taproot_reveal_vbytes(75_114, 1, 1, 0, 0, 0), 19_051)
        self.assertEqual(m.estimate_taproot_reveal_vbytes(88_975, 5, 1, 0, 0, 0), 22_673)
        self.assertEqual(m.estimate_taproot_reveal_vbytes(95_517, 10, 1, 0, 0, 0), 24_489)
        self.assertEqual(m.estimate_taproot_reveal_vbytes(118_544, 100, 1, 0, 0, 0), 33_357)

    def test_batch_wire_composition(self):
        # Pure transfer entry 136 B; Shield +113; Unshield +41; memo passthrough.
        self.assertEqual(m.batch_wire_len(1_000, 1, 1, 0, 0, 0), 14 + 32 + 1_000 + 136)
        self.assertEqual(m.batch_wire_len(1_000, 5, 2, 2, 1, 96),
                         14 + 64 + 1_000 + 680 + 226 + 41 + 96)


class TestSection7Measured(unittest.TestCase):
    def test_measured_proof_sizes_exact(self):
        # §7 measured P3B2 sizes, verbatim (N=1,5,10,25,50,100).
        self.assertEqual(m.MEASURED_PHASE2A_PROOF_BYTES, {
            1: 84_730, 5: 94_314, 10: 104_094,
            25: 110_158, 50: 120_526, 100: 124_930,
        })
        self.assertEqual(m.MEASURED_PHASE2A_TRACE_HEIGHT[100], 32_768)
        self.assertEqual(m.MEASURED_PHASE2A_TRACE_HEIGHT[1], 512)
        for n, proof in m.MEASURED_PHASE2A_PROOF_BYTES.items():
            self.assertLess(proof, m.MEASURED_PHASE2A_BINCODE_BYTES[n],
                            "P3B2 must beat bincode at N=%d" % n)
            self.assertLessEqual(proof, 262_144)

    def test_section7_reveal_column_reproduced_by_harness_approx(self):
        # The §7 printed reveal column is wire*0.252+153 rounded.
        for n in (1, 5, 10, 25, 50, 100):
            proof = m.MEASURED_PHASE2A_PROOF_BYTES[n]
            self.assertEqual(m.approx_reveal_vbytes(proof, n, 1, 0, 0, 0),
                             m.SECTION7_PHASE2A_REVEAL_VBYTES[n],
                             "N=%d" % n)

    def test_section7_exact_reveal_standard_and_close(self):
        # Exact BIP-141 reveals at the §7 proof sizes: pinned values,
        # all standard (< 400,000 WU), within 0.5% of the §7 column.
        exact = {1: 21_469, 5: 24_016, 10: 26_646, 25: 28_683, 50: 32_145, 100: 34_963}
        for n in (1, 5, 10, 50, 100):
            proof = m.MEASURED_PHASE2A_PROOF_BYTES[n]
            reveal = m.estimate_taproot_reveal_vbytes(proof, n, 1, 0, 0, 0)
            self.assertEqual(reveal, exact[n], "N=%d" % n)
            wire = m.batch_wire_len(proof, n, 1, 0, 0, 0)
            self.assertLess(m.taproot_reveal_weight(wire), 400_000)
            approx = m.SECTION7_PHASE2A_REVEAL_VBYTES[n]
            self.assertLess(abs(reveal - approx) / approx, 0.005)
        self.assertEqual(exact[25], m.estimate_taproot_reveal_vbytes(
            m.MEASURED_PHASE2A_PROOF_BYTES[25], 25, 1, 0, 0, 0))

    def test_phase2a_rows_amortization_and_vs_v1(self):
        row1 = m.phase2a_row(1)
        self.assertEqual(row1["proof_bytes"], 84_730)
        self.assertEqual(row1["reveal_vbytes"], 21_469)
        self.assertEqual(row1["total_vbytes"], 21_469 + 153)
        self.assertAlmostEqual(row1["amortized_vbytes_per_tx"], 21_622.0)
        row100 = m.phase2a_row(100)
        self.assertEqual(row100["proof_bytes"], 124_930)
        self.assertEqual(row100["reveal_vbytes"], 34_963)
        self.assertAlmostEqual(row100["amortized_vbytes_per_tx"],
                               (34_963 + 153) / 100)
        # ~172x cheaper per tx than one v1 transaction (60,356 vB).
        self.assertGreater(row100["vs_v1"], 170)
        self.assertLess(row100["vs_v1"], 175)
        self.assertLess(row100["percent_of_cap"], 36.0)

    def test_phase2b_constant_proof_and_costs(self):
        self.assertEqual(m.PHASE2B_PROOF_BYTES, 92_493)
        row100 = m.phase2b_row(100)
        # §2.4 exact: 26,806 vB reveal at N=100 pure transfers.
        self.assertEqual(row100["reveal_vbytes"], 26_806)
        self.assertAlmostEqual(row100["amortized_vbytes_per_tx"], 269.59, places=2)
        self.assertGreater(row100["vs_v1"], 220)
        # Cost table at $100k BTC: 1 sat = $0.001.
        self.assertAlmostEqual(row100["costs"][1]["usd_per_tx"], 0.27, places=2)
        self.assertAlmostEqual(row100["costs"][5]["sats_per_tx"], 269.59 * 5, places=1)
        row1 = m.phase2b_row(1)
        self.assertEqual(row1["proof_bytes"], 92_493)
        self.assertTrue(row1["is_standard"])

    def test_v1_row_and_mixed_and_memo_sensitivity(self):
        shield = m.v1_row(mode="shield")
        self.assertEqual(shield["reveal_vbytes"], 60_203)
        self.assertEqual(shield["total_vbytes"], 60_356)
        self.assertAlmostEqual(shield["percent_of_cap"], 60.2, places=1)
        # Mixed 80/10/10 at N=100 (§2 sensitivity shape).
        shield_n, unshield_n = m.mixed_counts(100)
        self.assertEqual((shield_n, unshield_n), (10, 10))
        mixed = m.phase2b_row(100, shield_count=shield_n, unshield_count=unshield_n)
        self.assertEqual(mixed["wire_bytes"], 92_493 + 46 + 13_600 + 1_130 + 410)
        self.assertGreater(mixed["reveal_vbytes"], m.phase2b_row(100)["reveal_vbytes"])
        # 96 B memo per transfer adds exactly 9,600 wire bytes at N=100.
        memo = m.phase2b_row(100, memo_bytes_total=100 * 96)
        self.assertEqual(memo["wire_bytes"] - m.phase2b_row(100)["wire_bytes"], 9_600)
        self.assertTrue(memo["is_standard"])

    def test_all_model_rows_standard(self):
        rows = [m.v1_row(mode="shield"), m.v1_row(mode="transfer")]
        rows += [m.phase2a_row(n) for n in (1, 5, 10, 25, 50, 100)]
        rows += [m.phase2b_row(n) for n in (1, 5, 10, 25, 50, 100, 256)]
        for row in rows:
            self.assertLess(row["reveal_weight_wu"], 400_000, row["label"])
            self.assertTrue(row["is_standard"], row["label"])
            self.assertLess(row["percent_of_cap"], 100.0, row["label"])
            # Recompute reveal from weight independently.
            self.assertEqual(row["reveal_vbytes"],
                             math.ceil(row["reveal_weight_wu"] / 4))


if __name__ == "__main__":
    unittest.main()
