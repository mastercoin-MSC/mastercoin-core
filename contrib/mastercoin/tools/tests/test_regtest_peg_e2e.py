import os
from pathlib import Path
import struct
import sys
import unittest

TOOLS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

import regtest_peg_e2e as peg_e2e


def _build_minimal_segwit_tx(prev_txid_hex: str, prev_vout: int, out_sats: int, spk_hex: str) -> str:
    version = struct.pack("<I", 2)
    marker_flag = b"\x00\x01"
    prev_txid_le = bytes.fromhex(prev_txid_hex)[::-1]
    vin = b"\x01" + prev_txid_le + struct.pack("<I", prev_vout) + b"\x00" + struct.pack("<I", 0xFFFFFFFF)
    spk = bytes.fromhex(spk_hex)
    vout = b"\x01" + struct.pack("<Q", out_sats) + bytes([len(spk)]) + spk
    witness = b"\x02\x02\xde\xad\x02\xbe\xef"
    locktime = struct.pack("<I", 0)
    return (version + marker_flag + vin + vout + witness + locktime).hex()


class TestRegtestPegE2E(unittest.TestCase):
    def test_segwit_bip141_txid_and_utxo_double_spend_guards(self) -> None:
        chain = peg_e2e.RegtestChainState("u", "p")
        spk = "0014" + ("11" * 20)
        cb_txid, cb_vout, cb_sats = chain.seed_utxo("seed", spk, 100_000)
        self.assertEqual(cb_vout, 0)
        self.assertEqual(cb_sats, 100_000)

        # Insufficient fee (out_sats == in_sats) must fail closed
        zero_fee_hex = _build_minimal_segwit_tx(cb_txid, 0, 100_000, spk)
        with self.assertRaises(ValueError):
            chain.accept_raw_tx(zero_fee_hex)

        # Missing UTXO must fail closed
        missing_hex = _build_minimal_segwit_tx("22" * 32, 0, 50_000, spk)
        with self.assertRaises(ValueError):
            chain.accept_raw_tx(missing_hex)

        # Valid SegWit spend succeeds; replay / double-spend of same outpoint fails closed
        valid_hex = _build_minimal_segwit_tx(cb_txid, 0, 99_000, spk)
        txid = chain.accept_raw_tx(valid_hex)
        self.assertEqual(len(txid), 64)

        double_spend_hex = _build_minimal_segwit_tx(cb_txid, 0, 98_000, spk)
        with self.assertRaises(ValueError):
            chain.accept_raw_tx(double_spend_hex)

    def test_full_stack_mbtc_and_musd_peg_e2e_when_binaries_built(self) -> None:
        repo_root = Path(TOOLS_DIR).resolve().parents[2]
        bin_dir = repo_root / "rust" / "target" / "release"
        required = (
            "mastercoin-proxy",
            "mastercoin-tx",
            "mastercoin-issuer",
            "mastercoin-peg-oracle",
            "mastercoin-indexer",
            "mastercoin-bitvm-watcher",
        )
        missing = [name for name in required if not (bin_dir / name).is_file()]
        if missing:
            self.skipTest(f"release Rust binaries not built ({', '.join(missing)})")

        summary = peg_e2e.run_peg_e2e(bin_dir, keep_datadir=False)
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["mbtc_property_id"], 4)
        self.assertEqual(summary["musd_property_id"], 5)
        self.assertEqual(summary["watcher_verdict"], "SAFE_FOR_MSCP1")
        self.assertEqual(len(summary["oracle_attestation_txids"]), 4)
        self.assertEqual(len(summary["state_hash"]), 64)


if __name__ == "__main__":
    unittest.main()
