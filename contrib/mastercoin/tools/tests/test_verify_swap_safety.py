#!/usr/bin/env python3
"""Unit tests for contrib/mastercoin/tools/verify_swap_safety.py."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parents[1]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import verify_swap_safety as vss  # type: ignore[import-not-found]

PK_A = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
PK_B = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
PK_T = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
CODE_HASH = "11" * 32


def valid_btc_evm_mainnet() -> dict:
    return {
        "rail": "btc_evm",
        "network": "mainnet",
        "protocol_fee_bps": 0,
        "btc_amount_sats": 100_000,
        "counter_amount_atomic": 95_000_000,
        "btc_min_confs": 6,
        "maker_xonly_pubkey": PK_A,
        "taker_xonly_pubkey": PK_B,
        "adaptor_point_t": PK_T,
        "btc_timelock_blocks": 36,  # 21,600s
        "evm_timelock_secs": 10_800,  # 10,800s -> margin 10,800s >= 7200s
        "btc_locks_first": True,
        "escrow_contract_address": "0x1234567890abcdef1234567890abcdef12345678",
        "expected_escrow_code_hash": CODE_HASH,
        "observed_escrow_code_hash": CODE_HASH,
    }


class VerifySwapSafetyTests(unittest.TestCase):
    def test_valid_btc_evm_mainnet_passes(self) -> None:
        r = vss.verify_swap_sheet(valid_btc_evm_mainnet())
        self.assertTrue(r.safe_to_sign, r.errors)
        self.assertEqual(r.errors, [])

    def test_mainnet_omitted_observed_code_hash_fails_closed(self) -> None:
        s = valid_btc_evm_mainnet()
        del s["observed_escrow_code_hash"]
        r = vss.verify_swap_sheet(s)
        self.assertFalse(r.safe_to_sign)
        self.assertTrue(any("observed_escrow_code_hash: missing on mainnet" in e for e in r.errors))

    def test_eoa_empty_bytecode_and_pin_mismatch_rejected(self) -> None:
        s1 = valid_btc_evm_mainnet()
        s1["observed_escrow_code_hash"] = vss.KECCAK256_EMPTY_HEX
        r1 = vss.verify_swap_sheet(s1)
        self.assertFalse(r1.safe_to_sign)
        self.assertTrue(any("EOA" in e for e in r1.errors))

        s2 = valid_btc_evm_mainnet()
        s2["observed_escrow_code_hash"] = "22" * 32
        r2 = vss.verify_swap_sheet(s2)
        self.assertFalse(r2.safe_to_sign)
        self.assertTrue(any("escrow_bytecode_pin_mismatch" in e for e in r2.errors))

    def test_rogue_key_p_maker_equals_t_and_non_canonical_pubkey_rejected(self) -> None:
        s1 = valid_btc_evm_mainnet()
        s1["adaptor_point_t"] = PK_A
        r1 = vss.verify_swap_sheet(s1)
        self.assertFalse(r1.safe_to_sign)
        self.assertTrue(any("maker_xonly_pubkey == adaptor_point_t" in e for e in r1.errors))

        s2 = valid_btc_evm_mainnet()
        s2["maker_xonly_pubkey"] = "ff" * 32  # >= secp256k1 p
        r2 = vss.verify_swap_sheet(s2)
        self.assertFalse(r2.safe_to_sign)
        self.assertTrue(any("canonical secp256k1" in e for e in r2.errors))

    def test_zero_conf_sub_floor_and_inverted_timelock_rejected(self) -> None:
        s1 = valid_btc_evm_mainnet()
        s1["btc_min_confs"] = 2
        r1 = vss.verify_swap_sheet(s1)
        self.assertFalse(r1.safe_to_sign)
        self.assertTrue(any("mainnet requires >= 6" in e for e in r1.errors))

        s2 = valid_btc_evm_mainnet()
        s2["evm_timelock_secs"] = 20_000  # margin only 1,600s < 7,200s
        r2 = vss.verify_swap_sheet(s2)
        self.assertFalse(r2.safe_to_sign)
        self.assertTrue(any("timelock_margin" in e for e in r2.errors))

    def test_btc_locks_first_null_fails_closed(self) -> None:
        sheet = valid_btc_evm_mainnet()
        sheet["btc_locks_first"] = None
        sheet["btc_timelock_blocks"] = 36
        sheet["evm_timelock_secs"] = 10_800
        r = vss.verify_swap_sheet(sheet)
        self.assertFalse(r.safe_to_sign, r.errors)
        self.assertTrue(any("btc_locks_first" in e for e in r.errors))

    def test_btc_locks_first_string_false_fails_closed(self) -> None:
        sheet = valid_btc_evm_mainnet()
        sheet["btc_locks_first"] = "false"
        sheet["btc_timelock_blocks"] = 36
        sheet["evm_timelock_secs"] = 10_800
        r = vss.verify_swap_sheet(sheet)
        self.assertFalse(r.safe_to_sign, r.errors)
        self.assertTrue(any("btc_locks_first" in e for e in r.errors))

    def test_off_curve_xonly_pubkey_fails_closed(self) -> None:
        sheet = valid_btc_evm_mainnet()
        sheet["maker_xonly_pubkey"] = "00" * 31 + "05"
        r = vss.verify_swap_sheet(sheet)
        self.assertFalse(r.safe_to_sign, r.errors)
        self.assertTrue(any("not on the secp256k1 curve" in e for e in r.errors))

    def test_duplicate_json_key_fails_closed(self) -> None:
        raw = '{"rail":"btc_evm","rail":"btc_utxo"}'
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "dup.json"
            p.write_text(raw, encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(TOOLS_DIR / "verify_swap_safety.py"), str(p), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            out = json.loads(proc.stdout)
            self.assertFalse(out["safe_to_sign"])

    def test_btc_utxo_unproven_th_pairing_fails_closed(self) -> None:
        sheet = {
            "rail": "btc_utxo",
            "network": "mainnet",
            "protocol_fee_bps": 0,
            "btc_amount_sats": 500_000,
            "counter_amount_atomic": 100_000_000,
            "btc_min_confs": 6,
            "maker_xonly_pubkey": PK_A,
            "taker_xonly_pubkey": PK_B,
            "adaptor_point_t": PK_T,
            "btc_timelock_blocks": 36,
            "counter_chain": "ltc",
            "counter_timelock_blocks": 72,
            "counter_block_secs": 150,
            "btc_locks_first": True,
            "secret_hash_sha256": "33" * 32,
        }
        r = vss.verify_swap_sheet(sheet)
        self.assertFalse(r.safe_to_sign, r.errors)
        self.assertTrue(any("th_correspondence" in e for e in r.errors))

    def test_valid_btc_utxo_and_cli_exit_codes(self) -> None:
        utxo = {
            "rail": "btc_utxo",
            "network": "mainnet",
            "protocol_fee_bps": 0,
            "btc_amount_sats": 500_000,
            "counter_amount_atomic": 100_000_000,
            "btc_min_confs": 6,
            "maker_xonly_pubkey": PK_A,
            "taker_xonly_pubkey": PK_B,
            "adaptor_point_t": PK_T,
            "btc_timelock_blocks": 36,  # 21,600s
            "counter_chain": "ltc",
            "counter_timelock_blocks": 72,  # 72 * 150s = 10,800s -> margin 10,800s
            "counter_block_secs": 150,
            "btc_locks_first": True,
            "secret_hash_sha256": "33" * 32,
        }
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "swap.json"
            p.write_text(json.dumps(utxo), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(TOOLS_DIR / "verify_swap_safety.py"), str(p), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            out = json.loads(proc.stdout)
            self.assertFalse(out["safe_to_sign"])
            self.assertTrue(any("th_correspondence" in e for e in out["errors"]))

            utxo["protocol_fee_bps"] = 5
            p.write_text(json.dumps(utxo), encoding="utf-8")
            proc_bad = subprocess.run(
                [sys.executable, str(TOOLS_DIR / "verify_swap_safety.py"), str(p), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_bad.returncode, 1)


if __name__ == "__main__":
    unittest.main()
