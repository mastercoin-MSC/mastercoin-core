#!/usr/bin/env python3
"""Unit tests for contrib/mastercoin/tools/verify_msc_uri.py."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parents[1]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import verify_msc_uri as vmu  # type: ignore[import-not-found]


class VerifyMscUriTests(unittest.TestCase):
    def test_valid_mainnet_uri_and_cli(self) -> None:
        uri = (
            "mastercoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
            "?property=31&amount=123.45678901&label=Alice%20Shop&message=Invoice+42"
        )
        parsed = vmu.parse_mastercoin_uri(uri, expected_network="mainnet")
        self.assertEqual(parsed.scheme, "mastercoin")
        self.assertEqual(parsed.property_id, 31)
        self.assertEqual(parsed.amount_atomic, "12345678901")
        self.assertEqual(parsed.label, "Alice Shop")
        self.assertEqual(parsed.message, "Invoice 42")

        proc = subprocess.run(
            [sys.executable, str(TOOLS_DIR / "verify_msc_uri.py"), uri, "--network", "mainnet"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(data["uri"]["amount_atomic"], "12345678901")

    def test_rejects_duplicate_params_req_and_exodus(self) -> None:
        with self.assertRaises(ValueError):
            vmu.parse_mastercoin_uri(
                "mastercoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=1.0&amount=999.0"
            )
        with self.assertRaises(ValueError):
            vmu.parse_mastercoin_uri(
                "bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?req-future=1"
            )
        with self.assertRaises(ValueError):
            vmu.parse_mastercoin_uri(f"mastercoin:{vmu.MAINNET_EXODUS_ADDRESS}?property=1&amount=1")
        with self.assertRaises(ValueError):
            vmu.parse_mastercoin_uri(f"mastercoin:{vmu.TESTNET_EXODUS_ADDRESS}?property=1&amount=1")

    def test_rejects_network_mismatch_authority_control_chars_and_bad_decimals(self) -> None:
        with self.assertRaises(ValueError):
            vmu.parse_mastercoin_uri(
                "mastercoin:tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx?property=1&amount=1",
                expected_network="mainnet",
            )
        with self.assertRaises(ValueError):
            vmu.parse_mastercoin_uri("mastercoin://bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
        with self.assertRaises(ValueError):
            vmu.parse_mastercoin_uri(
                "mastercoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?label=bad%0Aline"
            )
        with self.assertRaises(ValueError):
            vmu.parse_mastercoin_uri("mastercoin:Bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
        for bad in ("1.000000001", "1e5", "0.00000000", "-1"):
            with self.assertRaises(ValueError):
                vmu.parse_exact_willets(bad)


if __name__ == "__main__":
    unittest.main()
