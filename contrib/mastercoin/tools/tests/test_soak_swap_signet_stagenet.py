#!/usr/bin/env python3
"""Unit and integration tests for soak_swap_signet_stagenet.py."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

import pytest

TOOLS_DIR = Path(__file__).resolve().parent.parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import soak_swap_signet_stagenet as soak  # noqa: E402


def test_verify_btc_testnet_chain_allowlist_and_refusals() -> None:
    for ok_chain in ("signet", "SIGNET", "regtest", "test", "testnet", "testnet4"):
        assert soak.verify_btc_testnet_chain(ok_chain) == ok_chain.lower()
    for bad in ("main", "mainnet", "BTC", "", "   ", "customnet"):
        with pytest.raises(soak.SafetyRefusalError):
            soak.verify_btc_testnet_chain(bad)


def test_verify_xmr_testnet_address_allowlist_and_refusals() -> None:
    assert soak.verify_xmr_testnet_address("5" + "A" * 94) == "stagenet"
    assert soak.verify_xmr_testnet_address("7" + "B" * 105) == "stagenet"
    assert soak.verify_xmr_testnet_address("9" + "C" * 94) == "testnet"
    assert soak.verify_xmr_testnet_address("B" + "D" * 105) == "testnet"
    for bad in (
        "4" + "A" * 94,  # mainnet standard
        "8" + "A" * 94,  # mainnet subaddress
        "5" + "0" * 94,  # invalid Base58 char '0'
        "5" + "l" * 94,  # invalid Base58 char 'l'
        "5" + "A" * 93,  # wrong length
        "3" + "A" * 94,  # unknown prefix
        "",
    ):
        with pytest.raises(soak.SafetyRefusalError):
            soak.verify_xmr_testnet_address(bad)


def test_mock_mode_runs_all_four_drills_and_passes() -> None:
    report = soak.run_soak(mode="mock")
    assert report.passed is True
    assert report.mode == "mock"
    assert [d.name for d in report.drills] == [
        "mainnet_refusal",
        "happy_path_journal_scrub",
        "mid_swap_sigkill_recovery",
        "csv_refund_confirmation_floor",
    ]
    assert all(d.passed for d in report.drills)


def test_live_mode_refuses_mainnet_bitcoind_and_mainnet_monero() -> None:
    with soak.make_mock_bitcoind("main") as btc_main, soak.make_mock_monero_wallet_rpc() as xmr_stage:
        with pytest.raises(soak.SafetyRefusalError, match="mainnet"):
            soak.run_soak(
                mode="live", btc_rpc_url=btc_main.url, xmr_rpc_url=xmr_stage.url
            )

    mainnet_xmr_addr = "4" + "A" * 94
    with soak.make_mock_bitcoind("signet") as btc_sig, soak.make_mock_monero_wallet_rpc(
        mainnet_xmr_addr
    ) as xmr_main:
        with pytest.raises(soak.SafetyRefusalError, match="mainnet"):
            soak.run_soak(
                mode="live", btc_rpc_url=btc_sig.url, xmr_rpc_url=xmr_main.url
            )


def test_live_mode_succeeds_against_signet_and_stagenet_mocks() -> None:
    with soak.make_mock_bitcoind("signet") as btc_sig, soak.make_mock_monero_wallet_rpc() as xmr_stage:
        report = soak.run_soak(
            mode="live", btc_rpc_url=btc_sig.url, xmr_rpc_url=xmr_stage.url
        )
        assert report.passed is True
        assert any(d.name == "live_network_verification" and d.passed for d in report.drills)


def test_live_mode_requires_both_rpc_urls() -> None:
    with pytest.raises(soak.SafetyRefusalError):
        soak.run_soak(mode="live", btc_rpc_url="http://127.0.0.1:1")
    with pytest.raises(soak.SafetyRefusalError):
        soak.run_soak(mode="live", xmr_rpc_url="http://127.0.0.1:1")


def test_atomic_journal_permissions_and_refund_floor() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        jdir = Path(tmp) / "j"
        sid = "ab" * 32
        path = soak.atomic_write_journal_json(jdir, sid, {"phase": "btc_refunded", "secrets": {"k": "v"}})
        if os.name == "posix":
            assert (jdir.stat().st_mode & 0o777) == 0o700
            assert (path.stat().st_mode & 0o777) == 0o600

        with soak.make_mock_bitcoind("signet", {"33" * 32: 0, "44" * 32: 1, "55" * 32: 5, "66" * 32: 6}) as btc:
            res = soak.drill_csv_refund_confirmation_floor(soak.JsonRpcClient(btc.url))
            assert res.passed is True
            assert res.checks["confs_0"]["scrubbed"] is False
            assert res.checks["confs_1"]["scrubbed"] is False
            assert res.checks["confs_5"]["scrubbed"] is False
            assert res.checks["confs_6"]["scrubbed"] is True


def test_cli_mock_writes_evidence_json() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        out_path = Path(tmp) / "evidence" / "soak.json"
        rc = soak.main(["--mode", "mock", "--evidence-out", str(out_path)])
        assert rc == 0
        doc = json.loads(out_path.read_text(encoding="utf-8"))
        assert doc["passed"] is True
        assert doc["mode"] == "mock"
        assert len(doc["drills"]) == 4
