"""Unit and integration tests for contrib/mastercoin/tools/soak_swap_evm.py."""

from __future__ import annotations

import importlib.util
import json
import pathlib
import subprocess
import sys

import pytest

TOOL_PATH = pathlib.Path(__file__).resolve().parents[1] / "soak_swap_evm.py"
SPEC = importlib.util.spec_from_file_location("soak_swap_evm", TOOL_PATH)
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
sys.modules["soak_swap_evm"] = MOD
SPEC.loader.exec_module(MOD)


def test_keccak256_known_vectors() -> None:
    assert (
        MOD.keccak256_hex(b"")
        == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    )
    assert (
        MOD.keccak256_hex(b"abc")
        == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    )
    # Multi-block input (>136 bytes) exercises absorb loop across blocks
    # (cross-checked against rust/crates/mastercoin-swap/src/monero_leg.rs).
    assert (
        MOD.keccak256_hex(b"a" * 200)
        == "96ea54061def936c4be90b518992fdc6f12f535068a256229aca54267b4d084d"
    )
    assert (
        MOD.keccak256_hex(b"Mastercoin:XmrEvmSwap:v1")
        == "29c9a64db7e8ee222e4c6fb73fbd0cf204e6764c4e43cb9a4895905131dc37a1"
    )
    assert MOD.keccak256_hex(b"revealedSecret(bytes32)")[:8] == "d2b2a10c"


def test_keccak256_domain_tag_differs_from_nist_sha3() -> None:
    import hashlib

    tag = b"Mastercoin:XmrEvmSwap:v1"
    assert MOD.keccak256_hex(tag) != hashlib.sha3_256(tag).hexdigest()


def test_mainnet_chain_ids_hard_refused() -> None:
    for cid in (1, 42161, 8453, 10, 137):
        with pytest.raises(MOD.SoakRefusal, match="mainnet"):
            MOD.check_testnet_chain_id(cid)
    for cid in (11155111, 421614, 84532, 11155420, 31337):
        MOD.check_testnet_chain_id(cid)
    with pytest.raises(MOD.SoakRefusal, match="allowlisted"):
        MOD.check_testnet_chain_id(56)


def test_bytecode_scanner_skips_push_immediates_and_flags_real_hazards() -> None:
    # 0xf4 and 0xff embedded inside PUSH32 immediate data must NOT trigger false positives.
    push32_safe = bytes([0x7F]) + (bytes([0xF4, 0xFF]) * 16) + bytes([0x00])
    assert MOD.scan_bytecode_for_proxy(push32_safe) == []

    # Real EIP-1167 minimal proxy must be flagged.
    proxy = MOD.EIP1167_PREFIX + (b"\xaa" * 20) + MOD.EIP1167_SUFFIX
    assert "eip1167_minimal_proxy" in MOD.scan_bytecode_for_proxy(proxy)

    # Executable DELEGATECALL and SELFDESTRUCT outside PUSH data must be flagged.
    assert MOD.scan_bytecode_for_proxy(bytes([0x60, 0x00, 0xF4, 0x00])) == [
        "executable_delegatecall"
    ]
    assert MOD.scan_bytecode_for_proxy(bytes([0x60, 0x00, 0xFF])) == [
        "executable_selfdestruct"
    ]
    assert MOD.scan_bytecode_for_proxy(b"") == ["empty_bytecode"]


def test_rpc_chain_id_and_pin_mismatch_refused() -> None:
    safe_code = bytes([0x60, 0x00, 0x52, 0x00])
    addr = "0x1111111111111111111111111111111111111111"
    state = {
        "chain_id": 421614,
        "codes": {addr: safe_code},
        "head_ts": 1_700_000_000,
        "revealed_secrets": {},
    }
    srv, url = MOD._start_mock_evm_rpc(state)
    try:
        good_pin = MOD.keccak256_hex(safe_code)
        info = MOD.verify_rpc_chain_and_escrow(url, 421614, addr, good_pin)
        assert info["code_keccak256"] == f"0x{good_pin}"

        with pytest.raises(MOD.SoakRefusal, match="eth_chainId mismatch"):
            MOD.verify_rpc_chain_and_escrow(url, 84532, addr, good_pin)

        with pytest.raises(MOD.SoakRefusal, match="keccak256 mismatch"):
            MOD.verify_rpc_chain_and_escrow(url, 421614, addr, "ff" * 32)
    finally:
        srv.shutdown()
        srv.server_close()


def test_sigkill_journal_recovery_and_confirmation_floor_drill() -> None:
    res = MOD._drill_sigkill_journal_recovery()
    assert res.passed is True
    assert "0700/0600" in res.detail


def test_rpc_stall_skew_and_claim_safety_refusals() -> None:
    now = 1_700_000_000
    MOD.check_rpc_clock_and_claim_safety(now, now - 60, t1=now + 3_600, attempting_claim=True)
    with pytest.raises(MOD.SoakRefusal, match="sequencer halt"):
        MOD.check_rpc_clock_and_claim_safety(now, now - 1_801)
    with pytest.raises(MOD.SoakRefusal, match="leads host clock"):
        MOD.check_rpc_clock_and_claim_safety(now, now + 301)
    with pytest.raises(MOD.SoakRefusal, match="safety margin"):
        MOD.check_rpc_clock_and_claim_safety(now, now, t1=now + 1_800, attempting_claim=True)


def test_cli_mock_mode_writes_evidence_json(tmp_path: pathlib.Path) -> None:
    out_path = tmp_path / "evm_soak.json"
    proc = subprocess.run(
        [sys.executable, str(TOOL_PATH), "--mode", "mock", "--evidence-out", str(out_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    data = json.loads(out_path.read_text(encoding="utf-8"))
    assert data["schema"] == "mastercoin-evm-soak-v1"
    assert data["mode"] == "mock"
    assert data["all_passed"] is True
    assert len(data["drills"]) == 4
    assert all(d["passed"] for d in data["drills"])
