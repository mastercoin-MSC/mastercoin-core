"""Unit tests for `consensus_bisect.py` (#425 consensus-hash parity bisect)."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional

from contrib.mastercoin.tools.consensus_bisect import (
    ConsensusRecord,
    DictTraceSource,
    RpcTraceSource,
    bisect_consensus,
    format_report,
    load_csv_dump,
    load_json_dump,
    main,
    open_source,
)


def _synth_hash(tag: str, height: int) -> str:
    return hashlib.sha256(f"{tag}:{height}".encode("utf-8")).hexdigest()


def _make_trace(
    heights: List[int],
    diverge_at: Optional[int] = None,
    alt_tag: str = "node_b_diverged",
    btc_fork_at: Optional[int] = None,
    tx_map: Optional[Dict[int, List[str]]] = None,
) -> Dict[int, ConsensusRecord]:
    out: Dict[int, ConsensusRecord] = {}
    for h in heights:
        tag = alt_tag if (diverge_at is not None and h >= diverge_at) else "shared"
        btag = "btc_fork" if (btc_fork_at is not None and h >= btc_fork_at) else "btc_main"
        txs = tuple(tx_map.get(h, ())) if tx_map else ()
        out[h] = ConsensusRecord(
            height=h,
            consensus_hash=_synth_hash(tag, h),
            block_hash=_synth_hash(btag, h),
            txs=txs,
        )
    return out


class TestConsensusBisect(unittest.TestCase):
    def test_exact_match_returns_zero_divergence(self) -> None:
        heights = list(range(250_000, 251_000))
        src_a = DictTraceSource("stage0", _make_trace(heights))
        src_b = DictTraceSource("oracle", _make_trace(heights))
        res = bisect_consensus(src_a, src_b)
        self.assertEqual(res.status, "match")
        self.assertEqual(res.last_matching_height, 250_999)
        self.assertIsNone(res.first_divergence_height)
        self.assertEqual(len(res.probes), 1)

    def test_contiguous_divergence_finds_exact_block_and_txs(self) -> None:
        heights = list(range(300_000, 301_024))
        diverge_h = 300_777
        tx_map = {diverge_h: ["aa" * 32, "bb" * 32]}
        src_a = DictTraceSource("stage0", _make_trace(heights, tx_map=tx_map))
        src_b = DictTraceSource(
            "oracle", _make_trace(heights, diverge_at=diverge_h, tx_map=tx_map)
        )
        res = bisect_consensus(src_a, src_b)
        self.assertEqual(res.status, "diverged")
        self.assertEqual(res.last_matching_height, diverge_h - 1)
        self.assertEqual(res.first_divergence_height, diverge_h)
        self.assertEqual(res.offending_start_height, diverge_h)
        self.assertEqual(res.offending_end_height, diverge_h)
        self.assertEqual(res.offending_block_count, 1)
        self.assertTrue(res.block_hash_match)
        self.assertEqual(res.offending_txs_a, ["aa" * 32, "bb" * 32])
        # Binary search over 1024 heights should take <= 12 probes (2 endpoints + 10 steps).
        self.assertLessEqual(len(res.probes), 12)

    def test_sparse_trace_reports_offending_block_range(self) -> None:
        heights = list(range(400_000, 410_001, 100))
        src_a = DictTraceSource("stage0", _make_trace(heights))
        src_b = DictTraceSource("oracle", _make_trace(heights, diverge_at=405_250))
        res = bisect_consensus(src_a, src_b)
        self.assertEqual(res.status, "diverged")
        self.assertEqual(res.last_matching_height, 405_200)
        self.assertEqual(res.first_divergence_height, 405_300)
        self.assertEqual(res.offending_start_height, 405_201)
        self.assertEqual(res.offending_end_height, 405_300)
        self.assertEqual(res.offending_block_count, 100)
        self.assertTrue(any("Sparse trace gap" in n for n in res.notes))

    def test_divergence_at_first_height(self) -> None:
        heights = [100, 101, 102, 103]
        src_a = DictTraceSource("stage0", _make_trace(heights))
        src_b = DictTraceSource("oracle", _make_trace(heights, diverge_at=100))
        res = bisect_consensus(src_a, src_b)
        self.assertEqual(res.status, "diverged")
        self.assertIsNone(res.last_matching_height)
        self.assertEqual(res.first_divergence_height, 100)
        self.assertEqual(res.offending_start_height, 100)
        self.assertEqual(res.offending_end_height, 100)

    def test_btc_fork_is_flagged(self) -> None:
        heights = list(range(500, 520))
        src_a = DictTraceSource("stage0", _make_trace(heights))
        src_b = DictTraceSource(
            "oracle", _make_trace(heights, diverge_at=510, btc_fork_at=510)
        )
        res = bisect_consensus(src_a, src_b)
        self.assertEqual(res.status, "diverged")
        self.assertFalse(res.block_hash_match)
        report = format_report(res, verbose=True)
        self.assertIn("Bitcoin chain fork", report)
        self.assertIn("Probe Trace:", report)

    def test_no_common_heights(self) -> None:
        src_a = DictTraceSource("a", _make_trace([1, 2, 3]))
        src_b = DictTraceSource("b", _make_trace([10, 11, 12]))
        res = bisect_consensus(src_a, src_b)
        self.assertEqual(res.status, "no_common_heights")
        self.assertEqual(res.common_count, 0)

    def test_json_and_csv_loaders_and_cli_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            json_map = root / "stage0.json"
            csv_file = root / "oracle.csv"
            json_list = root / "stage0_list.json"

            # JSON dict-of-hashes (mixed case to test normalization)
            json_map.write_text(
                json.dumps(
                    {
                        "100": _synth_hash("shared", 100).upper(),
                        "101": _synth_hash("shared", 101),
                        "102": _synth_hash("shared", 102),
                        "103": _synth_hash("shared", 103),
                    }
                ),
                encoding="utf-8",
            )
            # CSV with header + tx list, diverging at 102
            csv_file.write_text(
                "height,consensushash,blockhash,txs\n"
                f"100,{_synth_hash('shared', 100)},{_synth_hash('btc', 100)},\n"
                f"101,{_synth_hash('shared', 101)},{_synth_hash('btc', 101)},\n"
                f"102,{_synth_hash('oracle', 102)},{_synth_hash('btc', 102)},tx1;tx2\n"
                f"103,{_synth_hash('oracle', 103)},{_synth_hash('btc', 103)},tx3\n",
                encoding="utf-8",
            )
            # JSON list matching stage0
            json_list.write_text(
                json.dumps(
                    {
                        "entries": [
                            {"block": h, "consensus_hash": _synth_hash("shared", h)}
                            for h in (100, 101, 102, 103)
                        ]
                    }
                ),
                encoding="utf-8",
            )

            self.assertEqual(len(load_json_dump(json_map)), 4)
            self.assertEqual(len(load_json_dump(json_list)), 4)
            self.assertEqual(len(load_csv_dump(csv_file)), 4)

            # Matching CLI -> exit 0
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = main([str(json_map), str(json_list), "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["status"], "match")

            # Diverging CLI -> exit 1
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = main([str(json_map), str(csv_file), "--json"])
            self.assertEqual(rc, 1)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["status"], "diverged")
            self.assertEqual(payload["first_divergence_height"], 102)
            self.assertEqual(payload["offending_txs_b"], ["tx1", "tx2"])

    def test_headerless_csv_loader(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "plain.csv"
            p.write_text(
                "# comment\n"
                f"200,{_synth_hash('shared', 200)}\n"
                f"201,{_synth_hash('shared', 201)}\n",
                encoding="utf-8",
            )
            src = open_source(str(p))
            self.assertEqual(src.known_heights(), [200, 201])

    def test_rpc_source_mock_bisect_and_tx_lookup(self) -> None:
        heights = list(range(1000, 1064))
        diverge_h = 1042
        trace_a = _make_trace(heights)
        trace_b = _make_trace(heights, diverge_at=diverge_h)

        def make_transport(trace: Dict[int, ConsensusRecord]):
            def transport(method: str, params: List[Any]) -> Any:
                if method == "getblockcount":
                    return max(trace.keys())
                if method == "omni_getconsensushash":
                    rec = trace[int(params[0])]
                    return {
                        "block": rec.height,
                        "blockhash": rec.block_hash,
                        "consensushash": rec.consensus_hash,
                    }
                if method == "omni_listblocktransactions":
                    h = int(params[0])
                    return [f"omni_tx_{h}_0", f"omni_tx_{h}_1"]
                raise AssertionError(f"Unexpected RPC method: {method}")

            return transport

        rpc_a = RpcTraceSource("http://127.0.0.1:8332", label="stage0-rpc", transport=make_transport(trace_a))
        rpc_b = RpcTraceSource("http://127.0.0.1:18332", label="oracle-rpc", transport=make_transport(trace_b))

        res = bisect_consensus(rpc_a, rpc_b, min_height=1000, max_height=1063)
        self.assertEqual(res.status, "diverged")
        self.assertEqual(res.last_matching_height, 1041)
        self.assertEqual(res.first_divergence_height, 1042)
        self.assertEqual(res.offending_txs_a, ["omni_tx_1042_0", "omni_tx_1042_1"])
        self.assertEqual(res.offending_txs_b, ["omni_tx_1042_0", "omni_tx_1042_1"])
        self.assertLessEqual(len(res.probes), 9)


if __name__ == "__main__":
    unittest.main()
