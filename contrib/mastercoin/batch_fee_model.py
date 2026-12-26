#!/usr/bin/env python3
"""Exact Taproot fee model for Mastercoin STARK batching.

Implements `STARK-BATCHING-DESIGN.md` §2 (exact Bitcoin L1 weight) and
§7 (measured `P3B2` proof sizes, Slice 2A-2) for three generations:

* v1   -- PR #767 `MCPT` v1, one transfer per Taproot reveal
          (measured Shield wire 238,958 B -> 60,203 vB reveal).
* 2A   -- Phase 2A self-batched `MCPT` v2 (`P3B2` compact codec,
          narrow degree-3 `BatchTransferAir`), using the §7 measured
          proof sizes verbatim.
* 2B   -- Phase 2B recursive aggregation `MCPT` v3 (`P3I3` outer
          SHA-256 FRI proof, fixed ~92,493 B for any N >= 2).

Pure Python 3 standard library. The base layer is oracle-free: the
USD column is a display-only parameter (`--btc-usd`, default
$100,000/BTC, 1 sat = $0.001) and never feeds consensus.

Exact carrier model (§2.1), identical in `batch.rs`:

    base tx (non-witness) = 82 B -> 328 WU
    witness = 102 + CompactSize(leaf_len) + leaf_len  (WU)
    leaf_len = 2 + floor(W/520)*523 + push(W mod 520) + 35
    reveal_weight = 328 + witness
    reveal_vbytes = ceil(reveal_weight / 4)
    commit = 153 vB, amortized over all N transfers

Batch wire (§3.1): W = 14 + 32*R + proof_len + N*136
    + shield_count*113 + unshield_count*41 + memo_bytes_total

Bitcoin Core standardness cap: 400,000 WU (100,000 vB). The exact
maximum standard wire is 397,235 B (399,999 WU); 397,236 B reaches
400,000 WU and is refused.

Note on §7: its printed Pure-Xfer Reveal column used the measurement
harness approximation `wire * 0.252 + 153` (see
`approx_reveal_vbytes`); the exact formula here is systematically
~80-110 vB lower at the §7 proof sizes. Both are pinned by tests.
"""

import argparse
import json
import math
import sys

# --- Bitcoin standardness & carrier constants (§2.1) ---

MAX_STANDARD_TX_WEIGHT = 400_000  # WU
MAX_STANDARD_VBYTES = 100_000  # vB
MAX_STANDARD_WIRE_BYTES = 397_235
COMMIT_VBYTES = 153
SLICE_BYTES = 520

# --- PR #767 v1 measured anchors (§2.2, frozen vector V4) ---

V1_PROOF_BYTES = 238_633
V1_SHIELD_WIRE_BYTES = 238_958
V1_SHIELD_REVEAL_VBYTES = 60_203
V1_TRANSFER_WIRE_BYTES = 238_820
V1_TRANSFER_REVEAL_VBYTES = 60_168
V1_TOTAL_VBYTES = 60_356  # shield reveal + commit, per tx

# --- Phase 2A measured P3B2 proof sizes (§7) ---

MEASURED_PHASE2A_PROOF_BYTES = {
    1: 84_730,
    5: 94_314,
    10: 104_094,
    25: 110_158,
    50: 120_526,
    100: 124_930,
}
MEASURED_PHASE2A_BINCODE_BYTES = {
    1: 93_093,
    5: 102_677,
    10: 113_105,
    25: 119_169,
    50: 129_537,
    100: 134_589,
}
MEASURED_PHASE2A_TRACE_HEIGHT = {
    1: 512,
    5: 2_048,
    10: 4_096,
    25: 8_192,
    50: 16_384,
    100: 32_768,
}
# §7 printed reveal column (wire * 0.252 + 153 approximation).
SECTION7_PHASE2A_REVEAL_VBYTES = {
    1: 21_551,
    5: 24_103,
    10: 26_739,
    25: 28_781,
    50: 32_251,
    100: 35_074,
}

# --- Phase 2B recursive outer proof (§2.4) ---

PHASE2B_PROOF_BYTES = 92_493

FEE_RATES_SAT_PER_VB = (1, 5, 20, 50)
DEFAULT_BTC_USD = 100_000.0


def compact_size_len(n):
    """Length of a Bitcoin CompactSize encoding of `n`."""
    if n < 0:
        raise ValueError("negative size")
    if n < 253:
        return 1
    if n <= 0xFFFF:
        return 3
    if n <= 0xFFFF_FFFF:
        return 5
    return 9


def carrier_leaf_len(wire_len):
    """Tapscript leaf length for a carrier wire of `wire_len` bytes."""
    if wire_len <= 0:
        raise ValueError("wire must be non-empty")
    full, rem = divmod(wire_len, SLICE_BYTES)
    if rem == 0:
        rem_push = 0
    elif rem <= 75:
        rem_push = rem + 1
    elif rem <= 255:
        rem_push = rem + 2
    else:
        rem_push = rem + 3
    return 2 + full * 523 + rem_push + 35


def taproot_reveal_weight(wire_len):
    """Exact reveal weight (WU) for a carrier wire length (§2.1)."""
    leaf_len = carrier_leaf_len(wire_len)
    return 328 + 102 + compact_size_len(leaf_len) + leaf_len


def taproot_reveal_vbytes(wire_len):
    """Exact reveal virtual size (ceil(weight/4)) for a wire length."""
    return math.ceil(taproot_reveal_weight(wire_len) / 4)


# Alias matching the Rust helper's wire-level name.
reveal_vbytes_from_wire = taproot_reveal_vbytes
reveal_weight_from_wire = taproot_reveal_weight


def batch_wire_len(proof_len, num_transfers, num_roots=1,
                   shield_count=0, unshield_count=0, memo_bytes_total=0):
    """MCPT v2/v3 batch wire length (§3.1)."""
    if (proof_len < 0 or num_transfers < 0 or num_roots < 0
            or shield_count < 0 or unshield_count < 0):
        raise ValueError("negative batch component")
    if shield_count + unshield_count > num_transfers:
        raise ValueError("shield+unshield counts exceed batch size")
    if memo_bytes_total < 0:
        raise ValueError("negative memo bytes")
    return (14 + num_roots * 32 + proof_len + num_transfers * 136
            + shield_count * 113 + unshield_count * 41 + memo_bytes_total)


def estimate_taproot_reveal_vbytes(proof_len, num_transfers, num_roots=1,
                                   shield_count=0, unshield_count=0,
                                   memo_bytes_total=0):
    """Exact reveal vB for a batch proof (Rust `estimate_taproot_reveal_vbytes`)."""
    wire = batch_wire_len(proof_len, num_transfers, num_roots,
                          shield_count, unshield_count, memo_bytes_total)
    return taproot_reveal_vbytes(wire)


def approx_reveal_vbytes(proof_len, num_transfers, num_roots=1,
                         shield_count=0, unshield_count=0,
                         memo_bytes_total=0):
    """Harness approximation `wire * 0.252 + 153` used by the §7 table."""
    wire = batch_wire_len(proof_len, num_transfers, num_roots,
                          shield_count, unshield_count, memo_bytes_total)
    return round(wire * 0.252 + 153)


def is_standard_weight(weight_wu):
    """True iff `weight_wu` is strictly below the 400,000 WU cap."""
    return weight_wu < MAX_STANDARD_TX_WEIGHT


def percent_of_standardness_cap(weight_wu):
    return weight_wu * 100.0 / MAX_STANDARD_TX_WEIGHT


def _costs(total_vbytes, num_transfers, btc_usd):
    """sat/USD table (per-tx and total) at 1/5/20/50 sat/vB."""
    out = {}
    for rate in FEE_RATES_SAT_PER_VB:
        sats_total = total_vbytes * rate
        sats_per_tx = sats_total / num_transfers
        out[rate] = {
            "sats_total": sats_total,
            "usd_total": sats_total * btc_usd / 100_000_000,
            "sats_per_tx": sats_per_tx,
            "usd_per_tx": sats_per_tx * btc_usd / 100_000_000,
        }
    return out


def _row(label, num_transfers, proof_bytes, wire_bytes, btc_usd):
    if num_transfers <= 0:
        raise ValueError("num_transfers must be positive")
    weight = taproot_reveal_weight(wire_bytes)
    reveal = math.ceil(weight / 4)
    total = reveal + COMMIT_VBYTES
    amortized = total / num_transfers
    return {
        "label": label,
        "num_transfers": num_transfers,
        "proof_bytes": proof_bytes,
        "wire_bytes": wire_bytes,
        "leaf_len": carrier_leaf_len(wire_bytes),
        "reveal_weight_wu": weight,
        "reveal_vbytes": reveal,
        "percent_of_cap": percent_of_standardness_cap(weight),
        "commit_vbytes": COMMIT_VBYTES,
        "total_vbytes": total,
        "amortized_vbytes_per_tx": amortized,
        "vs_v1": V1_TOTAL_VBYTES / amortized,
        "is_standard": is_standard_weight(weight),
        "costs": _costs(total, num_transfers, btc_usd),
    }


def v1_row(btc_usd=DEFAULT_BTC_USD, mode="shield"):
    """One unbatched PR #767 v1 transfer (N=1, commit+reveal per tx)."""
    wire = V1_SHIELD_WIRE_BYTES if mode == "shield" else V1_TRANSFER_WIRE_BYTES
    row = _row("MCPT v1 (%s)" % mode, 1, V1_PROOF_BYTES, wire, btc_usd)
    return row


def phase2a_row(num_transfers, btc_usd=DEFAULT_BTC_USD, shield_count=0,
                unshield_count=0, memo_bytes_total=0, proof_bytes=None,
                num_roots=1):
    """Phase 2A (P3B2) row; proof defaults to the §7 measured size."""
    if proof_bytes is None:
        if num_transfers not in MEASURED_PHASE2A_PROOF_BYTES:
            raise ValueError(
                "no §7 measured P3B2 size for N=%d; pass proof_bytes" % num_transfers)
        proof_bytes = MEASURED_PHASE2A_PROOF_BYTES[num_transfers]
    wire = batch_wire_len(proof_bytes, num_transfers, num_roots,
                          shield_count, unshield_count, memo_bytes_total)
    return _row("Phase 2A P3B2 N=%d" % num_transfers,
                num_transfers, proof_bytes, wire, btc_usd)


def phase2b_row(num_transfers, btc_usd=DEFAULT_BTC_USD, shield_count=0,
                unshield_count=0, memo_bytes_total=0, num_roots=1):
    """Phase 2B (P3I3 recursive v3) row; outer proof is fixed-size."""
    wire = batch_wire_len(PHASE2B_PROOF_BYTES, num_transfers, num_roots,
                          shield_count, unshield_count, memo_bytes_total)
    return _row("Phase 2B P3I3 N=%d" % num_transfers,
                num_transfers, PHASE2B_PROOF_BYTES, wire, btc_usd)


def mixed_counts(num_transfers):
    """80% Transfer / 10% Shield / 10% Unshield split (§2 sensitivity)."""
    shield = num_transfers // 10
    unshield = num_transfers // 10
    return shield, unshield


def format_row(row):
    costs = " | ".join(
        "%d sat/vB: %.1f sat ($%.2f)/tx" % (
            rate, row["costs"][rate]["sats_per_tx"],
            row["costs"][rate]["usd_per_tx"])
        for rate in FEE_RATES_SAT_PER_VB)
    return ("%s: proof=%d B wire=%d B reveal=%d vB (%.1f%% cap) "
            "total/tx=%.1f vB vs-v1=%.1fx standard=%s | %s" % (
                row["label"], row["proof_bytes"], row["wire_bytes"],
                row["reveal_vbytes"], row["percent_of_cap"],
                row["amortized_vbytes_per_tx"], row["vs_v1"],
                row["is_standard"], costs))


def build_report(btc_usd=DEFAULT_BTC_USD, ns=(1, 5, 10, 25, 50, 100)):
    lines = []
    lines.append("Mastercoin STARK batch fee model (exact Taproot, §2/§7)")
    lines.append("Standardness cap: %d WU (%d vB); commit=%d vB; "
                 "BTC/USD display=$%s" % (
                     MAX_STANDARD_TX_WEIGHT, MAX_STANDARD_VBYTES,
                     COMMIT_VBYTES, format(btc_usd, ",.0f")))
    lines.append("")
    lines.append(format_row(v1_row(btc_usd, "shield")))
    lines.append(format_row(v1_row(btc_usd, "transfer")))
    lines.append("")
    for n in ns:
        lines.append(format_row(phase2a_row(n, btc_usd)))
    lines.append("")
    for n in ns:
        lines.append(format_row(phase2b_row(n, btc_usd)))
    if 100 in ns:
        shield, unshield = mixed_counts(100)
        lines.append("")
        lines.append(format_row(phase2a_row(
            100, btc_usd, shield_count=shield, unshield_count=unshield)))
        lines.append(format_row(phase2b_row(
            100, btc_usd, shield_count=shield, unshield_count=unshield)))
        lines.append(format_row(phase2b_row(
            100, btc_usd, memo_bytes_total=100 * 96)))
    lines.append("")
    lines.append("Max standard wire: %d B (%d WU); %d B reaches %d WU (refused)." % (
        MAX_STANDARD_WIRE_BYTES, taproot_reveal_weight(MAX_STANDARD_WIRE_BYTES),
        MAX_STANDARD_WIRE_BYTES + 1,
        taproot_reveal_weight(MAX_STANDARD_WIRE_BYTES + 1)))
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Exact Taproot fee model for STARK-batched Mastercoin transfers (§2/§7).")
    parser.add_argument("--btc-usd", type=float, default=DEFAULT_BTC_USD,
                        help="display-only BTC price (default 100000)")
    parser.add_argument("--ns", default="1,5,10,25,50,100",
                        help="comma-separated batch sizes")
    parser.add_argument("--format", choices=("table", "json"), default="table")
    args = parser.parse_args(argv)
    ns = tuple(int(x) for x in args.ns.split(",") if x.strip())
    if args.format == "json":
        report = {
            "v1_shield": v1_row(args.btc_usd, "shield"),
            "v1_transfer": v1_row(args.btc_usd, "transfer"),
            "phase2a": [phase2a_row(n, args.btc_usd) for n in ns],
            "phase2b": [phase2b_row(n, args.btc_usd) for n in ns],
        }
        json.dump(report, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        print(build_report(args.btc_usd, ns))
    return 0


if __name__ == "__main__":
    sys.exit(main())
