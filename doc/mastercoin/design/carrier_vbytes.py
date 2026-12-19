#!/usr/bin/env python3
"""Carrier vB model for SHIELDED-PHASE2-CARRIER.md (G1 gate).

Estimates (not measurements) of Bitcoin transaction virtual size for carrying
N nullifiers of L bytes under each carrier a Mastercoin node can read.
Every constant cites its source in the tree; see the doc for file/line refs.

Weight rules: non-witness byte = 4 WU, witness byte = 1 WU
(src/consensus/consensus.h:21, WITNESS_SCALE_FACTOR = 4).
vsize = ceil(weight / 4), floored by sigops * DEFAULT_BYTES_PER_SIGOP
(src/policy/policy.h:37, 20 bytes/sigop).

Usage: python3 carrier_vbytes.py
"""

import math

# --------------------------------------------------------------------------
# Shared constants (sources in SHIELDED-PHASE2-CARRIER.md)
# --------------------------------------------------------------------------
WITNESS_SCALE_FACTOR = 4
BYTES_PER_SIGOP = 20          # src/policy/policy.h:37
MAX_STANDARD_TX_WEIGHT = 400000  # src/policy/policy.h:27 (100 kvB)

TX_OVERHEAD_VB = 4 + 1 + 1 + 4  # version + vin count + vout count + locktime
P2PKH_INPUT_VB = 148            # src/policy/policy.cpp:33-36
P2PKH_INPUT_WITNESS_EXTRA = 0
P2PKH_OUTPUT_VB = 34            # 8 value + 1 len + 25 script
P2WSH_OUTPUT_VB = 43            # 8 value + 1 len + 34 script
P2WSH_INPUT_BASE_VB = 32 + 4 + 1 + 4  # prevout + index + empty scriptSig + seq

OMNI_MARKER = 4               # "omni", src/omnicore/omnicore.cpp:1941
OP_RETURN_SCRIPT_CAP = 83     # MAX_OP_RETURN_RELAY, src/script/standard.h:39
OP_RETURN_DATA_CAP = 80       # 83 - 1 OP_RETURN - 2 PUSHDATA1
CLASS_C_PAYLOAD_CAP = OP_RETURN_DATA_CAP - OMNI_MARKER  # = 76 bytes

PACKET_DATA = 30              # PACKET_SIZE 31 - 1 seq byte, src/omnicore/parsing.h:21
CLASS_B_BYTES_PER_OUTPUT = 60  # 2 data keys, src/omnicore/encoding.cpp:33-64
CLASS_B_MAX_PACKETS = 255     # MAX_PACKETS, src/omnicore/parsing.h:22
CLASS_B_PAYLOAD_CAP = CLASS_B_MAX_PACKETS * PACKET_DATA  # = 7650 bytes
MS_1OF3_OUTPUT_VB = 8 + 1 + 105  # 1 + 3*34 + 1 + 1 script = 114
MS_1OF2_OUTPUT_VB = 8 + 1 + 71   # 1 + 2*34 + 1 + 1 script = 80

CLASS_C_CONCAT_CAP = 255 * 31  # parser concat cap, src/omnicore/omnicore.cpp:1298

P2WSH_MAX_ITEMS = 100         # src/policy/policy.h:41
P2WSH_MAX_ITEM = 80           # src/policy/policy.h:42
P2WSH_INPUT_PAYLOAD_CAP = P2WSH_MAX_ITEMS * P2WSH_MAX_ITEM  # = 8000 bytes
P2WSH_SCRIPT_WU = 1 + 33 + 1  # <33B key> CHECKSIG placeholder = 35

# Payload header: 4 bytes version+type on the wire today (src/omnicore/tx.cpp:272-279)
# plus 4 bytes assumed pool/batch context (UNDECIDED, PR-3 scope). Labeled estimate.
PAYLOAD_HEADER = 8


def vsize(weight_wu, sigops=0):
    """ceil(weight/4) with the sigop fee floor."""
    return math.ceil(max(weight_wu, sigops * BYTES_PER_SIGOP) / WITNESS_SCALE_FACTOR)


def dust(rate_sat_per_kvb, out_size, segwit=False):
    """Relay dust threshold in sats (src/policy/policy.cpp:27-64)."""
    if segwit:
        spend = 32 + 4 + 1 + (107 // WITNESS_SCALE_FACTOR) + 4  # = 67
    else:
        spend = 32 + 4 + 1 + 107 + 4  # = 148
    nsize = out_size + spend
    return (rate_sat_per_kvb * nsize + 999) // 1000  # CFeeRate::GetFee rounding


def opreturn_out_vb(payload):
    """CTxOut vB for one Class C output carrying `payload` bytes after the marker."""
    data = OMNI_MARKER + payload
    pushlen = 1 if data <= 75 else 2
    return 8 + 1 + (1 + pushlen + data)


def class_c_txs(n, L):
    """Single-OP_RETURN (standard) carrier. Returns list of payload sizes, one per tx."""
    per_tx = (CLASS_C_PAYLOAD_CAP - PAYLOAD_HEADER) // L
    assert per_tx >= 1, "nullifier does not fit in one Class C output"
    txs, left = [], n
    while left > 0:
        k = min(left, per_tx)
        txs.append(PAYLOAD_HEADER + k * L)
        left -= k
    return txs


def class_c_tx_vb(payload):
    return TX_OVERHEAD_VB + P2PKH_INPUT_VB + opreturn_out_vb(payload) + P2PKH_OUTPUT_VB


def class_b_txs(n, L):
    """Bare-multisig (standard) carrier. Returns list of payload sizes, one per tx."""
    per_tx = (CLASS_B_PAYLOAD_CAP - PAYLOAD_HEADER) // L
    txs, left = [], n
    while left > 0:
        k = min(left, per_tx)
        txs.append(PAYLOAD_HEADER + k * L)
        left -= k
    return txs


def class_b_tx_vb(payload):
    packets = math.ceil(payload / PACKET_DATA)
    full_outs, odd = divmod(packets, 2)
    ms_vb = full_outs * MS_1OF3_OUTPUT_VB + (MS_1OF2_OUTPUT_VB if odd else 0)
    n_outs = full_outs + (1 if odd else 0)
    sigops = full_outs * 3 + (2 if odd else 0)  # legacy counting: n keys
    weight = (TX_OVERHEAD_VB + P2PKH_INPUT_VB + ms_vb
              + P2PKH_OUTPUT_VB + P2PKH_OUTPUT_VB) * WITNESS_SCALE_FACTOR  # exodus + ref
    return vsize(weight, sigops), n_outs, sigops, weight // WITNESS_SCALE_FACTOR


def multi_opreturn_tx_vb(payload):
    """Parser-concatenated multi-OP_RETURN. NON-STANDARD (multi-op-return)."""
    n_out = math.ceil(payload / CLASS_C_PAYLOAD_CAP)
    vb = TX_OVERHEAD_VB + P2PKH_INPUT_VB + P2PKH_OUTPUT_VB  # ref output
    left = payload
    for _ in range(n_out):
        chunk = min(left, CLASS_C_PAYLOAD_CAP)
        vb += opreturn_out_vb(chunk)
        left -= chunk
    return vb, n_out


def p2wsh_witness_tx(n, L):
    """DESIGN ONLY (not built): P2WSH witness-stack carrier.

    Data rides in witness stack items (<=100 items x <=80 bytes per input);
    script is a plain <key> CHECKSIG. No Mastercoin parser reads witness
    data today (see doc); this models what signet Phase 2 would need.
    """
    payload = PAYLOAD_HEADER + n * L
    n_inputs = math.ceil(payload / P2WSH_INPUT_PAYLOAD_CAP)
    base_vb = TX_OVERHEAD_VB + n_inputs * P2WSH_INPUT_BASE_VB + P2WSH_OUTPUT_VB
    witness_wu = 2  # marker + flag
    left = payload
    for _ in range(n_inputs):
        chunk = min(left, P2WSH_INPUT_PAYLOAD_CAP)
        left -= chunk
        nitems = math.ceil(chunk / P2WSH_MAX_ITEM)
        item_wu = 0
        c = chunk
        for _ in range(nitems):
            take = min(c, P2WSH_MAX_ITEM)
            c -= take
            item_wu += 1 + take  # length byte + data
        witness_wu += 1 + item_wu + (1 + P2WSH_SCRIPT_WU)  # count + items + script
    weight = base_vb * WITNESS_SCALE_FACTOR + witness_wu
    return vsize(weight), weight, n_inputs


def main():
    print("=== G1 carrier vB model (ESTIMATES; header assumption H=%d) ===" % PAYLOAD_HEADER)
    print("Class C payload cap %d B/tx; Class B %d B/tx; P2WSH design %d B/input"
          % (CLASS_C_PAYLOAD_CAP, CLASS_B_PAYLOAD_CAP, P2WSH_INPUT_PAYLOAD_CAP))
    print()
    print("--- dust thresholds (sats) ---")
    for name, size, segwit in [("P2PKH ref/exodus", P2PKH_OUTPUT_VB, False),
                               ("1-of-3 multisig", MS_1OF3_OUTPUT_VB, False),
                               ("1-of-2 multisig", MS_1OF2_OUTPUT_VB, False),
                               ("P2WSH data-chain", P2WSH_OUTPUT_VB, True)]:
        relay = dust(3000, size, segwit)   # DUST_RELAY_TX_FEE, policy.h:55
        omni = dust(1000, size, segwit) * 3  # OmniGetDustThreshold 3x, script.cpp:33-38
        print("  %-18s relay=%4d  omni3x=%4d" % (name, relay, omni))
    print()
    for L in (64, 32):
        print("=== nullifier size L=%d bytes ===" % L)
        for n in (1, 10, 100, 1000):
            print("--- N=%d nullifiers (%d payload bytes + %d header) ---"
                  % (n, n * L, PAYLOAD_HEADER))
            # Class C
            txs = class_c_txs(n, L)
            vb = sum(class_c_tx_vb(p) for p in txs)
            print("  Class C (1xOP_RETURN, standard): %d tx -> %d vB total, %.1f vB/nullifier"
                  % (len(txs), vb, vb / n))
            # Class B
            txs = class_b_txs(n, L)
            vb, outs, sigops = 0, 0, 0
            for p in txs:
                t, o, s, wv = class_b_tx_vb(p)
                vb += t
                outs += o
                sigops += s
            print("  Class B (bare multisig, standard): %d tx, %d ms-outs, %d sigops -> "
                  "%d vB total, %.1f vB/nullifier" % (len(txs), outs, sigops, vb, vb / n))
            # Multi OP_RETURN
            payload = PAYLOAD_HEADER + n * L
            if payload <= CLASS_C_CONCAT_CAP:
                vb, n_out = multi_opreturn_tx_vb(payload)
                std = "standard (single)" if n_out == 1 else "NON-STANDARD"
                print("  Class C-multi (%d OP_RETURN, %s): 1 tx -> %d vB total, "
                      "%.1f vB/nullifier" % (n_out, std, vb, vb / n))
            else:
                print("  Class C-multi: does NOT fit parser cap %d "
                      "(needs %d)" % (CLASS_C_CONCAT_CAP, payload))
            # P2WSH design
            vb, weight, n_in = p2wsh_witness_tx(n, L)
            std = "standard-shape" if weight <= MAX_STANDARD_TX_WEIGHT else "OVER 100kvB"
            print("  P2WSH witness-stack (DESIGN, not built): %d inputs -> %d vB total "
                  "(%d WU, %s), %.2f vB/nullifier" % (n_in, vb, weight, std, vb / n))
        print()
    print("Class A: NOT VIABLE for nullifiers (19-byte single packet + type-prefix "
          "peek; see doc).")


if __name__ == "__main__":
    main()

