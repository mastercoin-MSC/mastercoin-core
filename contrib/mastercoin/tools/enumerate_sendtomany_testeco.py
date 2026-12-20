#!/usr/bin/env python3
"""Enumerate mainnet SendToMany (type 7) txs on test-ecosystem properties.

Window: (562708, 980413] -- last matching consensus checkpoint to the
first divergent block in the block-980,413 consensus-hash divergence.

A type-7 tx whose property id is a test-ecosystem id (>= 0x80000003, or
property 2 / TMSC) bypasses the MSC_SEND_TO_MANY_BLOCK gate via
IsTransactionTypeAllowed (src/omnicore/rules.cpp) on every build, so it
is processed on mainnet. This script finds every such transaction.

NOT RUN by its author: no synced omnicored was reachable from the
authoring sandbox. Run it against any synced mainnet omnicored.
Txindex is not required: RPC mode uses omni_listblockstransactions
/ omni_gettransaction, and raw mode uses getblockhash / getblock
<hash> 2 (whole-block fetch), neither of which needs txindex.

Usage (RPC mode, preferred):
  python3 enumerate_sendtomany_testeco.py --cli ./omnicore-cli \
      --start 562709 --end 980413 [--datadir ~/.omnicore]

Usage (raw-payload mode, no Omni RPC needed, bitcoin-cli only):
  python3 enumerate_sendtomany_testeco.py --cli ./bitcoin-cli --raw \
      --start 562709 --end 980413

Empty-result semantics (D3): only an empty RPC-mode result kills
Candidate 1 of doc/mastercoin/CONSENSUS-DIVERGENCE-CANDIDATES.md
(§2.3). Raw mode scans only Class-C OP_RETURN payloads, so an empty
raw-mode result is inconclusive (blind to Class A/B). Any hit must
be replayed against pre-/post-fix logicMath_SendToMany and
classified against the report §2.2 case table.
"""
import argparse
import json
import struct
import subprocess
import sys

TEST_ECO_PROPERTY_1 = 0x80000003
OMNI_PROPERTY_TMSC = 2
MSC_TYPE_SEND_TO_MANY = 7
OMNI_MARKER = bytes.fromhex("6f6d6e69")  # "omni"


def is_test_ecosystem(prop: int) -> bool:
    return prop == OMNI_PROPERTY_TMSC or prop >= TEST_ECO_PROPERTY_1


def run_cli(cli, datadir, args):
    cmd = [cli]
    if datadir:
        cmd += ["-datadir=" + datadir]
    cmd += list(args)
    out = subprocess.run(cmd, capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed: {out.stderr.strip()}")
    return out.stdout.strip()


def rpc_mode(cli, datadir, start, end):
    hits, scanned_blocks, scanned_txs = [], 0, 0
    for height in range(start, end + 1):
        txids = json.loads(run_cli(cli, datadir,
                                    ["omni_listblockstransactions", str(height)]))
        scanned_blocks += 1
        for txid in txids:
            scanned_txs += 1
            tx = json.loads(run_cli(cli, datadir,
                                     ["omni_gettransaction", txid]))
            t = tx.get("type_int", tx.get("type"))
            prop = tx.get("propertyid")
            if t in (MSC_TYPE_SEND_TO_MANY, "Send To Many") and \
                    prop is not None and is_test_ecosystem(int(prop)):
                hits.append({"block": height, "txid": txid,
                             "propertyid": int(prop), "tx": tx})
                print(f"HIT block={height} txid={txid} property={prop}")
        if height % 5000 == 0:
            print(f"  ... block {height} ({scanned_txs} omni txs)", flush=True)
    return hits, scanned_blocks, scanned_txs


def parse_class_c_payload(script_hex):
    """Return (tx_type, property_id) from an OP_RETURN omni payload, else None."""
    try:
        script = bytes.fromhex(script_hex)
    except ValueError:
        return None
    idx = script.find(OMNI_MARKER)
    if idx < 0 or len(script) < idx + 12:
        return None
    payload = script[idx + 4:]
    _version, txtype = struct.unpack(">HH", payload[0:4])
    (prop,) = struct.unpack(">I", payload[4:8])
    return txtype, prop


def raw_mode(cli, datadir, start, end):
    hits, scanned_blocks, scanned_txs = [], 0, 0
    for height in range(start, end + 1):
        blockhash = run_cli(cli, datadir, ["getblockhash", str(height)])
        block = json.loads(run_cli(cli, datadir,
                                    ["getblock", blockhash, "2"]))
        scanned_blocks += 1
        for tx in block.get("tx", []):
            scanned_txs += 1
            for vout in tx.get("vout", []):
                spk = vout.get("scriptPubKey", {})
                parsed = parse_class_c_payload(spk.get("hex", ""))
                if parsed and parsed[0] == MSC_TYPE_SEND_TO_MANY \
                        and is_test_ecosystem(parsed[1]):
                    hits.append({"block": height, "txid": tx["txid"],
                                 "propertyid": parsed[1]})
                    print(f"HIT block={height} txid={tx['txid']} "
                          f"property={parsed[1]}")
                    break
        if height % 5000 == 0:
            print(f"  ... block {height} ({scanned_txs} btc txs)", flush=True)
    return hits, scanned_blocks, scanned_txs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", required=True, help="omnicore-cli or bitcoin-cli")
    ap.add_argument("--datadir", default=None)
    ap.add_argument("--start", type=int, default=562709)
    ap.add_argument("--end", type=int, default=980413)
    ap.add_argument("--raw", action="store_true",
                    help="raw Class-C payload scan via bitcoin-cli")
    ap.add_argument("--out", default=None, help="write hits as JSON here")
    a = ap.parse_args()
    fn = raw_mode if a.raw else rpc_mode
    hits, nb, nt = fn(a.cli, a.datadir, a.start, a.end)
    print(f"\nScanned blocks={nb} txs={nt} hits={len(hits)}")
    if not hits:
        if a.raw:
            print("RESULT: EMPTY (raw Class-C only) -- inconclusive: "
                  "blind to Class A/B, Candidate 1 is NOT dead.")
        else:
            print("RESULT: EMPTY (RPC mode) -- Candidate 1 is dead.")
    else:
        print(f"RESULT: {len(hits)} candidate tx(s) found.")
    if a.out:
        with open(a.out, "w") as fh:
            json.dump(hits, fh, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
