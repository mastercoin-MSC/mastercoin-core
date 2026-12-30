# TRUC rescue limit proof

Reproducible regtest proof for the claim in Antony's Delving Bitcoin post
("Completing Waystone P2MR…"): under BIP-431 TRUC (v3) with a 0-fee parent
carrying a 0-sat P2A (BIP-433) anchor, a CPFP child whose fee input carries a
post-quantum-sized witness is rejected by the stock TRUC child limit
(`TRUC_CHILD_MAX_VSIZE` 1000 vB = 4,000 WU) and accepted when the limit is
raised to 3,000 vB (12,000 WU).

**Scope, plainly:** this tests relay policy only, with a stand-in witness of
the same byte size that a tapscript hash-checks. It is **not** a real
post-quantum signature and does not test SHRINCS, P2MR, or consensus.

## Nodes

| node | source | `TRUC_CHILD_MAX_VSIZE` |
|---|---|---|
| stock | Bitcoin Core v32.2 official release binary (SHA256 verified in CI) | 1000 vB (4,000 WU) |
| patched3000 | v32.2 tag, one-line change to 3000 | 3000 vB (12,000 WU) |
| patched4000 | v32.2 tag, one-line change to 4000 | 4000 vB (16,000 WU) |

Patched diff (exactly one line per variant, printed in the Actions log):

```diff
-TRUC_CHILD_MAX_VSIZE{1000}
+TRUC_CHILD_MAX_VSIZE{3000}   # or {4000}
```

The workflow also prints the cluster-mempool bound from the v32.2 source and
checks `TRUC_MAX_VSIZE + TRUC_CHILD_MAX_VSIZE <= DEFAULT_CLUSTER_SIZE_LIMIT_KVB * 1000`
(10,000 + 4,000 vB worst case) so the `static_assert` still holds.

## Stand-in witness

Core has no PQ opcode, so the fee input is a P2TR script-path spend. Its
tapscript pushes exactly 5,777 bytes of data — 11 × 520-byte chunks plus a
57-byte chunk — and `OP_SHA256 … OP_EQUALVERIFY`-checks each chunk, then
`OP_1`. The chunks are pushes *inside* the tapscript (consensus push limit
520 bytes), not witness stack items, so the 80-byte standardness caps
(`MAX_STANDARD_P2WSH_STACK_ITEM_SIZE` / `MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE`)
do not apply to them. No `OP_CHECKSIG` is used, so the TRUC limit is measured
on plain vsize, not sigop-adjusted vsize. The child spends the parent's 0-sat
P2A anchor (empty witness) plus one — or, in the second scenario, two — of
these fee inputs.

## How to run

GitHub Actions is the tester (see `.github/workflows/truc-rescue-proof.yml`):
it downloads the stock v32.2 binary, builds both patched variants with ccache
(`bitcoind` + `bitcoin-cli` only), then runs:

```sh
python3 contrib/mastercoin/truc-rescue-proof/truc_rescue_proof.py \
  --stock ./stock/bin/bitcoind \
  --patched3000 ./patched3000/bin/bitcoind \
  --patched4000 ./patched4000/bin/bitcoind \
  --workdir truc-proof-work --out truc-rescue-summary.json
```

Locally, the same command works anywhere the three binaries and loopback RPC
are available. Offline size arithmetic (no node) can be checked with
`python3 truc_rescue_proof.py --selftest`. The script is Python 3 stdlib only,
prints a human table plus a machine-readable JSON summary, and exits nonzero
if any expected outcome differs.

Per node it checks: the 0-fee parent alone is rejected; the 1-fee-input and
2-fee-input packages are accepted exactly when their vsize is within the
node's limit; a child just under the limit is accepted and one just over is
rejected (showing the boundary is the TRUC limit); accepted packages enter
the mempool and mine. It also measures the largest pinnable child and a
BIP-125 replacement attempt (fee the replacement must pay), reported — not
asserted — in the JSON `cost` block.

## Results

Filled **only** from a real GitHub Actions run; until the first run lands,
this table is intentionally empty rather than estimated.

| node | limit | parent alone | 1-fee child | 2-fee child | just under | just over |
|---|---|---|---|---|---|---|
| stock | 1000 vB | _pending first Actions run_ | | | | |
| patched3000 | 3000 vB | | | | | |
| patched4000 | 4000 vB | | | | | |

Actions run: _link to be added from the first green run on this branch._

Offline self-test (byte arithmetic only, run locally before the first CI run)
measured: stand-in tapscript 6,232 bytes; 1-fee child 6,765 WU (1,692 vB);
2-fee child 13,199 WU (3,300 vB).

## Where the post's numbers differ

From the offline self-test (to be confirmed or corrected by the Actions run):

- Post: child 6,378 WU (1 input) / 12,377 WU (2 inputs). Stand-in measured:
  6,765 WU / 13,199 WU. The stand-in is larger because each 520-byte chunk
  also carries a 32-byte `OP_SHA256` digest and opcode overhead in the
  tapscript, which a real signature witness would not. The byte total that
  is hash-checked is exactly 5,777 bytes in both cases.
- Consequence worth noting: at 3,300 vB the 2-fee-input stand-in child
  exceeds even the proposed 3,000 vB (12,000 WU) limit and needs the
  4,000 vB variant — the 12,000 WU proposal has less headroom for multi-input
  children than the post's 12,377 WU figure suggests.
- Parent weight (post: 501 WU) is measured per node from
  `decoderawtransaction` and recorded in the JSON; it depends on the wallet
  input type used to fund the parent.

On cost framing: the JSON reports worst-case pinned-child weight as a share
of the 400,000 WU standardness cap per node. Whether "modest 3x–4x" is the
right description is judged there from measured numbers, not asserted here.
