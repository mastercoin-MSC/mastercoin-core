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
the mempool and mine. Every rejection is asserted on its reason: it only
counts when the package message says `is too big: <vsize> > <limit>
virtual bytes` for that node's limit (the parent-alone check is the one
exception — it must say `min relay fee not met`). Before each package is
submitted the script preflights it: the anchor must be parent vout 1,
every fee input must be a confirmed unspent UTXO (`gettxout`), and each
fee witness must be `[tapscript, control_block]`. Fee inputs are always
funded **before** the parent is built — building only signs, so funding
afterwards let the wallet spend the parent's own input and killed the
2-fee child with `bad-txns-inputs-missingorspent` (see below). It also
measures the largest pinnable child and a BIP-125 replacement ladder
(increasing fees, lowest accepted fee recorded), asserted in the JSON
`cost` block. The replacement fee inputs are funded
before the large child enters the mempool (funding mines a block, which
would otherwise mine the pinned child and spend the anchor the replacement
must conflict on), and both replacements spend the same parent anchor
(vout 1) as the pinned child.

Exact-weight scenarios: the script also pads/reduces the stand-in so the
whole child weighs exactly the post's modelled 6,378 WU (1 fee input) and
12,377 WU (2 fee inputs), and submits those packages on every node. By
vsize arithmetic alone (6,378 WU = 1,595 vB; 12,377 WU = 3,095 vB), the
1-fee exact child should be rejected by stock and accepted at 3,000 vB,
while the 2-fee exact child at 3,095 vB should be rejected even at
3,000 vB and accepted only at 4,000 vB. Those are expectations from the
byte counts, to be confirmed — not replaced — by the Actions run below.

The patched-variant build passes `-DENABLE_IPC=OFF` (the v32.2 CMake IPC
subproject otherwise hard-requires Cap'n Proto, which the runner does not
install) and clones with `--recurse-submodules`. The proof step runs under
`set -o pipefail`, and the script fails fast with the daemon log tail if
`bitcoind` exits during startup, so a broken run cannot look green.

## Results

Filled **only** from a real GitHub Actions run; until the first run lands,
this table is intentionally empty rather than estimated.

| node | limit | parent alone | 1-fee child | 2-fee child | just under | just over |
|---|---|---|---|---|---|---|
| stock | 1000 vB | _pending first Actions run_ | | | | |
| patched3000 | 3000 vB | | | | | |
| patched4000 | 4000 vB | | | | | |

Actions run: the first run
([run 52788300328](https://github.com/mastercoin-MSC/mastercoin-core/actions/runs/52788300328))
failed in "Build patched variants" with `Cap'n Proto is required but was
not found` from `src/ipc/libmultiprocess/CMakeLists.txt` — the
`-DENABLE_IPC=OFF` fix above addresses that. _Green-run link and the table
above to be filled only from a run on the final head where the script
itself exits 0 (no `FAIL` lines); no node results are claimed until then._

### What run 52790381017 showed (not a green result)

Run [52790381017](https://github.com/mastercoin-MSC/mastercoin-core/actions/runs/52790381017)
looked green only because `tee` hid the script's nonzero exit; the log
contains `FAIL` lines, so **nothing in this subsection is a proof
result** — it is the diagnostic record the fixes above come from:

- Stock rejected the 1-fee child (measured 6,765 WU, 1,692 vB) with
  `TRUC-violation, version=3 child tx 60083fe2... is too big: 1692 > 1000
  virtual bytes`; patched3000 and patched4000 accepted it (both txs in
  mempool, then mined). Boundary just-under/just-over behaved at all
  three limits.
- Parent alone rejected with `min relay fee not met, 0 < 13`; parent
  measured 489 WU, 123 vB (P2WPKH wallet input — see below).
- `child_2fee` (13,199 WU, 3,300 vB) failed on **all** nodes with
  `transaction failed` / `bad-txns-inputs-missingorspent` — never a TRUC
  size rejection — so its stock/patched3000 "passes" were meaningless.
  Root cause fixed above: the refresh path built the (signed, unbroadcast)
  parent before funding the fee inputs, and the funding transactions
  could spend the parent's own input.
- Both replacement attempts failed with `bad-txns-inputs-missingorspent`
  because the fee inputs were funded after the pinned child entered the
  mempool (funding mines, un-pinning it). No replacement fee was measured.
- Largest accepted child (limit − 5 vB target): 3,978 WU (stock, 0.99%
  of the 400,000 WU cap), 11,979 WU (patched3000, 2.99%), 15,978 WU
  (patched4000, 3.99%) — i.e. 4,000 / 12,000 / 16,000 WU limits pin at
  ~1% / 3% / 4% of the standardness cap.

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
- Parent weight: post 501 WU vs 489 WU measured in run 52790381017. The
  parent here spends a P2WPKH wallet input and pays a plain output, not a
  P2MR `OP_TEMPLATEHASH` parent, which accounts for the 12 WU gap. It
  does not affect the claim: the TRUC limit applies to the child, not
  the parent.
- Exact-weight confirmation (offline arithmetic, `--selftest`): a child
  of exactly 12,377 WU is 3,095 vB, so it must be rejected at the
  12,000 WU (3,000 vB) limit and accepted at 16,000 WU (4,000 vB); the
  exact-weight scenarios assert exactly that on the node, with the
  rejection required to carry the `is too big` wording.
- Exact-weight check: at the post's own 12,377 WU the 2-fee child is
  3,095 vB, which is itself over a 3,000 vB limit — so on the post's own
  numbers a 3,000 vB raise does not cover the 2-fee-input case, separate
  from any stand-in overhead. The stand-in being heavier than the modelled
  P2MR child (tapscript push opcodes, 32-byte digests per chunk, and the
  control block) is stand-in overhead, not evidence the post's arithmetic
  is wrong; only a mismatch at the exact modelled weights would be.

On cost framing: the JSON reports worst-case pinned-child weight as a share
of the 400,000 WU standardness cap per node. Whether "modest 3x–4x" is the
right description is judged there from measured numbers, not asserted here.
