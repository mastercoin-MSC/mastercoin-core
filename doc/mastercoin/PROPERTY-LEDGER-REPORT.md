# Property ledger report and holder export

`contrib/mastercoin/property_ledger_report.py` is a read-only wind-down and
holder-migration aid. It exports every holder and balance of one property at
one recorded block, in a deterministic format that a migration, claims, or
reconciliation process could consume, and reconciles the totals against a
published supply figure supplied as an input file.

**Status: experimental, not audited, and untested on mainnet so far. Do not
run it against mainnet yet.** Mainnet use waits until the combined consensus
replay matches. It has been exercised on regtest with a synthetic property
only. It adds no node RPC methods and changes no consensus behaviour.

The motivating case is a stranded legacy balance: Tether stopped USDT
issuance and redemption on Omni on 1 Sep 2025, leaving property 31 balances
with no issuer redemption path. The same export works for any property,
including MSC (property 1) where relevant.

## Usage

```sh
# Export at the current tip (default property is 31)
python3 contrib/mastercoin/property_ledger_report.py export \
  --rpc-url http://user:pass@127.0.0.1:8332 \
  --property-id 31 --output-dir ./report-31

# Or through a CLI binary instead of HTTP
python3 contrib/mastercoin/property_ledger_report.py export \
  --cli ./src/omnicore-cli --cli-arg=-regtest \
  --property-id 3 --output-dir ./report-3

# Offline verification, no node needed
python3 contrib/mastercoin/property_ledger_report.py verify --output-dir ./report-31
```

Inputs: the RPC connection (`--rpc-url` or `--cli`), `--property-id`
(default 31), optional `--block-height`, optional `--published-supply`
file, and `--output-dir`.

## Snapshot consistency and limits

The exporter records the block height and block hash before reading, reads
`omni_getallbalancesforid`, `omni_getproperty`, `omni_getbalanceshash`,
`omni_getcurrentconsensushash`, and `omni_getgrants` (managed properties),
then re-reads the tip. If the tip or hash moved, if
`omni_getbalanceshash` disagrees with the recorded height/hash, or if the
requested height is above the tip, it exits non-zero and writes no report.

The read RPCs serve the current tip only, so a requested height below the
tip is refused with a clear error. Historical balances are never faked.

Pending transactions are checked through `omni_listpendingtransactions`.
Only the local wallet's own pending entries for this property — matched
on `propertyid` and, for MetaDEx trades, `propertyidforsale` — refuse the
export; pending entries that are not the wallet's (`ismine` is false) and
unrelated mempool traffic do not. On a walletless or `-disablewallet`
node that RPC fails instead of returning a list: when wallets are
disabled there is no local pending deduction, so export continues; when
no wallet is loaded, export continues only if the ledger total held
equals `totaltokens` (no pending deduction is visible), and otherwise it
fails closed. With multiple wallets loaded (`Wallet file not specified`)
export fails closed until a single wallet is selected.

All amounts are integer base units internally (a divisible property uses
8 decimals). Floats are never used for amounts; non-integer or
over-precise decimal inputs are rejected.

## Outputs

Each report directory contains `holders.csv`, `holders.json`,
`summary.json`, and `SHA256SUMS` over the first three. Files are sorted by
address, use a fixed field order and LF line endings, and contain no
generated timestamps, so exporting the same state twice is byte-identical.

- **holders CSV/JSON** — one row per holder: `property_id`, `block_height`,
  `block_hash`, `address`, `available`, `reserved`, `frozen`, `total_held`
  (integer base units), plus `*_decimal` display columns. Note the node
  semantics: `frozen` is the frozen subset of `available`, not a separate
  bucket, so `total_held = available + reserved`. Adding `frozen` again
  would double-count frozen holders.
- **summary JSON** — property id and name, issuer, holder count, sums of
  available/reserved/frozen, total held, `totaltokens` from
  `omni_getproperty`, whether the sums equal `totaltokens`, block height
  and hash, consensus hash, property balances hash, and the tool
  version/commit. A sums/`totaltokens` mismatch is written as
  `"sums_vs_totaltokens_status": "mismatch"`, never hidden or adjusted.

## Reconciliation against a published figure

`--published-supply` takes a JSON or CSV file such as:

```json
{"source": "example transparency feed", "retrieved_at": "2026-12-30",
 "total": "887961971.80", "reserve": "775616131.15",
 "quarantined": "32303805.00"}
```

These reference values are documentation examples only (a transparency
feed retrieved 30 Dec 2026, plus an explorer figure of 888000000 total) —
they are not hardcoded as truth anywhere in the tool. When `reserve` and
`quarantined` are given, circulating is computed as
`total - reserve - quarantined` (80042035.65 from the rounded inputs
above; a quoted 80042035.64 differs by 0.01 and stays visible as
`circulating_provided` if supplied). The summary's `reconciliation`
section lists each comparison (ledger total vs published total, ledger
total vs published circulating) with its difference. Any non-zero
difference is labelled `unexplained` unless the input file itself carries
an `explanation`. Ledger numbers are never adjusted to match.

## Offline verifier

`verify` re-checks a report directory without a node: `SHA256SUMS`, row
ordering, integer amounts and decimal columns, CSV/JSON agreement, sums
vs summary, summary vs `totaltokens`, height/hash presence and agreement
across files (mixed heights or hashes from two exports are caught), and
reconciliation arithmetic. It exits non-zero and names every problem.

## Tests

- `contrib/mastercoin/test_property_ledger_report.py` — offline unit and
  negative tests (removed/altered holders, mixed or wrong block hashes,
  tip movement during export, sums mismatch, unknown property, zero
  holders, malformed or over-precise published input). Run by the
  Property Ledger Report GitHub Actions workflow.
- `test/functional/omni_property_ledger_report.py` — regtest proof with a
  synthetic managed property (grants, a transfer, a frozen address),
  run by Linux CI with the other `omni_*.py` functional tests.
