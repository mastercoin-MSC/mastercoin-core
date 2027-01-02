# Omni RPC differential: mastercoin-core vs Omni Core 0.12.0.1

Status: live two-node results come from GitHub Actions
(`.github/workflows/omni-rpc-differential.yml`), the tester of record; the
classified run is cited under "Differences found" below. The comparator
self-test (`--self-test`) runs locally and in Linux CI. Any new difference
the workflow finds must be added below and to the allowlist before CI can
go green.

## Build runners and artifact transfer

The workflow builds each node on the runner that compiles it, because no
single runner builds both: upstream v0.12.0.1 (commit
`9f4b286d04771ecfcc672fe5396bb3045909e4da`, verified in CI) builds only on
ubuntu-22.04 (GCC 11; GCC 13 on ubuntu-24.04 fails in `net_processing.cpp`
with an incomplete `std::array` type), and mastercoin-core builds only on
ubuntu-24.04 (GCC 11 on ubuntu-22.04 fails in `omnicore/coinscache.h` with
an incomplete `Coin` type in `std::unordered_map<COutPoint, Coin>`).
Upstream source stays unmodified, and no `src/` change accommodates the old
runner.

Each build uploads its `omnicored` as an artifact together with the runtime
libraries resolved by `ldd` (excluding the glibc/libstdc++ set that
ubuntu-24.04 provides in a newer backward-compatible form), because the
harness executes only the binary path while the upstream binary needs its
22.04 Boost/Berkeley DB/libevent SONAMEs on ubuntu-24.04. The differential
job on ubuntu-24.04 downloads both artifacts, restores the executable bits,
puts both staged `lib/` directories on `LD_LIBRARY_PATH`, and smoke-tests
`omnicored --version` under that path before the live run, so a transfer
problem fails there rather than appearing as an RPC difference.

## What is compared

Harness: `test/functional/omni_rpc_differential.py`, driven by
`contrib/mastercoin/tools/run_omni_rpc_differential.sh`. It launches
unmodified Omni Core v0.12.0.1 (OmniLayer/omnicore tag `v0.12.0.1`; CI checks
out the tag and records its resolved commit SHA in the report artifact) and
mastercoin-core built from the PR head, each on regtest, and feeds both the
same scenario. Identical deterministic private keys are imported on both
nodes, but the nodes are independent, so raw txids and block hashes differ.
The harness keeps a per-node mapping from logical scenario steps
(`issuance_managed`, `grant`, `enable_freezing`, `freeze`,
`simple_send_frozen`, `unfreeze`, `simple_send`, `funded_send`,
`issuance_fixed`, `simple_send_indiv`, `trade`, `funded_send_topup`,
`simple_send_pending`, `multi_a`, `multi_b`, `plain_btc`) and block heights
(including `<blockhash:N_pre_reorg>` for the tip block invalidated and
replaced during the one-block reorg) to the identifiers that node actually
created, and normalizes only those proven correspondences
(`normalize_identifiers`/`build_id_map` in the harness). Transaction content, amounts, types, order, fees and validity are
still compared, and an unmapped or wrongly-mapped identifier still fails.
Only timing fields (`blocktime`, `time`, `timereceived`) are exempt from
value comparison; their types are still compared, a zero/negative
regression still fails, and `confirmations` is compared exactly. Error
codes are compared exactly; error-message wording is tolerated only for
genuine `UniValue` / `RPCTypeCheck` JSON type mismatches (`RPC_MISC_ERROR`
`-1` from `UniValue::checkType` or `RPC_TYPE_ERROR` `-3` from
`RPCTypeCheck`) where both messages match the Core 0.20 / Core 24.1 JSON
type-error templates and name the same expected JSON type. All domain error
messages (including `-1` help/range strings, `-3` `"Invalid amount"`, `-5`,
`-8`, ...) are compared verbatim.

Covered RPCs (19): `omni_getbalance`, `omni_getallbalancesforaddress`,
`omni_getallbalancesforid`, `omni_getwalletbalances`, `omni_gettransaction`,
`omni_getproperty`, `omni_listproperties`, `omni_send`, `omni_funded_send`
(each funded send is re-read via `omni_gettransaction` lookups on valid
transactions, required to succeed on both nodes), `omni_sendtrade`,
`omni_listtransactions` (including address/count/skip/start/end filters),
`omni_listblocktransactions`, `omni_sendissuancemanaged`, `omni_sendgrant`,
`omni_sendenablefreezing`, `omni_sendfreeze`, `omni_sendunfreeze`,
`omni_sendissuancefixed` and `getblockcount`. The scenario creates a
managed divisible property (id 3) with grant, enable-freezing and freeze;
queries balances while frozen (`frozen` non-zero) and while a MetaDEx
trade is open (`reserved` non-zero); unfreezes and then runs valid
divisible and indivisible sends, a funded send, and a second funded send
from a BTC-drained sender that forces a fee-address top-up; and covers
unconfirmed mempool listing, a two-transaction block, and a one-block
`invalidateblock` reorg. Pending wallet transactions are listed by
`FetchWalletOmniTransactions` from `my_pending` (with no block), matching
upstream's pending pass.

For each call the comparator checks: RPC availability, result type, key
set, value types, amount formatting (string decimals), values, and — for
invalid inputs — error codes and error messages.

## Negative tests

`omni_gettransaction` with an unknown txid and with a non-Omni (plain BTC)
txid (the latter is an explicit negative case, expected to error `-5` on
both nodes, not a positive lookup); `omni_getproperty`/`omni_getbalance` with property id 0, negative,
unknown, and `2147483647`; `omni_send` with insufficient balance, an invalid
address, and zero/negative amounts; wrong argument types (string or number
where the other is expected). The comparator itself is tested by
`--self-test`: a deliberately mutated recorded balance, a missing key, a
value-type change, an amount-format change, and an error-code change must
each make the comparison fail.

## Differences found

Run 52956965411 on head `95812ac9a6143d9273995b5153e789a46672c8ea` reported
35 differences. Classes: (1) our bug, (2) intentional, (3) Omni-side /
test-setup. "Consensus?" means balances, validity or other consensus
state; "listing" means RPC listing/ordering/test setup only.

Root cause of #1–#34 (one bug, positional fallout): scenario order is
`issuance_managed`(107), `grant`(108), `enable_freezing`(109),
`freeze`(110), `simple_send`(111), `funded_send`(112), `unfreeze`(113),
`issuance_fixed`(114) (`omni_rpc_differential.py:431-446`).
`simple_send`/`funded_send` spend from alice while alice is frozen, so
both nodes reject them: `src/omnicore/tx.cpp:1427-1429` rejects a frozen
sender, and Omni itself reports them `valid=false` with
`invalidreason`. That validity outcome is consensus-agreed, not a
difference. But `src/omnicore/walletfetchtxs.cpp` filtered the wallet
list with `getValidMPTX()` (`src/omnicore/dbtxlist.cpp:427-452`, returns
validity), dropping both invalid transactions; pre-2023 upstream used
`exists()` there (commit `5b0b72e867` changed it). Fixed by restoring
`existsMPTX()` and using `getValidMPTX()` only for its block output.
Omni lists 8 entries, mastercoin-core listed 6, so every entry from
index 2 shifted and the positional comparator compared different
logical transactions. Aligned by logical name, `freeze` (fee
`0.00003720`) and `enable_freezing` (`0.00003140`) agree exactly.
Regression coverage: this live scenario (it creates the two invalid
sends before `omni_listtransactions`) plus the input-scoped allowlist
unit check in `--self-test`; live rerun is NOT TESTED locally.

| # | Difference (Mastercoin vs Omni) | Class | Consensus? | Evidence |
|---|---|---|---|---|
| 1 | `omni_listtransactions` len 6 vs 8 | (1) our bug | listing only | `walletfetchtxs.cpp` validity filter dropped `simple_send`+`funded_send`; scenario `omni_rpc_differential.py:439-442` |
| 2 | [2] Omni only `amount,divisible,invalidreason` | (1) positional | listing only | MC [2]=`freeze`, Omni [2]=invalid `funded_send`; invalid fields from `rpctxobject.cpp:340-343` |
| 3 | [2].block 110 vs 112 | (1) positional | listing only | `freeze` block 110 vs `funded_send` block 112, scenario mining `:438-442` |
| 4 | [2].blockhash 110 vs 112 | (1) positional | listing only | Same shift as #3; hashes normalized per height |
| 5 | [2].fee 0.00003720 vs 0.00005740 | (1) positional | listing only | By name `freeze` fee agrees (`0.00003720` both) |
| 6 | [2].referenceaddress differs | (1) positional | listing only | Different logical txs after shift |
| 7 | [2].sendingaddress differs | (1) positional | listing only | Different logical txs after shift |
| 8 | [2].txid `freeze` vs `funded_send` | (1) positional | listing only | Direct proof of the shift/omission |
| 9 | [2].type Freeze vs Simple Send | (1) positional | listing only | Same shift as #8 |
| 10 | [2].type_int 185 vs 0 | (1) positional | listing only | Same shift as #8 |
| 11 | [2].valid true vs false | (1) positional | listing only* | *Underlying `funded_send` invalidity is consensus-agreed (frozen sender, `tx.cpp:1427`); only its omission differs |
| 12 | [3] Omni only `amount,divisible,invalidreason,referenceaddress` | (1) positional | listing only | MC [3]=`enable_freezing`, Omni [3]=invalid `simple_send` |
| 13 | [3].block 109 vs 111 | (1) positional | listing only | `enable_freezing` 109 vs `simple_send` 111 |
| 14 | [3].blockhash 109 vs 111 | (1) positional | listing only | Same shift as #13 |
| 15 | [3].fee 0.00003140 vs 0.00003940 | (1) positional | listing only | By name `enable_freezing` fee agrees (`0.00003140` both) |
| 16 | [3].sendingaddress differs | (1) positional | listing only | Different logical txs after shift |
| 17 | [3].txid `enable_freezing` vs `simple_send` | (1) positional | listing only | Direct proof of shift |
| 18 | [3].type Enable Freezing vs Simple Send | (1) positional | listing only | Same shift as #17 |
| 19 | [3].type_int 71 vs 0 | (1) positional | listing only | Same shift as #17 |
| 20 | [3].valid true vs false | (1) positional | listing only* | *`simple_send` invalidity consensus-agreed (frozen sender) |
| 21 | [4] MC only `amount,divisible` | (1) positional | listing only | MC [4]=`grant` (has amount), Omni [4]=`freeze` (does not) |
| 22 | [4].block 108 vs 110 | (1) positional | listing only | `grant` 108 vs `freeze` 110 |
| 23 | [4].blockhash 108 vs 110 | (1) positional | listing only | Same shift as #22 |
| 24 | [4].fee 0.00003960 vs 0.00003720 | (1) positional | listing only | `grant` vs `freeze` fees; by-name `freeze` agrees |
| 25 | [4].txid `grant` vs `freeze` | (1) positional | listing only | Direct proof of shift |
| 26 | [4].type Grant vs Freeze | (1) positional | listing only | Same shift as #25 |
| 27 | [4].type_int 55 vs 185 | (1) positional | listing only | Same shift as #25 |
| 28 | [5] MC only issuance fields | (1) positional | listing only | MC [5]=`issuance_managed`, Omni [5]=`enable_freezing`; issuance fields from type populator |
| 29 | [5].block 107 vs 109 | (1) positional | listing only | `issuance_managed` 107 vs `enable_freezing` 109 |
| 30 | [5].blockhash 107 vs 109 | (1) positional | listing only | Same shift as #29 |
| 31 | [5].fee 0.00003620 vs 0.00003140 | (1) positional | listing only | By name `enable_freezing` fee agrees |
| 32 | [5].txid `issuance_managed` vs `enable_freezing` | (1) positional | listing only | Direct proof of shift |
| 33 | [5].type Create Property - Manual vs Enable Freezing | (1) positional | listing only | Same shift as #32 |
| 34 | [5].type_int 54 vs 71 | (1) positional | listing only | Same shift as #32 |
| 35 | `omni_gettransaction(<txid:funded_send>)`.fee 0.00003940 vs 0.00005740 | (2) intentional | listing only (BTC fee of independently built tx; no Omni token state) | Same logical tx compared by name. Mastercoin's `CreateFundedTransaction` (`src/omnicore/wallettxbuilder.cpp`, commits `a8c07d4a3a`/`3259b190ac`) selects coins for `outputAmount + nFeeRequired` (`SelectCoins`) and routes BTC change to `senderAddress`, where upstream v0.12.0.1 sweeps all sender coins (`SelectAllCoins`) and routes change to `feeAddress`; the built BTC inputs and actual fee (`rpctxobject.cpp:322`, `getFeePaid()`) therefore differ by design. Allowlisted only for inputs `["<txid:funded_send>"]`, path `fee` |
| 36 | `omni_listtransactions`.fee for the `funded_send` element (same tx as #35) | (2) intentional | listing only (same BTC fee as #35; no Omni token state) | This is #35 seen through the second RPC surface: both list and `omni_gettransaction` populate `fee` from the same field (`rpctxobject.cpp:322`). Allowlisted by the element's normalized txid (`where_txid: <txid:funded_send>`, any list position); a fee difference on any other transaction still fails |

#35 and #36 are class (2), the intentional `CreateFundedTransaction`
rewrite; the funded-send top-up case in the current scenario is covered by
the same class-(2) allowlist entries for `<txid:funded_send_topup>`. No
other entries are allowlisted.

## Not tested

The expanded scenario (valid post-unfreeze sends, frozen/reserved
balances, fee top-up, mempool/multi-tx/reorg coverage) has not yet run
live; GitHub Actions on this branch is the tester of record for it. Only
the comparator self-test (`--self-test`, no sockets) is runnable locally.
