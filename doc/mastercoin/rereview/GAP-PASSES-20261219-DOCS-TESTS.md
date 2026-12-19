# Gap passes (docs/tests): upstream #1337, #1324, #1323, #1328, #1329 as landed in main

- **Reviewer:** DeepSeek pilot lane (`deepseek-opencode`; independent pass, did not author any reviewed change).
- **Repository:** `mastercoin-MSC/mastercoin-core`, branch `deepseek/20261219-1725-gap-docs`.
- **Job:** `20261219-1725-deepseek-gap-docs`.
- **Scope:** the five upstream changes named in the job, reviewed as landed in this tree's `main`:
  - #1337 `doc: add a page on reducing transaction fees` (merge `ea5e6c1535`, commit `43c074c580`)
  - #1324 `Document the omnidebug log categories` (merge `308c32f86f`, commit `196bcd7e39`)
  - #1323 `Document redeemaddress applies only to Class B` (merge `01f2f97d67`, commit `b704dbf1e6`)
  - #1328 `test: skip omni_freedexspec.py when compiled without BDB` (merge `af54fa69a1`, commit `31940766bb`)
  - #1329 `test: handle 53-bit long double in rounduint64_limits` (merge `7cfafd4126`, commit `ce8fa2717d`)
- **Method:** read each merge diff against its first parent and checked every factual claim against the live HEAD tree. Static inspection only: this host has Python 3.12.10, no C++ compiler, and no built `omnicored`; unit and functional suites were not executed. Python was used for the log-category inventory, size sanity check, and 53-bit rounding simulation.

## Verdict summary

| PR | Subject | Verdict | Headline |
|---|---|---|---|
| #1337 | `reducing-fees.md` | **FAIL** | `omni_funded_send`/`omni_funded_sendall` behavior described is stale against current code; token addresses are said not to need bitcoin while the code requires sender coins; send-to-many size rows are off by one to four bytes; Class B fallback is overbroad. |
| #1324 | `debug.md` / configuration docs | **FAIL** | Category inventory is complete (33/33) and defaults match, but the `parser_*` rows describe the pre-#1326 Class A hint; `exo` sender log is misdescribed; minor scope issues in `packets_readonly` and `consensus_hash`. |
| #1323 | `redeemaddress` only for Class B | **PASS** | Every core claim matches the wallet builder and RPC validation paths. One non-blocking boundary nuance on `-datacarriersize` is noted below. |
| #1328 | `omni_freedexspec.py` BDB skip | **PASS** | The guard maps to `USE_BDB`, the same condition as the legacy-wallet error; the test still runs when BDB is compiled. |
| #1329 | `rounduint64_limits` 53-bit long double | **FAIL** | The change skips the signed boundary and the original unsigned check relied on undefined/saturating conversion; wrong results above 2^53 pass. Later #300 (`73aff26753`) removes the UB but still leaves values above 2^53 unchecked. |

## Commands run and output summaries

| Command / check | Output summary |
|---|---|
| `git show -s --format="%h %ad %s" --date=iso-strict ...` on the five merges and their commits | Confirmed merge/commit mapping and dates; all are in HEAD. |
| `git merge-base --is-ancestor 3d775b9f40 308c32f86f` | exit 0: #1326 (`quiet-btc-payment-hint`) is in the first parent of the #1324 merge. |
| `git merge-base --is-ancestor a8c07d4a3a HEAD` | exit 0: the `omni_funded_send` fix is in HEAD (authored 2026-12-11T20:17:53Z, after the `reducing-fees.md` merge at 05:04:19Z). |
| `git merge-base --is-ancestor 73aff26753 HEAD` | exit 0: #300 (`rounduint64` unsigned-boundary amendment) is in HEAD. |
| `python contrib/mastercoin/size.py` (filtered rows) | Simple send: P2PKH 257, P2SH-P2WPKH 197, P2WPKH 172, P2TR 185 vB. Send-to-many P2SH-P2WPKH: N=7 446, N=10 569, N=50 2212 vB (doc says ~445, ~568, ~2208). |
| Python audit of `InitDebugLogLevels()` vs `debug.md` | 33 categories in code and 33 rows in docs; no code-only or doc-only category; no default mismatches; 28 categories have emitters outside `log.cpp`/`log.h`; the five without emitters are `alerts`, `send`, `ui`, `verbose2`, `verbose3`, matching the doc. |
| Python IEEE-double simulation for 53-bit `long double` | `9223372036854775807.0` stores as `9223372036854775808` (2^63); `18446744073709551615.0` stores as `18446744073709551616` (2^64); largest double below 2^64 is `18446744073709549568`; largest below 2^63 is `9223372036854774784`; 2^53 = `9007199254740992`. |
| `git grep -n` over `msc_debug_*`, `redeemaddress`, `skip_if_no_bdb`, `USE_BDB`, `rounduint64`, builder dust/change paths | All file/line references below; no C++ build run. |

---

## 1. Upstream #1337 - docs: reducing fees

**Verdict: FAIL**

Landed as merge `ea5e6c1535` (2026-12-11T05:04:19Z), commit `43c074c580`, adding `src/omnicore/doc/reducing-fees.md` (80 lines).

### Claims checked against code

| Claim in `reducing-fees.md` | Code evidence | Result |
|---|---|---|
| Simple-send sizes and extra-input sizes (lines 10-13) | `python contrib/mastercoin/size.py`: 257/197/172/185 vB and 148/91/68/58 vB; input vsizes match standard serialization | PASS |
| P2PKH/P2SH allowed on mainnet; native SegWit and Taproot not yet (lines 10-13, 27) | `src/omnicore/rules.cpp:246` `SCRIPTHASH_BLOCK = 322000`; `:250-251` `WITNESS_V0_BLOCK`/`WITNESS_V1_BLOCK = NEVER_ACTIVATED_BLOCK`; `:520-543` `IsAllowedInputType`; `:579-608` `IsAllowedOutputType`; testnet/signet/regtest set both witness gates to 0 (`:309-310`, `:366-367`, `:421-422`) | PASS |
| Wallet refusal of not-yet-allowed address types is not stated; the doc says such a transaction is invalid / output ignored | Consensus parser does reject/ignore as claimed (`rules.cpp` above); wallet additionally refuses in `AreAddressTypesAllowed` (`wallettxbuilder.cpp:54`, called at `:93`, `:305`) | PASS (claim is true; omission of wallet-side refusal is not an error) |
| `getnewaddress "" "p2sh-segwit"` example (line 22) | Standard Bitcoin Core 24.1 `getnewaddress` address-type option | PASS |
| Fee settings `-txconfirmtarget`, `settxfee`, `-paytxfee` (lines 37-40) | `src/wallet/fees.cpp:29-82` uses `m_pay_tx_fee` and `m_confirm_target`; wallet options registered at `src/wallet/init.cpp:67,73`; `settxfee` RPC at `src/wallet/rpc/spend.cpp:410` | PASS |
| Node does not create below `-minrelaytxfee` (line 42) | `src/wallet/fees.cpp:24-27` `GetRequiredFeeRate` = max(wallet min fee, relay min fee); `:76-81` clamps to required feerate | PASS |
| Default reference output ~546 sat for a `1...` receiver (line 58) | `src/omnicore/script.cpp:33-38` `OmniGetDustThreshold = GetDustThreshold(txOut, minRelayTxFee) * 3`; `src/omnicore/omnicore.cpp:96` uses `DEFAULT_MIN_RELAY_TX_FEE` (1000, `src/policy/policy.h:57`); `src/policy/policy.cpp:27-63` gives `GetFee(182) = 182`; `182 * 3 = 546`; builder uses it at `wallettxbuilder.cpp:131-132` | PASS |
| Send-to-many type 7 exists but not activated on mainnet (line 68) | `src/omnicore/rules.cpp:85` type restriction; `:270` mainnet `MSC_SEND_TO_MANY_BLOCK = NEVER_ACTIVATED_BLOCK`; `:936-960` `IsTransactionTypeAllowed` gate | PASS |
| Each receiver adds 9 payload bytes; default 83-byte carrier fits 7 receivers (line 76) | `src/omnicore/createpayload.cpp:145-174`: header is 2+2+4+1 = 9 bytes, each entry is 1-byte vout + 8-byte amount = 9 bytes. With marker (4 bytes), N=7 data = 76, script = 1+2+76 = 79 <= 83; N=8 data = 85, script = 88 > 83. `MAX_OP_RETURN_RELAY = 83` at `src/script/standard.h:39`. | PASS |
| Native SegWit ~13% smaller than `3...` once activated (line 80) | `(197-172)/197 = 12.7%` from the size table | PASS |
| P2SH-SegWit ~23% smaller simple send / ~40% smaller extra input (line 19) | `(257-197)/257 = 23.3%`; `(148-91)/148 = 38.5%` | PASS |
| `omni_funded_send`/`omni_funded_sendall` spend all sender bitcoin and send change to fee address (lines 33, 46) | **Contradicted at HEAD.** `src/omnicore/wallettxbuilder.cpp:283-291` and `:341-355`: only the sender coins needed for outputs+fee are selected; shortfall comes from fee address; change goes back to sender except when `receiverAddress == feeAddress`. `:349` sets `destChange`; `:384-400` selects sender coins then tops up from fee address. Current RPC help says the same (`src/omnicore/rpctx.cpp:70,122`); functional test documents it at `test/functional/omni_funded_send.py:9-14`. Commit `a8c07d4a3a` (2026-12-11T20:17:53Z; plus `3259b190ac`, `3ed9a47e48`) landed after the doc merge. | **FAIL** |
| Token addresses do not need to hold bitcoin; fee address pays for many transfers (line 54) | **Contradicted at HEAD (and already before the merge).** `CreateFundedTransaction` calls `SelectCoins(*iWallet, senderAddress, ...)` at `wallettxbuilder.cpp:384`; `:386-388` returns `MP_INPUTS_INVALID` ("sender has no coins") when no sender coin is selected. `SelectCoins` only picks outputs owned by `fromAddress` (`src/omnicore/walletutils.cpp:219-289`, specifically `:274-275`) and skips outputs below the economic threshold (`:265-271`). The sender needs at least one qualifying UTXO to anchor the transaction; the commit message for `a8c07d4a3a` says the same. | **FAIL** |
| If data does not fit or `-datacarrier=0`, Omni Core falls back to Class B (line 62) | True for `WalletTxBuilder`-based RPCs (`wallettxbuilder.cpp:95-97`), but `CreateFundedTransaction` requires Class C and returns `MP_ENCODING_ERROR` otherwise (`wallettxbuilder.cpp:309-311`), and `omni_sendtomany` fails when it does not fit (`rpctx.cpp:563-580`) instead of falling back. | **Overbroad / FAIL as a general statement** |
| Send-to-many sizes N=7/10/50 (lines 72-74) | `size.py`: 446 / 569 / 2212 vB; doc: ~445 / ~568 / ~2208 vB. N=7 off-by-one is the missing second `OP_PUSHDATA1` byte once data >75 bytes (data 76, script 79, output 88 bytes); N=50 is off by 4. Savings percentages remain ~68/71/78%. | **Minor numeric mismatch** (rows are labelled estimates) |

### Findings

1. **Stale funded-send semantics (material).** Lines 33 and 46 describe the pre-`a8c07d4a3a` behavior (spend every sender coin, change to fee address). HEAD consumes only sender coins needed for outputs+fee, pulls any shortfall from the fee address, and returns change to the sender (except the receiver-is-fee-address exception). The RPC help was updated in the same fix (`rpctx.cpp:70,122`), but `reducing-fees.md` was not.
2. **Sender must hold bitcoin (material).** Line 54 says token addresses do not need to hold bitcoin. The builder selects sender coins first and fails with `MP_INPUTS_INVALID` if there is no qualifying sender UTXO (`wallettxbuilder.cpp:384-388`, `walletutils.cpp:274-275`).
3. **Class B fallback is not universal (medium).** `omni_funded_send`/`omni_funded_sendall` fail on unavailable Class C (`wallettxbuilder.cpp:309-311`); `omni_sendtomany` fails rather than using Class B (`rpctx.cpp:563-580`).
4. **Size table minor errors.** N=7 and N=10 are one byte low; N=50 is four bytes low versus `contrib/mastercoin/size.py` (446/569/2212). `doc/mastercoin/FEES.md` already records the N=7 `OP_PUSHDATA1` byte.

No other factual inaccuracy was found in the claims listed as PASS above.

---

## 2. Upstream #1324 - document the omnidebug log categories

**Verdict: FAIL**

Landed as merge `308c32f86f` (2026-12-11T05:04:18Z), commit `196bcd7e39`, touching `src/init.cpp`, `src/omnicore/doc/configuration.md`, and adding `src/omnicore/doc/debug.md`. Note that the first parent of this merge is `3d775b9f40`, which already contains #1326 (`062027f047`, "Log the Class A 'BTC payment' hint only with parser_data").

### Category inventory check

| Check | Result |
|---|---|
| Categories accepted by `InitDebugLogLevels()` (`src/omnicore/log.cpp:232-273`) | 33 |
| Rows in `debug.md` table (`src/omnicore/doc/debug.md:45-77`) | 33 |
| Code category without a doc row | none |
| Doc row without a code category | none |
| Compiled default (`log.cpp:27-70`) vs doc Default column | no mismatches (all `= 1` rows say enabled, all `= 0` rows say disabled) |
| Emitted categories (`msc_debug_*` used outside `log.cpp`/`log.h`/docs) | 28 |
| Categories with no emitter | `alerts`, `send`, `ui`, `verbose2`, `verbose3` - exactly the rows marked Unused and the note at lines 50, 51, 55, 65, 74, 82 |
| `msc_debug_*` emitter whose flag is not a category | none |

### Selection, routing, and configuration claims

| Claim | Code evidence | Result |
|---|---|---|
| `-omnidebug` unset keeps compiled defaults | `src/omnicore/log.cpp:230-232` early return | PASS |
| A category name enables only it; others keep current value; `all` enables all; `none` disables all; unknown ignored; later values override earlier | `src/omnicore/log.cpp:236-273`, macro `ENABLE_LOG(x)` at `:239` | PASS |
| Help text updated to point at `debug.md` and describe repeat/order semantics | `src/init.cpp:613` | PASS |
| `configuration.md` describes omitted/repeated/`none`/`all`/order semantics and output routing | `src/omnicore/doc/configuration.md:54,56,58` | PASS |
| Lines appended to `omnicore.log` / `-omnilogfile`; `-printtoconsole` writes to stdout and not the Omni file; timestamp prefix | `log.cpp:122-134` (`fopen(..., "a")`), `:181-214` (console branch returns before file write), `:148-156` (timestamp in `LogWriteLine`) | PASS |

### Inaccuracies found

1. **`parser_data` / `parser_readonly` / `parser_dex` rows are stale relative to the code they claim to describe (`debug.md:45-47`).**
   - Current code: `src/omnicore/omnicore.cpp:1120-1123` logs the Class A hint under
     `(!bRPConly || msc_debug_parser_readonly) && msc_debug_parser_data`, with text
     `"!! this may be the BTC payment for an offer !!"` (not "may be a DEx payment").
   - `parser_readonly` (`debug.md:46`) actually gates only the per-transaction header in RPC/read-only parsing (`omnicore.cpp:868-871`); the header is always printed in block parsing. It does not alone enable the Class A hint; `parser_data` is required (`:1120`).
   - `parser_dex` (`debug.md:47`) actually logs only the `payment #%d %s %s` line for non-Exodus outputs (`omnicore.cpp:1354`), not the Class A hint. The hint moved from `parser_dex` to `parser_data` in #1326 (`062027f047`), which is already in the first parent of the #1324 merge.
   - `parser_data` (`debug.md:45`) omits the Class A hint it now logs (`omnicore.cpp:1120-1123`); its listed inventory/reference/selections, Class A collisions (`:1056-1099`), Class B multisig data (`:1224-1226`), and Class C detection (`:1285-1287`) are otherwise accurate.
2. **`exo` row misdescribes the sender log (`debug.md:58`).** The code's `msc_debug_exo` sender-identification log is `omnicore.cpp:924` ("looking for The Sender...") inside the legacy largest-input sender selection loop for non-Class C transactions (`:915-927`); it is not tied to "when an input pays the Exodus address". The other `exo` claims are verified: dev OMNI vesting (`:591`), initial-scan block hashes (`validationinterface.cpp:252`), per-block Exodus balance (`validationinterface.cpp:348`), and allowing Exodus tally lines (`omnicore.cpp:527`).
3. **Minor scope inaccuracies.**
   - `packets_readonly` (`debug.md:71`) says the fields are logged "in RPC / read-only mode", but the condition `(!rpcOnly && msc_debug_packets) || msc_debug_packets_readonly` (`src/omnicore/tx.cpp:281` and many repeats) also enables them during non-RPC block parsing.
   - `consensus_hash` (`debug.md:72`) also logs "Adding data to balances hash" from `GetBalancesHash` (`src/omnicore/consensushash.cpp:394`), not only lines from the consensus-hash builder.

The explicit questions in the job are answered: the category list is complete, no documented category fails to exist, no emitted category is undocumented, and every default is correct. The verdict is FAIL because the "what it logs" column contains the stale #1326 behavior and the `exo` misdescription.

---

## 3. Upstream #1323 - document that redeemaddress applies only to Class B

**Verdict: PASS**

Landed as merge `01f2f97d67` (2026-12-11T05:04:19Z), commit `b704dbf1e6`, touching `src/omnicore/doc/rpc-api.md` and `src/omnicore/rpctx.cpp` (help text only).

### Claims checked against code

| Claim | Code evidence | Result |
|---|---|---|
| `redeemaddress` is the address whose public key can redeem Class B bare-multisig data outputs | `src/omnicore/wallettxbuilder.cpp:110-120`: in `OMNI_CLASS_B`, `sAddress = redemptionAddress.empty() ? senderAddress : redemptionAddress`, `AddressToPubKey`, then `OmniCore_Encode_ClassB(senderAddress, redeemingPubKey, ...)`; `src/omnicore/encoding.cpp:26-80` builds 1-of-N multisig outputs with `redeemingPubKey` first | PASS |
| For Class C the parameter has no effect | `wallettxbuilder.cpp:121-123`: `OmniCore_Encode_ClassC(payload, vecSend)` receives only the payload; redemption address is not passed | PASS |
| For Class C the parameter is still validated | Each RPC parses it before calling the builder: `src/omnicore/rpctx.cpp:189` (`omni_sendrawtx`), `:244` (`omni_send`), `:307` (`omni_sendall`), `:376` (`omni_sendnonfungible`), `:1332` (`omni_sendsto`); `ParseOmniAddress` -> `ParseAddress` validates the destination and throws `Invalid address` (`src/omnicore/rpcvalues.cpp:32-58`) | PASS |
| Change is always returned to the sender | `wallettxbuilder.cpp:106` `coinControl.destChange = DecodeDestination(senderAddress)`; `:128-136` appends receiver reference outputs only, so change remains sender-directed | PASS |
| Reference output goes to the receiver, if any | `wallettxbuilder.cpp:127-136`; `omni_sendsto` passes an empty receiver so has no reference output | PASS |
| Providing `redeemaddress` does not force Class B | `wallettxbuilder.cpp:95-97`: class chosen only from `UseEncodingClassC(payload.size() + 3)`; redemption address is not consulted | PASS |
| Fixed payloads of `omni_send`/`omni_sendall`/`omni_sendsto`/`omni_sendnonfungible` fit the default carrier | `src/omnicore/createpayload.cpp:92-143,246-267`: simple send 16 bytes, send-all 5, non-fungible 24, send-to-owners 16 or 20. With marker 4 and builder's 3-byte overhead all are <=31, below the default 83 (`src/script/standard.h:39`) | PASS |
| Class C is chosen when the carrier accepts the payload and OP_RETURN is allowed, otherwise Class B | `src/omnicore/omnicore.cpp:1866-1886` (`GetMaxDatacarrierBytes`, `UseEncodingClassC` checks `-datacarrier`, `IsAllowedOutputType(NULL_DATA)`, size); `wallettxbuilder.cpp:97` selects Class B when false | PASS (with the boundary note below) |
| `omni_sendrawtx` uses the supplied payload and consults `redeemaddress` only on Class B fallback | `rpctx.cpp:186` `ParseHexV`, `:189` redeem parse, `:199` `WalletTxBuilder`; same class selection `wallettxbuilder.cpp:95-123` | PASS |
| All five RPC table rows updated and RPC help text consistent | `rpc-api.md:199,201,215,242,572,993,1084`; `rpctx.cpp` help blocks at `:165-176`, `:217-229`, `:282-294`, `:343-357`, `:1307-1318` | PASS |

### Non-blocking edge note

`WalletTxBuilder` passes `payload.size() + 1 /* OP_RETURN */ + 2 /* pushdata opcodes */` to `UseEncodingClassC` (`wallettxbuilder.cpp:97`; same at `:247`), which then adds the 4-byte marker (`omnicore.cpp:1879`). For data <=75 bytes the actual push uses one length byte, not two, so for a small custom `-datacarriersize` exactly at the real script-size boundary the builder can fall back to Class B even though the OP_RETURN would fit. This does not affect the documented default-83-byte claims for the listed fixed payloads (all <=31 bytes); no inaccuracy was found in the redeemaddress claims.

---

## 4. Upstream #1328 - test: skip omni_freedexspec.py when compiled without BDB

**Verdict: PASS**

Landed as merge `af54fa69a1` (2026-12-11T05:04:19Z). The merge's second parent is `734af50a52`, whose history includes `31940766bb`; the merge therefore landed two commits (scope note below). The named change adds `skip_test_if_missing_module()` with `self.skip_if_no_bdb()` to `test/functional/omni_freedexspec.py:16-18`.

### Claims checked against code

| Claim | Code evidence | Result |
|---|---|---|
| The test creates a legacy wallet and therefore needs BDB | `test/functional/omni_freedexspec.py:31` calls `createwallet(wallet_name="w0", descriptors=False)` | PASS |
| The failure being avoided is the `--without-bdb` legacy-wallet error | `src/wallet/rpc/wallet.cpp:378-381`: under `#ifndef USE_BDB`, when `!(flags & WALLET_FLAG_DESCRIPTORS)` it throws `"Compiled without bdb support (required for legacy wallets)"` | PASS |
| `skip_if_no_bdb()` is the same build condition | `test/functional/test_framework/test_framework.py:896-899` raises `SkipTest` when `is_bdb_compiled()` is false; `:974-976` reads `config["components"].getboolean("USE_BDB")`. `configure.ac:155-158` makes `--without-bdb` set `use_bdb=no`; `build-aux/m4/bitcoin_find_bdb48.m4:93-95` defines `USE_BDB` only when `use_bdb != no`; `configure.ac:1895` makes `AM_CONDITIONAL(USE_BDB)` true exactly when `use_bdb = yes`; `test/config.ini.in` emits `USE_BDB=true` only under `@USE_BDB_TRUE@`. | PASS |
| The skip runs before nodes are started / wallet is created | `test/functional/test_framework/test_framework.py:293-295`: `skip_test_if_missing_module()` is called before `setup_chain()` and `setup_network()` | PASS |
| The test still runs where BDB exists | With `USE_BDB=true`, `skip_if_no_bdb()` returns normally; `run_test()` creates the legacy wallet at line 31, which is allowed because BDB is compiled (even when the framework was started with `--descriptors`, the explicit `descriptors=False` uses the BDB path). `test_runner.py:361` lists the test. | PASS |

### Notes / scope observations

- The merge `af54fa69a1` also carried `734af50a52` `test: wait only for blocks after reorg in omni_nonfungibletokens`, changing `self.sync_all()` to `self.sync_blocks()` in `test/functional/omni_nonfungibletokens.py:730-733`. That is unrelated to the BDB-skip named in #1328; it is test-only and later received a validation-queue flush in `f9986b0dd5`. Not a failure of the skip change, but worth recording as merge contamination.
- `skip_if_no_bdb()` checks only `USE_BDB`, not `ENABLE_WALLET`. The normal `--without-bdb` case is covered exactly as above; a pathological `--disable-wallet --with-bdb=yes` combination could leave `USE_BDB` true in config without compiling BDB or the wallet. This is the standard pattern used by other tests (e.g. `omni_peg_phase_b.py`, `omni_peg_reorg.py`) and is not the build condition named by the PR.

---

## 5. Upstream #1329 - test: handle 53-bit long double in rounduint64_limits

**Verdict: FAIL**

Landed as merge `7cfafd4126` (2026-12-11T05:04:19Z), commit `ce8fa2717d`, modifying `src/omnicore/test/rounduint64_tests.cpp`. In HEAD, the unsigned half was later amended by #300 (`73aff26753`, 2026-12-16; upstream branch head `1cc95bf0a9` carries the same amendment). The function under test is unchanged: `rounduint64(long double ld) { return static_cast<uint64_t>(roundl(fabsl(ld))); }` (`src/omnicore/convert.cpp:9-12`).

### What the code does now (HEAD, lines 75-102)

- On `std::numeric_limits<long double>::digits >= 64` (x87 80-bit extended): checks exact equality for `9223372036854775807U` and `18446744073709551615U`. No tolerance; no masking there.
- On `digits < 64` (e.g. Apple arm64, MSVC where `long double == double`):
  - The 8-byte signed check is skipped entirely with a `BOOST_TEST_MESSAGE` (`:80-87`).
  - The unsigned branch (after #300) checks exact equality at `2^digits` = `2^53` using `ldexpl(1.0L, digits)` (`:88-102`). At the original #1329 merge this branch instead still called `rounduint64(18446744073709551615.0L)`, whose literal becomes `2^64` and whose conversion to `uint64_t` is undefined behavior; the comment said it passes only where conversion saturates (e.g. arm64).

### What the tolerance/handling masks

There is no numeric tolerance in #1329; it is a compile-time skip. The skip does mask failures:

1. **At the #1329 landing (`ce8fa2717d`):** on a 53-bit `long double` platform:
   - `9223372036854775807.0L` stores as `2^63` = `9223372036854775808`; the signed check is skipped.
   - `18446744073709551615.0L` stores as `2^64` = `18446744073709551616`; converting that to `uint64_t` is UB. On a saturating target it returns `UINT64_MAX`, so `BOOST_CHECK_EQUAL(UINT64_MAX, rounduint64(2^64))` passes without testing any valid input near the top.
   - Consequently, a `rounduint64` that returns a constant wrong value for large magnitudes (for example `0` or `UINT64_MAX` for every magnitude > 2^53) passes the limits test on a saturating 53-bit target: the signed assertion is absent; the unsigned assertion gets `UINT64_MAX` and matches; `rounduint64_absolute` compares `rounduint64(-2^63)` with `rounduint64(+2^63)` (both the same wrong constant) and passes. These are values that should fail.
2. **At HEAD after #300 (`73aff26753`):** the unsigned fixed check removes the UB and is exact at `2^53` = `9007199254740992`. But the signed boundary is still skipped and the only exercise above `2^53` is the symmetric `rounduint64_absolute` equality at `2^63` (`test/rounduint64_tests.cpp:159-161`). A mutant returning `0` (or `UINT64_MAX`) for all magnitudes above `2^53` still passes: `2^53` itself is checked and correct, the signed check is skipped, and `rounduint64(-2^63) == rounduint64(+2^63)` compares the same wrong value. Representable values in `(2^53, 2^64)` that should be checked but are not asserted on 53-bit builds include:
   - `2^53 + 2 = 9007199254740994`
   - `2^54 = 18014398509481984`
   - `2^63 = 9223372036854775808`
   - `2^64 - 2048 = 18446744073709549568` (largest IEEE double below `2^64`)
   
   Exact checks could use `ldexpl(1.0L, 54)`, `ldexpl(1.0L, 63)`, and a constructed/nextafter value for `2^64 - 2048`, so the top of the representable range is covered without a literal-rounding or UB problem.

The amended #300 check is a strict exact equality and does not use a tolerance, so it does not let an off-by-one result at `2^53` pass; the remaining masked region is everything above `2^53` on `digits < 64` platforms. On `digits >= 64` platforms the full signed/unsigned limit checks remain exact. Verdict FAIL because the change still masks incorrect conversions for representable inputs above `2^53` on the exact 53-bit platforms it is intended to support.

---

## Bottom line

- **#1337: FAIL** - funded-send claims contradict current wallet builder (post-merge `a8c07d4a3a`), sender must hold a coin, Class B fallback is overbroad, size table is off by 1-4 vB.
- **#1324: FAIL** - all 33 categories documented with correct defaults and no missing/extra category, but `parser_data`/`parser_readonly`/`parser_dex` rows describe the pre-#1326 code and `exo` misdescribes the sender log.
- **#1323: PASS** - `redeemaddress` is Class B-only in the builder, validated but inert in Class C, change/reference routing matches; minor `-datacarriersize` boundary note only.
- **#1328: PASS** - `skip_if_no_bdb()` is exactly the `USE_BDB` build condition behind the legacy-wallet error; the test still runs when BDB is compiled; merge carried an unrelated test-only commit `734af50a52`.
- **#1329: FAIL** - skipped signed check plus saturating/UB unsigned check at landing masked wrong results for values > 2^53; #300 fixed the UB but left representable values above 2^53 (including 2^63) untested on 53-bit platforms.
