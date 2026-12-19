# PR #572 verification pack — inherited-code audit 1: transaction parsing and interpretation

Independent verification (Muse) of the DeepSeek report in PR #572.
DeepSeek's findings were treated as leads, not verdicts. Every numbered
finding and every "no-defect / false-positive triage" bullet was re-read
against the code it cites.

- **Report under verification:** `doc/mastercoin/rereview/INHERITED-AUDIT-1-TX-PARSING.md`
  on branch `deepseek/20261219-1726-inherited-tx-parsing`, pinned at head
  `2154b775a505f86ae25568e0fa156dda769faee9` ("deepseek: inherited-code
  audit 1 — transaction parsing and interpretation"). That commit adds
  exactly one file (the report, 168 lines); it changes no code.
- **Code checked on:** current `main`, `origin/main` at
  `b58b89e8602952a6d14e977a41249c7ef040f203`. The report's parent is
  `704abf771a`; `main` has since advanced. Every `src/omnicore` file the
  report cites (`omnicore.cpp`, `tx.cpp`, `tx.h`, `dex.h`, `dex.cpp`,
  `script.cpp`, `parsing.cpp`, `rules.cpp`, `sto.h`, `sp.cpp`,
  `convert.cpp`, `rpctxobject.cpp`, `parse_string.cpp`,
  `uint256_extensions.h`) is byte-identical between the PR branch and
  `origin/main` (verified: `git diff origin/main HEAD -- <those files>`
  is empty). The only `src/omnicore` differences are two test files to
  which `main` added SendToMany cases after the audit's base
  (`test/overflow_guards_tests.cpp`, `test/parsing_c_tests.cpp`); both
  reinforce, and do not change, any mark below. All `file:line`
  citations below are therefore valid on both the PR head and current
  `main`.
- **Method:** static inspection only, the same limitation the report
  declares. No C++ build, unit suite, fuzz target, or functional test
  was executed in this job (no autotools/`omnicored` toolchain in this
  sandbox). Nothing below claims a test pass. Where a mark depends on
  dynamic behaviour, it is listed under "What remains unverified".
- **This pack reports only.** It fixes no defect and does not modify
  PR #572's branch. It is stacked on that branch so the report and its
  verification can be read together.

## Verdict-ready summary — read this first

**No new live consensus defect was found by the audit, and none was
found by this verification.** The audit's central conclusion (its
Summary section) stands.

The one real, live defect in the set, stated plainly:

> **Finding 2 is a real defect, and it is consensus-pinned, not a bug
> anyone may simply fix.** A Type 20 TradeOffer can carry
> `amount_desired` and/or `min_fee` above `INT64_MAX`; on mainnet today
> those values wrap to negative `int64_t` values and are stored in the
> resulting DEx sell offer, and such offers are valid consensus
> history. Rejecting them on mainnet without the already-coded
> `FEATURE_AMOUNTBOUNDS` activation would break v0.12.0.1 consensus
> compatibility (AGENTS.md ground rule 1). Its real severity is
> therefore: **documented known hazard, live on mainnet and regtest,
> already rejected on testnet and signet, awaiting a deliberate
> maintainer activation decision — not a new finding, and not an
> emergency.** The report's claim that `FEATURE_AMOUNTBOUNDS` sits at
> `NEVER_ACTIVATED_BLOCK` "on every network" is **wrong** (testnet and
> signet activate it at block 0), so the report must not be signed
> verbatim on that point.

Second in importance:

> **Finding 1 is a real code defect at latent severity.** The Class A
> length guard (`size() < 18`) does not enforce the 19-byte copy it
> protects. No output type that can reach the copy today produces a
> short enough push, so there is no known trigger; the defect is a
> guard/copy-size mismatch that a future script template could expose
> as a heap over-read feeding consensus parsing. The report's severity
> (latent/hardening) and its suggested one-line tightening are both
> correct. That fix was **not** applied in this job (report-only).

Everything else in the report is either correct at trivial/latent
severity or correct in conclusion with a wrong step in its reasoning,
itemised below. Three of the report's supporting claims are wrong in
ways a signer must know about:

1. The `FEATURE_AMOUNTBOUNDS` network scope (above).
2. The non-fungible range corner it cites (`start=0`) never reaches the
   arithmetic it claims catches it — the conclusion (SAFE) still holds
   for a different reason.
3. The blanket "`rounduint64` / `DivideAndRoundUp` … clamped to
   `max_int64`" clearance is false as written: `ConvertTo64` only
   asserts, it does not clamp. Two named callers do clamp explicitly;
   the rest of that bullet is unproven (not shown exploitable either).

**Sign-off recommendation:** the report is signable as a substantially
correct audit once the corrections in this pack are attached to it.
Do not sign the three wrong claims above, and do not treat the
"no-defect" list as stronger than the per-bullet marks in §3 give it.

---

## 1. Finding-by-finding verification (report findings 1–6)

| # | Report claim (short) | Mark | Real severity |
|---|---|---|---|
| 1 | Class A `memcpy` over-read; guard `size()<18` vs 19-byte copy | **CONFIRMED** (reachability list corrected, §1.1) | latent / hardening, as reported |
| 2 | TradeOffer `amount_desired`/`min_fee` wrap to negative `int64_t` | **CONFIRMED** defect; **WRONG** network scope | live, documented, consensus-pinned on mainnet/regtest; already rejected on testnet/signet |
| 3 | STO transfer-fee mixed int64/uint64 multiply | **CONFIRMED** (RPC-copy detail corrected, §1.3) | latent / hardening, as reported |
| 4 | `interpret_Alert` overrun check is dead code | **CONFIRMED** | latent / non-issue, as reported |
| 5 | `interpret_SendToOwners` debug-log version comparison wrong | **CONFIRMED** | trivial (debug output only), as reported |
| 6 | `tx.h` SendToMany note stale after the saturation fix | **CONFIRMED** | docs-only, as reported |

No numbered finding is wholly WRONG and none is UNVERIFIABLE as a code
claim. Two findings (2 and, in one detail, 1 and 3) carry wrong
supporting statements that are corrected below without changing the
finding itself.

### 1.1 Finding 1 — Class A memcpy over-read: CONFIRMED, latent

The three cited lines say exactly what the report says:

- `src/omnicore/omnicore.cpp:1047` — `if (script_data[k].size() < 18) continue;`
- `src/omnicore/omnicore.cpp:1048` — the peek `substr(2,16)` the guard was sized for.
- `src/omnicore/omnicore.cpp:1052` — `strScriptData = script_data[k].substr(2*1, 2*PACKET_SIZE_CLASS_A);`
  with `PACKET_SIZE_CLASS_A` = 19 (`src/omnicore/parsing.h:20`).
- `src/omnicore/omnicore.cpp:1116-1117` — `packet_size = PACKET_SIZE_CLASS_A;`
  then `memcpy(single_pkt, &ParseHex(strScriptData)[0], packet_size);`
  with no check on the decoded vector's actual size. `ParseHex`
  (`src/util/strencodings.cpp:82-97`) returns one byte per two hex
  characters, so a hex string of length in `[18, 40)` yields 8–18 bytes
  after the `substr(2, 38)`, and the 19-byte `memcpy` reads up to 11
  bytes past the temporary vector. The write target `single_pkt`
  (`omnicore.cpp:1002`, `MAX_PACKETS * PACKET_SIZE` bytes) cannot
  overflow. All as reported.

Reachability: the report rates this latent because every template
surviving the DATA POPULATION filter (`omnicore.cpp:1008-1034`)
produces pushes of at least 20 bytes. The conclusion holds, but the
report's template list is over-broad and must be corrected before
signing: bare `PUBKEY` and bare `MULTISIG` pushes never enter
`script_data` here. `PUBKEY` is excluded by `IsAllowedOutputType`
(`omnicore.cpp:1013` calling `src/omnicore/rules.cpp:579-612`, which
allows PUBKEYHASH, SCRIPTHASH, MULTISIG, NULL_DATA, both witness
types, and QSB_BARE — not PUBKEY), and a bare multisig yields no
single destination from `ExtractOmniDestination`
(`src/omnicore/script.cpp:534-548`, delegating to Core
`ExtractDestination`), so it is skipped at `omnicore.cpp:1017`.
`NULL_DATA` likewise yields no destination. The pushes that actually
survive are P2PKH and P2SH hashes (20 bytes) and witness programs
(20 or 32 bytes, `script.cpp:69-83`), plus the empty placeholder
stored for `QSB_BARE` at `omnicore.cpp:1022-1023`, which the
`size() < 18` guard skips. A 20-byte push is 40 hex characters —
exactly enough for the copy, with zero slack. The latent grading is
confirmed and, with the corrected list, rests on a tighter basis than
the report states: the smallest surviving push sits exactly on the
copy's boundary, so any future allowed type with a shorter first push
breaks it.

Lineage as reported checks out: the `memcpy`/`substr` are inherited
(`976f6b2040` exists with the cited subject), and the incomplete
`size() < 18` guard arrived in `df9e252a7c` ("qsb: fix #93 …
Class A OOB guard …"), verified by `git show`.

Severity check: latent/hardening is the right grade. This is not a
live consensus defect — no reachable input triggers it today — and the
report does not overclaim one. If triggered, the over-read bytes would
land inside `single_pkt` and be interpreted, so the failure mode would
be worse than a clean crash; that strengthens, and does not change,
the case for the report's suggested `>= 2*(1 + PACKET_SIZE_CLASS_A)`
guard tightening in a follow-up change.

### 1.2 Finding 2 — TradeOffer amount wrap: CONFIRMED defect, WRONG network scope

The defect chain verifies link by link:

- `src/omnicore/tx.cpp:453-460` parses `amount_desired` (`pkt[16..23]`)
  and `min_fee` (`pkt[25..32]`) into `uint64_t` members
  (`src/omnicore/tx.h:121,123`) with no range check. The report's
  triggering input (Type 20 payload bytes 16..23 and/or 25..32 set to
  `ff…ff`) matches this layout.
- `src/omnicore/tx.cpp:2075-2078` range-checks the same transaction's
  `nValue` against `MAX_INT_8_BYTES` (defined
  `src/omnicore/omnicore.h:42`) — the asymmetry the report notes is
  real.
- The only other check is gated: `tx.cpp:2087-2094` rejects oversized
  `amount_desired`/`min_fee` for offer creations/updates only when
  `IsFeatureActivated(FEATURE_AMOUNTBOUNDS, block)`.
- Unchecked, the values pass to `DEx_offerCreate`/`DEx_offerUpdate`
  (`tx.cpp:2115,2117,2151,2155`), whose parameters are `int64_t`
  (`src/omnicore/dex.h:227,229`), so values above `INT64_MAX` convert
  to negative. `DEx_offerCreate` (`src/omnicore/dex.cpp:190-260`)
  rejects `amountDesired == 0` (`dex.cpp:199-201`) but has no
  negativity check; a negative value is stored via the `CMPOffer`
  constructor at `dex.cpp:253-254` when `amountOffered > 0`, and the
  call returns success. The citation `dex.h:65,73` in the report points
  at constructor initialiser lines; the signed stores themselves are
  the members `BTC_desired_original` and `min_fee` at `dex.h:40-41`
  (constructor parameters at `dex.h:62-65`, transaction-copy
  constructor at `dex.h:71-75`). Minor citation imprecision, correct
  substance.
- The hazard is documented in-tree at `tx.h:68-75` and the pinning
  suites exist: `src/omnicore/test/amount_boundaries_tests.cpp` and
  `src/omnicore/test/overflow_guards_tests.cpp`.

The WRONG part: the report (finding 2 text, "Commands run" table row
for the `FEATURE_AMOUNTBOUNDS` grep, and Summary) states the
activation block is `NEVER_ACTIVATED_BLOCK` on mainnet, testnet, and
regtest / "on every network", citing `rules.cpp:450` and `:281`. On
current `main` all four assignments read, in file order:

| Network | Assignment | Effect via `rules.cpp:924` |
|---|---|---|
| mainnet | `rules.cpp:281` = `NEVER_ACTIVATED_BLOCK` | never active |
| testnet | `rules.cpp:338` = `0` | active from block 0 |
| signet | `rules.cpp:395` = `0` | active from block 0 |
| regtest | `rules.cpp:450` = `NEVER_ACTIVATED_BLOCK` | never active unless a feature activation sets it |

`src/omnicore/rules.cpp:914-915,924` shows `FEATURE_AMOUNTBOUNDS`
reads `AMOUNTBOUNDS_FEATURE_BLOCK` and is active iff the block is not
`NEVER_ACTIVATED_BLOCK` and the transaction block is at or above it.
So on testnet and signet the oversized-TradeOffer rejection at
`tx.cpp:2087-2094` already fires: the defect is **not** live there.
The report read only the mainnet and regtest constructors and
generalised. This error propagates into its severity line ("live
defect") without network qualification; the corrected severity is in
the summary of this pack. The error does not affect the mainnet
conclusion, which is the consensus-critical one.

The "hunt the class" rider — that this is the only remaining unchecked
inherited 8-byte amount reaching a signed store — was re-enumerated
independently. Every 8-byte `memcpy` in the inherited `interpret_*`
surface (`tx.cpp` lines 298, 324, 373, 375, 415, 450, 453, 455, 484,
504, 509, 532, 537, 631, 692, 696, 908, 939, 1319, 1321, excluding the
wave PEG reads at 812–1021 which the report excludes by scope) targets
exactly the fields the report lists: `nValue`/`nNewValue`,
`desired_value`, `amount_desired`, `min_fee`,
`nonfungible_token_start/end`, `deadline`, and the SendToMany
per-entry `valueN`. Each is accounted for in §3. Two further `nValue`
reads (`tx.cpp:1139`, `:1205`, Freeze/Unfreeze types 185/186) were
excluded by the report as freezing paths; their `logicMath` handlers
(`tx.cpp:3168-3293`) never use `nValue` at all, so their exclusion
does not weaken the rider (see observation O4). Within its stated
scope, the rider is CONFIRMED.

### 1.3 Finding 3 — STO transfer-fee multiply: CONFIRMED, latent

`src/omnicore/tx.cpp:1736` reads `int64_t transferFee = feePerOwner * numberOfReceivers;`
exactly as cited. `numberOfReceivers` is `uint64_t` (`tx.cpp:1725`,
from `receiversSet.size()`), `feePerOwner` is `int64_t` 1 (V0) or 1000
(V1) from `src/omnicore/sto.h:18-19` via `tx.cpp:1735`. Usual
arithmetic conversions compute the product in `uint64_t` and narrow it
to `int64_t`, so a receiver count above `INT64_MAX / 1000` wraps —
and, as the report says, no chain can hold that many distinct holders.
Latent grade confirmed.

One detail needs correcting: the report calls the RPC preview at
`src/omnicore/rpctxobject.cpp:678-680` "the same mixed-width
multiply". There, both `stoFee` and `numRecipients` are `uint64_t`
(`rpctxobject.cpp:675`), so the product wraps only at 2^64 and never
narrows to a signed type; it cannot go negative. The RPC copy is a
display-only analogue at strictly lower risk than the consensus copy.
The report's parenthetical direction ("display-only") is right; the
"same multiply" characterisation is not.

### 1.4 Finding 4 — `interpret_Alert` dead overrun check: CONFIRMED, non-issue

`src/omnicore/tx.cpp:1380` rejects `pkt_size < 11`;
`tx.cpp:1389` fixes `p` at `pkt + 10`; `isOverrun`
(`tx.cpp:109-113`) returns `(p - &pkt) > pkt_size`, i.e. `10 >
pkt_size`, which is always false given the guard. The check at
`tx.cpp:1399-1402` therefore can never fire. It also sits *after* the
`std::string spstr(p)` read and the bounded `memcpy` at
`tx.cpp:1390-1391`, so even if it could fire it would guard nothing —
a point the report's "dead code" label covers but does not spell out.

The `spstr(p)` read itself is safe for the reason the report gives:
`CMPTransaction::Set` NUL-pads the packet buffer past `pkt_size`
(`src/omnicore/tx.h:442`, `memset(pkt + pkt_size, 0, sizeof(pkt) -
pkt_size)`), and the default initialiser zero-fills the whole buffer
(`tx.h:358-359`). `pkt` is a fixed member array
(`tx.h:42`, `1 + MAX_PACKETS * PACKET_SIZE` bytes) written only
through that `Set` path, so the C-string read always terminates
inside the array. Non-issue grade confirmed.

### 1.5 Finding 5 — SendToOwners debug-log version comparison: CONFIRMED, trivial

`src/omnicore/tx.cpp:327` parses `distribution_property` when
`version > MP_TX_PKT_V0` (0), but `tx.cpp:335` logs it only when
`version > MP_TX_PKT_V1` (1); constants at
`src/omnicore/omnicore.h:48-49`. Version-1 transactions parse the
field without ever logging it. The block is gated on the debug flags
at `tx.cpp:332`, and the parsed value is used correctly later
(`tx.cpp:1703-1708`, `tx.cpp:1723`). Trivial, diagnostics-only, as
reported.

### 1.6 Finding 6 — stale `tx.h` SendToMany note: CONFIRMED, docs-only

`src/omnicore/tx.h:76-82` still describes SendToMany per-output
amounts as not individually range-checked with a modulo-2^64 wrapping
total. Current code contradicts every clause: `tx.cpp:419-426`
saturates the accumulated `nValue` above `MAX_INT_8_BYTES` instead of
wrapping; `tx.cpp:1978` range-checks the total; `tx.cpp:2009-2017`
rejects any zero or above-max entry and any overflowing total,
unconditionally (not behind `FEATURE_AMOUNTBOUNDS`). Commit order
verifies as reported: the note is from `9e1bc862f4` (2026-12-11) and
the saturation/validation change is `3403aa2906` (2026-12-12, "…
unconditionally validate SendToMany per-entry amounts and prevent
wraparound"), which did not update the note. Since the audit's base,
`main` has added two more pinning cases
(`sendtomany_multi_entry_exact_max_valid` in
`test/overflow_guards_tests.cpp`, `sendtomany_total_overflow_no_wrap`
in `test/parsing_c_tests.cpp`), reinforcing that the behaviour the
note calls a live hazard no longer exists. The note's tail claim
("unreachable on mainnet … live on testnet/regtest") is stale in the
other direction too: the *hazard* is gone everywhere;
`MSC_SEND_TO_MANY_BLOCK` merely gates whether the transaction type is
permitted at all (`rules.cpp:270` mainnet never, `:327` testnet 0,
`:384` signet 0, `:439` regtest 0). Docs-only grade confirmed; no
code defect.

## 2. Severity audit (report grades vs verified grades)

The report distinguishes "live" from "latent/hardening" and does not
inflate off-chain or debug-only issues into consensus defects:

- Its only "live" item (finding 2) is genuinely consensus-visible on
  mainnet: it changes stored state (offer contents) and its fix is
  correctly recognised as consensus-gated. The missing network
  qualification (§1.2) is the one severity error.
- Findings 5 (debug log) and 6 (comment) are correctly graded trivial
  and docs-only; neither can affect parsing, validation, or state.
- The RPC fee preview inside finding 3 is correctly kept off the
  consensus ledger (with the arithmetic correction in §1.3).
- `parse_string.cpp` `StrToInt64` is correctly placed outside the
  consensus interpret path: it returns `int64_t`, maps lexical failure
  to 0 (`src/omnicore/parse_string.cpp:12-64`), and is reached from
  RPC/payload-building, never from `interpret_*`. Its suite
  (`test/strtoint64_tests.cpp`) exists. No severity dispute.

With the finding-2 network correction attached, no severity grade in
the report needs regrading.

## 3. "No-defect / false-positive triage" bullets — verification

These bullets are claims too, and a signer relies on them as coverage
evidence. Each was re-read.

| Bullet (short) | Mark | Evidence / correction |
|---|---|---|
| `nValue`/`nNewValue` range-checked everywhere listed | **CONFIRMED** | Checks present at the cited lines: `tx.cpp:1642` (SimpleSend), `:1693` (SendToOwners), `:2195` (AcceptOfferBTC), `:2448` (CreatePropertyFixed), `:2526` (CreatePropertyVariable), `:2807` (GrantTokens, plus total-supply guard `:2849`), `:2920` (RevokeTokens), `:2252`/`:2333` (MetaDEx via `nNewValue`). The report omits the SendToMany total check at `:1978`, which only strengthens the bullet. |
| `desired_value` (MetaDEx) checked | **CONFIRMED** | `tx.cpp:2257` and `:2338`, each paired with the `nNewValue` check above. |
| Non-fungible start/end checked; `(end-start)+1` corner caught | **Conclusion CONFIRMED, reasoning WRONG** | Checks at `tx.cpp:1898,1903` (and the duplicate pair `:3461,3466` the report does not cite). But the cited corner `start=0, end=INT64_MAX` never reaches the subtraction at `:1913`: `start=0` is rejected at `:1898`. The largest reachable range (`start=1`, `end=INT64_MAX`) yields exactly `INT64_MAX`, which does not wrap, so the `amount <= 0` check at `:1914-1917` is not what saves the corner. SAFE holds — because both endpoints are individually capped and `start >= 1` is enforced. |
| `deadline` wraps negative and is rejected "in the past" | **CONFIRMED** | `tx.cpp:2546`: `!deadline \|\| (int64_t) deadline < blockTime` rejects. |
| SendToMany wraparound fixed by the wave | **CONFIRMED** | §1.6 evidence; plus the two cases added on `main` since the audit base. |
| Class B deobfuscation OOB — SAFE | **CONFIRMED for every reachable input; grading overstated** | `omnicore.cpp:1212-1249` verified: entries come from `ExtractDestinations`-validated MULTISIG scripts, so each push is a 33–65-byte pubkey (`script.cpp:227` enforces that range in `SafeSolver`'s template), `substr(2,62)` (`omnicore.cpp:1217`) always yields 31 bytes, the XOR loop (`:1218-1220`) is bounded by `packet.size()` against a 32-byte hash, `nPackets` is clamped to `MAX_PACKETS` (`:1200-1202`), and `PrepareObfuscatedHashes` clamps `hashCount` (`parsing.cpp:120`). But the 31-byte `memcpy` at `omnicore.cpp:1221` has no explicit decoded-length check: its safety is implied by the script template in exactly the way finding 1's is. Calling one "SAFE" and the other a latent defect is an inconsistent standard (see O1). |
| Class C payload concatenation — SAFE | **CONFIRMED** | `omnicore.cpp:1293-1310`: `payload_size` clamped to remaining capacity at `:1298-1299`, copy only when positive (`:1302-1305`), loop breaks at full size (`:1306-1308`). `&vch[0]` at `:1303` is reached only with `payload_size > 0`. |
| String-field parsers (CreateProperty*) — SAFE | **CONFIRMED** | `tx.cpp:612-620`, `:670-678`, `:756-764`: `memchr` bounded by `pkt_end`, missing NUL rejects; fixed-width reads gated by `isOverrun(p + 8)` (`:621`) / `isOverrun(p + 22)` (`:679`) before the `memcpy`s; field copies clamped by `std::min(…, sizeof(field)-1)`. CreatePropertyManaged performs no fixed read after the fifth string and its trailing `isOverrun(p)` (`:783`) cannot see `p` past `pkt_end`. |
| `isOverrun` idiom correct | **CONFIRMED** | `tx.cpp:109-113` returns `pos > pkt_size`; `isOverrun(p + N)` is false iff `N` bytes remain at `p`. |
| Sender-selection divergence — no defect | **CONFIRMED as to the inherited part; WRONG as a description of current Class C** | Class A/B "largest input by sum" is at `omnicore.cpp:891-927`, as reported. But Class C is not simply "first vin" on current `main`: when `QSB_BARE` inputs are allowed, a single QSB input overrides the first-vin choice and two-or-more QSB inputs, or a QSB input positioned before the last output, fail closed (`omnicore.cpp:936-961`, returns -111/-112). QSB was excluded from the audit's scope, but the bullet describes shared Class C plumbing as it stands today and a signer should not take "first vin" as the whole rule. Both cited suites exist (`test/sender_bycontribution_tests.cpp`, `test/sender_firstin_tests.cpp`). No defect is alleged or found here. |
| Reference-selection edge cases — no defect | **CONFIRMED as to no-defect; description incomplete** | The Class B/C algorithm (`omnicore.cpp:1132-1163`) is not unconditionally "highest vout, skip Exodus": with exactly one non-Exodus candidate that candidate wins (`:1137-1140`); with several, the fishing loop first skips one output back to the sender as change (`:1153-1155`) and only then lets the last candidate win (`:1157`). Class A seqnum-then-amount matching (`:1064-1106`), the empty-reference send-to-self rule (`tx.cpp:303-305`), and the Class A BTC-payment fallback (`omnicore.cpp:1111-1124`) all read as the report describes. Deterministic in all branches; no defect. |
| `GetEncodingClass` fast search — SAFE | **CONFIRMED** | `omnicore.cpp:738-764`: exact-hex Exodus P2PKH match or (from block 395000) an `omni` substring gates close examination; `isNonMainNet()` forces examination (`:760-762`), which is what makes the different testnet crowdsale address harmless. `ExodusCrowdsaleAddress` does return `ExodusAddress()` on mainnet (`omnicore.cpp:1922-1934`). The fast path can only skip transactions carrying neither marker, which close examination (`:766-822`) would classify `NO_MARKER` anyway. |
| Trailing-string reads NUL-safe (Alert, GrantTokens, NonFungibleData) | **CONFIRMED** | Same buffer invariant as §1.4 (`tx.h:358-359,442`); reads at `tx.cpp:1390` (Alert), `:913-915` (GrantTokens, from `pkt+16` with `pkt_size >= 16` enforced at `:903`), `:1325-1327` (NonFungibleData, `pkt + 25` with `pkt_size >= 25` enforced at `:1314`) all start inside the padded array and copy with a `std::min` bound. |
| `rounduint64` / `DivideAndRoundUp` / `calculateFundraiser` / `GetMissedIssuerBonus` — "256-bit math, clamped to max_int64" | **WRONG as a blanket claim; remainder UNVERIFIABLE** | `ConvertTo64` does not clamp: it asserts `number <= max_int64` and returns the low 64 bits (`src/omnicore/uint256_extensions.h:56-60`); with assertions compiled out it truncates. `rounduint64` is not 256-bit math at all (`src/omnicore/convert.cpp:9-12`, `roundl(fabsl(ld))` cast to `uint64_t`, unclamped). The two `sp.cpp` functions do clamp explicitly before converting — `GetMissedIssuerBonus` at `sp.cpp:231-233`, `calculateFundraiser` at `sp.cpp:314-335` — so those two clearances hold. For the other `ConvertTo64` call sites reached from the audited handlers (`dex.cpp:181,490`, `mdex.cpp:212,229,403`, `sto.cpp:82`) the report shows no per-caller bound proof, and this verification did not re-derive one; their clearance is **unverified**, not refuted. The cited suites exist (`test/rounduint64_tests.cpp`, `test/uint256_extensions_tests.cpp`). |

Net effect on the report's coverage claim: its examined-and-cleared
list is accurate with the three qualifications above (non-fungible
reasoning, Class B grading standard, 256-bit clamp blanket) and two
descriptive incompletenesses (Class C sender, reference fishing).
None of the five hides a defect this verification could find; the
256-bit bullet is the only one whose *clearance itself* should be
treated as open.

## 4. Lineage and coverage statements — spot verification

- The commits the report's lineage table and findings rely on exist
  with the cited subjects and dates: `976f6b2040` (2019 import),
  `ea9038608c` (SendToMany), `9e1bc862f4` (2026-12-11 tx.h audit note),
  `afca8c01b3` (FEATURE_AMOUNTBOUNDS gate), `3403aa2906` (2026-12-12
  SendToMany saturation), `df9e252a7c` (2026-12-12 Class A guard).
  Verified with `git log`/`git show`; no lineage misattribution was
  found in the passages the findings depend on.
- The report's "Commands run" table is accurate except for the
  `FEATURE_AMOUNTBOUNDS` grep row corrected in §1.2 (it reports
  `NEVER_ACTIVATED_BLOCK` for testnet, where the value is 0).
- The honest-coverage self-assessment (static only; no build, tests,
  or fuzz run; PEG/QSB/NFT/freezing/delegate wave paths excluded) is
  consistent with the report's contents. This verification inherited
  the same static-only limitation and does not close it; see §6.
- The report's stated target head (`704abf771a`, its parent) vs the
  branch head pinned for this pack (`2154b775a5…`, the report commit
  itself) differ only by the report file. No code difference is
  hidden by that gap.

## 5. Observations the audit missed (separate from the verification above)

These surfaced during re-reading. They are not itemised against any
report finding, none is graded a live defect, and none was fixed in
this job.

- **O1 — Class B shares finding 1's shape and should share its
  grade.** The 31-byte `memcpy` at `src/omnicore/omnicore.cpp:1221`
  (`memcpy(&packets[mdata_count], &packet[0], PACKET_SIZE)`) trusts
  `packet.size() == 31` purely because validated multisig pubkey
  pushes are 33–65 bytes — the same template-implied guarantee the
  report calls a latent defect in Class A. `&packet[0]` on a
  hypothetically empty vector would additionally be undefined before
  the copy. A uniform hardening rule falls out of finding 1: every
  fixed-size `memcpy` from a `ParseHex` result should check the
  decoded length, not inherit it from a script template. Class C
  (`omnicore.cpp:1303`) already bounds its copy by the decoded size.

- **O2 — The legacy DEx double-precision path is still live code and
  was invisible in the report's "256-bit math" framing.** When an
  offer exceeds the seller's available balance (and
  `FEATURE_DEXMATH` has not already rejected it at
  `src/omnicore/dex.cpp:222-228`), `DEx_offerCreate` re-prices through
  `legacy::calculateDesiredBTC` (`dex.cpp:240`), which computes in
  `double` and rounds via the unclamped `rounduint64`
  (`dex.cpp:147-160`). Amounts above 2^53 lose integer precision in
  that computation. This is inherited, consensus-pinned behaviour for
  the blocks where it applies, and this observation makes no claim
  that it is exploitable or wrong — only that a future audit of DEx
  amount math must include it alongside the `arith_uint256` paths,
  and that finding 2's negative `amountDesired` can flow into it
  (via `static_cast<uint64_t>` at `dex.cpp:150`). Impact unverified;
  see §6.

- **O3 — Shared Class C plumbing has wave behaviour the inherited
  audit's summary sentences omit.** Beyond the sender override in §3,
  any future re-audit of "inherited" Class C handling should treat
  the QSB sender rule (`omnicore.cpp:936-961`) and the `QSB_BARE`
  placeholder in DATA POPULATION (`omnicore.cpp:1020-1026`) as part
  of the surface, because inherited code downstream (sender,
  reference, reference-fishing) consumes their outputs. The
  inherited/wave split is clean at the function level but not at the
  data-flow level.

- **O4 — Freeze/Unfreeze parse an 8-byte amount that nothing
  checks or uses.** `interpret_FreezeTokens` (`tx.cpp:1139`) and
  `interpret_UnfreezeTokens` (`tx.cpp:1205`) read `nValue` from
  `pkt[8..15]`; `logicMath_FreezeTokens`/`UnfreezeTokens`
  (`tx.cpp:3168-3293`) never reference it. It reaches no signed
  store, so finding 2's rider survives (§1.2), but a payload field
  that is parsed, logged via accessors, and silently ignored by
  validation is exactly the shape the amount-bound class hides in;
  worth an explicit line in any future freeze-path audit (which the
  report excluded as wave code).

- **O5 — Same-function neighbour of finding 3.** At
  `tx.cpp:1754`, the fee-sufficiency comparison computes
  `(int64_t) nValue + transferFee` in signed arithmetic. Overflow
  there needs `nValue` near `INT64_MAX` in a SendToOwners whose
  fee property is the distributed property itself (MSC/TMSC), whose
  issued supplies are far below that bound — the same
  impractical-magnitude class as finding 3, noted here so a fixer
  addressing `:1736` looks one comparison further. The supply bound
  was not proven from chain data in this job; the code-side bound
  (`nValue <= MAX_INT_8_BYTES` at `tx.cpp:1693`, fee per owner at
  most 1000) is what was verified.

## 6. What remains unverified

Stated exactly, so nothing in §§1–3 reads as stronger than it is:

1. **No dynamic evidence exists for any mark.** Neither the audit
   nor this verification built `omnicored`, ran
   `src/test/test_omnicore`, ran the `src/test/fuzz/omni_*` targets,
   or executed a functional/regtest transaction. Marks rest on
   reading the code and the in-tree tests' existence, not on
   observed runs. Closing this needs a host build (autotools line
   per AGENTS.md) running at minimum the amount-boundary, overflow-
   guard, parsing (A/B/C), sender, and rounduint64/uint256 suites.
2. **Finding 1's unreachability is a template argument, not a
   proof over all deserialisable transactions.** It was re-derived
   over `GetOutputType`/`SafeSolver`/`IsAllowedOutputType`/
   `ExtractOmniDestination` as they stand on `main`. A fuzz run over
   `parseTransaction` with arbitrary output scripts is the evidence
   that would settle it; none was run.
3. **Finding 2's on-chain prevalence is unknown.** Nothing here or
   in the report establishes whether any historical mainnet
   TradeOffer actually stored a negative `amount_desired`/`min_fee`,
   which is the fact that would decide how much history a
   `FEATURE_AMOUNTBOUNDS` activation must replay around. That needs
   a chain/state scan, out of scope for static verification.
4. **Per-caller bounds for the non-`sp.cpp` `ConvertTo64` sites**
   (`dex.cpp:181,490`, `mdex.cpp:212,229,403`, `sto.cpp:82`) and the
   practical impact of observation O2's double-precision re-pricing
   are **unverified** — the report's blanket clearance is wrong
   (§3), but no input was constructed that overflows any of them,
   and none is claimed to exist.
5. **Wave surfaces the report excluded remain outside both
   documents' coverage**: PEG types 54/57–62 parsers and handlers,
   QSB sender/destination logic beyond the two touch-points in §3/O3,
   the non-fungible data/grant paths beyond their amount checks, and
   freezing/delegate business logic beyond O4. A signature on this
   pack is not a signature on any of those.

## 7. Recommendation for the signer

- Sign the audit as **substantially correct with the corrections in
  §§1.2, 1.1, 1.3 and §3 attached** (network scope of finding 2;
  reachable-template list of finding 1; RPC arithmetic of finding 3;
  non-fungible reasoning; 256-bit clamp blanket). The six findings'
  identities and grades, and the headline "no new live consensus
  defect", are confirmed.
- Do **not** treat finding 2 as action-ready: its mainnet half is a
  maintainer activation decision (`FEATURE_AMOUNTBOUNDS`), and its
  testnet/signet half is already live. Any fix PR must be
  consensus-gated exactly as `tx.cpp:2087-2094` already anticipates.
- Finding 1 (with O1 as its Class B twin) is the one clean,
  consensus-neutral hardening follow-up: check decoded `ParseHex`
  lengths before the fixed-size copies. It is intentionally **not**
  in this pack's branch beyond this prose.
- Route the §6 items to whoever runs the host build/fuzz pass; in
  particular, a signer wanting more than static assurance on
  finding 1 or the `ConvertTo64` sites should require items 1–2 and
  4 before upgrading those marks.

---

*Verification method in one line: the report at `2154b775a505f86ae25568e0fa156dda769faee9`
was read in full; every cited line was re-read in context on
`origin/main` at `b58b89e8602952a6d14e977a41249c7ef040f203` (byte-identical
for all cited sources); lineages were checked with `git log`/`git show`;
no code was changed and no test was run.*





