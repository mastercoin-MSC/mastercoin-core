# Inherited-code audit, slice 1 — transaction parsing and interpretation

- **Reviewer:** DeepSeek pilot lane (`deepseek-opencode`, `deepseek-v4-pro`; independent pass, no authorship of any code below).
- **Repository:** `mastercoin-MSC/mastercoin-core`, branch `deepseek/20261219-1726-inherited-tx-parsing`.
- **Job:** `20261219-1726-deepseek-inherited-tx-parsing`.
- **Target:** the inherited OmniLayer-era transaction parsing/interpretation layer in `src/omnicore` as it stands on `main`.
- **Method:** static inspection only. No built `omnicored` binary or autotools toolchain is present in this environment, so the C++ unit suites, fuzz targets, and functional tests were **not executed**. Lineage of each reviewed passage was established with `git log` / `git blame` / `git show` so inherited passages are distinguished from the December 2026 revival wave.

## Lineage: what is "inherited" vs. the revival wave

The parsing/interpretation layer is a mix of 2019-era OmniCore import and 2026 revival changes. The inherited base is commit `976f6b2040` ("Omni source/res files", 2019-07-31) plus the intervening dexX7-era revamps (`ea9038608c`, `7564581538`, etc.). The following are **wave changes and were excluded** (their content is covered by existing rereview/docs):

| Change | Commit | Date | Files |
|---|---|---|---|
| `FEATURE_AMOUNTBOUNDS` gate (DEx/STM oversized amounts) | `afca8c01b3` | 2026-12-11 | `tx.cpp`, `rules.cpp` |
| tx.h sign/overflow audit note | `9e1bc862f4` | 2026-12-11 | `tx.h` |
| "Class A OOB guard" (`class_a_count`, `size() < 18`) | `df9e252a7c` | 2026-12-12 | `omnicore.cpp` |
| SendToMany per-entry validate + wraparound saturation | `3403aa2906` | 2026-12-12 | `tx.cpp` |
| parser bounds, null-pDbSpInfo guards, fuzz isolation | `07bd1de540` | 2026-12 | `tx.cpp` etc. |
| height-gate activation/deactivation/alert auth | `cde9e36845` | 2026-12 | `tx.cpp` |
| QSB Class C sender rule / `ExtractOmniDestination` gating | `a77dd23452`, `374d855d66`, … | 2026-12 | `omnicore.cpp`, `script.cpp` |
| PEG types 54/57–62 (parsers + logicMath) | `7e5cd170f1`, … | 2026-12 | `tx.cpp`, `peg.*` |
| Non-fungible, freezing, delegate, NFT-data paths | wave | 2026-12 | `tx.cpp` |

**Inherited (in scope)** are the byte-level packet parsers (`interpret_*` in `tx.cpp`), `GetEncodingClass` / `parseTransaction` Class A/B/C payload extraction and marker handling in `omnicore.cpp`, `GetScriptPushes`/`SafeSolver` in `script.cpp`, `PrepareObfuscatedHashes`/`SwapByteOrder*` in `parsing.cpp`, `ParseHex`/`isOverrun`, and the classic `logicMath_*` amount handling (SimpleSend, SendToOwners, SendAll, TradeOffer, AcceptOfferBTC, MetaDEx, CreateProperty*, CloseCrowdsale, Grant/Revoke, ChangeIssuer).

## Commands run

| Command / check | Output summary |
|---|---|
| `git status`, `git branch --show-current`, `git log --oneline -5` | clean tree on `deepseek/20261219-1726-inherited-tx-parsing`; head `704abf771a` |
| `git log --oneline -15 -- src/omnicore/tx.cpp` | recent wave commits (PEG, QSB, `afca8c01b3` amount-bounds, `3403aa2906` STM wraparound, `07bd1de540` parser bounds) above 2019/2021 inherited base |
| `git log --oneline -15 -- src/omnicore/{omnicore,parsing,parse_string,script}.cpp` | same split; `976f6b2040` (2019) is the inherited import |
| `git blame -L 415,438 src/omnicore/tx.cpp` | STM saturation loop = `3403aa2906` (2026-12-12); surrounding `memcpy` loop = `ea9038608c` (dexX7 2021) |
| `git blame -L 52,83 src/omnicore/tx.h` | sign/overflow note = `9e1bc862f4` (Muse, 2026-12-11) |
| `git show df9e252a7c -- src/omnicore/omnicore.cpp` | "Class A OOB guard" introduced `class_a_count` and `size() < 18`/`size() < 2` skips |
| `git blame -L 1045,1120 src/omnicore/omnicore.cpp` | guard `size() < 18` = `df9e252a7c`; `memcpy(single_pkt,…)` = `976f6b2040` (inherited) |
| `grep MAX_INT_8_BYTES / FEATURE_AMOUNTBOUNDS / NEVER_ACTIVATED_BLOCK rules.{h,cpp}` | `AMOUNTBOUNDS_FEATURE_BLOCK = NEVER_ACTIVATED_BLOCK` on mainnet/testnet/regtest |
| `grep` over `dex.{h,cpp}`, `mdex.{h,cpp}`, `sp.cpp`, `sto.cpp`, `convert.cpp` | amount math uses `arith_uint256` + `DivideAndRoundUp`; `rounduint64` well-tested (`rounduint64_tests.cpp`) |

---

# Coverage statement (honest)

**Examined, in depth:**
- `GetEncodingClass` (fast-search + close examination) and marker handling — `omnicore.cpp:727-822`.
- `parseTransaction` sender identification (Class A/B "largest input by sum" vs Class C "first vin"), Class A data-packet/reference selection, Class B multisig deobfuscation + packet reassembly, Class C OP_RETURN payload concatenation — `omnicore.cpp:856-1324`.
- `GetScriptPushes`, `SafeSolver`, `SolverQSB`, `ExtractOmniDestination` — `script.cpp`.
- `PrepareObfuscatedHashes`, `SwapByteOrder{16,32,64}` — `parsing.cpp`.
- All `interpret_*` byte parsers and the `isOverrun` bounds idiom — `tx.cpp:146-1405`.
- All `logicMath_*` amount handlers and `logicHelper_CrowdsaleParticipation` — `tx.cpp:1415-4105`.
- Downstream amount math reached from those handlers: `sp.cpp` (`calculateFundraiser`, `GetMissedIssuerBonus`), `dex.cpp`/`dex.h` (`DEx_offerCreate/Update`), `mdex.cpp`/`mdex.h`, `sto.cpp`, `convert.cpp`.

**Examined, not in the consensus interpret path (noted, not audited as consensus):**
- `parse_string.cpp` `StrToInt64` — used by RPC/tx-building (`createpayload`), not by `interpret_*`. No consensus hazard; `strtoint64_tests.cpp` covers it.
- `rpc*.cpp` display helpers (`rpctxobject.cpp` STO fee preview).

**Not reached / not executed:**
- No C++ build or test/fuzz/functional run was possible here (no toolchain); all findings are static.
- PEG types 54/57–62 and QSB/NFT/freezing/delegate paths are wave code and were excluded per the job; the shared Class C marker/sender plumbing they sit in *was* examined for its inherited parts.

---

# Findings (risk-ordered)

Severity: **live** (failure path reachable with a concrete input) vs **latent/hardening** (unreachable with current templates, or requires impractical magnitudes). False positives are labelled, not dropped.

## 1. Class A data-packet `memcpy` over-read — length guard does not match the copy size

**Severity: latent / hardening** (I could not construct a reachable trigger; see reachability).

- `src/omnicore/omnicore.cpp:1047` — `if (script_data[k].size() < 18) continue;`
- `src/omnicore/omnicore.cpp:1052` — `strScriptData = script_data[k].substr(2*1, 2*PACKET_SIZE_CLASS_A);`
- `src/omnicore/omnicore.cpp:1116-1117` — `packet_size = PACKET_SIZE_CLASS_A; memcpy(single_pkt, &ParseHex(strScriptData)[0], packet_size);`

The Class A data-packet extractor copies a fixed `PACKET_SIZE_CLASS_A` (19) bytes from `ParseHex(strScriptData)` with no check that `strScriptData` actually decoded to 19 bytes. `strScriptData` is `substr(2, 38)`, which yields a full 19 bytes only when the push's hex string is at least 40 characters; the guard added in `df9e252a7c` ("Class A OOB guard") only enforces `>= 18` hex characters (enough for the peek `substr(2,16)`, but not for the copy). A push whose hex length is in `[18, 40)` therefore passes the peek and reaches a `memcpy` that reads past the end of the temporary `std::vector<unsigned char>` returned by `ParseHex` (a heap over-read of up to 11 bytes; the write target `single_pkt` is a stack buffer and is safe).

**Reachability (honest):** for a push to reach this copy it must come from a standard-recognised output type that also yields a destination (the DATA-POPULATION loop at `omnicore.cpp:1008-1034` only records pushes from outputs where `GetOutputType`/`ExtractOmniDestination` succeed). Every template in `SafeSolver` and Core `ExtractDestination` that survives that filter produces pushes of ≥ 20 bytes (P2PKH 20, SCRIPTHASH 20, PUBKEY 33–65, MULTISIG pubkeys 33–65, witness 20/32), and the empty `OP_0` push (`""`) is skipped by the `size() < 18` guard. I could not find a standard output type carrying a 9–19-byte data push, so I rate this **latent**. The residual risk is real but gated on a future standard-script template producing a short push; the correct fix is to require `script_data[k].size() >= 2*(1 + PACKET_SIZE_CLASS_A)` (i.e. 40) before the copy, or bound the `memcpy` by the decoded length.

**Lineage:** the `memcpy` and `substr(2,38)` are inherited (`976f6b2040`); the `size() < 18` guard is the wave's own fix and is the incomplete part.

## 2. TradeOffer `amount_desired` / `min_fee` uint64→int64 wrap (the inherited instance of the amount class)

**Severity: live defect, consensus-pinned** (documented KNOWN HAZARD, not a new finding — reported for completeness and to bound the "hunt the class" scope).

- `src/omnicore/tx.cpp:453-460` — `amount_desired` and `min_fee` are parsed into `uint64_t` with no range check.
- `src/omnicore/tx.cpp:2115,2151` — passed to `DEx_offerCreate`/`DEx_offerUpdate`.
- `src/omnicore/dex.h:65,73` — stored as `int64_t BTC_desired_original` / `min_fee`.

Values above `INT64_MAX` wrap negative in the implicit `uint64_t → int64_t` conversion and are stored in the resulting sell offer (such offers are valid today). Rejection is gated behind `FEATURE_AMOUNTBOUNDS` (`src/omnicore/tx.cpp:2087-2094`), whose activation block is `NEVER_ACTIVATED_BLOCK` on every network (`src/omnicore/rules.cpp:450`, `:281`). This is the inherited sibling of upstream PR #1340's SendToMany instance (the job notes our main already lacks/absorbed that specific fix), documented in `src/omnicore/tx.h:68-75` and pinned by `src/omnicore/test/amount_boundaries_tests.cpp` / `overflow_guards_tests.cpp`. The `nValue` field of the *same* transaction is range-checked (`tx.cpp:2075`); only `amount_desired`/`min_fee` are not, which is the asymmetry to remember if a consensus-gated fix is ever activated.

**Triggering input:** a Type 20 (TradeOffer) Class C payload with bytes 16..23 and/or 25..32 set to `ff ff ff ff ff ff ff ff`.

**Hunt result:** after enumerating every 8-byte amount field in the inherited `interpret_*`/`logicMath_*` paths, this is the **only** remaining un-checked `uint64_t` amount that reaches a signed `int64_t` store. All others are either range-checked against `MAX_INT_8_BYTES` before any `int64_t` cast (`nValue`/`nNewValue`, `desired_value`, `nonfungible_token_start/end`) or are 256-bit-math-protected (`calculateFundraiser`, `GetMissedIssuerBonus`, `DivideAndRoundUp`). See the "no-defect" list below.

## 3. `logicMath_SendToOwners` transfer-fee multiply in mixed int64/uint64

**Severity: latent / hardening** (requires an impractical number of distinct holders).

- `src/omnicore/tx.cpp:1736` — `int64_t transferFee = feePerOwner * numberOfReceivers;`
- `numberOfReceivers` is `receiversSet.size()` (`uint64_t`, `tx.cpp:1725`); the product is computed in `uint64_t` and narrowed to `int64_t`.
- `feePerOwner` is `1` (V0) or `1000` (V1) (`src/omnicore/sto.h:18-19`).

Overflow/wrap needs `numberOfReceivers > INT64_MAX / 1000`, i.e. more distinct token holders than the chain could ever contain; in practice the receiver set is bounded by supply and history. Latent, not live. The same mixed-width multiply exists in the RPC preview helper `src/omnicore/rpctxobject.cpp:678-680` (display-only).

## 4. `interpret_Alert` overrun check is dead code

**Severity: latent / non-issue** (no overrun is possible; noted for completeness).

- `src/omnicore/tx.cpp:1380` — `if (pkt_size < 11) return false;`
- `src/omnicore/tx.cpp:1389-1391` — `const char* p = 10 + (char*)&pkt; std::string spstr(p); memcpy(alert_text, …, std::min(spstr.length(), sizeof(alert_text)-1));`
- `src/omnicore/tx.cpp:1399` — `if (isOverrun(p)) … return false;`

`p` is a fixed offset (10), so `isOverrun(p)` is `10 > pkt_size`, which is always false given the `pkt_size >= 11` guard above. The actual `std::string spstr(p)` read is safe because the packet buffer is NUL-padded beyond `pkt_size` (`tx.h:442`), and the `memcpy` is bounded. The dead check is inherited and harmless.

## 5. `interpret_SendToOwners` debug-log version comparison is wrong

**Severity: trivial** (debug output only; no consensus impact).

- `src/omnicore/tx.cpp:327` — `distribution_property` is read when `version > MP_TX_PKT_V0`.
- `src/omnicore/tx.cpp:335` — but it is logged only when `version > MP_TX_PKT_V1`.

Inherited; the `distribution_property` value is parsed for every `version > 0` but only printed for `version > 1`. Gated on `msc_debug_packets`, so it affects nothing but diagnostics.

## 6. `tx.h` sign/overflow note is stale for SendToMany (documentation drift)

**Severity: docs-only** (not a code defect).

- `src/omnicore/tx.h:76-82` describes SendToMany per-output amounts as "NOT range-checked individually, and the uint64_t total wraps modulo 2^64".
- Commit `3403aa2906` ("unconditionally validate SendToMany per-entry amounts and prevent wraparound", 2026-12-12) added saturation at `tx.cpp:419-426` and per-entry checks at `tx.cpp:2009-2017`, one day *after* the note was written (`9e1bc862f4`, 2026-12-11). The note was not updated.

---

# No-defect / false-positive triage (examined, cleared)

These are the passages I read looking for a defect and cleared, so the coverage above is not an empty claim.

- **Integer amount class (hunt target).** Enumerated every 8-byte amount field:
  - `nValue`/`nNewValue` — range-checked `MAX_INT_8_BYTES < nValue` before any `int64_t` cast in SimpleSend (`tx.cpp:1642`), SendToOwners (`:1693`), AcceptOfferBTC (`:2195`), CreatePropertyFixed (`:2448`), CreatePropertyVariable (`:2526`), GrantTokens (`:2807`), RevokeTokens (`:2920`), MetaDEx via `nNewValue` (`:2252`, `:2333`). SAFE.
  - `desired_value` (MetaDEx) — checked `:2257`, `:2338`. SAFE.
  - `nonfungible_token_start/end` — checked `:1898/1903`; `(end - start) + 1` wraps negative for the `start=0, end=INT64_MAX` corner and is caught by `amount <= 0` (`:1913-1917`). SAFE.
  - `deadline` — timestamp; >INT64_MAX wraps negative and is rejected "in the past" (`:2546`). SAFE.
  - `amount_desired`/`min_fee` — the single remaining un-checked field (finding 2).
- **SendToMany wraparound** — fixed by the wave (`3403aa2906`), not a live gap; the stale comment is finding 6.
- **Class B deobfuscation OOB.** `omnicore.cpp:1212-1249`: `ParseHex(multisig_script_data[k].substr(2,62))` always yields 31 bytes because every entry is a pubkey push (33–65 bytes) from a `SafeSolver`/`ExtractDestinations`-validated MULTISIG script; the XOR loop is bounded by `packet.size()` (31) against a 32-byte hash, and `memcpy(…, PACKET_SIZE)` is in-bounds. `nPackets` is clamped to `MAX_PACKETS`, and `PrepareObfuscatedHashes` clamps `hashCount` to `MAX_SHA256_OBFUSCATION_TIMES`. SAFE.
- **Class C payload concatenation.** `omnicore.cpp:1292-1310`: `payload_size` is clamped to `MAX_PACKETS * PACKET_SIZE - packet_size` before `memcpy`, and the loop breaks at full size. SAFE.
- **String-field parsers (CreatePropertyFixed/Variable/Managed).** `memchr` is bounded by `pkt_end`; the 5-string loop cannot advance `p` past the buffer; `isOverrun(p + 8)` / `isOverrun(p + 22)` correctly gate the fixed-width reads before `memcpy`. SAFE.
- **`isOverrun` idiom.** `pos > pkt_size` (strict `>`) is the correct bound for "N bytes available at `p`" checks (`isOverrun(p + N)` false iff `p + N <= pkt_size`). SAFE.
- **Sender-selection divergence (Class A/B "largest input by sum" vs Class C "first vin").** Inherited-vs-wave asymmetry at `omnicore.cpp:891-986`; Class C "first vin" is a deliberate wave change (`a77dd23452`). No defect found; the `sender_bycontribution_tests.cpp` / `sender_firstin_tests.cpp` suites pin both behaviours.
- **Reference-selection edge cases.** Class C "highest `vout`, skip `ExodusAddress`" (`omnicore.cpp:1127-1163`) and Class A seqnum→amount-matching fallback (`:1064-1099`) match the AGENTS.md notes; empty-reference "send to self" (`tx.cpp:303-305`) and the Class A "default to BTC payment" fallback (`:1108-1124`) are inherited and deterministic.
- **`GetEncodingClass` fast-search.** The `strClassAB`/`strClassC` hex scan (`omnicore.cpp:738-757`) is a performance gate, not a consensus gate; mainnet `ExodusCrowdsaleAddress(nBlock)` == `ExodusAddress()` (`:1922-1934`) so crowdsale purchases still match `strClassAB`, and testnets bypass the fast path via `isNonMainNet()` (`:760`). SAFE.
- **`interpret_Alert` NUL-terminated read, `interpret_GrantTokens`/`interpret_NonFungibleData` trailing-string reads.** The packet buffer is NUL-padded past `pkt_size` (`tx.h:442`), so `std::string spstr(p)` is always bounded. SAFE.
- **`rounduint64` / `DivideAndRoundUp` / `calculateFundraiser` / `GetMissedIssuerBonus`.** 256-bit math, clamped to `max_int64`; covered by `rounduint64_tests.cpp` / `uint256_extensions_tests.cpp`. SAFE.

---

# Summary

| # | Location | Severity | Class |
|---|---|---|---|
| 1 | `omnicore.cpp:1047,1052,1116-1117` | latent / hardening | Class A `memcpy` over-read (guard `size()<18` vs 19-byte copy) |
| 2 | `tx.cpp:453-460,2115`; `dex.h:65` | live (documented, consensus-pinned) | TradeOffer `amount_desired`/`min_fee` uint64→int64 wrap |
| 3 | `tx.cpp:1736` | latent / hardening | STO fee mixed int64/uint64 multiply |
| 4 | `tx.cpp:1399` | latent / non-issue | `interpret_Alert` dead overrun check |
| 5 | `tx.cpp:335` | trivial | debug-log version comparison wrong |
| 6 | `tx.h:76-82` | docs-only | stale SendToMany note vs `3403aa2906` |

No new **live consensus defect** was found in the inherited parsing/interpretation layer. The one live item (finding 2) is the already-documented and test-pinned TradeOffer amount wrap, deliberately left consensus-compatible until `FEATURE_AMOUNTBOUNDS` is activated. The most useful concrete hardening item is finding 1 (tighten the Class A length guard from 18 to 40 hex chars so the copy-size assumption is enforced rather than implied by the standard-script templates), which is a one-line, non-consensus-changing defensive fix.
