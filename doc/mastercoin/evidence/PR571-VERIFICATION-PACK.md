# Verification pack for PR #571 — inherited-code audit 2 (persistence and state)

- **PR under verification:** #571, branch
  `deepseek/20261219-1727-inherited-persistence`, pinned head
  `c891720ffaf9692873d8defbfde31a3636e9aca3` ("deepseek: inherited-code
  audit 2 — persistence and state"). The PR adds one file:
  `doc/mastercoin/rereview/INHERITED-PERSISTENCE-AUDIT.md` (124 lines). It
  touches no `src/` code.
- **This pack:** branch `muse/20261219-1825-muse-mastercoin-571-verify-pack`,
  stacked directly on the pinned PR head above. Report-only: no defect is
  fixed here and PR #571's branch is not modified.
- **Verifier:** Muse independent pass (job
  `20261219-1825-muse-mastercoin-571-verify-pack`), under the 19 Dec 2026
  re-audit mandate. DeepSeek's findings were treated as leads; every mark
  below is from reading the cited code in context.
- **Code checked against:** `origin/main` at
  `28aaf2a18c152f9be43469ca929e7134a746e6bc`. The PR's merge-base with
  `origin/main` is `704abf771ac3b2dff118adabe42efa794727ff8e`. No cited
  source file changed between that base and current `origin/main`: blob
  hashes are identical at both commits for
  `src/omnicore/persistence.cpp`, `tally.cpp`, `tally.h`, `dex.h`,
  `pending.cpp`, `validationinterface.cpp`, `omnicore.cpp`,
  `consensushash.cpp`, `mdex.cpp`, `mdex.h`, `sp.cpp`, `rpctxobject.cpp`,
  `dbspinfo.h`, `mempool.cpp`, and `src/tinyformat.h` (checked with
  `git rev-parse HEAD:<path>` vs `git rev-parse origin/main:<path>`).
  Line numbers below therefore hold on current `main`, not only on the
  PR base.
- **Method and limits:** static, line-by-line verification plus
  `git log`/`git show` for the version-skew finding. No C++ compiler or
  built `omnicored`/`test_omnicore` binary exists in this sandbox, so
  nothing was reproduced at runtime. Where a claim depends on runtime or
  library behaviour I could not execute, I mark it UNVERIFIABLE and say
  what is missing. Test-suite counts: none run (docs-only job, no
  toolchain); the host runner's build, if any, is outside this pack.

---

## Bottom line (confirmed defects, plainly)

**No critical or high-severity defect verifies. No fund-loss,
double-spend, or consensus break verifies on current `main`.** The
report's overall shape is sound, but three of its detail claims need
correction (listed under "Corrections to the report"), and one severity
is overstated.

The confirmed defects, at their real severity:

1. **Finding 1 — MEDIUM, availability/robustness on the local datadir
   (not a consensus defect, not remotely reachable).** The inherited
   state-file parsers in `src/omnicore/persistence.cpp` convert numeric
   fields with throwing `boost::lexical_cast` and have no handler, so a
   state file whose tokens are the right shape but non-numeric or
   out-of-range makes the node exit at start-up, or terminate during a
   reorg, instead of taking the designed "reindex needed" path. The
   trigger sits in the node's own `MP_persist/` directory: disk
   corruption, a crash during the non-atomic state write (see
   observation O1), a hand edit, or a state file from a build with wider
   types. Recovery is operator action (remove the state files /
   `-startclean`) once the exception path is hit.
2. **Finding 2 — LOW as verified, wallet-local (report said MEDIUM
   LEAD).** The mechanism verifies: a snapshot-reload reorg drops the
   in-memory `PENDING` tallies while `my_pending` keeps its entries, so
   the affected sender's available balance reads high until the pending
   transaction deletes or confirms. The balance that reads high feeds
   wallet/RPC paths on the same node. No consensus effect is verified;
   whether a built node on regtest shows any block-processing effect
   remains UNVERIFIABLE here and needs the targeted reproduction the
   report itself calls for.
3. **Findings 3–7 — LOW hardening or observations, all verifying as
   described in substance.** None spends, creates, or destroys tokens on
   a correctly running node.

## Corrections to the report (detail claims that do not verify)

1. **Finding 1's trigger list is overbroad about truncation.** A file
   that is merely truncated usually fails the token-count checks that
   run before any cast and returns `-1`, which is the graceful path; the
   exception needs a well-formed token count with bad numeric content.
   The report's specific example, `lexical_cast<uint64_t>` throwing on a
   negative token at `persistence.cpp:335`, could not be verified in
   this sandbox (no Boost headers or compiler; the depends tree pins
   Boost 1.77.0 at `depends/packages/boost.mk:2`, but system builds may
   differ) and is marked UNVERIFIABLE below.
2. **Finding 3's impact mechanism is wrong.** `CMPOffer::subaction`
   round-trip loss is real, but `rpctxobject.cpp:401-408` does not read
   the persisted offer after load. It constructs a fresh `CMPOffer` from
   the parsed transaction (`CMPOffer(omniObj)`), so the persisted loss
   has no RPC-display effect through that path at all. The remaining
   effect is smaller than the report states.
3. **Finding 5's "silently" is overstated by one log line.** The dropped
   negative value does log
   `ERROR: insufficient balance` from `update_tally_map`
   (`omnicore.cpp:525`). Nothing reaches the console, the loader still
   returns success, and the hash still validates, so the finding stands;
   only the word "silently" needs softening to "log-only".
4. **Finding 6's narrowing list is incomplete.** The same
   `lexical_cast<unsigned int>` into `uint8_t` narrowing exists at
   `persistence.cpp:432` (MetaDEx `subaction`), which the report does
   not list.

## Finding table

| # | Report claim | Report severity | Verification mark | Severity verdict |
|---|---|---|---|---|
| 1 | Uncaught `bad_lexical_cast` from inherited parsers crashes instead of reindex | Medium, CONFIRMED | **CONFIRMED** in substance; truncation claim narrowed, one example UNVERIFIABLE | Medium stands (local-datadir availability, not consensus, not remote) |
| 2 | `PENDING` tallies lost on snapshot-reload reorg, `my_pending` not reconciled | Medium, LEAD | **CONFIRMED mechanism; end impact UNVERIFIABLE** | **Low** (wallet-local until a regtest repro shows more) |
| 3 | `CMPOffer::subaction` not persisted | Low, CONFIRMED | **CONFIRMED** loss; report's RPC mechanism **WRONG** | Low stands (cosmetic, arguably lower) |
| 4 | State hash built over non-deterministic `unordered_map` order | Low, observation | **CONFIRMED** | Low stands |
| 5 | Negative balance/reserve silently dropped while hash validates | Low, CONFIRMED | **CONFIRMED**, with the log-line correction above | Low stands |
| 6 | Mixed `atoi`/`lexical_cast`, signed/unsigned mismatch, `uint8_t` narrowing | Low, observation | **CONFIRMED**, plus one missed site (`:432`) | Low stands |
| 7 | 6-column balance format forward-incompatible with pre-peg readers | Low, observation | **CONFIRMED** (checked against pre-peg source in git history) | Low stands (expected skew) |
| N1 | Non-finding: `strprintf("%d", int64_t)` is safe via tinyformat | — | **CONFIRMED** (non-finding stands) | — |
| N2 | Non-finding: `-`/`+` map-key split is unambiguous | — | **CONFIRMED** (non-finding stands) | — |
| N3 | Non-finding: height-only reorg watermark test is sound | — | **CONFIRMED** for the `RewindDBsState` path (non-finding stands) | — |

---

## Finding-by-finding evidence

### Finding 1 — CONFIRMED (with two narrowed claims): uncaught `boost::bad_lexical_cast` in the inherited parsers

**What verifies.** All six inherited `input_*` parsers convert numeric
fields with `boost::lexical_cast` and contain no `try`/`catch`:
`input_msc_balances_string` (`persistence.cpp:262-269`),
`input_mp_offers_string` (`:294-300`), `input_mp_accepts_string`
(`:331-338`), `input_globals_state_string` (`:360-362`),
`input_mp_crowdsale_string` (`:380-387`, `:402`), and
`input_mp_mdexorder_string` (`:427-435`). `RestoreInMemoryState` calls
the selected parser at `persistence.cpp:735` with no handler, and
`LoadMostRelevantInMemoryState` (`:782-786`) is where the designed
fallback lives: a `< 0` return prints "Found a state inconsistency,
reindex is needed..." and returns `-1`. An exception never reaches it.
Neither call site guards the call: start-up at `omnicore.cpp:1617`
(`LoadMostRelevantInMemoryState()` inside `mastercore_init`) and reorg
at `validationinterface.cpp:170` (inside `RewindDBsState`). Above those,
the start-up path is caught only by the `AppInit()` handler in
`src/bitcoind.cpp:236-240`, which prints the exception and exits; so
the report's "aborts node start" is right in effect, with the mechanism
being a caught-at-main exit rather than a reparse. On the reorg path
the exception escapes `BeginProcessTx` (`validationinterface.cpp:316`)
into `BlockConnected` (`:433`) and the `CMainSignals` dispatch
(`src/validationinterface.cpp:225`), where I found no handler, so it
terminates the process, which is at least the report's claim. The
contrast the report draws with the new peg parser is exact:
`input_peg_state_string` wraps its casts in `try`/`catch (const
boost::bad_lexical_cast&)` at `persistence.cpp:451-502` and returns
`-1`. Non-numeric or out-of-range tokens (for example the report's
27-digit balance into `lexical_cast<int64_t>` at `:264`) throwing
`bad_lexical_cast` is the documented `lexical_cast` contract.

**What narrows.** First, "truncated" is too broad: each parser checks
token counts before casting (`persistence.cpp:237`, `:254`, `:260`,
`:289`, `:328`, `:357`, `:375`, `:422`), so a file cut short will
commonly return `-1` gracefully, and a missing hash line also fails
closed at `:751`. The exception needs damage that keeps the token
shape but corrupts numeric content (bit-rot or an edit that leaves
digits but pushes a value out of range, a non-digit byte inside a
number, or a wider-typed foreign file). Second, the reported trigger
is not remotely reachable: these bytes come only from the node's own
`MP_persist/` directory under its datadir, written by
`write_state_file` (`persistence.cpp:507-558`). So this is a
local-availability defect, not network-facing DoS.

**UNVERIFIABLE sub-claim.** The report says a negative token read as
`uint64_t` at `persistence.cpp:335` throws. Whether
`lexical_cast<uint64_t>` throws on a leading `-` or wraps depends on
the Boost version and build (`depends/packages/boost.mk:2` pins
1.77.0; `configure.ac:1485` accepts 1.64+). This sandbox has no Boost
headers and no compiler, so I could not run the one-line probe that
settles it. Missing evidence: a compiled probe, or a unit test added
beside `src/omnicore/test/peg_state_tests.cpp`, feeding a negative
`amountOriginal` line through `RestoreInMemoryState`.

**Severity verdict: Medium stands**, as hardening for a known recovery
path that the code already intends (`persistence.cpp:783-785`). It is
not a consensus defect: no valid chain data produces these bytes, and
the worst case is a node that stops instead of reparsing.

### Finding 2 — CONFIRMED mechanism, UNVERIFIABLE impact: `PENDING` dropped by snapshot-reload reorg

**Premises, each CONFIRMED.** `write_msc_balances` writes six tally
types and omits `PENDING` (`persistence.cpp:80-85`, format at
`:96-103`); `TallyType` has `PENDING = 3` between the written types
(`tally.h:8-17`); the reader restores only the six
(`persistence.cpp:271-276`). The balances branch of
`RestoreInMemoryState` clears `mp_tally_map` (`:659`), which destroys
the `PENDING` tallies with everything else, and nothing in the load
path touches `my_pending`, the global pending map (`pending.cpp:24`).
By contrast, `clear_all_state()` clears `my_pending` explicitly at
`omnicore.cpp:1407` (under `LOCK2(cs_tally, cs_pending)` at `:1399`).
The reorg branch that reloads without clearing is real:
`RewindDBsState` reloads and continues in the `else` path when
`best_state_block >= 0 && best_state_block <= nHeight`
(`validationinterface.cpp:168-186`). `PendingCheck`
(`pending.cpp:92-110`), called per block at
`validationinterface.cpp:358`, only deletes pending entries whose
txid left the node's mempool map; it never re-applies tallies. So after
such a reload an entry can sit in `my_pending` with its `PENDING`
tally at zero, and `GetAvailableTokenBalance` returns plain `BALANCE`
(`omnicore.cpp:295-305`; same arithmetic in
`CMPTally::getMoneyAvailable`, `tally.cpp:127-141`). The over-stated
available balance is therefore a direct code consequence, not a
conjecture.

**Bounds the report did not trace, which shrink the blast radius.**
`PendingAdd` is called only from the wallet transaction-construction
RPCs in `rpctx.cpp` (for example `:272`, `:640`, `:733`, `:1358`,
`:1590`) — never on ordinary mempool acceptance. So `my_pending` only
holds transactions this node's own wallet created, and the report's
"at least one pending (mempool) Omni tx" really means a locally
created, still-unconfirmed wallet transaction on a wallet node. The
mempool side confirms no re-add happens:
`AddTransactionToMempool` (`mempool.cpp:195-205`) maintains
address/spent indexes only and never calls `PendingAdd`. When the
pending transaction later confirms or drops, `PendingDelete` credits
the amount back only if a `PENDING` balance still exists
(`pending.cpp:72-75`), and `ProcessTransaction` calls it before
parsing each block transaction (`omnicore.cpp:1802-1808`), so the
lost tally does not later turn into a spurious positive `PENDING`.
The window is also narrow: the fork point must sit at or above the
last persisted block (state persists every 100 blocks, every 10,000
during initial download; `persistence.cpp:616-623`,
`omnicore.h:28-30`), and a reparse-path reorg clears both maps
consistently. At start-up `my_pending` is empty, so the omission is
harmless there.

**Where the high reading is consumed (wallet-local).**
`omni_getbalance`-style reads (`rpc.cpp:182`, `:1272`), the Qt wallet
totals (`omnicore.cpp:652`), and `RequireBalance`'s
pending-aware pre-flight check for RPC-constructed transactions
(`rpcrequirements.cpp:26-29`). The last one means the affected wallet
could construct a second transaction against tokens its own pending
transaction already spends; that second transaction would then fail
the real balance checks when processed, which is a wallet usability
failure on one node. I verified only one block-processing reader of
available balance, the NFT send check at `tx.cpp:1924`, and
`ProcessTransaction` deletes the pending entry for the transaction
being processed before its logic runs (`omnicore.cpp:1802-1808`), so
I could not code-trace a consensus divergence from this finding.

**UNVERIFIABLE remainder.** Whether the high available balance can
change any block-processing outcome (the only route to a consensus
claim) cannot be settled statically here. Missing evidence: a regtest
reproduction with a built `omnicored` — wallet node, one unconfirmed
local Omni send, a shallow reorg whose ancestor is at or above the
persisted watermark, then `omni_getbalance` and a second
RPC-constructed send, observed before and after the reorg.

**Severity verdict: Low** (downgraded from the report's Medium).
The mechanism is confirmed, but as verified it affects balance
*reporting and construction pre-flights on the wallet node that
created the pending transaction*, for the interval between the
reload and that transaction confirming or expiring. It should be
upgraded only if the regtest reproduction shows a block-processing
effect.

### Finding 3 — CONFIRMED loss, WRONG impact mechanism: `CMPOffer::subaction` not persisted

The round-trip loss verifies exactly as reported. `CMPOffer` carries
a `subaction` member (`dex.h:44`) that the transaction constructor
sets from the wire byte (`dex.h:71-75`), but `saveOffer` writes nine
fields without it (`dex.h:78-97`), and the reload constructor used by
`input_mp_offers_string` (`persistence.cpp:307`) fixes `subaction = 0`
(`dex.h:62-69`). The MetaDEx sibling does persist its subaction
(`mdex.cpp:420-433`, especially `:429`; member at `mdex.h:47`).

The report's impact story does not verify. It says
`rpctxobject.cpp:401-408` "re-derives the subaction byte from
`amountOffered` after load". That code, `populateRPCTypeTradeOffer`,
builds `CMPOffer temp_offer(omniObj)` from the parsed
`CMPTransaction` at `rpctxobject.cpp:397-401` and normalizes that
fresh object's subaction for display at `:406-408`. It never reads the
persisted `my_offers` entry, so the persisted loss is not what that
code compensates for. I checked every consumer of persisted offers:
the only `getSubaction()` caller in the tree is
`rpctxobject.cpp:401`; the other `my_offers`/`DEx_getOffer` readers
(`dex.cpp:41-107`, `dex.cpp:330-392`, `consensushash.cpp:207-218`,
`rpc.cpp:2270-2286`, `rpcrequirements.cpp:206-218`, `rpctx.cpp:784`)
use amounts, property, timelimit, and fee, not subaction. Subaction
drives consensus only from the incoming transaction itself (`tx.cpp:457`,
`:2089-2149`), before any persistence. So actual behaviour: the field
is lost on disk and nothing observable reads the lost copy. Low,
cosmetic, stands — and is closer to "no current effect" than the
report's "RPC display only".

### Finding 4 — CONFIRMED: balances state hash over `unordered_map` iteration order

`mp_tally_map` is `std::unordered_map<std::string, CMPTally>`
(`omnicore.h:215`). `write_msc_balances` iterates it directly
(`persistence.cpp:70-71`) and feeds each line to the hasher in that
order (`:108`), so the file bytes and the trailing `!hash` depend on
the STL's unspecified iteration order. Inside one address, properties
are ordered (`CMPTally` holds a `std::map<uint32_t, BalanceRecord>`,
`tally.h:29`), so only the address order varies. The file is
self-consistent: the reader rehashes lines in file order and compares
at `persistence.cpp:730-755`, so integrity checking works, exactly as
the report says. The contrast with `GetConsensusHash` also verifies:
it copies into a sorted `std::map` before hashing
(`consensushash.cpp:187-202`). The other inherited writers iterate
ordered maps (`my_offers`/`my_accepts` are `std::map`, `dex.h:210-211`;
`my_crowds` is `std::map`, `sp.h:69`), which makes balances the odd
one out. Low observation stands; it matters only if `MP_persist`
files are ever diffed or shared across heterogeneous builds.

### Finding 5 — CONFIRMED (one word corrected): negative balance/reserve dropped on load, hash still validates

The chain verifies. `input_msc_balances_string` applies each non-zero
field through `update_tally_map` and discards its boolean return
(`persistence.cpp:271-276`). `update_tally_map` forwards to
`CMPTally::updateMoney` (`omnicore.cpp:519-520`), which refuses to
drive a non-`PENDING` tally below zero and returns `false`
(`tally.cpp:83-90`). A negative balance or reserve from the file
(starting from the freshly cleared map, so `now64` is 0) is therefore
not loaded, `RestoreInMemoryState` still returns 0 for the line, and
the file hash — computed over the raw bytes at
`persistence.cpp:730-731` and compared at `:751` — validates the
bytes, not the post-parse state. Loaded state can thus differ from
the state the hash nominally covers, with no reindex triggered.

The correction: the drop is not fully silent. `update_tally_map` logs
`ERROR: insufficient balance` to the debug log at
`omnicore.cpp:523-525` when `updateMoney` returns `false`. Nothing
prints to the console and the load reports success, so the practical
claim stands with "silently" read as "log-only". Reachability matches
the report: correct writers never emit negative balances or reserves
(the sole negative tally type, `PENDING`, is never written), so this
needs corruption, an edit, or a buggy writer. Low hardening stands.

### Finding 6 — CONFIRMED, and incomplete by one site: inconsistent parser robustness

Every listed site verifies. `input_mp_accepts_string` uses `atoi` for
`nBlock` and `blocktimelimit` (`persistence.cpp:333`, `:336`), where
non-numeric input yields 0 instead of an error, and
`blocktimelimit`'s target is `unsigned char` (`:320`), so large or
negative `atoi` results also narrow. The same function reads
`amountOriginal` as `lexical_cast<uint64_t>` (`:335`) into a variable
declared `int64_t` (`:323`) and passes it to the `int64_t` accept
constructor (`dex.h:144-153`), so values above `INT64_MAX` convert to
negative values on every compiler this tree builds with (the
conversion was implementation-defined before C++20; in practice it
wraps). The writer side is signed (`saveAccept`, `dex.h:186-205`), so
writer and reader disagree on the type of the same field. The
`uint8_t` narrowings verify at `persistence.cpp:300`
(`blocktimelimit`) and `:384-385` (`early_bird`, `percentage`): each
parses `unsigned int` and assigns to `uint8_t`, truncating values at
or above 256 instead of rejecting them.

The missed fourth site of the same pattern is
`input_mp_mdexorder_string`'s `subaction` at `persistence.cpp:432`.
It matters slightly more than the others because, unlike the DEx
offer's subaction (Finding 3), the MetaDEx subaction is restored into
live state by this parser (`:437-440`); a corrupt value such as 257
would truncate to 1 rather than fail. Reachability for all of these
is the same corrupt/edited-file boundary as Finding 1, and the mixed
fail-open/fail-closed behaviour the report calls out is real. Low
observation stands.

### Finding 7 — CONFIRMED: 6-column format forward-incompatible with pre-peg readers

The writer emits six balance columns unconditionally
(`persistence.cpp:96-103`). The current reader accepts 4 or 6 and
defaults bond/redeem to 0 for legacy records (`:256-269`), and that
back-compat direction is covered by an existing test, which the report
does not mention: `peg_state_tests.cpp:169-188` loads a hand-built
legacy 4-column balances file with hash verification and asserts all
six resulting tallies, and `:134-144` round-trips the 6-column form.
For the forward direction I read the pre-peg source in git history:
at `db62be3d06^` (parent of "FEATURE_PEGGED PR-1"),
`input_msc_balances_string` requires `curBalance.size() != 4` to return
`-1`, so a pre-peg binary loading a current 6-column file triggers
the reindex path, as the report says. `db62be3d06` is also the commit
that added tally types 5/6, matching the report's attribution
(`tally.h:14-15`). Downgrading across the peg wave costs a reparse,
not corrupted state. Low observation stands.

### Non-findings

- **N1 (`%d` with `int64_t` / `std::atomic<int64_t>`) — CONFIRMED as a
  non-finding.** tinyformat's generic `formatValue` streams the value
  with `out << value` (`src/tinyformat.h:357-358`); it does not narrow
  integers to the `%d` type, and the char overload at `:363-369`
  prints char types as `int` for `%d`, which is what makes the
  `uint8_t` fields in `saveOffer`/`saveCrowdSale` print correctly.
  `exodus_prev` (`persistence.cpp:42`, formatted at `:150`) converts
  through `std::atomic<int64_t>`'s conversion operator. These
  long-standing lines also compile and run on `main` today, which is
  consistent with, though weaker than, the header-level evidence.
- **N2 (map-key split) — CONFIRMED as a non-finding.** Keys are built
  as `address-propertyId` and `seller-propertyId+buyer`
  (`dex.h:19-27`), and the writers split them back on `-` and `-+`
  (`persistence.cpp:124`, `:138`, using `vstr[0]` and `vstr[2]`).
  Neither base58 nor bech32/bech32m encodings, which cover every
  address form this code produces via `EncodeDestination`, contain
  `-` or `+`, so the decomposition is unambiguous.
- **N3 (height-only watermark test) — CONFIRMED as a non-finding for
  the path claimed.** `RewindDBsState` runs from `BeginProcessTx` on
  the first newly connecting block after disconnects
  (`validationinterface.cpp:311-317`, entered at `:433`), so
  `nHeight = pindex->nHeight - 1` (`:162`) is the fork height. The
  watermark names the last persisted block on the previously active
  chain (`persistence.cpp:642`, files keyed by that block's hash at
  `:780-782`). A previously-active block at or below fork height sits
  on the shared prefix, so loading it is safe; above fork height, the
  `best_state_block > nHeight` branch (`validationinterface.cpp:171`)
  forces the full reparse. No separate hash-to-chain check is needed
  for this argument. This verdict covers only `RewindDBsState`; the
  start-up path leans on `VerifyTransactionExistence` instead
  (`omnicore.cpp:1620-1624`), which the report did not claim about.

---

## Observations the audit missed (separate from the verification above)

These come from the same reading. They are not marks on DeepSeek's
findings, and none was fixed in this job.

- **O1: state writes have no error checking, and the watermark
  advances regardless.** `write_state_file` opens the file without
  checking success and never inspects the stream after writing,
  flushing, or closing (`persistence.cpp:513-557`);
  `PersistInMemoryState` ignores the per-file results, prunes the
  previous snapshot, and sets the new watermark unconditionally
  (`:631-644`). A disk-full or crashed write can thus replace a good
  snapshot with a truncated one and still advance the watermark; a
  crash between `prune_state_files` (`:640`) and `setWatermark`
  (`:642`) leaves the watermark pointing at deleted files. Both cases
  degrade to a full reparse on next load (or to Finding 1's exception
  if the truncated bytes keep token shape), not to corrupted
  consensus state, because of the hash check and the callers'
  `clear_all_state()` handling (O4). Writes are also not atomic (no
  write-to-temp-and-rename, no fsync), which is the most realistic
  way a Finding 1 file gets produced by the node itself.
- **O2: txid fields fail open through `uint256S`.** The offers,
  accepts, crowdsale, and mdex parsers parse txids with `uint256S`
  (`persistence.cpp:301`, `:342`, `:405`, `:434`). `SetHex` never
  signals an error: it stops at the first non-hex character and
  silently returns a truncated or zero hash (`src/uint256.cpp:30-55`).
  A corrupted txid therefore loads as a wrong hash with no `-1`,
  another raw-bytes-hash-vs-loaded-state gap in the Finding 5 family.
- **O3: the balances parser is additive and does not reject
  duplicates or property 0.** Balances load through `update_tally_map`,
  which adds (`omnicore.cpp:519-520`, `tally.cpp:88`), so a duplicated
  address line or duplicated property tuple sums instead of failing,
  unlike the sibling parsers, which reject duplicate inserts
  (`persistence.cpp:309`, `:343-347`, `:409-411`, MetaDEx via
  `:440`). A tuple with `propertyId` 0 would also poison later
  iteration, because `CMPTally::next()` uses 0 as its end sentinel
  (`tally.cpp:37-45`) and both `write_msc_balances` and the consensus
  hash loop stop at the first 0 they see (`persistence.cpp:79`,
  `consensushash.cpp:196`). Correct writers never emit either case
  (one line per address from a map keyed by address, one tuple per
  property from `CMPTally`'s ordered map), so this is the same
  corrupt-file boundary as Findings 1/5/6.
- **O4: loads apply state before the hash is checked, and the maps
  are cleared before the file is even opened.** Each branch clears
  its live map up front (`persistence.cpp:659-693`), before the
  open-failure return at `:707-710`, and lines mutate live state as
  they parse (`:734-739`), with hash comparison only afterwards
  (`:746-755`). On any `-1` outcome this is mitigated at both real
  call sites: start-up runs `clear_all_state()` when the waterline is
  negative, with a comment that explicitly anticipates partial-load
  "stale bits" (`omnicore.cpp:1662-1665`), and `RewindDBsState` does
  the same (`validationinterface.cpp:169-175`). Finding 1's exception
  is the one exit that bypasses both mitigations, which is why it is
  the finding worth fixing first.
- **O5: `CMPCrowd::txid` is intentionally not persisted.**
  `sp.h:38` documents this ("not persisted as it doesn't seem used"),
  and the save/load field sets otherwise match
  (`sp.cpp:56-92`, `persistence.cpp:370-414`). Recorded only as the
  intentional counterpart to Finding 3's undocumented loss; no action
  suggested.

## What remains unverified

1. **Finding 1, negative-to-`uint64_t` example** (`persistence.cpp:335`):
   needs a compiled probe against the build's Boost (depends pins
   1.77.0) or a unit test feeding such a line to
   `RestoreInMemoryState`. No compiler or Boost headers in this
   sandbox.
2. **Finding 2, any block-processing impact**: needs the regtest
   reproduction described under Finding 2 (wallet node, unconfirmed
   local send, shallow reorg above the watermark, balance and
   second-send observations). No built `omnicored` here.
3. **Runtime behaviour of Finding 1 in the Qt build**: the daemon's
   `AppInit()` handler is code-verified (`src/bitcoind.cpp:236-240`);
   the GUI entry point's handling was not traced, so "exits at start"
   is verified for `omnicored` and inferred, not verified, for
   `omnicore-qt`.
4. Everything in the report's own "Paths NOT reached" list (the
   LevelDB `deleteAboveBlock`/`RollBack*` implementations,
   `coinscache.cpp` rewind, `dbbase.h` helpers) was likewise not
   line-audited here; this pack verifies the report's stated scope,
   not the whole persistence surface.

## Disposition for the verdict

**The report stands and can be signed from, with the four numbered
corrections above and Finding 2 downgraded to Low.** Suggested
follow-up issues by priority (none actioned in this job, per its
report-only scope): (1) wrap the six inherited parsers, or their
`inputLineFunc` call at `persistence.cpp:735`, so `bad_lexical_cast`
becomes the designed `-1`, mirroring `input_peg_state_string`, with
unit tests feeding corrupt lines of each file type; (2) a regtest
reproduction for Finding 2 before any fix is scoped; (3) the low
hardening bundle from Findings 5/6 and observations O1-O3 (fail-closed
numeric parsing with range checks, write-error handling before
`setWatermark`, duplicate/property-0 rejection in the balances
parser). No `main` consensus behaviour changes in any of these: under
the ground rules, all are crash/recovery-path repairs on bytes no
correct node produces, except Finding 2, whose consensus impact is
unproven and must stay that way in any issue text until the
reproduction exists.

