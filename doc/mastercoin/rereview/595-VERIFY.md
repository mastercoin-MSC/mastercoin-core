# Verify pack — PR #595 (`fix(mastercoin-tx): #346 exposure scanner on main + B1–B3 fail-closed fixes`)

Independent, docs-only verification of the wallet quantum-exposure scanner
(`mastercoin-tx audit-wallet-quantum` / `plan-wallet-migration`, issue #346 /
#271) and its three fail-closed fixes. This pack makes no code change and
claims no QA pass — Muse owns QA verdicts. No audit claim is made.

## 0. Pins (re-derived from local `origin/*` refs, no network)

| Ref | Commit |
|---|---|
| PR #595 head | `729b0954a0ce3d85c59162a1dde3991033650ad5` (`origin/muse/20261219-1936-346-exposure-scanner-fix-resume`) |
| PR base / merge-base with `origin/main` | `084df34991e1f84fb86fc325f4e3667ef629813e` |
| Pre-fix scanner commit (B1–B3 parent) | `b2ec525ed698846dd5b89ca869da1af2361648db` |
| This verify branch base | `084df34991e1f84fb86fc325f4e3667ef629813e` (same as `origin/main`) |

PR contents vs base (4 files, +1107): new
`rust/crates/mastercoin-tx/src/wallet_quantum.rs` (1024 lines at head),
exports in `rust/crates/mastercoin-tx/src/lib.rs`, CLI wiring in
`rust/crates/mastercoin-tx/src/main.rs`, §3.1 paragraph in
`doc/mastercoin/HASH-ONLY-CRYPTO-RESILIENCE.md`. The B1–B3 commit
`729b0954a0` touches only `wallet_quantum.rs` (+135/−10). No activation
parameter, no C++, no consensus file is touched (diff grep for
`ACTIVATION`/`NEVER_ACTIVATED` is empty).

**Execution status: NOT BUILT / NOT TESTED in this sandbox.** `cargo` is not
installed or on `PATH` inside the sandbox and the sandbox cannot reach
github.com, so no Rust test was executed here. Everything below that says
"traced" was derived by reading the head code line by line in a throwaway
git worktree at `729b0954a0`; nothing below is presented as an observed test
run. The host runner / GitHub Actions is the tester of record — §4 gives the
exact commands whose output must be pasted on PR #595 before anyone treats
the executed column as green.

## 1. What the scanner is (so "fail open" is well-defined)

The scanner is a read-only, offline report. "Failing open" here does not move
funds directly; it means the report or the migration plan presents exposed or
unclassified funds as safe / no-action-needed, so a holder acting on it leaves
a revealed public key in place. Each B-item below is one such false negative.
Postures and ranks: `severity_for` at head `wallet_quantum.rs:201-214` —
`ExposedKeyAtRest`=0, `UnknownScript`=1, hashed=2 (3 if MCQR-bound),
hash-only=4, non-spendable=5. Lower wins (more urgent).

Whole-import failure semantics (context for every attack): parsers return
`Err` on the first bad row and `scan_wallet_import` propagates it with `?`
(`:590-593`); `scan_wallet_entries` likewise aborts on the first bad
address/`script_hex` (`:244-250`) and the partially built `reports` vec is
never returned. The CLI prints only on `Ok` (`main.rs:2535-2541`,
`main.rs:2571-2577`). There is no partial-report path by construction.

## 2. B1 — `script_hex` could downgrade an exposed address to "safely hashed"

**Pre-fix (fails open).** At `b2ec525ed6:wallet_quantum.rs:217-227`, when
`script_hex` was present the entry's posture was *only*
`classify_script_quantum_posture(&spk)`; the address was parsed and
classified only in the `None` arm (`:222-226`). Two concrete inputs failed
open:

1. A P2TR address (exposed key at rest, `quantum_hygiene.rs:69`) paired with
   a P2PKH `script_hex` was reported `HashedAtRest160`, excluded from
   `exposed_count`/`exposed_sats`, and offered a bind instead of an urgent
   sweep.
2. An unparseable address paired with any valid `script_hex` scanned
   successfully, because `Address::parse` was never reached.

**At head (refused / worst-wins).** `wallet_quantum.rs:244-253` always parses
and classifies the address first (`Address::parse` error aborts the scan),
then takes `worse_posture(addr_posture, script_posture)` (`:192-199`, lower
severity rank wins). Input 1 now yields `ExposedKeyAtRest`; the reverse
pairing (hashed address + exposed script) also yields `ExposedKeyAtRest`;
input 2 now returns `Err("invalid address …")`. Note the deliberate
asymmetry: a hash-only (rank 4) script under a hashed (rank 2) address now
reports *hashed*, i.e. a script can never make an entry look better than its
address — fail-closed by design, and consistent with the pre-existing
`qsb_script_hex_passthrough_is_hash_only` test (`:889-898`), where `OP_1`
(`51`) under a P2PKH address reports `UnknownScript` (rank 1 beats 2).

**Shipped attack test:** `attack_b1_script_hex_cannot_downgrade_p2tr_address_to_hashed`
(`:937-961`) — covers both pairings, the sats/count totals, and the
unparseable-address case. Existence traced; execution NOT TESTED here (§4).

## 3. B2 — `UnknownScript` entries vanished from the migration plan

**Pre-fix (fails open at the plan layer).** `build_migration_plan` at
`b2ec525ed6:wallet_quantum.rs:696-724` matched only `ExposedKeyAtRest`
(sweep/incomplete) and hashed postures (bind); every other posture, including
`UnknownScript`, hit `_ => {}` (`:723`), and `MigrationPlan` had no field to
carry it (`:726-732`). A holder whose import contained only an unknown-script
UTXO received a plan with no sweeps, no binds, no incomplete entries — which
reads as "nothing to do". (The *scan report* was already honest: posture
`unknown_script`, severity 1, action `manual_review_unknown_script` at
pre-fix `:171`. The hole was only the plan silently discarding that signal.)

**At head.** `MigrationPlan.manual_review: Vec<String>` (`:634-637`) is
populated by the new `UnknownScript` arm (`:781`) and rendered in both
outputs: JSON key `"manual_review"` (`:663-667`, `:681-685`) and a
`manual_review: unknown script at …` text line (`:705-709`). The entry is
neither swept nor bound, and `sweep_total_sats` excludes it — but it can no
longer disappear.

**Shipped attack test:** `attack_b2_unknown_script_is_not_dropped_from_migration_plan`
(`:964-980`) — asserts `manual_review == [addr]`, empty sweeps/binds, zero
sweep total, and both renderings. Existence traced; execution NOT TESTED (§4).

## 4. B3 — unknown / mis-cased / duplicate import fields silently ignored

**Pre-fix (fails open).** `entry_from_fields` at
`b2ec525ed6:wallet_quantum.rs:295-301` rejected only secret-looking field
names; every other key entered the map and was simply never read. The
concrete harmful input is `[{"address":…,"Spent_From":true}]` (mis-cased):
`get("spent_from")` missed, defaulted to `false` (pre-fix `:321-324`), and a
revealed-key address was reported as safely hashed. Two sibling holes: the
JSON parser's bare `fields.insert(key, value)` (pre-fix `:443`) let a later
duplicate `"spent_from":false` silently overwrite `true`; CSV duplicate
headers collapsed the same way at `fields.insert(h, c)` (pre-fix `:498`).

**At head (three independent refusals).**

1. Allowlist: `KNOWN_FIELDS` (`:33-42`) is enforced for every key in
   `entry_from_fields` (`:330-335`, exact case-sensitive match, error names
   the offending field and lists the known set). This single choke point is
   shared by JSON (`:486`), CSV (`:542`) and plain (`:563`) parsing, so no
   format keeps a silent-drop path. The secret-field refusal still runs
   first (`:322-326`), preserving the more specific error for key material.
2. Duplicate JSON keys: `fields.insert(...).is_some()` ⇒
   `Err("json import: duplicate key …")` (`:478-480`).
3. Duplicate CSV columns: refused before any row is parsed (`:512-516`).

One nuance a reviewer should know: CSV headers are lower-cased before both
checks (`:505-508`, unchanged from pre-fix), so a CSV `Spent_From` column is
*normalised and preserved*, not refused — its values still reach
`spent_from`, so nothing fails open; and `spent_from,Spent_From` in one
header is caught as a duplicate after lower-casing. Only JSON (whose keys
are case-sensitive by construction) refuses mis-casing outright. That is the
safer of the two consistent choices for a case-insensitive format.

**Shipped attack test:** `attack_b3_unknown_or_misscased_keys_fail_closed`
(`:983-999`) — JSON `Spent_From`, JSON unknown `note`, CSV unknown `notes`,
JSON duplicated `spent_from`. It does **not** include a CSV-duplicate-column
or CSV-mis-cased case; those two traced behaviours above rest on inspection
of `:505-516`/`542` only. Worth one extra assertion in a follow-up, not a
blocker for the guard itself. Execution NOT TESTED here (§5).

## 5. Canonical attacks — expected results, traced, to be executed by the host

Commands (from the throwaway worktree at head; `--release` per AGENTS.md):

```sh
git worktree add <wt> 729b0954a0ce3d85c59162a1dde3991033650ad5
cargo test --release --manifest-path <wt>/rust/Cargo.toml -p mastercoin-tx wallet_quantum
```

The third column must be replaced with observed output by whoever runs this;
in this sandbox every row is **NOT EXECUTED**.

| # | Payload (via `scan_wallet_import`) | Expected at head (traced) | Mechanism |
|---|---|---|---|
| A1 | P2TR addr + P2PKH `script_hex` (B1) | `ExposedKeyAtRest`, counted in exposed sats | `:244-250` worst-wins; test `:937` |
| A2 | `"not-an-address"` + valid `script_hex` (B1) | `Err`, no report | `:244-245` parse-first |
| A3 | `script_hex:"51"` only, then plan (B2) | Plan `manual_review=[addr]`, 0 sweeps | `:781`; test `:964` |
| A4 | JSON `"Spent_From":true` (B3) | `Err` unknown field | `:330-335`; test `:983` |
| A5 | JSON `"spent_from":true,"spent_from":false` (B3) | `Err` duplicate key | `:478-480` |
| A6 | CSV header `address,spent_from,spent_from` | `Err` duplicate column | `:512-516` (no shipped test) |
| A7 | Truncated JSON `[{"address":"…` (EOF mid-string) | `Err` unterminated, no partial report | `:408-410`, `:440-442` |
| A8 | Truncated JSON `[{"address":"…"` (EOF before `]`/`}`) | `Err` expected key/object | `:391-393`, `:402-404` |
| A9 | Valid JSON + trailing garbage after `]` | `Err` trailing data | `:492-495` |
| A10 | CSV row with missing/extra cell | `Err` column count, no partial report | `:530-537` |
| A11 | Malformed `script_hex` (odd length / non-hex) | `Err` bad script_hex, whole scan aborts | `:249` |
| A12 | Empty input / `[]` / header-only CSV | `Err` empty import (not an empty "all safe" report) | `:221-223`, `:496-498`, `:544-546` |
| A13 | Row carrying `wif`/secret-ish field | `Err` secret material | `:322-326`, `:517-523`; test `:873` |
| A14 | `sats` = 2^64, `sats` = −1, `vout` = 2^32 | `Err` invalid sats/vout | `:343-350` (`u32`/`u64` parse) |
| A15 | Well-formed JSON/CSV/plain imports | Scan succeeds, exposed ranked first | tests `:821`, `:862` |
| A16 | **Oversized import (very large file / entry count)** | **NOT refused — see §7** | no size/count cap exists |

Panic surface (traced): non-test `wallet_quantum.rs` contains no
`unwrap`/`expect`/`panic` (grep over lines 1–802 is empty) and totals use
`saturating_add` (`:265`, `:267`, `:759`); JSON byte indexing is consistently
length-guarded (`i < b.len()` before `b[i]`), so truncated input terminates
in `Err` branches A7/A8 rather than panicking. Saturation is a (documented
here) under-report at physically absurd sums (>2^64 sats in one import),
not a wrap or crash.

## 6. Mutation check (checklist item 12)

Each guard was mechanically reverted in the throwaway worktree, confirmed to
apply at exactly one site, and restored (`git status` clean afterwards).
Because cargo is unavailable in the sandbox, "must make its attack test
fail" is established by tracing the reverted value into the test's first
failing assertion, **not** by an observed red run — the host must execute
one mutation per row and paste the failure.

| Mutation (single-site revert) | Attack test that must go red | First failing assertion (traced) |
|---|---|---|
| M-B1: `worse_posture(addr, script)` → `script` only (`:250`) | `attack_b1…` (`:937`) | `:947` posture becomes `HashedAtRest160` ≠ `ExposedKeyAtRest` |
| M-B2: `UnknownScript => manual_review.push(…)` → `=> {}` (`:781`) | `attack_b2…` (`:964`) | `:974` `manual_review == []` ≠ `[addr]` |
| M-B3a: disable `KNOWN_FIELDS` check (`:330`) | `attack_b3…` (`:983`) | `:988` mis-cased import now returns `Ok` |
| M-B3b: duplicate-key guard → bare insert (`:478-480`) | `attack_b3…` | `:998` duplicated `spent_from` now returns `Ok` (later value wins) |
| M-B3c: delete duplicate-column loop (`:512-516`) | *none shipped* — A6 above | No test goes red; this is the coverage gap noted in §4 |

## 7. Open residual — oversized payloads are not refused (A16)

There is no input-size or entry-count cap anywhere on this path: the CLI
reads the whole file with `std::fs::read_to_string` (`main.rs:2535`,
`main.rs:2571`) and the parsers allocate one entry per row without bound;
`Vec::with_capacity(entries.len())` (`wallet_quantum.rs:234`) sizes from the
already-parsed vec, not from an untrusted count field (the format has no
count field). So the canonical "oversized must be refused fail-closed"
expectation is **not met**: a huge import is scanned (memory proportional to
file size) rather than rejected. Context for whoever weighs this: the input
is a local file the operator themselves points the CLI at, there is no
length-prefix allocation to amplify, and no panic path — this is a missing
resource bound (checklist item 8, partially), not a B1–B3-style false
negative, and it predates the fix commit. A small follow-up (cap file size /
entry count at the `read_to_string` call sites, with a refusal test) would
close it; this docs-only job does not change code.

## 8. Twelve-item security checklist (16 Dec 2026 rules, Omni pitfalls)

1. **Absolute CLTV, not per-coin CSV** — N/A: scanner builds no timelocked
   scripts; sweep artifacts are unsigned skeletons for the holder's wallet
   (`:596-605`, `:607-617`).
2. **Mainnet Omni ignores witness outputs (P2PKH/P2SH destinations)** — N/A
   to the scan; the planner only enforces a hashed-at-rest, user-supplied
   destination (`:728-739`) and fabricates no transaction.
3. **Reorgs/rollbacks** — N/A: pure function of the import file; no chain
   state, no journal, nothing credited.
4. **Replay** — N/A: no deposit, bundle or signature is consumed; repeated
   scans of the same file are idempotent reports.
5. **Nullifiers bound to the note** — N/A: no shielded notes involved.
6. **Anchors against real roots** — N/A: no root/anchor is accepted; MCQR
   binding status is a caller-asserted import flag (`mcqr_bound`), and the
   plan explicitly fabricates no binding material (`:774-778`).
7. **Network bound and compared** — Partial by construction: addresses are
   parsed with their embedded network (`:244`), and classification is
   network-agnostic posture only; the scanner never cross-checks that all
   entries share one network. A mixed-network import scans without error.
   Harmless for a posture report (no value moves), worth knowing.
8. **Untrusted counts capped before allocating** — **Open** (§7): no
   count/size cap; mitigated by there being no length-prefixed allocation.
9. **Crash consistency: reserve before broadcast** — N/A: nothing is
   broadcast, signed, or written; output is stdout text/JSON only.
10. **Bounds at 0, `i64::MAX`, `0xffff`** — `sats`/`vout` parse as
    `u64`/`u32` and reject overflow/negatives (`:343-350`, test row A14);
    aggregated totals saturate instead of wrapping (`:265`, `:267`, `:759`).
    Zero-sat entries scan normally (counted, contribute 0).
11. **Exact script push encodings** — Classification is delegated to the
    pre-existing, separately tested `classify_script_quantum_posture`
    (`quantum_hygiene.rs:125-168`); unrecognised bytes fall to
    `UnknownScript` (severity 1, `manual_review`), never to a safe posture.
12. **Mutation check** — §6. Four of five guards have a shipped attack test
    traced to a specific first-failing assertion; the CSV-duplicate-column
    guard (M-B3c) has none yet.

## 9. Bottom line for the reviewer

- B1, B2 and B3 guards are present at head, each at the single choke point
  that closes its pre-fix false negative, with file:line evidence above for
  both the old hole and the new refusal.
- The whole-import, no-partial-report property holds by construction
  (`?`-propagation to the CLI) for every malformed/truncated row traced.
- **Not executed here:** all test and mutation results are traced, not run
  (no cargo in sandbox — NOT BUILT / NOT TESTED). Run §5's command plus one
  mutation from §6 on the host and paste output on PR #595 before merging.
- **Open items for Muse's verdict, not fixed by this docs-only job:**
  (a) no oversized-input cap (§7, A16); (b) no shipped test for duplicate
  CSV columns (A6/M-B3c) or CSV mis-casing semantics; (c) mixed-network
  imports are accepted (item 7). None is a regression introduced by #595.
- No consensus, activation, signing, network or key-handling surface is
  added by the PR (`migration_code_has_no_signing_broadcast_or_network_paths`,
  `:1001-1023`, is a real source-scan test, execution pending as above).
