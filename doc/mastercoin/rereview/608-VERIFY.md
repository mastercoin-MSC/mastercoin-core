# Verify pack — PR #608: Privacy transport hardening

Independent verify pack (docs only, no code changes, no audit claim).
Seat: Muse (muse-wonder-full-1.0), job 20261219-2356. Reviewer ≠ author.
Muse owns any QA verdict; this pack records evidence only.

## 0. Re-pinned head (fresh local origin ref, sandbox cannot reach github.com)

| Item | Value |
|---|---|
| PR branch (local ref) | `origin/muse/20261219-privacy-transport-hardening` |
| Head SHA at verify time | `d3cfe06354c38b12125db3a69daf322dc9859320` |
| Head subject | Privacy transport hardening: SOCKS5 stream isolation, denomination planner, jitter + fresh-note guard, journal address-reuse guard |
| Merge-base with `origin/main` | `955a33183554a35cf0df0101201b50bb61ecf278` |
| Commits ahead of merge-base | 1 (`d3cfe06354`) |
| This verify branch base | `084df34991` on `muse/20261219-2356-verify-608-privacy-transport` (`origin/main` at checkout) — different from the PR merge-base; all file:line citations below are from a throwaway worktree at head `d3cfe06354` |
| Diff | 8 files, +955/−17: `mastercoin-shielded/{denom.rs (new), lib.rs, timing.rs, wallet_daemon.rs, bin/mastercoin-shielded-wallet.rs}`, `mastercoin-swap/{btc_rpc.rs, journal.rs, bin/mastercoin-swap.rs}` |
| Test execution | **NOT TESTED in this seat** — `cargo` is absent in the sandbox (`where.exe cargo` → not found) and WSL cannot start. Exact host commands are in §6. Nothing below that says "tests cover X" is a claim the tests pass. |

Method: read the full +955-line diff against merge-base, then grepped the
head worktree for every caller of the new guards (production wiring vs
test-only). The two most load-bearing findings are wiring gaps (§3, §4):
two of the four headline guards are unit-tested but never invoked from
any production path.

## 1. SOCKS5 stream isolation (Tor IsolateSOCKSAuth)

### What the code does

Duplicated (not shared) in two crates, behaviourally identical:

- `rust/crates/mastercoin-swap/src/btc_rpc.rs:60` `connect_tcp_or_socks5_isolated(target, socks5_proxy, timeout_ms, isolation_token)`; `:47` `is_onion_target` (lower-cased `ends_with(".onion")` on the host part, `:38` `target_host` = text before last `:`); `:211` legacy `connect_tcp_or_socks5` wrapper passes `None`; `:235` `probe_socks5`; `:299/:325/:351` `BitcoinRpcClient.isolation_token` (default `None`) + `with_isolation_token`, threaded into `call_raw`.
- `rust/crates/mastercoin-shielded/src/wallet_daemon.rs:2907` same function (seconds timeout, `String` errors); `:3044` wrapper; `:3053/:3065` `http_request_via` → `http_request_via_isolated`; `ShieldedWallet.isolation_token` `:516` area (field `:516`, default `:563`, builder `:645`), threaded into 7 pool call sites (`:886, :1049, :1161, :1197, :1381, :1527, :1589`). Wallet CLI `--isolation-token` at `bin/mastercoin-shielded-wallet.rs:411`.

Behaviour, both copies:

1. No proxy + `.onion` target → hard error before any connect
   ("refusing .onion target … clearnet DNS leak"), including via the
   legacy wrappers. Fail-closed. ✔
2. With token, greeting offers `[0x00, 0x02]` (`btc_rpc.rs:94`); without,
   `[0x00]` only. If the proxy selects `0x02`, RFC 1929 sub-negotiation
   sends username `mastercoin`, password = token; empty or >255-byte
   token is an error; non-`[0x01,0x00]` auth reply is an error;
   unsupported selected method is an error. If the proxy selects
   `0x00`, the connection proceeds with **no isolation and no warning**.
3. `probe_socks5` (`btc_rpc.rs:235`) opens two throwaway connections
   offering `[0x00]` then `[0x02]` alone, never sends credentials, and
   reports `reachable / no_auth_supported / rfc1929_supported`. Exposed
   as `mastercoin-swap privacy-check --socks5 …` (`bin/mastercoin-swap.rs:732`),
   which also self-checks onion fail-closed and prints
   `stream_isolation_ready = reachable && rfc1929_supported`.

Wiring gaps (grep on head):

- No production caller anywhere sets `BitcoinRpcClient::with_isolation_token`;
  the swap CLI exposes only the `privacy-check` probe. Swap-side
  isolation therefore exists as a library capability, not a behaviour.
- The wallet takes one static `--isolation-token` for the whole session:
  every pool sync/send/lock in that session shares one Tor circuit
  identity by construction. There is no per-operation token rotation
  helper, so cross-operation separation is entirely the operator's job.
- `http_request` (`wallet_daemon.rs:3113`) still routes direct with
  `None` proxy; it is guarded by the same onion fail-closed check via
  the wrapper, so it cannot leak an `.onion` name, but any future caller
  using it for pool traffic gets clearnet + no isolation. No such
  pool caller exists at head (all 7 wallet call sites use the isolated
  variant ✔).

### Tests that exist (named, not executed here)

Each crate has a one-shot mock-SOCKS5 `TcpListener` harness:
`btc_rpc.rs` `socks5_isolation_tests` (`socks5_no_auth_still_works`,
`socks5_rfc1929_isolation_token_sent_as_password` — asserts exact
`(mastercoin, swap:abc123:btc)` on the wire, `onion_target_refused_without_proxy`
for both entry points, `probe_reports_methods`), mirrored minus probe in
`wallet_daemon.rs:3685` (`wallet:send-1` token against `poolnode.onion:18700`).

Covered: greeting contents, credential bytes, CONNECT success round-trip
for ATYP domain and IPv4, onion refusal, probe method reporting.
**Not covered:** proxy selecting `0x00` despite a token (silent
downgrade, attack A1), proxy selecting `0xFF`/unsupported method,
RFC 1929 rejection reply, >255-byte and empty tokens, `.ONION` upper-case
(code lower-cases, untested), trailing-dot host `x.onion.` (see A2),
truncated greeting/auth replies, two different tokens producing two
different wire passwords in one test (the actual isolation claim is
Tor-side and untestable here, but distinct-credential emission is).

## 2. Denomination planner (`mastercoin-shielded/src/denom.rs`, new, 165 lines)

### What the code does

- `:15` `denomination_values_desc` builds `{1,2,5}×10^k ≤ max` descending
  with `checked_mul` throughout. `:55` `plan_denomination_split_seeded`:
  greedy largest-first split, exact sum (`debug_assert_eq!` at `:71`),
  then pairwise merge of the two smallest until `len ≤ max(1, cap)`,
  then seeded Fisher–Yates shuffle (`:37` `xorshift64star`). `:93`
  `plan_denomination_split` seeds from system-time nanos. `:102`
  `is_standard_denomination`. Registered at `lib.rs:26` (`pub mod denom`).
- Sole production consumer: `mastercoin-shielded-wallet denom-plan
  --split-denominations --amount N [--max-outputs M]` (`bin/…:200`),
  which prints the plan as JSON. **The wallet send/exit paths never call
  the planner** (grep: no `plan_denomination*` outside `denom.rs`, the
  CLI, and tests). It is an advisory tool, not an enforced send policy.
- Arithmetic safety: merged sums are partial sums of `amount`, so no
  `u64` overflow; greedy terminates because the series always reaches 1;
  output count is digit-bounded. `amount = 0` → empty plan. `max_outputs
  = 0` → 1 output equal to the full amount (maximally fingerprintable,
  but sum-correct and documented).

### Fingerprinting reality (attack A4, §5)

The shuffle permutes order only. For any fixed amount the *multiset* of
outputs is the unique greedy 1-2-5 decomposition, so anyone who observes
the output set together recovers the exact amount by addition — the
planner cannot hide an amount from a counterparty/observer who sees all
legs of one operation. Its value is narrower and real: each individual
note carries a standard value shared with other users, *if* the notes
are later spent unlinked. Two residual fingerprints: (a) with a tight
cap, pairwise merging creates non-standard values (documented at
`:48-53`, deliberately), e.g. small caps re-introduce odd amounts;
(b) denominations are in raw base units, so the digit pattern of the
amount is visible in the multiset (count of 1s = last digit class etc.).

### Tests that exist

5 tests at `denom.rs:113`: sum conservation × cap sweep over 13 amounts
including `21_000_000`; uncapped plans are all-standard; seeded
determinism + non-greedy order for one fixed seed; zero amount; series
shape. **Not covered:** `u64::MAX` amount, cap-1 degenerate plan
asserted explicitly, distinct seeds giving the same multiset (the
privacy-relevant invariant), `plan_denomination_split` (time-seeded)
beyond the zero case, CLI JSON shape.

## 3. Jitter + fresh-note guards (`timing.rs`, `wallet_daemon.rs`)

### Jitter — wired, default-off, one untested bound bug

- `timing.rs:1018` `jitter_delay_ms(max, seed)` returns
  `xorshift64star(seed ^ const) % (max + 1)`, `0` when `max = 0`.
  `:1028` `apply_submission_jitter` time-seeds and sleeps. Wired at
  exactly one production site: the start of the wallet shielded-send
  path (`wallet_daemon.rs:1047`), before the `/v2/status` fetch.
  CLI `--max-jitter-ms` (`bin/…:414`), wallet default `0` (`:564`).
- Placement note: the delay sits before status+sync, not immediately
  before the submit POST (`:1161`), so it de-correlates user action from
  network start but the submit instant still follows a
  data-dependent sync/prove duration. No jitter on swap-lock, exit, or
  sync-only paths.
- **Bound defect (checklist #10):** `jitter_delay_ms(u64::MAX, _)` computes
  `max + 1`, which panics on overflow in debug and wraps to `0` in
  release, making `% 0` panic. `--max-jitter-ms` accepts any `u64`
  unchecked, so `--max-jitter-ms 18446744073709551615` crashes the send
  path. Availability-only (operator-supplied), but it is a concrete
  panic a bound test would catch. Suggest `max.saturating_add(1)` handling
  or a documented cap; **not fixed in this docs-only job.**
- Tests: **none** for `jitter_delay_ms` / `apply_submission_jitter`
  (grep `jitter` in `timing.rs` hits only the two new fns + an old
  comment). Mutation consequence in §5/#12.

### Fresh-note guard — DEFINED AND UNIT-TESTED, NEVER CALLED IN PRODUCTION

- `wallet_daemon.rs:3668` `fresh_note_exit_guard(received_idx, current_idx, min_epochs)`
  errors when `current − received (saturating) < min_epochs`, disabled at
  `0`. Wallet field `min_exit_epochs` (`:523`, default `0`, builder
  `:658`), CLI `--min-exit-epochs` (`bin/…:423`).
- Grep on head for `fresh_note_exit_guard(` returns the definition and
  the 4-line test (`:3776-3779`) only. **No exit, send, or swap path
  consults it, and nothing reads `wallet.min_exit_epochs` after
  construction.** An operator who sets `--min-exit-epochs 5` gets no
  protection and no warning. This is the pack's most important finding:
  the PR title/commit advertise a guard that is inert.
- Semantic caveat even once wired: the guard compares *pool index*
  deltas while naming them epochs (doc comment `:3665` is honest about
  "the epoch delta the wallet can observe"), so its strength depends on
  pool throughput, not wall-clock/epoch boundaries.

## 4. Journal address-reuse guard (`mastercoin-swap/src/journal.rs`)

### What the code does

- `:598` `record_destinations` collects prefixed destination strings:
  `btc_claim:<spk hex>`, `btc_refund:<spk hex>`, `xmr_claim:<addr>`,
  `shielded_taker:<msc1…>`. `:622` `check_address_reuse` rejects a record
  sharing any destination with a *different* `swap_id` in the journal
  (same-swap re-save exempt), error embeds the colliding destination and
  the other swap id hex. `:645` `save_guarded(record, allow_reuse)`
  checks then delegates to `save`.
- **Production wiring: none.** Grep on head — `daemon.rs:679` and
  `live.rs:584,591,618,645,677,718,747` all call plain `journal.save(…)`;
  `save_guarded`/`check_address_reuse` appear only in `journal.rs` and
  its test. Exactly parallel to §3: correct, tested, inert. Switching
  live/daemon call sites (or folding the check into `save`) is a
  follow-up code PR; until then cross-swap destination reuse in the real
  flow is **not refused**.
- Coverage holes within the guard itself: `btc_p2tr_address` and
  `xmr_lock_address` (`journal.rs:193,:197`) are not in
  `record_destinations` — reasonable if lock keys are per-swap derived,
  but the exemption is implicit, not argued in a comment/test. A record
  with no destinations recorded yet (`mine.is_empty()`) always passes,
  so a two-phase flow that saves destinations in a second `save` can
  still collide undetected unless the second save is guarded.
  `check_address_reuse` is O(journal × destinations) full scans via
  `list()` — fine at wallet scale, unbounded in principle.
- Journal leakage surface (pre-existing, PR adds one item): records
  already persist plaintext `btc_amount_sats`, `xmr_amount_piconero`,
  `shielded_amount`, addresses, txids, and optional key material fields
  (`journal.rs:113-119, 170-216`) — unchanged by #608 and presumably
  covered by the existing perms/scrub test (`test_journal_atomic_save_load_perms_and_scrub`).
  What #608 adds: the reuse *error string* contains the full destination
  (Monero address / `msc1…` / SPK hex), so any caller that logs errors
  verbatim now writes counterparty destinations to logs. Minor, worth a
  truncated/hash form in the message.

### Tests that exist

`test_journal_address_reuse_guard` (`journal.rs:928`): first save OK,
same-swap re-save OK, different swap reusing destinations rejected with
"address reuse", `allow_reuse=true` override OK, fresh destinations OK.
**Not covered:** reuse in only one of the four destination classes
(one test reuses all via `sample_record()`), empty-destination record,
two-phase save collision, any `live.rs`/`daemon.rs` integration.

## 5. Canonical attacks for this surface — results

Read-only analysis against head `d3cfe06354`; no attack code was run
(NO cargo in seat), so "refused" below means "the refusal is present in
code and there is a named test asserting it", never "observed passing".

| # | Attack | Verdict | Evidence |
|---|---|---|---|
| A1 | Cross-stream linkage: proxy silently picks NO-AUTH so two tokens share one Tor circuit | **NOT REFUSED** | `btc_rpc.rs:94-113`, `wallet_daemon.rs:2935-2950` area: `0x00 => {}` proceeds even when a token was supplied; no warn/fail option. `privacy-check` can detect a non-RFC1929 proxy beforehand, but nothing forces the check, and a proxy can answer probes and real greetings differently. Suggest failing (or loudly surfacing) when `token.is_some() && method == 0x00`. |
| A2 | `.onion` clearnet leak, incl. legacy wrappers & `http_request` | **REFUSED** for canonical `name.onion:port`, any case; **trailing-dot bypass open** | Fail-closed in both isolated fns before connect; wrappers inherit; tests in both crates. But `is_onion_target("x.onion.:8332")` is false (host ends `.onion.`), so a trailing-dot FQDN goes to `TcpStream::connect` → system resolver. Also targets without a port and IPv6-bracketed hosts take the `rsplit_once(':')` path loosely. Config-level adversary model is weak (operator types the target), but a pool/RPC address copied from a counterparty makes it real. |
| A3 | Same-session linkage across operations (one static token for sync+send+lock) | **NOT REFUSED (by design, undocumented as a requirement)** | Single `isolation_token` per client/wallet; operator must restart with a new token per persona/operation. No rotation API, no doc in `--help` text beyond the flag name. A token like `swap:<swap_id>:btc` (doc-suggested shape, `btc_rpc.rs:324`) also discloses the swap id to the SOCKS5 proxy operator — fine for a local Tor daemon, leakage for a remote proxy. |
| A4 | Planner fingerprint: recover/link amount from planned outputs | **NOT REFUSED in the strong sense; partially mitigated** | Multiset is amount-deterministic (seed permutes order only), sum = amount; tight caps emit non-standard merged values. Planner is also not wired into sends (§2), so today it neither helps nor harms production traffic. It must not be described as hiding amounts from the recipient of all legs. |
| A5 | Fresh-note timing linkage (peg-in → immediate peg-out) | **NOT REFUSED in production** | Guard never called (§3). The unit test proves the predicate, not the protection. |
| A6 | Cross-swap address reuse via real swap flow (journal) | **NOT REFUSED in production** | `live.rs`/`daemon.rs` use unguarded `save` (§4). Unit test proves `save_guarded`, which nothing calls. |
| A7 | Journal/log leakage of amounts or counterparties **introduced by #608** | **One new minor leak** | Reuse error string embeds full destination (§4). Pre-existing plaintext amounts/keys in journal records are out of #608's diff. |
| A8 | Token-as-credential abuse: oversized/empty token, auth rejection, weird method | **REFUSED in code, untested** | Length and reply checks exist in both copies; no tests. Proxy selection of `0xFF` falls into the unsupported-method error ✔ by reading. |
| A9 | Jitter bypass/bounds abuse | **NOT REFUSED (operator input → panic)** | `u64::MAX` bound panic (§3); jitter default-off and single-site, so an operator who never sets the flag gets zero timing protection with no indicator. |

Untestable in this seat regardless of cargo: whether a real Tor daemon
with `IsolateSOCKSAuth` actually places distinct tokens on distinct
circuits (Tor-side behaviour; the wire contract is what the mock tests
pin), and pool-side timing correlation of the jittered send.

## 6. Targeted tests for the host runner (this seat: NOT TESTED)

From a throwaway worktree at `d3cfe06354` (never on the PR branch):

```sh
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded denom
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded socks5
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded fresh_note
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-swap socks5
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-swap journal
cargo build --release --manifest-path rust/Cargo.toml --bin mastercoin-shielded-wallet --bin mastercoin-swap
./rust/target/release/mastercoin-shielded-wallet denom-plan --split-denominations --amount 12345 --max-outputs 8
./rust/target/release/mastercoin-swap privacy-check --socks5 127.0.0.1:9050   # needs a local Tor; expect graceful error without one
```

Expected new-test count if green: denom 5, shielded SOCKS/fresh-note 4,
swap SOCKS 4, journal reuse 1 (+ pre-existing journal/timing suites
unharmed). GitHub Actions on the draft PR for this verify branch is the
tester of record; this pack must be re-marked with real counts before
anyone treats "covered" above as "passing".

## 7. Twelve-item security checklist (repo security rules, affected code)

1. **Omni balances / absolute CLTV:** N/A — no Omni tx, locktime, or
   script changes in the diff (all transport/planner/journal).
2. **P2PKH/P2SH destinations (witness ignored on mainnet Omni):** N/A —
   no new Omni destinations; journal guard compares existing SPKs only.
3. **Reorg/rollback with the journal:** journal changes are additive
   pre-save checks; no new crediting path. The unguarded `save` callers
   (§4) mean reuse state can still be written, but rollback semantics
   are untouched.
4. **Replay:** no deposit/bundle/signature material added. SOCKS tokens
   are intentionally replayable per session (that is the linkage point
   in A3, an operator-policy matter).
5. **Nullifiers bound to the note:** untouched; planner emits amounts
   only, constructs no notes/proofs.
6. **Anchors against real roots:** untouched; no anchor/root code in diff.
7. **Network bound and compared:** no new network logic. Note the
   planner and guards are network-agnostic and cannot distinguish
   mainnet from signet use — acceptable for client-side policy helpers,
   worth stating so nobody treats `denom-plan` output as network-checked.
8. **Untrusted counts capped before allocating:** planner allocation is
   digit-bounded, cap merge shrinks before shuffle; mock-test reads use
   peer-supplied length bytes (≤255 by construction). `check_address_reuse`
   loads the whole journal per save — bounded by local journal size,
   local-trust input. No count-driven allocation from network peers added.
9. **Crash consistency (reserve before broadcast):** no broadcast added.
   `save_guarded` checks *before* `save` ✔ ordering, but live flow
   doesn't call it (§4), so the consistency story is unchanged from base.
10. **Bounds at 0 / MAX / 0xffff:** 0 handled everywhere (amount 0,
    jitter 0, guard 0, cap 0→1). **Failures:** `jitter_delay_ms(u64::MAX)`
    panics (§3); token length boundary is 255 (RFC byte) and checked ✔;
    `u64::MAX` amount and `usize::MAX` cap in the planner are safe by
    reading but only `usize::MAX` cap is tested. No `0xffff`-typed field added.
11. **Exact script push encodings:** N/A, no scripts constructed; SPKs
    are compared as opaque bytes (`hex::encode` equality), which is the
    correct conservative choice for reuse detection.
12. **Mutation check (delete a critical check ⇒ a test fails):**
    deleting the onion fail-closed block ⇒ `onion_target_refused_without_proxy`
    fails in both crates ✔; deleting the RFC 1929 send ⇒
    `…_token_sent_as_password` fails ✔; deleting `check_address_reuse`'s
    body ⇒ `test_journal_address_reuse_guard` fails ✔ (but production
    wouldn't notice, §4); deleting `fresh_note_exit_guard`'s check ⇒ its
    unit test fails ✔ (production likewise, §3); **deleting the jitter
    call or `jitter_delay_ms` body ⇒ no test fails ✘**; deleting the
    planner shuffle ⇒ `seeded_plan_is_deterministic_and_shuffled` fails
    for its one seed ✔ (probabilistically, pinned deterministic seed).
    Follow-ups must add jitter bound tests and wiring (integration)
    tests for both guards, or the mutation criterion stays cosmetic for
    three of four features.

Consensus/activation: diff touches only `rust/` wallet/swap client code;
no `src/omnicore`, no activation parameter, no
`FORCE_EXIT_ACTIVATION_BLOCK` movement. Nothing here needs the
two-verdict consensus rule, but §§3–4 mean the PR's own description
overstates shipped behaviour until the guards are wired.

## 8. Conclusions for the PR author (evidence, not a verdict)

Blocking-before-merge candidates, in order:

1. Wire `fresh_note_exit_guard` into the exit/send path using
   `wallet.min_exit_epochs` (and error surfaces), or rename/relabel the
   feature as library-only and drop the CLI flag. (§3, A5)
2. Route `live.rs`/`daemon.rs` journal saves through `save_guarded`
   (deciding the `allow_reuse` policy per site), or fold the check into
   `save`. (§4, A6)
3. Decide A1: when a token is configured and the proxy selects NO-AUTH,
   fail closed or surface a machine-visible downgrade; add the test.
4. Fix/test the jitter `u64::MAX` panic and add any jitter tests at all. (§3, #12)

Non-blocking: trailing-dot `.onion.` check (A2), error-message
destination truncation (§4), planner description should say
"standard-valued notes", not amount-hiding (A4), per-operation token
guidance in `--help` (A3), distinct-token wire test, planner
`u64::MAX` test.

What is solid: the RFC 1928/1929 wire implementation reads correct in
both copies and is mock-tested on the wire; onion fail-closed covers
the legacy wrappers (a real upgrade over base for every existing
caller); the planner's conservation arithmetic is exact and
overflow-safe by construction; both new guards' predicates are correct
and unit-tested — they are simply not connected yet.

— Verify pack ends. Status: **NOT TESTED in-seat (no cargo)**; no code
changed; PR branch untouched; QA verdict belongs to Muse.
