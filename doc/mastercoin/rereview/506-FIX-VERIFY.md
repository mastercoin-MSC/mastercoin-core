# Verify pack — PR #593 (#506 swap lock view-secret conveyance)

- **QA verdict:** PENDING — Muse owns QA verdicts. This pack is evidence
  only; it does not declare a QA pass.
- **Job:** `20261219-1925-mcb-fix-506-swap-lock-view-secret` (author seat,
  Lenovo, 19 Dec 2026); verified by job `20261219-2062-mcb-verify-534-506-539`
  (Mac seat, 19 Dec 2026). Docs only — no PR branch was modified.
- **This pack's branch:** `muse/20261219-2062-verify-534-506-539` from
  `origin/main` `084df34991e1f84fb86fc325f4e3667ef629813e`.

Scoped claim tested here (per verify job): the maker's Monero lock view
secret must reach the taker without being exposed to logs, unrelated RPC
responses, or error paths. The PR diff in fact contains three changes;
§5 separates the in-scope conveyance fix from the two riders.

## 1. Pinned head and diff

| Item | Value |
|---|---|
| PR | [#593](https://github.com/mastercoin-MSC/mastercoin-core/pull/593), draft, OPEN, MERGEABLE |
| Branch | `muse/20261219-1925-506-swap-lock-view-secret-fix` |
| Pinned head | `55b4fbe166982296e029c4dcc31481aa1eef376d` (matches `origin/...` and PR `headRefOid` at fetch) |
| Head subject | `fix(swap): convey lock view secret to taker so XMR refund sweep works on maker abort (refs #506)` |
| Merge-base | `084df34991...` = fetched `origin/main` (ahead 1, behind 0) |
| Diff | 8 files, +493 / −59 |

Files: `src/bin/mastercoin-swap.rs`, `src/daemon.rs`, `src/live.rs`,
tests `all_swap_use_cases_e2e.rs`, `lock_view_secret_conveyance.rs` (new),
`monero_refund_recovery.rs`, `stage_d_daemon_e2e.rs`,
`stage_e_live_and_recovery.rs`. All under `rust/crates/mastercoin-swap/`.

## 2. CI status (visible via PR checks at fetch)

All 7 checks pass on the pinned head:

- Shielded Layer poc-rs (ubuntu-latest) pass 45s; (windows-latest) pass 49s
  — run `50559958497`
- Workspace (macos-latest) pass 23m36s; (ubuntu-latest) pass 21m0s;
  (windows-latest) pass 24m30s — run `50559958497`
- build-and-test-qt pass 2m14s — run `50559958479`
- shielded-tests pass 1m32s — run `50559958441`

## 3. Targeted tests run on this seat (Mac)

These tests bind loopback TCP; the sandbox denies `bind` ("Operation not
permitted"), so they were run unsandboxed (localhost only). Sandboxed
attempt failed environmentally before any assertion; unsandboxed results:

- `cargo test --manifest-path rust/Cargo.toml -p mastercoin-swap --test lock_view_secret_conveyance`
  → **2 passed** (`taker_receives_lock_view_secret_matching_quoted_view_key`
  incl. raw-quote absence and `Debug` redaction asserts;
  `maker_without_matching_lock_view_secret_refuses_propose` incl.
  wrong-secret refusal).
- `... --test monero_refund_recovery -- xmr_funding_is_gated_on_confirmed_btc_lock maker_sweep_confirmation_floor_closes_single_conf_window`
  → **2 passed**.
- `... --test stage_e_live_and_recovery -- test_stage_e_crash_recovery_witness_extraction_xmr_sweep_and_csv_refund`
  → **1 passed** (now asserts 5-conf claim → `InsufficientConfirmations
  { need: 6 }` on resume, sweep at 6).

The bin builds with 5 warnings (unused `btc_min_confs`/`xmr_min_confs` in
one maker arm; the same parses exist unused on `main` — pre-existing,
cosmetic). Full suites not run locally per job rules; CI covers them.

## 4. Secret-exposure audit (grep of the diff and touched files)

Secret-bearing field: `xmr_lock_view_sk_le` (new on `MakerConfig` as
`Option`, on both proposal responses as `[u8;32]`). Every touchpoint in
the diff was traced:

| Surface | Finding |
|---|---|
| `GET /swap/quote` response | **Clean.** Quote carries only `maker_xmr_view_pk` (public). New test fetches the raw quote body and asserts the secret hex is absent. |
| `POST /swap/propose` and `/swap/propose_shielded` 200 responses | **Intended disclosure to the taker only**, after DLEQ/capacity/duplicate checks. Maker fails closed first: `lock_view_secret_le()` verifies the secret opens `xmr_view_pk`; absent/mismatched → fixed-string 503, no record persisted, no lock address handed out. |
| `GET /swap/status/<id>` | **Clean.** Returns id/status/addresses/flags only; records never hold the lock secret. |
| `Debug` formatting | **Clean.** Both proposal structs drop derived `Debug` for manual impls printing `"[redacted]"`; `MakerConfig`/`MakerLiveBackend` have no `Debug` derive. (Journal secrets `Debug` was already redacted pre-PR.) |
| Logs / stdout | **Clean in diff.** No `println!`/`eprintln!` of the secret or of any proposal struct; bin taker output is field-by-field JSON without the secret; main error print is `error: {e}` fed only by the error strings below. |
| Error paths (new) | **Clean.** "maker did not convey xmr_lock_view_sk_le…", pk-mismatch, and maker 503/500 bodies are fixed strings with no secret/body echo. `parse_json_hex32` errors name the key and hex char/position only, and conveyance-parse failure is remapped to the fixed string. Maker persist-failure path scrubs the response buffer before `write_error`. |
| Error paths (residual) | Taker non-200 path still echoes the body: `propose HTTP {code}: {body}` → `SwapError::Rpc` → bin stderr. Honest-maker error bodies are fixed strings and the secret only ever appears in 200 bodies, so no leak in honest flows; a buggy/malicious maker could put the secret in a non-200 body and the taker would print it. Low (maker is originator, taker is intended recipient) — see D3. |
| At rest (journal) | Maker journal now also falls back to the config secret (`live.xmr_view_sk_le.or(config…)`). Journal dir `0700`, files `0600` + fsync-rename (pre-existing). Same-user exposure only. |
| In memory | `Drop` zeroization added on `MakerConfig`, both proposal responses (backend already had it); raw hex/response `String` buffers scrubbed after send/parse via the codebase's existing `as_bytes_mut` zeroize pattern. `Clone` copies exist as required by the API; each copy zeroizes on drop. |
| Taker validation | Both taker flows check `monero_public_from_secret_le(conveyed) == quote.maker_xmr_view_pk` **before any XMR funding**; mismatch aborts with a fixed-string error. |
| Transport | Plain HTTP over `TcpListener` (pre-existing daemon design; `--socks5` supported). The view secret crosses in cleartext unless deployed over Tor/VPN/TLS. Impact ceiling: a view key grants visibility/linkability of the 2-of-2 lock wallet, never spend authority. See D4. |

## 5. Scope beyond the title (riders in the same commit)

1. **F3 sweep floor (enforced):** `DEFAULT_BTC_SWEEP_MIN_CONFS = 6`,
   `effective_btc_sweep_min_confs()` raises any configured value to ≥6;
   applied at maker sweep (`daemon.rs:1518`) and journal resume
   (`live.rs:789`); bin defaults and usage text 1 → 6. Behavior change
   beyond the PR title; tests updated and passing (see §3).
2. **F2 funding gate (API only — not wired):** `VerifiedBtcLock` token +
   `verify_btc_lock_confirmed()` + `fund_monero_lock_after_btc_lock()`
   are added and unit-tested, but the taker path still calls raw
   `fund_monero_lock(...)` (`daemon.rs:2858`) and
   `verify_btc_lock_confirmed` has **no production caller**. The doc
   comment "Taker paths must use this function" is therefore not yet
   true of the daemon taker flow. See D2.

## 6. Security checklist (item by item)

Rule A (attack tests): **PASS for conveyance + F3; PARTIAL overall.**
Concrete refusals tested: maker without secret refuses propose; wrong
secret refuses propose; quote/`Debug` leak guards; shallow-claim sweep
refused at 5 confs (`need: 6`); F2 gate refuses funding before
confirmation (test-level only, D2).

- B1/B2/B5/B6/B7/B10/B11: **N/A** — swap daemon coordination, no Omni
  balance/script/anchor surface changed (existing DLEQ/adaptor checks
  untouched except response parsing).
- B3 reorgs: **PASS (improved)** — F3 six-confirmation maker sweep floor
  closes the 1-conf reorg window on both live sweep and resume.
- B4 replay: **PASS (unchanged)** — duplicate `swap_id` finalize (409) and
  idempotent-settle guards pre-existing, untouched.
- B8 caps: **PASS (unchanged)** — `http_call` response-size cap and
  daemon body caps pre-existing; diff adds no unbounded read.
- B9 reserve-before-broadcast / funding order: **FAIL (D2)** — XMR
  funding is not yet gated on a verified-confirmed BTC lock in the
  production taker path (see §5.2).
- B12 mutation: **PASS** — mutated/wrong view secret (maker-side and
  taker-side pk checks) and missing conveyance are refused before
  funding.
- Rule C audit claims: **PASS** — diff references audit/QA issue numbers
  as provenance ("audit #481 F1", "QA #548 FU-1/FU-2"); no
  audited/certified claim.
- Quarantine: **PASS** — swap crate only; no EVM/Arbitrum, QSB, #38/#294,
  covenant, or activation change; `FORCE_EXIT_ACTIVATION_BLOCK`
  untouched.

## 7. Remaining defects (report only; no code changed here)

- **D1 (functional gap): taker-side durability.** The bin `taker-swap`
  flow validates the conveyed secret then discards it with the proposal
  struct; nothing persists it taker-side (no taker journal write), so a
  taker process restart after maker abort still cannot sweep from this
  binary. Library callers receive the secret in-process and can sweep
  while alive. Conveyance itself works; durable taker recovery wiring is
  follow-up work.
- **D2 (stated-vs-actual): F2 gate unwired** (§5.2). Either wire
  `verify_btc_lock_confirmed` + `fund_monero_lock_after_btc_lock` into
  both taker flows or correct the doc comments; do not merge on the
  strength of the F2 comment alone.
- **D3 (low): non-200 body echo** to taker stderr (§4 residual). Scrub or
  drop the body on the propose error paths for defense in depth.
- **D4 (deployment): cleartext transport** (§4). Document/require
  Tor/VPN/TLS for maker–taker links, or accept view-key linkability
  exposure explicitly.
- Cosmetic: 5 bin warnings (§3); pre-existing unused parses in one arm.
