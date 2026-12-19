# PR #466 — CI verification (job muse/20261219-1514-supply-466-ci-verify)

Subject: `cca2e95669` feat(shielded): public supply check — strongest
verifiable supply invariant (row 3), carried onto this branch as
`adbd0e2551` (clean cherry-pick onto `origin/main` @ `53b1130583`).

## Test results — NOT TESTED in sandbox (no Rust toolchain)

This sandbox has no `cargo`/`rustc` on PATH and no `~/.cargo/bin`
(`Get-Command cargo` → not recognized). Per lane rules this is
**NOT TESTED** locally; the host runner's `host_build` block is the
test signal. Exact targeted commands for the host:

```sh
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded supply_check
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded --test supply_check_e2e
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded
cargo build --release --manifest-path rust/Cargo.toml --bin mastercoin-supply-check
```

Test inventory in the change set (6 tests, read at `cca2e95669`):

| Test | Location | Kind |
|---|---|---|
| `positive_scenario_passes` | `rust/crates/mastercoin-shielded/src/supply_check.rs:946` | unit, happy path (locked=bound=110000, exited_backed=100000) |
| `negative_scenario_fails` | `supply_check.rs:956` | unit, attack: 1_000_000-sat note vs 10_000-sat output must FAIL `under-backed` |
| `view_roundtrips_through_text` | `supply_check.rs:972` | unit, text round-trip |
| `peg_in_transfer_exit_passes_through_tool` | `rust/crates/mastercoin-shielded/tests/supply_check_e2e.rs:38` | e2e through real `mastercoin-supply-check` bin, exit 0 / `SUPPLY CHECK: PASS` |
| `under_backed_anchored_state_fails_through_tool` | `supply_check_e2e.rs:60` | e2e attack, exit 1 / `SUPPLY CHECK: FAIL` |
| `double_bound_vault_fails` | `supply_check_e2e.rs:82` | e2e attack: one vault backing two notes must FAIL `one note one vault` |

Attack-test rule (Security A): SATISFIED by inventory — 3 of 6 tests
are adversarial (under-backed anchor, double-bound vault, tool-level
under-backed). No test was executed here, so this is inventory only,
not a pass claim. Muse QA owns the verdict.

## Why PR #466 got ZERO GitHub check runs

At the #466 head (`cca2e95669`, parent `4343802092` on the #306
branch `muse/20261217-306-force-exit-build`), every auto-triggered
workflow gated `pull_request` on base branch `main`/`maintained`:

| Workflow (at `cca2e95669`) | Trigger gate |
|---|---|
| `.github/workflows/rust-crates.yml:11` | `pull_request: branches: [main, maintained]` + `paths: rust/**` |
| `.github/workflows/shielded-ci.yml:12-14` | `pull_request: branches: [main, maintained]` |
| `.github/workflows/gui-ci.yml:11-12` | `pull_request: branches: [main, maintained]` |
| `.github/workflows/linux-ci.yml:15-17` | `pull_request: branches: [main, maintained]` + `paths: src/**…` |

Push triggers were likewise `branches: [main, maintained]` (plus
`ci/**` for linux/gui), so pushing `muse/20261218-1811-public-supply-check`
alone also matched nothing. #466 is a single commit stacked directly
on #306's `4343802092` (2026-12-18 18:53), which only reached `main`
via PR #416 on 2026-12-19 05:27 — after #466 was opened. With a
stacked (non-`main`) base, no `pull_request` filter matched, hence
zero check runs. (Base branch itself is not visible from local refs;
the stacked-base reading is the only one consistent with zero runs —
a `main`-based PR would have matched `rust-crates.yml` on `rust/**`.)

The fix already landed on `main` via PR #372 (`feb582dc86`,
2026-12-17): `dec3bd2575`, `2a0c9e4f7a`, `fa348887c9`, `315e3e7c83`
removed the `pull_request.branches` filters from all four workflows.
#466's tree predates that merge and never merged `main`, so the fix
never reached its head.

## Fix applied on this branch

No workflow edit was needed: cherry-picking `cca2e95669` onto
current `origin/main` (`53b1130583`) puts the change set on the
already-fixed triggers. On this branch, a PR to `main` matches
`rust-crates.yml` (`pull_request` paths `rust/**`, 5 of 6 files) and
`shielded-ci.yml`/`gui-ci.yml` (unfiltered `pull_request`);
`linux-ci.yml` correctly skips (no `src/**` paths). Note:
`shielded-ci.yml` steps only run `contrib/mastercoin/poc-rs` — the
supply-check crate is exercised by `rust-crates.yml`'s
`cargo test --manifest-path rust/Cargo.toml`.

## Omni-pitfalls checklist (Security B) — read-only checker, code-read only

1. Balances/addresses, CLTV: N/A (no balance mutation; exit CLTV is input data checked via harness scenario).
2. Witness/Exodus/lock/empty destinations: N/A (no tx construction; checker consumes public view text only).
3. Reorg rollback: N/A (stateless read-only check, no journal/credits).
4. Replay: PASS-by-design (double-bound vault and reused binding rejected; `double_bound_vault_fails`).
5. Nullifier/seed binding: PASS-by-design (exit reports bind nullifier+note; exercised in positive e2e).
6. Anchors vs real roots: PASS-by-design (checkpoint payload roots recomputed over bindings; under-backed re-anchor still FAILs on chain values).
7. Network bound: N/A (no network parameter in public view format).
8. Untrusted-byte counts capped: NOT VERIFIED (parser caps not audited in this pass; host QA item).
9. Crash consistency: N/A (read-only tool, no broadcast/persist).
10. Bounds 0xffff/i64::MAX/zero/property-0: NOT VERIFIED (no boundary tests in the 6-test inventory; host QA item).
11. Script push encodings: N/A (no script construction).
12. Mutation check: NOT RUN (no toolchain; deleting the bound-sum increment should break `positive_scenario_passes` — host QA item).

No audit claims are made in this report (Security C).
