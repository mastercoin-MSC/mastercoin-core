# Verify pack — PR #498 proof-request length/count allocation bound

Refs #467, #306. Docs-only verify pack; no code changes in this job.
This is evidence, not a QA verdict. No audit claim is made.

## 1. Re-pinned head

| Item | Value |
|---|---|
| PR branch (local ref) | `origin/muse/20261219-0755-shielded-oom-fix` |
| Head SHA (re-pinned this run) | `73300d8a1629438724fba67f2b0d57c4367a6e68` |
| Head commits | `73300d8a16` test hostile u16 counts; `78199fea1f` bound counts by remaining input |
| Base at diff time | `origin/main` (`084df34991` on this job branch) |
| Diff | 7 files, +274: 3 shielded sources ×2 mirrors + 1 new test file |

Checked with `git rev-parse origin/muse/20261219-0755-shielded-oom-fix`
and `git diff origin/main...<head>`. Sandbox cannot reach github.com, so
the PR number/title mapping rests on the branch name and commit messages
plus the task brief; the SHA above is the object actually verified.

## 2. The bound: form, value, rationale

There is no single named cap constant for the new checks. The bound is
**remaining-input proportionality**, applied immediately before every
guarded `Vec::with_capacity(count)` in the touched parsers:

```
if cur.remaining() < count.saturating_mul(MIN_WIRE_BYTES_PER_ELEM) { return Err(..) }
let v = Vec::with_capacity(count);
```

Rationale, in code: a count is only believable if the bytes it claims
are actually present. `remaining()` is `data.len() - pos`
(`shielded_v2.rs:190-192` and mirrors). `saturating_mul` prevents
overflow of the check itself at `u32::MAX`/`u16::MAX` counts. Because
allocation precedes the per-element reads, checking first is the whole
point: a tiny hostile buffer can no longer force an allocation larger
than roughly `input_len / MIN_WIRE` elements. Pre-existing absolute caps
still apply where present: `MAX_WIRE_INPUTS/OUTPUTS/EXITS = 256`
(`shielded_v2.rs:127-129`), `MAX_WIRE_RING_SIZE = 65_536`
(`shielded.rs:68`).

### Guarded allocation sites (PR head, `rust/crates/mastercoin-shielded/src/`)

| Entry point | Count field | Check at | Alloc at | Min wire/elem | Extra cap |
|---|---|---|---|---|---|
| `ProveV2Request::deserialize` | `ring_len: u32` | shielded_v2.rs:716 | :722 | 66 (33+33) | none (see G1) |
| ″ | `num_inputs: u16` | :730 | :733 | 84 (4+4+8+4+32+32) | 256 |
| ″ | `num_outputs: u16` | :752 | :755 | 81 (8+4+32+33+4) | 256 |
| ″ | `num_exits: u16` | :773 | :776 | 14 (4+8+2) | 256 |
| `ProveM2Request::deserialize` | `acnt: u16` allowed ids | shielded_m2.rs:363 | :369 | 4 | none |
| ″ | `n_notes: u32` pool notes | :376 | :382 | 66 | none (see G1) |
| ″ | `n_in: u16` | :389-390 | :394 | 80 | 256 |
| ″ | inner `k: u16` ring_indices | :397 | :400 | 4 | 65_536 |
| ″ | `n_out: u16` | :419-420 | :424 | 113 (8+4+32+32+33+4) | 256 |
| ″ | `n_ex: u16` | :443 | :446 | 14 | 256 |
| `ShieldedTransfer::deserialize` (v1 neighbour) | `num_outputs: u16` | shielded.rs:307 | :313 | 80 (4 len + ≥76 blob) | none |

Each minimum was re-derived from the fields read per iteration in the
loop directly below the allocation; all match the wire bytes consumed
before any variable-length tail, so the check never rejects a
well-formed request whose bytes are present, and never admits a count
whose minimum bytes are absent. Identical hunks land in the mirrored
`contrib/mastercoin/poc-rs/src/{shielded,shielded_m2,shielded_v2}.rs`;
`diff --no-index` between each rust/ and poc-rs pair on the PR head is
empty (byte-identical), satisfying the shielded mirror rule.

### Entry-point census

Proof-request wire entry points in the touched code:

1. `ProveV2Request::deserialize` — called from poc-rs `main.rs:407`.
2. `ProveM2Request::deserialize` — called from poc-rs `main.rs:588`.
3. `ShieldedTransfer::deserialize` (v1 transfer, not a prove request but
   touched by the same PR) — poc-rs `main.rs:234`, `shielded.rs:754`.

Every `Vec::with_capacity` driven by an untrusted count in these three
functions is preceded by the remaining-input check (table above). The
other deserializers in the same files (`ShieldedTransferV2`,
M2 transfer, proofs) were already bounded by the predecessor work
(`num_inputs > MAX` + `with_capacity(n.min(remaining()/elem))`,
e.g. shielded_v2.rs:373-410, shielded_m2.rs:259-316) and are unchanged
by #498. Allocations from already-parsed in-memory structs
(`input_witnesses.len()`, fixed sizes) are not wire-driven.

## 3. Named gap list (residual, not fixed by #498)

- **G1 — no absolute cap on the two `u32` counts.** `ring_len`
  (shielded_v2.rs:716) and `n_notes` (shielded_m2.rs:376) are bounded
  only by remaining input. A caller that already holds a huge buffer
  gets a proportional allocation (~1× wire size in memory). This kills
  the tiny-buffer OOM amplification, which is the PR's claim, but there
  is no `MAX_WIRE_RING`-style ceiling on prove-request ring/pool size.
- **G2 — inner `ev_len` in prove paths has no envelope cap.**
  `ProveV2Request` (shielded_v2.rs:761-762) and `ProveM2Request`
  (shielded_m2.rs:431-432) copy `read_exact(ev_len)?.to_vec()` with no
  `MAX_WIRE_ENVELOPE_BYTES` (131_072) check, unlike the transfer paths
  (shielded_v2.rs:265, shielded_m2.rs:294). `read_exact` bounds the copy
  by bytes actually present, so this is not an allocation amplification,
  but a single output envelope in a prove request may exceed the
  128 KiB envelope ceiling enforced elsewhere.
- **G3 — exit-address `alen: u16`** in both prove parsers is bounded
  only by `read_exact` against remaining input. Bounded by input size;
  named for completeness.
- No site was found that allocates from an untrusted count *before* its
  check within the three touched functions. G1–G3 are bound-by-input
  residuals, not allocate-before-check holes.

## 4. Canonical attack + boundary behaviour

The PR ships the attack as tests:
`rust/crates/mastercoin-shielded/tests/prove_request_oom_regression.rs`
(11 tests): `u32::MAX` ring/pool counts with zero payload, counts
larger than remaining, `u16::MAX` inner counts, truncated/empty
buffers, and two valid-minimal requests that must still parse.

**Execution status in this job: NOT BUILT / NOT TESTED.** Steps 3–4
were attempted on 20 Dec 2026 in a throwaway worktree at the pinned
head; the Rust toolchain is absent from this sandbox, so the attack
tests and the mutation test-run could not execute. Terminal evidence
(verbatim, trimmed):

```text
$ git worktree add wt498b 73300d8a1629438724fba67f2b0d57c4367a6e68
HEAD is now at 73300d8a16 test(shielded): hostile u16-count regression tests for prove requests
$ git -C wt498b rev-parse HEAD
73300d8a1629438724fba67f2b0d57c4367a6e68

$ cargo test --release --manifest-path wt498b/rust/Cargo.toml -p mastercoin-shielded --test prove_request_oom_regression
cargo : The term 'cargo' is not recognized as the name of a cmdlet, function, script file, or operable program.
    + CategoryInfo          : ObjectNotFound: (cargo:String) [], CommandNotFoundException
$ Get-Command cargo   # (also rustc/rustup, ~/.cargo/bin, C:\Rust, D:\Rust, scoop)
# no output — toolchain not installed; sandbox cannot reach github.com to install it

$ Get-Command winget,choco,scoop,rustup,cargo,rustc
Name       Source
winget.exe C:\Users\lucky\AppData\Local\Microsoft\WindowsApps\winget.exe   # only winget present
$ winget search rustup --accept-source-agreements
Program 'winget.exe' failed to run: The file cannot be accessed by the system
    + CategoryInfo          : ResourceUnavailable: (:) [], ApplicationFailedException
# install route blocked by the sandbox as well; no rust-toolchain pin in the repo
```

What was executed instead, in that worktree: (a) a textual ordering
probe confirming the `ring_len.saturating_mul(66)` guard (offset 27482)
precedes `Vec::with_capacity(ring_len)` (offset 27682) in
`shielded_v2.rs`; (b) the mutation edit itself — deleting the
shielded_v2.rs:716-721 remaining-input check applied cleanly
(`bound removed OK`), and `git -C wt498b checkout -- .../shielded_v2.rs`
restored the file (`git status` clean, worktree then removed). The
mutated *test run* was not executed for the same toolchain reason, so
checklist item 12 remains open, not passed. Do not treat §4's table as
a test result. Reproduce on any host with a Rust toolchain:

```sh
git worktree add wt498 73300d8a1629438724fba67f2b0d57c4367a6e68
cargo test --release --manifest-path wt498/rust/Cargo.toml \
  -p mastercoin-shielded --test prove_request_oom_regression
# Mutation check: delete shielded_v2.rs:716-721, rerun — the oversized
# test must fail — then: git -C wt498 checkout -- . ; git worktree remove --force wt498
```

Expected behaviour, derived from the guard predicates and cross-checked
with an independent predicate truth-table run (Python, this job):

| Case | Predicate outcome |
|---|---|
| `ring_len = u32::MAX`, 0 bytes remaining | Err before alloc (`saturating_mul(66)` ≫ remaining) |
| count = 0 | passes check, zero-capacity alloc, parses if rest valid |
| count at cap (256 inputs/outputs/exits) with exact minimum bytes | passes; then per-element reads validate |
| count = cap+1 (257) | Err on the `MAX_WIRE_*` cap regardless of remaining |
| count claims 2 notes, 66 bytes present | Err (needs 132) |
| `k = u16::MAX` ring indices, short input | Err at shielded_m2.rs:397 |

## 5. Security checklist (12 items, Antony 16 Dec 2026)

| # | Item | Applies? | Finding |
|---|---|---|---|
| 1 | CLTV vs CSV (Omni address balances) | No | No scripts touched |
| 2 | P2PKH/P2SH destinations only | No | No destinations touched |
| 3 | Reorg/rollback of credits | No | Parser only, no state |
| 4 | Replay of deposits/bundles/leaves | No | No acceptance logic changed |
| 5 | Nullifiers bound to note | No | Nullifier bytes only read after count checks |
| 6 | Anchors vs real roots | No | Ring contents not validated by this PR (pre-existing) |
| 7 | Network bound/compared | No | No network field |
| 8 | **Untrusted counts capped before allocating** | **Yes** | Core of PR; verified site-by-site in §2, residuals G1–G3 |
| 9 | Crash consistency / reserve before broadcast | No | No writes or broadcast |
| 10 | Bounds at 0, max, 0xffff | Yes | 0 and u32/u16 max covered by shipped tests; executed status NOT TESTED here (§4) |
| 11 | Exact script push encodings | No | No scripts |
| 12 | Mutation: deleting check fails a test | Yes | Procedure specified in §4; NOT RUN here (no toolchain) — remains an open verification step, not a pass |

## 6. What was and was not done

Done: re-pinned head SHA; diff and file:line audit of every guarded
allocation; entry-point census; mirror-parity check; independent
boundary truth table; throwaway-worktree attempt at steps 3–4 with
terminal evidence and a mutation edit/restore cycle (§4); this doc.
Not done: building or running any Rust test and the mutated test run
(no `cargo` in sandbox — NOT TESTED), and any GitHub posting. GitHub
Actions on the eventual draft PR / PR #498's own CI is the tester of
record for the commands in §4.
