# Remainder report — shielded parse-bounds fix (PR #477 audit)

- **Job:** `20261219-1030` (remainder of parent `20261219-1030` / seat job
  `20261219-0755`). Source audit: PR #477,
  `doc/mastercoin/rereview/SHIELDED-PARSING-AUDIT.md` (DeepSeek parsing audit).
- **Verdict of this remainder pass: no code change.** The earlier fix on
  branch `muse/20261219-0755-shielded-oom-fix` (commit `78199fea1f`,
  "shielded: bound proof-request count allocations by remaining input")
  already covers every in-scope site from Findings 1, 2 and 4, in both the
  crate and the poc-rs mirror, with regression tests. This branch therefore
  carries only this report so the draft PR can serve as the remainder
  record. Nothing here declares QA-passed; Muse owns the verdict.

## Site-by-site dedupe (Findings 1, 2, 4 vs `78199fea1f`)

Base check: the three shielded files on current `main` are blob-identical
to the 0755 commit's pre-images (`shielded.rs` `5cc175b`,
`shielded_m2.rs` `cd24bb6`, `shielded_v2.rs` `b9727b3`), so the 0755 diff
applies to exactly the code audited. Post-images are blob-identical
between `rust/crates/mastercoin-shielded/src/` and
`contrib/mastercoin/poc-rs/src/` (`1a51ed8`, `28095f1`, `2a26b9f`), so
mirror parity holds by construction.

| Audit site | Field | Fixed by 0755? | Bound added before `Vec::with_capacity` |
|---|---|---|---|
| Finding 1 — `shielded_v2.rs` `ProveV2Request::deserialize` | u32 `ring_len` | Yes | `remaining() < ring_len * 66` → `Err` |
| Finding 2 — `shielded_m2.rs` `ProveM2Request::deserialize` | u32 `n_notes` | Yes | `remaining() < n_notes * 66` → `Err` |
| Finding 4 — `shielded.rs` `ShieldedTransfer::deserialize` | u16 `num_outputs` | Yes | `remaining() < num_outputs * 80` → `Err` |
| Finding 4 — `shielded_v2.rs` `ProveV2Request` | u16 `num_inputs` | Yes | `> MAX_WIRE_INPUTS` or `remaining() < n * 84` → `Err` |
| Finding 4 — `shielded_v2.rs` `ProveV2Request` | u16 `num_outputs` | Yes | `> MAX_WIRE_OUTPUTS` or `remaining() < n * 81` → `Err` |
| Finding 4 — `shielded_v2.rs` `ProveV2Request` | u16 `num_exits` | Yes | `> MAX_WIRE_EXITS` or `remaining() < n * 14` → `Err` |
| Finding 4 — `shielded_m2.rs` `ProveM2Request` | u16 `acnt` | Yes | `remaining() < acnt * 4` → `Err` |
| Finding 4 — `shielded_m2.rs` `ProveM2Request` | u16 `n_in` | Yes | `> MAX_WIRE_INPUTS` or `remaining() < n * 80` → `Err` |
| Finding 4 — `shielded_m2.rs` `ProveM2Request` (per input) | u16 `k` (`ring_indices`) | Yes | `> MAX_WIRE_RING_SIZE` or `remaining() < k * 4` → `Err` |
| Finding 4 — `shielded_m2.rs` `ProveM2Request` | u16 `n_out` | Yes | `> MAX_WIRE_OUTPUTS` or `remaining() < n * 113` → `Err` |
| Finding 4 — `shielded_m2.rs` `ProveM2Request` | u16 `n_ex` | Yes | `> MAX_WIRE_EXITS` or `remaining() < n * 14` → `Err` |

That is all 11 count-driven `Vec::with_capacity` sites in the three named
deserializers (4 in `ProveV2Request`, 6 in `ProveM2Request`, 1 in legacy
`ShieldedTransfer`), each in both mirrored trees (22 hunks total). An
independent crate-wide `with_capacity` scan found no other untrusted-count
pre-allocation inside these deserializers: the remaining wire lengths
(`ev_len`, `ob_len`, `rp_len`, `bp_len`, `addr_len`/`alen`) all go through
`Cursor::read_exact`, which rejects `n > remaining()` before any copy, so
they are bounded by the input length already (audit Surface 8 concurs).

Multiplier soundness (minimum wire bytes per element, re-derived from the
parsers): ring/pool note 66 = 33+33; V2 input 84 = 4+4+8+4+32+32; V2
output 81 = 8+4+32+33+4; M2 input 80 = 2+2+8+4+32+32 (ring indices extra);
M2 output 113 = 8+4+32+32+33+4; exit 14 = 4+8+2; legacy output 80 = 4-byte
length prefix + 76-byte minimum output blob (33+33+4+4+2). Each check
therefore rejects only buffers too short to contain the claimed elements;
well-formed inputs are unaffected, and hostile counts return `Err` instead
of aborting in the allocator. The pattern matches the existing
`ShieldedTransferV2::deserialize` style (MAX_WIRE_* cap plus
remaining-bytes bound).

Regression tests added by 0755:
`rust/crates/mastercoin-shielded/tests/prove_request_oom_regression.rs`
(9 tests: oversized `u32::MAX` counts, count-larger-than-remaining,
truncated/empty buffers, oversized inner `ring_indices`, huge legacy
output count, plus valid-minimal-request round-trips for both codecs).

## Finding 5 (corpus routing) — not in this base; audit byte appears wrong

PR #467 (`muse/20261218-1640-shielded-fuzz-harness`, head `6618661d63`)
has **not** merged into this branch's base: there is no
`rust/crates/mastercoin-shielded/fuzz/` tree on `main`, and the harness
commit is not an ancestor of HEAD. Per the task, that branch is left
untouched.

For the record, the committed case was read back raw (two independent
routes, `git show` and `git cat-file blob`, both via binary subprocess):
37 bytes, hex
`8600000000010000002100a0a0a0a0a0a0000000000000000000000000000000005b86d586`.
The first byte is `0x86`, and `0x86 % 8 == 6`, so `note_parse` case 6
(`ProveV2Request::deserialize` on `&data[1..]`) **is** reached, with
`ring_len = 0x5B86D586` (1,535,563,142). The audit's Finding 5 rests on a
hex dump showing `0x3F` (`?`) wherever the raw bytes are `0x86`/`0xA0`,
which looks like a lossy text read. On the raw bytes, no first-byte fix is
needed on #467 either; flagging here so the #467 owner can confirm rather
than "fixing" a correctly routed case. (Changing the byte to `0x06` would
also route to case 6, so this is cosmetic either way.)

## Verification performed in this sandbox

- `python contrib/mastercoin/tools/check_shielded_mirror.py` on this
  branch: **OK — 12 mirrored shielded modules in byte-for-byte parity**
  (exit 0). The 0755 post-images are additionally blob-hash identical
  across the two trees (see above).
- Static counts: 124 `#[test]` functions in `mastercoin-shielded` on
  `main`; 0755 adds 9 more (133 total once it lands).
- **Not run here:** `cargo test` — this sandbox has no Rust toolchain
  (`cargo` not on PATH, no `~/.cargo/bin`). The host build step must run
  the suite before merge; expected commands:
  `cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded`
  and, after 0755 lands,
  `cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded --test prove_request_oom_regression`.
  Test pass/fail counts are therefore unverified by this job and are left
  to the host runner / independent QA.

## Suggested next step (for the maintainer, not done here)

Land `muse/20261219-0755-shielded-oom-fix` (rebase onto current `main`
first — it forked at the PR #416 merge, so its branch diff also shows
unrelated `omni_crowdsale.py` / retro-audit churn against today's `main`;
the shielded files themselves are conflict-free). Once it merges,
Findings 1, 2 and 4 are closed with no remainder.

## Addendum — rebased landing on current `main` (job `20261219-1937`)

Branch `muse/20261219-1937-504-parse-bounds-rebase-resume` does the step
above: it cherry-picks `78199fea1f` (the clamps), `73300d8a16` (hostile
u16-count tests) and this report (`8fa7f9652a`, PR #504) onto `origin/main`
at `084df34991`, which already contains the merged PR #505 guard/indexer
parity work. There were no conflicts: #505 touched only
`mastercoin-indexer` / `mastercoin-tx`, and the three shielded files on
`main` are still blob-identical to the 0755 pre-images, so the post-images
match the hashes in the dedupe above and the poc-rs mirror stays in parity
(`check_shielded_mirror.py`: OK, 12 modules). PR #504's own branch is
untouched.

Added on this branch: five boundary tests in
`prove_request_oom_regression.rs` (all-zero counts parse for both codecs,
exact `MAX_WIRE_EXITS` parses and max + 1 with a full payload is refused
for both codecs, exact-fit `ring_len`). The max + 1 cases carry enough
payload that only the `MAX_WIRE_*` cap can refuse them; deleting that cap
was verified to make the boundary test fail (mutation check).

Run here (Mac, targeted only):
`cargo test -p mastercoin-shielded --test prove_request_oom_regression`
— 16 passed. The neighbouring wire-parser fuzz-harness test also passed;
one unrelated peg-out test in that file could not bind a loopback socket
under the sandbox (`PermissionDenied`) and is left to CI. No QA verdict is
claimed; Muse owns the verdict.
