# Re-check: shielded parse-bounds fixes (PR #504 + 0755) vs audit #477

- **Lane / agent:** deepseek · `deepseek-opencode` (`deepseek-v4-pro`)
- **Job:** `20261219-1152-deepseek-504-parsebounds-recheck`
- **Branch:** `deepseek/parsebounds-recheck-20261219`
- **Base / target:** `main` (`e2d2bf6f9127e649c19d95aeb773365e59bdf0a8`) + PR #504 head, against the findings of the shielded parsing audit (#477)
- **Question:** are the unbounded-allocation findings of audit #477 fully closed?

---

## 0. Method & environment caveat

The `bash` tool in this seat is non-functional: every invocation (including
`echo ok`, `git --version`, `git log`, `git status`, `git diff`, `git
merge-base`) hangs with zero output and times out. I therefore could **not**
run `git` to diff the fix branches, nor run `cargo test` / the mirror-parity
script. Everything below is static source inspection via file reads and
grep/glob against the checked-out tree, plus the job text.

Consequences for this report:

- The checked-out tree is at `e2d2bf6` (`refs/heads/main` ==
  `refs/heads/deepseek/parsebounds-recheck-20261219` ==
  `refs/remotes/origin/main`), which is the "current main" the job points at.
- I could not read the PR #504 branch head directly (`git` unavailable). PR
  #504's described scope is taken from the job text; the verdicts below are
  what is **verifiable in the checkout**, and I flag where that diverges from
  the job's premise.

### Commands attempted (all hung — recorded for the runner)

```
git --version
git log --oneline -8
git status --short
git merge-base --is-ancestor 78199fea HEAD
echo ok
pwd
cmd /c echo ok
```

No command produced output or a created side-effect file; the PowerShell
process itself never returns. Analysis was done with `read`/`grep`/`glob`.

---

## 1. Audit #477 findings (recap)

Per the job text, the shielded parsing audit (#477) found:

| # | Severity | Finding |
|---|---|---|
| A | **HIGH** | `ProveV2Request` deserializer takes an attacker-controlled **u32** count straight into `Vec::with_capacity` (~37-byte input requests ~TiB; prover aborts/OOM). |
| B | **HIGH** | `ProveM2Request` deserializer — same defect (attacker-controlled **u32** count → `Vec::with_capacity`). |
| C | **MEDIUM** | A fuzz target referenced the then-unmerged `force_exit` module. |
| D | **LOW** | `u16` count clamps missing on the request deserializers (u16 caps at 65 535, but no explicit DoS clamp). |

Two fix waves were described:

- **0755** — bound the proof-request count allocations in `shielded.rs`,
  `shielded_m2.rs`, `shielded_v2.rs` (crate + `poc-rs` mirror) with a
  regression test.
- **PR #504 (seat 1051)** — the remainder: `u16` clamps, the fuzz-corpus
  first-byte correction, and any missed site.

---

## 2. Verdict summary

| Finding | Severity | Verdict | Evidence |
|---|---|---|---|
| A — `ProveV2Request` u32 → `with_capacity` | HIGH | **NOT FIXED** (on `main` `e2d2bf6`) | `shielded_v2.rs:713-714` (+ mirror) |
| B — `ProveM2Request` u32 → `with_capacity` | HIGH | **NOT FIXED** (on `main` `e2d2bf6`) | `shielded_m2.rs:367-368` (+ mirror) |
| C — fuzz target / `force_exit` | MEDIUM | **RESOLVED** (force_exit merged #416) | `lib.rs:31`; `force_exit.rs` present |
| D — `u16` clamps | LOW | **NOT FIXED** (on `main` `e2d2bf6`) | 10 unclamped `u16` sites below |

**Key discrepancy with the job premise:** the job states "current main (0755
fix landed)". In the checkout I was given, **main (`e2d2bf6`) does not carry
the 0755 proof-request bounds**. Both HIGH sites are still raw
`Vec::with_capacity(<u32 count>)` with no bound, no new `MAX_*` constant, and
no regression test exercises the prove-request deserializers. Either the 0755
fix has not actually landed on `main`, or the checkout's `main` predates that
merge. This is reported as the primary re-check finding, not silently assumed
away.

---

## 3. Complete enumeration — input-controlled allocations in the shielded parsing surface

All line numbers are for the workspace crate
`rust/crates/mastercoin-shielded/src/`. Unless noted, the `poc-rs` mirror
(`contrib/mastercoin/poc-rs/src/`) is **byte-identical at the same line
numbers** (mirror parity spot-checked; enforced by
`contrib/mastercoin/tools/check_shielded_mirror.py`).

### 3.1 `shielded.rs` (v1)

| Site | Function | Count (source type) | Bound applied? |
|---|---|---|---|
| `:151-155` | `RangeProof::deserialize` | `count` (u16) | **Yes** — `count > MAX_WIRE_RANGE_BITS (64)` rejected, plus `remaining() < count.saturating_mul(129)` (`:152`) |
| `:182-190` | `RingProof::deserialize` | `n` (u32) | **Yes** — `n > MAX_WIRE_RING_SIZE (65_536)` rejected, plus `remaining() < n.saturating_mul(64)` (`:183-188`) |
| `:235-240` | `ShieldedOutput::deserialize` | `ev_len` (u32) | **Yes** — `ev_len > MAX_WIRE_ENVELOPE_BYTES (131_072)` rejected (`:236`); `rp_len` bounded by `read_exact` remaining |
| `:296,304-305` | `ShieldedTransfer::deserialize` | `num_outputs` (u16) | **No explicit clamp** — `Vec::with_capacity(num_outputs)` (`:305`); only the u16 type cap (65 535) applies. `ring_size` (u32, `:296`) is stored, not allocated |

### 3.2 `shielded_v2.rs` (v2)

Constants: `MAX_WIRE_INPUTS = 256`, `MAX_WIRE_OUTPUTS = 256`,
`MAX_WIRE_EXITS = 256`, `MAX_WIRE_ENVELOPE_BYTES = 131_072` (`:127-130`).

| Site | Function | Count (source type) | Bound applied? |
|---|---|---|---|
| `:264-268` | `ShieldedOutputV2::deserialize` | `ev_len` (u32) | **Yes** — `ev_len > MAX_WIRE_ENVELOPE_BYTES` (`:265`) |
| `:372-376` | `ShieldedTransferV2::deserialize` | `num_inputs` (u16) | **Yes** — `> MAX_WIRE_INPUTS` (`:373`) + `remaining()/74` cap |
| `:392-399` | `ShieldedTransferV2::deserialize` | `num_outputs` (u16) | **Yes** — `> MAX_WIRE_OUTPUTS` (`:393`) + `remaining()/103` cap |
| `:406-410` | `ShieldedTransferV2::deserialize` | `num_exits` (u16) | **Yes** — `> MAX_WIRE_EXITS` (`:407`) + `remaining()/14` cap |
| **`:713-714`** | **`ProveV2Request::deserialize`** | **`ring_len` (u32)** | **NONE — `Vec::with_capacity(ring_len)` raw. HIGH.** |
| `:721-722` | `ProveV2Request::deserialize` | `num_inputs` (u16) | **No clamp** |
| `:740-741` | `ProveV2Request::deserialize` | `num_outputs` (u16) | **No clamp** |
| `:758-759` | `ProveV2Request::deserialize` | `num_exits` (u16) | **No clamp** |

`InputProofV2::deserialize` (`:70-81`) dispatches to `RingProof` (bounded) /
`TriptychProof` (bounded) — no direct allocation.

### 3.3 `shielded_m2.rs` (M2)

| Site | Function | Count (source type) | Bound applied? |
|---|---|---|---|
| `:258-262` | `ShieldedTransferM2::deserialize` | `num_inputs` (u16) | **Yes** — `> MAX_WIRE_INPUTS` (`:259`) + `remaining()/72` cap |
| `:264-268` | `ShieldedTransferM2::deserialize` | `k` ring_indices (u16) | **Yes** — `k > MAX_WIRE_RING_SIZE` or `remaining() < k.saturating_mul(4)` (`:265`) |
| `:284-288` | `ShieldedTransferM2::deserialize` | `num_outputs` (u16) | **Yes** — `> MAX_WIRE_OUTPUTS` (`:285`) + `remaining()/107` cap |
| `:312-316` | `ShieldedTransferM2::deserialize` | `num_exits` (u16) | **Yes** — `> MAX_WIRE_EXITS` (`:313`) + `remaining()/14` cap |
| `:362-363` | `ProveM2Request::deserialize` | `acnt` (u16) | **No clamp** |
| **`:367-368`** | **`ProveM2Request::deserialize`** | **`n_notes` (u32)** | **NONE — `Vec::with_capacity(n_notes)` raw. HIGH.** |
| `:374-375` | `ProveM2Request::deserialize` | `n_in` (u16) | **No clamp** |
| `:377-378` | `ProveM2Request::deserialize` | `k` ring_indices (u16) | **No clamp** (nested inside inputs) |
| `:396-397` | `ProveM2Request::deserialize` | `n_out` (u16) | **No clamp** |
| `:415-416` | `ProveM2Request::deserialize` | `n_ex` (u16) | **No clamp** |

### 3.4 The two HIGH sites, verbatim

`rust/crates/mastercoin-shielded/src/shielded_v2.rs:713-714` (identical in
`contrib/mastercoin/poc-rs/src/shielded_v2.rs:713-714`):

```rust
let ring_len = cur.read_u32()? as usize;
let mut ring = Vec::with_capacity(ring_len);
```

`rust/crates/mastercoin-shielded/src/shielded_m2.rs:367-368` (identical in
`contrib/mastercoin/poc-rs/src/shielded_m2.rs:367-368`):

```rust
let n_notes = cur.read_u32()? as usize;
let mut pool_notes = Vec::with_capacity(n_notes);
```

Element size: `AffinePoint { x: Fe([u64;4]), y: Fe([u64;4]) }` = 64 bytes
(`secp256k1.rs:217,527-529`), so each `(AffinePoint, AffinePoint)` tuple is
128 bytes. `ring_len = 0xFFFFFFFF` ⇒ `Vec::with_capacity(4_294_967_295)` ⇒ a
~512 GiB reserve (the job's "~2.27 TiB" is in the same OOM class; the exact
byte count depends on the struct size). A 36-byte input (`pool_id` 32 B +
`ring_len` 4 B) reaches the reserve; the same is true of `ProveM2Request`
after 38 bytes. `prove-v2` / `prove-m2` in `poc-rs/src/main.rs:400-434` and
`:581-616` read stdin to end and call these deserializers directly with no
size guard.

---

## 4. Hunt for missed sites

### 4.1 Sibling deserializers — all bounded

| Deserializer | Bound |
|---|---|
| `TriptychProof::deserialize` (`triptych.rs:128-135`) | `depth (u8)` capped by `MAX_DEPTH = 12` (`triptych.rs:23`) + exact-length check |
| `BulletproofRangeProof::deserialize` (`bulletproofs.rs:101-108`) | fixed length `== Self::BYTE_LEN` |
| `AssetSurjectionProof::deserialize` (`surjection.rs:45-59`) | `k (u16)` gated by `data.len() == 34 + k*32` before `with_capacity(k)` (`:50-59`) |
| `ShieldedAdaptorLockM2::deserialize` (`swap_lock.rs:580-640`) | `data.len() > MAX_WIRE_SWAP_LOCK_BYTES` + `saturating_add` length checks |
| `force_exit.rs` | no input-controlled `with_capacity`; `MAX_BINDING_COUNT = 65_535` guards (`:101,654,964`) |
| `replay_pool_transcript` (`shielded.rs:712-799`) | `event_count` (u32) loop, but **no** `with_capacity(event_count)`; iteration is bounded by `read_*` EOF, `note_cnt`/`tx_len` bounded by `read_exact`. Not an allocation bomb (noted as an unbounded loop count, low concern) |

**No missed sibling with the u32→`with_capacity` pattern was found.** The
defect is confined to the two prove-request deserializers.

### 4.2 Mirror (`poc-rs`) divergence

The mirror is **in sync with the crate** at every relevant site — both trees
carry the *identical* unbounded `ring_len`/`n_notes` lines and the identical
bounded transfer lines (spot-checked line-for-line for `shielded.rs`,
`shielded_v2.rs`, `shielded_m2.rs`). No divergence means: **both** copies are
unfixed, so a fix in only one tree would fail
`check_shielded_mirror.py` and would still leave the other prover (`poc-rs`
CLI) vulnerable.

### 4.3 Nested counts

- `ShieldedTransferM2::deserialize`: outer `num_inputs` (≤256) × inner `k`
  (≤65 536 and ≤ `remaining()/4`) — bounded×bounded. OK.
- `ProveM2Request::deserialize`: outer `n_in` (u16) × inner `k` (u16) — both
  unclamped. Inner `Vec::with_capacity(k)` fires before any read, so each
  input reserves up to 65 535×4 = 256 KiB regardless of remaining bytes; with
  `n_in = 65 535` that is bounded only by the u16 cap, not by any DoS clamp.
  Secondary to the HIGH `n_notes` bomb but part of the LOW `u16` finding.
- `ProveV2Request::deserialize`: `ring_len` (u32) is the outer bomb; `inputs`
  (`num_inputs` u16) is a separate unclamped vec.

No "bounded-outer × unbounded-inner" case exists in the transfer deserializers;
the prove-request deserializers are "unbounded-outer × unbounded-inner".

### 4.4 Length-prefix arithmetic that can overflow before the bound applies

- The crate's `Cursor::read_exact` (`shielded.rs:88-95`, `shielded_v2.rs:194-201`,
  `shielded_m2.rs:118-125`) computes `self.pos + n` only after
  `remaining() < n` is checked, and `remaining()` uses `saturating_sub`
  (`shielded.rs:84-86`, `shielded_v2.rs:190-192`, `shielded_m2.rs:115-117`), so
  the `read_exact` addition cannot wrap. OK.
- The allocation guards use `saturating_mul` (`count.saturating_mul(129)`,
  `n.saturating_mul(64)`, `k.saturating_mul(4)`). OK.
- **`poc-rs/src/main.rs` inline `verify-v2`/`verify-m2` parsers** use plain
  `ring_len * 66` (`main.rs:462`), `notes_len * 66` (`:644`), `allowed_cnt * 4`
  (`:451,633`) before a length check. On 64-bit these cannot overflow (u32/u16
  max × 66 ≈ 2.8×10¹¹ < 2⁶⁴), but the pattern is non-saturating and would be a
  wrap risk on a 32-bit target. Low-severity robustness note, not a confirmed
  defect on the supported 64-bit build.

### 4.5 Fuzz coverage gap (ties into the MEDIUM + "fuzz corpus first-byte")

`rust/crates/mastercoin-shielded/tests/adversarial_fuzz_harness.rs:165-187`
fuzzes `ShieldedTransferM2/V2`, `TriptychProof`, `BulletproofRangeProof`,
`AssetSurjectionProof`, `RingProof`, and `decode_checkpoint_opreturn` — **but
not `ProveV2Request::deserialize` or `ProveM2Request::deserialize`**, which are
precisely the two HIGH sites. Its "extreme length prefix" injection
(`:173-179`) writes `buf[0]=0x22` (= `WIRE_VERSION_M2`) and `0xFFFFFFFF` into
bytes 1–3, which is the **pool_id**, not a length field; for `V2`
(`WIRE_VERSION_V2 = 2`) the injected `0x22` version is rejected immediately
(`shielded_v2.rs:367`). So the OOM-guard probe does not exercise the length
prefixes it claims to. The existing regression test
`test_p4_f1_f2_wire_oom_and_trailing_bytes_rejected`
(`poc-rs/src/main.rs:1312-1337`) covers `RingProof` and the *transfer*
deserializers only — again not the prove-request deserializers.

---

## 5. Verdict per original finding

- **A (HIGH, `ProveV2Request`) — NOT FIXED on the audited `main`
  (`e2d2bf6`).** `shielded_v2.rs:713-714` still passes the attacker-controlled
  u32 `ring_len` directly to `Vec::with_capacity`; no bound, no new constant,
  no regression test. Mirror identical. If the 0755 branch
  (`muse/20261219-0755-shielded-oom-fix`, `78199fea`) bounds it, that change is
  **not** present in the checkout's `main`.

- **B (HIGH, `ProveM2Request`) — NOT FIXED on the audited `main`.** Same shape
  at `shielded_m2.rs:367-368` (`n_notes` u32 → `Vec::with_capacity`). Mirror
  identical.

- **C (MEDIUM, fuzz target / `force_exit`) — RESOLVED.** `force_exit` is now
  merged: `rust/crates/mastercoin-shielded/src/force_exit.rs` exists and is
  wired in `lib.rs:31` (`pub mod force_exit;`); it landed via PR #416
  (`merge 2a709dd0b9`, merged 2026-12-19 10:27:46 per
  `RETRO-AUDIT-20261219-MERGES.md:86-96`). A fuzz/test reference to the module
  now resolves. Residual (quality) gap: the adversarial fuzz harness still does
  not target the prove-request deserializers (§4.5).

- **D (LOW, u16 clamps) — NOT FIXED on the audited `main`.** The unclamped
  `u16` sites are: `shielded_v2.rs:721,740,758` (`num_inputs`,
  `num_outputs`, `num_exits`); `shielded_m2.rs:362,374,377,396,415` (`acnt`,
  `n_in`, `k`, `n_out`, `n_ex`); and the v1 `ShieldedTransfer::deserialize`
  `num_outputs` at `shielded.rs:304-305`. None of these has an explicit clamp.

---

## 6. New sites found (beyond #477's list)

| Site | Severity | Note |
|---|---|---|
| `shielded.rs:304-305` — v1 `ShieldedTransfer::deserialize` `num_outputs` (u16) → `with_capacity` with no clamp | Low | Same "u16 clamp" class; the Phase-4 fix (`P4-F1`) and #477 both appear to have skipped v1's top-level `num_outputs`. Type-capped at 65 535 (~7.5 MB), not an OOM bomb. |
| `poc-rs/src/main.rs:451,462,633,644` — inline `verify-v2`/`verify-m2` parsers use non-saturating `* 66` / `* 4` length arithmetic | Low | Not a 64-bit overflow, but inconsistent with the crate's `saturating_mul` discipline. |
| `shielded.rs:715,723` — `replay_pool_transcript` `event_count` (u32) loop count unbounded | Info/low | No `with_capacity(event_count)`; iteration stops on cursor EOF, so no allocation bomb. |

---

## 7. Bottom line

On the code that is actually present in this checkout (`main` =
`e2d2bf6f9127e649c19d95aeb773365e59bdf0a8`), **the two HIGH findings of audit
#477 are still open** — `ProveV2Request` and `ProveM2Request` deserialize
attacker-controlled u32 counts straight into `Vec::with_capacity`, in both the
workspace crate and the `poc-rs` mirror, with no bound, no new `MAX_*`
constant, and no regression test covering them. The MEDIUM (fuzz target /
`force_exit`) is resolved by the later `force_exit` merge. The LOW u16 clamps
remain unapplied.

This contradicts the job premise that "main carries the 0755 fix". The 0755
proof-request bounds are **not** in the checkout's `main`; if they exist, they
live only on the un-merged fix branch. PR #504's head could not be diffed
(`git` unavailable), so its own content is unverified here; the job's described
scope (u16 clamps + fuzz-corpus first byte + missed sites) would address
finding D and part of the fuzz gap, but **not** findings A and B unless 0755 is
also merged. Recommend re-verifying against the 0755 + #504 branch heads with a
working `git` (and re-running `cargo test --release --manifest-path
rust/Cargo.toml` plus `contrib/mastercoin/tools/check_shielded_mirror.py`) to
confirm the bounds land in both trees and that a regression test exercises
`ProveV2Request::deserialize` / `ProveM2Request::deserialize` with
`0xFFFFFFFF` counts.
