# Adversarial audit — `mastercoin-shielded` untrusted-input surfaces

- **Job:** `20261219-0300-deepseek-shielded-parsing-audit` (DeepSeek pilot lane).
- **Auditor:** DeepSeek pilot lane (`deepseek-opencode`). This is an audit, not a
  verdict. Findings are traced to file-and-line evidence and labelled CONFIRMED
  (path traced) or LEAD (plausible, needs a fuzz case). Muse verifies every
  finding before any fix job is filed; no fixes are made here.
- **Target:** `rust/crates/mastercoin-shielded` on `main`
  (`13d616f0eb`), plus PR #467 head `6618661d63df2fdbb7afa6c6c53f8b5e1d731a2d`
  (cargo-fuzz harness, 8 targets, 1 known OOM).
- **Branch/workspace:** `deepseek/shielded-parsing-audit-20261219`; this file is
  the only change.
- **Scope:** the eight untrusted-input surfaces the fuzz harness targets, plus a
  crate-wide scan for every length/count/index/offset that is trusted before
  being bounded. Static review; no build or chain replay was run. The eight
  surfaces and their fuzz targets:

  | # | Surface | Fuzz target |
  |---|---|---|
  | 1 | Proof-verifier input parsing (Bulletproofs / Triptych / Surjection) | `bp_verify`, `triptych_verify`, `surjection_verify` |
  | 2 | KEM decapsulation input handling | `kem_decaps` |
  | 3 | Note parsing & nullifier derivation | `note_parse` |
  | 4 | Merkle path parsing & verification | `merkle_path` |
  | 5 | Subaddress parsing | `subaddress_parse` |
  | 6 | L1 exit-claim parser | `l1_exit_parse` |
  | 7 | Proof-request parsing (known OOM) | `note_parse` case 6 |
  | 8 | Any deserialization trusting an embedded length/count/index/offset | crate-wide |

- Line numbers below are at `main` `13d616f0eb` unless the PR #467 head is named
  explicitly.

---

## Commands run

| Command | Output summary |
|---|---|
| `git branch --show-current; git log --oneline -5` | `deepseek/shielded-parsing-audit-20261219`; HEAD `13d616f0eb` (PR #474 merge) |
| `git show --stat 6618661d63df2fdbb7afa6c6c53f8b5e1d731a2d` | PR #467 head = `fuzz(shielded): cargo-fuzz harness … 8 targets, 1 OOM finding`; 22 files, +776 |
| `git show <head>:rust/crates/mastercoin-shielded/fuzz/fuzz_targets/*.rs` | read all 8 targets verbatim |
| `git show <head>:…/corpus/note_parse/oom-prove-v2-request-ring-len` | 37 bytes, first byte `0x3F` (see Finding 5) |
| `Get-ChildItem -Recurse …/mastercoin-shielded/src` | crate modules; **no `force_exit.rs`** on `main` |
| `Test-Path rust/crates/mastercoin-shielded/src/force_exit.rs` | `False` |
| `Select-String …/src/bin/*.rs -Pattern "ProveV2Request\|ProveM2Request\|::deserialize"` | no matches — the four shipped daemons never call the prove-request deserializers |
| `Select-String …/src/*.rs -Pattern "read_u(16|32|64)\(\)\? as usize"` | 46 sites; the only two u32→`Vec::with_capacity` without a bound are `shielded_v2.rs:713` and `shielded_m2.rs:367` (see Findings 1–2) |
| `Select-String …/poc-rs/src/shielded_{v2,m2}.rs -Pattern "ring_len\|n_notes\|with_capacity"` | identical unbounded sites at `poc-rs/src/shielded_v2.rs:713-714` and `poc-rs/src/shielded_m2.rs:367-368` (mirror parity) |

---

## Findings summary (severity-ranked)

| # | Severity | Location | Status | Summary |
|---|---|---|---|---|
| 1 | **High** | `shielded_v2.rs:713-714` | CONFIRMED | `ProveV2Request::deserialize` pre-allocates `Vec::with_capacity(ring_len)` straight from a u32 `ring_len` — a ~37-byte input aborts the prover (OOM / memory-exhaustion DoS). |
| 2 | **High** | `shielded_m2.rs:367-368` | CONFIRMED | `ProveM2Request::deserialize` pre-allocates `Vec::with_capacity(n_notes)` from a u32 `n_notes` — same unbounded pattern (sibling of the known OOM). |
| 3 | **Medium** | PR #467 `fuzz_targets/l1_exit_parse.rs` | CONFIRMED | The `l1_exit_parse` target imports `mastercoin_shielded::force_exit::*`, which does **not exist on `main`** (unmerged PR #416); the harness will not compile until `force_exit` lands. Harness-viability issue, not a crate vuln. |
| 4 | **Low** | `shielded.rs:304-305`, `shielded_v2.rs:721-722/740-741/758-759`, `shielded_m2.rs:362-363/374-375/396-397/415-416` | CONFIRMED | u16 count fields drive `Vec::with_capacity(count)` with no `.min(remaining)` cap — bounded (~≤7.8 MB) but disproportionate pre-allocation from a 2-byte field. Memory amplification, not OOM. |
| 5 | **Info** | PR #467 `corpus/note_parse/oom-prove-v2-request-ring-len` | CONFIRMED | Committed reproducer is mis-routed: first byte `0x3F` dispatches to the `InputProofV2` branch (`0x3F % 8 == 7`), not the `ProveV2Request` branch (case 6). Correct minimal case documented below. |

Surfaces 1, 2, 3 (minus the prove-request path), 4, 5, 6 and the network-facing
parsers are otherwise clean or bounded (detailed per-surface assessment at the
end).

---

## Finding 1 — CONFIRMED (High): unbounded allocation in `ProveV2Request::deserialize`

`rust/crates/mastercoin-shielded/src/shielded_v2.rs:713-719`:

```rust
let ring_len = cur.read_u32()? as usize;
let mut ring = Vec::with_capacity(ring_len);
for _ in 0..ring_len {
    let c_pt = AffinePoint::from_bytes(&cur.read_33()?)?;
    let p_pt = AffinePoint::from_bytes(&cur.read_33()?)?;
    ring.push((c_pt, p_pt));
}
```

- `ring_len` is a **u32 read directly from the wire** and used **unbounded** as
  the `Vec::with_capacity` argument. `(AffinePoint, AffinePoint)` is ~528 bytes
  (`AffinePoint { x: Fe, y: Fe, infinity: bool }`, `Fe = [i64; 16]` = 128 B).
  `ring_len = 0xFFFF_FFFF` requests a ~2.27 TiB allocation. `Vec::with_capacity`
  calls the global allocator, which aborts the process on failure
  (`handle_alloc_error`) — a denial of service, not a catchable error. Under
  strict overcommit / cgroup RSS limits / macOS the allocation fails
  immediately; this is exactly the "1 OOM finding" the harness reported.
- The allocation happens **immediately after the 32-byte `pool_id` and 4-byte
  `ring_len` are read (36 bytes in)** and before any ring-element byte is
  consumed — the very first `read_33()?` returns `Err` on a short input, but
  only after the huge `with_capacity` has already run. A 37-byte hostile input
  suffices (36 bytes into `&data[1..]`).
- **Reachability class: local tool / library API, not network-remote.** The four
  shipped daemons (`mastercoin-shielded-bridge/-operator/-pool/-wallet`) do not
  call `ProveV2Request::deserialize` (verified: no `::deserialize` /
  `ProveV2Request` matches in `src/bin/*.rs`). The callers are the standalone
  proving CLI `contrib/mastercoin/poc-rs/src/main.rs:407` (`prove-v2` reads
  stdin), the Python proving bridge (`contrib/mastercoin/poc/v2.py:435`), and
  PR #467 `note_parse` case 6. A wallet shells out to `prove-v2` with a
  request it constructed itself, so the input is not adversary-controlled in
  the default deployment — but the deserializer is `pub` and is a documented
  client boundary, so any consumer that feeds counterparty/serialized
  proof-requests is vulnerable.
- **Mirror parity:** the byte-identical copy lives at
  `contrib/mastercoin/poc-rs/src/shielded_v2.rs:713-714`. AGENTS.md requires
  mirrored edits to stay in sync and `check_shielded_mirror.py` enforces it —
  a fix must touch both.
- **Fix guidance (for the follow-up, not applied here):** bound `ring_len` before
  allocation (e.g. reject `ring_len > MAX_WIRE_RING_SIZE`, or
  `Vec::with_capacity(ring_len.min(cur.remaining() / 66))`), mirroring the
  `ShieldedTransferV2::deserialize` pattern at `shielded_v2.rs:376`.

**Minimal reproducer (fuzz input shape):** dispatcher byte `0x06`
(`note_parse` case 6) `||` 32-byte `pool_id` `||` 4-byte `ring_len = 0xFF FF FF FF`
— 37 bytes total.

---

## Finding 2 — CONFIRMED (High): unbounded allocation in `ProveM2Request::deserialize`

`rust/crates/mastercoin-shielded/src/shielded_m2.rs:367-373`:

```rust
let n_notes = cur.read_u32()? as usize;
let mut pool_notes = Vec::with_capacity(n_notes);
for _ in 0..n_notes {
    let c = AffinePoint::from_bytes(&cur.read_33()?)?;
    let p = AffinePoint::from_bytes(&cur.read_33()?)?;
    pool_notes.push((c, p));
}
```

- Identical sibling of Finding 1: `n_notes` is a u32 read straight from the wire
  and used unbounded in `Vec::with_capacity`. Same ~2.27 TiB worst case, same
  pre-read allocation, same abort-on-failure.
- Callers: `contrib/mastercoin/poc-rs/src/main.rs:588` (`prove-m2` stdin),
  `m2_pool.py` / `dex_relay.py` bridging, and PR #467 `note_parse` case 6.
  Mirror copy at `contrib/mastercoin/poc-rs/src/shielded_m2.rs:367-368`.
- Note the contrast with the *wire* transfer parser: `ShieldedTransferM2::deserialize`
  (`shielded_m2.rs:258-342`) bounds every count (`num_inputs ≤ MAX_WIRE_INPUTS`,
  `k ≤ MAX_WIRE_RING_SIZE`, `num_outputs/num_exits ≤ MAX_WIRE_*`, and
  `.min(cur.remaining()/…)` on every `Vec::with_capacity`). Only the prover-side
  request codec skips these bounds.

---

## Finding 3 — CONFIRMED (Medium): `l1_exit_parse` fuzz target references an unmerged module

PR #467 `rust/crates/mastercoin-shielded/fuzz/fuzz_targets/l1_exit_parse.rs`
imports, among others:

```rust
use mastercoin_shielded::force_exit::{ … BindingRegistry, ExitLedger, VaultDescriptor,
    VaultOuterForm, quorum_checkpoint, decompose_denominations, cpfp_child_fee, … };
```

- `mastercoin_shielded::force_exit` **does not exist on `main`**. The crate
  `lib.rs` declares no `force_exit` module, and `src/force_exit.rs` is absent
  (`Test-Path` → `False`). That module lives on unmerged PR #416
  (`muse/20261217-306-force-exit-build`, see `VERDICT-447.md` finding 1 and
  `REVERDICT-446-447.md`). `l1_bridge::parse_btc_decimal_to_sats`,
  `l1_bridge::parse_native_btc_deposits` and `wal::decode_checkpoint_opreturn`
  *do* exist on `main`; only `force_exit` is missing.
- Consequence: `cargo fuzz` cannot build the `l1_exit_parse` target against
  `main` today. The `l1_exit_parse` target is forward-referencing unmerged code,
  so its "surface 6" coverage is dormant until #416 lands. Not a crate
  vulnerability, but it means the harness's 8th target is not actually
  exercisable on the audited head, and the crate-wide "8 targets" count is
  overstated on `main`.
- Also note the target's own comment claims the `(vault, note)` binding check
  "lives in force_exit.rs … both are fuzzed here" — that statement is only true
  on the #416 branch, not on `main`.

---

## Finding 4 — CONFIRMED (Low): bounded-but-disproportionate `u16`-driven pre-allocations

Several `Vec::with_capacity(count)` sites use a u16 `count` with no
`.min(cur.remaining()/…)` clamp. They are bounded (u16 ≤ 65 535) so they cannot
OOM, but a 2-byte field can still force a ~5–8 MB allocation before the parser
fails on EOF. Lowest severity; listed for completeness so they are not
mistaken for the unbounded findings:

| Site | Field | Worst-case pre-allocation |
|---|---|---|
| `shielded.rs:304-305` (`ShieldedTransfer::deserialize` `num_outputs`) | u16 | ≤ 65 535 × ~120 B ≈ 7.9 MB |
| `shielded_v2.rs:721-722` (`ProveV2Request` `num_inputs`) | u16 | ≤ 65 535 × ~92 B ≈ 6 MB |
| `shielded_v2.rs:740-741` (`ProveV2Request` `num_outputs`) | u16 | ≤ 65 535 × ~101 B ≈ 6.6 MB |
| `shielded_v2.rs:758-759` (`ProveV2Request` `num_exits`) | u16 | ≤ 65 535 × ~36 B ≈ 2.3 MB |
| `shielded_m2.rs:362-363` (`ProveM2Request` `acnt`) | u16 | ≤ 65 535 × 4 B = 256 KB |
| `shielded_m2.rs:374-378` (`ProveM2Request` `n_in`, inner `k`) | u16 | ≤ 256 KB each |
| `shielded_m2.rs:396-397 / 415-416` (`ProveM2Request` `n_out`/`n_ex`) | u16 | ≤ ~6.6 / ~2.3 MB |

The wire-transfer parsers (`ShieldedTransferV2::deserialize` at
`shielded_v2.rs:376/399/410` and `ShieldedTransferM2::deserialize` at
`shielded_m2.rs:262/288/316`) already use `.min(cur.remaining()/…)`; the request
codecs and the legacy v1 `ShieldedTransfer::deserialize` do not. Recommend
converging on the clamped pattern.

---

## Finding 5 — CONFIRMED (Info): committed OOM reproducer is mis-routed

PR #467 `fuzz/corpus/note_parse/oom-prove-v2-request-ring-len` (37 bytes):

```
3F 00 00 00 00 01 00 00 00 21 00 3F 3F 3F 3F 3F
3F 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 5B 3F 3F 3F
```

- `note_parse` dispatches on `data[0] % 8`. `0x3F = 63`, and `63 % 8 == 7`, so
  this input routes to the `_ =>` branch (`InputProofV2::deserialize`), **not**
  case 6 (`ProveV2Request`/`ProveM2Request`). On that branch the payload
  (`kind = 0x00` → `Linear`, then `RingProof::deserialize`) returns `Err` almost
  immediately; it does not reproduce the ring-length OOM as committed.
- Interpreted as a `ProveV2Request` payload (ignoring the dispatcher), the
  trailing bytes contain `ring_len = 0x005B3F3F` ≈ 5.98 M (~3.1 GB pre-alloc) —
  consistent with the *intent*, but the file's first byte is wrong for that
  branch.
- The correct minimal case is `0x06` `||` 32-byte `pool_id` `||` `0xFF FF FF FF`
  (37 bytes). The saved corpus should be corrected to `0x06 … FF FF FF FF` so it
  deterministically hits Finding 1.

---

## Per-surface assessment

### Surface 1 — Proof-verifier input parsing (CONFIRMED clean)

- **Bulletproofs** `BulletproofRangeProof::deserialize` (`bulletproofs.rs:101`)
  enforces `data.len() == BYTE_LEN` (688) and only reads fixed-size fields; all
  arrays are stack-sized. `verify_bulletproof_64_with_base` rejects off-curve
  points before use. No length/count is trusted.
- **Triptych** `TriptychProof::deserialize` (`triptych.rs:128`) reads `depth`
  from one byte, rejects `depth == 0 || depth > MAX_DEPTH` (12), then requires
  `data.len() == 1 + (4+3·depth)·33 + (4+depth)·32`. All allocations
  (`x_pts`/`y_pts`/`w_pts`/`f_scalars`) are ≤ 12 elements. `verify_triptych`
  re-checks `depth ≤ MAX_DEPTH` and `ring.len() == 1 << depth` **before** the
  shift, so a hand-constructed `depth` cannot overflow `1usize << depth`.
- **Surjection** `AssetSurjectionProof::deserialize` (`surjection.rs:45`) reads
  `k` as u16 (≤ 65 535) and requires `data.len() == 34 + k·32` before
  `Vec::with_capacity(k)`; bounded to ≤ 2 MB. `verify_asset_surjection` requires
  `responses.len() == allowed.len()`.
- No panic/OOB/unbounded work found. (The harness still bounds
  `proof.depth > 6` / `responses.len() > 16` before verifying, but that is a
  verifier-*cost* guard, not a parsing guard.)

### Surface 2 — KEM decapsulation (CONFIRMED clean)

- `mlkem768_decaps` (`pq_kem.rs:722`) rejects `dk.len() != MLKEM768_DK_BYTES`
  (2400) and `ct.len() != MLKEM768_CT_BYTES` (1088) before any indexing.
  `validate_mlkem768_ek` (`pq_kem.rs:668`) length-checks 1184 and only then
  reads 3-byte chunks. `kpke_decrypt` slices `ct` at fixed offsets that the
  length check guarantees. X25519 takes fixed `&[u8; 32]` inputs.
- `hybrid_decaps` (`pq_kem.rs:886`) forwards `mlkem_ct` to the length-checked
  `mlkem768_decaps` and rejects the all-zero X25519 shared secret. No
  attacker-controlled length reaches an allocator.

### Surface 3 — Note parsing & nullifier derivation (findings 1–2; else clean)

- Wire note/transfer parsers are bounded (see per-surface 8). Nullifier
  derivation `compute_nullifier` / `compute_triptych_nullifier`
  (`secp256k1.rs:1034`, `triptych.rs:45`) use constant-time scalar mult on
  always-valid scalars (`Scalar::from_be_bytes_mod_n` never fails); the
  `note_parse` case 4 path cannot panic.
- `replay_pool_transcript` (`shielded.rs:712`) reads a u32 `event_count` but
  never pre-allocates from it; the loop terminates at the first EOF read, so it
  is bounded by input length.
- The only defects in this surface are the two prover-request codecs
  (Findings 1–2).

### Surface 4 — Merkle path (CONFIRMED clean)

- `MerkleProof { index: u64, siblings: [[u8;32]; MERKLE_DEPTH] }` is fixed-size;
  `verify_merkle_proof` (`merkle.rs:52`) is a fixed 32-iteration loop.
  `IncrementalMerkleTree::prove` (`merkle.rs:120`) checks `index >= leaves.len()`
  in u64 space before the `as usize` cast. No attacker-controlled length/count.

### Surface 5 — Subaddress parsing (CONFIRMED clean)

- `ShieldedSubaddress::decode_unified_any` (`subaddress.rs:345`) bounds
  `s.len() ≤ MAX_SUBADDR_ENCODED_LEN` (2200), rejects mixed case, and requires
  the decoded wire to be exactly `SHIELDED_SUBADDR_PAYLOAD_BYTES + 4` (1255)
  before any fixed-size slicing. `decode_bech32_alphabet_bytes` rejects bytes
  ≥ 0x80 (no `rev[..]` OOB) and validates trailing padding.
- Envelope decryption `try_decrypt_inner` (`subaddress.rs:870`) bounds
  `envelope.len()` to `[header+block, MAX_SUBADDR_ENVELOPE_BYTES]`, slices the
  fixed header, checks `ct.len() % 80 == 0`, and checks `memo_len ≤ MAX_MEMO_BYTES`
  and `46 + memo_len ≤ pt.len()` before `pt[46..46+memo_len]`. Lookahead tables
  are capped by `MAX_LOOKAHEAD_ENTRIES` (100 000).
- No panic/OOB/OOM found.

### Surface 6 — L1 exit-claim parser (CONFIRMED clean on `main`; harness gated)

- On `main`, the L1 surface is `wal::decode_checkpoint_opreturn`
  (`wal.rs:53`, length must be exactly 48 or 40), `parse_btc_decimal_to_sats`
  (`l1_bridge.rs:1107`, checked arithmetic, exponent clamped to `[-18, 18]`),
  `parse_native_btc_deposits` (`l1_bridge.rs:1186`, depth-bounded `JsonScan`),
  and the bridge state file parser (`l1_bridge.rs:832`, file capped at 64 MiB).
- `JsonScan::skip_value` (`l1_bridge.rs:1656`) bounds recursion depth at
  `MAX_JSON_SCAN_DEPTH = 32` and `parse_string` is bounded by input; the custom
  scanner never allocates from an embedded length. WAL replay (`wal.rs:162`)
  bounds `record_len ≤ MAX_WAL_RECORD_LEN` (16 MiB) and computes frame lengths
  with `checked_add`.
- The `force_exit` binding/exit-ledger code that the `l1_exit_parse` target
  exercises is **not on `main`** (Finding 3) and is out of scope for this head;
  it must be audited when PR #416 lands.

### Surface 7 — Proof-request parsing (Findings 1, 2, 4, 5)

Covered above. Summary: two unbounded u32-driven `Vec::with_capacity` OOMs
(High), several bounded u16-driven pre-allocations (Low), and a mis-routed
committed reproducer (Info).

### Surface 8 — Crate-wide length/count/index/offset trust (CONFIRMED)

Grep of all `read_u16/32/64()? as usize` sites (46 matches) plus every
`Vec::with_capacity`/`vec![…; n]` under a deserializer:

- **Unbounded** (attacker u32 → allocator, no bound): `shielded_v2.rs:713`
  (`ring_len`), `shielded_m2.rs:367` (`n_notes`) — Findings 1–2.
- **Bounded by MAX constant then allocated:** `shielded.rs:182-190`
  (`RingProof` n ≤ `MAX_WIRE_RING_SIZE` 65 536), `shielded.rs:151-155`
  (`RangeProof` count ≤ `MAX_WIRE_RANGE_BITS` 64), `shielded_m2.rs:264-268`
  (`k ≤ MAX_WIRE_RING_SIZE`).
- **Bounded by `read_exact` remaining bytes (allocated via `.to_vec()`):**
  `shielded.rs:235-241`, `shielded_v2.rs:264-268/381-382/401-402/414-415/425-426`,
  `shielded_m2.rs:274-275/293-301/320-321/330-331`.
- **Clamped to remaining bytes:** `shielded_v2.rs:376/399/410`,
  `shielded_m2.rs:262/288/316`.
- **Network HTTP front (`timing.rs`)** bounds headers to 65 KiB
  (`timing.rs:411`) and bodies to `max_body_bytes`
  (`timing.rs:429`/`444`); `parse_strict_http11_headers` rejects
  `Transfer-Encoding`, duplicate/non-digit `Content-Length`. `pool_server`
  (the network daemon) parses `ShieldedTransferM2::deserialize` /
  `ShieldedAdaptorLockM2::deserialize` (`swap_lock.rs:580`, capped at
  `MAX_WIRE_SWAP_LOCK_BYTES` 512 KiB with `saturating_add` bounds) — both
  bounded. `operator.rs:456` caps HTTP responses at 64 KiB.
- **Not an allocation but worth noting:** `verify_triptych`'s
  `1usize << depth` (`triptych.rs:466`) is guarded by a short-circuit
  `depth > MAX_DEPTH` check before the shift, and depth comes from a u8 that
  `deserialize` already bounds ≤ 12 — no shift-overflow panic reachable through
  the deserializer. A caller hand-constructing `TriptychProof { depth: 64..=255 }`
  would still hit the `depth > MAX_DEPTH` guard first.

---

## Reachability / severity grading

- **Network / peer / counterparty reachable:** the pool daemon (`pool_server`)
  and operator daemon (`operator`) ingest attacker-controlled HTTP bodies, but
  they call the *bounded* wire parsers (`ShieldedTransferM2`,
  `ShieldedAdaptorLockM2`, `decode_checkpoint_opreturn`, `parse_native_btc_deposits`)
  and their HTTP framing is byte-limited. No unbounded allocation or panic found
  on this path.
- **User-local / library-API reachable:** the two OOM findings (1–2) are reached
  only through the standalone proving CLI (`poc-rs` `prove-v2`/`prove-m2` stdin)
  and any downstream consumer of the `pub` request codecs — not through the
  shipped daemons. They are still real DoS/robustness bugs (a ~37-byte input
  aborts the process) and are the class of bug the fuzz harness is meant to
  catch, so they are graded High with this reachability caveat, not downgraded
  to a footnote.

---

## Follow-up notes (no fixes applied here)

1. Fix Findings 1–2 by bounding `ring_len`/`n_notes` before `Vec::with_capacity`
   (mirror the `.min(cur.remaining()/…)` / `MAX_WIRE_RING_SIZE` pattern), in
   **both** `rust/crates/mastercoin-shielded` and the mirrored
   `contrib/mastercoin/poc-rs` copies so `check_shielded_mirror.py` stays green.
2. Correct the committed corpus reproducer to `0x06 || pool_id || 0xFFFFFFFF`
   so `note_parse` deterministically reaches Finding 1.
3. Rebase/gate `l1_exit_parse` on PR #416's `force_exit` (or stub it) so the
   harness compiles on `main`; surface 6 is currently un-exercised.
4. Optionally clamp the u16-driven pre-allocations (Finding 4) to
   `.min(cur.remaining()/…)` for defense-in-depth consistency with the wire parsers.
