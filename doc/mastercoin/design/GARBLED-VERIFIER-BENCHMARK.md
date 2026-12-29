# Garbled-verifier benchmark — Job 1 results

Question (Gemini garbled-STARK feasibility plan, desk-bridge 20261229-0854;
Antony's routing decision 29 Dec 2026, Job 1 only): can a STARK verifier be
run as a BitVM-style garbled circuit inside three feasibility thresholds —
(i) off-chain garbled table per instance including required cut-and-choose
≤ 2.0 GiB (light watcher ≤ 64 MiB), (ii) on-chain worst-case dispute total
(Assert + Challenge + input publication + Disprove) ≤ 200 kvB in standard
transactions, (iii) garbling time per instance on 8 cores ≤ 120 s?

**Verdict: NO for hash-based garbled-STARK in every configuration measured.**
Direct garbling of this repo's own `mastercoin-stark` verifier fails all
three thresholds by 10–400×. The published GF(2^128) WHIR + BLAKE3 verifier
(ePrint 2026/2877) is roughly 8× smaller and passes the garbling-time bound,
but it still fails (i) once cut-and-choose is counted and fails (ii) by ~20×
because publishing ~0.52 M input bits on-chain costs ~3.93 MvB before the
rest of the dispute graph is counted. The only reference point that fits
inside (i) and (ii) is a Groth16 verifier under Argo's *arithmetic* garbling
(~25 MB), which is pairing-based, not post-quantum, and requires a
STARK→Groth16 wrapper prover — a different bridge design, not a garbled
STARK. Job 2 should not proceed on a garbled-STARK design under these
thresholds.

## What was built

Crate `rust/crates/mastercoin-garbled-bench` (new workspace member — the
repo's Rust-first convention places new Rust components under `rust/`; a
`contrib/` PoC location was rejected because this harness is meant to be
re-run against future verifier designs). MIT, `std`-only, zero external
crates, `#![forbid(unsafe_code)]`. Clean-room: schemes are implemented from
their published descriptions (Free-XOR; Zahur–Rosulek–Evans Eurocrypt 2015
Half-Gates; the privacy-free half-gate, where the label permute bit publicly
equals the wire value so one ciphertext per AND suffices). No code or tables
come from BitVM/garbled-snark-verifier, chainwayxyz, babylonlabs-io/g16, or
GOATNetwork projects, and those repositories were not read as implementation
references. This report lives in `doc/mastercoin/design/`, alongside the
other design records.

Contents: plain SHA-256 (FIPS 180-4 vectors, including the 56-byte
two-block vector) and single-chunk BLAKE3; a Boolean circuit builder over
{XOR, AND} with `NOT x = x XOR const1`; SHA-256 compression, full SHA-256
with FIPS padding parametrised by message length, and BLAKE3 compression
circuits, all plain-evaluated against the plain implementations in tests;
BabyBear add-mod-p and 32×32→64 multiply circuits, arithmetic-tested; the
garbler/evaluator for PFHG (16 B/AND) and Half-Gates (32 B/AND) × PRF in
{SHA-256, BLAKE3}; `src/bin/garbled-bench.rs`, which measures and prints
everything below (committed output:
`rust/crates/mastercoin-garbled-bench/BENCHMARK-OUTPUT.txt`).

Anti-faking checklist, as specified in the job:

- **Fresh random global offset per instance.** `delta` (LSB forced 1) and all
  input 0-labels are drawn per garbling from an OS-seeded DRBG
  (`/dev/urandom` on Unix; `std`'s OS-seeded `RandomState` + time + pid on
  Windows, where `forbid(unsafe_code)` rules out calling `BCryptGenRandom`
  with zero crates — this is benchmark tooling, not a custody RNG, and the
  limitation is stated in `entropy.rs`). Tests assert two instances never
  share a delta.
- **Negative test.** `valid_input_never_leaks_disprove_secret` builds the
  evaluator's full view — active input labels, all table ciphertexts,
  every intermediate/output label from `evaluate_all_labels`, and PRF
  outputs on every AND-input label at every gate tweak — and checks by
  Gaussian elimination over GF(2)^128 (for PFHG, over the 127-bit body
  with the public LSB cleared) that (a) every active wire label *is* in
  the XOR-span of the derivable view (so the view is proven complete,
  not vacuous), while (b) `delta` and every inactive wire label are
  *not*. It runs for both schemes × both PRFs × every input assignment
  of a plain circuit and a shared-fan-out circuit. The companion
  `valid_input_never_leaks_on_mul64_fanout` runs the bounded version of
  the same attack on the 5,120-AND multiplier (every wire is an AND
  input of 32 gates): a global weight-≤2 XOR search over the whole
  view plus, for every pair of AND gates sharing an input wire, the
  table-row cancellations with held labels. `prf_is_tweak_separated_and_nonlinear`
  pins the PRF itself: distinct tweaks give distinct outputs and `H`
  is neither the identity nor XOR-linear in its label input.
- **Padding is not a free input.** `sha256_hash_circuit(msg_len)`
  allocates exactly `msg_len × 8` free wires; the `0x80 || 0* || len`
  FIPS 180-4 padding bits — including those inside a final partial
  word when `msg_len % 4 != 0` — are circuit constants
  (`hash_circuit_padding_is_constant_not_free`).
- **Two-block padded SHA-256 counted.** The `mastercoin-stark` FRI stack
  (`config.rs`) uses `CompressionFunctionFromHasher<Sha256, 2, 32>`, i.e.
  every Merkle node hash is SHA-256 of 64 bytes, which pads into a second
  block. That circuit (`sha256-p3-2block-padded`, 89,088 AND = exactly 2×
  the one-block compression here) is what the extrapolation charges per
  node hash; leaf hashes are charged per compression by padded length.
- **BabyBear^5 field gates counted, not hashing alone.** Extension-field
  cost is built from actually-constructed BabyBear circuits (below) and
  turns out to dominate hashing by ~7×.

## Measured circuits (actual `garbled-bench` run, release)

Host: Lenovo, `available_parallelism` 16, shared/loaded machine, so treat
rates as ±30%. Best-of-reps. "Accounted peak" = table bytes + 16 B × wires
(the live label array); it is an exact accounting of the harness's own
allocations, not an OS RSS reading.

| circuit | scheme | PRF | AND | XOR | table B | garble AND/s | eval AND/s | accounted peak B |
|---|---|---|---|---|---|---|---|---|
| SHA-256 compress 1-block | PFHG | SHA-256 | 44,544 | 80,128 | 712,704 | 700,429 | 1,419,756 | 2,719,776 |
| SHA-256 compress 1-block | PFHG | BLAKE3 | 44,544 | 80,128 | 712,704 | 2,515,260 | 5,015,764 | 2,719,776 |
| SHA-256 compress 1-block | Half-Gates | SHA-256 | 44,544 | 80,128 | 1,425,408 | 338,302 | 682,123 | 3,432,480 |
| SHA-256 compress 1-block | Half-Gates | BLAKE3 | 44,544 | 80,128 | 1,425,408 | 1,145,912 | 2,591,334 | 3,432,480 |
| SHA-256 p3 2-block padded | PFHG | SHA-256 | 89,088 | 158,562 | 1,425,408 | 670,541 | 1,460,284 | 5,396,032 |
| SHA-256 p3 2-block padded | PFHG | BLAKE3 | 89,088 | 158,562 | 1,425,408 | 2,284,671 | 4,496,215 | 5,396,032 |
| SHA-256 p3 2-block padded | Half-Gates | SHA-256 | 89,088 | 158,562 | 2,850,816 | 316,189 | 669,514 | 6,821,440 |
| SHA-256 p3 2-block padded | Half-Gates | BLAKE3 | 89,088 | 158,562 | 2,850,816 | 1,169,697 | 2,588,511 | 6,821,440 |
| BLAKE3 compress | PFHG | SHA-256 | 21,504 | 39,936 | 344,064 | 621,780 | 1,436,982 | 1,341,472 |
| BLAKE3 compress | PFHG | BLAKE3 | 21,504 | 39,936 | 344,064 | 2,375,240 | 4,890,941 | 1,341,472 |
| BLAKE3 compress | Half-Gates | SHA-256 | 21,504 | 39,936 | 688,128 | 342,624 | 699,683 | 1,685,536 |
| BLAKE3 compress | Half-Gates | BLAKE3 | 21,504 | 39,936 | 688,128 | 1,093,934 | 2,494,982 | 1,685,536 |

Gate-count notes. This SHA-256 circuit uses ripple adders and sequential
multi-input addition, so 44,544 AND/compression is roughly 1.9× the
~23k AND of heavily adder-optimised published circuits. BLAKE3 compression
is 21,504 AND (56 G-functions × 6 additions × 64 AND), i.e. half of
SHA-256's cost here, and BLAKE3 as the label PRF is ~3.7× faster than the
SHA-256 PRF in this harness. Parallel garbling of 32 independent instances
on 16 threads reached 3.76 M AND/s aggregate (235k AND/s/core under host
contention) — useful only across instances (C&C copies), since one circuit
is level-sequential in this harness.

Field gadgets (actual built circuits): BabyBear add-mod-p = 160 AND,
32×32→64 schoolbook multiply = 5,120 AND, BabyBear multiply model
(multiply + two mod-corrections for p = 2^31 − 2^27 + 1) = 5,440 AND,
degree-5 binomial extension multiply model (25 base muls + 20 base adds) =
139,200 AND, extension add = 800 AND. Naive carry-less GF(2^128) multiply
would be 16,384 AND (XOR sums are free); tower-field implementations, as
used by the WHIR line, are far below this, which is why WHIR's published
*totals* are used below instead of re-deriving them from a naive gadget.

## Extrapolation — stated structural counts

### (a) mastercoin-stark v1 outer verifier

Structure from `rust/crates/mastercoin-stark/src/{air.rs,config.rs,params.rs}`
on this checkout: BabyBear, `BinomialExtensionField<_, 5>` challenges,
SHA-256 FRI commitments/challenger, `FRI_LOG_BLOWUP = 4`,
`FRI_NUM_QUERIES = 34`, `FRI_MAX_LOG_ARITY = 3`, final-poly log length 0,
`TRACE_HEIGHT = 128`, committed degree bits 8, `TransferAir` 2,276
constraints and 1,556 batched openings (params.rs security comment). The
opened trace-row width is pinned: `air.rs` sets
`pub const WIDTH: usize = C_RBITS + 16` = 450 Poseidon2 columns + 158 side
columns = **608**, and the model is run at that width. Per query: Merkle
node hashes = trace path 12 + quotient path 12 + FRI layer paths 9 + 6 + 3
= 42, each charged 2 compressions; leaf hashes charged by padded length
(trace row width × 4 B, quotient leaf 32 × 5 × 4 B, three FRI sibling
sets of 8 × 5 × 4 B); 256 flat compressions for challenger absorbs.
Extension muls: 2,276 constraints × 2 muls average at out-of-domain
evaluation, plus 1,556 batched-opening random-linear-combination muls,
plus 34 × 3 × 16 FRI fold muls, plus 1,000 flat — 8,740 ext muls and the
same number of ext adds. For proof size the headline is not a structural
estimate: the `mastercoin-stark` test `valid_proof_verifies_and_fits_cap`
serializes a v1 proof at 236,489–240,265 B across runs on this checkout,
and the largest measured sample, **240,265 B**, is used below (the
structural count in `extrapolate.rs`, which omits hiding-PCS
random-codeword openings and MMCS leaf salts and so is kept only as a
labelled lower bound, gives 190,996 B at width 608 with trace OOD rows
priced as 20-byte extension elements). With `PUBLIC_INPUTS_LEN = 69`
(params.rs) public inputs, the garbled-circuit input is
240,265 × 8 + 69 × 32 = **1,924,328 bits** (test-pinned in
`extrapolate.rs`).

Result at the pinned width 608: 5,118 SHA-256 compressions → 228.0 M AND
of hashing; field arithmetic → 1,223.6 M AND; **total 1,451,576,192 AND**.
Table: PFHG 21.63 GiB at 1×, 865.2 GiB at 40× C&C, 2,163 GiB at 100×;
Half-Gates exactly double. Sensitivity: even granting a 4× across-the-board
gate reduction for adder/Karatsuba optimisation this model does not do,
the 1× PFHG table is ≈ 5.4 GiB and 40× C&C ≈ 216 GiB — still failures.
Hashing alone (228.0 M AND, 3.40 GiB at PFHG 1×) already breaches (i),
which is why counting field gates matters and also why no plausible
circuit-level optimisation rescues the design. Garbling time from the
measured PFHG/SHA-256-PRF rate: ≈2,072 s sequential, ≈259 s under
idealised 8-core parallelism; at the fastest measured PFHG rate
(the BLAKE3 label PRF, 2.44–2.60 M AND/s class) the idealised 8-core
figure is ≈72 s, which passes (iii) — (iii) is not the binding
constraint for this design.

### (b) GF(2^128) WHIR + BLAKE3 (published counts, cross-checked)

ePrint 2026/2877 reports 94.1 M non-free gates / 1.51 GB for a 2^18-row
Keccak-f trace, 175.4 M / 2.81 GB / 520,832 input bits for a zkVM proof
recursed through four levels, and a revised 218.0 M / 3.49 GB / 564,552
input bits. Every figure equals gates × 16 B to within rounding (pinned by
the `whir_cross_check_16_bytes_per_gate` test), i.e. they already assume
PFHG-rate encoding. In GiB: 1× PFHG = 1.4 / 2.6 / 3.2 GiB respectively, so
even at 1× only the smallest instance fits (i), and 40× C&C lands at
56–130 GiB. Under Half-Gates everything doubles. Garbling time at the
measured PFHG/SHA-256-PRF rate is 250–311 s single-core, 31–39 s idealised 8-core —
(iii) passes with headroom. The kill shot is on-chain (below).

### (c) Groth16 wrapper + Argo reference

Boolean garbling of a BN254 Groth16 verifier is reported for BitVM3 at
roughly 42–50 GB per instance — worse than our own STARK estimate, as
expected (pairing arithmetic is AND-expensive). Argo / Argo MAC
(ePrint 2026/049) instead garbles the Groth16 verifier *arithmetically*
over elliptic-curve MACs and reports a ~21–25 MB garbling table. A Groth16
proof plus 8 public inputs is ~384 B = 3,072 input bits, so even Lamport
input publication fits the 200 kvB budget (below). This is the only
measured/reported configuration inside (i) and (ii) — but it is not
hash-based, not post-quantum, needs a trusted-setup pairing curve and a
STARK→Groth16 wrapper prover, and its security argument is not the one a
hash-based garbled-STARK bridge set out to use. It is recorded here as the
reference point, not a Job 2 recommendation by itself.

## On-chain dispute vBytes (always Assert + Challenge + input publication + Disprove)

Input publication is priced two ways. Translated Winternitz: calibrated to
ePrint 2026/2877's own figure (520,832 input bits → 3.93 MvB in 41 standard
transactions), i.e. 7.55 vB/input bit. Lamport: a floor of 33 vB/bit (one
32-byte preimage per bit, as in this repo's
`rust/crates/mastercoin-bitvm/src/lamport.rs`, plus one push byte; scripts
only add). The phase constants Assert 2,400 vB / Challenge 500 vB /
Disprove 300 vB are stated assumptions in the BitVM2/3 range; input
publication dominates them by three orders of magnitude wherever proof bits
are the circuit input, so their exact values cannot change any verdict.

| candidate | input bits | Winternitz total (kvB) | Lamport total (kvB) | std txs for publication (WOTS) |
|---|---|---|---|---|
| mastercoin-stark direct (width 608, measured proof) | 1,924,328 | 14,523 | 63,506 | 146 |
| WHIR recursive (175.4 M ref) | 520,832 | 3,933 | 17,191 | 40 |
| WHIR recursive (218.0 M ref) | 564,552 | 4,263 | 18,633 | 43 |
| Groth16 wrapper (Argo setting) | 3,072 | 26.4 | 104.6 | 1 |

The structural point: a garbled verifier's on-chain cost is set by its
*input length*, not its table size. Any design whose circuit input is a
STARK proof (240 KB measured here; ~65–71 KB implied by 2026/2877's
input-bit counts) needs ≥ ~0.5 M one-time-signature publications, which is
≥ 3.9 MvB under the best published translation scheme — 20–73× the whole
200 kvB dispute budget before Assert, Challenge and Disprove are added,
and spread across 40–146 standard transactions. Succinct-input proof systems
(Groth16: 3,072 bits) do not have this problem, which is the entire reason
BitVM3 garbles a SNARK verifier rather than a STARK verifier.

## Threshold verdict

Best case for garbling throughout: PFHG 16 B/AND, Winternitz translation,
idealised 8-core parallelism at the fastest measured PRF rate.

| candidate | (i) ≤ 2.0 GiB incl. C&C (watcher ≤ 64 MiB) | (ii) ≤ 200 kvB total | (iii) ≤ 120 s on 8 cores |
|---|---|---|---|
| mastercoin-stark direct | **FAIL** — 21.63 GiB at 1×, 865 GiB at 40×; watcher storage (tables + labels) 21.66 GiB also fails the 64 MiB sub-clause (labels alone are 29.4 MiB but cannot evaluate without `gc.tables`) | **FAIL** — 14,523 kvB | **PASS** only at the fastest measured PRF rate (≈72 s idealised; ≈259 s at the SHA-256-PRF rate) |
| WHIR GF(2^128) + BLAKE3 | **FAIL** — 2.6–3.2 GiB at 1×, 105–130 GiB at 40×; watcher storage 2.62–3.26 GiB fails the 64 MiB sub-clause (labels alone 7.9–8.6 MiB) | **FAIL** — 3,933–4,263 kvB | **PASS** — 31–39 s idealised at the SHA-256-PRF rate, faster at the best PRF rate |
| Groth16 wrapper via Argo (reference) | PASS (~25 MB, arithmetic garbling — no C&C in its model) | PASS — 26.4 kvB WOTS / 104.6 kvB Lamport | not measured here (different machinery) |

All three thresholds must pass; no hash-based garbled-STARK candidate
passes (i) with cut-and-choose or (ii) under either signature scheme.
A 1×-only design (trusting a verifiable-garbling prover instead of C&C)
still fails (i) for mastercoin-stark (21.63 GiB) and for the two recursive
WHIR instances (2.6–3.2 GiB), and fails (ii) for every STARK-input design
regardless of table size. **A garbled-STARK bridge should not proceed
(Job 2 stays gated off) under the stated thresholds.** If a BitVM-style
optimistic bridge is wanted at all, this benchmark says the verifier being
garbled must have a succinct input — i.e. the Groth16-wrapper direction
with its pairing/trusted-setup trade-offs made explicitly, or a future
hash-based proof system whose *final recursive proof* is orders of
magnitude smaller than today's ~65–120 KB.

## Reproducing

```sh
cargo test --release --locked --manifest-path rust/Cargo.toml -p mastercoin-garbled-bench
#   -> 23 passed
cargo run --release --locked --manifest-path rust/Cargo.toml --bin garbled-bench
#   -> the full measurement + extrapolation + verdict output committed as
#      rust/crates/mastercoin-garbled-bench/BENCHMARK-OUTPUT.txt
```

Scope limits, plainly: the extrapolation for (a) is a structural model over
this repo's pinned FRI parameters and pinned trace width (608), with the
measured 240,265-byte serialized proof as the input-size headline, not a
compiled 1.45 B-gate circuit (building it would need ~22 GiB of tables — the
finding, not an oversight); BabyBear multiply reduction is modelled from
built mul/add circuits rather than a built divider; WHIR and Groth16/Argo
figures are the cited published numbers, cross-checked arithmetically but
not re-measured (their implementations are GPL or pairing-based and were
out of scope for this clean-room job); bench rates are from one loaded
developer laptop and will move ±30% between runs, which does not touch any
threshold result because the failures are 10–400×.
