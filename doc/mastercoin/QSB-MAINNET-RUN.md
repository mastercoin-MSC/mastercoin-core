# QSB Mainnet Run Plan (#65) — Preparation Only, No Spend

Status: **preparation only**. This document creates, signs, and broadcasts
nothing. No mainnet transaction exists because of this file, and none may be
created from it until every gate in §5 is passed and the maintainer gives
the final go named there. Tracking issue:
`mastercoin-MSC/mastercoin-core#65`.

Amended 18 Dec 2026 to apply the Gate G0 plan-vs-issue diff (job
20261218-0938, verdict "G0 diff COMPLETE with 5 blocking items"): all
BLOCKS-G0 corrections D-01 to D-05, all SHOULD-FIX items D-06 to D-11, and
all NOTE items D-12 to D-15, plus the omitted issue commitments and the
no-basis marks that diff lists. Two forks that diff identifies are **not**
resolved by this amendment: they appear below as **G0 DECISION A**
(mainnet destination type, D-02) and **G0 DECISION B** (helper template,
D-03), each with the signet-mirror option marked as the rehearsed default
and the ruling left to the maintainer. Figures that depend on either fork
are given for both variants and marked pending that ruling; no fork-
dependent figure may be carried into Gate G2 terms until the maintainer
rules. Every other figure below traces to the G0 diff or to a
recomputation shown where the figure appears; estimates stay labelled
**ESTIMATE**.

Decision already on the record (D-05): this plan was approved as written
by the maintainer on 17 Dec 2026 (PR #390 comment `7811936272`), with
Decision D1 settled as **D1-a** (§1.3), the 6+6 confirmation targets
(§1.4 #6) accepted as written, and the 300,000-sat QSB output (§1.2)
accepted. Deeper confirmation targets remain permitted.

> QSB designed and led by David Johnston (OmniLayer/Omni-QSB), implemented
> by Bernardo, based on Config A from the QSB paper by Avihu Levy, MIT
> licence, adopted into mastercoin-core with attribution.

## What this plan is, and what it rests on

Maintainer direction of 16 Dec 2026 (issue #65 comment `7795239681`,
posted 17 Dec 2026 04:34Z): issue #65 passes on a **mainnet** transaction.
The public-signet run is the rehearsal — its funding confirmed in signet
block 335509 and its public-only grind bundle published as a public gist
linked on the issue (comment `7783140620`) — and this plan prepares the
mainnet run so it can execute on the maintainer's final go once the signet
run completes end-to-end. The 300,000-sat output below is likewise on the
public record (comment `7783140620` and the decoded funding transaction
and grind bundle), not on any off-record commissioning text (D-12).

Sources used, all on `main` in this tree:

- [QSB-SIGNET-MILESTONE-65.md](QSB-SIGNET-MILESTONE-65.md) — the signet
  execution and independent-verification runbook this plan mirrors.
- [QSB-ADOPTION.md](QSB-ADOPTION.md) — what QSB is, `QSB_BLOCK` gating,
  and the prior mainnet precedent (first QSB mainnet spend, block 964,199,
  August 2026, via MARA Slipstream). That precedent rests on this document
  alone: it appears nowhere in the issue #65 record, and no precedent txid
  is given anywhere in this plan — **source required before Gate G2/G3**
  (the txid, from chain data) wherever §§1.3, 4.2 and 4.3 rely on it.
- [QSB-V2-GRIND-REDUCTION.md](QSB-V2-GRIND-REDUCTION.md) — current grind
  cost figures (8-way recovery) and why Config A spends cannot carry a
  CPFP anchor output.
- [SIGNET-QSB-PRIVACY-PLAYBOOK.md](SIGNET-QSB-PRIVACY-PLAYBOOK.md) and
  `contrib/mastercoin/qsb/` (`qsb_signet_grind.py`, `qsb_gpu_runner.py`,
  `qsb_cloud_gpu.py`, `qsb_grinder.cu`) — bundle, grind, verify, assemble
  tooling.
- `src/omnicore/rules.cpp`, `src/omnicore/qsb/qsb_rpc.cpp`,
  `src/policy/policy.cpp` — mainnet gating cited in §1.3.

What was checked for this amendment, and what is still unknown, stated
plainly:

- The Gate G0 plan-vs-issue diff this amendment applies read in full: the
  prior head of this plan, issue #65's body and all 18 comments
  (`7661509783` … `7822631104`, last word 17 Dec 2026 22:04Z), all three
  PR #390 comments, and the decoded signet evidence (gist linked at
  comment `7783140620`: funding hex parsed with txid recomputed, every
  grind-bundle field listed). Any issue activity after that diff must be
  re-diffed at Gate G0 before execution.
- Signet actuals now determined and mirrored in §1 (D-06): funding tx
  `a8cf538d7aa08ffe12e7b2db5abc92f7d87b7bd4148b90380b3c44a310fbaba5`
  confirmed in signet block 335509 — version 2, segwit, one P2WPKH input
  (sequence `0xFFFFFFFD`), locktime 0, **three** outputs (300,000 sat QSB,
  50,000 sat helper, 1,353,863 sat change), stripped 9,907 B, total
  10,016 B, weight 39,737, **9,935 vB**; funding QSB address
  `qst1qd552srlrj2kjqm3exq9vqme4f0qdkux7pgufc7` (D-10); spend fee
  100,000 sat; destination output 250,000 sat to the signet QSB
  destination `qst1qt62ekz5lhzgsxe83qwkeezygv0xqd2m0cktxj0`; Stage 1
  pinning solved at sequence 2147488397 / locktime 807047881 (recid 0,
  uncompressed) in about 2.5 hours of a split GPU run (§3.3).
- Genuinely still unknown, and the only items left for Gate G1: the signet
  spend txid and its measured vsize (no signet spend exists on the record
  yet — Stages 2–3 were still running at the thread's last word, so the
  rehearsal is **not** end-to-end complete and Gate G1 remains shut),
  Stage 2–3 wall times, total observed grind cost, GPU model/count for
  the full run, and the signet funding fee paid (not derivable from the
  gist, whose input prevout value is not included). Every place this plan
  still needs one of those is marked
  **SIGNET-ACTUAL (fill in at Gate G1, §5)**. Estimates are labelled
  **ESTIMATE** with their basis.

## 1. Parameters

### 1.1 Transaction structure (mirrors the signet run)

The mainnet run uses the same two-transaction Config A structure as the
signet rehearsal:

1. **Funding transaction** — classical input(s) pay one bare Config A QSB
   output (full ~9,783-byte scriptPubKey). What else it pays depends on
   G0 DECISION B below. The QSB output is **300,000 sat (0.003 BTC)**
   (maintainer-accepted, PR #390 comment `7811936272`), mirroring the
   signet run's output: the decoded signet funding transaction
   `a8cf538d7aa08ffe12e7b2db5abc92f7d87b7bd4148b90380b3c44a310fbaba5`,
   confirmed in signet block 335509, pays **three** outputs — vout 0:
   300,000 sat to the QSB funding address
   `qst1qd552srlrj2kjqm3exq9vqme4f0qdkux7pgufc7` (comment `7783140620`;
   a third-party verifier needs this address form to check vout 0's
   script, D-10), vout 1: 50,000 sat P2WPKH, vout 2: 1,353,863 sat P2WPKH
   change — and is version 2, segwit, one P2WPKH input at sequence
   `0xFFFFFFFD`, locktime 0, 9,935 vB (D-06). (The worked example in
   QSB-SIGNET-MILESTONE-65.md funds 100,000 sat; that example predates the
   live signet run and is not the structure mirrored here.)
2. **Spend transaction** — two inputs, one output:
   - `vin[0]`: a small classical **helper UTXO**, signed with a normal
     ECDSA signature by the wallet. Signet actual: the helper is the
     funding transaction's own vout 1 (`helper_txid` = funding txid
     `a8cf…aba5`, `helper_vout: 1` in the grind bundle) — it was created
     **by** the funding transaction and confirms **with** it (D-03;
     G0 DECISION B decides whether mainnet mirrors that).
   - `vin[1]`: the funded QSB UTXO, spent with the ground Config A
     scriptSig. With exactly one output, `qsb_idx = 1 >= vout.size() = 1`,
     which is the `SIGHASH_SINGLE` `z = 1` precondition Config A's dummy
     signatures rely on (`src/omnicore/qsb/qsb_spend_builder.cpp`).
   - `vout[0]`: the single destination output, value =
     `300,000 + helper_value − fee_sat`. Signet actual: 250,000 sat
     (300,000 + 50,000 helper − 100,000 fee), paid to the signet
     destination `qst1qt62ekz5lhzgsxe83qwkeezygv0xqd2m0cktxj0` — itself a
     fresh bare QSB script (bundle fields `dest_is_qsb: true`,
     `dest_is_own_qsb: true`, 9,783-byte destination script, serialized
     output 9,794 B), so the signet spend is a **QSB-to-QSB rotation**, not
     a payment to a classical address (D-02; G0 DECISION A decides whether
     mainnet mirrors that).

Config A parameters are unchanged from signet: `n = 150`, `R1 = 8 + 1b`,
`R2 = 7 + 2b`, SHA-256 32-byte BIP 66 low-S DER puzzle, 201/201-op bare
script of ~9,783 bytes (`createqsbaddress` in `qsb_rpc.cpp`).

The sighash search commits to the full spend template, not just the ground
fields, so the signet bundle's fixed constants are pinned here (D-14):
spend `tx_version: 1`, `input_count: 2`, `vout_count: 1`,
`qsb_input_index: 1`, `helper_sequence: 4294967294` (`0xFFFFFFFE`). The
funding transaction differs (version 2, input sequence `0xFFFFFFFD`).
These constants are Gate G0 dress-rehearsal checks (§5), so a D1-a template
mismatch surfaces at rehearsal rather than at `verify-hit`.

> **G0 DECISION A — mainnet destination type (D-02, maintainer to rule).**
> The signet destination is a fresh bare QSB script, so the rehearsal is a
> QSB-to-QSB rotation whose 250,000 sat remains locked in the destination
> QSB output until a future QSB spend — it is not freely spendable BTC on
> confirmation.
> - **A1 (rehearsed default — mirrors signet):** mainnet destination is a
>   fresh mainnet QSB address (`qs1…`) under the maintainer's control.
>   Consequences: destination one-time HORS material is generated and its
>   backup verified in Step 1 alongside the funding material (§1.4 #7);
>   the helper is sized so `vout[0]` stays above the QSB dust floor
>   (~29,826 sat, §1.2); spend size is the QSB-to-QSB derivation in §1.2.
> - **A2:** mainnet destination is a fresh classical address under the
>   maintainer's control. Consequences: this is a deliberate, justified
>   difference from the rehearsal that must be recorded as a new §1.4
>   entry when ruled; spend size is the classical-destination derivation
>   in §1.2; the destination-output value then sits in a classical output
>   on confirmation.
> This plan previously described the destination as merely "of the same
> type" while calling the locked value "recovered"/"returns" — wording
> that assumed A2 while claiming to mirror a rehearsal that did A1. That
> wording is removed throughout: until the maintainer rules, no section
> may describe the destination value as recovered, returned, or freely
> spendable, and the plan cannot have both options at once.

> **G0 DECISION B — helper template (D-03, maintainer to rule).** The
> signet helper was created by the funding transaction itself
> (`a8cf…aba5:1`) and confirms with it, so it cannot have been confirmed
> before the funding transaction was built.
> - **B1 (rehearsed default — mirrors signet):** the mainnet funding
>   transaction builds three outputs — QSB + helper + change. The helper
>   sits on a fresh, single-use classical key (§1.4 #5), is locked with
>   `lockunspent` as soon as the funding transaction exists, and is
>   confirmed when the funding transaction confirms.
> - **B2:** the helper is a separate, pre-confirmed UTXO on a fresh key,
>   created by its own setup transaction before the funding transaction
>   is built. Consequences: this is a deliberate, justified difference
>   from the rehearsal that must be recorded as a new §1.4 entry when
>   ruled; the setup transaction's own fee is budgeted in §2.1 (it did not
>   appear in this plan before, D-13); the funding transaction then has
>   two outputs (QSB + change).
> Until the maintainer rules, §§1.2, 2.1, 2.2 and Step 1 give both
> templates and must not be read as describing one run that does both.

Rehearsal provenance the Gate G1 record must carry (venue change): the
first rehearsal attempt — a 2,500-sat funding (`1295f8be…`) on the
Mastercoin PQB signet — was abandoned as unspendable on public signet, and
any bundle against it is invalid; public-signet coins were then collected
to `tb1qsrmu…nap4t` (~0.002 sBTC target) and the run was in the end covered
by one Alt Signet Faucet payment (comments `7773083617`, `7774183081`,
`7783140620`). The abandoned PQB-signet attempt is not part of the
rehearsal this plan mirrors and must not be validated as such at Gate G1.

Amount erratum for the evidence record (D-15): the PR #390 re-QA comment
`7828668842` describes this plan as mirroring "the 250,000-sat QSB
output". That mislabels the outputs: the QSB **funding** output is
300,000 sat and 250,000 sat is the spend **destination** output
(300,000 + 50,000 − 100,000), as the decoded transaction and bundle show.
Do not "correct" this plan toward that comment; Gate G0/G3 evidence cites
amounts from the transaction and bundle, and the re-QA is quoted only with
this erratum attached.

### 1.2 Amounts and fees

| Item | Value | Basis |
| --- | --- | --- |
| QSB funding output | 300,000 sat | Signet actual (comment `7783140620`; decoded funding tx vout 0 and bundle `funding_value_sat`); maintainer-accepted (PR #390 comment `7811936272`) |
| Bare-QSB dust floor | ~29,826 sat | `GetDustThreshold` at `DUST_RELAY_TX_FEE`; `(9,794 + 148) × 3` sat. Runtime value from the node governs. This is the destination floor under G0 DECISION A1 |
| Helper UTXO | Signet actual: 50,000 sat (funding tx vout 1). Mainnet: 20,000–50,000 sat (**ESTIMATE** range) | Must exceed its own type's dust and keep `vout[0]` above the destination's dust floor after `fee_sat` — under A1 that floor is the QSB floor above (~29,826 sat), not a generic destination floor (D-02); exact mainnet value is fixed when the bundle is exported (§3). Which transaction creates it is G0 DECISION B |
| Funding tx size | Signet actual: **9,935 vB** (three outputs). Mainnet (**ESTIMATE**, pending G0 DECISION B): ~9,935 vB under B1 (QSB + helper + change); ~9,905 vB under B2 (QSB + change) | Signet: stripped 9,907 B, total 10,016 B, weight 39,737, txid recomputed from the posted hex (D-06). Mainnet B1 reuses that structure (1 P2WPKH input assumed); B2 drops the 31-B helper output (9,935 − 31 ≈ 9,905, the earlier two-output derivation). Recompute from the built unsigned tx at execution; mainnet figure keeps its ESTIMATE label |
| Funding fee | `funding_vsize × funding_feerate` | Feerate chosen at funding-build time (§1.4). At the B1 estimate: ~9,935 sat at 1 sat/vB; ~49,675 sat at 5 sat/vB; ~99,350 sat at 10 sat/vB. At the B2 estimate: ~9,905 / ~49,525 / ~99,050 sat. (Signet fee paid: **SIGNET-ACTUAL** at G1 — not derivable from the gist) |
| Spend tx size | **Pending G0 DECISION A.** A1 (QSB-to-QSB, rehearsed default): ~11,163–13,263 vB (**ESTIMATE**), hard floor ~9,886 B before either scriptSig. A2 (classical destination): ~1,400–3,500 vB (**ESTIMATE**) | The ~1,400–3,500 vB range in QSB-V2-GRIND-REDUCTION.md §4.1 can only describe a spend to a small classical output; it is impossible for the QSB-to-QSB structure §1.1 mirrors and must not be carried into Gate G2 terms under A1 (D-01). A1 derivation: the spend must carry the bundle's 9,794-B serialized destination output; with tx overhead (10 B) and two input skeletons (2 × (36 B outpoint + 4 B sequence + ≥1 B scriptSig-length varint) = 82 B) the floor is 9,794 + 10 + 82 = ~9,886 B before either scriptSig is counted. Swapping the A2 range's small output (P2WPKH serialized 31 B) for the 9,794-B QSB output adds 9,763 B, giving 1,400 + 9,763 = 11,163 to 3,500 + 9,763 = 13,263 vB, on the stated basis that the A2 range already contains the Config A scriptSig, the helper's scriptSig/witness, and overhead (any helper witness discount is inside that range's width). Replace the ruled variant with the **SIGNET-ACTUAL** spend vsize at Gate G1 |
| Spend fee (`fee_sat`) | Signet actual: 100,000 sat. Mainnet: set at bundle export | The 31,000-sat figure elsewhere in the tooling docs is only the `createqsbspend` / `qsb_signet_grind.py --fee-sat` default — it is NOT the signet run's fee. Mainnet value derives from §1.4, not from copying the default or the signet actual. For scale only (**ESTIMATE**, from the row above): the signet 100,000 sat is ~7.5–9.0 sat/vB at A1 sizes (100,000 / 13,263 to 100,000 / 11,163) versus ~28.6–71.4 sat/vB at A2 sizes — which variant was ruled therefore changes what any given `fee_sat` buys |
| Destination output | `300,000 + helper_value − fee_sat`; signet actual 250,000 sat (helper 50,000 / fee 100,000) | Arithmetic on the rows above. Under A1 the result stays locked in the destination QSB output (§1.1, G0 DECISION A) |

Two fee facts drive everything else in this plan:

- **The spend fee is locked in before the grind starts.** `fee_sat` (and
  therefore `vout[0]`'s value) is part of the exported grind bundle; the
  grind searches sighashes of that exact template. Changing the fee after
  grinding voids the grind. There is no RBF path for a pre-ground spend
  (any replacement changes the sighashes), and Config A must not grow a
  CPFP anchor output (QSB-V2-GRIND-REDUCTION.md §3: a second output forces
  another classical helper input and, for Class C, misroutes the Omni
  recipient to the highest-`vout` spendable output). So the spend feerate
  must be chosen with headroom for the hours the grind takes plus the
  miner-handoff delay in §4. Headroom is bought per vbyte, and the price
  of 1 sat/vB of it depends on G0 DECISION A (**ESTIMATE**): ~11,163–
  13,263 sat under A1 versus ~1,400–3,500 sat under A2 — under A1, each
  1 sat/vB of contingency costs roughly as much as the whole funding
  transaction's fee at 1 sat/vB (~9,935 sat).
- **The funding fee is not grind-locked** under this plan's ordering,
  because mainnet bundle export (and with it the grind) waits for the
  funding confirmation target (§1.4 #10 records that as a deliberate
  difference from the rehearsal, which ground against a signed-but-
  unmined funding transaction). The funding fee is chosen at funding-
  build time from the then-current fee market and the miner's terms (§4).

### 1.3 The mainnet gating problem (read before anything else)

On `main` today, the signet runbook's commands **refuse to run on
mainnet**, by design:

- `QSB_BLOCK = NEVER_ACTIVATED_BLOCK` on mainnet
  (`src/omnicore/rules.cpp`); signet, testnet, and regtest set `0`. Per
  AGENTS.md ground rule 1, that value changes only in a separate, explicit
  maintainer change. **This plan proposes no consensus change.**
- Every QSB wallet RPC (`createqsbaddress`, `createqsbspend`,
  `fundqsbaddress`, `registerqsbfunding`, `exportqsbgrind`) calls
  `EnsureQSBNetworkAllowed()`, which throws on mainnet:
  "QSB wallet RPCs are disabled on mainnet while QSB_BLOCK is
  NEVER_ACTIVATED_BLOCK" (`src/omnicore/qsb/qsb_rpc.cpp`).
- Mempool policy marks bare QSB outputs and inputs non-standard while
  `QSB_BLOCK` is unactivated (`src/policy/policy.cpp`), so neither mainnet
  transaction relays on the public network (§4).

Consequences the run must plan around, not discover mid-run:

1. **The milestone this plan executes is a Bitcoin-consensus milestone.**
   A bare Config A script is consensus-valid Bitcoin today (script
   9,783 B < `MAX_SCRIPT_SIZE` 10,000; op count at the
   `MAX_OPS_PER_SCRIPT` 201 assembler's design point), which is how the
   August 2026 mainnet QSB spend is recorded as having confirmed without
   any Omni activation (QSB-ADOPTION.md only — the issue #65 record never
   mentions it, and the precedent txid is **source required before Gate
   G2/G3**, as marked in the preamble). The mainnet run proves the same
   thing with Mastercoin's tooling and people: fund, grind, independently
   verify, spend, confirm. The thread itself never states the pass
   criterion in these terms: this framing is this plan's interpretation of
   "passes on a mainnet transaction" (comment `7795239681`) combined with
   the issue body's "nothing changes `QSB_BLOCK` / no activation decision"
   non-goals. It is consistent with both, but because Appendix A's
   done-definition depends on it, the interpretation itself is confirmed
   on the record at Gate G0 (§5) — **source required before Gate G2/G3**
   in the form of that confirmation.
2. **No Omni Class C payload rides on either transaction.** While
   `QSB_BLOCK` is inactive, the spend builder rejects `OP_RETURN "omni"`
   payloads fail-closed, because unmodified v0.12.0.1 sender attribution
   (`FIRST_VIN_IS_SENDER`) would credit the classical helper at `vin[0]`,
   not the QSB input (issue #162, QSB-ADOPTION.md §4). Carrying tokens is
   out of scope for this run; value moved is BTC only.
3. **Execution tooling: Decision D1 is taken — D1-a (D-05).** The Config
   A script bytes and HORS material are network-independent (only address
   encodings differ: mainnet `qs1...` / payment code `qsb1...` vs signet
   `qst1...` / `qsbt1...`), but the in-tree builders that produce and
   spend them are mainnet-gated above. On 17 Dec 2026 the maintainer
   approved this plan as written and settled D1 as **D1-a**, with D1-b as
   fallback only (PR #390 comment `7811936272`):
   - **D1-a (decided):** Build and spend with the external Omni-QSB-side
     tooling Bernardo's side used for the prior mainnet spend, with
     in-tree code used for independent verification (`VerifyScript`
     against the confirmed mainnet prevout, `qsb_signet_grind.py
     verify-hit` on the bundle — neither needs mainnet mempool
     acceptance, §4.3). (That prior spend's existence rests on
     QSB-ADOPTION.md, not the #65 record; its txid is **source required
     before Gate G2/G3** where §4.3 cites it.)
   - **D1-b (fallback only):** A local, operator-only build with the
     wallet-RPC network guard lifted for raw construction. This is not a
     consensus change, but it is a deliberate bypass of a safety guard: it
     needs its own review, must never be merged to `main` as the run's
     side effect, and the resulting binary's diff must be recorded in the
     run record (Appendix B).
   What remains at Gate G0 is not picking D1 but reviewing the decided
   D1-a path as it will actually run. If that path fails review and the
   D1-b fallback is not approved either, the run stops (§6). An executor
   reading only this file must not branch on D1 as if it were still open.

### 1.4 Every difference from the signet run, justified

| # | Difference | Justification |
| --- | --- | --- |
| 1 | Real BTC at risk; no faucet | Signet coins are free; §2 sizes the maintainer's real outlay and where its value ends up (which depends on G0 DECISION A) |
| 2 | Feerates from the live mainnet fee market and the miner's floor (§4), not signet's nominal rates | Funding is ~9.9 kvB (**ESTIMATE**; signet actual 9,935 vB), so each 1 sat/vB of funding feerate is ~9,935 sat of real cost under B1 (~9,905 under B2); the spend feerate is grind-locked (§1.2) and needs headroom signet never required — bought at ~11,163–13,263 sat per sat/vB under A1 versus ~1,400–3,500 under A2 (**ESTIMATE**, pending G0 DECISION A) |
| 3 | Inclusion by direct miner submission for **both** transactions, agreed **before** funding | Signet inclusion was by custom signet block from a cooperating signer (§4.1, D-09); on mainnet, funds locked in a non-standard output with no inclusion path for the spend are stranded in practice (§4) |
| 4 | Destination is a fresh mainnet address under the maintainer's control; **its type is G0 DECISION A** (§1.1). The signet destination `qst1qt62ekz5lhzgsxe83qwkeezygv0xqd2m0cktxj0` is a bare QSB script (QSB-to-QSB rotation), so the rehearsed default A1 is a fresh mainnet QSB address (`qs1…`) | Mirrors the signet destination type under A1 while keeping the value in maintainer custody; a fresh address avoids reuse linkage. If A2 (classical destination) is ruled instead, that ruling is recorded here as a new justified difference at Gate G0, with §1.2 re-derived per D-01 — the plan cannot have both |
| 5 | Helper UTXO on a fresh, single-use classical key, created for this run — by the funding transaction itself under G0 DECISION B1 (the signet actual), or by a separate pre-confirmed setup transaction under B2 | The helper's public key is exposed when `vin[0]` is signed at spend time; a dedicated key holding only the helper UTXO bounds that exposure (QSB-V2-GRIND-REDUCTION.md §3 names the helper double-spend race against a Shor-capable mempool adversary; direct miner submission in §4 also keeps the spend out of the public mempool). The fresh-key part holds under either fork; which transaction creates the UTXO is G0 DECISION B, and a B2 ruling is recorded here as a new justified difference at Gate G0 |
| 6 | Confirmation targets: funding ≥ 6 confirmations before bundle export; spend watched to ≥ 6 confirmations before the run is declared done | Signet reorgs cost nothing; on mainnet the bundle binds to the funding outpoint, so export waits for deep confirmation, and the milestone claim waits for the spend to be equally settled. These 6+6 targets are **maintainer-accepted as written** (PR #390 comment `7811936272`, D-05); deeper targets remain permitted at Gate G0 |
| 7 | Wallet backup taken and verified **before** funding broadcast, wallet encrypted — covering **both** the funding QSB material and, under G0 DECISION A1, the destination QSB's one-time HORS material, generated in Step 1 alongside it (D-02) | HORS material is one-time and lives in `wallet.dat` (AES-256-CBC when encrypted); losing the funding material after mainnet funding loses the 300,000 sat, and losing the destination material under A1 strands the 250,000-sat-class destination output in a QSB script nobody can grind for. Signet could regenerate; mainnet cannot. (This custody regime is a mainnet-only commitment of this plan, not a rehearsal practice — see §2.2) |
| 8 | No public broadcast of the spend at any point; miner handoff is the only submission | A public broadcast would fail relay anyway and, worse, would expose HORS preimages in a transaction that may never confirm. Revealed preimages must be treated as burned material (§6) |
| 9 | Maintainer final-go gate before the funding broadcast, and a second explicit confirmation before spend handoff | Funding is the first irreversible mainnet act; the second gate exists because grind time separates the two broadcasts by hours (§5). The second gate (Gate G4) is also where the thread's human-check-after-`verify-hit` commitment lands (§5, Gate G4) |
| 10 | Bundle export and grinding wait for the funding confirmation target (#6); the rehearsal did the opposite, deliberately (D-07) | The signet bundle was published while the funding transaction was "signed but not mined yet" — "You can start grinding now anyway. The tx is signed, so the outpoint is fixed … your hit stays valid once the funding confirms" (comment `7783140620`) — with only the **spend** submission held until funding was in a block. The rehearsal therefore proved pre-confirmation grinding valid. Mainnet forgoes that head start on purpose, not from structural necessity: a funding transaction that is reorged out, never included, or rebuilt for any reason changes the outpoint and strands all grind work bound to it, and on mainnet that work is paid GPU time against real, already-broadcast funds. The cost of this choice is that grind time, and with it §3.3's fee-drift/regrind exposure, runs serially after the confirmation wait instead of overlapping it; §1.2's `fee_sat` headroom is sized with that ordering in mind. (Row added later in the table to avoid renumbering #1–#9; G0 DECISIONS A/B in §1.1 may add further rows when ruled) |

## 2. Funding — what the maintainer must supply

Preparation only: this section sizes the outlay. It moves no funds, and
nothing in this document authorizes building a mainnet transaction.

### 2.1 Amounts

The maintainer supplies, in a mainnet wallet dedicated to this run:

| Component | Amount | Notes |
| --- | --- | --- |
| QSB output | 300,000 sat | Locked in the bare script until the spend confirms; on confirmation its value (with the helper's, minus `fee_sat`) sits in the single destination output — locked in a destination QSB script under G0 DECISION A1, in a classical output under A2 |
| Helper UTXO | 20,000–50,000 sat (**ESTIMATE** range, §1.2; signet actual was 50,000 sat) | On a fresh key (§1.4 #5); created by the funding transaction under B1 or pre-confirmed separately under B2 (**pending G0 DECISION B**). It is consumed by the spend and its value lands in the destination output |
| Helper setup fee (B2 only) | ~140 vB × setup feerate (**ESTIMATE**) | Only if B2 is ruled: the separate transaction that creates and confirms the helper UTXO (1 P2WPKH input ~68 vB + helper output 31 B + change 31 B + ~10 B overhead ≈ 140 vB; e.g. ~700 sat at 5 sat/vB). No such fee existed in this plan before (D-13); under B1 this row is zero |
| Funding fee | funding vsize × funding feerate (**ESTIMATE** size, §1.2) | Paid once; gone for good either way. B1 (~9,935 vB): ~9,935 sat at 1 sat/vB to ~99,350 sat at 10 sat/vB. B2 (~9,905 vB): ~9,905 to ~99,050 sat |
| Spend fee headroom | Already inside the 300,000 + helper (deducted from the destination output) | `fee_sat` chosen at export (§1.4 #2); no separate supply, but it reduces the destination output's value. Its size per sat/vB depends on G0 DECISION A (§1.2) |
| Grind compute | §3 | GPU time, not BTC; budgeted separately |

Worked **ESTIMATE** of total wallet balance needed before funding, at a
5 sat/vB funding feerate and the **top-of-range** helper (50,000 sat — the
earlier version of this paragraph mislabelled the top of the 20,000–
50,000 range as its mid-range; the true mid-range is 35,000 sat, D-13):

- **Under B1** (helper inside the funding transaction): 300,000 + 50,000
  + 49,675 (9,935 vB × 5) ≈ **399,675 sat (≈0.004 BTC)**; at the true
  mid-range helper, 300,000 + 35,000 + 49,675 ≈ 384,675 sat.
- **Under B2** (separate helper): the funding transaction needs 300,000 +
  49,525 (9,905 vB × 5) ≈ 349,525 sat, and the wallet must additionally
  have produced the helper: 50,000 + ~700 setup fee ≈ 50,700 sat, for a
  comparable total outlay of ≈ **400,225 sat**; at the true mid-range
  helper, ≈ 385,225 sat.

Of either total, what the transaction fees do not consume ends up in the
single destination output when the spend confirms — under A1 still locked
in a QSB script there, under A2 in a classical output (§1.1). Fees that
never come back (**ESTIMATE**, both forks spelt out): funding fee at
10 sat/vB is ~99,350 sat (B1) / ~99,050 sat (B2), plus under B2 a setup
fee of ~1,400 sat at 10 sat/vB; a spend `fee_sat` set to clear 5 sat/vB
at the §1.2 sizes is ~55,815–66,315 sat under A1 (11,163–13,263 vB × 5)
versus ~7,000–17,500 sat under A2 (1,400–3,500 vB × 5). So, for example,
10 sat/vB funding with a 5 sat/vB spend under A1+B1 puts irrecoverable
fees at ~155,165–165,665 sat — the earlier ~149,050-sat example (99,050
funding + an unstated-basis 50,000 spend fee) must not be reused once a
fork is ruled. Re-derive every number in this paragraph at Gate G0 from
the ruled forks, the measured funding vsize, and the feerates actually
chosen; do not execute from the estimates here.

### 2.2 Source-wallet considerations

Nothing in this subsection comes from the rehearsal: the dedicated
encrypted wallet, `lockunspent`, verified `wallet.dat` backup, single-use
helper key, and public-provenance assumption are new mainnet-only
commitments of this plan, discussed nowhere in the issue thread (the
rehearsal used faucet coins and, per D-03, a helper created inside the
funding transaction). An executor must not attribute any of it to the
signet pattern, and maintainer confirmation of this regime is
**source required before Gate G2/G3** (Gate G0, §5).

- **Dedicated wallet, dedicated keys.** Fund a fresh mainnet wallet for
  this run rather than mixing run UTXOs with other funds. Coin selection
  for the funding transaction must not accidentally consume the helper
  UTXO, and the helper UTXO must be locked (`lockunspent`) from creation
  until the spend is assembled — the grind bundle binds to its exact
  outpoint, so any accidental spend of it voids the bundle and the grind.
- **Confirmation ordering follows G0 DECISION B.** The funding *inputs*
  must be confirmed before the funding transaction is built, under either
  fork. For the helper: under B1 it cannot be confirmed before the
  funding transaction is built, because that transaction creates it (the
  signet actual, `a8cf…aba5:1`) — it is locked from the moment the signed
  funding transaction exists and confirms with it. Under B2 the helper
  UTXO must itself be confirmed before the funding transaction is built;
  an unconfirmed helper whose parent is replaced or evicted silently
  invalidates everything downstream. (This plan previously required the
  B2 ordering unconditionally while §1.1 claimed the signet structure —
  a contradiction, D-03.)
- **Encryption and backup precede funding** (§1.4 #7): `encryptwallet`,
  then back up `wallet.dat` after the QSB material for this run exists —
  funding material, plus destination material under G0 DECISION A1 — and
  verify the backup opens. QSB key material persists in `wallet.dat`;
  there is no seed phrase that regenerates HORS preimages.
- **Provenance is public.** Both transactions will be permanently visible
  and obviously QSB (a ~9.8 KB bare script is unmistakable). Anyone who
  needs the funding UTXOs to be unlinkable to other activity must arrange
  that before Gate G0; this plan assumes public attribution is acceptable,
  since the milestone's purpose is a publicly verifiable spend.
- **No third party funds the run.** The grinder (§3) and the miner (§4)
  never need custody, keys, or prepayment in BTC from the run wallet
  beyond the miner fees embedded in the two transactions themselves. Any
  arrangement asking for more than that is a stop condition (§6).

## 3. Grind plan

### 3.1 Who grinds, and why that is safe to outsource

The signet rehearsal set the pattern: the wallet side exports a
**public-only** `grind_bundle.json`, published as a public gist linked on
the issue (comment `7783140620`) — not sent privately to a named grinder.
The bundle contains only public transaction fragments, the public
~9.78 KB scriptPubKey, `pin_sig`/`sig_r1`/`sig_r2`, 300 public 9-byte dummy
signatures, and precomputed secp256k1 constants. It must pass the audit
(`qsb_cloud_gpu.py audit`, `contains_preimages: false`) before it leaves
the wallet machine. No HORS preimage or private key ever reaches a GPU, a
cloud box, or the grinder, and a malicious or lazy grinder can only waste
time — every returned hit is verified offline before signing (§5, step 6).

The rehearsal's actual roles, for the record (D-09): the bundle publisher
posted the gist on the issue, **David Johnston's fleet ran the grind and
solved Stage 1**, with Stages 2–3 "running on David's side" at the
thread's last word (comment `7822631104`), and funding inclusion was by
custom signet block (§4.1). This plan previously named Bernardo as the
grinder throughout; that is not what the rehearsal did. For mainnet the
split is the same — wallet operator exports, a grinder grinds, wallet
operator verifies and signs — but **who grinds, and over what channel the
bundle and hits move, is stated explicitly at Gate G0**, not assumed from
this file. The grinder's identity matters less than the audit and the
verify-hit step; that is the point of the bundle design. Separate from
identity, Gate G0 also confirms the assignment actually reaches someone:
comment `7795276194` assigned Bernardo (the issue assignee is
`profbernardoj`) with standing triggers — bundle posted → grind and post
hit; hit verified → stand by for the spend step; mainnet-plan steps
posted → execute assigned steps and report back — and asked for a reply
on the issue confirming he is watching it. No such confirmation exists on
the record (every comment after the assignment is from `voantony`;
Bernardo's last comment, `7772456831`, predates it). Whether the
designated mainnet grinder is Bernardo, David Johnston's fleet, or
someone else, Gate G0 does not pass until that grinder has confirmed
on-issue that they are watching and the standing triggers are restated
for them (§5).

### 3.2 Parameters and expected work

Same Config A search as signet, three stages:

1. **Pinning** over `(qsb_sequence, locktime)` — spendable-only ranges
   (`nSequence` `0x80000000..0xFFFFFFFE`, `nLockTime` always-final band),
   with the rest of the spend template fixed at the bundle constants
   pinned in §1.1 (spend version 1, helper sequence `0xFFFFFFFE`, 2
   inputs, 1 output, `qsb_input_index: 1`; D-14). Signet rehearsal
   actual: Stage 1 pinning solved at sequence 2147488397 / locktime
   807047881 (recid 0, uncompressed).
2. **Round 1** over 9-of-150 `round1_dummy_sigs` subsets.
3. **Round 2** over 9-of-150 `round2_dummy_sigs` subsets. Rounds 1 and 2
   are independent once Pinning lands and can run in parallel.

Expected work per stage is ~2^44.2 SHA-256 + point-recovery evaluations at
the baseline parameters in QSB-SIGNET-MILESTONE-65.md §4, or ~2^42.7 EC
operations per stage with the shipped 8-way recovery (dual-on-curve
`r ∈ {2, 4, 6}`, compressed + uncompressed `key_nonce`; up to 8 puzzle
tries per scalar multiplication, QSB-V2-GRIND-REDUCTION.md §2); the
pinning stage's expectation is ~2^43 (comment `7814063923`). The mainnet
grind must use a solver whose 8-way behaviour matches what `verify-hit`
checks, or hits will fail verification — and its build ID is recorded at
**Gate G0**, not deferred to G1, because of the defect below.

**Known solver defect (D-04) — the in-tree pinning allocator cannot
currently solve Stage 1.** The allocator in
`contrib/mastercoin/qsb/qsb_cloud_gpu.py` caps its search cursor at 2^32
against the ~2^43 the pinning search needs, so a solution exists inside
the capped space with probability only ~0.05% (2^32 / 2^43); the capped
space was exhausted twice (~90 s each, single GPU) without a hit, and
"the fleet coordinator uses the same allocator, so a fleet run would hit
the same wall" (comment `7814063923`; fix in flight, no PR posted
in-thread). Stage 1 was in fact solved by David Johnston's tooling
searching "the full sequence/locktime plane, past the allocator cap",
with "the cap fix for the in-tree runner … still in flight" (comment
`7822631104`). As previously written, this plan's §3.3 in-tree fleet
cannot solve Stage 1 and the Gate G0 dress rehearsal's grind leg cannot
pass. Gate G0 therefore requires one of: the allocator fix merged with
full-plane search demonstrated on the rehearsal path, or the external
full-plane solver formally designated for the run with its 8-way /
`verify-hit` compatibility shown (§5). Which solver build the signet
Stages 2–3 finish on remains a **SIGNET-ACTUAL** for Gate G1.

### 3.3 Cost and time — basis stated, recorded measurements included

| Figure | Value | Basis |
| --- | --- | --- |
| Baseline Config A (pre-8-way) | ~2–4 GPU-hours on 8× RTX 4090; ~\$50–\$100 cloud | QSB-SIGNET-MILESTONE-65.md §4 (earlier estimate, labelled as such there). The 2–4 GPU-hours on 8×4090 figure also appears at comment `7755365162` — matching the baseline **hours**, not its dollars (D-08) |
| Config A with 8-way recovery | ~45–90 min on 8× RTX 4090; ~\$17–\$22 cloud | QSB-V2-GRIND-REDUCTION.md §4.1 (regtest/paper-derived figures, **ESTIMATE** for this run) |
| Fireblocks PQB comparison point | ~\$3 cloud | QSB-V2-GRIND-REDUCTION.md §4.1 — different construction, **not** this run; listed only to size how much more Config A costs |
| Recorded demo measurement | ~\$2–4 per three-stage grind on a mixed spot fleet | Bernardo's demo runs, comment `7772456831` (D-08). Best recorded actual available today; demo solver/hardware, not yet the rehearsal fleet's total |
| Recorded rehearsal measurement — Stage 1 | ~30 h expected on one GPU at the measured rate; **actually solved about 2.5 hours into a split GPU run** | Comments `7814063923` (rate/expectation) and `7822631104` (solve), the latter on David Johnston's full-plane tooling (§3.2). Stage 1's wall time is known now, not a G1 unknown |
| Signet run actuals still open | **SIGNET-ACTUAL** — Stage 2–3 wall times, GPU model/count for the full run, total observed cost | Recorded at Gate G1 (Appendix B). There is **no total signet cost on the record yet** (Stages 2–3 were still running at the thread's last word), so no figure in this table may be quoted as "the signet cost" before G1 — **source required before Gate G2/G3**, supplied by the G1 actuals |

**Does the mainnet grind cost differ materially from the signet
rehearsal's? No — not in expectation.** The puzzle searches sighash space
of a transaction template; nothing in it depends on the network, the
300,000-sat amount, or mainnet fees. Given the same solver build and
comparable GPUs, expected evaluations and wall time carry over — with the
caveat that, until Gate G1, the only cost observations that exist are the
demo \$2–4 figure and Stage 1's ~2.5 h above, not a measured rehearsal
total. Three qualifications, each budgeted for rather than hoped away:

- **Variance.** Each stage is a geometric search; any single stage can
  take several times its expectation. The abort line is therefore set as
  **3× the best recorded actual available at the gate where it is set**
  (§6): today that actual is the \$2–4 demo figure, giving an
  **ESTIMATE** abort line of ~\$6–12, reset at Gate G1 from the signet
  total and confirmed at Gate G0/G2 before funding. The previous line —
  3× the \$17–22 document estimate, ~\$50–66 — sat roughly 15–30× above
  the demo actual and would not have tripped on a runaway grind (D-08);
  it is retired. Whichever line is in force, it is recorded in Appendix
  B with the actual it was derived from.
- **Regrinds are the real cost multiplier.** Any change to the template
  after export — `fee_sat`, destination, helper outpoint, funding
  outpoint — discards all grind progress. The checklist (§5) therefore
  freezes every template input before export and treats post-export
  changes as a restart, not an edit.
- **Fee-market drift during the grind** does not change grind cost, but
  it can force a regrind if `fee_sat` headroom (§1.2) proves too thin by
  handoff time. Sizing that headroom generously at export is cheaper
  than a second grind.

Tooling is the in-tree solver and fleet — **subject to the D-04 gate in
§3.2**: `qsb_gpu_runner.py run` for a single rig, `qsb_cloud_gpu.py fleet
serve` + `qsb_gpu_runner.py worker` (or offline `fleet plan` /
`checkpoint merge`) for a mixed fleet, with atomic
`grind_checkpoint.json` resume (`contrib/mastercoin/qsb/README.md`).
Until the 2^32 allocator cap is fixed and merged, neither the single-rig
runner nor the fleet coordinator (same allocator) can be the Stage 1
solver of record; if Gate G0 instead designates the external full-plane
solver, this paragraph's checkpoint/resume discipline still applies to
whatever it emits. Checkpoint files bind to the bundle SHA-256; a
checkpoint from any other bundle must be rejected, not merged.

### 3.4 What the grinder returns, and how (QSB-HIT protocol)

Exactly four values — `SOLVED_SEQUENCE`, `SOLVED_LOCKTIME`,
`SOLVED_R1_INDICES`, `SOLVED_R2_INDICES` (9 distinct ints in `[0, 149]`
each) — plus the run record data in Appendix B. Anything else arriving
from the grind side (a pre-built transaction, a request for wallet
material) is out of contract and stops the run (§6).

The channel and format are the thread's QSB-HIT reporting protocol
(comment `7771891538`, accepted at `7772456831`), which this plan
previously omitted entirely:

- The grinder posts a comment whose **first line is exactly `QSB-HIT`**,
  with the hit output unchanged in a code block.
- A named **watcher** runs independent `verify-hit` on that output and
  posts the result within minutes.
- Broadcast (here: miner handoff) still waits for a **human check** after
  `verify-hit` passes — for mainnet that check is Gate G4 (§5), which
  names the human checker when maintainer ≠ operator.
- Optional progress comments during the grind (rate, ranks covered) are
  welcome but are not hits and must not use the `QSB-HIT` first line.

Gate G0 records how this protocol maps onto the mainnet run: the channel
(issue #65 itself or another named channel), the watcher's identity, and
— explicitly — whether mainnet hit values are posted publicly before the
spend is mined. (The bundle is public by design, §3.1, and the four hit
values reveal no preimage; but the decision is the maintainer's to make
on the record, not this file's to assume.) Steps 5–6 in §5 execute
whatever Gate G0 records.

## 4. Miner inclusion

### 4.1 Why nothing here relays

Both transactions are consensus-valid Bitcoin and non-standard under
default mempool policy, so public relay will drop them:

- The **funding** output is a ~9,783-byte bare scriptPubKey. Default
  policy rejects unrecognized / oversized bare scriptPubKeys, and this
  tree additionally gates `TxoutType::QSB_BARE` standardness on QSB
  activation, which mainnet does not have (`src/policy/policy.cpp`).
- The **spend** input's scriptSig is non-cleanstack by construction, and
  its prevout type is the same unactivated `QSB_BARE`; `AreInputsStandard`
  rejects it on the same gate.
- Neither transaction is anywhere near block limits: funding ~9.9 kvB
  (**ESTIMATE**; signet actual 9,935 vB / weight 39,737) and spend
  ~11.2–13.3 kvB under G0 DECISION A1 or ~1.4–3.5 kvB under A2
  (**ESTIMATE**, §1.2 — the earlier "~1.4–3.5 kvB" here silently assumed
  A2, D-01) against the 4,000,000-weight block cap. Size is a fee
  question (§1.2), not a validity question.

On signet, inclusion was **not** mempool acceptance: the funding output
was "meant for a custom signet block" (gist README, comment
`7783140620`), and the thread's last word has the spend going "to the
signet signer for a custom block" (comment `7822631104`). No thread
evidence shows a signer running `-acceptnonstdtxn=1` carrying the funding
transaction through a mempool (D-09). What the rehearsal actually proves
is **custom-template inclusion by the block producer** — which is
precisely the correct precedent for §4.2's route. Mainnet needs the
commercial equivalent: **direct submission to a miner or pool that
accepts non-standard transactions into its block template**, for the
funding transaction and again, separately, for the spend.
QSB-SIGNET-MILESTONE-65.md's `-acceptnonstdtxn=1` relay note remains the
mechanism for the Gate G0 dress rehearsal on regtest/signet, not a
description of how the rehearsal's funding confirmed.

### 4.2 Strategy

Provenance note: the issue requires only "a miner-inclusion path for the
nonstandard transactions" by analogy to the signet signers (comment
`7795239681` #2); it names no miner, pool, or service. The route ordering
below, the fallback test, and the written-terms contents are this plan's
elaboration, not issue decisions — **source required before Gate G2/G3**
for every load-bearing claim in this subsection (precedent txid, current
service terms), supplied from chain data and the counterparty's own
published terms at Gate G2 and recorded in Appendix B.

1. **Primary route: MARA Slipstream.** This is the documented precedent
   for exactly this construction — the first QSB mainnet spend
   (block 964,199, August 2026) confirmed via Slipstream
   (QSB-ADOPTION.md §1; precedent txid **source required before Gate
   G2/G3** — this plan gives the block height only, and the strings for
   this precedent occur nowhere in the #65 record), and
   QSB-V2-GRIND-REDUCTION.md §4.1 records Slipstream /
   `-acceptnonstdtxn=1` as Config A's relay column. Outreach goes to
   Slipstream first because the evidence conversation (§4.3) has
   already been had there once for this script family.
2. **Fallback routes, in order:** another pool's direct-submission or
   accelerator API that explicitly accepts non-standard transactions;
   then direct outreach to an individual miner/pool contact through
   David/Bernardo's existing QSB relationships. Public "accelerators"
   that only rebroadcast standard transactions do not qualify — the test
   is whether the counterparty puts non-standard transactions in its own
   template.
3. **Terms agreed in writing before funding (Gate G2, §5):** for each of
   the two transactions — accepted weight/vsize, minimum feerate or flat
   fee, submission format (raw hex API vs manual), expected inclusion
   latency, and what happens on non-inclusion (resubmission terms). The
   weight/vsize terms must use the §1.2 derivation for the **ruled**
   G0 DECISION A variant (**ESTIMATE** until the built transactions are
   measured): funding ~9,935 vB / ~39,737 weight (signet actuals; B1
   structure), spend ~11,163–13,263 vB under A1 versus ~1,400–3,500 vB
   under A2. Quoting the A2 spend range to a miner for an A1 spend
   understates its weight by ~9,763 vB (~39,052 weight units) and voids
   the terms (D-01). This document asserts no current Slipstream price,
   limit, or contact: those are execution-time facts to obtain from the
   service's published terms and record in Appendix B (**source required
   before Gate G2/G3**); inventing them here would be an unlabelled claim.
4. **Sequencing:** the spend's inclusion arrangement must be agreed at
   the same time as the funding's, before any broadcast. Funding first
   and negotiating the spend later leaves 300,000 sat locked in an output
   whose only exit is a transaction nobody has yet agreed to mine.

### 4.3 The evidence pack (what convinces a miner this is safe to mine)

Miners reject non-standard submissions they cannot validate quickly. The
handoff for each transaction includes:

- Raw transaction hex and txid, exact weight/vsize, and feerate.
- A one-paragraph plain-language note: quantum-safe authorization
  demonstration (HORS hash-based signatures), no new opcodes, no consensus
  change, prior mainnet precedent txid in block 964,199. **That txid is
  not in this plan or anywhere in the issue #65 record** (height only,
  from QSB-ADOPTION.md): it is **source required before Gate G2/G3**,
  to be supplied from chain data and recorded in Appendix B. Until it is,
  this pack must not promise a miner a precedent txid it cannot produce;
  cite the block height and QSB-ADOPTION.md, labelled as such.
- Machine-checked validity. Note the mechanics: `-acceptnonstdtxn` is
  testnet/regtest-only and mainnet sets `fRequireStandard = true`
  (`src/init.cpp`, `src/chainparams.cpp`), so no mainnet node — ours or
  the miner's — will mempool-accept either transaction, and there is no
  mainnet `allowed: true` to show. The evidence is therefore
  consensus-level, and the expected mainnet `testmempoolaccept` result
  (`allowed: false` with a policy-only rejection reason such as
  `scriptpubkey`, never a consensus/script failure) is itself part of
  the pack:
  - Funding: classical inputs verify against their real mainnet prevouts
    (any mainnet node performs this check before the policy rejection);
    `decoderawtransaction` output; the runtime dust check; and the
    Gate G0 dress rehearsal, where the identical construction reached
    `allowed: true` under `-acceptnonstdtxn=1` on regtest/signet.
  - Spend: `VerifyScript` success against the confirmed mainnet funding
    prevout (the in-tree spend builder verifies before returning; the
    D1-a path must surface that result), independent
    `qsb_signet_grind.py verify-hit` output over all three puzzles, and
    the expected policy-only mainnet `testmempoolaccept` rejection.
  - Script facts: funding scriptPubKey 9,783 B < `MAX_SCRIPT_SIZE`
    (10,000); op count at the assembler's 201/201 design point
    (`MAX_OPS_PER_SCRIPT`); both transactions' sigops and weight printed
    from `decoderawtransaction` / `getrawtransaction` verbose output.
- For the spend: the confirmed funding outpoint reference (txid, vout,
  block height/hash, confirmations at handoff), so the miner can fetch
  and check the prevout without help.
- A named human contact on the run side, reachable during the inclusion
  window, for the inevitable "your template rejected X" message (§6).

Nothing in the pack contains keys, preimages beyond what the spend's
scriptSig itself reveals on-chain, or wallet material. The spend hex
handed over is final and complete — that is precisely why handoff happens
only after Gate G4 (§5): once submitted, its revealed HORS preimages must
be treated as public.

## 5. Execution checklist

Roles: **Maintainer** (funds, final go, miner terms), **Operator** (wallet
machine; may be the maintainer), **Grinder** (designated at Gate G0, §3.1
— the rehearsal's grinder was David Johnston's fleet, not this file's
assumption), **Watcher** (independent `verify-hit` on each `QSB-HIT`,
§3.4), **QA** (independent verify-hit verdict; the assignment is named on
the record at Gate G0 — an off-record commissioning text is not an
assignment, D-12), **Miner contact** (§4). Steps run in order; a step
does not start until the previous step's evidence is recorded in
Appendix B.

Two standing rules bind every gate and step below. First, **a status
update is posted to issue #65 as each gate/step completes** ("Status
updates stay on this issue at each step", comment `7795239681`) — not
only the Step 8 txid publication. Second, provenance: no gate, abort row,
or Appendix B field in §§5–6 appears in the issue thread. The thread's
own gates are independent `verify-hit`, a human check after it, the
maintainer's final go, and signet-completes-first; the G0–G4 machinery is
this plan's elaboration of them (approved as part of this plan, PR #390
comment `7811936272`) and must not be quoted at Gate G3 as if the issue
itself had decided it.

### Gate G0 — Decisions and dry-run readiness (no funds touched)

- [ ] This plan diffed against the full issue #65 thread (including the
  16 Dec 2026 direction comment) by someone with GitHub access;
  discrepancies resolved on the issue, not silently in this file. The
  18 Dec 2026 G0 diff (D-01…D-15) is applied by the amendment recorded in
  the preamble; any thread activity after it is re-diffed here.
- [ ] Decision D1 verified as recorded: **D1-a**, decided 17 Dec 2026
  (PR #390 comment `7811936272`, §1.3), D1-b fallback only. The D1-a
  tooling path as it will actually run is reviewed; if the D1-b fallback
  is invoked instead, its own review happens and the local build's diff
  is archived. This box is checkable from the plan of record — D1 is not
  re-taken here (D-05).
- [ ] **Allocator defect cleared (D-04):** either the `qsb_cloud_gpu.py`
  2^32-cursor fix is merged and full-plane (~2^43) pinning search is
  demonstrated, or the external full-plane solver is designated for the
  run with its 8-way / `verify-hit` compatibility shown. The solver build
  ID that will run the mainnet grind is recorded in Appendix B **here**,
  not at G1. Without one of these, the in-tree fleet cannot solve
  Stage 1 and the dress rehearsal's grind leg cannot pass (§3.2).
- [ ] **G0 DECISION A ruled (D-02):** mainnet destination is a fresh QSB
  address (`qs1…`, A1, the rehearsed default mirroring the signet QSB
  destination `qst1qt62ekz5lhzgsxe83qwkeezygv0xqd2m0cktxj0`) or a fresh
  classical address (A2, then recorded as a new justified §1.4 entry with
  §1.2 re-derived). The exact fresh mainnet destination address (and,
  under A1, that its HORS material will be generated/backed up in
  Step 1) is recorded.
- [ ] **G0 DECISION B ruled (D-03):** helper created by the funding
  transaction (B1, the rehearsed default mirroring signet actual
  `a8cf…aba5:1`) or as a separate pre-confirmed UTXO (B2, then recorded
  as a new justified §1.4 entry, with its setup fee in §2.1). §§1.1, 1.2,
  2.2 and Step 1 are read as the single ruled template from here on.
- [ ] Mainnet grinder and bundle/hit channel stated explicitly (§3.1);
  the designated grinder has confirmed on issue #65 that they are
  watching it, with the standing triggers restated (bundle posted →
  grind and post hit; hit verified → stand by for the spend step;
  mainnet-plan steps posted → execute and report back). The earlier
  assignment (comment `7795276194`) has no confirmation reply on the
  record and does not pass this box by itself.
- [ ] QSB-HIT mapping recorded (§3.4): channel, named watcher, and
  whether mainnet hit values are posted publicly before the spend is
  mined. QA assignment named on the record (D-12). Human checker for
  Gate G4 named, if maintainer ≠ operator.
- [ ] Confirmation targets confirmed as the maintainer-accepted 6+6
  (§1.4 #6) or set deeper, and the grind budget abort line set explicitly
  as 3× the best recorded actual then available (§3.3, §6).
- [ ] §1.3 #1's Bitcoin-consensus-milestone framing confirmed on the
  record (Appendix A's done-definition depends on it); wallet-custody
  regime (§2.2) confirmed by the maintainer as a mainnet-only
  commitment; issue #41's status noted — closed 13 Dec 2026 (Appendix A),
  with anything still thought owed on it stated here or the joint-close
  instruction treated as discharged (D-11). These confirmations are the
  **source required before Gate G2/G3** for the claims §1.3 and §2.2
  flag.
- [ ] Full dress rehearsal of the D1-a path on regtest or signet with
  mainnet-shaped amounts (300,000-sat output, chosen helper and `fee_sat`
  values) **and the ruled A/B templates**, including: the pinned spend
  template constants checked field-by-field (spend version 1, helper
  sequence `0xFFFFFFFE`, 2 inputs / 1 output, `qsb_input_index: 1`;
  D-14), bundle audit, grind on the cleared G0 solver (recorded-hit
  replay may cover later stages but does not by itself satisfy the D-04
  full-plane demonstration), verify-hit, assembly, and
  `-acceptnonstdtxn=1` `testmempoolaccept` for both transactions.

### Gate G1 — Signet actuals locked (still no mainnet funds)

- [ ] Signet run complete end-to-end: spend confirmed on public signet
  and independently verified per QSB-SIGNET-MILESTONE-65.md
  ("Independent Third-Party Verification").
- [ ] Signet actuals verified as carried over from §1 into Appendix B,
  including the ones already determined (D-06, D-10): funding txid
  `a8cf538d7aa08ffe12e7b2db5abc92f7d87b7bd4148b90380b3c44a310fbaba5`
  (signet block 335509), funding QSB address
  `qst1qd552srlrj2kjqm3exq9vqme4f0qdkux7pgufc7`, three outputs
  (300,000 / 50,000 helper at vout 1 / 1,353,863 change), funding vsize
  9,935 vB (weight 39,737; version 2, one P2WPKH input, sequence
  `0xFFFFFFFD`, locktime 0), `fee_sat` 100,000 sat, destination output
  250,000 sat to the QSB destination
  `qst1qt62ekz5lhzgsxe83qwkeezygv0xqd2m0cktxj0`, Stage 1 pin at sequence
  2147488397 / locktime 807047881 solved ~2.5 h into a split GPU run, and
  the spend template constants (§1.1). The only actuals left to fill in
  here: spend txid and measured spend vsize, funding fee paid, solver
  build(s) for Stages 2–3, Stage 2–3 wall times, GPU model/count, total
  observed cost. The rehearsal record also carries the venue-change
  provenance (§1.1: abandoned 2,500-sat PQB-signet funding `1295f8be…`,
  coins collected to `tb1qsrmu…nap4t`, one Alt Signet Faucet payment) and
  does not validate the abandoned attempt as part of the rehearsal.
  Amounts are cited from the transaction/bundle, with the D-15 erratum
  attached to any quote of the PR #390 re-QA.
- [ ] §1.2 and §2.1 numbers re-derived from actuals for the **ruled**
  G0 DECISION A/B variants; any estimate that moved materially (spend
  vsize above the ruled variant's estimate top — 13,263 vB under A1,
  3,500 vB under A2 — or grind cost above the abort line then in force,
  §3.3) is re-budgeted here, before funding. The abort line is reset to
  3× the signet total actual. The old unconditional "above the 3,500-vB
  estimate top" trigger is retired: under A1 every valid QSB-to-QSB spend
  exceeds it by construction (D-01).

### Gate G2 — Miner terms agreed (still no mainnet funds)

- [ ] §4.2 terms for **both** transactions agreed in writing with the
  miner/pool, using the ruled-variant weight/vsize figures (§4.2 #3);
  submission mechanics tested with a dummy payload if the service
  supports it.
- [ ] Every **source required before Gate G2/G3** mark is discharged or
  explicitly carried forward with maintainer approval: precedent txid
  from chain data (§§4.2–4.3), current miner/service terms from the
  counterparty (§4.2), signet total cost from Gate G1 actuals (§3.3),
  milestone-framing and custody confirmations (Gate G0). Sources are
  recorded in Appendix B; none is invented to fill this box.
- [ ] Funding feerate and spend `fee_sat` finalized against the miner's
  floor and the live fee market, with spend headroom per §1.2 at the
  ruled variant's size.

### Step 1 — Wallet preparation

- [ ] Dedicated mainnet wallet created, encrypted; fresh funding and
  helper keys generated (§2.2).
- [ ] Wallet funded to the Gate-G1-derived total for the ruled template;
  funding inputs confirmed. Helper per G0 DECISION B: under B1 it will be
  created by the funding transaction (Step 2 builds QSB + helper +
  change; helper locked with `lockunspent` as soon as that signed
  transaction exists, and confirmed with it); under B2 the helper UTXO is
  created by its setup transaction here, confirmed as a separate UTXO,
  and locked with `lockunspent`.
- [ ] QSB material for the funding output generated via the D1-a path
  (D1-b only if the Gate G0 fallback was invoked); **under G0 DECISION
  A1, the destination QSB's one-time HORS material is generated here
  alongside it** (D-02). Mainnet funding QSB address (the counterpart of
  the signet `qst1qd552…pgufc7`, D-10) recorded. `wallet.dat` backed up
  **and backup verified to open**, covering all of that material
  (§1.4 #7).

### Step 2 — Funding build and sign (offline until Gate G3)

- [ ] Funding transaction built to the ruled template: QSB output exactly
  300,000 sat at vout 0; under B1 also the helper output at vout 1 on its
  fresh key (mirroring signet `a8cf…aba5:1`); script size and dust check
  pass (`GetDustThreshold` runtime value), change to the run wallet, fee
  matches Gate G2 terms. Under B1 the helper outpoint is locked
  (`lockunspent`) as soon as this signed transaction exists.
- [ ] Signed; mainnet `testmempoolaccept` rejects with the expected
  policy-only reason (and no other defect — §4.3 explains why no mainnet
  node can return `allowed: true` here); hex, txid, vsize, weight,
  feerate recorded.
- [ ] Evidence pack (§4.3) assembled for the funding transaction.

### Gate G3 — MAINTAINER FINAL GO (before any mainnet broadcast)

- [ ] **The maintainer reviews Gates G0–G2 evidence, the signed funding
  hex, amounts, destination, and miner terms, and gives an explicit,
  recorded go.** Nothing before this line has touched mainnet; everything
  after it is irreversible. No go, no submission — the run parks here
  indefinitely at zero cost.

### Step 3 — Funding submission and confirmation watch

- [ ] Funding hex submitted **only** via the §4 channel (never
  `sendrawtransaction` to public peers as the inclusion mechanism).
- [ ] Watch for inclusion; record block height/hash at 1 confirmation.
- [ ] Wait for the Gate-G0 confirmation target (§1.4 #6) with no reorg
  past the funding block before proceeding.

### Step 4 — Bundle export and publication

- [ ] Template frozen: funding outpoint, helper outpoint and value,
  destination, `fee_sat`, and the pinned template constants (§1.1) —
  read back and confirmed against Appendix B. Export happens only after
  the funding confirmation target (§1.4 #10); the rehearsal's
  pre-confirmation head start is not taken on mainnet.
- [ ] `grind_bundle.json` exported via the D1-a path; audit passes
  (`contains_preimages: false`); bundle SHA-256 recorded.
- [ ] Bundle published to the Gate-G0-designated grinder over the
  Gate-G0-recorded channel (the signet pattern: a public gist linked on
  the issue, ground by David Johnston's fleet — §3.1). Publication is
  safe by design (§3.1) and is not a broadcast. The §3.1 standing trigger
  fires here: bundle posted → grinder grinds and posts the hit.

### Step 5 — Grind

- [ ] Grind runs per §3 on the Gate-G0-cleared solver, with
  checkpointing; stage hits recorded as they land; wall time, hardware,
  and cost logged against the §3.3 budget. Optional progress comments
  (rate, ranks covered) per §3.4 never use the `QSB-HIT` first line.
- [ ] Each hit is reported per the QSB-HIT protocol (§3.4): a comment
  whose first line is exactly `QSB-HIT`, hit output unchanged in a code
  block, over the Gate-G0-recorded channel and public-posting ruling.
- [ ] Returned tuple matches the §3.4 contract exactly.

### Step 6 — Verify-hit (independent QA)

- [ ] The named watcher runs independent `verify-hit` on each `QSB-HIT`
  and posts the result within minutes (§3.4); QA then gives the recorded
  verdict.
- [ ] QA runs `qsb_signet_grind.py verify-hit` (or the D1-a equivalent)
  against the recorded bundle — all three puzzles, zero trust in the
  grind side. QA verdict recorded with the bundle SHA-256 and the four
  solution values it covers. (This plan does not self-certify: the QA
  verdict is QA's to give, on the execution head, per repo rules.) On a
  passing verdict the §3.1 standing trigger fires: hit verified → all
  parties stand by for the spend step; nothing is handed off until the
  human check at Gate G4.
- [ ] Fee-market re-check: `fee_sat` still clears the miner's floor. If
  not, §6 applies (regrind decision, not a quiet fee edit).

### Step 7 — Spend assembly

- [ ] Spend assembled via the D1-a path: QSB scriptSig from the verified
  hit, helper `vin[0]` signed, `VerifyScript` passes, one output to the
  recorded destination with the exact §1.2 value.
- [ ] Mainnet `testmempoolaccept` rejects with the expected policy-only
  reason and no script/consensus failure (§4.3); hex, txid, vsize,
  weight, feerate recorded; spend evidence pack (§4.3) assembled.
  **Assembled ≠ submitted.**

### Gate G4 — Maintainer confirmation for spend handoff

- [ ] Maintainer confirms the assembled spend (destination, output
  value, fee) and authorizes handoff. This gate is the thread's
  human-check-after-`verify-hit` commitment ("Broadcast still waits for a
  human check after `verify-hit` passes", comment `7771891538`), distinct
  from the Gate G3 funding go: the checker is the maintainer, or the
  human named at Gate G0 when maintainer ≠ operator, and that name is
  recorded with the verdict. This is the last point at which the run can
  stop with funds merely locked, not moved: after handoff, revealed HORS
  preimages are public and the material is burned (§6).

### Step 8 — Miner handoff and confirmation watch

- [ ] Spend hex + evidence pack handed to the miner contact via the §4
  channel; submission receipt recorded.
- [ ] Watch to 1 confirmation, then to the Gate-G0 target; record block
  height/hash; monitor for reorg past either transaction's block.
- [ ] Independent verification from a stock node: funding output is the
  bare QSB script at the recorded vout (checked against the recorded
  mainnet funding QSB address, D-10); spend consumes it at `vin[1]` with
  the helper at `vin[0]`; destination received the recorded value.
  Publish txids to issue #65 for third-party verification (the issue
  body's done-state deliverable (1)). The milestone claim waits for the
  confirmation target, not for 1 confirmation.
- [ ] Publish **mainnet verification instructions** — the issue body's
  done-state deliverable (2), owed and never rescinded: steps anyone
  running `maintained` can follow to independently validate the
  **mainnet** spend. The signet runbook's checklist does not transfer
  unchanged (there is no mainnet `allowed: true`, §4.3), so these
  instructions are written for mainnet, assigned to the Operator to draft
  and QA to check, and posted with the txids.
- [ ] Post the **short write-up** — done-state deliverable (3), likewise
  never rescinded: parameters used, observed grind cost (against §3.3 and
  the signet actuals), and what broke during the run. Assigned to the
  Operator to draft and QA to check; Appendix B's filled fields are its
  evidence base, not a substitute for it.

## 6. Abort conditions

"Abort" means stop at the current step, record why in Appendix B, and
return to the named gate. Before Gate G3 every abort costs nothing but
time; after Step 3, funds are locked in the QSB output and an abort means
parking until the blocker clears — which is why Gates G0–G2 exist.

| When | Abort if | Then |
| --- | --- | --- |
| G0 | Issue #65 thread contradicts this plan on amounts, structure, or pass criteria | Correct the plan on the issue first; do not improvise |
| G0 | The decided D1-a path fails review and the D1-b fallback is not approved either | Run stops. No mainnet QSB run happens on unreviewed construction tooling |
| G0 | Allocator defect (D-04) not cleared: no merged full-plane fix, and no designated external full-plane solver with shown `verify-hit` compatibility | Run stops at G0. The capped in-tree solver solves Stage 1 with probability ~0.05%; a dress-rehearsal grind on it proves nothing |
| G0 | G0 DECISION A or B not ruled, or the designated grinder has not confirmed on-issue that they are watching (§3.1) | Decisions and the assignment loop are the maintainer's/grinder's to close on the record; do not proceed on an assumed fork or an unconfirmed assignment |
| G0/G1 | Dress rehearsal fails at any step (audit, verify-hit, `testmempoolaccept`) | Fix on regtest/signet; mainnet schedule slips, never shortcuts |
| G1 | Signet run has not completed end-to-end, or its spend fails independent verification | Mainnet does not start. The rehearsal gates the run by the maintainer's own direction |
| G1 | Signet actuals blow the budget (total grind cost such that the 3×-actual abort line is unaffordable, or measured spend vsize > the **ruled variant's** estimate top — 13,263 vB under A1, 3,500 vB under A2; the unconditional 3,500-vB trigger is retired, D-01) | Re-budget with maintainer approval or stop; do not absorb silently |
| G2 | No miner/pool agrees in writing to mine **both** transactions, or terms demand custody/keys/prepayment beyond embedded fees | Stop before funding. A funded output with no agreed spend path strands 300,000 sat |
| Step 1 | Backup cannot be verified (funding material, plus destination material under A1), wallet unencrypted, or helper/funding UTXOs cannot be isolated and locked under the ruled B template | Do not generate funding material until fixed |
| Step 2 | Dust check fails at the runtime threshold, or mainnet `testmempoolaccept` reports anything beyond the expected policy-only rejection (bad input signature, malformed tx) | Rebuild; any surprise here invalidates §4.3's evidence and returns to G0 |
| G3 | Maintainer go not given, or given for different amounts/destination/terms than recorded | No submission. Re-record and re-approve; never submit on a stale go |
| Step 3 | Funding not included within the miner's stated latency | Escalate with the miner contact using the evidence pack; do not public-broadcast as a fallback and do not rebuild with a higher fee without maintainer approval (a second funding attempt risks two live outputs on one-time material confusion — the original must be definitively dead first) |
| Step 3 | Reorg removes the funding block before the confirmation target | Return to Step 3 watch if the tx re-enters a block identically; if the funding txid changes in any rebuild, the bundle (not yet exported) must bind to the new outpoint |
| Step 4 | Bundle audit finds secrets (`contains_preimages` not `false`), or any template input differs from Appendix B | Do not publish. Re-export; if the audit tool itself is suspect, stop at G0 for tooling review |
| Step 5 | Grind exceeds the abort line then in force (3× the best recorded actual, §3.3 — **ESTIMATE** ~\$6–12 off today's \$2–4 demo actual, reset at G1 to 3× the signet total and recorded at Gate G0; the retired 3×-document-estimate line of ~\$50–66 must not be used, D-08), or a checkpoint's bundle hash mismatches | Pause and re-budget with the maintainer; discard foreign checkpoints. Funds stay safely locked — time pressure is not a reason to proceed |
| Step 5/6 | Grind side returns anything outside the §3.4 contract, or verify-hit fails any puzzle | Treat the hit as void; regrind or change grinder. Never sign against an unverified hit |
| Step 6 | Fee market has moved so `fee_sat` no longer clears the miner's floor | Maintainer decision: renegotiate terms, wait for the market, or re-export + regrind at a higher `fee_sat`. Editing the fee without regrinding is impossible (§1.2) — do not attempt it |
| Step 7 | `VerifyScript` fails on the assembled spend, or mainnet `testmempoolaccept` reports a script/consensus failure beyond the expected policy-only rejection | Do not hand off. Diagnose against the verified hit and bundle (including the pinned template constants, §1.1); a mismatch here means the D1-a assembly path is broken (return to G0) |
| G4 | Maintainer does not confirm handoff | Park with funds locked. The assembled hex is discarded or sealed; its preimages become public only on submission, so an unsubmitted assembly does not burn the material — but the same hit must never be assembled into two different spends |
| Step 8 | Miner reports template rejection, or inclusion stalls past agreed latency | Work the evidence pack with the named contact; try the §4.2 fallback route with maintainer approval. The submitted spend's preimages are now public: the material is burned for any other spend, so the only paths are inclusion of **this** transaction or, after it is definitively unmineable, a maintainer-approved recovery plan written as a new document — never an improvised second spend reusing revealed preimages |
| Any step | HORS material, `wallet.dat`, or any private key is exposed, requested by a counterparty, or found in a bundle/checkpoint/log | Halt the run. If exposure precedes funding, discard the material and regenerate; if it follows funding, treat the output as compromised, inform the maintainer immediately, and write the salvage plan before any further broadcast |
| Any step | Helper UTXO is spent by anything other than the assembled spend | Bundle and grind are void (the template binds to that outpoint). Return to Step 1 with a fresh helper; if funding already confirmed, only the bundle/export/grind restart — the QSB output itself is unaffected |

## Appendix A — What "done" means for #65

The run is complete when all of the following are public and checkable by
anyone with a stock Bitcoin node: the funding txid and its bare-script
vout (with the mainnet funding QSB address, D-10); the spend txid, its
block, and its confirmation count at or past the Gate-G0 target; the
bundle SHA-256; the four grind solution values; the filled Appendix B;
**and the two surviving done-state deliverables of the issue body that
Step 8 now assigns**: published mainnet verification instructions a third
party running `maintained` can follow, and the short write-up
(parameters, observed grind cost, what broke). The confirmed spend txid
on the issue (deliverable (1)) is Step 8's first item; deliverables (2)
and (3) were never rescinded and are not discharged by Appendix B alone.

Issue closure (D-11): **#65 alone remains open** and stays open until the
spend is confirmed **and** independently verified — the operator's own
node saying so is necessary, not sufficient. Issue #41 is **closed**
(13 Dec 2026 07:22Z, before this plan was written), so nothing in Gate G4,
Step 8, or this appendix may instruct anyone to keep it open. For this
plan, #41's closure is treated as already discharging the thread's older
"keep #65 and #41 open / close out together" instructions; if the
maintainer considers anything still owed on #41, it is stated at Gate G0
(§5) — otherwise nothing further is owed on #41 by this run.

## Appendix B — Run record (fill in during execution; empty by design)

| Field | Value |
| --- | --- |
| Plan-vs-issue diff done by / date (G0) | |
| D1 tooling path: D1-a as decided 17 Dec 2026 (PR #390 comment `7811936272`); review ref; local-build diff hash if D1-b fallback invoked | |
| Allocator clearance (D-04): merged fix ref + full-plane demonstration, or designated external solver + `verify-hit` compatibility; solver build ID recorded at G0 | |
| G0 DECISION A ruling (A1 QSB / A2 classical), by / date; destination type and address; destination HORS backup verified if A1 | |
| G0 DECISION B ruling (B1 helper in funding tx / B2 separate helper), by / date | |
| Spend template constants checked (version 1, helper sequence `0xFFFFFFFE`, 2 in / 1 out, `qsb_input_index: 1`) | |
| Grinder designated; on-issue watching confirmation ref; bundle/hit channel | |
| QSB-HIT mapping: channel, watcher, public-posting ruling; QA assignment (named, on record); G4 human checker if maintainer ≠ operator | |
| Confirmation targets (funding / spend; accepted 6+6 or deeper) | |
| Grind budget abort line, with the recorded actual it is 3× of | |
| Milestone-framing (§1.3 #1) and custody-regime (§2.2) confirmations; #41 status noted (closed 13 Dec 2026; anything owed?) | |
| Signet actuals: funding txid:vout, funding QSB address, outputs, spend txid, vsizes, fees, helper outpoint/value, `fee_sat`, destination type/address; rehearsal provenance (abandoned PQB-signet attempt, faucet) | |
| Signet actuals: solver build, per-stage wall time (Stage 1 ~2.5 h known), GPU model/count, total observed cost | |
| Precedent txid (block 964,199) source / chain-data ref — **source required before Gate G2/G3** until filled | |
| Miner/pool, contact, written terms ref (funding + spend), at ruled-variant weight/vsize | |
| Mainnet funding: txid, vout, funding QSB address, vsize, weight, feerate, fee paid | |
| Mainnet funding: block height/hash, confirmations at export | |
| Helper outpoint and value; locked date | |
| `fee_sat` for mainnet spend and derivation | |
| Bundle SHA-256; audit output ref | |
| Grind: who/hardware, per-stage wall time, observed cost | |
| Solution: sequence, locktime, R1 indices, R2 indices | |
| Verify-hit QA verdict (who, date, bundle hash covered) | |
| Maintainer final go (G3): who, when, scope recorded | |
| Spend handoff confirmation (G4): who, when | |
| Mainnet spend: txid, vsize, weight, feerate, output value | |
| Mainnet spend: block height/hash, confirmations at milestone claim | |
| Per-gate/per-step #65 status-update refs | |
| `QSB-HIT` post ref(s); watcher verify-hit post ref | |
| Mainnet verification instructions published (ref); short write-up published (ref) | |
| Aborts/pauses encountered and resolutions | |

## References

- [QSB-SIGNET-MILESTONE-65.md](QSB-SIGNET-MILESTONE-65.md) — signet
  runbook mirrored throughout.
- [QSB-ADOPTION.md](QSB-ADOPTION.md) — `QSB_BLOCK` gating, issue #162
  sender rule, mainnet precedent (block 964,199).
- [QSB-V2-GRIND-REDUCTION.md](QSB-V2-GRIND-REDUCTION.md) — 8-way recovery,
  cost table, CPFP rejection.
- [SIGNET-QSB-PRIVACY-PLAYBOOK.md](SIGNET-QSB-PRIVACY-PLAYBOOK.md) —
  operator playbook, bundle hygiene, one-time material rules.
- `contrib/mastercoin/qsb/README.md` — solver, fleet, checkpoint tooling.
- `src/omnicore/rules.cpp` (`QSB_BLOCK`), `src/omnicore/qsb/qsb_rpc.cpp`
  (`EnsureQSBNetworkAllowed`, dust check, RPC surface),
  `src/policy/policy.cpp` (`QSB_BARE` standardness gate),
  `src/script/script.h` (`MAX_SCRIPT_SIZE`, `MAX_OPS_PER_SCRIPT`).


