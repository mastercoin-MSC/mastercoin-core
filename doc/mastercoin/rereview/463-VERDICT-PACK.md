# Verdict-ready evidence pack: PR #463 (exit-as-property, issue #306) vs PR #472

**Evidence only — this pack issues no verdict.** It enumerates every
distinct challenge point in DeepSeek's adversarial challenge (PR #472),
in that document's own order, and grades each one against the actual
sources so the verdict can be signed from this pack without re-doing
the work. Dispositions: **CONFIRMED** (the challenge is right),
**REFUTED** (the challenge is wrong), **PARTLY** (right in part; the
exact dividing line is stated).

## Objects and commits checked

| Object | Commit / location |
|---|---|
| PR #463 design, `doc/mastercoin/design/EXIT-AS-PROPERTY.md` (882 lines) | `15d839deec` on `muse/20261218-1841-exit-as-property` |
| PR #472 challenge, `doc/mastercoin/rereview/EXIT-AS-PROPERTY-CHALLENGE.md` (490 lines) | `89d052d827` on `deepseek/463-exit-challenge-20261219` |
| Base `main` | `2a709dd0b9` (merge of PR #416) |
| Force-exit module as merged, `rust/crates/mastercoin-shielded/src/force_exit.rs` (1,750 lines on `main`) | blob `04eb867199`; cited PR #416 head in both documents is `79ecbb2cd00c…`, blob `cc78574420` |
| Scenario A drawbacks (draft PR #438), `SCENARIO-A-DRAWBACKS.md` | `dbbf6c2660` on `muse/20261218-0040-306-scenario-a-drawbacks` |
| Force-exit design (draft PR #383), `FORCE-EXIT.md` | on `main` at `doc/mastercoin/design/FORCE-EXIT.md`; round-2 head `743754a0ba` on `design/306-force-exit-complete` |
| Independent PR #416 audit, `FORCE-EXIT-416-AUDIT.md` (381 lines) | `8b2016d764` on `deepseek/416-force-exit-audit-20261218` (not on `main`) |
| Death drill, `test/functional/omni_forceexit_drill.py` | `c0e48fd54e`, supersession extension `a5c4be65ab`, both only on `muse/20261218-0821-306-regtest-harness` (not on `main`) |

Line citations below use `463:` for the #463 document, `472:` for the
challenge, `438:` for `SCENARIO-A-DRAWBACKS.md`, `AUD:` for the PR #416
audit, and a bare `force_exit.rs:N` for the merged module on `main`
unless the cited head `79ecbb2cd00c` is named explicitly.

**No live funds are at stake in any point below.** The merged module is
parked: `FORCE_EXIT_ACTIVATION_BLOCK = i32::MAX`
(`force_exit.rs:91`), consensus surface none (`force_exit.rs:42-46`).
"Current holder" in the severity lines means a holder under the design
as specified today; "future holder" means a holder after an
implementation of #463 §2 ships.

## Commands run and results (verification record)

| Command | Result |
|---|---|
| `git diff --stat origin/main...origin/muse/20261218-1841-exit-as-property` | one file, `EXIT-AS-PROPERTY.md` +882 |
| `git diff --stat origin/main...origin/deepseek/463-exit-challenge-20261219` | one file, `EXIT-AS-PROPERTY-CHALLENGE.md` +490 |
| `Select-String` for `DENOMINATIONS_SATS`, `CLTV_*`, `FEE_OVERPROVISION_PERCENTILE`, `CPFP_ANCHOR_SATS`, `ExitPackage` in merged `force_exit.rs` | denominations `:93`, CLTV `:94-96`, fee/anchor `:97-98`, `ExitPackage` `:529` (drifted from cited head; see C22) |
| `git show 79ecbb2cd00c…:force_exit.rs` lines 55-66, 396-403 | denominations at `:58`, CLTV `:59-61`, fee/anchor `:62-63`, `ExitPackage` at `:398` — exactly as #463 and #472 cite |
| `git log --oneline 79ecbb2cd00c..origin/main -- force_exit.rs` | two fix commits after the cited head: `4343802092`, `c8ffc66d40` (see C22, C24, C25) |
| `git merge-base --is-ancestor c0e48fd54e origin/main` | false — the drill is **not** on `main` (see C23) |
| `git branch -a --contains a5c4be65ab` | only `muse/20261218-0821-306-regtest-harness` |
| `cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded force_exit` | **not run: `cargo` is not installed in this sandbox** (`Get-Command cargo` finds nothing). No Rust test result is claimed anywhere in this pack. |
| Regtest drill re-run | **not run**: no `omnicored` build in this sandbox. Drill pass/fail is treated as reported, never as observed. |

Where a point is pure script logic, it is checked by reading the spend
model the merged code itself enforces (`verify_spend`,
`force_exit.rs:479-508`) rather than by an invented probe that would
only restate the assumption under test.

## How the challenge is enumerated

The challenge's Executive Summary (`472:49-105`, points 1–5) restates
its Tasks 1–6 and Bottom Line; it is not double-counted. Points C1–C26
follow Tasks 1–6 and the claim-by-claim table (`472:445-469`) in order.
Agreement points (where #472 endorses #463) are enumerated too, because
a verdict signed from this pack needs to know they were checked, not
skipped.

---

## Task 1 points (census attacks)

### C1 — E4/CLTV "zero" rests on a silent no-off-chain-transfer premise (`472:108-132`)

Challenge, fairly put: reducing the CLTV schedule to zero is right only
where supersession is rotation; after an off-chain handover the ladder
does real ordering work, so "reducible to zero" overclaims as a general
statement.

Evidence. The premise is not silent in #463. The census row itself is
qualified — E4 verdict "ACCRETION (under rotation supersession)"
(`463:` census table) — and §2.3 ends by conceding the exact case:
"the one case where a delay still buys something is a holder change that
skips rotation," priced in DB-1, "not accommodated here." The challenge
quotes that concession itself. What remains true in the challenge is
that §1.4's closing sentence, "the schedule is therefore reducible to
zero" (`463:194`), reads unqualified if lifted alone, and the residual
ordering function after an off-chain handover (FORCE-EXIT §9.4's
decrementing ladder; mechanism at `force_exit.rs:94-96`, exhaustion at
`:129`, `:381-383` on `main`) is real in the ruling world and replaced
by nothing in §2.

**Disposition: PARTLY.** Right that the zero verdict is
rotation-world-scoped and §1.4's last sentence overreads standalone;
wrong that the premise is silent — it is in the verdict label and in
§2.3's final paragraph. Severity: neither current nor future holder
loses an exit from this wording; it is the first symptom of C9. A fix
would have to scope the §1.4 sentence to the rotation world (wording),
not restore a schedule.

### C2 — E2 denominations carry the R2 anonymity partition, not fee economics only (`472:133-174`, first half)

Challenge: denomination uniformity is the partition of every anonymity
statement (PR #438 rule C1); demoting denominations to wallet advisory
collapses the partition to per-amount, candidate set 1 for a unique
amount.

Evidence. C1 is real: "per-denomination trees and rings … the
denomination is the partition of every anonymity statement"
(`438:518-521`), and the §4.3 math is per-denomination (`438:553-560`).
So in the registry model, uniformity is load-bearing for the privacy
construction, and a unique amount is indeed its own partition cell.
Three qualifications the challenge omits. First, #463 names this job in
its first sentence on E2: "Fixed denominations buy two real things: an
anonymity partition …" (`463:133`). Second, the partition job belongs
to denomination *uniformity*, not to the *floor height*; #463's
"fee economics" sentence is about "the floor beneath the
denominations" (§1.2), and the challenge runs the two rules together.
Third, §2.2 does not abolish denominations: they "survive only as a
wallet default," equal-amount vaults "remain indistinguishable in
size," uniqueness is a "disclosed privacy choice," and §2.7 claims "no
anonymity number." The degradation is therefore guaranteed-partition →
voluntary-partition, not partition → nothing.

**Disposition: PARTLY.** Right that uniformity as a *validity* rule is
load-bearing for R2 privacy in the ruling world, and the ACCRETION label
does not price losing the guarantee. Wrong that the floor itself does
that work, and wrong by omission that #463 never prices the partition —
it prices it and demotes it to a default. Severity: future holder's
privacy only; no exit is broken. A fix would have to decide whether
uniformity stays validity inside the registry profile (that is C19),
separately from the floor question.

### C3 — E2 floor is also the small-note cost bound; advisory-only leaves dust unexcluded (`472:133-174`, second half)

Challenge: PR #438 §5.4's floor excludes by construction the case where
lifecycle fees exceed a stated fraction of face; §2.2 only discloses it,
so a 10,000-sat note facing a ~70,500-sat stress exit is not
"meaningfully exitable" during the fee spike when mass exit happens.

Evidence. The arithmetic is common ground: `D_min ≥ 10 × (≈797 +
≈70,500) = ≈713,000 sats`, exit term ≈235 vB dominant, binding "with
or without a registry" (`438:830-847`), restated as "excluded by
construction" (`438:856-858`). The shipped 10,000-sat denomination
(`force_exit.rs:93` on `main`; `:58` at cited head) is ~71× below it.
But PR #438 itself refuses to make the floor validity: adding
100,000 sats is "format-legal and fails only this recommended margin,"
recording sub-floor notes as "fair-weather instruments whose holders
wait out congestion" (`438:842-847`); R3 returns exactly that choice to
the maintainer (`438:894-897`). #463 §2.2 keeps the formula as the
wallet's pre-funding warning "in sats," lets the holder proceed, and
§2.7 discloses dust-stranding as economic-only ("the key always
spends"). Because the simplified exit has no maturity or window
(§2.3), waiting out congestion is always available to the vault-named
holder — unlike a ladder exit, nothing expires during the spike.

**Disposition: PARTLY.** Right that excluded-by-construction degrades
to disclosed-but-possible, and that at stress feerates a sub-floor exit
can cost more than face — the exit guarantee is cryptographic, not
economic, exactly when fees spike. Wrong that this makes the floor "not
free to drop" as validity: the source document already treats it as a
recommended margin with a recorded fair-weather option. Severity:
future small holder's exit is delayed/economically stranded during
spikes, never cryptographically blocked; current holders unaffected (no
activation). A fix would have to rule sub-floor notes out of scope as a
product boundary (DB-3 option (a)); no mechanism change can repeal the
fee arithmetic.

### C4 — E6 verdict survives but "bump from the payout" is false (`472:175-185`)

Challenge: CPFP from the payout needs the payout output, which does not
exist until the exit confirms, so a single-UTXO holder "cannot CPFP,
only RBF."

Evidence. This misstates CPFP. A child transaction spends the parent's
*unconfirmed* output; package feerate is what pulls the parent in —
that is the mechanism, and the merged module is built on it: the exit
carries "a holder-controlled CPFP anchor of 1_000 sats … the holder
sets the live fee at exit and can CPFP" (`force_exit.rs:34-36`), and
`cpfp_child_fee` documents that "the holder may always spend the
payout/anchor itself" (`force_exit.rs:626-629`). If the challenge were
right, the anchor output it concedes exists could never do its job
either. The genuine limits (mempool package/ancestor limits, payout
must pay to a key the holder controls) are not the limit the challenge
states. Both documents agree on the verdict itself: anchor is
convenience, RBF by re-signing suffices (`463` §1.6; `472:175-185`).

**Disposition: REFUTED** (the one-sentence-is-wrong claim). The
underlying E6 agreement stands. Severity: neither holder class; no gap.

### C5 — E3: operators vanish from the exit, not from the pool (`472:186-204`, E3 bullet)

Challenge: "operators hold no refusal over vaulted funds" is true, but
admission, note creation, solvency, and (under the ruling) the registry
still need operators, so any "no operator dependency" reading is false.

Evidence. #463 already draws this boundary in the section under
attack: removing operator keys leaves operator misbehaviour at "refusal
to admit or serve … which never touches BTC already vaulted" (§1.3),
and §2.1 repeats it — "Operators retain refusal over admission and pool
services (residue R-A1 in every design); they hold no refusal over
vaulted funds." The census label is scoped the same way: E3
"ACCRETION (for exit)." The challenge's factual residue is therefore
already in the document; its live point is presentational — a reader
can over-read the short form.

**Disposition: PARTLY.** Right on the fact (pool still
operator-dependent) and on the over-reading risk; wrong to imply the
census hides it. Developed again at C13. Severity: neither; wording
risk only.

### C6 — E5, E7, E9, E13 accretion verdicts stand (`472:186-204`)

Challenge endorses #463: preimage/package, ceremony-as-ceremony,
ladder, and templates are all correctly cut (with E5's nullifier half
reserved to Task 6 — see C25).

Evidence checked independently. E5: the shipped exit is holder-authored
at exit time, not pre-signed — `build_unilateral_exit` constructs it
from the package at call time (`force_exit.rs:580-619` on `main`), so
there is no template to leak and the anti-leak hashlock defends
nothing; the package fields are as cited (`force_exit.rs:529-535`).
E7: ceremony exists only because note and vault move separately (see
C7); making transfer be rotation leaves no second act. E9: the design
itself demotes the ladder to fallback, the code fails closed on
exhaustion (`force_exit.rs:381-383`), and replacement-cycling weakness
is named in FORCE-EXIT §9.7. E13: templates convene only the
cooperative path and import the unprovable-deletion assumption (R-A6);
with no operator path in the script there is nothing to template.

**Disposition: CONFIRMED** (challenge's endorsements are correct).
No severity; these four cuts need no fix.

---

## Task 2 point (§1.8 impossibility)

### C7 — "No transfer without vault movement" is proven; the qualifier can be dropped in quotation (`472:205-242`)

Challenge: §1.8 holds against key-handover-with-deletion, script-path
tricks, and inactive covenants (BIP-118/119/345, `OP_CAT`-class); the
only flaw is prose dropping the qualifier — the exact statement is "no
third option without R-A3, an inactive covenant, or trusted deletion."

Evidence. The impossibility chain is sound under the document's own
definitions: script names a key fixed at funding (`463` §1.1/E1;
spending conditions fixed by `scriptPubKey`), key knowledge is a number
the previous holder can retain or re-derive from their seed, and the
only revoking event is a confirmed spend of that UTXO (`463` §1.8).
The merged spend model enforces the same shape: every live path
requires the named holder's signature and operator-only is refused
outright (`force_exit.rs:484-506`), so an unmoved vault continues to
answer to its old key set regardless of any off-chain message. #463's
reference list records BIP-118/119/345 as "proposed, not active on
mainnet," and §1.8 names all three escape hatches the challenge lists
(R-A3 carry, covenant, trusted deletion via statechain honesty). The
caveat is also correct as far as it goes: §2.4's "no, on stock Script"
keeps the qualifier, but headline uses of "impossible" travel without
it — and DB-1 then relies on the wide reading (see C11).

**Disposition: CONFIRMED**, including the precision caveat. Severity:
neither holder class loses funds from §1.8 itself; the risk is only
that the qualified result is quoted as unqualified downstream.

---

## Task 3 points (quorum death — the commissioned question)

### C8 — In the rotation world the guaranteed exit survives quorum death (`472:248-266`)

Challenge endorses #463: seed → scan → sign → broadcast → confirm
touches no quorum, registry, or publisher; replacement cycling can
delay but never block because the exit has no deadline.

Evidence. Correct on the construction's own terms. The §2.1 vault is
`<holder_pubkey> OP_CHECKSIG` and nothing else; §2.5 derives key,
locator, amount, and nullifier from seed plus chain; §2.7 names the
three remaining assumptions (seed, chain view, broadcast route). No
step names an operator input — the same input-enumeration shape PR #438
proved registry-free for the vault-named holder (`438:306-310`). With
no CLTV window there is no race for cycling to win; the holder re-signs
at a higher fee (§2.3). This is conditioning on note holder ≡ vault
holder, which is exactly the world §2.4 defines.

**Disposition: CONFIRMED.** This is the design's strongest result and
both documents state it accurately — inside its world.

### C9 — In the standing-ruling world a transferred note's holder has no unilateral exit (`472:267-310`) — central point

Challenge counterexample: A shields into vault V naming A's key, then
transfers the note to B in-layer without rotation; the quorum dies; B's
seed derives only B's keys, none satisfies `<A_pubkey> OP_CHECKSIG`, so
B can spend nothing and needs A (live, cooperative) or the dead
operators to rotate — the dead-party dependency #306 exists to remove.

Evidence. The counterexample is valid and is pre-stated by the source
#463 relies on. PR #438 §2.2 point 3, verbatim in substance: note spent
onward with "vault still names the original holder: the *vault-named
holder's* exit is untouched. The recipient's position is the disclosed
`ROTATION-PENDING` one: their claim on the BTC runs through rotation,
which needs vault operators (or, under the NQ variant, the sender)"
(`438:321-330`). The sender-side mirror is also on record: a previous
holder exercising the vault path after an anchored transfer leaves "the
note stays final in-layer but its backing is gone" (`438:148`). #463's
own text supplies every premise: the ruling requires final in-layer
transfers ("in-layer final shielded transfers required," Material
reviewed), DB-1 concedes holder decoupling ("the note must move while
the vault stands, so vault holder and note holder decouple"), §1.8
proves the vault cannot follow (C7), and §5.2 asserts the ruling "is
overridden nowhere" (`463:792`). Under those premises the §2 vault
hands the unilateral exit to sender A — the one party who no longer
holds the note — and to nobody else. The registry-free proof #463 cites
("PR #438 §2.2") is scoped to the vault-named holder at every lifecycle
point except point 3, where it carves out exactly this recipient.

**Disposition: CONFIRMED.** "Exit is a standing property of every
note" (`463:15`, §2 design rule) is false for every note that has
changed hands in-layer under the standing ruling. Severity: **breaks
the exit guarantee for a current (in-design) holder** — specifically
every recipient of an unrotated in-layer transfer — while leaving
never-transferred holders fully covered; no live funds because nothing
is activated (`force_exit.rs:91`). A fix would have to change one of
three things: the ruling (transfers become rotations), the claim
(scope it to vault-named holders and price transferred notes as
R-A3-carrying), or the mechanism (a covenant-class primitive that does
not exist on mainnet, per C7). This pack does not choose among them.

### C10 — The 14→4 count is contingent on reversing the ruling (`472:267-310`, `472:356-393`)

Challenge: "the holder carries 4" holds only where §2.4 is adopted; it
is presented as a property of the simplification rather than of a
maintainer reversal.

Evidence. #463's counting method counts anything a holder must "have,
do, wait for, or rely on" across the lifecycle, and the 14 includes
transfer apparatus (E10, E12, plus E9 in its unrotated role). The count
paragraph (`463:87` and following) says E10/E11/E12 are "kept, if at
all, only where a ruling requires them for transfers" — so under the
standing ruling a transferring holder still carries registry waits
(6–25 blocks, DB-1), binding proofs, and rotation-pending exposure, and
does not carry 4. Only the narrower statement survives under the
ruling: the *exit path of a vault-named holder* involves 4 elements.
#463 never makes that scope switch explicit; the headline count and
the "standing property" sentence are both stated for "the holder" /
"every note" without the world qualifier that C1 and §2.3 do carry.

**Disposition: CONFIRMED.** Severity: no funds; the count is the
document's headline evidence of simplification, so the contingency
materially overstates what ships if the ruling stands. A fix would
have to print two counts (ruling world, rotation world) or scope the
single count to the exit of a never-transferred note.

### C11 — DB-1's "exit construction is identical under either decision" (`463:677`) (`472:267-310`)

Challenge: identical mechanism, different beneficiary set; as a
coverage claim the sentence is broken.

Evidence. Both halves check out exactly as the challenge splits them.
Mechanism: §2.1's script, §2.3's zero delay, and §2.5's seed recovery
do not change between worlds — nothing in DB-1's apparatus list touches
the vault script. Coverage: C9. In the rotation world the beneficiary
of that mechanism is by construction the current note holder (§2.4
rule: a note changes hands "when, and only when, a rotation confirms");
in the ruling world it is the vault-named (previous) holder, and DB-1's
own cost paragraph admits the recipient carries "previous-holder-
collusion exposure until rotation" while asserting "exit is not among
the costs." That last clause is true only of A's exit. The sentence
therefore does rhetorical work — ruling-agnostic simplification — that
its own box contradicts two paragraphs earlier.

**Disposition: CONFIRMED** as the challenge frames it (broken as
coverage, true as mechanism). Severity: same holder class as C9; this
sentence is where the C9 gap is papered over, so it is the single most
material wording in #463. A fix would have to replace "identical" with
the beneficiary-scoped statement and move recipient exit into DB-1's
cost list.

---

## Task 4 points (custody / trust sweep)

### C12 — No operator custody of BTC is reintroduced (`472:311-355`)

Challenge endorses #463: direct-to-vault funding and a holder-signed
exit keep BTC custody-free at peg-in, transfer, and exit.

Evidence. Holds. §2.1 inherits FORCE-EXIT §9.3's direct funding (the
depositor's wallet pays a script it constructed; no operator-custodied
intermediate), and the one-key script gives no sequence of operator
signatures any effect. The merged build already enforces the weaker
form of the same property: `OperatorOnly` is refused unconditionally
and cooperative requires `holder_signs` (`force_exit.rs:484-506`); the
simplified script deletes the cooperative branch entirely, so the
property becomes script-structural rather than policy.

**Disposition: CONFIRMED.** No severity.

### C13 — "No operator dependency" is false for the privacy function (`472:311-355`)

Challenge: vault/exit is custody-free, but the shielded note (admission,
note-set, ZK solvency, registry under the ruling) is not operator-free,
and the short claim invites misreading. This is C5 restated as the
commissioned answer.

Evidence. Same dividing line as C5. The factual half is undisputed by
#463 itself (R-A1 refusal residue, §1.3, §2.1). The presentational half
has force: the census counts apparatus "from the holder's side" and
headlines what the holder no longer carries, while the pool-side
operator surface that remains is mentioned only as residue. A signer
should therefore treat "operators hold no refusal over vaulted funds"
as the proven claim and any wider "operator-free" paraphrase as
unproven — which is the challenge's exact ask.

**Disposition: PARTLY** (fact confirmed; concealment not shown).
Severity: neither; claim-hygiene only.

### C14 — The chain-scan locator is not an "ordinary" wallet function (`472:311-355`)

Challenge: recovery needs an unbounded-gap scan for a non-standard
one-key P2WSH script at a custom path — either a full-index node
(heavy) or a third-party indexer that learns exactly which scripts the
holder queries (a surveillable service hostile operators could run).

Evidence. The core is right. §2.5 says the funding transaction "is
found by scanning the chain for outputs paying to the derived script —
the same scan a Bitcoin wallet already performs." A stock wallet scan
is bounded-gap over standard script types at standard paths and is
normally seeded from wallet metadata; seed-*only* recovery of an
unknown number of vaults at a custom path needs either local chain
search over script hashes for successive indices (no natural stopping
rule without an index count) or asking a server, which discloses the
script set. #463 half-concedes this: the locator is counted as one of
the four remaining elements, §2.7 lists "chain-scan dependence" as a
failure mode, and conformance item S3 requires demonstrating "recovery
from seed alone … on a fresh install" (§5.4) precisely because §5.3
admits "the production exit wallet does not exist yet." Where the
challenge overstates: "unbounded" is a wallet-policy statement, not a
protocol one — a holder scanning their own node can test each derived
`scriptPubKey` against block data directly (the gap question becomes
"how many indices to try," answerable from any retained account hint),
and nothing forces the third-party-indexer branch. The privacy/
availability leak is real only on that branch, and it is a branch, not
the design.

**Disposition: PARTLY.** Right that "a seed" understates recovery and
"ordinary" mislabels the scan; overstated that the holder is forced
into either a full-index burden or a surveilling indexer — an own-node
block scan is the middle path the challenge skips. Severity: future
holder's recovery cost and, on the light-client branch only, privacy;
it does not break the exit guarantee for a holder who runs a node. A
fix would have to specify the scan (derivation path, index-discovery
and stopping rule, own-node procedure) — i.e. discharge S3 — not add
apparatus.

### C15 — §2.1 silently removes the only key-loss recovery path (`472:311-355`, `472:356-393`)

Challenge: deleting the holder+2-of-3 cooperative leaf removes
threshold key-loss recovery, leaving "lose the seed, lose the funds" as
a worse custody posture that deserves its own decision box.

Evidence. The premise is false in the code as merged. The cooperative
path is holder-*mandatory*: `Cooperative { holder_signs: false, .. }`
returns `MissingHolderSig`, and `OperatorOnly` returns
`OperatorOnlyPath` for any signer count (`force_exit.rs:484-506`); the
unilateral path likewise requires the holder signature *plus* the
preimage (`force_exit.rs:493-503`). No path in the current build lets
2-of-3 operators recover funds for a holder who lost their key — seed
loss is already fatal today, and the current design is strictly worse
(two secrets can be lost instead of one, #463 §1.5/S3 comparison).
#463 also does not hide the leaf deletion: §2.1 devotes a paragraph to
"why not keep the holder-mandatory cooperative path as a second leaf?"
and rejects it as apparatus buying movements the holder can sign alone.
What is true, and is a different claim from the challenge's, is that a
one-key vault forecloses *adding* a future recovery leaf without a
script change — but the same is true of any fixed-at-funding script
(C7/E1), including today's.

**Disposition: REFUTED.** There is no custody regression against the
merged design to surface. Severity: neither. (If a signer wants a
holder-side multisig or recovery leaf, that is a new feature request,
not a restoration.)

### C16 — Wallet software is the single point of correctness, correctly scoped (`472:311-355`)

Challenge: no specific implementation is trusted (template is public
spec), but funding to the exact script, the deposit-day check, and the
derivation path all ride on the wallet.

Evidence. Agrees with #463 and with the code's posture: §2.5's
deposit-day check is fail-closed ("a vault failing that check is not
funded"), E14 keeps conformance load-bearing in reduced form, and
§5.3/§5.4 (S1–S4) refuse to claim the wallet exists. Nothing to add
beyond noting this is ordinary Bitcoin trust-in-software, not a third
party.

**Disposition: CONFIRMED.** No severity.

---

## Task 5 points (decision boxes)

### C17 — R2 (the privacy trade and cadence choice) has no decision box (`472:356-393`)

Challenge: PR #438 returns R2 as an inherent ruling — accept public
per-epoch cohorts and choose activity-triggered vs constant-rate
cadence (~81,600 sats/day) — and no DB carries it, so the hardest
privacy decision is never put to the maintainer.

Evidence. R2 exists as stated: public cohorts with conditioned sets
"in the 1-to-64 range," no guarantee claimable, cadence choice priced
at "about 81,600 sats/day at 20 sat/vB" (`438:884-893`; derivation
`438:542-551`). #463's boxes cover fragments: DB-1's costs name cohort
publication and sets "that can approach 1," DB-3 names the partition
(C19), and §5.2 says inherent drawbacks D1/D4 are "relocated … costs of
the transfer model in DB-1, not costs of exit." The cadence-*profile
choice itself* — who funds empty anchors, at what subsidy — appears
nowhere as a decidable item. So the completeness sentence fails
narrowly: DB-1–DB-4 are "the complete list of places where this
review's simplification and the ruling's apparatus meet" (`463:793`)
only if cadence funding is neither, which is hard to sustain when §3
prices persistence as costing holders nothing while constant-rate cover
costs *someone* 81,600 sats/day.

**Disposition: PARTLY.** Right that the cadence choice and the
"accept public cohorts as the privacy shape" ruling have no box; wrong
that R2's substance is absent — its holder-visible costs are in DB-1.
Severity: future holder's privacy expectations; no exit impact. A fix
would have to add a privacy-trade box carrying R2's actual question
(shape acceptance plus cadence funding), not merely its symptoms.

### C18 — R4 (hash tier vs full on-chain data tier sequencing) has no box (`472:356-393`)

Challenge: the late-bytes finality tail and keeper-dependent
availability decision is absent entirely.

Evidence. R4 asks whether to commission the full on-chain tier (≈790–
906 vB/transfer) now or run hash-by-default with escalation
(`438:898-906`); the tail mechanism is the "late-arriving batch bytes"
unwind cause (`438:148`, §1.4). #463 mentions only the tail's *width*
as a function of `DA_WAIT_BLOCKS` inside DB-4, and DB-2 mentions a
batch "kept by nobody" degrading onward provability while noting "their
BTC stays exitable throughout." The sequencing/commissioning decision
itself is indeed absent. Mitigating scope point for #463: R4 is a
registry-engineering decision whose only holder-borne effect runs
through DB-1's world; in the rotation world there is no batch to keep.
Its absence therefore injures the completeness claim (C17's sentence),
not the exit in either world.

**Disposition: PARTLY** (absent as a decision; its two holder-visible
symptoms are present in DB-2/DB-4). Severity: neither holder class's
exit; future transferred-note finality tail only.

### C19 — Denomination partition is misrouted into a floor-only box (`472:356-393`)

Challenge: DB-3 is titled "partition and floor" but its ruling sought
cites only R3 (floor), so the R2/C1 partition decision rides unexamined.

Evidence. The box is better than the charge in one respect and exactly
as charged in another. DB-3's apparatus paragraph does name the
partition: "Inside the registry it also partitions every anonymity
statement by denomination (PR #438 §4.2, C1)." But the decidable
question it puts — "(a) the floor binds … (b) the floor is advisory" —
is purely the R3 floor question (`438:894-897`), and option (b) silently
also demotes uniformity to "a privacy default" without asking whether
uniformity should remain validity *inside the registry profile* while
amounts outside it stay free. That unasked middle option is the
partition decision (see C2).

**Disposition: PARTLY.** Right on the ruling line; wrong that the
partition is unmentioned. Severity: future privacy, as C2.

### C20 — DB-1 frames a standing ruling as open while assuming its reversal (`472:356-393`)

Challenge: the ruling already answered DB-1's question; the whole 14→4
reduction depends on reversing it, and the box hides that dependency
behind exit-identity.

Evidence. This is C10+C11 in decision-box form and stands for the same
reasons. The ruling is quoted by #463 as settled (Material reviewed;
"overridden nowhere," `463:792`), while §2.4 builds the reversal as
the construction's rule. A box may legitimately *price reconsideration*
of a ruling — DB-1's stated purpose — but it must say that the headline
numbers are the price's other side. It does not.

**Disposition: CONFIRMED.** Severity: as C9–C11.

### C21 — Two more allegedly missing decisions: single-key posture; P2WSH-vs-Taproot (`472:356-393`)

Evidence. Single-key posture: C15 — there is no removed recovery path,
and §2.1 argues the leaf deletion openly, so no hidden decision exists.
Outer form: #463 §4 preamble lists "the P2WSH outer-form ruling (the
simplified vault ships in that form, §2.1)" among rulings that
"stand," §2.1 calls P2WSH the "shipped outer form (standing ruling),"
§2.6 parks Taproot forms explicitly, and the PR #416 audit's F6 treats
P2WSH-vs-design-Taproot as a doc-reconciliation item, not an open
choice (`AUD:337`, `AUD:360-362`). A decided question does not need a
new box.

**Disposition: REFUTED** on both items. No severity.

---

## Task 6 points (factual basis) and the claim-by-claim table

### C22 — Code line citations are exact at the cited head (`472:394-444`)

Challenge endorses #463: every `force_exit.rs` line re-derives at
`79ecbb2cd00c…`, and the 713,000 / 10,000 ≈ 70× relationship is exact.

Evidence. Independently re-derived (see Commands run): at the cited
head denominations `:58`, CLTV `:59-61`, fee/anchor `:62-63`,
`ExitPackage` `:398`, matching both documents. Two signer-relevant
drift facts since: (a) on `main` the same symbols sit at `:93-98` and
`:529` because two fix commits (`4343802092`, 18 Dec 18:53; `c8ffc66d40`,
19 Dec 03:20) landed after the cited head and before the #416 merge
(19 Dec 05:27) — citations must therefore always name their head;
(b) those fixes materially changed the module #463 censuses (see C24,
C25), so "as merged" and "as censused" are now different objects.

**Disposition: CONFIRMED** for the cited head. No severity; the drift
is a citation-hygiene warning for the verdict, not a defect in either
document.

### C23 — Death-drill evidence: no rotation step; MINIMALIF claim (`472:394-444`)

Challenge: the drill exists on `main`, exercises funding plus
holder-only CLTV exit, contains no rotation/supersession, and the
`0x00` → empty-vector selector fix is corroborated by `c0e48fd54e`;
the "passed" result itself is machine-local and honestly gap-stated.

Evidence. Three parts. (1) Location: **wrong**. `c0e48fd54e` is not an
ancestor of `main` (checked by `git merge-base --is-ancestor`), and
`git ls-tree origin/main test/functional/omni_forceexit_drill.py` is
empty — the drill lives only on `muse/20261218-0821-306-regtest-harness`.
The challenge's input list therefore misattributes its strongest
live-evidence source to the base branch. (2) No-rotation at
`c0e48fd54e`: consistent with #463 §5.3 ("supersession has never been
exercised live") and with that commit's selector content (witness
`[holder_sig, preimage, ""]`, minimal `OP_IF` false). (3) Since the
challenge was written (19 Dec 02:26), `a5c4be65ab` (19 Dec 03:25) added
a live rotation/supersession extension to the same harness branch —
stale-exit refusal plus current-exit success, per its message — so
"never exercised live" is now time-expired as a statement about the
harness, though it remains true of `main` and unproven to this pack
(no node here to re-run it; see Undetermined). The MINIMALIF point
(standardness, not consensus) is correctly stated by both documents.

**Disposition: PARTLY.** Right on no-rotation-at-cited-commit and on
MINIMALIF; wrong that the drill is on `main`; overtaken on
never-exercised-live by `a5c4be65ab`. Severity: neither holder class;
but a verdict must not cite the drill as `main` evidence.

### C24 — Tier-(c) labels "Q1/F3, F4–F6" unverifiable and mismatched to the in-repo audit (`472:394-444`)

Challenge: the only repo audit uses F1–F7, so #463's "F4 = rotation
recipient" is the audit's F3, its "F5 = registry uniqueness" is the
audit's F2, and its "F6 = anchored roots unauthenticated" has no
counterpart; the cited Muse verdict document is not in the repo.

Evidence. The audit side checks out exactly: F1 HIGH nullifier unbound,
F2 MEDIUM registry keys on vault only, F3 HIGH rotation verification
ignores recipient (`AUD:332-334`); audit F6 is Taproot/P2WSH drift
(`AUD:337`). The verdict *document* is indeed absent from every branch
checked, so #463's §5.3 labels cannot be verified against their source.
But "no counterpart" for F6 is refuted by the fix commits the challenge
did not weigh: `4343802092` ("bind rotation recipient, private registry,
quorum checkpoints") landed nine minutes after #463 and the merged code
carries the tier-(c) labels in its own comments — pair binding "(Q1/F3)"
(`force_exit.rs:549-553`), recipient-mandatory rotation "(F4)"
(`force_exit.rs:796-820`), private registry "(F5)"
(`force_exit.rs:860-864`), and bare-anchor refusal "(F6)" with
quorum-signed, epoch-checked checkpoints (`force_exit.rs:1046-1052`,
`:1071-1100`, `:53-55`). The substance of all four #463 labels is thus
independently corroborated as real findings that were fixed as
labelled; only the numbering collides with the audit's independent
F1–F7 (same letters, different lists — itself a citation hazard both
documents under-warn about). Note also the fixes mean the merged
module no longer exhibits the §5.3 defects as built; that goes to the
*build's* status, not to #463's accuracy about the cited head.

**Disposition: PARTLY.** Right: verdict document unverifiable in-repo;
numberings do not map. Wrong: F6 has a direct counterpart in the fix
code, and the labels are corroborated there. Severity: neither holder
class; the verdict should cite findings by substance, never by bare
"F-number," because the repo now contains two colliding F-lists.

### C25 — §2.5's nullifier derivation "fix" closes only substitution, not F1 (`472:394-444`)

Challenge: deriving the nullifier from "the note secret and the vault
outpoint" (`463:524`, §1.11) stops a holder substituting a free-field
nullifier, but a resumed pool holding only the public commitment cannot
recompute a secret-based nullifier, so import-then-verify-the-pair
remains unenforceable — the F1 hole stays open as stated.

Evidence. Correct against #463's words. The audit's F1 is precisely
"resumed-pool re-credit defence unenforceable" because nothing binds
note↔nullifier↔vault (`AUD:332`, `AUD:356-359`). A secret-keyed
derivation is unrecomputable from public data by definition, so §1.11's
"the pair is verified by recomputation … the fix direction Q1 names"
overclaims for the resumption half (while correctly closing the
substitution half: with no free field, `ExitPackage`-style forgery has
nowhere to live). Decisively, the merged code implements the *other*
derivation: `derive_nullifier(note_commitment, vault_outpoint)` hashes
the public commitment with the outpoint (`force_exit.rs:512-524`),
re-derived at construction, exit building, and confirmed-exit import
(`:549-553`, `:591`, `:1304-1326`), with per-note (not per-pair)
uniqueness in the ledger (`:67-74`). So the F1-shaped hole is closed in
the build by making the derivation public-input — which #463's
secret-based sentence, taken literally, would reopen in design.

**Disposition: CONFIRMED** as a defect in #463's stated derivation.
Severity: future holder / resumed pool accounting only — it never
touches the exiting holder's BTC (E11's own scoping, `463` §1.11:
"the holder's BTC never waits on it"). A fix would have to change
§2.5's derivation inputs from note secret to note commitment (matching
the merged `derive_nullifier`) and keep seed-derivability of the
commitment, rather than keying on the secret directly.

### C26 — Remaining claim-by-claim grades: E1, E10, E11 (rule), E12 (mechanism), E14 (`472:445-469`)

Challenge grades E1 PROVEN, E10 PROVEN (acceptance-only), E11's pair
rule PROVEN (resumption-only), E12 PROVEN as mechanism, E14 PROVEN in
reduced form.

Evidence. Each survives a direct check. E1: fixed-at-funding is a
Script fact and segregation removes the sweep target; the merged
module's whole shape (one vault per note, `plan_direct_pegin`,
never-swept accounting) assumes it. E10: binding proof makes
double-assignment wallet-detectable at acceptance (merged:
`binding_leaf` commits to exactly one note/vault pair,
`force_exit.rs:838-858`; `accept`-side verification `:1076-1111`),
while the exit input list contains no root or proof (`438:306-310`).
E11 as a *rule*: pair-only effectiveness and bare-nullifier impotence
are enforced in merged code (`:1304-1344`); its §2.5 fix wording is
C25's confirmed defect, which the challenge itself separates. E12 as
mechanism: registry forced by the ruling, not by Bitcoin-for-exit
(C9/C11 split the coverage claim off, as the challenge does). E14
reduced: with a one-key script the conformance check really does
collapse to key-plus-amount; with today's multi-path script the full
structural audit in merged code (`validate`, `wallet_verify_vault`,
`verify_rotation_outputs` at `:801-834`) shows by contrast what the
reduction removes.

**Disposition: CONFIRMED.** No severity beyond C25's carve-out.

---

## Per-point summary

| Point | Challenge claim (short) | Disposition | One-line basis |
|---|---|---|---|
| C1 | E4 zero rests on silent premise | PARTLY | Scoped to rotation world, but premise is stated (`463` E4 label, §2.3) |
| C2 | E2 carries anonymity partition | PARTLY | Uniformity is R2-load-bearing (`438:518-521`); floor height is not, and defaults remain |
| C3 | E2 floor is cost bound, not advisory | PARTLY | Excluded→disclosed is real; source already allows fair-weather (`438:842-847`) |
| C4 | "Bump from payout" false | REFUTED | CPFP spends unconfirmed outputs by definition (`force_exit.rs:626-629`) |
| C5 | E3 understates pool operators | PARTLY | Fact right; boundary already drawn (`463` §1.3, §2.1) |
| C6 | E5/E7/E9/E13 cuts stand | CONFIRMED | Holder-authored exit (`:580-619`); ladder fails closed (`:381-383`) |
| C7 | §1.8 proven, qualifier caveat | CONFIRMED | Fixed keys + unrevocable knowledge; covenants inactive |
| C8 | Rotation-world exit survives death | CONFIRMED | No operator input on any step (`438:306-310` shape) |
| C9 | Transferred holder has no exit | **CONFIRMED** | Pre-stated at `438:321-330`; vault pays previous holder |
| C10 | 14→4 contingent on reversal | **CONFIRMED** | Count includes E10/E12 kept under ruling (`463:87`) |
| C11 | "Identical either way" broken | **CONFIRMED** | Same mechanism, different beneficiary (C9) |
| C12 | No BTC custody reintroduced | CONFIRMED | Operator-only refused (`force_exit.rs:484-506`) |
| C13 | Note layer not operator-free | PARTLY | Fact right and admitted (R-A1); over-reading risk real |
| C14 | Locator not "ordinary" scan | PARTLY | Seed-only recovery underspecified (S3 owed); own-node path skipped by challenge |
| C15 | Key-loss recovery removed | REFUTED | Cooperative path needs holder sig; operator-only refused (`:484-506`) |
| C16 | Wallet is correctness point | CONFIRMED | Both agree; S1–S4 still owed |
| C17 | R2 has no box | PARTLY | Cadence choice absent; cohort costs in DB-1 (`438:884-893`) |
| C18 | R4 has no box | PARTLY | Sequencing absent; symptoms in DB-2/DB-4 (`438:898-906`) |
| C19 | Partition misrouted to floor box | PARTLY | Partition named in DB-3; decidable question is R3-only |
| C20 | DB-1 assumes its own reversal | CONFIRMED | Same evidence as C10/C11 |
| C21 | Missing custody/Taproot boxes | REFUTED | C15; P2WSH is a standing ruling (`463` §2.1, §4, §2.6) |
| C22 | Code citations exact | CONFIRMED | Re-derived at `79ecbb2cd00c`; drifted on `main` to `:93-98`, `:529` |
| C23 | Drill on main, no rotation | PARTLY | Not on `main` (ancestor check false); rotation added later at `a5c4be65ab` |
| C24 | Tier-(c) labels unverifiable, F6 none | PARTLY | No verdict doc in repo; labels + F6 corroborated in fix code (`:549`, `:800`, `:860`, `:1052`) |
| C25 | §2.5 nullifier fix overclaims | CONFIRMED | Secret-keyed ≠ recomputable; merged code uses commitment (`:518-524`) |
| C26 | E1/E10/E11/E12/E14 grades | CONFIRMED | Each re-checked against merged code and `438:306-310` |

**Net shape for the signer.** The challenge's centre holds in full:
C9–C11/C20 are confirmed without qualification, and they are the only
points that break an exit guarantee for anyone (recipients of
unrotated in-layer transfers, under a ruling #463 says it overrides
nowhere). Its mechanism endorsements (C6–C8, C12, C22, C26) also hold.
Its second tier (C1–C3, C5, C13, C14, C17–C19) is directionally right
but repeatedly charges #463 with silence where the document in fact
states the qualification and then underprices it — scope and emphasis
defects, not hidden premises. Three challenge points fail outright
(C4 on CPFP mechanics, C15/C21 on a recovery path that never existed),
and two factual claims need correction before citation (drill is not
on `main`, C23; tier-(c) F6 does have a counterpart, C24). One
confirmed defect is #463's alone and post-dates neither document's
fault: §2.5 keys nullifier derivation on the secret where the merged
build correctly keys it on the commitment (C25).

## What could not be determined, and why

1. **Whether the merged `force_exit.rs` passes its own test suite.**
   `cargo` is absent from this sandbox; `cargo test` could not be run.
   All code claims above are static reads of the merged source. A
   signer who needs build status must take it from PR #416's CI, not
   from this pack.
2. **Whether the death drill, including the new supersession extension
   (`a5c4be65ab`), passes on a live node.** No `omnicored` build is
   available here, and no WSL. The drill's existence, branch, and
   commit content were verified; its pass is reported evidence only.
   This keeps #463's S1–S4 confirmations (§5.4) entirely open for the
   simplified one-key shape, which the harness (built for the current
   multi-path vault) does not exercise in any version checked.
3. **The content of the tier-(c) QA verdict document itself.** It is
   on no branch in this clone. Its four findings were corroborated
   through the fix commits and merged code comments (C24), but whether
   the verdict contains further findings, severities, or scope limits
   that #463 §5.3 omits cannot be determined from the repository.
4. **Whether the Scenario A ruling the pack treats as standing is
   still the maintainer's live position.** Both documents assert it as
   of 18 Dec 2026 (`438` Status; `463` Material reviewed), and no
   reversal document exists on `main` or on any branch checked, but
   the ruling's home is issue/PR discussion to which this sandbox has
   no access. If the ruling has in fact been reversed off-repo, C9–C11
   and C20 convert from confirmed defects to historical scope notes;
   nothing else in the table changes.
5. **Mainnet activation status of BIP-118/119/345 at signing time
   beyond the in-repo record.** Both documents and the merged code
   treat covenant-class primitives as inactive and park the module at
   `i32::MAX` (`force_exit.rs:91`); no network check was available or
   attempted. C7/C9 inherit this premise exactly as stated there.
6. **Real-world fee and mempool behaviour assumed by C3/C4/C8**
   (stress feerate 300 sat/vB, package limits, eviction horizons).
   These are estimates inherited from PR #438 §5.4 / FORCE-EXIT §9.7
   and were checked for internal consistency only; no fee-market data
   was fetched.

*Evidence pack only — no verdict, no code or design changes. The sole
file added is this document.*
