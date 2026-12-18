# Scenario A R1 round 2 — provisional finality attacked again (#306)

**DESIGN — not built, not activated, not audited. This document
answers the maintainer's rejection of the round-1 INHERENT
verdict on ruling item R1 (18 Dec 2026). It implements nothing,
activates nothing, and changes no consensus rule on `main`.**

**Status:** Round-2 addendum to `SCENARIO-A-DRAWBACKS.md`
(draft PR #438, commit `7f0d5680bf`, referred to below as the
Round-1 pass). Written 18 Dec 2026 on branch
`muse/20261218-1055-306-r1-round2` off `main` at
`cd64f26a4c`. Intended to open as a draft PR referencing #306
and #438. No merge is requested by this document.

**What the maintainer rejected, and what he asked for instead.**
The Round-1 pass (its §1) adjudicated drawback D1, provisional
finality, INHERENT: no construction gives finality before a
Bitcoin-ordered batch confirms; the window was bounded at 6–25
blocks and contained with a spend-final-only *wallet default*
and a verifiable `provisional_depth` counter. Ruling item R1
asked the maintainer to accept that. He rejected it and sent
R1 back for more construction work, on his standing bar for
#306: drawbacks are engineered away, not accepted as costs,
and "mixed is not good enough." A second INHERENT verdict
would only be accepted proof-grade — the exact forced residue
stated as a theorem-shaped claim with its assumptions, not a
survey conclusion.

**Verdict in one paragraph.** This pass finds a construction,
so it returns the RESOLVED form (closing line, §10). Two
mechanisms compose it. First, the Round-1 containment is
promoted from wallet policy to **parser validity**: a
Provisional-Source Depth Rule (§2) makes a governing spend of
a not-yet-final note *invalid*, not merely discouraged, by
requiring every public `ring_indices` element of every transfer
input to name a note whose creating batch is already at
finality depth in the chain view at the spending batch's
anchor height. The unwind cascade inside governing state then
has length **exactly zero** for every participant, including
participants with hostile or nonconforming wallets, because a
provisional note cannot be a ring member, so it cannot be the
secret spend either. Second, provisional acceptance survives
only where it should: as an explicit, off-registry handover of
an opening package, and there it is converted from an unpriced
credit risk into a **fully collateralised** one by a sender
bond (§3) whose slashing needs no enforcer and no oracle — the
sender endorses the handover under the spent note's own
Triptych secret key with a nullifier-bound deterministic
nonce, so endorsing the same nullifier to two recipients
arithmetically reveals that key to anyone holding both
endorsements, and the bond script makes that revealed key,
pairwise with the victim's own key, sufficient to sweep the
bond. Anchor inclusion acceleration (§4) then removes every
component of the honest window except the finality-depth term
itself. What no construction removes is stated as a theorem
with assumptions in §7; it is narrower than the Round-1
residue, and §7 also shows where the Round-1 bounds were
engineering slack rather than forced residue.

**What this builds on, and what it does not redo.**
`REGISTRY-SPEC.md` (branch `muse/20261218-306-registry-spec`,
commit `6bbfe9b4a9`, 2,943 lines) specifies the registry
function — genesis blob and `pool_id`, state derivation, batch
and `MSC2` anchor formats, clauses V1–V10, fork-choice, wallet
states, cadence, and self-finalization. `SCENARIO-A-DRAWBACKS.md`
adjudicated its five drawbacks and is the document this one
amends for D1 only; drawbacks D2–D5 and ruling items R2–R4 are
not re-opened here. The ordering verdict beneath both is
`ORDERING-CHALLENGE.md` (draft PR #421, commit `00ac186b3b`),
whose §1 lemma (restating `QUORUM-CHALLENGE.md` §3.5) is the
symmetry argument §7 turns into the precise residue theorem.
The vault and force-exit base is `FORCE-EXIT.md` round 2
(draft PR #383, commit `743754a0ba`). None of those files is on
`main` today; citations name the file so they resolve once
those branches land beside this one in
`doc/mastercoin/design/`. No registry parser, `MSC2` scanner,
or `FINALITY_MIN_DEPTH` constant exists anywhere in the `main`
tree as of `cd64f26a4c` (verified by tree-wide search this
session), so this addendum, like its predecessors, specifies
against documents and against the M2 shielded primitives that
*do* exist on `main` (`shielded_m2.rs`, `triptych.rs` in
`rust/crates/mastercoin-shielded/src/` and their mirrors in
`contrib/mastercoin/poc-rs/src/`), and against the escrow
primitives that exist on `main` (`rust/crates/mastercoin-escrow/`).

**Citation convention.** Bare "§x" is this document. "SPEC §x"
is `REGISTRY-SPEC.md`; "ROUND-1 §x" is
`SCENARIO-A-DRAWBACKS.md`; "ORDERING §x" is
`ORDERING-CHALLENGE.md`; "FE §x" is `FORCE-EXIT.md`; any other
file is named where cited. Figures copied from those documents
keep their measured/estimate labels. Every new figure here is
derived by stated arithmetic from those anchors and labelled
estimate.

**Standing constraints, not re-opened.** Non-custodial end to
end; nothing introduced below holds keys or funds. Antony's
eight §8 rulings on draft PR #383 stand; Scenario A stands
(final in-layer transfers required; the registry stays
unbundled, publication only). The anonymity constraint stands:
no construction may add linkability beyond the exit-time
leakage already disclosed, which is R2's territory; §8 prices
every place a construction below touches the privacy surface
rather than trading R1 against R2 silently. No fee is charged
by the protocol for a privacy service (the FinCEN boundary);
§6 argues explicitly why the peer-to-peer pricing it describes
is a different thing. Public sources only; nothing mainnet.

**Claim boundary.** FE §11.3 governs every sentence here.
"Final" means final in-layer at anchor confirmation depth
(SPEC §2.1). Nothing below claims finality before
confirmation, and §3's bond is never described as finality: it
is collateral against a provable fault, and the note it covers
stays `INCLUDED-PROVISIONAL` or `LOCAL-ONLY` in the SPEC §2.2
vocabulary until SPEC §2.1's conditions hold.

## 0. Construction-space verdicts, up front

The tasking named five construction-space items to work and to
keep or kill with reasons. The adjudication table is here so a
reader can stop early; the sections named carry the arguments.

| # | Construction-space item | Verdict | Construction or reason (pointer) |
|---|---|---|---|
| 1 | Escrow-until-final locks | **KEPT, in strengthened form** | Not a lock object inside the proof system but a validity rule: rings may only name mature notes, so a provisional note is unspendable in any governing batch (§2). Governing cascade = 0 by clause, not by wallet. Costs no new cryptography; costs the ring-decoy cohort the last few blocks of notes (§8.1) and removes in-registry provisional chaining as a feature (§2.5) |
| 2 | Bonded provisional acceptance | **KEPT** | Sender bond in an ordinary Bitcoin output, slashed by key extraction on double-endorsement under the spent note's own secret; no enforcer, no oracle, no script-verified fraud proof (§3). Full-denomination cover because notes are BTC-denominated (§3.3). Covers the double-spend fault exactly; does not cover no-fault reorg delay or the predecessor-exit backing tail, and says so (§3.5) |
| 3 | Anchor inclusion acceleration | **KEPT, bounded** | Anyone-can-re-anchor and sealed-bytes-at-seal duties remove the cadence and timeout terms; assembler competition prices the inclusion term. Honest window floor is then `FINALITY_MIN_DEPTH` after next-block inclusion (§4). Sub-epoch anchoring as a *depth* lever is killed with its reason (§4.3); anyone-can-CPFP anchor outputs are killed on the Core 24.1 line (§4.2) |
| 4 | Cascade semantics | **KEPT, formalised** | Theorem-and-proof table of what can unwind and what can never unwind, by induction over the governing succession, including the exit path and the `deficit` counter at arbitrary off-registry handover depth (§5) |
| 5 | Depth-priced policy | **KEPT as wallet policy, KILLED as protocol pricing** | `provisional_depth` becomes a collateral ladder between the two parties to a handover (bond or price discount), never a protocol charge; the FinCEN distinction is argued, not asserted (§6) |

Two further candidates were worked and killed inside those
sections and are recorded there so they are not re-proposed
without answering the kill reason: parser-adjudicated
in-layer bond slashing (§3.6) and a lock flag inside the M2
note commitment (§2.1).

---

## 1. What round 1 left on the table

Round 1 was right that finality cannot precede a confirmed
Bitcoin ordering (ORDERING §1; restated proof-grade in §7
below). It was wrong — or, more precisely, it stopped early —
in three places, and each early stop is slack this pass
recovers.

**Slack 1: containment was left to wallet politeness.**
ROUND-1 §1.3 item 1 (spend-final-only default) makes the
cascade zero only "for default users," because SPEC §2.1 makes
a received note validly spendable from the very next epoch,
final or not. A single nonconforming or point-of-sale wallet
re-introduces chained provisional spends, and every downstream
acceptor must then trust its own `provisional_depth`
recomputation to notice. A validity-level cascade bound of
zero was not attempted. §2 supplies it.

**Slack 2: compensation was dismissed on a false premise.**
ROUND-1 §1.2 closes the bond question in two sentences: a
double-spending sender "is pseudonymous, and manufacturing
compensation would need a bond with an enforcer, which the
non-custodial constraint and the ruling against protocol
fees both exclude." Neither half survives contact with stock
Bitcoin Script. A bond does not need an enforcer if the fault
itself produces the spending authority — double-signing under
a reused deterministic nonce reveals the signer's secret key
as arithmetic, a fact Bitcoin scripts have exploited since
before adaptor signatures had a name — and pseudonymity is
irrelevant because the bond names a key, not a person. §3
supplies the construction and §6.3 answers the protocol-fee
half.

**Slack 3: the 6–25 block window was tabled as one number.**
Only one term in that window is forced by the finality
definition (`FINALITY_MIN_DEPTH` blocks of depth after anchor
inclusion). The cadence wait (up to `T_BATCH_BLOCKS` = 6), the
observation slack, and the stuck-anchor fee wait are market
and policy terms with priced remedies, some already in SPEC
§2.3–§2.4 but never assembled into a floor. §4 assembles the
floor and prices each term's removal.

What round 1 got right and this pass keeps unchanged: the
four unwind causes of ROUND-1 §1.2 (rival governing batch,
Bitcoin reorg, late-arriving batch bytes in the hash tier,
predecessor exit after the anchor), the honest-state
vocabulary of SPEC §2.2, and the pricing of the two tails in
ROUND-1 §1.4. §5 re-derives the cascade accounting under the
new validity rule rather than restating it.

---

## 2. Item 1 — Escrow-until-final locks: KEPT as a validity rule

### 2.1 The lock that cannot be built, and the rule that can

The construction space asks for a provisional transfer whose
value "stays locked in-layer until its anchor finalises," with
onward spending treating the locked position as collateral.
Read literally, that wants a lock flag or maturity field
inside the M2 note commitment, spent under Triptych with the
lock state carried through the proof. **That form is killed.**
The M2 note is a commitment verified by Triptych membership,
Bulletproof range, and surjection proofs against
per-denomination append-only note lists (SPEC §1.2.2, §1.3.3;
`shielded_m2.rs` on `main`); adding a lock dimension to the
commitment changes the statement every proof proves, doubles
the note-class accounting in clause V10, and buys nothing the
parser cannot already see for free — because the parser does
not need the note to *declare* its maturity. It can *compute*
maturity from public data it already checks on every
transfer.

The observation is that a transfer input's `ring_indices` are
public (`shielded_m2.rs`: strictly ascending unique `u32`
indices into the denomination's note list; only
`secret_pos_in_ring` is hidden). The note lists are append-only
in a canonical per-batch order (SPEC §1.3.5), so every note
index has a definite creating epoch, and every epoch has a
definite governing-anchor height. A parser therefore knows,
for any height `h`, exactly which prefix of each denomination's
note list consists of notes whose creating batch is at depth
at least `FINALITY_MIN_DEPTH` in the chain view at `h`. Call
that prefix length `mature_prefix_len(d, h)` for denomination
`d`. Requiring every ring index to fall inside the mature
prefix then does two things at once: the secret note being
spent is necessarily mature (so provisional notes are
unspendable in governing batches — the escrow lock, enforced
by clause), and attempts to spend immature notes cannot hide
behind decoys, because the rule binds the whole ring, not the
hidden member.

This is coinbase maturity transplanted one layer up. Bitcoin
does not flag a coinbase output as locked in its script; every
node computes immaturity from the output's birth height and
rejects the spend. The registry has exactly the same
information about every note, for the same reason: birth order
is public and canonical.

### 2.2 Normative form: the Provisional-Source Depth Rule

Add one clause to SPEC §1.5.1, numbered V4b so the existing
V1–V10 numbering (and citations to it) survive. V4b is
evaluated exactly where V5's chain cross-check is evaluated —
in the parser's chain view at the candidate batch's anchor
height `h_a` — so it is a deterministic function of the same
inputs that already decide validity, and two parsers with the
same chain view and the same batch bytes cannot disagree
about it.

> **V4b Source maturity.** For every transfer record in
> candidate batch `B` with anchor height `h_a`, and for every
> input of that record spending from denomination `d`, every
> `ring_indices` element `i` satisfies
> `i < mature_prefix_len(d, h_a)`, where
> `mature_prefix_len(d, h_a)` is the number of notes of
> denomination `d` in `S_prev` appended by batches whose
> governing anchor height `g` satisfies
> `h_a − g + 1 ≥ FINALITY_MIN_DEPTH`. A batch violating V4b
> for any input is invalid as a successor of `S_prev`, by the
> same non-event rule as every other validity clause.

Because `ring_indices` are strictly ascending
(`shielded_m2.rs` rejects any other form), the check is one
comparison per input —
`max(ring_indices) < mature_prefix_len(d, h_a)` — plus one
prefix-length computation per denomination per batch.
Deposit notes, transfer output notes, and rotation-created
notes are all appended by known batches (SPEC §1.5.2 step
P4), so the rule applies uniformly with no note-class
exception: a fresh deposit's genesis note matures
`FINALITY_MIN_DEPTH` blocks after its admitting batch's
anchor, exactly as a transferred note does.

Two boundary decisions are part of the rule, not
implementation taste:

1. **Depth is measured to `h_a`, not to judgement height.**
   SPEC §2.1 finality is judged at a parser's current height
   and can mature while a batch sits anchored; validity must
   instead be fixed at anchor time, or the same batch would
   flip valid later and fork-choice would have to revisit
   non-events. Measuring to `h_a` matches the V5/V6
   chain-view-at-`h_a` precedent. The cost is at most a few
   blocks of conservatism (the spending batch must itself be
   anchored before its ring is judged), never unsoundness.
2. **Data-availability resolution is not part of V4b.**
   SPEC §2.1 condition (iii) (no unevaluated-and-unexpired
   earlier candidate) is a parser-fetch state, not a chain
   fact, and therefore cannot enter a validity clause without
   making validity parser-relative. V4b uses anchor heights
   of the *governing* succession, which the acceptance rule
   (SPEC §1.5.3) already fixes from chain data plus batch
   bytes. The consequence is named, not hidden: in the hash
   tier, a note spent in full V4b compliance can still be
   demoted if suppressed earlier bytes later re-govern an
   ancestor epoch (ROUND-1 §1.2, third cause). That tail
   predates V4b, is unchanged in size by it, and is closed by
   the full on-chain data tier priced in ROUND-1 §1.4 (ruling
   item R4 — not this document's to settle).

Genesis consequence: at pool launch no note is mature, so the
first valid transfer batch can only anchor at least
`FINALITY_MIN_DEPTH` blocks after the first deposit-admitting
batch. This is a once-per-pool bootstrap delay of about an
hour at target spacing (estimate), disclosed here so a launch
plan budgets it. It is also self-healing in steady state: the
mature prefix grows monotonically along the governing
succession, and a reorg that removes an anchor removes every
descendant batch's succession with it (SPEC §1.5.3 rule 5),
so V4b never has to be re-litigated for a surviving batch
against a younger ancestor — if the ancestor's anchor is
gone, the spending batch's `prev_root` no longer succeeds
anything and the batch is already a non-event under V2.

### 2.3 What V4b proves

**Claim (zero governing cascade).** Under V4b, there is no
execution in which a note created by a batch that later loses
fork-choice, is reorged out, or is demoted below
`FINAL-IN-LAYER` has a descendant spend inside governing
state.

*Argument.* Suppose a descendant spend exists in governing
batch `B'` at anchor height `h_a'`. Its ring names the
ancestor note (the secret member is some `ring_indices`
element by definition of the M2 witness — `shielded_m2.rs`
`secret_pos_in_ring`). By V4b that note's creating batch was
a governing batch at depth at least `FINALITY_MIN_DEPTH` in
the chain view at `h_a'` — in particular it was on the linear
governing succession (SPEC §1.2.4), not a losing candidate,
because losing candidates append nothing to `S` and
contribute no indices to any note list (SPEC §1.5.2 applies
only to the batch being replayed as successor). So the
ancestor note satisfied the depth component of SPEC §2.1 at
`h_a'`. A later demotion of the ancestor can then occur only
by the two mechanisms that act retroactively on governing
batches: a reorg of depth at least `FINALITY_MIN_DEPTH`
(which also removes `B'`'s own anchor ancestry and rolls the
parser back below both, SPEC §1.5.3 rule 5 — Bitcoin's own
finality assumption, §7 A1), or hash-tier late-bytes
re-governing (the §2.2 item-2 tail, priced in ROUND-1 §1.4).
Neither is a *provisional* cascade: both are post-finality
tails that already apply under round 1, and V4b has reduced
the provisional cascade — loss propagation through hops taken
*before* finality — to the empty set. ∎ (A design-level
argument over SPEC's stated rules, to be mechanised by the
§9 conformance vectors, not a formal proof artefact; the
distinction is stated so QA grades it correctly.)

Round 1 achieved this bound only for holders of default
wallets. V4b achieves it against arbitrary wallet behaviour,
because a rogue wallet's provisional spend is not discouraged
or labelled — it is a non-event at every parser.

### 2.4 Cost accounting for V4b

**Liquidity cost: none beyond round 1's default.** A received
note rests unspendable-in-registry for the finality window.
That is precisely the Round-1 spend-final-only default's cost,
so V4b charges default users nothing new; it removes the
override's *registry* form and leaves the override's economic
substance to §3's bonded handover, where it is collateralised
instead of merely labelled. Multi-hop payment paths pay the
window per hop, as they did under the default; paths that
cannot wait are §3's market, not §2's problem.

**Complexity cost: one prefix table.** A parser already
tracks per-epoch note counts to verify roots (SPEC §1.2.4);
retaining, per denomination, the anchor height of each epoch
that appended notes turns `mature_prefix_len` into a binary
search over at most one row per epoch. No new record field,
no batch-format change, no proof-system change, no wallet
message. Wallets need one change: ring sampling must draw
from the mature prefix only, which is already where an honest
wallet's spendable note sits, and a wallet that samples an
immature decoy now produces an invalid batch rather than a
valid-but-risky one — a failure it can detect locally before
submission by the same comparison.

**Decoy-cohort cost (privacy):** rings exclude the most
recent notes — those appended within the last
`FINALITY_MIN_DEPTH − 1` blocks of anchors. §8.1 quantifies
this against R2's surface; the short form is that the rule is
uniform over all ring members, so it reveals nothing about
which member is real beyond what the ring already reveals.

### 2.5 What V4b deliberately removes — say it plainly

In-registry provisional chaining (spend in epoch `e+1` of a
note received in epoch `e`, before depth) ceases to exist as
a valid operation. SPEC §2.1's sentence "spendable onward
in-layer from epoch `e+1`" is amended to "spendable onward
in-layer from the first batch whose anchor height satisfies
V4b for its ring" (§9 lists the textual deltas). This is a
feature removal and this document does not dress it as
anything else. The defence is the tasking's own question:
does the lock "reduce the cascade to zero for everyone except
the party who chose provisional exposure?" Under V4b the
cascade is zero for everyone in governing state, and the only
party who can still choose provisional exposure does so off
the registry, one handover at a time, with §3's collateral
available. A deployment that values in-registry provisional
chaining above a validity-grade zero cascade can decline V4b
at genesis — it is one clause, cleanly removable — but then
it is running round 1's policy containment and should say so
on its face, not claim this section's bound.

---

## 3. Item 2 — Bonded provisional acceptance: KEPT

### 3.1 The problem in its surviving form

After §2, provisional exposure has exactly one remaining
shape. A recipient is handed an opening package (SPEC §7.5)
for a note whose governing batch is not yet at finality
depth — or a transfer record not yet governed at all — and
gives value against it now: goods, BTC, or onward passage of
the same opening to a third party. That acceptance is a
credit decision against the anchor outcome (SPEC §2.5 already
names it one). Round 1 left the credit unpriced and the loss
with the acceptor.

There are two faults that can make the provisional note worth
nothing, and they must not be conflated (full taxonomy in §5):

- **Sender equivocation (fault, provable).** The sender
  created two valid transfer records spending the same
  nullifier to different recipients. Fork-choice can govern
  at most one (SPEC §1.5.3). Both records are public objects
  once their batches publish, and the double-spend is a
  cryptographic fact anyone can check — two valid records,
  one 33-byte Triptych linking tag (ROUND-1 §1.2).
- **No-fault delay (not a fault).** A reorg or fee stall
  delays inclusion; the record is `REBATCHABLE` and finalises
  on re-inclusion. No value is destroyed; time passes.

A bond should answer the first and must not be sold as
answering the second. The design problem is adjudication:
stock Bitcoin Script cannot parse a batch, verify a Triptych
proof, or compare nullifiers, so a script that releases "on
proof of double-spend" cannot check its condition on-chain.
The construction below moves the adjudication off-chain into
signature arithmetic the two parties already know how to do,
and leaves Script with only key-and-timelock work it already
does for FE §9.3 vaults and for the `mastercoin-escrow` crate on
`main`.

### 3.2 Construction: endorsement under the spent note's own key

**Principle.** The sender proves the handover is their only
spend of the note by signing it in a way that is safe exactly
once and self-destroying twice. Each M2 note has a one-time
Triptych secret `sk` whose public counterpart is the note's
key in the ring, and the note's nullifier is the linking tag
`J = sk^-1 * U` (P4-F7, `shielded_m2.rs` — the single
canonical M2 nullifier). The bond key is `sk` itself. That
choice is load-bearing in three places: the sender cannot
use a different endorsement key for different victims (the
key is determined by the note being spent, so the two-victim
escape of §3.4.3 does not exist); the recipient can verify
the endorsement belongs to this spend and no other (the
signed message names `J`); and after the note is spent,
revelation of `sk` spends nothing else — it is a one-time key
whose only remaining secret is which ring member it was,
which is precisely the privacy a cheating sender forfeits
(§8.2).

**Objects.** A *Provisional Endorsement Certificate* (PEC):

```
pec_msg = SHA256( "Mastercoin:ProvEndorse:v1"
                  || pool_id (32 B)
                  || J (33 B, compressed linking tag)
                  || recipient_note_commitment (33 B)
                  || acceptor_pubkey P_acc (33 B)
                  || denom_idx (u8) )
nonce k = SHA256( "Mastercoin:ProvEndorseNonce:v1"
                  || sk (32 B) || J (33 B) ) mod n,  k != 0
R       = k * G
sig     = Schnorr/ECDSA-style scalar s under key sk,
          nonce k, challenge over (R, P_note, pec_msg)
PEC     = (R, s, pec_msg preimage fields, bond_outpoint)
```

The nonce commits to `sk` and `J` and to **nothing else** —
in particular not to the recipient or the message. Two PECs
for the same `J` addressed to different acceptors or
recipient commitments therefore reuse `k` (same `R`) under
different challenges,
and `sk` is recoverable from the two `(s, challenge)` pairs
by the standard two-equation solve (`sk = (s1 − s2) /
(e1 − e2)` in the Schnorr form; the equivalent linear solve
in the ECDSA form). An honest sender produces exactly one
message per (`J`, recipient commitment) pair, and re-issuing
the PEC for the *same* pair (re-batching, re-transmission)
reproduces the byte-identical signature, so there is no
honest path to a second distinct signature under the same
`R`. Wallet conformance makes that a MUST, stated without
wiggle room because the penalty for an implementation that
re-signs with fresh randomness is loss of the bond to its own
counterparty:

> A conforming wallet MUST derive the PEC nonce exactly as
> above, MUST treat PEC issuance as a deterministic function
> of (`sk`, `J`, recipient commitment, denomination), cached
> and replayed byte-identically, and MUST refuse to issue a
> PEC for a `J` it has already endorsed to a different
> recipient commitment. (Domain strings, hash-to-scalar
> reduction, and zero/rejection handling are fixed by the
> implementation vectors in §9; any ambiguity here is a
> fund-loss bug class, which is why this paragraph is
> normative prose and not a remark.)

Implementations MUST NOT substitute BIP-340 default nonce
derivation, whose inclusion of the message would destroy the
reuse property by design. The signature scheme for PECs is
specified as plain Schnorr over secp256k1 with the nonce rule
above (or ECDSA with the analogous rule where an existing
signer requires it); both arithmetics exist in the `std`-only
Rust stack on `main` (`secp256k1.rs` in the shielded crate,
mirrored — see §9 for the mirror consequence).

**Bond output.** Before or at handover, the sender funds one
ordinary Bitcoin output (the *bond*) whose script has exactly
two spend paths:

- **Path S (slash / cooperative):** 2-of-2 signatures,
  `P_note` (the note public key for `sk`) and `P_acc` (a
  fresh acceptor key named in the handover). Force of the
  construction: the acceptor alone satisfies this path
  *iff* they have extracted `sk` from a double endorsement
  (they hold `P_acc`'s secret natively); the honest sender
  and acceptor together satisfy it cooperatively at any time
  (early release back to the sender once the note is
  `FINAL-IN-LAYER`); the sender alone can never satisfy it,
  so a sender who double-spends cannot race their own bond
  away before the victim sweeps.
- **Path R (timeout refund):** `P_note` alone after absolute
  locktime `H_bond` (CLTV), returning the bond to the sender
  if the acceptor never cooperates and never proves a fault.

Path S is the 2-of-2 core the `mastercoin-escrow` crate's
multisig and pre-signed-refund flows already build on `main`
(`Standard2Of3`, `nLockTime` refund in `flow.rs`); Path R is
the same CLTV shape as FE's holder-only leaf. No new script
primitive is introduced. The funding output is a hash of the
script under the standing P2WSH default (§383 rulings), so
`P_note` does not appear on chain until a spend reveals the
script (§8.2 prices what funding *does* reveal: amount,
timing, and the funding wallet's inputs).

**Verification duty.** A conforming acceptor wallet accepts
bonded-provisional only after checking, on the record: (i)
the PEC signature verifies under `P_note` with the `R` that
the §3.2 nonce rule predicts (recomputing `R` needs `sk`, so
the check is: `R` from the PEC, signature valid — and the
acceptor records `R` so a second PEC with the same `R` and a
different message is recognised as extraction material, never
as a fresh offer); (ii) the bond outpoint exists unspent in
their chain view, its value meets §3.3, and its script
recomputes from (`P_note`, `P_acc`, `H_bond`); (iii) the note
opening verifies by the ordinary SPEC §7.5 lineage checks and
`J` in the PEC equals the transfer record's linking tag.
Failure of any check degrades the offer to unbonded
provisional, and the wallet MUST render it as such (§6.1) —
"the sender said there is a bond" is not a state.

**Fraud-proof carriage.** A victim extracts `sk` only when
they hold *both* PECs. PECs are private handover objects and
MUST NOT be published while the spend is uncontested: a
single PEC already verifiably links `P_note` to `J` (the
signed message names the tag), so routine publication — in a
batch envelope or anywhere else — would deanonymise every
honest bonded spend to buy nothing. Carriage is therefore
fraud-triggered, in two self-verifying steps over the same
mirror surface SPEC §1.4.2 names for non-validity metadata.
First, the *double-spend itself* is publicly detectable
without any PEC: two valid transfer records bearing one `J`
in rival candidates (§3.1), visible to every parser and in
particular to both victims. Either victim may then publish a
*fraud notice* — their own PEC, which proves the equivocation
involves the sender of their handover and names the `R` a
second PEC must match — in a batch-envelope trailer or any
mirror feed. The other PEC's holder (typically the rival
acceptor, whose own cover depends on this sender's honesty
being testable) recognises their `J` and `R` and can publish
or directly transmit their PEC; at that point the sender's
`P_note ↔ J` linkage is public, but it is public *because*
the equivocation is already a public fact from the batch
data, and the incremental disclosure is the §8.2.3 fault
penalty, not a new honest-user exposure. Extraction and sweep
are then unilateral, offline-checkable acts. One carriage restriction:
a PEC whose `J` has not yet appeared in any candidate batch
(the §5.1 pass-on case, where `J` is a future spend's tag)
MUST NOT be published to mirrors before that appearance,
because the PEC would pre-announce a nullifier and link it to
an acceptor key; pass-on fraud carriage is victim-to-victim
until the tag is public on its own. This weakens pass-on
carriage relative to first-hop carriage and is a second
reason, beyond §6.2's pricing, for the ladder's depth
discounts. A victim who never sees
the rival PEC cannot sweep; §3.5 bounds that case honestly
instead of assuming carriage.

### 3.3 Who posts, how much, released when

**Who posts: the sender, always.** The acceptor is the party
extending credit; asking them to also post the collateral
that insures their own extension is incoherent. Acceptor-side
bonds were considered for the symmetric case (an acceptor who
falsely claims non-receipt) and killed: non-receipt of an
opening package is not objectively provable by either party,
so no slash condition exists for it, and an unslashable bond
is a deposit in search of a custodian. The sender posts
because the sender is the only party whose fault is provable.

**How much: the full denomination, plus a sweep-fee buffer.**
Notes are claims on BTC vaults of exactly `D(denom_idx)` sats
(SPEC clause V6 checks the vault value to the satoshi), so
unlike cross-asset credit there is no exchange-rate risk to
over-collateralise against: a bond of `D` sats in BTC makes a
victim of equivocation exactly whole in the asset they lost.
The normative minimum is `bond_value ≥ D(denom_idx) +
fee_buffer`, where `fee_buffer` is an acceptor-policy amount
covering the Path S sweep transaction at a feerate the
acceptor chooses (sweep is a one-input two-signature spend,
same size class as the escrow crate's P2SH spends,
`estimate_p2sh_multisig_input_bytes` in `multisig.rs`; at
SPEC §6.1's bands a few hundred vB prices to hundreds-to-tens-
of-thousands of sats, estimate). Parties may agree more —
penalty multiples are a market choice, §6 — but a wallet MUST
NOT render a bond below the minimum as full cover.

The capital cost is real and stated: during the window the
sender has `D` sats in flight as the note and `≥ D` sats
locked as bond, i.e. bonded provisional payment ties up
roughly twice the payment amount for the §4 window (typically
`FINALITY_MIN_DEPTH` + 1 blocks, about an hour at target
spacing, estimate, when §4's acceleration is used). That is
the honest price of instant acceptance without trust, and it
falls on exactly the party asking for instant acceptance.
Senders who will not pay it wait for finality like everyone
else; the bond is rejected by users, in specific cases, in
favour of patience — which is the market working, not the
construction failing.

**Released when:** cooperatively under Path S as soon as the
acceptor's parser judges the note `FINAL-IN-LAYER` (a
conforming acceptor wallet SHOULD offer the co-signature
automatically at that transition — retention past finality
has no legitimate purpose and §6.2's ladder prices the
delay); or unilaterally by the sender under Path R at
`H_bond`. `H_bond` is agreed in the handover and a conforming
acceptor wallet MUST reject `H_bond` below
`h_fund + FINALITY_MIN_DEPTH + DA_WAIT_BLOCKS + REORG_MARGIN`
where `h_fund` is the bond funding height and `REORG_MARGIN`
is a policy constant (6 suggested [ratify], estimate
reasoning: it double-covers the depth term against the fee
stalls of §4). At SPEC defaults that floor is
`h_fund + 6 + 12 + 6 = h_fund + 24`. The floor, not optimism,
sets the bond's life, because Path R must not mature while a
covered fault could still become visible. What becomes
visible *after* any finite `H_bond` is §3.5's named residue.

### 3.4 Attack cases worked, not waved at

**3.4.1 Sender races the bond after double-spending.**
Excluded by script: before `H_bond` the sender holds only one
of Path S's two keys and nothing else; after `H_bond` Path R
opens but a fault already visible gives the victim the same
`sk` and their own `P_acc` key, so the contest is a fee race
between two valid spends — which is why §3.3's floor puts
`H_bond` beyond the window in which a *governing-outcome*
fault appears (a rival must anchor to win fork-choice, and
anchoring is what publishes it). Accepted delay risk, bounded
by the floor; not excluded in the tail, and §3.5 says so.

**3.4.2 Acceptor steals the bond without a fault.** Requires
`sk`. From one PEC they have one equation in two unknowns
(`s`, challenge, `R` public; `sk`, `k` unknown) — extraction
is exactly the discrete-log problem the signature scheme
rests on. An acceptor who could steal an honest bond could
forge Triptych linking tags; the assumption is §7 A3, already
load-bearing everywhere in SPEC.

**3.4.3 Sender uses different keys for different victims.**
This is the attack that decides whether the bond key may be a
fresh key or must be `sk`, and it is why §3.2 binds them. If
the bond key were fresh per handover, a sender could endorse
victim 1 under `K1` and victim 2 under `K2`, no nonce ever
reuses under one key, and neither victim can extract anything.
Binding the endorsement key to the note secret removes the
sender's freedom: there is one `sk` per note and one `J` it
produces. The binding must be *verified*, so the handover
includes a sender-to-acceptor sigma proof of the relation
"`P_note = sk·G` and `J = sk⁻¹·U` for a common `sk`"
(Chaum–Pedersen style: equality of a discrete log and its
inverse across two fixed generators — a standard
Schnorr-family proof of the kind `secp256k1.rs` already
carries the arithmetic for; exact transcript fixed by §9
vectors). Consequence priced in §8.2: the acceptor thereby
learns `P_note`, hence which ring member was really spent.
Bonded mode is counterparty-deanonymising by construction.
Parties for whom that price exceeds the value of instant
acceptance use unbonded patience; the protocol never forces
bonded mode on anyone.

**3.4.4 Acceptor frames an honest sender.** Manufacturing a
second PEC requires a second valid signature under `sk` over
a different recipient commitment with the committed `R` —
forgery under §7 A3. Replaying the *same* PEC extracts
nothing (identical equations). The deterministic-nonce MUST
of §3.2 is the sender-side half of this case: a wallet that
signs two *different* messages for one `J` under fresh
randomness has framed itself, which is why non-deterministic
PEC issuance is nonconforming rather than merely unwise.

**3.4.5 Griefing by non-release.** An acceptor who refuses
Path S co-signature after finality locks the sender's bond
until `H_bond` — worst-case delay §3.3's 24-block floor past
funding (estimate ~4 hours at target spacing), funds never at
risk. Under the component filter of §8.3 this is latency, not
loss, and it is the standard price of every 2-of-2-plus-timeout
escrow shape on Bitcoin, the `mastercoin-escrow` flows
included.

**3.4.6 Double-spend without a second PEC.** A sender can
create the rival *transfer record* without endorsing it (the
registry never required PECs; they are handover objects). If
the unendorsed rival governs, victim 1's note is `ORPHANED`
and they hold only one PEC. This is the construction's
sharpest edge, so it is stated as a bound, not discovered
later: **the bond covers equivocation between two bonded
handovers, and equivocation against an unbonded second
recipient is covered only if that recipient's record or PEC
surfaces.** Two mitigations narrow it in practice, and
neither is a proof: the winning rival's recipient has every
incentive to publish their PEC if they took one (it is their
own insurance until *their* note finalises, and publishing
costs them nothing stateful); and a sender who plans
equivocation must find a second victim willing to accept
unbonded-provisional, which §6.1's wallet rendering makes a
visible, discounted class — the attack's market shrinks as
bonded acceptance becomes the rendered default. The residue
is carried into §7.3 R-iv rather than argued away.

### 3.5 Coverage boundary — what the bond does not do

1. **No-fault reorg and fee delay:** not covered, by design.
   The note is delayed, not destroyed (`REBATCHABLE`); value
   the acceptor gave against *time* (perishable goods, a
   released shipment) is a credit judgement no collateral
   keyed to a *fault* can price. §6.2's ladder prices time
   with a discount, not the bond with a slash.
2. **Predecessor-exit backing tail (ROUND-1 §1.2, fourth
   cause):** not covered. The exiter is a previous holder
   exercising a vault path; their act is authenticated and
   public (SPEC §1.3.4) but is not a double endorsement under
   `sk`, and no nonce arithmetic connects a Bitcoin exit
   signature (BIP-340/RFC6979, message-bound nonces) to a
   PEC. The remedy remains rotation per note (SPEC §9.4
   lineage; ROUND-1 §1.4 prices it at ~198 vB, estimate).
   Wallets MUST NOT let a `BONDED` rendering bleed into the
   backing axis of SPEC §2.2: a bonded provisional note in
   `ROTATION-PENDING` carries both facts separately.
3. **Faults surfacing after `H_bond`:** not covered. In the
   hash tier, batch bytes suppressed past `DA_WAIT_BLOCKS`
   and past any finite bond life can re-govern an epoch and
   demote a long-judged-final note (ROUND-1 §1.4). Triggering
   it needs near-total data suppression against the victim
   for the whole period (SPEC §1.5.4), and the full on-chain
   tier removes the mechanism — but under the hash tier with
   a finite bond, the tail beyond `H_bond` is unbonded. §7.3
   R-iii.
4. **Value beyond the denomination:** not covered. Consequential
   loss (goods worth more than `D`, a failed on-sale) is the
   acceptor's; the bond restores the note's face value in
   BTC, which is all any in-protocol instrument can know.

### 3.6 Killed: parser-adjudicated in-layer bond notes

The obvious rival construction — sender locks a second
*note* in-layer as collateral, and a new batch record type
(`SlashClaim`) lets the parser transfer it to a victim who
includes both conflicting records as a fraud proof — was
worked and is **killed** for this round, on three grounds.
First, binding a specific collateral note to a specific spend
publishes exactly the linkage the shielded layer exists to
hide (collateral note ↔ spent nullifier in public batch
data), a worse and *unconditional* R2 cost than §3's pairwise,
opt-in disclosure. Second, it makes the parser (every parser)
an adjudicator of credit disputes — new record type, new
validity surface, new dust/griefing cases (claims against
honest senders whose records were re-batched) — inside the
consensus-adjacent layer this repository holds to the highest
bar (`AGENTS.md` ground rule 1), to solve a problem the
wallet layer solves without touching batch validity at all.
Third, it still does not cover §3.4.6 unless PEC-less rivals
count, and if bare double-records count, any third party can
manufacture claim traffic from public rival candidates. It is
recorded here so a future proposal answers all three grounds
or picks a different fight.

---

## 4. Item 3 — Anchor inclusion acceleration: KEPT, bounded

### 4.1 Decompose the window before shrinking it

SPEC §2.6's latency table, decomposed into independently
attackable terms (blocks; SPEC §0.3 liveness assumed and
relaxed in §4.4):

| Term | Standing worst (SPEC §2.6) | Nature | Attack (§) |
|---|---:|---|---|
| Cadence wait for a seal | 6 (`T_BATCH_BLOCKS`) | Publisher policy | Self-assembly on demand (§4.2a) |
| Anchor inclusion | 1 (fee-adequate) | Bitcoin fee market | Anyone-re-anchor + feerate choice (§4.2b) |
| Depth to `FINALITY_MIN_DEPTH` | 5 further blocks (6 incl. anchor) | Genesis parameter | Not attackable inside an epoch (§4.3) |
| DA expiry on a rival candidate | 12 (`DA_WAIT_BLOCKS`), worst rows only | Data availability | Bytes-at-seal duty (§4.2c); full tier (R4) |
| Observation slack | 1 | Book-keeping | None needed; it is not a wait |

The Round-1 "6–25 blocks" is the sum of the last column's
survivors under different rows. Assembled: self-finalised
typical 6, standing worst 13, standing worst with DA expiry
25. The honest *floor* follows once each attackable term is
priced to zero: **next-block inclusion plus depth — 6 blocks
at SPEC defaults** — and §4.3 explains why no assembly
cleverness goes below the depth term.

### 4.2 The acceleration package

**(a) Cadence term → 0, at batch-of-one prices.** SPEC §2.4
already permits any holder to assemble and anchor a batch
containing their own record. What round 2 adds is making that
the *priced default path for urgency* in wallet conformance
rather than an escalation after missed cadence: a wallet
offering bonded-provisional for instant acceptance SHOULD
self-anchor (or pay an assembler to) in the same block-window
as the handover, because the bond's lifetime and the
acceptor's exposure both date from the anchor. Price: one
whole `MSC2` anchor (~170 vB, SPEC §6.1 estimate: 340 /
3,400 / 51,000 sats at 2 / 20 / 300 sat/vB) instead of an
amortised share (~5 / ~53 / ~797 sats at batch 64, SPEC §4
ladder rung 1 pricing per its §6.2, estimate). The cadence term is therefore not a
constant of nature; it is a 335-to-50,000-sat purchase
(estimate, feerate-dependent) that the impatient already
could make, now assigned to the party whose urgency creates
it — the sender requesting instant acceptance, §3.3's
principle applied to fees. Privacy price of batch-of-one is
SPEC §5.3's existing disclosure, unchanged by this document.

**(b) Inclusion term → next block, anyone-can-fund by
re-anchoring.** SPEC §1.4.1 fixes the honest limit: only the
anchor's funder can RBF it, and a third party cannot CPFP a
foreign anchor because they control none of its outputs.
Round 2 does not pretend otherwise. The permissionless remedy
that *does* exist is duplicate anchoring of the identical
`batch_hash` (SPEC §2.3 step 5, §3.2): the sealed batch is
publisher-independent, so any holder of the bytes can anchor
the same hash at their own feerate in a competing transaction,
and parsers treat the second confirmed anchor of an already
anchored `batch_hash` as a non-event (SPEC §1.4.1). The
inclusion contest is therefore open to every interested
party — sender, acceptor, any batch participant, any
assembler who wants the epoch to land — and the winner's
transaction decides `h_a` while losers burn one anchor fee.
Assembler competition on inclusion time is exactly this
contest with standing participants, and its equilibrium is
next-block inclusion whenever at least one interested party
values it above the prevailing feerate, which — for a batch
of up to 64 transfers sharing one anchor — needs only one
urgent participant in 64, or one acceptor with a §3 bond
clock running. Wasted duplicate fees are the cost curve's
other side: expected waste rises with the number of racing
funders, bounded in practice by checking governing state
before re-anchoring (SPEC §2.4's race note) and by a wallet
escalation policy (re-anchor only after the standing anchor
has missed `k` blocks, `k` a policy constant, 2 suggested).

*Killed inside (b): anyone-can-CPFP anchor outputs.* A
dedicated ephemeral-anchor output (pay-to-anchor / TRUC-style
fee-bumping by strangers) would remove the duplicate-fee
waste, but those are relay-policy features of Bitcoin Core
28-era `mainline`, and this pool deploys on this repository's
Core 24.1 line (`AGENTS.md`: `main` is Core 24.1; the 32.1
port is a separate branch). Specifying a non-relayable
output on the 24.1 line to save an occasional 170-vB fee
fails the buildable bar. Revisit if the pool's deployment
base moves; nothing in SPEC's anchor format prevents adding
the output later, because anchor validity constrains only
the `MSC2` output's presence (SPEC §1.4.1).

**(c) DA term → 0 in the honest case, by moving the bytes
duty to seal time.** SPEC §2.3 step 5 has a publisher release
sealed bytes widely only after its anchor has been
unconfirmed for 6 blocks. That delay serves no one: batch
bytes are public objects the moment they are anchored
(anyone must be able to fetch them to judge finality, SPEC
§1.5.4), and withholding them pre-confirmation only enlarges
the window in which an earlier candidate can be
unevaluated-and-unexpired for someone else. Amended duty
(§9): a conforming publisher MUST serve the sealed batch
bytes to its mirrors **at seal time**, before or with anchor
broadcast, and a self-assembling party under (a) is their
own first mirror by possession. The DA-expiry term then
survives only for genuinely suppressed rival candidates —
an adversarial case already priced in ROUND-1 §1.4 — and the
honest worst row collapses from 25 toward the no-rival rows.

### 4.3 Killed: sub-epoch anchoring as a depth lever

Anchoring several epochs inside one Bitcoin block, or
sealing more often than the per-block cadence opportunity
(SPEC §2.3), was worked as a window shrinker and is killed
*in that role*: finality depth counts blocks above the
anchor, so packing epochs denser below the tip does not make
any note final sooner; it only starts more depth clocks in
the same block. It survives in its correct role — throughput
under load and the no-chaining boundary — and under V4b it
actually drops out of the latency story for recipients
entirely, because spendability is gated on ancestor depth,
not epoch count. The one true depth lever remains the
genesis value of `FINALITY_MIN_DEPTH` itself (SPEC §6.4's
trade table: latency down, reorg exposure up, on the record).
Per-denomination or per-value depth choices are wallet
*acceptance* policy and belong to §6.2's ladder; they change
when a user acts as if final, never when a parser may say
final, and this document keeps that wall exactly where SPEC
§2.5 put it.

### 4.4 The floor, restated with its price list

| Path | Blocks to `FINAL-IN-LAYER` (SPEC defaults) | Who pays, what (estimates) |
|---|---:|---|
| Standing, behaving publishers, no rival | ≤ 13 worst, ~7 prompt-fill | Amortised anchor share (~5–797 sats by feerate band) |
| Urgent: self-anchor + next-block feerate | 6 | One anchor, 340 / 3,400 / 51,000 sats at 2 / 20 / 300 sat/vB (~170 vB) |
| Urgent + bonded instant acceptance (§3) | Acceptance at handover; `FINAL-IN-LAYER` still 6 | Above + bond capital ≈ `D` sats locked ~24-block floor (§3.3), returned on release |
| Adversarial: suppressed rival, hash tier | ≤ 25 standing / ≤ 18 self (SPEC §2.6 stands) | As above; the 12-block DA term is adversary-priced (near-total suppression, SPEC §1.5.4), full-tier closure is R4 |

Fee-market reality (SPEC §0.3's boundary): every "+1
inclusion" assumes a feerate the next block accepts. In a fee
spike the inclusion term stretches for anchors exactly as it
does for rotations and exits, and the affected party's remedy
is a feerate, not a protocol wait (SPEC §6.3). The floor
claim is therefore conditional in the usual Bitcoin way: **6
blocks after a next-block inclusion the buyer chose to fund**,
and §7 A1 carries the assumption by name.

---

## 5. Item 4 — Cascade semantics: KEPT, formalised

### 5.1 The five state-bearing objects, and the induction

Everything a provisional note could contaminate lives in one
of five objects. The claim of this section is that under V4b
(§2) plus SPEC as written, a provisional unwind touches
exactly one of them (the acceptor's own wallet rendering) and
can never touch the other four — at any depth of off-registry
handing-on, because after §2 that handing-on no longer writes
to any of them.

| # | Object | Written by | Can a provisional unwind corrupt it? |
|---|---|---|---|
| O1 | Governing state `S_e` (note trees, nullifier set, bindings; SPEC §1.2.2) | Governing batches only, replayed under V1–V10 + V4b | **No (§2.3).** Losing candidates append nothing; notes they would have created have no indices, hence no rings, hence no descendants in `S` |
| O2 | Vault UTXOs and their scripts (FE §9.3 leaves) | Bitcoin transactions spending/creating vaults | **No.** No registry object appears in any vault script (SPEC §1.1 clause U2); note-layer events neither spend nor encumber vaults |
| O3 | The `deficit` counter per denomination (SPEC §1.2.2, clause V10) | Exactly one event class: authenticated exit of an already-spent genesis note (predecessor-exit race) | **No.** A provisional orphan raises no import, flips no binding, and V10 forbids `deficit` movement by any transfer record, governing or not |
| O4 | Holder-only exit path (FE §9.3 path 2; SPEC §4.3 proof) | Holder key + `CLTV_T` on the vault outpoint | **No.** SPEC §4.3's input enumeration is unchanged by §§2–4 of this document: neither V4b, nor a PEC, nor a bond output adds any input to, or precondition on, the exit's five inputs |
| O5 | Wallet-local note rendering (SPEC §2.2 axes) | Parser judgements at the wallet's height | **Yes — by design.** `INCLUDED-PROVISIONAL → ORPHANED` demotion without user refresh is the *disclosure mechanism*, and it is the unwind's only footprint |

*Induction over handover depth (the arbitrary-depth clause).*
Define an off-registry handover chain as openings passed
party to party between a note's creation and its maturity,
with no registry spend in between — the only chain §2 leaves
standing. Base: the first acceptor's exposure is §3.1's
credit position, confined to O5 and to whatever external
value they gave. Step: acceptor *n* passing the same opening
to acceptor *n+1* transmits bytes and (optionally) a fresh
PEC/bond from *n* as the new sender of the handover; no step
submits a registry record (none can govern, by V4b, until
the note matures, at which point the chain has ended and
exactly one spend of the matured note is possible under the
ordinary nullifier rule). Therefore for every *n*, objects
O1–O4 are invariant along the chain, and the loss set of an
unwind at depth *n* is exactly the set of acceptors in this
chain who gave value against the opening — each of whom chose
provisional exposure individually, with §6.1's inherited
depth number in front of them. No party outside the chain,
and in particular no holder of any other note, in any
denomination, is reachable by the loss: nullifiers are
per-note, there is no shared balance to claw into (ROUND-1
§1.2), and V10's accounting is per-denomination with `deficit`
forcible only by O2-level exit events. ∎ (Design-level, same
grading as §2.3.)

One subtlety belongs in the open: onward handing-on of an
*opening* means two parties may briefly hold spend authority
for the same immature note (the passer retains the bytes
they sent). Under §2 that duplicated authority is inert
until maturity — neither copy can govern a spend before the
mature prefix covers the note — and at maturity the ordinary
race for one governing spend decides, with the loser's
exactly-one-hop exposure being §3's bonded case if they took
a PEC from their passer (the passer's second life of the
opening is a second handover of the same note and is
endorsable/bondable on the same terms, with `J` now the tag
of the *eventual* spend that holding the opening enables — see
the `provisional_depth` inheritance rule in §6.1 for how
wallets keep the count honest). Round 1's multi-hop cascade
through *registry* epochs is not merely shortened by this
analysis; it has no instance left to shorten.

### 5.2 What unwinds, terminal list under the construction

For completeness against ROUND-1 §1.2's four causes, restated
under §§2–4 (each cause's bearer named, per the tasking):

| Cause | What unwinds | Bearer | Construction's answer |
|---|---|---|---|
| Rival governing batch (sender double-spend) | Losing acceptor's provisional credit position only (O5); no governing descendant exists | Losing acceptor — restored to face value if bonded (§3), unrecovered if they accepted unbonded by choice | V4b (no cascade) + bond (fault-priced) |
| Bitcoin reorg | Judgement heights below the reorg point; records `REBATCHABLE` unless a rival wins the new chain, reducing to row 1 | No one loses value; all provisional parties lose time | Re-anchoring (§4.2b); depth term is the reorg insurance itself |
| Late-arriving bytes (hash tier) | Judged-final notes on the re-governed suffix, and any by-then-matured spends of them — a post-finality demotion | Holders on the suffix; bond covers it only within `H_bond` (§3.5.3) | Adversary priced (near-total suppression, SPEC §1.5.4); bytes-at-seal (§4.2c) shrinks honest cases to zero; full tier closes (R4, not this document) |
| Predecessor exit after anchor | The note's backing, not its in-layer standing; `deficit` +1 on import (O3, by its one legal cause) | Current holder (disclosed `ROTATION-PENDING` exposure from the moment of receipt) | Rotation, not a finality mechanism (SPEC §2.1 two-axis separation); untouched by §§2–4 and not R1's to claim |

**Exits-final-only, restated as the invariant the tasking
asks to prove:** no provisional object — candidate batch,
opening handover at any depth, PEC, bond output — appears in
the input list of the holder-only exit (O4 row, SPEC §4.3),
no provisional event moves `deficit` (O3 row, clause V10),
and no provisional note can be spent in governing state
(O1 row, clause V4b). The provisional layer and the exit
path share no state-bearing object. That is the contamination
proof, and its only assumptions are SPEC's own (§7).

---

## 6. Item 5 — Depth-priced policy: KEPT as policy, KILLED as protocol pricing

### 6.1 `provisional_depth` re-founded on the handover chain

Round 1 computed `provisional_depth` from registry hops
(ROUND-1 §1.3 item 2, recipient-verifiable against anchor
heights in the lineage). Under V4b registry hops before
finality do not exist, so the counter's domain moves to the
§5.1 handover chain: `provisional_depth` is the number of
off-registry handovers the opening has survived since the
note's creating batch anchored, where each handover is
evidenced by that hop's PEC (§3) or, for unbonded hops, by
the passer's signed handover statement carried in the opening
package (SPEC §7.5 already moves holder-to-holder artefacts).
Verifiability degrades honestly in the unbonded case — a
passer can understate the count by dropping predecessor
statements — so conformance splits by class:

- **Bonded hops** are countable and non-forgeable: each PEC
  names the recipient commitment it enabled, and a wallet
  recomputes the chain of commitments back to the anchored
  transfer. An understated count on a bonded chain is a
  verification failure, rendered as unbonded.
- **Unbonded hops** carry a *claimed* depth, and a conforming
  wallet MUST render claimed depth as a lower bound with the
  weakest-link display Round 1 specified (minimum anchor
  depth over the provisional suffix, `ORPHANED`-means-never-
  existed vocabulary, never "unconfirmed"). Unknown true
  depth is itself the disclosure.

Display states extend SPEC §2.2's note axis by annotation,
never by new finality words: `INCLUDED-PROVISIONAL · BONDED`
(§3 checks (i)–(iii) pass, bond ≥ §3.3 minimum),
`INCLUDED-PROVISIONAL · UNBONDED`, `LOCAL-ONLY · BONDED /
UNBONDED` likewise. `BONDED` annotates a credit position; it
MUST NOT share colour, iconography, or vocabulary with
`FINAL-IN-LAYER`, and MUST NOT appear on the backing axis.

### 6.2 The ladder: how depth becomes a price between two parties

With finality free (wait 6 blocks, §4.4) as the outside
option, every provisional acceptance is a purchase of time,
and the ladder prices it in the only two currencies the
parties have — collateral lock-up and price discount. This
section is wallet/market policy (SHOULD-level), deliberately
not validity, because credit terms between consenting
parties are not a parser's business:

| `provisional_depth` | Bonded? | Shipping-default wallet posture (policy) | Price guidance between the parties (market, non-normative) |
|---:|---|---|---|
| 0 (note `FINAL-IN-LAYER`) | n/a | Accept at face; spendable when V4b ring covers it | Face value `D` |
| 1 | Yes, ≥ §3.3 minimum | Accept for instant settlement up to user-set denomination cap (ROUND-1 §1.3 item 3's per-denomination toggle survives here) | Face, or face minus a time discount for the residual no-fault-delay risk (§3.5.1) and bond-release cooperation; sender bears bond capital cost |
| 1 | No | Accept only below the user-set auto-accept threshold; manual override with `ORPHANED` warning above it | Discount to expected value under the acceptor's own equivocation prior for this counterparty/context — reputation inputs belong to the wallet (`mastercoin-escrow` WoT surface exists for exactly this class of judgement), never to the parser |
| ≥ 2 | Each hop bonded, chain verifies (§6.1) | Treat as depth-1 bonded with every intermediate bond still live (unexpired `H_bond`, unspent); any lapsed link degrades the whole chain to unbonded | Discount compounds per hop for delay risk (each passer's §3.4.5 griefing window is additive in the worst case) |
| ≥ 2 | Any hop unbonded or count merely claimed | Default refuse; manual override only, smallest denomination only (suggested default [ratify]) | Steep discount or refusal — the acceptor is underwriting strangers' strangers |

The economic point the table encodes: collateral *quantity*
never needs to grow with depth (one live full-denomination
bond per hop restores face value to that hop's acceptor; the
immediate passer is the insurer of everything upstream,
because they chose to pass it on), while the *price of time*
does grow with depth because no-fault delay and release
friction accumulate. A market that wants penalty multiples,
escrow-agent intermediation (the `mastercoin-escrow` 2-of-3
flows compose with handovers unchanged), or standing bonded
liquidity desks for point-of-sale can build all of it on
§3.2's objects without asking the protocol for anything.

### 6.3 Why this pricing is not a protocol toll (the FinCEN boundary, argued)

The standing boundary, as the tasking restates it: no fee
charged *by the protocol* for a privacy service. Three money
movements appear in §§3–4 and each is classified against
that boundary on its facts, not by label:

1. **Anchor fees** are Bitcoin transaction fees paid to
   anonymous miners for block space — a commodity inclusion
   market that already exists and that SPEC §6.2/§3.2
   analyses as permissionless labour. §4 changes who may pay
   them and when, never to whom or for what.
2. **The §3 bond** is the sender's own BTC, locked by the
   sender's own script, returnable to the sender, forfeit
   only to the specific counterparty the sender wronged, by
   arithmetic the sender opted into. No protocol account,
   operator, pool, or developer receives, holds, routes, or
   sets the amount of any satoshi in it. Collateral between
   two parties to their own transaction is the opposite of a
   service fee: there is no service provider in the loop to
   charge one.
3. **§6.2 discounts** are price terms inside the parties'
   own exchange (goods price, BTC amount, note count) —
   economically identical to a merchant discounting a cheque
   or charging for card float. The protocol specifies no
   rate, takes no cut, and cannot observe the term.

What *would* cross the boundary, and is therefore killed as
protocol pricing in this section's title: a genesis-set
per-depth charge, a registry-collected provisional fee, a
publisher toll scaled to privacy features, or bond forfeits
routed anywhere but the wronged counterparty. None is
proposed; the distinction this document depends on is
*protocol-as-party* versus *protocol-as-venue*, and every
mechanism above keeps the protocol as venue.

---

## 7. The residue theorem — exactly what is forced, and what was slack

The maintainer's alternative deliverable was a proof-grade
inherence statement. This section supplies its core anyway,
for two reasons: the construction's boundary is only honest
if the forced part is named with the same rigour, and if QA
or the maintainer declines any piece of §§2–4 (notably the
feature removal in §2.5), this section is the pre-stated
fallback that says what then remains — no third round needed
to discover it.

### 7.1 Assumptions (each named, each already load-bearing in SPEC)

- **A1 Bitcoin ordering and depth-finality.** Stock Bitcoin
  as deployed on this repository's Core 24.1 line provides
  the only common ordering; a record's position in it is
  trustworthy to the standard honest-majority depth
  convention, parameterised here by `FINALITY_MIN_DEPTH`
  (SPEC §0.3). Reorgs deeper than the parameter break A1 for
  every construction in this document and in SPEC alike.
- **A2 Scenario A registry shape.** Ordering is performed by
  anyone and verified by everyone over ordinary Bitcoin
  transactions (ORDERING verdict NON-CUSTODIAL); the registry
  holds no keys and no funds; validity is the SPEC §1.5.1
  clause set as amended by §9. No trusted or bonded orderer,
  no miner cooperation beyond ordinary inclusion, no new
  Bitcoin opcode or relay feature beyond the 24.1 line.
- **A3 Standard cryptography.** Discrete log on secp256k1,
  second-preimage resistance of SHA-256 as used, and the M2
  proof systems' soundness (Triptych linkability, Bulletproof
  ranges, surjection) as audited separately — this document
  inherits, and does not re-litigate, the shielded
  foundation's own review state.
- **A4 No side channel of trust.** The two recipients in the
  symmetry argument share no communication, introducer,
  watchtower, legal identity, or out-of-band ordering service
  except the Bitcoin chain and the public batch/mirror
  surface. (§3's bond is *inside* A4: it is a script between
  the two parties and the chain, with no third party's
  judgement anywhere.)

### 7.2 Theorem (forced residue of pre-confirmation acceptance)

> Under A1–A4, there is no acceptance predicate computable
> by a recipient from sender-supplied data, chain data below
> `FINALITY_MIN_DEPTH`, local state, and local proof
> verification that (i) accepts an honest sole spend as
> *final* in the QUORUM §3.5 sense — at acceptance time, no
> execution also finally accepts the same note value
> elsewhere — and (ii) never accepts as final one of two
> competing spends of one nullifier issued to isolated
> recipients.

*Proof sketch* (ORDERING §1 / QUORUM §3.5, restated tightly).
Fix any such predicate `P`. A cheating sender constructs two
valid transfer records spending one note to recipients R1 and
R2 and presents each with a complete, honest-looking view:
identical chain data below depth (both candidate anchors, if
present, are below `FINALITY_MIN_DEPTH` or one is not yet
presented to the other recipient's fetch surface), identical
proof forms, identical local verification results — the views
are symmetric under swapping the labels R1 ↔ R2, because
everything `P` may inspect is either public-and-shared or
sender-supplied-and-duplicable, and by A2/A4 there is no
other common record for the two evaluations to consult before
a Bitcoin-ordered batch confirms. If `P` accepts R1's view as
final it accepts R2's identical view as final, violating
(ii); if it rejects both as non-final it violates (i) for the
honest sole spender whose view is indistinguishable from
R1's. So `P` does not exist. The quantifier discharge is the
whole content: the impossibility is about *finality*, a
universally-quantified claim over executions. ∎

**What the theorem does not forbid** — and this separation is
where round 1's survey conclusion blurred into slack. It
does not forbid *acceptance* before confirmation; it forbids
*calling acceptance final truthfully*. Acceptance as a
collateralised credit position (§3), acceptance at a
discount (§6), acceptance with the downside confined by
validity so it cannot propagate (§2), and shrinking every
non-depth component of the wait (§4) are all outside the
theorem's scope because none asserts exclusivity over
executions. A design that respects the theorem can still
engineer the loss, the price, the propagation, and the wait
to their floors; that engineering is §§2–6.

### 7.3 The residue, itemised — and the Round-1 bounds audited against it

| Residue | Forced by | Size at SPEC defaults | Round-1 bound for the same thing | Slack verdict |
|---|---|---:|---|---|
| R-i No truthful finality before a governing anchor at depth `FINALITY_MIN_DEPTH` | §7.2 theorem + A1 | 6 blocks after inclusion | 6 (floor of 6–25) | **Exact.** Round 1's floor was the residue |
| R-ii Loss propagation to uninvolved third parties | Nothing — removable | 0 hops (V4b, §2.3) | 0 for default wallets only; "single-digit hops" realistic cascade otherwise (ROUND-1 §1.2) | **Slack, recovered.** Policy containment was standing in for a one-line validity clause |
| R-iii Hash-tier late-bytes demotion after judged finality | A2 hash tier (bytes off-chain) + finite patience `DA_WAIT_BLOCKS` | Unbounded in principle, adversary-priced at near-total suppression (SPEC §1.5.4); bond-blind beyond `H_bond` | Same, priced in ROUND-1 §1.4 | **Exact, and tier-bound.** Only the full data tier (R4) or `DA_WAIT → ∞` (finality never) removes it; naming it R1's residue without the tier qualifier was round 1's one overclaim in the other direction |
| R-iv Equivocation loss to a bonded acceptor whose rival PEC never surfaces (§3.4.6) | A4 (no third party may compel publication) + Script's inability to verify batch facts (A2) | Bounded by one denomination face per affected acceptor; market-narrowed (§3.4.6), not zero | Full face loss on *every* provisional acceptance, unpriced | **Mostly slack, recovered;** the irreducible kernel is "Script cannot adjudicate off-chain facts without the fault producing its own authority," and §3 exploits the one fault that does |
| R-v Time cost of no-fault delay (reorg, fee spike) | A1 fee-market liveness | Variable; remedy is a feerate (§4.4) | Folded into 6–25 | **Slack of presentation:** a Bitcoin-wide condition was tabled inside a pool-specific drawback; §4 evicts it to A1 where it belongs |

If the construction stands, the maintainer is being asked to
accept *only* R-i, R-iii (pending his separate R4 tier
ruling), and the kernel of R-iv — each theorem- or
assumption-shaped above — instead of round 1's undifferentiated
INHERENT. If V4b is declined at genesis (§2.5), R-ii reverts
to round 1's policy bound and §7.2 plus R-i/R-iii/R-iv/R-v
constitute the proof-grade INHERENT residue for that
configuration, with §5.2's table degrading exactly one row
(rival-batch cascade returns to hop-counted, wallet-contained
form). No other section's argument depends on the choice.

---

## 8. Constraint compliance, with the prices named

### 8.1 Privacy surface touched by V4b (R2 territory — disclosed, not traded)

V4b restricts every ring to the mature prefix. An observer of
batch data learns exactly one new predicate about the spent
note: *it was appended at least `FINALITY_MIN_DEPTH`
anchor-blocks before this spend's anchor*. They learn this
only about ring members jointly (the rule binds all of them,
so the predicate is true of every decoy by construction and
identifies the real member no further than the ring itself
does). The anonymity cost is a smaller decoy universe at the
recency edge: at SPEC's `BATCH_TARGET` = 64 and one batch per
block, up to ~64 × 5 = ~320 of the freshest notes per active
denomination are temporarily ineligible as decoys (estimate
from genesis constants `BATCH_TARGET` = 64 (SPEC §1.2.1),
`FINALITY_MIN_DEPTH` = 6; exact count = notes appended by
batches with `h_a − g + 1 < 6` at spend time). Against a pool
with `N(d)` mature notes in the denomination, the ring's
candidate set shrinks from `N(d) + fresh` to `N(d)` — a
relative loss that matters only in a young or thin pool,
where ROUND-1 §4.3's conditioned candidate sets (range
1-to-64, ruling item R2) are already small and already
disclosed. V4b creates no new linkage between any two notes,
no new timing channel beyond the anchor heights batch data
already publishes, and no change to exit-time leakage. R2's
ruling is neither needed nor prejudged by §2; a deployment
in R2-minimal posture may note that V4b's cohort effect and
R2's per-epoch cohort visibility are the same public fact
(epoch timing) seen from two sides, not two facts.

### 8.2 Privacy surface touched by §3 bonds (opt-in, pairwise, priced)

Bonded mode is the one place this document spends privacy,
and it spends it in the open:

1. **Toward the counterparty (always, in bonded mode).** The
   §3.4.3 binding proof reveals `P_note` to the acceptor, who
   can locate it in the public note list: the acceptor learns
   which ring member the sender spent. The opening package
   already reveals the vault lineage holder-to-holder (SPEC
   §7.5), so bonded mode worsens counterparty privacy by the
   ring-index fact, not by a new category — but it is a real
   worsening and wallets MUST name it in the bonded-acceptance
   prompt ("the sender's spent note is identified to you; yours
   will be to them when you pass it on bonded").
2. **Toward chain observers (at funding).** The bond funding
   transaction publishes its input wallet, amount
   (≥ `D` sats — denomination-coarse by the pool's table, but
   still an amount), timing (correlated with the handover it
   insures), and a P2WSH output hash. Fresh `P_acc` and the
   hashed script keep `P_note` off-chain until spend; the
   funding-wallet linkage is the standing cost of spending
   BTC at all, here paid by the sender per bonded handover.
   Mitigations available without protocol help: funding bonds
   ahead of need in denomination-standard amounts (decoupling
   timing), and ordinary wallet coin hygiene. Neither is
   specified as conformance because neither is verifiable.
3. **Toward everyone (only on proven fault).** Publishing the
   rival PEC pair to extract `sk` publicly links `P_note ↔ J`
   (anyone can check the two signatures). This disclosure
   falls on a sender who double-endorsed, is the deterrent's
   visible half, and cannot be triggered against an honest
   sender (§3.4.4). It is the one case where R1's construction
   adds linkability beyond exit-time leakage — conditioned
   on the linked party's own provable fault, disclosed here
   for R2's ledger rather than netted against it silently.

No privacy is spent by participants who never enter bonded
mode: their transfers, rings (subject to §8.1's uniform
cohort predicate), handovers, and exits are byte-for-byte the
SPEC behaviours R2 already adjudicates.

### 8.3 Compromise filter, per component introduced or amended

Per the standing filter ("funds lost" rejects the component):

| Component | Worst act under compromise | Funds lost? |
|---|---|---|
| Parser with V4b bug (accepts immature ring) | Locally governs a batch other parsers reject — user sees `UNKNOWN-STATE`/fork from honest parsers; no vault, exit, or bond input affected (§5 O2/O4) | No — state disagreement, resolvable by re-derivation; honest-majority parser divergence is the pre-existing SPEC risk class, not enlarged (V4b is deterministic from data every parser already needs) |
| Wallet PEC nonce misuse (fresh-randomness re-signing, §3.4.4) | Own bond extractable by own counterparty | **Yes — self-inflicted, implementation class.** Mitigated only by the §3.2 conformance MUST and §9 vectors T22/T23; recorded here as the construction's sharpest implementation requirement, not minimised |
| Bond acceptor (malicious) | Refuses early release (§3.4.5); attempts theft and fails under A3 | No — latency to `H_bond` only |
| Bond sender (malicious) | Double-endorses → loses bond (§3.4.1); double-spends unbonded rival → §3.4.6 kernel | No honest party's *bonded* funds lost; unbonded acceptance loss is the disclosed credit risk §6 prices |
| Mirror carrying PECs (compromised) | Withholds a rival PEC (delays a sweep toward the §3.4.6 kernel) or serves forged PEC bytes (signature check rejects) | No direct loss; withholding is the pre-existing mirror failure mode (SPEC §1.5.4) applied to one more self-verifying object |
| Racing re-anchor funder (§4.2b) | Burns own fee on a duplicate anchor | Own fee only, by construction |

Nothing introduced holds a key it did not generate for
itself, and no component's compromise reaches another
party's vault, note, or bond. The single "funds lost: yes"
row is a wallet implementation bug destroying its own user's
bond under a rule this document states as normative — the
same severity class as nonce misuse in ordinary Bitcoin
signing, carried by every wallet in the ecosystem; §9 makes
it a gating conformance vector rather than a hope.

---

## 9. Implementation consequences (delta to SPEC, build order)

Nothing here is a consensus change on `main`: the registry is
a parser-level construction over ordinary Bitcoin
transactions, specified for a feature branch behind the
standing activation discipline, and the Rust-first, `std`-only
rule applies to every artefact below (`AGENTS.md` ground
rule 4).

**Textual deltas to `REGISTRY-SPEC.md` if accepted** (each is
a maintainer-visible edit, listed so the PR that adopts this
addendum can be checked line by line):

1. §1.5.1 gains clause V4b exactly as §2.2 states it; replay
   step P3 (§1.5.2) checks V4b alongside V4 freshness.
2. §2.1's "spendable onward in-layer from epoch `e+1`" becomes
   "spendable onward in-layer once a ring naming it satisfies
   V4b at the spending batch's `h_a`"; §2.2 gains the
   `BONDED / UNBONDED` annotations of §6.1 as note-axis
   annotations (new words, no new finality claims); §2.3 step
   5's bytes-release duty moves to seal time (§4.2c).
3. §1.4.2's non-validity envelope metadata gains the
   fraud-notice carriage note of §3.2 (mirrors MAY carry fraud
   notices and, after one, rival PECs; uncontested PECs are
   private handover objects and are not envelope payloads;
   parsers MUST NOT consult any of it for validity — the
   anti-smuggling sentence of SPEC §1.4.2 applies verbatim).
4. No change to: batch format (§1.3), anchor format (§1.4),
   state roots (§1.2.4), fork-choice (§1.5.3), denominations,
   or any genesis constant. `FINALITY_MIN_DEPTH` and
   `DA_WAIT_BLOCKS` keep their values and their [ratify]
   status; this round needed neither changed, which is part
   of the answer to round 1's R1 second sentence.

**New wallet-layer artefacts (not parser, not consensus):**
PEC issuance/verification and the §3.4.3 binding proof
(shielded crate `secp256k1` arithmetic — any addition to the
mirrored module set obeys the byte-for-byte mirror discipline
of `contrib/mastercoin/tools/check_shielded_mirror.py`);
bond script construction and sweep/refund flows (escrow
crate multisig + CLTV shapes on `main`); `provisional_depth`
chain verification and ladder rendering (§6).

**Conformance vectors added (SPEC §8 T-series continues;
ROUND-1 §7 added T15–T17 — T15 is superseded as noted):**

- **T15′ (replaces ROUND-1 T15).** Rival-batch loss over a
  would-be 3-hop provisional chain: hop-2 and hop-3 batches
  are invalid under V4b at every parser (not merely refused
  by a default wallet); the one delivered handover reports
  `ORPHANED`; no governing state contains any derived note.
- **T18 Ring maturity boundary.** For each denomination, a
  transfer whose maximum `ring_indices` equals
  `mature_prefix_len(d, h_a) − 1` is valid and one equal to
  `mature_prefix_len(d, h_a)` invalidates its batch; boundary
  rechecked across a reorg that moves an ancestor anchor.
- **T19 Exit non-contamination.** With provisional fork
  traffic, handover chains of depth ≥ 3, and live bonds in
  flight, holder-only exit passes at every lifecycle point of
  ROUND-1 §2.2 and `deficit` moves only on an imported
  authenticated exit (§5 O3/O4 mechanised).
- **T20 Bond lifecycle, honest path.** Fund → handover with
  PEC + binding proof → `FINAL-IN-LAYER` → Path S cooperative
  release; and refusal variant → Path R refund exactly at
  `H_bond`, never before (CLTV boundary blocks both sides
  checked).
- **T21 Bond slash.** Two PECs, one `J`, two recipient
  commitments: independent implementations extract identical
  `sk`, sweep via Path S with (`sk`, `P_acc` secret) before
  `H_bond`; sender's Path R attempt before `H_bond` fails on
  regtest relay/mining.
- **T22 PEC idempotence (gating, §8.3).** Byte-identical PEC
  across re-issuance, re-batching, and wallet restore from
  seed for fixed (`sk`, `J`, recipient, denomination);
  verified nonce `R` matches the §3.2 derivation on published
  test scalars.
- **T23 Binding proof.** Honest proof verifies; proofs with
  mismatched (`P_note`, `J`) pairs, swapped generators, and
  replayed transcripts across pools all reject.
- **T24 Acceleration race.** Two funders anchor one
  `batch_hash`; exactly one `h_a` governs; the loser's anchor
  is a recorded non-event; bytes served at seal time make
  finality judgements of a fresh parser match the assembler's
  block-for-block with no DA-expiry term in the honest run.

Two-verdict posture is unchanged and applies with extra force
to §3.2's nonce rule: this document is written to be attacked
on T21/T22 by an independent lineage before any wallet ships
bonded mode enabled by default — and bonded mode itself
should ship opt-in regardless (§8.2.1's prompt is meaningless
pre-ticked).

## 10. Closing verdict

The maintainer asked for a construction or a proof. This
round delivers the construction — V4b's validity-grade zero
cascade (§2), the enforcer-free sender bond that prices the
one provable fault (§3), the window reduced to its depth term
at a stated price (§4), the contamination proof (§5), and the
peer-priced depth ladder (§6) — and states the proof-grade
residue anyway (§7), narrower than round 1 tabled it, so the
remaining acceptances are three named items (R-i, R-iii
under R4, R-iv kernel) instead of one undifferentiated
INHERENT. Nothing was accepted as a cost that engineering
reached; what engineering did not reach is a theorem with
assumptions, in §7.2, where the maintainer can attack the
assumptions instead of the survey.

R1 round 2: RESOLVED by construction

## References

- `SCENARIO-A-DRAWBACKS.md` (branch
  `muse/20261218-0040-306-scenario-a-drawbacks`,
  `7f0d5680bf`; draft PR #438) — the Round-1 pass this
  document amends for D1/R1 only: §1 (the rejected verdict),
  §6 (ruling items), §7 (vectors T15–T17).
- `REGISTRY-SPEC.md` (branch
  `muse/20261218-306-registry-spec`, `6bbfe9b4a9`) — the
  specification amended by §9: §1.2–§1.5 (state, batches,
  clauses V1–V10), §2 (finality, states, cadence,
  self-finalization), §4.3 (exit input enumeration), §6.1
  (anchor sizing ~170 vB and fee bands), §7.5 (opening
  packages and lineage).
- `ORDERING-CHALLENGE.md` (same branch, `00ac186b3b`; draft
  PR #421) — §1 lemma and §5.3 assumption-sensitivity, the
  basis of §7.2.
- `QUORUM-CHALLENGE.md` (same branch, `b060c007b7`) — §3.5
  finality definition and symmetry proof.
- `FORCE-EXIT.md` round 2 (draft PR #383, `743754a0ba`) —
  §9.3 vault paths, §9.4 rotation and intra-epoch exposure,
  §11.1/§11.3 disclosed-residue and claim boundary.
- On `main` at `cd64f26a4c`: `shielded_m2.rs` (M2 transfer,
  `ring_indices`, canonical linking tag `J = sk^-1 * U`,
  P4-F7) and `secp256k1.rs` in
  `rust/crates/mastercoin-shielded/src/`, mirrored in
  `contrib/mastercoin/poc-rs/src/` under
  `contrib/mastercoin/tools/check_shielded_mirror.py`;
  `mastercoin-escrow` crate (`flow.rs` pre-signed `nLockTime`
  refunds, `multisig.rs` BIP-67 2-of-3 and input-size
  estimation, `dlc.rs` adaptor-signature precedents) in
  `rust/crates/mastercoin-escrow/`.
- `AGENTS.md` at repository root — consensus-compatibility
  and Rust-first ground rules; Core 24.1 mainline statement
  (authority for §4.2's killed anyone-can-CPFP item).
