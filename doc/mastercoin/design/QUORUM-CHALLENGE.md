# Is the Quorum Load-Bearing? — Quorum-Assumption Challenge (#306)

**DESIGN EVALUATION — not built, not activated, not audited. This
document answers a challenge; it does not adopt, amend, or supersede
any part of the design it evaluates.**

**Status:** Evaluation of `FORCE-EXIT.md` rounds 1–2 (§1–§12), written
17 Dec 2026 at the maintainer's direction ("Maybe we're falsely
assuming a quorum is the answer"). Base: `design/306-force-exit-complete`
(PR #383 lineage), HEAD at evaluation time
`743754a0ba38d2375623b32e582f0aff1d38f821` ("docs: #306 round 2 —
active-malice hardening + BitVM claim-track evaluation");
`doc/mastercoin/design/FORCE-EXIT.md` confirmed present at that HEAD
(1,256 lines). Job branch: `muse/20261217-306-quorum-challenge`.
**Second-verdict corrections (18 Dec 2026):** narrowed to answer
DeepSeek's independent second verdict (`306-SECOND-VERDICT.md`,
draft PR #445, findings F-Q1–F-Q3, F-A3, F-S1–F-S2). The MIXED
headline is unchanged; Q2b, Q6, §5.2 and §5.3 no longer claim
more than the exhibited objects support. Where a gap was closed
only downstream in `REGISTRY-SPEC.md` (draft PR #422), the exact
section is cited; where it remains open, this document says so.
Citation convention, because both documents number from §1:
§-citations are to `FORCE-EXIT.md` unless another file is named
— *except* references in the forms §3.0–§3.5, §5.1–§5.3, and any
§4.x or bare §1/§3/§4/§6 reference marked "below"/"above" or
"this evaluation", which are to this evaluation's own sections
(`FORCE-EXIT.md` has no §3.x or §5.x subsections; its §4.1–§4.3
candidate sections are always cited here with the filename).
Cost figures copied from that document or from `POC-MEASUREMENTS.md` /
`FEES.md` keep their measured/estimate labels; every new figure in §4
below is an estimate and is labelled as such.

**Question.** Round 2 (§9.3, §12) already removed operator custody:
direct-to-vault peg-in, a holder-mandatory cooperative path, no
operator-only spend path anywhere. What quorum functions *remain* in
that design, and for each one: is it necessary, or inherited from the
federation the pool started as? Should the base construction be
per-note holder vaults, with collective functions kept only where
provably needed?

**Standard (maintainer, 17 Dec 2026): "There has to be a mathematical
way."** Applied as the verdict test throughout: for each quorum
function, either *exhibit* the mathematical object that replaces it (a
script, a hash commitment, a parser rule, a proof) or *prove* no such
object exists under the assumptions stated in §1 below. "Committees
usually do this" is not a proof, and preference is not evidence. The
model is the §1 uniqueness analysis: it did not argue for its shape,
it showed the alternatives fail.

**Claim boundary.** Nothing in this evaluation strengthens any public
claim. The §11.3 boundary governs every statement here, including the
replacement constructions exhibited in §3 below: they are design exhibits
under stated assumptions, not implementations, and no sentence in
this document may be quoted as claiming a quorum-death exit, a
quorum-free pool, or a privacy guarantee beyond what §11.3 permits.
Sections 9–12 are evaluated, not redesigned: where this document
exhibits a replacement, adopting it remains a maintainer decision
(§6 below), exactly as §8 items 5–7 remain open.

---

## 1. Assumptions the proofs and exhibits are relative to

Every "replaceable" and every "no such object exists" below is
relative to this list. Change an assumption and the verdict for the
affected function must be re-derived; §5.3 names which assumption
each surviving function hangs on.

- **A-SCRIPT.** Bitcoin as it is (§2, requirement R): stock Script /
  Tapscript (BIP-340/341/342), BIP-65 CLTV and BIP-68/112 CSV
  available; no covenant or introspection primitive
  (BIP-118 `ANYPREVOUT`, BIP-119 `CHECKEMPLATEVERIFY`, BIP-345
  `OP_VAULT`, `OP_CAT`/`OP_CHECKSIGFROMSTACK`-class opcodes are all
  inactive on mainnet — §9.2 Fact 2, §10.4).
- **A-BTC.** Mastercoin consensus cannot move real BTC (§2; §11
  residue R-A4). A Mastercoin parser can *observe* Bitcoin data, and
  the #336 design (`SHIELDED-CONSENSUS-POOL.md`) gives native assets
  consensus-carried state; for BTC backing, any Mastercoin-consensus
  change is outside #306's "no consensus changes assumed" scope and
  is treated here as a named external alternative, not an available
  object.
- **A-PROOF.** Shielded validity, where a shielded note is involved,
  means the existing stack: Triptych linkable ring proofs (linking
  tag as nullifier), 64-bit Bulletproofs, asset surjection, Schnorr
  balance proof, zero trusted setup (§10.3; `PRIVACY-FOUNDATION.md`
  §2). Bitcoin Script has no opcodes for this arithmetic (§10.3,
  B-full discussion). Load-bearing within A-PROOF, stated
  explicitly because §5.3 below hangs on it: **each note has
  exactly one canonical nullifier, a deterministic function of its
  spend secret.** A stack admitting a second nullifier formula for
  one note (this repository's closed dual-nullifier double-spend,
  `PRIVACY-HARDENING-AUDIT.md` P4-F3/P4-F7) is outside A-PROOF as
  used here.
- **A-DENOM.** Fixed denominations with batched vault creation are
  the design's stated direction (§5; §8 decision 3, "ruling 3"
  below), with parameters not yet set (§6 item 6; §8 decision 4).
- **A-LIVE.** The exit case assumes no live party beyond the holder
  and a miner (§1, §2, §10.1). Liveness of other parties may be
  *priced* for non-exit functions but may not be smuggled into the
  exit.
- **A-THREAT.** Round-2 threat model for malice claims: up to 2-of-3
  operators actively malicious and live from day one (§9.1). A
  replacement that only works because the quorum is honest is not a
  replacement.

## 2. Inventory: every function the quorum/committee performs

"Current design" means the §9.3 construction as carried into §12,
which supersedes §5's vault (§9.1, §11.1 row M1, §12 item 1). Where
§5 assigned a function that §9.3 changed, both assignments are cited
and the §5 form is marked superseded, so the challenge cannot score
points against a design round 2 already abandoned.

| # | Quorum function | Where the design assigns it |
|---|---|---|
| Q1 | **Backing co-custody:** vault spends need operator signatures. §5 form (superseded): 2-of-3 operators *alone*, OR holder after CLTV. §9.3 form: holder key AND 2-of-3 operator keys; no operator-only path ever. | §5 (superseded); §9.3 path 1; §12 item 1 |
| Q2a | **Peg-in backing attestation:** standing behind "this note is backed by BTC". Baseline form: peg-in to the federation 2-of-3 P2SH reserve / bridge wallet, swept on a schedule. §9.3 form: depositor funds the vault script directly; operators never hold peg-in funds. | §3; §2.4.4 items 1–3 as cited in §3, §5 item 1; §9.3 (peg-in paragraph); §12 item 2 |
| Q2b | **Issuance / unique assignment:** admitting a note and binding (note commitment ↔ one vault outpoint): *vault→note* direction (one vault cannot be shown as two notes), *note→vault* direction (one note cannot be shown as two vaults), and the (vault, commitment, nullifier) triple jointly. Operators admit or refuse; the binding lives in the anchored state root; wallet-side inclusion-proof verification is specified as new work. §3.2 grades the directions separately; they do not share a verdict. | §7 "Mis-issuance while alive (A9)"; §9.3 (refusal of admission); §9.6 first bullet; §12 item 4 |
| Q3 | **Cooperative peg-out and denomination split:** live exit before `CLTV_T`, ordinary peg-out, splitting/re-denomination — all via the cooperative path. | §9.3 path 1 ("Every live spend — transfer rotation, ordinary peg-out, denomination split"); §11.1 R-A1 |
| Q4 | **Transfer finalisation / rotation co-signing:** re-binding backing to a transferee. §5/§6 form: re-bound exit at transfer finalisation while quorum is alive. §9.4 form: rotation — vault spent via path 1 (sender + operators) into a fresh same-denomination vault naming the recipient; intra-epoch fallback is decrementing pre-signed cooperative exits. | §5; §6 item 2; §9.4; §12 item 3 |
| Q5 | **Pre-signed template co-signing:** operators pre-sign peg-out / same-holder re-vault templates at each binding (holder countersigns at use); optional per-vault 3-of-3 ephemeral operator keys under a key-deletion assumption. | §9.2 Fact 1; §9.3 (templates paragraph); §9.7 first bullet; §12 item 5; §11.1 R-A6 |
| Q6 | **State commitment:** quorum-signed `MSC1` checkpoints committing the note-tree / nullifier-set state root per epoch; the signed checkpoint (not the bare anchor) is the evidence wallets check proofs against. | §3; §6 item 4; §9.6 second bullet; `PRIVACY-FOUNDATION.md` §2.3 as cited in §3 |
| Q7 | **Shared pool state: serving, sequencing, double-spend exclusion for off-chain transfers.** The federation holds the note list, nullifier set, and transfer graph; verifies shielded transfer proofs; orders off-chain transfers so a nullifier is spent once; supplies tree data for wallet proofs. | §9.1 (operator visibility); §9.5; §9.6 third bullet; §11.1 R-A4; cf. `SHIELDED-CONSENSUS-POOL.md` §1–§2.2 (what the federation does today, restated) |
| Q8 | **Aggregate solvency enforcement at the boundary:** ZK solvency checks constrain aggregate backing; operators re-verify solvency before resuming after exits. | §6 item 4; §7 (A9); §9.5 first bullet; §9.6 first bullet |
| Q9 | **Resumption operation:** after exits, operators/watchers import confirmed (vault, nullifier) pairs at finality depth and anchor a fresh quorum-signed epoch before admissions resume. | §6 item 4; §9.5 |
| Q10 | **Coordination / batching, and the honest-minority fallback:** batched vault creation at peg-in; batched rotation; anchor broadcast; the honest operator as data source, equivocation detector, and (if a claim layer ever ships) watcher by role. | §5 (batched creation); §6 item 1; §9.4 (batched rotation); §9.6 bullets 2–3; §10.6 |

Explicitly *not* quorum functions in the current design, recorded so
the inventory cannot be padded: the unilateral exit itself (§9.3
path 2 — holder key alone, holder-authored fee, §9.7); double-claim
exclusion between exit, rotation, and claim (UTXO single-spend plus
the (vault, nullifier) pair rule, §9.5 — Bitcoin and wallet/parser
rules, not operator signatures); fee adequacy on the exit path
(§9.7); and OPERATOR attestation receipts
(`PRIVACY-FOUNDATION.md` §2.4.3), which `FORCE-EXIT.md` nowhere makes
load-bearing for custody, issuance, or exit.

## 3. Per function: replacement object, or proof there is none

### 3.0 The no-quorum base under test (NQ)

So that "replaceable" never rests on a gesture, one concrete base
construction is fixed here and every exhibit in §3.1–§3.4 is an
object inside it (§3.5 then proves where it stops). NQ is an
evaluation artefact, not a proposal to
ship and not a redesign of §9–§12.

- **Vault.** For denomination `D` (A-DENOM), note commitment `C`,
  and holder x-only key `P_H`: a P2TR output of value exactly `D`
  whose internal key is the same verifiable NUMS point §9.3 requires
  (so the key path is unusable by anyone), with a script tree
  containing exactly these leaves (Tapscript, BIP-342):
  1. *Holder leaf:* `<P_H> OP_CHECKSIG`, with `C` committed in the
     tree (construction in §3.2). No CLTV: with no second party
     there is no cooperative path for a timelock to order against.
  2. Nothing else. In particular: no operator key appears in any
     leaf, and no pre-signed transaction is part of the security
     argument.
- **Peg-in.** The depositor's wallet constructs the vault output key
  itself and funds it directly — §9.3's direct-to-vault rule with
  the operator conjuncts deleted from the tree. The note opening
  records (vault outpoint, `D`, `C`, script tree, holder key
  material) and is mirrored by the wallet — §9.6's holder-mirroring
  requirement, unchanged.
- **Transfer.** The sender alone spends the vault into a fresh
  same-denomination NQ vault naming the recipient (§9.4 rotation
  with the operator signatures removed). The recipient verifies the
  rotation outputs in full before accepting — §9.4's verify-before-
  acceptance rule, with the verification target changed from a
  co-signature request to a confirmed (or recipient-accepted-depth)
  transaction.
- **Exit / peg-out / split.** The holder alone spends the vault to
  any destination (exit), or to several smaller-denomination NQ
  vaults plus change (split), publishing the note nullifier in the
  exit transaction so the §5/§9.5 (vault, nullifier) pair rule keeps
  its meaning for any pool or watcher that later imports it. That
  meaning is conditional, and NQ does not enforce the condition:
  nothing binds the *published* nullifier to the vault's committed
  `C` (§3.2), so the pair rule works only if the holder publishes
  the note's true canonical nullifier (A-PROOF, §1). An exit
  publishing a foreign or wrong nullifier leaves the true nullifier
  unspent, and "exit then re-present in a resumed pool" (the first
  double-claim direction §9.5 names) is then not defeated by the
  import rule §9.5 relies on. Binding the published nullifier to
  `C` is residue (§5.2), not an NQ property.

NQ deliberately keeps everything in §9.3 that is not a quorum
signature: segregation, fixed denominations, NUMS internal key,
wallet script-tree verification, holder-mirrored binding data, the
pair rule. That is what makes the comparison honest — §4 below prices the
deletion of the quorum and nothing else, wherever the surrounding
design is held fixed.

### 3.1 Q1 (custody) and Q3 (cooperative peg-out / split): replaced by the holder leaf

*Exhibit:* NQ holder leaf, §3.0. *Argument:* §9.3 already proves the
direction that matters for custody — with the holder signature
mandatory on every live path and a holder-only path behind it, no
sequence of operator signatures moves a wallet-verified vault
without the holder's key, at any time. Deleting the operator
conjuncts from the cooperative leaf and deleting the CLTV from the
holder leaf preserves that result trivially (the remaining
authorization set is a strict subset: exactly one key, the
holder's), and removes the two quorum-shaped failure modes §11
still carries for live operation: refusal of peg-out/rotation
(R-A1) and the forced wait to `CLTV_T` (R-A2) both exist only
because a second party's signature is on the live path and the
holder-only path must be time-gated to avoid racing it (§11.1:
"the no-cooperation exit must be time-gated or it races the
cooperative path" — a race with no second racer in NQ as §3.0
defines it, i.e. rotation-only: a previous holder's retained key
names a *spent* vault. Off-chain bearer circulation without
rotation would re-introduce a second racer; that mode is §3.5's
provisional case, not NQ's base).

What the operator conjunct *bought*, stated so its price is visible
in §4 below rather than discovered later: not theft-resistance (denied by
§9.3's own argument), and not stolen-key protection (a thief
holding the holder key is indistinguishable from the holder to the
operators — bearer-key knowledge cannot be revoked, §9.4 — and
after `CLTV_T` the key alone suffices under §9.3 anyway). It bought
synchronisation between vault spends and pool accounting: while
operators co-sign, no vault moves without the pool state moving
with it. That is a Q7 function wearing a custody costume, and §3.5
prices it where it belongs. **Q1 and Q3 as custody/spend
authorisation: inherited. The mathematical object is one Tapscript
leaf and a signature the holder already makes.**

### 3.2 Q2a/Q2b (peg-in attestation and issuance): the vault is sufficient proof of backing; uniqueness needs a commitment, not a committee

This is the specific question the challenge asks, so it gets the
full split. A committee signature at peg-in can be doing at most
two jobs. They have different verdicts.

**Q2a — "BTC of value `D` stands behind this note, in a script only
the holder can spend." The on-chain vault is sufficient proof, and
strictly stronger than any signature over it.** *Exhibit — parser
rule (any wallet, any full node, or an SPV client with the funding
transaction and its inclusion proof):* accept backing iff
(i) the named outpoint exists at the accepted finality depth with
value exactly `D`; (ii) it is unspent in the current UTXO set;
(iii) its output key equals the BIP-341 output key recomputed from
the agreed NUMS internal key and the presented script tree;
(iv) the tree contains exactly the §9.3/NQ leaves, checked leaf by
leaf — the same script-tree verification §9.3 already makes a
wallet conformance requirement. Every input to this predicate is
public chain data or holder-presented data whose correctness the
chain checks (a tree that does not hash to the output key is
rejected by recomputation, not by trust). Precision matters here:
the *bare outpoint alone* — a 32-byte P2TR key, indistinguishable
on L1 from any other P2TR output until a script-path spend —
proves only amount, existence, and unspent status; it is the
vault *plus its holder-presented script tree* that constitutes
the sufficient proof, which is why the proof travels with the
note opening (§3.0) and why population-wide audit without
per-vault disclosure remains an attestation (costed in §3.4 and
§4.1 item 2 below), not a scan. A committee signature
adds no information to (i)–(iv): it can assert them, but the
wallet that verifies (i)–(iv) learns nothing from the assertion,
and the wallet that does not verify them is trusting the committee
for a claim the chain settles for free. §9.3 already walked peg-in
to exactly this line ("paying to a script their own wallet
constructed and verified… operators never take custody"); NQ only
notices that the line is the whole proof. **Q2a: inherited.**

**Q2b — "this vault backs *this* note commitment, and no other
note." The §9.3 vault alone does *not* prove this — and §9.6 says
so in as many words: "a vault can be *shown* to many wallets."
Under §9.6, uniqueness is carried by operator bookkeeping committed
in the anchored state root, checked via inclusion proofs that are
still new work (§12 item 4). But the gap is not filled by "a
committee"; it is filled by a *binding commitment*, and the vault
can carry its own.** *Exhibit — commitment-in-vault (client-side
validation shape):* define the vault script tree as a function
`T(C, P_H)` of the note commitment `C` (for example a leaf
containing `OP_SHA256 <SHA256(C)> OP_EQUALVERIFY` ahead of the
holder `CHECKSIG`, or `C` bound as a second committed leaf whose
existence the recipient checks in the tree — the exact encoding is
spec work, the binding property is what is exhibited). The P2TR
output key is then a BIP-341 commitment to `T(C, P_H)`: to present
the *same* vault as backing a second commitment `C' ≠ C`, an
attacker must exhibit a tree `T(C', ·)` with the same Taproot
merkle root — a hash collision against the Taproot commitment, not
a signature forgery and not an operator's permission. That proves
the **vault→note direction only**: one vault cannot be shown as
two different notes — the direction §9.6 names ("the anchored root
commits to one binding per vault"). The note opening names one
outpoint (as §9.6 acceptance already requires: "the vault outpoint,
verified unspent on L1"), and redemption/exit spends that outpoint
under the pair rule, so supply accounting against *inflation* is
per-vault: an attacker who funds *two* vaults committing the same
`C` has funded two denominations of real BTC and can exit each
once with their own money — no unbacked note is created. That
answers inflation; it does **not** answer the second uniqueness
failure mode, **double-assignment / double-sale**: one note `C`
(one spend secret, one canonical nullifier) committed in two
vaults and handed to two recipients, each of whom pays believing
they hold the unique note. In NQ's rotation-only base (§3.0) that
attack is excluded only because bearer circulation without
rotation is excluded; wherever off-chain circulation is the point
(§3.5; the ordering layer's whole purpose), the same `C` *can*
circulate against two vaults and the **note→vault direction**
(one note cannot be shown as two vaults) is live — and the
commitment-in-vault exhibit does not prove it. (Corroboration
that the gap is real, not a reading artefact: the sibling-lineage
`FORCE-EXIT-416-AUDIT.md` finds the build's binding keyed "on the
vault only", i.e. one note → many vaults, F2.) Nor does the
exhibit bind the **(vault, `C`, nullifier) triple**: `T(C, P_H)`
binds `C` to the vault and an exit publishes a (vault, nullifier)
pair, but nothing in NQ binds the published nullifier to `C` — a
property the quorum supplied implicitly through its nullifier-set
bookkeeping (Q7), which NQ deletes (consequence in §3.0, exit
item). While the vault is unspent, the chain sees a 32-byte P2TR key; `C` is
revealed to each successive recipient inside the note opening
(they recompute the output key before accepting — T4, §9.3/§9.6),
not to the public, until a script-path spend reveals the leaf,
which is the disclosure §5 already prices for exits.

*Costs of the exhibit, honestly:* the recipient must receive and
store the script tree (hundreds of bytes, off-chain, estimate) and
wait for funding finality before the note is accepted (already the
T4 posture); note identity becomes vault-bound, so the shielded
layer's commitments can no longer be minted in arbitrary numbers
against one reserve deposit — each circulated note is one vault,
which is precisely the segregation §5/§9.3 already adopted, now
enforced by hash binding instead of operator bookkeeping. What the
exhibit does *not* do, and must not be read as doing: it does not
make two off-chain claims on the *note* impossible to *utter* — a
sender can still hand copies of a note opening to two people. It
makes only one of them able to rotate or exit *a given* vault
(UTXO single-spend), and acceptance-finality for the other is the
Q7 question, answered in §3.5. **Q2b, vault→note direction:
inherited, replaced by the Taproot commitment above. The
note→vault direction and the (vault, commitment, nullifier)
binding are not replaced by it: they move to §5.2's surviving
surface as part of the ordering/admission function. The committee
signature was never the binding object for the direction that is
inherited; at best it attested bookkeeping that a hash commitment
makes checkable — and for the residue directions, bookkeeping of
exactly that kind is what §5.2's function must still supply.**

### 3.3 Q4 (rotation) and Q5 (templates): the sender is already a signer; templates lose their quorum reason to exist

**Q4.** *Exhibit:* sender-only rotation (§3.0) — §9.2 Fact 3
already contains the whole argument: "transfer finalisation
already has a live party who can authorize backing movement — the
sender." Round 2 used Fact 3 to justify making the holder a
mandatory *co*-signer; the challenge asks why the remaining
signers are there at all, and no §9 argument answers that
question for validity. Supersession under §9.4 is achieved by
*spending* ("a spend over a spent UTXO is void, not stale"), and
the spending is authorised by the current holder key that the
script already names; operator signatures on the rotation do not
strengthen the UTXO-consumption fact by one bit. The recipient's
protection is the same verify-before-acceptance rule §9.4 imposes
on the sender's co-signature ("same denomination, recipient's
vault script, nothing else"), re-aimed at the rotation transaction
itself: a sender who rotates into a malformed or wrongly
denominated output has simply not paid the recipient, exactly as
a Bitcoin payment to a wrong address has not paid. What operator
co-signing added on top of rotation was, again, accounting
synchronisation (the pool learns of the holder change because it
signed it) and refusal power over holder changes (R-A1) — a cost
§11 records, not a service. The intra-epoch ladder and its R-A3
collusion exposure exist only for deployments that defer rotation
(§9.4, §11.1); in NQ there is no epoch to be inside, and
this evaluation's §4.4 prices what the ability to defer
rotation was worth. **Q4 as
spend authorisation: inherited.**

**Q5.** Templates exist to pre-position *operator* authorisations
for destinations known at binding time (§9.2 Fact 2, §9.3). Under
NQ the only authorisation any spend needs is the holder's, made at
spend time, with spend-time fees — the exact property §9.7 credits
for dissolving most of the fee-stranding attack on path 2. The
ephemeral 3-of-3 key machinery and its unverifiable-deletion
assumption (R-A6) protect against operators authorising
non-template spends; with no operator leaf there is nothing to
protect. *Exhibit:* the empty replacement — deletion, with the
holder's ordinary signature taking the role at use time; optional
holder-signed delegated-exit transactions keep §9.7's trustless
delegation property ("copies may be sprayed to watchtowers… with
zero trust in the broadcaster") without any operator involvement.
**Q5: inherited — more precisely, vacated. A function whose only
work was constraining quorum signatures does not survive the
quorum, and needs no substitute.**

### 3.4 Q6 (checkpoints), Q8 (solvency), Q9 (resumption), Q10 (coordination): downgraded, per-vault, dissolved, untrusted

**Q8 first, because it bounds Q6.** Aggregate solvency in a
pooled design is a real theorem to maintain (sum of notes ≤
reserve) because notes and backing are many-to-one. Under
segregation — already adopted in §5/§9.3, kept in NQ — solvency
factors per vault: each note's backing is one UTXO of value `D`,
checked by the §3.2 parser rule, and "aggregate solvency" is the
conjunction of per-vault checks.
*Exhibit:* the turnstile becomes a trivial parser identity over
the vault set: `sum over unspent denomination-D vaults` versus
`count of live notes of denomination D`. The §3.2
commitment-in-vault binding pairs each vault to at most one
commitment (vault→note); it pairs the two sets *bijectively* only
once the note→vault direction is also enforced, and that
direction is §5.2 residue, not part of this exhibit — so the
strictly-stronger-than-aggregate pairing is claimed here only
conditional on §5.2's admission function, not as a
commitment-in-vault property. With that condition the pairing is
strictly stronger than the "aggregate ZK solvency constrains
aggregate backing, not per-vault assignment" position §7/§9.6
record as an open sub-problem (A9); without it, a wallet can still
check its own conjunct (its vault exists, is unspent, commits its
`C`), which is all the per-vault replacement needs. No operator
needs to compute or attest the identity for a wallet to check its
own conjunct. **Q8: inherited (per-vault parser checks replace
aggregate attestation; exact set-pairing conditional on §5.2).**

**Q6.** A quorum-signed checkpoint does two things an unsigned
`MSC1` anchor does not: it attributes the root to the operator
set (evidence), and it asserts "this is *the* pool root"
(authenticity). Under A-THREAT the authenticity half is already
void: §10.4 shows the malicious pair can sign a checkpoint whose
root contains whatever serves the attack, and §9.6 honestly
reduces equivocation handling to *detection* — "detectable by
anyone holding two signed checkpoints for one epoch… detection,
not prevention." Detection needs attributable signed statements;
one signer per statement suffices to attribute it, and a
threshold adds liveness, not soundness. In NQ with rotation-only
transfers, the state that matters for backing (which vaults are
unspent, which nullifiers have been published in exits) is on L1
already, so the root over it is *derivable*: *exhibit — parser
rule:* any party computes the root from public chain data under a
fixed derivation, and the `MSC1` anchor (broadcastable by "any
party (operator or watchtower)", `PRIVACY-FOUNDATION.md` §2.3 —
already not a quorum-exclusive act) becomes a convenience
commitment to a value every verifier can recompute, not an
attestation to trust. (Enumerating "all unspent vaults" for such
a root needs vaults identifiable at creation — the item-2 cost
in this evaluation's §4.1; the per-vault conjunct a wallet
checks for its own note
needs no enumeration.) Where off-chain shielded transfers are
retained, the root is not so derivable; that remainder belongs to
Q7 and is priced in §3.5 — but note that what survives there is
"someone must publish attributable roots", not "2-of-3 vault
keyholders must sign them". **Q6 as a quorum-signature function:
inherited conditional on the fixed-derivation item** (§6 item 3:
the parser-derived root's fixed derivation, including how "all
unspent vaults" are enumerated, is open spec work — an item this
evaluation commissions, not an object it exhibits).
Downstream status, recorded so the condition is not mistaken for
discharged: `REGISTRY-SPEC.md` §1.2 (draft PR #422) specifies a
fixed derivation for state carried *in registry batches*
(state components §1.2.2, deposit admission §1.3.2); NQ's
chain-scan enumeration of unmarked P2TR vaults — a public vault
marker, or a served set (§4.1 item 2 below) — is **not specified
there or anywhere else**. (An attributable-publication residue
survives only inside Q7; see §5.2.)**

**Q9.** Resumption exists because a *pool* must reconcile its
off-chain books with exits that happened while it was down
(§6 item 4). In NQ there are no shared books to resume: each
wallet determines its own note's status from its vault's UTXO
status and the pair rule (§9.5's import rule, executed by the
party with the motive, against L1 — §9.5 already demands wallets
"verify that import against L1 independently of the operators'
transcript"). *Exhibit:* per-wallet resumption is chain
rescanning under the §3.2 parser rule; a future pool that imports
NQ vaults must do exactly §6 item 4's import, but as a verifier,
not as a signer. **Q9 as a quorum operation: dissolved with the
shared bookkeeping; the verification duty survives, devolved.**

**Q10.** Batching is coordination, and §9.4 already states the
safety rule that makes its coordinator untrusted: verify the
transaction's outputs in full before signing; "blind co-signing
is a conformance failure." A batched rotation or batched vault
creation is a multi-party transaction every participant verifies
before their signature is added (the CoinJoin shape), so the
party assembling it — an operator, a wallet, a public rendezvous
— cannot redirect value, only refuse or grief by withholding,
with the unbatched transaction as fallback (the same fallback
§9.4 names with operators as batchers). *Exhibit:* batching
without a trusted batcher = joint transaction construction with
per-participant full-output verification; the honest-minority
*data source* role is not replaced here — it is Q7's residue and
is handled there. **Q10 (batching/anchoring coordination):
inherited as a trust function; it survives only as an untrusted,
replaceable convenience.**

### 3.5 Q7 (shared state for off-chain circulation): the one collective function with no holder-only replacement — proof, and exact scope

Everything above deletes the quorum from *backing*. Q7 is about
something else: notes circulating *shielded and off-chain* —
transfers that move no vault on L1 (0 vB, measured,
`POC-MEASUREMENTS.md`), hide the transfer graph from the public
chain behind Triptych rings, and are *final for the recipient*
without an L1 confirmation. This is the function that does not
yield, and the point of this section is to show it in the §1
style: not argued, forced.

**Claim.** Under A-SCRIPT, A-BTC, A-PROOF and A-LIVE, there is no
holder-only or pairwise construction that gives a recipient
*final* acceptance of an off-chain shielded transfer. Final means:
at acceptance time, no execution exists in which the same note
value is also finally accepted by another recipient.

**Proof sketch (information accounting, after §1).** Suppose a
transfer is off-chain: at acceptance, no Bitcoin transaction and
no Mastercoin-consensus record of it need exist (that is what
0 vB means). The recipient's acceptance predicate can then
consult only (1) data the sender supplies, (2) public chain data
as of some height, (3) the recipient's own prior state, and
(4) local computation including verification of the A-PROOF
proofs. A sender who double-spends prepares two transfer payloads
for the same note — same nullifier, different recipients. Each
payload is *valid* in the only sense available locally: the
Triptych proof verifies against the note set in (2), the
nullifier is correctly derived, value conserves. By hypothesis
the recipients do not share a post-transfer record before
accepting (any such shared record is exactly the shared-state
function whose necessity is at issue, so assuming it begs the
question; assuming recipients communicate pairwise in time is
assuming a live coordination party for every transfer, against
A-LIVE's spirit for circulation and unscalable under sender-chosen
timing). The two recipients' views are therefore symmetric: any
deterministic predicate over (1)–(4) that accepts the first
accepts the second. Hence no such predicate achieves finality
for both honesty and exclusivity; exclusivity can only be
established *later*, when the two claims meet in some common
ordering — at which point acceptance was provisional, not final.
∎

**Corollaries, each a design door the proof leaves open at a
stated price:**

- **Bitcoin as the ordering:** spend the vault (NQ rotation).
  UTXO single-spend plus block order *is* the common ordering;
  §9.5's "Gap 3 falls out of the UTXO model" is this corollary.
  Price: one L1 transaction per holder change and the privacy
  accounting in §4 below. No committee is involved — which is why this proof
  does **not** rescue the quorum. It rescues *an ordering
  function*, and Bitcoin already is one.
- **Mastercoin consensus as the ordering (#336 pattern):**
  nullifiers and note commitments carried as consensus state,
  every node verifying ( `SHIELDED-CONSENSUS-POOL.md` §2.2). For
  native assets this also settles value; for BTC it could in
  principle order *claims* while vaults settle value — but it
  needs a Mastercoin consensus change and a data carrier for
  ~3.1–3.6 kB proofs that `SHIELDED-CONSENSUS-POOL.md` §5 leaves
  open (83-byte Class C limit). Excluded by A-BTC/#306 scope;
  named here because the proof shows it is the *kind* of object
  required, so any future quorum-free off-chain design must buy
  its ticket here, not in committee design.
- **A live registry as the ordering:** some party or set
  maintains the nullifier set, orders transfers, serves note/nullifier
  tree data, and publishes attributable roots (Q6's residue).
  This is what the federation does in Q7 today. The proof shows
  the *function* is load-bearing for off-chain finality — it says
  nothing in favour of that function holding vault keys, being
  2-of-3, or being the same parties as any other function. Under
  A-THREAT a malicious registry can equivocate, withhold data
  (R-A4), and refuse (R-A1): safety of *backing* no longer depends
  on it once Q1–Q4 are holder-only, but finality of *off-chain
  receipts* does. That asymmetry is the whole surviving surface,
  stated precisely in §5.2.

What must not be claimed from this section: that off-chain
transfers are impossible without a quorum (they are possible as
*provisional* transfers — §9.4's intra-epoch exposure is one
honest pricing of exactly that); that a registry must be 2-of-3
(the threshold never appears in the proof); or that Q7's
necessity flows back into custody (it does not — the registry in
corollary 3 needs no spend authority over any vault, and giving
it none is strictly safer under A-THREAT).

## 4. Costs of the no-quorum base

The comparison baselines matter, and every cost below names its
baseline. Against the *§9.3 design* (segregated vaults, rotation
for malice-grade supersession), NQ's marginal costs are mostly in
anonymity-set terms and in losing deferred-rotation epochs.
Against the *pooled status quo ante* (§3: co-mingled reserve,
0 vB off-chain transfers), the same costs are the large ones §5
and §9.4 already charged to segregation and rotation — they are
not new costs of deleting the quorum, and this section does not
double-charge them to NQ.

### 4.1 Anonymity set, against the §5 analysis

§5's accounting for segregated vaults carries over unchanged
(live note count per denomination and vault funding times public;
an exit reveals fact, timing, denomination sum, payout address,
nullifier, a lower bound on last-transfer epoch; set shrinks one
note per exit; mass-exit tail loses cover; **no anonymity-set
number is claimed as a guarantee** — that prohibition applies to
every number in this subsection, which are *candidate-set upper
bounds* for structure comparison, not privacy guarantees). NQ
changes three terms, in different directions:

1. **Worse: the transfer graph becomes the vault graph whenever
   transfers rotate.** Under the federation, an in-pool transfer
   is off-chain state (0 vB) and a Triptych spend hides its input
   among a ring of `N` commitments (ring sizes 16 / 64 / 256 are
   the measured points in `SHIELDED-CONSENSUS-POOL.md` §4 —
   verify 52.6 / 67.4 / 124.1 ms). An unbatched NQ rotation links
   predecessor and successor vault deterministically on L1:
   candidate-set upper bound for that hop is 1. A batched rotation
   of `B` same-denomination vaults into `B` indistinguishable
   same-form outputs raises the bound to at most `B` (at most
   log2(`B`) bits of hop ambiguity, before timing, fee, and
   wallet-fingerprint leaks cut it down). Matching even ring-64's
   *structural* bound therefore needs batches of ~64 concurrent
   same-denomination rotations (estimate, arithmetic from the
   bound), a coordination threshold the federation gets for free
   from its note list. §9.4 already concedes the direction
   ("circulation economics and malice-grade supersession trade
   directly"), and §11.3 already discloses rotation worsening the
   transfer graph; NQ's marginal loss versus §9.3 is narrower
   than versus the pool: it is the loss of *intra-epoch* off-chain
   hops (§9.4's ladder-bounded window), after whose rotation §9.4
   creates exactly the same L1 link.
2. **Worse: no served decoy set.** Triptych decoys must come from
   somewhere. The federation serves the note list (§9.1, Q7);
   NQ recipients know their own vaults. Identifying *other*
   vaults among all P2TR outputs requires either a public vault
   marker (paying §5's existence disclosure in full, per vault,
   permanently) or accepting that off-chain shielded transfers —
   if offered provisionally, §3.5 — sample rings from a
   recipient-local or registry-served set (back to a data source,
   now explicitly untrusted-but-needed, R-A4's shape). There is
   no holder-only object that enumerates a global note set
   nobody publishes: that is the data-availability face of §3.5's
   proof, and it caps NQ's shielded-transfer privacy at whatever
   set the holder can independently assemble.
3. **Better: no operator-visible graph.** §9.1's operators "see
   everything a federation operator sees (note list, nullifier
   set, transfer graph as served to operators)", and
   `FORCE-EXIT.md` §4.2 notes every refresh is an
   operator-visible event. In NQ that entire
   observation post closes: former operators see exactly the
   public chain — which §5 shows is already considerable — and
   nothing about off-chain note openings, recipients of unrotated
   transfers, or nullifiers before exit. For the stated A-THREAT
   model (live malicious operators), privacy *against the
   operators* is a real term, and NQ is the only construction in
   the document that sets it to zero extra exposure by having no
   operators.

Denomination partitioning (§4.3 below) subdivides every candidate set
above by denomination and creation cohort identically in §9.3 and
NQ (§5: "live note count *per denomination*"); NQ does not change
that term, and no construction in this evaluation recovers the
pooled design's cross-denomination ambiguity.

**Stated in anonymity-bar language (batched, denomination-uniform
publication with no added linkability — the constraint the
downstream registry was asked to enforce): NQ's publication is
not batched or denomination-uniform by construction.** NQ
publishes per-vault funding and rotation transactions as holders
act; fixed denominations (A-DENOM) make vault *values* uniform,
but nothing in NQ makes their *publication* batched or uniform —
batching is untrusted coordination with the unbatched fallback
always available (§4.3 item 3 below), and an unbatched rotation
adds the deterministic L1 link priced in item 1 above. This is
disclosed as a cost throughout this section (NQ is nowhere claimed
anonymous); it is recorded here in bar language so the gap the
registry must close is named in the same terms as the bar.

### 4.2 Per-note on-chain footprint versus pooled backing

Measured anchors (kept with their labels): legacy pooled peg-in
401 vB and peg-out 400 vB per *peg event* (any amount, later
split off-chain); in-pool shielded transfer 0 vB
(`POC-MEASUREMENTS.md` §1). P2TR output serialises to 43 bytes;
P2TR key-path 1-in-2-out is 154 vB (`FEES.md`). Vault figures
below are **estimates** from serialisation arithmetic with the
segwit witness discount (witness bytes / 4), not measurements —
no vault transaction exists to measure:

| Object (estimate) | §9.3 vault | NQ vault |
|---|---|---|
| Vault output, marginal in a funding tx | 43 vB | 43 vB |
| Script-path spend, per vault input | ~144 vB (base 41 + witness 410 B/4: 4-key CHECKSIGADD leaf ≈ 146 B script + 3 Schnorr signatures (64 B) + 1 empty slot + 65 B control block) | ~83–92 vB, by §3.2 encoding (base 41 + witness 167–203 B/4: 1 signature + 34 B holder script with 65 B control block, or 69 B commitment-checking script + 32 B preimage with 33 B control block) |
| 1-vault rotation, whole tx (overhead ~11 vB + input + one 43 vB output) | ~198 vB | ~137–146 vB |

For scale, the same arithmetic puts a §9.3 path-2 exit input at
~85 vB (estimate): NQ's only spend shape costs about what §9.3's
exit shape already costs, and the saving lands on the *rotation*
shape, which stops carrying three extra signatures.

In fee terms (estimate; rates are the design's own anchors — the
2 and 20 sat/vB columns of `POC-MEASUREMENTS.md` §1 and the
300 sat/vB multi-day episode §9.7 uses as its stress case): one
NQ rotation at ~142 vB (table midpoint) costs roughly 284 /
2,840 / 42,600 sats at those three rates; one §9.3 rotation at
~198 vB costs roughly 396 / 3,960 / 59,400 sats; one measured
legacy pooled peg event at 400 vB costs 800 / 8,000 / 120,000
sats but is paid once per peg, not once per transfer. The
denomination floor follows directly: at stress rates a vault
spend consumes on the order of 43,000–59,000 sats (estimate), so
denominations within a small multiple of that are uneconomic to
rotate or exit under congestion in *either* segregated design —
a bound on the denomination set (§6 item 6) that exists with or
without the quorum, and that pooled backing avoids only by
amortising peg events over off-chain circulation (§3.5).

Lifecycle formula (estimate): a note of amount `A` decomposed
into `k` denomination vaults, transferred `t` times (rotation per
transfer), then exited, costs roughly
`k × (43 + (t + 1) × per-input) + shared tx overheads` under
either segregated design, versus ~801 vB *total* (measured
401 + 400, legacy scripts) for the pooled lifecycle of the same
amount regardless of `k` and `t`. Two readings, both honest:
*versus pooled*, segregation's footprint is linear in live notes
and transfers (`FORCE-EXIT.md` §4.1, candidate 1: "vault count
grows linearly with live notes" — now with a constant factor,
estimated above); *versus §9.3*, NQ is marginally *cheaper* per
rotation (~52–61 vB less per vault input, estimate) because
three signatures and a 4-key leaf leave with the quorum. The
expensive decision was segregation + rotation, taken in §5/§9.4
for malice reasons; deleting the quorum is roughly footprint-
neutral on top of it. The standing §7 mass-exit term (per-vault
L1 spends compete for block space) is unchanged in kind; NQ
removes the `CLTV_T` cohort-staggering lever's *reason* to exist
for exit timing (§9.7), since exits are no longer released by
timelock maturity, but per-vault exit cost itself is the same
spend.

### 4.3 Denominations and batching (ruling 3 interaction)

Ruling 3 (§8 decision 3: fixed denominations + batched vault
creation, non-expressible remainders shown as exit-uncovered)
interacts with NQ in three places:

1. **Decomposition is unchanged mathematics, devolved.** Splitting
   an arbitrary amount into canonical denominations is existing
   holder-side code-shaped logic (`split_canonical_denominations`,
   `l1_bridge.rs` — power-of-10 chunks, capped chunk count at the
   peg-out call site). In NQ the *depositor* runs it at peg-in and
   funds `k` vaults; the bridge's later re-denomination of pooled
   exits disappears with the pool.
2. **Remainders change meaning.** Under ruling 3 a remainder that
   no denomination expresses sits in the pool exit-*uncovered*
   (§8 decision 3) — a disclosure about federation custody. In
   NQ a remainder is simply ordinary BTC change in the holder's
   own wallet: never shielded, never at risk, and mislabelled if
   shown as "uncovered" — wallet copy must say "not vaulted", not
   imply a claim on anyone. Dust-value denominations remain
   irrational to vault (their §4.2-above spend cost at stressed fee
   rates can approach or exceed denomination value — the same
   denomination-versus-cost floor §10.6 prices for bonds).
3. **Batching loses its standing coordinator, keeping its
   purpose.** §5 makes batched creation an operational
   requirement to avoid one-to-one peg-in→vault linkage, run by
   the operators who see all peg-ins. NQ depositors arrive one at
   a time; a lone depositor's funding transaction *is* the
   one-to-one link unless depositors joint-fund (§3.4, Q10:
   untrusted coordination, safety by full-output verification) or
   accept the linkage §4.1-above prices. This converts ruling 3's
   batching from an operator duty into a market/coordination
   problem with the unbatched fallback always available at a
   privacy (not safety) cost — the honest downgrade: in §9.3
   batching failures are an operator's broken promise; in NQ
   they are the default unless holders coordinate.

### 4.4 Rotation at holder change

Holding §9.4's supersession-by-spending fixed, removing
operators from rotation changes terms as follows. **Gains:**
rotation can no longer be refused or delayed by a signer set
(R-A1's rotation clause closes); there is no intra-epoch window,
so R-A3 (previous-holder + operator-pair collusion over an
unrotated vault) has no deployment mode to live in — every
holder change is a rotation or does not claim finality (§3.5);
the decrementing-CLTV ladder, its step-sizing constraint
(§9.7: step ≫ worst-case eviction horizon), and the staggered-
`CLTV_T` cohort machinery are all deleted with the race they
ordered. **Costs:** every holder change pays the §4.2-above rotation
transaction *immediately* — the ability to circulate off-chain
within an epoch and settle L1 in amortised batches (§9.4) is
the specific convenience Q7's registry was underwriting, and
its price is the per-transfer L1 fee at transfer-time rates,
unamortised except by holder-to-holder batching (§4.3-above item 3);
recipients must be live to supply a vault script and verify the
rotation (already §6 item 2's rule: offline recipients stay
unsettled, never silently uncovered — NQ keeps the rule and
loses only the quorum-held illusion that offline receipt could
settle later); and a multi-vault partial transfer's remainder
needs no re-binding by anyone (§7's stranding term closes),
because the holder re-vaults change alone. Velocity: §5's
reserve-turnover bound via the CLTV window has no NQ analogue —
turnover is bounded by holders' willingness to pay L1 fees,
which is a market bound, not a protocol window.

## 5. Verdict: MIXED — the signature quorum is inherited; one ordering function is load-bearing, and it is not a quorum

### 5.1 Per-function verdicts

| # | Function | Verdict | Replacement object (exhibited) or killing assumption (proved) |
|---|---|---|---|
| Q1 | Backing co-custody (§9.3 path 1) | **INHERITED** | One holder `CHECKSIG` Tapscript leaf under a NUMS internal key (§3.0, §3.1) |
| Q2a | Peg-in backing attestation | **INHERITED** | Parser rule over the vault outpoint: value = `D`, unspent, output key recomputed from NUMS + presented tree (§3.2) |
| Q2b | Unique (commitment ↔ vault) assignment | **Vault→note: INHERITED. Note→vault + (vault, `C`, nullifier): surviving surface (§5.2)** | Vault→note: commitment-in-vault, script tree `T(C, P_H)`; showing one vault as two notes needs a Taproot hash collision (§3.2). Note→vault (double-assignment/double-sale) and nullifier↔`C` binding: no holder-only object exhibited; part of the ordering/admission function (§3.2, §5.2) |
| Q3 | Cooperative peg-out / denomination split | **INHERITED** | Same holder leaf; split = holder spend into smaller-denomination vaults + change (§3.1) |
| Q4 | Rotation co-signing | **INHERITED** | Sender-only rotation (§9.2 Fact 3 carried to its conclusion); recipient verifies the rotation tx, §9.4's rule re-aimed (§3.3) |
| Q5 | Pre-signed template co-signing | **INHERITED (vacated)** | Deletion; holder signs at use time (§3.3). R-A6 leaves with it |
| Q6 | Quorum-signed checkpoints | **INHERITED conditional on the fixed-derivation item** (§6 item 3) | Parser-derived roots over L1-visible state + anyone-broadcast `MSC1` anchor; attribution needs one signer per statement (§3.4). Batch-carried derivation specified downstream (`REGISTRY-SPEC.md` §1.2); NQ chain-scan vault enumeration **not yet specified** |
| Q7 | Shared state / ordering for final off-chain shielded transfers | **LOAD-BEARING as a function; INHERITED as a quorum** | No holder-only object exists under A-SCRIPT+A-BTC+A-PROOF+A-LIVE (§3.5 proof). Satisfied by Bitcoin ordering (rotation), by #336-pattern consensus (out of scope), or by a keyless registry (§5.2) |
| Q8 | Aggregate solvency attestation | **INHERITED** (exact set-pairing conditional on §5.2) | Per-vault parser checks; aggregate = conjunction; vault→note pairing by `T(C, P_H)`, bijective pairing needs §5.2's note→vault enforcement (§3.4) |
| Q9 | Quorum resumption operation | **INHERITED (dissolved)** | Per-wallet chain rescan under the pair rule (§3.4) |
| Q10 | Batching coordination | **INHERITED as trust** | Joint transactions with per-participant full-output verification; untrusted assembler (§3.4) |

### 5.2 The surviving collective surface, stated exactly

If — and only if — the product requires shielded transfers that
are final for the recipient *without* an L1 rotation, the
collective surface that survives this challenge is exactly the
following, and nothing else:

> **An ordering-and-publication function** that (a) accepts
> (nullifier, new note commitments) records, (b) totally orders
> them so each nullifier is ordered at most once, (c) serves the
> note-commitment and nullifier-set data (or proofs against
> published roots over them) that wallets need to build and verify
> A-PROOF transfers, (d) publishes attributable roots over
> (a)–(c) often enough that equivocation produces publishable
> evidence (§9.6 detection standard), and (e) **admits notes
> against backing in the directions §3.2's commitment-in-vault
> does not cover: enforces note→vault uniqueness (one commitment
> admitted against at most one vault — the double-assignment /
> double-sale exclusion) and binds each admitted/published
> nullifier to its note commitment, completing the (vault,
> commitment, nullifier) triple.** Item (e) is why the surface is
> an ordering-*and-admission* function: ordering spent nullifiers
> cannot exclude a double-sale of a note that was doubly admitted
> before any nullifier moved.

Properties of that surface, each forced by §3 above and each a
correction to how the current design bundles it:

- It needs **no vault key, no spend authority, and no presence in
  any vault script**. Bundling it with Q1/Q4 signatures is what
  created R-A1 (refusal of rotation/peg-out) as a backing-safety
  question; unbundled, its refusal degrades only off-chain
  *finality*, never custody, issuance backing, or exit.
- **No threshold is load-bearing in it.** §3.5's proof never
  counts signers. One publisher gives attribution and a single
  ordering to check against; multiple publishers buy liveness
  and cross-checking at an operational, not cryptographic,
  price. "2-of-3" in particular buys nothing §10.4 does not
  already take away: under A-THREAT a 2-of-3 root assertion is
  forgeable as authenticity and honest only as evidence.
- Its failure modes are exactly R-A4 (data withholding stalls
  transfer *proofs*) and provisional-receipt risk (§3.5), never
  theft of honestly created vaults. In NQ terms: holders exit
  and rotate through its complete and permanent failure with
  §4.4-above's costs, which is requirement R's shape (§1) applied to
  the registry as it was to the federation.
- **It is replaceable in full by paying for L1 rotation**
  (Bitcoin orders; §3.5 corollary 1) — a price §9.4 already
  accepts for malice-grade supersession and §8 decision 5
  already puts to the maintainer. A deployment that pays it
  has **an empty surviving quorum surface for BTC** in every
  function inventoried in §2 above, at §4-above's stated costs
  to anonymity structure (§4.1-above items 1–2), batching
  convenience (§4.3-above item 3), and transfer amortisation
  (§4.4 above).

### 5.3 What kills each half of the verdict (assumption sensitivity)

- The **INHERITED** half fails if `FORCE-EXIT.md` is read as
  requiring vault spends to be *synchronised* with pool
  accounting as a safety property in itself (not merely as Q7
  bookkeeping). No §9 argument states that property; §9.5
  explicitly requires wallets to verify pool claims against L1
  independently, which is the opposite dependence. If a future
  requirement *does* name synchronisation as safety, Q1/Q4 must
  be re-derived — against the fact that stock Script cannot
  enforce what a co-signature synchronises (§9.2 Fact 2), so the
  re-derivation terminates at covenants (A-SCRIPT's named
  primitives), not at a committee.
- **Both halves fail if A-PROOF's canonical-nullifier content
  (§1: exactly one canonical nullifier per note) is relaxed.**
  Every INHERITED verdict that touches spentness (Q2b's pair rule,
  Q6/Q8's state accounting) and §3.5's proof itself ("same
  nullifier" is what makes the two payloads a double-spend)
  presuppose it. Admit a second nullifier formula for one note —
  the failure this repository already found and closed once
  (`PRIVACY-HARDENING-AUDIT.md` P4-F3/P4-F7, dual-nullifier
  double-spend via proof-kind switching) — and Q7's verdict does
  not merely weaken: *not even a perfect ordering can exclude the
  double-spend*, because the two spends carry different tags and
  no ordering sees them as conflicting. Canonical single nullifier
  per note is therefore a killing assumption for the whole
  evaluation, not background notation.
- **The INHERITED half fails in part if A-DENOM (fixed
  denominations, §1) is relaxed.** Q2a's parser rule ("value
  exactly `D`") and Q8's solvency identity ("sum over unspent
  denomination-`D` vaults" against "count of live notes of
  denomination `D`") are stated over fixed denominations;
  variable-amount vaults break both replacements as exhibited
  (backing becomes an amount-attestation problem again, not an
  existence check) and dissolve the denomination-uniform unit
  every §4.1 anonymity statement is relative to. Q1/Q3/Q4/Q5 are
  denomination-agnostic and survive the relaxation.
- The **LOAD-BEARING** half (Q7) fails — in the direction of full
  INHERITED — if any one of its assumptions is *given up by
  decision*: accept provisional (non-final) off-chain receipts
  §9.4-style, accept L1 rotation as the transfer mechanism, or
  move BTC-claim ordering into Mastercoin consensus (#336
  pattern, needs the §5-of-that-document data carrier). It fails
  in the other direction — the registry hardening into something
  quorum-like again — only if equivocation must be *prevented*
  rather than detected-and-evidenced (§9.6's standard), which
  under A-SCRIPT no signer set achieves either (§10.4); that
  requirement, if ever made, is a consensus requirement, again
  not a committee-design requirement.

**One-sentence form, quotable only under the claim boundary
above:** the 2-of-3 signature quorum over BTC vaults is
inherited from the federation the pool started as — custody,
peg-in attestation, vault→note issuance uniqueness, rotation,
peg-out, and per-vault solvency all admit holder-only or
parser-verifiable objects exhibited in §3 above — while exactly
one collective function, ordering, publication *and admission*
(note→vault uniqueness and nullifier binding included) for final
off-chain shielded transfers, is load-bearing under #306's stated
assumptions, and it needs no keys, no threshold, and no seat in
any vault script.

## 6. Decisions this evaluation puts to the maintainer

This section does not decide; it routes. §8 decisions 5–7 remain
as force-exit's own open items; the challenge adds these:

1. **Is final-without-L1-rotation a product requirement for
   shielded BTC transfers, or is §9.4's rotation price (already
   put in §8 decision 5) the accepted transfer mechanism?**
   This single answer determines whether §5.2's surviving
   surface is non-empty. Every other verdict in §5.1 stands
   either way.
2. If the registry survives: **ratify its unbundling** — no vault
   keys, no vault-script presence, attributable publication as
   its only signature duty — as the design constraint, so no
   future draft re-bundles ordering with custody.
3. If a no-quorum base is ever adopted for specification:
   **commission the two spec items the exhibits leave open** —
   the exact `T(C, P_H)` encoding (§3.2, including what a
   script-path spend reveals and how payout-address rotation
   interacts with `C`) and the parser-derived root's fixed
   derivation (§3.4) — plus the per-epoch anonymity-set analysis
   §5 already flags as missing, now over §4.1-above's batch-bound
   structure. None of these is specified here, and NQ must not
   be implemented from this evaluation alone.
4. **Keep the claim boundary:** whatever is decided under 1–3,
   §11.3's wording remains the strongest public claim until
   implementation and independent adversarial review supersede
   it through `FORCE-EXIT.md`'s own process. This evaluation is
   an input to that review (including as a target: §3.2's
   binding exhibit and §3.5's proof sketch both need adversarial
   checking from a different lineage, per the repository's
   two-verdict posture for consensus-adjacent claims).

## References (evaluation additions)

`FORCE-EXIT.md` §1–§12 (all unattributed §-citations);
`PRIVACY-FOUNDATION.md` §2.3 (48-byte `MSC1` payload, any-party
anchoring, quorum checkpoint signing context), §2.4.4 (force-exit
invariant items 1–3);
`SHIELDED-CONSENSUS-POOL.md` §1–§2.2 (federation-held state;
consensus alternative), §4 (M2 verify times at rings 16/64/256),
§5 (open data carrier), §8 (bridge peg-out custody gap);
`POC-MEASUREMENTS.md` §1 (401 / 400 / 0 vB measured peg and
in-pool figures), §8 (fixed exit denominations in the PoC);
`FEES.md` (43-byte P2TR output; 154 vB P2TR 1-in-2-out anchor);
`rust/crates/mastercoin-shielded/src/l1_bridge.rs`
(`split_canonical_denominations`, power-of-10 chunks) as cited in
§4.3 above. Bitcoin: BIP-65, BIP-68/112, BIP-340/341/342; inactive
proposals BIP-118 / BIP-119 / BIP-345 as named in §9.2/§10.4.
Public sources and this repo only.

---

*DESIGN EVALUATION — not built, not activated, not audited.
Status until `FORCE-EXIT.md`'s own process supersedes it: the
pool has no quorum-death exit, nothing here claims one, and no
document may claim more for #306 than §11.3's boundary permits.*
