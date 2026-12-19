# Ordering Registry — Specification (#306)

**SPECIFICATION — not built, not activated, not audited. This
document specifies the ordering registry for shielded BTC
transfers. It does not amend `FORCE-EXIT.md`,
`QUORUM-CHALLENGE.md`, or `ORDERING-CHALLENGE.md`, and nothing
in it is implemented unless a line cites a file that exists
today.**

**Status:** Specification pass written 18 Dec 2026 at the
maintainer's direction, implementing the rulings recorded in
§0.2 below. Base: `muse/20261217-306-ordering-challenge`
(draft PR #421, verdict NON-CUSTODIAL) on top of draft PR #419
(`QUORUM-CHALLENGE.md`, verdict MIXED) and the
`design/306-force-exit-complete` design (`FORCE-EXIT.md`).
Both challenge documents confirmed present at specification
time in `doc/mastercoin/design/`. Base HEAD at specification
time: `00ac186b3b8e66bd7008e695ab1350b16ac3da86` ("docs: #306
ordering-function challenge — evaluation (NON-CUSTODIAL
verdict)"). Job branch: `muse/20261218-306-registry-spec`.

**Citation convention:** §-citations are to `FORCE-EXIT.md`
unless another file is named. References in the forms
"QUORUM §x" and "ORDERING §x" are to `QUORUM-CHALLENGE.md`
and `ORDERING-CHALLENGE.md`. References marked "below" or
"above" are to this specification's own sections. Cost
figures copied from those documents or from
`POC-MEASUREMENTS.md` / `FEES.md` /
`SHIELDED-CONSENSUS-POOL.md` keep their measured/estimate
labels; every new figure below is an estimate derived from
those anchors by stated arithmetic, and is labelled as such.

**Question this specification answers.** QUORUM §5.2 isolated
one surviving collective surface — ordering-and-publication
for final off-chain shielded transfers — and ORDERING §5
showed that surface can be made non-custodial for safety:
Bitcoin-anchored, validity-carrying batches under a
deterministic parser fork-choice (its exhibit "OC"). What
exact function must be specified so that the exhibit is
implementable by independent parties, verified identically by
every parser, and operable with no designated, trusted, or
load-bearing publisher?

**Claim boundary.** Nothing here strengthens any public
claim. The §11.3 boundary governs every statement in this
specification, including its parameter defaults and worked
examples: this is a design specification under stated
assumptions, not an implementation, and no sentence here may
be quoted as claiming a quorum-death exit, a quorum-free
pool, a non-custodial ordering layer in production, or a
privacy guarantee beyond what §11.3 permits. In particular,
"final" in this document means **final in-layer at anchor
confirmation depth** (§2.1 below). It never means
final-before-confirmation, and it never means that a previous
holder's vault key has been revoked without rotation: the
§11.3 disclosure — operators can still refuse live service,
transfers inside a rotation epoch carry a disclosed
previous-holder-collusion exposure until rotation confirms,
and no privacy guarantee is quantified — applies unchanged
to every construction specified below. Wording that drops
the epoch exposure, upgrades "after anchor confirmation" to
"immediately", or presents any anonymity-set number below as
a guarantee exceeds what this specification establishes and
must not be published.

**One-sentence form, quotable only under that boundary:**
the registry specified below is a parser-verified,
Bitcoin-anchored log of validity-carrying transfer batches
— published by anyone, governed by earliest-confirmed-valid
fork-choice, holding no vault key and appearing in no vault
script — under which a shielded transfer is final in-layer
once its governing batch reaches finality depth, finality is
purchasable on demand by self-publication, and no publisher's
identity, cooperation, or survival is ever an input to
acceptance.

---

## 0. Conventions, rulings implemented, assumptions

### 0.1 Normative language and the two acceptance levels

MUST/MUST NOT mark parser-validity and wallet-conformance
requirements. SHOULD/SHOULD NOT mark operational policy whose
violation degrades latency, privacy, or cost but never
validity. The distinction is load-bearing throughout, so it
is fixed once here:

- **Parser validity** is the single global predicate of
  §1.5 below. Every conforming parser, given the same chain
  view and the same batch bytes, MUST reach the same verdict
  and the same governing root. Anything that cannot be made
  byte-identical across implementations MUST NOT be a parser
  validity input; it is demoted to policy wherever it appears
  below (verification scheduling, fetch strategy, fee bids,
  decoy sampling, `CLTV_T` acceptability, finality depth
  above the specified minimum).
- **Wallet acceptance** is stricter and local: the
  verify-before-acceptance duties of §9.3/§9.6 (T4) and §6
  item 2, plus the receipt-state display duties of §2.2
  below. A parser-valid batch can contain a note an honest
  wallet must still refuse — for example a note whose
  opening shows an amount different from its denomination
  (§1.3.3 below). Parser validity bounds what the log can
  do to everyone; wallet acceptance bounds what a sender can
  do to one recipient. Neither substitutes for the other.

All multi-byte integers in registry artefacts are unsigned
big-endian unless a field says otherwise. Embedded
`ShieldedTransferM2` bytes keep their existing canonical
serialisation (`serialize()` in
`rust/crates/mastercoin-shielded/src/shielded_m2.rs`, wire
version `0x22`) and are hashed and transported as opaque
canonical bytes. Bitcoin txids inside records are the
32-byte internal-order hash, as it appears in outpoint
serialisation; conversion to display order happens only at
node-API boundaries.

### 0.2 Maintainer rulings this specification implements

Recorded 18 Dec 2026; this specification implements them and
does not re-litigate them:

1. **Scenario A adopted.** Shielded transfers MUST be final
   for the recipient in-layer, without an L1 rotation. The
   ordering registry is therefore the surviving collective
   surface (QUORUM §5.2), and §1–§2 below specify the
   finality it delivers: exclusivity of the spent nullifier
   and spendability of the received note inside the shielded
   layer, effective at governing-anchor confirmation.
   Rotation (§9.4) remains what it was — the revocation
   mechanism for backing keys — and is specified here only
   as a recourse (§4) and an imported L1 event (§1.3.4), not
   as the transfer mechanism. ORDERING §2's boundary is
   restated at §2.1 below so the two finalities cannot be
   conflated by a reader of this document alone.
2. **Unbundling ratified** (QUORUM §6 item 2). The registry
   holds no vault keys, appears in no vault script, and
   takes no custody. Its only duty is attributable
   publication. §1.1 below turns this into checkable
   conformance clauses, and §3 audits the acceptance
   predicate input-by-input against them.
3. **Anonymity is a hard constraint.** Published ordering
   data is batched and denomination-uniform and adds no
   linkability between notes and holders beyond the
   already-disclosed exit-time leakage of §5. §5 below
   specifies the batch-composition rules that enforce the
   first two conjuncts, quantifies the third against §5's
   accounting, and states precisely where the residual
   narrowing lives. It claims no anonymity-set guarantee:
   §5's prohibition — "No anonymity-set number is claimed"
   — applies to every number in §5 below, which are
   candidate-set upper bounds and conditional estimates for
   structure comparison only.
4. **Drawbacks are engineering requirements.** The five
   drawbacks of Scenario A — provisional finality (D1),
   registry stall or death (D2), censorship (D3),
   publication privacy surface (D4), anchoring cost (D5) —
   are specified against in §2–§6, each with mechanisms,
   named parameters, and a terminal RESIDUAL or FORCED
   line. Nothing below "accepts" a drawback that a
   mechanism can shrink; where a residue is claimed forced,
   the forcing assumption is quoted.

Two commissioned spec items from QUORUM §6 item 3 are
discharged here: the parser-derived root's fixed derivation
(§1.2 below) and the exact `T(C, P_H)` encoding, including
what a script-path spend reveals and how payout-address
rotation interacts with `C` (§7 below). The spec batch
commissioned by ORDERING §6 item 3 is discharged in §1.3
(batch serialisation and replay), §1.4 (extended anchor
payload and carrier), §1.5.5 (verification-budget parameters
as local policy), and §1.6 (light-client path formats).

### 0.3 Assumptions inherited, unchanged

Every mechanism below is relative to QUORUM §1's list,
adopted verbatim: **A-SCRIPT** (stock Script/Tapscript
BIP-340/341/342, BIP-65; no covenants or introspection),
**A-BTC** (Mastercoin consensus cannot move real BTC; no
consensus change assumed for #306), **A-PROOF** (Triptych /
64-bit Bulletproofs / surjection / Schnorr-balance stack,
zero trusted setup; M2 wire objects as in `shielded_m2.rs`),
**A-DENOM** (fixed denominations, batched vault creation),
**A-LIVE** (the exit case assumes no live party beyond
holder and miner), **A-THREAT** (up to 2-of-3 operators —
and here, any publishers, mirrors, or counterparties —
actively malicious and live from day one, §9.1). Bitcoin
liveness in §9.1's exact sense is inherited by every latency
bound below: "some miner includes a fee-adequate, standard
transaction within the reaction window"; sustained
majority-hashrate censorship is out of scope there and here.
Latency bounds are therefore stated in **blocks** as the
normative unit; wall-clock paraphrases assume Bitcoin's
10-minute block target and are illustrative only.

The vault base is §9.3 as carried into §12 (holder-mandatory
cooperative path, holder-only `CLTV_T` path, NUMS internal
key, direct-to-vault peg-in), with QUORUM §3.2's
commitment-in-vault binding added by §7 below. Where
QUORUM's holder-only NQ variant would change a clause, the
clause says so in one line; specifying NQ as the base is a
maintainer decision this document does not take (§9 below).

### 0.4 Parameter discipline

A parameter is **genesis-fixed** if two parsers disagreeing
on it could derive different roots; **deployment policy** if
disagreement changes only latency or cost; **wallet policy**
if it changes only what one wallet displays or accepts.
Genesis-fixed parameters are serialised into the genesis
blob whose hash is `pool_id` (§1.2.1 below), so a parser is
never in doubt which deployment a batch belongs to: `pool_id`
disagreement is batch rejection, not a fork. The master
parameter table is §1.2.1; §6.4 restates the cost-bearing
subset with the trade each parameter moves. Every default
below is a concrete value chosen so the specification is
implementable without further invention; each default that
is really a product choice is flagged **[ratify]** and
collected in §9.

---

## 1. The registry function, exactly

### 1.1 What the registry is, and what it is not

**The registry is a function, not a party.** Concretely, it
is the following four objects and nothing else:

1. a **genesis parameter blob** defining one pool (§1.2.1);
2. a **canonical batch format** `B_e` carrying one epoch of
   state transition — deposits, transfers, and imports of
   L1 exit/rotation events (§1.3);
3. an **anchor format** `MSC2` committing each batch to
   Bitcoin block order (§1.4);
4. a **parser acceptance rule** — replay plus fork-choice —
   that every verifier applies identically (§1.5).

Whoever assembles and anchors a batch is its **publisher
for that epoch**. Publisher is an ephemeral role, in
ORDERING §5.2's R1/R2 sense: batch-assembly labour and data
mirroring, open to anyone, output accepted only after
independent replay. There is no publisher registry, no
publisher key in genesis, no publisher signature anywhere in
the acceptance predicate, and no requirement — cryptographic,
economic, or procedural — that two consecutive epochs share
a publisher. The word "registry" below always means objects
1–4; sentences about what "the registry" does are sentences
about what the parser rule computes.

Unbundling, as conformance clauses (ruling 2, §0.2). A
deployment conforms only if all of the following hold:

- **U1 (no keys).** No key whose holder is identified by
  the registry — there are none — can spend, co-spend, or
  block the spending of any vault. The keys that appear in
  vault scripts are exactly the holder key and, under the
  §9.3 base, the three operator keys of §7; operating a
  publisher or mirror requires none of them.
- **U2 (no script presence).** No vault leaf, anchor
  validity condition, or exit path references a batch, a
  root, an epoch, a publisher, or a mirror. Bitcoin Script
  never sees registry data. (This is also why ORDERING
  §3.3's observation holds: §10.4's obstacle D1, authorising
  roots *to Script*, does not bind here — roots are
  authorised to wallets by replay.)
- **U3 (no custody at any gate).** Admission to a batch is
  not admission to backing: a deposit's backing is the L1
  vault the depositor funded directly (§9.3), verified by
  parsers on L1 (§1.5, clause V6). Refusal to include a
  deposit refuses in-layer circulation, never the BTC
  (ORDERING §4, admission paragraph).
- **U4 (attribution only).** The one signature in the system
  that touches publication is the anchor transaction's own
  input signature, whose sighash commits to the `MSC2`
  output. It attributes; it never authorises (§1.4.3).

The five ordering sub-functions of ORDERING §2 map to this
specification as follows; no other registry duty exists:

| Sub-function | Discharged by | Performer |
|---|---|---|
| O1 state-root commitment | Root recomputed by replay (§1.2, §1.5) | Labour: publisher proposes, parsers derive |
| O2 transfer sequencing | Intra-batch validity (§1.5) + block order over anchors (§1.5.3) | Labour + selection (§4 prices selection) |
| O3 nullifier-set publication | Spent set derived from governing batches; paths against `null_root` (§1.6) | Anyone who kept the batches |
| O4 data availability | Hash-tier mirroring (§1.5.4, §3.3); §5.4 prices the full-tier variant | Anyone; falsification impossible, withholding only delays (§2, §4) |
| O5 equivocation resolution | Earliest-confirmed-valid successor (§1.5.3) | No performer: parser rule over public chain order |

### 1.2 State and the parser-derived root: fixed derivation

This subsection is the "parser-derived root's fixed
derivation" commissioned by QUORUM §6 item 3. QUORUM §3.4
exhibited the shape — "any party computes the root from
public chain data under a fixed derivation" — for L1-visible
state, and correctly observed that with off-chain transfers
retained the root is not derivable from L1 alone. The
derivation fixed here completes the exhibit for the
retained-transfer case: **the root is derived by replaying
governing batches from genesis, with L1 consulted directly
for the three state components L1 can settle (vault
existence and form, exit pairs, rotation pairs).** A root is
never asserted by anyone. A batch header carries the root
its publisher computed (§1.3.1), and clause V9 (§1.5)
accepts the batch only if the parser's own recomputation
equals it. Two parsers that ever disagree on a root have
found an implementation bug or a hash collision, not a
governance question (§8, vectors T1–T3).

#### 1.2.1 Genesis blob and `pool_id`

`pool_id` (32 B) is:

```
pool_id = SHA256("Mastercoin:RegistryPool:v1" || genesis_blob)
pool_tag = SHA256("Mastercoin:CheckpointPoolTag:v1" || pool_id)[..8]
```

The second line is the existing tag derivation
(`checkpoint_pool_tag` in `wal.rs`;
`PRIVACY-FOUNDATION.md` §2.3), reused so anchor scanning
keys registry and legacy checkpoints the same way.
`genesis_blob` is the concatenation, in this order, of:

| Field | Encoding | Default / rule |
|---|---|---|
| Format version | `u16` = 1 | This specification |
| `asset_id` | `u32` | The shielded asset whose notes are BTC-vault-backed; fixes the Pedersen asset generator `H_asset = asset_generator(asset_id)` (`secp256k1.rs`) **[ratify]** |
| Denomination table | `u8` count `n_denom`, then per entry `idx u8 \|\| D_sats u64` | `idx` 0-based ascending, `D` strictly ascending; table §6.5 gives the floor rule and an example profile **[ratify]** |
| NUMS internal key | x-only 32 B | `50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0` (BIP-341's nothing-up-my-sleeve point `H`); §7.2 |
| Operator key set | `u8` count = 3, then 3 x-only 32 B keys in fixed order | Deployment's §9.3 cooperative-path keys; under an NQ base this field is count 0 (§7.6) **[ratify]** |
| Anchor scan start `H_act` | `u32` block height | First height parsers scan for `MSC2` anchors of this pool **[ratify]** |
| `ENV_BYTES` | `u32` | Exact envelope length for every note created in this pool; 96 for the measured fixed-size v2 envelope profile (`POC-MEASUREMENTS.md` §7); a PQ-envelope profile sets its own fixed value **[ratify]** |
| `RING_PROFILE` | `u16` | Required Triptych ring size when enough notes exist; default 64 (measured verify 67.4 ms, `SHIELDED-CONSENSUS-POOL.md` §4); §1.3.3, §5.2 |
| `BATCH_MAX_TRANSFERS` | `u16` | 128 (§1.5.5) |
| `BATCH_MAX_DEPOSITS` | `u16` | 128 |
| `BATCH_MAX_IMPORTS` | `u16` | 256 (exit + rotation imports combined) |
| `BATCH_MAX_BYTES` | `u32` | 1,048,576 (canonical batch length cap) |
| `T_BATCH_BLOCKS` | `u16` | 6 — standing-publisher fill timeout (§2.3) |
| `BATCH_TARGET` | `u16` | 64 — standing fill trigger (§2.3) |
| `DA_WAIT_BLOCKS` | `u16` | 12 — data-resolution window (§1.5.4) |
| `FINALITY_MIN_DEPTH` | `u16` | 6 — minimum depth for the FINAL-IN-LAYER label (§2.1) |

Every field is genesis-fixed in the §0.4 sense except where
§1.5 explicitly demotes one to policy: the batch maxima are
validity (a batch exceeding them is invalid whoever anchored
it); `T_BATCH_BLOCKS` and `BATCH_TARGET` standing
behaviour is policy inscribed in genesis only so
that users can predict worst-case latency from `pool_id`
alone (§2.3) — a batch anchored early or small is valid
regardless; `DA_WAIT_BLOCKS` and `FINALITY_MIN_DEPTH` gate
the **finality judgement**, not governing-chain derivation
(§1.5.4). Changing any field is a new pool with a new
`pool_id`; there is no in-place parameter update, because
there is nobody authorised to sign one — that absence is
the U1/U4 posture applied to governance.

#### 1.2.2 State components

Parser state after epoch `e` is the tuple `S_e`:

1. **Note trees, one per denomination.** For each
   denomination index `d`, an append-only list of
   `(commitment C (33 B), note_pk (33 B), envelope)` and its
   incremental Merkle tree of depth 32 with the deployment's
   existing derivation, reused byte-for-byte (`merkle.rs`,
   which matches `poc/v2.py`):
   - leaf hash `SHA256(0x00 || C || note_pk)`;
   - node hash `SHA256(0x01 || left || right)`;
   - empty leaf `SHA256("Mastercoin:MerkleEmptyLeaf:v2")`,
     level zeroes built by repeated node hashing exactly as
     `zero_hashes()` does;
   - root and append by the frontier algorithm of
     `IncrementalMerkleTree::root()` / `append()`.
   Envelopes are **not** in the leaf hash (as today);
   envelope integrity comes from `batch_hash` (§1.3.5), so a
   mirror substituting an envelope breaks the batch hash,
   not merely a recipient's decryption. Leaf index within a
   denomination list — creation order — is the index space
   M2 `ring_indices` reference for transfers of that
   denomination (§1.3.3). Per-denomination trees are what
   make denomination-uniformity a structural property of
   proofs rather than a publisher's promise (§5.2).
2. **Nullifier spent set.** The set of 33-byte Triptych
   linking tags (`[u8; 33]`, the single canonical M2
   nullifier — P4-F7 in `shielded_m2.rs`) spent by
   governing transfers and by imported L1 exit/rotation
   pairs, with its sorted-set Merkle root derived in
   §1.2.3.
3. **Vault binding set.** One entry per admitted vault:
   `(outpoint, denom_idx, genesis commitment C0, bind_hash
   HC, exit_bind_hash HX)` with a status flag
   `live | consumed` (consumed by an imported exit or
   rotation spending that outpoint). `HX` (§7.1) is what
   later makes an L1 `(vault, nullifier)` pair
   *authenticated* rather than merely asserted (V5/V7).
   Its sorted-set root (§1.2.3) commits the one-vault↔one-
   genesis-note assignment on which deposit uniqueness
   (clause V6) rests — the registry-level form of QUORUM
   §3.2's Q2b exhibit, with the cryptographic binding
   itself inside the vault (§7).
4. **Counters:** epoch `e`; per-denomination note counts;
   nullifier count; binding count. Counters are redundant
   given 1–3 and exist so the root preimage (§1.2.4) binds
   cardinalities even where a tree construction is
   height-ambiguous.

Aggregate accounting (checked as clause V10): for each
denomination let `live_notes = notes created − unique
nullifiers spent` (attributed by the spending record, or
by the consumed binding for imports) and
`deficit = live_notes − live_bindings`. Honest operation
keeps `deficit == 0`. Exactly one event may raise it:
an authenticated exit (§1.3.4) of a vault whose genesis
note's nullifier was *already* spent in-layer — the
predecessor-exit race of §2.1, i.e. backing removed from
under a note chain that continues in-layer. The parser
records the deficit in the open (it is derivable from the
rooted state) rather than halting the log or silently
rebalancing counts; honest wallets detect the same event
per-note by lineage verification (vault spent on L1,
§7.5) whether or not any import carries it. No event may
make `deficit` negative, and no transfer mechanism
decreases it — a rotation rebind (§1.3.4) prevents new
deficit for its note, it cannot un-exit a vault. Per-note
assignment beyond genesis is *not* parser-visible and is
not claimed to be: Triptych hides which ring member a
nullifier spends, so after genesis the chain
vault→genesis-note→…→current-note is carried by
holder-to-holder openings and recipient verification
(§7.5), while the parser enforces the counting bound that
makes aggregate over-issuance impossible and aggregate
under-backing measurable. This is the division QUORUM
§3.4 priced for Q8 ("aggregate solvency is the conjunction
of per-vault checks"), with the counting conjunct now
mechanical and its one failure direction named.

#### 1.2.3 Sorted-set roots (nullifiers and bindings)

Both sets use one construction, parameterised by leaf
domain so the two trees can never be confused:

```
For a set with leaf-serialisation L(x) and domain bytes
(leaf_dom, node_dom, empty_seed):

  leaves   = [ SHA256(leaf_dom || L(x)) for x in set ],
             sorted ascending by L(x) byte order
  Z_0      = SHA256(empty_seed)
  Z_{k+1}  = SHA256(node_dom || Z_k || Z_k)
  level_0  = leaves
  level_{k+1}[i] = SHA256(node_dom || level_k[2i]
                                     || level_k[2i+1] or Z_k if absent)
  root     = the single element of the top level;
             for the empty set, root = Z_0

Nullifier tree: L(x) = x (33 B);
  leaf_dom = 0x02, node_dom = 0x03,
  empty_seed = "Mastercoin:NullifierEmptyLeaf:v1"
Binding tree:   L(x) = txid(32) || vout u32 || denom_idx u8
                       || status u8 (0=live, 1=consumed)
                       || C0(33) || HC(32) || HX(32);
  leaf_dom = 0x04, node_dom = 0x05,
  empty_seed = "Mastercoin:BindingEmptyLeaf:v1"
```

Sorting by serialisation makes membership and
non-membership both provable by adjacent-leaf paths (§1.6)
and makes the root independent of insertion history — two
parsers that applied the same governing batches in the same
order trivially agree, and a parser rebuilding from a
snapshot (§3.3) agrees with both. Rebuilding a sorted root
from scratch is `O(n log n)` per epoch in the naive form;
implementations may use any incremental structure whose
output is byte-identical to the construction above (output
identity, not algorithm identity, is the conformance bar —
vectors T2, §8).

#### 1.2.4 State root formula and genesis state

```
state_root(S_e) = SHA256(
    "Mastercoin:RegistryStateRoot:v1"
    || pool_id
    || epoch u32
    || n_denom u8
    || for each denom d ascending:
         d u8 || note_count_d u64 || note_root_d
    || null_count u64 || null_root
    || bind_count u64 || bind_root )
```

Genesis state `S_0`: epoch 0, all trees empty (note roots
are the depth-32 zero root `Z_32` of §1.2.2, `null_root`
and `bind_root` are their `Z_0` values), all counts 0. Its
root follows from the formula with no special case; vector
T1 (§8) fixes it for the example profile so independent
implementations meet at genesis before they meet anywhere
else.

Succession is strictly linear: a batch for epoch `e+1`
names `prev_root = state_root(S_e)` and is applicable only
to `S_e`. There is no skip, merge, or checkpoint-import
transition in parser validity. (Snapshot *bootstrap*, §3.3,
is a way to obtain `S_e` and check it against an anchored
root; it is not a state transition and creates no root.)

### 1.3 Batch format

#### 1.3.1 Canonical serialisation

A batch `B_{e+1}` is a byte string of length at most
`BATCH_MAX_BYTES` with this exact layout; any trailing byte,
length inconsistency, or non-canonical record ordering
(§1.3.5) is invalid, not malleable:

```
header:
  magic            "MSCB" (4 B)
  version          u8 = 1
  pool_id          32 B
  epoch            u32            (= prev epoch + 1)
  prev_root        32 B
  new_root         32 B           (publisher's computation; checked by V9)
  n_deposits       u16
  n_transfers      u16
  n_exit_imports   u16
  n_rotation_imports u16
sections, in this order, records sorted per §1.3.5:
  deposits         n_deposits × Deposit (§1.3.2)
  transfers        n_transfers × Transfer (§1.3.3)
  exit_imports     n_exit_imports × ExitImport (§1.3.4)
  rotation_imports n_rotation_imports × RotationImport (§1.3.4)
```

`batch_hash = SHA256(B)` over the entire canonical byte
string. Records carry no publisher field, no timestamp, and
no fee data: identical record sets serialise to identical
bytes in anyone's hands, which is what makes
re-anchoring by a substitute publisher (§3) a byte-level
non-event and submission receipts (publisher attestations,
fee bids) necessarily out-of-band metadata. A mirror serves
batches by content address: the logical request is
`FetchBatch(batch_hash) → bytes`, and the response is
self-verifying by one hash.

The nullifier set and state-root transition the tasking
names as the batch's content are, in this format, not
carried as separate payloads: they are **derived**. The
nullifiers a batch spends are exactly the `nullifier`
fields of its transfer records plus its imports; the root
transition is exactly `(prev_root, new_root)` with `new_root`
recomputed by replay. Carrying derived values redundantly
would create two definitions of the same transition and a
divergence class where they disagree; the format therefore
commits to the inputs of the transition and lets one
derivation (§1.5.2) produce both outputs. For operator
convenience a mirror MAY serve a per-epoch index
`(new nullifiers, new commitments)` extracted from the
batch; it is a cache, verifiable against the batch, never
an input.

An **empty batch** (all counts zero) is well-formed:
transition is the identity on trees, epoch still increments,
`new_root` differs from `prev_root` only through the epoch
in the root preimage. Empty batches exist for the
constant-rate publication profile (§5.3, §6.3); under the
default activity-triggered profile publishers simply never
create them. Validity accepts them unconditionally so the
parser rule does not fork by profile.

#### 1.3.2 Deposit records (peg-in admission)

A deposit admits one freshly funded vault as one genesis
denomination note:

```
denom_idx        u8
vault_txid       32 B (internal order)
vault_vout       u32
holder_pubkey    32 B (x-only P_H, §7)
cltv_t           u32 (block height; §7.2)
commitment       33 B (C0)
note_pk          33 B
bind_hash        32 B (HC, §7.1)
exit_bind_hash   32 B (HX, §7.1)
envelope         ENV_BYTES bytes (fixed, no length prefix)
amount_proof     65 B (SchnorrProof serialisation, shielded.rs)
```

Semantics and proof statement. Let `D = DENOMS[denom_idx]`
in sats, interpreted as the note amount in atomic units of
`asset_id` (1 sat of vault value ↔ 1 atomic unit; the
genesis denomination table is the only place this peg is
stated, and vault value equality is checked on L1 in sats).
`amount_proof` proves knowledge of the blinding `r` with
`C0 = D·H_asset + r·G` — i.e. a Schnorr proof
(`prove_schnorr` / `verify_schnorr`, 65-byte form) for the
point `C0 − D·H_asset` with respect to `G`, under context

```
SHA256("Mastercoin:RegistryDeposit:v1" || pool_id
       || vault_txid || vault_vout u32 || denom_idx u8 || C0)
```

so a proof cannot be replayed across pools, vaults, or
denominations. No range proof is needed: the statement is
equality to a public `D`, not membership in a range.

A note on what the deposit discloses: `(vault outpoint ↔
C0, P_H, CLTV_T)` becomes known to every mirror client.
This is §5's already-priced existence disclosure in precise
form (segregated vaults make live counts per denomination
and funding times public; §9.6's anchored binding proof
already commits commitment↔vault in the root). It discloses
no holder identity: `P_H` MUST be freshly generated per
vault by conforming wallets (reuse links vaults and is a
wallet bug, in the same class as payout-address reuse in
§5), and nothing in the record names a person, an L1
address beyond the vault itself, or any future recipient.

#### 1.3.3 Transfer records (the BTC denomination profile)

```
denom_idx        u8
m2_len           u32
m2_bytes         m2_len bytes (ShieldedTransferM2::serialize())
```

The registry imposes a denomination profile on the general
M2 form. A transfer record is parser-valid only if the
deserialised M2 object satisfies, in addition to M2's own
verification (`verify` in `shielded_m2.rs`):

- `pool_id` inside the M2 object equals the registry
  `pool_id`, wire `version == 0x22`;
- exactly **1 input and 1 output**; `exits` empty. A BTC
  denomination note is a bearer unit: it is spent whole,
  into exactly one note of the same denomination. Payments
  spanning several notes are several records; denomination
  splitting/merging happens at the vault layer (holder
  split under §9.3 path 1 into smaller vaults, admitted as
  fresh deposits), never in-layer. This restriction is what
  makes the counting invariant of §1.2.2 exact and every
  batch denomination-uniform by construction (§5.2).
  Zero-value dummy outputs (the v2 fixed-arity device) do
  not exist in this profile: padding lives at batch level
  (§5.3), where it cannot create unbacked note-tree entries.
- the input's ring references the note list of `denom_idx`
  **as of `S_prev`** (the state at `prev_root`), indices
  strictly ascending and in range — M2's existing
  requirement, with the per-denomination list as the
  `pool_notes` argument to `digest()`/`verify()`. Notes
  created by this same batch, as deposits or outputs, are
  **not spendable until the next epoch** (no intra-batch
  chaining). Append-only lists keep indices stable forever,
  and the M2 digest binds `(index, C_i, note_pk_i)` but no
  epoch or root, so a transfer that loses a fork-choice race
  remains byte-valid for re-batching onto the successor
  state (§1.5.3) — an exhibited property of the existing
  digest construction, not a hope.
- ring size is `min(RING_PROFILE, largest power of two ≤
  note_count_denom(S_prev))` and at least 2 when the list
  has at least 2 notes; a denomination with a single live
  note cannot transfer in-layer (its holder's mechanism is
  rotation or exit, §4). Early-pool small-ring weakness is
  stated quantitatively in §5.4, not hidden by a nominal 64.
- the output envelope length is exactly `ENV_BYTES`; M2's
  deserialiser cap (`MAX_WIRE_ENVELOPE_BYTES`) is necessary
  but not sufficient — the profile equality is a registry
  validity clause, so envelope-size fingerprinting between
  records in one pool is impossible.
- the input nullifier (33 B) is not in the spent set at
  `S_prev`, is unique within the batch across transfers and
  imports, and is not the nullifier of any authenticated `(vault, nullifier)` pair (§1.3.4)
  L1 pair confirmed at or below the anchor height (§1.5.2,
  step P2 — the §7 "exit visible at or before the spend's
  anchor height wins" rule, made parser-mechanical).

What 1-in/1-out plus hidden amounts does and does not
guarantee: balance and range proofs conserve total value,
and issuance proofs (§1.3.2) fix genesis amounts at `D`, but
a sender can still construct a parser-valid transfer whose
output opens to an amount different from `D` by balancing
it against a second mis-amounted transfer of their own
notes. They cannot create value: vault counting (§1.2.2)
caps exitable notes per denomination at live vaults, and
each vault pays exactly `D` once. The mis-amounted note's
victim is its recipient, and the defence is the standing
one — the recipient recomputes the commitment from the
opening and refuses before accepting (T4, §0.1). Registry
validity therefore does not, and under A-PROOF amount-hiding
cannot, certify per-note amounts; any implementation copy
suggesting otherwise overclaims against §5 below as well as
here.

#### 1.3.4 Import records: exits and rotations observed on L1

Exits and rotations are Bitcoin events, not registry
proposals. Imports exist so the in-layer spent set and
binding set learn, in batch order, what parsers can
already see on L1. The subtlety is authentication: a
`(vault, nullifier)` pair is registry-effective only if
the nullifier is the one bound to *that* vault, and a
bare assertion of pairing must never burn a stranger's
note. Exit transactions therefore carry the §7.1
exit-opening in an `OP_RETURN` output `MSCX` (the pair
publication §9.3 path 2 and §9.5 require; the carrier
bytes are fixed here):

```
MSCX payload (69 B): "MSCX" (4 B) || nullifier (33 B)
                     || exit_blinding x (32 B)
```

An `MSCX` in a transaction spending vault `V` is an
**authenticated pair** iff
`SHA256("Mastercoin:VaultExitBind:v1" || nullifier || x)`
equals the `HX` in `V`'s binding record (§1.2.2). Any
other `MSCX` — wrong vault, invented nullifier, missing
or wrong `x`, or in a transaction spending no bound
vault — is ignored for ordering, per §9.5: the
authenticated pair, never the nullifier alone and never
an arbitrary vault spend, is the event. (An L1 spend of a
bound vault without an authenticated pair is still a
public fact recipient wallets check during lineage
verification, §7.5; it just cannot move the spent set.)
Authenticated pairs are effective for ordering from their
L1 confirmation height (clause P2), imported into a batch
yet or not, because every parser can authenticate them
from chain + binding state alone.

**ExitImport** (whole-note exit; partial multi-vault
exits are one import per vault):

```
vault_txid 32 B || vault_vout u32 || nullifier 33 B
|| exit_txid 32 B || exit_height u32
```

Parser-verified against its own chain view (V7): the
transaction confirmed at `exit_height`, spends the named
vault, and carries an authenticated `MSCX` for the named
nullifier. Effect: binding flips `live → consumed`; the
nullifier enters the spent set **unless already present**
— the already-spent case is the predecessor race, which
increments the denomination's deficit (§1.2.2) instead of
double-counting, and is a valid import precisely so the
deficit is recorded rather than left to inference. The
denomination is read from the binding, not the record.

**RotationImport** (§9.4 rotation observed after the
fact), in two kinds because rotation serves two distinct
acts and confusing them double-counts:

```
kind              u8   (0 = transfer-rotation,
                        1 = rebind-rotation)
old_vault_txid    32 B || old_vault_vout u32
old_nullifier     33 B || old_exit_blinding 32 B (x_old)
rotation_txid     32 B || rotation_height u32
new_vault_vout    u32  (output index inside rotation_txid)
new_holder_pubkey 32 B || new_cltv_t u32
new_commitment    33 B || new_note_pk 33 B
new_bind_hash     32 B || new_exit_bind_hash 32 B
kind 0 only:      new_envelope ENV_BYTES
                  || new_amount_proof 65 B (§1.3.2 statement)
```

Common verification (V7): the rotation transaction
spends the old vault and creates, at `new_vault_vout`, an
output of the old binding's exact denomination whose key
recomputes from `T(new_commitment, new holder, new
CLTV_T, new HC, new HX)` (§7); `old_nullifier` +
`old_exit_blinding` authenticate against the old binding's
`HX` exactly as `MSCX` does (rotations need no
`OP_RETURN` of their own — the import record carries the
opening, now safe to publish because the old binding is
dead). Kinds then differ:

- **Kind 0, transfer-rotation:** the rotation *is* the
  transfer (§9.4, §4 rung 3). `old_nullifier` MUST be
  unspent in `S_prev`. Effect: old nullifier spent, old
  binding consumed, new note appended as genesis note of
  the new vault, new binding live. The recipient's
  backing finality came from the rotation's own L1
  confirmation, earlier than and independently of this
  import; in-layer spendability starts at the import's
  epoch + 1 like any creation.
- **Kind 1, rebind-rotation:** the note already moved
  in-layer (its holder sits in `ROTATION-PENDING`,
  §2.2) and rotation now catches the backing up.
  `old_nullifier` MUST already be in the spent set and
  `new_commitment` MUST already exist in the
  denomination note tree with `new_note_pk` matching its
  leaf. The new vault binds that *existing* current note
  as its genesis commitment (§7.5). Effect: old binding
  consumed, new binding live, **no note appended, no
  nullifier added** — counts are untouched, only backing
  assignment moves. A kind-1 attempt naming a commitment
  not in the tree (the double-use race, where the
  in-layer spend went to someone other than the rotation
  recipient) is invalid for state; the rotation
  recipient's remedy is the vault itself, which names
  them on L1 regardless of what the registry can record.

Anyone can import anyone's confirmed exit or rotation:
records are L1-checkable and their effect aligns state
with public fact. There is no false import, because V7
has no uncheckable component; griefing is bounded to
paying anchor fees to publish true statements early
(§4.1).

#### 1.3.5 Canonical ordering inside sections

- Deposits: ascending `(vault_txid, vault_vout)`.
- Transfers: ascending `SHA256(denom_idx || m2_bytes)`.
  Hash order is a public, publisher-independent shuffle:
  the note-append order it induces (transfer outputs append
  to their denomination trees in this order, after deposits)
  carries no publisher signal and no submission-order
  signal, in the spirit of the prototype's shuffled epoch
  flush (`POC-MEASUREMENTS.md` §7) but deterministic, so
  record-set equality implies batch byte equality.
- ExitImports, RotationImports: ascending
  `(height, txid)` of the L1 event.
- New-note append order across the batch is therefore:
  deposits (sorted), then transfer outputs (hash order),
  then rotation new notes (event order), each into its
  denomination tree. Orderings by sender, recipient,
  submission time, or fee bid appear nowhere in validity.

### 1.4 The anchor: `MSC2`

#### 1.4.1 Payload and transaction template

ORDERING §3 defined OC's anchor as committing
`(prev_root, new_root, batch_hash)` and costed a 112-byte
extended payload that exceeds this codebase's
`MAX_OP_RETURN_RELAY = 83` bytes. The payload fixed here
commits strictly less and loses nothing: `prev_root` and
`new_root` are inside the batch header and are checked by
replay (V2, V9), so L1 needs to order only the batch
identity:

```
MSC2 payload (48 B):
  "MSC2" (4 B) || pool_tag (8 B) || epoch (u32 BE) || batch_hash (32 B)
```

48 bytes is the `MSC1` payload length, with `batch_hash`
in the state-root slot and a distinct magic, so existing
anchor-scanning shapes (`wal.rs` codec, `L1AnchorVerifier`
keying by `(pool_tag, epoch)`) carry over with a new magic
arm; `MSC1` checkpoints of the legacy federation pool are a
different deployment's objects and parsers of either ignore
the other. One payload decision thereby serves ORDERING §6
item 3's carrier question for the hash tier: standard
`OP_RETURN`, relayable under the 83-byte limit, publicly
scannable by magic from `H_act`.

Anchor transaction template (validity-relevant parts only):
one or more publisher-funded inputs (at least the first
signed so its sighash covers all outputs), outputs in any
order containing exactly one zero-value `OP_RETURN` with
the 48-byte `MSC2` payload, plus publisher change;
`nSequence` signalling BIP-125 opt-in RBF is REQUIRED on at
least one input so the publisher — or only the publisher,
§2.3 — can fee-bump; anyone else's fee remedy is CPFP from
an output they control, which for a foreign anchor means
anchoring the same `batch_hash` themselves (§3). A tapret
commitment (154 vB estimate, `FEES.md`) was considered and
is **not** specified: its 16 vB saving (§6.1) buys
non-scannability — parsers could not discover anchors
without per-transaction opening data, reintroducing a
served-discovery dependency for the one object that must be
findable by pure chain scan. At least one anchor form must
be permissionlessly *findable*, not merely broadcastable;
`MSC2`-in-`OP_RETURN` is that form, and this specification
defines no other.

Parsers locate anchors by scanning blocks from `H_act` for
`OP_RETURN` outputs whose payload parses as `MSC2` with the
deployment `pool_tag`. An anchor's chain position for
fork-choice is `(block_height, tx_index_within_block)`
 (§1.5.3). Anchors naming an epoch already governed, a
`batch_hash` already anchored, or a different `pool_tag`
are non-events (recorded for attribution history, ignored
for state).

#### 1.4.2 Attributable publication

Attribution (U4) is a three-part, anyone-checkable claim:
**the anchor transaction proves that whoever controls its
funding input keys published this `batch_hash` at this
height.** The sighash covers the `MSC2` output, so the
commitment cannot be transplanted into another party's
transaction, and the height is Bitcoin's own timestamp.
Publisher identity in this system is therefore exactly, and
only, "the key(s) that funded anchor `txid`" — pseudonymous,
per-anchor, and sufficient for every accountability purpose
the design has: which funding key anchored a censoring or
equivocating *candidate* is publishable evidence
(§9.6's detection standard, now with resolution attached),
while no acceptance clause anywhere asks who it was.

Two optional, explicitly non-validity attributions may ride
alongside a batch in mirror metadata (`BatchEnvelope`
trailer, outside the hashed bytes): a long-lived publisher
identity key's BIP-340 signature over
`"Mastercoin:RegistryPublish:v1" || pool_id || batch_hash`,
and submission receipts. Either may inform reputation,
fee settlement, or a user's choice of standing publisher.
Neither may be consulted by the acceptance rule, and a
parser that cannot obtain them MUST behave identically to
one that can. Specifying them here rather than omitting
them has one purpose: to give operational attribution a
named home *outside* validity, so no future draft smuggles
it inside.

### 1.5 The acceptance rule

Notation: `G_e` is the parser's governing batch for epoch
`e` (`G_0` is genesis, no batch), `root_e =
state_root(S_e)`. "Chain view at height `h`" means the
parser's best-chain headers, blocks, and UTXO state as of
`h`, under the pool's standing finality assumption for
reorg scope (§2; `SHIELDED-CONSENSUS-POOL.md` §2.2's
rollback discipline applied at parser level).

#### 1.5.1 Validity clauses (batch-local)

Candidate batch `B` with anchor at height `h_a` is **valid
as a successor of `S_prev`** iff all of the following hold.
Failure of any clause makes `B` a non-event for state,
whoever anchored it and however early it confirmed — the
validity gate ORDERING §3.1 refutes anchor-race squatting
with.

- **V1 Form.** `SHA256(B)` equals the anchored
  `batch_hash`; `B` parses under §1.3.1 with no trailing
  bytes; section orderings are exactly §1.3.5; counts
  respect `BATCH_MAX_*`; `len(B) ≤ BATCH_MAX_BYTES`.
- **V2 Succession.** Header `pool_id` is this pool, `epoch
  = prev_epoch + 1`, `prev_root = state_root(S_prev)`.
- **V3 Intra-batch uniqueness.** No nullifier is newly
  spent twice across transfers and imports (the
  already-spent exit case of §1.3.4 spends nothing new);
  no vault outpoint appears in two deposits, or in a
  deposit and any import, or in two imports; no commitment
  duplicates an existing note commitment of its
  denomination or another new commitment in `B` (kind-1
  rotation imports reference an existing commitment and
  create none).
- **V4 Transfer soundness.** Each transfer satisfies every
  bullet of §1.3.3 and its M2 proofs verify against
  `S_prev`'s note lists (Triptych membership and linking
  tag, Bulletproof ranges, surjection to `asset_id`,
  Schnorr balance) — full replay, no skipped proof class.
- **V5 Spent freshness.** Each transfer nullifier (and
  each kind-0 rotation's old nullifier) is absent from
  `S_prev`'s spent set, and — evaluated in the parser's
  chain view at `h_a` — is not the nullifier of any
  **authenticated** `MSCX` pair (§1.3.4) confirmed at
  height `≤ h_a`, imported or not. Unauthenticated
  `MSCX` bytes have no validity effect anywhere. Exit
  imports are exempt from freshness by definition;
  their duplicate-nullifier case is the §1.2.2 deficit
  event.
- **V6 Deposit soundness.** For each deposit, in chain
  view at `h_a`: the outpoint exists, is unspent, has
  value exactly `D(denom_idx)` sats, confirmed at height
  `≤ h_a`; it has no entry in `S_prev`'s binding set (one
  vault backs one genesis note, ever); its output key
  equals the BIP-341 recomputation from genesis parameters
  and `T(C0, P_H, CLTV_T, HC)` (§7.3); `amount_proof`
  verifies under §1.3.2; `CLTV_T` strictly exceeds the
  funding confirmation height (sanity only — schedule
  acceptability is wallet policy, §7.3).
- **V7 Import soundness.** Each import verifies against
  the parser's chain view exactly as specified in §1.3.4
  (including `HX` authentication), the imported vault has
  a `live` binding in `S_prev`, and for kind-1 rotations
  the existing-commitment and already-spent conditions
  hold. An import of a foreign or already-consumed vault
  makes the batch invalid; it is never silently dropped,
  because silent dropping would let two parsers with
  different chain views derive different states from one
  batch.
- **V8 Root recomputation (transition).** Applying the
  replay algorithm of §1.5.2 to `S_prev` and `B` yields a
  state `S'` without error.
- **V9 Root honesty.** `state_root(S')` equals header
  `new_root`.
- **V10 Conservation.** For every denomination,
  `deficit(S') ≥ 0` and `deficit` increases only via the
  §1.2.2 already-spent exit event (by exactly 1 per such
  import in `B`); all other records preserve it.

Clauses V8–V10 overlap deliberately: V9 binds publisher
computation, V10 binds the accounting the publisher cannot
be relied on to have checked, and the redundancy costs one
root comparison.

#### 1.5.2 Replay algorithm (normative order)

```
P0  S := clone(S_prev); spent_new := ∅
P1  Verify imports first as facts (V7), collecting
    newly-spent nullifiers into spent_new — their L1
    heights precede h_a, so they win every tie inside
    this batch.
P2  Chain cross-check (V5 second conjunct): collect
    authenticated MSCX pairs in chain view at h_a (the
    spent vault input identifies the binding record; the
    HX check authenticates). If any authenticated pair's
    nullifier is spent by a transfer (or kind-0 rotation)
    in B, B is INVALID — a transfer racing its own note's
    authenticated exit loses (§7's A6 rule). Pairs whose
    ExitImport is in B are the same fact arriving by the
    front door. Unauthenticated MSCX outputs are skipped.
P3  Verify transfers against S_prev (V4), each nullifier
    ∉ spent(S_prev) ∪ spent_new; add to spent_new.
P4  Apply, in §1.3.5 append order: deposit notes and
    bindings (live); transfer output notes; rotation new
    notes and bindings (live). Flip bindings consumed by
    imports; insert spent_new into the spent set.
P5  epoch := prev_epoch + 1; recompute all roots (§1.2).
```

Ordering inside replay matters only where the algorithm
says it does: verification contexts are `S_prev` throughout
(so records cannot spend each other's outputs), while
application order fixes note indices. Any implementation
whose clause outcomes and final roots match this algorithm
on the §8 vectors conforms, whatever its internal order.

#### 1.5.3 Fork-choice over anchored candidates

Governing succession is defined inductively, exactly as
Bitcoin resolves competing chains and for the same reason:
block order is the one total order every parser recomputes
without asking anyone (ORDERING §3.1).

1. Candidates for epoch `e+1` are all anchored batches with
   header epoch `e+1`, in chain order
   `(height, tx_index)`.
2. `G_{e+1}` is the **first candidate in chain order that
   is valid as a successor of `S_e`** (§1.5.1) **and whose
   bytes the parser has obtained** (§1.5.4 governs the
   not-yet-obtained case; it delays finality judgements,
   never validity outcomes).
3. Later valid siblings for the same epoch do not fork
   state. Their records that still verify against the new
   governing state may be re-batched by **anyone** into
   epoch `e+2` candidates without any cooperation from —
   or even knowledge of — their original submitters:
   transfers because the M2 digest binds no epoch
   (§1.3.3), deposits while their vaults remain unspent
   and unbound, imports while unconsumed. Records killed
   by the governing batch (double-spent nullifiers) die;
   §2.1 defines what their recipients' wallets must say.
4. A candidate whose `prev_root` cannot match by the time
   its epoch is governed (orphaned by rule 2 landing
   elsewhere) is discarded for state and retained only as
   attribution history. Candidates for future epochs
   anchored early are parked and evaluated when their
   parent epoch governs.
5. **Reorgs.** If the best chain reorgs past an anchor,
   the parser unwinds governing epochs to the last epoch
   whose anchor survives, discards states accordingly, and
   resumes. Receipts in unwound epochs revert down the
   states of §2.2; nothing is final that a reorg to the
   parser's own finality depth can reach, which is
   precisely why finality is depth-gated (§2.1) and why
   deep-reorg behaviour is inherited from the pool's
   standing finality assumption rather than newly specified
   here (§7 of FORCE-EXIT names deep reorg + quorum death
   as a disclosed tail; the registry neither worsens nor
   repairs it).

Equivocation under this rule is **resolved, not merely
detected** (O5): two incompatible anchored roots for one
epoch cannot both govern, the loser is identified by public
arithmetic, and its publisher is identified by §1.4.2.
This retires §9.6's "detection, not prevention" posture for
state roots — substantially, by moving the disputed object
from a signature to a derivation.

#### 1.5.4 Data availability in the acceptance rule

The hash tier (ORDERING §3.4) is normative here: batch
bytes live off-chain, content-addressed by `batch_hash`;
anchors are on-chain. Availability enters the acceptance
rule at exactly two points, and at both its failure is
delay, never falsehood:

- **A candidate whose bytes the parser has not obtained is
  unevaluated, not invalid.** It cannot become `G_{e+1}`
  for that parser yet (rule §1.5.3.2), and — the clause
  that keeps two honest parsers from diverging silently —
  **no receipt in a later epoch, or in a later-anchored
  sibling, may be judged FINAL-IN-LAYER (§2.1) while an
  earlier-anchored candidate for a governing-or-earlier
  epoch remains unevaluated and unexpired.** A candidate
  **expires for finality purposes** when the parser's chain
  height reaches `h_a + DA_WAIT_BLOCKS` without the bytes
  having been obtained despite the fetch duties of §3.3:
  it is then skipped for finality judgements. If its bytes
  surface later and it is valid and earlier than the
  governing sibling, fork-choice applies as written and
  the parser re-governs that epoch, demoting affected
  receipts (§2.2) — a disclosed, bounded tail whose
  trigger costs the adversary an anchor fee plus
  `DA_WAIT_BLOCKS` of total data suppression against the
  victim parser, and whose full elimination is exactly
  what the full on-chain data tier buys (§5.4). Validity
  itself has no expiry: bytes that arrive in a year, hash
  correctly, and replay are what they always were.
- **Fetch is verify-then-trust-nothing:** bytes are
  accepted as a candidate's body only if their SHA-256
  equals the anchored `batch_hash` (V1). Mirrors therefore
  cannot falsify; they can only withhold, be wrong about
  availability, or serve stale indexes. Every object in
  §1.6 has the same shape against anchored roots.

`DA_WAIT_BLOCKS = 12` (≈2 hours at target spacing) is
chosen against the fetch it gates: a maximal batch is
1 MiB, a typical full batch ≈225 KiB (§6.2), obtainable
from the publisher, any mirror, or any wallet that holds a
record in it (§3.3's retention duty makes that set large by
construction). It is a finality-judgement parameter, not a
validity parameter, precisely so that a censored network
path cannot be converted into a state fork — only into
honest, displayed waiting.

#### 1.5.5 Verification budgets and parser DoS bounds

Full replay is priced by measured proof verification:
52.6 / 67.4 / 124.1 ms per M2 transfer at rings 16 / 64 /
256, single thread (`SHIELDED-CONSENSUS-POOL.md` §4). At
this profile's defaults (ring 64, `BATCH_MAX_TRANSFERS`)
one maximal candidate costs ≈8.6 s single-threaded
(estimate: 128 × 67.4 ms, linear in the measured figure;
proofs are independent and parallelisable, deposits and
imports are hashing plus L1 lookups by comparison). The
specification bounds adversarial inflation of that cost
without letting local budgets leak into validity:

- Batch maxima (validity, §1.2.1) cap work per candidate.
- Candidates are evaluated in chain order and evaluation
  for an epoch stops at the first valid governing batch
  (siblings need root comparison only if re-batching is
  attempted); adversarial replay load per epoch is thus
  bounded by anchor fees actually burned on *invalid*
  candidates preceding the valid one — ORDERING §3.1's
  spam-pricing argument, with the per-candidate price fixed
  in §6.1.
- Cheap screens MUST precede proof verification in any
  sane implementation and are validity-neutral: V1/V2/V3
  (hash, succession, uniqueness) reject garbage for the
  cost of parsing.
- A parser MAY defer replay of far-future or excess
  candidates (`CANDIDATE_REPLAY_POLICY`, local, e.g.
  wall-clock budget per epoch). Deferral delays that
  parser's governing advancement and all finality
  judgements downstream of it; it MUST NOT change any
  validity outcome once replay occurs, and wallets MUST
  surface the staleness (§2.2 state S-UNKNOWN-STATE).

This is the parser-level analogue of
`SHIELDED-CONSENSUS-POOL.md` §4's per-block verification
cap, with the cap split honestly: the part that must be
uniform (batch maxima) is consensus-shaped between parsers;
the part that is a resource decision (scheduling) is local
and labelled.

### 1.6 Light-client and mirror objects

The following objects let a wallet verify individual facts
against a governing root without full replay. They inherit
the full-node/light-client division ORDERING §3.3 describes
(sound given the root; the root's validity is established
by whoever replays, cross-checkable via fork-choice), and
every one is self-verifying — a mirror's only powers are
withholding and staleness.

- **Note membership:** `(denom_idx, index u64, C, note_pk)`
  plus the depth-32 sibling list of `MerkleProof`
  (`merkle.rs`: index + 32 × 32 B siblings), checked by
  `verify_merkle_proof` against `note_root_d` extracted
  from — and the state root recomputed over — the governed
  `state_root` preimage (§1.2.4). Mirrors MUST serve the
  root preimage components alongside paths; a path against
  a component root the client cannot tie to an anchored
  batch's recomputed `state_root` proves nothing. (M2
  transfer *construction* needs the note list data itself
  for ring selection; that is `FetchNotes(denom, from_index)`
  returning `(C, note_pk, envelope)` entries whose leaf
  hashes the client folds into the served indices' paths —
  bytes for building, paths for trusting.)
- **Nullifier spent / unspent:** membership path in the
  §1.2.3 sorted tree `(sorted_index u64, leaf_count u64,
  siblings bottom-up with explicit side bits)`;
  non-membership by predecessor and successor leaves with
  their paths, or the appropriate boundary form at set
  edges. A recipient's freshness check (§2.2) is exactly a
  non-membership proof at the governing root before spend,
  plus governing inclusion after.
- **Vault binding:** membership path in the binding tree
  for `L(binding)`, giving light verification of §9.6's
  required (commitment ↔ vault) inclusion proof — here
  discharged against `bind_root` inside a replay-derived
  root rather than an operator-signed checkpoint, which is
  the whole of the improvement §12 item 4 asked for.
- **Epoch headers:** `(epoch, batch_hash, anchor height,
  prev_root, new_root)` chains, verifiable by anchor scan;
  the light client's map of what to fetch full batches for
  when it chooses to upgrade a judgement.

Transports for these objects and for `FetchBatch` /
record submission are **not specified** (the prototype's
HTTP surface, `PRIVACY-FOUNDATION.md` §2.3, is one
realisation). Content addressing and root-checkability
make transport choice validity-irrelevant; it remains
privacy-relevant, and §5.6 states what is and is not
claimed there.

---

## 2. Drawback D1 — provisional finality, engineered down

### 2.1 The two finalities, kept distinct

**FINAL-IN-LAYER.** A transfer is final in-layer for its
recipient at parser height `h` iff: (i) its record is in
governing batch `G_e`; (ii) `G_e`'s anchor is at depth at
least `FINALITY_MIN_DEPTH` (default 6 blocks, genesis) in
the parser's best chain; (iii) no earlier-anchored
candidate for any epoch `≤ e` is unevaluated-and-unexpired
in the §1.5.4 sense; and (iv) no **authenticated**
`(vault, nullifier)` pair (§1.3.4) spending the same
nullifier is confirmed at height `≤` the anchor height
(the V5 condition). An authenticated pair confirmed
*after* the anchor is the predecessor-exit race: it does
not un-finalize the note in-layer, it destroys its backing
— a backing-axis catastrophe (§2.2), recorded as deficit
when imported (§1.2.2), and the reason final-in-layer and
backing-revoked are different words below. Finality
in this sense delivers QUORUM §3.5's exclusivity — at
acceptance time, no execution also finally accepts the
same note value elsewhere — *at confirmation*, the only
point ORDERING §1's lemma permits it without trust (§2.5).
The received note is spendable onward in-layer from epoch
`e+1` (§1.3.3's no-chaining rule), and every parser will
verify spends of it against the same governing list.

**Backing-revoked finality** is a different property,
unchanged from §9.4: the previous holder's vault key is
cryptographically dead only when the vault has rotated to
the recipient (UTXO consumption), because stock Script in
an unspent vault cannot learn that its named holder changed
off-chain (R-A3, §11.1). Registry finality orders the
note layer; it does not, and ORDERING §2 already warned it
must not be read to, revoke vault keys. Before rotation,
the recipient holds a final in-layer note whose backing
vault names a predecessor: the predecessor alone cannot
spend it (path 1 needs 2-of-3 operators as well; path 2
needs `CLTV_T` and the *predecessor's* key, whose exercise
publishes an authenticated `MSCX` pair that clause P2
makes lose to any governing in-layer spend ordered
at-or-before its confirmation — and wins against later
ones only by the backing-axis damage above, never by
un-ordering the note; the window and collusion forms are
exactly R-A3/R-A1 as disclosed). Wallets MUST present these as two facts
(§2.2), and product language that merges them into
"settled BTC" violates the claim boundary (§0).
Scenario A's ruling — final for the recipient in-layer
without an L1 rotation — is satisfied in the first sense,
which is the sense QUORUM §5.2 and ORDERING §5 gave it; any
stronger reading is refuted by §9.4, not merely
unspecified here.

### 2.2 Wallet-visible states (conformance)

Note state and backing state are independent axes. A
conforming wallet MUST NOT render either axis with the
other's vocabulary, and MUST NOT sum notes across the
backing rows into an undifferentiated "balance" (§6
item 2's display duty, extended mechanically):

**Note (in-layer) axis:**

| State | Meaning | Entry condition |
|---|---|---|
| `LOCAL-ONLY` | Opening held; no submission evidence | Note created/received off-record; not yet submitted for spending, or received by direct handover without governing proof (§7.5) |
| `SUBMITTED` | Spend record handed to at least one publisher/mirror; unordered | Submission receipt (out-of-band) or own assembly |
| `INCLUDED-PROVISIONAL` | In an anchored candidate not (yet) governing, or governing below finality conditions | Candidate observed; §2.1(i) maybe, (ii)/(iii) not yet |
| `FINAL-IN-LAYER` | §2.1 conditions all hold | Governing + depth + DA-resolved |
| `ORPHANED` | Was in a candidate that lost fork-choice with a conflicting winner spending the same nullifier | Governing sibling spends same nullifier: this receipt never existed as value; wallet MUST say so in those terms, not "failed transaction" |
| `REBATCHABLE` | In a losing or stalled candidate, nullifier still unspent in governing state | §1.5.3 rule 3; wallet resubmits or self-assembles (§2.4) |
| `SPENT-IN-LAYER` | Nullifier in governing spent set (own onward spend) | Governing inclusion of own spend |
| `UNKNOWN-STATE` | Parser is behind: unevaluated candidates or unfetched governing batches could change any judgement above | §1.5.4/§1.5.5 staleness; overrides all other note-state displays until resolved |

**Backing axis (per note, from its vault lineage, §7.5):**

| State | Meaning |
|---|---|
| `VAULT-NAMED-MINE` | The vault's holder leaf names this wallet's current holder key (deposit by me, or rotation to me confirmed); holder-only exit (§4, rung 4) is mine alone subject to `CLTV_T`, cooperative spend mine to initiate |
| `ROTATION-PENDING` | Vault lineage names a predecessor's key; R-A3 exposure as disclosed in §11.3 applies until rotation to me confirms; in-layer finality unaffected |
| `ROTATION-IN-FLIGHT` | A rotation transaction naming me is broadcast/unconfirmed to my accepted depth |
| `EXITED` | An authenticated `(vault, nullifier)` pair for this note's lineage vault is confirmed — by me (normal exit) or by a predecessor (backing gone, §2.1; wallet MUST distinguish the two in any detail view even though the backing outcome for this note is the same) |
| `LINEAGE-UNVERIFIED` | Opening lacks a complete vault lineage (§7.5) or the vault fails recomputation: note is **uncovered** and MUST be displayed as such (§6 item 2, T4) regardless of note-axis state |

Demotion rules are part of conformance: reorgs (§1.5.3.5),
late-arriving earlier candidates (§1.5.4), and observed
`MSCX` pairs move states *down* (`FINAL-IN-LAYER →
INCLUDED-PROVISIONAL`, `VAULT-NAMED-MINE` stays,
`ROTATION-PENDING → EXITED` against the holder in the
collusion case) without user action, and the wallet MUST
NOT require re-acceptance interaction to show a demotion —
hiding a demotion behind a refresh the user must request
is how provisional receipts silently become losses (§9.4's
display rule, generalised).

### 2.3 Cadence mechanisms: per-block opportunity, fill-or-timeout

Standing publication is a *policy* (§0.4) that genesis
parameters make predictable. A conforming standing
publisher behaves as follows on every new block (cadence
opportunity = every block; there is no slower tick in the
default profile):

1. Let `pending` be validated records it holds whose
   nullifiers/outpoints are unspent/unbound against its
   governing state, and `oldest_age` the chain-height age
   of the oldest pending record (height at first local
   receipt; publishers SHOULD track by observed height,
   not wall clock, so users can audit the promise in
   blocks).
2. **Fill trigger:** if `|pending transfers| ≥
   BATCH_TARGET` (64), or any section reaches its max,
   seal and anchor a batch now.
3. **Timeout trigger:** else if `pending` is non-empty and
   `oldest_age ≥ T_BATCH_BLOCKS` (6), seal and anchor now,
   whatever the size (subject to §5.3's bucket policy for
   composition — policy may *add churn*, it MUST NOT delay
   a timeout seal to wait for churn).
4. **No-work rule:** if `pending` is empty, anchor nothing
   (D5's anchor-on-activity, §6.3); epochs do not advance.
5. **Fee adequacy:** broadcast at a feerate targeting next
   block under current mempool conditions; if unconfirmed
   after 2 blocks, RBF-bump; unconfirmed after 6, the
   publisher SHOULD also release the sealed batch bytes
   widely so any party can re-anchor the identical
   `batch_hash` at their own feerate (§3.2) — the sealed
   batch is publisher-independent by §1.3.1, so remedying
   a stuck anchor never requires re-assembly.

Because cadence behaviour is policy, no user is asked to
trust that any publisher performs it; they are asked only
to measure it, which the chain makes public (anchor
intervals vs. their own submission heights), and to fall
back on §2.4 when measurement disappoints. What genesis
inscription of `T_BATCH_BLOCKS`/`BATCH_TARGET` buys is a
*computable worst case for a behaving publisher* (§2.6) —
and a clear definition of misbehaviour (systematic breach)
for reputation and switching, in a system with no other
sanction and needing none (§3, §4).

### 2.4 The self-finalization path (finality purchasable on demand)

Any party holding a pending record and the current
governing state can finalize without any publisher's
cooperation. Normative procedure, shown for a recipient
(sender and any third party are identical — the records
are public objects once submitted, and the sender-to-
recipient handover always includes them):

1. **Assemble** `B_{e+1}` against `root_e`: own record
   (batch-of-one is valid; §5.3 prices its privacy), plus
   optionally any other pending records the assembler
   happens to hold, plus any imports it wishes to carry.
   Sort per §1.3.5, compute `new_root` by local replay.
   Assembly needs: the record itself (already constructed
   against `S` at some height; proofs re-verify against
   `S_e` provided ring indices remain in range — append-
   only lists guarantee this and V4 checks it), the
   governing root (public), and no keys, signatures, or
   permissions from anyone.
2. **Serve** the batch bytes to at least one reachable
   mirror — or none: serving is a finality input (§1.5.4),
   not a validity input, and §3.3's retention duty makes
   the sender/recipient themselves natural servers until
   depth is reached.
3. **Anchor** `MSC2(epoch, batch_hash)` from own ordinary
   BTC funds at a self-chosen feerate (§6.1 prices it:
   ~170 vB estimate, i.e. 340 / 3,400 / 51,000 sats at
   2 / 20 / 300 sat/vB).
4. **Wait** for §2.1's conditions; RBF/CPFP the anchor at
   will, being its funder.

Race behaviour is defined, not emergent: if a standing
batch containing the same record governs first, the
self-batch is an orphaned sibling and the record is final
by the governing route (anchor fee wasted — the price of
impatience, bounded by checking latest governing state
before anchoring, and by the escalation policy wallets
SHOULD apply: wait at least `T_BATCH_BLOCKS` past one
missed cadence expectation before self-anchoring under
normal conditions, §4.2 sets the censorship-escalation
form). If the self-batch governs first, the standing
publisher's duplicate dies under the same rule, costing it
nothing stateful. Either way the record has exactly one
governing home or none yet, and "none yet" is always
curable by step 1.

Self-finalization is the load-bearing answer to D1 as a
*governance* complaint: after §2.3, slow finality can only
be a market outcome (fees, congestion) or a user choice
(waiting for amortised inclusion), never a permission
outcome. A registry in which finality could still be
withheld by its publisher would be a renamed orderer under
ORDERING §5.2's anti-renaming test; this one cannot be,
because disobeying the publisher costs one anchor fee and
no one's consent.

### 2.5 What cannot be engineered away, and why

Sub-confirmation finality cannot. The proof is QUORUM
§3.5's, unchanged by anything in §1: before a
Bitcoin-ordered record exists, two recipients' views of
competing spends are symmetric over sender-supplied data,
chain data, local state, and local proof verification, so
no local predicate gives both honesty and exclusivity.
ORDERING §5.3 names the exact product requirement that
would flip this specification's basis to TRUST-FORCED —
receipts "final for the recipient before any Bitcoin
confirmation of their ordering". Ruling 1 (§0.2) does not
state that requirement, and §9.4 already treats
intra-confirmation receipts as disclosed provisional
exposure. Accordingly: implementations MUST NOT label any
pre-anchor or sub-depth state as final, and a deployment
that needs point-of-sale-instant semantics must buy them
outside this specification (counterparty trust, bonds, or
accepting `INCLUDED-PROVISIONAL` risk as a credit
decision) rather than by relabelling — the relabelled form
is the trusted-orderer design ORDERING was commissioned to
eliminate.

### 2.6 Worst-case finality latency under the parameters

Normative unit: blocks. Assumptions: §0.3's Bitcoin
liveness with fee-adequate anchors confirming in the next
block; absent that (fee spikes), every "+1 inclusion"
below stretches by mempool reality and the affected party's
chosen remedy is a feerate, not a protocol wait (§6.3).

| Scenario | Latency to FINAL-IN-LAYER (blocks) | Composition |
|---|---:|---|
| Standing, batch fills promptly, no candidate race | ≤ 7 | ≤1 seal at next cadence block, anchor included in that or next block, + depth to 6 |
| Standing, worst timeout wait, no race | ≤ 13 | 6 (`T_BATCH_BLOCKS`, record arrived just after a seal) + 1 inclusion + 5 further depth + 1 observation slack |
| Standing, worst, with an unevaluated earlier candidate to expire | ≤ 25 | above + 12 (`DA_WAIT_BLOCKS`) |
| Self-finalized (§2.4), typical | 6 | anchor in next block = depth 1, +5 |
| Self-finalized, worst with DA expiry | ≤ 18 | 6 depth + 12 DA wait on a rival |
| Chained onward spend of a just-received note | +1 epoch minimum on any row above | No intra-batch chaining (§1.3.3): output spendable from next governing batch |

At Bitcoin's 10-minute target these read as roughly
1 hour typical self-finalized, up to ~2 hours standing,
~4 hours worst-case with DA expiry — estimates over a
Poisson process. The normative claim is the block column.
Provisional visibility (anchor seen, record included) is
available in 1–2 blocks in all rows; the distance between
provisional and final is exactly `FINALITY_MIN_DEPTH`
(plus DA resolution), and it is displayed, priced (§2.4),
and shrinkable by exactly one lever — a deployment *choosing*
a smaller depth parameter at genesis, trading reorg
exposure for speed with the trade on its face. No mechanism
inside an epoch can compress it further without relabelling
(§2.5).

**FORCED:** finality cannot arrive before a Bitcoin-ordered
record of the batch confirms, because — in QUORUM §3.5's
adopted definition, "Final means: at acceptance time, no
execution exists in which the same note value is also
finally accepted by another recipient" — pre-confirmation
acceptance has no common ordering to consult, so the
residue under the parameters above is confirmation latency
itself (6–25 blocks as tabled), engineerable in its
constants and never to zero.

---

## 3. Drawback D2 — registry stall or death, routed around by construction

### 3.1 The claim and its proof shape

**Claim.** Under §1, there is no event of the form "the
registry has died" distinguishable by any parser from "no
valid batch has been anchored lately", and the second event
is always curable by any single interested party at §6.1
prices. Proof is by inspection of the acceptance predicate:
§3.4 audits every input to §1.5 and finds no slot where a
publisher's identity, liveness, key, or prior participation
could be inserted. A system whose validation has no input
for its operator has no operator whose death is a state.

This mirrors, deliberately, the shape requirement R took
for exits (§1 of FORCE-EXIT: capability positioned with
the holder before death time `D`): here, everything needed
to *continue the log* — batch format, genesis, all prior
governing batches (content-addressed and widely mirrored),
the anchor template — is public data plus the continuing
party's own records and funds. There is no secret whose
loss ends publication.

### 3.2 Publisher replacement procedure (permissionless takeover)

Takeover is not a ceremony; it is the next anchor. Any
party that wants faster or more reliable publication than
it currently observes:

1. Derives `S_e` (§3.3), collects pending records (its own,
   plus any submitted to it — submission is an open
   transport action, §1.6), assembles §1.3 batches under
   §2.3's cadence or its own faster one, anchors, serves.
2. If an incumbent is mid-flight, both anchors race;
   §1.5.3 picks one governing batch and the other's
   surviving records re-batch (§1.5.3 rule 3). No handover,
   no key transfer, no epoch is anyone's property.
3. If a sealed-but-unconfirmed incumbent batch is stalling
   on fees, re-anchors the identical `batch_hash` from its
   own funds (§2.3 step 5): identical bytes, earliest
   confirmation counts (§1.4.1), incumbency irrelevant.

Multiple concurrent standing publishers are the steady
state this converges to under any actual demand, because
each additional publisher strictly reduces its own users'
inclusion latency and cannot be excluded by the others.
Their competition is observable and attributable per
anchor (§1.4.2) and is bounded in cost to parsers by
§1.5.5. Nothing needs to designate, elect, stake, slash,
or rotate them; "the publishers" is an empirical set,
recomputed by each user from observed anchors.

### 3.3 Bootstrap, mirrors, retention

A new parser reaches `S_e` by either route, with
different verification strength, stated plainly:

- **Full replay:** scan anchors from `H_act`, fetch each
  governing batch by hash, replay §1.5.2 from `S_0`. Needs
  the complete batch history from *somewhere*; every byte
  verified (V1 hashes, then proofs). Cost scales with
  history (§6.6 estimates storage; replay CPU is the §1.5.5
  figure per batch).
- **Snapshot-assisted:** obtain a claimed `S_e` (note
  lists, spent set, bindings) from any source, recompute
  `state_root` (§1.2.4), and check it equals the root
  committed by the epoch-`e` governing anchor's batch
  header (fetching headers only), then replay forward.
  This proves the snapshot *is* the anchored state; it
  does not re-prove that every historical transition was
  valid — that work was done by whoever replayed, and
  disagreement would have produced a different root
  (ORDERING §3.3's light-client division). Snapshot users
  MUST label their finality judgements accordingly until
  a replay completes; how far back to replay before
  trusting is the same class of decision as Bitcoin's
  assume-valid, and is wallet policy.

Retention duties (policy, in force because availability
is 1-of-N over keepers, ORDERING §3.4): publishers retain
and serve every batch they anchor; mirrors SHOULD retain
the full history; **every wallet MUST retain each batch
containing a record it sent or received** — plus its note
openings, lineage (§7.5), and vault data, per §9.6 holder
mirroring — because wallet retention is what makes the
keeper set grow with usage instead of depending on
professionals. A batch whose bytes are kept by nobody is
handled in §1.5.4 (finality expiry, liquidity degradation,
backing untouched); §5.4 prices the tier that removes
even that.

### 3.4 No-identity audit of the acceptance predicate

Every input §1.5 consults, exhaustively: batch bytes and
their hash; genesis blob; `S_prev` (itself derived);
anchor chain positions of candidates; chain view at `h_a`
for V5–V7 (vault outputs, `MSCX` pairs — facts about
*vaults and their holders' transactions*, never about
publishers); M2 proof verification against note lists. The
anchor transaction contributes only its payload and
position: its *funding key is read for attribution
(§1.4.2) and for nothing else* — replacing the funder of
an identical anchor changes no validity or fork-choice
outcome (vector T7, §8, tests exactly this). Operator keys
appear once, inside V6's vault-form recomputation, as
genesis *data defining the §9.3 script template* — they
identify a script shape, exercise no judgement, and their
holders' liveness is irrelevant to whether a deposit
verifies. There is no allowlist, threshold, round-robin,
term, bond, or reputation weight anywhere in §1.5.
Conformance check for future amendments: an amendment
that adds a publisher-shaped input to any clause fails
review under ruling 2 (§0.2) by this audit's standard,
without further argument needed.

### 3.5 Failure modes that are not deaths

- **Publisher equivocation** (two anchored candidates,
  conflicting): resolved by fork-choice; evidence
  attributable. Not a halt.
- **Publisher garbage floods** (invalid anchors): non-
  events after cheap screens; bounded parser cost (§1.5.5).
  Not a halt, and notably not a safety event — contrast
  §9.6's signed-checkpoint world, where the equivalent act
  at least needed detecting.
- **Total mirror outage, batches extant somewhere:**
  finality delays (§1.5.4); parties to records serve their
  own batches (§3.3). Not a halt of validity.
- **All publishers stop, permanently, simultaneously:**
  indistinguishable from an empty `pending` world until
  any holder wants a transfer, at which point §3.2 step 1
  is available at batch-of-one prices. Exits (§4, rung 4)
  never noticed anything.
- **Bitcoin itself stalls or censors anchors generally:**
  inherited liveness assumption (§0.3); anchors queue with
  every other transaction class. Not a registry property.

**RESIDUAL:** Publication is labour someone must actually
perform and pay §6.1 fees for, so after this section the
stall residue is exactly "no progress during intervals when
no interested party chooses to spend one anchor fee" — a
market condition with a standing one-party cure, never an
authorisation condition.

---

## 4. Drawback D3 — censorship, and the recourse ladder

### 4.1 Who can censor what, precisely

Censorship in a validity-first system has a narrow shape:
nobody can falsify, so every censor's only act is *not
publishing* (or not serving) something. Enumerated:

- **A standing publisher** omits a record (transfer,
  deposit, or import) from batches it assembles, for any
  reason or none. Reach: records submitted only to it,
  until §4.2 rung 1 or 2. It cannot condition others'
  batches, and its omission is detectable by the submitter
  (submission height known, cadence public, inclusion
  checkable in any governing batch) and attributable in
  the weak sense of §1.4.2 when it anchors around the
  victim — evidence of selection, never of safety harm.
- **All currently active publishers, collectively** refuse
  a record or class (coordinated policy, legal pressure,
  fee too low for all — the cases are indistinguishable to
  the victim and are treated identically). Reach: until
  rung 2.
- **Mirrors** withhold batch bytes or tree data, delaying
  proof *construction* for new transfers and finality
  *judgements* (§1.5.4), but neither validity nor an
  already-constructed record's path to finality (its
  parties hold its batch under §3.3). Reach: O4-liveness
  only, exactly R-A4's shape with the trusted set widened
  to everyone who ever kept the bytes.
- **Vault operators (§9.3, not the registry)** refuse
  cooperative-path signatures — admission support,
  rotation, peg-out (R-A1). Unbundling (§1.1, U1) confines
  this to where it always was: it blocks rungs that need
  path 1, never rungs 1–2 (no operator input) and never
  rung 4 (§4.3). A deployment is non-conforming if the
  same operational entity is *required* to be both
  publisher and operator; nothing prevents overlap, and
  nothing may need it.
- **Bitcoin miners / the fee market** delay anchors,
  rotations, and exits alike (§0.3 assumption boundary).
  The registry's anchors are unremarkable transactions
  (`MSC2` payloads are visible, so a miner determined to
  censor this pool's anchors specifically can identify
  them; §6.3 notes the visibility choice was made for
  scannability with this cost on the table). Deliverance
  is the standing one: any non-censoring miner, fee
  adequacy, sustained-majority exclusion out of scope as
  everywhere in FORCE-EXIT.

Not censorship, and impossible rather than prohibited: a
publisher including a *modified* record (V1/V4); a mirror
serving a false batch for an anchored hash (V1); anyone
burning a note by publishing its nullifier without
spending its vault (§9.5 pair rule, V5/P2 require the
spend); anyone spending a note "on behalf" of its holder
(A-PROOF authorisation is inside the record).

### 4.2 The ladder, with costs

Ordered by holder cost. Each rung is a complete answer to
the rungs above failing; rungs 1–2 preserve in-layer
finality, rung 3 buys backing revocation, rung 4 preserves
the BTC outright. Costs are §6.1's estimates at that
section's 2 / 20 / 300 sat/vB columns.

| Rung | Action | Needs | Cost (estimate) | Finality reached |
|---|---|---|---:|---|
| 0 | Wait one cadence cycle (`T_BATCH_BLOCKS` = 6) and check governing batches — omission may be queueing, batching policy, or fee, not refusal | Nothing | 0 | — |
| 1 | Resubmit record to other publishers/mirrors (unbounded set, none designated; record is self-verifying, resubmission is bit-copying) | One willing assembler | 0 + ordinary inclusion share (§6.2: ~5 / ~53 / ~797 sats at batch 64) | FINAL-IN-LAYER via governing batch (§2.6) |
| 2 | **Self-publish** (§2.4): assemble own batch (own record, optionally others'), anchor `MSC2` from own funds, serve bytes | Own BTC dust for fees; governing root (public); own record + its ring data, already held from construction | One anchor: 340 / 3,400 / 51,000 sats (~170 vB) | FINAL-IN-LAYER, 6 blocks typical, ≤18 worst (§2.6) |
| 3 | **L1 rotation** (§9.4): sender spends vault into recipient-named vault; recipient verifies full outputs before accepting; imported as kind-0 (rotation as the transfer) or kind-1 rebind (§1.3.4) | Sender key + path-1 operator co-signatures under §9.3 (sender-only under NQ, §7.6); recipient online to supply vault script | ~198 vB (§9.3 whole-tx estimate, QUORUM §4.2): 396 / 3,960 / 59,400 sats; amortisable by multi-vault batching where coordination occurs | Backing-revoked finality at recipient's chosen confirmation depth — *stronger* than the censored thing (it also kills R-A3 for this note) |
| 4 | **Holder-only exit** (§9.3 path 2): vault-named holder spends vault alone after `CLTV_T`, publishing authenticated `MSCX` (§1.3.4), paying own address | Own key + miner only (proved §4.3) | One vault spend, ~235 vB estimate (§6.1): 470 / 4,700 / 70,500 sats, holder-set feerate, CPFP/RBF own | BTC on L1; in-layer note dies globally via P2/import |

Escalation policy for wallets (SHOULD, wallet policy in
§0.4 terms): declare suspected censorship when a record
with an adequate inclusion bid is absent from governing
batches `ESCALATE_AFTER = 12` blocks (≈ two full timeout
cycles) after submission height; auto-escalate rung 1 → 2
without asking the user to diagnose publishers; surface
rung 3 as the recipient's option when backing state is
`ROTATION-PENDING` regardless (censorship only changes its
urgency); surface rung 4 by backing state and `CLTV_T`
distance, never as a registry remedy — it answers "get
the BTC", not "make this transfer final".

Two rung subtleties the table compresses. **Rung 2's data
needs under simultaneous mirror refusal:** self-assembly
of an *already-constructed* record needs `S_e`'s root and
the record — held. Constructing a *new* spend needs ring
data from governing batches; a wallet that has been
syncing holds them (§3.3), a cold wallet needs one honest
byte source among all keepers. Total simultaneous refusal
by every keeper of historical batches is the hash tier's
stated liveness bound (ORDERING §3.4), priced in §5.4 —
and it still does not reach rung 4. **Rung 3 under
operator censorship:** if the §9.3 operators are the
censors (as opposed to publishers), rung 3 is blocked by
R-A1 and the ladder for a `ROTATION-PENDING` recipient is
rungs 1–2 (in-layer onward transfer to a party who accepts
that backing state, with eyes open per §2.2) — rung 4
belongs to whoever the vault names. The specification does
not pretend ordering non-custodiality closes a
custody-bundle refusal it does not touch (ORDERING §4,
rung 3 caveat); unbundling (U1) is what keeps the two
refusal surfaces from ever being the same keys again, and
§7.6 records the variant (NQ) under which rung 3 needs the
sender alone.

### 4.3 Proof that holder-only exit never needs the registry

Required by the tasking; proved from the design texts by
input enumeration, here against this specification's
objects. §9.3 path 2 is: "current holder key alone after
`CLTV_T`… The exit transaction is created and signed by
the holder at exit time — no operator signature is
involved". Its complete input list, from §9.6: "exit
needs the vault outpoint, the script, the holder's key,
and the nullifier, all obtainable at binding time and
storable by the wallet" — to which §7 below adds nothing
for the exiter (the bind blinding `b` is a verification
aid for transferees; the exit leaf spends without
presenting it, §7.4). Check each registry object of §1:

- **Batch / epoch:** not consulted. No epoch need have
  advanced since deposit; the vault predates its deposit
  record and survives its absence (depositor funded it
  directly, §9.3; refusal of admission leaves "the
  depositor holds a vault whose path 2 they alone
  control"). A vault never admitted to any batch exits
  identically.
- **Anchor / `MSC2` / `pool_tag`:** not consulted.
  Script validates holder signature + `CLTV_T`; Bitcoin
  orders the exit transaction itself. The exit *publishes*
  `MSCX` (§1.3.4) for the registry's benefit, not its own
  — protection flows the other way (P2), and a world with
  no parsers listening validates the exit the same.
- **State root / nullifier set / note trees (O1/O3/O4):**
  not consulted. No freshness lookup gates the spend;
  §11.1 R-A4: withholding blocks transfer proofs "(never
  path-2 exit, which is data-light by design)"; and no
  registry act can pre-burn the note against the exit,
  because only a pair-spend of this vault publishes an
  effective nullifier (V5), and this vault spends only
  with the holder's key on every live path (§9.3).
- **Publisher / mirror (R1/R2):** not consulted for
  existence, content, or liveness; fee-setting, RBF, and
  CPFP are the holder's own acts on their own transaction
  (§9.7).
- **Fork-choice (O5):** not consulted. The exit's validity
  is independent of which root governs, or of whether any
  does.

Therefore no state of the registry — stalled, dead,
censoring this holder, equivocating, never deployed —
enters the exit's preconditions. ∎

Scope caveats belong to the proof, as ORDERING §4 set
them: (i) it covers the **vault-named holder**; an
in-layer recipient in `ROTATION-PENDING` (vault names a
predecessor) holds note-layer finality plus the ladder's
rungs 1–3, and acquires rung 4 by rotation (or holds
§9.4's intra-epoch pre-signed artefacts where a deployment
uses them) — the R-A3 disclosure of §11.1, restated in
wallet state at §2.2, not dissolved by this proof;
(ii) the `CLTV_T` wait is real delay (R-A2) but is a
timelock, running identically whether the registry
censors, cooperates, or is dead; under the NQ vault
variant (§7.6) it does not exist, which is that variant's
property, not §9.3's.

### 4.4 Residual censorship window

For a transfer whose holder follows §4.2's escalation
policy, publisher censorship (single or collective,
non-miner) delays *in-layer finality* by at most:

```
window ≤ ESCALATE_AFTER (12)
         + self-anchor inclusion (1, fee-adequate assumed)
         + FINALITY_MIN_DEPTH − 1 (5)
         + DA_WAIT_BLOCKS if a rival candidate must expire (≤12)
       ≤ 30 blocks worst case, 18 without DA expiry
   (≈5 h / ≈3 h at target spacing, illustrative)
```

from submission height, after which the transfer is
FINAL-IN-LAYER with no publisher having cooperated. The
window to *provisional* inclusion is 13 blocks on the same
terms. Both bounds shrink 1-for-1 if the holder escalates
earlier at guessed-censorship prices (an unneeded
self-anchor costs one fee, §2.4's race note). Miner-level
exclusion and fee-market pricing-out stretch the inclusion
term for anchors exactly as they do for rotations and
exits (§0.3) — a denomination whose value approaches
stress-feerate anchor+exit totals (§6.5's floor) is the
configuration where "censorship by price" is real, and it
is a deployment-parameter failure, not a publisher victory.

**RESIDUAL:** After the ladder, censorship that is not
Bitcoin's own (§0.3) survives only as a bounded delay —
≤30 blocks to in-layer finality under the default parameters,
plus the standing `CLTV_T` / R-A3 caveats on backing that
§4.3 scopes — purchased against by one self-paid anchor fee,
with the BTC itself never inside the window at all.

---

## 5. Drawback D4 — publication privacy surface

### 5.1 Baseline: what FORCE-EXIT §5 already discloses

The comparison baseline is §5's accounting for segregated
vaults, carried into §11.3, and it is not small: live note
count per denomination and vault funding times are public;
vaults must be created in batches at peg-in to avoid
one-to-one linkage, as an operational requirement rather
than a guarantee; an exit reveals that an escape happened
and when, the denomination sum, the payout L1 address, the
note's nullifier, and a lower bound on the holder's
last-transfer epoch; each exit shrinks the remaining set by
one note, and a mass exit's tail exits with effectively no
cover; payout-address reuse is a wallet bug that links
successive notes; **no anonymity-set number is claimed as a
guarantee**. The federation baseline additionally exposes
the whole served graph to its operators ("note list,
nullifier set, transfer graph as served to operators",
§9.1) — a term QUORUM §4.1 item 3 prices and this
specification inherits in altered form (below).

Ruling 3 (§0.2) requires the registry's *publication* to
add no linkability between notes and holders beyond that
baseline. This section is written as an audit against that
sentence: §5.2 fixes the composition rules that pursue it,
§5.4 puts numbers — upper bounds and conditional
estimates only — on the per-epoch effect, and §5.4–§5.6 state
where the requirement is met, where it is met only in its
exact wording (notes↔holders) while note↔epoch metadata
grows, and what remains.

### 5.2 Batch composition rules (normative where marked)

- **C1 Denomination uniformity (validity).** Every record
  names exactly one denomination; note trees, rings, and
  counts are per-denomination (§1.2.2, §1.3.3); transfers
  are 1-in/1-out same-denomination by validity. No record
  proves anything about any other denomination, and no
  cross-denomination amount relation is expressible — the
  §5 partition ("live note count *per denomination*") is
  the unit of every anonymity statement below, as it is in
  §5 itself.
- **C2 Shape uniformity (validity).** Fixed ring size
  (`RING_PROFILE`, subject to availability, §1.3.3), fixed
  envelope length (`ENV_BYTES`), fixed arity (1×1), M2's
  own fixed proof components: given a denomination with
  enough notes, every transfer record in the pool is
  byte-length-identical. Record length therefore carries
  no per-transfer signal. (Ring *indices* vary — they must,
  they name the ring — and §5.4 prices what indices do and
  do not reveal.)
- **C3 Order uniformity (validity).** Hash-sorted records
  (§1.3.5): note indices are assigned in hash order, so
  neither submission order, publisher preference, nor fee
  can be read back from a note's position in its tree
  beyond its epoch.
- **C4 No free-form surface (validity).** Records contain
  no memos, timestamps, fee fields, publisher marks,
  origin addresses, or payout data. The only addresses in
  the entire system are vault outpoints (deposits/imports)
  and anchor funding keys (attribution, §1.4.2) — a
  recipient appears nowhere on paper: they are a fresh
  `note_pk` and an opaque envelope whose opening travels
  sender-to-recipient directly (§7.5).
- **C5 Cadence regularity (policy, §2.3).** Standing
  publishers seal on the block cadence by fill-or-timeout,
  so a batch's existence signals "at least one record
  became 6 blocks old, or 64 accumulated" — an interval
  fact, not a per-record timestamp. Two profiles are
  defined in §5.3 for how far this regularity is pushed.
- **C6 Cardinality buckets and churn (policy, §5.3).**
  Standing batches target bucket sizes; self-finalized
  and timeout batches are exempt by necessity, and the
  exemption is disclosed to their users by wallet copy
  (§5.3).

Deposit batching (peg-in linkage) is governed by §5's
existing operational requirement and is not weakened here:
wallets SHOULD co-fund vaults with other depositors or via
untrusted joint construction (QUORUM §3.4 Q10 shape: verify
all outputs before signing), and deposit records from one
funding event remain what §1.3.2 says they are. The
registry adds one mechanical help: deposits of many
unrelated vaults enter the note trees in outpoint-sorted
order inside the same epoch, so *in-layer* creation cohorts
mix depositors who merely share an epoch. It cannot create
a cohort that did not arrive.

### 5.3 Publication cadence profiles, buckets, padding

**Buckets.** Standing publishers SHOULD seal transfer
sections at cardinalities from `BUCKETS = {16, 32, 64,
128}` (total transfers per batch, all denominations;
the 128 bucket is `BATCH_MAX_TRANSFERS`), reaching the
bucket by queueing until fill or timeout, whichever the
§2.3 triggers produce first. On a timeout seal below the
next bucket, the publisher MAY top up with **churn**
records: valid 1×1 self-transfers, cryptographically
indistinguishable from payments (they *are* transfers,
sender = recipient under fresh note keys), submitted by
volunteers, by the publisher from its own notes if it holds
any, or by wallets as privacy hygiene. Churn is never
validity-required and MUST NOT delay a timeout seal
(§2.3 rule 3): finality machinery outranks cardinality
aesthetics whenever they conflict, because D1's
self-finalization guarantee requires that any batch size
from 1 up is valid and potentially governing. Wallet copy
MUST present the resulting choice honestly in the
self-finalize flow: a batch-of-one tells any observer
exactly when one transfer happened (but not from whom, to
whom, or spending what beyond its ring and nullifier), and
§5.4 gives users the ring-bound number to weigh.

Why buckets are policy and not validity, stated once
because it is the crux of D4-vs-D1: a validity floor on
batch size would let a censor veto finality by refusing
to let a victim count toward the floor, and would let low
usage halt the system outright. Cardinality is therefore
bought with queueing and churn where demand exists, and is
absent — visibly, as small batches — where it does not.
Privacy in this system is load-dependent; §5.4 quantifies
the load terms instead of assuming them away.

**Cadence profiles (genesis-inscribed behaviour,
[ratify]):**

- **Activity-triggered (default).** §2.3 as written: no
  pending records, no anchor, no cost (§6.3). Timing
  leakage: an observer learns in which ≤6-block cadence
  window(s) activity occurred, and per-epoch record counts
  (from batch data). Idle hours look idle.
- **Constant-rate.** Publishers seal on schedule every
  `CADENCE_CONST_BLOCKS` (example: 6, hourly at target)
  regardless of load, empty batches included (§1.3.1).
  Timing leakage shrinks to count-within-window only;
  existence-of-activity per window is hidden whenever
  buckets are also met. Cost: perpetual anchor fees for
  empty epochs (priced §6.3: e.g. hourly anchoring at
  20 sat/vB ≈ 81,600 sats/day estimate, whoever volunteers
  to pay it — in practice the standing publishers, making
  this profile a subsidy decision, not merely a parameter).

Both profiles share one parser rule (§1.5); the profile is
behaviour users can verify from anchor patterns before
relying on its timing properties — and §5.4's numbers are
given per-epoch so they apply to either.

### 5.4 Per-epoch anonymity-set effect, quantified against §5

Notation, per denomination `d` (denomination subscript
dropped): `N` = notes ever created in the denomination
tree (Triptych rings sample this list; spent notes'
commitments remain in it); `L` = live (unspent) notes,
`L = N − (nullifiers spent)` attributable per §1.2.2; in
epoch `e`, `c(e)` = notes created, `s(e)` = nullifiers
spent (1×1 transfers contribute 1 to each; deposits and
kind-0 rotations add to `c`; exits to `s`; kind-1 rebinds
to neither).
`R` = ring size (64 at profile). All figures below are
candidate-set upper bounds or conditional expectations,
under §5's prohibition; none is a privacy guarantee, and
intersection across multiple observations only ever
shrinks sets.

**What an observer of batch data learns per epoch, exactly:**
the epoch's `c(e)` new commitments (with `note_pk`s and
envelopes — opaque to non-recipients), its `s(e)`
nullifiers, ring index sets (which `R`-subsets were used as
rings in this epoch), deposit linkage (§1.3.2), and import
events (already L1-public). What they do not learn from
batch data: which commitment any nullifier corresponds to
(Triptych linking tag is unlinkable to the ring member by
A-PROOF construction), amounts (Pedersen/Bulletproofs),
recipients (fresh note keys + envelopes), or any holder
identity. Against ruling 3's exact wording — linkability
*between notes and holders* — batch publication adds
nothing: there are no holder identifiers in the data to
link notes to. The narrowing below is note↔note and
note↔epoch structure, and it matters precisely when an
adversary brings holder-side knowledge from outside
(counterparty, exit observer, §5 leakage) to intersect
with it.

**Bounds, per epoch:**

1. **Isolated spend, batch observer only.** A nullifier
   spent in epoch `e` corresponds to one of its record's
   `R` ring members: candidate-set upper bound `R` (64),
   further capped by aliveness only in the trivial sense
   `≤ min(R, N_at_prev)`. Epoch knowledge alone does not
   reduce below `R`: the spent note was created strictly
   before `e`, and all ring members satisfy that.
   *Comparison:* pooled federation status quo has the same
   ring bound against chain observers but full graph
   exposure to operators (§9.1) — candidate set *1* to
   them. Registry publication equalises observers:
   everyone gets the `R` bound, no one gets 1 by role.
   *Comparison:* an L1 rotation link (Scenario B's
   transfer mechanism, QUORUM §4.1 item 1) has bound 1
   unbatched and at most batch size `B` batched; matching
   even ring-64's structural bound there needs ~64
   concurrent same-denomination rotations (estimate,
   arithmetic on the bound, QUORUM §4.1). At equal load,
   the registry's structural bound is the ring's; the
   rotation's is load itself.
2. **Creation-cohort conditioning (adversary knows a
   note's creation epoch from outside).** Let the note be
   created in epoch `e0` (cohort size `c(e0)`) and spent in
   a ring of size `R` sampled from `N` notes. If wallets
   sample decoys *uniformly* from the denomination list
   (the naive policy), the expected number of *other* ring
   members from the same cohort is
   `(R−1)·c(e0)/N` (conditional estimate, hypergeometric
   mean; real decoy policies change the constant — below).
   Worked points at `R = 64`, `c = 64`: `N = 640 → ≈6.3`
   same-cohort decoys (effective candidate set vs. this
   adversary ≈7, estimate); `N = 6,400 → ≈0.63` (≈1–2 —
   the adversary effectively names the note when the true
   member is the cohort's only representative in the ring,
   which is the modal case); `N = 64,000 → ≈0.06` (≈1).
   The direction is counter-intuitive and important: as
   `N` grows with fixed epoch sizes, *epoch-conditioned*
   anonymity for old cohorts worsens toward 1 under
   uniform sampling, even as the unconditioned bound stays
   64. Epoch granularity is publishable structure with a
   real price, and this is it.
3. **Decoy-policy mitigation (wallet policy, specified as
   SHOULD).** The conditioning attack works because ring
   index sets are public and indices encode creation
   order. Wallets SHOULD bias decoy selection toward notes
   whose indices are temporally close to the spent note's
   (same or neighbouring epoch cohorts), driving
   same-cohort membership up toward `R` and the conditional
   bound back toward the unconditioned one — at the dual
   cost that the ring's index span then estimates the spent
   note's creation window (bounded by the sampling window
   `W` epochs the policy uses; window choice trades
   bound-2 against window disclosure, and mixes poorly at
   pool edges, newest notes especially). This is the
   familiar age-distribution tension of ring-signature
   systems; the specification fixes the *validity* surface
   (any distinct in-range indices, §1.3.3) and mandates no
   sampler, because a mandated sampler is fingerprintable
   in its own right and unenforceable by parsers. Honest
   summary: per-epoch candidate sets against a
   cohort-knowing adversary lie between ≈1 (uniform,
   large `N`) and ≈`R` (tight age-matching, with window
   leakage `W`), and wallet policy chooses where — this is
   a disclosed load-and-policy dependence, not a hidden
   constant.
4. **Set shrinkage and mass exit.** Unchanged in structure
   from §5: each import of an exit reduces `L` by 1
   publicly and attributes one nullifier to one vault
   (the §5 exit leakage, now also batch-visible when
   imported — but it was L1-visible first, via the pair,
   so import adds no fact, only ordering). Mass exit
   drives `L → small` and with it every bound above; last
   holders out have bound ≈ remaining `L`. Registry adds
   nothing to this term and removes nothing from it.
5. **Standing-batch timing.** Per epoch, observer learns
   `s(e)` spends and `c(e)` creations occurred within one
   cadence window (≤6 blocks + seal moment, §2.3) under
   the activity profile; under constant-rate, only the
   counts within scheduled windows. Per-transfer timestamps
   at finer granularity than the epoch do not exist in the
   data. A transfer's *submission* time is visible only to
   whoever received the submission (transport metadata,
   §5.6).

**Net effect per epoch, in one table** (candidate-set
upper bounds; "—" = term absent):

| Observer / mechanism | Per-spend input candidates | Operator-graph exposure | Creation epoch of a given note |
|---|---:|---|---|
| Federation status quo, chain observer | `R` | — (sees roots only) | Bounded below at exit (§5) |
| Federation status quo, operator | 1 | Full (§9.1) | Exact |
| This registry, any batch reader | `R` unconditioned; ≈1–`R` conditioned (item 2–3) | Same data for all; none privileged | Exact cohort (epoch) for every commitment |
| L1 rotation per transfer (comparison) | 1 (≤`B` batched) | — | Vault creation time public |

Reading it honestly: the registry *trades* the federation's
privileged-observer term for a public epoch-structure term.
Against the maintainer constraint it does so inside the
ruling's letter (no notes↔holders link is introduced), and
it strictly dominates rotation-only transfer privacy at
any load where rings exceed rotation batches (normally
always). It does **not** dominate the federation design's
privacy *against non-operator adversaries*: exact
creation/spend epochs for all notes (vs. §5's lower-bound-
at-exit for exiters only) is new public structure, priced
in item 2 rather than denied.

### 5.5 Full on-chain data tier, as the priced variant

ORDERING §6 item 2 leaves the O4 tier to the maintainer.
This specification is normative for the hash tier and
defines the full tier as: identical batches, anchors,
replay, and fork-choice, with batch bytes additionally
published on L1 via a carrier to be fixed jointly with
`SHIELDED-CONSENSUS-POOL.md` §5's open carrier question
(no standard carrier for ~3.1–3.6 kB proofs within the
83-byte limit exists; candidate carriers are that
document's Phase-1 job). Under a fixed carrier,
`DA_WAIT_BLOCKS` becomes 0 in effect (bytes are in the
chain view at the anchor), §3.3's keeper assumption
closes, and §1.5.4's late-bytes tail disappears. Costs:
~790–906 vB per transfer for witness-carried proofs
(estimate, `SHIELDED-CONSENSUS-POOL.md` §6) — at
2 / 20 / 300 sat/vB roughly 1,580–1,812 /
15,800–18,120 / 237,000–271,800 sats per transfer,
against §6.2's hash-tier per-transfer shares two orders
of magnitude smaller at batch 64 — and a privacy change
of permanence, not of content: every proof becomes
L1-public forever (proof contents remain A-PROOF-private;
§5.4's structure becomes unretractable even in principle).
Hash-by-default with full-tier anchoring of *selected*
epochs (e.g. under sustained withholding) composes under
the same acceptance rule once the carrier exists, because
fork-choice orders `batch_hash`es wherever their bytes
live. Nothing in §1–§4 or §6–§7 changes by tier.

### 5.6 What is deliberately not claimed

Network-layer metadata (submission source addresses,
fetch patterns revealing which batches a wallet wants,
timing correlation between submission and sealing at one
publisher) is outside this specification's validity
surface and is **not** neutralised by anything in §1–§4.
Anonymous submission/fetch transports and cover fetching
are deployment measures a production client needs and a
registry document cannot standardise by fiat; the honest
claim is that the *published artefacts* (batches, anchors)
contain no holder identifiers (C4), so transport is the
only place such linkage can be introduced — a smaller
surface to defend than the batch format itself, and the
one §9.1's operator-visibility term shrinks to when the
operator is anyone and everyone already sees the batches.
Similarly, publisher anchor-funding reuse links epochs to
a *publisher pseudonym* (§1.4.2) by design; it links no
holder to anything, and publishers wanting epoch unlinkability
fund anchors from fresh keys — attribution value to users
falls accordingly, their choice to spend.

**RESIDUAL:** After C1–C6, public batch structure still
reveals per-epoch, per-denomination counts and exact
creation/spend cohorts — shrinking a cohort-knowing
adversary's candidate set to somewhere in the §5.4
≈1-to-ring-size range depending on load and decoy policy,
and no further — while holder identities, amounts,
recipients, and note↔nullifier linkage remain outside the
published data exactly as ruling 3 requires.

---

## 6. Drawback D5 — anchoring cost: the fee model

### 6.1 The anchor transaction and its price

Fee-rate columns are the design's standing anchors: 2 and
20 sat/vB from `POC-MEASUREMENTS.md` §1, and 300 sat/vB,
§9.7's multi-day stress episode. All vSizes here are
serialisation estimates; no `MSC2` transaction exists to
measure.

Anchor anatomy (§1.4.1 template): one P2TR key-path input,
one zero-value `OP_RETURN` output carrying 48 payload bytes
(script 50 B — `OP_RETURN` + single-byte push + 48;
serialised output 8 + 1 + 50 = 59 B), one P2TR change
output (43 B). Against `FEES.md`'s P2TR 1-in-2-out
baseline of 154 vB with two 43-byte outputs, substituting
59 B for 43 B gives **≈170 vB per anchor (estimate)**.
(Today's `MSC1` anchors are also 48-byte payloads and so
cost the same ≈170 vB; `FEES.md`'s 154 vB models the
32-byte-payload and tapret variants — the 16 vB difference
is the price of the self-describing, scannable payload,
chosen in §1.4.1 with the alternative named.) Extra inputs
for fee funding add ≈57.5 vB per additional P2TR input
(estimate, `FEES.md` P2TR input weight) and are the
publisher's wallet concern.

| Item (estimate) | vB | 2 sat/vB | 20 sat/vB | 300 sat/vB |
|---|---:|---:|---:|---:|
| `MSC2` anchor, whole tx | 170 | 340 | 3,400 | 51,000 |
| Import-only / empty anchor | 170 | 340 | 3,400 | 51,000 |
| `MSCX` pair output, marginal in exit tx (69 B payload → 80 B output; rotations carry no `OP_RETURN`, §1.3.4) | 80 | 160 | 1,600 | 24,000 |
| §9.3 exit (rung 4), whole tx: overhead + script-path vault input ≈101 vB (§7.2) + payout 43 + `MSCX` 80 | ≈235 | 470 | 4,700 | 70,500 |
| Rotation (rung 3), whole tx (§9.3 1-vault, QUORUM §4.2 estimate) | ≈198 | 396 | 3,960 | 59,400 |
| Full-tier data, per transfer (`SHIELDED-CONSENSUS-POOL.md` §6) | 790–906 | 1,580–1,812 | 15,800–18,120 | 237,000–271,800 |

Dust note (`FEES.md`): the change output must clear the
P2TR dust threshold (330 sats at 1,000 sat/kvB relay fee,
×3 Omni multiplier as tabled in `FEES.md`); dust is capital
placed, not fee burned, and at low feerates can exceed the
fee itself — publishers aggregate change as ordinary wallet
hygiene.

### 6.2 Per-transfer amortisation and who pays

One anchor serves one batch; the per-transfer share is
`anchor_fee / transfers_in_batch`:

| Batch size | Per-transfer share at 2 / 20 / 300 sat/vB (sats, estimate) |
|---:|---|
| 1 (self-finalized) | 340 / 3,400 / 51,000 |
| 16 (bucket) | ≈21 / ≈213 / ≈3,188 |
| 32 (bucket) | ≈11 / ≈106 / ≈1,594 |
| 64 (`BATCH_TARGET`) | ≈5 / ≈53 / ≈797 |
| 128 (`BATCH_MAX_TRANSFERS`) | ≈3 / ≈27 / ≈398 |

Against the current design this is footprint-parity, as
ORDERING §3.2 found for OC: one anchor per epoch there
(48-byte `MSC1`, same ≈170 vB) and one here — the
non-custodial upgrade is bought with verifier CPU (§1.5.5)
and this specification's format discipline, not block
space. Against rotation-per-transfer it is one to two
orders of magnitude cheaper at standing batch sizes, which
is Scenario A's economic content in one line.

Cost allocation rules (validity-free, by design — no
record carries fee data, §1.3.1):

- **The anchorer fronts the fee.** Whoever broadcasts pays
  miners from their own inputs; nobody can be made to
  anchor (§3.1).
- **Batch contributors reimburse the anchorer** according
  to whatever out-of-band terms their submission carried
  (an inclusion bid in sats, submitted with the record
  over the same unspecified transport as the record
  itself). The honest default a market converges to is
  the equal split above; a publisher's surplus/deficit
  across epochs is its business margin or subsidy. The
  specification fixes no in-protocol fee rail — no
  note-layer fee outputs, no publisher claims on vaults
  (U2/U3 forbid the shapes that would make fees
  enforceable against backing) — and a settlement rail
  (ordinary BTC, Lightning, account credit) is a
  deployment detail whose failure can only reproduce §4's
  censorship ladder, where it is already answered.
- **Self-finalizers pay their own anchor in full** (§2.4)
  and owe nobody; if their batch carries strangers'
  records (it may, from public pools of pending records),
  it does so gratis or by outside arrangement — the
  protocol neither pays nor charges them.
- **Import-only batches** are paid by their importer
  (typically the exiter/rotator registering an `MSCX`
  pair, or any watcher); imports normally ride activity
  batches at negligible marginal share, and standalone
  import cost is the price of *ordering haste* for a
  protection (P2) that is already effective from L1
  confirmation without import — most imports should wait
  for the next activity batch and cost nobody anything
  extra.
- **Churn** (§5.3) is paid like any record by its
  volunteer; a publisher topping up buckets from its own
  notes pays its own inclusion share internally.

### 6.3 Anchor-on-activity, fee dynamics

- **No transfers, no anchor, no cost.** Default profile
  (§2.3 rule 4): idle epochs do not exist and do not get
  paid for. Cost accrues only when someone wants ordering
  enough to publish, in exact proportion to epochs of
  activity, never to elapsed time.
- **Constant-rate profile price** (§5.3), for the
  [ratify] decision: at one seal per 6 blocks (≈24/day),
  empty-epoch anchoring costs
  24 × 170 vB ≈ 8,160 / 81,600 / 1,224,000 sats/day at
  2 / 20 / 300 sat/vB (estimate), and at one seal per
  block six times that. Whoever wants timing cover funds
  it; the specification does not socialise it.
- **Congestion behaviour.** Anchors RBF-bump (§1.4.1
  template REQUIRES opt-in) or get CPFP'd by their funder;
  third parties remedy stuck anchors by re-anchoring the
  same `batch_hash` at a live feerate (§2.3 rule 5).
  Sustained stress pricing does not break correctness at
  any point; it moves usage toward larger batches
  (amortisation), longer timeouts elected by publishers,
  and the denomination floor below. The *system* has no
  fee solvency condition because it has no treasury: a
  batch unanchored is a batch unpublished, and §2.4
  reprices it continuously.
- **Anchor flooding economics.** Forcing parsers to screen
  one invalid candidate costs the attacker one anchor fee
  (340 sats at low feerates) — cheap in absolute terms,
  bounded as a DoS term by §1.5.5's cheap screens and
  local replay scheduling. This specification does not
  raise the barrier with bonds (a bond needs an enforcer;
  enforcers are what unbundling removed) and states the
  low absolute floor plainly instead.

### 6.4 Parameter table: what each lever moves

| Parameter (default) | Class (§0.4) | Raising it moves | Lowering it moves |
|---|---|---|---|
| `BATCH_TARGET` (64) | Policy | Cost/transfer ↓, worst fill latency ↑ (bounded by timeout), cohort sizes ↑ (§5.4) | Latency ↓, cost/transfer ↑, epochs/hour ↑ |
| `T_BATCH_BLOCKS` (6) | Policy | Worst standing latency ↑ 1-for-1 (§2.6), batch sizes ↑ under steady load, timing granularity coarsens (§5.4 item 5) | Latency ↓, more small batches, anchor spend ↑ at equal throughput |
| `BATCH_MAX_TRANSFERS` (128) | Validity | Amortisation ceiling ↑, worst replay/candidate ≈8.6 s ↑ linearly (estimate), batch bytes ↑ toward 1 MiB cap | Parser DoS bound ↓, anchor count at throughput ↑ |
| `RING_PROFILE` (64) | Validity (profile) | Unconditioned candidate bound ↑ (=`R`), verify ms/transfer ↑ (67.4→124.1 ms measured 64→256), record size ↑ (≈3,136→3,590 B measured 16→64) | All reverse; at 16 the bound is 16, priced in §5.4 |
| `FINALITY_MIN_DEPTH` (6) | Finality judgement | Reorg/demotion probability ↓, latency ↑ 1-for-1 | Latency ↓, provisional exposure window (§2.5) effectively redefined downward — deployment's risk to choose, in genesis, on the record |
| `DA_WAIT_BLOCKS` (12) | Finality judgement | Late-bytes re-governing tail (§1.5.4) shrinks, worst latency ↑ | Tail widens, latency ↓; full tier (§5.5) zeroes the trade at 790–906 vB/transfer |
| `CADENCE_CONST_BLOCKS` (6, const-rate only) | Policy | Empty-anchor spend ↓, timing granularity coarsens | Timing cover ↑, idle cost ↑ 1-for-1 (§6.3) |
| Denomination table (§6.5) | Validity | Larger `D_min`: fee burden fraction ↓, low-value use excluded; more denominations: per-denomination cohorts fragment (§5.4) | Smaller `D_min`: stress-feerate fee fraction ↑ toward the §6.5 floor |
| `ENV_BYTES` (96 profile) | Validity | PQ-envelope headroom ↑, batch bytes and storage ↑ (§6.6), no L1 cost at hash tier | Storage ↓; envelope scheme must fit |

### 6.5 Denomination floor rule (the cost/latency/privacy joint)

The denomination table is a [ratify] product choice
(§8 decision 3/4 in FORCE-EXIT remain the maintainer's),
but its *floor* is arithmetic, fixed here as a deployment
validity-of-purpose rule:

```
D_min ≥ SAFETY × (stress anchor share + stress exit cost)
with recommended SAFETY = 10 at stress feerate 300 sat/vB:
D_min ≥ 10 × (≈797 at batch 64 + ≈70,500) ≈ 713,000 sats (estimate)
```

i.e. the smallest denomination should exceed roughly
700,000 sats (≈0.007 BTC) if a full lifecycle at stress
rates is to cost under ~10% of face — or the deployment
accepts, on the record, that small denominations are
fair-weather instruments whose holders wait out congestion
(§9.7's posture for exits generally; the *bound* there is
"outbid eventually from the payout itself"). The same
floor logic at rotation-instead-of-batching prices is
QUORUM §4.2's ~43,000–59,000 sats per vault spend; nothing
in the registry changes the exit term, which dominates.
An **example profile** consistent with the floor and with
power-of-10 canonicality in the codebase
(`split_canonical_denominations`, `l1_bridge.rs`, applied
there to property units — the *shape* is reused, not its
unit table) is:

```
DENOMS_BTC (example, sats): {1_000_000, 10_000_000, 100_000_000}
                 (= 0.01, 0.1, 1.0 BTC)
```

Few denominations maximise per-denomination cohorts (§5.4)
at the price of coarse change-making at the vault layer;
adding 0.001 BTC (100,000 sats) is permitted by the format
and fails only the recommended margin above. Remainders
under `D_min` never enter vaults — under §9.3 direct
funding they are the depositor's ordinary change, labelled
"not vaulted", never "exit-uncovered" in a sense implying
a claim on anyone (QUORUM §4.3 item 2's wallet-copy rule,
adopted).

### 6.6 Non-anchor running costs (stated so anchors aren't mistaken for the whole)

- **Verifier CPU:** §1.5.5 — ≈4.3 s per 64-transfer epoch,
  single-threaded estimate from measured 67.4 ms proofs;
  parallelisable across records and embarrassingly so.
- **Mirror storage:** batch bytes ≈3,590 B per transfer at
  ring 64 (measured M2 size; record wrapper and header
  add <1%) plus deposits/imports at ≈230–330 B +
  `ENV_BYTES` each (estimate from §1.3 layouts). Sustained
  64 transfers/hour ≈ 561k transfers/year ≈ 2.0 GB/year
  (estimate) — unremarkable as storage, and prunable by
  nobody: mirrors that prune governing history stop being
  bootstrap sources (§3.3) while remaining valid for
  latest-state serving; the specification names the roles
  (full keeper vs. state server) rather than mandating
  archival by all.
- **Wallet storage:** own openings/lineage (§9.6 mirroring,
  pre-existing duty) plus batches containing own records
  (§3.3) — KiB-to-MiB per active wallet-year at the rates
  above (estimate).

**RESIDUAL:** After amortisation, ordering costs
≈3–800 sats per transfer across the tabled batch sizes and
feerates (≈51,000 sats worst-case self-finalized at stress)
plus one anchor fee per epoch of activity and none while
idle — a fee-market exposure identical in kind to Bitcoin's
own, engineerable in its constants (§6.4) and removable
entirely only by not anchoring, which is the trusted-orderer
design this specification exists to replace.

---

## 7. The `T(C, P_H)` encoding (QUORUM §6 item 3, first half)

QUORUM §3.2 exhibited commitment-in-vault abstractly — "for
example a leaf containing `OP_SHA256 <SHA256(C)>
OP_EQUALVERIFY` ahead of the holder `CHECKSIG`, or `C`
bound as a second committed leaf … the exact encoding is
spec work, the binding property is what is exhibited" —
and QUORUM §6 item 3 commissioned the encoding. This
section fixes it, for the §9.3 vault base adopted in §0.3.
QUORUM's abbreviated `T(C, P_H)` suppresses inputs that
§9.3 makes necessary; unabbreviated, the tree is
`T(C, P_H, CLTV_T, HC, HX; operator keys, NUMS)`, where the
genesis-fixed inputs right of the semicolon come from
§1.2.1. The abbreviation is retained below where no
confusion results.

### 7.1 The binding values `HC` and `HX`, and why they are blinded

```
HC(C, b) = SHA256("Mastercoin:VaultBind:v1" || C (33 B) || b (32 B))
HX(J, x) = SHA256("Mastercoin:VaultExitBind:v1" || J (33 B) || x (32 B))
```

`J` is the binding note's future Triptych nullifier
(`compute_triptych_nullifier(note_sk)`, deterministic in
the binding note's secret key, computable by its creator
at vault construction). `HC` binds the vault to the
commitment (unique assignment, Q2b); `HX` binds the vault
to that note's nullifier so an exit pair can be
*authenticated* (§1.3.4) when `x` is published at exit —
without it, any vault holder could burn a stranger's
nullifier by asserting a false pair over their own vault
spend, and §9.5's pair rule would have no parser-checkable
meaning in a system where note↔vault lineage is private.
`x`, the exit blinding, is a second fresh 32-byte value
generated with `b`, held in the opening package, and
published exactly once: in `MSCX` at exit (or in a
`RotationImport`), after which the binding it opens is
dead. Publishing `x` does not open `HC` (`b` independent),
so an exit confirms `J ↔ this vault` without publicly
confirming `C` (§7.4).

`C` is the vault's genesis note commitment `C0` (§7.5 on
lineage). `b`, the **binding blinding**, is 32 fresh bytes
from the vault creator's CSPRNG, generated when the vault
is constructed, held in the note opening package (§7.5),
and transmitted holder-to-holder with the lineage. It is
not a spending secret: §7.2's leaf *contains* `HC` as dead
data, and no spend path ever presents `b` or `C` as a
preimage (this rejects QUORUM's first example shape —
`OP_SHA256 <SHA256(C)> OP_EQUALVERIFY` would force every
spend to publish `C` itself in the witness, handing chain
observers the exact note-tree leaf being exited, beyond
§5's disclosed leakage).

Blinding exists against one specific dictionary: a
script-path spend reveals the *sibling leaf hash* in its
control block (§7.4). Leaf scripts below are deterministic
functions of their inputs, and batch data makes every `C`
in the pool enumerable; an unblinded hash of `C` inside a
leaf would let any batch reader test candidate commitments
against a revealed sibling hash (searching the small
remaining unknowns) and thereby learn which note a vault
spend exited. With `b` at 256 bits unknown to the
observer, the same computation is a preimage search.
Parties who legitimately hold `(C, b)` — current and past
holders in the lineage — can always verify or confirm
binding, which is the only direction the binding is ever
needed in.

Loss modes, split honestly: lose `b` and the vault still
spends on both paths (nothing presents it), but its holder
can no longer *prove to a transferee* that this vault is
bound to `C0` rather than relying on their word — the note
degrades to `LINEAGE-UNVERIFIED`-adjacent for recipients
(§2.2) while its owner's exit (rung 4) is untouched.
`b` is a transferability credential, not an exit
credential, and wallets MUST store it with opening data
accordingly (§9.6 mirroring), not with spend keys.

### 7.2 The exact tree

Internal key: the x-only NUMS point
`50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0`
(BIP-341's `H`, a hash-derived point with no known discrete
logarithm), lifted to the even-Y point as BIP-341 key
tweaking requires. A vault whose internal key byte-differs
from the genesis constant is uncovered by definition
(§9.3), because any other internal key may have a known
key behind it and silently restore a path around both
leaves.

Exactly two Tapscript leaves (leaf version `0xc0`),
nothing else — in particular no operator-only leaf (§9.3's
founding condition), no claim leaf (§10.8: excluded until
D1), and no registry leaf of any kind (U2). Pushes of
x-only keys are `OP_PUSHBYTES_32 (0x20) || key` per
BIP-342; key sizes below include the push opcode.

**Leaf A — cooperative (holder-mandatory AND 2-of-3
operators), 138 bytes:**

```
<P_H>   OP_CHECKSIGVERIFY
<P_O1>  OP_CHECKSIG
<P_O2>  OP_CHECKSIGADD
<P_O3>  OP_CHECKSIGADD
OP_2    OP_NUMEQUAL
= (33+1) + (33+1) + (33+1) + (33+1) + 1 + 1
```

where `P_O1..P_O3` are the genesis operator keys in
genesis order. Witness stack (bottom → top, before script
and control block): `[sig_or_empty(P_O3),
sig_or_empty(P_O2), sig_or_empty(P_O1), sig(P_H)]`; empty
signature items evaluate to 0 under BIP-342 `CHECKSIG(ADD)`
rules, exactly two of the three operator items are
non-empty valid Schnorr signatures over the BIP-341
sighash, and `OP_CHECKSIGVERIFY` makes the holder
signature unconditionally mandatory — the §9.3 holder-
mandatory property expressed in one pass, with no
timelock on this path (there is no race for a timelock to
order on it; ordering against path 2 is `CLTV_T`'s whole
job, §11.1 R-A2's stated reason).

**Leaf B — holder-only exit, ≈108 bytes:**

```
<HC(C, b)>  OP_DROP
<HX(J, x)>  OP_DROP
<CLTV_T>    OP_CHECKLOCKTIMEVERIFY OP_DROP
<P_H>       OP_CHECKSIG
= (33+1) + (33+1) + (push(CLTV_T) + 1 + 1) + (33+1)
```

`CLTV_T` is pushed as a minimally encoded CScriptNum block
height (`< 500_000_000` for height semantics per BIP-65;
typically 4 bytes with push opcode at foreseeable
heights). Spends via leaf B MUST set the spending
transaction's `nLockTime ≥ CLTV_T` with matching height
semantics and the spending input's `nSequence ≠
0xffffffff` (final sequence disables locktime enforcement;
§9.3's T1 codicil about explicit `nSequence` on locktime
transactions, applied). The `HC` push-and-drop is
script-dead: they constrain nothing at spend time — they
exist so the *output key* commits to `C` and `J` (via
`HC`/`HX`) before funding. Binding by inclusion in a *spendable*
leaf rather than a separate unspendable leaf (QUORUM's
second example shape) keeps the tree at depth 1 (control
block 65 B on every spend) and costs ≈33 witness bytes
(≈+17 vB per exit-path input for both pushes, estimate) against removing
operator bookkeeping from Q2b entirely; a third
`OP_RETURN`-headed binding leaf would save those bytes at
the cost of depth 2 control blocks (97 B, ≈+8 vB the
other way) on *both* spend paths and a tree-shape
verification subtlety (an unspendable leaf is one wallet
bug away from being read as spendable-anyone data). The
two-leaf form is the specified one; the rejected variant
is documented because reviewers will ask.

**Tree and output key** follow BIP-341 without deviation:
leaf hashes are `TapLeaf`-tagged hashes of
`0xc0 || compact_size(script_len) || script`; the merkle
root is the `TapBranch`-tagged hash of the two leaf
hashes in BIP-341's lexicographic order; the output key is
`Q = P_NUMS + TapTweak(P_NUMS_x || merkle_root)·G`; the
vault is a P2TR output paying exactly `D` sats to `Q`.
Tagged-hash definitions, `compact_size`, and lift/tweak
arithmetic are incorporated by reference to BIP-340/341/342
and restated nowhere here, so this specification cannot
accidentally fork them.

Witness/fee shape (estimates, for §6.1's table): leaf-B
spend witness ≈ sig 64 + script 108 + control block 65 +
length prefixes ≈ 241 B → input ≈ 41 + 241/4 ≈ 101 vB;
leaf-A witness ≈ 3×64 sig + 1 empty + script 138 +
control 65 + prefixes ≈ 402 B → input ≈ 142 vB —
consistent with QUORUM §4.2's independently derived ~144 vB
for the §9.3 script-path input and ~85 vB for an exit input
without the binding push (the delta is the `HC`/`HX` pushes, priced
above).

### 7.3 Verification (wallet and parser)

Given a presented vault outpoint, denomination, `C`, `b`, `x`,
the binding note opening (for `J`, §7.1),
`P_H`, `CLTV_T`, and genesis parameters, verification is
(QUORUM §3.2's Q2a parser rule, completed):

1. Reconstruct leaves A and B byte-exactly (§7.2);
   recompute `HC` from `(C, b)` and `HX` from `(J, x)` —
   `J` recomputed from the binding note's secret key —
   and check both equal the pushed values in leaf B (the
   check that binds them to the chain is step 3). A
   recipient who cannot verify `HX` cannot later produce
   an authenticated exit for the binding note and MUST
   treat the binding as malformed at acceptance.
2. Recompute the BIP-341 output key from the NUMS constant
   and the two-leaf tree; reject unequal.
3. Check on L1: outpoint exists at the accepted depth with
   value exactly `D`, output script is P2TR with that key,
   and the outpoint is unspent in the current chain view.
4. Check tree exhaustiveness by construction: the
   recomputed tree *is* the verification — a presented
   tree that hashes to the output key and matches §7.2
   leaf-for-leaf leaves no room for a hidden third leaf,
   because the merkle root over two known leaves is fully
   determined. (This is §9.3's script-tree verification,
   with the tree now small enough to specify on half a
   page.)
5. Registry bindings additionally check uniqueness against
   the binding set (V6): the same outpoint can never be
   admitted twice, so after admission, presenting the vault
   as backing a *second genesis note* fails parser
   validity mechanically — and presenting it off-registry
   as backing `C' ≠ C` fails step 2 unless
   `SHA256("Mastercoin:VaultBind:v1" || C' || b')` collides
   with `HC` into an identical leaf, tree, and output key:
   a Taproot commitment collision, as QUORUM §3.2 argued,
   not an operator's permission or a signature forgery.

Step 2–3 are also exactly the checks deposits undergo at
parser level (V6) minus knowledge of `b` — parsers verify
with the `HC`/`HX` the record carries, recipients with
the `(C, b, x)` and binding opening they were handed; both recompute the same output
key, which is where the two levels meet (§0.1).
`CLTV_T` *acceptability* (how long until rung 4 is live,
§8 decisions 4 remains the maintainer's schedule parameter;
§9.7's cohort staggering applies at creation) is checked
at wallet acceptance, not parser validity: a recipient
MUST refuse a vault whose `CLTV_T` exceeds their tolerance
or whose stagger looks adversarially clustered, and the
registry takes no view — it needs `CLTV_T` only as tree
input to recompute the key (V6).

### 7.4 What a script-path spend reveals

| Observation | Revealed publicly on L1 | Not revealed |
|---|---|---|
| Vault unspent | 32-byte P2TR output key, value `D`, funding time (§5 baseline) | Everything else; indistinguishable from arbitrary P2TR to chain-only observers. (Batch readers additionally know the §1.3.2 deposit linkage — registry disclosure, priced §5.4, not Script disclosure.) |
| Leaf-A (cooperative) spend — rotation / peg-out / split | Leaf A script: `P_H` (fresh per vault) and genesis operator keys (already public); which 2 of 3 operators signed; control block: NUMS internal key (public constant), output key parity, **TapLeaf hash of leaf B**; destination outputs, `MSCX` nullifier if the spend is an exit/rotation | `HC`, `HX`, `C`, `b`, `x`, `CLTV_T`, leaf B's script. Sibling-hash dictionary infeasible without `b` (§7.1) even with `P_H` now known and `C` enumerable |
| Leaf-B (holder-only exit) spend | Leaf B script: `HC`, `HX`, `CLTV_T`, `P_H`; `MSCX` publishes `x`, publicly confirming `J` ↔ this vault (not `C`, `b` unopened); TapLeaf hash of leaf A; payout output(s) in full; authenticated `MSCX` (nullifier + `x`, §1.3.4); the §5 exit facts (timing, denomination sum, payout address) | `C` and `b` themselves: `HC` is confirmable by `(C, b)` holders and opaque to everyone else. Counterparties who ever held the lineage can publicly confirm *this exit was that note's* — a disclosure set that grows with lineage length (§7.5) and is worth naming to users |
| Key-path spend | (Must never occur) | If observed, the NUMS assumption itself is broken for every vault in every pool using the constant simultaneously; treat as a global cryptographic incident, not a pool event — no registry mechanism aggravates or mitigates it |

One cross-check against §5: an exit under leaf B reveals
`CLTV_T`, hence a lower bound on last-transfer epoch only
insofar as creation height bounds `CLTV_T` choice (wallet
policy, §7.3); it does not reveal the note's tree index,
ring history, or transfer count. The exit-time leakage
§5 enumerates is therefore neither enlarged in kind by
the binding (same fields, plus an opaque hash) nor shirked:
payout address and denomination sum are on L1 because BTC
is, and they were §5's terms before they were this
document's.

### 7.5 Lineage: what `C` is bound to across transfers, and the opening package

The vault binds its **genesis commitment `C0`** — the note
created at deposit (or at rotation-in, §1.3.4, which is a
fresh genesis for the new vault). In-layer transfers then
spend commitments and create commitments (`C0 →(nullifier
n0)→ C1 →(n1)→ … → Ck`) without touching the vault, so the
*current* note's claim on the vault is a chain, each link a
governing batch. The transferable credential is therefore
an opening package, handed sender → recipient directly
(never via registry), containing:

- current note opening: `(denom_idx, Ck, note_pk, note
  secret material, amount, blinding)` sufficient to
  recompute `Ck` and to spend it;
- per-hop predecessor disclosure, for each link back to
  genesis: the predecessor commitment, its nullifier, and
  the secret material needed to verify the nullifier
  derivation (Triptych linking tag from the predecessor
  note key) and the governing epoch containing the spend;
- genesis anchor: `(vault outpoint, C0, b, x, P_H, CLTV_T)`
  for §7.3 verification.

Recipient verification walks the chain: each nullifier is
in the governing spent set at the claimed epoch, each
successor commitment is in that epoch's governed outputs,
the genesis vault verifies and is unspent, and `Ck` opens
correctly — every step checkable against batch data and
L1, with sender-supplied secrets verified rather than
trusted (a fabricated link fails nullifier recomputation;
a duplicated chain sold twice fails exclusivity at
governing order: only one spend of each nullifier ever
governs, §1.5.3 — which is precisely the service the
registry exists to provide to this otherwise-bearer
credential). Chain length grows 1 entry per hop and is
compressed to genesis length by any rotation (§1.3.4);
wallets SHOULD suggest rotation as hygiene for long chains.
Storage duty for the package is §9.6 holder mirroring,
extended in §3.3; a holder who loses the package but keeps
seed-level keys retains whatever §5's "derivable where the
construction allows" covers and otherwise holds an
uncovered note — disclosed there, unchanged here.

### 7.6 Payout-address rotation, and its (non-)interaction with `C`

"Payout addresses must rotate at every re-binding; reuse
is a wallet bug that links successive notes publicly"
(§5). Under this specification "payout address" can mean
three distinct objects; they rotate differently, and only
one of them touches `C` at all:

- **Path-2 exit payout.** An output of a transaction the
  holder authors at exit time (§9.3). It appears in no
  vault leaf, no tree, no batch, and not in `C`/`HC`.
  Rotation is simply authoring the exit to a fresh
  address when the time comes; there is nothing to
  re-bind in advance and `C` is wholly unaffected. This is
  the §9.3 improvement over §5's pre-signed shape, where
  the payout was committed at issuance and rotation was a
  vault-lifecycle event; the distinction should be kept
  when citing §5's rotation sentence.
- **Pre-signed artefacts naming a payout** — holder-signed
  delegated exits (§9.7: safe to spray because they pay
  only the committed address) and §9.3 cooperative
  templates. Their payout is committed by the signatures
  over them (`SIGHASH_ALL` forms). Rotating means
  *authoring fresh artefacts* (holder-only re-signature
  for delegated exits; fresh template co-signatures from
  live operators for templates) and de-prioritising old
  ones; old delegated copies already distributed remain
  valid and payable to the old address after `CLTV_T` —
  unredirectable by anyone (§9.7's property) but also
  unretractable, which is the price of delegation and
  must be disclosed at delegation time. None of this
  touches the vault script or `C`: the commitment stays
  bound; only pre-commitments to *outputs of a future
  spend* age out.
- **The holder key `P_H` and the note commitment `C`.**
  These are what `T` binds, and they rotate only together
  with value: changing `P_H` changes both leaves, hence
  the tree, hence the output key — a *different vault*,
  reachable only by spending the old one (rotation, §9.4)
  into `T(C', P_H')` with a fresh note commitment `C'` for
  the new holder and fresh `b'`. `C` never changes in
  place, is never re-aimed at a new key, address, or
  person inside a live vault; address-level freshness is
  bought at spend/artefact authoring time (free), key-level
  freshness at rotation time (§6.1 prices it). Implementations
  that conflate payout rotation with holder-key rotation
  will either overpay L1 fees for privacy they could have
  had free, or under-rotate the one key whose staleness is
  R-A3-shaped.

**NQ variant (one paragraph, for the record).** If the
maintainer adopts QUORUM's holder-only base (§9 decision 1
below), leaf A is deleted, `CLTV_T` and its push are
deleted from leaf B (leaving `<HC> OP_DROP <HX> OP_DROP <P_H>
OP_CHECKSIG`, ≈102 B; QUORUM §4.2's 83–92 vB/input estimate, made without the binding pushes, rises accordingly), the genesis operator-key field is
empty, rung 3 (rotation) becomes sender-only, and rung 4
loses its timelock wait. No registry clause in §1–§6
references operator keys except V6's template recomputation,
which follows the tree definition. The binding construction,
`HC`, lineage, and reveal analysis are unchanged. This
specification takes no position between the bases beyond
noting that the registry was specified so that the decision
cannot contaminate ordering either way.

---

## 8. Conformance: invariants and required test vectors

Specification-only deliverable: no implementation is
provided here. What follows fixes the bar an implementation
must meet before this specification may be cited as built,
in the repository's two-verdict posture for
consensus-adjacent work (independent QA from a different
lineage; §11.3 governs public claims until both pass).

**Invariants an implementation must preserve visibly in
its test output:**

- **I1 Determinism.** Same chain view + same fetched bytes
  ⇒ same governing chain and roots, across implementations
  (Rust and any second implementation; the dual Python/Rust
  replay precedent,
  `PRIVACY-FOUNDATION.md` §1, is the model).
- **I2 Validity-before-order.** No invalid batch ever
  governs; earliest-anchored garbage is a non-event.
- **I3 Identity-freedom.** No validity or fork-choice
  outcome varies with anchor funder, mirror source, or
  submission transport (§3.4).
- **I4 Exit independence.** Disabling all registry
  components in a regtest harness never changes path-2
  exit test outcomes (§4.3).
- **I5 Counting.** §1.2.2's invariant holds after every
  governing epoch in every test, including adversarial
  record sets.
- **I6 Demotion honesty.** Wallet state demotions (§2.2)
  fire on reorg, late-candidate, and pair-observation
  events in tests that script those events.

**Required cross-implementation test vectors** (fixed byte
artefacts with expected verdicts/roots; the numbers below
are catalogue entries, to be materialised with the
implementation job):

| # | Vector | Pins |
|---|---|---|
| T1 | Genesis blob (example profile §6.5) → `pool_id`, `pool_tag`, `state_root(S_0)` | §1.2.1, §1.2.4 |
| T2 | Sorted-set roots for sets of size 0, 1, 2, 3, 5, 8, 9 including odd-level `Z_k` handling; binding-tree leaf serialisation | §1.2.3 |
| T3 | Note-tree append/root sequence against `merkle.rs` behaviour for ≥1,000 appends, two denominations | §1.2.2 byte reuse |
| T4 | One deposit → one transfer → one exit import, three epochs, roots at each step, including `amount_proof` and `T(C0, P_H)` recomputation against a regtest vault | §1.3, §1.5.2, §7.3 |
| T5 | Squatting: earliest-anchored invalid batch (bad proof; bad root; duplicate nullifier — one vector each), later valid sibling governs | V1–V10, §1.5.3 |
| T6 | Double-spend race: two valid conflicting successors, earlier wins; loser nullifier receipt → `ORPHANED`; loser's other records re-batch and govern next epoch byte-identically (no re-proving) | §1.5.3, §2.2 |
| T7 | Same `batch_hash` anchored by two different funders; governing outcome and attribution records | §1.4, I3 |
| T8 | Unavailable earliest candidate: finality withheld, expiry at `DA_WAIT`, late-bytes arrival re-governs and demotes | §1.5.4, §2.2 |
| T9 | Authenticated exit pair at/below anchor height spending same nullifier (P2 wins, batch invalid); unauthenticated MSCX (wrong `x`/vault) ignored; authenticated pair after anchor (governing spend stands in-layer, import records deficit, backing demotes) | V5/P2, §2.1(iv) |
| T10 | Kind-0 rotation-as-transfer then import (new note spendable next epoch, old nullifier dead), and kind-1 rebind after an in-layer transfer (no note appended, no nullifier added, backing now names recipient); deficit unchanged in both | §1.3.4, §4 rung 3 |
| T11 | Reorg past two anchors: unwind, re-govern on the new chain, wallet demotions | §1.5.3 rule 5 |
| T12 | Vault spend reveals: leaf-A and leaf-B spends on regtest; sibling-hash values match §7.4 claims; `HC` confirmable only with `(C, b)` fixture | §7.4 |
| T13 | Deposit double-assignment attempts: same outpoint twice; same outpoint with second commitment; wrong-value vault; non-NUMS internal key; hidden third leaf (tree recomputation mismatch) — all rejected | V6, §7.3 |
| T14 | Profile violations: 2-output transfer, non-empty `exits`, wrong envelope length, ring into same-batch note, cross-denomination ring index — all rejected | §1.3.3 |

Effort for spec-conformance implementation following this
document is **not estimated here**: §6 of FORCE-EXIT's
existing estimates were made against different scope, and
a fresh estimate belongs to the implementation job that
accepts this specification as its input (§9).

---

## 9. Decisions this specification puts to the maintainer

Defaults above are implementable as written; these are the
points where the chosen default is a product or deployment
judgement wearing a parameter's clothes. `FORCE-EXIT.md`
§8 items 5–7 and QUORUM §6 item 4 remain open as stated
there and are not displaced by anything below.

1. **Vault base:** §9.3 (specified) vs. QUORUM's NQ
   holder-only vault (§7.6 sketch). Registry clauses are
   base-independent by construction; the choice moves rung
   3/4 properties (§4.2), not ordering.
2. **Genesis parameter ratification [ratify items]:**
   `asset_id` and its 1-sat↔1-atomic-unit peg convention
   (§1.3.2); denomination table within §6.5's floor rule;
   operator key set (base-dependent); `H_act`;
   `ENV_BYTES` profile (96-B v2 vs. a PQ-envelope fixed
   size, with the measured-size evidence updated at
   ratification); cadence profile (activity vs.
   constant-rate, §5.3, with its subsidy implication under
   constant-rate).
3. **O4 tier sequencing:** hash tier as specified now;
   whether to commission the §5.5 full-tier carrier jointly
   with `SHIELDED-CONSENSUS-POOL.md` §5's Phase-1 carrier
   job (one carrier decision serving both, per ORDERING
   §6 item 3), and on what withholding evidence selected
   epochs would escalate tiers.
4. **`CLTV_T` schedule:** base delta and §9.7 stagger
   range (wallet-conformance parameters here, §7.3;
   FORCE-EXIT §8 item 4's open parameter, now with the
   encoding fixed around it).
5. **Transport and fee settlement:** submission/fetch
   transports and inclusion-bid settlement rails are
   deployment choices (§1.6, §6.2); if the maintainer wants
   them standardised for interoperability, that is a
   separate document — this one guarantees only that no
   choice there can reach validity.
6. **Keep the claim boundary:** §11.3 remains the strongest
   public claim for #306 until an implementation of this
   specification passes the §8 vectors under independent
   adversarial review through `FORCE-EXIT.md`'s own process.
   Sections of this specification needing that review first,
   because other sections rest on them: §1.5's acceptance
   rule (especially V5/P2 interaction with L1 pair timing),
   §1.5.4's expiry-and-re-govern tail, §7.1's blinding
   argument, and §5.4's conditional anonymity arithmetic.

## References

`FORCE-EXIT.md` §1–§12 (all unattributed §-citations);
`QUORUM-CHALLENGE.md` §1–§6 (NQ, Q-functions, §3.5 proof,
§5.2 surviving surface, §6 items this document discharges);
`ORDERING-CHALLENGE.md` §1–§6 (O-functions, the OC exhibit
this specification instantiates, DA tiers, censorship
ladder and path-2 proof, verdict conditions);
`PRIVACY-FOUNDATION.md` §1 (dual-implementation replay),
§2.3 (48-byte `MSC1` payload, `pool_tag` derivation,
note-tree + sorted-nullifier root composition, transcript
replay), §2.4.4 (force-exit invariant);
`SHIELDED-CONSENSUS-POOL.md` §2.2 (Bitcoin-order sequencing
precedent), §4 (M2 verify times 52.6 / 67.4 / 124.1 ms at
rings 16 / 64 / 256), §5 (open data carrier; M2 sizes
3,136 / 3,590 B), §6 (full-tier 790–906 vB estimate);
`POC-MEASUREMENTS.md` §1 (401 / 400 / 0 vB measured peg and
in-pool figures; 2 and 20 sat/vB columns), §7 (fixed
96-byte envelopes, shuffled epoch flush);
`FEES.md` (154 vB P2TR 1-in-2-out baseline, 43 B output
serialisation, dust table; tapret vs. `OP_RETURN` anchor
comparison). Code surfaces cited as format definitions:
`rust/crates/mastercoin-shielded/src/shielded_m2.rs`
(`ShieldedTransferM2` wire version `0x22`, `digest()` /
`serialize()`, 33-byte nullifiers and commitments),
`merkle.rs` (depth-32 note tree, leaf/node/empty hashing,
`MerkleProof`), `wal.rs` (`MSC1` 48-byte codec,
`checkpoint_pool_tag`), `shielded.rs` (`SchnorrProof`
65-byte serialisation, `prove_schnorr` / `verify_schnorr`),
`secp256k1.rs` (`asset_generator`), `l1_bridge.rs`
(`split_canonical_denominations` shape). Bitcoin: BIP-65
(CLTV), BIP-125 (opt-in RBF), BIP-340/341/342
(Taproot/Tapscript, including the NUMS point `H`);
inactive proposals BIP-118 / BIP-119 / BIP-345 as named in
§9.2/§10.4. Public sources and this repo only.

---

*SPECIFICATION — not built, not activated, not audited.
Status until `FORCE-EXIT.md`'s own process supersedes it:
the pool has no quorum-death exit in production, nothing
here claims one, and no document may claim more for #306
than §11.3's boundary permits.*

