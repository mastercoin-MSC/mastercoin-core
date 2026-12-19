# Independent audit: PR #416 shielded force-exit build (issue #306)

- **Audit lineage:** independent (deepseek-opencode / deepseek-v4-pro). Not the
  design author (PR #383), not the build author, and no access to the red
  team's work.
- **Audited object:** PR #416 — branch `muse/20261217-306-force-exit-build`,
  build commit `be30321997` ("feat(shielded): implement #306 force-exit vault
  v2, rotation, binding proofs").
- **Method:** static read of the force-exit module and every module it calls,
  plus the design document it claims to implement (`FORCE-EXIT.md` ss9–ss12),
  held against the five-bar statement from issue #306 (restated in the job).
  Findings are static-analysis findings; none were produced by running the code
  (see "Verification limits").

## Scope and how the diff was derived

The PR branch is **61 commits behind `origin/main`** (merge base `5e54902`,
branch head `be30321997`). A naive `git diff main..branch` therefore shows
large "reversion" noise — deletions of files that only exist because `main`
advanced past the branch point (e.g. `QSB-MAINNET-RUN.md`,
`doc/mastercoin/design/BATCHED-SETTLEMENT.md`, indexer/proxy/MCP churn).

The three commits that constitute this PR are, and only touch:

```
git diff --stat 1433e080f0~1..origin/muse/20261217-306-force-exit-build
 doc/mastercoin/design/FORCE-EXIT.md               | 1256 ++++
 rust/crates/mastercoin-shielded/src/force_exit.rs | 1209 ++++
 rust/crates/mastercoin-shielded/src/lib.rs        |    1 +
```

- `1433e080f0` / `743754a0ba` — the design (PR #383 lineage + round 2).
- `be30321997` — the build: `force_exit.rs` (1209 lines) and one line in
  `lib.rs` (`pub mod force_exit;`).

The build is `rust/crates/mastercoin-shielded/src/force_exit.rs` and what it
imports from sibling modules:

- `crate::merkle::{hash_node, verify_merkle_proof, MerkleProof, MERKLE_DEPTH,
  zero_hashes}` — note-tree Merkle (depth 32).
- `crate::sha256::{sha256, Sha256}`.
- `crate::wal::{decode_checkpoint_opreturn, encode_checkpoint_opreturn,
  checkpoint_pool_tag}` — the 48-byte `MSC1` L1 checkpoint codec.

I read all of these on the branch. Line numbers below are branch head
`be30321997`.

## Verification limits

This environment has **no Rust toolchain** (`cargo` / `rustc` not found), so I
could not execute the module's 7 unit tests. The command I would have run:

```
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-shielded force_exit -- --nocapture
```

All findings below are from reading the code; every line number is cited so the
verifier can confirm each finding mechanically.

---

# Bar-by-bar verdict

## Bar 1 — No operator-only path to funds (cooperative spend requires the holder's key)

**Verdict: ENFORCED** (with one correctness defect that is liveness-only).

Evidence:

- `witness_script()` (`force_exit.rs:276-298`) generates exactly two spend
  branches:
  - cooperative: `OP_IF <holder> CHECKSIGVERIFY 2 <op1><op2><op3> 3
    CHECKMULTISIG` — the holder signature is consumed by `CHECKSIGVERIFY`
    (aborts on failure) *before* the 2-of-3 multisig, and the multisig result
    is the final stack condition;
  - unilateral exit: `OP_ELSE <cltv> CLTV DROP SHA256 <hash> EQUALVERIFY
    <holder> CHECKSIG` — holder-only after CLTV + preimage hashlock.
  There is no third branch and no operator-only leaf. A 2-of-3 operator
  coalition cannot satisfy either branch without the holder key.
- `verify_spend()` (`force_exit.rs:365-391`) is the spend model:
  `Cooperative { holder_signs:false, .. }` → `MissingHolderSig` (line 368-370),
  `OperatorOnly { .. }` → `OperatorOnlyPath` (line 389). The cooperative arm
  requires `holder_signs && operator_signers >= 2`.
- `wallet_verify_vault()` (`force_exit.rs:316-346`) additionally requires the
  revealed witness script to be **byte-identical** to the canonical v2 script
  (line 322) and the scriptPubKey to be `P2WSH(SHA256(witness_script))`
  (line 325-327). This is the strong gate: any deviation is "uncovered".

This is the correct structure for the "no operator-only path" requirement, and
it is the one bar item the build carries cleanly. Two reservations:

1. **Defect (liveness only, low severity).** The "structural operator-only
   audit" at `force_exit.rs:329-344` searches the *raw script bytes* for the
   opcodes `0x67` (OP_ELSE, line 333), `0xad` (OP_CHECKSIGVERIFY, line 340)
   and `0xae` (OP_CHECKMULTISIG, line 341), then scans for operator pubkeys
   after the first `0x67` and requires `0xad` to precede `0xae`. Because the
   script also embeds four 33-byte compressed pubkeys (1 holder + 3 operators)
   and a 32-byte preimage hash, and those bodies are arbitrary bytes that can
   legitimately contain `0x67`/`0xad`/`0xae`, this scan routinely lands on the
   wrong byte: a pubkey byte equal to `0x67` makes `else_pos` point into the
   middle of a key, after which `contains_subslice(&ws[else_pos..], k)` finds a
   *later* operator key and returns `OperatorOnlyPath` for a perfectly valid
   vault. Probability of at least one `0x67` among the ~132 key/hash bytes is
   ≈ 1 − (255/256)^132 ≈ **40%**, so a meaningful fraction of real (non-test)
   vaults would be falsely rejected as "operator-only". This cannot cause a
   false *acceptance* — the exact-equality check at line 322 already decides
   canonicality — so it is a liveness/availability bug, not a theft path. The
   checks are also redundant *given* line 322. Recommendation: drop the raw
   byte-scanning, or parse the script structurally; it adds no security and
   subtracts availability. The author's own tests pass only because
   `synthetic_pubkey(b"op1"/…)` happens not to contain these bytes.

2. **Spec drift (informational).** The design specifies a **Taproot** vault with
   a verifiably-NUMS internal key (`FORCE-EXIT.md` §9.3, §12.1). The build
   ships **P2WSH** (`VaultOuterForm::P2wsh`, `force_exit.rs:143-176`), with
   Taproot/covenant forms parked fail-closed (`TaprootNotAuthorised` /
   `CovenantNotActivated`). The code records this as "maintainer ruling 8"
   (`force_exit.rs:135-150`). This is *not* a security regression — P2WSH has
   no key-spend path, so the entire NUMS-internal-key worry the design's
   Taproot section exists to defuse simply does not arise — but the design
   document has not been updated to match, so the two artefacts disagree about
   what "the vault" is. Flagged for the maintainer, not a bar failure.

## Bar 2 — Double-claim exclusion (one note ↔ exactly one (vault, nullifier) pair, claimed exactly once, at every layer)

**Verdict: GAP.** The pair is enforced only half-way, and the nullifier half
of the pair is not bound to the note at all.

What *is* enforced:

- `ExitLedger` keys on the full pair `(tx_hash, vout, nullifier)`
  (`force_exit.rs:838-840`) and refuses a second import of the same pair
  (`import_confirmed_exit`, lines 849-863). This is the correct key for the
  design's §5/§9.5 pair rule.
- A bare nullifier (no vault spend) is ignored — `import_confirmed_exit(None,
  nf)` returns `Ok(false)` without inserting (lines 854-856), so a non-holder
  cannot burn a victim's note (part-d A5).
- `BindingRegistry::bind` refuses a *second* binding to the same vault
  (`by_vault.contains_key`, lines 690-693).

What is **not** enforced — three distinct holes:

### 2.1 (HIGH) The nullifier is not derived from the note or the vault

In the data model the nullifier is a free-floating 32-byte field that nothing
cross-checks:

- `plan_direct_pegin` derives the three secrets **independently** from the
  index, not from each other:
  - `preimage  = h(seed, "preimage",  i)` (`force_exit.rs:530`)
  - `nullifier = h(seed, "nullifier", i)` (`force_exit.rs:541`)
  - `note      = 0x02 ‖ h(seed, "note", i)` (`force_exit.rs:542-544`)
- `ExitPackage::new` verifies only `SHA256(preimage) == vault.exit_preimage_hash`
  (`force_exit.rs:414-415`). It verifies **nothing** about the nullifier.
- `build_unilateral_exit` copies `pkg.nullifier` straight into the OP_RETURN
  (`force_exit.rs:456-458`) with no derivation check.
- `import_confirmed_exit` accepts an arbitrary caller-supplied nullifier
  alongside a vault spend (`force_exit.rs:851-861`).
- `binding_leaf` commits `note_commitment ‖ vault_outpoint ‖ denomination ‖
  network_tag` — **the nullifier is not in the commitment**
  (`force_exit.rs:652-666`), and `wallet_verify_binding` consequently cannot
  check it (`force_exit.rs:764-786`).

The protocol property this exists to provide is "a note's nullifier is a
deterministic function of the note's secret" (design §3.9, Triptych linking tag
`J = sk⁻¹·U`). That property is what lets a resumed pool ask "was *this* note's
nullifier already spent?" Here there is no function from note to nullifier, so:

- **Concrete failure.** Holder H holds note N backed by vault V, exits (spends
  V, publishes `nf`). A resumed pool must "import confirmed (vault, nullifier)
  pairs before crediting anything" (§9.5). It imports `(V, nf)`. H re-presents
  N. The pool cannot determine, from N, that N's nullifier is `nf` — nothing
  in the note commits to `nf`, and the code's data model keeps `note_commitment`
  and `nullifier` as two unrelated fields with no binding. The
  "import-then-verify" defence is therefore **unenforceable by construction**:
  the ledger keys on a pair whose note-half and nullifier-half are not linked.
  (A second, incidental symptom of the same non-derivation: two peg-ins using
  the same `seed_material` produce identical nullifiers — and, in this
  simulation, identical funding outpoints — for the same index, so the
  "globally unique nullifier" assumption the nullifier set relies on is also
  broken.)

### 2.2 (MEDIUM) BindingRegistry keys on the vault only, not the note — one note can be bound to many vaults

`BindingRegistry.by_vault` is `BTreeMap<(tx_hash, vout), u64>`
(`force_exit.rs:671-673`); `bind` checks only that the *vault* is not already
assigned (lines 690-693). There is **no `by_note` map** and no note-uniqueness
check. The bar item says "one note maps to exactly one (vault, nullifier)
pair". The code enforces "one vault → one note" (the direction the design's
§9.6 explicitly names: "the anchored root commits to one binding per vault")
but silently permits the mirror: **one note → N vaults**, producing N valid
binding proofs against the same root.

- **Concrete double-claim (two exits, one note), constructed on paper.**
  1. Issuer binds note commitment `N` to `outpoint_A` (`bind(N, A, denom)`)
     and again to `outpoint_B` (`bind(N, B, denom)`) with `A ≠ B`. Both
     succeed — the check at line 691 compares vault outpoints, which differ —
     and both leaves enter the tree, so both proofs verify against the same
     anchored root.
  2. The holder of `N` now holds two exit capabilities. They exit vault A
     (spend `outpoint_A`, publish `nf`) and exit vault B (spend `outpoint_B`,
     publish `nf`).
  3. `ExitLedger` records `(A, nf)` and `(B, nf)` as two *distinct* pair keys
     — no `DoubleClaim` is raised. The UTXO layer does not help because these
     are two different UTXOs.
  4. Result: one note, two vaults, two exits, `2 × denomination` collected.

  This is mis-issuance (A9) in the direction the design does not name, and the
  build's registry does not close it. It is *not* merely theoretical: the job
  explicitly asks the auditor to construct exactly this. Severity is bounded to
  operator/issuer misbehaviour (a live 2-of-3 pair) or a buggy issuer — but
  §9.6 positions binding proofs + T4 as the defence *against* that exact
  adversary, and here the defence is one-sided.

### 2.3 (LOW) No ledger/registry layer ties all three of note, vault, nullifier

`accept_note` (`force_exit.rs:815-833`) checks vault script + binding proof
(note ↔ vault) + vault-unspent, but never that the presented note's nullifier
matches anything. There is no object in the codebase that asserts "this note,
this vault, this nullifier" are one consistent triple. This is the data-model
consequence of 2.1 + 2.2 and is the reason the pair rule does not actually
function end-to-end.

**Bar 2 summary:** pair-claim-once is correctly keyed (`(vault, nullifier)`),
but "one note maps to exactly one pair" is not enforced — the nullifier is
unbound to the note (2.1, HIGH) and the note is not restricted to one vault
(2.2, MEDIUM). The double-claim the bar is meant to exclude is constructible.

## Bar 3 — Supersession: after rotation, stale exit packages are refused; the new holder's exit works; rotation outputs cannot be tampered with undetected

**Verdict: PARTIAL / GAP.** Supersession-by-UTXO-consumption works; rotation
output *verification* is too weak to satisfy "cannot be tampered with
undetected".

Supersession itself is ENFORCED at the UTXO layer:

- A rotation spends the old vault UTXO (cooperative path, holder-mandatory).
  The stale package's outpoint is then gone; `mine_unilateral_exit` returns
  `BackingSpent` when the on-chain vault is missing or mismatched
  (`force_exit.rs:939-944`). The test `attack_stale_exit_after_rotation_refused`
  (lines 1030-1051) exercises exactly this, and it holds.

The **rotation-output tamper check is the gap**. `verify_rotation_outputs`
(`force_exit.rs:639-648`) verifies only three things:

1. same denomination (line 640-642),
2. `new_v.cltv_height == old.cltv_height − CLTV_DECREMENT_STEP` (line 643-645),
3. `new_v.form` usable (line 646).

It does **not** verify, and its signature gives it no way to verify:

- that `new_v.holder_pubkey` is the **intended recipient**'s key (the function
  is not given the recipient's key at all);
- that `new_v.operator_pubkeys` is **unchanged** from `old`;
- that `new_v.exit_preimage_hash` is a hash the recipient holds (i.e. that the
  recipient has a live exit capability);
- that `new_v.funding_height` / `rebind_count` are consistent with `old`.

This is precisely the "blind co-signing" failure the design itself identifies
as *"the one way this construction can be robbed with its own key"*
(`FORCE-EXIT.md` §9.4). The operators choose what to present for the holder's
signature.

- **Concrete failure (theft).** A malicious 2-of-3 pair presents the holder a
  rotation whose new vault has the same denomination and correctly-decremented
  CLTV but names an **operator-controlled key as `holder_pubkey`** (and/or a
  different, fully-colluding operator set). `verify_rotation_outputs(old,
  new_v)` returns `Ok`. A wallet that relies on this function to validate the
  rotation co-signs. The vault moves to a script whose "holder" is the
  attacker; the attacker then exits after CLTV with their own key + their own
  preimage. Funds stolen from the sender. Severity: **HIGH** (it is the exact
  holder-blinding theft the design warns about, and the build's one validation
  entry point does not stop it).

Secondary completeness gap (LOW): `plan_rotation`/`rebind` produce only the new
`VaultDescriptor` (`force_exit.rs:607-615`); they do not mint the new holder's
`ExitPackage` alongside, so the "new holder's exit works" half of the bar is
not wired up in code — a caller must assemble the recipient's exit package
(preimage, nullifier, note) out of band. The recipient also has no helper that
checks `SHA256(new_preimage) == new_vault.exit_preimage_hash` for the vault they
are being handed.

## Bar 4 — Sweep-proof backing: funds cannot be moved by operator quorum alone, by leaked preimages, or by rebinding to a different descriptor

**Verdict: ENFORCED at the script/spend layer, contingent on Bar 3 being fixed.**

- **Operator quorum alone:** no operator-only path exists (Bar 1). A 2-of-3
  coalition has no spend without the holder key.
- **Leaked preimages:** the preimage is a *second factor*, not the authorizer.
  The exit path still requires `SHA256(preimage) == exit_preimage_hash`
  (`force_exit.rs:383-385`) **and** the holder signature (`force_exit.rs:380-382`;
  script `CHECKSIG` at line 295). The exit is holder-authored at exit time —
  there is no pre-signed path-2 template whose signature could leak — so a
  leaked preimage (or a leaked entire `ExitPackage`, which contains the
  preimage) does not move funds without the holder key.
- **Rebinding to a different descriptor:** `rebind` (`force_exit.rs:252-271`)
  can only change holder / preimage hash / CLTV / rebind count; it preserves
  denomination and operator set via `..self.clone()` and cannot add an
  operator-only path (the script is regenerated from these fields), cannot
  *extend* the CLTV (checked_sub, line 257-260), and produces only a
  descriptor — the actual re-binding is a spend that requires the current
  holder's key.

The one caveat: the Bar 3 gap is the sole route by which "rebinding to a
different descriptor" becomes a live theft (operators induce a blind holder to
co-sign a rotation into an attacker-controlled vault). So Bar 4's sweep-proof
backing is real at the script layer, but it is *not* independent of Bar 3 being
closed — the report must not read Bar 4 as "operators can never rebind" while
Bar 3's tamper check is open.

## Bar 5 — Vaults are never swept; exit works with all operators absent (holder key + CLTV path)

**Verdict: ENFORCED.**

- The exit path requires only holder key + preimage + CLTV; no operator
  signature, cooperation, or liveness is involved (`force_exit.rs:288-295`,
  `verify_spend` 376-387, `build_unilateral_exit` 435-447).
- The only other spend path is cooperative (holder + 2-of-3), so operators
  alone can never sweep.
- The all-operators-absent L1 harness and its E2E test
  `e2e_exit_with_all_operators_absent` (lines 967-996) demonstrate the exact
  quorum-death premise: `try_cooperative_spend` with `operators_alive = false`
  fails with `MissingOperatorQuorum`, and the holder's unilateral exit confirms
  with no operator involvement. This matches §11.3's public claim boundary.

---

# Findings, graded

| # | Severity | Bar | Finding | Location |
|---|----------|-----|---------|----------|
| F1 | HIGH | 2 | Nullifier not derived from note/vault; pair's nullifier half unbound; resumed-pool re-credit defence unenforceable | `force_exit.rs:530,541,544,414-415,456-458,652-666,764-786` |
| F2 | MEDIUM | 2 | BindingRegistry keys on vault only; one note → many vaults; "two exits, one note" constructible | `force_exit.rs:671-673,690-693` |
| F3 | HIGH | 3 | `verify_rotation_outputs` does not verify recipient key / operator set / preimage hash; holder-blinding theft possible | `force_exit.rs:639-648` |
| F4 | LOW | 1 | Raw byte-scan operator-only audit false-rejects ~40% of real vaults (liveness, not theft) | `force_exit.rs:329-344` |
| F5 | LOW | 3 | Rotation path does not mint the new holder's exit package; "new holder's exit works" not wired | `force_exit.rs:607-615` |
| F6 | INFO | — | Spec drift: design says Taproot+NUMS; build ships P2WSH (safe, but docs disagree) | `force_exit.rs:143-176` vs `FORCE-EXIT.md` §9.3/§12.1 |
| F7 | INFO | — | PR branch 61 commits behind main; needs rebase before review-merge | branch state |

## Bar summary

| Bar | Verdict |
|-----|---------|
| 1. No operator-only path | **ENFORCED** (F4 liveness defect only) |
| 2. Double-claim exclusion | **GAP** (F1 HIGH, F2 MEDIUM) |
| 3. Supersession / tamper-proof rotation | **PARTIAL** (F3 HIGH, F5 LOW) |
| 4. Sweep-proof backing | **ENFORCED** at script layer, contingent on Bar 3 |
| 5. Never swept; exit with all operators absent | **ENFORCED** |

## What is sound in this build

- The vault script itself (`witness_script`) is a correct two-branch,
  holder-mandatory, no-operator-only construction, and `verify_spend` models it
  faithfully. Bar 1 and Bar 5 rest on this and are the two the build genuinely
  satisfies.
- The `(vault, nullifier)` pair key in `ExitLedger` and the bare-nullifier
  A5 handling are correct *as far as they go*; the problem is that nothing
  upstream guarantees the note↔nullifier↔vault triple the pair is supposed to
  identify.
- The P2WSH default (vs. the design's Taproot) is defensible and arguably
  removes the NUMS-internal-key risk entirely, but it is a spec deviation that
  must be reconciled in the design document.

## Bottom line

The build satisfies the **death-case** legs (Bar 1, Bar 5) and the mechanical
half of double-claim exclusion (pair-once), but it does **not** meet the
issue's full bar. Two HIGH gaps remain: (F1) the nullifier is not bound to the
note it claims, so the off-chain "exactly one (vault, nullifier) pair per note"
property is unenforceable and the two-exits-one-note double-claim is
constructible; and (F3) rotation-output verification is too weak to prevent the
holder-blinding theft the design itself names as the one way the construction
can be robbed with its own key. These are exactly the "checks present in spirit
but not in the production path" and "uniqueness keyed on the wrong component"
hunts the job asked for. The PR is not ready to be called a faithful
implementation of §9–§12 until F1–F3 are closed or, in each case, the
claim boundary (§11.3) is narrowed to exclude what the code does not enforce.

*Analysis only — no code changes made. This is an independent-review artefact
for Muse's tier-(c) verification; every finding is intended to be re-derived
from the cited lines before it counts.*
