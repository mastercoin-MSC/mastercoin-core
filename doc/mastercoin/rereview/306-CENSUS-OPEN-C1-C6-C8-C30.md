# #306 holder-harm census — open items C1/C6/C8/C30: evidence and fix-scoping pack

**What this pack is.** A docs-only evidence and scoping pack for the four
privilege-census items C1, C6, C8 and C30. For each item it quotes the
census claim, re-verifies it at `file:line` on current `main`, gives a
concrete harm scenario, states whether an attack test exists on `main`,
and either scopes the smallest correct fix as a ready-to-file job spec or
— where a fix already exists on an unmerged branch — records that branch
evidence instead of re-scoping. It changes no code, declares no QA
verdict (Muse owns verdicts), and makes no audit claim: it reports which
checks and tests exist, nothing more.

**Build/test honesty.** NOT BUILT and NOT TESTED by this job. Every
citation below was read in source on the refs pinned in §1; no test was
executed. Where an earlier pack reports an executed build (the #626
compile failure), that is quoted as pack-reported evidence, not re-run
here.

---

## 1. Pins and provenance

All refs were read locally. There are **no `origin/pr/*` refs** in this
checkout (`git for-each-ref refs/remotes/origin/pr/*` is empty), so PR
heads are re-pinned from merge second-parents and `origin/muse/*` branch
refs. GitHub draft/open state cannot be re-checked from this sandbox;
where a state is quoted, its source is named.

| Ref | Commit | What it is |
|---|---|---|
| `origin/main` = `HEAD` | `084df34991e1f84fb86fc325f4e3667ef629813e` | Current main; also the PR #543 merge commit itself (`Merge pull request #543 from mastercoin-MSC/muse/20261219-1534-306-holder-harm`) |
| PR #543 head | `0166e9db3ddf1f4b42d653059e150472cb128a6a` | Second parent of `084df34991`; adds only `doc/mastercoin/evidence/306-HOLDER-HARM-INVENTORY.md` (+456) |
| Census source | `bbb13a88bf488c84fa17cd9cbd3f92a692778a27` on `origin/muse/20261218-1810-privilege-census` | Adds `doc/mastercoin/design/PRIVILEGE-CENSUS.md`, the document that defines items C1–C30. Named as draft PR #484 by commit `266b1ace7d` (see below); not merged |
| #480 (stale, ignored) | `b21a2775291f0428e5a3f16e937c09aafcf8b97f` on `origin/muse/20261219-0340-holder-harm-inventory`; refresh at `266b1ace7d78e83638c389dd3a16b7223e0a4d86` on `origin/muse/20261219-1932-480-holder-harm-refresh` | Axiom-level companion inventory. Not used as a source for any claim below, per the job brief |
| Fix subset (job 2058) | `c09720581d9e42e6d17b20b35f7549e1000a3135` on `origin/muse/20261219-2058-306-census-fixes` | Two commits: `e6a98186b1` (C30), `c09720581d` (C8). 6 files, +188/−30 vs main |
| Fix superset (job 2156) | `bdb974f5c5b8a140502c2444dff65143a518daab` on `origin/muse/2156-306-census-fixes` | Three commits: `9d477bdf3d` (C30), `4de9ab8462` (C8), `bdb974f5c5` (C1/C6). 11 files, +350/−52 vs main. Reported as draft PR #626 by `doc/mastercoin/rereview/626-VERIFY.md` at `eefe4b1dd9` (branch `origin/muse/20261219-2231-mcb-verify-626-627-verify-626-627`) |
| Build-fix (stacked) | `bf138238096031dcbc5d666edb1e76ed01e12163` on `origin/muse/2255-306-626-build-fix` | The three #626 commits plus one field fix; its commit message states it "must not merge ahead of #626" |
| Verify-the-verify | `f26c4faadc0c140a3cdd6671f89b2beffc428192` on `origin/muse/20261219-2261-mcb-verify-635-636-verify-635-636` | Adds `doc/mastercoin/rereview/635-VERIFY.md`, which reproduces the #626 compile failure in a clean worktree |

**Two numbering systems, one item set.** The C1–C30 numbering comes from
the privilege census at `bbb13a88bf`. The merged PR #543 inventory
(`306-HOLDER-HARM-INVENTORY.md`) uses its own G/V/P numbering for the
same code. The equivalences used below are: **C1 ≈ P39** (plus the
no-dedup half of P36), **C6 ≈ the "pooled BTC sits in the bridge node's
wallet" cross-cutting residue** (inventory lines 439–443), **C8 ≈ P34**,
and **C30 = G11**. The 626-VERIFY pack states the last two equivalences
explicitly.

**Correction to the job brief.** The brief states that C27/C28 were
"fixed by jobs 20261219-2058/2156". The branch commits contradict this:
`c09720581d` and `bdb974f5c5` claim C8, C30 and C1/C6, and no commit on
either branch mentions C27 or C28. C27 (bridge scan-cursor regression)
and C28 (deleted `prf_seed_hash` binding) were **PR416-only** census
items, describing a draft branch that has since merged in different
form; they are out of scope here, but no reader should treat them as
closed on the basis of the 2058/2156 branches.

**Headline result.** All four claims **verify as reachable on current
main** (§2–§5). All four also have candidate fixes on the unmerged
#626 branch, so none of them needs a new fix design from scratch. The
real open work is narrower than "fix C1/C6/C8/C30":

1. **Land the stacked fix.** #626's head does not compile
   (`error[E0063]`, reproduced by two independent packs); the one-field
   repair sits on the separate build-fix branch. Until the stack lands
   and its tests actually run, every fix below is code-read only.
2. **C1 residue:** the consumed-deposit set is memory-only, so a pool
   restart re-opens deposit replay; and no layer verifies that a named
   deposit exists on L1 or matches the minted value.
3. **C6 residue:** in-layer guards cannot bind a holder of the
   `omnicored` RPC credentials; full closure is a multisig-reserve
   deployment decision, not bridge code.

C8 and C30 need no further scoping beyond landing and test execution
(§4, §5).

---

## 2. C1 — `POST /v2/pegin` mints unbacked notes for the admin-token holder

**Census claim** (`PRIVILEGE-CENSUS.md` at `bbb13a88bf`, §1 C1):

> Location: `rust/crates/mastercoin-shielded/src/pool_server.rs:306,1423`.
> Who can invoke it: pool admin Bearer holder (bridge process). Whose
> funds: all shielded pool holders devalued. Minimal reproduction:
> admin/token holder submits commitment+note_pk+envelope for own
> note_sk/blinding; reopened body checks bearer+33B+on-curve only
> (:313) then WAL+append (:329-335), no L1/deposit/range/asset proof;
> then holder-proved M2 spend/exit against unbacked note drains pooled
> backing.

The merged #543 inventory says the same thing as P39: "the pool checks
only that points are on-curve … it never verifies an L1 deposit."

### 2.1 Verification on current main (`084df34991`) — CONFIRMED

The census line numbers are unchanged on main; the bodies were re-read:

- `process_pegin` (`pool_server.rs:1423-1461`) checks the bearer token
  (`:1429`), requires the three JSON fields, and enforces 33-byte points
  (`:1444`). It then calls `st.peg_in(...)` at `:1450`. No deposit id,
  txid, amount, asset or range field is read.
- `apply_pegin_inner` (`pool_server.rs:306-337`) accepts iff both points
  are on-curve (`:313-317`), WAL-appends (`:318-328`), and pushes the
  note (`:329-336`). There is **no duplicate-commitment check**, so the
  P36 crash-window double-mint (bridge re-POSTs after a crash between
  POST and local save) is also unguarded at the pool, the system of
  record.
- The legitimate caller does have the deposit in hand and discards it:
  the bridge scan-mint path (`l1_bridge.rs:741ff`,
  `scan_and_mint_pegins`) holds the confirmed L1 txid but POSTs only
  commitment, note_pk and envelope.

### 2.2 Harm scenario

A compromised or malicious bridge process (or anyone who obtains the
pool admin token, which travels as a bearer header from the bridge)
fabricates a note it knows the spending key and blinding for, POSTs it,
and receives a spendable pool note with no L1 backing. A subsequent
honest-proof M2 transfer or peg-out against that note pays out of
backing deposited by other holders. Every honest holder is diluted;
the last holders to exit bear the shortfall. No proof forgery is
needed — the spend proofs are genuine, the backing is not.

### 2.3 Attack test on main — NONE

No test on main submits an unbacked, replayed or mis-bound peg-in and
expects refusal. Existing tests call `peg_in` directly with arbitrary
envelopes and expect success (e.g. `wal_epoch_atomicity.rs:111`,
`subaddress_e2e.rs:71,78`). The vulnerable behaviour is therefore
currently asserted as correct by the suite.

### 2.4 Draft fix — PARTIAL (do not re-scope the covered half)

Commit `bdb974f5c5` (#626) requires a `deposit_id`
(`<64-hex txid>` or `<64-hex txid>:<vout>`) on `POST /v2/pegin`, adds
`ShieldedPoolState::peg_in_bound` (refuses malformed ids, consumed ids
and duplicate commitments), and makes the bridge send the real txid /
`txid:vout`. Attack test on that branch:
`census_c1_pegin_deposit_binding_and_replay_refused` in
`native_btc_sbtc_bridge_e2e.rs` (present, never executed — the head
fails E0063; the build-fix branch extends the same test across
`flush_epoch`).

Two residues survive that fix, both named in its own commit message
and confirmed by the 635-VERIFY pack:

- **Invented ids pass.** The pool is value-blind by design and never
  checks L1. A bridge admin who invents a fresh well-formed txid
  mints exactly as before. The fix closes replay and verbatim
  re-submission, not fabrication.
- **Restart forgets.** `pegin_deposit_ids` (`pool_server.rs:228` on the
  branch) is memory-only: the `WAL_REC_PEGIN` record carries no
  deposit id and WAL replay (`apply_pegin_inner(..., false)`) never
  restores the set. After a restart, only the duplicate-commitment
  check survives; the same deposit can mint a *different* note.

### 2.5 Ready-to-file job spec (C1 residue only)

> **fix(shielded): persist peg-in deposit ids in the pool WAL (census C1 residue)**
>
> Prerequisite: PR #626 + the `bf13823809` build-fix have landed and
> `cargo test --release --manifest-path rust/Cargo.toml -p
> mastercoin-shielded --test native_btc_sbtc_bridge_e2e census_` is
> green. Do not start from `main` without them.
>
> Change (files touched, all in `rust/crates/mastercoin-shielded`):
> 1. `src/pool_server.rs` — extend the `WAL_REC_PEGIN` record written
>    by the bound peg-in path to carry the deposit id (length-prefixed,
>    capped); on replay, insert it into `pegin_deposit_ids` and refuse
>    a record whose id or commitment is already present. Older
>    id-less records must fail closed or replay under an explicit
>    legacy marker — pick one and document it in the record comment.
> 2. `src/wal.rs` — only if a shared record-version constant belongs
>    there; otherwise untouched.
> 3. `tests/native_btc_sbtc_bridge_e2e.rs` (or a new
>    `tests/wal_pegin_replay.rs`) — attack test: mint via
>    `peg_in_bound`, drop and rebuild state from the WAL, then assert
>    (a) the same deposit id with a *fresh* commitment is refused,
>    (b) the same commitment under a *fresh* deposit id is refused,
>    (c) a genuinely fresh deposit still mints.
>
> Out of scope: pool-side L1 verification of deposit existence/amount.
> That changes the pool's value-blind trust model (it would need an
> `omnicored` read path or a bridge-signed deposit attestation the
> pool can check) and needs a maintainer design decision first; file
> it as a separate design job, not as part of this fix. No consensus
> change; no activation change; `std`-only.

---

## 3. C6 — bridge RPC client can broadcast arbitrary sends from the peg reserve

**Census claim** (`PRIVILEGE-CENSUS.md` at `bbb13a88bf`, §1 C6):

> Location: `rust/crates/mastercoin-shielded/src/l1_bridge.rs:201,219,292`.
> Who can invoke it: holder of omnicored RPC+auth for wallet holding
> peg reserve. Whose funds: all shielded holders backed by peg
> reserve. Minimal reproduction: reopened omni_send/sendtoaddress
> check only string safety/amount<=21M; RPC holder broadcasts arbitrary
> Omni/BTC from peg_address to self, draining reserve. No
> multisig/threshold in l1_bridge (2-of-3 at :11 is doc comment on
> external wallet).

### 3.1 Verification on current main — CONFIRMED (one bound is weaker than the census states)

- `omni_send` (`l1_bridge.rs:201-216`) is `pub`, takes a free
  `from_address`, `to_address`, `property_id: u32` and
  `amount_atomic: u64`. Its only checks are `validate_safe_rpc_str` on
  both addresses (`:208-209`, a 256-byte printable-character screen at
  `:234-244`). Unlike the census's "amount<=21M" summary, it has **no
  amount bound and no zero refusal at all**: the amount is formatted
  straight into the RPC params (`:210-214`). `property_id == 0`
  (native BTC) is not refused either.
- `send_to_address_btc` (`l1_bridge.rs:219-231`) does bound its amount
  (`amount_sat == 0 || amount_sat > MAX_BTC_SATS`,
  `MAX_BTC_SATS = 2_100_000_000_000_000` at `:58`), but accepts any
  string-safe destination: no address validity check, no Exodus
  refusal. `validate_exit_address` exists in the same file
  (`:440`) and is enforced at queue time (`:914`, `:933`), but neither
  broadcast method calls it.
- `peg_address` is a plain `pub String` field (`l1_bridge.rs:483`);
  nothing in the crate enforces a multisig or threshold wallet behind
  it. Whoever holds the bridge's `omnicored` RPC credentials — or
  compromises the bridge process, which holds them — controls the
  reserve wallet. The only in-tree caller of both methods is the
  peg-out flush (`:1000-1010`), but both are public API.

### 3.2 Harm scenario

An attacker who obtains the bridge host's RPC credentials (or code
execution in the bridge process) calls `omni_send(peg_address, self,
property, whole_reserve)` — or skips the Rust client and calls
`omnicored` directly — and drains the peg reserve in one or a few L1
transactions. Shielded notes remain valid in-pool but their backing is
gone; peg-outs then fail or pay partially. A lesser in-layer variant
needs only a confused caller: `omni_send` with `property_id = 0`, a
zero amount, or an Exodus destination is broadcast without complaint
(Exodus as a Class C reference silently misroutes, per the
repository's own protocol notes).

### 3.3 Attack test on main — NONE for the broadcast methods

`validate_exit_address` and the queue-time refusals have unit tests
(`l1_bridge.rs:2066-2104`), but no test asserts that `omni_send` or
`send_to_address_btc` refuse a zero amount, property 0, a malformed
destination or the Exodus address before issuing an RPC.

### 3.4 Draft fix — PARTIAL by construction (do not re-scope the covered half)

Commit `bdb974f5c5` adds pre-RPC refusals to both methods: zero
amount, property-0 `omni_send`, `validate_exit_address`, and
`reject_exodus_destination` (mainnet `1EXoDusj…` and testnet
`mpexoDuS…` forms). Attack test on that branch:
`census_c6_reserve_send_guards_refuse_before_rpc` (present, never
executed; same E0063 blocker).

The residue is structural and is named in the commit: these guards
bind only callers who go *through* this client. A holder of the
`omnicored` RPC credentials calls the daemon directly and no bridge
code runs at all. **No change inside `l1_bridge.rs` can close C6**;
closure means the reserve wallet itself requires more than the bridge
host's say-so (multisig/threshold), which is a deployment and wallet
decision. One small gap the draft also leaves: `omni_send` still
accepts an arbitrary `from_address` — nothing pins it to
`peg_address` — although through the flush path the argument is
always the peg address (`:1004-1009` on main).

### 3.5 Ready-to-file job spec (C6 residue only)

> **docs+fix(shielded): peg-reserve custody contract — pin reserve sends, document multisig deployment (census C6 residue)**
>
> Prerequisite: PR #626 + build-fix landed (the pre-RPC guards are
> not to be re-implemented).
>
> Code (small, `rust/crates/mastercoin-shielded`):
> 1. `src/l1_bridge.rs` — make the reserve-send surface explicit:
>    either pin `omni_send`'s `from_address` to the watcher's
>    `peg_address` at the `L1BridgeWatcher` call layer, or demote
>    `omni_send`/`send_to_address_btc` from `pub` to `pub(crate)` if
>    no external crate calls them (verify with a workspace search
>    first and say which option was taken).
> 2. Test in `tests/native_btc_sbtc_bridge_e2e.rs` next to
>    `census_c6_…`: a send whose `from_address` is not the peg
>    address is refused before any RPC (assert zero RPC calls
>    recorded by the mock).
>
> Docs (the actual closure):
> 3. `doc/mastercoin/` runbook section (maintainer picks the file):
>    state that the bridge must be pointed at an `omnicored` wallet
>    whose peg address is m-of-n multisig (or threshold equivalent),
>    that a single-key reserve wallet means the bridge host *is* the
>    custodian, and that RPC credentials for that wallet are
>    reserve-spending authority, not a read credential.
>
> Explicitly out of scope: implementing multisig signing in the
> bridge, HSM support, or per-send holder approval. If the maintainer
> rules that single-host custody is accepted for the current phase,
> this job reduces to the docs paragraph alone and C6 should be
> recorded as accepted-risk, not fixed.

---

## 4. C8 — frozen peg-outs are dequeued, persisted away, and lost

**Census claim** (`PRIVILEGE-CENSUS.md` at `bbb13a88bf`, §1 C8):

> Location: `rust/crates/mastercoin-shielded/src/l1_bridge.rs:305,743`
> (census-era lines). Who can invoke it: bridge operator (pub
> BTreeSet, no issuer auth check in scope). Whose funds: named pegout
> holder. Minimal reproduction: reopened flush diverts mature exits
> to blocked vec, NOT requeued, save_state dequeues before broadcast;
> operator lists victim exit_address, exit indefinitely frozen/lost
> if caller drops blocked, funds remain in reserve. Exit-address
> freeze, not note freeze.

The #543 inventory covers the same root as P34, including the
mid-flush variant: "A failure on exit *k* loses exits *k..n*
permanently … and frozen-address exits are returned as `blocked`
rather than re-queued."

### 4.1 Verification on current main — CONFIRMED

Lines have moved since the census; the mechanism is identical:

- `frozen_exit_addresses` is a `pub BTreeSet<String>` field
  (`l1_bridge.rs:496`). Any in-process caller or config writer can
  insert an address; there is no issuer-authorisation check.
- `flush_pegouts_for_epoch` (`l1_bridge.rs:951-1015`) takes the whole
  queue with `std::mem::take` (`:955`). Immature exits are pushed
  back (`:960-961`); **frozen mature exits go only into the local
  `blocked` vec** (`:962-963`) and are never pushed back.
- `save_state()?` at `:978-979` then persists the dequeued state
  *before* broadcasting — so after this line the frozen exit exists
  nowhere except the in-memory return value `Ok((sent, blocked))`
  (`:1014`). A caller that drops `blocked`, or any restart, loses it
  permanently while its funds stay in the reserve.
- The P34 tail-loss is also present: broadcasts use `?` (`:1002`,
  `:1009`), so the first failure returns `Err` with the never-attempted
  remainder of `mature` and the accumulated `sent` list both dropped.
- Adjacent, same file: `queue_pegout`/`queue_pegout_at_epoch` ignore
  `save_state` errors (`let _ = …`, `:919`, `:943` — inventory P35).
  The C8 fix does not touch this; it is recorded here only so a
  landing review does not mistake C8's closure for P35's.

One mitigating fact from #543 still holds: the flush path has no
caller in any shipped `src/bin` daemon on main (P33), so the loss is
latent until peg-out wiring lands. It must be fixed *before* that
wiring, not after.

### 4.2 Harm scenario

A holder's exit matures and waits in `pending_pegouts`. The bridge
operator (malicious, coerced, or simply applying a freeze list
supplied by someone else) inserts the holder's exit address into
`frozen_exit_addresses` and runs a flush. The exit is removed from
the persisted queue and returned in `blocked`; the daemon logs it
and discards the vec. The holder's note was already burned in-pool,
the L1 payment will never be attempted, and unfreezing later cannot
help because nothing is queued any more. The reserve keeps the money
and no error surfaces anywhere.

### 4.3 Attack test on main — NONE (the existing test blesses the loss)

`native_btc_sbtc_bridge_e2e.rs:226-245` freezes one exit, flushes,
and asserts `sent.len() == 1` and `blocked.len() == 1`. It never
asserts that the frozen exit is still in `pending_pegouts` — on main
it is not — so the suite currently encodes dequeued-and-dropped as
expected behaviour.

### 4.4 Draft fix — COMPLETE for the stated claim (do not re-scope)

Commit `4de9ab8462` (#626; cherry-identical twin `c09720581d` on the
2058 branch) keeps frozen exits in `pending_pegouts` (`blocked`
becomes a report-only clone, with a comment warning callers not to
re-queue it) and, on a mid-flush broadcast error, re-queues and
persists the never-attempted tail while the attempted exit stays
dequeued (the conservative no-double-pay choice for an ambiguous
broadcast). The 635-VERIFY pack re-read this code and reproduced
both behaviours at `l1_bridge.rs:995-1001` on the branch.

Attack/regression test on the branch, same e2e file: after a flush
with a frozen exit, assert `pending_pegouts` still holds it with the
right amount, clear the freeze, flush again, and assert a second
`sendtoaddress` call pays it. Present but **never executed** (E0063).

**No new job spec. The remaining work is landing, in this order:**

1. Land the `bf13823809` chain (or fold its one-field fix into #626)
   so the crate compiles.
2. Run `cargo test --release --manifest-path rust/Cargo.toml -p
   mastercoin-shielded --test native_btc_sbtc_bridge_e2e` and post
   the counts on the PR. The C8 assertions live inside
   `qsb_sbtc_l1_pegin_private_mscs1_transfer_and_native_btc_pegout_e2e`,
   not under a `census_` filter.
3. Only then record C8 as closed on main. Until the merge commit
   exists, C8 is open on main regardless of the branch code.

Residual judgement for the landing reviewer (not a blocker scoped
here): an operator can still *delay* an exit indefinitely by keeping
its address frozen. That is the freeze feature working as intended
(census class (b) liveness power); C8's defect was that freezing
*destroyed* the exit, which the draft removes.

---

## 5. C30 — force-exit binding checkpoints count listed pubkeys, verify no signatures

**Census claim** (`PRIVILEGE-CENSUS.md` at `bbb13a88bf`, §1 C30):

> Location: `rust/crates/mastercoin-shielded/src/force_exit.rs:1046,1076,1149`
> (census-era lines). Who can invoke it: anyone constructing
> checkpoint; 2 real operators likewise. Whose funds: wallet
> accepting note. Minimal reproduction: reopened signer_pubkeys bare
> Vec, verify counts >=2 matching public expected pubkeys, comment
> :1049 production replaces, no signature verification; forged
> checkpoint+self-built root+caller vault_unspent bool (no
> funded-amount check) makes wallet accept unbacked/mis-issued note.
> Unwired as above.

The #543 inventory's G11 is the same item, worded identically in
substance, and names it one of the three most serious open harms.

### 5.1 Verification on current main — CONFIRMED (modelled, unwired)

- `QuorumCheckpoint` is `{ payload: Vec<u8>, signer_pubkeys:
  Vec<[u8; 33]> }` (`force_exit.rs:1315-1318`). Its own doc comment
  states the model plainly: "Signature validity is modelled … as
  possession of the attesting keys; production replaces
  `signer_pubkeys` with real signature verification"
  (`:1307-1313`).
- `wallet_verify_binding` (`force_exit.rs:1337-1372`) decodes the
  payload, checks pool tag and epoch, then counts *distinct listed*
  pubkeys that appear in `expected_operators` (`:1354-1361`) and
  requires ≥ 2. **No signature is verified over anything.** Operator
  pubkeys are public values, so anyone can build a passing
  checkpoint over an attacker-chosen binding root.
- `accept_note` (`:1410-1437`) gates wallet acceptance on this
  verification plus canonical-script equality and a caller-supplied
  `vault_unspent: bool` — there is no funded-amount or UTXO lookup
  inside the function.
- The flaw is a choice, not a missing primitive: the pooled layer in
  the same crate already does real verification.
  `operator::QuorumCheckpoint::verify_quorum` (`operator.rs:59-85`)
  checks 65-byte Schnorr proofs over
  `checkpoint_signing_context(pool_id, epoch, state_root)`
  (`operator.rs:34-45`) with `verify_schnorr`.
- Wiring status: no file under
  `rust/crates/mastercoin-shielded/src/bin/` references `force_exit`,
  `wallet_verify_binding` or `accept_note` (searched on main).
  `FORCE_EXIT_ACTIVATION_BLOCK` remains `i32::MAX`
  (`force_exit.rs:130`), so the harm activates exactly when
  exit-wallet wiring lands — which is why #543 gates it there.

### 5.2 Harm scenario (proof sketch)

An attacker builds a `BindingRegistry` binding a victim-facing note
commitment to a vault outpoint the attacker controls (or to the same
vault as a second note — the G13 double-assignment), anchors that
registry's root in a checkpoint payload, and lists any two real
operator pubkeys in `signer_pubkeys`. A wallet calling
`wallet_verify_binding` accepts: tag and epoch match, two distinct
expected pubkeys are listed, and the Merkle proof is genuine *under
the attacker's root*. With `accept_note` also passing (canonical
script for the attacker's vault, `vault_unspent = true` from the
attacker's own report), the holder accepts a note whose backing they
can never unilaterally exit, or whose vault is already promised to
someone else. This needs no operator key, no signature, and no L1
transaction. The main-branch unit test is itself the demonstration:
`force_exit.rs:1914` constructs a checkpoint from bare pubkeys
(`vec![ops()[0], ops()[1]]`, where `ops()` returns hash-derived
public keys with no secrets anywhere in the test) and `:1922`
asserts verification succeeds.

### 5.3 Attack test on main — NONE (the forgery is the happy path)

No test on main presents a pubkey-only checkpoint and expects
`CheckpointNotAuthenticated`. Existing negative tests cover wrong
pool, wrong vault and wrong amount (`force_exit.rs:1924-1935`) — all
with a checkpoint that "attests" by listing keys. Signature forgery
cannot fail a test on main because there is no signature to forge.

### 5.4 Draft fix — COMPLETE for the stated claim (do not re-scope)

Commit `9d477bdf3d` (#626) replaces `signer_pubkeys` with
`CheckpointAttestation { pubkey, signature }` carrying a 65-byte
Schnorr proof over the pooled layer's existing
`checkpoint_signing_context(pool_id, epoch, root)`, counts only
distinct expected operators whose signatures verify, and adds
`attest_binding_checkpoint()` for operators and tests.
`FORCE_EXIT_ACTIVATION_BLOCK` is untouched. The 635-VERIFY pack
reproduced these points at `force_exit.rs:1315,1348,1406` on the
branch.

Attack tests on the branch: inline in `force_exit.rs` (pubkey-only
checkpoint with garbage 65-byte "signatures", genuine signatures
over a *different* root, one genuine attestation duplicated — all
refused with `CheckpointNotAuthenticated`; genuine 2-of-3 verifies)
plus updated `qa_findings_fix.rs` (adds non-operator signers),
`redteam_trio.rs` and `rotation_binding.rs`. Present but **never
executed** (E0063).

**No new job spec. Landing checklist:**

1. Land with the #626 stack (same compile blocker as §4).
2. Run `cargo test --release --manifest-path rust/Cargo.toml -p
   mastercoin-shielded --test qa_findings_fix --test redteam_trio
   --test rotation_binding` plus the `force_exit` unit tests, and
   post counts on the PR.
3. Treat this merge as a **precondition for any exit-wallet wiring
   job**: wiring `accept_note` into a wallet daemon before real
   attestations land would ship the §5.2 forgery to users. Wiring
   jobs should also replace the caller-supplied `vault_unspent: bool`
   with a real UTXO lookup at the call site; that is a wiring-time
   requirement, not part of C30's library fix.

---

## 6. Security checklist (12 items) — walked for the affected code on main

Verdicts below judge **current main** (`pool_server.rs` peg-in path,
`l1_bridge.rs` reserve-send and peg-out paths, `force_exit.rs` binding
path). The last column notes where the unmerged #626 stack would
change the verdict; until it merges, the main verdict stands.

| # | Item | Main | Reason (main citations) | On #626 stack |
|---|---|---|---|---|
| 1 | Omni balances belong to addresses, not coins; absolute CLTV, not OP_CSV | PASS (in scope) | Peg-outs pay an exit *address* (`l1_bridge.rs:1002,1005`); the force-exit layer's timelock is absolute CLTV and its activation stays parked (`force_exit.rs:130`) | unchanged |
| 2 | Mainnet Omni ignores witness outputs; P2PKH/P2SH destinations; reject Exodus, lock address, empty scripts | FAIL | Neither broadcast method validates the destination as an address or refuses Exodus (`l1_bridge.rs:208-209,220`); the Exodus-skipping Class C selection makes an Exodus peg-out a silent misroute. Queue-time `validate_exit_address` (`:440`) covers only the queued path, not direct client calls | PASS (narrow): pre-RPC `validate_exit_address` + Exodus refusal both destinations |
| 3 | Reorgs and rollbacks: every credit rolls back with the journal | FAIL | Pool peg-in credits are not keyed to any L1 deposit, so a reorged-out deposit leaves its minted note spendable; the bridge-side `minted_txids` set is not purged on rollback either (#543 P38) | FAIL (residue): deposit ids exist but are memory-only; restart/replay forgets them (§2.5 job) |
| 4 | Replay: deposits, bundles and signature leaves cannot be reused | FAIL | The same peg-in body replays verbatim — no deposit-id or commitment dedup at the pool (`pool_server.rs:306-337`); the P36 crash window double-mints. (WOTS+ leaf replay is census-adjacent #482, not re-walked here) | PASS in-process / FAIL after restart |
| 5 | Nullifiers and seeds are bound to the note | N/A | None of C1/C6/C8/C30 constructs or consumes a nullifier or seed; the force-exit pair-derived nullifier (`force_exit.rs` double-claim sets) is untouched by all four items | unchanged |
| 6 | Anchors are checked against the real tree or registry roots | FAIL | `wallet_verify_binding` checks the Merkle proof against whatever root the supplied payload carries and authenticates that payload by listing pubkeys (`force_exit.rs:1354-1368`) — the anchor is checked against itself (§5). The pooled layer does this correctly (`operator.rs:59-85`) | PASS: Schnorr attestations over `(pool_id, epoch, root)` gate the anchored root |
| 7 | The network is bound and compared | PASS (narrow) | The binding path binds `network_tag` into the leaf and the pool tag into the checkpoint, and refuses tag/epoch mismatch (`force_exit.rs:1344-1353,1362-1367`). The peg-in path has no network field at all — acceptable today only because deposits are entirely unverified there (items 3–4) | PASS; deposit ids remain chain-agnostic strings, flagged in §2.5's out-of-scope note |
| 8 | Counts from untrusted bytes are capped before allocating | PASS (coarse) | The whole HTTP body is capped at 2 MiB before dispatch (`pool_server.rs:1028-1042`), which bounds every peg-in allocation including the envelope stored verbatim (`:331-335`) and makes the `as u32` length cast (`:324`) unreachable-large. There is no tighter envelope-specific cap, so a single note may carry ~2 MiB of junk envelope — waste, not an unbounded allocation. The bridge state file is likewise capped (`l1_bridge.rs:511`) | unchanged |
| 9 | Crash consistency: reserve or record before broadcast, never release on error | FAIL | Frozen exits are released from the queue before broadcast and never paid (`l1_bridge.rs:962-963,979`); a mid-flush error drops the un-attempted tail (`:1002,1009`); queue-time `save_state` errors are swallowed (`:919,943`) | PASS for C8's two loss paths; the swallowed `save_state` errors (P35) remain |
| 10 | Bounds: no overflow at 0xffff, i64::MAX, zero or property-0 amounts | FAIL | `omni_send` refuses neither zero nor property 0 and caps no amount (`l1_bridge.rs:201-214`); only the BTC path bounds its amount (`:221-223`) | PASS on touched paths |
| 11 | Exact script push encodings: OP_FALSE is the empty push; preimage sizes pinned | N/A | None of the four items constructs a script or reveals a preimage; force-exit script encoding and the 32-byte preimage are covered by that module's own tests and unchanged here | unchanged |
| 12 | Mutation check: deleting a critical increment must make a test fail | FAIL | On main there is no critical increment to delete: no deposit counter, no re-queue, no signature count is enforced, and the suites assert the vulnerable behaviours as correct (§2.3, §4.3, §5.3). Deleting the on-curve check or the `blocked.push` today fails no test that names the security property | Not demonstrated: attack tests exist per item but none has ever executed (E0063). A landing review should delete each guard once (deposit-id insert, frozen re-queue, `verify_schnorr` call, Exodus refusal) and confirm the matching test goes red |

---

## 7. Summary and filing order

| Item | On main | Attack test on main | Draft fix | What to file next |
|---|---|---|---|---|
| C1 `/v2/pegin` unbacked mint (§2) | Open, confirmed | None | Partial — `bdb974f5c5` on #626: deposit-id binding + replay refusal; fabrication and restart residues remain | 1) Land #626 stack. 2) §2.5 job: WAL-persist deposit ids. 3) Separate maintainer design decision on pool-side L1 verification |
| C6 reserve-send authority (§3) | Open, confirmed | None for broadcast methods | Partial by construction — `bdb974f5c5`: pre-RPC guards; direct-RPC holder unaffected | 1) Land #626 stack. 2) §3.5 job: pin/narrow the send API + multisig-custody runbook; or record accepted-risk by maintainer ruling |
| C8 frozen-exit loss (§4) | Open, confirmed (latent until peg-out wiring, P33) | None — existing e2e blesses the loss | Complete for the claim — `4de9ab8462` on #626 (+ twin on 2058) | Land + run the e2e; no new fix job. P35 (`save_state` swallow) stays open separately |
| C30 forged binding checkpoints (§5) | Open, confirmed (modelled, unwired) | None — unit test performs the forgery as its happy path | Complete for the claim — `9d477bdf3d` on #626: real Schnorr attestations | Land + run the three test files; gate any exit-wallet wiring job on this merge |

**Single next action if only one job is filed:** land the build-fix
chain (`bf13823809` on `origin/muse/2255-306-626-build-fix`, which
already contains #626's three commits), run the four items' tests,
and post the counts on the PR. Every scoping question above except
the two named residues (C1 WAL persistence, C6 custody) is already
answered in code on that branch; what is missing is a compiling,
tested merge — not more design.

Exact verification commands for the landing seat (run on the merged
head, `--release` per repository convention):

```sh
cargo test --release --manifest-path rust/Cargo.toml \
  -p mastercoin-shielded --test native_btc_sbtc_bridge_e2e census_
cargo test --release --manifest-path rust/Cargo.toml \
  -p mastercoin-shielded --test native_btc_sbtc_bridge_e2e \
  qsb_sbtc_l1_pegin_private_mscs1_transfer_and_native_btc_pegout_e2e
cargo test --release --manifest-path rust/Cargo.toml \
  -p mastercoin-shielded --test qa_findings_fix \
  --test redteam_trio --test rotation_binding
```

---

## 8. Non-claims and limits of this pack

- This pack declares **no QA verdict** and no audit or red-team
  result. It reports which checks exist in code and which tests
  exist (and, for the branch tests, that they have not been observed
  to run). Muse owns verdicts.
- PR numbers and draft states for unmerged work (#484, #626) are
  quoted from in-tree commit messages and the 626/635 verify packs;
  they could not be re-checked against GitHub from this sandbox and
  should be re-pinned by whoever files the follow-up jobs.
- The 2058 branch (`c09720581d`) is a strict subset of the #626
  stack; nothing in this pack depends on it once #626 lands, and it
  should not be merged separately.
- Neighbouring open items referenced but **not** scoped here: P33
  (pooled peg-out unwired), P35 (queue-time persistence errors
  swallowed), P36/P38 bridge-side halves, #482 (WOTS+ tombstones),
  and C27/C28 (see the §1 correction). Closing C1/C6/C8/C30 does not
  close any of them.
- No code was changed by this job. Build status: NOT BUILT. Test
  status: NOT TESTED.
