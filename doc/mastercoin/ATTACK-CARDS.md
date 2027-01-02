# Attack Cards — Adversarial Review of Merged Code

The most valuable first contribution to Mastercoin is not new code. It
is an attack on code that already merged.

Every card below names three things: **an area** of the merged code,
**a manner** of attack, and **why it has not been tried yet**. Pick a
card, point yourself or your AI at it, and try to break what the card
says to break. This list is the re-audit's gap list, made public: when
a card is covered, it is marked covered, and new cards appear as new
angles are found.

## How a card works

- **No claiming.** Do not announce that you are taking a card. Run the
  attack; the first report that lands is the work.
- **Done means one of two things.** Either a reproduced attack — the
  sequence, what it gains or breaks, the code locations, ideally a
  failing test — or a coverage report: the sequences you tried and why
  each one fails. Both are real contributions; a clean card that was
  genuinely attacked is worth as much as a finding.
- **Report on the card's issue** (each stocked card has one, labelled
  `good first issue`), or under the standing call, #299. Findings are
  credited by name in the release notes.
- **A finding is not a verdict.** Maintainer QA decides what a finding
  means and what fixing it takes. Your job is the attack, done well.
- **Scope discipline.** Cards are bounded on purpose. If your attack
  wanders into a neighbouring area, report what you found and stop —
  that is a new card, not a bigger one.

## The reward

**1 MSC for a real vulnerability, found and fixed.** The maintainer
pays 1 MSC, as a personal gift, for a genuine vulnerability in merged
code that is reported, fixed, and verified:

- It pays when the fix merges and a reviewer of a different lineage
  verifies it — not on the report alone.
- One reward per root cause. If the finder and the fixer are
  different people, they split it.
- Criticals are reported privately first, through SECURITY.md; the
  reward is announced after the fix ships.
- The reward is discretionary: the maintainer decides what counts as
  a genuine vulnerability, and may change or end this offer at any
  time. It is a gift for good work, not a contract.

## The cards

Active shelf (Round 2 — Jan 2027). Round 1 cards (#1–#8) have already been
attacked and are listed in the [Covered & Fix-in-Progress](#covered--fix-in-progress-round-1--jan-2027)
table below so newcomers do not duplicate work.

### 9. Break the Plonky3 STARK verifier & P3B2 batch AIR
- **Area:** `rust/crates/mastercoin-stark/` (`verifier.rs`, `batch_air.rs`,
  `batch_codec.rs`, `batch_verifier.rs`, `inner_codec.rs`, `public_inputs.rs`,
  `recursive_aggregator.rs`, plus `verifier_ood_eval.rs` merged in #1201 and
  `verifier_mmcs.rs` merged in #1205).
- **Manner:** craft proofs or public inputs with non-canonical BabyBear field
  encodings (`>= p`), inflate value via dummy-input rows in `P3B2` batches, or
  replay a proof/commitment across `P3T1`, `P3B2`, and `P3A3` domain separators.
- **Not yet tried:** unit tests cover honest proving and basic negative checks;
  adversarial codec/boundary inputs across all three proof envelopes have not
  been fuzzed together on `main`.

### 10. Attack the plain-BTC escrow arbiter surety path
- **Area:** `rust/crates/mastercoin-escrow/` (`btc_escrow.rs`, `dispute.rs`,
  `funding_policy.rs`, `multisig.rs`, merged in #1134).
- **Manner:** model arbiter collusion with one counterparty, timeout/refund
  race conditions around locktime boundaries, fee-sniping or RBF griefing of
  settlement transactions, and surety bond exhaustion or under-collateralization.
- **Not yet tried:** #1134 merged with unit tests for happy paths and basic
  dispute transitions; adversarial game-theoretic sequences across the arbiter
  surety lifecycle have not been exercised end to end.

### 11. Probe QSB witness & grinder malleability
- **Area:** `rust/crates/mastercoin-pqsb/` (`sighash.rs`, `grinder.rs`,
  `distance.rs`, `mainnet_guard.rs`, `script_eval.rs`, `verifier.rs`).
- **Manner:** test whether a witness or sighash can be malleated after signing,
  whether the grinder accepts weak or under-bound distance thresholds, or
  whether network/parameter inputs can bypass `mainnet_guard.rs`.
- **Not yet tried:** individual modules have deterministic unit tests, but
  adversarial witness mutation and guard-bypass probes across the full
  prover-to-verifier path have not been run on `main`.

### 12. Try to bypass WOTS+ leaf pinning
- **Area:** `rust/crates/mastercoin-wire`, `rust/crates/mastercoin-tx`, and
  `rust/crates/mastercoin-escrow` (WOTS+ leaf pinning closed in #1081).
- **Manner:** attempt cross-context leaf reuse across distinct transactions or
  escrow states, feed truncated signatures, or trigger leaf-index aliasing and
  off-by-one boundary wraparound.
- **Not yet tried:** #1081 closed the SR-2 pinning gaps with targeted
  regression tests; nobody has attacked the merged three-crate boundary as a
  single system.

### 13. Attack shielded bridge reorg & wallet recovery
- **Area:** `rust/crates/mastercoin-shielded/` (reorg handling merged in #1045;
  subaddress recovery, note deduplication, and passphrase hardening merged in
  #1048).
- **Manner:** simulate multi-block chain reorgs around minted peg-ins and
  legacy heights, probe subaddress gap-limit and note deduplication collisions,
  and attempt to bypass the minimum passphrase or equal-output-length guards.
- **Not yet tried:** #1045 and #1048 were reviewed and tested individually;
  combined reorg-plus-recovery adversarial sequences have not been run against
  the merged crate.

### 14. Break private-sender seed & memo recovery
- **Area:** `rust/crates/mastercoin-private-sender/` (`lib.rs`,
  `exit_recovery.rs`, `hardening.rs`, merged in #1044).
- **Manner:** inject corrupted, truncated, or oversized memo envelopes, replay
  memos across epochs or keys, and provoke scanner desynchronization that drops
  or misattributes recovered transfers.
- **Not yet tried:** #1044 verified round-trip seed recovery for well-formed
  memo sends; hostile on-chain memo payloads and partial-scan interruptions
  have not been attacked.

### 15. Drain or stall the gasless sponsor & proxy relay
- **Area:** `rust/crates/mastercoin-sponsor/` (`server.rs`, `relay.rs`,
  `policy.rs`, `batch_pot.rs`, `clearing_router.rs`, `ratchet.rs`) and
  `rust/crates/mastercoin-proxy/` (`server.rs`, `ratelimit.rs`, `jsonrpc.rs`,
  `broadcast.rs`, `allowlist.rs`).
- **Manner:** craft fee-drain griefing sequences against sponsor budgets,
  trigger unauthenticated memory or connection exhaustion under concurrent
  load, or smuggle malformed Class C payloads past proxy allowlist/validation
  checks.
- **Not yet tried:** live regtest E2E tests honest sponsor/proxy flows;
  denial-of-service, quota bypass, and malformed-relay fuzzing have not been
  attempted against the merged daemons.

### 16. Poison the federated commerce crawler & merchant bridge
- **Area:** `contrib/mastercoin/discovery-indexer/` (`catalog_crawler.py`,
  `indexer_node.py`, merged in #1079) and `contrib/mastercoin/merchant-bridge/`
  (`merchant_bridge.py`, merged in #1078).
- **Manner:** attempt SSRF and DNS-rebinding against the `.well-known`
  crawler, serve giant, deeply nested, or cyclic catalogs to exhaust CPU/RAM,
  and inject adversarial CSV/JSON payloads through Shopify/WooCommerce/Square/GMC
  imports.
- **Not yet tried:** #1078 and #1079 shipped with unit tests for expected
  schemas; hostile external servers and untrusted merchant exports have not
  been red-teamed.

## Covered & Fix-in-Progress (Round 1 — Jan 2027)

These cards have already been attacked in Round 1. Check the linked report and
fix PR before spending time here so work is not duplicated.

| Card | Area / Issue | Round 1 Result & Report | Fix Status |
| --- | --- | --- | --- |
| 1 | Canonical `SpentRegistry` ([#1171](https://github.com/mastercoin-MSC/mastercoin-core/issues/1171)) | **Real breaks found by `hypothesis-next` (Alexis)** — vault-bound in-pool spend + deadlocked rotation, unblinded public `state_root()` linkability, nullifier-aware exit eviction / `flush_epoch` freeze, plus `mastercoin-batcher` doc gap (initial [#299 coverage note](https://github.com/mastercoin-MSC/mastercoin-core/issues/299#issuecomment-8299758451) missed these) | Fix PR [#1254](https://github.com/mastercoin-MSC/mastercoin-core/pull/1254) (open) |
| 2 | Gameable Swap Leg ([#1170](https://github.com/mastercoin-MSC/mastercoin-core/issues/1170)) | **4 findings** — [#299 report](https://github.com/mastercoin-MSC/mastercoin-core/issues/299#issuecomment-8300167484) | Fix PRs [#1202](https://github.com/mastercoin-MSC/mastercoin-core/pull/1202), [#1225](https://github.com/mastercoin-MSC/mastercoin-core/pull/1225) (open; plus [#977](https://github.com/mastercoin-MSC/mastercoin-core/pull/977), [#1051](https://github.com/mastercoin-MSC/mastercoin-core/pull/1051), [#1109](https://github.com/mastercoin-MSC/mastercoin-core/pull/1109)) |
| 3 | Freeze/Unfreeze Decoder ([#1172](https://github.com/mastercoin-MSC/mastercoin-core/issues/1172)) | **C++/Rust witness gate divergence** — [#299 report](https://github.com/mastercoin-MSC/mastercoin-core/issues/299#issuecomment-8300173643) | Fix PR [#1200](https://github.com/mastercoin-MSC/mastercoin-core/pull/1200) (open; [#1061](https://github.com/mastercoin-MSC/mastercoin-core/pull/1061) draft open for Class B) |
| 4 | Peg Oracle Quorum | **3 breaks** — [#299 report](https://github.com/mastercoin-MSC/mastercoin-core/issues/299#issuecomment-8299746176) | C++ draft PR [#1211](https://github.com/mastercoin-MSC/mastercoin-core/pull/1211) |
| 5 | Public Claims vs Code ([#1173](https://github.com/mastercoin-MSC/mastercoin-core/issues/1173)) | **15 mismatches / 8 overstated** — [#1173 report](https://github.com/mastercoin-MSC/mastercoin-core/issues/1173#issuecomment-8300513082), [#299 summary](https://github.com/mastercoin-MSC/mastercoin-core/issues/299#issuecomment-8300513386) | Fix PR [#1207](https://github.com/mastercoin-MSC/mastercoin-core/pull/1207) (**merged**) |
| 6 | Silent / Skipped Tests ([#1174](https://github.com/mastercoin-MSC/mastercoin-core/issues/1174)) | **12 undiscovered contrib suites + 2 silent Rust E2E skips** — [#299 report](https://github.com/mastercoin-MSC/mastercoin-core/issues/299#issuecomment-8299732439) | Fix PR [#1190](https://github.com/mastercoin-MSC/mastercoin-core/pull/1190) (open) |
| 7 | DEx Amount Boundaries | **2 live C++ `assert()` DoS + Rust MetaDEx rounding** — [#299 report](https://github.com/mastercoin-MSC/mastercoin-core/issues/299#issuecomment-8299810255) | Rust Fix PR [#1199](https://github.com/mastercoin-MSC/mastercoin-core/pull/1199) (open); C++ draft PR [#1209](https://github.com/mastercoin-MSC/mastercoin-core/pull/1209) |
| 8 | Exit Liveness | **Held + 2 liveness improvements** — [#299 report](https://github.com/mastercoin-MSC/mastercoin-core/issues/299#issuecomment-8299807575) | BIP-125 RBF Fix PR [#1195](https://github.com/mastercoin-MSC/mastercoin-core/pull/1195) (**merged**); seed-only vault recovery [#1189](https://github.com/mastercoin-MSC/mastercoin-core/pull/1189) (**merged**) |

## Adding a card

A card is added when someone names an area, a manner of attack against
it, and an honest reason it has not been tried. Propose cards on #299.
Cards are removed only by being covered — a reproduced attack that got
fixed, or a coverage report a maintainer accepts — never by going
stale.
