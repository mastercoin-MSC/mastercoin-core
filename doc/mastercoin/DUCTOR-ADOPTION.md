# Adopting Ductor mechanisms into Mastercoin

This document records the adoption of four mechanisms from the Ductor
project into mastercoin-core, what each mechanism is, where it came from,
and how it applies here. It is the adoption record; the first built piece
is the feature-gate inventory tool described in Part 2.

> Mechanisms adopted from Ductor (github.com/ductor-io/ductor) by Alex Gibson (realtydev), Ductor project, adopted into mastercoin-core with attribution. Source PRs: ductor-io/ductor #186, #187, #188, #189.

## Part 1 — The four mechanisms

### 1. Approval audit (ductor-io/ductor PR #186)

**The mechanism.** Every approval decision persists an append-only
snapshot of the authorized actor and their role, and tenant scope is
verified *before* any key material is accessed. The order matters: scope
first, keys second, and the decision — who approved, in what role, for
what scope — is itself a durable record, not a log line that can scroll
away.

**Mastercoin application.** This is the discipline for the feature-
activation authority: no key use without a recorded, scoped approval.
It reads alongside the authority-rotation work (`AUTHORITY_ROTATION_BLOCK`
in `src/omnicore/rules.cpp`, the rotation of the authorized sender sets
for feature activation, deactivation and alerts from the legacy sets to
the fork steward sets) and the project's own approval flow: an activation
is an approval decision with consensus consequences, so the record of
who authorized it, in what role, must exist before the activation key is
touched, and must survive independently of the transaction itself.

### 2. Spend caps (ductor-io/ductor PR #187)

**The mechanism.** A market clearing whose winning quote exceeds the
spend cap — or uses a currency that is not allowanced — cancels
*without* payout admission, and the cancellation itself is recorded with
a signed receipt. Holds and settlements still require admission; only
the over-cap path is special, and its defining property is that failing
is a first-class, recorded outcome rather than a silent error.

**Mastercoin application.** Two places. First, spend guards on paid work
in the agent lane: work that would exceed its cap cancels cleanly, with a
recorded receipt, instead of failing silently or partially executing.
Second, design kinship with the peg failure rule: fail by rule, visibly,
with a record. A system that can say "this did not happen, here is the
signed evidence of why not" is auditable in a way a system that merely
errors is not.

### 3. Routing bundles (ductor-io/ductor PR #188)

**The mechanism.** Routing is declarative configuration: bundles of
routing rules with registered strategies (for example weighted
round-robin) and CEL predicates over routing attributes. Routing
decisions are data that can be inspected, diffed and tested — not
behaviour buried in code paths.

**Mastercoin application.** The Fast Lane's routing rules — project
priority (Mastercoin first), `run_on` lane binding, and the real-CPU
load guard (claim only at or under 85%) — currently live as prompt prose
in the lane instructions. The routing-bundle pattern is the direction
for expressing them as future declarative configuration: the same rules,
in a form that can be validated mechanically instead of re-read by every
worker on every wake.

### 4. Operator-config inventory (ductor-io/ductor PR #189)

**The mechanism.** A generator produces the authoritative inventory of
operator configuration — classifying secrets as secrets — so that drift
between the code and the documented configuration is detectable. The
inventory is generated, not maintained by hand; the committed copy is a
checked artifact, and a check mode fails when code and document diverge.

**Mastercoin application.** Built as Part 2 below, against the consensus
feature gates: the same pattern, with consensus parameters as the
"operator configuration" whose drift would be most dangerous.

## Part 2 — The feature-gate inventory tool (built)

`contrib/mastercoin/tools/feature_gate_inventory.py` (stdlib only)
parses `src/omnicore/rules.h` and `src/omnicore/rules.cpp` — the
`FEATURE_*` constants, the `CConsensusParams` gate fields, the
per-network constructor assignments, and the `ActivateFeature()` switch
that maps feature ids to gate parameters — and emits an inventory of
every consensus feature gate:

- feature name / id (where a `FEATURE_*` activation mapping exists),
- the activation parameter (the `*_BLOCK` consensus field),
- mainnet / testnet / regtest heights exactly as written, with
  `NEVER_ACTIVATED_BLOCK` / `std::numeric_limits<int>::max()` called out
  explicitly as `NEVER (INT_MAX)`,
- the source location of each definition.

Modes: JSON to stdout (default), `--markdown` (renders
`doc/mastercoin/FEATURE-GATES.md`), and `--check <path>` (compares the
generated inventory against the committed `FEATURE-GATES.md` and exits
nonzero on drift — the drift-detection half of the #189 pattern).
Definitions the parser cannot read confidently are listed as UNPARSED
with their location rather than guessed. The Exodus bounds
(`GENESIS_BLOCK`, `LAST_EXODUS_BLOCK`) are explicitly excluded: they are
`*_BLOCK` fields but not feature gates.

Current inventory, generated against `maintained` at the time of this
adoption: **31 gates, 0 UNPARSED** — see
[FEATURE-GATES.md](FEATURE-GATES.md). Parser unit tests on synthetic
rules snippets live in `contrib/mastercoin/tools/tests/`.

Scope note: this adoption is contrib- and doc-only. No `src/` code
changes; the tool observes the consensus parameters, it does not alter
them.
