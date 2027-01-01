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

### 1. Double-spend the canonical registry
- **Area:** the SpentRegistry merged in #1064 and every path that pins
  or checks a nullifier, including the vault-bound note path.
- **Manner:** construct an end-to-end double-spend, or a spend that
  links a vault-bound note to its later pool spend.
- **Not yet tried:** the repair was reviewed for registry disjointness;
  nobody has attacked the merged result end to end.
- **Issue:** #1171.

### 2. Find a gameable swap leg
- **Area:** `rust/crates/mastercoin-swap` and its adapters, on `main`.
- **Manner:** adversarial sequences against one leg or one abort/refund
  path — free-option windows, profitable griefing, secrets leaked by
  an abort, asymmetric timeouts, a refund an honest party cannot reach.
- **Not yet tried:** reviews have targeted PR diffs; the merged stack
  as a whole has not been attacked leg by leg.
- **Issue:** #1170.

### 3. Throw malformed payloads at the freeze/unfreeze decoder
- **Area:** the Class B freeze/unfreeze payload decoding repaired in
  #1061 (version bytes 0xFD / 0xFE / 0xFF; P2WPKH, P2WSH and P2TR
  witness forms).
- **Manner:** hand-built malformed payloads — truncated, oversized,
  zero-padded and boundary-length witness data at each version byte.
- **Not yet tried:** the fix was diff-reviewed and unit-tested; nobody
  has fuzzed the merged decoder with adversarial payloads.
- **Issue:** #1172.

### 4. Attack the peg oracle at its quorum boundary
- **Area:** the peg/oracle attestation code on `main`.
- **Manner:** simulation — attestations at and below the t > n/2
  boundary, partial-window collection, and price moves engineered
  against the time-damping rule.
- **Not yet tried:** the Phase B tightenings are designed from these
  exact weaknesses; the merged code has not been attacked at the
  boundary it will be tightened against.

### 5. Verify a public claim against the code
- **Area:** any public claim — `llms.txt`, mastercoin.org copy, README,
  release notes.
- **Manner:** pick one claim, trace it to the code or the chain, and
  show whether `main` backs it today.
- **Not yet tried:** the one false claim found so far (a completed
  replay that had not happened) was found by accident. Most claims
  have never been traced.
- **Issue:** #1173.

### 6. Hunt for tests that pass by not running
- **Area:** CI workflows and the test suites they drive.
- **Manner:** find checks that report success while executing nothing —
  unset feature flags, environment-gated skips, empty collections,
  tools run against no inputs.
- **Not yet tried:** two specimens were found by accident (a security
  scanner passing on empty input; the #306 force-exit Signet test
  silently skipping because its flag is never set). Nobody has swept
  for the species.
- **Issue:** #1174.

### 7. Probe the DEx amount boundaries
- **Area:** DEx amount arithmetic on `main`.
- **Manner:** boundary construction — amounts at and past the integer
  limits, through the merged trading math.
- **Not yet tried:** a wrap in this area was found live once; the full
  boundary sweep has never been run.

### 8. Attack exit liveness
- **Area:** every holder exit path (force-exit, unshield, swap refund).
- **Manner:** assume every counterparty and operator disappears at the
  worst step of the flow; walk whether the holder can still leave,
  alone, at each step.
- **Not yet tried:** exit has been verified with counterparties alive;
  the all-parties-dead walk has not been done path by path.

## Adding a card

A card is added when someone names an area, a manner of attack against
it, and an honest reason it has not been tried. Propose cards on #299.
Cards are removed only by being covered — a reproduced attack that got
fixed, or a coverage report a maintainer accepts — never by going
stale.
