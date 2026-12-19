# Swap Monero-Refund Re-Check — PR #506 vs Audit PR #481

- **Job:** `20261219-1205-deepseek-506-refund-recheck`
- **Lane:** deepseek · **Agent:** deepseek-opencode
- **Repo:** mastercoin-MSC/mastercoin-core
- **Base:** `main` (`13030b9106061de24531407acc4aef58e51fa032`)
- **Target:** PR #506 head (`origin/muse/20261219-1035-swap-monero-refund`,
  `19163fa33145cc4fa6f7f40d0954f89ad2b11c06`) — the swap Monero-leg refund
  construction — against the findings of PR #481 (`origin/deepseek/swap-audit-20261219`,
  `ac7af2065df2c8b9d7d1fec761d166de309a2ea4`).
- **Question:** does PR #506 actually close the audit's critical finding, and is the
  live signet<->stagenet run safe to proceed on this code?

---

## 0. Methodology and an environment blocker (read first)

The audit's bottom line was: **"The live signet <-> stagenet run is NOT safe to proceed
on this code as-is"**, with three findings:

- **F1 CRITICAL (confirmed):** the Monero leg has no timelock refund. A Taker who funds
  XMR can have it stranded forever if the Maker aborts. The BTC leg has a CSV refund;
  the XMR lock is a 2-of-2 whose key is `(s_maker + t) mod L`.
- **F2 HIGH (lead):** no enforced funding order between the legs.
- **F3 HIGH (lead):** the Maker sweeps XMR on 1 Bitcoin confirmation, no reorg margin.

This re-check set out to read PR #481's findings in full and then trace PR #506's diff
end-to-end. That second half was **blocked by the environment**, and I want to be
precise about what I could and could not do:

- The PR branches are present in this checkout's object database:
  `refs/remotes/origin/muse/20261219-1035-swap-monero-refund` (PR #506 head
  `19163fa3…`) and `refs/remotes/origin/deepseek/swap-audit-20261219` (PR #481 head
  `ac7af206…`) both appear in `.git/packed-refs`.
- The working tree itself is checked out at `main` (`13030b91…`), i.e. the *audited*
  head, not PR #506's head.
- The shell in this environment is broken: every command I attempted — `git --version`,
  `git status`, `git log`, and the decisive `git diff 13030b91… 19163fa3…` — hung at
  process startup and produced **no output and no side effects** even at a 600,000 ms
  timeout (verified independently by a sub-agent; a `curl`/`Invoke-WebRequest` fallback
  was not available either, and no `refs/pull/506` refs were fetched). The PR #506
  commit objects are in a single binary git pack that cannot be read without a working
  `git` binary or a web client, neither of which this environment provides.

**Consequence:** everything below that describes the *audited head* is verified directly
from source with `file:line` evidence. Everything that describes *PR #506's code* could
not be read from PR #506's head, so I could not produce the requested "evidence from PR
#506's head" and I do not fabricate it. The verdicts are therefore stated explicitly as
**NOT VERIFIED** for the PR #506 code, with a precise checklist of what must be present
before the run can be signed off. This is itself a go/no-go signal, per §5.

Commands attempted (all hung, no output, no side effects):

```
git --version
git status
git log --oneline -20
git diff 13030b9106061de24531407acc4aef58e51fa032 19163fa33145cc4fa6f7f40d0954f89ad2b11c06
```

---

## 1. The audit findings, confirmed against the audited head

I independently confirmed all three findings against the audited head (the code the
audit reviewed, materially identical to `main` at the cited lines).

### F1 — CRITICAL — confirmed: the Monero leg has no timelock refund

- The Monero lock spend public key is `S_lock = S_maker + T_ed`, and the code documents
  the stranding property verbatim in `derive_2of2_monero_lock_spend_pk`
  (`rust/crates/mastercoin-swap/src/daemon.rs:84-110`): the Maker knows `s_maker` (and
  `v_maker`) but not `t`; the Taker knows `t` but not `s_maker`; **neither can
  unilaterally sweep the locked XMR before `t` is revealed**.
- The Monero leg's `SwapLeg::build_refund` is a plain wallet sweep, not a timelock
  refund: `MoneroAdapterLeg::build_refund` calls `self.rpc.sweep_all(&self.refund_dest_address)`
  (`rust/crates/mastercoin-swap/src/monero_leg.rs:787-792`). `sweep_all` only succeeds if
  the connected `monero-wallet-rpc` wallet *already holds* the lock's spend key and view
  key. A Taker wallet never does: the Taker holds only `t` and does not hold `s_maker`
  (spend share) or `v_maker` (view key — the lock view key is the Maker's `xmr_view_pk`
  alone, `daemon.rs:1063-1067` / `daemon.rs:2772-2778`, not a shared sum; the
  `V_lock = V_a + V_b` doc note at `monero_leg.rs:641` is stale). So the Taker cannot
  even scan for its own funded output, let alone sweep it.
- The pair-agnostic state machine exposes `refund_leg_a` only
  (`rust/crates/mastercoin-swap/src/swap_leg.rs:206-216`); there is no `refund_leg_b`.
  The Monero leg is always leg B (the non-adaptor leg) in `settle_atomic`
  (`swap_leg.rs:181-203`), so `MoneroAdapterLeg::build_refund` is unreachable through
  the coordinator.
- The journal has no XMR-refund terminal phase: `SwapPhase` is
  `Proposed | BtcFunded | XmrFunded | BtcClaimed | XmrSwept | BtcRefunded | Aborted`
  (`rust/crates/mastercoin-swap/src/journal.rs:64-73`). There is a `BtcRefunded` but no
  `XmrRefunded`.
- By contrast the BTC leg has a real BIP-68 CSV refund: `<refund_blocks>
  OP_CHECKSEQUENCEVERIFY OP_DROP <maker_xonly> OP_CHECKSIG`
  (`rust/crates/mastercoin-swap/src/taproot_leg.rs:69-77`), the refund template sets
  `nSequence = refund_blocks` (`taproot_leg.rs:264-285`), and `build_refund` signs it
  with `maker_refund_sk` (`taproot_leg.rs:393-415`).

Conclusion: F1 is **confirmed** in the audited head. The XMR side has a sweep stub, not
a refund, and the Taker is cryptographically dependent on the Maker to ever recover
funded XMR.

### F2 — HIGH — confirmed: no enforced funding order

- The Maker's funding-recording endpoint `POST /swap/fund`
  (`rust/crates/mastercoin-swap/src/daemon.rs:1121-1272`) accepts `btc_funding_txid`
  and `xmr_lock_txid` **independently**; it only requires "at least one of
  btc_funding_txid or xmr_lock_txid" (`daemon.rs:1168-1175`). Nothing rejects XMR-first
  funding or enforces any ordering.
- The persisted phase is chosen from whichever field is present — `XmrFunded` if
  `xmr_lock_txid.is_some()`, else `BtcFunded` (`daemon.rs:1248-1252`) — with no
  cross-leg ordering check.
- The L1 BTC / L1 Omni taker path (`TakerSwapClient::execute_full_negotiation`,
  `daemon.rs:2739-2805`) performs no on-chain funding at all: it only negotiates and
  completes the adaptor signature. Funding is out-of-band and reported later via
  `/swap/fund`, so ordering is left entirely to the operator.
- The only place an ordering *is* imposed is the shielded path, and it imposes the
  *dangerous* direction: the Taker funds XMR first (`daemon.rs:2684-2697`), and only
  then does the Maker verify XMR funding and lock shielded notes
  (`daemon.rs:1881-1897`, `daemon.rs:1929-1952`). That protects the Maker (who locks
  shielded only after XMR is seen) but does nothing for the Taker — combined with F1 it
  is exactly the stranding scenario.

Conclusion: F2 is **confirmed**. The protocol flow does not enforce a funding order that
protects the XMR funder, and the one enforced order (shielded) puts the un-refundable
XMR first.

### F3 — HIGH — confirmed: Maker sweeps XMR on 1 Bitcoin confirmation

- In `POST /swap/settle`, the Maker sweeps the locked XMR via
  `sweep_monero_lock_with_secret(..., wait_for_unlock = false, ...)`
  (`rust/crates/mastercoin-swap/src/daemon.rs:1511-1526`). `wait_for_unlock = false`
  bypasses the 10-block Monero-unlock wait that the function would otherwise perform
  (`rust/crates/mastercoin-swap/src/live.rs:390-403`).
- The Bitcoin claim is only required to be confirmed to `live.btc_min_confs` before the
  secret is extracted and the XMR swept (`daemon.rs:1404-1416`), and the CLI default is
  `--btc-min-confs 1` (`rust/crates/mastercoin-swap/src/bin/mastercoin-swap.rs:309-312`
  and `:390-393`; journal deserialization default is also `1`,
  `rust/crates/mastercoin-swap/src/journal.rs:468`).
- Net effect: one Bitcoin confirmation of the Taker's claim is enough for the Maker to
  take the Taker's XMR, with no reorg margin. A Bitcoin reorg that drops the claim
  leaves the Taker with neither BTC nor XMR.

Conclusion: F3 is **confirmed**. The default sweep margin is 1 Bitcoin confirmation.

---

## 2. F1 re-check: what a correct Monero-leg refund must satisfy

For F1 to be closed, the fix must give the **Taker** a way to recover funded XMR after a
refund timelock **without the Maker's cooperation**, and the refund key material must be
derivable **by the Taker alone at refund time**. Because the Taker does not hold `s_maker`
or `v_maker`, a Taker-side refund cannot be a simple wallet sweep; it requires one of:

- a Maker-co-signed Monero refund transaction (spending the 2-of-2 lock back to the
  Taker) that the Taker can broadcast after a `unlock_time`/block-height timelock, with
  the view key made available to the Taker so it can scan and spend; or
- a restructured lock key such that the Taker retains a spend/share path usable only
  after a timelock, plus a view key the Taker controls.

The abort positions that must be covered (any one left uncovered is a surviving F1):

1. **Before BTC lock** — Taker funded XMR; Maker never funds BTC and goes silent.
   Taker must be able to refund after the timelock. (This is the audit's core scenario.)
2. **After BTC lock, before claim** — both legs funded; Taker aborts (or the Maker never
   reveals anything). Neither party can unilaterally sweep `S_lock = S_maker + T_ed`
   today, so without a refund path the XMR is deadlocked even though the Maker's BTC is
   separately recoverable by CSV (`taproot_leg.rs:393`).
3. **After BTC claim** — the Taker already claimed BTC (revealing `t`), so the Maker can
   sweep XMR; this position is not a stranding risk for the *Taker* (it has its BTC),
   but the fix must still ensure the Maker's sweep uses a reorg margin (see F3).

Things PR #506 must demonstrably do for a "FIXED" verdict on F1 (none verified here):

- Add a **Taker-usable** refund path (not just `MoneroAdapterLeg::build_refund`'s
  `sweep_all`), wired into the coordinator as a `refund_leg_b`/XMR-refund equivalent.
- Make the refund key(s) derivable by the Taker alone at refund time (i.e. not require
  `s_maker` or `v_maker` at the moment of refund), or prove that a Maker co-signature is
  obtained *before* the Taker ever funds XMR and is enforceable after the timelock.
- Add a `XmrRefunded` terminal journal phase and crash-recovery path so an interrupted
  refund is resumable.
- Verify the refund in an abort test at positions 1 and 2.

---

## 3. F2 re-check: funding-order enforcement

For F2 to be closed, the fix must enforce — in code, not just in prose — an ordering that
protects the party whose leg lacks the (now-fixed) refund, and it must be robust to the
order being violated anyway. Specifically:

- The `/swap/fund` handler (`daemon.rs:1121-1272`) must reject XMR funding until the BTC
  (Maker) lock is recorded and confirmed (or vice-versa, whichever direction the fix
  chooses), rather than accepting either txid in any order.
- "Violated anyway" must have a defined outcome: either the XMR funder is able to refund
  via the F1 path, or the protocol refuses to accept the out-of-order funding record so
  the XMR is never considered locked into a one-sided swap.

Without F1's refund, enforcing "Maker-funds-BTC-first" is the only way a strict funding
order can protect the Taker; with F1 fixed, an order rule still needs to be enforced so
the Maker cannot be made to lock BTC against an unrefundable/half-funded swap.

---

## 4. F3 re-check: sweep confirmation margin

For F3 to be closed, the fix must raise the Bitcoin confirmation requirement on the
claim before the Maker sweeps XMR, and that requirement must be wired through the actual
sweep code path. Concretely:

- The sweep call in `/swap/settle` must not fire until the claim tx has reached a
  reorg-safe depth (e.g. `btc_min_confs >= 6`, not the current `1` default), and the
  same threshold must hold in the `resume` path (`live.rs:resume_swap_from_journal`).
- The margin must be enforced in code at the sweep site (`daemon.rs:1511-1526`), not
  merely documented or left to an operator flag whose default is `1`.

---

## 5. Verdicts

| Finding | Audited head (`main` 13030b91) | PR #506 head (`19163fa3`) |
| --- | --- | --- |
| **F1** (no Monero timelock refund) | **CONFIRMED** — `daemon.rs:84-110`, `monero_leg.rs:787-792`, `swap_leg.rs:206-216`, `journal.rs:64-73` | **NOT VERIFIED** — PR #506 head not readable in this environment (see §0). Must satisfy §2 checklist before it can be marked FIXED. |
| **F2** (no enforced funding order) | **CONFIRMED** — `daemon.rs:1168-1175`, `daemon.rs:1248-1252`, `daemon.rs:2684-2697` | **NOT VERIFIED** — must satisfy §3 checklist. |
| **F3** (sweep on 1 BTC conf) | **CONFIRMED** — `daemon.rs:1511-1526`, `daemon.rs:1404-1416`, `bin/mastercoin-swap.rs:309-312` | **NOT VERIFIED** — must satisfy §4 checklist. |

I am deliberately **not** assigning FIXED / PARTIALLY FIXED / NOT FIXED to PR #506's
code, because doing so without reading PR #506's diff would be fabrication. The audit's
own findings are confirmed against the audited head with the `file:line` evidence above.

---

## Bottom line

**Is the signet <-> stagenet run safe to proceed on this code? — NO.** The critical
finding F1 is confirmed in the audited head (the Monero leg has no timelock refund and a
Taker's funded XMR can strand permanently), and PR #506's fix could not be independently
verified in this environment (broken shell, no web access, PR head objects not
decodable), so there is no independent re-check evidence that F1/F2/F3 are actually
closed; before any signet<->stagenet run proceeds, PR #506's head must be re-checked
against the §2/§3/§4 checklists by a reviewer with a working git/web environment.
