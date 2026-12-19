# Indexer fix re-check — PR #505 vs findings F-1/F-2/F-3 of PR #502

- **Reviewer:** DeepSeek pilot lane (`deepseek-opencode`, `deepseek-v4-pro`). Independent pass; did not author #502 or #505.
- **Repository:** `mastercoin-MSC/mastercoin-core`, branch `deepseek/indexer-fix-recheck-20261219` (base `main`).
- **Job:** `20261219-1151-deepseek-505-indexer-recheck`.
- **Target:** PR #505 head (indexer root-cause fix, job `20261219-1053`) vs findings F-1/F-2/F-3 of PR #502 (`deepseek/indexer-parity-audit-20261219`), plus the 456-1/456-2 guard-parity items from the 18-Dec retro-audit.

## 0. Verification method and a hard environment limitation

This re-check could only be performed **statically, by reading files**, and could not
inspect PR #505's literal diff:

1. **The shell is non-functional in this environment.** Every command — including
   trivial ones such as `git --version`, `echo ok`, and `cmd /c echo … > file` — hangs
   until the tool timeout and produces no output. A `general` sub-agent reproduced the
   identical hang, so it is not specific to a single command. Consequently `git diff`,
   `git show`, `git log`, and `curl`/`Invoke-WebRequest` could not be run.
2. **`gh` is not authenticated** (lane rule), and there is no other network tool in this
   environment, so the GitHub REST/diff endpoints could not be fetched either.
3. **PR #505's branch is absent from the local clone.** `.git/packed-refs` contains no
   indexer-fix branch; the only related refs present are
   `deepseek/indexer-parity-audit-20261219` (PR #502, `ef4c9295a7ca`) and
   `muse/20261219-1040-456-guard-parity` (`e148e5c332`). The checked-out tree is
   `origin/main` (`e2d2bf6f9127`), whose `parse_class_c_tx` still has the pre-fix,
   height-less signature (see §2).

Because the fix itself could not be read, this report does three things that **can** be
done with the material available, and states them separately so they are not confused:

- **(a)** Re-confirms that each of F-1/F-2/F-3 is a real divergence at `origin/main`,
  with `file:line` evidence against the `omnicored` ground truth.
- **(b)** States the exact `omnicored` behaviour the fix must reproduce, and the exact
  call sites a reviewer must inspect to confirm or refute the fix.
- **(c)** Gives a best-supported verdict per finding. Where the verdict hinges on
  reading PR #505's diff, it is explicitly labelled **UNVERIFIED — diff not readable in
  this environment**, and the precise check that would turn it into FIXED / NOT FIXED is
  named.

---

## 1. Ground truth — `omnicored` Class C parsing (`src/omnicore/`)

### 1.1 Witness/taproot gating is height-based and network-dependent

`IsAllowedOutputType` (`src/omnicore/rules.cpp:579-609`) and `IsAllowedInputType`
(`rules.cpp:520-547`) gate every script type on a block height:

| Type | Output gate | Input gate |
|---|---|---|
| P2PKH | `PUBKEYHASH_BLOCK <= nBlock` (`:585-586`) | `PUBKEYHASH_BLOCK <= nBlock` (`:526-527`) |
| P2SH | `SCRIPTHASH_BLOCK <= nBlock` (`:588-589`) | `SCRIPTHASH_BLOCK <= nBlock` (`:529-530`) |
| P2WPKH/P2WSH | `WITNESS_V0_BLOCK <= nBlock` (`:597-599`) | `WITNESS_V0_BLOCK <= nBlock` (`:532-534`) |
| P2TR | `WITNESS_V1_BLOCK <= nBlock` (`:601-602`) | `WITNESS_V1_BLOCK <= nBlock` (`:536-537`) |
| bare multisig | `MULTISIG_BLOCK <= nBlock` (`:591-592`) | *(no input case — false)* |
| `OP_RETURN` | `NULLDATA_BLOCK <= nBlock` (`:594-595`) | *(no input case)* |

Consensus parameters (`rules.cpp`):

- **Mainnet** (`:245-251`): `WITNESS_V0_BLOCK = NEVER_ACTIVATED_BLOCK`,
  `WITNESS_V1_BLOCK = NEVER_ACTIVATED_BLOCK`, where
  `NEVER_ACTIVATED_BLOCK = INT_MAX` (`rules.h:15`). So on mainnet **every** segwit /
  taproot output and input is gated off for any real block height.
- **Testnet / signet / regtest** (`:309-310`, `:366-367`, `:421-422`):
  `WITNESS_V0_BLOCK = 0`, `WITNESS_V1_BLOCK = 0` — witness allowed from genesis.

### 1.2 Output collection (reference candidates)

`src/omnicore/omnicore.cpp:1008-1034` builds `address_data` by iterating vouts and, for
each, requiring all of:

1. `GetOutputType` succeeds (`:1009-1011`),
2. **`IsAllowedOutputType(whichType, nBlock)`** is true (`:1013-1014`) — this is the
   witness filter on mainnet,
3. `ExtractOmniDestination(scriptPubKey, nBlock, dest)` succeeds (`:1017`); the latter
   (`src/omnicore/script.cpp:534-548`) only special-cases QSB and otherwise delegates to
   Bitcoin Core's `ExtractDestination`,
4. the destination is **not** `ExodusAddress()` (`:1018`).

### 1.3 Class C sender (input gate)

`omnicore.cpp:929-985` (the `omniClass == OMNI_CLASS_C` branch): the sender is the
**first** vin (`vin_n = 0`, `:934`), except for the single-QSB Config A case (`:936-961`).
The chosen input's previous-output script type must pass
**`IsAllowedInputType(whichType, nBlock)`** (`:977-979`), otherwise the tx returns
`-109`. The sender address is then `ExtractOmniDestination(..., nBlock, ...)`
(`:981-982`).

### 1.4 Class C reference selection

`omnicore.cpp:1127-1163`:

- Count non-Exodus candidates in `address_data` (`:1132-1147`). If exactly one, it is the
  reference.
- If more than one, "go fishing" (`:1148-1162`): skip the **first** output paying the
  sender (change removal, `:1153-1155`), then take the **last** remaining (highest vout,
  `:1157`).

### 1.5 Empty reference ⇒ send-to-self

When the reference ends up empty, the payload interpreter maps it to the sender:

- SimpleSend (Tx 0): `src/omnicore/tx.cpp:302-305` — `if (receiver.empty()) receiver = sender;`
- SendAll (Tx 4): `tx.cpp:353-356` — same.
- (Also Grant `:918-919`, and `:1946-1947`, etc.)

This is documented user-visible behaviour
(`src/omnicore/doc/release-notes/omnicore-0.3.1-release-notes.md:251`): a Simple Send with
no explicit recipient is a **send-to-self**, and tokens stay with the sender.

---

## 2. Pre-fix indexer state at `origin/main` — root causes confirmed

All file references are to the checked-out `origin/main` tree (`e2d2bf6f9127`).

### 2.1 `parse_class_c_tx` has no height and no gating (F-1 root cause)

`rust/crates/mastercoin-indexer/src/parse.rs:166-170`:

```rust
pub fn parse_class_c_tx(
    tx: &Transaction,
    sender: String,
    network: Network,
) -> Result<Option<ParsedOmniTx>, String>
```

The output loop (`parse.rs:178-189`) collects every non-Exodus output recognized by
`script_pubkey_to_address` (P2PKH/P2SH/P2WPKH/P2WSH/P2TR) with **no**
`IsAllowedOutputType` equivalent and no height. Reference selection (`parse.rs:194-207`)
then runs the same change-skip/last-wins logic as `omnicore.cpp:1127-1163`, but on an
**unfiltered** candidate set. This is exactly F-1: on mainnet the indexer counts segwit /
taproot outputs that `omnicored` drops.

### 2.2 Sender has no input gate (F-3 root cause)

`rust/crates/mastercoin-indexer/src/rpc.rs:318-328` derives the sender from
`vin[0].prevout.scriptPubKey` via `script_pubkey_to_address` with **no**
`IsAllowedInputType` check and **no** height. `omnicored` returns `-109` for an
unallowed first-input type (`omnicore.cpp:977-979`); the indexer silently accepts it.

### 2.3 Empty-reference send-to-self divergence (F-2 root cause)

- `omnicored`: empty reference ⇒ send-to-self (`tx.cpp:302-305`, `:353-356`).
- Indexer `state.rs`:
  - SimpleSend: `let recip = tx.reference.as_deref().ok_or("SimpleSend missing reference output")?;` (`state.rs:789-792`) — **rejects** the tx.
  - SendAll: same pattern (`state.rs:810-813`).
  - Grant: `let recip = tx.reference.as_deref().unwrap_or(tx.sender.as_str());` (`state.rs:985`) — **correct** send-to-self.
  - IssueAgainstBond: `state.rs:1724` — **correct** send-to-self.

So the indexer is internally inconsistent: two payload types map empty reference to the
sender (matching `omnicored`) and two reject it. The rejection cases are the F-2
divergence, and they are independent of the witness/height question (they trigger on any
network whenever a Class C tx has zero reference candidates).

### 2.4 Height is available at the sync site but not threaded

- `rust/crates/mastercoin-indexer/src/main.rs:193-197`: the sync loop enumerates
  `for h in start_height..=tip`, calls `get_block_hash(h)`, fetches the block, and calls
  `connect_block_with_time(h, …)` — the **block's own height `h` is in scope here**.
- `rpc.rs:202-228` (`fetch_block_omni_txs_with_meta`) parses `getblock(hash, 3)`. The
  verbosity-3 response **contains a `height` field**, but the parser does not extract it
  (`rpc.rs:207-226`), and it calls the height-less `parse_getblock_v3_omni_txs(&resp, network)`
  (`rpc.rs:226`).
- `rpc.rs:282-285` `parse_getblock_v3_omni_txs(block_json, network)` then calls the
  height-less `parse_class_c_tx(&tx, sender_addr.encode(), network)` (`rpc.rs:332`).

### 2.5 Call-site map the fix must touch (F-1 height-threading re-check)

| Call site | Today (main) | Correct post-fix height |
|---|---|---|
| `rpc.rs:332` (`parse_getblock_v3_omni_txs`) | `parse_class_c_tx(&tx, sender, network)` | the **block's own** height (from the `getblock` v3 `height` field, threaded in) |
| `rpc.rs:226` (`fetch_block_omni_txs_with_meta`) | `parse_getblock_v3_omni_txs(&resp, network)` | must pass the block height read from the same JSON it already parses for `time`/`previousblockhash` |
| `server.rs:2947` (unit test) | `parse_class_c_tx(&tx, sender, Network::Regtest)` | test-only; regtest witness=0 so any height is benign, but the signature change forces an update |
| `lib.rs:71,93,123,148,179,342` (unit tests) | `parse_class_c_tx(&tx, sender, Network::Regtest)` | test-only; regtest |

**F-1 survival risk (the thing the re-check is asked to catch):** a fix that threads a
height but passes the **wrong value** at a call site — `0`, or the chain **tip**, or a
network constant — survives the finding. On mainnet the gate is
`WITNESS_V0_BLOCK <= nBlock` with `WITNESS_V0_BLOCK = INT_MAX`, so the only way the gate
is correct is to pass the **transaction's own block height**. Passing `0` on mainnet
would make witness outputs permanently disallowed even where they are not the issue, and
passing the tip would be a reorg/catch-up bug: a historical block below the (inactive)
threshold would be mis-gated. The three correctness criteria a reviewer must verify are:

1. `parse_class_c_tx` takes a block height (not a `Network`-only flag).
2. Every **production** call site passes the block's own height (not `0`, not tip).
3. The gate is an `IsAllowedOutputType`/`IsAllowedInputType` equivalent parameterised on
   that height (mainnet witness → `NEVER_ACTIVATED_BLOCK`, testnet/signet/regtest → `0`).

---

## 3. Verdicts

### F-1 — CONFIRMED at main; fix correct-by-design but **UNVERIFIED (diff not readable)**

**Finding validity: CONFIRMED.** `parse.rs:166-170` (no height), `parse.rs:178-189` (no
output gate) vs `omnicore.cpp:1013` + `rules.cpp:250-251,597-602`.

**Fix assessment.** Threading the block height into `parse_class_c_tx` and applying an
`IsAllowedOutputType`-equivalent allow-list is the correct root-cause remedy. Whether
#505 actually fixes it depends entirely on the three criteria in §2.5. I could not read
the diff to confirm them.

**Verdict: UNVERIFIED (cannot be FIXED-confirmed here),** with a concrete pass/fail
checklist in §2.5. Any call site that passes `0`/tip/none is a **surviving finding**.

### F-2 — **NOT FIXED (by the described fix scope)** — evidence-based

The empty-reference send-to-self divergence is **not** produced by the missing height; it
is a state-machine semantics gap, and it is **not in the described fix**
("block height threaded … plus the 456-1/456-2 guard-parity items"):

- `omnicored`: empty reference ⇒ send-to-self, tx valid (`tx.cpp:302-305`, `:353-356`).
- Indexer: SimpleSend/SendAll **reject** empty reference (`state.rs:789-792`, `:810-813`).

Applying the F-1 allow-list without also changing these two sites makes the divergence
**more likely to trigger on mainnet**, not less: a witness-only recipient is now dropped
from the candidate set, yielding an empty reference, which the indexer then rejects while
`omnicored` treats as a valid send-to-self. Grant/IssueAgainstBond already do the correct
thing (`state.rs:985`, `:1724`), so the fix is a two-line parity change plus tests.

**Verdict: NOT FIXED** unless PR #505 also maps an empty reference to the sender for
SimpleSend and SendAll (and removes the `ok_or("… missing reference output")` error
paths). This is the single most important residual finding of this re-check.

### F-3 — CONFIRMED at main; fix **UNVERIFIED — depends on whether the allow-list gates the sender input**

**Finding validity: CONFIRMED.** `rpc.rs:318-328` (sender from `vin[0].prevout`, no
`IsAllowedInputType`, no height) vs `omnicore.cpp:973-984` (`IsAllowedInputType` at
`:977`, else `-109`).

**Fix assessment.** The job says the fix applies "the allow-list". If the allow-list is
only applied to **outputs** (F-1), F-3 survives: a mainnet Class C tx whose first input
is a segwit/taproot UTXO would still be accepted by the indexer while `omnicored` returns
`-109`. F-3 is only closed if the sender-derivation path also checks an
`IsAllowedInputType` equivalent against the same block height.

**Verdict: UNVERIFIED (FIXED iff the sender input is gated, and gated on the block's own
height).** Concrete check: does the fixed `rpc.rs` (or a new helper) reject/refuse a
mainnet first-input whose script type is `WITNESS_V0_*`/`WITNESS_V1_*` at
`WITNESS_*_BLOCK = INT_MAX`?

---

## 4. 456-1 / 456-2 guard-parity items (from `RETRO-AUDIT-20261218-MERGES.md`)

These findings are against `mastercoin-tx` (`rust/crates/mastercoin-tx/src/main.rs`), on
the `muse/20261217-1257-tx-managed-ops` stack. The `origin/main` tree checked out here
**does not contain that code at all** (grep for `parser_reference_address` /
`sender_address_from_inputs` in `rust/crates/mastercoin-tx` returns nothing), so PR #505
is stacked on that feature branch and neither its base nor its head is readable here.

- **456-1 (LOW, CONFIRMED in retro-audit):** self-grant guard silently disabled when no
  sender UTXO is keyed (`main.rs:1249` fallback). The correct fix must not fall back to
  `recipient` when `sender_address_from_inputs` returns `None` for an unsigned
  `--utxo` grant; it should refuse or otherwise not accept a self-grant that credits a
  non-sender.
- **456-2 (LOW, LEAD in retro-audit):** sender derived from the first **keyed** input,
  not the first input (`main.rs:1153`), diverging from `omnicored`'s first-vin sender
  (`omnicore.cpp:934`). The correct fix derives the guard's "sender" from input index 0,
  matching `omnicored`.

**Verdict: UNVERIFIED** — the guard-parity branch `muse/20261219-1040-456-guard-parity`
(`e148e5c332`) is in `.git/packed-refs` but its file contents could not be read (shell
broken, no object extraction). A reviewer with a working `git` should diff that branch's
`mastercoin-tx/src/main.rs` against the retro-audit's two criteria above.

---

## 5. Out-of-scope / additional observations

1. **Bare-multisig reference candidates.** `omnicored` allows bare multisig outputs as
   references from `MULTISIG_BLOCK = 0` (`rules.cpp:247,591-592`). The indexer's
   `script_pubkey_to_address` (`parse.rs:33-81`) recognizes only
   P2PKH/P2SH/P2WPKH/P2WSH/P2TR and returns `None` for a bare multisig script, so a
   multisig reference output would be dropped by the indexer but counted by `omnicored`.
   Not part of F-1/F-2/F-3 (which are witness-focused), but a residual parity gap worth a
   follow-up ticket.
2. **`NULL_DATA`/`MULTISIG` gate parity.** Any `IsAllowedOutputType` port must also
   respect `NULLDATA_BLOCK` (`rules.cpp:594-595`) and `MULTISIG_BLOCK` (`:591-592`) if it
   aims for full parity; a witness-only allow-list is narrower than `omnicored`'s gate.
3. **Empty-reference handling is inconsistent inside the indexer** (§2.3) — Grant and
   IssueAgainstBond default to sender, SimpleSend/SendAll do not. This is the concrete
   F-2 defect and should be fixed in the same PR or a fast follow-up.

---

## 6. Summary

| Finding | At main? | Verdict on #505 | Key evidence |
|---|---|---|---|
| **F-1** (no height ⇒ no output gate; mainnet witness mis-credit) | CONFIRMED | **UNVERIFIED** (design correct; diff unreadable) — pass/fail checklist §2.5 | `parse.rs:166-189` vs `omnicore.cpp:1013`, `rules.cpp:250-251,597-602` |
| **F-2** (empty-reference send-to-self divergence) | CONFIRMED | **NOT FIXED** by described scope | `state.rs:789-792,810-813` vs `tx.cpp:302-305,353-356` |
| **F-3** (sender input-type gate missing) | CONFIRMED | **UNVERIFIED** (fixed iff sender is gated on block's own height) | `rpc.rs:318-328` vs `omnicore.cpp:973-984` |
| **456-1** (self-grant guard disabled on unkeyed sender) | not in main (stacked) | **UNVERIFIED** | retro-audit `main.rs:1249` |
| **456-2** (sender from first *keyed* input) | not in main (stacked) | **UNVERIFIED** | retro-audit `main.rs:1153` vs `omnicore.cpp:934` |

**Bottom line.** F-1 and F-3 are the right *diagnosis* and the height-threading remedy is
the correct *shape* of fix, but I could not read PR #505's diff to confirm the height is
threaded correctly (block's own height, never 0/tip) or that the sender input is gated.
**F-2 is not addressed by the described fix** and is the highest-value residual item: the
indexer rejects a valid `omnicored` send-to-self (SimpleSend/SendAll with an empty
reference), and the F-1 allow-list makes that path more reachable on mainnet until the
`state.rs` empty-reference handling is aligned with `omnicored` (`tx.cpp:302-305`).
