# POOL-CORE-SPEC — `mastercoin-pool-core` frozen API (Slice B, #306)

**Status:** Implemented in Slice B (`rust/crates/mastercoin-pool-core`),
parked inert, not wired into `pool_server` or the C++ daemon (that is
Slice C). Not audited.

**Provenance note (honesty):** Slice A (PR #738) landed only the workspace
registration line for `crates/mastercoin-pool-core` — no spec, crate, or
attack tests reached the branch. Slice B therefore authors this spec, the
crate, and the attack suite together, against the invariant list in the
Slice B job. No Slice A test existed to weaken; every attack test in
`tests/attacks.rs` was written against the invariants below and must pass
on its real assertion.

## 1. Invariants (non-negotiable)

1. **ONE spend store.** `CanonicalSpendStore` is the only spent-set. Pool
   `Spend`, `Unshield`, and L1 `ForceExit` all check-and-mark it. There is
   no `ExitLedger`-style parallel spent-note set: a force-exit marks both
   the nullifier key (`0x01 || nullifier`) and the note-exit key
   (`0x02 || note_index_be`) in the same store, atomically.
2. **ONE transition boundary.** Every mutation goes through
   `ShieldedPoolState::apply_transition`. Validation is pure; the WAL
   record is appended and `sync_all`-ed *before* the in-memory commit, so
   a failed write leaves state untouched.
3. **ONE WAL record enum.** `WalRecord` tags are unique and never reused
   (`0x01` PegIn, `0x02` Spend, `0x03` ForceExit, `0x04` Unshield,
   `0x05` Unwind, `0x06` Halt). Decoding is strict: unknown tag, trailing
   bytes, checksum mismatch, or a torn/corrupt tail **refuses startup**
   (`replay_from_wal` returns `Err`). The core never silently truncates.
4. **Binary canonical keys everywhere.** Deposits use
   `mastercoin_wire::CanonicalDepositKey` (domain-tagged fixed bytes);
   spend keys are fixed-domain byte strings. No `BTreeSet<String>`
   replay keys anywhere. String forms enter only through the wire
   crate's canonical parsers (lowercase hex txid, canonical decimal vout).
5. **1-key holder-only vault (Decision 2A / #463).** `VaultBinding`
   carries exactly one holder public key (33-byte compressed, `0x02`/
   `0x03` prefix). No operator or quorum key exists in the interface, so
   no operator key can authorize an exit.
6. **Unlinkable normal spends.** A `Spend` with a zero `link_token` is
   refused (the legacy zero value meant "derive `H(key_image)`"), and a
   `link_token` equal to `sha256(nullifier)` for any input — the
   `H(key_image)` leak — is refused.
7. **Reorg-safe unwind.** Transitions journal their inverses by height.
   `Unwind{to_height}` reverses them newest-first: minted notes become
   `Reverted` (their indices are **never reused**, so note indices are
   stable across unwind), spent keys are un-marked, reserves are
   restored, and deposit keys are released — so a re-confirmed deposit
   re-mints cleanly instead of hitting a permanent tombstone. If a
   reserve inverse cannot be applied, the pool **halts** and the unwind
   is refused whole (no partial rollback). A halted pool refuses peg-ins
   (and all other value transitions). A reserve debit against an asset
   with no tracked reserve is refused.
8. **Activation parked inert.** `PoolConfig::default()` sets
   `activation_height = NEVER_ACTIVATED_BLOCK` (`2_147_483_647`, matching
   `INT_MAX` in `src/omnicore/rules.h`). Value transitions below the
   activation height are refused with `NotActivated`. Only an explicit
   `PoolConfig::with_activation_height` (regtest/tests, or a future
   maintainer-set height) enables them.

## 2. Frozen API surface

```rust
pub struct ShieldedPoolState { /* opaque */ }
impl ShieldedPoolState {
    pub fn new(config: PoolConfig) -> Self;
    pub fn with_wal(config: PoolConfig, wal_path: PathBuf) -> Result<Self, PoolError>;
    pub fn replay_from_wal(config: PoolConfig, wal_path: &Path)
        -> Result<Self, PoolError>;
    pub fn apply_transition(&mut self, t: Transition)
        -> Result<TransitionReceipt, PoolError>;
    pub fn state_root(&self) -> [u8; 32];
    pub fn is_spent_nullifier(&self, n: &[u8; 32]) -> bool;
    pub fn is_note_exit_spent(&self, idx: NoteIndex) -> bool;
    pub fn reserve(&self, asset: AssetId) -> u128; // 0 if untracked
    pub fn tracks_asset(&self, asset: AssetId) -> bool;
    pub fn note(&self, idx: NoteIndex) -> Option<&Note>;
    pub fn halted(&self) -> bool;
    pub fn last_height(&self) -> Height;
}

pub enum Transition {
    PegIn(PegIn), Spend(Spend), ForceExit(ForceExit),
    Unshield(Unshield), Unwind { to_height: Height }, Halt { height: Height },
}
```

Proof verification sits behind `SpendVerifier`. The shipped default,
`HashBindingVerifier`, checks `proof == sha256("MCPC/SPEND/v1" || inputs
|| outputs || link_token)` — a binding check, not a privacy proof.
Slice C substitutes the Triptych/Bulletproofs verifier from
`mastercoin-shielded` without changing this API. Amounts are visible to
the core for turnstile accounting; hiding them is the proof layer's job.

## 3. Value rules

- Checked arithmetic everywhere; overflow is `PoolError::Overflow`.
- `PegIn` credits the per-asset reserve (turnstile) and mints one note.
  Zero amount, zero commitment, duplicate commitment, or a replayed
  deposit key is refused.
- `Spend` / `Unshield` inputs must be non-empty, single-asset, active
  notes with distinct nullifiers; output value must equal input value
  exactly (`Spend`) or the public exit amount (`Unshield`).
- `ForceExit` requires a live `VaultBinding` for the note, the bound
  vault outpoint, the bound holder key, confirmed vault-spend evidence
  (`vault_spent`), `height >= cltv_height`, and whole-note amount. A
  bare nullifier publication (no vault spend) spends nothing.
- Heights are monotonic non-decreasing across transitions.
