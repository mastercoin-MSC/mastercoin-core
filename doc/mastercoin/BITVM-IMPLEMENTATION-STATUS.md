# BitVM implementation status

Status: regtest slice. Not a bridge. Not mainnet.

This note records what `rust/crates/mastercoin-bitvm` actually runs.

## Graph

CSV is a lower bound. No branch stops being valid because a later delay expires. Payout and disprove are exclusive because payout must open a correct committed chain, and disprove must open a committed false step.

The challenge round is gone. A direct disprove on the Assert output does the same job, and it avoids a second output whose payout and slash could both be valid.

Setup vets `s0` against the MSC claim before the graph is built. `claimed_sn` is `states[N]`. Once every opened state is checked against its commitment, a separate endpoint inequality adds nothing.

| Output | Branch | Who must sign | Delay | Funds go to |
| --- | --- | --- | --- | --- |
| Vault | Assert | operator and setup | none | Assert output |
| Vault | Recovery | recovery | `T_RECOVER` CSV | recovery |
| Assert | Payout | operator and setup, plus a correct opened chain | `T_CHALLENGE` CSV | operator |
| Assert | Disprove | setup, plus a committed false step | none | recovery |

## What Script enforces

Disprove checks `SHA256(s_i)` and `SHA256(s_j)` against the operator commitments, then checks `SHA256(s_i) != s_j`.

Payout checks every opened state against its commitment and every step `SHA256(s_i) == s_{i+1}`.

## What is assumed

- One setup key pre-signs Assert, payout, and disprove through `SetupAuth`. After setup that key must be deleted. Tests keep it in process. Setup alone can broadcast a pre-signed disprove only when the fraud predicate holds. Setup alone cannot take the operator payout.
- The local interpreter is looser than Bitcoin Core. It does not enforce CLEANSTACK, MINIMALIF, or NULLFAIL. A local pass is not evidence that Core will accept the transaction.
- Mainnet refusal is exact: `RoleKeys::from_seeds` and `require_test_network` refuse mainnet. Builders do not take a network.
- A challenger must see the committed states.
- Lamport checks are off-chain.

## What this is not

- Not a SNARK or STARK verifier.
- Not a covenant. Output binding uses setup signatures and `SIGHASH_ALL`.

## How to rerun

```
cargo test --release --locked --manifest-path rust/Cargo.toml -p mastercoin-bitvm
```

The live node test is ignored by default. Run it only with a local regtest node:

```
cargo test --release --locked --manifest-path rust/Cargo.toml -p mastercoin-bitvm --test regtest_e2e -- --ignored --nocapture
```
