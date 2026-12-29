# BitVM implementation status

Status: regtest slice. Not a bridge. Not mainnet.

This note records what `rust/crates/mastercoin-bitvm` actually runs.

## Graph

Setup builds the vault and Assert scripts from the operator Lamport public hashes and pre-signs Assert, payout, and disprove before any claim exists. The operator later opens a 4-bit `a`, 4-bit `b`, and 5-bit `c` in the Assert witness. Challengers read those openings from the chain.

CSV is a lower bound. After `T_CHALLENGE`, a false claim can be paid out if nobody disproved it. Before that delay, only disprove can spend the Assert output. Payout checks signatures and CSV. It does not recompute the ADD.

| Output | Branch | Who must sign | Delay | Funds go to |
| --- | --- | --- | --- | --- |
| Vault | Assert | operator and setup, plus Lamport openings | none | Assert output |
| Vault | Recovery | recovery | `T_RECOVER` CSV | recovery |
| Assert | Payout | operator and setup | `T_CHALLENGE` CSV | operator |
| Assert | Disprove | setup, plus the same Lamport openings and `a + b != c` | none | recovery |

Vault script: 1114 bytes, 125 opcodes. Assert script: 1168 bytes, 181 opcodes. Both branches of each script count toward the 201 opcode limit.

## What Script enforces

Assert checks each Lamport opening and drops the bits.

Disprove reopens the same bits, parks partial sums on the altstack, recombines `a`, `b`, and `c`, and requires `a + b != c`.

Payout does not inspect the claim.

## What is assumed

- One setup key pre-signs the graph through `SetupAuth`. After setup that key must be deleted. Tests keep it in process.
- The operator holds the Lamport secret and must not sign two claims under it.
- This slice does not enforce any link to an L1 MSC burn. `property_id` is not bound in Script. A watcher can only detect a mismatch off-chain. An arithmetically true but unrelated claim pays out.
- The local interpreter enforces P2WSH opcode count, CLEANSTACK, MINIMALIF, and the standard 3600-byte, 100-item, and 80-byte witness limits. It does not enforce NULLFAIL.
- Mainnet refusal is exact: `RoleKeys::from_seeds` and `require_test_network` refuse mainnet. Builders do not take a network.

## What this is not

- Not a SNARK or STARK verifier.
- Not an 8-bit ADD. Eight-bit operands need more opcodes than a P2WSH script may contain once both branches are counted.
- Not a covenant. Output binding uses setup signatures and `SIGHASH_ALL`.
- Not Tapscript. The smaller sound script is the 13-bit P2WSH form.

## How to rerun

```
cargo test --release --locked --manifest-path rust/Cargo.toml -p mastercoin-bitvm
```

The live node test is ignored by default. Run it only with a local regtest node:

```
cargo test --release --locked --manifest-path rust/Cargo.toml -p mastercoin-bitvm --test regtest_e2e -- --ignored --nocapture
```
