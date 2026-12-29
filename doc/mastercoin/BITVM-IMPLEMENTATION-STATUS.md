# BitVM implementation status

Status: regtest slice. Not a bridge. Not mainnet.

This note records what `rust/crates/mastercoin-bitvm` actually runs.

## Graph

Setup builds the vault and Assert scripts from the operator Lamport public hashes and pre-signs Assert, payout, and disprove before any claim exists. The operator later opens a 3-bit `a`, 4-bit `b`, and 5-bit `c` in the Assert witness. Challengers read those openings from the chain. Every Lamport preimage is pinned to 32 bytes in Script on both the vault Assert path and the disprove path.

CSV is a lower bound. After `T_CHALLENGE`, a false claim can be paid out if nobody disproved it. Before that delay, only disprove can spend the Assert output. Payout checks signatures and CSV. It does not recompute the ADD.

| Output | Branch | Who must sign | Delay | Funds go to |
| --- | --- | --- | --- | --- |
| Vault | Assert | operator and every setup committee member, plus Lamport openings | none | Assert output |
| Vault | Recovery | recovery | `T_RECOVER` CSV | recovery |
| Assert | Payout | operator and every setup committee member | `T_CHALLENGE` CSV | operator |
| Assert | Disprove | every setup committee member, plus the same Lamport openings and `a + b != c` | none | recovery |

The supported committee size is 2 through 6. Size 6 is the largest Assert script that stays within 201 opcodes, because both the payout branch and the disprove branch count. A 3-member committee, the size used by the tests, builds a vault script of 1155 bytes and 142 opcodes and an Assert script of 1274 bytes and 195 opcodes. A 6-member committee builds a vault script of 1260 bytes and 145 opcodes and an Assert script of 1484 bytes and 201 opcodes.

## What Script enforces

Assert checks that each Lamport preimage is exactly 32 bytes, checks each opening, and drops the bits.

Disprove checks that each preimage is exactly 32 bytes, reopens the same bits, parks partial sums on the altstack, recombines `a`, `b`, and `c`, and requires `a + b != c`.

Payout does not inspect the claim.

## What is assumed

- An N-of-N setup committee pre-signs the graph. Every member must sign vault Assert, Assert payout, and Assert disprove. After setup those keys must be deleted. Tests keep them in process. This is not a multi-machine ceremony.
- The operator holds the Lamport secret and must not sign two claims under it.
- A Lamport public key is accepted only when all of its hashes are unique, within a bit and across bits.
- This slice does not enforce any link to an L1 MSC burn. `property_id` is not bound in Script. A watcher can only detect a mismatch off-chain. An arithmetically true but unrelated claim pays out.
- The local interpreter enforces P2WSH opcode count, CLEANSTACK, MINIMALIF, empty P2WSH `scriptSig`, CSV type flags, and the standard 3600-byte, 100-item, and 80-byte witness limits. It does not enforce NULLFAIL.
- Mainnet refusal is exact: `RoleKeys::from_seeds` and `require_test_network` refuse mainnet. Builders do not take a network.

## What this is not

- Not a SNARK or STARK verifier.
- Not an 8-bit ADD. Pinning each preimage to 32 bytes on both opening paths leaves room for a 3-bit `a`, 4-bit `b`, and 5-bit `c` inside the 201 opcode limit.
- Not a covenant. Output binding uses setup signatures and `SIGHASH_ALL`.
- Not Tapscript. The smaller sound script is the 12-bit P2WSH form.

## How to rerun

```
cargo test --release --locked --manifest-path rust/Cargo.toml -p mastercoin-bitvm
```

The live node test is ignored by default. Run it only with a local regtest node:

```
cargo test --release --locked --manifest-path rust/Cargo.toml -p mastercoin-bitvm --test regtest_e2e -- --ignored --nocapture
```
