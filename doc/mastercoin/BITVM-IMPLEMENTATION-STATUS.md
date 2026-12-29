# BitVM implementation status

Status: regtest slice. Not a bridge. Not mainnet.

This note records what `rust/crates/mastercoin-bitvm` actually runs.

## Graph

Setup builds the vault and Assert scripts from the operator Lamport public hashes and from the ADD operands `a` (3-bit) and `b` (4-bit). Those operands are constants in both scripts, so the funded P2WSH addresses commit to them before any claim exists. The operator later opens only the 5-bit claimed sum `c` in the Assert witness. Challengers read `c` from the chain and read `a` and `b` from the revealed scripts. Every Lamport preimage is pinned to 32 bytes in Script on both the vault Assert path and the disprove path.

CSV is a lower bound. After `T_CHALLENGE`, a false claim can be paid out if nobody disproved it. Before that delay, only disprove can spend the Assert output. Payout checks signatures and CSV. It does not recompute the ADD.

| Output | Branch | Who must sign | Delay | Funds go to |
| --- | --- | --- | --- | --- |
| Vault | Assert | operator and every setup committee member, plus Lamport openings of `c` | none | Assert output |
| Vault | Recovery | recovery | `T_RECOVER` CSV | recovery |
| Assert | Payout | operator and every setup committee member | `T_CHALLENGE` CSV | operator |
| Assert | Disprove | every setup committee member, plus the same Lamport openings of `c` and `a + b != c` using the setup operands | none | recovery |

The supported committee size is 2 through 6. Size 6 is the largest Assert script that stays within 201 opcodes, because both the payout branch and the disprove branch count. A 3-member committee, the size used by the tests, builds a vault script of 592 bytes and 67 opcodes and an Assert script of 682 bytes and 91 opcodes. A 6-member committee builds a vault script of 697 bytes and 70 opcodes and an Assert script of 892 bytes and 97 opcodes. Binding the operands removes the Lamport openings of `a` and `b`, so the 6-member Assert script is no longer at the 201-opcode ceiling.

## What Script enforces

Assert checks that each Lamport preimage of `c` is exactly 32 bytes, checks each opening, and drops the bits. The vault Assert script also contains the committed `a` and `b` constants.

Disprove checks that each preimage of `c` is exactly 32 bytes, reopens those bits, adds the setup constants `a` and `b`, and requires `a + b != c`.

Payout does not inspect the claim.

The operator cannot open a different `a` or `b`. Those values are not in the Assert witness. A claim whose recorded operands do not match the setup commitment is rejected before a witness is built. A vault funded for one operand pair cannot be spent with another pair's witness script.

## What is assumed

- An N-of-N setup committee pre-signs the graph. Every member must sign vault Assert, Assert payout, and Assert disprove. After setup those keys must be deleted. Tests keep them in process. This is not a multi-machine ceremony.
- The operator holds the Lamport secret and must not sign two claims under it.
- A Lamport public key is accepted only when all of its hashes are unique, within a bit and across bits.
- The committed operands are chosen at setup. This slice does not derive `a` or `b` from an L1 MSC burn, a transaction amount, or other on-chain data. `property_id` is not bound in Script. A watcher can only detect a mismatch off-chain. An arithmetically true sum of the committed operands pays out even when those operands are unrelated to a burn.
- The local interpreter enforces P2WSH opcode count, CLEANSTACK, MINIMALIF, empty P2WSH `scriptSig`, CSV type flags, and the standard 3600-byte, 100-item, and 80-byte witness limits. It does not enforce NULLFAIL.
- Mainnet refusal is exact: `RoleKeys::from_seeds` and `require_test_network` refuse mainnet. Builders do not take a network.

## What this is not

- Not a SNARK or STARK verifier.
- Not an 8-bit ADD. The claimed sum is 5 bits. The operands are 3-bit `a` and 4-bit `b`, fixed at setup.
- Not a covenant. Output binding uses setup signatures and `SIGHASH_ALL`. Operand binding uses constants in the P2WSH scripts.
- Not Tapscript. The smaller sound script is the P2WSH form.

## How to rerun

```
cargo test --release --locked --manifest-path rust/Cargo.toml -p mastercoin-bitvm
```

The live node test is ignored by default. Run it only with a local regtest node:

```
cargo test --release --locked --manifest-path rust/Cargo.toml -p mastercoin-bitvm --test regtest_e2e -- --ignored --nocapture
```
