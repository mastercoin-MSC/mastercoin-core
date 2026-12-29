# BitVM implementation status

Status: regtest slice. Not a bridge. Not mainnet.

This note records what `rust/crates/mastercoin-bitvm` actually runs. Design
background stays in `BITVM-BRIDGE.md`, `BITVM-WATCHER-DESIGN.md`,
`design/PQ-HYBRID-BITVM-VAULT.md`, and
`design/FRONTIER-2026-PLONKY3-RECURSION-AND-BITVM3.md`.

## What works

The crate builds a P2WSH dispute graph for one MSC claim:

1. Vault funds.
2. Operator posts an Assert that commits SHA-256 hashes of a length-4 hash chain.
3. After `T_CHALLENGE` blocks with no valid disproof, the operator can take payout.
4. Anyone can open a Challenge with an N-of-N setup multisig.
5. A false step, or a wrong `s0`, is disproved in Script. The spend pays recovery, not the challenger.
6. An unanswered challenge times out to recovery.
7. An unused vault can be recovered after `T_RECOVER`.

`DisputeMachine` is the state table for those transitions.

Lamport one-time signatures bind off-chain state publications. Equivocation of two signed states is detected in Rust.

A Taproot leaf carries the same hash-chain disprove predicate. The vault output itself stays P2WSH.

Mainnet construction is refused. RPC helpers accept loopback only.

## What Script enforces

On each disprove spend, Bitcoin Script checks:

- every setup participant ECDSA signature (`OP_CHECKMULTISIG`, N-of-N)
- `SHA256(s_i)` equals the committed hash
- `SHA256(s_j)` equals the next committed hash
- `SHA256(s_i) != s_j` for a step index, or `s0` / `sN` mismatch for the endpoint index

CSV enforces the challenge and recovery delays.

## What is assumed

- An N-of-N setup committee pre-signs Challenge, Disprove, and output binding. After setup those keys must be deleted. Tests use ephemeral keys in-process. `delete_secrets` drops them here. This is not a multi-machine ceremony and is not trustless while any key remains.
- A challenger must see the committed states. Withheld data is not solved here.
- The MSC claim hash is bound as `s0`. Whether that claim matches a Mastercoin L1 burn is a watcher check, not a Script check.
- Lamport verification is off-chain. Bitcoin Script has no `OP_SPLIT` or `OP_CAT`, so a 32-byte Lamport message cannot be rebound to the `OP_SHA256` input on-chain.

## What this is not

- Not a Groth16, STARK, BABE, or garbled-circuit verifier.
- Not the BitVM2 watcher in open PR 925. That PR does not build these transactions.
- Not a covenant. Output binding uses the N-of-N setup signatures and `SIGHASH_ALL`.
- Not MuSig2. Workspace MuSig2 is 2-of-2 Taproot Schnorr. P2WSH `OP_CHECKSIG` verifies ECDSA, so this slice uses `OP_CHECKMULTISIG`.

## Next steps

1. Run the N-of-N ceremony on separate participant machines and delete each key there.
2. Have the watcher pin assert data before the challenge window.
3. Add a Script-checkable one-time signature only if a future opcode can bind bits to the hashed state.
4. Keep SNARK verification out of this crate until a real verifier exists.

## How to rerun

```
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-bitvm
```

Live node proof needs a local regtest `bitcoind` and:

```
BITCOIN_CLI=/path/to/bitcoin-cli BITCOIN_DATADIR=/path/to/regtest \
  cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-bitvm --test regtest_e2e -- --nocapture
```
