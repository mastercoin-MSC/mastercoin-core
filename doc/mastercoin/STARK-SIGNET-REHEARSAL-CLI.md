# STARK Signet rehearsal CLI (`mastercoin-stark-rehearsal`)

Issue #751 rehearsal tool for the Plonky3 private-transfer engine in
`rust/crates/mastercoin-stark`. Offline only: no node, no broadcast,
no real funds. Signet rehearsal is the rehearsal; only mainnet would
pass the milestone, and `--network mainnet` is refused outright.
Nothing here activates anything.

## Build and run

```sh
cargo build --release --manifest-path rust/Cargo.toml --bin mastercoin-stark-rehearsal
mastercoin-stark-rehearsal rehearse --network signet
```

`rehearse` proves a fixed honest transfer (asset 31, 100 -> 60 + 40
change) between two signet private addresses, verifies it, then checks
that a flipped proof byte, a wrong-network replay, and an oversized
proof all refuse. It prints the proof size against the 262,144-byte
cap and exits non-zero unless every check passes.

## Subcommands

- `keygen --network signet|regtest|testnet [--seed-file <file>]`
  derives a keypair from a 32-byte seed (seed file or stdin hex;
  secrets are refused on the command line) and
  prints the private address (`smscp1...` on signet, `tmscp1...` on
  testnet, `rmscp1...` on regtest — one HRP per network, since the
  key hash binds the network). The secret key is never printed.
- `prove --network ... --witness <file> --proof-out <file> --public-inputs-out <file>`
  proves one transfer, writes raw proof bytes plus the statement
  (public-inputs) file, and prints the proof size.
- `verify --network ... --proof <file> --public-inputs <file>` prints
  `ACCEPT`, or `REFUSED: <reason>` with a non-zero exit.
- `rehearse [--network signet]` is the local dry run above.

Witness and statement files are one `key=value` per line (`#`
comments allowed); digests are 64 hex chars. A witness file holds
spending keys: treat it as secret and keep it off shared storage.
Exit codes: 0 success/`ACCEPT`, 1 refusal, 2 usage/IO/parse error.
Tests: `rust/crates/mastercoin-stark/tests/stark_rehearsal_cli.rs`.
