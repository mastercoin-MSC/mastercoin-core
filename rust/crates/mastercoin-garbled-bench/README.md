# mastercoin-garbled-bench

Clean-room, MIT, `std`-only, `#![forbid(unsafe_code)]` benchmark harness for
garbled-circuit verifier feasibility (Job 1 of the Gemini garbled-STARK plan,
desk-bridge 20261229-0854). Implements Privacy-Free Half-Gates (PFHG,
16 B/AND) and Zahur–Rosulek–Evans Half-Gates (Eurocrypt 2015, 32 B/AND) with
Free-XOR over SHA-256 and BLAKE3 label PRFs, a FIPS 180-4-verified SHA-256
compression circuit plus a BLAKE3 compression circuit, and the extrapolation
model whose results are written up in
`doc/mastercoin/design/GARBLED-VERIFIER-BENCHMARK.md`.

Run it (from repo root):

```sh
cargo test --release --locked --manifest-path rust/Cargo.toml -p mastercoin-garbled-bench
cargo run  --release --locked --manifest-path rust/Cargo.toml --bin garbled-bench
```

This is benchmark tooling, not consensus or custody code. PFHG gives no
input privacy by design (see the report).
