# Colab runbook — mastercoin-shielded cargo-fuzz campaign (stage 1)

Mechanical runbook for Google Colab. Run the cells verbatim; no improvisation
needed. Branch: `muse/20261218-1640-shielded-fuzz-harness`, based on draft
PR #416 head `4343802092614c004660b7e976588de3763499e7`.

## Cell 1 — toolchain (nightly + cargo-fuzz)

```bash
%%bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain nightly
source "$HOME/.cargo/env"
cargo install cargo-fuzz
cargo fuzz --version
```

## Cell 2 — clone and checkout

```bash
%%bash
source "$HOME/.cargo/env"
git clone https://github.com/mastercoin-MSC/mastercoin-core.git
cd mastercoin-core
git fetch origin muse/20261218-1640-shielded-fuzz-harness
git checkout muse/20261218-1640-shielded-fuzz-harness
cd rust/crates/mastercoin-shielded/fuzz
cargo fuzz build
cargo fuzz list
```

## Cell 3 — run the campaign (one command per target, checkpointed)

Each command runs one target for 3600 s, then stops. Corpus and crashes persist
under `corpus/<target>/` and `artifacts/<target>/` in the fuzz directory, so
re-running a cell resumes from the accumulated corpus. Run cells in order, or
in parallel sessions for a shorter wall clock.

```bash
%%bash
source "$HOME/.cargo/env"
cd ~/mastercoin-core/rust/crates/mastercoin-shielded/fuzz
cargo fuzz run bp_verify corpus/bp_verify -- -max_total_time=3600 -rss_limit_mb=2048
```

```bash
%%bash
source "$HOME/.cargo/env"
cd ~/mastercoin-core/rust/crates/mastercoin-shielded/fuzz
cargo fuzz run triptych_verify corpus/triptych_verify -- -max_total_time=3600 -rss_limit_mb=2048
```

```bash
%%bash
source "$HOME/.cargo/env"
cd ~/mastercoin-core/rust/crates/mastercoin-shielded/fuzz
cargo fuzz run surjection_verify corpus/surjection_verify -- -max_total_time=3600 -rss_limit_mb=2048
```

```bash
%%bash
source "$HOME/.cargo/env"
cd ~/mastercoin-core/rust/crates/mastercoin-shielded/fuzz
cargo fuzz run kem_decaps corpus/kem_decaps -- -max_total_time=3600 -rss_limit_mb=2048
```

```bash
%%bash
source "$HOME/.cargo/env"
cd ~/mastercoin-core/rust/crates/mastercoin-shielded/fuzz
cargo fuzz run note_parse corpus/note_parse -- -max_total_time=3600 -rss_limit_mb=2048
```

```bash
%%bash
source "$HOME/.cargo/env"
cd ~/mastercoin-core/rust/crates/mastercoin-shielded/fuzz
cargo fuzz run merkle_path corpus/merkle_path -- -max_total_time=3600 -rss_limit_mb=2048
```

```bash
%%bash
source "$HOME/.cargo/env"
cd ~/mastercoin-core/rust/crates/mastercoin-shielded/fuzz
cargo fuzz run l1_exit_parse corpus/l1_exit_parse -- -max_total_time=3600 -rss_limit_mb=2048
```

```bash
%%bash
source "$HOME/.cargo/env"
cd ~/mastercoin-core/rust/crates/mastercoin-shielded/fuzz
cargo fuzz run subaddress_parse corpus/subaddress_parse -- -max_total_time=3600 -rss_limit_mb=2048
```

## Where results land

| Output | Path (relative to `rust/crates/mastercoin-shielded/fuzz/`) |
|---|---|
| Corpus (grows while fuzzing; checkpoint by re-running the same cell) | `corpus/<target>/` |
| Crashing/hanging inputs (libFuzzer artifacts) | `artifacts/<target>/` |
| Built fuzz binaries | `target/aarch64-apple-darwin/release/<target>` (Linux: `target/x86_64-unknown-linux-gnu/release/<target>`) |

## Known seed — read before running `note_parse`

`corpus/note_parse/oom-prove-v2-request-ring-len` is a minimized crashing
input found on the PR #416 head (untrusted-length `Vec::with_capacity` in
`ProveV2Request::deserialize`). `note_parse` will re-crash on it immediately;
that is the finding reproducing, not a harness fault. To fuzz past it, move
the seed aside first:

```bash
%%bash
mv corpus/note_parse/oom-prove-v2-request-ring-len /tmp/
```

## Persistence warning

Colab filesystems are ephemeral. Download `corpus/` and `artifacts/` (or push
them to a scratch branch) before the runtime disconnects, or the campaign
results are lost.
