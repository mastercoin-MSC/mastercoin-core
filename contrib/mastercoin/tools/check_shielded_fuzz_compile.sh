#!/bin/sh
# Fail-closed compile check for the detached mastercoin-shielded cargo-fuzz
# crate. CI does not build this crate; this script catches harness/API drift.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")/../../.." && pwd)
cd "$ROOT"
export CARGO_PROFILE_RELEASE_LTO="${CARGO_PROFILE_RELEASE_LTO:-off}"
exec cargo check --manifest-path rust/crates/mastercoin-shielded/fuzz/Cargo.toml --bins --locked
