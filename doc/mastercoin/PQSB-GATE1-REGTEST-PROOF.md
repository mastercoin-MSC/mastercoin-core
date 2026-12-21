# PQSB Gate 1 — Live Regtest Attribution Proof (issue #65, stacked on PR #718)

## 0. READ THIS FIRST — standing condition

**PQSB-SegWit carries an 80–96 bit in-flight forgery-resistance
window at published profiles** while a spend is unconfirmed, and
~150-bit classical security at rest. **Config A QSB remains
Mastercoin's documented high-assurance treasury line** and is not
superseded by anything here. **This proof runs at prototype
parameters** (`PuzzleParams::prototype_test()`, N=16, h=3, L=2^248,
fixed public seed) and is an attribution/policy proof only — not a
security-profile claim. Schedule v0 enforces pool membership
on-chain; the distance relation is enforced by the off-chain
verifier mirror (milestone doc §2.2). A schedule-v0 lock must not
hold value. REGTEST ONLY: no signet/mainnet broadcast, no real
funds, anywhere in this gate.

## 1. STATUS: BLOCKED again (follow-up job 20261220-2006) — live run still not executed

Honest status, stated before anything else: **the live `omnicored`
run was not executed in the session that authored this stack**,
because no daemon could be built or reached from that sandbox, and
**the dedicated follow-up job 20261220-2006, whose sole task was to
execute §5 inside the `linux-ci` guest, was blocked by the same SSH
surface denial from the Lenovo host sandbox** (see §1.3 for the
verbatim probes). No in-crate simulation is substituted for the
live proof; the sections marked OBSERVED are only what was actually
observed, INFERRED is code reading, and EXPECTED is the assertion
list the harness checks when run on an allowed host. No txids exist
yet; none are invented here. Gate 1 stays **open** until §5's run
completes and its evidence JSON is pasted into §6 / the PR. The
standing condition in §0 is unchanged by this follow-up.

### 1.1 OBSERVED — environment probes (Windows host `vo-lenovo`, sandbox)

| Probe | Result (verbatim shape) |
| --- | --- |
| `Get-Command omnicored, bitcoind, cargo, rustc, gcc, g++, make, cmake, cl, msbuild, vcpkg` | all `MISSING` |
| `%USERPROFILE%\.cargo\bin\cargo.exe` | `False` |
| workspace search for `omnicored*` / `bitcoind*` binaries | no binary (only `src/omnicore/res/omnicored-res.rc`, `build_msvc/bitcoind/*.vcxproj`, init files) |
| `rust/target` | `False` (never built here) |
| `wsl --list --verbose` | `Access is denied … Wsl/EnumerateDistros/Service/E_ACCESSDENIED` (router also forbids starting WSL) |
| `tailscale.exe status` | `failed to connect to local tailscaled … Access is denied` |
| `%USERPROFILE%\.ssh\config` | `Test-Path: Access is denied` (credentials must not be read in any case) |
| `python --version` | `Python 3.12.10` (the only usable toolchain in-sandbox) |

So both allowed hosts were unreachable from inside the sandbox:
the Lenovo host has no native daemon/toolchain available to the
sandbox (WSL denied), and the `linux-ci` guest is reachable only
via the denied Tailscale/SSH surface. The main Muse VM was not
used, per instructions. What this stack therefore delivers is the
complete, ready-to-run Gate 1 harness plus the code-level analysis
below, so the live run is a single command on the guest (§5).

### 1.2 What was delivered instead (this stack)

1. `rust/crates/mastercoin-pqsb/examples/gate1_regtest.rs` —
   deterministic Gate 1 transaction builder on PR #718's crate:
   `funding-target` emits the regtest P2SH-P2WSH address/script;
   `build-spend` grinds at prototype difficulty, proves, verifies
   (mirror + `script_eval`), finalizes the Class C Simple Send, and
   emits three differential variants. Output is one flushed JSON
   line (`persist_hit_record`), before any cleanup.
2. `contrib/mastercoin/tools/regtest_pqsb_gate1.py` — the live
   driver: starts `omnicored -regtest` with default mempool policy,
   issues/grants a managed property to the PQSB address, funds the
   P2SH-P2WSH output, broadcasts the ground spend, and records
   mempool acceptance, attribution, balances, and the script
   differential. It writes and fsyncs its evidence JSON **before**
   stopping the daemon or deleting the datadir.
3. This document.

Verification actually performed in-sandbox: the Python driver
passes `python -m py_compile` and its `--offline-selfcheck` (see
§5; RIPEMD160 vectors, secp256k1 k=1 → `mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r`,
RFC6979 sign/verify roundtrip, funding-tx serialize/parse/signature
self-verification). The Rust example could **not** be compiled here
(no cargo); it is written only against APIs exercised by PR #718's
compiled demo/e2e (`prototype_demo.rs`, `prototype_e2e.rs`) and
must be compiled as the first step of §5 — treat a compile failure
there as a harness bug to fix on this branch, not as Gate 1 data.

### 1.3 OBSERVED — follow-up job 20261220-2006 probes (Windows host `vo-lenovo`, 2026-12-20)

This job's instructions were to run §5 **inside** the `linux-ci`
guest via `ssh -p 2223 ci@127.0.0.1`, and to stop and report the
blocker immediately if that SSH surface was denied again, without
substituting any in-crate simulation. It was denied at socket
`connect()` level, before any TCP handshake, authentication, or
host-key exchange — so nothing can be inferred here about whether
the guest itself is up, whether the Rust example compiles on the
guest, or whether the live assertions in §3 hold:

| Probe (2026-12-20T20:07-05:00, `vo-lenovo`) | Result (verbatim shape) |
| --- | --- |
| `ssh -p 2223 -o BatchMode=yes -o ConnectTimeout=10 ci@127.0.0.1` | `ssh: connect to host 127.0.0.1 port 2223: Permission denied` (exit 255) |
| `ssh -v -p 2223 … ci@127.0.0.1` | `debug1: Connecting to 127.0.0.1 [127.0.0.1] port 2223.` then `debug1: connect to address 127.0.0.1 port 2223: Permission denied` |
| Raw `TcpClient` `BeginConnect('127.0.0.1', 2223)` (independent of OpenSSH) | `An attempt was made to access a socket in a way forbidden by its access permissions 127.0.0.1:2223` |
| Same SSH retried unsandboxed (`require_escalated`) | `tool denied: unsandboxed execution requires human approval, but approval prompts are disabled` |
| `Get-Command omnicored, bitcoind, cargo, rustc` | all `MISSING` (host sandbox still has no daemon/toolchain; `python 3.12` only) |
| `python -m py_compile contrib/mastercoin/tools/regtest_pqsb_gate1.py` | PASS |
| `python contrib/mastercoin/tools/regtest_pqsb_gate1.py --offline-selfcheck` | `offline-selfcheck: PASS (ripemd160 vectors, k=1/k=2 addresses, RFC6979 funding-tx signature)` |

The second probe corroborates the first through a different layer:
the sandbox forbids the socket itself, so this is not an SSH-auth,
guest-down, or harness failure, and no `-acceptnonstdtxn` retry or
simulation was attempted (both are forbidden by this job's hard
rules regardless). The offline selfcheck only shows the harness is
unchanged and intact since PR #732; it is **not** Gate 1 evidence.
What unblocks Gate 1 is one of: run §5 from a context whose sandbox
permits loopback TCP to `127.0.0.1:2223` (or an unsandboxed shell on
this host), run it directly on the guest, or have the host runner
execute §5 outside the sandbox and hand back `gate1_evidence.json`.

## 2. INFERRED — why attribution is expected to hold (code reading)

These are source facts from this checkout, not live observations:

- Class C sender selection is first-vin by default:
  `src/omnicore/omnicore.cpp:932-964` chooses `vin_n = 0` unless a
  single `QSB_BARE` input is present (ours is `SCRIPTHASH`, so the
  scan leaves `vin_n = 0`), then `:974-985` requires
  `IsAllowedInputType(GetOutputType(prevout))` and sets
  `strSender = EncodeDestination(ExtractOmniDestination(prevout))`.
  For a P2SH prevout that destination is the regtest P2SH address
  (`2…`, version 196) of `HASH160(redeemScript)` — i.e. exactly the
  PQSB wrapper's `script_hash`.
- The type is allowed from block 0 on regtest:
  `CRegTestConsensusParams` sets `SCRIPTHASH_BLOCK = 0`
  (`src/omnicore/rules.cpp:418`) and `IsAllowedInputType` returns
  `params.SCRIPTHASH_BLOCK <= nBlock` for `TxoutType::SCRIPTHASH`
  (`rules.cpp:529-530`). The same applies to the grant's dust
  reference output to the PQSB address (output side,
  `rules.cpp:588-589`).
- Regtest enforces standardness by default in this fork:
  `fRequireStandard = true` for regtest
  (`src/chainparams.cpp:448`), so omitting `-acceptnonstdtxn`
  really does mean standard mempool policy, and
  `testmempoolaccept` is a meaningful standardness oracle.
- Schedule-v0 sizes at prototype parameters are inside policy by
  the crate's exact arithmetic: script `3*(5+16*24)+1 = 1168` bytes
  (≤3600), 156 counted ops (≤201), witness = 3 openings of 32 B
  (≤80 each) + script, scriptSig = one 34-byte push (push-only),
  one OP_RETURN output. The builder refuses outside these bounds.
- **BIP 113 finality margin (finding).** `IsFinalTx` requires
  `nLockTime < tip MTP` strictly (`src/consensus/tx_verify.cpp:21`,
  via `CheckFinalTxAtTip` at `src/validation.cpp:161`). The
  crate's grinder stamps its first candidate at exactly
  `locktime = mtp`; a hit at trial >0 has a non-final sequence, so
  grinding with `mtp = tip mediantime` would yield a spend the
  mempool rejects as non-final. The driver therefore grinds with
  `mtp = tip_mediantime - 7200`. This is an operational requirement
  of the locktime-grind design, recorded here so a live "non-final"
  reject is never misread as a policy failure.

## 3. The four required proofs — how the harness discharges each

1. **STANDARD POLICY.** Daemon argv is recorded in the evidence and
   asserted to contain no `acceptnonstdtxn`. Before mining, the
   driver asserts the spend is in the mempool (`getmempoolentry`)
   after `sendrawtransaction`, and records `testmempoolaccept`
   verdicts for the spend and the variants.
   Exact flags (also in the driver source):
   `-regtest -datadir=<tmp> -rpcport=<p> -port=<p2p>
   -rpcbind=127.0.0.1 -rpcallowip=127.0.0.1 -rpcuser=…
   -rpcpassword=… -txindex=1 -server=1 -listen=0
   -printtoconsole=0 -omniactivationallowsender=any`
   (the last flag only widens who may send feature *activations*;
   it is the same flag the existing `regtest_rust_e2e.py` uses and
   does not touch tx standardness).
2. **ATTRIBUTION.** Tokens are granted (Type 55) to the PQSB P2SH
   address, so a *valid* Simple Send from that address is possible.
   After mining the spend, the driver records the full
   `omni_gettransaction` record and asserts:
   `sendingaddress == pqsb_address`, `referenceaddress == recipient`,
   `valid == true`, plus `omni_getbalance` before/after for both
   addresses and `omni_listtransactions(pqsb_address)` membership.
3. **REPRODUCIBILITY.** Every subprocess argv and RPC
   method/params (password never logged) is recorded in order in
   the evidence JSON, alongside all txids (coinbases used, issue,
   grant, funding, spend), the grind record (trials, locktime,
   sequence, mu, pool indices), and raw hex of funding + spend.
   The pool derives from a fixed public seed, so the PQSB address
   and witness script are constants any re-run can check. §5 is
   the end-to-end command list.
4. **SCRIPT DIFFERENTIAL.** Three oracles per witness:
   (a) crate `script_eval`, (b) off-chain verifier mirror,
   (c) stock Script via the daemon's `testmempoolaccept`
   reject-reasons (ground truth). Cases: valid openings, stranger
   opening, duplicate opening, short witness. EXPECTED: (a) and
   (c) agree on all four; the duplicate case is expected to pass
   (a) and (c) but fail (b) — the known schedule-v0 membership-only
   gap (§0), a mirror-vs-script divergence to report verbatim, not
   a `script_eval` divergence. Any (a)/(c) disagreement, however
   small, fails the gate and must be quoted here.

## 4. Clean room

No Espresso source was opened, read, or translated for this stack;
the harness uses only PR #718's crate APIs, this repo's issuer CLI,
published BIPs, and a from-spec pure-Python secp256k1/RIPEMD160
regtest signer for the funding tx (test keys k=1/k=2, the same
public fixtures as `regtest_rust_e2e.py`).

## 5. Run it (Lenovo Linux environment or `linux-ci` guest ONLY)

```sh
# 0. offline harness self-check (no daemon; runs anywhere python3 does)
python3 contrib/mastercoin/tools/regtest_pqsb_gate1.py --offline-selfcheck

# 1. build the daemon (Core 24.1 line) and the Rust binaries
./autogen.sh && ./configure && make -j"$(nproc)"
cargo build --release --manifest-path rust/Cargo.toml \
  -p mastercoin-issuer --bin mastercoin-issuer
cargo build --release --manifest-path rust/Cargo.toml \
  -p mastercoin-pqsb --example gate1_regtest

# 2. first compile-check of this stack's example, and the crate suites
cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-pqsb

# 3. the live Gate 1 run (regtest only; asserts chain == regtest)
python3 contrib/mastercoin/tools/regtest_pqsb_gate1.py \
  --omnicored ./src/omnicored \
  --issuer-bin ./rust/target/release/mastercoin-issuer \
  --gate1-bin ./rust/target/release/examples/gate1_regtest \
  --evidence gate1_evidence.json
```

Exit 0 means every assertion in §3 held. The evidence JSON is
written (flush + fsync) before daemon stop/datadir cleanup, and is
also written on assertion failure with the failure recorded — a
locked temp file can never eat the outcome.

## 6. Live results (to be filled by the §5 run — currently EMPTY; second blocked attempt 2026-12-20, §1.3)

- Funding txid: _(not run)_
- Spend txid: _(not run)_
- Daemon flags (verbatim argv): _(recorded in evidence JSON)_
- Mempool acceptance under default policy: _(not run)_
- `omni_gettransaction` record: _(not run)_
- Balances before/after: _(not run)_
- Differential table (script_eval / mirror / daemon per case,
  daemon reject-reasons verbatim): _(not run)_
- Any divergence, however small: _(not run)_

Until this section is filled from a real `gate1_evidence.json`,
**Gate 1 is not passed** and this PR must stay draft.
