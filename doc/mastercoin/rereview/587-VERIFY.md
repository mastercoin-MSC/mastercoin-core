# Verify pack — PR #587: WOT single-use nonce registry (#413)

Independent verify pack for PR #587, prepared on
`muse/20261220-0009-mcb-verify-587-wot-nonce` from `origin/main`.
Docs only: this branch changes no code. This pack reports which tests
exist and what was observed when they were run; it makes no audit claim
and declares no QA verdict (Muse owns QA verdicts).

## 1. Re-pin (fresh origin refs, 20 Dec 2026)

Observed after a fresh clone of `mastercoin-MSC/mastercoin-core` plus
`git fetch origin '+refs/pull/*/head:refs/remotes/origin/pr/*'`, and
corroborated by `gh pr view 587 --json ...`:

| Item | Value |
| --- | --- |
| PR | #587, OPEN, draft |
| Title | `fix(wot): #413 single-use nonce registry rebased onto main with poc-rs secp256k1 mirror` |
| Head branch | `muse/20261219-1929-413-nonce-mirror-fix` |
| Head OID (both `origin/pr/587` and `gh headRefOid`) | `2b504a4041cbc420b5b05343d4cd35e6d45da854` |
| Base | `main` at `084df34991e1f84fb86fc325f4e3667ef629813e` |
| Commits on PR | `a3071798b5` (secp comment), `f731ef15be` (nonce registry), `2b504a4041` (poc-rs mirror) |
| Diff | 4 files, +282/−6 (see §3) |

All file:line evidence below is against head `2b504a4041` in a throwaway
detached worktree, since removed.

## 2. Scope correction: this is a blind-Schnorr nonce, not a WOTS+ leaf

The job text says "WOTS+ nonce/signature leaf". PR #587 touches **no**
WOTS+ leaf code. Two distinct single-use mechanisms exist in this crate:

1. **WOTS+ leaves (pre-existing on main, untouched by #587).**
   `rust/crates/mastercoin-escrow/src/wot_pq.rs:679` keeps
   `used_wots_leaves: HashSet<([u8;32], u32)>`; ingest rejects a consumed
   `(pq_root, leaf_index)` at `wot_pq.rs:718-719` (and `:763`, `:820`,
   `:1502`, `:1579`) and records leaves at `:781-783`, capped by
   `MAX_TRACKED_WOTS_LEAVES = 65_536` at `:56`. The 4 `wot_pq` lib tests
   pass on the PR head (§5), but #587 neither strengthens nor weakens
   this path.
2. **Blind-Schnorr issuer nonce (what #587 actually fixes).** WOT here is
   Web-of-Trust. `mastercoin-wot blind-sign` signs a blinded challenge
   with `s = k + c·d mod n` (`rust/crates/mastercoin-tx/src/crypto.rs:740-744`,
   `blind_schnorr_sign` at `:731`). Reusing nonce `k` under two
   challenges `c1 ≠ c2` gives `d = (s1 − s2)/(c1 − c2)`: the issuer key
   leaks to whoever collected both signatures. #587 adds a persistent
   issuer-side registry so the **CLI** refuses the second use.

The canonical attacks in §6 are therefore evaluated against the
blind-sign nonce, with the WOTS+ leaf row stated separately.

## 3. What the PR changes

| File | Change |
| --- | --- |
| `rust/crates/mastercoin-escrow/src/bin/mastercoin-wot.rs` | Single-use nonce registry at the `blind-sign` CLI boundary (+179 lines incl. 4 unit tests) |
| `rust/crates/mastercoin-escrow/tests/wot_cli_e2e.rs` | New e2e `wot_cli_blind_sign_nonce_reuse_is_refused` (+99); lifecycle test passes `--nonce-registry` (`:182-191` on head) |
| `rust/crates/mastercoin-shielded/src/secp256k1.rs` | Comment-only correction at `:36-38` (see §4.3) |
| `contrib/mastercoin/poc-rs/src/secp256k1.rs` | Same comment mirror; after the PR the two files are byte-identical (verified with `diff`) |

## 4. How the registry works (file:line on PR head)

All citations are `mastercoin-escrow/src/bin/mastercoin-wot.rs` unless
named otherwise.

### 4.1 Claim before sign (fail-closed)

- `:619` `cmd_blind_sign`; `:640` resolves the registry, `:641` calls
  `claim_nonce_single_use(&registry, &nonce_sk)?`, and only `:642` calls
  `BlindReviewToken::issue_blind_signature(&issuer_sk, nonce_sk, &blinded_c)`
  (`wot.rs:638-644`, consuming `nonce_sk` by value). Record-first is the
  safe direction: a crash between record and sign burns a nonce, it does
  not resurrect one.
- `:651-663` `resolve_nonce_registry`: explicit `--nonce-registry` wins;
  else `<nonce-wif-file>.used`; else (inline `--nonce-wif` with no
  registry) an error. No resolvable registry, no signature.
- `:675-687` `nonce_registry_contains`: exact-line, case-insensitive
  match; a missing file means "none recorded"; any other read error is
  propagated (fail-closed).
- `:692-703` `nonce_registry_record`: append + `sync_all()` at `:700`
  before returning, so the used-marking is on disk before the signature
  exists.
- `:709-721` `claim_nonce_single_use`: refuses with "already been used"
  (`:713`) if present, else records.
- `:669-671` `nonce_registry_hash`: `SHA-256(nonce_sk.to_wif())`, hex.
  The registry stores only 64-char hashes, never a WIF (asserted by the
  tests at `:781-782` and `wot_cli_e2e.rs:1110-1113` on head).

Unit tests on head: `registry_hash_is_sha256_of_canonical_wif` (`:738`),
`claim_refuses_second_use_of_same_nonce` (`:755`),
`registry_records_hashes_only_and_admits_distinct_nonces` (`:768`),
`registry_resolution_prefers_flag_then_wif_file_sibling` (`:791`).
E2e: `wot_cli_e2e.rs:1024` signs once, then asserts refusal for a
different challenge (`:1092-1093`) and for the same challenge
(`:1097-1098`), then asserts a fresh nonce still signs (`:1106-1107`).

### 4.2 Finding F-1: the "canonical WIF" hash is not canonical across networks / compression

The comment at `:665-668` claims canonical re-encoding "means the same
key hashes identically however it was supplied". That holds for the
same WIF string, but **not** for the same scalar re-encoded differently:

- `SecretKey::to_wif` (`mastercoin-tx/src/crypto.rs:485-493`) emits
  `network.wif_version()` (0x80 mainnet / 0xef testnet-regtest) plus a
  `0x01` compression suffix iff `compressed`.
- `SecretKey::from_wif` (`crypto.rs:463-481`) preserves both fields from
  the supplied WIF, and `cmd_blind_sign` performs no network/compression
  check on the nonce (no `--network` flag exists on `blind-sign`,
  `:620-630`; `load_secret_key_from_flags` at `:205-220` only parses).

So one 32-byte nonce scalar has up to four registry identities
(mainnet/testnet × compressed/uncompressed). This was demonstrated, not
just read (§5.2): the same scalar as mainnet-compressed,
testnet-compressed and mainnet-uncompressed produced three distinct
hashes and **all three claims were admitted by the same registry**.
Each admitted extra claim is an extra blind signature under the same
`k`; two distinct challenges suffice for the key-extraction equation
in §2, and the beneficiaries are the (possibly colluding) challenge
requesters, not the operator who re-encoded.

Suggested fix shape (for the PR author, not applied here): hash a
network- and compression-independent identity of the nonce, e.g.
`SHA-256(nonce_sk.compressed_pubkey())` — the `R` point is exactly what
must never repeat, and a pubkey hash also makes registry contents
non-secret. Add a regression test claiming the same scalar under both
networks. Severity is for Muse to grade; the reproduction is
deterministic and the PR's own stated invariant ("hashes identically
however it was supplied") does not hold as written.

### 4.3 secp256k1 comment mirror

The corrected comment (`mastercoin-shielded/src/secp256k1.rs:36-38`)
now matches the code: `random_scalar_from_urandom` at `:1090-1100`
reduces via `Scalar::from_be_bytes_mod_n` (`:1094`) and loops only on
zero (`:1095`). The poc-rs copy is byte-identical after the PR. No
behaviour change; this is comment accuracy only, and it is accurate.

## 5. Tests run on the PR head (throwaway worktree)

Toolchain: `~/.cargo/bin/cargo` on this Mac seat (not on default
`PATH`). Targeted tests only; no full suite was run.

### 5.1 PR's own tests

```
cargo test -p mastercoin-escrow --bin mastercoin-wot blind_sign_nonce_registry_tests
  4 passed; 0 failed
cargo test -p mastercoin-escrow --test wot_cli_e2e nonce_reuse
  1 passed (wot_cli_blind_sign_nonce_reuse_is_refused)
cargo test -p mastercoin-shielded --lib random_scalar
  1 passed (test_random_scalar_from_urandom_nonzero_and_distinct)
cargo test -p mastercoin-escrow --lib wot_pq
  4 passed (pre-existing WOTS+ leaf coverage, §2)
cargo test -p mastercoin-escrow --test wot_cli_e2e full_lifecycle
  FAILED in this sandbox: "bind mirror 127.0.0.1:0: Operation not
  permitted" at wot_cli_e2e.rs:287 — the Revocation Mirror socket bind
  is refused by the sandbox, after the blind-sign segment. Reported
  as NOT TESTED for the mirror portion in this environment; the
  failure is environmental, not evidence for or against the
  registry hunk.
```

### 5.2 Throwaway probes (written for this pack, run, then reverted)

Two temporary tests were inserted into the worktree copy of
`blind_sign_nonce_registry_tests`, run with `--nocapture`, and removed
before any claim was written:

1. **Re-encoded WIF probe (§4.2).** Output on head:
   `hash main=20809bb8… test=5cab42e8… unc=fa4252b5…` for one scalar
   (identical `compressed_pubkey()` asserted), and
   `claim main=Ok(()) test=Ok(()) unc=Ok(())` against one registry.
   Probe passed, i.e. the bypass exists on the PR head.
2. **Deleted-registry probe.** After a successful claim, deleting the
   registry file and claiming again returned
   `PROBE after delete claim=Ok(())`. Expected for a local file
   registry (§6, row C), recorded here as observed behaviour.

### 5.3 Mutation check on the used-marking

Mutation: in the worktree only, replaced the
`nonce_registry_record(registry, &hash_hex)` call in
`claim_nonce_single_use` (`:720`) with `Ok(())`, deleting the
used-marking write. Result:

- `claim_refuses_second_use_of_same_nonce` FAILED
  (`unwrap_err()` on `Ok(())` at `:762`),
- `registry_records_hashes_only_and_admits_distinct_nonces` FAILED
  (registry file never created, `:780`),
- `wot_cli_blind_sign_nonce_reuse_is_refused` FAILED: the second
  `blind-sign` returned a `blind_s` instead of refusing
  (`wot_cli_e2e.rs:1092`).

The used-marking is load-bearing and is pinned by tests written in
this PR. The mutation was reverted; `git status` in the worktree was
clean before removal.

## 6. Canonical attacks

| # | Attack | Result | Evidence |
| --- | --- | --- | --- |
| A | Replay the same signed leaf / same nonce + same blinded challenge twice via `blind-sign` | **Refused** | Registry keys on the nonce, not the challenge (`:710-712`); e2e same-challenge replay refused (`wot_cli_e2e.rs:1097-1098`), run green §5.1. Downstream, replaying the resulting review token is also refused by `(issuer, token_id)` dedup at `wot.rs:1240-1242` (pre-existing). The literal WOTS+ leaf replay is refused by the pre-existing `used_wots_leaves` check (`wot_pq.rs:718-719`), untouched by this PR. |
| B | Reuse one nonce across two different payloads (distinct blinded challenges) | **Refused for the identical WIF; NOT refused across re-encodings** | Identical WIF: refused (`wot_cli_e2e.rs:1092-1093`, unit `:755-763`), run green. Re-encoded same scalar (other network / uncompressed): **admitted three times** — F-1 (§4.2, probe §5.2). This is the exact shape that leaks `d = (s1 − s2)/(c1 − c2)`. |
| C | Reuse after a reorg rollback | **N/A as stated; NOT refused under local-state rollback** | The registry is issuer-local file state, not chain state; no block ingest, credit, or reorg path touches it, so a chain reorg can neither resurrect nor burn a nonce. The honest analogue is local rollback: deleting / truncating / restoring an old registry file, passing a different `--nonce-registry` path, or copying a nonce WIF file to a new name (fresh `<path>.used` sibling) all re-admit a used nonce. Deletion case observed directly (§5.2 probe 2); the others follow from `:651-663` + `:680` (missing file = empty). Anyone who can sign can also replace this file, so this is accidental-reuse protection for an honest operator, not a consensus or adversarial guarantee — and it should be documented as such wherever the registry is described. |
| D | Two concurrent `blind-sign` processes, same nonce + registry | **Untestable deterministically here; NOT refused by construction** | `claim_nonce_single_use` is read-then-append (`:711` check, `:720` record) with no lock: no `flock`/`lock_exclusive`/`create_new` anywhere in the file (searched). Two racing processes can both pass the check before either appends. No test covers this. A file lock around check+record would close it. |
| E | Bypass the CLI: call `BlindReviewToken::issue_blind_signature` / `blind_schnorr_sign` directly | **NOT refused (out of PR scope, test-only today)** | The library API is `pub` (`wot.rs:638`) and takes no registry. It consumes `nonce_sk` by value (`crypto.rs:733`), but `SecretKey` is `#[derive(Clone)]` (`crypto.rs:422`), so a caller can clone before signing twice. All current in-repo callers other than `cmd_blind_sign` are inside test modules (`wot.rs:1728`, `wot_store.rs:1200` under `mod tests` at `:1102`, `mastercoin-desktop/src/lib.rs:3543` under `mod tests` at `:2829`, `crypto.rs:1559`). Any future production caller inherits no protection from this PR. |
| F | Distinct nonce (control) | **Admitted, as intended** | Unit `:768-787`; e2e fresh-nonce segment `wot_cli_e2e.rs:1100-1107`; run green §5.1. |

## 7. Security checklist (item by item)

1. **Balances belong to addresses not coins — absolute CLTV not CSV.**
   N/A. This PR moves no balance and creates no output or lock; it is
   a CLI-side signing guard plus a comment fix.
2. **Mainnet Omni ignores witness outputs (P2PKH/P2SH only).** N/A.
   No transaction, script, or Exodus-path code is touched.
3. **Reorg/rollback of every credit.** N/A for credits (none here).
   For the registry's own state: rollback of the local file **does**
   resurrect nonces — see row C. Record-before-sign with `sync_all`
   (`:692-703`) covers crash rollback but not file restore/replacement.
4. **Replay of deposits/bundles/leaves.** FAIL in part. Same-WIF
   nonce replay is refused (row A); token replay is refused by
   pre-existing dedup; WOTS+ leaf replay is refused by pre-existing
   code. But F-1 re-admits the same nonce under a re-encoded WIF
   (row B), so "a nonce can never sign twice" does not hold as stated.
5. **Nullifiers/seeds bound to the note.** N/A to the registry. Note
   the registry record is bound to the nonce's WIF string, not to the
   challenge, reviewer, or token — that is deliberate (any second use
   is the disaster being prevented) and is stricter than per-note
   binding.
6. **Anchors checked against real roots.** N/A. No anchor, root, or
   Merkle path is introduced.
7. **Network bound and compared.** FAIL. The nonce's network is parsed
   from its WIF (`crypto.rs:466-469`) but never compared in
   `blind-sign` (no `--network` flag, `:620-630`), and the network byte
   is precisely what splits one nonce into multiple registry
   identities (F-1). The secp comment change involves no network.
8. **Untrusted counts capped before allocating.** PASS for new code,
   with a nit. The registry is operator-local (not network input);
   `contains` reads the whole file per sign (`:676`), so cost is O(n)
   in nonces ever used, with no cap or compaction — a slow-growth
   local DoS/annoyance only. No allocation is sized by untrusted input;
   WIF files are already read with a 256-byte cap elsewhere
   (`:224`, pre-existing).
9. **Crash consistency — reserve before broadcast.** PASS. The
   used-marking is appended and `sync_all()`-ed (`:698-701`) **before**
   `issue_blind_signature` runs (`:641` before `:642`); a crash wastes
   a nonce rather than re-enabling it. The concurrent-process gap
   (row D) is a locking issue, not an ordering one.
10. **Bounds at 0xffff / i64::MAX / zero.** PASS for touched code. The
    registry adds no counters. The signing path it guards already
    rejects zero / out-of-range challenges and a zero result
    (`crypto.rs:737-739`, `:752-754`), and scalar sampling in the
    commented code reduces mod n and rejects zero
    (`secp256k1.rs:1094-1095`). Registry lines are compared as whole
    strings (`:679`), so over-length or zero-filled lines cannot alias
    a 64-hex hash.
11. **Exact script push encodings / pinned preimage sizes.** N/A.
    Nothing here serialises a script or preimage. The one encoding
    the PR does pin — the WIF string — is **not** a pinned canonical
    encoding of the scalar (F-1): 33/34-byte payloads and two version
    bytes encode the same secret.
12. **Mutation check — deleting a critical increment fails a test.**
    PASS. Deleting the used-marking write fails 2 unit tests and the
    new e2e test (§5.3), with the e2e failure showing a real second
    signature being issued. No equivalent mutation coverage exists
    for F-1 (no test claims a re-encoded nonce) or for concurrency
    (row D) — both are gaps a follow-up test should pin.

## 8. Summary for the reviewer

- The mechanism the PR sets out to build is present and pinned:
  claim-before-sign, hashes only, `sync_all`, fail-closed registry
  resolution, and mutation-sensitive tests all check out on head
  `2b504a4041` (§4.1, §5).
- One load-bearing defect was reproduced: the same nonce scalar
  re-encoded under another network or without the compression flag
  bypasses the registry entirely (F-1, §4.2/§5.2), contradicting the
  PR's "hashes identically however it was supplied" claim. Hashing
  `compressed_pubkey()` instead of the WIF string closes it with a
  one-line change plus a regression test.
- Two further gaps are structural and should be documented or
  accepted explicitly: no inter-process lock (row D) and no protection
  against registry-file rollback or non-CLI library callers
  (rows C, E).
- The poc-rs secp256k1 mirror is exact (files byte-identical), and
  the corrected comment accurately describes
  `random_scalar_from_urandom`.
- Not tested here: the mirror-bind portion of the lifecycle e2e
  (sandbox refuses loopback bind, §5.1); no full test suite was run.

Quarantine note: nothing in PR #587 touches EVM/Arbitrum, QSB
activation, #38/#294, or #306 covenant prototypes, and no activation
parameter is changed by either the PR or this pack.
