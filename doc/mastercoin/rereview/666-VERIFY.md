# Verify pack — PR #666: #587 nonce canonical-scalar fix

Independent verify pack for PR #666 (`fix(wot): #587 nonce registry - bind
used-nonce key to canonical scalar, not WIF encoding`), prepared on
`muse/20261220-0041-verify-666-nonce-fix`. Docs only: this branch changes
no code. It makes no audit claim and declares no QA verdict (Muse owns
QA verdicts).

PR #666 is the fix for bypass F-1 reproduced by PR #665's verify pack
(`doc/mastercoin/rereview/587-VERIFY.md` §4.2 on branch
`muse/20261220-0009-mcb-verify-587-wot-nonce`): PR #587 keyed its
single-use registry on `SHA-256(WIF string)`, so the same scalar
re-encoded under another network/compression flag was re-admitted.

## 1. Re-pin (local `origin/*` refs, 20 Dec 2026)

The sandbox cannot reach github.com, so pins come from the host-fetched
local remote refs only. `gh`/fresh-fetch corroboration: **NOT RUN**.

| Item | Value |
| --- | --- |
| PR #666 head branch | `muse/20261220-0025-fix-587-nonce-canonical` |
| PR #666 head OID | `a8a26842bf41a49ef5de66ad81ddf6a25e44d6ba` (single commit) |
| PR #587 head branch | `muse/20261219-1929-413-nonce-mirror-fix` |
| PR #587 head OID | `2b504a4041cbc420b5b05343d4cd35e6d45da854` |
| #587 commits | `a3071798b5`, `f731ef15be` (registry), `2b504a4041` |
| Shared base | `main` at `084df34991` |
| #666 diff vs #587 head | 2 files, +209/−7 |

Base check (executed): `a8a26842bf^` = `2b504a4041`;
`git merge-base` of the two heads = `2b504a4041`;
`git merge-base --is-ancestor <587-head> <666-head>` exits 0. So #666 is
based directly on #587's head. #666 is a separate branch/commit and does
not modify the #587 branch (its ref still resolves to `2b504a4041`;
only `origin/muse/20261220-0025-fix-587-nonce-canonical` contains
`a8a26842bf`). All file:line evidence below is against `a8a26842bf` in a
throwaway worktree (`git worktree add wt666 a8a26842bf`, removed after).

## 2. Where the key changed (file:line)

The entire production change is one line in
`rust/crates/mastercoin-escrow/src/bin/mastercoin-wot.rs`:

- `#587` at `mastercoin-wot.rs` (`nonce_registry_hash`): `SHA-256(nonce_sk.to_wif().as_bytes())`.
- `#666` at `mastercoin-wot.rs:673-675`: `hex::encode(&sha256(&nonce_sk.compressed_pubkey()))`,
  documented at `:665-672` (pubkey depends only on the scalar; WIF hashing
  splits one scalar into up to four identities; two blind signatures
  under one `k` leak the issuer key). The refusal string now says
  "pubkey hash" at `:717-718`.

Claim path is otherwise unchanged: `cmd_blind_sign` resolves the
registry (`:640`, `resolve_nonce_registry` `:651-663`), then
`claim_nonce_single_use` (`:713-725`) checks-then-records **before**
`issue_blind_signature` signs (`:641-642`); `nonce_registry_record`
(`:696-707`) appends and `sync_all`s, so a crash burns a nonce rather
than re-enabling it.

Why no encoding variant can mint a distinct key
(`rust/crates/mastercoin-tx/src/crypto.rs` at `a8a26842bf`):

- `SecretKey { bytes: [u8;32], compressed, network }` (`:423-427`).
- `from_wif` (`:463-483`) accepts exactly four shapes — version `0x80`/
  `0xef` × 33/34-byte payload with optional `0x01` suffix — and always
  extracts the scalar from the same `raw[1..33]` (`:472-473`), after
  rejecting 0/`>= n` (`:474-477`). Network/compression survive only as
  metadata fields.
- `to_wif` (`:485-498`, the old hash input) re-embeds `network.wif_version()`
  (`:487`) and the `0x01` compression suffix (`:489-491`) — hence four
  strings per scalar under the old keying.
- `compressed_pubkey` (`:500-506`, the new hash input) reads only
  `self.bytes` (`:501`) and returns `G·k` compressed. It never reads
  `network` or `compressed`, so every accepted WIF encoding of one
  scalar yields byte-identical input to `nonce_registry_hash`, and the
  registry stores a hash of a public value (the blind-sign `R` point).

Tests added/renamed by #666: `registry_hash_is_sha256_of_compressed_pubkey`
(`mastercoin-wot.rs:742`, asserts equality with `SHA-256(compressed_pubkey)`
at `:750-754`), `registry_hash_binds_scalar_not_wif_encoding` (`:773`,
four distinct WIFs, one hash), `claim_refuses_same_scalar_reencoded_wif`
(`:805`), pre-existing `claim_refuses_second_use_of_same_nonce` (`:841`),
and e2e `wot_cli_blind_sign_nonce_reencoded_wif_is_refused`
(`tests/wot_cli_e2e.rs:1120`; refusals at `:1211-1216`, fresh-nonce sign
at `:1224-1225`) alongside `wot_cli_blind_sign_nonce_reuse_is_refused`
(`:1024`).

## 3. Executed attacks (throwaway worktree at `a8a26842bf`)

`cargo` is absent in this sandbox (`Get-Command cargo`,
`~\.cargo\bin`, PATH all empty), so the Rust unit/e2e tests were
**NOT RUN / NOT TESTED** here — GitHub Actions/host build on the draft
PR is the tester of record, and #666's own commit records the same
limitation. Instead the four canonical attacks were executed with an
independent pure-Python probe (secp256k1 `G·k` + base58check WIF,
modelling exactly old `SHA-256(WIF)` vs new `SHA-256(compressed_pubkey)`
over a registry set, using #666's own test WIFs: scalars 1 and 2).
Probe output (verbatim, trimmed):

```text
base scalar=...0001 int=1  other scalar int=2
base compressed_pubkey=0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
distinct WIFs=4 distinct OLD hashes=4 distinct NEW hashes=1
ADMITTED first use mainnet/compressed
REFUSED replay via mainnet/compressed / testnet+regtest/compressed /
        mainnet/uncompressed / testnet+regtest/uncompressed
REFUSED same-challenge replay identical WIF
REFUSED different-challenge reuse identical WIF
ADMITTED fresh scalar 2; REFUSED scalar-2 re-encoded testnet/uncompressed
ALL PROBE CHECKS PASS
```

Results by attack:

1. **Same scalar re-encoded (any network/compression)** — **refused**
   for all four encodings; old keying gives 4 distinct hashes, new
   keying gives 1. (Rust counterpart: `claim_refuses_same_scalar_reencoded_wif`, NOT RUN.)
2. **Same-challenge replay** — **refused**; the registry key contains
   no challenge input. (E2e uncompressed same-`c1` replay, `wot_cli_e2e.rs:1215-1216`, NOT RUN.)
3. **Different-challenge identical-WIF reuse** (key-extraction shape) —
   **refused**. (E2e mainnet WIF vs fresh `c2`, `:1211-1212`, NOT RUN.)
4. **Genuinely different scalar** — **admitted**, then its own
   re-encoding refused. (Unit `:830-836` / e2e `:1224-1225`, NOT RUN.)

Separately confirmed by inspection: claim-before-sign (`:640-642`)
and registry resolution are untouched by the diff, and the registry
file stores only 64-char hex hashes — no WIF in any encoding (asserted
in e2e, NOT RUN here).

## 4. Mutation check

In the worktree, `mastercoin-wot.rs:674` was reverted to
`hex::encode(&sha256(nonce_sk.to_wif().as_bytes()))`. The Rust test
run was attempted and **NOT RUN** (no cargo toolchain, as above).
The independent probe under the reverted (old) hashing re-admits
3 of 4 encodings after one claim — i.e.
`registry_hash_binds_scalar_not_wif_encoding`,
`registry_hash_is_sha256_of_compressed_pubkey` (byte-equality assert),
`claim_refuses_same_scalar_reencoded_wif`, and the e2e test would fail
by construction; this also matches #665 §5.2 having already proved the
WIF hashes differ per encoding. The mutation was then restored
(`git -C wt666 checkout -- ...`; worktree status clean, line 674 back
to `compressed_pubkey`, worktree removed).

## 5. Security checklist (12 items)

1. Absolute CLTV vs CSV — N/A: off-chain WOT blind-sign CLI; no Omni
   balance/script change in either diff.
2. Witness outputs vs P2PKH/P2SH — N/A: no transaction outputs touched.
3. Reorg/journal rollback — N/A on-chain. Off-chain analogue holds:
   record + `sync_all` before sign (`:696-707`, `:713-725`) fails
   closed (crash burns, never revives, a nonce).
4. Replay — **addressed**; see §3 attacks 1–3. Residual, pre-existing and
   unchanged by #666: protection lives only at the `blind-sign` CLI
   boundary (direct library callers take no registry, per #665), and
   check-then-append has no file lock against concurrent processes.
5. Nullifiers bound to the note — N/A; the binding here is nonce-hash
   to scalar, now canonical (§2).
6. Anchors vs real roots — N/A.
7. Network bound and compared — **addressed by removal**: the new key
   deliberately excludes the network byte so cross-network encodings
   collide as one nonce; `from_wif` still rejects non-`0x80`/`0xef`
   versions and out-of-range scalars (`crypto.rs:465-477`).
8. Untrusted counts capped before alloc — N/A: fixed 32/33-byte keys;
   registry lookup is a linear line scan of a local operator file.
9. Crash consistency — **holds**: reserve-before-sign + fsync (item 3).
10. Bounds 0/`i64::MAX`/`0xffff` — scalar range `[1, n-1]` enforced at
    parse (`crypto.rs:474-477`); probe vectors use scalars 1 and 2.
    No amount arithmetic in the diff.
11. Exact push encodings — N/A: no script construction.
12. Mutation check — **done** (§4): reverting the canonical keying
    reopens the bypass and fails the new tests by construction
    (Rust execution NOT RUN in this sandbox).

No consensus, activation (`FORCE_EXIT_ACTIVATION_BLOCK` and peers
untouched — diff is only the two files in §1), shielded-pool, or
mirror changes in #666. Secp comment mirror belongs to #587's commits,
not to `a8a26842bf`.

## 6. Limits of this pack

- NOT BUILT / Rust tests NOT TESTED in this sandbox (no cargo); §3
  results are from the independent Python probe plus source inspection
  at the pinned head. The drafted Rust commands for the tester of
  record are:
  `cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-escrow --bin mastercoin-wot blind_sign_nonce_registry_tests`
  and `cargo test --release --manifest-path rust/Cargo.toml -p mastercoin-escrow --test wot_cli_e2e wot_cli_blind_sign_nonce`.
- Pins rest on local `origin/*` branch refs (no `origin/pr/*` refs and
  no network in this sandbox); re-check PR #666's head on GitHub
  before any merge decision.
- This pack verifies only the canonical-scalar keying claim of #666
  relative to #587/`f731ef15be`; it is not a re-verdict on #587 as a
  whole (that is #665's pack) and claims no QA verdict.
