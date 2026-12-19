# Freeze manifest verification — Core 32.1 port

| Field | Value |
|---|---|
| PR verified | [#443](https://github.com/mastercoin-MSC/mastercoin-core/pull/443) — "Freeze manifest for the Core 32.1 port (freeze head f160441ede)" |
| Manifest | `FREEZE-MANIFEST.md` at PR head `a7652ff0f001500131577809faf971f9db4494cb` (branch `muse/20261218-port-freeze-manifest`) |
| Pinned freeze head | `f160441ede13da4829ba1e32953bdd7f50f83e65` (= `origin/port/core-v32.1` at verification) |
| Base branch | `port/core-v32.1` |
| Verification branch | `muse/20261219-1138-freeze-manifest-verify` |
| Verified on | 2026-12-19 |
| Verifier | muse-code (builder: muse-code, run_on: mac) |
| Hash algorithm | SHA-256 over raw file bytes (LF, `core.autocrlf=false`; working-tree bytes equal committed blob bytes) — as stated in the manifest |

## Scope

- 167 files under `src/omnicore/` (every tracked file at the freeze head), plus the parser and `rules.cpp` values named separately per the freeze scope rulings (sections 1b/1c). The separate listings are duplicates of the 1a entries, so the manifest contains **172 entries total** (167 unique + 5 duplicate listings: `tx.cpp`, `tx.h`, `parsing.cpp`, `parsing.h`, `rules.cpp`).

## Method

All checks were run from the repository root on a clean checkout of the pinned freeze head (`git checkout f160441ede13da4829ba1e32953bdd7f50f83e65`).

1. **Set equality:** `git ls-tree -r --name-only f160441ede… -- src/omnicore/` (167 files) was compared as a set against the 167 unique paths extracted from the manifest. Sets are identical — no missing or extra files.
2. **Hash recomputation:** every manifest entry was extracted with the manifest's own pipeline (`sed -n 's/^| `\(src[^`]*\)` | `\([0-9a-f]*\)` |.*/\2  \1/p'`) and checked against the working-tree bytes.
   - `sha256sum -c` (172 lines, including the 5 duplicate listings): **172 OK, 0 FAILED**, exit 0.
   - Independent recomputation with Python `hashlib.sha256` over the raw file bytes: **167/167 match**, 0 mismatches, 0 missing.
   - Blob corroboration via `git cat-file -p <freeze-head>:<path>`: blob bytes hash to the same manifest value as the working-tree file for every entry (working-tree == blob, confirming no CRLF conversion).
3. **Git-state check:** `git diff --exit-code f160441ede… -- src/omnicore/` returns exit 0 with no output (frozen surface untouched since the freeze head).

## Result

**Manifest verifies clean at the pinned head.** 0 mismatches across all 167 unique files (172 entries including the duplicate 1b/1c listings).

Files checked per the freeze scope rulings (values are the manifest hashes, all recomputed identically):

| File | SHA-256 (manifest = recomputed) |
|---|---|
| `src/omnicore/tx.cpp` (parser) | `0e527cca4f21cfd4bf6ea3efe1e2c05109a8c8acfcdf09dd7dc4a230749b145b` |
| `src/omnicore/tx.h` (parser) | `12500fc0d7aad2d884f3d3bc70dedcad8babcf8448e2cd62be43fcbaa8fb1170` |
| `src/omnicore/parsing.cpp` (parser) | `fa941a32bee11079dc51763b7333c22909a138e70ea65ae171369e217870ca0f` |
| `src/omnicore/parsing.h` (parser) | `a7c967348cc2681b13e7b989cde37d3afbdf732c27c3e957e5977631f54defc0` |
| `src/omnicore/rules.cpp` | `1ba325b4eb491cba482f75cc2418376dd47a2378e78a5d87f328365064330683` |

The full 167-file table was checked; the 5 rows above are the entries that carry the additional freeze-scope weight and are listed here so the record names them explicitly.

## Reproduce

```sh
git fetch origin port/core-v32.1
git checkout f160441ede13da4829ba1e32953bdd7f50f83e65
sed -n 's/^| `\([^`]*\)` | `\([0-9a-f]*\)` |.*/\2  \1/p' FREEZE-MANIFEST.md | sha256sum -c -
git diff --exit-code f160441ede13da4829ba1e32953bdd7f50f83e65 -- src/omnicore/
```

Every line must report `OK` and the diff must be empty.

No frozen file was modified by this verification.
