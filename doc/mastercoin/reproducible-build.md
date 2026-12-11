# Reproducible builds

This document describes how to build the Mastercoin (Omni) binaries —
`omnicored`, `omnicore-cli`, `omnicore-tx` and `omnicore-qt` — so that the
result can be checked bit-for-bit against binaries built by someone else,
and how that differs from the tarballs published by CI.

There is no Omni-specific build system. The Omni layer is compiled into the
same binaries as the Bitcoin Core base (the targets are defined in
`src/Makefile.am`), so every build route below builds the Omni code as part
of the normal build. There is no separate Omni build step, plugin or
post-processing pass to reproduce.

## The reproducible route: Guix

The only reproducible build process in this tree is the Guix system
inherited from Bitcoin Core, in `contrib/guix/`. `doc/guix.md` points to
`contrib/guix/README.md`, which is the authoritative description of the
machinery; this section covers only what is specific to this repository.

The Guix build:

- takes a clean git checkout and builds from a `git archive` of `HEAD`, so
  the exact commit is part of the input — build from the tagged release
  commit you want to verify;
- builds all dependencies from pinned sources with the `depends/` system
  inside a fixed Guix environment, instead of using whatever libraries the
  host happens to have installed;
- produces, per host, an unsigned tarball under
  `guix-build-<version>/output/` containing the tree's own binaries
  (`bin/omnicored`, `bin/omnicore-cli`, `bin/omnicore-tx`,
  `bin/omnicore-qt` where the GUI is built for that host).

Basic usage, from the top of the tree (see `contrib/guix/README.md` for
prerequisites and environment variables such as `HOSTS` and `JOBS`):

```bash
./contrib/guix/guix-build
```

### Verifying a build

Reproducibility is a comparison, not a property of a single build:

1. Build at the release commit with Guix, as above.
2. Compare the SHA-256 hashes of your output tarballs (or of the individual
   binaries inside them) against the hashes published with the release, or
   against another builder's results:

   ```bash
   ./contrib/guix/guix-verify
   ```

   `guix-verify` compares your output against signed builder attestations
   (see `contrib/guix/README.md` for how attestations are produced with
   `guix-attest`). Matching hashes mean the binaries are bit-for-bit
   identical despite having been built on different machines.
3. Compare like with like: the Guix outputs are *unsigned*. macOS and
   Windows code signing (`contrib/guix/guix-codesign`) is a separate,
   later step, and a signed binary will not hash-match its unsigned
   counterpart.

## What the published tarballs are — and are not

The tarballs attached to releases are produced by the
`.github/workflows/release.yml` workflow on GitHub-hosted runners
(`ubuntu-24.04` and `macos-latest`). The workflow installs system packages
(apt/Homebrew), builds with ccache, strips the binaries and publishes
per-tarball `.sha256` files plus a combined `SHA256SUMS`.

Those hashes prove that the file you downloaded is the file CI produced.
They do **not** make the build reproducible: hosted runner images, system
libraries and compiler caches change over time, and the workflow does not
use the pinned `depends/` inputs. To verify a published binary
independently, reproduce it with the Guix process above and compare
hashes — do not expect a local `./configure && make` build, or a rebuild
of the release workflow, to match.

Two further limits, stated plainly:

- **No Gitian.** Older Omni Core releases were built with Gitian, and
  upstream issue #1283 asked for that procedure to be documented. This
  tree contains no Gitian descriptors (`contrib/` has no `gitian`
  directory): upstream Bitcoin Core removed Gitian in favour of Guix, and
  this fork follows it. Guix above is the replacement, not an addition.
- **The Rust helper is not covered.** The `mastercoin-shielded` binary
  bundled into the release tarballs is built by a separate `cargo build`
  step in `release.yml`. It is not part of the autotools/Guix build, and
  its reproducibility is not established by anything in this tree.

## Ordinary (non-reproducible) builds

For development and CI the tree builds the normal Bitcoin Core way; see
`doc/build-unix.md`, `doc/build-osx.md` and `doc/build-windows.md`. The
GitHub workflows are working examples: `.github/workflows/linux-ci.yml`
builds the daemon (`--without-gui`) and runs `make check`,
`.github/workflows/gui-ci.yml` builds Mastercoin-Qt and runs the Qt test
suite offscreen, and `.github/workflows/release.yml` (above) is the exact
recipe behind the published tarballs.
