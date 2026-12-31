# Signing release SHA256SUMS (maintainer only)

Refs #448. The `publish` job of `.github/workflows/release.yml` combines the
per-bundle `.sha256` files into one unsigned `SHA256SUMS`, checks it with
`sha256sum -c`, checks it is in `sha256sum` output format, and uploads it
with the bundles. On a `v*` tag it also attaches `SHA256SUMS` to a draft
GitHub release. CI never signs anything and holds no signing key.

The detached signature is made by the maintainer on his own machine, where
the signing key lives. Nobody else handles the key.

## Steps

1. Download the release bundle (workflow artifact
   `mastercoin-core-release-bundle`, or the assets of the draft release)
   into an empty directory.

2. Check the files against the unsigned sums before signing:
   ```sh
   sha256sum -c SHA256SUMS
   ```
   Optionally also run the repository verifier:
   ```sh
   python3 contrib/mastercoin/tools/verify_release_artifacts.py . --tag <tag> --allow-unsigned
   ```

3. Make the detached armored signature with the release key listed in
   `SECURITY.md`:
   ```sh
   gpg --detach-sign --armor SHA256SUMS
   ```
   This writes `SHA256SUMS.asc`. To require a specific key, add
   `--local-user <fingerprint>`. `contrib/mastercoin/tools/sign_release_sums.sh`
   runs steps 2-4 together with the pinned fingerprint.

4. Check the signature:
   ```sh
   gpg --verify SHA256SUMS.asc SHA256SUMS
   ```

5. Upload `SHA256SUMS.asc` next to `SHA256SUMS` on the draft release:
   ```sh
   gh release upload <tag> SHA256SUMS.asc --repo mastercoin-MSC/mastercoin-core
   ```

Publishing the draft release is a separate maintainer decision.
