# Security Policy

## Supported Versions

The Mastercoin protocol evolves over time. To avoid any consensus divergences, for example when a user with an old version considers a transaction as valid, while it is actually invalid under new rules, it is recommended to always run the latest version of Mastercoin Core:

https://github.com/mastercoin-MSC/mastercoin-core/releases


## Reporting a Vulnerability

To report security issues please send an email to antonyvo [at] mastercoin.org.

## Release Signing & Updates GPG Key (Primary Active)

The following GPG key is the primary active Mastercoin Core release-signing and updates key. It signs official Mastercoin Core release checksum manifests (`SHA256SUMS.asc`, matching `v24.1.0rc1`), `v*` release tags, Mastercoin Updates dispatches (including Updates `002`), and recorded contributor awards (including Award `2027-001`):

| Field | Value |
|-------|-------|
| Fingerprint | `1507 464E 0565 3535 9A5A B43F 3A9B F5AC 2D33 12B6` |
| Key Type | `ed25519` (`[SC]`) |
| UID | `Antony Vo <antonyvo@mastercoin.org>` |
| Valid From | `2027-01-01` (no expiration) |
| Key File | `web/mastercoin-org/public/pgp-updates.asc` |

```
-----BEGIN PGP PUBLIC KEY BLOCK-----
Comment: 1507 464E 0565 3535 9A5A  B43F 3A9B F5AC 2D33 12B6
Comment: Antony Vo <antonyvo@mastercoin.org>

xjMEazen5hYJKwYBBAHaRw8BAQdAUH0wtXa8CVhrScGS0c/uDxl3wtoTVQ7gRpoe
iPM1ClbNI0FudG9ueSBWbyA8YW50b255dm9AbWFzdGVyY29pbi5vcmc+wq8EExYK
AFcWIQQVB0ZOBWU1NZpatD86m/WsLTMStgUCazen5hsUgAAAAAAEAA5tYW51Miwy
LjUrMS4xMiwwLDMCGwMFCwkIBwICIgIGFQoJCAsCBBYCAwECHgcCF4AACgkQOpv1
rC0zErYMiwD8CY+/jNvdAmlcLWetmRi9M9dmXtzaFQMS0KvU+vJdvq0A/0iYCmSr
Sw+9M32d2XYUZ4UzDXBC4UwmOHiYXs5TDtAD
=AC5J
-----END PGP PUBLIC KEY BLOCK-----
```

## Secondary / Earlier Security-Contact GPG Key

The following earlier key is preserved as the secondary / earlier security-contact key (including its `cv25519` encryption subkey for sensitive vulnerability reports, as the primary active `ed25519` key above carries `[SC]` capabilities only):

| Field | Value |
|-------|-------|
| Fingerprint | `5E2B CEFB ED00 B4FE 2F58 0628 11C9 6EA5 94D5 694D` |
| Key Type | `ed25519` (`[SC]`) + `cv25519` (`[E]`) |
| UID | `Antony Vo <security@antonyvo.com>` |
| Validity | `2026-12-11` to `2030-12-11` |

```
-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEaxvA3xYJKwYBBAHaRw8BAQdAUlt0nL5cl37XG7GglMFubFL2R7d2zm3v1C8W
jiu8ht20IUFudG9ueSBWbyA8c2VjdXJpdHlAYW50b255dm8uY29tPoiyBBMWCgBa
FiEEXivO++0AtP4vWAYoEclupZTVaU0FAmsbwN8bFIAAAAAABAAObWFudTIsMi41
KzEuMTIsMCwzAhsDBQkHhh9DBQsJCAcCBhUKCQgLAgQWAgMBAh4BAheAAAoJEBHJ
bqWU1WlNupEBAK9QBKuufJLQM1l9ep37h3IV5DAbFjTGwmvT9euVLydDAQD3xIQz
XoHq9SVsAtDIA5O3kqVykti29qcdCNY3Zqa4C7g4BGsbwN8SCisGAQQBl1UBBQEB
B0CJ6MufvX8cacZKbV0E7/YhvKT1/cFQxnTTDI73vbUibwMBCAeImgQYFgoAQhYh
BF4rzvvtALT+L1gGKBHJbqWU1WlNBQJrG8DfGxSAAAAAAAQADm1hbnUyLDIuNSsx
LjEyLDAsMwIbDAUJB4YfQwAKCRARyW6llNVpTZAIAQCCqtjXlAFZMpxX7+Sb69+A
13mqDtLDwahiBJ0CNyCEFgD9GSX4idI/qNCyVww6tiskrgvTU2v7iPaj0t6PWAGc
bw4=
=1S6V
-----END PGP PUBLIC KEY BLOCK-----
```

You can also import a key by running the following command with the fingerprint: `gpg --recv-keys "<fingerprint>"`. Ensure that you put quotes around fingerprints containing spaces.
