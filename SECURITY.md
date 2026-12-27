# Security Policy

## Supported Versions

The Mastercoin protocol evolves over time. To avoid any consensus divergences, for example when a user with an old version considers a transaction as valid, while it is actually invalid under new rules, it is recommended to always run the latest version of Mastercoin Core:

https://github.com/mastercoin-MSC/mastercoin-core/releases


## Reporting a Vulnerability

To report security issues please send an email to antonyvo [at] mastercoin.org.

## Release Signing & Security GPG Key

The following GPG key is used both to communicate sensitive vulnerability reports and to sign official Mastercoin Core release checksum manifests (`SHA256SUMS.asc`) and `v*` release tags:

| Field | Value |
|-------|-------|
| Fingerprint | `5E2B CEFB ED00 B4FE 2F58  0628 11C9 6EA5 94D5 694D` |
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
