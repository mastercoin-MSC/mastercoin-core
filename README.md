> **Mastercoin Core (maintained fork of Omni Core).** This is
> `voantony/mastercoin-core`, Antony Vo's maintained fork. Its `maintained`
> branch (the default) carries fixes, docs, tests and CI on top of upstream
> `develop` (Bitcoin Core 24.1), with mainnet rules meant to match
> v0.12.0.1. The compatibility promise covers mainnet only and has not yet
> been confirmed by a mainnet replay. See [README-FORK.md](README-FORK.md).
> Technical names (`omnicored`, `omni_*` RPCs, the "omni" marker) are
> unchanged. Upstream: https://github.com/OmniLayer/omnicore.

Mastercoin Core (beta) integration/staging tree
===============================================

https://github.com/voantony/mastercoin-core

What is Mastercoin Core?
------------------------

Mastercoin Core is the reference implementation of the Mastercoin protocol
layer on Bitcoin: tokens, smart properties, crowdsales and a distributed
exchange, embedded in Bitcoin transactions. It is a maintained fork of
Omni Core, which is itself built on Bitcoin Core, and it keeps Omni Core's
technical names: the daemon is `omnicored`, the RPC commands are `omni_*`,
and the transaction marker is "omni".

The Bitcoin Core base connects to the Bitcoin peer-to-peer network to
download and fully validate blocks and transactions. It also includes a
wallet and graphical user interface, which can be optionally built.

Further information is available in the [doc folder](/doc), and the fork's
own documentation is in [README-FORK.md](README-FORK.md).

License
-------

Mastercoin Core is released under the terms of the MIT license. See [COPYING](COPYING) for more
information or see https://opensource.org/licenses/MIT.

Development Process
-------------------
This software is EXPERIMENTAL software. USE ON MAINNET AT YOUR OWN RISK.

The `master` branch is regularly built (see `doc/build-*.md` for instructions) and tested, but it is not guaranteed to be
completely stable. [Tags](https://github.com/bitcoin/bitcoin/tags) are created
regularly from release branches to indicate new official, stable release versions of Bitcoin Core.

The https://github.com/bitcoin-core/gui repository is used exclusively for the
development of the GUI. Its master branch is identical in all monotree
repositories. Release branches and tags do not exist, so please do not fork
that repository unless it is for development reasons.

Further, please note that this installation of Omni Core should be viewed as EXPERIMENTAL. Your wallet data, bitcoins and Omni Layer tokens may be lost, deleted, or corrupted, with or without warning due to bugs or glitches. Please take caution.

This software is provided open-source at no cost. You are responsible for knowing the law in your country and determining if your use of this software contravenes any local laws.

PLEASE DO NOT use wallet(s) with significant amounts of bitcoins or Omni Layer tokens while testing!

Testnet
-------

Testnet mode allows Omni Core to be run on the Bitcoin testnet blockchain for safe testing.

1. To run Omni Core in testnet mode, run Omni Core with the following option in place: `-testnet`.

2. To receive OMN (and TOMN) on testnet please send TBTC to `moneyqMan7uh8FqdCA2BV5yZ8qVrc9ikLP`. For each 1 TBTC you will receive 100 OMN and 100 TOMN.

There are also [regression and integration tests](/test), written
in Python.
These tests can be run (if the [test dependencies](/test) are installed) with: `test/functional/test_runner.py`

The CI (Continuous Integration) systems make sure that every pull request is built for Windows, Linux, and macOS,
and that unit/sanity tests are run automatically.

### Manual Quality Assurance (QA) Testing

Changes should be tested by somebody other than the developer who wrote the
code. This is especially important for large or high-risk changes. It is useful
to add a test plan to the pull request description if testing the changes is
not straightforward.

Translations
------------

Changes to translations as well as new translations can be submitted to
[Bitcoin Core's Transifex page](https://www.transifex.com/bitcoin/bitcoin/).

You will need to install git & pkg-config:

**Important**: We do not accept translation changes as GitHub pull requests because the next
pull from Transifex would automatically overwrite them again.
