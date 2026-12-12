# Mastercoin Core

Mastercoin Core is [Antony Vo](https://github.com/voantony)'s maintained fork of
[Omni Core](https://github.com/OmniLayer/omnicore), the reference client for the
Omni Layer protocol on Bitcoin. Mastercoin is the protocol's original name,
from 2013. The desktop wallet is called Mastercoin-Qt.

Mastercoin invented tokens on Bitcoin — and the world's largest stablecoin
began life as one of its properties. This fork is the protocol's forward
implementation: the same chain, the same assets and the same consensus rules
as Omni, with the future turned back on. Upstream maintains what was built;
Mastercoin is building what was only promised — privacy by default, atomic
swaps with Monero, and the commerce features the 2013 whitepaper specified
and nobody shipped. The destination is the one Tether proved from this
protocol and then vacated: stablecoins that settle on Bitcoin — private and
self-custodial this time, instead of surveilled and freezable.

This fork was `voantony/omnicore` until 11 Dec 2026; the old URL redirects here.

The software keeps its Omni technical names, so wallets, scripts and upstream
merges keep working. The daemon is still `omnicored`, the GUI is still
`omnicore-qt`, the RPC commands are still `omni_*`, and the transaction marker
is still "omni". The deep renames have not been done.

This is experimental software. Use it on mainnet at your own risk.

## The revival

Mastercoin is being revived. The goal is the one from 2013: finish what the
original whitepaper promised, on the protocol that has been running on
Bitcoin ever since — and make it cheaper and more private by default than
it has ever been.

The plan is public and sequenced:
[doc/mastercoin/REVIVAL-ROADMAP.md](doc/mastercoin/REVIVAL-ROADMAP.md).
In outline:

- **A credible base.** Reproducible (Guix) releases of this tree, a full
  mainnet replay proving consensus compatibility with `v0.12.0.1`, and a
  port of the Omni layer to Bitcoin Core 32.1 (`port/core-v32.1`).
- **No dead activations.** Features that will never ship are being
  formally retired instead of left parked behind placeholder blocks.
- **Less friction.** A hardened RPC/ZMQ proxy and an offline transaction
  builder that need no consensus changes, plus wallet fee estimation that
  understands Class C sizing. The evaluation behind these is in
  [doc/mastercoin/OMNILAB-EVAL.md](doc/mastercoin/OMNILAB-EVAL.md).
- **The whitepaper, completed.** The audit is published
  ([doc/mastercoin/WHITEPAPER-AUDIT.md](doc/mastercoin/WHITEPAPER-AUDIT.md)):
  of the ten promised features, three exist, two are partial, and five were
  never built — savings/reversible sends, rate-limited addresses, pegged
  currencies, bets/CFDs, and distributed e-commerce. That unbuilt half is
  now in active design: protocol escrow and reversible sends and
  rate-limited addresses and bets are being specced. Pegged currencies
  have a settled design direction in
  [#38](https://github.com/mastercoin-MSC/mastercoin-core/issues/38) —
  a bonded redemption fund with a pro-rata failure rule, phased in-kind
  first and oracle-priced second, with the risks enumerated in the open —
  and are going through red-team/blue-team passes toward a full spec.
  Shipping follows behind clean activations.
- **Privacy.** A private transfer layer that pegs in and out of Omni is
  built as a proof of concept (milestones M1–M8 in `contrib/mastercoin/`),
  and BTC↔XMR atomic swaps are in development
  ([#30](https://github.com/mastercoin-MSC/mastercoin-core/issues/30)) —
  the same adaptor-signature machinery that later enables DLC-collateralised
  designs. Plus better tooling for token issuers.

### Call for contributors

This is an open effort and help is wanted — C++ (the Core 32.1 port,
wallet and fee work), QA (replay verification, regtest scenarios, test
coverage), tooling (the proxy and offline builder), design (the privacy
layer), and documentation. You do not need permission to start:

- Open an issue on this repository, or comment on an existing one, and
  say what you are picking up.
- Pull requests go against `maintained` (feature work on its own branch
  first). Sign off your commits (`git commit -s`, DCO).
- Consensus changes are never merged casually: they need tests, review,
  and a stated activation story.

If you ran a Mastercoin or Omni node, issued a token, or built on the
protocol in the last decade, your experience is specifically valuable —
come back and help finish it.

## Status

The default branch, `maintained`, is based on upstream `develop`
(`9352212e8`), an integration tree on Bitcoin Core 24.1. It is not a tagged
release. On mainnet it is meant to follow the same consensus rules as the
latest upstream release, `v0.12.0.1`. That is a goal, not a proven result.

What changed here on top of upstream `develop`:

- `0b0eeba6a` omnicore: keep witness address types disabled on mainnet (plus a test)
- `e80206aff` `<cstdint>` includes so the tree builds with GCC 15
- `f4147fec3` Linux CI also runs on pushes to `maintained`
- `b3f96767b` README-FORK and the fork banner
- The fixes from Antony's upstream PRs
  [#1323](https://github.com/OmniLayer/omnicore/pull/1323),
  [#1324](https://github.com/OmniLayer/omnicore/pull/1324),
  [#1325](https://github.com/OmniLayer/omnicore/pull/1325),
  [#1326](https://github.com/OmniLayer/omnicore/pull/1326),
  [#1327](https://github.com/OmniLayer/omnicore/pull/1327),
  [#1328](https://github.com/OmniLayer/omnicore/pull/1328) and
  [#1329](https://github.com/OmniLayer/omnicore/pull/1329), plus a docs page on
  reducing transaction fees. All seven PRs are still open upstream.

Proven (11 Dec 2026, at `b3f96767b`):

- [Linux CI](https://github.com/voantony/mastercoin-core/actions/runs/48738066996)
  passed on Ubuntu 24.04 with BDB 5.3: build, `make check`, and all 14 Omni
  functional tests.
- Local headless builds without BDB pass on GCC 13.4, 14.4 and 15.3: 758 of
  758 unit tests (one, `script_assets_test`, is skipped unless
  `DIR_UNIT_TEST_DATA` is set), and 13 of the 14 Omni functional tests, with
  `omni_freedexspec.py` skipped because it needs the legacy BDB wallet.

Not proven yet:

- A mainnet replay comparing `maintained` with `v0.12.0.1`. Until that is
  done, consensus compatibility with `v0.12.0.1` is not confirmed.
- Windows and macOS builds.
- GUI builds. Only headless builds have been tested.

There are no releases or binaries yet.

## Building

Dependencies and platform notes are in [doc/build-unix.md](doc/build-unix.md).
On Ubuntu or Debian, CI installs:

    sudo apt-get install build-essential libtool autotools-dev automake pkg-config \
      bsdmainutils python3 libevent-dev libboost-dev libsqlite3-dev libdb5.3++-dev

The build CI runs (headless, with BDB):

    ./autogen.sh
    ./configure --without-gui --disable-bench --with-incompatible-bdb
    make -j"$(nproc)"

Without BDB, using the SQLite wallet (the local GCC 13, 14 and 15 builds):

    ./autogen.sh
    ./configure --without-gui --disable-bench --without-bdb --with-sqlite=yes --disable-zmq
    make -j4

## Testing

    make check
    python3 test/functional/test_runner.py \
      omni_calculate_fee.py omni_reorg.py omni_clientexpiry.py omni_metadexprices.py \
      omni_metadexphase3.py omni_stov1.py omni_deactivation.py omni_freeze.py \
      omni_freedexspec.py omni_dexversionsspec.py omni_feecache.py omni_delegation.py \
      omni_nonfungibletokens.py omni_safeaddress.py

`omni_freedexspec.py` is skipped when the build has no BDB.

## Branches

- `maintained` (default): the maintained line described above.
- `master`: upstream `master` (v0.11.0), unchanged.
- `muse/mastercoin-docs-rebrand`: unmerged docs rebrand to the Mastercoin name.
- `cursor/mastercoin-layer-design-e10b`: design notes for later work.

A port to Bitcoin Core 32.1 is planned and will start from `maintained`.

## Security

Report security issues privately to antonyvo [at] mastercoin.org. Do not open a
public issue for them. See [SECURITY.md](SECURITY.md).

For fork problems that are not security issues (branches, CI, docs), open an
issue [here](https://github.com/mastercoin-MSC/mastercoin-core/issues).

## Support development

Donations help fund building out this Mastercoin fork, including the desktop
wallet. They are optional.

**GitHub Sponsors:** [github.com/sponsors/voantony](https://github.com/sponsors/voantony)

**Venmo:** `@Antony-Vo` ([venmo.com/u/Antony-Vo](https://venmo.com/u/Antony-Vo), US)

**PayPal:** [paypal.me/voantony](https://paypal.me/voantony)

**Crypto:**

| Coin | Address |
| --- | --- |
| Bitcoin (BTC) | `bc1pug8q2ceda7f3p30ezptg2mnz4khg9d5v9fd6p454qqs20zdyzw8qnuf8cx` |
| Ethereum (ETH, and tokens on EVM chains) | `0xf9439c4330427E45017A3c4454137474DEbB3E36` |
| Monero (XMR) | `84iCefzmu82Ha9eHPyRpsKPLcuEkBxBRxZm1FSx72T5S1CULgQkabtf9K8Lwxf6NFaLvUoJPqAqvL1EgaSvR7rMbJhKupfr` |

Please double-check the address before you send. Crypto transfers can't be reversed.

## License and credits

MIT, the same as upstream. See [COPYING](COPYING) and
[src/omnicore/COPYING.md](src/omnicore/COPYING.md).

Mastercoin Core builds on the work of the Omni Core developers and the
Bitcoin Core developers.
