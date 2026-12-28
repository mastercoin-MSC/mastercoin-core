# Always-On Public Signet <-> Monero Stagenet Atomic Swap Maker Bot (#916)

> [!WARNING]
> **EXPERIMENTAL & UNAUDITED SOFTWARE:** This Maker bot is strictly for **Bitcoin Signet <-> Monero Stagenet** public testing ([Discussion #916](https://github.com/orgs/mastercoin-MSC/discussions/916)). It **hard-refuses** Bitcoin mainnet and Monero mainnet RPCs at startup and on every health check. Never point it at mainnet wallets or risk funds you cannot afford to lose.

This directory provides a hardened, zero-dependency Python 3 wrapper (`signet_maker_service.py`), systemd unit (`public-signet-swap-maker.service`), and 1-command WSL2 deploy script (`deploy.sh`) that runs `mastercoin-swap maker-serve` + `mastercoin-swap watchtower` 24/7 alongside `public-signet-verifier.service`.

---

## Guardrails & Features

| Control | Enforcement |
|---|---|
| **Bitcoin Signet only** | Queries `getblockchaininfo` at startup and periodically; **hard-refuses** `chain != "signet"` (`main`, `test`, `testnet4`, `regtest`) and blocks mainnet RPC port `8332`. |
| **Monero Stagenet only** | Queries `monero-wallet-rpc` `get_address` at startup and periodically; **hard-refuses** mainnet (`4...`/`8...`) and testnet (`9...`/`A...`/`B...`) addresses and blocks mainnet ports `18081`/`18082`/`18083`. |
| **Per-swap max cap** | Rejects startup if `btc_sats > max_btc_sats` (default `500,000` sats, hard ceiling `5,000,000` sats) or `xmr_piconero > max_xmr_piconero` (default `2.0 XMR`, hard ceiling `20.0 XMR`), and re-validates every proxied `GET /swap/quote` response. |
| **Per-IP rate limiting** | Sliding-window limiter: read `30/min`, strict writes (`propose`/`prepare_btc_funding`/`fund_btc`) `6/min`, poll/continuation writes (`claim_presig`/`refund_presig`/`fund`/`settle`) `60/min`; bounded IP table, `429` + `Retry-After`. `CF-Connecting-IP` trust defaults off; never share a trusted-CF listener with a Tor `.onion` on the same port. |
| **Watchtower** | External `watchtower --once` is **disabled by default** — live `maker-serve` owns the Monero wallet and SwapJournal, and a second process would clobber both. Enable only against a separate wallet/journal. `SIGNET_MAKER_XMR_CLAIM_DEST` is required at startup (except `--check-only`). |
| **Secret-redacted `/status`** | Serves `GET /status` (and `GET /maker/status`) with network verification state, chain heights, quote caps, watchtower report, and request/rate-limit counters — never exposing RPC credentials or keys. |

---

## 1-Command WSL2 Deploy (Alongside `public-signet-verifier.service`)

Prerequisites in WSL2 Ubuntu (with `systemd=true` in `/etc/wsl.conf`):
- Local Bitcoin Signet node (`bitcoind -signet`, RPC on `127.0.0.1:38332`)
- Local Monero Stagenet wallet RPC (`monero-wallet-rpc --stagenet`, RPC on `127.0.0.1:38083`)
- Rust toolchain (`cargo`) and `python3`

Run from the repository root:

```bash
sudo bash contrib/mastercoin/signet-maker/deploy.sh
```

If your local Signet/Stagenet RPCs use Basic Auth, edit `/etc/mastercoin/signet-maker.env` (`chmod 0640`), then restart:

```bash
sudo systemctl restart public-signet-swap-maker.service
curl -fsS http://127.0.0.1:18800/status | python3 -m json.tool
```

To verify guardrails without starting the daemon:

```bash
python3 contrib/mastercoin/signet-maker/signet_maker_service.py --check-only
```

---

## Cloudflare Tunnel Exposure

Add an ingress rule to your existing `/etc/cloudflared/config.yml` (the same tunnel serving `signet.mastercoin.org`). Both dedicated subdomain and `/maker` path routing are supported out of the box:

### Option A: Dedicated Subdomain (`maker.signet.mastercoin.org` — Recommended)

```yaml
ingress:
  - hostname: maker.signet.mastercoin.org
    service: http://127.0.0.1:18800
  - hostname: signet.mastercoin.org
    service: http://127.0.0.1:8080   # existing public-signet-verifier.service
  - service: http_status:404
```

Then route DNS and reload `cloudflared`:

```bash
cloudflared tunnel route dns <TUNNEL_NAME> maker.signet.mastercoin.org
sudo systemctl reload cloudflared
curl -fsS https://maker.signet.mastercoin.org/status | python3 -m json.tool
```

### Option B: `/maker` Path Route on `signet.mastercoin.org`

```yaml
ingress:
  - hostname: signet.mastercoin.org
    path: /maker(/.*)?
    service: http://127.0.0.1:18800
  - hostname: signet.mastercoin.org
    service: http://127.0.0.1:8080   # existing public-signet-verifier.service
  - service: http_status:404
```

The wrapper strips `/maker` automatically, so `https://signet.mastercoin.org/maker/status` and `https://signet.mastercoin.org/maker/swap/quote` work identically.

---

## 1-Command Tester Invocation Snippet (for Discussion #916)

### Quick Health & Live Quote Check (No Wallet Required)

```bash
curl -fsS https://maker.signet.mastercoin.org/status && echo "" && curl -fsS https://maker.signet.mastercoin.org/swap/quote
```

### 1-Command Taker CLI Swap Test (Signet <-> Stagenet)

```bash
cargo run --release -p mastercoin-swap --manifest-path rust/Cargo.toml -- \
  taker-swap --maker maker.signet.mastercoin.org:80 \
  --btc-rpc 127.0.0.1:38332 --btc-auth <signet_user:pass> \
  --btc-claim-dest <your_tb1p_signet_address> \
  --xmr-rpc 127.0.0.1:38083 --xmr-auth <stagenet_user:pass> \
  --journal-dir ~/.mastercoin-swap-signet-journal
```

*(Or run dry-run DLEQ + Taproot negotiation without local wallets using `mastercoin-swap quote --maker maker.signet.mastercoin.org:80` / `mastercoin-swap taker-swap --maker maker.signet.mastercoin.org:80`. Note: `mastercoin-swap`'s zero-dep HTTP client speaks plain HTTP/1.1 — disable Cloudflare "Always Use HTTPS" redirect on `maker.signet.mastercoin.org` via a Configuration Rule, or expose an optional Tor `.onion` hidden service pointing at `127.0.0.1:18800` for `--socks5 127.0.0.1:9050` testers.)*

---

## Running Unit & Smoke Tests

```bash
python3 -m unittest discover -s contrib/mastercoin/signet-maker -p 'test_*.py' -v
```
