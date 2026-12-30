# Mastercoin Public Signet Verifier (`signet.mastercoin.org`)

Zero-dependency Sapphire Teal web interface for verifying live **Mastercoin Core #767** Plonky3 STARK shielded MSC transfers, **PQSB-SegWit** spends, and public Bitcoin Signet transactions/addresses via `https://signet-api.mastercoin.org`.

## Design & Security Parity
- Harmonized with [`web/mastercoin-org/`](../mastercoin-org/) and [`web/mastercoin-wallet/`](../mastercoin-wallet/) (Sapphire Teal light & dark tokens, official M+O SVG emblem, zero external CDN dependencies).
- Strict CSP (`connect-src 'self' https://signet-api.mastercoin.org`), XSS-escaped rendering (`escapeHtml`), and read-only cross-checks to `mempool.space/signet`.

## Local Verification & Build

```sh
# Run smoke tests
node web/mastercoin-signet/test/smoke.mjs

# Build single self-contained HTML for public-signet-verifier.service
python3 web/mastercoin-signet/build_standalone.py
# -> writes web/mastercoin-signet/dist/index.html
```

## Deployment
- **Single-file service (`public-signet-verifier.service` on `vo-lenovo`):** Run `python3 web/mastercoin-signet/build_standalone.py` and serve `dist/index.html`.
- **Cloudflare Worker (`wrangler.jsonc`):** `npx wrangler deploy` from `web/mastercoin-signet/`.
