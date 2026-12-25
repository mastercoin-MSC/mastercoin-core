# `qsb-haven-ui` — Private Quantum-Safe Bitcoin Haven (Signet Dry-Run Local Web UI)

A self-contained, **zero-external-dependency** local web wallet prototype (Python 3.12 stdlib + vanilla HTML/CSS/JS + offline pure-Python SVG QR code generator) under `contrib/mastercoin/qsb-haven-ui/` (zero `src/` consensus changes) wiring together:

1. **Tab 1 — Enter Haven (`haven_core/vault_bridge_adapter.py` + `max_btc_sim`):**
   Creates hardened `#38` `0.1 BTC` tail-factored P2WSH reserve tranches (`327 B` witnessScript, `251 B` `U_arb`/`U_iss`, zero public keys exposed on-chain at rest, fresh per-tranche keys, counterparty `SIGHASH_ALL` pre-signatures + P2A CPFP anchors), enforces **`>= 6` confirmations** before minting 1:1 oracle-free `sBTC-MC` (`asset_id=2001`), enforces mandatory verified wallet backup before Shield, and drives the Plonky3 STARK Taproot `commit_tx` -> `>=1 conf` -> `reveal_tx` flow.
2. **Tab 2 — Pay Privately (`haven_core/private_haven_adapter.py`):**
   Instant (~90 ms, zero-grinding) Plonky3 STARK private transfers & `.pctx` note imports denominated in `sBTC-MC` (and Signet test asset `#1`) with a live `I4''` full-stack backing badge (`transparent + shielded == total_minted <= verified_locked_sats`).
3. **Tab 3 — Exit to Cold Vault (`haven_core/vault_bridge_adapter.py` + `haven_core/pqsb_adapter.py`):**
   Auto-creates a brand-new `#65` PQSB-SegWit L1 cold vault (`0600` local seed file, one-time lock pledge), guides Unshield (with explicit Privacy Downgrade acknowledgement + verified backup + turnstile check) into a **Redemption Epoch**, and executes Bitcoin Script-VM-verified L1 payout (`L1 COOP` or issuer-absent `L2` 1008-CSV fallback, `broadcast: false`) straight into the fresh PQSB cold vault.

## Safety Defaults & 12 Guardrails
- **Signet Dry-Run by default** (`--mode dry-run`): never broadcasts any transaction (`broadcast: false` everywhere).
- **Mainnet hard-locked:** `vault_bridge_adapter.py` and `private_haven_adapter.py` unconditionally refuse `mainnet`; standalone `pqsb_adapter.py` requires explicit unlock + exact typed `I-UNDERSTAND-MAINNET-PQSB-ONE-ATTEMPT` + `bits80+`.
- **Loopback-only (`127.0.0.1` / `localhost` / `::1`)** with per-session random CSRF token (`X-Haven-Token`), strict `Content-Security-Policy`, and zero external network calls (offline local SVG QR codes).
- **Zero secrets in `argv`, logs, HTTP responses, or browser storage:** all private keys, seeds, entropy, and preimages stay in owner-only OS files (`0600` on POSIX), exposed only via opaque handles (`tranche_<id>`, `epoch_<id>`, `vault_<id>`, `haven_<id>`).

## Quick Start & Tests

```sh
cd contrib/mastercoin/qsb-haven-ui

# 1. Run all qsb-haven-ui unit + HTTP integration tests (zero external deps):
python -m unittest discover -s tests -v

# 2. Run the embedded max_btc_sim protocol & adversarial test suite:
python -m pytest max_btc_sim/tests -v

# 3. Launch the local web UI in safe Signet dry-run mode (default):
python server.py --port 8787
# Open http://127.0.0.1:8787/ in your browser
```
