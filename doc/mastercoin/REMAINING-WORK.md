# Mastercoin remaining work

Scope as of 31 Dec 2026. This replaces the older roadmaps for priority and scope; they remain as design history. Work top to bottom. Independent slices can run in parallel.

MSC is a receipt and isn't required for anything (the legacy STO fee in item 7 is the one exception still live). Mastercoin fees are $0; on-chain Bitcoin transactions still pay the normal miner fee. The node is experimental, Signet only and unaudited: don't use real funds. Every item needs green CI and the independent QA required by [AGENTS.md](../../AGENTS.md) and [CONTRIBUTING.md](../../CONTRIBUTING.md). L1 consensus, activation, signing and tags are Antony's.

## 1. Release candidate 24.1.0rc1

- **Status:** in review. Reproducible-build fix #1165 is shipped on `main` (merged with one of two required reviews); current `main` is marked rc1. No signed release exists.
- **Goal:** sign one reproducible 24.1.0rc1 build whose consensus state matches Omni Core 0.12.0.1.
- **Smallest proof:** combined read-only mainnet replay of `main` + #1061 + #1062 reaches the tip and matches; Antony merges those fixes; rebuild two clean copies of the frozen `main` commit on GitHub Actions.
- **Acceptance:** every checkpoint matches Omni Core 0.12.0.1 at the same height and block hash, listed beside its hashes in the release notes. Two rebuilds give identical `omnicored` and `omnicore-cli`, and the binary reports 24.1.0rc1. `sha256sum -c SHA256SUMS` passes for every release asset. Discard the 30 Dec `6b5776b0` builds: they were marked as a final release.
- **Then:** Antony GPG-signs `SHA256SUMS`, pushes the signed `v24.1.0rc1` tag and publishes.
- **Dependencies:** green CI on the frozen commit; fresh QA on #1061's current head; second review of #1165; item 2 consensus differences resolved.
- **Open PRs:** #1061, #1062. Optional tooling: #1152.

## 2. Stage 0 consensus parity

- **Status:** in review. Earlier replay matched one height; the current combined replay hasn't finished, and #1131's differential check is failing.
- **Goal:** Mastercoin computes the same L1 state as Omni Core 0.12.0.1.
- **Smallest proof:** #1131 runs both nodes on the same regtest scenario (issue, send, freeze, unfreeze, MetaDEx trade, reorg) and compares RPCs.
- **Acceptance:** every difference (last recorded: 233 undocumented) is classified as our bug, intentional, or reference/test-setup difference, with evidence. Nothing is suppressed. All consensus differences (parsing, validity, balances, state hashes) are fixed and retested; CI fails on any new unclassified difference.
- **Dependencies:** none to classify; consensus fixes need Antony to merge and feed item 1.
- **Open PRs:** #1131, #1061, #1062.

## 3. Secure swaps and shielding

- **Status:** in review.
- **Goal:** one safe swap and one safe shielded round trip on test networks, with mainnet swaps closed until an external audit.
- **Smallest proof:** on regtest, complete one BTC-for-EVM swap against a pinned escrow contract and refund a second after timeout; shield, transfer and unshield on Signet.
- **Acceptance:** both swaps end with the expected balances; unpinned or altered escrow bytecode is refused before funding (#1092). New mainnet swaps are refused while existing ones can still complete or refund (#1069). Reorging a minted peg-in halts the bridge, and a harmless tip reorg doesn't wedge it (#1045). Keep both shielding paths: the federated pool (custodial 2-of-3) and STARK.
- **Dependencies:** EVM swap tests need a real EVM node or local EVM chain. Land #1092, then #1045 and #1069 as QA allows.
- **Open PRs:** #1092, #1109 (QA fixes for #1092), #1045, #1069; maker fixes #1050, then #1051.

## 4. Multi-wallet storage

- **Status:** not started for the user-facing flow. The encrypted catalog (#1026), rollover planner (#995) and consolidation planner (#1023) are shipped on `main`; the catalog isn't wired into the desktop or web wallet.
- **Goal:** let a user keep several named wallets in one encrypted store.
- **Smallest proof:** in the web wallet, create one wallet and import a second, switch between them, show each balance from a Signet node, and build one unsigned transfer from the selected wallet.
- **Acceptance:** both wallets and the active selection survive restart and backup/restore; a wrong passphrase or tampered file opens nothing and changes nothing; neither UI nor logs expose secrets; the transfer uses only the selected wallet.
- **Dependencies:** none; reuse #1026. Keep rollover and consolidation to existing unsigned plans.
- **Open PRs:** none.

## 5. Mastercoin home-services Signet demo

- **Status:** in review. Runs locally; a document anchor is confirmed on Signet. Title-hold PR #1127 failed four QA rounds and is being redesigned; the demo waits for it.
- **Goal:** give a viewer one clickable walkthrough on Signet.
- **Smallest proof:** create an installation record, attach a signed warranty, verify the record's hash against an existing confirmed Signet transaction, and fund, release and refund a separate plain-BTC escrow on regtest.
- **Acceptance:** a browser walkthrough completes every step. A changed record shows a mismatch; an unconfirmed transaction never shows as confirmed; a single escrow key can't move funds (#1134 uses a trusted arbiter, so say so). Title holds are verified against the viewer's own Signet node: a dropped or truncated hold, a stale head, a dummy transaction or a cross-network signature is refused.
- **Dependencies:** #1130 and #1132 contain shared title CLI code with #1127; migrate them onto the redesigned #1127 before merging. Use the existing confirmed Signet anchor; any new broadcast needs Antony's approval. Escrow #1134 is independent.
- **Open PRs:** #1127 (redesign, critical path), #1130, #1132, #1134.
- **#1127 redesign must:** use the verifier's full Signet node as the trust root (no offline SPV status); make the anchor chain a 2-of-2 UTXO chain, with the head being the unspent anchor output; verify every intermediate anchor; give no RPC bypass flag; bind signatures to the network and reject mainnet keys; and allow no dummy transactions outside tests.

## 6. USDT reserve verification

- **Status:** in review.
- **Goal:** let anyone recheck a published USDT supply snapshot and disclosed BTC balances.
- **Smallest proof:** take one read-only live snapshot of USDT on Ethereum, Tron and Omni property 31, add a listed BTC address, and save and reverify it.
- **Acceptance:** live reads succeed for all three chains and match recorded fixtures; each value names its source and height. Tampered data, expired attestations, boolean heights and unread values labelled as chain data fail verification. The report says it is not an audit and doesn't prove address control or solvency.
- **Dependencies:** #1133, then #1135 updated with #1133's fixes. No transaction required.
- **Open PRs:** #1133, #1135.

## 7. STO fee removal

- **Status:** in review; not activated.
- **Goal:** remove the Send-To-Owners per-recipient MSC/TMSC fee for STO v0 and v1.
- **Smallest proof:** regtest STO before and after a test activation height, plus a Signet run.
- **Acceptance:** before activation, fees and state match Omni Core 0.12.0.1; at and after it, a sender holding no MSC can distribute to several holders, each receives the full share, and only the Bitcoin miner fee is paid. A reorg across activation restores the earlier state. The Rust indexer agrees with the node.
- **Dependencies:** second independent review; item 2 so historical state stays identical. Feature 28 stays at `NEVER_ACTIVATED_BLOCK` on mainnet. Only Antony activates it, in a separate change, once he has authority and an outside human has approved the activation.
- **Open PRs:** #1100.

## Cut or deferred

Deferring doesn't close anyone's PR.

- **BitVM (#1066, mastercoin-bitvm crates):** after v2. A large research effort that none of the seven items needs.
- **Perps (#888, #969) and mobile wrappers (#945, #946, #948, #952, #964):** parked. They add platforms and maintenance without proving the core.
- **Freebay/commerce #1074–#1080:** Antony's own work; he merges them. Other related commerce, messaging and router work (#954, #959, #965, #967, #1084) waits with it.
- **Offline-SPV anchoring:** drop. Signet headers are cheap to forge offline. Verify anchors through a full node the verifier runs.
- **Other L1 features and activations:** QSB mainnet run (#440, #932, #971), SegWit/Taproot addresses, dust changes, NFTs, Send-to-Many, pegs, reversible savings (#1077), private STO. Each needs its own consensus decision; #1100 is the only planned removal.
- **Scaling and new infrastructure:** further STARK recursion and ledger work (#853, #913, #1065, #1090, #1105), new signature schemes (#1059), fast-sync snapshots, the Core 32.1 port (#981), the standalone Rust indexer, new swap chains, and a live issuer pilot. Existing implementations stay as they are, with both shielding paths kept.
- **Side tools and redesigns:** record-vault extensions (#996, #1000), reserve anchoring on Signet, website redesigns (#1102, #1136), unrelated CI (#489, #491), leftover fuzz target (#1030). Link-only site change #1164 is harmless but not a priority.
- **Older swap PRs (#920, #947, #977, #1031):** don't merge the old stacks as they stand. Check their findings against the core fixes in item 3; carry over any still-unfixed security bug, then retire the rest.
- **Release extras:** macOS/Windows codesigning and Guix builds for every architecture aren't required to cut rc1. Say exactly which artifacts were reproduced.

## Decisions (Antony, 31 Dec 2026)

- **rc1 signing blocker:** only unfixed consensus differences block signing. Documented RPC-only differences may ship after rc1.
- **#1061 and #1062:** included in rc1, after the combined replay matches.
- **Release name:** 24.1.0rc1. No rc2 exists.
- **Demo scope:** the demo waits for on-chain title holds. #1127 is on the demo's critical path and must pass QA with node-verified anchors before the demo ships.
- **Multi-wallet first interface:** the web wallet at wallet.mastercoin.org.

## 5. Mastercoin home-services Signet demo

- **Status:** in review. Runs locally; a document anchor is confirmed on Signet. Title-hold PR #1127 failed four QA rounds and is being redesigned; the demo waits for it.
- **Goal:** give a viewer one clickable walkthrough on Signet.
- **Smallest proof:** create an installation record, attach a signed warranty, verify the record's hash against an existing confirmed Signet transaction, and fund, release and refund a separate plain-BTC escrow on regtest.
- **Acceptance:** a browser walkthrough completes every step. A changed record shows a mismatch; an unconfirmed transaction never shows as confirmed; a single escrow key can't move funds (#1134 uses a trusted arbiter, so say so). Title holds are verified against the viewer's own Signet node: a dropped or truncated hold, a stale head, a dummy transaction or a cross-network signature is refused.
- **Dependencies:** #1130 and #1132 contain shared title CLI code with #1127; migrate them onto the redesigned #1127 before merging. Use the existing confirmed Signet anchor; any new broadcast needs Antony's approval. Escrow #1134 is independent.
- **Open PRs:** #1127 (redesign, critical path), #1130, #1132, #1134.
- **#1127 redesign must:** use the verifier's full Signet node as the trust root (no offline SPV status); make the anchor chain a 2-of-2 UTXO chain, with the head being the unspent anchor output; verify every intermediate anchor; give no RPC bypass flag; bind signatures to the network and reject mainnet keys; and allow no dummy transactions outside tests.

## 6. USDT reserve verification

- **Status:** in review.
- **Goal:** let anyone recheck a published USDT supply snapshot and disclosed BTC balances.
- **Smallest proof:** take one read-only live snapshot of USDT on Ethereum, Tron and Omni property 31, add a listed BTC address, and save and reverify it.
- **Acceptance:** live reads succeed for all three chains and match recorded fixtures; each value names its source and height. Tampered data, expired attestations, boolean heights and unread values labelled as chain data fail verification. The report says it is not an audit and doesn't prove address control or solvency.
- **Dependencies:** #1133, then #1135 updated with #1133's fixes. No transaction required.
- **Open PRs:** #1133, #1135.

## 7. STO fee removal

- **Status:** in review; not activated.
- **Goal:** remove the Send-To-Owners per-recipient MSC/TMSC fee for STO v0 and v1.
- **Smallest proof:** regtest STO before and after a test activation height, plus a Signet run.
- **Acceptance:** before activation, fees and state match Omni Core 0.12.0.1; at and after it, a sender holding no MSC can distribute to several holders, each receives the full share, and only the Bitcoin miner fee is paid. A reorg across activation restores the earlier state. The Rust indexer agrees with the node.
- **Dependencies:** second independent review; item 2 so historical state stays identical. Feature 28 stays at `NEVER_ACTIVATED_BLOCK` on mainnet. Only Antony activates it, in a separate change, once he has authority and an outside human has approved the activation.
- **Open PRs:** #1100.

## Cut or deferred

Deferring doesn't close anyone's PR.

- **BitVM (#1066, mastercoin-bitvm crates):** after v2. A large research effort that none of the seven items needs.
- **Perps (#888, #969) and mobile wrappers (#945, #946, #948, #952, #964):** parked. They add platforms and maintenance without proving the core.
- **Freebay/commerce #1074–#1080:** Antony's own work; he merges them. Other related commerce, messaging and router work (#954, #959, #965, #967, #1084) waits with it.
- **Offline-SPV anchoring:** drop. Signet headers are cheap to forge offline. Verify anchors through a full node the verifier runs.
- **Other L1 features and activations:** QSB mainnet run (#440, #932, #971), SegWit/Taproot addresses, dust changes, NFTs, Send-to-Many, pegs, reversible savings (#1077), private STO. Each needs its own consensus decision; #1100 is the only planned removal.
- **Scaling and new infrastructure:** further STARK recursion and ledger work (#853, #913, #1065, #1090, #1105), new signature schemes (#1059), fast-sync snapshots, the Core 32.1 port (#981), the standalone Rust indexer, new swap chains, and a live issuer pilot. Existing implementations stay as they are, with both shielding paths kept.
- **Side tools and redesigns:** record-vault extensions (#996, #1000), reserve anchoring on Signet, website redesigns (#1102, #1136), unrelated CI (#489, #491), leftover fuzz target (#1030). Link-only site change #1164 is harmless but not a priority.
- **Older swap PRs (#920, #947, #977, #1031):** don't merge the old stacks as they stand. Check their findings against the core fixes in item 3; carry over any still-unfixed security bug, then retire the rest.
- **Release extras:** macOS/Windows codesigning and Guix builds for every architecture aren't required to cut rc1. Say exactly which artifacts were reproduced.

## Open questions and recommended answers

- **Does item 2 block the release?** The release is first in line but depends on consensus. Recommended: block signing on any unfixed consensus difference; let documented RPC-only differences ship after rc1.
- **Ship rc1 with or without #1061 and #1062?** Recommended: wait for the combined replay and include both; the release notes currently list them as absent.
- **Which release version?** Some recent work called the build 24.1-rc2. Recommended: keep **24.1.0rc1**, since no rc1 was published and `main` is already set to it.
- **Demo scope.** Recommended: show the smaller demo without #1127. #1130 is the clickable demo, not a swap or shielding PR.
- **Where do multiple wallets live?** Recommended: the web wallet at wallet.mastercoin.org, where Signet balance lookup (#1038) and sending (#1126) already exist. Do one interface first.
