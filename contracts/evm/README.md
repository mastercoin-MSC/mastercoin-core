# Mastercoin XMR EVM Swap Escrow

Immutable EVM <-> Monero atomic-swap escrow (`MastercoinXmrEvmSwap.sol`):
USDT/USDC/DAI/WBTC/ETH locked under `ecrecover` secp256k1 secret-reveal
commitments (`s_b` claims, `s_a` refunds) and dual timelocks `(t0, t1)`.
Design and hero flow: `../../doc/mastercoin/MULTICHAIN-XMR-SWAP-SPEC.md`.

Zero external Solidity dependencies (SafeERC20-equivalent calls and the
test cheatcode surface are declared in-tree), so the suite runs offline:

```sh
forge build --sizes
forge test --match-contract MastercoinXmrEvmSwapTest -vvv
```

`test/MastercoinXmrEvmSwap.t.sol` covers the spec §5.2 10-test adversarial
attack matrix plus an 11th lock-guard/`setReady`-authorization mutation test
(contract-observable halves; Monero/RPC halves live in
`rust/crates/mastercoin-swap`). Every `vm.expectRevert` pins its exact
custom error (or, for a codeless asset, the empty revert).
