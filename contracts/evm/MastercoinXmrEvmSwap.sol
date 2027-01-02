// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @dev Minimal ERC-20 surface used by the escrow (USDT/USDC/DAI/WBTC + ETH).
interface IERC20 {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

interface IERC20Permit {
    function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s)
        external;
}

/// @dev SafeERC20-equivalent low-level calls (OpenZeppelin v5 semantics, inlined
///      so this file has zero external dependencies): accepts legacy no-return
///      tokens (USDT), reverts on `false` returns and on codeless token addresses.
library SafeERC20 {
    error SafeERC20FailedOperation(address token);

    function safeTransfer(IERC20 token, address to, uint256 amount) internal {
        _call(token, abi.encodeCall(IERC20.transfer, (to, amount)));
    }

    function safeTransferFrom(IERC20 token, address from, address to, uint256 amount) internal {
        _call(token, abi.encodeCall(IERC20.transferFrom, (from, to, amount)));
    }

    function _call(IERC20 token, bytes memory data) private {
        if (address(token).code.length == 0) revert SafeERC20FailedOperation(address(token));
        (bool ok, bytes memory ret) = address(token).call(data);
        if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) {
            revert SafeERC20FailedOperation(address(token));
        }
    }
}

/// @title MastercoinXmrEvmSwap
/// @notice Immutable, zero-custodian, zero-admin, zero-fee EVM <-> Monero atomic
///         swap escrow. Claiming reveals `s_b` and refunding reveals `s_a` via an
///         `ecrecover` discrete-log check with the fixed nonce point `R = G`
///         (`ecrecover(0, 27, GX, mulmod(k, GX, N)) == ethAddr(k*G)`, ~3,000 gas),
///         so the 2-of-2 Monero lock is always sweepable by exactly one side.
///         Dual timelocks `(t0, t1)` make claim and refund windows mutually
///         exclusive. See doc/mastercoin/MULTICHAIN-XMR-SWAP-SPEC.md §2.
contract MastercoinXmrEvmSwap {
    using SafeERC20 for IERC20;

    enum Stage {
        Invalid,
        Pending,
        Ready,
        Claimed,
        Refunded
    }

    struct Swap {
        address depositor; // EVM asset locker (Alice, e.g. Arbitrum USDT -> XMR)
        address recipient; // EVM claimer / XMR locker (Bob)
        address asset; // address(0) = native ETH, else ERC-20 token
        uint256 amount; // exact atomic amount locked
        address claimCommitment; // ethAddr(S_b_secp), S_b_secp = s_b * G_secp
        address refundCommitment; // ethAddr(S_a_secp), S_a_secp = s_a * G_secp
        uint64 t0; // end of setup/early-abort window; open claim window starts
        uint64 t1; // claim window ends; post-expiry refund starts
        uint256 nonce; // contract-assigned, monotonic; forbids replay
    }

    bytes32 public constant DOMAIN_TAG = keccak256("Mastercoin:XmrEvmSwap:v1");
    uint256 private constant SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    uint256 private constant GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798;
    uint256 public constant MIN_TIMEOUT_DELTA = 300; // 5-minute floor per window
    uint256 public constant MAX_LOCK_DURATION = 30 days; // prevents ms-timestamp permanent lockups

    uint256 private constant _NOT_ENTERED = 1;
    uint256 private constant _ENTERED = 2;
    uint256 private _reentrancyStatus = _NOT_ENTERED;

    uint256 public nextNonce;
    mapping(bytes32 => Stage) public swaps;
    /// @notice Secret revealed by the terminal transition (`s_b` on claim,
    ///         `s_a` on refund), stored for O(1) `eth_call` crash recovery
    ///         without `eth_getLogs` block-range scans (e.g. Arbitrum's
    ///         374,400-block 26h window vs the 10,000-block RPC cap).
    mapping(bytes32 => bytes32) public revealedSecret;

    error ZeroAddress();
    error DuplicateCommitments();
    error SelfSwapUnsupported();
    error ZeroAmount();
    error InvalidTimelocks();
    error InvalidStage();
    error Unauthorized();
    error UnauthorizedPayoutOverride();
    error UnexpectedMsgValue();
    error InvalidEthAmount();
    error FeeOnTransferUnsupported(uint256 expected, uint256 received);
    error InvalidSecret();
    error SecretMismatch();
    error EthTransferFailed();
    error Reentrancy();

    event SwapLocked(bytes32 indexed swapId, address indexed depositor, address indexed recipient, Swap swap);
    event SwapReady(bytes32 indexed swapId);
    event SwapClaimed(bytes32 indexed swapId, bytes32 secret, address indexed payoutTo);
    event SwapRefunded(bytes32 indexed swapId, bytes32 secret, address indexed payoutTo);

    modifier nonReentrant() {
        if (_reentrancyStatus == _ENTERED) revert Reentrancy();
        _reentrancyStatus = _ENTERED;
        _;
        _reentrancyStatus = _NOT_ENTERED;
    }

    /// @notice Domain-separated swap id binding `block.chainid` and `address(this)`:
    ///         a payload from another chain or escrow clone hashes to `Invalid`.
    function computeSwapId(Swap memory s) public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TAG, block.chainid, address(this), s));
    }

    /// @notice Lock ETH (`asset == address(0)`, `msg.value == amount`) or a
    ///         pre-approved ERC-20 (USDT/USDC/DAI/WBTC). `depositor = msg.sender`.
    function lock(
        address recipient,
        address asset,
        uint256 amount,
        address claimCommitment,
        address refundCommitment,
        uint64 t0,
        uint64 t1
    ) external payable nonReentrant returns (bytes32 swapId, uint256 nonce) {
        return _lock(recipient, asset, amount, claimCommitment, refundCommitment, t0, t1);
    }

    /// @notice One-tx ERC-2612 permit + lock. Front-run tolerant (`try/catch`):
    ///         a consumed permit nonce still leaves a usable allowance. Never
    ///         relay this for a third party: permit does not sign the swap terms,
    ///         so `depositor` stays pinned to `msg.sender` (spec §3).
    function lockWithPermit(
        address recipient,
        address asset,
        uint256 amount,
        address claimCommitment,
        address refundCommitment,
        uint64 t0,
        uint64 t1,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external nonReentrant returns (bytes32 swapId, uint256 nonce) {
        if (asset == address(0)) revert ZeroAddress();
        try IERC20Permit(asset).permit(msg.sender, address(this), amount, deadline, v, r, s) {} catch {}
        return _lock(recipient, asset, amount, claimCommitment, refundCommitment, t0, t1);
    }

    /// @notice Depositor signals >=10 Monero confirmations: opens the claim
    ///         window immediately instead of waiting for `t0` (fast path).
    function setReady(Swap calldata s) external nonReentrant {
        if (msg.sender != s.depositor) revert Unauthorized();
        bytes32 id = computeSwapId(s);
        if (swaps[id] != Stage.Pending || block.timestamp >= s.t0) revert InvalidStage();
        swaps[id] = Stage.Ready;
        emit SwapReady(id);
    }

    /// @notice Claim by revealing `s_b`. Anyone may relay with `to == address(0)`
    ///         (pays `s.recipient`); a different payout needs `msg.sender == s.recipient`
    ///         (mid-swap blacklist rescue). Effects precede payout (CEI).
    function claim(Swap calldata s, bytes32 secret, address to) external nonReentrant {
        bytes32 id = computeSwapId(s);
        Stage st = swaps[id];
        if (
            !((st == Stage.Ready && block.timestamp < s.t1)
                    || (st == Stage.Pending && block.timestamp >= s.t0 && block.timestamp < s.t1))
        ) revert InvalidStage();
        address payout = to == address(0) ? s.recipient : to;
        if (payout != s.recipient && msg.sender != s.recipient) revert UnauthorizedPayoutOverride();
        _verifySecret(secret, s.claimCommitment);
        swaps[id] = Stage.Claimed;
        revealedSecret[id] = secret;
        emit SwapClaimed(id, secret, payout);
        _payout(s.asset, payout, s.amount);
    }

    /// @notice Refund by revealing `s_a` — early abort (`Pending && now < t0`) or
    ///         post-expiry (`now >= t1`) — so locked XMR is never stranded.
    function refund(Swap calldata s, bytes32 secret, address to) external nonReentrant {
        bytes32 id = computeSwapId(s);
        Stage st = swaps[id];
        if (!((st == Stage.Pending && block.timestamp < s.t0) || ((st == Stage.Pending || st == Stage.Ready) && block.timestamp >= s.t1))) {
            revert InvalidStage();
        }
        address payout = to == address(0) ? s.depositor : to;
        if (payout != s.depositor && msg.sender != s.depositor) revert UnauthorizedPayoutOverride();
        _verifySecret(secret, s.refundCommitment);
        swaps[id] = Stage.Refunded;
        revealedSecret[id] = secret;
        emit SwapRefunded(id, secret, payout);
        _payout(s.asset, payout, s.amount);
    }

    function _lock(
        address recipient,
        address asset,
        uint256 amount,
        address claimCommitment,
        address refundCommitment,
        uint64 t0,
        uint64 t1
    ) internal returns (bytes32 id, uint256 nonce) {
        if (recipient == address(0) || claimCommitment == address(0) || refundCommitment == address(0)) {
            revert ZeroAddress();
        }
        // One address controlling both reveals lets the same secret claim and
        // refund, which breaks the 2-of-2 Monero spend split.
        if (claimCommitment == refundCommitment) revert DuplicateCommitments();
        // Depositor and recipient must be distinct parties; a self-swap
        // collapses claim and refund authorization onto one key.
        if (recipient == msg.sender) revert SelfSwapUnsupported();
        if (amount == 0) revert ZeroAmount();
        if (
            uint256(t0) < block.timestamp + MIN_TIMEOUT_DELTA
                || uint256(t1) < uint256(t0) + MIN_TIMEOUT_DELTA
                || uint256(t1) > block.timestamp + MAX_LOCK_DURATION
        ) {
            revert InvalidTimelocks();
        }
        nonce = nextNonce++;
        Swap memory s = Swap(msg.sender, recipient, asset, amount, claimCommitment, refundCommitment, t0, t1, nonce);
        id = computeSwapId(s);
        if (swaps[id] != Stage.Invalid) revert InvalidStage();
        if (asset == address(0)) {
            if (msg.value != amount) revert InvalidEthAmount();
        } else {
            if (msg.value != 0) revert UnexpectedMsgValue();
            uint256 balBefore = IERC20(asset).balanceOf(address(this));
            IERC20(asset).safeTransferFrom(msg.sender, address(this), amount);
            uint256 received = IERC20(asset).balanceOf(address(this)) - balBefore;
            if (received != amount) revert FeeOnTransferUnsupported(amount, received);
        }
        // Commit Stage.Pending only after verified funds receipt so read-only
        // observers during token transfer callbacks never see an unfunded lock.
        swaps[id] = Stage.Pending;
        emit SwapLocked(id, msg.sender, recipient, s);
    }

    function _verifySecret(bytes32 secret, address expectedCommitment) internal pure {
        uint256 k = uint256(secret);
        if (k == 0 || k >= SECP256K1_N) revert InvalidSecret();
        address recovered = ecrecover(bytes32(0), 27, bytes32(GX), bytes32(mulmod(k, GX, SECP256K1_N)));
        if (recovered == address(0) || recovered != expectedCommitment) revert SecretMismatch();
    }

    function _payout(address asset, address to, uint256 amount) internal {
        if (asset == address(0)) {
            (bool ok,) = to.call{value: amount}("");
            if (!ok) revert EthTransferFailed();
        } else {
            IERC20(asset).safeTransfer(to, amount);
        }
    }
}
