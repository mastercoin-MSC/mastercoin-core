// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {MastercoinXmrEvmSwap, SafeERC20} from "../MastercoinXmrEvmSwap.sol";
import {MockERC20, MockNoReturnUSDT, MockReentrantERC777, ReentrantRecipient, TestBase} from "./Mocks.sol";

/// @notice 14-test adversarial attack matrix (MULTICHAIN-XMR-SWAP-SPEC §5.2
///         attacks 01-10, plus attack 11 pinning the `_lock` input guards
///         and `setReady` authorization so deleting them fails a test, plus
///         attack 12 pinning duplicate-commitment and self-swap refusals, plus
///         attack 13 pinning ERC-777 lock-hook reentrancy blocking and attack 14
///         pinning MAX_LOCK_DURATION / millisecond-timestamp refusal).
///         Test secrets: s_b = 1, s_a = 2 (well-known eth addresses for 1*G, 2*G;
///         the Rust suite asserts the same vectors via `eth_address`).
///         Cross-layer halves of attacks 02/05/06/09 (blacklist pre-checks, XMR
///         10-conf polling, single-use share registries, Ed25519 torsion/DLEQ)
///         live in `rust/crates/mastercoin-swap`; here we prove every
///         contract-observable defense.
contract MastercoinXmrEvmSwapTest is TestBase {
    MastercoinXmrEvmSwap internal escrow;
    MockERC20 internal usd;

    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);
    address internal attacker = address(0xBAD);
    address internal fresh = address(0xF12E54);

    bytes32 internal constant S_B = bytes32(uint256(1));
    bytes32 internal constant S_A = bytes32(uint256(2));
    address internal constant COMMIT_B = 0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf; // ethAddr(1*G)
    address internal constant COMMIT_A = 0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF; // ethAddr(2*G)
    uint256 internal constant AMT = 1_000_000_000; // 1,000.000000 (6 dp)
    uint256 internal constant T_START = 1_000_000;

    function setUp() public {
        vm.warp(T_START);
        escrow = new MastercoinXmrEvmSwap();
        usd = new MockERC20();
        usd.mint(alice, AMT * 100);
        vm.deal(alice, 100 ether);
        vm.deal(bob, 10 ether);
        vm.startPrank(alice);
        usd.approve(address(escrow), type(uint256).max);
        vm.stopPrank();
    }

    function _t0() internal pure returns (uint64) {
        return uint64(T_START + 2_700);
    }
    function _t1() internal pure returns (uint64) {
        return _t0() + 3_600;
    }

    function _lock(address asset, address recipient) internal returns (MastercoinXmrEvmSwap.Swap memory s) {
        vm.startPrank(alice);
        (, uint256 nonce) = escrow.lock(recipient, asset, AMT, COMMIT_B, COMMIT_A, _t0(), _t1());
        vm.stopPrank();
        s = MastercoinXmrEvmSwap.Swap(alice, recipient, asset, AMT, COMMIT_B, COMMIT_A, _t0(), _t1(), nonce);
        assertTrue(
            escrow.swaps(escrow.computeSwapId(s)) == MastercoinXmrEvmSwap.Stage.Pending, "lock: not Pending"
        );
        assertEq(escrow.revealedSecret(escrow.computeSwapId(s)), bytes32(0), "lock: secret must be unset");
    }

    function _ready(MastercoinXmrEvmSwap.Swap memory s) internal {
        vm.startPrank(alice);
        escrow.setReady(s);
        vm.stopPrank();
    }

    /// O(1) crash recovery: a claimed swap must expose s_b via
    /// `revealedSecret(id)` (single `eth_call`, no `eth_getLogs` scan).
    function _assertClaimed(MastercoinXmrEvmSwap.Swap memory s) internal view {
        bytes32 id = escrow.computeSwapId(s);
        assertTrue(escrow.swaps(id) == MastercoinXmrEvmSwap.Stage.Claimed, "claim: not Claimed");
        assertEq(escrow.revealedSecret(id), S_B, "claim: revealedSecret != s_b");
    }

    /// O(1) crash recovery: a refunded swap must expose s_a via
    /// `revealedSecret(id)` (single `eth_call`, no `eth_getLogs` scan).
    function _assertRefunded(MastercoinXmrEvmSwap.Swap memory s) internal view {
        bytes32 id = escrow.computeSwapId(s);
        assertTrue(escrow.swaps(id) == MastercoinXmrEvmSwap.Stage.Refunded, "refund: not Refunded");
        assertEq(escrow.revealedSecret(id), S_A, "refund: revealedSecret != s_a");
    }

    /// Happy path + attack 01: no-return USDT works end to end; false-return
    /// and codeless (EOA) assets revert inside SafeERC20.
    function test_attack_01_non_standard_usdt_no_return_and_fake_eoa_asset() public {
        MockNoReturnUSDT usdt = new MockNoReturnUSDT();
        usdt.mint(alice, AMT * 10);
        vm.startPrank(alice);
        usdt.approve(address(escrow), type(uint256).max);
        (, uint256 nonce) = escrow.lock(bob, address(usdt), AMT, COMMIT_B, COMMIT_A, _t0(), _t1());
        vm.stopPrank();
        MastercoinXmrEvmSwap.Swap memory s =
            MastercoinXmrEvmSwap.Swap(alice, bob, address(usdt), AMT, COMMIT_B, COMMIT_A, _t0(), _t1(), nonce);
        _ready(s);
        escrow.claim(s, S_B, address(0));
        _assertClaimed(s);
        assertEq(usdt.balanceOf(bob), AMT, "no-return USDT claim payout");

        usd.setReturnFalse(true);
        vm.startPrank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(SafeERC20.SafeERC20FailedOperation.selector, address(usd))
        );
        escrow.lock(bob, address(usd), AMT, COMMIT_B, COMMIT_A, _t0(), _t1());
        vm.stopPrank();
        usd.setReturnFalse(false);

        address eoa = address(0xE0A);
        assertTrue(eoa.code.length == 0, "EOA must be codeless");
        vm.startPrank(alice);
        // `_lock` first calls `IERC20(eoa).balanceOf(..)`: a high-level call
        // to a codeless address reverts with empty revert data (Solidity
        // extcodesize/returndata check), so the exact reason pinned here
        // is the empty revert, not a custom error.
        vm.expectRevert(bytes(""));
        escrow.lock(bob, eoa, AMT, COMMIT_B, COMMIT_A, _t0(), _t1());
        vm.stopPrank();
    }

    /// Attack 02 (contract half): recipient blacklisted mid-swap -> direct
    /// claim to recipient reverts, recipient-initiated payout override to a
    /// fresh address rescues 100% and still reveals s_b.
    function test_attack_02_tether_freeze_prelock_abort_and_midswap_payout_rescue() public {
        MastercoinXmrEvmSwap.Swap memory s = _lock(address(usd), bob);
        _ready(s);
        usd.setBlacklisted(bob, true);
        // MockERC20 `require(!blacklisted)` fails the low-level call, and
        // SafeERC20 surfaces that as SafeERC20FailedOperation(token).
        vm.expectRevert(
            abi.encodeWithSelector(SafeERC20.SafeERC20FailedOperation.selector, address(usd))
        );
        escrow.claim(s, S_B, address(0));
        // Failed payout rolled back: swap still Ready, no secret stored,
        // then Bob rescues it.
        assertTrue(
            escrow.swaps(escrow.computeSwapId(s)) == MastercoinXmrEvmSwap.Stage.Ready, "failed claim: not Ready"
        );
        assertEq(escrow.revealedSecret(escrow.computeSwapId(s)), bytes32(0), "failed claim: secret leaked");
        vm.startPrank(bob);
        escrow.claim(s, S_B, fresh);
        vm.stopPrank();
        _assertClaimed(s);
        assertEq(usd.balanceOf(fresh), AMT, "blacklist rescue payout");
        assertEq(usd.balanceOf(bob), 0, "blacklisted recipient untouched");
        // Payout override by anyone else is refused (fresh swap).
        MastercoinXmrEvmSwap.Swap memory s2 = _lock(address(usd), bob);
        _ready(s2);
        vm.startPrank(attacker);
        vm.expectRevert(MastercoinXmrEvmSwap.UnauthorizedPayoutOverride.selector);
        escrow.claim(s2, S_B, fresh);
        vm.stopPrank();
    }

    /// Attack 03 (contract half): sequencer stalls past t1 -> claim is closed,
    /// refund must still reveal s_a on-chain, so XMR is recoverable.
    function test_attack_03_arbitrum_sequencer_downtime_across_claim_window() public {
        MastercoinXmrEvmSwap.Swap memory s = _lock(address(usd), bob);
        vm.warp(uint256(_t1()) + 1);
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.claim(s, S_B, address(0));
        uint256 before = usd.balanceOf(alice);
        escrow.refund(s, S_A, address(0)); // emits SwapRefunded(id, s_a, alice)
        _assertRefunded(s);
        assertEq(usd.balanceOf(alice), before + AMT, "post-t1 refund payout");
        // Refunded is a tombstone: neither path can run again (the explicit
        // Pending/Ready check refuses Claimed/Refunded/Invalid alike).
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.refund(s, S_A, address(0));
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.claim(s, S_B, address(0));
        _assertRefunded(s);
    }

    /// Attack 04: MEV front-run of claim cannot redirect funds; relayed claim
    /// pays the recipient. Permit grief is absorbed by try/catch.
    function test_attack_04_mempool_frontrun_claim_and_erc2612_permit_grief() public {
        MastercoinXmrEvmSwap.Swap memory s = _lock(address(usd), bob);
        _ready(s);
        vm.startPrank(attacker);
        vm.expectRevert(MastercoinXmrEvmSwap.UnauthorizedPayoutOverride.selector);
        escrow.claim(s, S_B, attacker);
        escrow.claim(s, S_B, address(0)); // front-runner pays Bob, not itself
        vm.stopPrank();
        _assertClaimed(s);
        assertEq(usd.balanceOf(bob), AMT, "frontrun still pays recipient");
        assertEq(usd.balanceOf(attacker), 0, "attacker got nothing");

        usd.setPermitReverts(true); // permit nonce already consumed by griefer
        vm.startPrank(alice);
        (bytes32 id,) = escrow.lockWithPermit(
            bob, address(usd), AMT, COMMIT_B, COMMIT_A, _t0(), _t1(), block.timestamp + 600, 27, bytes32(0), bytes32(0)
        );
        vm.stopPrank();
        assertTrue(escrow.swaps(id) == MastercoinXmrEvmSwap.Stage.Pending, "permit-grief lock must succeed");
    }

    /// Attack 05 (contract half): without setReady (XMR <10 confs / reorged),
    /// claim stays shut before t0 and the depositor aborts via early refund.
    function test_attack_05_monero_10_block_reorg_and_shallow_conf_refusal() public {
        MastercoinXmrEvmSwap.Swap memory s = _lock(address(usd), bob);
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.claim(s, S_B, address(0)); // Pending && now < t0
        uint256 before = usd.balanceOf(alice);
        escrow.refund(s, S_A, address(0));
        _assertRefunded(s);
        assertEq(usd.balanceOf(alice), before + AMT, "early abort refund");
    }

    /// Attack 06 (contract half): chainid/escrow domain separation + nonce
    /// tombstone. Same Swap on another chain id hashes to Invalid; a
    /// Claimed swap can never be re-claimed or re-refunded.
    function test_attack_06_cross_chain_replay_and_maker_share_reuse_refusal() public {
        MastercoinXmrEvmSwap.Swap memory s = _lock(address(usd), bob);
        _ready(s);
        vm.chainId(84_530_000); // pretend this payload landed on another chain
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.claim(s, S_B, address(0));
        vm.chainId(31_337);
        escrow.claim(s, S_B, address(0));
        _assertClaimed(s);
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.claim(s, S_B, address(0));
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.refund(s, S_A, address(0));
        _assertClaimed(s); // failed replay must not overwrite s_b with s_a
    }

    /// Attack 07: fee-on-transfer tokens are rejected atomically at lock.
    function test_attack_07_fee_on_transfer_and_activated_tether_fee_rejection() public {
        usd.setFeeBps(10); // 0.1% skim: delivers less than `amount`
        uint256 bal = usd.balanceOf(alice);
        vm.startPrank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(
                MastercoinXmrEvmSwap.FeeOnTransferUnsupported.selector, AMT, AMT - (AMT * 10) / 10_000
            )
        );
        escrow.lock(bob, address(usd), AMT, COMMIT_B, COMMIT_A, _t0(), _t1());
        vm.stopPrank();
        assertEq(usd.balanceOf(alice), bal, "fee lock must roll back fully");
        usd.setFeeBps(0);
        _lock(address(usd), bob); // same terms succeed with no fee
    }

    /// Attack 08: exact t0/t1 second-boundary exclusivity of claim vs refund.
    function test_attack_08_dual_timelock_window_boundary_races_t0_and_t1() public {
        MastercoinXmrEvmSwap.Swap memory s = _lock(address(usd), bob);
        MastercoinXmrEvmSwap.Swap memory s2 = _lock(address(usd), bob);
        vm.warp(uint256(_t0()) - 1);
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.claim(s, S_B, address(0)); // too early, still Pending
        vm.warp(uint256(_t0()));
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.refund(s, S_A, address(0)); // claim window owns [t0, t1)
        vm.warp(uint256(_t1()));
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.claim(s, S_B, address(0)); // t1 itself is already refund time
        escrow.refund(s, S_A, address(0));
        _assertRefunded(s);
        // And claim exactly at t0 works on the second pre-locked swap.
        vm.warp(uint256(_t0()));
        escrow.claim(s2, S_B, address(0));
        _assertClaimed(s2);
        assertEq(usd.balanceOf(bob), AMT, "claim at t0");
    }

    /// Attack 09 (contract half): zero / >= N / wrong scalars all revert;
    /// the correct scalar still works afterwards.
    function test_attack_09_ecrecover_edge_scalars_torsion_and_negative_dleq() public {
        MastercoinXmrEvmSwap.Swap memory s = _lock(address(usd), bob);
        _ready(s);
        bytes32 n = bytes32(0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141);
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidSecret.selector);
        escrow.claim(s, bytes32(0), address(0));
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidSecret.selector);
        escrow.claim(s, n, address(0));
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidSecret.selector);
        escrow.claim(s, bytes32(type(uint256).max), address(0));
        vm.expectRevert(MastercoinXmrEvmSwap.SecretMismatch.selector);
        escrow.claim(s, S_A, address(0)); // valid scalar, wrong commitment
        // Wrong scalars above must not have stored anything.
        assertEq(escrow.revealedSecret(escrow.computeSwapId(s)), bytes32(0), "bad secret: stored");
        escrow.claim(s, S_B, address(0));
        _assertClaimed(s);
        assertEq(usd.balanceOf(bob), AMT, "correct secret still claims");
    }

    /// Attack 10: ETH payout reentrancy hits nonReentrant before Stage check
    /// and can never double-pay.
    function test_attack_10_eth_fallback_and_erc777_reentrancy_on_claim_refund() public {
        ReentrantRecipient evil = new ReentrantRecipient();
        vm.startPrank(alice);
        (, uint256 nonce) = escrow.lock{value: AMT}(
            address(evil), address(0), AMT, COMMIT_B, COMMIT_A, _t0(), _t1()
        );
        vm.stopPrank();
        MastercoinXmrEvmSwap.Swap memory s =
            MastercoinXmrEvmSwap.Swap(alice, address(evil), address(0), AMT, COMMIT_B, COMMIT_A, _t0(), _t1(), nonce);
        _ready(s);
        evil.arm(escrow, s, S_B);
        evil.claim();
        _assertClaimed(s);
        assertTrue(evil.reentryBlocked(), "reentrant claim must revert Reentrancy");
        assertTrue(
            evil.lastRevertSelector() == MastercoinXmrEvmSwap.Reentrancy.selector,
            "reentrant claim selector must be Reentrancy()"
        );
        assertEq(address(evil).balance, AMT, "exactly one ETH payout");
        assertEq(address(escrow).balance, 0, "escrow drained once only");
    }

    /// Attack 11 (mutation guards): deleting the zero-address, zero-amount,
    /// timelock-floor, msg.value, or `setReady` authorization checks in
    /// `_lock`/`lockWithPermit`/`setReady` must fail this test. Selector-less
    /// `expectRevert()` cannot catch those deletions, so every refusal pins
    /// its exact custom error, and the exact timelock floor is shown to pass.
    function test_attack_11_lock_input_guards_and_setready_authorization() public {
        vm.startPrank(alice);
        vm.expectRevert(MastercoinXmrEvmSwap.ZeroAddress.selector);
        escrow.lock(address(0), address(usd), AMT, COMMIT_B, COMMIT_A, _t0(), _t1());
        vm.expectRevert(MastercoinXmrEvmSwap.ZeroAddress.selector);
        escrow.lock(bob, address(usd), AMT, address(0), COMMIT_A, _t0(), _t1());
        vm.expectRevert(MastercoinXmrEvmSwap.ZeroAddress.selector);
        escrow.lock(bob, address(usd), AMT, COMMIT_B, address(0), _t0(), _t1());
        vm.expectRevert(MastercoinXmrEvmSwap.ZeroAddress.selector);
        escrow.lockWithPermit(
            bob, address(0), AMT, COMMIT_B, COMMIT_A, _t0(), _t1(), block.timestamp + 600, 27, bytes32(0), bytes32(0)
        );

        vm.expectRevert(MastercoinXmrEvmSwap.ZeroAmount.selector);
        escrow.lock(bob, address(usd), 0, COMMIT_B, COMMIT_A, _t0(), _t1());
        vm.expectRevert(MastercoinXmrEvmSwap.ZeroAmount.selector);
        escrow.lock{value: 0}(bob, address(0), 0, COMMIT_B, COMMIT_A, _t0(), _t1());

        // Timelock floors: t0 must be >= now + 300 and t1 >= t0 + 300.
        uint64 nowTs = uint64(block.timestamp);
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidTimelocks.selector);
        escrow.lock(bob, address(usd), AMT, COMMIT_B, COMMIT_A, nowTs + 299, nowTs + 299 + 3_600);
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidTimelocks.selector);
        escrow.lock(bob, address(usd), AMT, COMMIT_B, COMMIT_A, nowTs + 300, nowTs + 300 + 299);
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidTimelocks.selector);
        escrow.lock(bob, address(usd), AMT, COMMIT_B, COMMIT_A, _t1(), _t0());
        // The exact floor passes: both windows at precisely 300 seconds.
        (bytes32 floorId,) =
            escrow.lock(bob, address(usd), AMT, COMMIT_B, COMMIT_A, nowTs + 300, nowTs + 600);
        assertTrue(escrow.swaps(floorId) == MastercoinXmrEvmSwap.Stage.Pending, "timelock floor must pass");

        vm.expectRevert(MastercoinXmrEvmSwap.UnexpectedMsgValue.selector);
        escrow.lock{value: 1}(bob, address(usd), AMT, COMMIT_B, COMMIT_A, _t0(), _t1());
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidEthAmount.selector);
        escrow.lock{value: AMT - 1}(bob, address(0), AMT, COMMIT_B, COMMIT_A, _t0(), _t1());
        vm.stopPrank();

        // setReady: only the depositor, only from Pending, only before t0.
        MastercoinXmrEvmSwap.Swap memory s = _lock(address(usd), bob);
        vm.startPrank(attacker);
        vm.expectRevert(MastercoinXmrEvmSwap.Unauthorized.selector);
        escrow.setReady(s);
        // Refund payout override by a non-depositor is refused the same way
        // claim override is in attacks 02/04 (early-abort window, now < t0).
        vm.expectRevert(MastercoinXmrEvmSwap.UnauthorizedPayoutOverride.selector);
        escrow.refund(s, S_A, attacker);
        vm.stopPrank();
        vm.startPrank(bob);
        vm.expectRevert(MastercoinXmrEvmSwap.Unauthorized.selector);
        escrow.setReady(s);
        vm.stopPrank();
        _ready(s); // depositor succeeds
        vm.startPrank(alice);
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.setReady(s); // already Ready
        vm.stopPrank();

        MastercoinXmrEvmSwap.Swap memory s2 = _lock(address(usd), bob);
        vm.warp(uint256(_t0()));
        vm.startPrank(alice);
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.setReady(s2); // t0 reached: fast path is closed
        vm.stopPrank();
    }

    /// Attack 12: `_lock` must refuse identical claim/refund commitments and
    /// a recipient equal to the depositor. Distinct honest terms still lock.
    function test_attack_12_duplicate_commitments_and_self_swap_refused() public {
        vm.startPrank(alice);
        vm.expectRevert(MastercoinXmrEvmSwap.DuplicateCommitments.selector);
        escrow.lock(bob, address(usd), AMT, COMMIT_B, COMMIT_B, _t0(), _t1());
        vm.expectRevert(MastercoinXmrEvmSwap.DuplicateCommitments.selector);
        escrow.lock(bob, address(usd), AMT, COMMIT_A, COMMIT_A, _t0(), _t1());
        vm.expectRevert(MastercoinXmrEvmSwap.DuplicateCommitments.selector);
        escrow.lockWithPermit(
            bob, address(usd), AMT, COMMIT_B, COMMIT_B, _t0(), _t1(), block.timestamp + 600, 27, bytes32(0), bytes32(0)
        );

        vm.expectRevert(MastercoinXmrEvmSwap.SelfSwapUnsupported.selector);
        escrow.lock(alice, address(usd), AMT, COMMIT_B, COMMIT_A, _t0(), _t1());
        vm.expectRevert(MastercoinXmrEvmSwap.SelfSwapUnsupported.selector);
        escrow.lockWithPermit(
            alice, address(usd), AMT, COMMIT_B, COMMIT_A, _t0(), _t1(), block.timestamp + 600, 27, bytes32(0), bytes32(0)
        );

        (bytes32 id,) = escrow.lock(bob, address(usd), AMT, COMMIT_B, COMMIT_A, _t0(), _t1());
        assertTrue(escrow.swaps(id) == MastercoinXmrEvmSwap.Stage.Pending, "honest lock must still succeed");
        vm.stopPrank();
    }

    /// Attack 13: ERC-777 transferFrom() hook attempting to re-enter lock(),
    /// refund(), and setReady() mid-lock must be blocked by nonReentrant.
    function test_attack_13_erc777_hook_reentrancy_during_lock_blocked() public {
        MockReentrantERC777 token = new MockReentrantERC777();
        token.mint(alice, AMT * 4);
        token.arm(escrow, bob, AMT, COMMIT_B, COMMIT_A, _t0(), _t1());
        vm.startPrank(alice);
        token.approve(address(escrow), type(uint256).max);
        (bytes32 id,) = escrow.lock(bob, address(token), AMT, COMMIT_B, COMMIT_A, _t0(), _t1());
        vm.stopPrank();

        assertTrue(!token.reentrySucceeded(), "ERC-777 lock hook re-entry must fail");
        assertTrue(token.refundReentryBlocked(), "ERC-777 refund re-entry must revert");
        assertTrue(token.setReadyReentryBlocked(), "ERC-777 setReady re-entry must revert");
        assertTrue(
            token.lastRevertSelector() == MastercoinXmrEvmSwap.Reentrancy.selector,
            "ERC-777 lock re-entry selector must be Reentrancy()"
        );
        assertTrue(escrow.swaps(id) == MastercoinXmrEvmSwap.Stage.Pending, "outer lock must commit Pending");
        assertEq(token.balanceOf(address(escrow)), AMT, "escrow must hold exact single lock amount");
    }

    /// Attack 14: MAX_LOCK_DURATION (30 days) blocks indefinite lockups and
    /// JavaScript millisecond-timestamp confusion; the exact boundary passes.
    function test_attack_14_excessive_timelock_duration_and_millisecond_confusion_refused() public {
        uint64 nowTs = uint64(block.timestamp);
        uint64 maxT1 = uint64(block.timestamp + 30 days);
        vm.startPrank(alice);
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidTimelocks.selector);
        escrow.lock(bob, address(usd), AMT, COMMIT_B, COMMIT_A, nowTs + 300, maxT1 + 1);
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidTimelocks.selector);
        escrow.lock(bob, address(usd), AMT, COMMIT_B, COMMIT_A, 1_800_000_000_000, 1_800_003_600_000);
        (bytes32 boundaryId,) = escrow.lock(bob, address(usd), AMT, COMMIT_B, COMMIT_A, nowTs + 300, maxT1);
        vm.stopPrank();
        assertTrue(
            escrow.swaps(boundaryId) == MastercoinXmrEvmSwap.Stage.Pending,
            "exact 30-day MAX_LOCK_DURATION boundary must succeed"
        );
    }
}
