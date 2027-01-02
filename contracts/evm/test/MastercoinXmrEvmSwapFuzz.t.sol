// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {MastercoinXmrEvmSwap} from "../MastercoinXmrEvmSwap.sol";
import {MockERC20, TestBase} from "./Mocks.sol";

/// @notice Zero-dependency Foundry fuzz and stateful conservation suite for
///         `MastercoinXmrEvmSwap` (no forge-std). Bounds keep every window
///         within `[MIN_TIMEOUT_DELTA, 7 days]` (total <= 14 days) so all tests
///         hold on both `main` and stricter max-duration escrow revisions.
contract MastercoinXmrEvmSwapFuzzTest is TestBase {
    MastercoinXmrEvmSwap internal escrow;
    MockERC20 internal usd;

    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);
    address internal attacker = address(0xBAD);

    bytes32 internal constant S_B = bytes32(uint256(1));
    bytes32 internal constant S_A = bytes32(uint256(2));
    address internal constant COMMIT_B = 0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf; // ethAddr(1*G)
    address internal constant COMMIT_A = 0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF; // ethAddr(2*G)
    uint256 internal constant SECP256K1_N =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    uint256 internal constant T_START = 1_000_000;
    uint256 internal constant INITIAL_ERC20 = 1_000_000_000_000_000_000; // 1e18
    uint256 internal constant MAX_AMT = 1_000_000_000_000; // 1e12
    uint256 internal constant MAX_WINDOW = 7 days;
    uint256 internal constant MAX_ETH_AMT = 1 ether;
    uint256 internal constant MAX_ETH_SINGLE = 10 ether;
    uint256 internal constant MAX_SLOTS = 8;

    struct TrackedSwap {
        bool exists;
        bool isEth;
        MastercoinXmrEvmSwap.Swap s;
        bytes32 id;
        MastercoinXmrEvmSwap.Stage stage;
        bytes32 secret;
    }

    struct SimState {
        uint256 seed;
        uint256 nowTs;
        uint256 trackedErc20Locked;
        uint256 trackedEthLocked;
        uint256 aliceErc20;
        uint256 bobErc20;
        uint256 aliceEth;
        uint256 bobEth;
        uint256 count;
        TrackedSwap[8] slots;
    }

    function setUp() public {
        vm.warp(T_START);
        escrow = new MastercoinXmrEvmSwap();
        usd = new MockERC20();
        usd.mint(alice, INITIAL_ERC20);
        vm.deal(alice, 100 ether);
        vm.deal(bob, 10 ether);
        vm.startPrank(alice);
        usd.approve(address(escrow), type(uint256).max);
        vm.stopPrank();
    }

    function _bound(uint256 x, uint256 minVal, uint256 maxVal) internal pure returns (uint256) {
        require(minVal <= maxVal, "bound: min > max");
        if (minVal == maxVal) return minVal;
        uint256 span = maxVal - minVal;
        if (span == type(uint256).max) return x;
        return minVal + (x % (span + 1));
    }

    function _windows(uint32 d0, uint32 d1) internal view returns (uint64 t0, uint64 t1) {
        uint256 minDelta = escrow.MIN_TIMEOUT_DELTA();
        uint256 start = block.timestamp;
        uint256 t0u = start + _bound(uint256(d0), minDelta, MAX_WINDOW);
        uint256 t1u = t0u + _bound(uint256(d1), minDelta, MAX_WINDOW);
        t0 = uint64(t0u);
        t1 = uint64(t1u);
    }

    function _lockErc20(uint256 amt, uint64 t0, uint64 t1)
        internal
        returns (MastercoinXmrEvmSwap.Swap memory s, bytes32 id)
    {
        uint256 expectedNonce = escrow.nextNonce();
        vm.startPrank(alice);
        (bytes32 retId, uint256 nonce) = escrow.lock(bob, address(usd), amt, COMMIT_B, COMMIT_A, t0, t1);
        vm.stopPrank();
        assertEq(nonce, expectedNonce, "erc20 lock: nonce mismatch");
        s = MastercoinXmrEvmSwap.Swap(alice, bob, address(usd), amt, COMMIT_B, COMMIT_A, t0, t1, nonce);
        id = escrow.computeSwapId(s);
        assertEq(retId, id, "erc20 lock: id mismatch");
        assertTrue(escrow.swaps(id) == MastercoinXmrEvmSwap.Stage.Pending, "erc20 lock: not Pending");
        assertEq(escrow.revealedSecret(id), bytes32(0), "erc20 lock: secret must be unset");
    }

    function _lockEth(uint256 amt, uint64 t0, uint64 t1)
        internal
        returns (MastercoinXmrEvmSwap.Swap memory s, bytes32 id)
    {
        uint256 expectedNonce = escrow.nextNonce();
        vm.startPrank(alice);
        (bytes32 retId, uint256 nonce) = escrow.lock{value: amt}(bob, address(0), amt, COMMIT_B, COMMIT_A, t0, t1);
        vm.stopPrank();
        assertEq(nonce, expectedNonce, "eth lock: nonce mismatch");
        s = MastercoinXmrEvmSwap.Swap(alice, bob, address(0), amt, COMMIT_B, COMMIT_A, t0, t1, nonce);
        id = escrow.computeSwapId(s);
        assertEq(retId, id, "eth lock: id mismatch");
        assertTrue(escrow.swaps(id) == MastercoinXmrEvmSwap.Stage.Pending, "eth lock: not Pending");
        assertEq(escrow.revealedSecret(id), bytes32(0), "eth lock: secret must be unset");
    }

    function _setReadyAsAlice(MastercoinXmrEvmSwap.Swap memory s) internal {
        vm.startPrank(alice);
        escrow.setReady(s);
        vm.stopPrank();
    }

    function _assertBadClaimReverts(MastercoinXmrEvmSwap.Swap memory s, bytes32 id, uint256 bad) internal {
        bytes4 expected = (bad == 0 || bad >= SECP256K1_N)
            ? MastercoinXmrEvmSwap.InvalidSecret.selector
            : MastercoinXmrEvmSwap.SecretMismatch.selector;
        vm.expectRevert(expected);
        escrow.claim(s, bytes32(bad), address(0));
        assertTrue(escrow.swaps(id) == MastercoinXmrEvmSwap.Stage.Ready, "bad claim: stage changed");
        assertEq(escrow.revealedSecret(id), bytes32(0), "bad claim: secret leaked");
    }

    function _expectCallFails(bytes memory data, string memory err) internal {
        (bool ok, bytes memory ret) = address(escrow).call(data);
        assertTrue(!ok, err);
        assertTrue(ret.length >= 4, "expected custom error revert, got empty revert");
    }

    function _expectCallFailsAs(address caller, bytes memory data, string memory err) internal {
        vm.startPrank(caller);
        (bool ok, bytes memory ret) = address(escrow).call(data);
        vm.stopPrank();
        assertTrue(!ok, err);
        assertTrue(ret.length >= 4, "expected custom error revert, got empty revert");
    }

    /// 1. ERC-20 lock -> setReady -> claim exact conservation, wrong-secret
    ///    rejection (including 0 and >= secp256k1 N), and tombstone enforcement.
    function testFuzz_erc20_lock_claim_conservation(
        uint96 rawAmt,
        uint32 d0,
        uint32 d1,
        uint256 wrongSecret
    ) public {
        uint256 amt = _bound(uint256(rawAmt), 1, MAX_AMT);
        (uint64 t0, uint64 t1) = _windows(d0, d1);
        uint256 alice0 = usd.balanceOf(alice);
        uint256 bob0 = usd.balanceOf(bob);

        (MastercoinXmrEvmSwap.Swap memory s, bytes32 id) = _lockErc20(amt, t0, t1);
        assertEq(usd.balanceOf(alice), alice0 - amt, "lock: alice delta");
        assertEq(usd.balanceOf(address(escrow)), amt, "lock: escrow delta");
        assertEq(usd.balanceOf(bob), bob0, "lock: bob unchanged");

        _setReadyAsAlice(s);
        assertTrue(escrow.swaps(id) == MastercoinXmrEvmSwap.Stage.Ready, "ready: stage");
        assertEq(escrow.revealedSecret(id), bytes32(0), "ready: secret unset");

        // Edge scalars and fuzzed wrong scalar must all revert without state change.
        _assertBadClaimReverts(s, id, 0);
        _assertBadClaimReverts(s, id, SECP256K1_N);
        _assertBadClaimReverts(s, id, type(uint256).max);
        uint256 fuzzedBad = wrongSecret == uint256(S_B) ? uint256(S_A) : wrongSecret;
        _assertBadClaimReverts(s, id, fuzzedBad);
        assertEq(usd.balanceOf(address(escrow)), amt, "bad claim: escrow unchanged");

        // Permissionless relay with `to == address(0)` pays Bob exactly `amt`.
        vm.startPrank(attacker);
        escrow.claim(s, S_B, address(0));
        vm.stopPrank();
        assertTrue(escrow.swaps(id) == MastercoinXmrEvmSwap.Stage.Claimed, "claim: stage");
        assertEq(escrow.revealedSecret(id), S_B, "claim: revealedSecret != S_B");
        assertEq(usd.balanceOf(alice), alice0 - amt, "claim: alice balance");
        assertEq(usd.balanceOf(bob), bob0 + amt, "claim: bob balance");
        assertEq(usd.balanceOf(address(escrow)), 0, "claim: escrow drained");
        assertEq(
            usd.balanceOf(alice) + usd.balanceOf(bob) + usd.balanceOf(address(escrow)),
            alice0 + bob0,
            "claim: total ERC-20 conservation"
        );

        // Second claim and subsequent refund (before and after t1) must revert.
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.claim(s, S_B, address(0));
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.refund(s, S_A, address(0));
        vm.warp(uint256(t1));
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.refund(s, S_A, address(0));
        assertTrue(escrow.swaps(id) == MastercoinXmrEvmSwap.Stage.Claimed, "tombstone: stage");
        assertEq(escrow.revealedSecret(id), S_B, "tombstone: secret intact");
    }

    /// 2. Exact dual-timelock boundaries in `MastercoinXmrEvmSwap`:
    ///    - `Pending && now < t0`: claim reverts, early-abort refund succeeds.
    ///    - `Ready && now < t1`: refund reverts (fast path closed early-abort).
    ///    - `Pending && t0 <= now < t1`: setReady and refund revert, claim succeeds.
    ///    - `(Pending || Ready) && now >= t1`: claim reverts, refund succeeds.
    function testFuzz_erc20_refund_after_t0_and_t1_boundaries(
        uint96 rawAmt,
        uint32 d0,
        uint32 d1,
        uint32 warpOffset
    ) public {
        uint256 amt = _bound(uint256(rawAmt), 1, MAX_AMT);
        (uint64 t0, uint64 t1) = _windows(d0, d1);
        uint256 alice0 = usd.balanceOf(alice);
        uint256 bob0 = usd.balanceOf(bob);

        MastercoinXmrEvmSwap.Swap[4] memory sw;
        (sw[0],) = _lockErc20(amt, t0, t1); // non-ready early-abort at t0 - 1
        (sw[1],) = _lockErc20(amt, t0, t1); // non-ready post-expiry refund at t1
        (sw[2],) = _lockErc20(amt, t0, t1); // setReady, post-expiry refund at t1 + warpOffset
        (sw[3],) = _lockErc20(amt, t0, t1); // non-ready claim at t1 - 1
        _setReadyAsAlice(sw[2]);
        assertEq(usd.balanceOf(address(escrow)), amt * 4, "boundary: 4 locked");

        _verifyPreT0Refunds(sw, t0, alice0, amt);
        _verifyClaimWindowEdges(sw, t0, t1, bob0, amt);
        _verifyPostT1Refunds(sw, t1, warpOffset, alice0, amt);

        assertEq(usd.balanceOf(alice), alice0 - amt, "boundary: final alice");
        assertEq(usd.balanceOf(bob), bob0 + amt, "boundary: final bob");
        assertEq(usd.balanceOf(address(escrow)), 0, "boundary: final escrow");
        assertEq(
            usd.balanceOf(alice) + usd.balanceOf(bob) + usd.balanceOf(address(escrow)),
            alice0 + bob0,
            "boundary: total conservation"
        );
    }

    function _verifyPreT0Refunds(
        MastercoinXmrEvmSwap.Swap[4] memory sw,
        uint64 t0,
        uint256 alice0,
        uint256 amt
    ) internal {
        // At T_START (< t0): Pending cannot claim; Ready cannot early-abort refund.
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.claim(sw[0], S_B, address(0));
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.refund(sw[2], S_A, address(0));

        vm.warp(uint256(t0) - 1);
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.claim(sw[0], S_B, address(0));
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.refund(sw[2], S_A, address(0));

        // Early abort on Pending at t0 - 1 succeeds and reveals S_A.
        escrow.refund(sw[0], S_A, address(0));
        bytes32 id0 = escrow.computeSwapId(sw[0]);
        assertTrue(escrow.swaps(id0) == MastercoinXmrEvmSwap.Stage.Refunded, "early refund: stage");
        assertEq(escrow.revealedSecret(id0), S_A, "early refund: secret != S_A");
        assertEq(usd.balanceOf(alice), alice0 - amt * 3, "early refund: alice balance");
        assertEq(usd.balanceOf(address(escrow)), amt * 3, "early refund: escrow balance");
    }

    function _verifyClaimWindowEdges(
        MastercoinXmrEvmSwap.Swap[4] memory sw,
        uint64 t0,
        uint64 t1,
        uint256 bob0,
        uint256 amt
    ) internal {
        vm.warp(uint256(t0));
        vm.startPrank(alice);
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.setReady(sw[1]);
        vm.stopPrank();
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.refund(sw[0], S_A, address(0));
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.claim(sw[0], S_B, address(0));
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.refund(sw[1], S_A, address(0));
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.refund(sw[2], S_A, address(0));

        vm.warp(uint256(t1) - 1);
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.refund(sw[1], S_A, address(0));
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.refund(sw[2], S_A, address(0));

        // Claim at t1 - 1 (last valid second of [t0, t1)) succeeds.
        escrow.claim(sw[3], S_B, address(0));
        bytes32 id3 = escrow.computeSwapId(sw[3]);
        assertTrue(escrow.swaps(id3) == MastercoinXmrEvmSwap.Stage.Claimed, "t1-1 claim: stage");
        assertEq(escrow.revealedSecret(id3), S_B, "t1-1 claim: secret != S_B");
        assertEq(usd.balanceOf(bob), bob0 + amt, "t1-1 claim: bob balance");
        assertEq(usd.balanceOf(address(escrow)), amt * 2, "t1-1 claim: escrow balance");
    }

    function _verifyPostT1Refunds(
        MastercoinXmrEvmSwap.Swap[4] memory sw,
        uint64 t1,
        uint32 warpOffset,
        uint256 alice0,
        uint256 amt
    ) internal {
        // Exact t1: claim is closed for both Pending and Ready; Pending refunds cleanly.
        vm.warp(uint256(t1));
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.claim(sw[1], S_B, address(0));
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.claim(sw[2], S_B, address(0));

        escrow.refund(sw[1], S_A, address(0));
        bytes32 id1 = escrow.computeSwapId(sw[1]);
        assertTrue(escrow.swaps(id1) == MastercoinXmrEvmSwap.Stage.Refunded, "t1 refund: stage");
        assertEq(escrow.revealedSecret(id1), S_A, "t1 refund: secret != S_A");
        assertEq(usd.balanceOf(alice), alice0 - amt * 2, "t1 refund: alice balance");
        assertEq(usd.balanceOf(address(escrow)), amt, "t1 refund: escrow balance");

        // Ready swap at t1 + warpOffset: claim reverts, wrong secret reverts, refund succeeds.
        uint256 postT1 = uint256(t1) + _bound(uint256(warpOffset), 0, 30 days);
        vm.warp(postT1);
        bytes32 id2 = escrow.computeSwapId(sw[2]);
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.claim(sw[2], S_B, address(0));
        vm.expectRevert(MastercoinXmrEvmSwap.SecretMismatch.selector);
        escrow.refund(sw[2], S_B, address(0));
        assertTrue(escrow.swaps(id2) == MastercoinXmrEvmSwap.Stage.Ready, "bad refund: stage changed");
        assertEq(escrow.revealedSecret(id2), bytes32(0), "bad refund: secret leaked");

        escrow.refund(sw[2], S_A, address(0));
        assertTrue(escrow.swaps(id2) == MastercoinXmrEvmSwap.Stage.Refunded, "post-t1 refund: stage");
        assertEq(escrow.revealedSecret(id2), S_A, "post-t1 refund: secret != S_A");
        assertEq(usd.balanceOf(alice), alice0 - amt, "post-t1 refund: alice balance");
        assertEq(usd.balanceOf(address(escrow)), 0, "post-t1 refund: escrow balance");

        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.refund(sw[2], S_A, address(0));
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.claim(sw[2], S_B, address(0));
        assertTrue(escrow.swaps(id2) == MastercoinXmrEvmSwap.Stage.Refunded, "post-t1 tombstone: stage");
        assertEq(escrow.revealedSecret(id2), S_A, "post-t1 tombstone: secret intact");
    }

    /// 3. Native ETH (`address(0)`) exact wei conservation on lock, mismatched
    ///    `msg.value` (+/-1 wei), claim, and post-expiry refund.
    function testFuzz_eth_native_lock_claim_refund_conservation(
        uint96 rawAmt,
        uint32 d0,
        uint32 d1,
        bool doClaim
    ) public {
        uint256 amt = _bound(uint256(rawAmt), 1, MAX_ETH_SINGLE);
        (uint64 t0, uint64 t1) = _windows(d0, d1);
        uint256 alice0 = alice.balance;
        uint256 bob0 = bob.balance;

        // Off-by-one msg.value must always revert cleanly (amt >= 1 so amt - 1 cannot underflow).
        vm.startPrank(alice);
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidEthAmount.selector);
        escrow.lock{value: amt - 1}(bob, address(0), amt, COMMIT_B, COMMIT_A, t0, t1);
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidEthAmount.selector);
        escrow.lock{value: amt + 1}(bob, address(0), amt, COMMIT_B, COMMIT_A, t0, t1);
        vm.stopPrank();
        assertEq(address(escrow).balance, 0, "eth mismatch: escrow must remain 0");
        assertEq(alice.balance, alice0, "eth mismatch: alice unchanged");

        (MastercoinXmrEvmSwap.Swap memory s, bytes32 id) = _lockEth(amt, t0, t1);
        assertEq(alice.balance, alice0 - amt, "eth lock: alice wei");
        assertEq(bob.balance, bob0, "eth lock: bob wei");
        assertEq(address(escrow).balance, amt, "eth lock: escrow wei");

        if (doClaim) {
            _setReadyAsAlice(s);
            escrow.claim(s, S_B, address(0));
            assertTrue(escrow.swaps(id) == MastercoinXmrEvmSwap.Stage.Claimed, "eth claim: stage");
            assertEq(escrow.revealedSecret(id), S_B, "eth claim: secret != S_B");
            assertEq(alice.balance, alice0 - amt, "eth claim: alice wei");
            assertEq(bob.balance, bob0 + amt, "eth claim: bob wei");
        } else {
            vm.warp(uint256(t1));
            escrow.refund(s, S_A, address(0));
            assertTrue(escrow.swaps(id) == MastercoinXmrEvmSwap.Stage.Refunded, "eth refund: stage");
            assertEq(escrow.revealedSecret(id), S_A, "eth refund: secret != S_A");
            assertEq(alice.balance, alice0, "eth refund: alice wei");
            assertEq(bob.balance, bob0, "eth refund: bob wei");
        }
        assertEq(address(escrow).balance, 0, "eth settled: escrow drained");
        assertEq(alice.balance + bob.balance + address(escrow).balance, alice0 + bob0, "eth conservation");
    }

    /// 4. Any non-zero fee-on-transfer skim (`(amt * bps) / 10_000 > 0`) must
    ///    revert atomically with `FeeOnTransferUnsupported(amt, amt - fee)`.
    function testFuzz_fee_on_transfer_always_rejected(uint96 rawAmt, uint16 rawBps) public {
        uint256 bps = _bound(uint256(rawBps), 1, 5_000);
        uint256 minAmt = (10_000 + bps - 1) / bps;
        uint256 amt = _bound(uint256(rawAmt), minAmt, MAX_AMT);
        uint256 fee = (amt * bps) / 10_000;
        assertTrue(fee > 0, "fee must be positive");

        uint64 t0 = uint64(T_START + 2_700);
        uint64 t1 = t0 + 3_600;
        uint256 alice0 = usd.balanceOf(alice);
        uint256 nonce0 = escrow.nextNonce();

        usd.setFeeBps(bps);
        vm.startPrank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(MastercoinXmrEvmSwap.FeeOnTransferUnsupported.selector, amt, amt - fee)
        );
        escrow.lock(bob, address(usd), amt, COMMIT_B, COMMIT_A, t0, t1);
        vm.stopPrank();
        usd.setFeeBps(0);

        assertEq(usd.balanceOf(alice), alice0, "fee lock: alice rolled back");
        assertEq(usd.balanceOf(address(escrow)), 0, "fee lock: escrow untouched");
        assertEq(escrow.nextNonce(), nonce0, "fee lock: nonce unchanged");
    }

    /// 5. Domain separation binds `block.chainid`: a swap locked on the
    ///    original chain cannot be readied, claimed, or refunded on any other
    ///    non-zero chain ID, and still settles once the original chain resumes.
    function testFuzz_cross_chain_replay_always_rejected(uint64 altChainId) public {
        uint256 origChainId = block.chainid;
        uint256 alt = uint256(altChainId);
        if (alt == 0 || alt == origChainId) {
            alt = origChainId == 1 ? 2 : 1;
        }

        uint64 t0 = uint64(T_START + 2_700);
        uint64 t1 = t0 + 3_600;
        uint256 amt = 1_000_000_000;
        uint256 alice0 = usd.balanceOf(alice);
        uint256 bob0 = usd.balanceOf(bob);

        (MastercoinXmrEvmSwap.Swap memory sClaim, bytes32 idClaim) = _lockErc20(amt, t0, t1);
        (MastercoinXmrEvmSwap.Swap memory sRefund, bytes32 idRefund) = _lockErc20(amt, t0, t1);

        // On `alt`, both Pending swaps hash to Invalid and reject every action.
        _assertRejectedOnAltChain(sClaim, alt, origChainId);
        _setReadyAsAlice(sClaim);
        _assertRejectedOnAltChain(sClaim, alt, origChainId);

        // Original chain still claims sClaim cleanly.
        escrow.claim(sClaim, S_B, address(0));
        assertTrue(escrow.swaps(idClaim) == MastercoinXmrEvmSwap.Stage.Claimed, "orig claim: stage");
        assertEq(escrow.revealedSecret(idClaim), S_B, "orig claim: secret != S_B");

        // Post-expiry on `alt`: sRefund still rejects claim and refund.
        vm.warp(uint256(t1));
        _assertRejectedOnAltChain(sRefund, alt, origChainId);

        // Original chain still refunds sRefund cleanly.
        escrow.refund(sRefund, S_A, address(0));
        assertTrue(escrow.swaps(idRefund) == MastercoinXmrEvmSwap.Stage.Refunded, "orig refund: stage");
        assertEq(escrow.revealedSecret(idRefund), S_A, "orig refund: secret != S_A");

        assertEq(usd.balanceOf(alice), alice0 - amt, "chain replay: alice balance");
        assertEq(usd.balanceOf(bob), bob0 + amt, "chain replay: bob balance");
        assertEq(usd.balanceOf(address(escrow)), 0, "chain replay: escrow drained");
    }

    function _assertRejectedOnAltChain(
        MastercoinXmrEvmSwap.Swap memory s,
        uint256 altChainId,
        uint256 origChainId
    ) internal {
        vm.chainId(altChainId);
        assertTrue(
            escrow.swaps(escrow.computeSwapId(s)) == MastercoinXmrEvmSwap.Stage.Invalid,
            "alt chain: swap must hash to Invalid"
        );
        vm.startPrank(alice);
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.setReady(s);
        vm.stopPrank();
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.claim(s, S_B, address(0));
        vm.expectRevert(MastercoinXmrEvmSwap.InvalidStage.selector);
        escrow.refund(s, S_A, address(0));
        vm.chainId(origChainId);
    }

    /// 6. Stateful randomized interleaving of up to 8 concurrent ERC-20 + ETH
    ///    swaps with adversarial calls and strict post-step conservation checks.
    function testFuzz_stateful_multi_swap_conservation(uint256 seed, uint8[32] calldata actions) external {
        SimState memory st;
        st.seed = seed;
        st.nowTs = block.timestamp;
        st.aliceErc20 = usd.balanceOf(alice);
        st.bobErc20 = usd.balanceOf(bob);
        st.aliceEth = alice.balance;
        st.bobEth = bob.balance;

        for (uint256 i = 0; i < actions.length; i++) {
            uint8 op = actions[i] % 7;
            if (op == 0) {
                _stepLock(st);
            } else if (op == 1) {
                _stepSetReady(st);
            } else if (op == 2) {
                _stepClaim(st);
            } else if (op == 3) {
                _stepRefund(st);
            } else if (op == 4) {
                _stepWarp(st);
            } else if (op == 5) {
                _stepAdversarialWrongSecret(st);
            } else {
                _stepAdversarialReplay(st);
            }
            _assertInvariants(st);
        }
    }

    function _nextRand(SimState memory st) internal pure returns (uint256 r) {
        r = uint256(keccak256(abi.encode(st.seed)));
        st.seed = r;
    }

    function _badSecret(uint256 r, bool forClaim) internal pure returns (bytes32) {
        uint256 pick = r % 4;
        if (pick == 0) return bytes32(0);
        if (pick == 1) return bytes32(SECP256K1_N);
        if (pick == 2) return bytes32(type(uint256).max);
        return forClaim ? S_A : S_B;
    }

    function _stepLock(SimState memory st) internal {
        if (st.count >= MAX_SLOTS) {
            _stepAdversarialReplay(st);
            return;
        }
        uint256 r1 = _nextRand(st);
        bool isEth = (r1 & 1) == 1;
        uint256 amt = isEth ? _bound(r1 >> 1, 1, MAX_ETH_AMT) : _bound(r1 >> 1, 1, MAX_AMT);
        uint256 minDelta = escrow.MIN_TIMEOUT_DELTA();
        uint64 t0 = uint64(st.nowTs + _bound(_nextRand(st), minDelta, MAX_WINDOW));
        uint64 t1 = uint64(uint256(t0) + _bound(_nextRand(st), minDelta, MAX_WINDOW));

        MastercoinXmrEvmSwap.Swap memory s;
        bytes32 id;
        if (isEth) {
            (s, id) = _lockEth(amt, t0, t1);
            st.trackedEthLocked += amt;
            st.aliceEth -= amt;
        } else {
            (s, id) = _lockErc20(amt, t0, t1);
            st.trackedErc20Locked += amt;
            st.aliceErc20 -= amt;
        }

        TrackedSwap memory slot = st.slots[st.count];
        slot.exists = true;
        slot.isEth = isEth;
        slot.s = s;
        slot.id = id;
        slot.stage = MastercoinXmrEvmSwap.Stage.Pending;
        slot.secret = bytes32(0);
        st.count++;
    }

    function _stepSetReady(SimState memory st) internal {
        if (st.count == 0) {
            _stepLock(st);
            return;
        }
        TrackedSwap memory slot = st.slots[_nextRand(st) % st.count];
        bytes memory data = abi.encodeCall(MastercoinXmrEvmSwap.setReady, (slot.s));
        if (slot.stage == MastercoinXmrEvmSwap.Stage.Pending && st.nowTs < slot.s.t0) {
            _expectCallFailsAs(attacker, data, "unauthorized setReady must fail");
            _setReadyAsAlice(slot.s);
            slot.stage = MastercoinXmrEvmSwap.Stage.Ready;
        } else {
            _expectCallFailsAs(alice, data, "invalid setReady must fail");
        }
    }

    function _stepClaim(SimState memory st) internal {
        if (st.count == 0) {
            _stepLock(st);
            return;
        }
        uint256 r = _nextRand(st);
        TrackedSwap memory slot = st.slots[r % st.count];
        bool canClaim = (slot.stage == MastercoinXmrEvmSwap.Stage.Ready && st.nowTs < slot.s.t1)
            || (
                slot.stage == MastercoinXmrEvmSwap.Stage.Pending && st.nowTs >= slot.s.t0
                    && st.nowTs < slot.s.t1
            );
        if (canClaim) {
            bytes32 bad = _badSecret(r >> 8, true);
            _expectCallFails(
                abi.encodeCall(MastercoinXmrEvmSwap.claim, (slot.s, bad, address(0))),
                "wrong-secret claim must fail"
            );
            _expectCallFailsAs(
                attacker,
                abi.encodeCall(MastercoinXmrEvmSwap.claim, (slot.s, S_B, attacker)),
                "unauthorized claim override must fail"
            );
            address caller = (r & 1) == 0 ? bob : attacker;
            vm.startPrank(caller);
            escrow.claim(slot.s, S_B, address(0));
            vm.stopPrank();
            slot.stage = MastercoinXmrEvmSwap.Stage.Claimed;
            slot.secret = S_B;
            if (slot.isEth) {
                st.trackedEthLocked -= slot.s.amount;
                st.bobEth += slot.s.amount;
            } else {
                st.trackedErc20Locked -= slot.s.amount;
                st.bobErc20 += slot.s.amount;
            }
        } else {
            _expectCallFails(
                abi.encodeCall(MastercoinXmrEvmSwap.claim, (slot.s, S_B, address(0))),
                "disallowed claim must fail"
            );
        }
    }

    function _stepRefund(SimState memory st) internal {
        if (st.count == 0) {
            _stepLock(st);
            return;
        }
        uint256 r = _nextRand(st);
        TrackedSwap memory slot = st.slots[r % st.count];
        bool canRefund = (slot.stage == MastercoinXmrEvmSwap.Stage.Pending && st.nowTs < slot.s.t0)
            || (
                (slot.stage == MastercoinXmrEvmSwap.Stage.Pending || slot.stage == MastercoinXmrEvmSwap.Stage.Ready)
                    && st.nowTs >= slot.s.t1
            );
        if (canRefund) {
            bytes32 bad = _badSecret(r >> 8, false);
            _expectCallFails(
                abi.encodeCall(MastercoinXmrEvmSwap.refund, (slot.s, bad, address(0))),
                "wrong-secret refund must fail"
            );
            _expectCallFailsAs(
                attacker,
                abi.encodeCall(MastercoinXmrEvmSwap.refund, (slot.s, S_A, attacker)),
                "unauthorized refund override must fail"
            );
            address caller = (r & 1) == 0 ? alice : attacker;
            vm.startPrank(caller);
            escrow.refund(slot.s, S_A, address(0));
            vm.stopPrank();
            slot.stage = MastercoinXmrEvmSwap.Stage.Refunded;
            slot.secret = S_A;
            if (slot.isEth) {
                st.trackedEthLocked -= slot.s.amount;
                st.aliceEth += slot.s.amount;
            } else {
                st.trackedErc20Locked -= slot.s.amount;
                st.aliceErc20 += slot.s.amount;
            }
        } else {
            _expectCallFails(
                abi.encodeCall(MastercoinXmrEvmSwap.refund, (slot.s, S_A, address(0))),
                "disallowed refund must fail"
            );
        }
    }

    function _stepWarp(SimState memory st) internal {
        uint256 r = _nextRand(st);
        uint256 nextTs = st.nowTs + _bound(r, 1, 2 days);
        if (st.count > 0 && (r & 1) == 0) {
            TrackedSwap memory slot = st.slots[(r >> 8) % st.count];
            uint256 pick = (r >> 16) % 4;
            uint256 candidate;
            if (pick == 0) {
                candidate = uint256(slot.s.t0) - 1;
            } else if (pick == 1) {
                candidate = uint256(slot.s.t0);
            } else if (pick == 2) {
                candidate = uint256(slot.s.t1) - 1;
            } else {
                candidate = uint256(slot.s.t1);
            }
            if (candidate > st.nowTs) {
                nextTs = candidate;
            }
        }
        st.nowTs = nextTs;
        vm.warp(nextTs);
    }

    function _stepAdversarialWrongSecret(SimState memory st) internal {
        if (st.count == 0) {
            _stepLock(st);
            return;
        }
        uint256 r = _nextRand(st);
        TrackedSwap memory slot = st.slots[r % st.count];
        _expectCallFails(
            abi.encodeCall(MastercoinXmrEvmSwap.claim, (slot.s, _badSecret(r >> 8, true), address(0))),
            "adv wrong-secret claim must fail"
        );
        _expectCallFails(
            abi.encodeCall(MastercoinXmrEvmSwap.refund, (slot.s, _badSecret(r >> 16, false), address(0))),
            "adv wrong-secret refund must fail"
        );
    }

    function _stepAdversarialReplay(SimState memory st) internal {
        if (st.count == 0) {
            _stepLock(st);
            return;
        }
        TrackedSwap memory slot = st.slots[_nextRand(st) % st.count];
        _expectCallFailsAs(
            attacker,
            abi.encodeCall(MastercoinXmrEvmSwap.setReady, (slot.s)),
            "adv attacker setReady must fail"
        );
        _expectCallFailsAs(
            attacker,
            abi.encodeCall(MastercoinXmrEvmSwap.claim, (slot.s, S_B, attacker)),
            "adv attacker claim override must fail"
        );
        _expectCallFailsAs(
            attacker,
            abi.encodeCall(MastercoinXmrEvmSwap.refund, (slot.s, S_A, attacker)),
            "adv attacker refund override must fail"
        );
        if (
            slot.stage == MastercoinXmrEvmSwap.Stage.Claimed
                || slot.stage == MastercoinXmrEvmSwap.Stage.Refunded
        ) {
            _expectCallFails(
                abi.encodeCall(MastercoinXmrEvmSwap.claim, (slot.s, S_B, address(0))),
                "adv terminal double claim must fail"
            );
            _expectCallFails(
                abi.encodeCall(MastercoinXmrEvmSwap.refund, (slot.s, S_A, address(0))),
                "adv terminal double refund must fail"
            );
        }
    }

    function _assertInvariants(SimState memory st) internal view {
        assertEq(block.timestamp, st.nowTs, "inv: clock desync");
        assertEq(usd.balanceOf(address(escrow)), st.trackedErc20Locked, "inv: escrow ERC-20 mismatch");
        assertEq(address(escrow).balance, st.trackedEthLocked, "inv: escrow ETH mismatch");
        assertEq(usd.balanceOf(alice), st.aliceErc20, "inv: alice ERC-20 mismatch");
        assertEq(usd.balanceOf(bob), st.bobErc20, "inv: bob ERC-20 mismatch");
        assertEq(alice.balance, st.aliceEth, "inv: alice ETH mismatch");
        assertEq(bob.balance, st.bobEth, "inv: bob ETH mismatch");

        uint256 liveErc20 = 0;
        uint256 liveEth = 0;
        for (uint256 i = 0; i < st.count; i++) {
            TrackedSwap memory slot = st.slots[i];
            assertTrue(slot.exists, "inv: tracked slot missing");
            MastercoinXmrEvmSwap.Stage actualStage = escrow.swaps(slot.id);
            bytes32 actualSecret = escrow.revealedSecret(slot.id);
            assertTrue(actualStage == slot.stage, "inv: stage diverged");
            if (
                slot.stage == MastercoinXmrEvmSwap.Stage.Pending
                    || slot.stage == MastercoinXmrEvmSwap.Stage.Ready
            ) {
                assertEq(actualSecret, bytes32(0), "inv: live swap leaked secret");
                if (slot.isEth) {
                    liveEth += slot.s.amount;
                } else {
                    liveErc20 += slot.s.amount;
                }
            } else {
                assertEq(actualSecret, slot.secret, "inv: terminal secret changed");
                if (slot.stage == MastercoinXmrEvmSwap.Stage.Claimed) {
                    assertEq(actualSecret, S_B, "inv: claimed secret != S_B");
                } else {
                    assertTrue(slot.stage == MastercoinXmrEvmSwap.Stage.Refunded, "inv: unexpected stage");
                    assertEq(actualSecret, S_A, "inv: refunded secret != S_A");
                }
            }
        }
        assertEq(liveErc20, st.trackedErc20Locked, "inv: live ERC-20 sum mismatch");
        assertEq(liveEth, st.trackedEthLocked, "inv: live ETH sum mismatch");
    }
}
