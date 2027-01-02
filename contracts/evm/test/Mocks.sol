// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {MastercoinXmrEvmSwap} from "../MastercoinXmrEvmSwap.sol";

/// @dev Minimal Foundry cheatcode surface, declared locally so the suite has
///      zero external dependencies (no forge-std checkout required).
interface Vm {
    function warp(uint256 ts) external;
    function chainId(uint256 id) external;
    function deal(address who, uint256 amount) external;
    function startPrank(address who) external;
    function stopPrank() external;
    function expectRevert() external;
    function expectRevert(bytes4 revertData) external;
    function expectRevert(bytes calldata revertData) external;
}

/// @dev Tiny assertion base replacing forge-std/Test.
abstract contract TestBase {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function assertEq(uint256 a, uint256 b, string memory m) internal pure {
        require(a == b, m);
    }
    function assertEq(address a, address b, string memory m) internal pure {
        require(a == b, m);
    }
    function assertEq(bytes32 a, bytes32 b, string memory m) internal pure {
        require(a == b, m);
    }
    function assertTrue(bool c, string memory m) internal pure {
        require(c, m);
    }
}

/// @dev Standard bool-returning ERC-20 (USDC/DAI-shaped), with optional
///      fee-on-transfer, blacklist, false-return and permit-grief switches.
contract MockERC20 {
    string public name = "MockUSD";
    uint8 public decimals = 6;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => bool) public blacklisted;
    uint256 public feeBps; // fee-on-transfer when > 0 (attack 07)
    bool public returnFalse; // attack 01(b)
    bool public permitReverts; // attack 04(b): consumed permit nonce

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }
    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }
    function setFeeBps(uint256 bps) external {
        feeBps = bps;
    }
    function setReturnFalse(bool v) external {
        returnFalse = v;
    }
    function setPermitReverts(bool v) external {
        permitReverts = v;
    }
    function setBlacklisted(address who, bool v) external {
        blacklisted[who] = v;
    }
    function isBlackListed(address who) external view returns (bool) {
        return blacklisted[who];
    }
    function permit(address owner, address spender, uint256 value, uint256, uint8, bytes32, bytes32) external {
        require(!permitReverts, "permit: nonce consumed");
        allowance[owner][spender] = value;
    }
    function transfer(address to, uint256 amount) external returns (bool) {
        return _move(msg.sender, to, amount);
    }
    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 a = allowance[from][msg.sender];
        require(a >= amount, "allowance");
        allowance[from][msg.sender] = a - amount;
        return _move(from, to, amount);
    }
    function _move(address from, address to, uint256 amount) private returns (bool) {
        if (returnFalse) return false;
        require(!blacklisted[from] && !blacklisted[to], "blacklisted");
        require(balanceOf[from] >= amount, "balance");
        balanceOf[from] -= amount;
        balanceOf[to] += amount - (amount * feeBps) / 10_000; // fee burned
        return true;
    }
}

/// @dev Legacy USDT-shaped token: transfer/transferFrom return NOTHING.
contract MockNoReturnUSDT {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }
    function approve(address spender, uint256 amount) external {
        allowance[msg.sender][spender] = amount;
    }
    function transfer(address to, uint256 amount) external {
        require(balanceOf[msg.sender] >= amount, "balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
    }
    function transferFrom(address from, address to, uint256 amount) external {
        require(allowance[from][msg.sender] >= amount, "allowance");
        allowance[from][msg.sender] -= amount;
        require(balanceOf[from] >= amount, "balance");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
    }
}

/// @dev Attack 10: recipient whose receive() hook re-enters the escrow.
contract ReentrantRecipient {
    MastercoinXmrEvmSwap public escrow;
    MastercoinXmrEvmSwap.Swap internal _s;
    bytes32 internal _secret;
    bool public reentryBlocked;
    bytes4 public lastRevertSelector;

    function arm(MastercoinXmrEvmSwap e, MastercoinXmrEvmSwap.Swap calldata s, bytes32 secret) external {
        escrow = e;
        _s = s;
        _secret = secret;
    }

    function claim() external {
        escrow.claim(_s, _secret, address(0));
    }

    receive() external payable {
        try escrow.claim(_s, _secret, address(0)) {
            reentryBlocked = false;
        } catch (bytes memory reason) {
            reentryBlocked = true; // expected: nonReentrant -> Reentrancy()
            if (reason.length >= 4) {
                bytes4 sel;
                assembly {
                    sel := mload(add(reason, 32))
                }
                lastRevertSelector = sel;
            }
        }
        try escrow.refund(_s, _secret, address(0)) {} catch {}
        try escrow.setReady(_s) {} catch {}
    }
}

/// @dev Attack 13: ERC-777-style token whose transferFrom() hook attempts to
///      re-enter escrow.lock(), escrow.refund(), and escrow.setReady() mid-lock.
contract MockReentrantERC777 {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    MastercoinXmrEvmSwap public escrow;
    address public attackRecipient;
    address public claimCommit;
    address public refundCommit;
    uint64 public t0;
    uint64 public t1;
    uint256 public attackAmount;
    bool public armed;
    bool public reentrySucceeded;
    bool public refundReentryBlocked;
    bool public setReadyReentryBlocked;
    bytes4 public lastRevertSelector;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function arm(
        MastercoinXmrEvmSwap e,
        address recipient,
        uint256 amount,
        address claimC,
        address refundC,
        uint64 lockT0,
        uint64 lockT1
    ) external {
        escrow = e;
        attackRecipient = recipient;
        attackAmount = amount;
        claimCommit = claimC;
        refundCommit = refundC;
        t0 = lockT0;
        t1 = lockT1;
        armed = true;
        reentrySucceeded = false;
        refundReentryBlocked = false;
        setReadyReentryBlocked = false;
        lastRevertSelector = bytes4(0);
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 a = allowance[from][msg.sender];
        require(a >= amount, "allowance");
        allowance[from][msg.sender] = a - amount;
        require(balanceOf[from] >= amount, "balance");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;

        if (armed) {
            armed = false;
            try escrow.lock(attackRecipient, address(this), attackAmount, claimCommit, refundCommit, t0, t1) {
                reentrySucceeded = true;
            } catch (bytes memory reason) {
                if (reason.length >= 4) {
                    bytes4 sel;
                    assembly {
                        sel := mload(add(reason, 32))
                    }
                    lastRevertSelector = sel;
                }
            }
            MastercoinXmrEvmSwap.Swap memory dummy = MastercoinXmrEvmSwap.Swap(
                from, attackRecipient, address(this), attackAmount, claimCommit, refundCommit, t0, t1, 0
            );
            try escrow.refund(dummy, bytes32(uint256(2)), address(0)) {
                reentrySucceeded = true;
            } catch {
                refundReentryBlocked = true;
            }
            try escrow.setReady(dummy) {
                reentrySucceeded = true;
            } catch {
                setReadyReentryBlocked = true;
            }
        }
        return true;
    }
}
