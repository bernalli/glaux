// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {Expect} from "../../lib/Expect.sol";

/// @notice Programmable call target: answers every call with a configured output or revert and records the last
/// calldata. Non-payable, so a leg or a call that carried value would fail and show up.
contract FixtureAnyResponder {
    bool private _reverts;
    bytes private _output;
    bytes private _lastInput;
    uint256 private _calls;

    function responderSet(bool reverts, bytes calldata output) external {
        _reverts = reverts;
        _output = output;
    }

    function responderLastInput() external view returns (bytes memory) {
        return _lastInput;
    }

    function responderCalls() external view returns (uint256) {
        return _calls;
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        _lastInput = input;
        ++_calls;
        bytes memory out = _output;
        if (_reverts) {
            assembly ("memory-safe") {
                revert(add(out, 32), mload(out))
            }
        }
        return out;
    }
}

/// @notice Minimal account stand-in: DELEGATECALLs every call to a module with the same calldata and value 0, and
/// returns or reverts with the module's data unchanged, as the account's module path does.
contract FixtureAnyDelegateProxy {
    address private immutable MODULE_IMPL;

    constructor(address moduleImpl) {
        MODULE_IMPL = moduleImpl;
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        (bool ok, bytes memory ret) = MODULE_IMPL.delegatecall(input);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
        return ret;
    }
}

/// @notice Conformance of the router, reverter, caller and module fixtures with the external-fixture model of the
/// test world. Every outcome is compared as raw returndata or raw revert data.
/// @dev Does not derive from the account test base: it needs no account code, so it is green on its own. The
/// fixtures are placed with deployCodeTo, as the account suites place them.
contract FixtureAnyTest is Test {
    address private constant TOKEN = address(0xC001);
    address private constant REVERTER = address(0xC002);
    address private constant MODULE = address(0xC003);
    address private constant CALLER = address(0xC004);
    address private constant ROUTER = address(0xC009);
    address private constant TOKEN_OUT = address(0xC00A);
    address private constant RECIPIENT = address(0xB003);

    bytes4 private constant FIXTURE_FAILURE = 0xbb3d5c0b;
    uint8 private constant INSUFFICIENT_BALANCE = 1;
    uint8 private constant INSUFFICIENT_ALLOWANCE = 2;
    uint8 private constant FORCED = 5;
    uint8 private constant ERC20_MODE_FALSE = 1;

    uint8 private constant MODE_BUBBLE = 0;
    uint8 private constant MODE_CATCH = 1;
    uint8 private constant BEHAVIOR_ECHO = 0;
    uint8 private constant BEHAVIOR_WRITE = 1;
    uint8 private constant BEHAVIOR_REVERT = 2;

    bytes32 private constant TOPIC_TRANSFER = keccak256("Transfer(address,address,uint256)");

    address private holder;
    FixtureAnyResponder private responder;

    function setUp() public {
        deployCodeTo("Erc20Fixture.sol:Erc20Fixture", TOKEN);
        deployCodeTo("Erc20Fixture.sol:Erc20Fixture", TOKEN_OUT);
        deployCodeTo("RouterFixture.sol:RouterFixture", ROUTER);
        holder = makeAddr("holder");
        responder = new FixtureAnyResponder();
        vm.deal(address(this), 100 ether);
    }

    // =====================================================================================================
    // Router
    // =====================================================================================================

    /// @dev swap pulls tokenIn from the caller, then pays tokenOut to the caller, in that order, and returns empty
    /// data.
    function test_RFIX1_router_swap_inputLegThenOutputLeg_returnsEmpty() public {
        _fundSwap(holder, 10, 10, 20);
        vm.recordLogs();
        assertEq(_ok(holder, ROUTER, _swap(TOKEN, TOKEN_OUT, 4, 7)), "", "returndata");
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 2, "log count");
        _assertTransferLog(logs[0], TOKEN, holder, ROUTER, 4);
        _assertTransferLog(logs[1], TOKEN_OUT, ROUTER, holder, 7);
        assertEq(_bal20(TOKEN, holder), 6);
        assertEq(_bal20(TOKEN, ROUTER), 4);
        assertEq(_allowance20(TOKEN, holder, ROUTER), 6);
        assertEq(_bal20(TOKEN_OUT, holder), 7);
        assertEq(_bal20(TOKEN_OUT, ROUTER), 13);
    }

    /// @dev Each leg is one call with value 0 and the exact calldata transferFrom(msg.sender, router, amountIn),
    /// then transfer(msg.sender, amountOut). The targets are non-payable, so a leg with
    /// value would fail.
    function test_RFIX1_router_legCalldata_exact() public {
        FixtureAnyResponder tokenOut = new FixtureAnyResponder();
        responder.responderSet(false, abi.encode(true));
        tokenOut.responderSet(false, abi.encode(true));
        _ok(holder, ROUTER, _swap(address(responder), address(tokenOut), 4, 7));
        assertEq(responder.responderLastInput(), _e20TransferFrom(holder, ROUTER, 4), "input leg");
        assertEq(tokenOut.responderLastInput(), _e20Transfer(holder, 7), "output leg");
        assertEq(responder.responderCalls(), 1);
        assertEq(tokenOut.responderCalls(), 1);
    }

    /// @dev With both legs failing for different causes, the input leg's failure wins: the input leg runs first.
    function test_RFIX1_router_inputLegFirst_whenBothLegsFail() public {
        // tokenIn: no allowance (code 2); tokenOut: router has no balance (code 1).
        _ok(address(this), TOKEN, _e20SetBalance(holder, 10));
        _reverts(holder, ROUTER, _swap(TOKEN, TOKEN_OUT, 4, 7), _fail(INSUFFICIENT_ALLOWANCE));

        FixtureAnyResponder tokenOut = new FixtureAnyResponder();
        responder.responderSet(true, hex"aa01");
        tokenOut.responderSet(true, hex"bb02");
        _reverts(holder, ROUTER, _swap(address(responder), address(tokenOut), 1, 1), hex"aa01");
    }

    /// @dev A leg that returns false is FixtureFailure(5), on either leg; a false output leg undoes the input leg.
    function test_RFIX1_router_falseLeg_FixtureFailure5() public {
        _fundSwap(holder, 10, 10, 0);
        _ok(address(this), TOKEN_OUT, _e20SetMode(ERC20_MODE_FALSE));
        _reverts(holder, ROUTER, _swap(TOKEN, TOKEN_OUT, 4, 7), _fail(FORCED));
        assertEq(_bal20(TOKEN, holder), 10, "input leg kept");
        assertEq(_allowance20(TOKEN, holder, ROUTER), 10);

        _ok(address(this), TOKEN, _e20SetMode(ERC20_MODE_FALSE));
        _ok(address(this), TOKEN, _e20SetAllowance(holder, ROUTER, 0));
        _reverts(holder, ROUTER, _swap(TOKEN, TOKEN_OUT, 4, 7), _fail(FORCED));

        responder.responderSet(false, abi.encode(false));
        _reverts(holder, ROUTER, _swap(address(responder), TOKEN_OUT, 4, 7), _fail(FORCED));
    }

    /// @dev A failed leg bubbles its revert data verbatim, empty included, on either leg. A failed output leg undoes
    /// the input leg.
    function test_RFIX1_router_failedLeg_bubbledVerbatim() public {
        _fundSwap(holder, 10, 10, 0);
        bytes[] memory reasons = _revertReasons();
        for (uint256 i = 0; i < reasons.length; ++i) {
            responder.responderSet(true, reasons[i]);
            _reverts(holder, ROUTER, _swap(address(responder), TOKEN_OUT, 1, 1), reasons[i]);
            _reverts(holder, ROUTER, _swap(TOKEN, address(responder), 1, 1), reasons[i]);
        }
        assertEq(_bal20(TOKEN, holder), 10, "input leg kept");
        // A fixture failure of a leg is bubbled too: router has no tokenOut balance.
        _reverts(holder, ROUTER, _swap(TOKEN, TOKEN_OUT, 1, 1), _fail(INSUFFICIENT_BALANCE));
    }

    /// @dev swap is non-payable: with value it reverts empty before the first leg; the same swap without value
    /// succeeds.
    function test_RFIX1_router_valuePositive_revertsEmpty() public {
        _fundSwap(address(this), 10, 10, 20);
        _assertRejectsValue(ROUTER, _swap(TOKEN, TOKEN_OUT, 4, 7));
        assertEq(_bal20(TOKEN, address(this)), 10);
    }

    /// @dev swap is the router's only function: any other selector and short calldata revert empty.
    function test_RFIX1_router_unknownSelector_revertsEmpty() public {
        _assertUnknown(ROUTER, "");
        _assertUnknown(ROUTER, hex"fe");
        _assertUnknown(ROUTER, hex"fe0291");
        _assertUnknown(ROUTER, abi.encodeWithSignature("swap(address,address,uint256)", TOKEN, TOKEN_OUT, 1));
        _assertUnknown(ROUTER, _e20Transfer(holder, 1));
        Expect.expectRevertExact(ROUTER, 1, "", "");
    }

    // =====================================================================================================
    // Reverter
    // =====================================================================================================

    /// @dev The reverter answers any calldata with its revert data verbatim, of length 0, 1, 31, 32, 33 and 4096.
    function test_RFIX1_reverter_dataLengths_verbatim() public {
        uint256[6] memory lengths = [uint256(0), 1, 31, 32, 33, 4096];
        bytes[] memory inputs = _calldataVariants();
        for (uint256 i = 0; i < lengths.length; ++i) {
            address at = address(uint160(uint256(uint160(REVERTER)) + 0x100 * (i + 1)));
            bytes memory data = _pattern(lengths[i], uint8(i));
            deployCodeTo("ReverterFixture.sol:ReverterFixture", abi.encode(data), at);
            for (uint256 j = 0; j < inputs.length; ++j) {
                Expect.expectRevertExact(at, 0, inputs[j], data);
            }
        }
    }

    /// @dev The reverter's fallback is non-payable: with value it reverts empty, not with its data.
    function test_RFIX1_reverter_valuePositive_revertsEmpty() public {
        deployCodeTo("ReverterFixture.sol:ReverterFixture", abi.encode(bytes(hex"deadbeef")), REVERTER);
        Expect.expectRevertExact(REVERTER, 1, "", "");
        Expect.expectRevertExact(REVERTER, 1, hex"01020304", "");
        assertEq(REVERTER.balance, 0);
        Expect.expectRevertExact(REVERTER, 0, hex"01020304", hex"deadbeef");
    }

    // =====================================================================================================
    // Caller
    // =====================================================================================================

    /// @dev On success the caller returns the callee's output verbatim in both modes, after one call with the
    /// configured data.
    function test_RFIX1_caller_success_returnsOutputVerbatim_bothModes() public {
        bytes memory data = hex"0102030405";
        uint256[4] memory lengths = [uint256(0), 3, 32, 33];
        for (uint8 mode = MODE_BUBBLE; mode <= MODE_CATCH; ++mode) {
            for (uint256 i = 0; i < lengths.length; ++i) {
                bytes memory out = _pattern(lengths[i], uint8(i + 9));
                responder.responderSet(false, out);
                _deployCaller(address(responder), data, 0, mode);
                assertEq(_ok(holder, CALLER, hex"ff"), out, "output");
                assertEq(responder.responderLastInput(), data, "forwarded calldata");
            }
        }
        assertEq(responder.responderCalls(), 2 * lengths.length);
    }

    /// @dev The configured value is sent with the call, from the caller's own balance.
    function test_RFIX1_caller_valueForwarded_bothModes() public {
        for (uint8 mode = MODE_BUBBLE; mode <= MODE_CATCH; ++mode) {
            _deployCaller(RECIPIENT, "", 5, mode);
            vm.deal(CALLER, 5);
            uint256 before = RECIPIENT.balance;
            assertEq(_ok(holder, CALLER, ""), "");
            assertEq(RECIPIENT.balance, before + 5, "value not forwarded");
            assertEq(CALLER.balance, 0);
        }
    }

    /// @dev Mode bubble: a failed call reverts with the callee's output verbatim, empty included.
    function test_RFIX1_caller_bubble_revertsWithCalleeOutput() public {
        _deployCaller(address(responder), hex"01", 0, MODE_BUBBLE);
        bytes[] memory reasons = _revertReasons();
        for (uint256 i = 0; i < reasons.length; ++i) {
            responder.responderSet(true, reasons[i]);
            _reverts(holder, CALLER, hex"ff", reasons[i]);
        }
    }

    /// @dev Mode catch: a failed call is a success with empty output, whatever the callee's revert data.
    function test_RFIX1_caller_catch_returnsEmpty() public {
        _deployCaller(address(responder), hex"01", 0, MODE_CATCH);
        bytes[] memory reasons = _revertReasons();
        for (uint256 i = 0; i < reasons.length; ++i) {
            responder.responderSet(true, reasons[i]);
            assertEq(_ok(holder, CALLER, hex"ff"), "", "caught output");
        }
        assertEq(responder.responderCalls(), 0, "callee state kept");
    }

    /// @dev The caller's fallback is non-payable: with value it reverts empty and makes no call; without value the
    /// same call succeeds.
    function test_RFIX1_caller_valuePositive_revertsEmpty() public {
        responder.responderSet(false, hex"77");
        _deployCaller(address(responder), hex"01", 0, MODE_CATCH);
        Expect.expectRevertExact(CALLER, 1, hex"ff", "");
        Expect.expectRevertExact(CALLER, 1, "", "");
        assertEq(responder.responderCalls(), 0, "call made with value");
        assertEq(Expect.callOk(CALLER, hex"ff"), hex"77");
    }

    // =====================================================================================================
    // Module
    // =====================================================================================================

    /// @dev Echo returns the calldata verbatim under DELEGATECALL, for 0 to 3 bytes too.
    function test_RFIX1_module_echo_returnsCalldataVerbatim_underDelegatecall() public {
        _deployModule(BEHAVIOR_ECHO, 0, 0, "");
        address account = address(new FixtureAnyDelegateProxy(MODULE));
        bytes[] memory inputs = _calldataVariants();
        for (uint256 i = 0; i < inputs.length; ++i) {
            assertEq(_ok(holder, account, inputs[i]), inputs[i], "echo");
        }
        assertEq(_ok(holder, account, _pattern(300, 3)), _pattern(300, 3), "echo 300 bytes");
    }

    /// @dev Write stores the value at the slot in the account's storage, not the module's, and returns empty.
    function test_RFIX1_module_write_storesInAccountStorage() public {
        bytes32 slot = keccak256("fixture any write slot");
        uint256 value = uint256(keccak256("fixture any write value"));
        _deployModule(BEHAVIOR_WRITE, uint256(slot), value, "");
        address account = address(new FixtureAnyDelegateProxy(MODULE));
        assertEq(_ok(holder, account, hex"01020304"), "", "returndata");
        assertEq(vm.load(account, slot), bytes32(value), "account slot");
        assertEq(vm.load(MODULE, slot), bytes32(0), "module slot");
    }

    /// @dev Revert reverts with the configured data verbatim, empty and 0xEF-led data included, and writes nothing.
    function test_RFIX1_module_revert_revertDataVerbatim() public {
        bytes[] memory reasons = new bytes[](5);
        reasons[0] = "";
        reasons[1] = hex"01";
        reasons[2] = hex"ef01";
        reasons[3] = _fail(FORCED);
        reasons[4] = _pattern(1000, 5);
        for (uint256 i = 0; i < reasons.length; ++i) {
            _deployModule(BEHAVIOR_REVERT, 0, 0, reasons[i]);
            address account = address(new FixtureAnyDelegateProxy(MODULE));
            _reverts(holder, account, hex"01020304", reasons[i]);
            _reverts(holder, account, "", reasons[i]);
        }
    }

    /// @dev Every configuration has its own code hash, so the account can pin it; redeploying a configuration at the
    /// same address gives the same hash.
    function test_RFIX1_module_codehashPerConfig_distinctAndStable() public {
        bytes32[6] memory hashes;
        hashes[0] = _deployModule(BEHAVIOR_ECHO, 0, 0, "");
        hashes[1] = _deployModule(BEHAVIOR_WRITE, 0, 0, "");
        hashes[2] = _deployModule(BEHAVIOR_WRITE, 1, 0, "");
        hashes[3] = _deployModule(BEHAVIOR_WRITE, 1, 1, "");
        hashes[4] = _deployModule(BEHAVIOR_REVERT, 0, 0, hex"01");
        hashes[5] = _deployModule(BEHAVIOR_REVERT, 0, 0, hex"02");
        for (uint256 i = 0; i < hashes.length; ++i) {
            for (uint256 j = i + 1; j < hashes.length; ++j) {
                assertTrue(hashes[i] != hashes[j], "two configurations share a code hash");
            }
        }
        assertEq(_deployModule(BEHAVIOR_ECHO, 0, 0, ""), hashes[0], "echo redeployed");
        assertEq(_deployModule(BEHAVIOR_REVERT, 0, 0, hex"02"), hashes[5], "revert redeployed");
    }

    /// @dev The module's fallback is non-payable. The account forwards with value 0, so this is checked by a direct
    /// call, which the model does not cover.
    function test_RFIX1_module_valuePositive_revertsEmpty() public {
        _deployModule(BEHAVIOR_ECHO, 0, 0, "");
        Expect.expectRevertExact(MODULE, 1, hex"01020304", "");
        assertEq(MODULE.balance, 0);
        assertEq(Expect.callOk(MODULE, hex"01020304"), hex"01020304");
    }

    // =====================================================================================================
    // Fixtures without selectors
    // =====================================================================================================

    /// @dev Reverter, caller and module have no selectors: every calldata, of any length, reaches the fallback.
    function testFuzz_RFIX1_anyFixtures_everyCalldataReachesFallback(bytes calldata input) public {
        deployCodeTo("ReverterFixture.sol:ReverterFixture", abi.encode(bytes(hex"5eed")), REVERTER);
        Expect.expectRevertExact(REVERTER, 0, input, hex"5eed");

        responder.responderSet(false, hex"0a0b0c");
        _deployCaller(address(responder), hex"01", 0, MODE_BUBBLE);
        assertEq(_ok(holder, CALLER, input), hex"0a0b0c", "caller output");
        assertEq(responder.responderLastInput(), hex"01", "caller forwards its configured data only");

        _deployModule(BEHAVIOR_ECHO, 0, 0, "");
        address account = address(new FixtureAnyDelegateProxy(MODULE));
        assertEq(_ok(holder, account, input), input, "module echo");
    }

    /// @dev A configuration outside the modelled modes never deploys.
    function test_RFIX1_constructorGuards_rejectOutOfRangeConfig() public {
        bytes memory callerCode = vm.getCode("CallerFixture.sol:CallerFixture");
        bytes memory moduleCode = vm.getCode("ModuleFixture.sol:ModuleFixture");
        assertTrue(_create(abi.encodePacked(callerCode, abi.encode(RECIPIENT, bytes(""), 0, uint8(2)))) == address(0));
        assertTrue(_create(abi.encodePacked(callerCode, abi.encode(RECIPIENT, bytes(""), 0, MODE_CATCH))) != address(0));
        assertTrue(_create(abi.encodePacked(moduleCode, abi.encode(uint8(3), 0, 0, bytes("")))) == address(0));
        assertTrue(_create(abi.encodePacked(moduleCode, abi.encode(BEHAVIOR_REVERT, 0, 0, bytes("")))) != address(0));
    }

    // =====================================================================================================
    // Helpers
    // =====================================================================================================

    function _fail(uint8 code) private pure returns (bytes memory) {
        return abi.encodeWithSelector(FIXTURE_FAILURE, uint256(code));
    }

    /// @dev Calls `target` as `from`; the call must succeed. Prints the revert data on failure.
    function _ok(address from, address target, bytes memory data) private returns (bytes memory ret) {
        bool ok;
        vm.prank(from);
        (ok, ret) = target.call(data);
        if (!ok) assertEq(ret, bytes(""), "unexpected revert");
        assertTrue(ok, "unexpected revert");
    }

    /// @dev Calls `target` as `from` with value 0; the call must revert with exactly `expected`.
    function _reverts(address from, address target, bytes memory data, bytes memory expected) private {
        vm.prank(from);
        Expect.expectRevertExact(target, 0, data, expected);
    }

    /// @dev The call with value 1 reverts empty and moves no ether; the same call without value then succeeds,
    /// so the value is the only cause. The state is restored afterwards.
    function _assertRejectsValue(address target, bytes memory data) private {
        uint256 snap = vm.snapshotState();
        uint256 before = target.balance;
        Expect.expectRevertExact(target, 1, data, "");
        assertEq(target.balance, before, "value kept");
        Expect.callOk(target, data);
        vm.revertToState(snap);
    }

    function _assertUnknown(address target, bytes memory data) private {
        Expect.expectRevertExact(target, 0, data, "");
    }

    function _assertTransferLog(Vm.Log memory log, address emitter, address from, address to, uint256 amount)
        private
        pure
    {
        assertEq(log.emitter, emitter, "emitter");
        assertEq(log.topics.length, 3, "topic count");
        assertEq(log.topics[0], TOPIC_TRANSFER, "topic0");
        assertEq(log.topics[1], bytes32(uint256(uint160(from))), "from");
        assertEq(log.topics[2], bytes32(uint256(uint160(to))), "to");
        assertEq(log.data, abi.encode(amount), "amount");
    }

    /// @dev Gives `who` a tokenIn balance and an allowance to the router, and the router a tokenOut balance.
    function _fundSwap(address who, uint256 balanceIn, uint256 allowanceIn, uint256 routerOut) private {
        _ok(address(this), TOKEN, _e20SetBalance(who, balanceIn));
        _ok(address(this), TOKEN, _e20SetAllowance(who, ROUTER, allowanceIn));
        _ok(address(this), TOKEN_OUT, _e20SetBalance(ROUTER, routerOut));
    }

    function _deployCaller(address target, bytes memory data, uint256 value, uint8 mode) private {
        deployCodeTo("CallerFixture.sol:CallerFixture", abi.encode(target, data, value, mode), CALLER);
    }

    function _deployModule(uint8 behavior, uint256 slot, uint256 value, bytes memory revertData)
        private
        returns (bytes32)
    {
        deployCodeTo("ModuleFixture.sol:ModuleFixture", abi.encode(behavior, slot, value, revertData), MODULE);
        return MODULE.codehash;
    }

    function _create(bytes memory initCode) private returns (address created) {
        assembly ("memory-safe") {
            created := create(0, add(initCode, 32), mload(initCode))
        }
    }

    /// @dev Calldata of 0, 1, 2, 3 and 4 bytes, and a full ABI call.
    function _calldataVariants() private pure returns (bytes[] memory inputs) {
        inputs = new bytes[](6);
        inputs[0] = "";
        inputs[1] = hex"01";
        inputs[2] = hex"0102";
        inputs[3] = hex"010203";
        inputs[4] = hex"01020304";
        inputs[5] = abi.encodeWithSignature("transfer(address,uint256)", RECIPIENT, 1);
    }

    /// @dev Revert data of several lengths, empty included.
    function _revertReasons() private pure returns (bytes[] memory reasons) {
        reasons = new bytes[](5);
        reasons[0] = "";
        reasons[1] = hex"01";
        reasons[2] = hex"deadbeef";
        reasons[3] = abi.encodeWithSignature("Error(string)", "leg says no");
        reasons[4] = _pattern(100, 7);
    }

    function _pattern(uint256 len, uint8 seed) private pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; ++i) {
            out[i] = bytes1(uint8(uint256(seed) * 31 + i * 7 + 1));
        }
    }

    function _word(bytes memory ret) private pure returns (uint256) {
        assertEq(ret.length, 32, "view output length");
        return abi.decode(ret, (uint256));
    }

    function _bal20(address token, address h) private returns (uint256) {
        return _word(_ok(address(this), token, abi.encodeWithSignature("balanceOf(address)", h)));
    }

    function _allowance20(address token, address o, address s) private returns (uint256) {
        return _word(_ok(address(this), token, abi.encodeWithSignature("allowance(address,address)", o, s)));
    }

    function _swap(address tokenIn, address tokenOut, uint256 amountIn, uint256 amountOut)
        private
        pure
        returns (bytes memory)
    {
        return abi.encodeWithSignature("swap(address,address,uint256,uint256)", tokenIn, tokenOut, amountIn, amountOut);
    }

    function _e20Transfer(address to, uint256 amount) private pure returns (bytes memory) {
        return abi.encodeWithSignature("transfer(address,uint256)", to, amount);
    }

    function _e20TransferFrom(address from, address to, uint256 amount) private pure returns (bytes memory) {
        return abi.encodeWithSignature("transferFrom(address,address,uint256)", from, to, amount);
    }

    function _e20SetMode(uint8 mode) private pure returns (bytes memory) {
        return abi.encodeWithSignature("fixtureSetMode(uint8)", mode);
    }

    function _e20SetBalance(address h, uint256 amount) private pure returns (bytes memory) {
        return abi.encodeWithSignature("fixtureSetBalance(address,uint256)", h, amount);
    }

    function _e20SetAllowance(address o, address s, uint256 amount) private pure returns (bytes memory) {
        return abi.encodeWithSignature("fixtureSetAllowance(address,address,uint256)", o, s, amount);
    }
}
