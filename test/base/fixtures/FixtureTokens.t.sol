// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {Expect} from "../../lib/Expect.sol";
import {FixtureFailure} from "./FixtureBase.sol";

/// @notice Programmable receiver for the hook tests. It answers every call with a configured output or revert and
/// records the last calldata. Non-payable: the token fixtures call hooks with value 0.
contract FixtureTokensResponder {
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

/// @notice Shared test world of the token fixture suites: the four token fixtures at their fixed addresses,
/// calldata built from the canonical signatures, and exact-outcome assertions.
/// @dev Does not derive from the account test base: it needs no account code, so the suites are green on their
/// own. Calldata is never built from the fixtures' own ABI. Each test names the property of the external-fixture
/// model it proves.
abstract contract FixtureTokensBase is Test {
    address internal constant TOKEN = address(0xC001);
    address internal constant NFT = address(0xC006);
    address internal constant MULTI = address(0xC007);
    address internal constant FUNGIBLE = address(0xC008);
    address internal constant RECIPIENT = address(0xB003);

    bytes4 internal constant FIXTURE_FAILURE = 0xbb3d5c0b;
    uint8 internal constant INSUFFICIENT_BALANCE = 1;
    uint8 internal constant INSUFFICIENT_ALLOWANCE = 2;
    uint8 internal constant NOT_AUTHORISED = 3;
    uint8 internal constant RECEIVER_REJECTED = 4;
    uint8 internal constant ERC20_MODE_FALSE = 1;

    bytes4 internal constant MAGIC_721 = 0x150b7a02;
    bytes4 internal constant MAGIC_1155 = 0xf23a6e61;
    bytes4 internal constant MAGIC_1155_BATCH = 0xbc197c81;
    bytes4 internal constant TOKENS_RECEIVED = 0x0023de29;

    bytes32 internal constant TOPIC_TRANSFER = keccak256("Transfer(address,address,uint256)");
    bytes32 internal constant TOPIC_APPROVAL = keccak256("Approval(address,address,uint256)");
    bytes32 internal constant TOPIC_APPROVAL_FOR_ALL = keccak256("ApprovalForAll(address,address,bool)");
    bytes32 internal constant TOPIC_TRANSFER_SINGLE =
        keccak256("TransferSingle(address,address,address,uint256,uint256)");
    bytes32 internal constant TOPIC_TRANSFER_BATCH =
        keccak256("TransferBatch(address,address,address,uint256[],uint256[])");
    bytes32 internal constant TOPIC_SENT = keccak256("Sent(address,address,address,uint256,bytes,bytes)");

    uint256 internal constant NFT_ID = 42;
    uint256 internal constant MULTI_ID = 7;

    address internal holder;
    address internal spender;
    address internal stranger;
    FixtureTokensResponder internal responder;

    function setUp() public {
        deployCodeTo("Erc20Fixture.sol:Erc20Fixture", TOKEN);
        deployCodeTo("Erc721Fixture.sol:Erc721Fixture", NFT);
        deployCodeTo("Erc1155Fixture.sol:Erc1155Fixture", MULTI);
        deployCodeTo("Erc777Fixture.sol:Erc777Fixture", FUNGIBLE);
        holder = makeAddr("holder");
        spender = makeAddr("spender");
        stranger = makeAddr("stranger");
        responder = new FixtureTokensResponder();
        vm.deal(address(this), 100 ether);
    }

    // =====================================================================================================
    // Helpers: calls and assertions
    // =====================================================================================================

    function _fail(uint8 code) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(FIXTURE_FAILURE, uint256(code));
    }

    /// @dev Calls `target` as `from`; the call must succeed. Prints the revert data on failure.
    function _ok(address from, address target, bytes memory data) internal returns (bytes memory ret) {
        bool ok;
        vm.prank(from);
        (ok, ret) = target.call(data);
        if (!ok) assertEq(ret, bytes(""), "unexpected revert");
        assertTrue(ok, "unexpected revert");
    }

    /// @dev Calls `target` as `from` with value 0; the call must revert with exactly `expected`.
    function _reverts(address from, address target, bytes memory data, bytes memory expected) internal {
        vm.prank(from);
        Expect.expectRevertExact(target, 0, data, expected);
    }

    /// @dev The call with value 1 reverts empty and moves no ether; the same call without value then succeeds,
    /// so the value is the only cause. The state is restored afterwards.
    function _assertRejectsValue(address target, bytes memory data) internal {
        uint256 snap = vm.snapshotState();
        uint256 before = target.balance;
        Expect.expectRevertExact(target, 1, data, "");
        assertEq(target.balance, before, "value kept");
        Expect.callOk(target, data);
        vm.revertToState(snap);
    }

    function _assertUnknown(address target, bytes memory data) internal {
        Expect.expectRevertExact(target, 0, data, "");
    }

    /// @dev Without a fallback, empty calldata and 1-3 bytes revert empty, with and without value.
    function _assertShortCalldataRejected(address target) internal {
        _assertUnknown(target, "");
        _assertUnknown(target, hex"a9");
        _assertUnknown(target, hex"a905");
        _assertUnknown(target, hex"a9059c");
        Expect.expectRevertExact(target, 1, "", "");
    }

    function _assertSingleLog(Vm.Log[] memory logs, address emitter, bytes32[] memory topics, bytes memory data)
        internal
        pure
    {
        assertEq(logs.length, 1, "log count");
        assertEq(logs[0].emitter, emitter, "emitter");
        assertEq(logs[0].topics.length, topics.length, "topic count");
        for (uint256 i = 0; i < topics.length; ++i) {
            assertEq(logs[0].topics[i], topics[i], "topic");
        }
        assertEq(logs[0].data, data, "log data");
    }

    function _t3(bytes32 a, bytes32 b, bytes32 c) internal pure returns (bytes32[] memory t) {
        t = new bytes32[](3);
        (t[0], t[1], t[2]) = (a, b, c);
    }

    function _t4(bytes32 a, bytes32 b, bytes32 c, bytes32 d) internal pure returns (bytes32[] memory t) {
        t = new bytes32[](4);
        (t[0], t[1], t[2], t[3]) = (a, b, c, d);
    }

    function _w(address a) internal pure returns (bytes32) {
        return bytes32(uint256(uint160(a)));
    }

    function _pair(uint256 a, uint256 b) internal pure returns (uint256[] memory p) {
        p = new uint256[](2);
        (p[0], p[1]) = (a, b);
    }

    function _filled(uint256 len, bytes1 b) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; ++i) {
            out[i] = b;
        }
    }

    /// @dev Outputs the hook check must reject: empty, 1 byte, a zero word, 33 bytes, the magic alone (4 bytes),
    /// the magic in 33 and 64 bytes, a word led by a magic one bit off, and a word led by the other hook's magic.
    function _badHookOutputs(bytes4 magic, bytes4 otherMagic) internal pure returns (bytes[] memory outs) {
        outs = new bytes[](9);
        outs[0] = "";
        outs[1] = hex"99";
        outs[2] = abi.encode(bytes32(0));
        outs[3] = _filled(33, 0x99);
        outs[4] = abi.encodePacked(magic);
        outs[5] = abi.encodePacked(magic, bytes28(0), bytes1(0));
        outs[6] = abi.encodePacked(magic, bytes28(0), bytes32(0));
        outs[7] = abi.encodePacked(magic ^ bytes4(0x00000001), bytes28(0));
        outs[8] = abi.encodePacked(otherMagic, bytes28(0));
    }

    /// @dev Non-empty revert data of several lengths; none of them is a FixtureFailure encoding.
    function _hookRevertReasons() internal pure returns (bytes[] memory reasons) {
        reasons = new bytes[](4);
        reasons[0] = hex"01";
        reasons[1] = hex"deadbeef";
        reasons[2] = abi.encodeWithSignature("Error(string)", "hook says no");
        reasons[3] = _filled(100, 0x5a);
    }

    function _word(bytes memory ret) internal pure returns (uint256) {
        assertEq(ret.length, 32, "view output length");
        return abi.decode(ret, (uint256));
    }

    function _isErc20Selector(bytes4 sel) internal pure returns (bool) {
        return sel == bytes4(keccak256("transfer(address,uint256)"))
            || sel == bytes4(keccak256("approve(address,uint256)"))
            || sel == bytes4(keccak256("transferFrom(address,address,uint256)"))
            || sel == bytes4(keccak256("balanceOf(address)")) || sel == bytes4(keccak256("allowance(address,address)"))
            || sel == bytes4(keccak256("fixtureSetMode(uint8)"))
            || sel == bytes4(keccak256("fixtureSetBalance(address,uint256)"))
            || sel == bytes4(keccak256("fixtureSetAllowance(address,address,uint256)"));
    }

    // ---- state reads (through the fixtures' own functions, as the deployer) ----

    function _bal20(address h) internal returns (uint256) {
        return _word(_ok(address(this), TOKEN, _e20BalanceOf(h)));
    }

    function _allowance20(address o, address s) internal returns (uint256) {
        return _word(_ok(address(this), TOKEN, _e20Allowance(o, s)));
    }

    function _owner721(uint256 id) internal returns (address) {
        return address(uint160(_word(_ok(address(this), NFT, _e721OwnerOf(id)))));
    }

    function _approval721(uint256 id) internal returns (address) {
        return address(uint160(_word(_ok(address(this), NFT, _e721ApprovalOf(id)))));
    }

    function _isOperator(address token, address o, address op) internal returns (bool) {
        return _word(_ok(address(this), token, _eIsOperator(o, op))) == 1;
    }

    function _bal1155(address h, uint256 id) internal returns (uint256) {
        return _word(_ok(address(this), MULTI, _e1155BalanceOf(h, id)));
    }

    function _bal777(address h) internal returns (uint256) {
        return _word(_ok(address(this), FUNGIBLE, _e777BalanceOf(h)));
    }

    // ---- calldata from the canonical signatures ----

    function _e20Transfer(address to, uint256 amount) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("transfer(address,uint256)", to, amount);
    }

    function _e20Approve(address sp, uint256 amount) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("approve(address,uint256)", sp, amount);
    }

    function _e20TransferFrom(address from, address to, uint256 amount) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("transferFrom(address,address,uint256)", from, to, amount);
    }

    function _e20BalanceOf(address h) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("balanceOf(address)", h);
    }

    function _e20Allowance(address o, address s) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("allowance(address,address)", o, s);
    }

    function _e20SetMode(uint8 mode) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("fixtureSetMode(uint8)", mode);
    }

    function _e20SetBalance(address h, uint256 amount) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("fixtureSetBalance(address,uint256)", h, amount);
    }

    function _e20SetAllowance(address o, address s, uint256 amount) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("fixtureSetAllowance(address,address,uint256)", o, s, amount);
    }

    function _e721TransferFrom(address from, address to, uint256 id) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("transferFrom(address,address,uint256)", from, to, id);
    }

    function _e721Safe(address from, address to, uint256 id) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("safeTransferFrom(address,address,uint256)", from, to, id);
    }

    function _e721SafeData(address from, address to, uint256 id, bytes memory data)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodeWithSignature("safeTransferFrom(address,address,uint256,bytes)", from, to, id, data);
    }

    function _e721Approve(address sp, uint256 id) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("approve(address,uint256)", sp, id);
    }

    function _e721OwnerOf(uint256 id) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("ownerOf(uint256)", id);
    }

    function _e721SetOwner(uint256 id, address o) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("fixtureSetOwner(uint256,address)", id, o);
    }

    function _e721SetApproval(uint256 id, address a) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("fixtureSetApproval(uint256,address)", id, a);
    }

    function _e721ApprovalOf(uint256 id) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("fixtureApprovalOf(uint256)", id);
    }

    function _eSetApprovalForAll(address op, bool approved) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("setApprovalForAll(address,bool)", op, approved);
    }

    function _eSetOperator(address o, address op, bool approved) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("fixtureSetOperator(address,address,bool)", o, op, approved);
    }

    function _eIsOperator(address o, address op) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("fixtureIsOperator(address,address)", o, op);
    }

    function _e1155Safe(address from, address to, uint256 id, uint256 amount, bytes memory data)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodeWithSignature(
            "safeTransferFrom(address,address,uint256,uint256,bytes)", from, to, id, amount, data
        );
    }

    function _e1155Batch(address from, address to, uint256[] memory ids, uint256[] memory amounts, bytes memory data)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodeWithSignature(
            "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)", from, to, ids, amounts, data
        );
    }

    function _e1155BalanceOf(address h, uint256 id) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("balanceOf(address,uint256)", h, id);
    }

    function _e1155SetBalance(uint256 id, address h, uint256 amount) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("fixtureSetBalance(uint256,address,uint256)", id, h, amount);
    }

    function _e777Send(address to, uint256 amount, bytes memory data) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("send(address,uint256,bytes)", to, amount, data);
    }

    function _e777SetBalance(address h, uint256 amount) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("fixtureSetBalance(address,uint256)", h, amount);
    }

    function _e777SetImplementer(address h, address implementer) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("fixtureSetImplementer(address,address)", h, implementer);
    }

    function _e777BalanceOf(address h) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("fixtureBalanceOf(address)", h);
    }
}

/// @notice Conformance of the shared failure encoding and of the erc20 and erc721 fixtures with the
/// external-fixture model of the test world. Every outcome is compared as raw returndata or raw revert data. The
/// erc1155 and erc777 cases are in FixtureTokensMultiTest below.
contract FixtureTokensTest is FixtureTokensBase {
    // =====================================================================================================
    // Shared encoding
    // =====================================================================================================

    /// @dev The failure data is the selector of FixtureFailure(uint8) followed by the code as one word, 36 bytes.
    function test_RFIX1_failureEncoding_selectorAndLength() public pure {
        assertEq(bytes4(keccak256("FixtureFailure(uint8)")), FIXTURE_FAILURE, "selector");
        assertEq(FixtureFailure.selector, FIXTURE_FAILURE, "declared error");
        assertEq(_fail(RECEIVER_REJECTED).length, 36, "length");
        assertEq(_fail(RECEIVER_REJECTED), abi.encodeWithSelector(FixtureFailure.selector, RECEIVER_REJECTED));
    }

    /// @dev The hook selectors and magic values of the model.
    function test_RFIX1_hookSelectors_matchCanonicalSignatures() public pure {
        assertEq(bytes4(keccak256("onERC721Received(address,address,uint256,bytes)")), MAGIC_721);
        assertEq(bytes4(keccak256("onERC1155Received(address,address,uint256,uint256,bytes)")), MAGIC_1155);
        assertEq(
            bytes4(keccak256("onERC1155BatchReceived(address,address,uint256[],uint256[],bytes)")), MAGIC_1155_BATCH
        );
        assertEq(bytes4(keccak256("tokensReceived(address,address,address,uint256,bytes,bytes)")), TOKENS_RECEIVED);
    }

    // =====================================================================================================
    // ERC-20
    // =====================================================================================================

    /// @dev Every function is non-payable, views and setters included. Each call
    /// succeeds without value, so the empty revert can only come from the value.
    function test_RFIX1_erc20_valuePositive_revertsEmpty() public {
        _ok(address(this), TOKEN, _e20SetBalance(address(this), 10));
        _assertRejectsValue(TOKEN, _e20Transfer(RECIPIENT, 1));
        _assertRejectsValue(TOKEN, _e20Approve(spender, 1));
        _assertRejectsValue(TOKEN, _e20TransferFrom(address(this), RECIPIENT, 0));
        _assertRejectsValue(TOKEN, _e20BalanceOf(holder));
        _assertRejectsValue(TOKEN, _e20Allowance(holder, spender));
        _assertRejectsValue(TOKEN, _e20SetMode(ERC20_MODE_FALSE));
        _assertRejectsValue(TOKEN, _e20SetBalance(holder, 1));
        _assertRejectsValue(TOKEN, _e20SetAllowance(holder, spender, 1));
    }

    /// @dev Unknown selector, and calldata shorter than a selector, revert with empty data. The model has no
    /// totalSupply, decimals, name or symbol.
    function test_RFIX1_erc20_unknownSelector_revertsEmpty() public {
        _assertShortCalldataRejected(TOKEN);
        _assertUnknown(TOKEN, abi.encodeWithSignature("totalSupply()"));
        _assertUnknown(TOKEN, abi.encodeWithSignature("decimals()"));
        _assertUnknown(TOKEN, abi.encodeWithSignature("name()"));
        _assertUnknown(TOKEN, abi.encodeWithSignature("symbol()"));
        _assertUnknown(TOKEN, abi.encodeWithSignature("send(address,uint256,bytes)", RECIPIENT, 0, ""));
    }

    /// @dev Any selector outside the model's ERC-20 surface and the admin setters reverts empty.
    function testFuzz_RFIX1_erc20_unknownSelector_revertsEmpty(bytes4 sel, bytes calldata tail) public {
        vm.assume(!_isErc20Selector(sel));
        _assertUnknown(TOKEN, abi.encodePacked(sel, tail));
    }

    /// @dev The test-world setters answer only the deployer; any other caller sees an unknown selector. The control
    /// call from the deployer shows the setter works.
    function test_RFIX1_erc20_adminSetter_nonAdmin_revertsEmpty() public {
        _reverts(stranger, TOKEN, _e20SetBalance(holder, 9), "");
        _reverts(stranger, TOKEN, _e20SetAllowance(holder, spender, 9), "");
        _reverts(stranger, TOKEN, _e20SetMode(ERC20_MODE_FALSE), "");
        assertEq(_bal20(holder), 0, "balance written by a non-admin");
        assertEq(_allowance20(holder, spender), 0, "allowance written by a non-admin");
        // The mode stayed REVERT: a failing transfer still reverts with code 1.
        _reverts(holder, TOKEN, _e20Transfer(RECIPIENT, 1), _fail(INSUFFICIENT_BALANCE));

        _ok(address(this), TOKEN, _e20SetBalance(holder, 9));
        _ok(address(this), TOKEN, _e20SetAllowance(holder, spender, 9));
        assertEq(_bal20(holder), 9);
        assertEq(_allowance20(holder, spender), 9);
    }

    /// @dev The mode has two values only; any other value is refused without a state change.
    function test_RFIX1_erc20_setModeOutOfRange_revertsEmpty() public {
        _reverts(address(this), TOKEN, _e20SetMode(2), "");
        _reverts(holder, TOKEN, _e20Transfer(RECIPIENT, 1), _fail(INSUFFICIENT_BALANCE));
    }

    /// @dev transfer with a balance too low fails with code 1 in mode revert.
    function test_RFIX1_erc20_transfer_insufficientBalance_FixtureFailure1() public {
        _ok(address(this), TOKEN, _e20SetBalance(holder, 5));
        _reverts(holder, TOKEN, _e20Transfer(RECIPIENT, 6), _fail(INSUFFICIENT_BALANCE));
        assertEq(_bal20(holder), 5);
        assertEq(_bal20(RECIPIENT), 0);

        assertEq(_ok(holder, TOKEN, _e20Transfer(RECIPIENT, 5)), abi.encode(true), "control transfer");
        assertEq(_bal20(holder), 0);
        assertEq(_bal20(RECIPIENT), 5);
    }

    /// @dev The allowance is checked before the balance, so a call failing both is code 2. With the allowance fixed the
    /// same call becomes code 1, then succeeds.
    function test_RFIX1_erc20_transferFrom_allowanceBeforeBalance_FixtureFailure2() public {
        _reverts(spender, TOKEN, _e20TransferFrom(holder, RECIPIENT, 1), _fail(INSUFFICIENT_ALLOWANCE));
        _ok(address(this), TOKEN, _e20SetAllowance(holder, spender, 1));
        _reverts(spender, TOKEN, _e20TransferFrom(holder, RECIPIENT, 1), _fail(INSUFFICIENT_BALANCE));
        _ok(address(this), TOKEN, _e20SetBalance(holder, 1));
        assertEq(_ok(spender, TOKEN, _e20TransferFrom(holder, RECIPIENT, 1)), abi.encode(true));
        assertEq(_bal20(RECIPIENT), 1);
        assertEq(_allowance20(holder, spender), 0);
    }

    /// @dev Mode false: a failure is a success returning abi.encode(false), with no state change and no event. Covers
    /// both failure causes of transferFrom and the failure of transfer.
    function test_RFIX1_erc20_modeFalse_returnsFalse_noStateChange_noEvent() public {
        _ok(address(this), TOKEN, _e20SetMode(ERC20_MODE_FALSE));
        _ok(address(this), TOKEN, _e20SetBalance(holder, 5));
        _ok(address(this), TOKEN, _e20SetAllowance(holder, spender, 3));

        vm.recordLogs();
        assertEq(_ok(holder, TOKEN, _e20Transfer(RECIPIENT, 6)), abi.encode(false), "transfer");
        assertEq(_ok(spender, TOKEN, _e20TransferFrom(holder, RECIPIENT, 4)), abi.encode(false), "allowance");
        _ok(address(this), TOKEN, _e20SetAllowance(holder, spender, 10));
        assertEq(_ok(spender, TOKEN, _e20TransferFrom(holder, RECIPIENT, 6)), abi.encode(false), "balance");
        assertEq(vm.getRecordedLogs().length, 0, "event on a false return");
        assertEq(_bal20(holder), 5);
        assertEq(_bal20(RECIPIENT), 0);
        assertEq(_allowance20(holder, spender), 10);

        // A call that does not fail is unaffected by the mode.
        vm.recordLogs();
        assertEq(_ok(holder, TOKEN, _e20Transfer(RECIPIENT, 5)), abi.encode(true), "control");
        _assertSingleLog(
            vm.getRecordedLogs(), TOKEN, _t3(TOPIC_TRANSFER, _w(holder), _w(RECIPIENT)), abi.encode(uint256(5))
        );
    }

    /// @dev An allowance of 2^256-1 is never decremented; a finite one is decremented by the amount. transferFrom
    /// emits Transfer only, never Approval.
    function test_RFIX1_erc20_transferFrom_maxAllowanceNotDecremented_onlyTransferEvent() public {
        _ok(address(this), TOKEN, _e20SetBalance(holder, 100));
        _ok(address(this), TOKEN, _e20SetAllowance(holder, spender, type(uint256).max));
        vm.recordLogs();
        _ok(spender, TOKEN, _e20TransferFrom(holder, RECIPIENT, 3));
        _assertSingleLog(
            vm.getRecordedLogs(), TOKEN, _t3(TOPIC_TRANSFER, _w(holder), _w(RECIPIENT)), abi.encode(uint256(3))
        );
        assertEq(_allowance20(holder, spender), type(uint256).max, "max allowance decremented");

        _ok(address(this), TOKEN, _e20SetAllowance(holder, spender, 10));
        _ok(spender, TOKEN, _e20TransferFrom(holder, RECIPIENT, 3));
        assertEq(_allowance20(holder, spender), 7, "finite allowance");
        assertEq(_bal20(holder), 94);
        assertEq(_bal20(RECIPIENT), 6);
    }

    /// @dev A self-transfer leaves the balance unchanged and still emits Transfer.
    function test_RFIX1_erc20_selfTransfer_balanceUnchanged_emitsTransfer() public {
        _ok(address(this), TOKEN, _e20SetBalance(holder, 5));
        vm.recordLogs();
        assertEq(_ok(holder, TOKEN, _e20Transfer(holder, 5)), abi.encode(true));
        _assertSingleLog(
            vm.getRecordedLogs(), TOKEN, _t3(TOPIC_TRANSFER, _w(holder), _w(holder)), abi.encode(uint256(5))
        );
        assertEq(_bal20(holder), 5);
    }

    /// @dev approve never fails, sets the allowance, emits Approval and returns true.
    function test_RFIX1_erc20_approve_setsAllowance_emitsApproval() public {
        vm.recordLogs();
        assertEq(_ok(holder, TOKEN, _e20Approve(spender, 77)), abi.encode(true));
        _assertSingleLog(
            vm.getRecordedLogs(), TOKEN, _t3(TOPIC_APPROVAL, _w(holder), _w(spender)), abi.encode(uint256(77))
        );
        assertEq(_allowance20(holder, spender), 77);
        // Mode false changes nothing for a call that cannot fail.
        _ok(address(this), TOKEN, _e20SetMode(ERC20_MODE_FALSE));
        assertEq(_ok(holder, TOKEN, _e20Approve(spender, 0)), abi.encode(true));
        assertEq(_allowance20(holder, spender), 0);
    }

    /// @dev The views return exactly one word.
    function test_RFIX1_erc20_views_returnOneWord() public {
        _ok(address(this), TOKEN, _e20SetBalance(holder, 123));
        _ok(address(this), TOKEN, _e20SetAllowance(holder, spender, 456));
        assertEq(_ok(stranger, TOKEN, _e20BalanceOf(holder)), abi.encode(uint256(123)));
        assertEq(_ok(stranger, TOKEN, _e20Allowance(holder, spender)), abi.encode(uint256(456)));
    }

    // =====================================================================================================
    // ERC-721
    // =====================================================================================================

    /// @dev Every function is non-payable, unlike the payable transfers of the EIP-721
    /// interface. Each call succeeds without value.
    function test_RFIX1_erc721_valuePositive_revertsEmpty() public {
        _ok(address(this), NFT, _e721SetOwner(NFT_ID, address(this)));
        _assertRejectsValue(NFT, _e721TransferFrom(address(this), RECIPIENT, NFT_ID));
        _assertRejectsValue(NFT, _e721Safe(address(this), RECIPIENT, NFT_ID));
        _assertRejectsValue(NFT, _e721SafeData(address(this), RECIPIENT, NFT_ID, hex"c0ffee"));
        _assertRejectsValue(NFT, _e721Approve(spender, NFT_ID));
        _assertRejectsValue(NFT, _eSetApprovalForAll(spender, true));
        _assertRejectsValue(NFT, _e721OwnerOf(NFT_ID));
        _assertRejectsValue(NFT, _e721SetOwner(NFT_ID, holder));
        _assertRejectsValue(NFT, _e721SetApproval(NFT_ID, spender));
        _assertRejectsValue(NFT, _eSetOperator(holder, spender, true));
        _assertRejectsValue(NFT, _e721ApprovalOf(NFT_ID));
        _assertRejectsValue(NFT, _eIsOperator(holder, spender));
    }

    /// @dev The model has no balanceOf, getApproved, isApprovedForAll or supportsInterface: they are unknown
    /// selectors.
    function test_RFIX1_erc721_unknownSelector_revertsEmpty() public {
        _ok(address(this), NFT, _e721SetOwner(NFT_ID, holder));
        _assertShortCalldataRejected(NFT);
        _assertUnknown(NFT, abi.encodeWithSignature("balanceOf(address)", holder));
        _assertUnknown(NFT, abi.encodeWithSignature("getApproved(uint256)", NFT_ID));
        _assertUnknown(NFT, abi.encodeWithSignature("isApprovedForAll(address,address)", holder, spender));
        _assertUnknown(NFT, abi.encodeWithSignature("supportsInterface(bytes4)", bytes4(0x80ac58cd)));
        _assertUnknown(NFT, abi.encodeWithSignature("transfer(address,uint256)", RECIPIENT, NFT_ID));
    }

    /// @dev The test-world setters and reads answer only the deployer.
    function test_RFIX1_erc721_adminFunctions_nonAdmin_revertsEmpty() public {
        _reverts(stranger, NFT, _e721SetOwner(NFT_ID, stranger), "");
        _reverts(stranger, NFT, _e721SetApproval(NFT_ID, stranger), "");
        _reverts(stranger, NFT, _eSetOperator(holder, stranger, true), "");
        _reverts(stranger, NFT, _e721ApprovalOf(NFT_ID), "");
        _reverts(stranger, NFT, _eIsOperator(holder, stranger), "");
        assertEq(_owner721(NFT_ID), address(0));
        assertEq(_approval721(NFT_ID), address(0));
        assertFalse(_isOperator(NFT, holder, stranger));
    }

    /// @dev from != owner is code 3 even when the caller is the owner. Holds for all three transfer functions; the
    /// control transfer from the owner succeeds.
    function test_RFIX1_erc721_fromNotOwner_FixtureFailure3() public {
        _ok(address(this), NFT, _e721SetOwner(NFT_ID, holder));
        _reverts(holder, NFT, _e721TransferFrom(stranger, RECIPIENT, NFT_ID), _fail(NOT_AUTHORISED));
        _reverts(holder, NFT, _e721Safe(stranger, RECIPIENT, NFT_ID), _fail(NOT_AUTHORISED));
        _reverts(holder, NFT, _e721SafeData(stranger, RECIPIENT, NFT_ID, hex"01"), _fail(NOT_AUTHORISED));
        assertEq(_owner721(NFT_ID), holder);

        _ok(holder, NFT, _e721TransferFrom(holder, RECIPIENT, NFT_ID));
        assertEq(_owner721(NFT_ID), RECIPIENT);
    }

    /// @dev A caller that is neither the owner, an operator of the owner, nor the approved address is code 3. The
    /// approved address and an operator are each authorised.
    function test_RFIX1_erc721_unauthorisedCaller_FixtureFailure3() public {
        _ok(address(this), NFT, _e721SetOwner(NFT_ID, holder));
        _ok(address(this), NFT, _e721SetApproval(NFT_ID, spender));
        _ok(address(this), NFT, _eSetOperator(holder, address(responder), true));
        _reverts(stranger, NFT, _e721TransferFrom(holder, RECIPIENT, NFT_ID), _fail(NOT_AUTHORISED));
        _reverts(stranger, NFT, _e721Safe(holder, RECIPIENT, NFT_ID), _fail(NOT_AUTHORISED));
        _reverts(stranger, NFT, _e721SafeData(holder, RECIPIENT, NFT_ID, ""), _fail(NOT_AUTHORISED));
        assertEq(_owner721(NFT_ID), holder);

        uint256 snap = vm.snapshotState();
        _ok(spender, NFT, _e721TransferFrom(holder, RECIPIENT, NFT_ID));
        assertEq(_owner721(NFT_ID), RECIPIENT, "approved address");
        vm.revertToState(snap);
        _ok(address(responder), NFT, _e721TransferFrom(holder, RECIPIENT, NFT_ID));
        assertEq(_owner721(NFT_ID), RECIPIENT, "operator");
    }

    /// @dev approve: a stranger is code 3; the owner and an operator of the owner may approve, and Approval names
    /// the owner, not the caller.
    function test_RFIX1_erc721_approve_ownerOrOperatorOnly() public {
        _ok(address(this), NFT, _e721SetOwner(NFT_ID, holder));
        _ok(address(this), NFT, _eSetOperator(holder, address(responder), true));
        _reverts(stranger, NFT, _e721Approve(stranger, NFT_ID), _fail(NOT_AUTHORISED));
        assertEq(_approval721(NFT_ID), address(0));

        vm.recordLogs();
        _ok(address(responder), NFT, _e721Approve(spender, NFT_ID));
        _assertSingleLog(vm.getRecordedLogs(), NFT, _t4(TOPIC_APPROVAL, _w(holder), _w(spender), bytes32(NFT_ID)), "");
        assertEq(_approval721(NFT_ID), spender);

        _ok(holder, NFT, _e721Approve(stranger, NFT_ID));
        assertEq(_approval721(NFT_ID), stranger);
    }

    /// @dev The approved address may transfer but may not approve: code 3. The authorisation list "owner,
    /// approved, operator" covers the transfer only; this case follows the model pending a ruling.
    function test_RFIX1_erc721_approveByApprovedAddress_FixtureFailure3() public {
        _ok(address(this), NFT, _e721SetOwner(NFT_ID, holder));
        _ok(address(this), NFT, _e721SetApproval(NFT_ID, spender));
        _reverts(spender, NFT, _e721Approve(stranger, NFT_ID), _fail(NOT_AUTHORISED));
        assertEq(_approval721(NFT_ID), spender);
    }

    /// @dev ownerOf of an unowned id returns the zero word and never reverts.
    function test_RFIX1_erc721_ownerOfUnowned_zeroWord() public {
        assertEq(_ok(stranger, NFT, _e721OwnerOf(NFT_ID)), abi.encode(address(0)));
        assertEq(_ok(stranger, NFT, _e721OwnerOf(type(uint256).max)), abi.encode(address(0)));
    }

    /// @dev A transfer moves the id, clears the approval without an Approval event and emits Transfer with three
    /// indexed arguments and empty data. It returns empty data.
    function test_RFIX1_erc721_transfer_clearsApproval_emitsOnlyTransfer() public {
        _ok(address(this), NFT, _e721SetOwner(NFT_ID, holder));
        _ok(address(this), NFT, _e721SetApproval(NFT_ID, spender));
        vm.recordLogs();
        assertEq(_ok(spender, NFT, _e721TransferFrom(holder, RECIPIENT, NFT_ID)), "", "returndata");
        _assertSingleLog(vm.getRecordedLogs(), NFT, _t4(TOPIC_TRANSFER, _w(holder), _w(RECIPIENT), bytes32(NFT_ID)), "");
        assertEq(_owner721(NFT_ID), RECIPIENT);
        assertEq(_approval721(NFT_ID), address(0), "approval kept");
    }

    /// @dev The safe transfers skip the hook on a receiver without code: if the hook ran, the empty output of a
    /// codeless account would be code 4.
    function test_RFIX1_erc721_safeToCodeless_noHook() public {
        _ok(address(this), NFT, _e721SetOwner(NFT_ID, holder));
        assertEq(_ok(holder, NFT, _e721Safe(holder, RECIPIENT, NFT_ID)), "");
        _ok(address(this), NFT, _e721SetOwner(NFT_ID, holder));
        assertEq(_ok(holder, NFT, _e721SafeData(holder, RECIPIENT, NFT_ID, hex"c0ffee")), "");
        assertEq(_owner721(NFT_ID), RECIPIENT);
    }

    /// @dev The hook gets onERC721Received(operator = msg.sender, from, id, data), with empty data for the
    /// three-argument variant; only the first 4 output bytes are compared, the other 28 are free.
    function test_RFIX1_erc721_hook_calldataAndMagic() public {
        address to = address(responder);
        responder.responderSet(false, abi.encodePacked(MAGIC_721, bytes28(keccak256("free tail"))));
        _ok(address(this), NFT, _eSetOperator(holder, spender, true));

        _ok(address(this), NFT, _e721SetOwner(NFT_ID, holder));
        _ok(spender, NFT, _e721SafeData(holder, to, NFT_ID, hex"c0ffee"));
        assertEq(
            responder.responderLastInput(),
            abi.encodeWithSelector(MAGIC_721, spender, holder, NFT_ID, bytes(hex"c0ffee")),
            "four-argument hook"
        );
        assertEq(_owner721(NFT_ID), to);

        _ok(address(this), NFT, _e721SetOwner(NFT_ID, holder));
        _ok(holder, NFT, _e721Safe(holder, to, NFT_ID));
        assertEq(
            responder.responderLastInput(),
            abi.encodeWithSelector(MAGIC_721, holder, holder, NFT_ID, bytes("")),
            "three-argument hook"
        );
        assertEq(responder.responderCalls(), 2);
        // transferFrom never calls the hook.
        _ok(address(this), NFT, _e721SetOwner(NFT_ID, holder));
        _ok(holder, NFT, _e721TransferFrom(holder, to, NFT_ID));
        assertEq(responder.responderCalls(), 2, "hook on transferFrom");
    }

    /// @dev Hook output that is empty, not 32 bytes, or not led by the magic, and an empty hook revert, are code 4;
    /// the whole transfer is undone.
    function test_RFIX1_erc721_hook_badOutputs_FixtureFailure4() public {
        address to = address(responder);
        _ok(address(this), NFT, _e721SetOwner(NFT_ID, holder));
        bytes[] memory outs = _badHookOutputs(MAGIC_721, MAGIC_1155);
        for (uint256 i = 0; i < outs.length; ++i) {
            responder.responderSet(false, outs[i]);
            _reverts(holder, NFT, _e721Safe(holder, to, NFT_ID), _fail(RECEIVER_REJECTED));
            _reverts(holder, NFT, _e721SafeData(holder, to, NFT_ID, hex"01"), _fail(RECEIVER_REJECTED));
        }
        responder.responderSet(true, "");
        _reverts(holder, NFT, _e721Safe(holder, to, NFT_ID), _fail(RECEIVER_REJECTED));
        _reverts(holder, NFT, _e721SafeData(holder, to, NFT_ID, ""), _fail(RECEIVER_REJECTED));
        assertEq(_owner721(NFT_ID), holder, "transfer kept after a rejected hook");
        assertEq(responder.responderCalls(), 0);
    }

    /// @dev A hook revert with data is bubbled verbatim, never mapped to code 4.
    function test_RFIX1_erc721_hook_revertData_bubbledVerbatim() public {
        address to = address(responder);
        _ok(address(this), NFT, _e721SetOwner(NFT_ID, holder));
        bytes[] memory reasons = _hookRevertReasons();
        for (uint256 i = 0; i < reasons.length; ++i) {
            responder.responderSet(true, reasons[i]);
            _reverts(holder, NFT, _e721Safe(holder, to, NFT_ID), reasons[i]);
            _reverts(holder, NFT, _e721SafeData(holder, to, NFT_ID, hex"02"), reasons[i]);
        }
        assertEq(_owner721(NFT_ID), holder);
    }

    /// @dev setApprovalForAll needs no authorisation and emits ApprovalForAll(msg.sender, operator, approved).
    function test_RFIX1_erc721_setApprovalForAll_anyCaller_emitsEvent() public {
        vm.recordLogs();
        assertEq(_ok(stranger, NFT, _eSetApprovalForAll(spender, true)), "");
        _assertSingleLog(
            vm.getRecordedLogs(), NFT, _t3(TOPIC_APPROVAL_FOR_ALL, _w(stranger), _w(spender)), abi.encode(true)
        );
        assertTrue(_isOperator(NFT, stranger, spender));
        _ok(stranger, NFT, _eSetApprovalForAll(spender, false));
        assertFalse(_isOperator(NFT, stranger, spender));
    }
}

/// @notice Conformance of the erc1155 and erc777 fixtures with the external-fixture model of the test world.
/// Every outcome is compared as raw returndata or raw revert data.
/// @dev A separate suite keeps each test contract within the initcode size limit.
contract FixtureTokensMultiTest is FixtureTokensBase {
    // =====================================================================================================
    // ERC-1155
    // =====================================================================================================

    /// @dev Every function is non-payable. Each call succeeds without value.
    function test_RFIX1_erc1155_valuePositive_revertsEmpty() public {
        _assertRejectsValue(MULTI, _e1155Safe(address(this), RECIPIENT, MULTI_ID, 0, ""));
        _assertRejectsValue(MULTI, _e1155Batch(address(this), RECIPIENT, new uint256[](0), new uint256[](0), ""));
        _assertRejectsValue(MULTI, _eSetApprovalForAll(spender, true));
        _assertRejectsValue(MULTI, _e1155BalanceOf(holder, MULTI_ID));
        _assertRejectsValue(MULTI, _e1155SetBalance(MULTI_ID, holder, 1));
        _assertRejectsValue(MULTI, _eSetOperator(holder, spender, true));
        _assertRejectsValue(MULTI, _eIsOperator(holder, spender));
    }

    /// @dev The model has no balanceOfBatch, isApprovedForAll, uri or supportsInterface.
    function test_RFIX1_erc1155_unknownSelector_revertsEmpty() public {
        _assertShortCalldataRejected(MULTI);
        _assertUnknown(
            MULTI, abi.encodeWithSignature("balanceOfBatch(address[],uint256[])", new address[](0), new uint256[](0))
        );
        _assertUnknown(MULTI, abi.encodeWithSignature("isApprovedForAll(address,address)", holder, spender));
        _assertUnknown(MULTI, abi.encodeWithSignature("uri(uint256)", MULTI_ID));
        _assertUnknown(MULTI, abi.encodeWithSignature("supportsInterface(bytes4)", bytes4(0xd9b67a26)));
        _assertUnknown(MULTI, _e721TransferFrom(holder, RECIPIENT, MULTI_ID));
    }

    /// @dev The test-world setters and reads answer only the deployer.
    function test_RFIX1_erc1155_adminFunctions_nonAdmin_revertsEmpty() public {
        _reverts(stranger, MULTI, _e1155SetBalance(MULTI_ID, stranger, 5), "");
        _reverts(stranger, MULTI, _eSetOperator(holder, stranger, true), "");
        _reverts(stranger, MULTI, _eIsOperator(holder, stranger), "");
        assertEq(_bal1155(stranger, MULTI_ID), 0);
        assertFalse(_isOperator(MULTI, holder, stranger));
    }

    /// @dev Unequal batch lengths are rejected before transfers; the matched batch remains a positive control.
    /// Fixture length guard; receive semantics: spec §5.9, lines 1378-1384.
    function test_RFIX1_erc1155_batchUnequalLengths_revertsEmpty() public {
        _ok(address(this), MULTI, _e1155SetBalance(MULTI_ID, holder, 5));
        uint256[] memory oneId = new uint256[](1);
        oneId[0] = MULTI_ID;
        uint256[] memory oneAmount = new uint256[](1);
        oneAmount[0] = 1;
        uint256[] memory twoIds = _pair(MULTI_ID, MULTI_ID);
        uint256[] memory twoAmounts = _pair(1, 1);

        vm.recordLogs();
        _reverts(holder, MULTI, _e1155Batch(holder, RECIPIENT, twoIds, oneAmount, ""), "");
        _reverts(holder, MULTI, _e1155Batch(holder, RECIPIENT, oneId, twoAmounts, ""), "");
        assertEq(vm.getRecordedLogs().length, 0, "log on rejected batch");
        assertEq(_bal1155(holder, MULTI_ID), 5, "sender balance changed");
        assertEq(_bal1155(RECIPIENT, MULTI_ID), 0, "recipient balance changed");

        _ok(holder, MULTI, _e1155Batch(holder, RECIPIENT, twoIds, twoAmounts, ""));
        assertEq(_bal1155(holder, MULTI_ID), 3);
        assertEq(_bal1155(RECIPIENT, MULTI_ID), 2);
    }

    /// @dev Authorisation is checked before any balance: a stranger moving from an empty holder is code 3, not
    /// code 1. The holder itself then gets code 1.
    function test_RFIX1_erc1155_authBeforeBalance_FixtureFailure3() public {
        uint256[] memory ids = _pair(MULTI_ID, MULTI_ID);
        uint256[] memory amts = _pair(1, 1);
        _reverts(stranger, MULTI, _e1155Safe(holder, RECIPIENT, MULTI_ID, 1, ""), _fail(NOT_AUTHORISED));
        _reverts(stranger, MULTI, _e1155Batch(holder, RECIPIENT, ids, amts, ""), _fail(NOT_AUTHORISED));
        _reverts(holder, MULTI, _e1155Safe(holder, RECIPIENT, MULTI_ID, 1, ""), _fail(INSUFFICIENT_BALANCE));
        _reverts(holder, MULTI, _e1155Batch(holder, RECIPIENT, ids, amts, ""), _fail(INSUFFICIENT_BALANCE));
    }

    /// @dev A balance too low is code 1; the item that fails undoes the earlier items.
    function test_RFIX1_erc1155_insufficientBalance_FixtureFailure1() public {
        _ok(address(this), MULTI, _e1155SetBalance(MULTI_ID, holder, 5));
        _reverts(holder, MULTI, _e1155Safe(holder, RECIPIENT, MULTI_ID, 6, ""), _fail(INSUFFICIENT_BALANCE));
        _reverts(
            holder,
            MULTI,
            _e1155Batch(holder, RECIPIENT, _pair(MULTI_ID, MULTI_ID + 1), _pair(5, 1), ""),
            _fail(INSUFFICIENT_BALANCE)
        );
        assertEq(_bal1155(holder, MULTI_ID), 5);
        assertEq(_bal1155(RECIPIENT, MULTI_ID), 0);
    }

    /// @dev An operator of `from` is authorised; TransferSingle names the operator (msg.sender), and its data is
    /// (id, value).
    function test_RFIX1_erc1155_operator_transferSingle_event() public {
        _ok(address(this), MULTI, _e1155SetBalance(MULTI_ID, holder, 5));
        _ok(address(this), MULTI, _eSetOperator(holder, spender, true));
        vm.recordLogs();
        assertEq(_ok(spender, MULTI, _e1155Safe(holder, RECIPIENT, MULTI_ID, 2, hex"aa")), "");
        _assertSingleLog(
            vm.getRecordedLogs(),
            MULTI,
            _t4(TOPIC_TRANSFER_SINGLE, _w(spender), _w(holder), _w(RECIPIENT)),
            abi.encode(MULTI_ID, uint256(2))
        );
        assertEq(_bal1155(holder, MULTI_ID), 3);
        assertEq(_bal1155(RECIPIENT, MULTI_ID), 2);
    }

    /// @dev Batch items move one after another, so a repeated id sees the balance the previous item left:
    /// [3, 2] of a balance of 5 succeeds, [3, 3] is code 1 although each item alone fits.
    /// One TransferBatch event carries (ids, values).
    function test_RFIX1_erc1155_batchDuplicateIds_sequential() public {
        _ok(address(this), MULTI, _e1155SetBalance(MULTI_ID, holder, 5));
        uint256[] memory ids = _pair(MULTI_ID, MULTI_ID);
        _reverts(holder, MULTI, _e1155Batch(holder, RECIPIENT, ids, _pair(3, 3), ""), _fail(INSUFFICIENT_BALANCE));

        uint256[] memory amts = _pair(3, 2);
        vm.recordLogs();
        assertEq(_ok(holder, MULTI, _e1155Batch(holder, RECIPIENT, ids, amts, "")), "");
        _assertSingleLog(
            vm.getRecordedLogs(),
            MULTI,
            _t4(TOPIC_TRANSFER_BATCH, _w(holder), _w(holder), _w(RECIPIENT)),
            abi.encode(ids, amts)
        );
        assertEq(_bal1155(holder, MULTI_ID), 0);
        assertEq(_bal1155(RECIPIENT, MULTI_ID), 5);
    }

    /// @dev The single and batch hooks get onERC1155Received(operator, from, id, value, data) and
    /// onERC1155BatchReceived(operator, from, ids, values, data), each with its own magic.
    function test_RFIX1_erc1155_hook_calldataAndMagic() public {
        address to = address(responder);
        _ok(address(this), MULTI, _e1155SetBalance(MULTI_ID, holder, 10));

        responder.responderSet(false, abi.encodePacked(MAGIC_1155, bytes28(0)));
        _ok(holder, MULTI, _e1155Safe(holder, to, MULTI_ID, 4, hex"beef"));
        assertEq(
            responder.responderLastInput(),
            abi.encodeWithSelector(MAGIC_1155, holder, holder, MULTI_ID, uint256(4), bytes(hex"beef"))
        );

        uint256[] memory ids = _pair(MULTI_ID, MULTI_ID);
        uint256[] memory amts = _pair(1, 2);
        responder.responderSet(false, abi.encodePacked(MAGIC_1155_BATCH, bytes28(keccak256("free tail"))));
        _ok(holder, MULTI, _e1155Batch(holder, to, ids, amts, hex"01"));
        assertEq(
            responder.responderLastInput(),
            abi.encodeWithSelector(MAGIC_1155_BATCH, holder, holder, ids, amts, bytes(hex"01"))
        );
        assertEq(_bal1155(to, MULTI_ID), 7);
    }

    /// @dev Bad hook outputs, the other hook's magic and an empty hook revert are code 4 on both 1155 transfers.
    function test_RFIX1_erc1155_hook_badOutputs_FixtureFailure4() public {
        address to = address(responder);
        _ok(address(this), MULTI, _e1155SetBalance(MULTI_ID, holder, 10));
        uint256[] memory ids = _pair(MULTI_ID, MULTI_ID);
        uint256[] memory amts = _pair(1, 1);

        bytes[] memory outs = _badHookOutputs(MAGIC_1155, MAGIC_1155_BATCH);
        for (uint256 i = 0; i < outs.length; ++i) {
            responder.responderSet(false, outs[i]);
            _reverts(holder, MULTI, _e1155Safe(holder, to, MULTI_ID, 1, ""), _fail(RECEIVER_REJECTED));
        }
        outs = _badHookOutputs(MAGIC_1155_BATCH, MAGIC_1155);
        for (uint256 i = 0; i < outs.length; ++i) {
            responder.responderSet(false, outs[i]);
            _reverts(holder, MULTI, _e1155Batch(holder, to, ids, amts, ""), _fail(RECEIVER_REJECTED));
        }
        responder.responderSet(true, "");
        _reverts(holder, MULTI, _e1155Safe(holder, to, MULTI_ID, 1, ""), _fail(RECEIVER_REJECTED));
        _reverts(holder, MULTI, _e1155Batch(holder, to, ids, amts, ""), _fail(RECEIVER_REJECTED));
        assertEq(_bal1155(holder, MULTI_ID), 10, "transfer kept after a rejected hook");
    }

    /// @dev A hook revert with data is bubbled verbatim on both 1155 transfers.
    function test_RFIX1_erc1155_hook_revertData_bubbledVerbatim() public {
        address to = address(responder);
        _ok(address(this), MULTI, _e1155SetBalance(MULTI_ID, holder, 10));
        bytes[] memory reasons = _hookRevertReasons();
        for (uint256 i = 0; i < reasons.length; ++i) {
            responder.responderSet(true, reasons[i]);
            _reverts(holder, MULTI, _e1155Safe(holder, to, MULTI_ID, 1, ""), reasons[i]);
            _reverts(holder, MULTI, _e1155Batch(holder, to, _pair(MULTI_ID, MULTI_ID), _pair(1, 1), ""), reasons[i]);
        }
        assertEq(_bal1155(holder, MULTI_ID), 10);
    }

    /// @dev A receiver without code gets no hook: if the hook ran, the empty output would be code 4.
    function test_RFIX1_erc1155_toCodeless_noHook() public {
        _ok(address(this), MULTI, _e1155SetBalance(MULTI_ID, holder, 2));
        _ok(holder, MULTI, _e1155Safe(holder, RECIPIENT, MULTI_ID, 1, ""));
        _ok(holder, MULTI, _e1155Batch(holder, RECIPIENT, _pair(MULTI_ID, MULTI_ID), _pair(0, 1), ""));
        assertEq(_bal1155(RECIPIENT, MULTI_ID), 2);
    }

    // =====================================================================================================
    // ERC-777
    // =====================================================================================================

    /// @dev Every function is non-payable. Each call succeeds without value.
    function test_RFIX1_erc777_valuePositive_revertsEmpty() public {
        _assertRejectsValue(FUNGIBLE, _e777Send(RECIPIENT, 0, ""));
        _assertRejectsValue(FUNGIBLE, _e777SetBalance(holder, 1));
        _assertRejectsValue(FUNGIBLE, _e777SetImplementer(holder, address(responder)));
        _assertRejectsValue(FUNGIBLE, _e777BalanceOf(holder));
    }

    /// @dev send is the only public function of the model: no ERC-20 surface.
    function test_RFIX1_erc777_unknownSelector_revertsEmpty() public {
        _ok(address(this), FUNGIBLE, _e777SetBalance(holder, 10));
        _assertShortCalldataRejected(FUNGIBLE);
        _assertUnknown(FUNGIBLE, abi.encodeWithSignature("balanceOf(address)", holder));
        _assertUnknown(FUNGIBLE, _e20Transfer(RECIPIENT, 1));
        _assertUnknown(FUNGIBLE, _e20TransferFrom(holder, RECIPIENT, 1));
        _assertUnknown(
            FUNGIBLE,
            abi.encodeWithSignature("operatorSend(address,address,uint256,bytes,bytes)", holder, RECIPIENT, 1, "", "")
        );
    }

    /// @dev The test-world setters and reads answer only the deployer.
    function test_RFIX1_erc777_adminFunctions_nonAdmin_revertsEmpty() public {
        _reverts(stranger, FUNGIBLE, _e777SetBalance(stranger, 5), "");
        _reverts(stranger, FUNGIBLE, _e777SetImplementer(RECIPIENT, address(responder)), "");
        _reverts(stranger, FUNGIBLE, _e777BalanceOf(stranger), "");
        assertEq(_bal777(stranger), 0);
        // The implementer was not written: a send to RECIPIENT calls nobody.
        _ok(address(this), FUNGIBLE, _e777SetBalance(holder, 1));
        _ok(holder, FUNGIBLE, _e777Send(RECIPIENT, 1, ""));
        assertEq(responder.responderCalls(), 0);
    }

    /// @dev A balance too low is code 1.
    function test_RFIX1_erc777_insufficientBalance_FixtureFailure1() public {
        _ok(address(this), FUNGIBLE, _e777SetBalance(holder, 5));
        _reverts(holder, FUNGIBLE, _e777Send(RECIPIENT, 6, ""), _fail(INSUFFICIENT_BALANCE));
        assertEq(_bal777(holder), 5);
    }

    /// @dev send moves the amount and emits only Sent(operator, from, to, amount, data, "") with operator = from =
    /// msg.sender; no ERC-20 Transfer. It returns empty data.
    function test_RFIX1_erc777_send_emitsSentOnly() public {
        _ok(address(this), FUNGIBLE, _e777SetBalance(holder, 5));
        vm.recordLogs();
        assertEq(_ok(holder, FUNGIBLE, _e777Send(RECIPIENT, 2, hex"0bad")), "");
        _assertSingleLog(
            vm.getRecordedLogs(),
            FUNGIBLE,
            _t4(TOPIC_SENT, _w(holder), _w(holder), _w(RECIPIENT)),
            abi.encode(uint256(2), bytes(hex"0bad"), bytes(""))
        );
        assertEq(_bal777(holder), 3);
        assertEq(_bal777(RECIPIENT), 2);
    }

    /// @dev The hook goes to implementers[to], not to `to`: a recipient with code and no implementer is never
    /// called, since no ERC-1820 registry exists.
    function test_RFIX1_erc777_noImplementer_noCall() public {
        _ok(address(this), FUNGIBLE, _e777SetBalance(holder, 5));
        responder.responderSet(true, "");
        _ok(holder, FUNGIBLE, _e777Send(address(responder), 5, ""));
        assertEq(_bal777(address(responder)), 5);
    }

    /// @dev The implementer gets tokensReceived(operator, from, to, amount, data, "") and its output is ignored.
    function test_RFIX1_erc777_implementer_calldata_outputIgnored() public {
        _ok(address(this), FUNGIBLE, _e777SetBalance(holder, 5));
        _ok(address(this), FUNGIBLE, _e777SetImplementer(RECIPIENT, address(responder)));
        responder.responderSet(false, hex"99");
        assertEq(_ok(holder, FUNGIBLE, _e777Send(RECIPIENT, 4, hex"5151")), "");
        assertEq(
            responder.responderLastInput(),
            abi.encodeWithSelector(TOKENS_RECEIVED, holder, holder, RECIPIENT, uint256(4), bytes(hex"5151"), bytes(""))
        );
        assertEq(responder.responderCalls(), 1);
        assertEq(_bal777(RECIPIENT), 4);
    }

    /// @dev An implementer without code succeeds: there is no code-size gate.
    function test_RFIX1_erc777_codelessImplementer_succeeds() public {
        _ok(address(this), FUNGIBLE, _e777SetBalance(holder, 5));
        _ok(address(this), FUNGIBLE, _e777SetImplementer(RECIPIENT, stranger));
        _ok(holder, FUNGIBLE, _e777Send(RECIPIENT, 5, ""));
        assertEq(_bal777(RECIPIENT), 5);
    }

    /// @dev An implementer revert is bubbled verbatim, an empty one as an empty revert, never as code 4, and the
    /// send is undone.
    function test_RFIX1_erc777_implementerRevert_bubbledVerbatim_emptyStaysEmpty() public {
        _ok(address(this), FUNGIBLE, _e777SetBalance(holder, 5));
        _ok(address(this), FUNGIBLE, _e777SetImplementer(RECIPIENT, address(responder)));
        responder.responderSet(true, "");
        _reverts(holder, FUNGIBLE, _e777Send(RECIPIENT, 1, ""), "");
        bytes[] memory reasons = _hookRevertReasons();
        for (uint256 i = 0; i < reasons.length; ++i) {
            responder.responderSet(true, reasons[i]);
            _reverts(holder, FUNGIBLE, _e777Send(RECIPIENT, 1, ""), reasons[i]);
        }
        assertEq(_bal777(holder), 5);
        assertEq(_bal777(RECIPIENT), 0);
    }
}
