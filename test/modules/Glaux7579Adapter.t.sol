// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import "../../src/lib/GlauxConstants.sol" as G;
import {GlauxState} from "../../src/lib/GlauxState.sol";
import {PackedUserOperation} from "../../src/interfaces/PackedUserOperation.sol";
import {
    Execution,
    ModuleInit,
    IERC7579Account,
    IModule,
    IUserOpExecution
} from "../../src/interfaces/IERC7579Account.sol";
import {IGlauxInstallContext} from "../../src/interfaces/IGlauxNamespaceAware.sol";
import {Glaux7579Adapter, GlauxExecution} from "../../src/modules/Glaux7579Adapter.sol";
import {FalconSessionValidator} from "../../src/modules/FalconSessionValidator.sol";

interface ISignatureAccount {
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4);
}

contract ChecksRelay {
    function relaySignature(bytes calldata payload, address sender) external view returns (bytes memory) {
        (bool ok, bytes memory result) = msg.sender.staticcall(abi.encodePacked(payload, sender));
        require(ok);
        return result;
    }
}

/// @dev The owner drives core transitions directly. All module entry points go through delegatecall.
contract EightSlotAccount {
    uint256 private constant POLICY = uint256(keccak256("glaux.account.initPolicy")) - 1;
    uint256 private constant PUBLISHED = uint256(keccak256("glaux.account.published")) - 1;
    address private immutable OWNER;
    ChecksRelay private immutable CHECKS;

    constructor(ChecksRelay checks) {
        OWNER = msg.sender;
        CHECKS = checks;
    }

    function configure(address adapter, uint32 epoch, bool pq, bytes32 policy) external {
        require(msg.sender == OWNER);
        GlauxState.storeState(G.ANCHORED | (pq ? G.MODE_PQ : 0));
        GlauxState.storeModule(adapter, epoch, adapter == address(0) ? bytes32(0) : adapter.codehash);
        uint256 slot = POLICY;
        assembly ("memory-safe") { sstore(slot, policy) }
    }

    function module() external view returns (address moduleAddress, uint32 moduleEpoch, bytes32 moduleCodeHash) {
        (moduleAddress, moduleEpoch) = GlauxState.unpackModule(GlauxState.loadModuleWord());
        moduleCodeHash = GlauxState.loadWord(G.MODULE_HASH_SLOT);
    }

    function upgrade(address next) external {
        require(msg.sender == OWNER);
        uint256 st = GlauxState.loadState();
        if (st & G.UPGRADED == 0) {
            if (st & G.MODE_PQ != 0) {
                GlauxState.preservePqScheme();
            } else {
                uint256 slot = POLICY;
                assembly ("memory-safe") { sstore(slot, 0) }
            }
        }
        GlauxState.storeModule(next, 0, next.codehash);
        GlauxState.storeState(st | G.UPGRADED);
    }

    function root(bytes calldata payload) external returns (bytes memory) {
        require(msg.sender == OWNER);
        uint256 state = GlauxState.loadState();
        GlauxState.storeState(state | G.LOCK);
        (bool ok, bytes memory result) = address(this).call(payload);
        if (!ok) _bubble(result);
        GlauxState.storeState(state);
        return result;
    }

    /// @dev Model the unlocked self-call from classical SEL_EXEC4337.
    function unlockedSelf(bytes calldata payload) external returns (bytes memory) {
        require(msg.sender == OWNER);
        (bool ok, bytes memory result) = address(this).call(payload);
        if (!ok) _bubble(result);
        return result;
    }

    function _snapshot() private view returns (bytes32) {
        return keccak256(
            abi.encode(
                GlauxState.loadPqRoot(),
                GlauxState.loadModuleWord(),
                GlauxState.loadWord(G.MODULE_HASH_SLOT),
                GlauxState.loadWord(G.PQ_SCHEME_SLOT),
                GlauxState.loadWord(G.PQ_SCHEME_HASH_SLOT),
                GlauxState.loadWord(PUBLISHED),
                GlauxState.loadWord(POLICY)
            )
        );
    }

    fallback(bytes calldata data) external payable returns (bytes memory) {
        if (msg.sig == ISignatureAccount.isValidSignature.selector && msg.sender != address(CHECKS)) {
            return CHECKS.relaySignature(data, msg.sender);
        }
        uint256 state = GlauxState.loadState();
        if (data.length == 0 || state & G.ANCHORED == 0 || (state & G.LOCK != 0 && msg.sender != address(this))) {
            revert G.NoModule();
        }
        bool upgraded = state & G.UPGRADED != 0;
        address adapter = address(uint160(uint256(GlauxState.loadWord(upgraded ? G.PQ_SCHEME_SLOT : G.MODULE_SLOT))));
        require(
            GlauxState.admissible(adapter, GlauxState.loadWord(upgraded ? G.PQ_SCHEME_HASH_SLOT : G.MODULE_HASH_SLOT))
        );
        bytes32 snapshot = _snapshot();
        (bool ok, bytes memory result) = adapter.delegatecall(data);
        if (!ok) _bubble(result);
        uint256 afterState = GlauxState.loadState();
        require(snapshot == _snapshot() && state >> 40 == afterState >> 40);
        require(afterState >= state && afterState - state <= (state & G.LOCK == 0 ? 255 : 0));
        return result;
    }

    receive() external payable {}

    function _bubble(bytes memory result) private pure {
        assembly ("memory-safe") { revert(add(result, 32), mload(result)) }
    }
}

contract MockEntryPoint {
    receive() external payable {}

    function run(PackedUserOperation calldata op, bytes32 hash, uint256 funds) public returns (uint256 result) {
        result = validate(op, hash, funds);
        if (uint160(result) == 0) perform(op, hash);
    }

    function validate(PackedUserOperation calldata op, bytes32 hash, uint256 funds) public returns (uint256) {
        return Glaux7579Adapter(payable(op.sender)).validateUserOp(op, hash, funds);
    }

    function perform(PackedUserOperation calldata op, bytes32 hash) public {
        if (bytes4(op.callData) == IUserOpExecution.executeUserOp.selector) {
            IUserOpExecution(op.sender).executeUserOp(op, hash);
        } else {
            (bool ok, bytes memory result) = op.sender.call(op.callData);
            if (!ok) assembly ("memory-safe") { revert(add(result, 32), mload(result)) }
        }
    }

    function bundle(PackedUserOperation calldata a, PackedUserOperation calldata b)
        external
        returns (uint256 first, uint256 second, bool executedA, bool executedB)
    {
        first = validate(a, bytes32(uint256(1)), 0);
        second = validate(b, bytes32(uint256(2)), 0);
        if (uint160(first) == 0) {
            (executedA,) = address(this).call(abi.encodeCall(this.perform, (a, bytes32(uint256(1)))));
        }
        if (uint160(second) == 0) {
            (executedB,) = address(this).call(abi.encodeCall(this.perform, (b, bytes32(uint256(2)))));
        }
    }

    function tryPayload(PackedUserOperation calldata op, bytes32 hash, bytes calldata other) external returns (bool) {
        require(validate(op, hash, 0) == 0);
        (bool ok,) = op.sender.call(other);
        perform(op, hash);
        return ok;
    }
}

contract SmartSessionsMock {
    function isModuleType(uint256 id) external pure returns (bool) {
        return id == 1 || id == 2;
    }

    function onInstall(bytes calldata) external view {
        require(IERC7579Account(msg.sender).supportsModule(1));
    }
    function onUninstall(bytes calldata) external pure {}

    function validateUserOp(PackedUserOperation calldata op, bytes32) external pure returns (uint256) {
        if (op.signature.length != 1 || op.signature[0] != 0x42) return 1;
        bytes calldata data = op.callData;
        if (bytes4(data) == IUserOpExecution.executeUserOp.selector) data = data[4:];
        return bytes4(data) == IERC7579Account.execute.selector ? 0 : 1;
    }

    function isValidSignatureWithSender(address sender, bytes32 hash, bytes calldata sig)
        external
        pure
        returns (bytes4)
    {
        if (hash == keccak256("permit") && sig.length == 20 && sender == address(bytes20(sig))) {
            return ISignatureAccount.isValidSignature.selector;
        }
        return 0xffffffff;
    }
}

contract SpendingLimitHook {
    bytes32 public lastPayload;
    bytes4 public lastSelector;
    address public caller;
    uint256 public checks;
    bool public failPost;

    function isModuleType(uint256 id) external pure returns (bool) {
        return id == 4;
    }
    function onInstall(bytes calldata) external pure {}
    function onUninstall(bytes calldata) external pure {}

    function rejectPost() external {
        failPost = true;
    }

    function preCheck(address sender, uint256, bytes calldata data) external returns (bytes memory) {
        bytes4 entry = bytes4(data);
        require(entry == IERC7579Account.execute.selector || entry == IERC7579Account.executeFromExecutor.selector);
        bytes32 mode = bytes32(data[4:36]);
        bytes calldata body = data[100:100 + uint256(bytes32(data[68:100]))];
        require(keccak256(data) == keccak256(abi.encodeWithSelector(entry, mode, body)));
        Execution[] memory calls = GlauxExecution.decode(mode, body, msg.sender);
        uint256 requested;
        for (uint256 i; i < calls.length; ++i) {
            requested += calls[i].value;
        }
        require(requested <= 100, "spending limit");
        caller = sender;
        lastSelector = entry;
        lastPayload = keccak256(data);
        return abi.encode(++checks);
    }

    function postCheck(bytes calldata context) external view {
        require(!failPost && abi.decode(context, (uint256)) == checks);
    }
}

abstract contract NonceFault {
    /// @dev Fault injection isolates the module frame's state comparison from native signature handling.
    function drift() external {
        Vm vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
        bytes32 slot = bytes32(G.STATE_SLOT);
        vm.store(msg.sender, slot, bytes32(uint256(vm.load(msg.sender, slot)) + 1));
    }
}

contract ModuleTarget is NonceFault {
    uint256 public calls;

    function ping() external payable {
        ++calls;
    }

    function reject() external pure {
        revert("target");
    }

    function permit(address validator) external {
        bytes4 result = ISignatureAccount(msg.sender)
            .isValidSignature(keccak256("permit"), abi.encodePacked(validator, address(this)));
        require(result == ISignatureAccount.isValidSignature.selector);
        ++calls;
    }
}

contract HandlerMock is NonceFault {
    address public lastSender;

    function isModuleType(uint256 id) external pure returns (bool) {
        return id == 3;
    }
    function onInstall(bytes calldata) external pure {}
    function onUninstall(bytes calldata) external pure {}

    function sender() external pure returns (address) {
        return address(bytes20(msg.data[msg.data.length - 20:]));
    }

    function write() external {
        lastSender = address(bytes20(msg.data[msg.data.length - 20:]));
    }
}

contract FalconVerifierMock {
    function verify(bytes32 digest, bytes calldata key, bytes calldata signature) external pure returns (bool) {
        return key.length == 1024 && signature.length == 666 && bytes32(signature[:32]) == digest;
    }
}

abstract contract ModuleFixture is Test {
    Glaux7579Adapter internal impl;
    Glaux7579Adapter internal account;
    EightSlotAccount internal core;
    ChecksRelay internal checks;
    SmartSessionsMock internal smart;
    ModuleTarget internal target;
    MockEntryPoint internal ep = MockEntryPoint(payable(G.ENTRYPOINT));
    bytes32 internal constant SALT = keccak256("salt");

    function setUp() public virtual {
        checks = ChecksRelay(vm.deployCode("Glaux7579Adapter.t.sol:ChecksRelay"));
        impl = Glaux7579Adapter(payable(vm.deployCode("Glaux7579Adapter.sol:Glaux7579Adapter", abi.encode(checks))));
        core = EightSlotAccount(payable(vm.deployCode("Glaux7579Adapter.t.sol:EightSlotAccount", abi.encode(checks))));
        account = Glaux7579Adapter(payable(address(core)));
        smart = SmartSessionsMock(vm.deployCode("Glaux7579Adapter.t.sol:SmartSessionsMock"));
        target = ModuleTarget(vm.deployCode("Glaux7579Adapter.t.sol:ModuleTarget"));
        vm.etch(G.ENTRYPOINT, vm.getDeployedCode("Glaux7579Adapter.t.sol:MockEntryPoint"));
        vm.deal(address(core), 2 ether);
    }

    function _init(uint256 id, address module, bytes memory data) internal view returns (ModuleInit memory) {
        return ModuleInit(id, module, module.codehash, data);
    }

    function _policy(bytes32 salt, ModuleInit[] memory inits) internal pure returns (bytes32) {
        return keccak256(abi.encode("glaux.7579.bootstrap.v1", salt, keccak256(abi.encode(inits))));
    }

    function _configure(bool pq, uint32 epoch, ModuleInit[] memory inits) internal {
        core.configure(address(impl), epoch, pq, _policy(SALT, inits));
        account.bootstrapModules(SALT, inits);
    }

    function _native(bytes memory data, uint256 value) internal view returns (bytes memory) {
        return abi.encodeCall(IERC7579Account.execute, (bytes32(0), abi.encodePacked(address(target), value, data)));
    }

    function _generic(bytes memory payload, bool wrap) internal view returns (PackedUserOperation memory op) {
        (bytes32 ns, uint64 gen) = account.validatorContext(address(smart));
        op.sender = address(core);
        op.nonce = uint256(uint160(address(smart))) << 96;
        op.callData = wrap ? abi.encodePacked(IUserOpExecution.executeUserOp.selector, payload) : payload;
        op.signature = abi.encodePacked(smart, ns, gen, hex"42");
    }
}

contract AdapterExecutionTest is ModuleFixture {
    SpendingLimitHook internal hook;

    function setUp() public override {
        super.setUp();
        hook = SpendingLimitHook(vm.deployCode("Glaux7579Adapter.t.sol:SpendingLimitHook"));
        ModuleInit[] memory inits = new ModuleInit[](3);
        inits[0] = _init(1, address(smart), "");
        inits[1] = _init(2, address(smart), "");
        inits[2] = _init(4, address(hook), "");
        _configure(true, 1, inits);
    }

    function testNativeExecuteAndWrappedExecuteShareHookEncoding() public {
        bytes memory payload = _native(abi.encodeCall(target.ping, ()), 7);
        for (uint256 i; i < 2; ++i) {
            PackedUserOperation memory op = _generic(payload, i == 1);
            assertEq(ep.run(op, bytes32(i), 0), 0);
            assertEq(hook.lastSelector(), IERC7579Account.execute.selector);
            assertEq(hook.lastPayload(), keccak256(payload));
            assertEq(hook.caller(), G.ENTRYPOINT);
            vm.expectRevert(Glaux7579Adapter.InvalidTicket.selector);
            ep.perform(op, bytes32(i));
        }
        assertEq(target.calls(), 2);
        assertEq(address(target).balance, 14);
    }

    function testTicketBindsNativePayloadAndWrappedHash() public {
        bytes memory payload = _native(abi.encodeCall(target.ping, ()), 0);
        PackedUserOperation memory op = _generic(payload, false);
        assertFalse(ep.tryPayload(op, bytes32(0), _native(abi.encodeCall(target.ping, ()), 1)));
        op = _generic(payload, true);
        assertFalse(
            ep.tryPayload(op, bytes32(0), abi.encodeCall(IUserOpExecution.executeUserOp, (op, bytes32(uint256(1)))))
        );
        assertEq(target.calls(), 2);
    }

    function testSpendingLimitHookRejectsBothExecutionEntrypoints() public {
        bytes memory payload = _native(abi.encodeCall(target.ping, ()), 101);
        for (uint256 i; i < 2; ++i) {
            PackedUserOperation memory op = _generic(payload, i == 1);
            vm.expectRevert(bytes("spending limit"));
            ep.run(op, bytes32(i), 0);
        }
        assertEq(target.calls(), 0);
        assertEq(address(target).balance, 0);
    }

    function testIdenticalNativeOperationsRetainBothTickets() public {
        PackedUserOperation memory a = _generic(_native(abi.encodeCall(target.ping, ()), 0), false);
        PackedUserOperation memory b = _generic(a.callData, false);
        ++b.nonce;
        (uint256 x, uint256 y, bool first, bool second) = ep.bundle(a, b);
        assertEq(x | y, 0);
        assertTrue(first && second);
        assertEq(target.calls(), 2);
    }

    function testDummySignaturePrefundsWithoutTicket() public {
        PackedUserOperation memory op = _generic(_native("", 0), false);
        op.signature[60] = 0;
        uint256 beforeBalance = G.ENTRYPOINT.balance;
        assertEq(ep.validate(op, bytes32(0), 27), 1);
        assertEq(G.ENTRYPOINT.balance, beforeBalance + 27);
        vm.expectRevert(Glaux7579Adapter.InvalidTicket.selector);
        ep.perform(op, bytes32(0));
    }

    function testDirectEntryAdminAndInvalidRouting() public {
        PackedUserOperation memory op = _generic(_native("", 0), false);
        vm.expectRevert(Glaux7579Adapter.Unauthorized.selector);
        account.validateUserOp(op, bytes32(0), 0);
        vm.expectRevert(Glaux7579Adapter.Unauthorized.selector);
        account.installModule(1, address(smart), "");
        vm.expectRevert(Glaux7579Adapter.InvalidModule.selector);
        account.executeFromExecutor(0, abi.encodePacked(address(target), uint256(0)));
        op.nonce = 0;
        assertEq(ep.validate(op, bytes32(0), 0), 1);
        op = _generic(op.callData, false);
        op.signature[52] = 0xff;
        assertEq(ep.validate(op, bytes32(0), 0), 1);
    }

    function testSenderAwareRelayIncludingStaticCallbackDuringExecution() public {
        bytes memory sig = abi.encodePacked(smart, address(this));
        ISignatureAccount relay = ISignatureAccount(address(account));
        assertEq(relay.isValidSignature(keccak256("permit"), sig), relay.isValidSignature.selector);
        vm.prank(address(0x456));
        assertEq(relay.isValidSignature(keccak256("permit"), sig), bytes4(0xffffffff));
        (bool ok, bytes memory result) = address(account)
            .staticcall(
                abi.encodePacked(
                    abi.encodeCall(
                        relay.isValidSignature, (keccak256("permit"), abi.encodePacked(smart, address(0x456)))
                    ),
                    address(0x456)
                )
            );
        assertTrue(ok);
        assertEq(abi.decode(result, (bytes4)), bytes4(0xffffffff));
        bytes memory payload = _native(abi.encodeCall(target.permit, (address(smart))), 0);
        assertEq(ep.run(_generic(payload, false), bytes32(0), 0), 0);
        assertEq(target.calls(), 1);
        (ok, result) = address(account)
            .staticcall(
                abi.encodePacked(
                    relay.isValidSignature.selector, keccak256("permit"), uint256(64), uint256(40), smart, address(this)
                )
            );
        assertTrue(ok);
        assertEq(abi.decode(result, (bytes4)), relay.isValidSignature.selector);

        // A declared signature that extends into the relay's sender suffix must fail.
        (ok, result) = address(account)
            .staticcall(
                abi.encodePacked(relay.isValidSignature.selector, keccak256("permit"), uint256(64), uint256(40), smart)
            );
        assertTrue(ok);
        assertEq(abi.decode(result, (bytes4)), bytes4(0xffffffff));
    }

    function testFrameRejectsNonceDriftAcrossExecutionPaths() public {
        bytes memory body = abi.encodePacked(address(target), uint256(0), abi.encodeCall(target.drift, ()));
        bytes memory payload = abi.encodeCall(IERC7579Account.execute, (bytes32(0), body));
        bytes32 initial = vm.load(address(core), bytes32(G.STATE_SLOT));
        for (uint256 i; i < 2; ++i) {
            PackedUserOperation memory op = _generic(payload, i == 1);
            vm.expectRevert(Glaux7579Adapter.FrameChanged.selector);
            ep.run(op, bytes32(i), 0);
        }
        vm.prank(address(smart));
        vm.expectRevert(Glaux7579Adapter.FrameChanged.selector);
        account.executeFromExecutor(0, body);
        assertEq(vm.load(address(core), bytes32(G.STATE_SLOT)), initial);
        assertEq(hook.checks(), 0);
    }

    function testBatchCanonicalitySelfTargetAndTryEventLayout() public {
        Execution[] memory calls = new Execution[](2);
        calls[0] = Execution(address(target), 0, abi.encodeCall(target.ping, ()));
        calls[1] = Execution(address(target), 0, abi.encodeCall(target.reject, ()));
        bytes32 tryBatch = bytes32(bytes2(0x0101));
        vm.recordLogs();
        vm.prank(address(smart));
        bytes[] memory results = account.executeFromExecutor(tryBatch, abi.encode(calls));
        assertEq(hook.lastSelector(), IERC7579Account.executeFromExecutor.selector);
        assertEq(results.length, 2);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertEq(logs[0].topics.length, 1);
        assertEq(logs[0].topics[0], keccak256("TryExecuteUnsuccessful(uint256,bytes)"));
        assertEq(logs[0].data, abi.encode(uint256(1), results[1]));
        vm.prank(address(smart));
        vm.expectRevert(GlauxExecution.BadExecution.selector);
        account.executeFromExecutor(tryBatch, bytes.concat(abi.encode(calls), hex"00"));
        calls[1].target = address(core);
        vm.prank(address(smart));
        vm.expectRevert(GlauxExecution.SelfTarget.selector);
        account.executeFromExecutor(tryBatch, abi.encode(calls));
        assertEq(target.calls(), 1);
    }

    function testExecutorCanTransferWithEmptyCallData() public {
        address recipient = address(0xbeef);
        uint256 beforeBalance = recipient.balance;
        vm.prank(address(smart));
        account.executeFromExecutor(bytes32(0), abi.encodePacked(recipient, uint256(7), bytes("")));
        assertEq(recipient.balance, beforeBalance + 7);
    }

    function testExecutionModeSurfaceAndPostHookRollback() public {
        assertTrue(account.supportsExecutionMode(bytes32(0)));
        assertTrue(account.supportsExecutionMode(bytes32(bytes2(0x0101))));
        bytes32[4] memory bad =
            [bytes32(bytes1(0xfe)), bytes32(bytes1(0xff)), bytes32(bytes2(0x0002)), bytes32(uint256(1))];
        for (uint256 i; i < bad.length; ++i) {
            assertFalse(account.supportsExecutionMode(bad[i]));
            vm.expectRevert(GlauxExecution.UnsupportedMode.selector);
            core.root(abi.encodeCall(IERC7579Account.execute, (bad[i], bytes(""))));
        }
        hook.rejectPost();
        vm.expectRevert();
        core.root(_native(abi.encodeCall(target.ping, ()), 1));
        assertEq(target.calls(), 0);
        assertEq(address(target).balance, 0);
    }
}

contract AdapterLifecycleTest is ModuleFixture {
    function testInstallContextRejectsDelegatecall() public {
        _configure(true, 1, new ModuleInit[](0));
        vm.expectRevert(Glaux7579Adapter.Unauthorized.selector);
        account.setInstallContext(address(smart), SALT, 1);
        vm.expectRevert(Glaux7579Adapter.Unauthorized.selector);
        account.installContext(address(core), address(smart));
    }

    function testFrameRequiresNonzeroPolicy() public {
        core.configure(address(impl), 1, true, bytes32(0));
        vm.expectRevert(Glaux7579Adapter.InvalidPolicy.selector);
        account.isModuleInstalled(2, address(smart), "");
    }

    function testUpgradedAccountCannotBootstrapAfterEpochRotation() public {
        ModuleInit[] memory empty = new ModuleInit[](0);
        _configure(true, 1, empty);
        core.configure(address(impl), 2, true, _policy(SALT, empty));
        core.upgrade(address(target));
        vm.expectRevert(Glaux7579Adapter.InvalidPolicy.selector);
        account.bootstrapModules(SALT, empty);
    }

    function testSaltAloneIsolatesPredictedNamespaceAtSameEpoch() public {
        ModuleInit[] memory empty = new ModuleInit[](0);
        _configure(true, 12, empty);
        core.unlockedSelf(abi.encodeCall(IERC7579Account.installModule, (2, address(smart), bytes(""))));
        bytes32 fresh = keccak256("new salt");
        core.configure(address(impl), 12, true, _policy(fresh, empty));
        assertFalse(account.isModuleInstalled(2, address(smart), ""));
        vm.expectRevert(Glaux7579Adapter.InvalidPolicy.selector);
        account.bootstrapModules(SALT, empty);
        account.bootstrapModules(fresh, empty);
    }

    function testPermissionlessBootstrapAndRootExecuteInPq() public {
        ModuleInit[] memory inits = new ModuleInit[](1);
        inits[0] = _init(1, address(smart), "");
        core.configure(address(impl), 1, true, _policy(SALT, inits));
        vm.expectRevert(Glaux7579Adapter.InvalidPolicy.selector);
        account.bootstrapModules(bytes32(0), inits);
        vm.prank(address(0xcafe));
        account.bootstrapModules(SALT, inits);
        vm.expectRevert(Glaux7579Adapter.InvalidPolicy.selector);
        account.bootstrapModules(SALT, inits);
        core.root(_native(abi.encodeCall(target.ping, ()), 1));
        assertEq(target.calls(), 1);
    }

    function testFreshPolicyIsolatesPredictedEpochAndBootstrappedMarker() public {
        // Populate a namespace at the same numeric epoch, then switch only the signed policy.
        ModuleInit[] memory old = new ModuleInit[](1);
        old[0] = _init(2, address(smart), "");
        _configure(false, 9, old);
        ModuleInit[] memory fresh = new ModuleInit[](1);
        fresh[0] = _init(1, address(smart), "");
        bytes32 salt = keccak256("fresh");
        core.configure(address(impl), 9, false, _policy(salt, fresh));
        assertFalse(account.isModuleInstalled(2, address(smart), ""));
        vm.expectRevert(Glaux7579Adapter.InvalidPolicy.selector);
        account.bootstrapModules(SALT, old);
        account.bootstrapModules(salt, fresh);
        assertTrue(account.isModuleInstalled(1, address(smart), ""));
        core.configure(address(impl), 9, true, _policy(salt, fresh));
        assertFalse(account.isModuleInstalled(1, address(smart), ""));
        vm.expectRevert(Glaux7579Adapter.InvalidModule.selector);
        account.bootstrapModules(salt, fresh);
    }

    function testBootstrapAtomicityAndCodePin() public {
        ModuleInit[] memory inits = new ModuleInit[](2);
        inits[0] = _init(1, address(smart), "");
        inits[1] = _init(2, address(smart), "");
        inits[1].codeHash = bytes32(uint256(1));
        core.configure(address(impl), 4, true, _policy(SALT, inits));
        for (uint256 i; i < 2; ++i) {
            vm.expectRevert(Glaux7579Adapter.InvalidModule.selector);
            account.bootstrapModules(SALT, inits);
            assertFalse(account.isModuleInstalled(1, address(smart), ""));
        }
    }

    function testUpgradedContextUsesPreservedSchemeAndRuntimePin() public {
        ModuleInit[] memory inits = new ModuleInit[](1);
        inits[0] = _init(1, address(smart), "");
        _configure(true, 13, inits);
        core.upgrade(address(target));
        (bytes32 ns, uint64 generation) = account.validatorContext(address(smart));
        assertEq(ns, keccak256(abi.encode("erc7579.glaux.v1", true, uint32(13), _policy(SALT, inits))));
        assertEq(generation, 1);
        vm.etch(address(smart), hex"00");
        assertFalse(account.isModuleInstalled(1, address(smart), ""));
        core.root(abi.encodeCall(account.forceUninstallModule, (1, address(smart), bytes(""))));
    }

    function testStaticAndCallFallback() public {
        HandlerMock read = HandlerMock(vm.deployCode("Glaux7579Adapter.t.sol:HandlerMock"));
        HandlerMock write = HandlerMock(vm.deployCode("Glaux7579Adapter.t.sol:HandlerMock"));
        ModuleInit[] memory inits = new ModuleInit[](2);
        inits[0] = _init(3, address(read), abi.encodePacked(read.sender.selector, hex"fe"));
        inits[1] = _init(3, address(write), abi.encodePacked(write.write.selector, hex"00"));
        _configure(false, 2, inits);
        assertTrue(account.isModuleInstalled(3, address(read), abi.encodePacked(read.sender.selector)));
        assertFalse(account.isModuleInstalled(3, address(read), ""));
        (bool ok, bytes memory result) = address(core).staticcall(abi.encodeCall(read.sender, ()));
        assertTrue(ok);
        assertEq(abi.decode(result, (address)), address(this));
        HandlerMock(address(core)).write();
        assertEq(write.lastSender(), address(this));
        (ok,) = address(core).staticcall(abi.encodeCall(write.write, ()));
        assertFalse(ok);
        core.root(
            abi.encodeCall(IERC7579Account.uninstallModule, (3, address(read), abi.encodePacked(read.sender.selector)))
        );
        assertFalse(account.isModuleInstalled(3, address(read), abi.encodePacked(read.sender.selector)));
    }
}

contract FalconPolicyTest is ModuleFixture {
    FalconSessionValidator internal falcon;
    bytes32 internal constant SESSION = keccak256("session");
    address internal constant SPONSOR = address(0x9876);
    uint48 internal constant EXPIRY = 2_000_000_000;

    function setUp() public override {
        super.setUp();
        FalconVerifierMock verifier = FalconVerifierMock(vm.deployCode("Glaux7579Adapter.t.sol:FalconVerifierMock"));
        falcon = FalconSessionValidator(
            vm.deployCode(
                "FalconSessionValidator.sol:FalconSessionValidator", abi.encode(verifier, address(verifier).codehash)
            )
        );
        _configure(true, 1, _inits(true));
    }

    function _inits(bool active) private view returns (ModuleInit[] memory inits) {
        FalconSessionValidator.SessionConfig[] memory configs =
            new FalconSessionValidator.SessionConfig[](active ? 1 : 0);
        if (active) {
            FalconSessionValidator.Permission[] memory perms = new FalconSessionValidator.Permission[](2);
            perms[0] = FalconSessionValidator.Permission(address(target), target.ping.selector);
            perms[1] = FalconSessionValidator.Permission(address(target), target.reject.selector);
            bytes32[32] memory words;
            for (uint256 i; i < words.length; ++i) {
                words[i] = bytes32(i + 1);
            }
            configs[0] =
                FalconSessionValidator.SessionConfig(SESSION, abi.encode(words), EXPIRY, 100, 150, SPONSOR, perms);
        }
        inits = new ModuleInit[](1);
        inits[0] = _init(1, address(falcon), abi.encode(configs));
    }

    function _op(bytes memory payload, bool wrapped, uint256 hash)
        private
        view
        returns (PackedUserOperation memory op)
    {
        (bytes32 ns, uint64 gen) = account.validatorContext(address(falcon));
        op.sender = address(core);
        op.callData = wrapped ? abi.encodePacked(IUserOpExecution.executeUserOp.selector, payload) : payload;
        bytes32 digest = keccak256(
            abi.encode(
                "erc7579.glaux.falcon-session.v1",
                block.chainid,
                address(core),
                address(falcon),
                ns,
                gen,
                SESSION,
                bytes32(hash)
            )
        );
        op.signature = abi.encodePacked(falcon, ns, gen, SESSION, digest, new bytes(634));
        op.accountGasLimits = bytes32((uint256(2) << 128) | 3);
        op.preVerificationGas = 5;
        op.gasFees = bytes32(uint256(1));
    }

    function testZeroValueGasBudgetAndLaneEnforced() public {
        PackedUserOperation memory op = _op(_native(abi.encodeCall(target.ping, ()), 0), false, 1);
        op.gasFees = bytes32(uint256(type(uint128).max));
        assertEq(ep.validate(op, bytes32(uint256(1)), 0), 1);
        op.preVerificationGas = type(uint256).max;
        assertEq(ep.validate(op, bytes32(uint256(1)), 0), 1);
        op.paymasterAndData = abi.encodePacked(address(0x8765), bytes32(0));
        assertEq(ep.validate(op, bytes32(uint256(1)), 0), 1);
        op.paymasterAndData = abi.encodePacked(SPONSOR, bytes32(0));
        op.nonce = 1 << 64;
        assertEq(ep.validate(op, bytes32(uint256(1)), 0), 1);
        op.nonce = 0;
        assertEq(ep.run(op, bytes32(uint256(1)), 0), uint256(EXPIRY) << 160);
        assertEq(target.calls(), 1);
    }

    function testPaymasterGasCountsTowardsSessionBudget() public {
        PackedUserOperation memory op = _op(_native(abi.encodeCall(target.ping, ()), 0), false, 1);
        address foreign = address(0x8765);
        op.paymasterAndData = abi.encodePacked(foreign, uint128(0), uint128(1e7));
        assertEq(ep.validate(op, bytes32(uint256(1)), 0), 1);
        op.paymasterAndData = abi.encodePacked(foreign, uint128(51), uint128(40));
        assertEq(ep.validate(op, bytes32(uint256(1)), 0), 1);
        op.paymasterAndData = abi.encodePacked(foreign, uint128(50), uint128(40));
        assertEq(ep.run(op, bytes32(uint256(1)), 0), uint256(EXPIRY) << 160);
    }

    function testTruncatedSponsorDataFailsEvenAtZeroFee() public {
        PackedUserOperation memory op = _op(_native(abi.encodeCall(target.ping, ()), 0), false, 1);
        op.gasFees = 0;
        op.paymasterAndData = abi.encodePacked(SPONSOR, new bytes(31));
        assertEq(ep.validate(op, bytes32(uint256(1)), 0), 1);
    }

    function testSessionStorageFollowsErc7562AssociatedSlot() public {
        (bytes32 ns, uint64 generation) = account.validatorContext(address(falcon));
        bytes32 sessionKey = keccak256(abi.encode(ns, generation, SESSION));
        bytes32 sessionSlot = keccak256(abi.encode(address(core), keccak256(abi.encode(sessionKey, uint256(0)))));
        for (uint256 i; i < 32; ++i) {
            assertEq(vm.load(address(falcon), bytes32(uint256(sessionSlot) + i)), bytes32(i + 1));
        }
        assertEq(
            uint256(vm.load(address(falcon), bytes32(uint256(sessionSlot) + 32))),
            uint256(EXPIRY) | (uint256(100) << 48)
        );
        bytes32 permissionKey = keccak256(abi.encode(sessionKey, address(target), target.ping.selector));
        bytes32 permissionSlot = keccak256(abi.encode(address(core), keccak256(abi.encode(permissionKey, uint256(1)))));
        assertEq(uint256(vm.load(address(falcon), permissionSlot)), 1);
        bytes32 installation = keccak256(abi.encode(ns, generation));
        bytes32 installationSlot = keccak256(abi.encode(address(core), keccak256(abi.encode(installation, uint256(2)))));
        assertEq(uint256(vm.load(address(falcon), installationSlot)), 1);
        bytes32 reservationSlot = keccak256(abi.encode(address(core), keccak256(abi.encode(sessionKey, uint256(3)))));
        PackedUserOperation memory op = _op(_native(abi.encodeCall(target.ping, ()), 0), false, 1);
        assertEq(ep.validate(op, bytes32(uint256(1)), 0), uint256(EXPIRY) << 160);
        assertEq(uint256(vm.load(address(falcon), reservationSlot)), 10);
    }

    function testValueAndBothGasLimitsChargedOnNativeAndWrappedCalls() public {
        bytes memory payload = _native(abi.encodeCall(target.ping, ()), 60);
        PackedUserOperation memory a = _op(payload, false, 1);
        PackedUserOperation memory b = _op(payload, true, 2);
        b.nonce = 1;
        (uint256 x, uint256 y, bool first, bool second) = ep.bundle(a, b);
        assertEq(x, uint256(EXPIRY) << 160);
        assertEq(y, x);
        assertTrue(first && second);
        assertEq(address(target).balance, 120);
        PackedUserOperation memory more = _op(_native(abi.encodeCall(target.ping, ()), 1), false, 3);
        assertEq(ep.validate(more, bytes32(uint256(3)), 0), 1);
    }

    function testBundleReservesGasBeforeExecutionAndAcrossTargetRevert() public {
        PackedUserOperation memory a = _op(_native(abi.encodeCall(target.reject, ()), 0), false, 1);
        a.gasFees = bytes32(uint256(8));
        PackedUserOperation memory b = _op(_native(abi.encodeCall(target.ping, ()), 0), false, 2);
        b.gasFees = a.gasFees;
        b.nonce = 1;
        (uint256 x, uint256 y, bool first, bool second) = ep.bundle(a, b);
        assertEq(x, uint256(EXPIRY) << 160);
        assertEq(y, 1);
        assertFalse(first || second);
        assertEq(ep.validate(b, bytes32(uint256(2)), 0), 1);
    }

    function testExecutionRechecksRemainingValueAndExpiry() public {
        bytes memory payload = _native(abi.encodeCall(target.ping, ()), 90);
        PackedUserOperation memory a = _op(payload, false, 1);
        PackedUserOperation memory b = _op(payload, true, 2);
        b.nonce = 1;
        (uint256 x, uint256 y, bool first, bool second) = ep.bundle(a, b);
        assertEq(x, uint256(EXPIRY) << 160);
        assertEq(y, x);
        assertTrue(first);
        assertFalse(second);
        assertEq(target.calls(), 1);
        vm.warp(EXPIRY + 1);
        a = _op(_native(abi.encodeCall(target.ping, ()), 0), true, 3);
        vm.expectRevert(FalconSessionValidator.BudgetExceeded.selector);
        ep.run(a, bytes32(uint256(3)), 0);
    }

    function testChecksSelectorTargetSignatureAndVerifierPin() public {
        PackedUserOperation memory op = _op(_native(abi.encodeCall(target.drift, ()), 0), false, 1);
        assertEq(ep.validate(op, bytes32(uint256(1)), 0), 1);
        bytes memory other = abi.encodePacked(address(this), uint256(0), target.ping.selector);
        op = _op(abi.encodeCall(IERC7579Account.execute, (bytes32(0), other)), false, 1);
        assertEq(ep.validate(op, bytes32(uint256(1)), 0), 1);
        op = _op(_native(abi.encodeCall(target.ping, ()), 0), false, 1);
        assertEq(ep.validate(op, bytes32(uint256(2)), 0), 1);
        vm.etch(falcon.VERIFIER(), hex"00");
        assertEq(ep.validate(op, bytes32(uint256(1)), 0), 1);
    }

    function _assertContextCleared(address module) private view {
        (bytes32 ns, uint64 generation) = impl.installContext(address(core), module);
        assertEq(ns, bytes32(0));
        assertEq(generation, 0);
    }

    function _checkStandardInstall(bool locked) private {
        NamespaceAwareMock observer = new NamespaceAwareMock();
        ModuleInit[] memory inits = new ModuleInit[](2);
        inits[0] = _inits(true)[0];
        inits[1] = _init(1, address(observer), hex"beef");
        for (uint256 i; i < inits.length; ++i) {
            vm.expectCall(inits[i].module, abi.encodeCall(IModule.onInstall, (inits[i].initData)), 1);
        }
        if (locked) {
            _configure(true, 2, new ModuleInit[](0));
            for (uint256 i; i < inits.length; ++i) {
                core.root(abi.encodeCall(IERC7579Account.installModule, (1, inits[i].module, inits[i].initData)));
                _assertContextCleared(inits[i].module);
            }
        } else {
            _configure(true, 2, inits);
            _assertContextCleared(address(falcon));
            _assertContextCleared(address(observer));
        }
        (bytes32 ns, uint64 generation) = account.validatorContext(address(observer));
        assertEq(observer.installs(), 1);
        assertEq(observer.namespace(), ns);
        assertEq(observer.generation(), generation);
        PackedUserOperation memory op = _op(_native(abi.encodeCall(target.ping, ()), 0), true, 1);
        assertEq(ep.run(op, bytes32(uint256(1)), 0), uint256(EXPIRY) << 160);
        assertEq(target.calls(), 1);
    }

    function testBootstrapCallsStandardInstallOnceAndClearsContext() public {
        _checkStandardInstall(false);
    }

    function testLockedRootCallsStandardInstallOnceAndClearsContext() public {
        _checkStandardInstall(true);
    }

    function testShortValidatorContextFallsBackToPinnedAdapter() public {
        _configure(true, 2, new ModuleInit[](0));
        vm.mockCall(address(core), abi.encodeCall(account.validatorContext, (address(falcon))), abi.encode(SALT));
        core.unlockedSelf(abi.encodeCall(IERC7579Account.installModule, (1, address(falcon), _inits(true)[0].initData)));
        vm.clearMockedCalls();
        _assertContextCleared(address(falcon));
        PackedUserOperation memory op = _op(_native(abi.encodeCall(target.ping, ()), 0), false, 1);
        assertEq(ep.run(op, bytes32(uint256(1)), 0), uint256(EXPIRY) << 160);
    }

    function testDirectInstallRejectsMissingGenerationAndInadmissibleAdapter() public {
        bytes memory data = _inits(true)[0].initData;
        _configure(true, 2, new ModuleInit[](0));
        vm.prank(address(core));
        vm.expectRevert(FalconSessionValidator.InvalidSession.selector);
        falcon.onInstall(data);

        core.configure(address(0), 0, true, 0);
        vm.mockCall(address(core), abi.encodeCall(account.validatorContext, (address(falcon))), abi.encode(SALT));
        vm.prank(address(core));
        vm.expectRevert(FalconSessionValidator.InvalidSession.selector);
        falcon.onInstall(data);
    }

    function _lifecycleCalls() private view returns (Execution[3] memory calls) {
        calls[0] = Execution(address(falcon), 0, abi.encodeCall(IModule.onInstall, (_inits(true)[0].initData)));
        calls[1] = Execution(address(falcon), 0, abi.encodeCall(IModule.onUninstall, (bytes(""))));
        calls[2] = Execution(
            address(impl), 0, abi.encodeCall(IGlauxInstallContext.setInstallContext, (address(falcon), SALT, 1))
        );
    }

    function testExecutorCannotInvokeLifecycleBeforeFalconInstall() public {
        ModuleInit[] memory inits = new ModuleInit[](1);
        inits[0] = _init(2, address(smart), "");
        _configure(true, 2, inits);
        Execution[3] memory blocked = _lifecycleCalls();
        Execution[] memory batch = new Execution[](2);
        batch[0] = Execution(address(target), 0, abi.encodeCall(target.ping, ()));
        for (uint256 i; i < blocked.length; ++i) {
            batch[1] = blocked[i];
            vm.prank(address(smart));
            vm.expectRevert(GlauxExecution.BadExecution.selector);
            account.executeFromExecutor(bytes32(bytes2(0x0101)), abi.encode(batch));
        }
        assertEq(target.calls(), 0);
        _assertContextCleared(address(falcon));
        core.root(abi.encodeCall(IERC7579Account.installModule, (1, address(falcon), _inits(true)[0].initData)));
        PackedUserOperation memory op = _op(_native(abi.encodeCall(target.ping, ()), 0), false, 1);
        assertEq(ep.run(op, bytes32(uint256(1)), 0), uint256(EXPIRY) << 160);
        assertEq(target.calls(), 1);
    }

    function testFalconPermissionsCannotAuthorizeLifecycleOnEitherEntryPointPath() public {
        Execution[3] memory blocked = _lifecycleCalls();
        FalconSessionValidator.Permission[] memory perms = new FalconSessionValidator.Permission[](blocked.length);
        for (uint256 i; i < blocked.length; ++i) {
            perms[i] = FalconSessionValidator.Permission(blocked[i].target, bytes4(blocked[i].callData));
        }
        FalconSessionValidator.SessionConfig[] memory configs = new FalconSessionValidator.SessionConfig[](1);
        configs[0] = FalconSessionValidator.SessionConfig(SESSION, new bytes(1024), EXPIRY, 100, 150, SPONSOR, perms);
        ModuleInit[] memory inits = new ModuleInit[](1);
        inits[0] = _init(1, address(falcon), abi.encode(configs));
        _configure(true, 2, inits);

        for (uint256 i; i < blocked.length; ++i) {
            bytes memory data = abi.encodePacked(blocked[i].target, uint256(0), blocked[i].callData);
            bytes memory payload = abi.encodeCall(IERC7579Account.execute, (bytes32(0), data));
            for (uint256 j; j < 2; ++j) {
                PackedUserOperation memory op = _op(payload, j == 1, 1);
                vm.expectRevert(GlauxExecution.BadExecution.selector);
                ep.validate(op, bytes32(uint256(1)), 0);
                vm.expectRevert(GlauxExecution.BadExecution.selector);
                ep.perform(op, bytes32(uint256(1)));
            }
        }
        _assertContextCleared(address(falcon));
        core.root(abi.encodeCall(IERC7579Account.uninstallModule, (1, address(falcon), bytes(""))));
        core.root(abi.encodeCall(IERC7579Account.installModule, (1, address(falcon), _inits(true)[0].initData)));
        (, uint64 generation) = account.validatorContext(address(falcon));
        assertEq(generation, 2);
        PackedUserOperation memory fresh = _op(_native(abi.encodeCall(target.ping, ()), 0), true, 2);
        assertEq(ep.run(fresh, bytes32(uint256(2)), 0), uint256(EXPIRY) << 160);
        assertEq(target.calls(), 1);
    }

    function testLockedInstallAndTwoUpgradesPreserveFalconContext() public {
        ModuleInit[] memory empty = new ModuleInit[](0);
        _configure(true, 2, empty);
        bytes32 policy = _policy(SALT, empty);
        bytes32 expectedNs = keccak256(abi.encode("erc7579.glaux.v1", true, uint32(2), policy));

        // SmartSessions calls supportsModule on the locked account during installation.
        vm.expectRevert(G.NoModule.selector);
        core.root(abi.encodeCall(IERC7579Account.installModule, (2, address(smart), bytes(""))));
        core.root(abi.encodeCall(IERC7579Account.installModule, (1, address(falcon), _inits(true)[0].initData)));
        (bytes32 ns, uint64 generation) = account.validatorContext(address(falcon));
        assertEq(ns, expectedNs);
        assertEq(generation, 1);

        core.upgrade(address(target));
        core.upgrade(address(smart));
        assertEq(vm.load(address(core), bytes32(G.INIT_POLICY_SLOT)), policy);
        (bytes32 afterNs, uint64 afterGeneration) = account.validatorContext(address(falcon));
        assertEq(afterNs, ns);
        assertEq(afterGeneration, generation);
    }

    function testReinstallInFreshNamespaceAndNewGeneration() public {
        PackedUserOperation memory old = _op(_native(abi.encodeCall(target.ping, ()), 0), false, 1);
        core.configure(address(0), 2, true, 0);
        ModuleInit[] memory fresh = _inits(false);
        bytes32 salt = keccak256("reinstall");
        core.configure(address(impl), 3, true, _policy(salt, fresh));
        account.bootstrapModules(salt, fresh);
        assertTrue(account.isModuleInstalled(1, address(falcon), ""));
        assertEq(ep.validate(old, bytes32(uint256(1)), 0), 1);
        PackedUserOperation memory absent = _op(old.callData, false, 1);
        assertEq(ep.validate(absent, bytes32(uint256(1)), 0), 1);
        core.root(abi.encodeCall(IERC7579Account.uninstallModule, (1, address(falcon), bytes(""))));
        core.root(abi.encodeCall(IERC7579Account.installModule, (1, address(falcon), _inits(true)[0].initData)));
        (, uint64 gen) = account.validatorContext(address(falcon));
        assertEq(gen, 2);
        assertEq(ep.validate(absent, bytes32(uint256(1)), 0), 1);
        PackedUserOperation memory active = _op(old.callData, false, 1);
        assertEq(ep.run(active, bytes32(uint256(1)), 0), uint256(EXPIRY) << 160);
    }
}

contract BootstrapObserver {
    bool public sawInstall;
    bytes4 public nestedError;

    function isModuleType(uint256 id) external pure returns (bool) {
        return id == 2;
    }

    function onInstall(bytes calldata data) external {
        Glaux7579Adapter adapter = Glaux7579Adapter(payable(msg.sender));
        sawInstall = adapter.isModuleInstalled(2, address(this), "");
        ModuleInit[] memory inits = new ModuleInit[](1);
        inits[0] = ModuleInit(2, address(this), address(this).codehash, data);
        try adapter.bootstrapModules(abi.decode(data, (bytes32)), inits) {}
        catch (bytes memory reason) {
            nestedError = bytes4(reason);
        }
    }
}

contract AdapterCallbackTest is ModuleFixture {
    function testBootstrapMarkerAndReadOnlyIntrospectionDuringInstall() public {
        BootstrapObserver observer = new BootstrapObserver();
        ModuleInit[] memory inits = new ModuleInit[](1);
        inits[0] = _init(2, address(observer), abi.encode(SALT));
        _configure(true, 1, inits);
        assertTrue(observer.sawInstall());
        assertEq(observer.nestedError(), Glaux7579Adapter.Reentrant.selector);
        vm.expectRevert(Glaux7579Adapter.InvalidPolicy.selector);
        account.bootstrapModules(SALT, inits);
    }

    function testMutableFallbackStateInvariantAndStaticHandlerCannotWrite() public {
        HandlerMock writer = new HandlerMock();
        HandlerMock reader = new HandlerMock();
        ModuleInit[] memory inits = new ModuleInit[](2);
        inits[0] = _init(3, address(writer), abi.encodePacked(writer.drift.selector, hex"00"));
        inits[1] = _init(3, address(reader), abi.encodePacked(reader.write.selector, hex"fe"));
        _configure(true, 7, inits);
        bytes32 initial = vm.load(address(core), bytes32(G.STATE_SLOT));
        vm.expectRevert(Glaux7579Adapter.FrameChanged.selector);
        HandlerMock(address(core)).drift();
        assertEq(vm.load(address(core), bytes32(G.STATE_SLOT)), initial);
        (bool ok,) = address(core).call{gas: 150_000}(abi.encodeCall(reader.write, ()));
        assertFalse(ok);
        assertEq(reader.lastSender(), address(0));
    }

    function testReservedFallbackSelectorAndCallTypeRejected() public {
        HandlerMock handler = new HandlerMock();
        _configure(false, 2, new ModuleInit[](0));
        bytes memory reserved = abi.encodePacked(G.SEL_SPEND, hex"00");
        vm.expectRevert(Glaux7579Adapter.InvalidModule.selector);
        core.root(abi.encodeCall(IERC7579Account.installModule, (3, address(handler), reserved)));
        bytes memory wrongType = abi.encodePacked(handler.write.selector, hex"ff");
        vm.expectRevert(Glaux7579Adapter.InvalidModule.selector);
        core.root(abi.encodeCall(IERC7579Account.installModule, (3, address(handler), wrongType)));
    }
}

contract RegistryMock {
    function check(address, uint256) external pure {}
}

contract BadReturnValidator {
    function isModuleType(uint256 id) external pure returns (bool) {
        return id == 1;
    }
    function onInstall(bytes calldata) external pure {}
    function onUninstall(bytes calldata) external pure {}

    function validateUserOp(PackedUserOperation calldata, bytes32) external pure returns (uint256) {
        return 2;
    }
}

contract NamespaceAwareMock {
    uint256 public installs;
    bytes32 public namespace;
    uint64 public generation;

    function supportsGlauxNamespace() external pure returns (bool) {
        return true;
    }

    function isModuleType(uint256 id) external pure returns (bool) {
        return id == 1;
    }

    function onInstall(bytes calldata) external payable {
        ++installs;
        (address adapter,,) = EightSlotAccount(payable(msg.sender)).module();
        (namespace, generation) = IGlauxInstallContext(adapter).installContext(msg.sender, address(this));
    }
    function onUninstall(bytes calldata) external pure {}

    function validateUserOp(PackedUserOperation calldata, bytes32) external pure returns (uint256) {
        return 0;
    }
}

contract ReentrantAndRevertingHandler {
    bytes4 public nestedError;

    function isModuleType(uint256 id) external pure returns (bool) {
        return id == 3;
    }
    function onInstall(bytes calldata) external pure {}
    function onUninstall(bytes calldata) external pure {}

    function reenter() external {
        (bool ok, bytes memory reason) = msg.sender.call(abi.encodeCall(this.reenter, ()));
        require(!ok);
        nestedError = bytes4(reason);
    }

    function boom() external {
        revert("handler boom");
    }
}

contract AdapterAndFalconBranchCoverageTest is ModuleFixture {
    function testAdapterAdminRegistryHookAndFallbackBranches() public {
        // Constructor zero checks.
        vm.expectRevert(Glaux7579Adapter.Unauthorized.selector);
        new Glaux7579Adapter(address(0));

        // Direct call to isValidSignature (msg.sender != CHECKS) and _frame (address(this) == SELF).
        vm.expectRevert(Glaux7579Adapter.Unauthorized.selector);
        impl.isValidSignature(bytes32(0), "");
        vm.store(address(impl), bytes32(G.STATE_SLOT), bytes32(G.ANCHORED));
        vm.expectRevert(G.NoModule.selector);
        impl.isModuleInstalled(1, address(smart), "");
        vm.store(address(impl), bytes32(G.STATE_SLOT), bytes32(0));

        SpendingLimitHook hook1 = new SpendingLimitHook();
        SpendingLimitHook hook2 = new SpendingLimitHook();
        HandlerMock readHandler = new HandlerMock();
        ReentrantAndRevertingHandler edgeHandler = new ReentrantAndRevertingHandler();
        RegistryMock registry = new RegistryMock();

        ModuleInit[] memory inits = new ModuleInit[](3);
        inits[0] = _init(1, address(smart), "");
        inits[1] = _init(3, address(readHandler), abi.encodePacked(readHandler.sender.selector, hex"fe"));
        inits[2] = _init(4, address(hook1), "");
        _configure(true, 1, inits);

        // isModuleInstalled non-empty context for non-fallback and unsupported typeId.
        assertFalse(account.isModuleInstalled(1, address(smart), hex"01"));
        assertFalse(account.isModuleInstalled(99, address(smart), ""));

        // onlySelf on forceUninstallModule.
        vm.expectRevert(Glaux7579Adapter.Unauthorized.selector);
        account.forceUninstallModule(1, address(smart), "");

        // setRegistry inadmissible EOA rejected; admissible registry accepted and invoked during install.
        vm.expectRevert(Glaux7579Adapter.InvalidModule.selector);
        core.root(abi.encodeCall(account.setRegistry, (address(0xdead))));
        core.root(abi.encodeCall(account.setRegistry, (address(registry))));
        core.unlockedSelf(abi.encodeCall(IERC7579Account.installModule, (2, address(smart), bytes(""))));
        assertTrue(account.isModuleInstalled(2, address(smart), ""));
        core.root(abi.encodeCall(account.setRegistry, (address(0))));

        // Second hook rejected, uninstalling nonexistent module rejected, uninstalling hook succeeds.
        vm.expectRevert(Glaux7579Adapter.InvalidModule.selector);
        core.root(abi.encodeCall(IERC7579Account.installModule, (4, address(hook2), bytes(""))));
        vm.expectRevert(Glaux7579Adapter.InvalidModule.selector);
        core.root(abi.encodeCall(IERC7579Account.uninstallModule, (2, address(0xbeef), bytes(""))));
        core.root(abi.encodeCall(IERC7579Account.uninstallModule, (4, address(hook1), bytes(""))));
        assertFalse(account.isModuleInstalled(4, address(hook1), ""));

        // Uninstall fallback with short data rejected.
        vm.expectRevert(Glaux7579Adapter.InvalidModule.selector);
        core.root(abi.encodeCall(IERC7579Account.uninstallModule, (3, address(readHandler), hex"00")));

        // Static fallback handler rejects non-zero msg.value.
        (bool ok, bytes memory ret) = address(core).call{value: 1}(abi.encodeCall(readHandler.sender, ()));
        assertFalse(ok);
        assertEq(ret, abi.encodePacked(Glaux7579Adapter.Unauthorized.selector));

        // Call fallback handler re-entry triggers guarded() on _callFallback, and revert bubbles.
        core.root(
            abi.encodeCall(
                IERC7579Account.installModule,
                (3, address(edgeHandler), abi.encodePacked(edgeHandler.reenter.selector, hex"00"))
            )
        );
        ReentrantAndRevertingHandler(address(core)).reenter();
        assertEq(edgeHandler.nestedError(), Glaux7579Adapter.Reentrant.selector);
        core.root(
            abi.encodeCall(
                IERC7579Account.uninstallModule,
                (3, address(edgeHandler), abi.encodePacked(edgeHandler.reenter.selector))
            )
        );
        ReentrantAndRevertingHandler boomHandler = new ReentrantAndRevertingHandler();
        core.root(
            abi.encodeCall(
                IERC7579Account.installModule,
                (3, address(boomHandler), abi.encodePacked(boomHandler.boom.selector, hex"00"))
            )
        );
        vm.expectRevert(bytes("handler boom"));
        ReentrantAndRevertingHandler(address(core)).boom();

        // isValidSignature with uninstalled validator returns 0xffffffff.
        assertEq(
            ISignatureAccount(address(account))
                .isValidSignature(bytes32(0), abi.encodePacked(address(0xdead), hex"00")),
            bytes4(0xffffffff)
        );
    }

    function testAdapterValidationTicketAndExecutionBranches() public {
        SmartSessionsMock smart2 = new SmartSessionsMock();
        BadReturnValidator badVal = new BadReturnValidator();
        NamespaceAwareMock nsVal = new NamespaceAwareMock();

        ModuleInit[] memory inits = new ModuleInit[](4);
        inits[0] = _init(1, address(smart), "");
        inits[1] = _init(1, address(smart2), "");
        inits[2] = _init(1, address(badVal), "");
        inits[3] = _init(1, address(nsVal), "");
        _configure(true, 1, inits);

        // GlauxExecution unpack & decode negatives.
        PackedUserOperation memory op = _generic(_native("", 0), false);
        op.callData = hex"deadbeef";
        vm.expectRevert(GlauxExecution.BadExecution.selector);
        ep.validate(op, bytes32(0), 0);

        op.callData = abi.encodePacked(IERC7579Account.execute.selector, bytes32(0), uint256(64), uint256(999));
        vm.expectRevert(GlauxExecution.BadExecution.selector);
        ep.validate(op, bytes32(0), 0);

        op.callData = bytes.concat(_native("", 0), hex"00");
        vm.expectRevert(GlauxExecution.BadExecution.selector);
        ep.validate(op, bytes32(0), 0);

        vm.expectRevert(GlauxExecution.BadExecution.selector);
        core.root(abi.encodeCall(IERC7579Account.execute, (bytes32(0), hex"1234")));

        // Short signature returns 1; validator returning > 1 reverts Unauthorized.
        op = _generic(_native("", 0), false);
        op.signature = hex"1234";
        assertEq(ep.validate(op, bytes32(0), 0), 1);

        (bytes32 ns, uint64 badGen) = account.validatorContext(address(badVal));
        PackedUserOperation memory badOp = _generic(_native("", 0), false);
        badOp.nonce = uint256(uint160(address(badVal))) << 96;
        badOp.signature = abi.encodePacked(badVal, ns, badGen, hex"42");
        vm.expectRevert(Glaux7579Adapter.Unauthorized.selector);
        ep.validate(badOp, bytes32(0), 0);

        // _issue rejects conflicting native ticket authority on identical callData.
        bytes memory sharedCall = _native(abi.encodeCall(target.ping, ()), 0);
        PackedUserOperation memory opA = _generic(sharedCall, false);
        (, uint64 gen2) = account.validatorContext(address(smart2));
        PackedUserOperation memory opB = _generic(sharedCall, false);
        opB.nonce = uint256(uint160(address(smart2))) << 96;
        opB.signature = abi.encodePacked(smart2, ns, gen2, hex"42");
        vm.expectRevert(Glaux7579Adapter.InvalidTicket.selector);
        ep.bundle(opA, opB);

        // _consume rejects stale validator generation after uninstall + reinstall in same tx.
        (, uint64 nsGen) = account.validatorContext(address(nsVal));
        PackedUserOperation memory nsOp = _generic(sharedCall, false);
        nsOp.nonce = uint256(uint160(address(nsVal))) << 96;
        nsOp.signature = abi.encodePacked(nsVal, ns, nsGen, hex"01");
        assertEq(ep.validate(nsOp, bytes32(uint256(9)), 0), 0);
        core.root(abi.encodeCall(IERC7579Account.uninstallModule, (1, address(nsVal), bytes(""))));
        core.root(abi.encodeCall(IERC7579Account.installModule, (1, address(nsVal), bytes(""))));
        vm.expectRevert(Glaux7579Adapter.InvalidTicket.selector);
        ep.perform(nsOp, bytes32(uint256(9)));

        // Direct execute / executeUserOp caller and wrapped checks.
        vm.expectRevert(Glaux7579Adapter.Unauthorized.selector);
        account.execute(bytes32(0), abi.encodePacked(address(target), uint256(0)));
        vm.expectRevert(Glaux7579Adapter.Unauthorized.selector);
        account.executeUserOp(opA, bytes32(0));
        vm.prank(G.ENTRYPOINT);
        vm.expectRevert(Glaux7579Adapter.InvalidTicket.selector);
        account.executeUserOp(opA, bytes32(0));
    }

    function testFalconDefensiveBranches() public {
        // Constructor inadmissible verifier.
        vm.expectRevert(FalconSessionValidator.InvalidSession.selector);
        new FalconSessionValidator(address(0), bytes32(0));

        FalconVerifierMock verifier = new FalconVerifierMock();
        FalconSessionValidator falcon = new FalconSessionValidator(address(verifier), address(verifier).codehash);

        bytes32 session = keccak256("cov-session");
        bytes32[32] memory pkWords;
        pkWords[0] = bytes32(uint256(1));
        FalconSessionValidator.Permission[] memory okPerms = new FalconSessionValidator.Permission[](1);
        okPerms[0] = FalconSessionValidator.Permission(address(target), target.ping.selector);

        // Invalid SessionConfig (validUntil == 0) rejected on install.
        FalconSessionValidator.SessionConfig[] memory badCfg = new FalconSessionValidator.SessionConfig[](1);
        badCfg[0] = FalconSessionValidator.SessionConfig(session, abi.encode(pkWords), 0, 10, 20, address(0), okPerms);
        ModuleInit[] memory badInit = new ModuleInit[](1);
        badInit[0] = _init(1, address(falcon), abi.encode(badCfg));
        core.configure(address(impl), 1, true, _policy(SALT, badInit));
        vm.expectRevert(FalconSessionValidator.InvalidSession.selector);
        account.bootstrapModules(SALT, badInit);

        // Permission targeting msg.sender rejected on install.
        FalconSessionValidator.Permission[] memory selfPerms = new FalconSessionValidator.Permission[](1);
        selfPerms[0] = FalconSessionValidator.Permission(address(core), target.ping.selector);
        badCfg[0] = FalconSessionValidator.SessionConfig(
            session, abi.encode(pkWords), 2_000_000_000, 10, 20, address(0), selfPerms
        );
        badInit[0] = _init(1, address(falcon), abi.encode(badCfg));
        core.configure(address(impl), 2, true, _policy(SALT, badInit));
        vm.expectRevert(FalconSessionValidator.InvalidSession.selector);
        account.bootstrapModules(SALT, badInit);

        // Valid install, then duplicate onInstall rejected.
        FalconSessionValidator.SessionConfig[] memory okCfg = new FalconSessionValidator.SessionConfig[](1);
        okCfg[0] = FalconSessionValidator.SessionConfig(
            session, abi.encode(pkWords), 2_000_000_000, 100, 200, address(0), okPerms
        );
        ModuleInit[] memory okInit = new ModuleInit[](1);
        okInit[0] = _init(1, address(falcon), abi.encode(okCfg));
        _configure(true, 3, okInit);
        vm.prank(address(core));
        vm.expectRevert(FalconSessionValidator.InvalidSession.selector);
        falcon.onInstall(abi.encode(new FalconSessionValidator.SessionConfig[](0)));

        // Zero gas fee returns 0 cost.
        PackedUserOperation memory op;
        op.sender = address(core);
        op.callData = _native(abi.encodeCall(target.ping, ()), 0);
        op.gasFees = 0;
        vm.prank(address(core));
        assertEq(falcon.executionGasCost(session, op), 0);

        // Direct validateUserOp with wrong op.sender returns 1.
        op.sender = address(0x1234);
        vm.prank(address(core));
        assertEq(falcon.validateUserOp(op, bytes32(0)), 1);

        // Reverting verifier caught cleanly -> returns 1.
        (bytes32 ns, uint64 gen) = account.validatorContext(address(falcon));
        op.sender = address(core);
        op.gasFees = bytes32(uint256(1));
        op.signature = abi.encodePacked(falcon, ns, gen, session, new bytes(666));
        vm.mockCallRevert(address(verifier), bytes(""), bytes("verifier revert"));
        assertEq(ep.validate(op, bytes32(uint256(1)), 0), 1);
        vm.clearMockedCalls();
    }
}
