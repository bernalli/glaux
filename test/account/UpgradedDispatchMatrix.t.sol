// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {StateWordPlan} from "../base/fixtures/StateWordModule.sol";
import {UpgradedKit, UpgradedGuardModel, PortCall, Photo} from "./UpgradedKit.sol";

/// @notice Fix UPGRADED and vary the other seven flag bits, including synthetic reserved bits and unanchored states.
contract UpgradedDispatchMatrixTest is UpgradedKit {
    enum Module {
        Valid,
        Null,
        Empty,
        WrongHash
    }

    enum Route {
        RejectState,
        RejectModule,
        Forward,
        RejectValue
    }

    struct Cell {
        address acct;
        address good;
        uint256 word;
        uint8 port;
        Module condition;
    }

    function _route(Cell memory c, uint256 value) private pure returns (Route) {
        if (c.port == PORT_1271 && value != 0) return Route.RejectValue;
        if (c.word & ANCHORED == 0 || (c.word & LOCK != 0 && c.port != PORT_1271)) return Route.RejectState;
        return c.condition == Module.Valid ? Route.Forward : Route.RejectModule;
    }

    function test_matrix_unknown() public {
        _matrix(PORT_UNKNOWN);
    }

    function test_matrix_compactSpend() public {
        _matrix(PORT_COMPACT);
    }

    function test_matrix_validateUserOp() public {
        _matrix(PORT_VALIDATE);
    }

    function test_matrix_execute4337() public {
        _matrix(PORT_EXEC4337);
    }

    function test_matrix_isValidSignature() public {
        _matrix(PORT_1271);
    }

    function _answer(uint8 port) private pure returns (bytes memory) {
        if (port == PORT_VALIDATE) return abi.encode(uint256(0x6789) << 160);
        if (port == PORT_1271) return abi.encode(MAGIC_WORD);
        return FLOW_OUT;
    }

    function _matrix(uint8 port) private {
        address acct = upgradedAccount(false);
        // A read-only module also works if the view wrapper imposes a static context.
        StateWordPlan memory plan;
        plan.out = _answer(port);
        address good = deployModule(plan);
        uint256 fixedBits = stateOf(acct) & ~(uint256(0xff) << 56);
        PortCall memory pc = port == PORT_VALIDATE ? validateCall(acct, PREFUND) : portCall(acct, port);
        address empty = address(0xd00f);
        vm.deal(empty, 1);
        assertEq(empty.code.length, 0);
        for (uint8 m = 0; m < 4; ++m) {
            Module condition = Module(m);
            address target = condition == Module.Null ? address(0) : condition == Module.Empty ? empty : good;
            installModule(acct, target, 2);
            if (condition == Module.Null) vm.store(acct, bytes32(MODULE_HASH_SLOT), good.codehash);
            if (condition == Module.WrongHash) {
                vm.store(acct, bytes32(MODULE_HASH_SLOT), bytes32(uint256(good.codehash) ^ 1));
            }
            for (uint256 bits = 0; bits < 128; ++bits) {
                uint256 word = fixedBits | UPGRADED | ((bits & 7) << 56) | ((bits >> 3) << 60);
                setWord(acct, word);
                // Separate EVM frames release the state-diff arrays after each word; the same calldata is reused.
                this.checkValues(Cell(acct, good, word, port, condition), pc);
            }
        }
    }

    function checkValues(Cell memory c, PortCall memory pc) external {
        _cell(c, pc, 0);
        _cell(c, pc, 1);
    }

    function _cell(Cell memory c, PortCall memory pc, uint256 value) private {
        Route route = _route(c, value);
        uint256 balance = c.acct.balance;
        startDiff();
        (bool ok, bytes memory ret) = send(c.acct, pc, value);
        Vm.AccountAccess[] memory a = stopDiff();
        assertEq(c.acct.balance, balance + (ok ? value : 0), "balance after call");
        uint256 toCore = delegateCallsTo(a, IMPL_ADDR);
        // v0.6.0: admissibility is decided before the relay is asked. A refused module (none, no code, wrong hash)
        // answers the negative word from one frame of the core, with no round-trip through the checks contract.
        bool relayed = c.port == PORT_1271 && route == Route.Forward;
        assertEq(toCore, relayed ? 2 : 1, "clone target");
        if (relayed) expectSignatureRelay(a, c.acct, pc.data, pc.from);
        else assertEq(staticCallsTo(a, CHECKS_ADDR), 0, "relay asked without an admitted module");
        assertEq(delegateCallsTo(a, c.good), route == Route.Forward ? 1 : 0, "module target");
        assertEq(delegateCalls(a), toCore + (route == Route.Forward ? 1 : 0), "unexpected delegation");
        _reads(c, route, a);
        if (route == Route.Forward) {
            assertTrue(ok, "forward failed");
            assertEq(ret, _answer(c.port), "forwarded bytes");
        } else if (route == Route.RejectValue) {
            assertFalse(ok, "value accepted by a nonpayable port");
            assertEq(ret.length, 0);
        } else if (c.port == PORT_VALIDATE || c.port == PORT_1271) {
            assertTrue(ok, "closed ABI response reverted");
            assertEq(ret, c.port == PORT_VALIDATE ? abi.encode(uint256(1)) : abi.encode(NOT_MAGIC_WORD));
        } else if (c.port == PORT_UNKNOWN || route == Route.RejectModule) {
            assertFalse(ok);
            assertEq(ret, errNoModule());
        } else {
            assertFalse(ok);
            assertEq(ret, errBadState());
        }
    }

    struct SlotReads {
        uint256 state;
        uint256 target;
        uint256 hash;
        uint256 root;
        uint256 scheme;
        uint256 schemeHash;
        uint256 published;
        uint256 initPolicy;
    }

    function staticCallsTo(Vm.AccountAccess[] memory a, address target) private pure returns (uint256 n) {
        for (uint256 i = 0; i < a.length; ++i) {
            if (a[i].kind == VmSafe.AccountAccessKind.StaticCall && a[i].account == target) ++n;
        }
    }

    function _reads(Cell memory c, Route route, Vm.AccountAccess[] memory a) private pure {
        SlotReads memory reads;
        for (uint256 i = 0; i < a.length; ++i) {
            for (uint256 j = 0; j < a[i].storageAccesses.length; ++j) {
                Vm.StorageAccess memory s = a[i].storageAccesses[j];
                assertFalse(s.isWrite, "unexpected storage write");
                if (s.account != c.acct) continue;
                if (s.slot == bytes32(STATE_SLOT)) ++reads.state;
                if (s.slot == bytes32(MODULE_SLOT)) {
                    assertGt(reads.state, 0, "module before state guard");
                    ++reads.target;
                }
                if (s.slot == bytes32(MODULE_HASH_SLOT)) {
                    assertGt(reads.target, 0, "hash before address");
                    ++reads.hash;
                }
                if (s.slot == bytes32(PQ_ROOT_SLOT)) ++reads.root;
                if (s.slot == bytes32(PQ_SCHEME_SLOT)) ++reads.scheme;
                if (s.slot == bytes32(PQ_SCHEME_HASH_SLOT)) ++reads.schemeHash;
                if (s.slot == bytes32(PUBLISHED_SLOT)) ++reads.published;
                if (s.slot == bytes32(UPG_INIT_POLICY_SLOT)) ++reads.initPolicy;
            }
        }
        if (route == Route.Forward) {
            // v0.6.0: the snapshot of the eight core slots is taken before and after every admitted delegation,
            // locked or not, so the publication and the init policy are read exactly twice.
            assertGe(reads.target, 2, "missing core target comparison");
            assertGe(reads.hash, 2, "missing core hash comparison");
            assertGe(reads.scheme, 2, "missing scheme comparison");
            assertGe(reads.schemeHash, 2, "missing scheme hash comparison");
            assertGe(reads.root, 2, "missing root check");
            assertEq(reads.published, 2, "publication snapshot: before and after the delegation");
            assertEq(reads.initPolicy, 2, "init policy snapshot: before and after the delegation");
            return;
        }
        assertEq(
            reads.root + reads.scheme + reads.schemeHash + reads.published + reads.initPolicy,
            0,
            "rejected frame read integrity slots"
        );
        if (route == Route.RejectValue) {
            assertEq(reads.state + reads.target + reads.hash, 0, "value reached the ERC-1271 body");
        } else {
            assertGt(reads.state, 0, "missing state read");
            if (route == Route.RejectState) {
                assertEq(reads.target + reads.hash, 0, "module slots before state guard");
            } else {
                assertGt(reads.target, 0, "missing module slot");
                assertGt(reads.hash, 0, "missing module hash");
            }
        }
    }

    /// @notice Requires opcode traces (-vvv or higher). Missing trace evidence fails the test.
    /// @dev ERC-1271's static relay faults at SSTORE. The writable ports reach the return guard after the write.
    function test_returnGuard_precedesCopyInCore() public {
        for (uint8 port = 0; port < PORT_COUNT; ++port) {
            if (port == PORT_1271) continue;
            this.checkReturnOrder(upgradedAccount(false), port, ROTATED);
            this.checkReturnOrder(upgradedAccount(true), port, MODE_PQ);
            if (forwardsInPqMode(port)) {
                this.checkReturnOrder(migratedAccount(), port, ROTATED);
                this.checkReturnOrder(migratedAccount(), port, MODE_PQ);
            }
        }
    }

    /// @notice SEL_EXEC4337 on a migrated account reverts with BadState() from the core before the module pair is
    /// read (spec §5.10, §7.2). The same admissible module is reached through the unknown port, where the return
    /// guard refuses its write: the closure of SEL_EXEC4337 does not depend on the module.
    function test_exec4337_migratedAccount_BadStateBeforeModuleLookup() public {
        uint256[2] memory flips = [uint256(ROTATED), MODE_PQ];
        for (uint256 i; i < flips.length; ++i) {
            address acct = migratedAccount();
            address child = deployModule(flipPlan(flips[i], _answer(PORT_EXEC4337)));
            installModule(acct, child, 2);
            string memory tag = string.concat("flip ", vm.toString(flips[i]));
            expectExec4337Closed(acct, child, string.concat("execute4337, ", tag));
            expectGuardBadState(acct, child, PORT_UNKNOWN, string.concat("unknown selector, ", tag));
        }
    }

    /// @notice Calibrate the opcode witness on the kit's forwarding model behind a real clone (-vvv).
    function test_returnGuard_traceWitnessOnModel() public {
        address model = address(new UpgradedGuardModel(GUARD_MASK, true));
        address acct = createCloneOf(model, nextWord());
        setWord(acct, ANCHORED | ROTATED | MODE_PQ);
        _traceGuard(acct, model, PORT_UNKNOWN, ROTATED);
    }

    function checkReturnOrder(address acct, uint8 port, uint256 flip) external {
        _traceGuard(acct, IMPL_ADDR, port, flip);
    }

    function _traceGuard(address acct, address core, uint8 port, uint256 flip) private {
        bytes memory out = _answer(port);
        address child = deployModule(flipPlan(flip, out));
        installModule(acct, child, 2);
        PortCall memory pc = portCall(acct, port);
        Photo memory before = photo(acct);
        vm.startDebugTraceRecording();
        (bool ok, bytes memory ret) = send(acct, pc, 0);
        Vm.DebugStep[] memory steps = vm.stopAndReturnDebugTraceRecording();
        assertFalse(ok);
        assertEq(ret, errBadState());
        _requireOrder(steps, core, child, out.length, before.slots[0] ^ flip);
        assertPhoto(acct, before, "guard rollback");
    }

    function _requireOrder(Vm.DebugStep[] memory steps, address core, address child, uint256 size, uint256 changedState)
        private
        pure
    {
        // Identify frames by the two actual call edges. DELEGATECALL shares the clone's storage address.
        uint256 i;
        while (i < steps.length && !_delegates(steps[i], core)) ++i;
        require(i < steps.length, "missing clone -> core");
        uint64 cloneDepth = steps[i++].depth;
        while (i < steps.length && !_delegates(steps[i], child)) {
            require(steps[i].depth > cloneDepth, "core exited before calling module");
            ++i;
        }
        require(i < steps.length, "missing core -> module");
        assertEq(steps[i].depth, cloneDepth + 1, "module caller depth");
        assertEq(steps[i++].stack[5], 0, "DELEGATECALL output size");

        bool wroteState;
        while (i < steps.length && steps[i].depth == cloneDepth + 2) {
            Vm.DebugStep memory s = steps[i++];
            if (s.opcode == 0x55 && s.stack[0] == STATE_SLOT) wroteState = s.stack[1] == changedState;
            if (s.opcode == 0xf3) {
                assertTrue(wroteState, "module did not write state");
                assertEq(s.stack[1], size, "module RETURN size");
                break;
            }
        }
        require(i > 0 && steps[i - 1].opcode == 0xf3, "missing module RETURN");
        bool reloaded;
        while (i < steps.length && steps[i].depth == cloneDepth + 1) {
            Vm.DebugStep memory s = steps[i++];
            require(s.opcode != 0x3e, "core copied returndata before BadState");
            require(s.opcode != 0x55, "core restored storage");
            if (s.opcode == 0x54 && s.stack[0] == STATE_SLOT) reloaded = true;
            if (s.opcode == 0xfd) {
                assertTrue(reloaded, "missing state reload");
                assertEq(s.stack[1], 4, "core REVERT size");
                return;
            }
        }
        revert("missing core REVERT");
    }

    function _delegates(Vm.DebugStep memory s, address target) private pure returns (bool) {
        return s.opcode == 0xf4 && s.stack.length == 6 && address(uint160(s.stack[1])) == target;
    }
}
