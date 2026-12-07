// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// SLH budget: this file runs no real SLH verification by itself and none in a setUp of its own. Each test file
// that inherits it declares its own maximum per test and per setUp.
//
// Starting state. Every account is born by the signed birth of a pinned vector and migrated by the signed MIGRA of
// the same vector (spec §5.8, §7.8). No pinned vector installs a module able to observe its own execution: the
// signed MIGRAs install module 0, and the one non-zero module of the vectors is the echo at an address that this
// tree gives to an auxiliary runtime. A test that needs a module of its own therefore writes MODULE_SLOT and
// MODULE_HASH_SLOT with vm.store after the real MIGRA (`installProbe`), and declares it with `_synthetic_` in its
// name. The state word is never written by these helpers; a test that writes it says so in its name.

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {PqbKit, PqbJson, Json, PqbWorld, PqbWire, PqOpen, CallList, HashOpen, Delivery} from "../pq/PqbKit.sol";

/// @dev Slots of the account (spec §5.4): STATE, PQ_ROOT, MODULE, MODULE_HASH.
uint256 constant ML_STATE_SLOT = uint256(keccak256("glaux.account.state")) - 1;
uint256 constant ML_ROOT_SLOT = uint256(keccak256("glaux.account.pqRoot")) - 1;
uint256 constant ML_LOCK = 1 << 57;
/// @dev A slot of the account storage that no path of the core uses: the probe module counts its runs there.
bytes32 constant ML_SENTINEL = keccak256("modlock.sentinel");
/// @dev A four-byte prefix that is none of the known selectors (checked by the tests).
bytes4 constant ML_PROBE_SEL = bytes4(keccak256("modlock.probe"));
/// @dev The word that the silent module returns: neither ERC-1271 answer of the core (0x1626ba7e, 0xffffffff).
bytes32 constant ML_SILENT_OUT = keccak256("modlock.silent.out");

/// @notice What the probe module does in one run, in this order: count the run in the sentinel slot and emit
/// ModuleRan; call the child; spend with its own LOCK; call the account again with `nested`; change PQ_ROOT_SLOT;
/// change STATE_SLOT; then return or revert with `out` (or with the report of the nested call).
struct ProbeCmd {
    uint256 tag;
    bool sentinel;
    address child;
    bool ownSpend;
    address spendTo;
    uint256 spendValue;
    bytes nested;
    bool bubbleNested;
    bytes32 rootXor;
    uint256 stateXor;
    bool report;
    bool fail;
    bytes out;
}

/// @notice The calldata that reaches the probe module: an unknown selector followed by the command.
function probePayload(ProbeCmd memory c) pure returns (bytes memory) {
    return abi.encodePacked(ML_PROBE_SEL, abi.encode(c));
}

/// @notice The payload of the plain probe: count the run, emit ModuleRan(tag), return 32 distinctive bytes.
function sentinelPayload(uint256 tag) pure returns (bytes memory) {
    ProbeCmd memory c;
    c.tag = tag;
    c.sentinel = true;
    c.out = abi.encode(keccak256(abi.encode("modlock.out", tag)));
    return probePayload(c);
}

/// @notice A module of the tests. It runs in the storage of the account (DELEGATECALL) and does what the command
/// says. Every storage access is explicit assembly on a slot read from the calldata or from a constant, so the
/// optimizer cannot remove it (the runtime is checked for SLOAD and SSTORE by a test).
/// @dev Calldata that is not a probe command (shorter than four bytes, or another prefix) is echoed: the module
/// counts the run in the sentinel slot, emits ModuleEchoed with the hash and length of what it received, and returns
/// those bytes unchanged, so a test sees the forwarded calldata byte for byte.
contract LockProbeModule {
    event ModuleRan(uint256 indexed tag);
    event ModuleSpent(uint256 indexed tag, address to, uint256 value);
    event ModuleEchoed(bytes32 indexed dataHash, uint256 length);

    fallback(bytes calldata data) external payable returns (bytes memory) {
        if (data.length < 4 || bytes4(data[:4]) != ML_PROBE_SEL) return _echo(data);
        ProbeCmd memory c = abi.decode(data[4:], (ProbeCmd));
        if (c.sentinel) {
            bytes32 s = ML_SENTINEL;
            assembly ("memory-safe") {
                sstore(s, add(sload(s), 1))
            }
            emit ModuleRan(c.tag);
        }
        if (c.child != address(0)) {
            (bool ok,) = c.child.call(abi.encode(c.tag));
            require(ok, "probe: child");
        }
        if (c.ownSpend) {
            uint256 slot = ML_STATE_SLOT;
            uint256 st;
            uint256 lockBit = ML_LOCK;
            assembly ("memory-safe") {
                st := sload(slot)
                sstore(slot, or(add(st, 1), lockBit))
            }
            (bool sent,) = c.spendTo.call{value: c.spendValue}("");
            require(sent, "probe: own spend");
            assembly ("memory-safe") {
                sstore(slot, add(st, 1))
            }
            emit ModuleSpent(c.tag, c.spendTo, c.spendValue);
        }
        uint256 w0 = _state();
        bool nestedOk;
        bytes memory nestedRet;
        if (c.nested.length != 0) {
            (nestedOk, nestedRet) = address(this).call(c.nested);
            if (!nestedOk && c.bubbleNested) {
                assembly ("memory-safe") {
                    revert(add(nestedRet, 32), mload(nestedRet))
                }
            }
        }
        uint256 w1 = _state();
        if (c.rootXor != 0) {
            uint256 r = ML_ROOT_SLOT;
            bytes32 x = c.rootXor;
            assembly ("memory-safe") {
                sstore(r, xor(sload(r), x))
            }
        }
        if (c.stateXor != 0) {
            uint256 s = ML_STATE_SLOT;
            uint256 x = c.stateXor;
            assembly ("memory-safe") {
                sstore(s, xor(sload(s), x))
            }
        }
        bytes memory out = c.report ? abi.encode(c.out, nestedOk, nestedRet, w0, w1) : c.out;
        if (c.fail) {
            assembly ("memory-safe") {
                revert(add(out, 32), mload(out))
            }
        }
        return out;
    }

    function _echo(bytes calldata data) private returns (bytes memory) {
        bytes32 s = ML_SENTINEL;
        assembly ("memory-safe") {
            sstore(s, add(sload(s), 1))
        }
        emit ModuleEchoed(keccak256(data), data.length);
        return data;
    }

    function _state() private view returns (uint256 st) {
        uint256 s = ML_STATE_SLOT;
        assembly ("memory-safe") {
            st := sload(s)
        }
    }
}

/// @notice A module that answers every call with one constant word and does nothing else: no storage access, no
/// log, no call, no value. Its run leaves no trace in the account and is admitted inside a STATICCALL.
contract LockSilentModule {
    fallback(bytes calldata) external returns (bytes memory) {
        return abi.encode(ML_SILENT_OUT);
    }
}

/// @notice A contract called by the probe module: it counts its calls in slot 0 and emits ChildRan(tag).
contract LockChild {
    event ChildRan(uint256 indexed tag);

    fallback() external payable {
        assembly ("memory-safe") {
            sstore(0, add(sload(0), 1))
        }
        emit ChildRan(abi.decode(msg.data, (uint256)));
    }
}

/// @notice A second call level: it calls `to` with `payload` and returns what it saw.
contract LockRelay {
    function relay(address to, bytes calldata payload) external returns (bool ok, bytes memory ret) {
        (ok, ret) = to.call(payload);
    }
}

/// @notice The call target named by the signed Calls of the vectors (0x3f5). It calls the account back while the
/// spend runs its calls, and reports in events what it saw. Driven by the first byte of its calldata (the key).
/// @dev Configuration in its storage, written by the test: slot 0 the global word, slot 0x100 + key an override
/// for that key (zero: none), slot 1 a raw payload word. Word: mode (bits 0-7), payload kind (8-15), raw length
/// (16-23), value sent back to the account (24-87). Kind 0: the first `length` bytes of slot 1; kind 1: the plain
/// probe payload. Slot 2 counts the idle entries.
contract LockTarget {
    event Reentered(uint256 indexed key, uint256 mode, bool locked, bool ok, bytes ret);
    event Recorded(uint256 indexed key, bool locked, bool ok, bytes ret, uint256[5] counts);
    event Swept(uint256 indexed key, bool locked, uint256 good, uint256 total);
    event Hooks(uint256 indexed key, bool locked, bytes32 outcomes);
    event Idle(uint256 indexed key);
    event Viewed(uint256 indexed key, uint256 indexed index, bool locked, bool ok, bytes ret);

    uint256 internal constant MODE_IDLE = 0;
    uint256 internal constant MODE_CAPTURE = 1;
    uint256 internal constant MODE_BUBBLE = 2;
    uint256 internal constant MODE_STATIC = 3;
    uint256 internal constant MODE_RELAY = 4;
    uint256 internal constant MODE_RECORD = 5;
    uint256 internal constant MODE_PREFIX = 6;
    uint256 internal constant MODE_SEEDED = 7;
    uint256 internal constant MODE_HOOKS = 8;
    uint256 internal constant MODE_VIEWS = 9;
    uint256 internal constant MODE_VIEWS_STATIC = 10;
    /// @dev Gas given to the STATICCALL of isValidSignature in MODE_VIEWS_STATIC. A module that writes fails there
    /// and consumes what it was given: the bound keeps that loss well inside the gas of one signed call (120,000),
    /// and is several times what the account needs to select a module and enter it.
    uint256 internal constant VIEW_STATIC_GAS = 40_000;
    /// @dev Recorded seed of the unrecognised selectors.
    bytes32 internal constant SEED = keccak256("modlock.seed.2026-11-30");
    uint256 internal constant MODULE_SLOT = uint256(keccak256("glaux.account.module")) - 1;
    uint256 internal constant MODULE_HASH_SLOT = uint256(keccak256("glaux.account.moduleHash")) - 1;
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    address private immutable ACCOUNT;
    address private immutable RELAY;

    constructor(address account, address relay) {
        ACCOUNT = account;
        RELAY = relay;
    }

    receive() external payable {}

    fallback() external payable {
        uint256 key = msg.data.length == 0 ? 256 : uint8(msg.data[0]);
        uint256 cfg;
        assembly ("memory-safe") {
            cfg := sload(add(0x100, key))
            if iszero(cfg) { cfg := sload(0) }
        }
        uint256 mode = cfg & 0xff;
        if (mode == MODE_IDLE) {
            assembly ("memory-safe") {
                sstore(2, add(sload(2), 1))
            }
            emit Idle(key);
            return;
        }
        bool locked = _locked();
        uint256 value = (cfg >> 24) & type(uint64).max;
        if (mode == MODE_PREFIX) {
            _prefix(key, locked);
            return;
        }
        if (mode == MODE_SEEDED) {
            _seeded(key, locked);
            return;
        }
        if (mode == MODE_HOOKS) {
            _hooks(key, locked, value);
            return;
        }
        if (mode == MODE_VIEWS || mode == MODE_VIEWS_STATIC) {
            _views(key, locked, mode == MODE_VIEWS_STATIC);
            return;
        }
        bytes memory payload = _payload(cfg);
        if (mode == MODE_RECORD) {
            _record(key, locked, payload, value);
            return;
        }
        bool ok;
        bytes memory ret;
        if (mode == MODE_STATIC) {
            (ok, ret) = ACCOUNT.staticcall(payload);
        } else if (mode == MODE_RELAY) {
            (ok, ret) = LockRelay(RELAY).relay(ACCOUNT, payload);
        } else {
            (ok, ret) = ACCOUNT.call{value: value}(payload);
            if (!ok && mode == MODE_BUBBLE) {
                assembly ("memory-safe") {
                    revert(add(ret, 32), mload(ret))
                }
            }
        }
        emit Reentered(key, mode, locked, ok, ret);
    }

    function _locked() private view returns (bool) {
        (bool ok, bytes memory w) = ACCOUNT.staticcall(abi.encodeWithSelector(bytes4(0xc19d93fb)));
        return ok && w.length == 32 && abi.decode(w, (uint256)) & ML_LOCK != 0;
    }

    function _payload(uint256 cfg) private view returns (bytes memory out) {
        if ((cfg >> 8) & 0xff == 1) return sentinelPayload(0x51);
        uint256 length = (cfg >> 16) & 0xff;
        bytes32 word;
        assembly ("memory-safe") {
            word := sload(1)
        }
        out = new bytes(length);
        for (uint256 i = 0; i < length; i++) {
            out[i] = word[i];
        }
    }

    /// @dev One storage-access window around the re-entry (vm.record just before, vm.accesses just after), then
    /// a second window around the view state() as the positive control of the recording in this frame.
    function _record(uint256 key, bool locked, bytes memory payload, uint256 value) private {
        // counts: STATE_SLOT reads, MODULE_SLOT reads, MODULE_HASH_SLOT reads, writes (re-entry window), STATE_SLOT
        // reads of the view (second window).
        uint256[5] memory counts;
        VM.record();
        (bytes32[] memory r0, bytes32[] memory w0) = VM.accesses(ACCOUNT);
        (bool ok, bytes memory ret) = ACCOUNT.call{value: value}(payload);
        (bytes32[] memory r1, bytes32[] memory w1) = VM.accesses(ACCOUNT);
        counts[0] = _count(r1, r0.length, ML_STATE_SLOT);
        counts[1] = _count(r1, r0.length, MODULE_SLOT);
        counts[2] = _count(r1, r0.length, MODULE_HASH_SLOT);
        counts[3] = w1.length - w0.length;
        counts[4] = _viewWindow();
        emit Recorded(key, locked, ok, ret, counts);
    }

    function _viewWindow() private returns (uint256) {
        VM.record();
        (bytes32[] memory r0,) = VM.accesses(ACCOUNT);
        (bool viewOk,) = ACCOUNT.staticcall(abi.encodeWithSelector(bytes4(0xc19d93fb)));
        require(viewOk, "target: state view");
        (bytes32[] memory r1,) = VM.accesses(ACCOUNT);
        return _count(r1, r0.length, ML_STATE_SLOT);
    }

    function _count(bytes32[] memory list, uint256 from, uint256 slot) private pure returns (uint256 n) {
        for (uint256 i = from; i < list.length; i++) {
            if (uint256(list[i]) == slot) n++;
        }
    }

    /// @notice Item `i` of the short calldata of spec §5.9: the 1-, 2- and 3-byte prefixes of every
    /// compact selector and of every ABI selector of the account, then three prefixes of no selector.
    function prefixItem(uint256 i) public pure returns (bool exists, bytes memory data) {
        bytes4[23] memory sels = [
            bytes4(keccak256("glaux.spend")),
            bytes4(keccak256("glaux.updateAndSpend")),
            bytes4(keccak256("glaux.config")),
            bytes4(keccak256("glaux.pqCert")),
            bytes4(keccak256("glaux.migra")),
            bytes4(keccak256("glaux.pqSpend")),
            bytes4(keccak256("glaux.pqSetModule")),
            bytes4(keccak256("glaux.publishConfig")),
            bytes4(keccak256("glaux.initialize")),
            bytes4(keccak256("glaux.execute4337WithCallGas")),
            bytes4(0x0a802238),
            bytes4(
                keccak256(
                    "validateUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32,uint256)"
                )
            ),
            bytes4(0x1626ba7e),
            bytes4(0x01ffc9a7),
            bytes4(0x150b7a02),
            bytes4(0xf23a6e61),
            bytes4(0xbc197c81),
            bytes4(0x0023de29),
            bytes4(0xc19d93fb),
            bytes4(keccak256("module()")),
            bytes4(keccak256("initHash()")),
            bytes4(0x229de4cf),
            bytes4(keccak256("decodeValidation(uint8,bytes,bytes,bytes32)"))
        ];
        uint256 known = 23 * 3;
        if (i < known) {
            bytes4 s = sels[i / 3];
            uint256 length = i % 3 + 1;
            data = new bytes(length);
            for (uint256 k = 0; k < length; k++) {
                data[k] = s[k];
            }
            return (true, data);
        }
        if (i == known) return (true, hex"01");
        if (i == known + 1) return (true, hex"0102");
        if (i == known + 2) return (true, hex"010203");
        return (false, "");
    }

    function _prefix(uint256 key, bool locked) private {
        (bool exists, bytes memory data) = prefixItem(key);
        if (!exists) {
            emit Idle(key);
            return;
        }
        (bool ok, bytes memory ret) = ACCOUNT.call(data);
        emit Reentered(key, MODE_PREFIX, locked, ok, ret);
    }

    /// @notice The unrecognised calldata `j` of key `key`: a selector drawn from the recorded seed and one word.
    function seeded(uint256 key, uint256 j) public pure returns (bytes memory) {
        return abi.encodePacked(bytes4(keccak256(abi.encode(SEED, key, j))), uint256(2 * key + j));
    }

    function _seeded(uint256 key, bool locked) private {
        bytes memory noModule = abi.encodeWithSignature("NoModule()");
        uint256 good;
        for (uint256 j = 0; j < 2; j++) {
            (bool ok, bytes memory ret) = ACCOUNT.call(seeded(key, j));
            if (!ok && keccak256(ret) == keccak256(noModule)) good++;
        }
        emit Swept(key, locked, good, 2);
    }

    /// @notice Empty calldata at value 0 and `value`, the three receiver hooks, tokensReceived and
    /// supportsInterface(0x01ffc9a7): the hash of every (ok, returned bytes) in order.
    function _hooks(uint256 key, bool locked, uint256 value) private {
        bytes32 h;
        bytes[7] memory calls = hookCalls(address(this), ACCOUNT);
        for (uint256 i = 0; i < 7; i++) {
            (bool ok, bytes memory ret) = ACCOUNT.call{value: i == 1 ? value : 0}(calls[i]);
            h = keccak256(abi.encode(h, ok, ret));
        }
        emit Hooks(key, locked, h);
    }

    /// @notice The four known views, isValidSignature and state() once more, each at value 0: one Viewed event per
    /// call, in order. With `bounded`, isValidSignature is reached by a STATICCALL of VIEW_STATIC_GAS instead of a
    /// CALL: a module that writes fails inside it, and the calls after it still run.
    function _views(uint256 key, bool locked, bool bounded) private {
        bytes[6] memory calls = viewCalls();
        for (uint256 i = 0; i < 6; i++) {
            bool ok;
            bytes memory ret;
            if (bounded && i == 4) (ok, ret) = ACCOUNT.staticcall{gas: VIEW_STATIC_GAS}(calls[i]);
            else (ok, ret) = ACCOUNT.call(calls[i]);
            emit Viewed(key, i, locked, ok, ret);
        }
    }

    /// @notice state(), module(), initHash(), pqRoot(), isValidSignature(0, "") (spec §5.10) and state() again:
    /// the last call reads the state word that the isValidSignature call left.
    function viewCalls() public pure returns (bytes[6] memory c) {
        c[0] = abi.encodeWithSelector(bytes4(0xc19d93fb));
        c[1] = abi.encodeWithSelector(bytes4(keccak256("module()")));
        c[2] = abi.encodeWithSelector(bytes4(keccak256("initHash()")));
        c[3] = abi.encodeWithSelector(bytes4(0x229de4cf));
        c[4] = abi.encodeWithSelector(bytes4(0x1626ba7e), bytes32(0), bytes(""));
        c[5] = c[0];
    }

    function hookCalls(address from, address account) public pure returns (bytes[7] memory c) {
        uint256[] memory ids = new uint256[](1);
        uint256[] memory amounts = new uint256[](1);
        ids[0] = 1;
        amounts[0] = 1;
        c[0] = "";
        c[1] = "";
        c[2] = abi.encodeWithSelector(bytes4(0x150b7a02), from, address(0), uint256(1), bytes(""));
        c[3] = abi.encodeWithSelector(bytes4(0xf23a6e61), from, address(0), uint256(1), uint256(1), bytes(""));
        c[4] = abi.encodeWithSelector(bytes4(0xbc197c81), from, address(0), ids, amounts, bytes(""));
        c[5] = abi.encodeWithSelector(bytes4(0x0023de29), from, address(0), account, uint256(1), bytes(""), bytes(""));
        c[6] = abi.encodeWithSelector(bytes4(0x01ffc9a7), bytes4(0x01ffc9a7));
    }
}

/// @notice Shared fixture of the tests of the LOCK cell, the LOCK return and the state return (spec §5.9, §5.10,
/// §6.5, §7.8; tests S-12, S-20, S-30, I-05, I-12).
abstract contract ModLockBase is PqbKit {
    using PqbJson for Json;

    // ------------------------------------------------------------------------------------------------ vectors

    /// @dev n = 3, four fingerprints; birth, MIGRA k = 0 with module 0, then a PQ spend whose Calls all name
    /// 0x3f5: one call (value 1, data 0x00), two calls (values 1 and 2, data 0x00 and 0x01), 255 calls (value
    /// i + 1, data i). Minimum gas 120,000 for each call.
    string internal constant V5_CALLS1 = "vs-5-chain31337-calls1-det";
    string internal constant V5_CALLS2 = "vs-5-chain31337-calls2-det";
    string internal constant V5_CALLS255 = "vs-5-chain31337-calls255-det";
    /// @dev n = 3, fingerprints at positions 0 and 1; birth, MIGRA k = 0 with module 0, PQ spend without calls.
    string internal constant V1_SPEND = "vs-1-n3-m3-p01-spend-det";

    uint256 internal constant BIRTH_STEP = 0;
    uint256 internal constant MIGRA_STEP = 1;
    uint256 internal constant SPEND_STEP = 2;

    // ---------------------------------------------------------------------------------------------- constants

    address internal constant TARGET = address(0x3f5);
    uint256 internal constant M_BITS = 0xfe00000000000000;
    uint256 internal constant TAG = 0x51;

    uint256 internal constant MODE_IDLE = 0;
    uint256 internal constant MODE_CAPTURE = 1;
    uint256 internal constant MODE_BUBBLE = 2;
    uint256 internal constant MODE_STATIC = 3;
    uint256 internal constant MODE_RELAY = 4;
    uint256 internal constant MODE_RECORD = 5;
    uint256 internal constant MODE_PREFIX = 6;
    uint256 internal constant MODE_SEEDED = 7;
    uint256 internal constant MODE_HOOKS = 8;
    uint256 internal constant MODE_VIEWS = 9;
    uint256 internal constant MODE_VIEWS_STATIC = 10;
    uint256 internal constant KIND_RAW = 0;
    uint256 internal constant KIND_PROBE = 1;

    bytes32 internal constant REENTERED_TOPIC = keccak256("Reentered(uint256,uint256,bool,bool,bytes)");
    bytes32 internal constant RECORDED_TOPIC = keccak256("Recorded(uint256,bool,bool,bytes,uint256[5])");
    bytes32 internal constant SWEPT_TOPIC = keccak256("Swept(uint256,bool,uint256,uint256)");
    bytes32 internal constant HOOKS_TOPIC = keccak256("Hooks(uint256,bool,bytes32)");
    bytes32 internal constant VIEWED_TOPIC = keccak256("Viewed(uint256,uint256,bool,bool,bytes)");
    bytes32 internal constant MODULE_RAN_TOPIC = keccak256("ModuleRan(uint256)");
    bytes32 internal constant MODULE_SPENT_TOPIC = keccak256("ModuleSpent(uint256,address,uint256)");
    bytes32 internal constant MODULE_ECHOED_TOPIC = keccak256("ModuleEchoed(bytes32,uint256)");
    bytes32 internal constant CHILD_RAN_TOPIC = keccak256("ChildRan(uint256)");

    // ------------------------------------------------------------------------------------------------ fixtures

    LockProbeModule internal probe;
    LockChild internal child;
    LockRelay internal relay;

    function setUp() public virtual override {
        super.setUp();
        probe = new LockProbeModule();
        child = new LockChild();
        relay = new LockRelay();
        vm.label(address(probe), "probe module");
        vm.label(address(child), "child");
    }

    // ------------------------------------------------------------------------------------------------- reading

    function vectorExt(string calldata id) external view returns (PqbWorld memory w, bytes[] memory data) {
        Json memory j = load(id);
        uint256 v = j.root();
        w = readWorld(j, v);
        w.chainId = _uintIn(j, j.get(v, "chainId"), type(uint256).max, "chainId: invalid unsigned integer");
        uint256[] memory items = j.items(j.get(v, "steps"));
        data = new bytes[](items.length);
        for (uint256 i = 0; i < items.length; i++) {
            uint256 cd = j.get(items[i], "calldata");
            if (cd == 0) continue;
            (bool ok, bytes memory b) = j.hexOf(cd);
            require(ok, "vector: calldata is not hex");
            data[i] = b;
        }
    }

    // --------------------------------------------------------------------------------------------------- world

    /// @notice Installs the world of `id` (chain, clock, the clone through Nick from the birth commitment, which
    /// must be the declared account, and the declared balance) without the echo module of the vectors: in this
    /// tree its address belongs to an auxiliary runtime of the core. Returns the literal calldata of every step.
    function boot(string memory id) internal returns (bytes[] memory data) {
        require(acct == address(0), "boot: a world is already installed");
        PqbWorld memory w;
        (w, data) = this.vectorExt(id);
        require(bytes4(data[BIRTH_STEP]) == SEL_INIT, "boot: step 0 is not a birth");
        vm.chainId(w.chainId);
        vm.warp(w.timestamp);
        (bool ok, HashOpen memory o) = PqbWire.hashOpening(data[BIRTH_STEP], 4);
        require(ok, "boot: birth opening");
        address a = createClone(o.c);
        assertEq(a, w.account, "boot: the birth commitment does not give the declared account");
        vm.deal(a, w.balance);
        world = w;
        acct = a;
        vm.label(a, "account");
    }

    /// @notice Delivers the signed birth `wire` and requires its success. Returns the delivery.
    function deliverBirth(bytes memory wire) internal returns (Delivery memory r) {
        r = deliver(wire, 0);
        if (!r.ok) {
            assertEq(r.ret, bytes(""), "setup: the birth of the vector was rejected; revert data");
            assertTrue(false, "setup: the birth of the vector was rejected");
        }
        assertEq(stateWord() & (0xff << 56), ANCHORED | ROTATED, "setup: a born account has ANCHORED and ROTATED");
    }

    /// @notice Boots the world of `id` and delivers its signed birth.
    function born(string memory id) internal returns (bytes[] memory data) {
        data = boot(id);
        deliverBirth(data[BIRTH_STEP]);
    }

    /// @notice Born, then the signed MIGRA of the same vector (k = 0, module 0).
    function migrated(string memory id) internal returns (bytes[] memory data) {
        data = born(id);
        migrate(data[MIGRA_STEP]);
    }

    /// @notice Delivers the signed MIGRA `wire` (k = 0, module 0) and requires spec §7.8: MODE_PQ set and nothing
    /// else in the state word, module slots zero.
    function migrate(bytes memory wire) internal {
        uint256 st = stateWord();
        Delivery memory r = deliver(wire, 0);
        if (!r.ok) {
            assertEq(r.ret, bytes(""), "setup: the MIGRA of the vector was rejected; revert data");
            assertTrue(false, "setup: the MIGRA of the vector was rejected");
        }
        assertEq(stateWord(), st | MODE_PQ, "setup: MIGRA sets MODE_PQ and nothing else in the state word");
        assertEq(vm.load(acct, bytes32(MODULE_SLOT)), bytes32(0), "setup: MIGRA with module 0");
        assertEq(vm.load(acct, bytes32(MODULE_HASH_SLOT)), bytes32(0), "setup: MIGRA with module 0, hash 0");
    }

    /// @notice Writes the two module slots for the probe module (address, moduleEpoch 1, its code hash), as a
    /// signed MIGRA for that module would (spec §6.4). Synthetic: every caller declares it in its test name.
    function installProbe() internal {
        syntheticModule(address(probe), 1, address(probe).codehash);
    }

    /// @notice As installProbe, for a fresh silent module: it answers ML_SILENT_OUT and never writes, logs or calls.
    /// Synthetic: every caller declares it in its test name.
    function installSilent() internal returns (address module) {
        module = address(new LockSilentModule());
        vm.label(module, "silent module");
        syntheticModule(module, 1, module.codehash);
    }

    /// @notice Places the re-entering target at the address that the signed Calls name.
    function placeTarget() internal returns (LockTarget t) {
        vm.etch(TARGET, address(new LockTarget(acct, address(relay))).code);
        t = LockTarget(payable(TARGET));
        vm.label(TARGET, "target");
    }

    function cfgWord(uint256 mode, uint256 kind, uint256 length, uint256 value) internal pure returns (uint256) {
        require(value <= type(uint64).max && length <= 32, "target: configuration out of range");
        return mode | (kind << 8) | (length << 16) | (value << 24);
    }

    function configure(uint256 mode, uint256 kind, uint256 value) internal {
        vm.store(TARGET, bytes32(uint256(0)), bytes32(cfgWord(mode, kind, 0, value)));
    }

    function configureKey(uint256 key, uint256 mode, uint256 kind, uint256 value) internal {
        vm.store(TARGET, bytes32(0x100 + key), bytes32(cfgWord(mode, kind, 0, value)));
    }

    function idleCount() internal view returns (uint256) {
        return uint256(vm.load(TARGET, bytes32(uint256(2))));
    }

    /// @notice The test calls the target itself, outside any spend: the same code calls the account with LOCK
    /// clear. Returns the logs of that call (a successful frame).
    function callTarget(uint8 key, uint256 value) internal returns (Vm.Log[] memory logs) {
        vm.deal(address(this), address(this).balance + value);
        vm.recordLogs();
        (bool ok, bytes memory ret) = TARGET.call{value: value}(abi.encodePacked(key));
        logs = vm.getRecordedLogs();
        if (!ok) assertEq(ret, bytes(""), "direct call to the target reverted; revert data");
        assertTrue(ok, "direct call to the target reverted");
    }

    // ------------------------------------------------------------------------------------------------- errors

    function noModule() internal pure returns (bytes memory) {
        return errorOf("NoModule");
    }

    function badState() internal pure returns (bytes memory) {
        return errorOf("BadState");
    }

    // --------------------------------------------------------------------------------------------- PQ spend

    /// @notice d_PQSPEND of spec §5.7 for `wire` at the nonce of the state word `st`.
    function spendDigest(bytes memory wire, uint256 st) internal view returns (bytes32) {
        (bool ok, uint256 validUntil, PqOpen memory o, CallList memory calls) = PqbWire.pqSpend(wire);
        require(ok, "spend digest: malformed PQ spend");
        return pqSpendDigest(o.pqRoot, block.chainid, st & (2 ** 40 - 1), validUntil, calls.callsHash);
    }

    /// @notice Delivers the signed PQ spend and requires the success of spec §7.8: state st + 1 (nonce once, LOCK
    /// clear), the other four slots unchanged, writes only to STATE_SLOT, exactly one log of the account,
    /// Executed(d), and no run of the probe module (sentinel unchanged).
    function spendSucceeds(bytes memory wire, string memory label) internal returns (Delivery memory r) {
        bytes32[5] memory before = fiveSlots(acct);
        uint256 st = uint256(before[0]);
        bytes32 sentinel = vm.load(acct, ML_SENTINEL);
        bytes32 d = spendDigest(wire, st);
        r = deliver(wire, 0);
        if (!r.ok) assertEq(r.ret, bytes(""), string.concat(label, ": PQ spend rejected; revert data"));
        assertTrue(r.ok, string.concat(label, ": PQ spend rejected"));
        assertEq(stateWord(), st + 1, string.concat(label, ": state after = st + 1"));
        assertEq(stateWord() & LOCK, 0, string.concat(label, ": LOCK clear after the spend"));
        assertEq(vm.load(acct, bytes32(PQ_ROOT_SLOT)), before[1], string.concat(label, ": PQ_ROOT_SLOT"));
        assertEq(vm.load(acct, bytes32(MODULE_SLOT)), before[2], string.concat(label, ": MODULE_SLOT"));
        assertEq(vm.load(acct, bytes32(MODULE_HASH_SLOT)), before[3], string.concat(label, ": MODULE_HASH_SLOT"));
        assertEq(vm.load(acct, bytes32(PUBLISHED_SLOT)), before[4], string.concat(label, ": PUBLISHED_SLOT"));
        assertEq(vm.load(acct, ML_SENTINEL), sentinel, string.concat(label, ": the probe module ran"));
        uint256 n;
        for (uint256 i = 0; i < r.logs.length; i++) {
            if (r.logs[i].emitter != acct) continue;
            n++;
            assertEq(r.logs[i].topics.length, 1, string.concat(label, ": the log of the account is LOG1"));
            assertEq(r.logs[i].topics[0], d, string.concat(label, ": Executed(d)"));
            assertEq(r.logs[i].data.length, 0, string.concat(label, ": Executed has no data"));
        }
        assertEq(n, 1, string.concat(label, ": one log of the account, Executed(d)"));
    }

    // ------------------------------------------------------------------------------------------------ events

    struct Seen {
        bool found;
        uint256 mode;
        bool locked;
        bool ok;
        bytes ret;
    }

    /// @notice The Reentered event of `key` in `logs` (the last one if several).
    function reentered(Vm.Log[] memory logs, uint256 key) internal pure returns (Seen memory s) {
        for (uint256 i = 0; i < logs.length; i++) {
            Vm.Log memory e = logs[i];
            if (e.emitter != TARGET || e.topics.length != 2 || e.topics[0] != REENTERED_TOPIC) continue;
            if (uint256(e.topics[1]) != key) continue;
            s.found = true;
            (s.mode, s.locked, s.ok, s.ret) = abi.decode(e.data, (uint256, bool, bool, bytes));
        }
    }

    struct Rec {
        bool found;
        bool locked;
        bool ok;
        bytes ret;
        uint256 stateReads;
        uint256 moduleReads;
        uint256 moduleHashReads;
        uint256 writes;
        uint256 viewStateReads;
    }

    function recorded(Vm.Log[] memory logs, uint256 key) internal pure returns (Rec memory x) {
        for (uint256 i = 0; i < logs.length; i++) {
            Vm.Log memory e = logs[i];
            if (e.emitter != TARGET || e.topics.length != 2 || e.topics[0] != RECORDED_TOPIC) continue;
            if (uint256(e.topics[1]) != key) continue;
            x.found = true;
            uint256[5] memory n;
            (x.locked, x.ok, x.ret, n) = abi.decode(e.data, (bool, bool, bytes, uint256[5]));
            (x.stateReads, x.moduleReads, x.moduleHashReads, x.writes, x.viewStateReads) =
            (n[0], n[1], n[2], n[3], n[4]);
        }
    }

    function countTopic(Vm.Log[] memory logs, address emitter, bytes32 topic) internal pure returns (uint256 n) {
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter == emitter && logs[i].topics.length != 0 && logs[i].topics[0] == topic) n++;
        }
    }

    // ------------------------------------------------------------------------------------------------ frames

    /// @dev Everything a rejected forwarding frame must leave as it found it: the five slots of the account, the
    /// sentinel slot written by the probe module, the counter of the child, and the balances of the account, of
    /// the sender and of the child. Each event of the fixtures is emitted in the frame that writes one of these
    /// counters, so an unchanged counter also stands for the absence of its event. The logs of vm.recordLogs cannot
    /// say it: on forge 1.7.1 they hold the events emitted in frames that a revert later undid (measured: ModuleRan
    /// and ChildRan of a module rejected with BadState() are recorded).
    struct Frame {
        bytes32[5] slots;
        bytes32 sentinel;
        bytes32 childCount;
        uint256 accountBalance;
        uint256 senderBalance;
        uint256 childBalance;
    }

    function frameNow() internal view returns (Frame memory f) {
        f.slots = fiveSlots(acct);
        f.sentinel = vm.load(acct, ML_SENTINEL);
        f.childCount = vm.load(address(child), bytes32(0));
        f.accountBalance = acct.balance;
        f.senderBalance = world.sender.balance;
        f.childBalance = address(child).balance;
    }

    function assertFrame(Frame memory f, string memory label) internal view {
        assertFiveSlots(f.slots, label);
        assertEq(vm.load(acct, ML_SENTINEL), f.sentinel, string.concat(label, ": sentinel slot of the account"));
        assertEq(vm.load(address(child), bytes32(0)), f.childCount, string.concat(label, ": storage of the child"));
        assertEq(acct.balance, f.accountBalance, string.concat(label, ": balance of the account"));
        assertEq(world.sender.balance, f.senderBalance, string.concat(label, ": balance of the sender"));
        assertEq(address(child).balance, f.childBalance, string.concat(label, ": balance of the child"));
    }

    /// @notice The forward of `payload` (value 0, LOCK clear) is answered with exactly the four bytes of
    /// BadState(), and the frame is back at its pre-state.
    function forwardRejected(bytes memory payload, string memory label) internal returns (Delivery memory r) {
        Frame memory f = frameNow();
        r = deliver(payload, 0);
        assertFalse(r.ok, string.concat(label, ": accepted, BadState() expected"));
        assertEq(r.ret, badState(), string.concat(label, ": the four bytes of BadState()"));
        for (uint256 i = 0; i < r.logs.length; i++) {
            Vm.Log memory e = r.logs[i];
            if (e.emitter != acct) continue;
            bytes32 t = e.topics.length == 0 ? bytes32(0) : e.topics[0];
            assertTrue(
                t == MODULE_RAN_TOPIC || t == MODULE_SPENT_TOPIC || t == MODULE_ECHOED_TOPIC,
                string.concat(label, ": rejected frame emitted a core event")
            );
        }
        assertFrame(f, label);
    }

    /// @notice The forward of `payload` succeeds and returns exactly `expected`.
    function forwardAccepted(bytes memory payload, bytes memory expected, string memory label)
        internal
        returns (Delivery memory r)
    {
        r = deliver(payload, 0);
        if (!r.ok) assertEq(r.ret, bytes(""), string.concat(label, ": rejected, success expected; revert data"));
        assertTrue(r.ok, string.concat(label, ": rejected with empty data, success expected"));
        assertEq(r.ret, expected, string.concat(label, ": data of the module, byte for byte"));
    }

    // ------------------------------------------------------------------------------------------ probe commands

    function cmdSentinel(uint256 tag) internal view returns (ProbeCmd memory c) {
        c.tag = tag;
        c.sentinel = true;
        c.child = address(child);
        c.out = distinctive(tag, 64);
    }

    /// @notice `length` bytes that name `tag`, not a multiple of 32 when length is not.
    function distinctive(uint256 tag, uint256 length) internal pure returns (bytes memory out) {
        out = new bytes(length);
        for (uint256 i = 0; i < length; i++) {
            out[i] = bytes1(uint8(uint256(keccak256(abi.encode(tag, i)))));
        }
    }

    function isKnown(bytes memory data) internal pure returns (bool) {
        return isReaderKnown(data);
    }

    /// @notice The echoes of `data` emitted from the account (the module ran on exactly those bytes).
    function countEchoes(Vm.Log[] memory logs, bytes memory data) internal view returns (uint256 n) {
        for (uint256 i = 0; i < logs.length; i++) {
            Vm.Log memory e = logs[i];
            if (e.emitter != acct || e.topics.length != 2 || e.topics[0] != MODULE_ECHOED_TOPIC) continue;
            if (e.topics[1] == keccak256(data) && abi.decode(e.data, (uint256)) == data.length) n++;
        }
    }

    // ----------------------------------------------------------------------------------------- one bit each

    /// @dev The word after MIGRA, with `setBits` set and `clearBits` cleared by the test when not zero, and the
    /// payload of a module that writes the sentinel, calls the child, XORs `bit` into the state word and returns 64
    /// distinctive bytes.
    function bitSetup(uint256 setBits, uint256 clearBits, uint256 bit, string memory label)
        internal
        returns (uint256 word, bytes memory payload)
    {
        migrated(V1_SPEND);
        installProbe();
        if (setBits | clearBits != 0) syntheticState((stateWord() | setBits) & ~clearBits);
        word = stateWord();
        assertEq(word & LOCK, 0, string.concat(label, ": input with LOCK clear"));
        assertTrue(word & MODE_PQ != 0, string.concat(label, ": input with MODE_PQ set"));
        ProbeCmd memory c = cmdSentinel(0x18);
        c.stateXor = bit;
        payload = probePayload(c);
    }

    // --------------------------------------------------------------------------------------- opcode counting

    /// @notice Number of occurrences of `op` among the instructions of `code` (PUSH data skipped), up to the CBOR
    /// metadata that the compiler appends: when the last two bytes give a length L and the byte L + 2 from the end
    /// opens a CBOR map, those L + 2 bytes are not instructions and are not scanned.
    function countOpcode(bytes memory code, uint8 op) internal pure returns (uint256 n) {
        uint256 end = code.length;
        if (end >= 3) {
            uint256 meta = (uint256(uint8(code[end - 2])) << 8) | uint256(uint8(code[end - 1]));
            if (meta != 0 && meta + 2 < end && uint8(code[end - 2 - meta]) & 0xe0 == 0xa0) end -= meta + 2;
        }
        for (uint256 i = 0; i < end; i++) {
            uint8 c = uint8(code[i]);
            if (c == op) n++;
            if (c >= 0x60 && c <= 0x7f) i += c - 0x5f;
        }
    }
}
