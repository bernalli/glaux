// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// SLH budget: this file runs no real SLH verification by itself and none in its setUp. Each test file declares its
// own maximum per test.
//
// Starting state. MIGRA is not a served operation on the tree under test, so the state after MIGRA is written by the
// one helper `installPostMigra` with vm.store: STATE_SLOT = withCommitment(ANCHORED, c) | MODE_PQ | nonce and
// PQ_ROOT_SLOT = the root of the birth opening (spec §5.4, §5.5, §7.8 migra with k = 0 and module 0). Every value
// comes from the spec formulas applied to the birth opening of a pinned signed vector; the coherence test of
// PqSpendOrder.t.sol compares it with the slots that the vector itself declares after its MIGRA step. Every other
// state written by a test (LOCK, UPGRADED, ANCHORED off, other root, nonce) is declared `synthetic` in the test name.

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {PqbKit, PqbJson, PqbWire, Json, PqOpen, CallList, HashOpen, Delivery, PqbWorld} from "../pq/PqbKit.sol";
import {GlauxRef} from "../lib/GlauxEncoder.sol";

/// @notice A stand-in for the checks contract: answers or reverts with what the test writes in its storage.
/// @dev Slot 0 the mode (1 answer, 2 revert with the bytes, 3 empty revert, 4 Error(string), 5 Panic), slot 1 a
/// word, slot 2 a length: the answer or the revert data are the first `length` bytes of the word followed by zeros.
contract PqSpendFakeChecks {
    fallback(bytes calldata) external returns (bytes memory out) {
        uint256 mode;
        bytes32 word;
        uint256 len;
        assembly ("memory-safe") {
            mode := sload(0)
            word := sload(1)
            len := sload(2)
        }
        if (mode == 3) {
            assembly ("memory-safe") {
                revert(0, 0)
            }
        }
        if (mode == 4) revert("faithless checks");
        if (mode == 5) assert(false);
        if (mode == 6) {
            assembly ("memory-safe") {
                invalid()
            }
        }
        out = new bytes(len);
        for (uint256 i = 0; i < len && i < 32; i++) {
            out[i] = word[i];
        }
        if (mode == 2) {
            assembly ("memory-safe") {
                revert(add(out, 32), mload(out))
            }
        }
    }
}

/// @notice A verifier stand-in that consumes all gas of its subframe (INVALID opcode, equivalent to OOG).
contract PqSpendOogVerifier {
    fallback() external {
        assembly ("memory-safe") {
            invalid()
        }
    }
}

/// @notice The real checks code behind a guard that looks at the account when it is called: if the state word or
/// the root differ from the values the test wrote in slots 0 and 1, it answers 31 bytes (a malformed answer).
/// @dev Runs the real code with DELEGATECALL, so CALLER stays the account and the digests stay those of the account.
contract PqSpendSentinelChecks {
    address private immutable REAL;

    constructor(address real) {
        REAL = real;
    }

    fallback(bytes calldata data) external returns (bytes memory) {
        uint256 expectedState;
        bytes32 expectedRoot;
        assembly ("memory-safe") {
            expectedState := sload(0)
            expectedRoot := sload(1)
        }
        (bool ok1, bytes memory s) = msg.sender.staticcall(abi.encodeWithSelector(bytes4(0xc19d93fb)));
        (bool ok2, bytes memory r) = msg.sender.staticcall(abi.encodeWithSelector(bytes4(0x229de4cf)));
        if (
            !ok1 || !ok2 || s.length != 32 || r.length != 32 || abi.decode(s, (uint256)) != expectedState
                || abi.decode(r, (bytes32)) != expectedRoot
        ) {
            return new bytes(31);
        }
        (bool ok, bytes memory ret) = REAL.delegatecall(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
        return ret;
    }
}

/// @notice A call target that records each entry: first data byte, data length, value, gas at entry, and the state
/// word that the account reports through its view while the call runs.
contract PqSpendRecorder {
    uint256 public entries;
    mapping(uint256 => uint256) public head;
    mapping(uint256 => uint256) public stateSeen;

    fallback() external payable {
        uint256 g = gasleft();
        (bool ok, bytes memory w) = msg.sender.staticcall(abi.encodeWithSelector(bytes4(0xc19d93fb)));
        uint256 st = ok && w.length == 32 ? abi.decode(w, (uint256)) : type(uint256).max;
        uint256 i = entries;
        uint256 first = msg.data.length == 0 ? 0 : uint8(msg.data[0]);
        head[i] = first | (msg.data.length << 8) | (uint256(uint64(msg.value)) << 32) | (g << 96);
        stateSeen[i] = st;
        entries = i + 1;
    }
}

/// @notice Runs a DELEGATECALL to `cold` with the given calldata in its own storage, as a foreign account would.
contract PqSpendColdDelegator {
    function run(address cold, bytes calldata data) external returns (bool ok, bytes memory ret) {
        (ok, ret) = cold.delegatecall(data);
    }
}

/// @notice Shared fixture of the PQ spend tests: signed vectors, the state after MIGRA, and the assertions of
/// spec §7.8 pqSpend.
abstract contract PqSpendBase is PqbKit {
    using PqbJson for Json;

    // ------------------------------------------------------------------------------------------------ vectors

    /// @dev n = 3, fingerprints at the four positions, pair (0, 1); the same account in every vector of the family.
    string internal constant V5_CALLS0 = "vs-5-chain31337-calls0-det";
    string internal constant V5_CALLS1 = "vs-5-chain31337-calls1-det";
    string internal constant V5_CALLS2 = "vs-5-chain31337-calls2-det";
    string internal constant V5_CALLS255 = "vs-5-chain31337-calls255-det";
    string internal constant V5_OTHER_CHAIN_CALLS1 = "vs-5-chain31338-calls1-det";
    /// @dev n = 3, fingerprints at positions 0 and 1 only, pair (0, 1).
    string internal constant V1_M2 = "vs-1-n3-m3-p01-spend-det";
    string internal constant V2_M2_REPEAT_A = "vs-2-n3-m3-p01-spend-0-repeat-a-det";
    string internal constant V2_M2_REPEAT_B = "vs-2-n3-m3-p01-spend-0-repeat-b-det";
    string internal constant V2_M2_REVERSE = "vs-2-n3-m3-p01-spend-0-reverse-det";
    /// @dev Declared pre-state at nonce 2^40 - 2: step 0 spends at 2^40 - 2, step 1 is signed at 2^40 - 1.
    string internal constant V13_NONCE = "vs-13-nonce-det";

    /// @dev The PQ spend is step 2 of the vectors that start with birth and MIGRA.
    uint256 internal constant SPEND_STEP = 2;

    // --------------------------------------------------------------------------------------- spec constants

    /// @dev Spec §5.6, port 3: checkPqSpend(uint256,bytes32,bytes32,bytes).
    bytes4 internal constant SEL_CHECK_PQ_SPEND = 0xf54f2be0;
    /// @dev Spec §5.6 port 3: the Calls start at byte 15,919 = 4 + 5 + 132 + 15,778.
    uint256 internal constant CALLS_AT = 15_919;
    uint256 internal constant LEG_A = 9 + 132;
    uint256 internal constant LEG_B = 9 + 132 + 7889;
    uint256 internal constant NONCE_MAX = 2 ** 40 - 1;
    /// @dev The call target named by every Calls element of the vectors used here.
    address internal constant TARGET = address(0x3f5);
    /// @dev Where a real copy of the checks code lives while a guard stands at the checks address.
    address internal constant REAL_CHECKS = address(uint160(0xA0F7));
    /// @dev PUSH1 1; CALLDATACOPY; KECCAK256; SSTORE; STOP: raw code (outside the optimizer) that writes 1 at the
    /// slot keccak256(calldata) of the storage it runs on. Positive control of the write counts.
    bytes internal constant SCRIBBLE_CODE = hex"6001365f5f37365f205500";
    /// @dev The MIGRA step of the vectors that start with birth and MIGRA.
    uint256 internal constant MIGRA_STEP = 1;

    /// @dev One PQ spend case on the installed world.
    struct Case {
        bytes wire;
        uint256 st;
        bytes32 root;
        bytes32 c;
        uint256 nonce;
        uint256 validUntil;
        bytes32 callsHash;
        uint256 callCount;
    }

    // ------------------------------------------------------------------------------------- vector reading

    function bytesAt(Json memory j, string memory route) internal pure returns (bytes memory out) {
        bool ok;
        (ok, out) = j.hexOf(j.path(j.root(), route));
        require(ok, string.concat("vector: no hex bytes at ", route));
    }

    function uintAt(Json memory j, string memory route) internal pure returns (uint256 v) {
        bool ok;
        (ok, v) = j.uintOf(j.path(j.root(), route));
        require(ok, string.concat("vector: no integer at ", route));
    }

    function addressAt(Json memory j, string memory route) internal pure returns (address) {
        bytes memory b = bytesAt(j, route);
        require(b.length == 20, string.concat("vector: not an address at ", route));
        return address(bytes20(b));
    }

    function stepWire(Json memory j, uint256 i) internal pure returns (bytes memory) {
        return bytesAt(j, string.concat("steps[", vm.toString(i), "].calldata"));
    }

    /// @notice The birth opening of the vector: the declared pre-state opening, or the HashOpening at the head of
    /// the BirthSegment of step 0 (spec §5.6 SEL_INIT, §5.8).
    function birthOpening(Json memory j) internal pure returns (HashOpen memory h) {
        bool ok;
        if (j.get(j.root(), "pre") != 0) {
            (ok, h) = PqbWire.hashOpening(bytesAt(j, "pre.opening"), 0);
        } else {
            bytes memory birth = stepWire(j, 0);
            require(bytes4(birth) == SEL_INIT, "vector: step 0 is not a birth");
            (ok, h) = PqbWire.hashOpening(birth, 4);
        }
        require(ok, "vector: malformed birth opening");
    }

    // ----------------------------------------------------------------------------------- the starting state

    /// @notice The state word after MIGRA with no certificate at its head, at nonce `nonce`.
    /// @dev initialize writes withCommitment(ANCHORED, c) (spec §5.4, r.1558): ANCHORED, ROTATED and the high 192 bits
    /// of c, nonce and updateNonce 0. MIGRA writes STATE_SLOT = st | MODE_PQ (spec §7.8, migra pseudocode) and keeps
    /// the anchor without certificates (spec §5.5). The nonce field is bits [0, 40) (spec §5.4, r.1528).
    function postMigraWord(bytes32 c, uint256 nonce) internal pure returns (uint256) {
        require(nonce <= NONCE_MAX, "postMigraWord: nonce beyond 40 bits");
        return withCommitment(ANCHORED, c) | MODE_PQ | nonce;
    }

    /// @notice The one helper of these files that builds the state after MIGRA for the vector `id`: chain, clock,
    /// sender and balance of the declared world; the clone created through Nick from the birth commitment; then
    /// STATE_SLOT = postMigraWord(c, nonce) and PQ_ROOT_SLOT = the birth root, written with vm.store. MODULE_SLOT and
    /// MODULE_HASH_SLOT stay zero, as after MIGRA with module 0 (spec §7.8). Returns the PQ spend of step `step`.
    /// @dev The kit's installWorld is not used: it etches the echo module of the vectors at 0xA005, which is the
    /// checks address of this tree.
    function installPostMigra(string memory id, uint256 step, uint256 nonce) internal returns (Case memory k) {
        Json memory j = load(id);
        HashOpen memory h = birthOpening(j);
        installAccount(j, h.c);
        k.c = h.c;
        k.root = h.pqRoot;
        k.nonce = nonce;
        k.st = postMigraWord(h.c, nonce);
        vm.store(acct, bytes32(STATE_SLOT), bytes32(k.st));
        vm.store(acct, bytes32(PQ_ROOT_SLOT), k.root);
        k.wire = stepWire(j, step);
        decodeCase(k);
    }

    /// @notice The declared world and the clone at the address that the vector names, with no state written.
    function installAccount(Json memory j, bytes32 c) internal {
        require(acct == address(0), "installAccount: an account is already installed");
        uint256 chainId = uintAt(j, "chainId");
        uint256 timestamp = uintAt(j, "world.timestamp");
        uint256 balance = uintAt(j, "world.balance");
        address account = addressAt(j, "world.account");
        address sender = addressAt(j, "world.sender");
        vm.chainId(chainId);
        vm.warp(timestamp);
        address created = createClone(c);
        assertEq(created, account, "world: the birth commitment gives another address");
        assertEq(sender.code.length, 0, "world: the sender has code");
        vm.deal(created, balance);
        world = PqbWorld(chainId, created, balance, timestamp, sender, address(0), "");
        acct = created;
        vm.label(acct, "account");
    }

    /// @notice Fills validUntil, callsHash and the number of calls from the wire, with the kit's reader of the
    /// closed grammar (spec §5.6). The wire must open the installed anchor.
    function decodeCase(Case memory k) internal pure {
        (bool ok, uint256 validUntil, PqOpen memory o, CallList memory calls) = PqbWire.pqSpend(k.wire);
        require(ok, "case: the vector wire is not a well-formed PQ spend");
        require(bytes4(k.wire) == SEL_PQ_SPEND, "case: not a PQ spend");
        require(o.pqRoot == k.root, "case: the wire does not open the installed root");
        k.validUntil = validUntil;
        k.callsHash = calls.callsHash;
        k.callCount = calls.to.length;
    }

    /// @notice d_PQSPEND of spec §5.7 on the current chain for case `k` at its nonce.
    function digestOf(Case memory k) internal view returns (bytes32) {
        return pqSpendDigest(k.root, block.chainid, k.nonce, k.validUntil, k.callsHash);
    }

    function writeState(uint256 st) internal {
        vm.store(acct, bytes32(STATE_SLOT), bytes32(st));
    }

    function writeRoot(bytes32 root) internal {
        vm.store(acct, bytes32(PQ_ROOT_SLOT), root);
    }

    // --------------------------------------------------------------------------------------------- wires

    /// @notice The wire with the bytes from `at` on replaced by `tail`.
    function withTail(bytes memory wire, uint256 at, bytes memory tail) internal pure returns (bytes memory) {
        return bytes.concat(slice(wire, 0, at), tail);
    }

    /// @notice The wire with a canonical PqOpening (epoch, ids) in place of its own.
    function withOpening(bytes memory wire, uint32 epoch, bytes32[4] memory ids) internal pure returns (bytes memory) {
        return splice(wire, 9, abi.encodePacked(epoch, ids));
    }

    function openingIds(bytes memory wire) internal pure returns (uint32 epoch, bytes32[4] memory ids) {
        bool ok;
        (ok, epoch, ids) = PqbWire.pqVector(wire, 9);
        require(ok, "openingIds: malformed opening");
    }

    function grammatical(bytes memory wire) internal pure returns (bool ok) {
        (ok,,,) = PqbWire.pqSpend(wire);
    }

    // ---------------------------------------------------------------------------------------- assertions

    /// @notice Delivers `k.wire` and requires the full success of spec §7.8 pqSpend: state st + 1 with LOCK off,
    /// anchor and the other three slots unchanged, writes only to STATE_SLOT, one Executed(d) with the local d.
    function spendAccepted(Case memory k, string memory label) internal returns (Delivery memory r) {
        bytes32[5] memory before = fiveSlots(acct);
        r = deliver(k.wire, 0);
        acceptedAfter(k, r, before, label);
    }

    function acceptedAfter(Case memory k, Delivery memory r, bytes32[5] memory before, string memory label)
        internal
        view
    {
        if (!r.ok) {
            assertEq(r.ret, bytes(""), string.concat(label, ": PQ spend rejected, success expected; revert data"));
        }
        assertTrue(r.ok, string.concat(label, ": PQ spend rejected with empty data, success expected"));
        assertEq(stateWord(), k.st + 1, string.concat(label, ": state after = st + 1 (nonce once, LOCK off)"));
        assertEq(stateWord() & LOCK, 0, string.concat(label, ": LOCK off after the spend"));
        assertEq(vm.load(acct, bytes32(PQ_ROOT_SLOT)), before[1], string.concat(label, ": PQ_ROOT_SLOT"));
        assertEq(vm.load(acct, bytes32(MODULE_SLOT)), before[2], string.concat(label, ": MODULE_SLOT"));
        assertEq(vm.load(acct, bytes32(MODULE_HASH_SLOT)), before[3], string.concat(label, ": MODULE_HASH_SLOT"));
        assertEq(vm.load(acct, bytes32(PUBLISHED_SLOT)), before[4], string.concat(label, ": PUBLISHED_SLOT"));
        assertTrue(r.writes.length != 0, string.concat(label, ": no write to STATE_SLOT"));
        assertWritesWithin(r, W_STATE, label);
        assertExecuted(r, digestOf(k), label);
    }

    /// @notice Exactly one log from the account: the anonymous Executed(d), topic d, no data (spec §7.10).
    function assertExecuted(Delivery memory r, bytes32 d, string memory label) internal view {
        uint256 n;
        for (uint256 i = 0; i < r.logs.length; i++) {
            if (r.logs[i].emitter != acct) continue;
            n++;
            assertEq(r.logs[i].topics.length, 1, string.concat(label, ": Executed is LOG1"));
            assertEq(r.logs[i].topics[0], d, string.concat(label, ": Executed(d) with the PQ spend digest"));
            assertEq(r.logs[i].data.length, 0, string.concat(label, ": Executed has no data"));
        }
        assertEq(n, 1, string.concat(label, ": one log from the account"));
    }

    /// @notice `wire` is rejected with exactly `err`, the five slots and the balances unchanged (kit `rejects`).
    function spendRejected(bytes memory wire, bytes memory err, string memory label)
        internal
        returns (Delivery memory r)
    {
        r = rejects(wire, 0, err, label);
    }

    function expectNoChecksOrVerifier() internal {
        vm.expectCall(CHECKS_ADDR, bytes(""), uint64(0));
        vm.expectCall(SLH_VERIFIER_ADDR, bytes(""), uint64(0));
    }

    /// @notice For guards in the account that must stop before reaching either auxiliary runtime.
    function expectNoChecksNoVerifier() internal {
        expectNoChecksOrVerifier();
        vm.expectCall(COLD_ADDR, bytes(""), uint64(0));
    }

    /// @notice Counts STATICCALL entries, including those from deliveries that reverted.
    function assertStaticCalls(Vm.AccountAccess[] memory trace, address target, uint256 expected) internal pure {
        uint256 count;
        for (uint256 i = 0; i < trace.length; i++) {
            if (trace[i].kind == VmSafe.AccountAccessKind.StaticCall && trace[i].account == target) count++;
        }
        assertEq(count, expected, "STATICCALL count");
    }

    // --------------------------------------------------------------------------------- checks stand-ins

    function installFakeChecks(uint256 mode, bytes32 word, uint256 len) internal {
        vm.etch(CHECKS_ADDR, address(new PqSpendFakeChecks()).code);
        vm.store(CHECKS_ADDR, bytes32(uint256(0)), bytes32(mode));
        vm.store(CHECKS_ADDR, bytes32(uint256(1)), word);
        vm.store(CHECKS_ADDR, bytes32(uint256(2)), bytes32(len));
    }

    /// @notice The canonical request of spec §5.6 port 3: selector ‖ abi.encode(st, root, 0, calldata from byte 4).
    function checksRequest(Case memory k) internal pure returns (bytes memory) {
        bytes memory body = slice(k.wire, 4, k.wire.length);
        return abi.encodePacked(SEL_CHECK_PQ_SPEND, k.st, k.root, bytes32(0), uint256(0x80), body.length, body);
    }

    // -------------------------------------------------------------------------------------------- gas

    /// @notice The least gas limit of the outer call with which `wire` succeeds, by bisection in (lo, hi]: the
    /// delivery at `hi` must succeed and the one at `lo` must fail. Each probe runs on the same snapshot.
    function minimalGas(bytes memory wire, uint256 lo, uint256 hi, string memory label) internal returns (uint256) {
        uint256 snap = vm.snapshotState();
        Delivery memory r = deliverGas(wire, 0, hi);
        if (!r.ok) {
            assertEq(r.ret, bytes(""), string.concat(label, ": rejected at the upper gas bound; revert data"));
        }
        assertTrue(r.ok, string.concat(label, ": rejected at the upper gas bound with empty data"));
        vm.revertToState(snap);
        r = deliverGas(wire, 0, lo);
        assertFalse(r.ok, string.concat(label, ": accepted at the lower gas bound"));
        vm.revertToState(snap);
        while (hi - lo > 1) {
            uint256 mid = (lo + hi) / 2;
            r = deliverGas(wire, 0, mid);
            vm.revertToState(snap);
            if (r.ok) hi = mid;
            else lo = mid;
        }
        return hi;
    }

    // ----------------------------------------------------------------------------------- recorder reads

    function recorded(uint256 i)
        internal
        view
        returns (uint256 first, uint256 length, uint256 value, uint256 gasAtEntry, uint256 stateSeen)
    {
        uint256 h = PqSpendRecorder(payable(TARGET)).head(i);
        first = h & 0xff;
        length = (h >> 8) & 0xffffff;
        value = (h >> 32) & type(uint64).max;
        gasAtEntry = h >> 96;
        stateSeen = PqSpendRecorder(payable(TARGET)).stateSeen(i);
    }

    function placeRecorder() internal {
        vm.etch(TARGET, address(new PqSpendRecorder()).code);
    }
}
