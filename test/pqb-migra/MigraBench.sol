// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// SLH budget (maximum real SLH verifications): this file runs none by itself and none in a setUp of its own. Each
// test file that inherits it declares its own maximum per test and per setUp.

import {Vm} from "forge-std/Vm.sol";
import {
    PqbKit,
    PqbJson,
    Json,
    PqbWorld,
    PqbWire,
    Cert,
    PqOpen,
    HashOpen,
    Delivery,
    PqbRevertingVerifier,
    PqbWordVerifier,
    PqbSizedVerifier
} from "../pq/PqbKit.sol";

/// @notice Counting stand-in placed at the address of the cold runtime. It is reached by DELEGATECALL from the
/// implementation, so it runs in the frame of the account: it marks the exact calldata it received on a marker
/// contract, then runs the real cold runtime (a copy at another address) in the same frame and returns or reverts
/// with its bytes unchanged.
contract MigraColdDouble {
    address private immutable REAL;
    address private immutable MARK;

    constructor(address real, address mark) {
        REAL = real;
        MARK = mark;
    }

    fallback(bytes calldata input) external payable returns (bytes memory) {
        (bool marked,) = MARK.staticcall(input);
        require(marked, "cold double: marker");
        (bool ok, bytes memory ret) = REAL.delegatecall(input);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
        return ret;
    }
}

/// @notice Stand-in placed at the address of the checks contract (spec §11 ES-20). It is reached by STATICCALL, so
/// the caller is the account; it runs the real checks runtime (a copy at another address) by DELEGATECALL, which
/// keeps the caller and the static context. Every entry first calls a marker contract with the exact request; the
/// marker (raw bytecode, outside the optimizer) reads the slot named by the keccak256 of its calldata, so the
/// storage reads of the marker count the entries and name each request. For the MIGRA port the test can choose,
/// before the delivery and without any write in the static frame, how the answer is altered.
/// @dev Storage, written by the test: slot 0 mode (0 faithful; 1 xor the word at slot 1 with slot 2; 2 set the word
/// at slot 1 to slot 2; 3 answer the bytes stored from slot 16, slot 3 bytes long; 4 revert with those bytes).
contract MigraChecksDouble {
    address private immutable REAL;
    address private immutable MARK;
    bytes4 private constant PORT_MIGRA = 0xe1d5d0b5;

    constructor(address real, address mark) {
        REAL = real;
        MARK = mark;
    }

    fallback(bytes calldata input) external payable returns (bytes memory out) {
        (bool marked,) = MARK.staticcall(input);
        require(marked, "checks double: marker");
        uint256 mode;
        assembly ("memory-safe") {
            mode := sload(0)
        }
        bool migra = input.length >= 4 && bytes4(input[:4]) == PORT_MIGRA;
        if (migra && (mode == 3 || mode == 4)) {
            out = _stored();
            if (mode == 4) {
                assembly ("memory-safe") {
                    revert(add(out, 32), mload(out))
                }
            }
            return out;
        }
        bool ok;
        (ok, out) = REAL.delegatecall(input);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(out, 32), mload(out))
            }
        }
        if (!migra || mode == 0 || out.length != 800) return out;
        uint256 index;
        uint256 operand;
        assembly ("memory-safe") {
            index := sload(1)
            operand := sload(2)
        }
        require(index < 25, "checks double: word index");
        uint256 w;
        assembly ("memory-safe") {
            w := mload(add(add(out, 32), mul(index, 32)))
        }
        w = mode == 1 ? w ^ operand : operand;
        assembly ("memory-safe") {
            mstore(add(add(out, 32), mul(index, 32)), w)
        }
    }

    function _stored() private view returns (bytes memory out) {
        uint256 length;
        assembly ("memory-safe") {
            length := sload(3)
        }
        out = new bytes(length);
        for (uint256 i = 0; i * 32 < length; i++) {
            uint256 w;
            assembly ("memory-safe") {
                w := sload(add(16, i))
                mstore(add(add(out, 32), mul(i, 32)), w)
            }
        }
        assembly ("memory-safe") {
            mstore(add(add(out, 32), length), 0)
        }
    }
}

/// @notice Stand-in placed at the verifier address for the positive controls of the curve-backend detectors. On every
/// call it calls ecrecover (0x01), the address 0x100 and the software P-256 verifier, then answers with the real
/// verifier (a copy at another address), unchanged. Reached from the checks contract, it puts those three calls on
/// the MIGRA path, one per SLH verification.
contract MigraCurveProbeVerifier {
    address private immutable REAL;
    address private immutable P256_SOFT;

    constructor(address real, address p256Soft) {
        REAL = real;
        P256_SOFT = p256Soft;
    }

    fallback(bytes calldata input) external payable returns (bytes memory) {
        (bool a,) = address(0x01).staticcall(new bytes(128));
        (bool b,) = address(0x100).staticcall(new bytes(160));
        (bool c,) = P256_SOFT.staticcall(new bytes(160));
        require(a && b && c, "curve probe: a backend call failed");
        (bool ok, bytes memory ret) = REAL.staticcall(input);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
        return ret;
    }
}

/// @notice Stand-in placed at the address of the cold runtime for the positive control of the writes outside the
/// account: in the frame of the account it CALLs a writing contract with the exact calldata, then runs the real cold
/// runtime (a copy at another address) and returns or reverts with its bytes unchanged.
contract MigraColdScribbleDouble {
    address private immutable REAL;
    address private immutable SCRIBBLE;

    constructor(address real, address scribble) {
        REAL = real;
        SCRIBBLE = scribble;
    }

    fallback(bytes calldata input) external payable returns (bytes memory) {
        (bool wrote,) = SCRIBBLE.call(input);
        require(wrote, "cold scribble: write");
        (bool ok, bytes memory ret) = REAL.delegatecall(input);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
        return ret;
    }
}

/// @notice Bench of the MIGRA tests (spec §6.4, §7.8, §5.6 SEL_MIGRA and port 2): reads the pinned vectors, installs
/// their world without the echo module, parses the MIGRA wire, and states what the specification expects.
/// @dev The worlds of the vectors place the echo module at 0xA005, which in this tree is the address of the checks
/// contract; the module named by some vectors (0xA006) is the address of the cold runtime. The installer of the kit
/// would overwrite the checks contract with the echo, so this bench installs the world itself: chain, clock, the
/// clone created through Nick from the birth commitment, the declared balance. No MIGRA test needs the echo.
abstract contract MigraBench is PqbKit {
    using PqbJson for Json;

    // -------------------------------------------------------------------------------------------- vectors

    /// @dev Account A: n = 3, fingerprints at positions 0 and 1, module 0, certificates without new fingerprints.
    string internal constant A_K0 = "vs-1-n3-m3-p01-migra-k0-det";
    string internal constant A_K1 = "vs-1-n3-m3-p01-migra-k1-det";
    string internal constant A_K2 = "vs-1-n3-m3-p01-migra-k2-det";
    string internal constant A_K3 = "vs-1-n3-m3-p01-migra-k3-det";
    string internal constant A_K4 = "vs-1-n3-m3-p01-migra-k4-det";
    /// @dev Account C: n = 3 with no fingerprint (m = 0), and its adoption of one fingerprint (m = 1).
    string internal constant C_ADOPT = "vs-8-adopt-n3-0-1-det";

    /// @dev Account B: n = 4, four fingerprints. vs-4-k<k>-q<q>-module<0|1>: k certificates, q new-fingerprint
    /// proofs in all, module 0 or a non-zero module with a non-zero code hash.
    function bVector(uint256 k, uint256 q, bool module) internal pure returns (string memory) {
        return string.concat("vs-4-k", vm.toString(k), "-q", vm.toString(q), "-module", module ? "1" : "0", "-det");
    }

    // ------------------------------------------------------------------------------------------- constants

    bytes4 internal constant PORT_MIGRA = 0xe1d5d0b5;
    address internal constant REAL_COLD = address(0xA0E2);
    address internal constant REAL_CHECKS = address(0xA0E3);
    address internal constant COLD_MARK = address(0xA0E1);
    address internal constant CHECKS_MARK = address(0xA0E4);
    /// @dev Where the real verifier lives while the curve probe stands at the verifier address.
    address internal constant PROBE_REAL = address(0xA0E5);
    /// @dev Where the writing contract of the positive control of foreign writes lives.
    address internal constant SCRIBBLE = address(0xA0E6);
    address internal constant PRECOMPILE_P256 = address(0x100);
    address internal constant PRECOMPILE_ECRECOVER = address(0x01);
    /// @dev CALLDATACOPY; KECCAK256; SLOAD; POP; STOP: one storage read of keccak256(calldata) per entry.
    bytes internal constant MARKER_CODE = hex"365f5f37365f20545000";
    /// @dev PUSH1 1; CALLDATACOPY; KECCAK256; SSTORE; STOP: one storage write of 1 at keccak256(calldata) per entry.
    bytes internal constant SCRIBBLE_CODE = hex"6001365f5f37365f205500";
    bytes32 internal constant EMPTY_CODE_HASH = keccak256("");

    // ------------------------------------------------------------------------------------------- reading

    /// @notice The world and the literal calldata of every step of the pinned vector `id` (empty for a step that
    /// the kit builds, such as a curve step). The vector file is checked against the pinned manifest.
    function readVector(string memory id) internal view returns (PqbWorld memory w, bytes[] memory data) {
        return this.vectorExt(id);
    }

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

    // ------------------------------------------------------------------------------------------- world

    /// @notice Installs the world of a vector: chain, clock, the clone through Nick from the commitment of the
    /// birth opening (it must be the declared account) and the declared balance. No echo module.
    function boot(PqbWorld memory w, bytes memory birth) internal {
        require(acct == address(0), "boot: a world is already installed");
        require(bytes4(birth) == SEL_INIT, "boot: the first step is not a birth");
        vm.chainId(w.chainId);
        vm.warp(w.timestamp);
        (bool ok, HashOpen memory o) = PqbWire.hashOpening(birth, 4);
        require(ok, "boot: birth opening");
        address a = createClone(o.c);
        assertEq(a, w.account, "boot: the birth commitment does not give the declared account");
        vm.deal(a, w.balance);
        world = w;
        acct = a;
        vm.label(a, "account");
    }

    /// @notice Boots the world of `id` and delivers its birth (setup: the birth is not under test here).
    /// @return data The literal calldata of every step of the vector.
    function born(string memory id) internal returns (bytes[] memory data) {
        PqbWorld memory w;
        (w, data) = readVector(id);
        boot(w, data[0]);
        Delivery memory r = deliver(data[0], 0);
        if (!r.ok) {
            assertEq(r.ret, bytes(""), "setup: the birth of the vector was rejected; revert data");
            assertTrue(false, "setup: the birth of the vector was rejected");
        }
        assertTrue(stateWord() & ANCHORED != 0, "setup: the birth did not anchor the account");
    }

    /// @notice The MIGRA wire of a vector: its last step whose selector is SEL_MIGRA.
    function migraOf(bytes[] memory data) internal pure returns (bytes memory wire) {
        for (uint256 i = data.length; i > 0; i--) {
            if (data[i - 1].length >= 4 && bytes4(data[i - 1]) == SEL_MIGRA) return data[i - 1];
        }
        revert("vector: no MIGRA step");
    }

    // ------------------------------------------------------------------------------------- MIGRA wire (spec §5.6)

    /// @dev SEL_MIGRA: k(1) || (PqOpening || newKeyId x 4 || PqPair || NewKeyProofs) x k || PqOpening ||
    /// module(20) || moduleCodeHash(32) || PqPair.
    struct Migra {
        uint256 k;
        Cert[] certs;
        uint256 tailAt;
        PqOpen tail;
        uint256 moduleAt;
        address module;
        bytes32 codeHash;
        uint256 pairAt;
    }

    /// @notice Reads a well-formed MIGRA wire with the grammar of spec §5.6.
    function parseMigra(bytes memory wire) internal pure returns (Migra memory m) {
        require(bytes4(wire) == SEL_MIGRA, "parseMigra: selector");
        bool ok;
        uint256 end;
        (ok, m.certs, end) = PqbWire.certs(wire, true, false);
        require(ok, "parseMigra: certificates");
        m.k = m.certs.length;
        m.tailAt = end;
        (ok, m.tail) = PqbWire.pqOpening(wire, end);
        require(ok, "parseMigra: final opening");
        m.moduleAt = end + PQ_OPENING;
        m.module = address(uint160(uintIn(wire, m.moduleAt, 20)));
        m.codeHash = wordIn(wire, m.moduleAt + 20);
        m.pairAt = m.moduleAt + 52;
        require(PqbWire.pqPair(wire, m.pairAt) && wire.length == m.pairAt + PAIR, "parseMigra: final pair");
    }

    /// @notice Number of SLH verifications of a successful MIGRA (spec §6.2, §7.7, §7.8): two for the pair of each
    /// certificate, one for each new fingerprint of each certificate, two for the final pair.
    function verificationsOf(Migra memory m) internal pure returns (uint256 n) {
        for (uint256 i = 0; i < m.k; i++) {
            n += 2 + m.certs[i].proofs;
        }
        n += 2;
    }

    /// @notice The MIGRA digest of spec §5.7 for the account: wrap(MIGRA_TYPEHASH, root, module, moduleCodeHash).
    function migraDigestOf(bytes32 root, address module, bytes32 codeHash) internal view returns (bytes32) {
        return migraDigest(root, module, codeHash);
    }

    /// @notice Declares every SLH verification that spec §6.2, §7.7 and §7.8 give to a successful delivery of
    /// `wire` on the current state: each leg of each certificate pair on its PQCERT digest, each new-fingerprint
    /// proof on its PQCERTKEY digest, each leg of the final pair on the MIGRA digest of the in-scene root; once each,
    /// and no other call to the verifier.
    function expectAllVerifications(bytes memory wire) internal returns (uint256 total) {
        Migra memory m = parseMigra(wire);
        total = expectCertificates(wire, m.k);
        bytes32 root = m.k == 0 ? pqRootNow() : m.certs[m.k - 1].newRoot;
        bytes32 d = migraDigestOf(root, m.module, m.codeHash);
        expectLeg(wire, m.pairAt, d, 1);
        expectLeg(wire, m.pairAt + LEG, d, 1);
        total += 2;
        assertEq(total, verificationsOf(m), "bench: verification count");
        expectNextCount(total);
    }

    /// @notice A real verifier at PROBE_REAL, and at the verifier address the curve probe that calls 0x01, 0x100 and
    /// the software P-256 verifier before each verification.
    function installCurveProbe() internal {
        deployCodeTo("GlauxSlhVerifier.sol:GlauxSlhVerifier", PROBE_REAL);
        installVerifier(address(new MigraCurveProbeVerifier(PROBE_REAL, P256_SOFT_ADDR)));
    }

    function pqRootNow() internal view returns (bytes32) {
        return vm.load(acct, bytes32(PQ_ROOT_SLOT));
    }

    // ------------------------------------------------------------------------------------- expected effects

    /// @notice The five slots that spec §7.8 (migra) and §5.5 give after a successful MIGRA from `before`.
    function slotsAfter(Migra memory m, bytes32[5] memory before) internal pure returns (bytes32[5] memory s) {
        s[0] = bytes32(uint256(before[0]) | MODE_PQ);
        s[1] = m.k == 0 ? before[1] : m.certs[m.k - 1].newRoot;
        s[2] = m.module == address(0) ? bytes32(0) : bytes32(uint256(uint160(m.module)) | (uint256(1) << 160));
        s[3] = m.module == address(0) ? bytes32(0) : m.codeHash;
        s[4] = before[4];
    }

    /// @notice Checks a delivery of `wire` against spec §7.8 and §5.5 from the slots `before`: success; the five
    /// slots; writes only in STATE_SLOT, the two module slots and, when certificates came first, PQ_ROOT_SLOT;
    /// k PqChanged(pqEpoch + 1, newKeyIds) in certificate order, then Migrated(module, moduleCodeHash), all from
    /// the account and nothing else; the balances of the account and of the sender unchanged.
    function assertMigrated(
        bytes memory wire,
        bytes32[5] memory before,
        uint256 accountBalance,
        uint256 senderBalance,
        Delivery memory r,
        string memory label
    ) internal view {
        if (!r.ok) {
            assertEq(r.ret, bytes(""), string.concat(label, ": MIGRA rejected; revert data"));
            assertTrue(false, string.concat(label, ": MIGRA rejected with empty revert data"));
        }
        Migra memory m = parseMigra(wire);
        bytes32[5] memory expected = slotsAfter(m, before);
        assertFiveSlots(expected, label);
        assertTrue(uint256(expected[0]) & MODE_PQ != 0, string.concat(label, ": MODE_PQ"));
        uint256 allowed = W_STATE | W_MODULE | W_MODULE_HASH | (m.k != 0 ? W_ROOT : 0);
        uint256 written;
        for (uint256 i = 0; i < r.writes.length; i++) {
            uint256 bit = slotBit(r.writes[i]);
            assertTrue(bit & allowed != 0, string.concat(label, ": write outside the MIGRA whitelist"));
            written |= bit;
        }
        // Positive control of the recording on the same frame: every slot whose value changed shows a recorded write
        // (STATE_SLOT always, MODE_PQ goes on), so the whitelist above is not green on an empty recording.
        assertTrue(written & W_STATE != 0, string.concat(label, ": STATE_SLOT not written"));
        uint256[5] memory bits = [W_STATE, W_ROOT, W_MODULE, W_MODULE_HASH, W_PUBLISHED];
        for (uint256 i = 0; i < 5; i++) {
            if (expected[i] != before[i]) {
                assertTrue(written & bits[i] != 0, string.concat(label, ": a changed slot shows no recorded write"));
            }
        }
        assertEq(r.logs.length, m.k + 1, string.concat(label, ": number of events"));
        for (uint256 i = 0; i < r.logs.length; i++) {
            Vm.Log memory e = r.logs[i];
            assertEq(e.emitter, acct, string.concat(label, ": event emitter"));
            assertEq(e.topics.length, 1, string.concat(label, ": event topics"));
            if (i < m.k) {
                Cert memory c = m.certs[i];
                assertEq(e.topics[0], PQ_CHANGED_TOPIC, string.concat(label, ": PqChanged topic"));
                assertEq(e.data, abi.encode(uint32(c.epoch) + 1, c.newIds), string.concat(label, ": PqChanged data"));
            } else {
                assertEq(e.topics[0], MIGRATED_TOPIC, string.concat(label, ": Migrated topic"));
                assertEq(e.data, abi.encode(m.module, m.codeHash), string.concat(label, ": Migrated data"));
            }
        }
        assertEq(acct.balance, accountBalance, string.concat(label, ": account balance"));
        assertEq(world.sender.balance, senderBalance, string.concat(label, ": sender balance"));
    }

    /// @notice Delivers `wire` and checks the effects of a successful MIGRA (see assertMigrated) and every verification
    /// of expectAllVerifications, counted in the same window that counts zero for rejectsUnverified: each paired
    /// positive is also the positive control of that count, on the same account and path.
    function migrates(bytes memory wire, string memory label) internal returns (Delivery memory r) {
        bytes32[5] memory before = fiveSlots(acct);
        uint256 accountBalance = acct.balance;
        uint256 senderBalance = world.sender.balance;
        expectAllVerifications(wire);
        r = deliver(wire, 0);
        assertMigrated(wire, before, accountBalance, senderBalance, r, label);
    }

    // ------------------------------------------------------------------------------------- wire edits

    /// @notice The 132 bytes of a PqOpening (spec §5.6): pqEpoch(4) || keyId x 4.
    function openingBytes(uint32 epoch, bytes32[4] memory ids) internal pure returns (bytes memory) {
        return abi.encodePacked(epoch, ids[0], ids[1], ids[2], ids[3]);
    }

    /// @notice `wire` with the PqOpening at `at` replaced by (epoch, ids).
    function withOpening(bytes memory wire, uint256 at, uint32 epoch, bytes32[4] memory ids)
        internal
        pure
        returns (bytes memory)
    {
        return splice(wire, at, openingBytes(epoch, ids));
    }

    /// @notice `wire` with the 128 bytes of newKeyId x 4 at `at` replaced by `ids`.
    function withNewIds(bytes memory wire, uint256 at, bytes32[4] memory ids) internal pure returns (bytes memory) {
        return splice(wire, at, abi.encodePacked(ids[0], ids[1], ids[2], ids[3]));
    }

    /// @notice `wire` with module and moduleCodeHash replaced (the final pair is kept).
    function withModule(bytes memory wire, Migra memory m, address module, bytes32 codeHash)
        internal
        pure
        returns (bytes memory)
    {
        return splice(wire, m.moduleAt, abi.encodePacked(module, codeHash));
    }

    /// @notice `wire` with the 32-byte key of the leg at `legAt` replaced by `pk`.
    function withLegKey(bytes memory wire, uint256 legAt, bytes32 pk) internal pure returns (bytes memory) {
        return splice(wire, legAt + 1, abi.encodePacked(pk));
    }

    /// @notice `wire` with one bit of the signature of the leg at `legAt` flipped (a false signature, same format).
    function withFalseSignature(bytes memory wire, uint256 legAt) internal pure returns (bytes memory) {
        return flip(wire, legAt + 33 + 100, 0x01);
    }

    function concat3(bytes memory a, bytes memory b, bytes memory c) internal pure returns (bytes memory) {
        return bytes.concat(a, b, c);
    }

    // ------------------------------------------------------------------------------------- rejections

    /// @notice `wire` must be rejected with exactly `err` (five slots and balances unchanged), with no call to the
    /// verifier in the delivery.
    function rejectsUnverified(bytes memory wire, bytes memory err, string memory label) internal {
        expectNextCount(0);
        rejects(wire, 0, err, label);
    }

    function badState() internal pure returns (bytes memory) {
        return errorOf("BadState");
    }

    function badEncoding() internal pure returns (bytes memory) {
        return errorOf("BadEncoding");
    }

    function badConfig() internal pure returns (bytes memory) {
        return errorOf("BadConfig");
    }

    function badAuth() internal pure returns (bytes memory) {
        return errorOf("BadAuth");
    }

    function overflowError() internal pure returns (bytes memory) {
        return errorOf("Overflow");
    }

    /// @notice A verifier that reverts on every call (infrastructure failure).
    function installRevertingVerifier() internal {
        installVerifier(address(new PqbRevertingVerifier()));
    }

    // ---------------------------------------------------------------------------- outcome derived from bytes

    /// @notice The outcome that spec §5.6 and §6.2 give to the PqOpening read at `at` when the in-scene root is
    /// `root`: BadEncoding when the bytes are missing or not canonical, BadConfig when the opened root differs from
    /// the in-scene root or the in-scene root is zero, empty when the opening passes.
    function openingVerdict(bytes memory wire, uint256 at, bytes32 root) internal pure returns (bytes memory) {
        (bool ok, PqOpen memory o) = PqbWire.pqOpening(wire, at);
        if (!ok) return errorOf("BadEncoding");
        if (o.pqRoot != root || root == 0) return errorOf("BadConfig");
        return "";
    }

    // ------------------------------------------------------------------------------------- bridge doubles

    /// @notice Places the counting doubles at the addresses of the cold runtime and of the checks contract; the
    /// real runtimes move to REAL_COLD and REAL_CHECKS, unchanged. With mode 0 the doubles change no outcome.
    function installBridgeDoubles() internal {
        vm.etch(REAL_COLD, COLD_ADDR.code);
        vm.etch(REAL_CHECKS, CHECKS_ADDR.code);
        vm.etch(COLD_MARK, MARKER_CODE);
        vm.etch(CHECKS_MARK, MARKER_CODE);
        vm.etch(COLD_ADDR, address(new MigraColdDouble(REAL_COLD, COLD_MARK)).code);
        vm.etch(CHECKS_ADDR, address(new MigraChecksDouble(REAL_CHECKS, CHECKS_MARK)).code);
    }

    /// @notice Chooses how the checks double alters the answer of the MIGRA port (see MigraChecksDouble).
    function alterMigraAnswer(uint256 mode, uint256 index, uint256 operand) internal {
        vm.store(CHECKS_ADDR, bytes32(uint256(0)), bytes32(mode));
        vm.store(CHECKS_ADDR, bytes32(uint256(1)), bytes32(index));
        vm.store(CHECKS_ADDR, bytes32(uint256(2)), bytes32(operand));
    }

    /// @notice Stores `answer` in the checks double; mode 3 returns it, mode 4 reverts with it.
    function storeMigraAnswer(uint256 mode, bytes memory answer) internal {
        vm.store(CHECKS_ADDR, bytes32(uint256(0)), bytes32(mode));
        vm.store(CHECKS_ADDR, bytes32(uint256(3)), bytes32(answer.length));
        for (uint256 i = 0; i * 32 < answer.length; i++) {
            bytes32 w;
            assembly ("memory-safe") {
                w := mload(add(add(answer, 32), mul(i, 32)))
            }
            if (answer.length < (i + 1) * 32) w &= bytes32(~(type(uint256).max >> (8 * (answer.length - i * 32))));
            vm.store(CHECKS_ADDR, bytes32(16 + i), w);
        }
    }

    /// @notice The request that spec §5.6 gives to port 2 for `wire`: selector || abi.encode(0, root, 0, body),
    /// with body the calldata of the account from byte 4.
    function migraRequest(bytes memory wire, bytes32 root) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(PORT_MIGRA, uint256(0), root, bytes32(0), slice(wire, 4, wire.length));
    }

    /// @notice The 800-byte answer that spec §5.6 port 2 gives to a valid MIGRA: 0; rootFinal; module;
    /// moduleCodeHash; k; four records (pqEpoch, keyIds[4]), the first k in certificate order, the others zero.
    function migraAnswer(Migra memory m, bytes32 rootBefore) internal pure returns (bytes memory out) {
        bytes32 rootFinal = m.k == 0 ? rootBefore : m.certs[m.k - 1].newRoot;
        out = abi.encode(uint256(0), rootFinal, uint256(uint160(m.module)), m.codeHash, m.k);
        for (uint256 i = 0; i < 4; i++) {
            if (i < m.k) {
                Cert memory c = m.certs[i];
                out = bytes.concat(out, abi.encode(uint256(c.epoch) + 1, c.newIds));
            } else {
                out = bytes.concat(out, new bytes(160));
            }
        }
    }

    /// @notice How many times each double was entered in the last recording window, and whether the cold double
    /// received exactly `wire` and the checks double exactly `request`.
    struct BridgeSeen {
        uint256 coldEntries;
        bool coldGotWire;
        uint256 checksEntries;
        bool checksGotRequest;
    }

    /// @notice Delivers `wire` (value 0) from the declared sender inside one storage-access recording; returns the
    /// delivery and the storage reads and writes of each watched address in that window. No state-diff recording.
    function deliverWatching(bytes memory wire, address[] memory watched)
        internal
        returns (Delivery memory r, bytes32[][] memory reads, bytes32[][] memory writes)
    {
        address to = acct;
        vm.record();
        vm.recordLogs();
        vm.prank(world.sender, world.sender);
        (r.ok, r.ret) = to.call(wire);
        r.logs = vm.getRecordedLogs();
        (r.reads, r.writes) = vm.accesses(to);
        reads = new bytes32[][](watched.length);
        writes = new bytes32[][](watched.length);
        for (uint256 i = 0; i < watched.length; i++) {
            (reads[i], writes[i]) = vm.accesses(watched[i]);
        }
        vm.stopRecord();
    }

    /// @notice Delivers `wire` with the two bridge doubles watched: how many times each was entered (reads of its
    /// marker), and whether the cold double received exactly `wire` and the checks double exactly `request`.
    function deliverBridged(bytes memory wire, bytes memory request)
        internal
        returns (Delivery memory r, BridgeSeen memory s)
    {
        address[] memory watched = new address[](2);
        (watched[0], watched[1]) = (COLD_MARK, CHECKS_MARK);
        bytes32[][] memory reads;
        (r, reads,) = deliverWatching(wire, watched);
        bytes32 wireKey = keccak256(wire);
        bytes32 requestKey = keccak256(request);
        s.coldEntries = reads[0].length;
        for (uint256 i = 0; i < reads[0].length; i++) {
            if (reads[0][i] == wireKey) s.coldGotWire = true;
        }
        s.checksEntries = reads[1].length;
        for (uint256 i = 0; i < reads[1].length; i++) {
            if (reads[1][i] == requestKey) s.checksGotRequest = true;
        }
    }

    /// @notice Delivers `wire` with the bridge doubles in place and checks a successful MIGRA with the bridge seen
    /// once and once: one entry of the cold runtime with the calldata unchanged, one request to port 2, canonical.
    /// It is the positive control, on the same frames and with the same method, of every zero entry count.
    function migratesBridged(bytes memory wire, bytes memory request, string memory label)
        internal
        returns (Delivery memory r, BridgeSeen memory s)
    {
        bytes32[5] memory before = fiveSlots(acct);
        uint256 accountBalance = acct.balance;
        uint256 senderBalance = world.sender.balance;
        (r, s) = deliverBridged(wire, request);
        assertMigrated(wire, before, accountBalance, senderBalance, r, label);
        assertEq(s.coldEntries, 1, string.concat(label, ": the cold runtime is reached once"));
        assertTrue(
            s.coldGotWire, string.concat(label, ": the cold runtime receives the calldata of the frame unchanged")
        );
        assertEq(s.checksEntries, 1, string.concat(label, ": port 2 is called once"));
        assertTrue(s.checksGotRequest, string.concat(label, ": port 2 receives the canonical request"));
    }
}
