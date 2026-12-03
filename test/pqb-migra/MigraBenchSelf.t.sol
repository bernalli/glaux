// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// SLH budget: none (no delivery, no verification); none in setUp.
// Self-test of the bench, green on any tree: the effects that the bench derives from the specification for a
// successful MIGRA (slots, events, the answer of port 2, the verification count) agree with what the pinned
// vectors declare for the same step. The tests of MIGRA never take an expected value from the vectors; this file
// only shows that the two independent readings of the specification agree on the corpus.

import {
    MigraBench,
    MigraColdDouble,
    MigraChecksDouble,
    MigraCurveProbeVerifier,
    MigraColdScribbleDouble
} from "./MigraBench.sol";
import {PqbJson, Json, Cert, PqbWorld, PqbWordVerifier} from "../pq/PqbKit.sol";

contract MigraBenchSelfTest is MigraBench {
    using PqbJson for Json;

    struct Declared {
        bytes32[5] before;
        bytes32[5] afterwards;
        bytes[] data;
        bytes32[] topic;
        address[] emitter;
        uint256 slh;
    }

    /// @dev The slots before and after step `i` and the events of step `i`, as the vector declares them.
    function declaredExt(string calldata id, uint256 i) external view returns (Declared memory d) {
        Json memory j = load(id);
        uint256 v = j.root();
        uint256[] memory steps = j.items(j.get(v, "steps"));
        d.before = _slotsIn(j, j.path(steps[i - 1], "expected.slots"));
        d.afterwards = _slotsIn(j, j.path(steps[i], "expected.slots"));
        uint256[] memory events = j.items(j.path(steps[i], "expected.events"));
        d.data = new bytes[](events.length);
        d.topic = new bytes32[](events.length);
        d.emitter = new address[](events.length);
        for (uint256 e = 0; e < events.length; e++) {
            d.data[e] = _bytesIn(j, j.get(events[e], "data"), "event.data");
            d.topic[e] = _wordIn(j, j.path(events[e], "topics[0]"), "event.topic");
            d.emitter[e] = _addressIn(j, j.get(events[e], "address"), "event.address");
        }
        d.slh = _uintIn(j, j.get(v, "slhVerifications"), 64, "slhVerifications");
    }

    function _agree(string memory id) private view {
        (PqbWorld memory w, bytes[] memory data) = readVector(id);
        uint256 i = data.length - 1;
        while (bytes4(data[i]) != SEL_MIGRA) i--;
        Migra memory m = parseMigra(data[i]);
        Declared memory d = this.declaredExt(id, i);
        bytes32[5] memory mine = slotsAfter(m, d.before);
        for (uint256 s = 0; s < 5; s++) {
            assertEq(mine[s], d.afterwards[s], string.concat(id, ": slot ", vm.toString(s)));
        }
        assertEq(d.data.length, m.k + 1, string.concat(id, ": number of events"));
        for (uint256 e = 0; e < m.k; e++) {
            Cert memory c = m.certs[e];
            assertEq(d.topic[e], PQ_CHANGED_TOPIC, string.concat(id, ": PqChanged topic"));
            assertEq(d.data[e], abi.encode(uint32(c.epoch) + 1, c.newIds), string.concat(id, ": PqChanged data"));
        }
        for (uint256 e = 0; e <= m.k; e++) {
            assertEq(d.emitter[e], w.account, string.concat(id, ": emitter"));
        }
        assertEq(d.topic[m.k], MIGRATED_TOPIC, string.concat(id, ": Migrated topic"));
        assertEq(d.data[m.k], abi.encode(m.module, m.codeHash), string.concat(id, ": Migrated data"));
        // The vector declares the verifications of its whole history: the birth (one per fingerprint) and MIGRA.
        (bool ok, bytes32[4] memory ids) = _birthIds(data[0]);
        assertTrue(ok, "birth opening");
        uint256 births;
        for (uint256 k = 0; k < 4; k++) {
            if (ids[k] != 0) births++;
        }
        if (i == 1) assertEq(d.slh, births + verificationsOf(m), string.concat(id, ": verification count"));
        bytes memory answer = migraAnswer(m, d.before[1]);
        assertEq(answer.length, 800, "answer of port 2: 800 bytes");
        assertEq(bytes32(slice(answer, 32, 64)), d.afterwards[1], string.concat(id, ": rootFinal of the answer"));
    }

    function _birthIds(bytes memory birth) private pure returns (bool ok, bytes32[4] memory ids) {
        uint8 n = uint8(birth[4]);
        uint256 at = 5 + 32 * uint256(n) + 4;
        for (uint256 k = 0; k < 4; k++) {
            ids[k] = wordIn(birth, at + 32 * k);
        }
        ok = n == 3 || n == 4;
    }

    function test_bench_agreesWithTheCorpus_accountA() public view {
        _agree(A_K0);
        _agree(A_K1);
        _agree(A_K2);
        _agree(A_K3);
        _agree(A_K4);
    }

    function test_bench_agreesWithTheCorpus_accountB() public view {
        _agree(bVector(0, 0, false));
        _agree(bVector(0, 0, true));
        _agree(bVector(1, 1, true));
        _agree(bVector(1, 2, false));
        _agree(bVector(2, 3, true));
        _agree(bVector(3, 12, false));
        _agree(bVector(4, 16, true));
    }

    // ------------------------------------------------------------------ fixtures of the positive controls

    /// @dev Number of `op` opcodes in `code`, skipping the immediates of PUSH1..PUSH32.
    function _opcodes(bytes memory code, uint8 op) private pure returns (uint256 n) {
        for (uint256 i = 0; i < code.length; i++) {
            uint8 c = uint8(code[i]);
            if (c == op) n++;
            if (c >= 0x60 && c <= 0x7f) i += c - 0x5f;
        }
    }

    /// @dev The fixtures whose accesses or calls serve as positive controls keep those operations in their deployed
    /// code: the two raw markers read once, the raw writing contract writes once (no optimizer runs on them); the
    /// compiled stand-ins keep the calls that reach the raw contracts, which the optimizer cannot remove.
    function test_bench_fixturesKeepTheirAccesses() public {
        uint8 sload = 0x54;
        uint8 sstore = 0x55;
        uint8 callOp = 0xf1;
        uint8 delegatecallOp = 0xf4;
        uint8 staticcallOp = 0xfa;
        assertEq(_opcodes(MARKER_CODE, sload), 1, "marker: one SLOAD");
        assertEq(_opcodes(MARKER_CODE, sstore), 0, "marker: no SSTORE");
        assertEq(_opcodes(SCRIBBLE_CODE, sstore), 1, "writing contract: one SSTORE");
        bytes memory cold = address(new MigraColdDouble(REAL_COLD, COLD_MARK)).code;
        assertEq(_opcodes(cold, staticcallOp), 1, "cold double: one STATICCALL, to its marker");
        assertEq(_opcodes(cold, delegatecallOp), 1, "cold double: one DELEGATECALL, to the real runtime");
        bytes memory checks = address(new MigraChecksDouble(REAL_CHECKS, CHECKS_MARK)).code;
        assertEq(_opcodes(checks, staticcallOp), 1, "checks double: one STATICCALL, to its marker");
        assertEq(_opcodes(checks, delegatecallOp), 1, "checks double: one DELEGATECALL, to the real runtime");
        assertGe(_opcodes(checks, sload), 1, "checks double: reads its mode");
        bytes memory probe = address(new MigraCurveProbeVerifier(PROBE_REAL, P256_SOFT_ADDR)).code;
        assertEq(_opcodes(probe, staticcallOp), 4, "curve probe: 0x01, 0x100, P256_SOFT and the real verifier");
        bytes memory scribble = address(new MigraColdScribbleDouble(REAL_COLD, SCRIBBLE)).code;
        assertEq(_opcodes(scribble, callOp), 1, "writing stand-in: one CALL, to the writing contract");
        assertEq(_opcodes(scribble, delegatecallOp), 1, "writing stand-in: one DELEGATECALL, to the real runtime");
    }

    /// @dev The checks double names each request through its marker, and the writing contract records its write:
    /// the two methods count what they must count, outside any account (bench control, green on any tree).
    function test_bench_markersCountEachEntry() public {
        vm.etch(CHECKS_MARK, MARKER_CODE);
        vm.etch(REAL_CHECKS, address(new PqbWordVerifier(1)).code);
        address double_ = address(new MigraChecksDouble(REAL_CHECKS, CHECKS_MARK));
        bytes memory request = abi.encodeWithSelector(PORT_MIGRA, uint256(0), bytes32(uint256(7)), bytes32(0), hex"01");
        vm.record();
        (bool ok, bytes memory ret) = double_.staticcall(request);
        (bytes32[] memory reads,) = vm.accesses(CHECKS_MARK);
        vm.stopRecord();
        assertTrue(ok, "checks double answered");
        assertEq(ret, abi.encode(uint256(1)), "checks double: the answer of the inner runtime");
        assertEq(reads.length, 1, "checks double: one entry counted");
        assertEq(reads[0], keccak256(request), "checks double: the request named");
        vm.etch(SCRIBBLE, SCRIBBLE_CODE);
        vm.record();
        (ok,) = SCRIBBLE.call(request);
        (, bytes32[] memory writes) = vm.accesses(SCRIBBLE);
        vm.stopRecord();
        assertTrue(ok, "writing contract answered");
        assertEq(writes.length, 1, "writing contract: one write counted");
        assertEq(writes[0], keccak256(request), "writing contract: the slot named");
    }
}
