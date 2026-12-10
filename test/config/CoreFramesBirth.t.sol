// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {VmSafe} from "forge-std/Vm.sol";
import {BBirth} from "../base/BirthKit.sol";
import {ReplayEngine, RpRun} from "../replay/ReplayEngine.sol";
import {CoreFrames} from "../lib/CoreFrames.sol";

/// @notice The jump of a birth to R follows its fingerprints (spec §5.8 and spec §4.1): with m = 0 the step
/// 7 is empty and initialize reaches neither R nor C, with m >= 1 a completed birth jumps to R exactly once. Two
/// oracles read the same rule from the calldata of the birth: `CoreFrames.checkOperation` and the trace of the replay
/// engine, where only a jump of the closed list continues the clone's frame (`_technicalColdFrame`).
/// @dev Each mutant replaces the implementation at IMPL, in a snapshot, by a small runtime that ignores the birth: it
/// jumps to R with the clone's whole calldata (or not), drops the result, then stops or reverts. The calldata is a real
/// birth of `makeBirth` (m = 0), the same birth with one fingerprint written in its opening (m = 1), or that birth with
/// an opening that already fails a step before step 7. The mutants are judged on the recorded diff of one call to the
/// clone.
contract CoreFramesBirthTest is ReplayEngine {
    /// @dev DELEGATECALL to COLD with the whole calldata, result dropped (CALLDATASIZE, PUSH0, PUSH0, CALLDATACOPY,
    /// PUSH0, PUSH0, CALLDATASIZE, PUSH0, PUSH20 COLD, GAS, DELEGATECALL, POP). COLD is CoreFrames.COLD.
    bytes internal constant JUMP = hex"365f5f375f5f365f73f787c1aa21a75352b7f72dba97bdbd3811db4a805af450";
    bytes internal constant STOP = hex"00";
    bytes internal constant REVERT = hex"5f5ffd";

    /// @notice The core frame check alone, as an external call.
    function coreCheck(VmSafe.AccountAccess[] memory d, address account) external pure returns (uint256) {
        return CoreFrames.checkOperation(d, account);
    }

    /// @notice A birth with m = 0 that jumps to R is refused by both oracles: by the core check with the named
    /// reason, and by the replay trace, where the jump becomes a frame of its own. Control: the real birth, which
    /// does not jump, is accepted, with no jump and no frame at R.
    function test_coreFrames_birthWithoutFingerprintsJumpingToRIsRefused() public {
        (BBirth memory b, bytes memory data) = _plainBirth(3);
        assertEq(_fingerprints(data), 0, "fixture: the birth has fingerprints");

        uint256 id = vm.snapshotState();
        VmSafe.AccountAccess[] memory real = _record(b.acct, data, true);
        assertEq(this.coreCheck(real, b.acct), 0, "control: the real birth jumped to R");
        assertEq(_coldFrames(real, b.acct), 0, "control: a frame at R in the trace of the real birth");
        assertTrue(vm.revertToStateAndDelete(id), "fixture: snapshot not restored");

        VmSafe.AccountAccess[] memory d = _mutant(b.acct, bytes.concat(JUMP, STOP), data, true);
        _coreRefused(d, b.acct, "core: a birth without fingerprints jumped to R");
        assertEq(_coldFrames(d, b.acct), 1, "replay: the jump of a birth without fingerprints continued the clone");
    }

    /// @notice With one fingerprint the same mutant jumps once and both oracles accept it: the core check counts one
    /// jump, and in the replay trace the jump continues the clone's frame. A completed birth with a fingerprint and no
    /// jump is refused, a refused one with no jump is accepted (steps 1 to 6 can refuse it before step 7), and two
    /// jumps are refused. On n = 3 and n = 4, with the fingerprint in the first byte of keyId 0 or in the last byte of
    /// keyId 3.
    function test_coreFrames_birthWithAFingerprintJumpsExactlyOnce() public {
        uint256 cases;
        for (uint8 n = 3; n <= 4; n++) {
            (BBirth memory b, bytes memory plain) = _plainBirth(n);
            for (uint256 v = 0; v < 2; v++) {
                bytes memory data = v == 0 ? _withFingerprint(plain, n, 0, 0) : _withFingerprint(plain, n, 3, 31);
                assertEq(_fingerprints(data), 1, "fixture: the birth has not one fingerprint");

                VmSafe.AccountAccess[] memory d = _mutantWithCold(b.acct, bytes.concat(JUMP, STOP), STOP, data, true);
                assertEq(this.coreCheck(d, b.acct), 1, "control: one jump of a completed birth with a fingerprint");
                assertEq(_coldFrames(d, b.acct), 0, "control: the jump of the closed list is a frame of its own");

                d = _mutantWithCold(b.acct, bytes.concat(JUMP, STOP), REVERT, data, true);
                _coreRefused(d, b.acct, "core: the account frame swallowed a reverted jump to R");

                d = _mutant(b.acct, STOP, data, true);
                _coreRefused(d, b.acct, "core: a completed birth with fingerprints did not jump to R");

                d = _mutant(b.acct, REVERT, data, false);
                assertEq(this.coreCheck(d, b.acct), 0, "control: a refused birth with a fingerprint and no jump");

                d = _mutant(b.acct, bytes.concat(JUMP, REVERT), data, false);
                assertEq(this.coreCheck(d, b.acct), 1, "control: a refused birth with a fingerprint and one jump");

                d = _mutant(b.acct, bytes.concat(JUMP, JUMP, STOP), data, true);
                _coreRefused(d, b.acct, "core: a jump to R outside the closed list, or twice in one operation");
                cases++;
            }
        }
        assertEq(cases, 4, "cases");
    }

    /// @notice A birth whose opening already fails a step before step 7 cannot jump: a jump is refused, by the core
    /// check and by the replay trace, even with a fingerprint in the opening. Cases: n = 5, the calldata cut inside
    /// the four keyIds, a fingerprint with pqEpoch 0 (step 2), pqEpoch 2 (step 3) and a nonzero salt (step 3).
    function test_coreFrames_birthWithAMalformedOpeningJumpingToRIsRefused() public {
        (BBirth memory b, bytes memory plain) = _plainBirth(3);
        bytes memory fingerprint = _withFingerprint(plain, 3, 0, 31);
        uint256 epochAt = 5 + 32 * 3;
        bytes[6] memory cases;
        cases[0] = bytes.concat(fingerprint);
        cases[0][4] = bytes1(uint8(5));
        cases[1] = new bytes(epochAt + 4 + 64);
        for (uint256 i = 0; i < cases[1].length; i++) {
            cases[1][i] = fingerprint[i];
        }
        cases[2] = bytes.concat(fingerprint);
        cases[2][epochAt + 3] = bytes1(0);
        cases[3] = bytes.concat(fingerprint);
        cases[3][epochAt + 3] = bytes1(uint8(2));
        cases[4] = bytes.concat(fingerprint);
        cases[4][epochAt + 4 + 4 * 32 + 31] = bytes1(uint8(1));
        cases[5] = bytes.concat(fingerprint);
        cases[5][epochAt + 4 + 32 + 31] = bytes1(uint8(1));
        for (uint256 k = 0; k < cases.length; k++) {
            VmSafe.AccountAccess[] memory d = _mutant(b.acct, bytes.concat(JUMP, REVERT), cases[k], false);
            _coreRefused(d, b.acct, "core: a birth with a malformed opening jumped to R");
            assertEq(_coldFrames(d, b.acct), 1, "replay: the jump of a malformed birth continued the clone");
        }
        // Control: the same jump with the well-formed opening is accepted by both.
        VmSafe.AccountAccess[] memory ok = _mutant(b.acct, bytes.concat(JUMP, REVERT), fingerprint, false);
        assertEq(this.coreCheck(ok, b.acct), 1, "control: one jump of a refused birth with a fingerprint");
        assertEq(_coldFrames(ok, b.acct), 0, "control: the jump of the closed list is a frame of its own");
    }

    // ============================================================================================== helpers

    /// @dev A real birth with m = 0 and `n` slots on a new clone, and its SEL_INIT calldata.
    function _plainBirth(uint8 n) internal returns (BBirth memory b, bytes memory data) {
        b = makeBirth(n, [uint8(3), 4, 1, 2], uint256(keccak256(abi.encode("glaux.test.core-frames.birth", n))));
        createClone(b.c);
        data = initCalldata(b.segment);
    }

    /// @dev `data`, an opening of `n` slots, with byte `at` of keyId `slot` set to 1 and pqEpoch 1. The opening follows
    /// the selector: n(1), n slot hashes, pqEpoch(4), four keyIds, salt (spec §5.6, HashOpening).
    function _withFingerprint(bytes memory data, uint8 n, uint256 slot, uint256 at)
        internal
        pure
        returns (bytes memory out)
    {
        out = bytes.concat(data);
        uint256 epochAt = 5 + 32 * uint256(n);
        out[epochAt + 3] = bytes1(uint8(1));
        out[epochAt + 4 + 32 * slot + at] = bytes1(uint8(1));
    }

    /// @dev The nonzero keyIds of the opening of `data`, read here from the layout of spec §5.6 and not through the
    /// oracle under test.
    function _fingerprints(bytes memory data) internal pure returns (uint256 m) {
        uint256 n = uint8(data[4]);
        assertTrue(n == 3 || n == 4, "fixture: the opening has no n of 3 or 4");
        uint256 ids = 5 + 32 * n + 4;
        assertGe(data.length, ids + 4 * 32 + 32, "fixture: the calldata ends inside the opening");
        for (uint256 j = 0; j < 4; j++) {
            bytes32 id;
            assembly ("memory-safe") {
                id := mload(add(add(data, 32), add(ids, mul(j, 32))))
            }
            if (id != bytes32(0)) m++;
        }
    }

    /// @dev One call of `data` to the clone `acct`, recorded. `succeeds`: the expected outcome of the call.
    function _record(address acct, bytes memory data, bool succeeds)
        internal
        returns (VmSafe.AccountAccess[] memory d)
    {
        vm.startStateDiffRecording();
        (bool ok,) = acct.call(data);
        d = vm.stopAndReturnStateDiff();
        assertEq(ok, succeeds, "fixture: the outcome of the call");
    }

    /// @dev `_record` with `runtime` at IMPL, in a snapshot.
    function _mutant(address acct, bytes memory runtime, bytes memory data, bool succeeds)
        internal
        returns (VmSafe.AccountAccess[] memory d)
    {
        uint256 id = vm.snapshotState();
        vm.etch(CoreFrames.IMPL, runtime);
        d = _record(acct, data, succeeds);
        assertTrue(vm.revertToStateAndDelete(id), "fixture: snapshot not restored");
    }

    /// @dev `_record` with `runtime` at IMPL and `coldRuntime` at COLD, in a snapshot.
    function _mutantWithCold(
        address acct,
        bytes memory runtime,
        bytes memory coldRuntime,
        bytes memory data,
        bool succeeds
    ) internal returns (VmSafe.AccountAccess[] memory d) {
        uint256 id = vm.snapshotState();
        vm.etch(CoreFrames.IMPL, runtime);
        vm.etch(CoreFrames.COLD, coldRuntime);
        d = _record(acct, data, succeeds);
        assertTrue(vm.revertToStateAndDelete(id), "fixture: snapshot not restored");
    }

    function _coreRefused(VmSafe.AccountAccess[] memory d, address acct, string memory reason) internal {
        (bool ok, bytes memory ret) = address(this).call(abi.encodeCall(this.coreCheck, (d, acct)));
        assertFalse(ok, string.concat("core check accepted the mutant: ", reason));
        assertEq(ret, abi.encodeWithSignature("Error(string)", reason), "core check refused for another reason");
    }

    /// @dev The frames at COLD_ADDR in the replay trace of `d`, with `acct` the only clone.
    function _coldFrames(VmSafe.AccountAccess[] memory d, address acct) internal pure returns (uint256 n) {
        RpRun memory r;
        address[] memory clones = new address[](1);
        clones[0] = acct;
        _trace(r, d, clones);
        for (uint256 i = 0; i < r.nFrames; i++) {
            if (r.frames[i].code == COLD_ADDR) n++;
        }
    }
}
