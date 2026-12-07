// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {console2} from "forge-std/console2.sol";

/// @notice Probe of the test environment at address 0x100 (the P-256 precompile slot), under the active profile.
/// @dev Records four facts and prints them on one line:
/// (a) native: 0x100 answers the known P-256 vector with exactly 32 bytes equal to 1;
/// (b) etch: the `etch` cheatcode on 0x100 is accepted (called through a low-level call, so that a refusal is a
///     failed call and not a test failure);
/// (c) executed: after an accepted etch of a tiny runtime that returns a marker word, a staticcall to 0x100 answers
///     that marker (the etched code ran, not a native precompile);
/// (d) emptyEtch: the `etch` cheatcode with empty code on 0x100 is accepted.
/// When native is absent (default profile) the etch must be accepted and executed, and the empty etch must leave
/// 0x100 without code: the other tests in the verifier suite rely on this. When native is present the probe only records,
/// with consistency checks. A last test asks the backend of the active profile the two vectors the verifier uses to
/// tell a present backend: the known vector and the same vector with one digest bit flipped. The file depends on
/// nothing outside forge-std, except that test, which reads the vendored software verifier artifact by name.
contract Precompile100ProbeTest is Test {
    address internal constant P256_SLOT = address(0x100);

    /// @dev The vendored software P-256 verifier, reached by artifact name only.
    string internal constant SOFT_ARTIFACT_ID = "P256Verifier.sol:P256Verifier";

    // Known vector (interface constants PV_*): a valid P-256 signature.
    bytes32 internal constant PV_H = 0x547c05d9093cf1004d4426a5d03202cf500c22777a87f05c18ac247e38fc572e;
    bytes32 internal constant PV_R = 0x56464d0bb7014173461871178e264acd5e981572bc495d8978bb5b16ca4895bb;
    bytes32 internal constant PV_S = 0x1018fa59ce5f3bdd39e7df090dd93309be390b068a7cd3123a492cccd3524e5d;
    bytes32 internal constant PV_X = 0xc9b91be23306ebbd29f0f1718a1db88a151200eb10c6aad04aa24f8006704de6;
    bytes32 internal constant PV_Y = 0x0accddfa8e09bddc03677b1f83a1d4aced4155d44ca7c1fd5226b8d312b7de6f;

    /// @dev Marker word returned by the etched runtime: neither 0 nor 1, so it never looks like a verifier answer.
    bytes32 internal constant MARKER = 0x5050313550524f42450000000000000000000000000000000000000000c0de15;

    /// @dev Answer of a staticcall to 0x100.
    struct Answer {
        bool success;
        uint256 len;
        bytes32 word;
    }

    // ---------------------------------------------------------------- helpers

    function _pv() internal pure returns (bytes memory) {
        return abi.encodePacked(PV_H, PV_R, PV_S, PV_X, PV_Y);
    }

    /// @dev Runtime: PUSH32 mark; PUSH1 0; MSTORE; PUSH1 32; PUSH1 0; RETURN.
    function _markerRuntime(bytes32 mark) internal pure returns (bytes memory) {
        return abi.encodePacked(hex"7f", mark, hex"600052", hex"6020", hex"6000", hex"f3");
    }

    function _call(bytes memory input) internal view returns (Answer memory a) {
        (bool success, bytes memory ret) = P256_SLOT.staticcall(input);
        a.success = success;
        a.len = ret.length;
        if (ret.length >= 32) {
            bytes32 w;
            assembly ("memory-safe") {
                w := mload(add(ret, 32))
            }
            a.word = w;
        }
    }

    /// @dev ok := success && returndatasize == 32 && word == 1.
    function _isOne(Answer memory a) internal pure returns (bool) {
        return a.success && a.len == 32 && uint256(a.word) == 1;
    }

    function _isMark(Answer memory a, bytes32 mark) internal pure returns (bool) {
        return a.success && a.len == 32 && a.word == mark;
    }

    function _isEmptySuccess(Answer memory a) internal pure returns (bool) {
        return a.success && a.len == 0;
    }

    function _nativePresent() internal view returns (bool) {
        return _isOne(_call(_pv()));
    }

    /// @dev Calls the etch cheatcode through a low-level call: a refusal is returned as `false`.
    function _tryEtch(bytes memory code) internal returns (bool accepted) {
        (accepted,) = address(vm).call(abi.encodeCall(vm.etch, (P256_SLOT, code)));
    }

    function _bit(bool v) internal pure returns (string memory) {
        return v ? "1" : "0";
    }

    // ---------------------------------------------------------------- probe

    /// @notice The probe: records native presence, etch acceptance, execution of etched code and empty etch, prints
    /// the one-line record and asserts the premise of the default profile.
    function test_PP15_probe_0x100_nativeEtchExecutedEmptyEtch() public {
        // (a) native presence, on the pristine slot.
        Answer memory initial = _call(_pv());
        bool native = _isOne(initial);
        if (!native) {
            // Default profile premise: 0x100 has no code and answers like an empty account.
            assertEq(P256_SLOT.code.length, 0, "PP15: 0x100 has code without a native precompile");
            assertTrue(_isEmptySuccess(initial), "PP15: 0x100 without native must answer empty success");
        }

        // (b) etch of the marker runtime.
        bytes memory runtime = _markerRuntime(MARKER);
        bool etchAccepted = _tryEtch(runtime);

        // (c) which code answers after the etch attempt.
        Answer memory afterEtch = _call(_pv());
        bool executed = _isMark(afterEtch, MARKER);

        // (d) empty etch.
        bool emptyAccepted = _tryEtch("");
        Answer memory afterEmpty = _call(_pv());

        console2.log(
            string.concat(
                "PP15 native=",
                _bit(native),
                " etch=",
                _bit(etchAccepted),
                " executed=",
                _bit(executed),
                " emptyEtch=",
                _bit(emptyAccepted)
            )
        );
        console2.log(
            string.concat(
                "PP15-detail afterEmptyEtch success=",
                _bit(afterEmpty.success),
                " len32=",
                _bit(afterEmpty.len == 32),
                " one=",
                _bit(_isOne(afterEmpty)),
                " empty=",
                _bit(_isEmptySuccess(afterEmpty))
            )
        );

        if (!native) {
            // The other tests in the verifier suite etch 0x100 under the default profile: this is the premise they rely on.
            assertTrue(etchAccepted, "PP15: etch of 0x100 refused without a native precompile");
            assertEq(P256_SLOT.code.length, 0, "PP15: empty etch must leave 0x100 without code");
            assertTrue(executed, "PP15: etched code at 0x100 not executed");
            assertTrue(emptyAccepted, "PP15: empty etch of 0x100 refused without a native precompile");
            assertTrue(_isEmptySuccess(afterEmpty), "PP15: 0x100 after empty etch must answer empty success");
        } else {
            // Record only. Consistency: the slot answers either the native verdict or the etched marker.
            if (!etchAccepted) {
                assertFalse(executed, "PP15: refused etch cannot run etched code");
                assertTrue(_isOne(afterEtch), "PP15: refused etch must leave the native answer");
            } else {
                assertTrue(
                    _isOne(afterEtch) || executed,
                    "PP15: after an accepted etch 0x100 answers neither native nor marker"
                );
            }
            if (!emptyAccepted) {
                assertEq(afterEmpty.success, afterEtch.success, "PP15: refused empty etch changed the answer");
                assertEq(afterEmpty.len, afterEtch.len, "PP15: refused empty etch changed the answer length");
                assertEq(afterEmpty.word, afterEtch.word, "PP15: refused empty etch changed the answer word");
            }
        }
    }

    /// @notice (d) on the pristine slot: without a native precompile an empty etch is accepted and 0x100 keeps
    /// answering empty success; with a native precompile, a refused empty etch leaves the native answer.
    function test_PP15_emptyEtch_onPristineSlot() public {
        bool native = _nativePresent();
        bool emptyAccepted = _tryEtch("");
        Answer memory a = _call(_pv());
        if (!native) {
            assertTrue(emptyAccepted, "PP15: empty etch of 0x100 refused without a native precompile");
            assertEq(P256_SLOT.code.length, 0, "PP15: empty etch must leave 0x100 without code");
            assertTrue(_isEmptySuccess(a), "PP15: 0x100 after empty etch must answer empty success");
        } else if (!emptyAccepted) {
            assertTrue(_isOne(a), "PP15: refused empty etch must leave the native answer");
        }
    }

    /// @notice Negative of (a): a known vector with one bit flipped in the digest is never answered with 32 bytes
    /// equal to 1, under either profile. The native detection of this file (`_nativePresent`) asks the valid vector
    /// only; the two vectors the verifier asks a present backend are checked by the last test.
    function test_PP15_native_detection_rejectsFlippedVector() public view {
        bytes memory bad = abi.encodePacked(PV_H ^ bytes32(uint256(1)), PV_R, PV_S, PV_X, PV_Y);
        Answer memory a = _call(bad);
        assertFalse(_isOne(a), "PP15: 0x100 answered 1 to a corrupted vector");
    }

    /// @notice The two answers the verifier asks of a present backend, on the backend of the active profile: the
    /// known vector is answered with exactly 32 bytes equal to 1, and the same vector with the lowest bit of its
    /// digest flipped is not. With a native precompile the slot is used as it is. Without one, the vendored software
    /// verifier runtime is etched at 0x100, which is how the other tests of the verifier suite simulate a present
    /// backend.
    /// @dev The software runtime is read from its artifact by name: the one dependency of this file besides
    /// forge-std. A build that did not compile the vendored verifier fails here with its own message.
    function test_PP15_presentBackend_acceptsVector_rejectsFlippedVector() public {
        bool native = _nativePresent();
        if (!native) {
            bytes memory runtime;
            try vm.getDeployedCode(SOFT_ARTIFACT_ID) returns (bytes memory code) {
                runtime = code;
            } catch {
                revert("P256Verifier artifact missing: anchor not compiled (run a full forge build first)");
            }
            assertGt(runtime.length, 0, "PP15: the software verifier runtime is empty");
            assertTrue(_tryEtch(runtime), "PP15: etch of 0x100 refused without a native precompile");
            assertEq(keccak256(P256_SLOT.code), keccak256(runtime), "PP15: etched code differs from the runtime");
        }
        Answer memory good = _call(_pv());
        Answer memory flipped = _call(abi.encodePacked(PV_H ^ bytes32(uint256(1)), PV_R, PV_S, PV_X, PV_Y));
        console2.log(
            string.concat(
                "PP15-probes native=",
                _bit(native),
                " vector one=",
                _bit(_isOne(good)),
                " flipped success=",
                _bit(flipped.success),
                " len32=",
                _bit(flipped.len == 32),
                " one=",
                _bit(_isOne(flipped))
            )
        );
        assertTrue(_isOne(good), "PP15: a present backend must answer 1 to the known vector");
        assertFalse(_isOne(flipped), "PP15: a present backend answered 1 to the flipped vector");
        // Whatever its length, the answer to the flipped vector never starts with the word 1.
        assertTrue(flipped.len < 32 || uint256(flipped.word) != 1, "PP15: the flipped vector answer starts with 1");
    }

    /// @notice (b)+(c) for any marker word: without a native precompile the etched runtime runs and returns the word,
    /// and the etched code is exactly the runtime; with a native precompile the probe only checks consistency.
    function testFuzz_PP15_etchedMarker_answersItsWord(bytes32 mark) public {
        // Keep the marker away from the native verdicts 0 and 1.
        mark = bytes32(bound(uint256(mark), 2, type(uint256).max));
        bool native = _nativePresent();
        bytes memory runtime = _markerRuntime(mark);
        bool accepted = _tryEtch(runtime);
        Answer memory a = _call(_pv());
        if (!native) {
            assertTrue(accepted, "PP15: etch of 0x100 refused without a native precompile");
            assertEq(keccak256(P256_SLOT.code), keccak256(runtime), "PP15: etched code differs from the runtime");
            assertTrue(_isMark(a, mark), "PP15: etched code at 0x100 not executed");
        } else if (!accepted) {
            assertTrue(_isOne(a), "PP15: refused etch must leave the native answer");
        } else {
            assertTrue(_isOne(a) || _isMark(a, mark), "PP15: 0x100 answers neither native nor marker");
        }
    }
}
