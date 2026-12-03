// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {BBirth} from "../base/BirthKit.sol";
import {PqaKit, PqCase} from "./PqaKit.sol";
import {CoreFrames} from "../lib/CoreFrames.sol";

/// @notice I-07 on a birth with fingerprints: initialize writes STATE_SLOT and PQ_ROOT_SLOT of the account, once
/// each, and nothing else anywhere; compared with a birth without fingerprints of the same curve keys, the only new
/// accounts it touches are the cold runtime R, reached by one jump, the checks contract C, reached once from R, and
/// the SLH verifier, reached by C only.
/// @dev Spec §5.5, line 1272 (initialize writes the two slots, once); §5.8, lines 1470-1476 (the verifier and its
/// dependencies); §11.3 I-07, lines 3393-3397. The verifier itself calls only the SHA-256 precompile, which a
/// WebAuthn curve proof already reaches. Step 7 with m >= 1 jumps to R, which makes one STATICCALL to C, port
/// checkBirthProofs; with m = 0 initialize reaches neither (spec §5.8, lines 2065-2068; §5.1, lines 1360, 1381).
contract PqaTouchedTest is PqaKit {
    bytes4 internal constant BIRTH_PORT = bytes4(keccak256("checkBirthProofs(uint256,bytes32,bytes32,bytes)"));

    function setUp() public override {
        super.setUp();
        installEntry();
        installRealSlhVerifier();
    }

    function test_I07_initializeWithFingerprints_n3_m1() public {
        _touched("n3-mask0001", false);
    }

    function test_I07_initializeWithFingerprints_n3_m4() public {
        _touched("n3-mask1111", true);
    }

    function test_I07_initializeWithFingerprints_n4_m2() public {
        _touched("n4-mask0101", false);
    }

    function test_I07_initializeWithFingerprints_n4_m4() public {
        _touched("n4-mask1111", true);
    }

    function _touched(string memory id, bool hedged) private {
        PqCase memory v = loadCase(id);
        BBirth memory b = pqBirth(v, hedged);

        // Reference: the birth of the same curve keys with no fingerprint, on its own address.
        BBirth memory plain = curveBirth(v);
        plain.h.keyIds = [bytes32(0), bytes32(0), bytes32(0), bytes32(0)];
        plain.h.pqEpoch = 0;
        bindCurveVotes(plain);
        createClone(plain.c);
        startDiff();
        callOkValue(plain.acct, 0, initCalldata(plain.segment));
        Vm.AccountAccess[] memory baseline = stopDiff();
        assertEq(_touches(baseline, SLH_VERIFIER_ADDR), 0, "reference: the verifier is not touched at m = 0");
        // Spec §5.8, lines 2067-2068: with m = 0 initialize reaches neither C nor R.
        assertEq(_touches(baseline, CoreFrames.COLD), 0, "reference: R is touched at m = 0");
        assertEq(_touches(baseline, CoreFrames.CHECKS), 0, "reference: C is touched at m = 0");

        createClone(b.c);
        startDiff();
        (bool ok, bytes memory ret) = b.acct.call(initCalldata(b.segment));
        Vm.AccountAccess[] memory a = stopDiff();
        if (!ok) assertEq(ret, bytes(""), string.concat(id, ": initialize rejected, revert data"));
        assertTrue(ok, string.concat(id, ": initialize rejected"));
        assertBornState(b, id);

        _assertWrites(a, b.acct);
        _assertOnlyVerifierIsNew(a, baseline, b.acct, plain.acct);
        // The proofs are verified by C (spec §5.1, line 1360); the account frame does not reach the verifier.
        assertEq(
            _calls(a, CoreFrames.CHECKS, SLH_VERIFIER_ADDR), v.pq.length, "one call to the verifier per fingerprint"
        );
        assertEq(_calls(a, b.acct, SLH_VERIFIER_ADDR), 0, "the account frame called the verifier");
        _assertVerifierIsPassive(a);
        assertNoAccess(a, ERC1820_REGISTRY);
        // Two DELEGATECALLs: the clone's to the implementation and the one jump of step 7 to R, with the whole
        // calldata (spec §5.1, lines 1365-1366 and 1381); the plumbing has the shape of CoreFrames.check.
        assertEq(
            countCalls(a, address(0), address(0), VmSafe.AccountAccessKind.DelegateCall, true),
            2,
            "exactly two DELEGATECALLs (clone to implementation, account to R)"
        );
        assertEq(CoreFrames.checkOperation(a, b.acct), 1, "step 7 did not jump to R exactly once");
        assertEq(_calls(a, b.acct, CoreFrames.CHECKS), 1, "R did not reach C exactly once");
        _assertBirthPort(a, b.acct);
    }

    /// @dev The one STATICCALL to C is the port checkBirthProofs, from R (spec §5.8, lines 2065-2066).
    function _assertBirthPort(Vm.AccountAccess[] memory a, address acct) private pure {
        uint256 seen;
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i].account != CoreFrames.CHECKS || a[i].kind != VmSafe.AccountAccessKind.StaticCall) continue;
            assertEq(CoreFrames.issuerOf(a, i, acct), CoreFrames.R, "C reached from outside R");
            assertGe(a[i].data.length, 4, "C call data shorter than a selector");
            assertEq(bytes4(a[i].data), BIRTH_PORT, "C asked on another port than checkBirthProofs");
            seen++;
        }
        assertEq(seen, 1, "expected exactly one STATICCALL to C");
    }

    /// @dev Surviving writes: exactly one to STATE_SLOT and one to PQ_ROOT_SLOT of the account, none elsewhere; no
    /// reverted write either, and no value moved.
    function _assertWrites(Vm.AccountAccess[] memory a, address acct) private pure {
        uint256 stateWrites;
        uint256 rootWrites;
        for (uint256 i = 0; i < a.length; i++) {
            assertEq(a[i].value, 0, "value moved during initialize");
            Vm.StorageAccess[] memory s = a[i].storageAccesses;
            for (uint256 k = 0; k < s.length; k++) {
                if (!s[k].isWrite) continue;
                assertFalse(s[k].reverted, "reverted write during a successful initialize");
                assertEq(s[k].account, acct, "write outside the account");
                if (uint256(s[k].slot) == STATE_SLOT) stateWrites++;
                else if (uint256(s[k].slot) == PQ_ROOT_SLOT) rootWrites++;
                else assertTrue(false, "write outside STATE_SLOT and PQ_ROOT_SLOT");
            }
        }
        assertEq(stateWrites, 1, "STATE_SLOT written once");
        assertEq(rootWrites, 1, "PQ_ROOT_SLOT written once");
    }

    /// @dev Every account of the diff, the born account apart, is the verifier or was already touched by the
    /// reference birth (the reference account apart).
    function _assertOnlyVerifierIsNew(
        Vm.AccountAccess[] memory a,
        Vm.AccountAccess[] memory baseline,
        address acct,
        address baselineAcct
    ) private pure {
        assertGt(_touches(a, SLH_VERIFIER_ADDR), 0, "the verifier is touched");
        assertGt(_touches(a, CoreFrames.COLD), 0, "R is touched");
        assertGt(_touches(a, CoreFrames.CHECKS), 0, "C is touched");
        for (uint256 i = 0; i < a.length; i++) {
            address x = a[i].account;
            // The calls that the verifier makes are its dependencies: _assertVerifierIsPassive checks them. R and C
            // are the core runtimes step 7 reaches (spec §5.8, lines 2065-2066); their calls are checked above.
            if (x == acct || x == SLH_VERIFIER_ADDR || a[i].accessor == SLH_VERIFIER_ADDR) continue;
            if (x == CoreFrames.COLD || x == CoreFrames.CHECKS) continue;
            assertTrue(x != baselineAcct, "the reference account is touched");
            assertGt(_touches(baseline, x), 0, string.concat("new account touched: ", vm.toString(x)));
        }
    }

    /// @dev The verifier writes nothing, receives no value, and calls nothing but the SHA-256 precompile.
    function _assertVerifierIsPassive(Vm.AccountAccess[] memory a) private pure {
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i].accessor == SLH_VERIFIER_ADDR && a[i].kind != VmSafe.AccountAccessKind.Resume) {
                assertEq(a[i].account, address(uint160(0x02)), "the verifier called another account");
            }
            if (a[i].account == SLH_VERIFIER_ADDR) {
                assertEq(a[i].value, 0, "value sent to the verifier");
                assertEq(a[i].storageAccesses.length, 0, "the verifier touched storage");
            }
        }
    }

    function _touches(Vm.AccountAccess[] memory a, address x) private pure returns (uint256 n) {
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i].account == x) n++;
        }
    }

    function _calls(Vm.AccountAccess[] memory a, address from, address to) private pure returns (uint256 n) {
        for (uint256 i = 0; i < a.length; i++) {
            bool isCall = a[i].kind == VmSafe.AccountAccessKind.Call || a[i].kind == VmSafe.AccountAccessKind.StaticCall;
            if (isCall && a[i].accessor == from && a[i].account == to) n++;
        }
    }
}
