// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {openingVote} from "../lib/Vote.sol";
import {CoreFrames} from "../lib/CoreFrames.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {ESig, EPqSig} from "../lib/GlauxEncoder.sol";
import {CurveSigner} from "./CurveSigner.sol";
import {Acct, SpendOp, CurveOps} from "./CurveFixture.sol";
import {UpdateSpendTwinBase, BundleProbe} from "./UpdateSpend.t.sol";
import {BindingSlhVerifierDouble} from "../config/InitReserveFixture.sol";
import {OP_REPLACE, OP_INIT_RESERVE, SLH_SIG_LEN} from "../../src/lib/GlauxConstants.sol";

/// @notice What the state diff shows of the verifier calls of a SEL_UPDATE_SPEND bundle (UPDSPEND 3 and 4; spec 5.2
/// for the curve verifier inputs and the P-256 fallback, spec 7.4 for the reserve proofs). Every expected list below is
/// written by hand from the bundle; nothing here models the account.
/// @dev The bundle: an account with slots P-256 (kind 1), secp256k1 (kind 3) and EIP-712 (kind 4); block 1 replaces
/// slot 2 by a secp256k1 key, block 2 is op 4 0->1 with two proofs, the final spend is signed by slots 0 and 1; every
/// signature is by slots 0 and 1. The bundle is sent four ways, each in a snapshot restored once the recorder is closed:
/// with no code at 0x100 (the default run), with the software verifier installed at 0x100, with that backend and r = 0
/// in the first spend signature, and with a backend that reverts at both 0x100 and P256_SOFT (callvalue 0 and > 0).
/// For each run the calls of the account's core to the verifier addresses (0x01, 0x03 - 0x11, 0x100, P256_SOFT and
/// SLH_VERIFIER) must be exactly the expected list: kind, caller, frame, target, call data and order, and whether they
/// belong to a reverted frame. The core is the clone's frames I and R and the checks contract C (spec §5.1): block 1
/// is checked by C, the curve pair of block 2 by R and its proofs by C, the final spend by I (spec §7.4, lines
/// 2900-2902, 2913-2919; §5.1, lines 1360-1361; §4.1, lines 762-766). The answers of 0x100 that decide the fallback are
/// read by the test before the recorder starts.
contract UpdateSpendTraceOracleTest is UpdateSpendTwinBase {
    address internal constant ECRECOVER = address(1);
    address internal constant P256_PRECOMPILE = address(0x100);

    /// @dev PUSH1 0 PUSH1 0 REVERT.
    bytes internal constant BACKEND_REVERT_RUNTIME = hex"60006000fd";

    /// @dev One expected verifier call: target, exact call data and the frame that makes it (F_I, F_R, F_C).
    struct Want {
        address to;
        bytes data;
        uint8 from;
    }

    /// @dev The bundle and the exact verifier input of every check in it (spec 5.2 and 7.4).
    struct Bundle {
        address acct;
        UpdChain c;
        SpendOp sp;
        bytes data;
        bytes pv;
        bytes b1Sig0;
        bytes b1Sig1;
        bytes b1Possession;
        bytes b2Sig0;
        bytes b2Sig1;
        bytes slh0;
        bytes slh1;
        bytes spSig0;
        bytes spSig1;
    }

    /// @dev What a restored snapshot must give back.
    struct Before {
        bytes32 code100;
        bytes32 codeSoft;
        uint256 state;
        uint256 balance;
    }

    /// @dev Prague: 0x100 has no code and each of the five runs sets it up as it needs. Osaka: 0x100 is the native
    /// precompile, which forge refuses to etch. The two runs that need a valid or a rejecting backend use it as it is.
    /// The three runs that need an empty or a reverting 0x100 do not exist there: a precompile has no such state.
    function test_UPDSPEND_3_4_traceRecordsEveryVerifierCallInExecutionOrder() public {
        bool native = _p256Native();
        Bundle memory b = _bundle();
        if (!native) _runWithoutBackend(b);
        _runWithInstalledBackend(b, native);
        _runScalarZeroWithInstalledBackend(b, native);
        if (!native) {
            _runBothBackendsRevert(b, 0);
            _runBothBackendsRevert(b, RESERVE_VALUE);
        }
    }

    // ================================================================================================= runs

    /// @dev No code at 0x100: every P-256 check is 0x100 with I, the known vector on 0x100, then P256_SOFT with I.
    function _runWithoutBackend(Bundle memory b) internal {
        assertFalse(_answersValid(P256_PRECOMPILE, b.pv), "trace: 0x100 accepts the known vector without code");
        Before memory pre = _before(b.acct);
        uint256 fin = _finalState(pre.state, b.c);
        uint256 id = vm.snapshotState();
        VmSafe.AccountAccess[] memory d = _recordApplied(b.acct, b.data, fin);
        uint256 mark = _reserveMemMark();
        _restore(id, b.acct, pre);
        _reserveMemRelease(mark);
        _assertNested(d, b.acct, true);
        _assertTrace(d, b.acct, _wantWithoutBackend(b), false, "no code at 0x100");
    }

    /// @dev A valid 0x100 accepts every valid I: no known-vector call and no fallback. Prague: the software verifier
    /// runtime is installed at 0x100. Osaka: the native precompile answers as it is.
    function _runWithInstalledBackend(Bundle memory b, bool native) internal {
        Before memory pre = _before(b.acct);
        uint256 fin = _finalState(pre.state, b.c);
        uint256 id = vm.snapshotState();
        _installP256Model(native);
        assertTrue(_answersValid(P256_PRECOMPILE, b.pv), "trace: installed 0x100 rejects the known vector");
        assertTrue(_answersValid(P256_PRECOMPILE, b.b1Sig0), "trace: installed 0x100 rejects block 1 sig0");
        assertTrue(_answersValid(P256_PRECOMPILE, b.b2Sig0), "trace: installed 0x100 rejects block 2 sig0");
        assertTrue(_answersValid(P256_PRECOMPILE, b.spSig0), "trace: installed 0x100 rejects spend sig0");
        VmSafe.AccountAccess[] memory d = _recordApplied(b.acct, b.data, fin);
        uint256 mark = _reserveMemMark();
        _restore(id, b.acct, pre);
        _reserveMemRelease(mark);
        _assertTrace(d, b.acct, _wantWithInstalledBackend(b), false, "software verifier at 0x100");
    }

    /// @dev r = 0 in the first spend signature: 0x100 rejects it, accepts the known vector and refuses the same vector
    /// over another hash, so the backend is present and rejecting: BadAuth with no fallback call. Prague: the software
    /// verifier runtime is installed at 0x100. Osaka: the native precompile answers as it is.
    function _runScalarZeroWithInstalledBackend(Bundle memory b, bool native) internal {
        (bytes memory bad, bytes memory badIn) = _spendSig0WithRZero(b);
        Before memory pre = _before(b.acct);
        uint256 id = vm.snapshotState();
        _installP256Model(native);
        assertFalse(_answersValid(P256_PRECOMPILE, badIn), "trace: installed 0x100 accepts r = 0");
        assertTrue(_answersValid(P256_PRECOMPILE, b.pv), "trace: installed 0x100 rejects the known vector");
        assertFalse(
            _answersValid(P256_PRECOMPILE, _negativeVector()), "trace: installed 0x100 accepts the negative vector"
        );
        VmSafe.AccountAccess[] memory d = _recordRejected(b.acct, bad, 0, pre);
        uint256 mark = _reserveMemMark();
        _restore(id, b.acct, pre);
        _reserveMemRelease(mark);
        _assertTrace(d, b.acct, _wantScalarZero(b, badIn), true, "r = 0 in the first spend signature");
    }

    /// @dev Both P-256 backends revert: the first check of block 1 makes its three calls, all in the reverted frame.
    function _runBothBackendsRevert(Bundle memory b, uint256 value) internal {
        Before memory pre = _before(b.acct);
        uint256 id = vm.snapshotState();
        vm.etch(P256_PRECOMPILE, BACKEND_REVERT_RUNTIME);
        vm.etch(P256_SOFT, BACKEND_REVERT_RUNTIME);
        VmSafe.AccountAccess[] memory d = _recordRejected(b.acct, b.data, value, pre);
        uint256 mark = _reserveMemMark();
        _restore(id, b.acct, pre);
        _reserveMemRelease(mark);
        _assertNested(d, b.acct, false);
        _assertTrace(
            d,
            b.acct,
            _wantBothBackendsRevert(b),
            true,
            value == 0 ? "reverting backends, value 0" : "reverting backends"
        );
    }

    // ======================================================================================== expected lists

    function _wantWithoutBackend(Bundle memory b) internal pure returns (Want[] memory w) {
        w = new Want[](15);
        w[0] = Want(P256_PRECOMPILE, b.b1Sig0, F_C);
        w[1] = Want(P256_PRECOMPILE, b.pv, F_C);
        w[2] = Want(P256_SOFT, b.b1Sig0, F_C);
        w[3] = Want(ECRECOVER, b.b1Sig1, F_C);
        w[4] = Want(ECRECOVER, b.b1Possession, F_C);
        w[5] = Want(P256_PRECOMPILE, b.b2Sig0, F_R);
        w[6] = Want(P256_PRECOMPILE, b.pv, F_R);
        w[7] = Want(P256_SOFT, b.b2Sig0, F_R);
        w[8] = Want(ECRECOVER, b.b2Sig1, F_R);
        w[9] = Want(SLH_VERIFIER, b.slh0, F_C);
        w[10] = Want(SLH_VERIFIER, b.slh1, F_C);
        w[11] = Want(P256_PRECOMPILE, b.spSig0, F_I);
        w[12] = Want(P256_PRECOMPILE, b.pv, F_I);
        w[13] = Want(P256_SOFT, b.spSig0, F_I);
        w[14] = Want(ECRECOVER, b.spSig1, F_I);
    }

    function _wantWithInstalledBackend(Bundle memory b) internal pure returns (Want[] memory w) {
        w = new Want[](9);
        w[0] = Want(P256_PRECOMPILE, b.b1Sig0, F_C);
        w[1] = Want(ECRECOVER, b.b1Sig1, F_C);
        w[2] = Want(ECRECOVER, b.b1Possession, F_C);
        w[3] = Want(P256_PRECOMPILE, b.b2Sig0, F_R);
        w[4] = Want(ECRECOVER, b.b2Sig1, F_R);
        w[5] = Want(SLH_VERIFIER, b.slh0, F_C);
        w[6] = Want(SLH_VERIFIER, b.slh1, F_C);
        w[7] = Want(P256_PRECOMPILE, b.spSig0, F_I);
        w[8] = Want(ECRECOVER, b.spSig1, F_I);
    }

    function _wantScalarZero(Bundle memory b, bytes memory badIn) internal pure returns (Want[] memory w) {
        w = new Want[](10);
        w[0] = Want(P256_PRECOMPILE, b.b1Sig0, F_C);
        w[1] = Want(ECRECOVER, b.b1Sig1, F_C);
        w[2] = Want(ECRECOVER, b.b1Possession, F_C);
        w[3] = Want(P256_PRECOMPILE, b.b2Sig0, F_R);
        w[4] = Want(ECRECOVER, b.b2Sig1, F_R);
        w[5] = Want(SLH_VERIFIER, b.slh0, F_C);
        w[6] = Want(SLH_VERIFIER, b.slh1, F_C);
        w[7] = Want(P256_PRECOMPILE, badIn, F_I);
        w[8] = Want(P256_PRECOMPILE, b.pv, F_I);
        w[9] = Want(P256_PRECOMPILE, _negativeVector(), F_I);
    }

    /// @dev The known vector with the lowest bit of its hash flipped: the input a backend that accepted the known
    /// vector must refuse before its verdict on a signature counts (spec 5.2).
    function _negativeVector() internal pure returns (bytes memory) {
        return abi.encodePacked(UPD_PV_H ^ bytes32(uint256(1)), UPD_PV_R, UPD_PV_S, UPD_PV_X, UPD_PV_Y);
    }

    function _wantBothBackendsRevert(Bundle memory b) internal pure returns (Want[] memory w) {
        w = new Want[](3);
        w[0] = Want(P256_PRECOMPILE, b.b1Sig0, F_C);
        w[1] = Want(P256_PRECOMPILE, b.pv, F_C);
        w[2] = Want(P256_SOFT, b.b1Sig0, F_C);
    }

    // =============================================================================================== bundle

    function _bundle() internal returns (Bundle memory b) {
        Acct memory a = _updNoReserve("trace-pre", 3, [uint8(1), 3, 4, 0]);
        b.acct = a.addr;
        b.c = _updBuild(a, _specs2(_replaceSpec(0, 1, 2, 3), _reserveSpec(0, 1, 3)), _updateNonce(a.addr), "trace-pre");
        b.sp = _spendOn(b.c.models[2], 0, 1, _payCalls(), _nonce(a.addr));
        b.data = _updBundle(b.c, b.sp);
        _assertBundleShape(b);
        _fillInputs(b);
    }

    /// @dev The expected lists hold for this shape only: P-256 then secp256k1 in every pair, a secp256k1 candidate in
    /// block 1, two proofs in block 2.
    function _assertBundleShape(Bundle memory b) internal pure {
        BlockRec memory r1 = b.c.recs[0];
        BlockRec memory r2 = b.c.recs[1];
        assertEq(b.c.recs.length, 2, "fixture: block count");
        assertEq(r1.op, OP_REPLACE, "fixture: block 1 is not a REPLACE");
        assertEq(r1.u.newKind, CurveSigner.KIND_SECP256K1_RAW, "fixture: block 1 candidate kind");
        assertEq(r2.op, OP_INIT_RESERVE, "fixture: block 2 is not op 4");
        assertTrue(r2.reserve, "fixture: block 2 is not a reserve block");
        assertEq(b.c.reserves[1].proofs.length, 2, "fixture: block 2 (mask 3) does not carry two proofs");
        assertEq(r2.slhIn.length, 2, "fixture: block 2 SLH inputs");
        _assertPairKinds(r1.u.opening.kind0, r1.u.opening.kind1, "fixture: block 1 pair kinds");
        _assertPairKinds(r2.u.opening.kind0, r2.u.opening.kind1, "fixture: block 2 pair kinds");
        _assertPairKinds(b.sp.opening.kind0, b.sp.opening.kind1, "fixture: spend pair kinds");
    }

    function _assertPairKinds(uint8 k0, uint8 k1, string memory what) internal pure {
        assertEq(k0, CurveSigner.KIND_P256_RAW, what);
        assertEq(k1, CurveSigner.KIND_SECP256K1_RAW, what);
    }

    function _fillInputs(Bundle memory b) internal pure {
        address acct = b.acct;
        BlockRec memory r1 = b.c.recs[0];
        BlockRec memory r2 = b.c.recs[1];
        SpendOp memory sp = b.sp;
        b.pv = abi.encodePacked(UPD_PV_H, UPD_PV_R, UPD_PV_S, UPD_PV_X, UPD_PV_Y);
        b.b1Sig0 = _sigInput(
            r1.u.opening.kind0, r1.u.opening.key0, openingVote(acct, r1.digest, r1.u.opening, 0), r1.u.sig0, acct
        );
        b.b1Sig1 = _sigInput(
            r1.u.opening.kind1, r1.u.opening.key1, openingVote(acct, r1.digest, r1.u.opening, 1), r1.u.sig1, acct
        );
        b.b1Possession = _sigInput(r1.u.newKind, r1.u.newKey, r1.digest, r1.u.newSig, acct);
        b.b2Sig0 = _sigInput(
            r2.u.opening.kind0, r2.u.opening.key0, openingVote(acct, r2.digest, r2.u.opening, 0), r2.u.sig0, acct
        );
        b.b2Sig1 = _sigInput(
            r2.u.opening.kind1, r2.u.opening.key1, openingVote(acct, r2.digest, r2.u.opening, 1), r2.u.sig1, acct
        );
        b.slh0 = r2.slhIn[0];
        b.slh1 = r2.slhIn[1];
        b.spSig0 =
            _sigInput(sp.opening.kind0, sp.opening.key0, openingVote(acct, sp.digest, sp.opening, 0), sp.sig0, acct);
        b.spSig1 =
            _sigInput(sp.opening.kind1, sp.opening.key1, openingVote(acct, sp.digest, sp.opening, 1), sp.sig1, acct);
    }

    /// @dev A copy of the bundle with the 32 bytes of r of the first spend signature set to zero, and the verifier
    /// input of that signature.
    function _spendSig0WithRZero(Bundle memory b) internal pure returns (bytes memory bad, bytes memory badIn) {
        uint256 at = _bodyAt(b.c) - 4 + CurveOps.spendLayout(b.sp).sig0.rAt;
        assertEq(CurveOps.wordAt(b.data, at), b.sp.sig0.r, "fixture: r of the first spend signature is not there");
        assertTrue(b.sp.sig0.r != 0, "fixture: r of the first spend signature is already zero");
        bad = bytes.concat(b.data);
        for (uint256 i = 0; i < 32; i++) {
            bad[at + i] = 0;
        }
        ESig memory s0 = b.sp.sig0;
        ESig memory z = ESig(s0.kind, s0.authenticatorData, s0.fields, bytes32(0), s0.s);
        badIn = _sigInput(
            b.sp.opening.kind0, b.sp.opening.key0, openingVote(b.acct, b.sp.digest, b.sp.opening, 0), z, b.acct
        );
        assertTrue(keccak256(badIn) != keccak256(b.spSig0), "fixture: the altered input equals the valid one");
    }

    // ============================================================================================ recording

    /// @dev Whether `t` answers `input` with exactly the 32-byte word 1 (spec 5.2: the only valid answer).
    function _answersValid(address t, bytes memory input) internal view returns (bool) {
        (bool ok, bytes memory ret) = t.staticcall(input);
        return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
    }

    function _before(address acct) internal view returns (Before memory p) {
        p.code100 = P256_PRECOMPILE.codehash;
        p.codeSoft = P256_SOFT.codehash;
        p.state = _state(acct);
        p.balance = acct.balance;
    }

    /// @dev The bundle applies at callvalue 0 to `fin`, under its own state diff.
    function _recordApplied(address acct, bytes memory data, uint256 fin)
        internal
        returns (VmSafe.AccountAccess[] memory d)
    {
        vm.startStateDiffRecording();
        (bool ok, bytes memory ret) = acct.call(data);
        d = vm.stopAndReturnStateDiff();
        if (!ok) emit log_named_bytes("unexpected revert data", ret);
        assertTrue(ok, "trace: the bundle is rejected");
        assertEq(_state(acct), fin, "trace: state word after the bundle");
    }

    /// @dev The bundle reverts with exactly BadAuth at `value`, under its own state diff; the state word is unchanged.
    function _recordRejected(address acct, bytes memory data, uint256 value, Before memory pre)
        internal
        returns (VmSafe.AccountAccess[] memory d)
    {
        vm.startStateDiffRecording();
        _expectRevert(acct, value, data, errBadAuth());
        d = vm.stopAndReturnStateDiff();
        assertEq(_state(acct), pre.state, "trace: a rejected bundle changed the state word");
    }

    /// @dev The snapshot gives back the code of 0x100 and P256_SOFT, the state word and the balance of the account.
    function _restore(uint256 id, address acct, Before memory pre) internal {
        assertTrue(vm.revertToStateAndDelete(id), "fixture: snapshot not restored");
        assertEq(P256_PRECOMPILE.codehash, pre.code100, "restore: code of 0x100");
        assertEq(P256_SOFT.codehash, pre.codeSoft, "restore: code of P256_SOFT");
        assertEq(_state(acct), pre.state, "restore: state word");
        assertEq(acct.balance, pre.balance, "restore: account balance");
    }

    // ============================================================================================== checks

    function _isCallKind(VmSafe.AccountAccess memory x) internal pure returns (bool) {
        return x.kind == VmSafe.AccountAccessKind.Call || x.kind == VmSafe.AccountAccessKind.StaticCall;
    }

    /// @dev 0x01, 0x03 - 0x11, 0x100, P256_SOFT, SLH_VERIFIER (0x02 is a hash, not a verifier).
    function _isVerifierAddress(address t) internal pure returns (bool) {
        uint160 v = uint160(t);
        return v == 1 || (v >= 3 && v <= 0x11) || v == 0x100 || t == P256_SOFT || t == SLH_VERIFIER;
    }

    /// @dev A call made by the core of `acct`: by the clone's frames (sender `acct`) or by C (sender CHECKS).
    function _isCoreCaller(address from, address acct) internal pure returns (bool) {
        return from == acct || from == CoreFrames.CHECKS;
    }

    /// @dev The CALL and STATICCALL entries of `d` made by the core of `acct` to a verifier address, in diff order.
    function _projection(VmSafe.AccountAccess[] memory d, address acct)
        internal
        pure
        returns (VmSafe.AccountAccess[] memory got)
    {
        uint256 n;
        for (uint256 i = 0; i < d.length; i++) {
            if (_isCallKind(d[i]) && _isCoreCaller(d[i].accessor, acct) && _isVerifierAddress(d[i].account)) n++;
        }
        got = new VmSafe.AccountAccess[](n);
        n = 0;
        for (uint256 i = 0; i < d.length; i++) {
            if (_isCallKind(d[i]) && _isCoreCaller(d[i].accessor, acct) && _isVerifierAddress(d[i].account)) {
                got[n++] = d[i];
            }
        }
    }

    /// @dev The projection of `d` on the core of `acct` is exactly `w`: count, then for each entry STATICCALL, caller
    /// and frame (`_frameOf`: the clone for I and R, CHECKS for C), target, call data (bytes and hash) and whether it
    /// belongs to a reverted frame. The core's plumbing (one jump to R, R's STATICCALLs to C and initHash(), C's closed
    /// list) is checked by `CoreFrames.checkOperation` (spec §5.1, lines 1365-1388, 1410-1415; C: lines 1262-1263).
    function _assertTrace(
        VmSafe.AccountAccess[] memory d,
        address acct,
        Want[] memory w,
        bool rejected,
        string memory label
    ) internal pure {
        CoreFrames.checkOperation(d, acct);
        uint64 base = _accountFrameDepth(d, acct);
        VmSafe.AccountAccess[] memory got = _projection(d, acct);
        assertEq(got.length, w.length, string.concat("trace (", label, "): verifier call count"));
        for (uint256 i = 0; i < w.length; i++) {
            string memory at = string.concat("trace (", label, ") entry ", vm.toString(i), ": ");
            VmSafe.AccountAccess memory x = got[i];
            assertTrue(x.kind == VmSafe.AccountAccessKind.StaticCall, string.concat(at, "not a STATICCALL"));
            assertEq(x.accessor, w[i].from == F_C ? CoreFrames.CHECKS : acct, string.concat(at, "caller"));
            assertEq(_frameOf(x, acct, base), w[i].from, string.concat(at, "frame"));
            assertEq(x.account, w[i].to, string.concat(at, "target"));
            assertEq(x.data, w[i].data, string.concat(at, "call data"));
            assertEq(keccak256(x.data), keccak256(w[i].data), string.concat(at, "call data hash"));
            assertEq(x.reverted, rejected, string.concat(at, "reverted flag"));
        }
    }

    /// @dev Every call to a verifier address not made by the core of `acct` (the clone's frames or C) is made by
    /// P256_SOFT or SLH_VERIFIER, one call level below the latest call of the core to that backend. With
    /// `requireSome`, at least one such call exists.
    function _assertNested(VmSafe.AccountAccess[] memory d, address acct, bool requireSome) internal {
        uint256 nested;
        for (uint256 i = 0; i < d.length; i++) {
            VmSafe.AccountAccess memory x = d[i];
            if (!_isCallKind(x) || !_isVerifierAddress(x.account) || _isCoreCaller(x.accessor, acct)) continue;
            assertTrue(
                x.accessor == P256_SOFT || x.accessor == SLH_VERIFIER,
                "trace: a verifier call by neither the account nor its backends"
            );
            bool found;
            uint64 outer;
            for (uint256 j = i; j > 0; j--) {
                VmSafe.AccountAccess memory y = d[j - 1];
                if (_isCallKind(y) && _isCoreCaller(y.accessor, acct) && y.account == x.accessor) {
                    found = true;
                    outer = y.depth;
                    break;
                }
            }
            assertTrue(found, "trace: a backend call with no enclosing call of the account");
            assertGt(x.depth, outer, "trace: a backend call not below the account's call");
            nested++;
        }
        emit log_named_uint("verifier calls made inside a backend", nested);
        if (requireSome) assertGt(nested, 0, "trace: no verifier call made inside a backend");
    }

    /// @dev The model of the exact trace oracle follows the backend that answers: under Prague the software verifier
    /// installed at 0x100, under Osaka the native precompile itself.
    function test_traceOracle_P256ModelUsesBothSuccessfulBackendAnswers() public {
        bool native = _p256Native();
        Bundle memory b = _bundle();
        Before memory pre = _before(b.acct);
        Attr memory at = _attr(b.acct, b.c.recs, b.c.recs.length, b.sp);

        {
            uint256 id = vm.snapshotState();
            _installP256Model(native);
            Expect memory e = _expectFull(at, b.data);
            VmSafe.AccountAccess[] memory d = _recordApplied(b.acct, b.data, _finalState(pre.state, b.c));
            _restore(id, b.acct, pre);
            _assertTrace(d, b.acct, e, false);
        }
        {
            uint256 id = vm.snapshotState();
            _installP256Model(native);
            (bytes memory bad,) = _spendSig0WithRZero(b);
            Expect memory e = _expect(at, bad, _step(S_SIG0));
            VmSafe.AccountAccess[] memory d = _recordRejected(b.acct, bad, 0, pre);
            _restore(id, b.acct, pre);
            _assertTrace(d, b.acct, e, true);
        }
    }
}

/// @notice Properties of the exact trace oracle of UpdateSpendBase (`_expect`, `_expectFull`, `_observed`,
/// `_traceVerdict`), shown on real traces of SEL_UPDATE_SPEND bundles: each intact trace is accepted, and each trace
/// edited in one named way (a verifier call removed, redirected, reordered, given another input, attributed to another
/// frame of the core, or an extra call appended) is refused. Before an edited trace is read, the test asserts that the edit changed exactly the named
/// entry and nothing else, that the source trace is left as it was, and that the edited trace differs from the source
/// in bytes and in keccak256; the same holds for every altered calldata a source is recorded from.
/// @dev Sources, each on its own account and recorded at callvalue 0 in a restored snapshot:
/// possession: secp256k1 twins (kinds 4/3, n = 3, slots 0 and 2), two REPLACE blocks by the distinct pair, a byte of r
/// of the possession signature of block 2 altered (BadAuth at that step). proof: the same configuration, block 2 is op 4
/// 0->1, a byte of the proof signature altered (BadAuth at proof 0). twin: block 2 signed by the twins (BadAuth before
/// any verifier call of block 2). p256: P-256 twins (kinds 1/2, n = 4, slots 1 and 3), the distinct pair is secp256k1
/// then P-256, the bundle applies. scalar: one block, then a spend whose second signature has r = 0 (BadAuth at that
/// signature); P-256 at that slot, and in the second case of its test secp256k1.
contract UpdateSpendTraceOraclePropertyTest is UpdateSpendTwinBase {
    string internal constant BAD_ACCEPTED = "trace property: bad trace accepted";
    string internal constant GOOD_REFUSED = "trace property: good trace refused";

    uint8 internal constant E_DROP = 0;
    uint8 internal constant E_REPLACE = 1;
    uint8 internal constant E_SWAP = 2;
    uint8 internal constant E_APPEND = 3;

    /// @dev A source: the traced view, the bytes sent, the step that fails, the recorded diff and the exact verifier
    /// input of the defective step as sent (empty when the step makes no call or there is no defect).
    struct Src {
        Attr at;
        bytes data;
        Step s;
        VmSafe.AccountAccess[] d;
        bytes32 dHash;
        bytes defect;
    }

    /// @dev One edit of a trace, on the CALL and STATICCALL entries of the account (`p` is an index among them).
    struct Edit {
        uint8 op;
        uint256 p;
        uint256 count;
    }

    // ========================================================================================= intact traces

    function test_traceOracle_PRE2_appliedTraceMatchesTheFullModel() public {
        Src memory t = _srcP256();
        (VCall[] memory obs, uint256 others) = _observed(t.d, t.at.acct, false);
        Expect memory e = _expectFull(t.at, t.data);
        (uint8 code, uint256 at) = _traceVerdict(obs, others, e);
        assertEq(code, T_MATCH, "trace: the applied trace does not match the full model");
        assertEq(at, obs.length, "trace: divergence index of a matching trace");
        assertEq(obs.length, 14, "trace: verifier calls of the applied bundle");
        assertEq(e.seq.length, 14, "trace: expected calls of the applied bundle");
        assertEq(e.tail.length, 0, "trace: an optional call in an applied bundle");
        _assertTrace(t.d, t.at.acct, e, false);
    }

    function test_traceOracle_GC1_possessionTraceAccepted() public {
        Src memory t = _srcPossession();
        assertTrue(_traceOk(t.d, t.at, t.data, t.s), GOOD_REFUSED);
    }

    function test_traceOracle_GC2_proofTraceAccepted() public {
        Src memory t = _srcProof();
        assertTrue(_traceOk(t.d, t.at, t.data, t.s), GOOD_REFUSED);
    }

    function test_traceOracle_GC3_twinTraceAccepted() public {
        Src memory t = _srcTwin();
        assertTrue(_traceOk(t.d, t.at, t.data, t.s), GOOD_REFUSED);
    }

    function test_traceOracle_GC4_appliedP256TraceAccepted() public {
        Src memory t = _srcP256();
        assertTrue(_traceOkFull(t.d, t.at, t.data), GOOD_REFUSED);
    }

    /// @dev P-256 at the defective slot: its whole group (0x100 with I, the known vector, P256_SOFT with I) is expected
    /// and present. secp256k1 at that slot: the input is out of domain, its call is optional, and the trace without it
    /// is accepted.
    function test_traceOracle_GC5_outOfDomainScalarTraceAccepted() public {
        Src memory t = _srcScalar(CurveSigner.KIND_P256_RAW);
        Expect memory e = _expect(t.at, t.data, t.s);
        assertEq(e.seq.length, 9, "trace: expected calls with a P-256 defect");
        assertEq(e.tail.length, 0, "trace: an optional call with a P-256 defect");
        assertEq(e.seq[6].to, address(0x100), "trace: the P-256 defect does not start on 0x100");
        assertEq(e.seq[6].input, keccak256(t.defect), "trace: the P-256 defect input");
        assertEq(e.seq[7].to, address(0x100), "trace: the known vector is not expected");
        assertEq(e.seq[8].to, P256_SOFT, "trace: the fallback is not expected");
        assertEq(e.seq[8].input, keccak256(t.defect), "trace: the fallback input");
        assertTrue(_traceOk(t.d, t.at, t.data, t.s), GOOD_REFUSED);

        Src memory k = _srcScalar(CurveSigner.KIND_SECP256K1_RAW);
        SpendOp memory sp = k.at.sp;
        ESig memory bad = _withR(sp.sig1, bytes32(0));
        assertFalse(
            _inDomain(
                sp.opening.kind1, sp.opening.key1, openingVote(k.at.acct, sp.digest, sp.opening, 1), bad, k.at.acct
            ),
            "fixture: r = 0 in domain"
        );
        Expect memory ek = _expect(k.at, k.data, k.s);
        assertEq(ek.seq.length, 4, "trace: expected calls with a secp256k1 defect");
        assertEq(ek.tail.length, 1, "trace: the secp256k1 defect is not optional");
        assertEq(ek.tail[0].to, address(1), "trace: the optional call is not on 0x01");
        (VCall[] memory obs,) = _observed(k.d, k.at.acct, true);
        assertEq(obs.length, ek.seq.length, "trace: the secp256k1 source has a final 0x01 call");
        assertTrue(_traceOk(k.d, k.at, k.data, k.s), GOOD_REFUSED);
    }

    function test_traceOracle_rejectsUnknownKindAndTruncatedReachedFields() public {
        Src memory t = _srcScalar(CurveSigner.KIND_SECP256K1_RAW);
        uint256 body = _attrBlockAt(t.at, t.at.recs.length);
        uint256 rAt = _spendSigAt(t.at.sp, body).r1;
        bytes memory cut = _cutOut(t.data, 0, rAt + 63);
        this.buildTraceExpectation(t.at, cut, _step(S_BEFORE));
        _expectModelRevert(t.at, cut, t.s, "oracle: read past the calldata");

        t.at.sp.opening.kind1 = type(uint8).max;
        _expectModelRevert(t.at, t.data, t.s, "oracle: unknown signature kind");

        Src memory proof = _srcProof();
        uint256 end =
            _attrBlockAt(proof.at, proof.at.target) + proof.at.recs[proof.at.target].proofAt[0] + 33 + SLH_SIG_LEN;
        cut = _cutOut(proof.data, 0, end - 1);
        this.buildTraceExpectation(proof.at, cut, _step(S_BEFORE));
        _expectModelRevert(proof.at, cut, proof.s, "oracle: read past the calldata");
        _expectModelRevert(proof.at, proof.data, _proofStep(1), "oracle: no such proof");
    }

    function buildTraceExpectation(Attr memory at, bytes memory data, Step memory step) external view {
        _expect(at, data, step);
    }

    function _expectModelRevert(Attr memory at, bytes memory data, Step memory step, string memory reason) internal {
        _expectRevert(
            address(this),
            0,
            abi.encodeCall(this.buildTraceExpectation, (at, data, step)),
            abi.encodeWithSignature("Error(string)", reason)
        );
    }

    function test_traceOracle_optionalSecpTailMustBeExact() public {
        Src memory t = _srcScalar(CurveSigner.KIND_SECP256K1_RAW);
        address acct = t.at.acct;
        uint256 p = _callIndexes(t.d, acct).length;
        VmSafe.AccountAccessKind kind = VmSafe.AccountAccessKind.StaticCall;
        VmSafe.AccountAccess[] memory full = _appendCall(t.d, acct, kind, address(1), 0, t.defect);
        _assertNamed(full, acct, p, address(1), t.defect, "exact optional call");
        assertTrue(_traceOk(t.d, t.at, t.data, t.s), GOOD_REFUSED);
        assertTrue(_traceOk(full, t.at, t.data, t.s), GOOD_REFUSED);

        _refused(t, _replaceCall(full, acct, p, address(0x100), t.defect), Edit(E_APPEND, p, 1), "wrong tail target");
        _refused(
            t, _replaceCall(full, acct, p, address(1), _spendSig0Input(t)), Edit(E_APPEND, p, 1), "wrong tail input"
        );
        for (uint256 len = 0; len < t.defect.length; len++) {
            bytes memory cut = _cutOut(t.defect, 0, len);
            assertFalse(_traceOk(_replaceCall(full, acct, p, address(1), cut), t.at, t.data, t.s), BAD_ACCEPTED);
        }
        assertFalse(_traceOk(_swapCalls(full, acct, p - 1), t.at, t.data, t.s), BAD_ACCEPTED);
        assertFalse(_traceOk(_appendCall(full, acct, kind, address(1), 0, t.defect), t.at, t.data, t.s), BAD_ACCEPTED);
        assertFalse(_traceOk(_dropCalls(full, acct, p - 1, 1), t.at, t.data, t.s), BAD_ACCEPTED);
    }

    // ========================================================================================= edited traces

    function test_traceOracle_PT01_possessionCallRemoved() public {
        Src memory t = _srcPossession();
        _assertNamed(t.d, t.at.acct, 5, address(1), t.defect, "PT-01 possession call");
        _refused(t, _dropCalls(t.d, t.at.acct, 5, 1), Edit(E_DROP, 5, 1), "PT-01");
    }

    function test_traceOracle_PT02_proofCallRemoved() public {
        Src memory t = _srcProof();
        _assertNamed(t.d, t.at.acct, 5, SLH_VERIFIER, t.defect, "PT-02 proof call");
        _refused(t, _dropCalls(t.d, t.at.acct, 5, 1), Edit(E_DROP, 5, 1), "PT-02");
    }

    function test_traceOracle_PT03_possessionInputIsTheValidOne() public {
        Src memory t = _srcPossession();
        BlockRec memory r = t.at.recs[1];
        bytes memory valid = _sigInput(r.u.newKind, r.u.newKey, r.digest, r.u.newSig, t.at.acct);
        _assertNamed(t.d, t.at.acct, 5, address(1), t.defect, "PT-03 possession call");
        _refused(t, _replaceCall(t.d, t.at.acct, 5, address(1), valid), Edit(E_REPLACE, 5, 1), "PT-03");
    }

    function test_traceOracle_PT04_knownVectorOn0x100Appended() public {
        Src memory t = _srcTwin();
        bytes memory pv = _knownVector();
        VmSafe.AccountAccess[] memory m =
            _appendCall(t.d, t.at.acct, VmSafe.AccountAccessKind.StaticCall, address(0x100), 0, pv);
        _assertNamedKind(m, t.at.acct, 3, VmSafe.AccountAccessKind.StaticCall, address(0x100), pv, "PT-04 appended");
        _refused(t, m, Edit(E_APPEND, 3, 1), "PT-04");
    }

    function test_traceOracle_PT05_knownVectorOnSoftAppended() public {
        Src memory t = _srcTwin();
        bytes memory pv = _knownVector();
        VmSafe.AccountAccess[] memory m =
            _appendCall(t.d, t.at.acct, VmSafe.AccountAccessKind.StaticCall, P256_SOFT, 0, pv);
        _assertNamedKind(m, t.at.acct, 3, VmSafe.AccountAccessKind.StaticCall, P256_SOFT, pv, "PT-05 appended");
        _refused(t, m, Edit(E_APPEND, 3, 1), "PT-05");
    }

    function test_traceOracle_PT06_firstEcrecoverCallRedirectedTo0x100() public {
        Src memory t = _srcP256();
        bytes memory in0 = _blockSig0Input(t, 0);
        _assertNamed(t.d, t.at.acct, 0, address(1), in0, "PT-06 first call");
        _refusedFull(t, _replaceCall(t.d, t.at.acct, 0, address(0x100), in0), Edit(E_REPLACE, 0, 1), "PT-06");
    }

    function test_traceOracle_PT07_firstTwoCallsSwapped() public {
        Src memory t = _srcP256();
        _assertNamed(t.d, t.at.acct, 0, address(1), _blockSig0Input(t, 0), "PT-07 first call");
        _assertNamed(t.d, t.at.acct, 1, address(0x100), _blockSig1Input(t, 0), "PT-07 second call");
        _refusedFull(t, _swapCalls(t.d, t.at.acct, 0), Edit(E_SWAP, 0, 2), "PT-07");
    }

    function test_traceOracle_PT08_firstPrefixCallRepeated() public {
        Src memory t = _srcTwin();
        bytes memory in0 = _blockSig0Input(t, 0);
        _assertNamed(t.d, t.at.acct, 0, address(1), in0, "PT-08 first call");
        VmSafe.AccountAccess[] memory m =
            _appendCall(t.d, t.at.acct, VmSafe.AccountAccessKind.StaticCall, address(1), 0, in0);
        _assertNamedKind(m, t.at.acct, 3, VmSafe.AccountAccessKind.StaticCall, address(1), in0, "PT-08 appended");
        _refused(t, m, Edit(E_APPEND, 3, 1), "PT-08");
    }

    function test_traceOracle_PT09_firstKnownVectorCallRemoved() public {
        Src memory t = _srcP256();
        _assertNamed(t.d, t.at.acct, 2, address(0x100), _knownVector(), "PT-09 first known-vector call");
        _refusedFull(t, _dropCalls(t.d, t.at.acct, 2, 1), Edit(E_DROP, 2, 1), "PT-09");
    }

    function test_traceOracle_PT10_operationalCallAppended() public {
        Src memory t = _srcTwin();
        bytes memory obsData = abi.encodeCall(BundleProbe.observe, ());
        VmSafe.AccountAccess[] memory m =
            _appendCall(t.d, t.at.acct, VmSafe.AccountAccessKind.Call, address(updProbe), UPD_PROBE_VALUE, obsData);
        _assertNamedKind(m, t.at.acct, 3, VmSafe.AccountAccessKind.Call, address(updProbe), obsData, "PT-10 appended");
        _refused(t, m, Edit(E_APPEND, 3, 1), "PT-10");
    }

    function test_traceOracle_PT11_finalP256GroupRemoved() public {
        Src memory t = _srcScalar(CurveSigner.KIND_P256_RAW);
        _assertNamed(t.d, t.at.acct, 5, address(1), _spendSig0Input(t), "PT-11 spend sig0");
        _assertNamed(t.d, t.at.acct, 6, address(0x100), t.defect, "PT-11 spend sig1 on 0x100");
        _assertNamed(t.d, t.at.acct, 7, address(0x100), _knownVector(), "PT-11 spend sig1 known vector");
        _assertNamed(t.d, t.at.acct, 8, P256_SOFT, t.defect, "PT-11 spend sig1 fallback");
        _refused(t, _dropCalls(t.d, t.at.acct, 6, 3), Edit(E_DROP, 6, 3), "PT-11");
    }

    /// @dev The frame of each verifier call is part of the trace (spec §5.1, line 1360; §7.4, lines 2900-2902 and
    /// 2913-2919; §4.1, lines 762-766). PT-12: the first check of block 1, made by C, shown as made by the account
    /// frame I, with the same target and input.
    function test_traceOracle_PT12_blockCheckMovedFromCToTheAccountFrame() public {
        Src memory t = _srcP256();
        bytes memory in0 = _blockSig0Input(t, 0);
        _assertNamed(t.d, t.at.acct, 0, address(1), in0, "PT-12 first call");
        uint64 base = _accountFrameDepth(t.d, t.at.acct);
        _assertCaller(t.d, t.at.acct, 0, CoreFrames.CHECKS, base + 3, "PT-12 first call");
        VmSafe.AccountAccess[] memory m = _reattributeCall(t.d, t.at.acct, 0, t.at.acct, base + 1);
        _refusedFull(t, m, Edit(E_REPLACE, 0, 1), "PT-12");
    }

    /// @dev PT-13: the first signature of the INIT_RESERVE pair, made by R, shown as made by C.
    function test_traceOracle_PT13_reservePairCheckMovedFromRToC() public {
        Src memory t = _srcProof();
        uint64 base = _accountFrameDepth(t.d, t.at.acct);
        _assertCaller(t.d, t.at.acct, 3, t.at.acct, base + 2, "PT-13 reserve pair sig0");
        _refused(t, _reattributeCall(t.d, t.at.acct, 3, CoreFrames.CHECKS, base + 3), Edit(E_REPLACE, 3, 1), "PT-13");
    }

    /// @dev PT-14: the proof call, made by C, shown as made by R (the cold frame of the clone).
    function test_traceOracle_PT14_proofCheckMovedFromCToR() public {
        Src memory t = _srcProof();
        _assertNamed(t.d, t.at.acct, 5, SLH_VERIFIER, t.defect, "PT-14 proof call");
        uint64 base = _accountFrameDepth(t.d, t.at.acct);
        _assertCaller(t.d, t.at.acct, 5, CoreFrames.CHECKS, base + 3, "PT-14 proof call");
        _refused(t, _reattributeCall(t.d, t.at.acct, 5, t.at.acct, base + 2), Edit(E_REPLACE, 5, 1), "PT-14");
    }

    /// @dev PT-15: the first check of the final spend, made by the account frame I, shown as made by C.
    function test_traceOracle_PT15_spendCheckMovedFromTheAccountFrameToC() public {
        Src memory t = _srcScalar(CurveSigner.KIND_P256_RAW);
        _assertNamed(t.d, t.at.acct, 5, address(1), _spendSig0Input(t), "PT-15 spend sig0");
        uint64 base = _accountFrameDepth(t.d, t.at.acct);
        _assertCaller(t.d, t.at.acct, 5, t.at.acct, base + 1, "PT-15 spend sig0");
        _refused(t, _reattributeCall(t.d, t.at.acct, 5, CoreFrames.CHECKS, base + 3), Edit(E_REPLACE, 5, 1), "PT-15");
    }

    /// @dev PT-16: the first signature of the INIT_RESERVE pair, made by R, shown as made by I: the same sender, the
    /// clone, at another depth.
    function test_traceOracle_PT16_reservePairCheckMovedFromRToTheAccountFrame() public {
        Src memory t = _srcProof();
        uint64 base = _accountFrameDepth(t.d, t.at.acct);
        _assertCaller(t.d, t.at.acct, 3, t.at.acct, base + 2, "PT-16 reserve pair sig0");
        _refused(t, _reattributeCall(t.d, t.at.acct, 3, t.at.acct, base + 1), Edit(E_REPLACE, 3, 1), "PT-16");
    }

    /// @dev PT-17: the first check of the final spend, made by I, shown as made by R: the same sender, the clone, at
    /// another depth.
    function test_traceOracle_PT17_spendCheckMovedFromTheAccountFrameToR() public {
        Src memory t = _srcScalar(CurveSigner.KIND_P256_RAW);
        _assertNamed(t.d, t.at.acct, 5, address(1), _spendSig0Input(t), "PT-17 spend sig0");
        uint64 base = _accountFrameDepth(t.d, t.at.acct);
        _assertCaller(t.d, t.at.acct, 5, t.at.acct, base + 1, "PT-17 spend sig0");
        _refused(t, _reattributeCall(t.d, t.at.acct, 5, t.at.acct, base + 2), Edit(E_REPLACE, 5, 1), "PT-17");
    }

    /// @dev PT-18: the first check of the final spend, sent by the clone from a depth that is no frame of the core.
    function test_traceOracle_PT18_spendCheckAtADepthOutsideTheCore() public {
        Src memory t = _srcScalar(CurveSigner.KIND_P256_RAW);
        uint64 base = _accountFrameDepth(t.d, t.at.acct);
        _assertCaller(t.d, t.at.acct, 5, t.at.acct, base + 1, "PT-18 spend sig0");
        _refused(t, _reattributeCall(t.d, t.at.acct, 5, t.at.acct, base + 3), Edit(E_REPLACE, 5, 1), "PT-18");
    }

    /// @dev PT-19: a STATICCALL of the account frame I to the clone itself, appended to a rejected trace. Only R reads
    /// the clone, for initHash() (spec §5.1, lines 1421-1422). From I it is another call.
    function test_traceOracle_PT19_staticCallOfTheAccountFrameToTheClone() public {
        Src memory t = _srcTwin();
        bytes memory read = abi.encodePacked(CoreFrames.INIT_HASH_SELECTOR);
        _refused(t, _appendCoreStatic(t, t.at.acct, read, 1), Edit(E_APPEND, 3, 1), "PT-19");
    }

    /// @dev PT-20: a STATICCALL of the account frame I to C, appended to a rejected trace. Only R reaches C on these
    /// entries (spec §5.1, line 1413).
    function test_traceOracle_PT20_staticCallOfTheAccountFrameToC() public {
        Src memory t = _srcTwin();
        _refused(t, _appendCoreStatic(t, CoreFrames.CHECKS, hex"c0ffee", 1), Edit(E_APPEND, 3, 1), "PT-20");
    }

    /// @dev PT-21: a STATICCALL of R to the clone with another input than initHash(), appended to a rejected trace.
    /// Control: the same entry with exactly initHash(), and a STATICCALL of R to C, are the plumbing of the core and
    /// keep the trace accepted.
    function test_traceOracle_PT21_staticCallOfRToTheCloneWithAnotherInput() public {
        Src memory t = _srcTwin();
        bytes memory read = abi.encodePacked(CoreFrames.INIT_HASH_SELECTOR);
        assertTrue(_traceOk(_appendCoreStatic(t, t.at.acct, read, 2), t.at, t.data, t.s), GOOD_REFUSED);
        assertTrue(_traceOk(_appendCoreStatic(t, CoreFrames.CHECKS, hex"c0ffee", 2), t.at, t.data, t.s), GOOD_REFUSED);
        bytes memory other = abi.encodePacked(CoreFrames.INIT_HASH_SELECTOR, hex"00");
        _refused(t, _appendCoreStatic(t, t.at.acct, other, 2), Edit(E_APPEND, 3, 1), "PT-21");
    }

    /// @dev The trace of `t` with one more STATICCALL to `to` with `data`, sent by the clone from `levels` below the
    /// account frame: 1 for I, 2 for R.
    function _appendCoreStatic(Src memory t, address to, bytes memory data, uint64 levels)
        internal
        pure
        returns (VmSafe.AccountAccess[] memory m)
    {
        uint64 base = _accountFrameDepth(t.d, t.at.acct);
        m = _appendCall(t.d, t.at.acct, VmSafe.AccountAccessKind.StaticCall, to, 0, data);
        m[m.length - 1].accessor = t.at.acct;
        m[m.length - 1].depth = base + levels;
    }

    /// @dev Call p of the core of `acct` was made by `from` at `depth`.
    function _assertCaller(
        VmSafe.AccountAccess[] memory d,
        address acct,
        uint256 p,
        address from,
        uint64 depth,
        string memory label
    ) internal pure {
        VmSafe.AccountAccess memory x = d[_callIndexes(d, acct)[p]];
        assertEq(x.accessor, from, string.concat(label, ": caller"));
        assertEq(x.depth, depth, string.concat(label, ": depth"));
    }

    /// @dev The edit is checked first (`_assertTraceEdit`), then the rejected trace must be refused.
    function _refused(Src memory t, VmSafe.AccountAccess[] memory m, Edit memory e, string memory label) internal view {
        _assertTraceEdit(t.d, t.dHash, m, t.at.acct, e, label);
        assertFalse(_traceOk(m, t.at, t.data, t.s), BAD_ACCEPTED);
    }

    function _refusedFull(Src memory t, VmSafe.AccountAccess[] memory m, Edit memory e, string memory label)
        internal
        view
    {
        _assertTraceEdit(t.d, t.dHash, m, t.at.acct, e, label);
        assertFalse(_traceOkFull(m, t.at, t.data), BAD_ACCEPTED);
    }

    // =============================================================================================== sources

    function _srcPossession() internal returns (Src memory t) {
        Twin memory g = _twinCfg(4, 3, 3, 0, 2);
        Acct memory a = _twinAccount(g, "trace-possession");
        Case3 memory c = _case3(g, a, 2, 2, V_PLAIN);
        BlockRec memory r = c.p.recs[1];
        assertTrue(r.op == OP_REPLACE, "fixture: block 2 is not a REPLACE");
        uint256 at = _blockAt(c.p, 1) + r.newSigRAt + 7;
        t.data = _calldataEdit(c.dataP, c.p, 1, F_POSSESSION, at, 1, "possession source");
        t.at = _atP(a.addr, c, 1);
        t.s = _step(S_POSSESSION);
        ESig memory ps = _withR(r.u.newSig, bytes32(uint256(r.u.newSig.r) ^ (uint256(1) << 192)));
        t.defect = _sigInput(r.u.newKind, r.u.newKey, r.digest, ps, a.addr);
        t.d = _recordBadAuth(a.addr, t.data);
        t.dHash = keccak256(abi.encode(_callBlobs(t.d, a.addr)));
    }

    function _srcProof() internal returns (Src memory t) {
        Twin memory g = _twinCfg(4, 3, 3, 0, 2);
        Acct memory a = _twinAccount(g, "trace-proof");
        Case3 memory c = _case3(g, a, 2, 2, V_RESERVE);
        BlockRec memory r = c.p.recs[1];
        assertTrue(r.reserve, "fixture: block 2 is not op 4");
        assertEq(r.dks.length, 1, "fixture: block 2 does not carry one proof");
        assertEq(r.proofAt.length, 1, "fixture: block 2 proof offsets");
        assertEq(r.proofAt[0], r.proof0At, "fixture: the first proof offset");
        uint256 at = _blockAt(c.p, 1) + r.proof0At + 133;
        t.data = _calldataEdit(c.dataP, c.p, 1, F_PROOF_SIG, at, 1, "proof source");
        t.at = _atP(a.addr, c, 1);
        t.s = _proofStep(0);
        EPqSig memory p = c.p.reserves[1].proofs[0];
        bytes memory sig = bytes.concat(p.sig);
        sig[100] = bytes1(uint8(sig[100]) ^ 0x01);
        t.defect = abi.encodeCall(
            BindingSlhVerifierDouble.verifyPure, (abi.encodePacked(p.pk), bytes(""), abi.encodePacked(r.dks[0]), sig)
        );
        t.d = _recordBadAuth(a.addr, t.data);
        t.dHash = keccak256(abi.encode(_callBlobs(t.d, a.addr)));
    }

    function _srcTwin() internal returns (Src memory t) {
        Twin memory g = _twinCfg(4, 3, 3, 0, 2);
        Acct memory a = _twinAccount(g, "trace-twin");
        Case3 memory c = _case3(g, a, 2, 2, V_PLAIN);
        t.data = c.dataN;
        t.at = _atN(a.addr, c, 1);
        t.s = _step(S_BEFORE);
        t.d = _recordBadAuth(a.addr, t.data);
        t.dHash = keccak256(abi.encode(_callBlobs(t.d, a.addr)));
    }

    function _srcP256() internal returns (Src memory t) {
        Twin memory g = _twinCfg(1, 2, 4, 1, 3);
        Acct memory a = _twinAccount(g, "trace-p256");
        Case3 memory c = _case3(g, a, 2, 2, V_PLAIN);
        t.data = c.dataP;
        t.at = _atP(a.addr, c, 2);
        t.s = _step(S_BEFORE);
        (bool ok, bytes memory ret, VmSafe.AccountAccess[] memory d) = _recordCall(a.addr, 0, t.data);
        if (!ok) emit log_named_bytes("unexpected revert data", ret);
        assertTrue(ok, "source: the p256 bundle is rejected");
        t.d = d;
        t.dHash = keccak256(abi.encode(_callBlobs(d, a.addr)));
    }

    /// @dev Slots 1 and 2 twins of `kind`, slot 0 secp256k1; one block replacing slot 0, then the spend by slots 0 and
    /// 1 with r = 0 in its second signature.
    function _srcScalar(uint8 kind) internal returns (Src memory t) {
        Twin memory g = _twinCfg(kind, kind, 3, 1, 2);
        Acct memory a = _twinAccount(g, "trace-scalar");
        Final memory f = _final(g, a, 1);
        assertTrue(f.sd.sig1.r != 0, "fixture: r of the second spend signature is already zero");
        SpendOp memory s0 = f.sd;
        SpendOp memory sp = SpendOp(
            s0.validUntil, s0.opening, s0.sig0, _withR(s0.sig1, bytes32(0)), s0.calls, s0.nonce, s0.chainId, s0.digest
        );
        bytes32 h0 = keccak256(f.dp);
        bytes memory data = _updBundle(f.c, sp);
        uint256 at = _bodyAt(f.c) - 4 + CurveOps.spendLayout(f.sd).sig1.rAt;
        _assertCalldataEdit(f.dp, h0, data, at, 32, "scalar source");
        t.data = data;
        t.at = _attr(a.addr, f.c.recs, 1, sp);
        t.s = _step(S_SIG1);
        t.defect = _sigInput(
            sp.opening.kind1, sp.opening.key1, openingVote(a.addr, sp.digest, sp.opening, 1), sp.sig1, a.addr
        );
        t.d = _recordBadAuth(a.addr, t.data);
        t.dHash = keccak256(abi.encode(_callBlobs(t.d, a.addr)));
    }

    function _recordBadAuth(address acct, bytes memory data) internal returns (VmSafe.AccountAccess[] memory d) {
        bool ok;
        bytes memory ret;
        (ok, ret, d) = _recordCall(acct, 0, data);
        assertFalse(ok, "source: the bundle is accepted");
        assertEq(ret, errBadAuth(), "source: not exactly BadAuth");
    }

    function _withR(ESig memory s, bytes32 r) internal pure returns (ESig memory) {
        return ESig(s.kind, s.authenticatorData, s.fields, r, s.s);
    }

    function _knownVector() internal pure returns (bytes memory) {
        return abi.encodePacked(UPD_PV_H, UPD_PV_R, UPD_PV_S, UPD_PV_X, UPD_PV_Y);
    }

    function _blockSig0Input(Src memory t, uint256 b) internal pure returns (bytes memory) {
        BlockRec memory r = t.at.recs[b];
        return _sigInput(
            r.u.opening.kind0, r.u.opening.key0, openingVote(t.at.acct, r.digest, r.u.opening, 0), r.u.sig0, t.at.acct
        );
    }

    function _blockSig1Input(Src memory t, uint256 b) internal pure returns (bytes memory) {
        BlockRec memory r = t.at.recs[b];
        return _sigInput(
            r.u.opening.kind1, r.u.opening.key1, openingVote(t.at.acct, r.digest, r.u.opening, 1), r.u.sig1, t.at.acct
        );
    }

    function _spendSig0Input(Src memory t) internal pure returns (bytes memory) {
        SpendOp memory sp = t.at.sp;
        return _sigInput(
            sp.opening.kind0, sp.opening.key0, openingVote(t.at.acct, sp.digest, sp.opening, 0), sp.sig0, t.at.acct
        );
    }

    // ============================================================================================= edit checks

    /// @dev `field` of block b mutated in `orig` (`_updMutate`), checked by `_assertCalldataEdit`.
    function _calldataEdit(
        bytes memory orig,
        UpdChain memory c,
        uint256 b,
        uint8 field,
        uint256 from,
        uint256 len,
        string memory label
    ) internal pure returns (bytes memory m) {
        bytes32 h0 = keccak256(orig);
        m = _updMutate(orig, c, b, field);
        _assertCalldataEdit(orig, h0, m, from, len, label);
    }

    /// @dev `orig` still hashes to `h0`; `m` has its length, differs from it in bytes and in keccak256, and differs
    /// only inside [from, from + len), where at least one byte differs.
    function _assertCalldataEdit(
        bytes memory orig,
        bytes32 h0,
        bytes memory m,
        uint256 from,
        uint256 len,
        string memory label
    ) internal pure {
        assertEq(keccak256(orig), h0, string.concat(label, ": the original calldata changed"));
        assertEq(m.length, orig.length, string.concat(label, ": the altered calldata has another length"));
        assertNotEq(m, orig, string.concat(label, ": the altered calldata has the bytes of the original"));
        assertNotEq(keccak256(m), h0, string.concat(label, ": the altered calldata has the hash of the original"));
        bool inside;
        for (uint256 i = 0; i < m.length; i++) {
            if (m[i] == orig[i]) continue;
            assertTrue(i >= from && i < from + len, string.concat(label, ": a byte outside the named field changed"));
            inside = true;
        }
        assertTrue(inside, string.concat(label, ": no byte of the named field changed"));
    }

    /// @dev The edited trace `m` against the source `d`, on the CALL and STATICCALL entries of `acct`: the source
    /// still has the hash it had before the edit; the two lists differ in bytes and in keccak256; E_DROP removes
    /// exactly entries p.. p + count - 1; E_REPLACE changes entry p only, which differs from the source entry in bytes
    /// and in keccak256; E_SWAP exchanges entries p and p + 1, which differ from each other; E_APPEND adds one entry
    /// after the source entries. Every other entry is unchanged.
    function _assertTraceEdit(
        VmSafe.AccountAccess[] memory d,
        bytes32 dHash,
        VmSafe.AccountAccess[] memory m,
        address acct,
        Edit memory e,
        string memory label
    ) internal pure {
        bytes[] memory l0 = _callBlobs(d, acct);
        bytes[] memory l1 = _callBlobs(m, acct);
        bytes memory b0 = abi.encode(l0);
        bytes memory b1 = abi.encode(l1);
        assertEq(keccak256(b0), dHash, string.concat(label, ": the source trace changed"));
        assertNotEq(b1, b0, string.concat(label, ": the edited trace has the bytes of the source"));
        assertNotEq(keccak256(b1), keccak256(b0), string.concat(label, ": the edited trace has the hash of the source"));
        if (e.op == E_DROP) {
            assertEq(l1.length + e.count, l0.length, string.concat(label, ": entries removed"));
            for (uint256 i = 0; i < l1.length; i++) {
                assertEq(l1[i], l0[i < e.p ? i : i + e.count], string.concat(label, ": an entry kept changed"));
            }
        } else if (e.op == E_REPLACE) {
            assertEq(l1.length, l0.length, string.concat(label, ": entry count"));
            for (uint256 i = 0; i < l1.length; i++) {
                if (i != e.p) {
                    assertEq(l1[i], l0[i], string.concat(label, ": an entry other than the named one changed"));
                    continue;
                }
                assertNotEq(l1[i], l0[i], string.concat(label, ": the named entry keeps its bytes"));
                assertNotEq(
                    keccak256(l1[i]), keccak256(l0[i]), string.concat(label, ": the named entry keeps its hash")
                );
            }
        } else if (e.op == E_SWAP) {
            assertEq(l1.length, l0.length, string.concat(label, ": entry count"));
            assertNotEq(l0[e.p], l0[e.p + 1], string.concat(label, ": the swapped entries have the same bytes"));
            assertNotEq(
                keccak256(l0[e.p]), keccak256(l0[e.p + 1]), string.concat(label, ": the swapped entries have one hash")
            );
            for (uint256 i = 0; i < l1.length; i++) {
                uint256 j = i == e.p ? e.p + 1 : (i == e.p + 1 ? e.p : i);
                assertEq(l1[i], l0[j], string.concat(label, ": an entry is not where the swap puts it"));
            }
        } else {
            assertEq(l1.length, l0.length + 1, string.concat(label, ": entries appended"));
            assertEq(e.p, l0.length, string.concat(label, ": the appended index"));
            for (uint256 i = 0; i < l0.length; i++) {
                assertEq(l1[i], l0[i], string.concat(label, ": a source entry changed"));
            }
        }
    }

    /// @dev Entry p among the calls of `acct` is a STATICCALL to `to` with exactly `data` (bytes and hash).
    function _assertNamed(
        VmSafe.AccountAccess[] memory d,
        address acct,
        uint256 p,
        address to,
        bytes memory data,
        string memory label
    ) internal pure {
        _assertNamedKind(d, acct, p, VmSafe.AccountAccessKind.StaticCall, to, data, label);
    }

    function _assertNamedKind(
        VmSafe.AccountAccess[] memory d,
        address acct,
        uint256 p,
        VmSafe.AccountAccessKind kind,
        address to,
        bytes memory data,
        string memory label
    ) internal pure {
        uint256[] memory idx = _callIndexes(d, acct);
        assertLt(p, idx.length, string.concat(label, ": no such entry"));
        VmSafe.AccountAccess memory x = d[idx[p]];
        assertTrue(x.kind == kind, string.concat(label, ": call kind"));
        assertEq(x.account, to, string.concat(label, ": target"));
        assertEq(x.data, data, string.concat(label, ": call data"));
        assertEq(keccak256(x.data), keccak256(data), string.concat(label, ": call data hash"));
    }

    /// @dev Raw indexes in `d` of the CALL and STATICCALL entries of `acct`.
    function _callIndexes(VmSafe.AccountAccess[] memory d, address acct) internal pure returns (uint256[] memory idx) {
        uint64 base = _accountFrameDepth(d, acct);
        uint256 n;
        for (uint256 i = 0; i < d.length; i++) {
            if (_isObservedCall(d[i], acct, base)) n++;
        }
        idx = new uint256[](n);
        n = 0;
        for (uint256 i = 0; i < d.length; i++) {
            if (_isObservedCall(d[i], acct, base)) idx[n++] = i;
        }
    }

    function _callBlobs(VmSafe.AccountAccess[] memory d, address acct) internal pure returns (bytes[] memory b) {
        uint256[] memory idx = _callIndexes(d, acct);
        b = new bytes[](idx.length);
        for (uint256 i = 0; i < idx.length; i++) {
            VmSafe.AccountAccess memory x = d[idx[i]];
            b[i] = abi.encode(uint8(x.kind), x.account, x.accessor, x.value, x.data, x.reverted, x.depth);
        }
    }

    // ================================================================================================= edits

    /// @dev A new diff without the calls p.. p + count - 1 of `acct`; every other entry kept in order.
    function _dropCalls(VmSafe.AccountAccess[] memory d, address acct, uint256 p, uint256 count)
        internal
        pure
        returns (VmSafe.AccountAccess[] memory m)
    {
        uint256[] memory idx = _callIndexes(d, acct);
        require(p + count <= idx.length, "fixture: no such calls");
        uint64 base = _accountFrameDepth(d, acct);
        m = new VmSafe.AccountAccess[](d.length - count);
        uint256 n;
        for (uint256 i = 0; i < d.length; i++) {
            if (i >= idx[p] && i <= idx[p + count - 1] && _isObservedCall(d[i], acct, base)) continue;
            m[n++] = d[i];
        }
        require(n == m.length, "fixture: the dropped calls are not consecutive");
    }

    /// @dev A new diff where call p of `acct` is a copy with target `to` and call data `data`.
    function _replaceCall(VmSafe.AccountAccess[] memory d, address acct, uint256 p, address to, bytes memory data)
        internal
        pure
        returns (VmSafe.AccountAccess[] memory m)
    {
        uint256 raw = _callIndexes(d, acct)[p];
        m = _copyList(d, 0);
        VmSafe.AccountAccess memory x = _copyEntry(d[raw]);
        x.account = to;
        x.data = bytes.concat(data);
        m[raw] = x;
    }

    /// @dev A new diff where call p of the core of `acct` is a copy made by `from` at `depth`: same target and input.
    function _reattributeCall(VmSafe.AccountAccess[] memory d, address acct, uint256 p, address from, uint64 depth)
        internal
        pure
        returns (VmSafe.AccountAccess[] memory m)
    {
        uint256 raw = _callIndexes(d, acct)[p];
        m = _copyList(d, 0);
        VmSafe.AccountAccess memory x = _copyEntry(d[raw]);
        x.accessor = from;
        x.depth = depth;
        m[raw] = x;
    }

    /// @dev A new diff where calls p and p + 1 of `acct` exchange their places.
    function _swapCalls(VmSafe.AccountAccess[] memory d, address acct, uint256 p)
        internal
        pure
        returns (VmSafe.AccountAccess[] memory m)
    {
        uint256[] memory idx = _callIndexes(d, acct);
        m = _copyList(d, 0);
        m[idx[p]] = _copyEntry(d[idx[p + 1]]);
        m[idx[p + 1]] = _copyEntry(d[idx[p]]);
    }

    /// @dev A new diff with one more call of the core of `acct` at the end, shaped like its last call: the same sender
    /// and depth, so the same frame (`_frameOf`).
    function _appendCall(
        VmSafe.AccountAccess[] memory d,
        address acct,
        VmSafe.AccountAccessKind kind,
        address to,
        uint256 value,
        bytes memory data
    ) internal pure returns (VmSafe.AccountAccess[] memory m) {
        uint256[] memory idx = _callIndexes(d, acct);
        VmSafe.AccountAccess memory x = _copyEntry(d[idx[idx.length - 1]]);
        x.kind = kind;
        x.account = to;
        x.value = value;
        x.data = bytes.concat(data);
        x.storageAccesses = new VmSafe.StorageAccess[](0);
        m = _copyList(d, 1);
        m[d.length] = x;
    }

    function _copyList(VmSafe.AccountAccess[] memory d, uint256 extra)
        internal
        pure
        returns (VmSafe.AccountAccess[] memory m)
    {
        m = new VmSafe.AccountAccess[](d.length + extra);
        for (uint256 i = 0; i < d.length; i++) {
            m[i] = d[i];
        }
    }

    /// @dev A field-by-field copy, so that editing it leaves the source entry as it was.
    function _copyEntry(VmSafe.AccountAccess memory x) internal pure returns (VmSafe.AccountAccess memory y) {
        y.chainInfo = x.chainInfo;
        y.kind = x.kind;
        y.account = x.account;
        y.accessor = x.accessor;
        y.initialized = x.initialized;
        y.oldBalance = x.oldBalance;
        y.newBalance = x.newBalance;
        y.deployedCode = bytes.concat(x.deployedCode);
        y.value = x.value;
        y.data = bytes.concat(x.data);
        y.reverted = x.reverted;
        y.storageAccesses = x.storageAccesses;
        y.depth = x.depth;
        y.oldNonce = x.oldNonce;
        y.newNonce = x.newNonce;
    }
}
