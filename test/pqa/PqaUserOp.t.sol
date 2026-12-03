// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {EPqSig} from "../lib/GlauxEncoder.sol";
import {BBirth} from "../base/BirthKit.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {ISlhVerifier} from "../slh/SlhTestBase.sol";
import {PqaKit, PqCase, PqProof} from "./PqaKit.sol";

/// @notice A birth with fingerprints carried by a userOp: the two measures that keep it out of the canonical mempool,
/// and, apart and declared, what the EVM does with it.
/// @dev Spec §5.8, lines 1551-1559, and §7.2, lines 2093-2112: the account does not refuse such a userOp; the
/// self-call to initialize applies steps 1-8 without any rule on m. What the specification prescribes is that the
/// userOp is not admissible in the canonical mempool (ERC-7562: LIM-010, 8,192 bytes; LIM-060, 500,000 verification
/// gas), so the path of a birth with possession proofs is the native one through GlauxEntry. T5 (line 3469) and the
/// closing rule of §11.3 (line 3545) require the EVM result and the admission to be reported apart.
///
/// The first two tests are the ADMISSION measures. The third is the EVM BRANCH: it shows that the validation frame
/// completes the birth when called directly, and measures its gas. A green result of the EVM branch never means
/// "admitted": no bundler, no tracer and no ERC-7562 simulation runs here.
contract PqaUserOpTest is PqaKit {
    uint256 private constant T0 = 1_750_000_000;
    bytes32 private constant UOH = keccak256("glaux.pqa.userOpHash");

    string[10] internal BIRTHS = [
        "n3-mask0001",
        "n3-mask1000",
        "n3-mask1010",
        "n3-mask0111",
        "n3-mask1111",
        "n4-mask0010",
        "n4-mask0100",
        "n4-mask0101",
        "n4-mask1011",
        "n4-mask1111"
    ];

    function setUp() public override {
        super.setUp();
        installEntry();
        installRealSlhVerifier();
        vm.warp(T0);
    }

    // =========================================================================================================
    // Admission measures
    // =========================================================================================================

    /// @notice LIM-010: with one PqSig or more, the signature field alone is longer than 8,192 bytes, so the userOp
    /// is too, whatever its other fields. The smallest BirthSegment with one fingerprint is 261 + 3 x 85 + 7,889 =
    /// 8,405 bytes (spec line 1437 for the terms).
    function test_LIM010_userOpWithBirthProofs_exceedsMaxUserOpSize() public view {
        assertGt(uint256(261 + 3 * 85) + PQ_SIG_LENGTH, LIM_010_MAX_USEROP_SIZE, "smallest segment with one PqSig");
        for (uint256 i = 0; i < BIRTHS.length; i++) {
            PqCase memory v = loadCase(BIRTHS[i]);
            BBirth memory b = pqBirth(v, false);
            PackedUserOperation memory op = _op(b);
            assertGe(b.segment.length, 261 + 3 * 85 + PQ_SIG_LENGTH * v.pq.length, "segment lower bound");
            assertGt(op.signature.length, LIM_010_MAX_USEROP_SIZE, string.concat(v.id, ": signature size"));
            assertGt(abi.encode(op).length, LIM_010_MAX_USEROP_SIZE, string.concat(v.id, ": userOp size"));
        }
    }

    /// @notice LIM-060: one possession verification by the canonical verifier costs more than 500,000 gas, for every
    /// signature of the vectors, deterministic and hedged; a validation that verifies one proof or more is therefore
    /// above the verification gas limit before any parsing or curve authorization.
    function test_LIM060_onePossessionVerification_exceedsMaxVerificationGas() public view {
        uint256 least = type(uint256).max;
        uint256 most;
        for (uint256 i = 0; i < BIRTHS.length; i++) {
            PqCase memory v = loadCase(BIRTHS[i]);
            for (uint256 k = 0; k < v.pq.length; k++) {
                for (uint256 h = 0; h < 2; h++) {
                    uint256 gas = _verifyGas(v.pq[k], h == 1);
                    if (gas < least) least = gas;
                    if (gas > most) most = gas;
                }
            }
        }
        assertGt(least, LIM_060_MAX_VERIFICATION_GAS, "cheapest possession verification");
        assertGt(most, least, "the cost depends on the signature");
    }

    function _verifyGas(PqProof memory q, bool hedged) private view returns (uint256 gas) {
        bytes memory data = abi.encodeCall(
            ISlhVerifier.verifyPure,
            (abi.encodePacked(q.pk), "", abi.encodePacked(q.digest), hedged ? q.sigHedged : q.sigDet)
        );
        uint256 before = gasleft();
        (bool ok, bytes memory ret) = SLH_VERIFIER_ADDR.staticcall(data);
        gas = before - gasleft();
        assertTrue(ok && ret.length == 32 && uint256(bytes32(ret)) == 1, "setup: the signature verifies");
    }

    // =========================================================================================================
    // EVM branch (not an admission result)
    // =========================================================================================================

    /// @notice EVM BRANCH, m = 1. On a clone created through Nick, with initCode empty and the BirthSegment after the
    /// ordinary signature, validateUserOp called by EntryPoint completes the birth in the validation frame: the
    /// validation data carries validUntil, the account holds the state of step 8 and emitted Configured (spec lines
    /// 2093-2096; §5.5, line 1281). The frame used more than 500,000 gas and the userOp is larger than 8,192 bytes:
    /// the specification excludes this userOp from the canonical mempool, and this result is not an admission.
    function test_T5_evmBranch_birthInValidation_m1_measuredAboveTheLimits() public {
        _evmBranch("n3-mask0001");
    }

    /// @notice EVM BRANCH, m = 2 (two PqSig: 15,778 bytes of proofs).
    function test_T5_evmBranch_birthInValidation_m2_measuredAboveTheLimits() public {
        _evmBranch("n4-mask0101");
    }

    function _evmBranch(string memory id) private {
        PqCase memory v = loadCase(id);
        BBirth memory b = pqBirth(v, false);
        // Control: the same segment gives birth natively, so a validation that does not complete it has its cause
        // shown here first (validateUserOp itself reports a failed birth as validation data 1, with no revert data).
        controlBorn(b, string.concat("EVM branch ", id));
        createClone(b.c);
        vm.deal(b.acct, 1 ether);
        PackedUserOperation memory op = _op(b);

        PqaValidation memory r = validateAsEntryPoint(b.acct, op, UOH);
        assertTrue(r.ok, "EVM branch: validateUserOp reverted");
        assertEq(
            r.validationData, uint256(_validUntil()) << 160, "EVM branch: the birth in validation did not complete"
        );
        assertBornState(b, "EVM branch");
        assertConfiguredOnly(r.logs, b, "EVM branch");

        assertGt(r.gasUsed, LIM_060_MAX_VERIFICATION_GAS, "admission: verification gas within LIM-060");
        assertGt(abi.encode(op).length, LIM_010_MAX_USEROP_SIZE, "admission: userOp size within LIM-010");
    }

    /// @notice EVM BRANCH, negatives of T5 (lines 3469-3470) with fingerprints: a segment with one false possession
    /// proof, and a segment that lacks a proof, give validation data 1, no write, no event and no prefund.
    function test_T5_evmBranch_invalidPossessionProof_returns1_noEffects() public {
        PqCase memory v = loadCase("n4-mask0101");
        BBirth memory b = pqBirth(v, false);
        controlBorn(b, "EVM branch negatives");
        {
            uint256 snapshot = vm.snapshotState();
            createClone(b.c);
            PqaValidation memory control = validateAsEntryPoint(b.acct, _op(b), UOH);
            assertEq(control.validationData, uint256(_validUntil()) << 160, "control: the birth in validation");
            assertTrue(vm.revertToState(snapshot), "snapshot restore");
        }
        createClone(b.c);
        vm.deal(b.acct, 1 ether);

        EPqSig[] memory pq = pqSigs(v, false);
        pq[1].sig = flipBit(pq[1].sig, 2000, 3);
        setPq(b, pq);
        _expectNotBorn(b, "false proof");

        EPqSig[] memory one = new EPqSig[](1);
        one[0] = pqSigs(v, false)[0];
        setPq(b, one);
        _expectNotBorn(b, "missing proof");
    }

    function _expectNotBorn(BBirth memory b, string memory label) private {
        uint256 balance = b.acct.balance;
        PackedUserOperation memory op = _op(b);
        bytes memory data = abi.encodeCall(IGlauxAccount.validateUserOp, (op, UOH, 0.01 ether));
        vm.recordLogs();
        vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) = b.acct.call(data);
        assertTrue(ok, string.concat(label, ": validateUserOp reverted"));
        assertEq(abi.decode(ret, (uint256)), 1, string.concat(label, ": validation data"));
        assertEq(vm.getRecordedLogs().length, 0, string.concat(label, ": event"));
        assertUnbornState(b.acct, label);
        assertEq(b.acct.balance, balance, string.concat(label, ": prefund paid"));
    }

    // ------------------------------------------------------------------------------------------------ helpers

    function _validUntil() private view returns (uint40) {
        return uint40(block.timestamp + 1 days);
    }

    /// @dev Two slots sign the userOp digest: the secp256k1 slots first (two ecrecover calls), a P-256 slot only when
    /// the vector has fewer than two of them, so the measure is not inflated by the ordinary prefix where avoidable.
    function _op(BBirth memory b) private view returns (PackedUserOperation memory op) {
        uint8 i0 = type(uint8).max;
        uint8 i1 = type(uint8).max;
        for (uint8 pass = 0; pass < 2 && i1 == type(uint8).max; pass++) {
            for (uint8 j = 0; j < b.n && i1 == type(uint8).max; j++) {
                if ((b.keys[j].kind >= 3) != (pass == 0) || j == i0) continue;
                if (i0 == type(uint8).max) i0 = j;
                else i1 = j;
            }
        }
        if (i0 > i1) (i0, i1) = (i1, i0);
        uint40 vu = _validUntil();
        op.sender = b.acct;
        op.callData = abi.encodePacked(SEL_EXEC4337, b.c, uint16(0), uint8(0));
        op.signature = bytes.concat(sigPrefix(b, i0, i1, vu, userOpDigest(b.acct, UOH, vu)), b.segment);
    }
}
