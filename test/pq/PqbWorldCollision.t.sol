// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Hist, Json, PqbJson, PqbKit, PqbWorld} from "./PqbKit.sol";
import {EHashOpening, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";

contract PqbWorldCollisionTest is PqbKit {
    address private constant FREE_ECHO = address(0xBEEF);
    string private constant EMPTY_SLOTS = '{"state":"0x0000000000000000000000000000000000000000000000000000000000000000",'
        '"pqRoot":"0x0000000000000000000000000000000000000000000000000000000000000000",'
        '"module":"0x0000000000000000000000000000000000000000000000000000000000000000",'
        '"moduleHash":"0x0000000000000000000000000000000000000000000000000000000000000000",'
        '"published":"0x0000000000000000000000000000000000000000000000000000000000000000"}';

    struct StepSpec {
        address module;
        string outcome;
        string returnData;
        uint256 verdict;
        string decided;
        bytes decidedRet;
    }

    function test_echoCollisionExplainsDivergentBirth() public {
        vm.expectRevert(
            abi.encodeWithSignature(
                "Error(string)",
                "collision-birth step 0: got revert ret=0x8523b62a, expected success ret=0x; possible cause: corpus/bench address collision on 0xa005/0xa006 tied to the COLD_HASH/CHECKS_HASH literals; closes at the canonical recomputation of the literals [0x000000000000000000000000000000000000a005 (GlauxChecks)]"
            )
        );
        this.replayCollisionBirth("success", "0x");
    }

    function test_echoCollisionAllowsMatchingOutcome() public {
        this.replayCollisionBirth("BadState", "0x8523b62a");
        assertEq(worldCollisions.length, 1);
        assertEq(worldCollisions[0].target, CHECKS_ADDR);
        assertEq(worldCollisions[0].role, "GlauxChecks");
    }

    function test_declaredColdModuleRecordsCollision() public {
        Hist memory h = _syntheticWorld(COLD_ADDR);
        bytes32 coldHash = COLD_ADDR.codehash;

        installWorld(h);

        assertEq(worldCollisions.length, 1);
        assertEq(worldCollisions[0].target, COLD_ADDR);
        assertEq(worldCollisions[0].role, "GlauxCold");
        assertEq(COLD_ADDR.codehash, coldHash);
    }

    function test_freeEchoAndModuleRecordNoCollision() public {
        installWorld(_syntheticWorld(FREE_ECHO));

        assertEq(worldCollisions.length, 0);
        assertEq(FREE_ECHO.code, ECHO_RUNTIME);
    }

    function test_nonLiteralCollisionUsesGenericMessage() public {
        address customBench = address(0xD001);
        vm.etch(customBench, hex"00");
        vm.label(customBench, "customBench");
        vm.expectRevert(
            abi.encodeWithSignature(
                "Error(string)",
                "collision-birth step 0: got success ret=0x, expected revert ret=0x8523b62a; possible cause: corpus/bench address collision [0x000000000000000000000000000000000000d001 (bench contract customBench)]"
            )
        );
        this.runSingleSyntheticStep(
            customBench, FREE_ECHO, StepSpec(address(0), "BadState", "0x8523b62a", 0, "", hex"")
        );
    }

    function test_mixedLiteralAndNonLiteralCollisionsUseGenericMessage() public {
        address customBench = address(0xD002);
        vm.etch(customBench, hex"00");
        vm.label(customBench, "customBench");
        vm.expectRevert(
            abi.encodeWithSignature(
                "Error(string)",
                "collision-birth step 0: got success ret=0x, expected revert ret=0x8523b62a; possible cause: corpus/bench address collision [0x000000000000000000000000000000000000a005 (GlauxChecks), 0x000000000000000000000000000000000000d002 (bench contract customBench)]"
            )
        );
        this.runSingleSyntheticStep(
            CHECKS_ADDR, customBench, StepSpec(address(0), "BadState", "0x8523b62a", 0, "", hex"")
        );
    }

    function test_echoCollisionExplainsDivergentReturnData() public {
        vm.expectRevert(
            abi.encodeWithSignature(
                "Error(string)",
                "collision-birth step 0: got success ret=0x, expected success ret=0xdead; possible cause: corpus/bench address collision on 0xa005/0xa006 tied to the COLD_HASH/CHECKS_HASH literals; closes at the canonical recomputation of the literals [0x000000000000000000000000000000000000a005 (GlauxChecks)]"
            )
        );
        this.runSingleSyntheticStep(CHECKS_ADDR, FREE_ECHO, StepSpec(address(0), "success", "0xdead", 0, "", hex""));
    }

    function test_verdictOneReportsDecidedSuccessReturndata() public {
        vm.expectRevert(
            abi.encodeWithSignature(
                "Error(string)",
                "collision-birth step 0: got success ret=0x, expected success ret=0xbeef; possible cause: corpus/bench address collision on 0xa005/0xa006 tied to the COLD_HASH/CHECKS_HASH literals; closes at the canonical recomputation of the literals [0x000000000000000000000000000000000000a005 (GlauxChecks)]"
            )
        );
        this.runSingleSyntheticStep(
            CHECKS_ADDR, FREE_ECHO, StepSpec(address(0), "success", "0x", 1, "success", hex"beef")
        );
    }

    function test_verdictOneReportsDecidedRevertReturndata() public {
        vm.expectRevert(
            abi.encodeWithSignature(
                "Error(string)",
                "collision-birth step 0: got revert ret=0x8523b62a, expected revert ret=0xdead; possible cause: corpus/bench address collision on 0xa005/0xa006 tied to the COLD_HASH/CHECKS_HASH literals; closes at the canonical recomputation of the literals [0x000000000000000000000000000000000000a005 (GlauxChecks)]"
            )
        );
        this.runCollisionBirthStep("BadState", "0x8523b62a", 1, "", hex"dead");
    }

    function test_verdictOneAllowsDecidedSuccess() public {
        this.runSingleSyntheticStep(
            CHECKS_ADDR, FREE_ECHO, StepSpec(address(0), "BadState", "0x8523b62a", 1, "success", hex"")
        );
        assertEq(worldCollisions.length, 1);
    }

    function test_verdictOneAllowsDecidedRevert() public {
        this.runCollisionBirthStep("success", "0x", 1, "", hex"8523b62a");
        assertEq(worldCollisions.length, 1);
    }

    function test_verdictTwoRejectsExcludedOutcome() public {
        vm.expectRevert(
            abi.encodeWithSignature(
                "Error(string)",
                "collision-birth step 0: got revert ret=0x8523b62a, expected any outcome except revert ret=0x8523b62a; possible cause: corpus/bench address collision on 0xa005/0xa006 tied to the COLD_HASH/CHECKS_HASH literals; closes at the canonical recomputation of the literals [0x000000000000000000000000000000000000a005 (GlauxChecks)]"
            )
        );
        this.runCollisionBirthStep("BadState", "0x8523b62a", 2, "BadState", hex"");
    }

    function test_verdictTwoAllowsDifferentRevert() public {
        this.runCollisionBirthStep("BadState", "0x8523b62a", 2, "BadAuth", hex"");
        assertEq(worldCollisions.length, 1);
    }

    function test_outOfRangeVerdictFallsBackToExpected() public {
        vm.expectRevert(
            abi.encodeWithSignature(
                "Error(string)",
                "collision-birth step 0: got success ret=0x, expected revert ret=0x8523b62a; possible cause: corpus/bench address collision on 0xa005/0xa006 tied to the COLD_HASH/CHECKS_HASH literals; closes at the canonical recomputation of the literals [0x000000000000000000000000000000000000a005 (GlauxChecks)]"
            )
        );
        this.runSingleSyntheticStep(
            CHECKS_ADDR, FREE_ECHO, StepSpec(address(0), "BadState", "0x8523b62a", 3, "success", hex"")
        );
    }

    function test_outOfRangeVerdictAllowsMatchingExpectedRevert() public {
        this.runCollisionBirthStep("BadState", "0x8523b62a", 3, "BadState", hex"dead");
        assertEq(worldCollisions.length, 1);
    }

    function test_syntheticAccountDeduplicationAndMultipleCollisions() public {
        Hist memory h = _syntheticWorld(COLD_ADDR);
        h.world.echoModule = CHECKS_ADDR;
        h.world.account = CHECKS_ADDR;

        installWorld(h);

        assertEq(worldCollisions.length, 2);
        assertEq(worldCollisions[0].target, CHECKS_ADDR);
        assertEq(worldCollisions[0].role, "GlauxChecks");
        assertEq(worldCollisions[1].target, COLD_ADDR);
        assertEq(worldCollisions[1].role, "GlauxCold");
    }

    function test_syntheticAccountRecordsItsOwnCollision() public {
        Hist memory h = _syntheticWorld(FREE_ECHO);
        h.world.account = CHECKS_ADDR;

        installWorld(h);

        assertEq(worldCollisions.length, 1);
        assertEq(worldCollisions[0].target, CHECKS_ADDR);
        assertEq(worldCollisions[0].role, "GlauxChecks");
    }

    function test_infrastructureModuleRecordsNoCollision() public {
        address[7] memory infra =
            [IMPL_ADDR, ENTRY_ADDR, P256_SOFT_ADDR, SLH_VERIFIER_ADDR, ENTRYPOINT, SENDER_CREATOR, NICK];
        for (uint256 k; k < 7; k++) {
            uint256 snap = vm.snapshotState();
            installWorld(_syntheticWorld(infra[k]));
            assertEq(worldCollisions.length, 0);
            assertTrue(vm.revertToStateAndDelete(snap));
        }
    }

    function test_runStepSkipsInfrastructureModule() public {
        vm.expectRevert(
            abi.encodeWithSignature(
                "Error(string)",
                "collision-birth step 0: got success ret=0x, expected revert ret=0x8523b62a; possible cause: corpus/bench address collision on 0xa005/0xa006 tied to the COLD_HASH/CHECKS_HASH literals; closes at the canonical recomputation of the literals [0x000000000000000000000000000000000000a005 (GlauxChecks)]"
            )
        );
        this.runSingleSyntheticStep(
            CHECKS_ADDR, FREE_ECHO, StepSpec(ENTRY_ADDR, "BadState", "0x8523b62a", 0, "", hex"")
        );
    }

    function test_infrastructureEchoRecordsCollision() public {
        Hist memory h = _syntheticWorld(FREE_ECHO);
        h.world.echoModule = ENTRY_ADDR;
        installWorld(h);
        assertEq(worldCollisions.length, 1);
        assertEq(worldCollisions[0].target, ENTRY_ADDR);
        assertEq(worldCollisions[0].role, "GlauxEntry");
    }

    function test_nonSyntheticIgnoresStartModule() public {
        Hist memory h = _syntheticWorld(COLD_ADDR);
        (address account, bytes memory wire) = _pqBirth();
        h.synthetic = false;
        h.world = _world(account, FREE_ECHO);
        h.data = new bytes[](1);
        h.data[0] = wire;

        installWorld(h);

        assertEq(worldCollisions.length, 0);
    }

    function test_runStepCollisionExplainsItsOwnDivergence() public {
        vm.expectRevert(
            abi.encodeWithSignature(
                "Error(string)",
                "collision-birth step 0: got success ret=0x, expected revert ret=0x8523b62a; possible cause: corpus/bench address collision on 0xa005/0xa006 tied to the COLD_HASH/CHECKS_HASH literals; closes at the canonical recomputation of the literals [0x000000000000000000000000000000000000a006 (GlauxCold)]"
            )
        );
        this.runSingleSyntheticStep(FREE_ECHO, FREE_ECHO, StepSpec(COLD_ADDR, "BadState", "0x8523b62a", 0, "", hex""));
    }

    function test_runStepCollisionDoesNotLeakPastItsStep() public {
        vm.expectRevert(
            abi.encodeWithSignature(
                "Error(string)",
                "step-collision step 1: got success ret=0x, expected revert ret=0x8523b62a; possible cause: corpus/bench address collision on 0xa005/0xa006 tied to the COLD_HASH/CHECKS_HASH literals; closes at the canonical recomputation of the literals [0x000000000000000000000000000000000000a005 (GlauxChecks)]"
            )
        );
        this.runTwoSyntheticSteps(
            CHECKS_ADDR,
            FREE_ECHO,
            StepSpec(COLD_ADDR, "success", "0x", 1, "success", hex""),
            StepSpec(FREE_ECHO, "BadState", "0x8523b62a", 0, "", hex""),
            1
        );
    }

    function test_runStepLiteralCollisionDoesNotLeakIntoNonLiteralStep() public {
        address stepBench = address(0xD003);
        vm.etch(stepBench, hex"00");
        vm.label(stepBench, "stepBench");
        vm.expectRevert(
            abi.encodeWithSignature(
                "Error(string)",
                "step-collision step 1: got success ret=0x, expected revert ret=0x8523b62a; possible cause: corpus/bench address collision [0x000000000000000000000000000000000000d003 (bench contract stepBench)]"
            )
        );
        this.runTwoSyntheticSteps(
            FREE_ECHO,
            FREE_ECHO,
            StepSpec(COLD_ADDR, "success", "0x", 1, "success", hex""),
            StepSpec(stepBench, "BadState", "0x8523b62a", 0, "", hex""),
            0
        );
    }

    function test_runStepDeduplicatesWorldCollision() public {
        vm.expectRevert(
            abi.encodeWithSignature(
                "Error(string)",
                "collision-birth step 0: got success ret=0x, expected revert ret=0x8523b62a; possible cause: corpus/bench address collision on 0xa005/0xa006 tied to the COLD_HASH/CHECKS_HASH literals; closes at the canonical recomputation of the literals [0x000000000000000000000000000000000000a006 (GlauxCold)]"
            )
        );
        this.runSingleSyntheticStep(FREE_ECHO, COLD_ADDR, StepSpec(COLD_ADDR, "BadState", "0x8523b62a", 0, "", hex""));
    }

    function test_runStepCombinesDistinctWorldAndStepCollisions() public {
        vm.expectRevert(
            abi.encodeWithSignature(
                "Error(string)",
                "collision-birth step 0: got success ret=0x, expected revert ret=0x8523b62a; possible cause: corpus/bench address collision on 0xa005/0xa006 tied to the COLD_HASH/CHECKS_HASH literals; closes at the canonical recomputation of the literals [0x000000000000000000000000000000000000a005 (GlauxChecks), 0x000000000000000000000000000000000000a006 (GlauxCold)]"
            )
        );
        this.runSingleSyntheticStep(CHECKS_ADDR, FREE_ECHO, StepSpec(COLD_ADDR, "BadState", "0x8523b62a", 0, "", hex""));
    }

    function test_runStepSkipsPrecompileModule() public {
        vm.expectRevert(
            abi.encodeWithSignature(
                "Error(string)",
                "collision-birth step 0: got success ret=0x, expected revert ret=0x8523b62a; possible cause: corpus/bench address collision on 0xa005/0xa006 tied to the COLD_HASH/CHECKS_HASH literals; closes at the canonical recomputation of the literals [0x000000000000000000000000000000000000a005 (GlauxChecks)]"
            )
        );
        this.runSingleSyntheticStep(
            CHECKS_ADDR, FREE_ECHO, StepSpec(address(0x01), "BadState", "0x8523b62a", 0, "", hex"")
        );
    }

    function test_zeroEchoAndPrecompileModuleRecordNoCollision() public {
        this.runSingleSyntheticStep(
            address(0), address(0x01), StepSpec(address(0x01), "success", "0x", 1, "success", hex"")
        );
        assertEq(worldCollisions.length, 0);
    }

    function testFuzz_freeAddressesRecordNoCollision(address echo, address account, address module) public {
        // Exclude precompiles through 0x0100 (EIP-7951 P256VERIFY on Osaka).
        vm.assume(uint160(echo) > 0x100 && uint160(account) > 0x100 && uint160(module) > 0x100);
        vm.assume(echo != address(vm) && account != address(vm) && module != address(vm));
        vm.assume(echo != ORIGIN && account != ORIGIN && echo != account);
        vm.assume(echo.code.length == 0 && account.code.length == 0 && module.code.length == 0);

        Json memory j = _stepExpectation("fuzz-free", module, "success", "0x");
        Hist memory h = _syntheticWorld(module);
        h.world = _world(account, echo);
        h.node = PqbJson.root(j);
        h.stepNode = PqbJson.items(j, PqbJson.get(j, h.node, "steps"));
        h.kind = new bytes32[](1);
        h.data = new bytes[](1);
        h.value = new uint256[](1);
        h.verdict = new uint256[](1);
        h.decided = new string[](1);
        h.decidedRet = new bytes[](1);
        h.verdict[0] = 1;
        h.decided[0] = "success";

        installWorld(h);
        runStep(j, h, 0, false, 0);

        assertEq(worldCollisions.length, 0);
    }

    function runSingleSyntheticStep(address echo, address startModule, StepSpec calldata step) external {
        require(msg.sender == address(this));
        Json memory j = _stepExpectation("collision-birth", step.module, step.outcome, step.returnData);
        Hist memory h = _syntheticWorld(startModule);
        h.world = _world(address(0xCAFE), echo);
        h.node = PqbJson.root(j);
        h.stepNode = PqbJson.items(j, PqbJson.get(j, h.node, "steps"));
        h.kind = new bytes32[](1);
        h.data = new bytes[](1);
        h.value = new uint256[](1);
        h.verdict = new uint256[](1);
        h.decided = new string[](1);
        h.decidedRet = new bytes[](1);
        h.verdict[0] = step.verdict;
        h.decided[0] = step.decided;
        h.decidedRet[0] = step.decidedRet;

        installWorld(h);
        runStep(j, h, 0, false, 0);
    }

    function runTwoSyntheticSteps(
        address echo,
        address startModule,
        StepSpec calldata s0,
        StepSpec calldata s1,
        uint256 expectedWorldCountAfter0
    ) external {
        require(msg.sender == address(this));
        Json memory j = PqbJson.parse(
            bytes(
                string.concat(
                    '{"id":"step-collision","steps":[{"expected":{"outcome":"',
                    s0.outcome,
                    '","returndata":"',
                    s0.returnData,
                    '","events":[],"slots":',
                    _slotsJson(s0.module),
                    '}},{"expected":{"outcome":"',
                    s1.outcome,
                    '","returndata":"',
                    s1.returnData,
                    '","events":[],"slots":',
                    _slotsJson(s1.module),
                    "}}]}"
                )
            )
        );
        Hist memory h = _syntheticWorld(startModule);
        h.world = _world(address(0xCAFE), echo);
        h.node = PqbJson.root(j);
        h.stepNode = PqbJson.items(j, PqbJson.get(j, h.node, "steps"));
        h.kind = new bytes32[](2);
        h.data = new bytes[](2);
        h.value = new uint256[](2);
        h.verdict = new uint256[](2);
        h.decided = new string[](2);
        h.decidedRet = new bytes[](2);
        (h.verdict[0], h.decided[0], h.decidedRet[0]) = (s0.verdict, s0.decided, s0.decidedRet);
        (h.verdict[1], h.decided[1], h.decidedRet[1]) = (s1.verdict, s1.decided, s1.decidedRet);

        installWorld(h);
        runStep(j, h, 0, false, 0);
        assertEq(worldCollisions.length, expectedWorldCountAfter0);
        runStep(j, h, 1, false, 0);
    }

    function runCollisionBirthStep(
        string calldata outcome,
        string calldata returnData,
        uint256 verdict,
        string calldata decided,
        bytes calldata decidedRet
    ) external {
        require(msg.sender == address(this));
        Json memory j = _birthExpectation(outcome, returnData);
        Hist memory h;
        h.node = PqbJson.root(j);
        h.stepNode = PqbJson.items(j, PqbJson.get(j, h.node, "steps"));
        h.kind = new bytes32[](1);
        h.kind[0] = "birth";
        h.data = new bytes[](1);
        h.value = new uint256[](1);
        h.verdict = new uint256[](1);
        h.decided = new string[](1);
        h.decidedRet = new bytes[](1);
        h.verdict[0] = verdict;
        h.decided[0] = decided;
        h.decidedRet[0] = decidedRet;
        (address account, bytes memory wire) = _pqBirth();
        h.world = _world(account, CHECKS_ADDR);
        h.data[0] = wire;

        vm.mockCall(
            SLH_VERIFIER_ADDR, abi.encodeWithSignature("verifyPure(bytes,bytes,bytes,bytes)"), abi.encode(uint256(1))
        );
        installWorld(h);
        runStep(j, h, 0, false, 0);
    }

    function _stepExpectation(string memory id, address module, string memory outcome, string memory returnData)
        private
        pure
        returns (Json memory)
    {
        return PqbJson.parse(
            bytes(
                string.concat(
                    '{"id":"',
                    id,
                    '","steps":[{"expected":{"outcome":"',
                    outcome,
                    '","returndata":"',
                    returnData,
                    '","events":[],"slots":',
                    _slotsJson(module),
                    "}}]}"
                )
            )
        );
    }

    function _slotsJson(address module) private pure returns (string memory) {
        return string.concat(
            '{"state":"0x0000000000000000000000000000000000000000000000000000000000000000",',
            '"pqRoot":"0x0000000000000000000000000000000000000000000000000000000000000000",',
            '"module":"',
            vm.toString(bytes32(uint256(uint160(module)))),
            '",',
            '"moduleHash":"0x0000000000000000000000000000000000000000000000000000000000000000",',
            '"published":"0x0000000000000000000000000000000000000000000000000000000000000000"}'
        );
    }

    function replayCollisionBirth(string calldata outcome, string calldata returnData) external {
        require(msg.sender == address(this));
        Json memory j = _birthExpectation(outcome, returnData);
        Hist memory h;
        h.node = PqbJson.root(j);
        h.stepNode = PqbJson.items(j, PqbJson.get(j, h.node, "steps"));
        h.kind = new bytes32[](1);
        h.kind[0] = "birth";
        h.data = new bytes[](1);
        h.value = new uint256[](1);
        h.verdict = new uint256[](1);
        h.decided = new string[](1);
        h.decidedRet = new bytes[](1);
        (address account, bytes memory wire) = _pqBirth();
        h.world = _world(account, CHECKS_ADDR);
        h.data[0] = wire;

        // Only the SLH backend is stubbed. The account, cold path and check call use the bench runtimes.
        vm.mockCall(
            SLH_VERIFIER_ADDR, abi.encodeWithSignature("verifyPure(bytes,bytes,bytes,bytes)"), abi.encode(uint256(1))
        );
        replayHistory(j, h, 1, false, 0);
    }

    function _pqBirth() private pure returns (address account, bytes memory wire) {
        bytes32 pk = bytes32(uint256(1));
        EHashOpening memory opening;
        opening.n = 3;
        opening.pqEpoch = 1;
        opening.keyIds[0] = keccak256(abi.encodePacked(pk));
        for (uint256 i; i < opening.n; i++) {
            opening.slotHashes[i] = seatHash(i + 1);
        }
        bytes32 c = GlauxRef.hashOpeningC(opening);
        account = cloneAddress(c);
        wire = abi.encodePacked(SEL_INIT, GlauxEncoder.hashOpening(opening));
        for (uint8 i; i < opening.n; i++) {
            bytes32 digest = GlauxRef.birthDigest(account, c, i, opening.slotHashes[i]);
            // Birth possession signs the birth digest directly.
            wire = abi.encodePacked(wire, uint8(3), seatAddress(uint256(i) + 1), curveVote(uint256(i) + 1, digest));
        }
        wire = abi.encodePacked(wire, uint8(0), pk, new bytes(LEG - 33));
    }

    function _birthExpectation(string calldata outcome, string calldata returnData) private pure returns (Json memory) {
        return PqbJson.parse(
            bytes(
                string.concat(
                    '{"id":"collision-birth","steps":[{"expected":{"outcome":"',
                    outcome,
                    '","returndata":"',
                    returnData,
                    '","events":[],"slots":',
                    EMPTY_SLOTS,
                    "}}]}"
                )
            )
        );
    }

    function _syntheticWorld(address module) private view returns (Hist memory h) {
        h.world = _world(address(0xCAFE), FREE_ECHO);
        h.synthetic = true;
        h.start[0] = bytes32(ANCHORED | MODE_PQ);
        h.start[2] = bytes32((uint256(1) << 160) | uint160(module));
    }

    function _world(address account, address echo) private view returns (PqbWorld memory) {
        return PqbWorld(block.chainid, account, 0, block.timestamp, ORIGIN, echo, ECHO_RUNTIME);
    }
}
