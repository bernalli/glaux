// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {Expect} from "../lib/Expect.sol";
import {EHashOpening} from "../lib/GlauxEncoder.sol";
import {BirthKit, BBirth} from "../base/BirthKit.sol";

/// @notice Blind tests of publishConfig (SEL_PUBLISH || HashOpening) against spec §7.9 (lines 2155-2160), §5.4
/// (lines 1050-1055), §5.5 (line 1073) and the check order of §7.9 steps 1-5: 1 ANCHORED and clear LOCK else
/// BadState, 2 HashOpening with exact consumption else BadEncoding, 3 checkCommitment and the whole PQ root else
/// BadConfig, 4 the key of the configuration state not already in PUBLISHED_SLOT else Duplicate (§5.4), 5
/// PUBLISHED_SLOT := key and Configured.
/// @dev Accounts are born through initialize (m = 0) or forged with the base (any m, any updateNonce, any salt).
/// Every positive also records the state diff: a positive writes only PUBLISHED_SLOT, with the key of the state (§5.5,
/// I-07). Every negative runs with value 0 and > 0 and compares slots, PUBLISHED_SLOT included, code, balances and
/// logs with the pre-state.
contract GlauxPublishTest is BirthKit {
    /// @dev Spec §7.10, line 2206.
    bytes32 private constant PUB_T_CONFIGURED_TOPIC =
        keccak256("Configured(uint8,bytes32[4],uint32,bytes32[4],bytes32)");
    uint256 private constant PUB_T_VALUE = 1 ether;

    // ======================================================================================= step 4: positives

    /// @notice PUBLISH step 4 after a real initialize, n = 3: Configured(3, slotHashes with [3] = 0, 0, zero
    /// vector, 0) from the account, only PUBLISHED_SLOT written (spec §7.9, lines 2155-2157; §7.10, line 2206).
    function test_PUBLISH_4_bornViaInitialize_n3_configured() public {
        BBirth memory b = makeBirth(3, [uint8(3), 4, 3, 0], 0x9301);
        _bornViaInit(b);
        _publishOk(b.acct, 0, b.h, address(this));
        assertEq(publishedOf(b.acct), 0x1000000000000, "PUBLISHED_SLOT = key(0, 0)");
    }

    /// @notice PUBLISH step 4 after a real initialize, n = 4 with every kind, only PUBLISHED_SLOT written (spec
    /// §7.9, lines 2155-2157).
    function test_PUBLISH_4_bornViaInitialize_n4_configured() public {
        BBirth memory b = makeBirth(4, [uint8(1), 2, 3, 4], 0x9302);
        _bornViaInit(b);
        _publishOk(b.acct, 0, b.h, address(this));
        assertEq(publishedOf(b.acct), 0x1000000000000, "PUBLISHED_SLOT = key(0, 0)");
    }

    /// @notice PUBLISH has no permission (spec §7.9, line 2155; DS-18): a third party publishes, with value,
    /// on a born account.
    function test_PUBLISH_4_thirdPartyWithValue_configured() public {
        BBirth memory b = makeBirth(4, [uint8(4), 3, 3, 4], 0x9303);
        _bornViaInit(b);
        _publishOk(b.acct, PUB_T_VALUE, b.h, CALLER);
        assertEq(publishedOf(b.acct), 0x1000000000000, "PUBLISHED_SLOT = key(0, 0)");
    }

    /// @notice PUBLISH step 4 on forged anchored accounts: any n, any m from 0 to 4, any updateNonce, a salt after
    /// a curve change, any caller, any value: Configured with the exact opening and only PUBLISHED_SLOT written, with
    /// key(updateNonce, pqEpoch) (spec §7.9, lines 2155-2157; §5.4, lines 1032-1035; call value, §11.1, line 2831).
    function testFuzz_PUBLISH_4_forgedAnchor_anyOpeningCallerValue(
        bytes32 seed,
        bool four,
        uint8 m,
        uint16 updateNonce,
        uint160 callerBits,
        uint256 value
    ) public {
        reseed(seed);
        EHashOpening memory h = randomBirthOpening(four ? uint8(4) : uint8(3), m % 5);
        // A non-zero salt exists only after a curve change (spec §5.3, lines 981-985).
        if (updateNonce != 0) h.salt = nextWord();
        (address acct,) = anchoredClone(h, updateNonce);
        address caller = address(uint160(bound(callerBits, 0x10000, type(uint160).max)));
        vm.assume(caller.code.length == 0 && caller != acct && caller != address(vm) && caller != address(this));
        _publishOk(acct, bound(value, 0, 10 ether), h, caller);
    }

    /// @notice call value on SEL_PUBLISH (spec §11.1, line 2831; §5.10, lines 1399-1403): from one snapshot, value 0
    /// and value > 0 emit the same Configured and leave the same slots; the value is credited.
    function test_F21_PUBLISH_valueZeroAndPositive_sameOutcome() public {
        EHashOpening memory h = reachableOpening(4, 3);
        (address acct,) = anchoredClone(h, 5);
        uint256 snap = vm.snapshotState();
        _publishOk(acct, 0, h, address(this));
        assertEq(publishedOf(acct), 0x1000500000001, "PUBLISHED_SLOT = key(5, 1)");
        vm.revertToState(snap);
        _publishOk(acct, 3 ether, h, address(this));
        assertEq(publishedOf(acct), 0x1000500000001, "PUBLISHED_SLOT = key(5, 1)");
    }

    /// @notice LOCK rejects the valid opening and the bare selector before opening validation.
    function test_PUBLISH_1_lockOn_badState() public {
        BBirth memory b = makeBirth(3, [uint8(3), 3, 4, 0], 0x9304);
        _bornViaInit(b);
        uint256 st = stateOf(b.acct);
        orState(b.acct, LOCK);
        _expectPublishRevert(b.acct, _publishData(b.h), errBadState());
        _expectPublishRevert(b.acct, abi.encodePacked(SEL_PUBLISH), errBadState());

        vm.store(b.acct, bytes32(STATE_SLOT), bytes32(st));
        _publishOk(b.acct, 0, b.h, address(this));
        assertEq(publishedOf(b.acct), 0x1000000000000, "PUBLISHED_SLOT = key(0, 0)");
    }

    /// @notice MODE_PQ without a later certificate still opens the stored commitment and root.
    /// Spec §5.4, lines 1050-1055; §7.9, lines 2155-2160.
    function test_PUBLISH_3_modePqWithoutCertificate_configured() public {
        EHashOpening memory h = reachableOpening(3, 2);
        (address acct,) = anchoredClone(h, 1);
        orState(acct, MODE_PQ);
        assertEq(stateOf(acct) & MODE_PQ, MODE_PQ, "MODE_PQ must be active");
        assertEq(stateOf(acct) >> 64, uint256(commitmentOf(h)) >> 64, "stored curve commitment");
        assertEq(pqRootOf(acct), rootOf(h), "no certificate since activation");
        _publishOk(acct, 0, h, address(this));
        assertEq(publishedOf(acct), 0x1000100000001, "PUBLISHED_SLOT = key(1, 1)");
    }

    /// @notice I-07 (spec §11.3, line 3116; §5.5) in unlocked PQ mode: only PUBLISHED_SLOT is written.
    function test_I07_PUBLISH_unlockedModePq_writesOnlyPublishedSlot() public {
        EHashOpening memory h = reachableOpening(4, 4);
        (address acct,) = anchoredClone(h, 9);
        orState(acct, MODE_PQ);
        _publishOk(acct, 0, h, address(this));
        assertEq(publishedOf(acct), 0x1000900000001, "PUBLISHED_SLOT = key(9, 1)");
    }

    // ========================================================================================= step 1: BadState

    /// @notice PUBLISH step 1: a clone at state 0, created at the commitment of the opening it is given, is
    /// BadState (spec §7.9, line 2156 «verifica ANCHORED»; §5.4, line 1043).
    function test_PUBLISH_1_uninitializedClone_badState() public {
        for (uint8 m = 0; m <= 4; m++) {
            EHashOpening memory h = randomBirthOpening(3 + (m % 2), m);
            address acct = createClone(commitmentOf(h));
            _expectPublishRevert(acct, _publishData(h), errBadState());
        }
    }

    /// @notice PUBLISH step 1: the clone of a valid birth before its initialize is BadState.
    function test_PUBLISH_1_cloneBeforeInitialize_badState() public {
        BBirth memory b = makeBirth(3, [uint8(4), 4, 3, 0], 0x9305);
        createClone(b.c);
        _expectPublishRevert(b.acct, _publishData(b.h), errBadState());
    }

    /// @notice Both base and upgraded dispatch reject an unanchored state before inspecting the opening.
    function testFuzz_PUBLISH_1_notAnchoredWord_badState(bytes32 seed, uint256 st) public {
        reseed(seed);
        st &= ~ANCHORED;
        EHashOpening memory h = reachableOpening(4, 2);
        address acct = createClone(commitmentOf(h));
        vm.store(acct, bytes32(STATE_SLOT), bytes32(st));
        _expectPublishRevert(acct, _publishData(h), errBadState());
    }

    /// @notice PUBLISH step 1 before step 2: at state 0 a truncated opening is BadState (spec §7.9, line 2156;
    /// the state guard precedes every field).
    function test_PUBLISH_order_1before2_uninitializedTruncated_badState() public {
        EHashOpening memory h = reachableOpening(3, 2);
        address acct = createClone(commitmentOf(h));
        bytes memory data = _publishData(h);
        _expectPublishRevert(acct, _prefix(data, data.length - 1), errBadState());
        _expectPublishRevert(acct, abi.encodePacked(SEL_PUBLISH), errBadState());
    }

    // ====================================================================================== step 2: BadEncoding

    /// @notice PUBLISH step 2: every truncation of the opening, down to the bare selector, is BadEncoding (spec
    /// §5.6, lines 1084-1085, 1098, 1140).
    function test_PUBLISH_2_everyTruncation_badEncoding() public {
        EHashOpening memory h = reachableOpening(4, 3);
        (address acct,) = anchoredClone(h, 2);
        uint256[4] memory before = snapshotSlots(acct);
        uint256 published = publishedOf(acct);
        bytes memory data = _publishData(h);
        vm.recordLogs();
        for (uint256 len = 4; len < data.length; len++) {
            Expect.expectRevertExactPrefix(acct, data, len, errBadEncoding());
        }
        assertNoLogs(vm.getRecordedLogs());
        assertSlotsUnchanged(acct, before);
        assertEq(publishedOf(acct), published, "PUBLISHED_SLOT changed");
    }

    /// @notice PUBLISH step 2: one extra byte and one extra word are BadEncoding (spec §5.6, line 1084).
    function test_PUBLISH_2_extraBytes_badEncoding() public {
        BBirth memory b = makeBirth(3, [uint8(3), 4, 4, 0], 0x9306);
        _bornViaInit(b);
        _expectPublishRevert(b.acct, abi.encodePacked(_publishData(b.h), uint8(0)), errBadEncoding());
        _expectPublishRevert(b.acct, abi.encodePacked(_publishData(b.h), bytes32(0)), errBadEncoding());
    }

    /// @notice PUBLISH step 2: the n byte outside {3,4}, and n swapped between 3 and 4 against the length, is
    /// BadEncoding (spec §5.6, line 1098; opening grammar, §11.1, line 2807).
    function test_PUBLISH_2_nOutOfDomain_badEncoding() public {
        EHashOpening memory h3 = reachableOpening(3, 2);
        (address acct3,) = anchoredClone(h3, 1);
        EHashOpening memory h4 = reachableOpening(4, 2);
        (address acct4,) = anchoredClone(h4, 1);
        uint8[5] memory bad = [uint8(0), 1, 2, 5, 255];
        for (uint256 i = 0; i < bad.length; i++) {
            _expectPublishRevert(acct3, _withByte(_publishData(h3), 4, bad[i]), errBadEncoding());
        }
        // 3 read as 4: 32 bytes short. 4 read as 3: 32 bytes left over.
        _expectPublishRevert(acct3, _withByte(_publishData(h3), 4, 4), errBadEncoding());
        _expectPublishRevert(acct4, _withByte(_publishData(h4), 4, 3), errBadEncoding());
    }

    /// @notice PUBLISH step 2: a zero PQ vector with pqEpoch != 0 is BadEncoding, on an account born with m = 0
    /// (spec §5.6, line 1098; opening grammar, line 2807).
    function test_PUBLISH_2_zeroVectorNonZeroEpoch_badEncoding() public {
        BBirth memory b = makeBirth(3, [uint8(3), 3, 4, 0], 0x9307);
        _bornViaInit(b);
        EHashOpening memory h = _copy(b.h);
        h.pqEpoch = 1;
        _expectPublishRevert(b.acct, _publishData(h), errBadEncoding());
        h.pqEpoch = type(uint32).max;
        _expectPublishRevert(b.acct, _publishData(h), errBadEncoding());
    }

    /// @notice PUBLISH step 2: a non-zero vector with pqEpoch 0 is BadEncoding (spec §5.6, line 1098).
    function test_PUBLISH_2_nonZeroVectorZeroEpoch_badEncoding() public {
        EHashOpening memory h = reachableOpening(4, 2);
        (address acct,) = anchoredClone(h, 1);
        EHashOpening memory bad = _copy(h);
        bad.pqEpoch = 0;
        _expectPublishRevert(acct, _publishData(bad), errBadEncoding());
    }

    /// @notice PUBLISH step 2 before step 3: a wrong opening (other salt) with a trailing byte is BadEncoding (spec
    /// r2.8 §5.6, line 1084; PUBLISH steps 2-3).
    function test_PUBLISH_order_2before3_wrongAndExtraByte_badEncoding() public {
        BBirth memory b = makeBirth(4, [uint8(3), 4, 3, 4], 0x9308);
        _bornViaInit(b);
        EHashOpening memory h = _copy(b.h);
        h.salt = keccak256("other salt");
        _expectPublishRevert(b.acct, abi.encodePacked(_publishData(h), uint8(0)), errBadEncoding());
    }

    // ========================================================================================= step 3: BadConfig

    /// @notice PUBLISH step 3: each slotHash changed is BadConfig (spec §5.4, line 1033; §7.9, line 2156).
    function test_PUBLISH_3_slotHashChanged_badConfig() public {
        BBirth memory b = makeBirth(4, [uint8(4), 3, 4, 3], 0x9309);
        _bornViaInit(b);
        for (uint256 j = 0; j < 4; j++) {
            EHashOpening memory h = _copy(b.h);
            h.slotHashes[j] = keccak256(abi.encode("other slot", j));
            _expectPublishRevert(b.acct, _publishData(h), errBadConfig());
        }
    }

    /// @notice PUBLISH step 3: a salt other than the current one is BadConfig (spec §5.3, line 972).
    function test_PUBLISH_3_otherSalt_badConfig() public {
        BBirth memory b = makeBirth(3, [uint8(3), 4, 3, 0], 0x930A);
        _bornViaInit(b);
        EHashOpening memory h = _copy(b.h);
        h.salt = bytes32(uint256(1));
        _expectPublishRevert(b.acct, _publishData(h), errBadConfig());
    }

    /// @notice PUBLISH step 3: the opening of another born account is BadConfig on this one.
    function test_PUBLISH_3_otherAccountOpening_badConfig() public {
        BBirth memory b = makeBirth(3, [uint8(3), 4, 3, 0], 0x930B);
        BBirth memory other = makeBirth(3, [uint8(3), 4, 3, 0], 0x930C);
        _bornViaInit(b);
        _expectPublishRevert(b.acct, _publishData(other.h), errBadConfig());
    }

    /// @notice PUBLISH step 3: the same slots and salt with a PQ vector the account does not hold (m = 1, epoch 1,
    /// on an account born with m = 0) is BadConfig (spec §5.3, lines 993-994; §7.9, line 2156).
    function test_PUBLISH_3_vectorNotHeld_badConfig() public {
        BBirth memory b = makeBirth(3, [uint8(4), 4, 3, 0], 0x930D);
        _bornViaInit(b);
        EHashOpening memory h = _copy(b.h);
        h.pqEpoch = 1;
        h.keyIds[2] = keccak256("fingerprint");
        _expectPublishRevert(b.acct, _publishData(h), errBadConfig());
    }

    /// @notice S-22 (spec §11.3, lines 3039-3041; §5.3, lines 1002-1003): the opening matches the stored
    /// commitment but PQ_ROOT_SLOT holds another root: BadConfig on the whole-root comparison.
    function test_S22_PUBLISH_3_commitmentMatchesRootDiffers_badConfig() public {
        EHashOpening memory h = reachableOpening(4, 3);
        (address acct,) = anchoredClone(h, 4);
        vm.store(acct, bytes32(PQ_ROOT_SLOT), keccak256("hostile root"));
        _expectPublishRevert(acct, _publishData(h), errBadConfig());
        vm.store(acct, bytes32(PQ_ROOT_SLOT), bytes32(0));
        _expectPublishRevert(acct, _publishData(h), errBadConfig());
    }

    /// @notice S-22 with the zero root stored by a birth with m = 0 and a hostile root forged in its place.
    function test_S22_PUBLISH_3_bornZeroRootReplaced_badConfig() public {
        BBirth memory b = makeBirth(3, [uint8(3), 3, 4, 0], 0x930E);
        _bornViaInit(b);
        vm.store(b.acct, bytes32(PQ_ROOT_SLOT), keccak256("hostile root"));
        _expectPublishRevert(b.acct, _publishData(b.h), errBadConfig());
    }

    /// @notice Same account and opening before and after a forged PQ certificate: Configured, then BadConfig.
    /// Spec §5.4, lines 1050-1055; §7.9, lines 2155-2160; §11.3, lines 3066-3069.
    function test_S26_PUBLISH_3_modePqAfterCertificate_badConfig() public {
        EHashOpening memory h = reachableOpening(4, 2);
        (address acct,) = anchoredClone(h, 2);
        orState(acct, MODE_PQ);
        assertEq(stateOf(acct) & MODE_PQ, MODE_PQ, "MODE_PQ must be active");
        assertEq(stateOf(acct) >> 64, uint256(commitmentOf(h)) >> 64, "stored curve commitment");
        assertEq(pqRootOf(acct), rootOf(h), "no certificate since activation");
        _publishOk(acct, 0, h, address(this));
        assertEq(publishedOf(acct), 0x1000200000001, "PUBLISHED_SLOT = key(2, 1)");

        uint256 st = stateOf(acct);
        EHashOpening memory h2 = _copy(h);
        h2.pqEpoch = 2;
        for (uint256 i = 0; i < 4; i++) {
            if (h2.keyIds[i] == 0) {
                h2.keyIds[i] = keccak256("new fingerprint");
                break;
            }
        }
        bytes32 nextRoot = rootOf(h2);
        assertTrue(nextRoot != pqRootOf(acct), "certificate must change the root");
        vm.store(acct, bytes32(PQ_ROOT_SLOT), nextRoot);
        assertEq(stateOf(acct), st, "certificate keeps the curve commitment");

        _expectPublishRevert(acct, _publishData(h), errBadConfig());
        _expectPublishRevert(acct, _publishData(h2), errBadConfig());
        assertEq(publishedOf(acct), 0x1000200000001, "PUBLISHED_SLOT changed after the certificate");
    }

    /// @notice byte mutation (spec §11.1, lines 2813-2816) on publishConfig, m >= 2: one bit flipped in each byte of the
    /// opening. n -> BadEncoding; slotHash, keyIds, salt -> BadConfig; pqEpoch -> BadEncoding when it becomes 0 with a
    /// non-zero vector, BadConfig otherwise.
    function test_F13_PUBLISH_bitFlipEveryByte_nonZeroVector() public {
        EHashOpening memory h = reachableOpening(4, 3);
        (address acct,) = anchoredClone(h, 3);
        bytes memory data = _publishData(h);
        uint256 epochAt = 4 + 1 + 32 * uint256(h.n);
        uint256[4] memory before = snapshotSlots(acct);
        uint256 published = publishedOf(acct);
        vm.recordLogs();
        for (uint256 i = 4; i < data.length; i++) {
            bytes memory flipped = _withByte(data, i, uint8(data[i]) ^ 0x01);
            bool encoding = i == 4 || (i == epochAt + 3);
            Expect.expectRevertExact(acct, 0, flipped, encoding ? errBadEncoding() : errBadConfig());
        }
        assertNoLogs(vm.getRecordedLogs());
        assertSlotsUnchanged(acct, before);
        assertEq(publishedOf(acct), published, "PUBLISHED_SLOT changed");
    }

    /// @notice byte mutation on publishConfig, account born with m = 0: n, pqEpoch and keyIds bytes -> BadEncoding (vector and
    /// epoch grammar); slotHash and salt bytes -> BadConfig.
    function test_F13_PUBLISH_bitFlipEveryByte_zeroVector() public {
        BBirth memory b = makeBirth(3, [uint8(3), 4, 3, 0], 0x930F);
        _bornViaInit(b);
        bytes memory data = _publishData(b.h);
        uint256 epochAt = 4 + 1 + 32 * uint256(b.h.n);
        uint256 saltAt = epochAt + 4 + 128;
        uint256[4] memory before = snapshotSlots(b.acct);
        uint256 published = publishedOf(b.acct);
        vm.recordLogs();
        for (uint256 i = 4; i < data.length; i++) {
            bytes memory flipped = _withByte(data, i, uint8(data[i]) ^ 0x01);
            bool encoding = i == 4 || (i >= epochAt && i < saltAt);
            Expect.expectRevertExact(b.acct, 0, flipped, encoding ? errBadEncoding() : errBadConfig());
        }
        assertNoLogs(vm.getRecordedLogs());
        assertSlotsUnchanged(b.acct, before);
        assertEq(publishedOf(b.acct), published, "PUBLISHED_SLOT changed");
    }

    // ================================================================================================ helpers

    /// @dev A real birth: Nick creates the clone, initialize runs directly on it with value 0.
    function _bornViaInit(BBirth memory b) private {
        if (b.acct.code.length == 0) createClone(b.c);
        callOkValue(b.acct, 0, initCalldata(b.segment));
        assertEq(stateOf(b.acct), birthWord(b.c), "setup: initialize did not anchor the account");
    }

    function _publishData(EHashOpening memory h) private pure returns (bytes memory) {
        return abi.encodePacked(SEL_PUBLISH, encodeHashOpening(h));
    }

    function _copy(EHashOpening memory h) private pure returns (EHashOpening memory out) {
        out.n = h.n;
        out.pqEpoch = h.pqEpoch;
        out.salt = h.salt;
        for (uint256 i = 0; i < 4; i++) {
            out.slotHashes[i] = h.slotHashes[i];
            out.keyIds[i] = h.keyIds[i];
        }
    }

    function _withByte(bytes memory src, uint256 i, uint8 v) private pure returns (bytes memory out) {
        out = bytes.concat(src);
        out[i] = bytes1(v);
    }

    function _prefix(bytes memory src, uint256 len) private pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = src[i];
        }
    }

    function _padded(EHashOpening memory h) private pure returns (bytes32[4] memory sh) {
        for (uint256 j = 0; j < h.n; j++) {
            sh[j] = h.slotHashes[j];
        }
    }

    /// @dev PUBLISH steps 4-5 from `caller` with `value`: exactly one log, Configured from the account with the
    /// arguments of the opening; one surviving write, PUBLISHED_SLOT := key(updateNonce of the state before, pqEpoch)
    /// (spec §5.4, §5.5); only the clone and the implementation run (no external call); the four other slots and
    /// the code unchanged; the value credited.
    function _publishOk(address acct, uint256 value, EHashOpening memory h, address caller) private {
        uint256[4] memory before = snapshotSlots(acct);
        uint256 key = publishKey(before[0], h.pqEpoch);
        _publishRecorded(acct, value, h, caller, key);
        assertEq(publishedOf(acct), key, "PUBLISHED_SLOT is not the key of the state");
        assertSlotsUnchanged(acct, before);
    }

    /// @dev The recorded part of _publishOk: event, the single write, code and credited value.
    function _publishRecorded(address acct, uint256 value, EHashOpening memory h, address caller, uint256 key) private {
        uint256 old = publishedOf(acct);
        bytes32 codeHash = acct.codehash;
        uint256 balBefore = acct.balance;
        (Vm.AccountAccess[] memory a, Vm.Log[] memory logs) = _callPublish(acct, value, h, caller);
        _assertConfigured(logs, acct, h);
        _assertOnlyPublishedWriteNoCall(a, acct, caller, old, key);
        assertEq(acct.codehash, codeHash, "code changed");
        assertEq(acct.balance, balBefore + value, "value not credited");
    }

    /// @dev One publishConfig CALL from `caller` with `value`, recorded (state diff and logs); it must succeed.
    function _callPublish(address acct, uint256 value, EHashOpening memory h, address caller)
        private
        returns (Vm.AccountAccess[] memory a, Vm.Log[] memory logs)
    {
        bytes memory data = _publishData(h);
        if (caller != address(this)) vm.deal(caller, value);
        vm.recordLogs();
        startDiff();
        if (caller != address(this)) vm.prank(caller);
        (bool ok, bytes memory ret) = acct.call{value: value}(data);
        a = stopDiff();
        logs = vm.getRecordedLogs();
        if (!ok) assertEq(ret, bytes(""), "publishConfig reverted");
        assertTrue(ok, "publishConfig reverted");
    }

    /// @dev Exactly one log: Configured from the account, not anonymous, with the opening's arguments (spec
    /// §7.9, line 2156; §7.10, line 2206: n = 3 leaves slotHashes[3] = 0).
    function _assertConfigured(Vm.Log[] memory logs, address acct, EHashOpening memory h) private pure {
        assertEq(logs.length, 1, "exactly one log expected");
        assertEq(logs[0].emitter, acct, "Configured emitter");
        assertEq(logs[0].topics.length, 1, "Configured topics");
        assertEq(logs[0].topics[0], PUB_T_CONFIGURED_TOPIC, "Configured signature");
        assertEq(logs[0].data, abi.encode(h.n, _padded(h), h.pqEpoch, h.keyIds, h.salt), "Configured data");
    }

    /// @dev I-07 (spec §5.5): every surviving write is on the account at PUBLISHED_SLOT, and there is exactly one, from
    /// `old` to `key`; only the clone, the implementation, the cold runtime (v0.6.0: SEL_PUBLISH is delegated to
    /// COLD), the caller, this contract and the cheatcode address appear (no other external call from the account).
    function _assertOnlyPublishedWriteNoCall(
        Vm.AccountAccess[] memory a,
        address acct,
        address caller,
        uint256 old,
        uint256 key
    ) private view {
        uint256 n;
        for (uint256 i = 0; i < a.length; i++) {
            Vm.StorageAccess[] memory s = a[i].storageAccesses;
            for (uint256 k = 0; k < s.length; k++) {
                if (!s[k].isWrite || s[k].reverted) continue;
                n++;
                assertEq(s[k].account, acct, "publishConfig wrote another account");
                assertEq(s[k].slot, bytes32(PUBLISHED_SLOT), "publishConfig wrote a slot other than PUBLISHED_SLOT");
                assertEq(s[k].previousValue, bytes32(old), "previous value of PUBLISHED_SLOT");
                assertEq(s[k].newValue, bytes32(key), "PUBLISHED_SLOT written with another value than the key");
            }
        }
        assertEq(n, 1, "publishConfig: exactly one surviving storage write (PUBLISHED_SLOT) expected");
        address[] memory allowed = new address[](6);
        allowed[0] = acct;
        allowed[1] = IMPL_ADDR;
        allowed[2] = address(this);
        allowed[3] = address(vm);
        allowed[4] = caller;
        allowed[5] = COLD_ADDR;
        assertAccessedSubset(a, allowed);
    }

    /// @dev Value 0 and value > 0 revert with exactly `err`; slots, PUBLISHED_SLOT included, code and balances
    /// unchanged; no log.
    function _expectPublishRevert(address acct, bytes memory data, bytes memory err) private {
        uint256[4] memory before = snapshotSlots(acct);
        uint256 published = publishedOf(acct);
        bytes32 codeHash = acct.codehash;
        vm.recordLogs();
        expectRevertExactKeepsBalances(acct, 0, data, err);
        expectRevertExactKeepsBalances(acct, PUB_T_VALUE, data, err);
        assertNoLogs(vm.getRecordedLogs());
        assertSlotsUnchanged(acct, before);
        assertEq(publishedOf(acct), published, "PUBLISHED_SLOT changed by a rejected publishConfig");
        assertEq(acct.codehash, codeHash, "code changed by a rejected publishConfig");
    }
}
