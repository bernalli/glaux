// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {EHashOpening, GlauxGen, Rng} from "../lib/GlauxEncoder.sol";
import {BirthKit, BBirth} from "../base/BirthKit.sol";

/// @notice Blind tests of the publish-once rule of publishConfig (spec §5.4 publication slot and configuration state,
/// §5.5 write whitelist, §7.9 steps 1-5, §7.10 Duplicate). On each copy publishConfig emits Configured at most once per
/// configuration state (updateNonce, pqEpoch), for any caller and any value: the second publication of a state fails
/// Duplicate at step 4, after BadState (step 1), BadEncoding (step 2) and BadConfig (step 3), before the write and the
/// event of step 5. The Configured of initialize is not a publication: initialize leaves PUBLISHED_SLOT at 0.
/// @dev Each test names its obligation PO-nn and the specification rules that define it. Every negative runs with value 0 and
/// value > 0 and compares the exact error data, the logs, the five slots (the four of snapshotSlots and
/// PUBLISHED_SLOT), the code and the balances with the pre-state. Every positive checks exactly one surviving storage
/// write (PUBLISHED_SLOT := publishKey), one Configured from the account with the opening's arguments, the other four
/// slots, the code, the credited value and empty returndata. The PO-07 enumerations run in batches through an
/// external self-call: each batch is one top-level call under the isolate profile and starts with fresh memory.
contract GlauxPublishOnceTest is BirthKit {
    bytes32 private constant CONFIGURED_TOPIC = keccak256("Configured(uint8,bytes32[4],uint32,bytes32[4],bytes32)");
    /// @dev EVENT-DISCOVERY-1, Option 4B: initialize emits one Discover(slotHash) per slot after Configured;
    /// publishConfig emits none.
    bytes32 private constant DISCOVER_TOPIC = keccak256("Discover(bytes32)");
    uint256 private constant PO_VALUE = 1 ether;
    address private constant PO_FIRST = address(uint160(0xD001));

    /// @dev Literals of spec §5.4, written out: the account's own slot constant is observed through the slot it
    /// writes, never through the fixture.
    uint256 private constant PUBLISHED_SLOT_LIT = 0x950e3542763b5b6397dce247df4262e41d629b8ac6f68d02015a578f47699b6f;
    uint256 private constant KEY_0_0_LIT = 0x1000000000000;
    uint256 private constant KEY_0_1_LIT = 0x1000000000001;
    uint256 private constant KEY_MAX_LIT = 0x1ffffffffffff;

    /// @dev Batch kinds of PO-07.
    uint8 private constant PO07_TRUNCATIONS = 1;
    uint8 private constant PO07_N_DOMAIN = 2;
    uint8 private constant PO07_OTHER = 3;
    uint8 private constant PO07_BAD_STATE = 4;
    uint8 private constant PO07_BIT_FLIPS = 5;

    // ============================================================================== PO-01 to PO-03: second publication

    /// @notice PO-01: real birth, n = 3 and n = 4, m = 0: the identical second call is Duplicate.
    function test_PO01_secondPublishSameCaller_duplicate() public {
        BBirth memory b3 = makeBirth(3, [uint8(3), 4, 1, 0], 0xA101);
        _bornViaInit(b3);
        _firstThenDuplicate(b3.acct, b3.h, address(this));
        BBirth memory b4 = makeBirth(4, [uint8(1), 2, 3, 4], 0xA102);
        _bornViaInit(b4);
        _firstThenDuplicate(b4.acct, b4.h, CALLER);
    }

    /// @notice PO-02: any first and second caller, any two values: the second is Duplicate.
    function testFuzz_PO02_secondPublishAnyCaller_duplicate(
        uint256 seed,
        bool four,
        uint160 first,
        uint160 second,
        uint256 v1,
        uint256 v2
    ) public {
        BBirth memory b = makeBirth(four ? uint8(4) : uint8(3), [uint8(3), 4, 4, 3], seed);
        _bornViaInit(b);
        address c1 = _eoa(first, b.acct);
        address c2 = _eoa(second, b.acct);
        uint256 key = _publishOk(b.acct, bound(v1, 0, 10 ether), b.h, c1);
        bytes memory data = _publishData(b.h);
        _expectPublishRevert(b.acct, c2, data, errDuplicate());
        _revertOnce(b.acct, c2, bound(v2, 0, 10 ether), data, errDuplicate());
        assertEq(publishedOf(b.acct), key, "PUBLISHED_SLOT moved by a rejected publication");
    }

    /// @notice PO-02: fixed second callers: the first caller, a third party, the account, this.
    function test_PO02_secondPublishFixedCallers_duplicate() public {
        BBirth memory b = makeBirth(4, [uint8(4), 3, 2, 1], 0xA201);
        _bornViaInit(b);
        uint256 key = _publishOk(b.acct, PO_VALUE, b.h, PO_FIRST);
        bytes memory data = _publishData(b.h);
        address[4] memory nextCallers = [PO_FIRST, CALLER, b.acct, address(this)];
        for (uint256 i = 0; i < 4; i++) {
            _expectPublishRevert(b.acct, nextCallers[i], data, errDuplicate());
        }
        assertEq(publishedOf(b.acct), key, "PUBLISHED_SLOT moved by a rejected publication");
    }

    /// @notice PO-03: 1 to 8 later attempts, random callers and values: all Duplicate, one log.
    function testFuzz_PO03_repeatedAttempts_allDuplicate(bytes32 seed, uint8 attempts) public {
        reseed(seed);
        (address acct, EHashOpening memory h) = _reachable();
        uint256 count = 1 + uint256(attempts) % 8;
        uint256 snap = vm.snapshotState();
        _po03Sequence(acct, h, count, false);
        assertTrue(vm.revertToState(snap), "snapshot restore failed");
        _po03Sequence(acct, h, count, true);
    }

    // ================================================================================ PO-04, PO-05: the slot word

    /// @notice PO-04: forged state and slot value v: Duplicate iff v is the key, else success.
    function testFuzz_PO04_slotValue_duplicateIffKey(bytes32 seed, uint16 u, uint256 v, bool hit) public {
        reseed(seed);
        (address acct, EHashOpening memory h) = _drawForged(u, 0, 4);
        uint256 key = publishKey(stateOf(acct), h.pqEpoch);
        _slotCase(acct, h, hit ? key : v, key);
    }

    /// @notice PO-04: the mandatory values of v around the key, each from the same snapshot.
    function testFuzz_PO04_mandatorySlotValues(bytes32 seed, uint16 u) public {
        reseed(seed);
        (address acct, EHashOpening memory h) = _drawForged(u, 0, 4);
        uint256 key = publishKey(stateOf(acct), h.pqEpoch);
        uint256[10] memory vals = _mandatoryValues(key, u, h.pqEpoch);
        uint256 snap = vm.snapshotState();
        for (uint256 i = 0; i < vals.length; i++) {
            vm.revertToState(snap);
            _slotCase(acct, h, vals[i], key);
        }
    }

    /// @notice PO-05: key layout at the bounds of updateNonce and pqEpoch, at the literal slot.
    function test_PO05_keyLayoutAtBounds_literalSlot() public {
        assertEq(PUBLISHED_SLOT, PUBLISHED_SLOT_LIT, "fixture slot constant");
        uint16[4] memory us = [uint16(0), 1, type(uint16).max - 1, type(uint16).max];
        uint32[4] memory es = [uint32(0), 1, type(uint32).max - 1, type(uint32).max];
        for (uint256 i = 0; i < 4; i++) {
            for (uint256 j = 0; j < 4; j++) {
                uint8 m = es[j] == 0 ? 0 : uint8(1 + ((i + j) % 4));
                bytes32 salt = us[i] == 0 ? bytes32(0) : nextWord();
                (address acct, EHashOpening memory h) = _forged(uint8(3 + ((i + j) % 2)), m, us[i], es[j], salt);
                _publishOk(acct, 0, h, address(this));
                _assertLayout(uint256(vm.load(acct, bytes32(PUBLISHED_SLOT_LIT))), us[i], es[j]);
            }
        }
    }

    // ================================================================================ PO-06: change of state

    /// @notice PO-06, case (a): curve change (u + 1, new salt, same root) after a publication.
    function testFuzz_PO06_curveChange_newKeyOldBadConfigThenDuplicate(bytes32 seed, uint16 u) public {
        reseed(seed);
        u = uint16(bound(uint256(u), 0, uint256(type(uint16).max) - 1));
        (address acct, EHashOpening memory h) = _drawForged(u, 0, 4);
        uint256 oldKey = _publishOk(acct, 0, h, address(this));
        EHashOpening memory h2 = _copy(h);
        h2.salt = nextWord();
        forgeAnchor(acct, commitmentOf(h2), rootOf(h2), u + 1);
        assertEq(pqRootOf(acct), rootOf(h), "a curve change keeps the root");
        _afterChange(acct, h, h2, oldKey);
    }

    /// @notice PO-06, case (b): certificate with MODE_PQ off (same u, epoch + 1, new root and c).
    function testFuzz_PO06_certificateModePqOff_newKeyOldBadConfigThenDuplicate(bytes32 seed, uint16 u) public {
        reseed(seed);
        (address acct, EHashOpening memory h) = _drawForged(u, 2, 4);
        uint256 oldKey = _publishOk(acct, 0, h, address(this));
        EHashOpening memory h2 = _copy(h);
        h2.pqEpoch = h.pqEpoch + 1;
        h2.keyIds[_firstNonZero(h.keyIds)] = nextWord();
        forgeAnchor(acct, commitmentOf(h2), rootOf(h2), u);
        _afterChange(acct, h, h2, oldKey);
    }

    /// @notice PO-06, case (c): INIT_RESERVE (u + 1, epoch + 1, m from 0 or 1 to 2 or more).
    function testFuzz_PO06_initReserve_newKeyOldBadConfigThenDuplicate(bytes32 seed, uint16 u) public {
        reseed(seed);
        u = uint16(bound(uint256(u), 0, uint256(type(uint16).max) - 1));
        (address acct, EHashOpening memory h) = _drawForged(u, 0, 1);
        uint256 oldKey = _publishOk(acct, 0, h, address(this));
        EHashOpening memory h2 = _copy(h);
        h2.pqEpoch = h.pqEpoch + 1;
        uint256 newM = 2 + uint256(nextWord()) % 3;
        uint256 m = fingerprintCount(h2.keyIds);
        for (uint256 p = 0; p < 4 && m < newM; p++) {
            if (h2.keyIds[p] != 0) continue;
            h2.keyIds[p] = nextWord();
            m++;
        }
        h2.salt = nextWord();
        forgeAnchor(acct, commitmentOf(h2), rootOf(h2), u + 1);
        _afterChange(acct, h, h2, oldKey);
    }

    /// @notice PO-06 () with a return to the identical opening at a later updateNonce: a new state.
    function testFuzz_PO06_identicalOpeningLaterNonce_newPublication(bytes32 seed, uint16 u, bool midPublished) public {
        reseed(seed);
        u = uint16(bound(uint256(u), 0, uint256(type(uint16).max) - 2));
        (address acct, EHashOpening memory h) = _drawForged(u, 0, 4);
        uint256 firstKey = _publishOk(acct, 0, h, address(this));
        EHashOpening memory h2 = _copy(h);
        h2.salt = nextWord();
        forgeAnchor(acct, commitmentOf(h2), rootOf(h2), u + 1);
        if (midPublished) _publishOk(acct, 0, h2, CALLER);
        forgeAnchor(acct, commitmentOf(h), rootOf(h), u + 2);
        uint256 key = _publishOk(acct, 0, h, CALLER);
        assertTrue(key != firstKey, "the same opening at a later updateNonce has another key");
        _expectPublishRevert(acct, address(this), _publishData(h), errDuplicate());
        _expectPublishRevert(acct, CALLER, _publishData(h2), errBadConfig());
    }

    // ========================================================================= PO-07: check order on a published state

    /// @notice PO-07: n = 3, every mask and epoch class, every truncation, before and after.
    function test_PO07_n3_truncationsBeforeAndAfterPublish_badEncoding() public {
        _po07Run(3, PO07_TRUNCATIONS);
    }

    /// @notice PO-07: n = 4, every mask and epoch class, every truncation, before and after.
    function test_PO07_n4_truncationsBeforeAndAfterPublish_badEncoding() public {
        _po07Run(4, PO07_TRUNCATIONS);
    }

    /// @notice PO-07: n = 3, the 254 values of n out of domain and the 3-4 swap, before, after.
    function test_PO07_n3_nOutOfDomainAndSwap_badEncoding() public {
        _po07Run(3, PO07_N_DOMAIN);
    }

    /// @notice PO-07: n = 4, the 254 values of n out of domain and the 3-4 swap, before, after.
    function test_PO07_n4_nOutOfDomainAndSwap_badEncoding() public {
        _po07Run(4, PO07_N_DOMAIN);
    }

    /// @notice PO-07: n = 3, tails, epoch-vector, BadConfig, BadState and the order of the steps.
    function test_PO07_n3_tailsVectorConfigAndOrder() public {
        _po07Run(3, PO07_OTHER);
    }

    /// @notice PO-07: n = 4, tails, epoch-vector, BadConfig, BadState and the order of the steps.
    function test_PO07_n4_tailsVectorConfigAndOrder() public {
        _po07Run(4, PO07_OTHER);
    }

    /// @notice byte mutation and PO-07: flip each opening byte before and after publication.
    function test_PO07_bitFlipsBeforeAndAfterPublish() public {
        for (uint8 n = 3; n <= 4; n++) {
            for (uint256 mask = 0; mask <= 3; mask += 3) {
                (address acct, EHashOpening memory h) = _maskAccount(n, mask, mask == 0 ? uint32(0) : uint32(1));
                this.po07Probe(acct, h, PO07_BIT_FLIPS, false);
                _publishOk(acct, 0, h, address(this));
                this.po07Probe(acct, h, PO07_BIT_FLIPS, true);
            }
        }
    }

    // ================================================================================ PO-08: accesses to the slot

    /// @notice PO-08: failures of steps 1-3 never read or write PUBLISHED_SLOT, even published.
    function test_PO08_stepsOneToThreeFailures_noAccessToSlot() public {
        EHashOpening memory h = reachableOpening(4, 3);
        (address acct,) = anchoredClone(h, 6);
        _po08Failures(acct, h);
        vm.store(acct, bytes32(PUBLISHED_SLOT), bytes32(publishKey(stateOf(acct), h.pqEpoch)));
        _po08Failures(acct, h);
        EHashOpening memory h0 = reachableOpening(3, 2);
        address fresh = createClone(commitmentOf(h0));
        _noAccessRevert(fresh, _publishData(h0), errBadState());
    }

    /// @notice PO-08: Duplicate reads PUBLISHED_SLOT and writes it never, not even reverted.
    function test_PO08_duplicate_readsSlot_noWriteEvenReverted() public {
        EHashOpening memory h = reachableOpening(3, 2);
        (address acct,) = anchoredClone(h, 4);
        vm.store(acct, bytes32(PUBLISHED_SLOT), bytes32(publishKey(stateOf(acct), h.pqEpoch)));
        _po08Duplicate(acct, h);
        BBirth memory b = makeBirth(4, [uint8(3), 4, 3, 4], 0xA801);
        _bornViaInit(b);
        _publishOk(b.acct, 0, b.h, CALLER);
        _po08Duplicate(b.acct, b.h);
    }

    /// @notice PO-08: a success leaves exactly one surviving write, the one of PUBLISHED_SLOT.
    function test_PO08_success_exactlyOneSurvivingWrite() public {
        EHashOpening memory h = reachableOpening(3, 3);
        (address acct,) = anchoredClone(h, 8);
        _po08Success(acct, h);
        EHashOpening memory h2 = reachableOpening(4, 2);
        (address acct2,) = anchoredClone(h2, 8);
        vm.store(acct2, bytes32(PUBLISHED_SLOT), bytes32(publishKey(uint256(7) << 40, h2.pqEpoch)));
        _po08Success(acct2, h2);
    }

    // ===================================================================================== PO-09: birth

    /// @notice PO-09: initialize leaves PUBLISHED_SLOT untouched; first publish, then Duplicate.
    function test_PO09_birthViaInitialize_isNotAPublication() public {
        _po09Initialize(makeBirth(3, [uint8(3), 4, 3, 0], 0xA901));
        _po09Initialize(makeBirth(4, [uint8(4), 3, 4, 3], 0xA902));
    }

    /// @notice PO-09: Entry with accountCallData SEL_PUBLISH || birth opening, then Duplicate.
    function test_PO09_birthAndPublishThroughEntry_thenDuplicate() public {
        if (ENTRY_ADDR.code.length == 0) installEntry();
        _po09Entry(makeBirth(3, [uint8(3), 4, 4, 0], 0xA911), 0);
        _po09Entry(makeBirth(4, [uint8(1), 3, 4, 2], 0xA912), PO_VALUE);
    }

    // ============================================================================== PO-10 to PO-12: flags

    /// @notice PO-10: MODE_PQ on a never-published state without certificate: first, Duplicate.
    function test_PO10_modePqUnpublished_firstThenDuplicate() public {
        for (uint8 n = 3; n <= 4; n++) {
            EHashOpening memory h = reachableOpening(n, 2 + (n % 3));
            (address acct,) = anchoredClone(h, uint16(n));
            orState(acct, MODE_PQ);
            uint256 key = _publishOk(acct, 0, h, CALLER);
            assertEq(key, (uint256(1) << 48) | (uint256(n) << 32) | h.pqEpoch, "key of the configuration state");
            _expectPublishRevert(acct, address(this), _publishData(h), errDuplicate());
        }
    }

    /// @notice PO-10: published with MODE_PQ off, then MODE_PQ (MIGRA with k = 0): Duplicate.
    function test_PO10_publishedThenModePq_duplicate() public {
        EHashOpening memory h = reachableOpening(3, 2);
        (address acct,) = anchoredClone(h, 1);
        uint256 key = _publishOk(acct, 0, h, address(this));
        orState(acct, MODE_PQ);
        _expectPublishRevert(acct, CALLER, _publishData(h), errDuplicate());
        assertEq(publishedOf(acct), key, "PUBLISHED_SLOT after MIGRA without certificates");
    }

    /// @notice PO-10: forged certificate in MODE_PQ: old and new opening BadConfig, slot kept.
    function test_PO10_certificateInModePq_badConfig_slotKept() public {
        EHashOpening memory h = reachableOpening(4, 2);
        (address acct,) = anchoredClone(h, 2);
        orState(acct, MODE_PQ);
        uint256 snap = vm.snapshotState();
        _po10Certificate(acct, h, 0);
        vm.revertToState(snap);
        uint256 key = _publishOk(acct, 0, h, address(this));
        _po10Certificate(acct, h, key);
    }

    /// @notice PO-11: LOCK returns BadState before first publication and before Duplicate.
    function test_PO11_lockOn_rejectsUnpublishedAndPublishedState() public {
        BBirth memory b = makeBirth(3, [uint8(3), 1, 4, 0], 0xAB01);
        _bornViaInit(b);
        _po11Lock(b.acct, b.h);
        EHashOpening memory h = reachableOpening(4, 4);
        (address acct,) = anchoredClone(h, 12);
        _po11Lock(acct, h);
    }

    /// @notice LOCK blocks base and upgraded publication. With LOCK clear, an upgraded clone with no core returns
    /// NoModule, and the base clone can publish once even with MODE_PQ set.
    function test_PO12_lockAndUpgradedDispatch_precedePublication() public {
        for (uint256 i = 0; i < 8; i++) {
            EHashOpening memory h = reachableOpening(uint8(3 + i % 2), uint8(2 + i % 3));
            (address acct,) = anchoredClone(h, uint16(i + 1));
            uint256 snap = vm.snapshotState();
            bytes memory data = _publishData(h);
            uint256 key = _publishOk(acct, 0, h, CALLER);
            _expectPublishRevert(acct, address(this), data, errDuplicate());

            uint256 flags;
            if ((i & 2) != 0) flags |= LOCK;
            if ((i & 4) != 0) flags |= MODE_PQ;

            for (uint256 upgraded = 0; upgraded < 2; upgraded++) {
                uint256 variant = flags | (upgraded == 0 ? 0 : UPGRADED);
                if (variant == 0) continue;
                assertTrue(vm.revertToState(snap), "snapshot restore failed");
                orState(acct, variant);
                if (variant & LOCK != 0) {
                    _expectPublishRevert(acct, CALLER, data, errBadState());
                    _expectPublishRevert(acct, CALLER, abi.encodePacked(SEL_PUBLISH), errBadState());
                } else if (variant & UPGRADED != 0) {
                    _expectPublishRevert(acct, CALLER, data, errNoModule());
                    _expectPublishRevert(acct, CALLER, abi.encodePacked(SEL_PUBLISH), errNoModule());
                } else {
                    assertEq(_publishOk(acct, 0, h, CALLER), key, "MODE_PQ changed the publication key");
                    _expectPublishRevert(acct, address(this), data, errDuplicate());
                }
            }
        }
    }

    // ============================================================================= PO-13, PO-14: copies and value

    /// @notice PO-13: two copies in the same birth state publish once each; no write elsewhere.
    function test_PO13_twoCopies_publishIndependently() public {
        BBirth memory ba = makeBirth(3, [uint8(3), 4, 1, 0], 0xAD01);
        BBirth memory bb = makeBirth(3, [uint8(4), 3, 2, 0], 0xAD02);
        _bornViaInit(ba);
        _bornViaInit(bb);
        uint256 keyA = _publishOk(ba.acct, 0, ba.h, CALLER);
        assertEq(publishedOf(bb.acct), 0, "PUBLISHED_SLOT of the other copy changed");
        assertEq(publishedOf(IMPL_ADDR), 0, "PUBLISHED_SLOT of the implementation written");
        _expectPublishRevert(bb.acct, CALLER, _publishData(ba.h), errBadConfig());
        uint256 keyB = _publishOk(bb.acct, 0, bb.h, CALLER);
        assertEq(keyB, keyA, "both copies are in the birth state (0, 0)");
        assertEq(publishedOf(ba.acct), keyA, "PUBLISHED_SLOT of the first copy changed");
        _expectPublishRevert(ba.acct, address(this), _publishData(ba.h), errDuplicate());
        _expectPublishRevert(bb.acct, address(this), _publishData(bb.h), errDuplicate());
        assertEq(publishedOf(IMPL_ADDR), 0, "PUBLISHED_SLOT of the implementation written");
    }

    /// @notice PO-14: value 0 and > 0 from one snapshot: same outcome; then Duplicate for both.
    function test_PO14_valueZeroAndPositive_sameOutcome() public {
        EHashOpening memory h = reachableOpening(4, 3);
        (address acct,) = anchoredClone(h, 5);
        bytes memory data = _publishData(h);
        uint256 snap = vm.snapshotState();
        uint256 k0 = _publishOk(acct, 0, h, CALLER);
        _expectPublishRevert(acct, CALLER, data, errDuplicate());
        vm.revertToState(snap);
        assertEq(publishedOf(acct), 0, "snapshot not restored");
        uint256 k1 = _publishOk(acct, 3 ether, h, CALLER);
        assertEq(k1, k0, "value 0 and value > 0 must store the same key");
        _expectPublishRevert(acct, CALLER, data, errDuplicate());
        _expectPublishRevert(acct, address(this), data, errDuplicate());
    }

    error PO14Rollback();

    function po14PublishThenRevert(address acct, bytes calldata data, uint256 key) external payable {
        require(msg.sender == address(this), "internal only");
        assertEq(callOkValue(acct, msg.value, data).length, 0, "publish returned data");
        assertEq(publishedOf(acct), key, "publication did not reach the nested frame");
        revert PO14Rollback();
    }

    function test_PO14_outerRevert_restoresMarkerAndAllowsRetry() public {
        EHashOpening memory h = reachableOpening(4, 3);
        (address acct,) = anchoredClone(h, 5);
        uint256[5] memory before = _snap5(acct);
        uint256 balance = acct.balance;
        bytes memory data = _publishData(h);
        bytes memory outer = abi.encodeCall(this.po14PublishThenRevert, (acct, data, publishKey(before[0], h.pqEpoch)));

        startDiff();
        expectRevertExactKeepsBalances(address(this), PO_VALUE, outer, abi.encodeWithSelector(PO14Rollback.selector));
        (, uint256 writes, uint256 surviving) = _slotAccesses(stopDiff(), acct);
        assertEq(writes, 1, "nested publish did not write exactly once");
        assertEq(surviving, 0, "publication write survived the outer revert");
        _assertSnap5(acct, before);
        assertEq(acct.balance, balance, "publication value survived the outer revert");

        _publishOk(acct, PO_VALUE, h, address(this));
        _expectPublishRevert(acct, address(this), data, errDuplicate());
    }

    // ===================================================================================== PO-16: fixture

    /// @notice PO-16: publishKey reads only the updateNonce field [40, 56) of the state word.
    function testFuzz_PO16_publishKey_onlyUpdateNonceField(uint256 st, uint32 e) public pure {
        uint256 k = publishKey(st, e);
        assertEq(k, (uint256(1) << 48) | (((st >> 40) & 0xffff) << 32) | e, "publishKey formula");
        assertEq(k >> 49, 0, "bits [49, 256) must be zero");
        assertEq(publishKey(st & (uint256(0xffff) << 40), e), k, "publishKey read bits outside updateNonce");
    }

    /// @notice PO-16: publishedOf reads the literal slot of the given account.
    function test_PO16_publishedOf_readsLiteralSlot() public {
        (address acct,) = freshClone();
        assertEq(publishedOf(acct), 0, "fresh clone");
        vm.store(acct, bytes32(PUBLISHED_SLOT_LIT), bytes32(uint256(0xabc)));
        assertEq(publishedOf(acct), 0xabc, "publishedOf");
    }

    // ================================================================================== PO-07 batches (self-call)

    /// @notice One PO-07 batch on `acct`: every call must revert with the exact error. Logs, the five slots, the code
    /// and both balances are compared with the pre-state at the end of the batch.
    /// @dev External so that each batch is one top-level call (one transaction under isolate) with its own memory.
    function po07Probe(address acct, EHashOpening memory h, uint8 kind, bool published) external {
        require(msg.sender == address(this), "internal only");
        uint256[5] memory before = _snap5(acct);
        bytes32 codeHash = acct.codehash;
        uint256 acctBalance = acct.balance;
        uint256 selfBalance = address(this).balance;
        vm.recordLogs();
        if (kind == PO07_TRUNCATIONS) {
            _po07Truncations(acct, h);
        } else if (kind == PO07_N_DOMAIN) {
            _po07NDomain(acct, h);
        } else if (kind == PO07_BAD_STATE) {
            _po07BadState(acct, h);
        } else if (kind == PO07_BIT_FLIPS) {
            _po07BitFlips(acct, h);
        } else {
            _po07Other(acct, h, published);
        }
        assertNoLogs(vm.getRecordedLogs());
        _assertSnap5(acct, before);
        assertEq(acct.codehash, codeHash, "code changed by a rejected publishConfig");
        assertEq(acct.balance, acctBalance, "account balance changed by rejected calls");
        assertEq(address(this).balance, selfBalance, "caller balance changed by rejected calls");
    }

    /// @dev For each n, every PQ mask (16) and every epoch class (0 with m = 0; 1 and 2^32 - 1 with m >= 1): one copy
    /// anchored on that opening, the batch before the publication, a real publication, the batch after it.
    function _po07Run(uint8 n, uint8 kind) private {
        for (uint256 mask = 0; mask < 16; mask++) {
            uint256 epochs = mask == 0 ? uint256(1) : uint256(2);
            for (uint256 k = 0; k < epochs; k++) {
                uint32 e = mask == 0 ? uint32(0) : (k == 0 ? uint32(1) : type(uint32).max);
                (address acct, EHashOpening memory h) = _maskAccount(n, mask, e);
                _po07State(acct, h, kind, false);
                _publishOk(acct, 0, h, address(this));
                _po07State(acct, h, kind, true);
            }
        }
    }

    /// @dev One state of PO-07. For PO07_OTHER also: ANCHORED off with the other defects (BadState first), and a
    /// hostile PQ_ROOT_SLOT under an opening that matches the commitment (BadConfig before Duplicate).
    function _po07State(address acct, EHashOpening memory h, uint8 kind, bool published) private {
        this.po07Probe(acct, h, kind, published);
        if (kind != PO07_OTHER) return;
        uint256 st = stateOf(acct);
        vm.store(acct, bytes32(STATE_SLOT), bytes32(st & ~ANCHORED));
        this.po07Probe(acct, h, PO07_BAD_STATE, published);
        vm.store(acct, bytes32(STATE_SLOT), bytes32(st));
        _po07HostileRoot(acct, h);
    }

    /// @dev Every truncation down to the bare selector included: BadEncoding.
    function _po07Truncations(address acct, EHashOpening memory h) private {
        bytes memory data = _publishData(h);
        bytes memory err = errBadEncoding();
        for (uint256 len = 4; len < data.length; len++) {
            _rev(acct, 0, data, len, err);
            _rev(acct, PO_VALUE, data, len, err);
        }
    }

    /// @dev The 254 values of the n byte outside {3, 4}, then n swapped between 3 and 4, same length: BadEncoding.
    function _po07NDomain(address acct, EHashOpening memory h) private {
        bytes memory data = _publishData(h);
        bytes memory err = errBadEncoding();
        for (uint256 v = 0; v < 256; v++) {
            if (v == 3 || v == 4) continue;
            data[4] = bytes1(uint8(v));
            _revBoth(acct, data, err);
        }
        data[4] = bytes1(h.n == 3 ? uint8(4) : uint8(3));
        _revBoth(acct, data, err);
        data[4] = bytes1(h.n);
    }

    function _po07BitFlips(address acct, EHashOpening memory h) private {
        bytes memory data = _publishData(h);
        bytes memory enc = errBadEncoding();
        bytes memory cfg = errBadConfig();
        uint256 epochAt = 5 + 32 * uint256(h.n);
        for (uint256 i = 4; i < data.length; i++) {
            bool badEncoding = i == 4 || (h.pqEpoch == 0 ? i >= epochAt && i < epochAt + 132 : i == epochAt + 3);
            data[i] ^= bytes1(0x01);
            _revBoth(acct, data, badEncoding ? enc : cfg);
            data[i] ^= bytes1(0x01);
        }
    }

    function _po07Other(address acct, EHashOpening memory h, bool published) private {
        bytes memory enc = errBadEncoding();
        _po07Tails(acct, h, enc);
        _po07Incoherent(acct, h, enc);
        _po07EncodingFirst(acct, h, enc);
        bytes memory cfg = errBadConfig();
        _po07SlotHashes(acct, h, cfg);
        _po07Vector(acct, h, cfg);
        _po07Elsewhere(acct, h, cfg);
        // The valid opening of a published state: Duplicate, after every BadConfig above on the same state.
        if (published) _revBoth(acct, _publishData(h), errDuplicate());
    }

    /// @dev Non-empty generated tails of 1, 31, 32, 33 and 64 bytes, and zero tails of 1, 32 and 64 bytes: BadEncoding.
    function _po07Tails(address acct, EHashOpening memory h, bytes memory enc) private {
        bytes memory data = _publishData(h);
        Rng memory r = Rng(keccak256(abi.encode("po07.tail", h.salt, h.slotHashes[0], h.pqEpoch)));
        uint8[5] memory lens = [uint8(1), 31, 32, 33, 64];
        for (uint256 i = 0; i < 5; i++) {
            _revBoth(acct, bytes.concat(data, GlauxGen.randBytes(r, lens[i])), enc);
        }
        _revBoth(acct, bytes.concat(data, bytes1(0x00)), enc);
        _revBoth(acct, bytes.concat(data, bytes32(0)), enc);
        _revBoth(acct, bytes.concat(data, bytes32(0), bytes32(0)), enc);
    }

    /// @dev Both incoherences between epoch and vector (zero vector with epoch != 0, non-zero vector with epoch 0).
    function _po07Incoherent(address acct, EHashOpening memory h, bytes memory enc) private {
        EHashOpening memory x = _copy(h);
        if (fingerprintCount(h.keyIds) == 0) {
            x.pqEpoch = 1;
            _revBoth(acct, _publishData(x), enc);
            x.pqEpoch = type(uint32).max;
            _revBoth(acct, _publishData(x), enc);
            x = _copy(h);
            x.keyIds[2] = keccak256(abi.encode("po07.lone", h.slotHashes[0]));
            _revBoth(acct, _publishData(x), enc);
        } else {
            x.pqEpoch = 0;
            _revBoth(acct, _publishData(x), enc);
            x = _copy(h);
            for (uint256 p = 0; p < 4; p++) {
                x.keyIds[p] = bytes32(0);
            }
            _revBoth(acct, _publishData(x), enc);
        }
    }

    /// @dev A BadConfig opening (other salt) with one grammar defect each: BadEncoding, step 2 before step 3.
    function _po07EncodingFirst(address acct, EHashOpening memory h, bytes memory enc) private {
        EHashOpening memory x = _copy(h);
        x.salt = h.salt ^ bytes32(uint256(1));
        bytes memory data = _publishData(x);
        _revBoth(acct, bytes.concat(data, bytes1(0x00)), enc);
        _rev(acct, 0, data, data.length - 1, enc);
        _rev(acct, PO_VALUE, data, data.length - 1, enc);
        _revBoth(acct, _withByte(data, 4, 0), enc);
        _revBoth(acct, _withByte(data, 4, h.n == 3 ? uint8(4) : uint8(3)), enc);
        x.pqEpoch = fingerprintCount(h.keyIds) == 0 ? uint32(1) : uint32(0);
        _revBoth(acct, _publishData(x), enc);
    }

    /// @dev Grammar kept: every slotHash duplicated onto another position, every pair swapped, one rotation.
    function _po07SlotHashes(address acct, EHashOpening memory h, bytes memory cfg) private {
        for (uint256 i = 0; i < h.n; i++) {
            for (uint256 j = 0; j < h.n; j++) {
                if (i == j) continue;
                EHashOpening memory x = _copy(h);
                x.slotHashes[j] = h.slotHashes[i];
                _revBoth(acct, _publishData(x), cfg);
                if (i > j) continue;
                x = _copy(h);
                (x.slotHashes[i], x.slotHashes[j]) = (h.slotHashes[j], h.slotHashes[i]);
                _revBoth(acct, _publishData(x), cfg);
            }
        }
        EHashOpening memory rot = _copy(h);
        for (uint256 j = 0; j < h.n; j++) {
            rot.slotHashes[j] = h.slotHashes[(j + 1) % h.n];
        }
        _revBoth(acct, _publishData(rot), cfg);
    }

    /// @dev Grammar kept: another root through the PQ fields (epoch moved, fingerprints duplicated, swapped, changed;
    /// with m = 0 a vector the copy does not hold).
    function _po07Vector(address acct, EHashOpening memory h, bytes memory cfg) private {
        EHashOpening memory x = _copy(h);
        if (fingerprintCount(h.keyIds) == 0) {
            x.pqEpoch = 1;
            x.keyIds[1] = keccak256(abi.encode("po07.vector", h.slotHashes[0]));
            _revBoth(acct, _publishData(x), cfg);
            return;
        }
        x.pqEpoch = h.pqEpoch == type(uint32).max ? h.pqEpoch - 1 : h.pqEpoch + 1;
        _revBoth(acct, _publishData(x), cfg);
        for (uint256 p = 0; p < 4; p++) {
            for (uint256 q = 0; q < 4; q++) {
                if (p == q || h.keyIds[p] == 0 || h.keyIds[q] == h.keyIds[p]) continue;
                x = _copy(h);
                x.keyIds[q] = h.keyIds[p];
                _revBoth(acct, _publishData(x), cfg);
                if (p > q && h.keyIds[q] != 0) continue;
                x = _copy(h);
                (x.keyIds[p], x.keyIds[q]) = (h.keyIds[q], h.keyIds[p]);
                _revBoth(acct, _publishData(x), cfg);
            }
        }
        x = _copy(h);
        uint256 f = _firstNonZero(h.keyIds);
        x.keyIds[f] = keccak256(abi.encode("po07.keyId", h.keyIds[f]));
        _revBoth(acct, _publishData(x), cfg);
    }

    /// @dev Grammar kept: another salt, and the openings of another configuration with the same n and the other n.
    function _po07Elsewhere(address acct, EHashOpening memory h, bytes memory cfg) private {
        EHashOpening memory x = _copy(h);
        x.salt = h.salt ^ bytes32(uint256(1));
        _revBoth(acct, _publishData(x), cfg);
        x.salt = keccak256(abi.encode("po07.salt", h.salt));
        _revBoth(acct, _publishData(x), cfg);
        x = _copy(h);
        for (uint256 j = 0; j < h.n; j++) {
            x.slotHashes[j] = keccak256(abi.encode("po07.other", j, h.slotHashes[j]));
        }
        _revBoth(acct, _publishData(x), cfg);
        x = _copy(h);
        x.n = h.n == 3 ? uint8(4) : uint8(3);
        for (uint256 j = 0; j < 4; j++) {
            x.slotHashes[j] = j < x.n ? keccak256(abi.encode("po07.otherN", j, h.slotHashes[0])) : bytes32(0);
        }
        _revBoth(acct, _publishData(x), cfg);
    }

    /// @dev ANCHORED off (set by the caller of the batch): BadState before every other defect, Duplicate included.
    function _po07BadState(address acct, EHashOpening memory h) private {
        bytes memory err = errBadState();
        bytes memory data = _publishData(h);
        _revBoth(acct, data, err);
        _rev(acct, 0, data, data.length - 1, err);
        _rev(acct, PO_VALUE, data, data.length - 1, err);
        _rev(acct, 0, data, 4, err);
        _rev(acct, PO_VALUE, data, 4, err);
        _revBoth(acct, bytes.concat(data, bytes1(0x00)), err);
        _revBoth(acct, _withByte(data, 4, 0), err);
        _revBoth(acct, _withByte(data, 4, h.n == 3 ? uint8(4) : uint8(3)), err);
        EHashOpening memory x = _copy(h);
        x.pqEpoch = fingerprintCount(h.keyIds) == 0 ? uint32(1) : uint32(0);
        _revBoth(acct, _publishData(x), err);
        x = _copy(h);
        x.salt = h.salt ^ bytes32(uint256(1));
        _revBoth(acct, _publishData(x), err);
    }

    /// @dev The opening matches the stored commitment, PQ_ROOT_SLOT holds another root: BadConfig, slot kept.
    function _po07HostileRoot(address acct, EHashOpening memory h) private {
        bytes32 root = pqRootOf(acct);
        bytes memory data = _publishData(h);
        vm.store(acct, bytes32(PQ_ROOT_SLOT), root ^ bytes32(uint256(1)));
        _expectPublishRevert(acct, address(this), data, errBadConfig());
        if (root != 0) {
            vm.store(acct, bytes32(PQ_ROOT_SLOT), bytes32(0));
            _expectPublishRevert(acct, address(this), data, errBadConfig());
        }
        vm.store(acct, bytes32(PQ_ROOT_SLOT), root);
    }

    /// @dev A copy anchored on an opening with n slots, the keyIds at the positions of `mask` and pqEpoch `e`. With
    /// mask 0 the birth shape (salt 0, updateNonce 0); otherwise a random salt and an updateNonce from 1 to 65535.
    function _maskAccount(uint8 n, uint256 mask, uint32 e) private returns (address acct, EHashOpening memory h) {
        h.n = n;
        for (uint256 j = 0; j < n; j++) {
            h.slotHashes[j] = nextWord();
        }
        h.pqEpoch = e;
        for (uint256 p = 0; p < 4; p++) {
            if (((mask >> p) & 1) != 0) h.keyIds[p] = nextWord();
        }
        uint16 u;
        if (mask != 0) {
            h.salt = nextWord();
            u = uint16(1 + uint256(nextWord()) % 65_535);
        }
        (acct,) = anchoredClone(h, u);
    }

    // ================================================================================ helpers of the other PO

    function _firstThenDuplicate(address acct, EHashOpening memory h, address caller) private {
        assertEq(publishedOf(acct), 0, "PUBLISHED_SLOT before the first publication");
        _publishOk(acct, 0, h, caller);
        _expectPublishRevert(acct, caller, _publishData(h), errDuplicate());
    }

    function _po03Sequence(address acct, EHashOpening memory h, uint256 count, bool paid) private {
        _publishOk(acct, 0, h, address(this));
        bytes memory data = _publishData(h);
        bytes memory err = errDuplicate();
        uint256[5] memory before = _snap5(acct);
        bytes32 codeHash = acct.codehash;
        vm.recordLogs();
        for (uint256 i = 0; i < count; i++) {
            uint256 w = uint256(nextWord());
            uint256 value = paid ? 1 + (w >> 160) % (5 ether) : 0;
            _revertOnce(acct, _pickCaller(w, acct), value, data, err);
            _assertSnap5(acct, before);
            assertEq(acct.codehash, codeHash, "code changed");
        }
        assertNoLogs(vm.getRecordedLogs());
    }

    /// @dev PUBLISHED_SLOT forged to v: Duplicate with nothing changed when v is the key, otherwise a success that
    /// replaces v with the key.
    function _slotCase(address acct, EHashOpening memory h, uint256 v, uint256 key) private {
        vm.store(acct, bytes32(PUBLISHED_SLOT), bytes32(v));
        if (v == key) {
            _expectPublishRevert(acct, CALLER, _publishData(h), errDuplicate());
        } else {
            _publishOk(acct, PO_VALUE, h, CALLER);
        }
    }

    /// @dev 0; the key; the key without bit 48; updateNonce +-1 and pqEpoch +-1 where in the field; bit 49 and bit 255
    /// added; all ones. A value outside the field is replaced by 0, already in the list.
    function _mandatoryValues(uint256 key, uint16 u, uint32 e) private pure returns (uint256[10] memory vals) {
        vals[1] = key;
        vals[2] = key & ~(uint256(1) << 48);
        if (u < type(uint16).max) vals[3] = key + (uint256(1) << 32);
        if (u > 0) vals[4] = key - (uint256(1) << 32);
        if (e < type(uint32).max) vals[5] = key + 1;
        if (e > 0) vals[6] = key - 1;
        vals[7] = key | (uint256(1) << 49);
        vals[8] = key | (uint256(1) << 255);
        vals[9] = type(uint256).max;
    }

    function _assertLayout(uint256 w, uint16 u, uint32 e) private pure {
        assertEq(w, (uint256(1) << 48) | (uint256(u) << 32) | uint256(e), "PUBLISHED_SLOT is not the key");
        assertEq(w >> 49, 0, "bits [49, 256) must be zero");
        assertEq((w >> 48) & 1, 1, "bit 48 must be set");
        assertEq((w >> 32) & 0xffff, u, "updateNonce field");
        assertEq(w & 0xffffffff, e, "pqEpoch field");
        if (u == 0 && e == 0) assertEq(w, KEY_0_0_LIT, "key(0, 0)");
        if (u == 0 && e == 1) assertEq(w, KEY_0_1_LIT, "key(0, 1)");
        if (u == type(uint16).max && e == type(uint32).max) assertEq(w, KEY_MAX_LIT, "key(2^16 - 1, 2^32 - 1)");
    }

    /// @dev After a configuration change: PUBLISHED_SLOT still holds the old key; the new opening publishes with a new
    /// key; the old opening is BadConfig; the new opening again is Duplicate.
    function _afterChange(address acct, EHashOpening memory hOld, EHashOpening memory hNew, uint256 oldKey) private {
        assertEq(publishedOf(acct), oldKey, "a configuration change must not touch PUBLISHED_SLOT");
        uint256 newKey = _publishOk(acct, 0, hNew, CALLER);
        assertTrue(newKey != oldKey, "the new configuration state must have a new key");
        _expectPublishRevert(acct, CALLER, _publishData(hOld), errBadConfig());
        _expectPublishRevert(acct, address(this), _publishData(hNew), errDuplicate());
    }

    function _po08Failures(address acct, EHashOpening memory h) private {
        bytes memory data = _publishData(h);
        uint256 st = stateOf(acct);
        vm.store(acct, bytes32(STATE_SLOT), bytes32(st & ~ANCHORED));
        _noAccessRevert(acct, data, errBadState());
        vm.store(acct, bytes32(STATE_SLOT), bytes32(st));
        _noAccessRevert(acct, _prefix(data, data.length - 1), errBadEncoding());
        _noAccessRevert(acct, bytes.concat(data, bytes1(0x00)), errBadEncoding());
        _noAccessRevert(acct, _withByte(data, 4, 0), errBadEncoding());
        EHashOpening memory x = _copy(h);
        x.pqEpoch = 0;
        _noAccessRevert(acct, _publishData(x), errBadEncoding());
        x = _copy(h);
        x.salt = h.salt ^ bytes32(uint256(1));
        _noAccessRevert(acct, _publishData(x), errBadConfig());
        x = _copy(h);
        x.slotHashes[0] = keccak256("po08.slot");
        _noAccessRevert(acct, _publishData(x), errBadConfig());
        bytes32 root = pqRootOf(acct);
        vm.store(acct, bytes32(PQ_ROOT_SLOT), keccak256("po08.hostile root"));
        _noAccessRevert(acct, data, errBadConfig());
        vm.store(acct, bytes32(PQ_ROOT_SLOT), root);
    }

    /// @dev Value 0 and > 0: the exact error, and no access at all to PUBLISHED_SLOT in the recorded diff.
    function _noAccessRevert(address acct, bytes memory data, bytes memory err) private {
        uint256[5] memory before = _snap5(acct);
        bytes32 codeHash = acct.codehash;
        vm.recordLogs();
        _noAccessOnce(acct, 0, data, err);
        _noAccessOnce(acct, PO_VALUE, data, err);
        assertNoLogs(vm.getRecordedLogs());
        _assertSnap5(acct, before);
        assertEq(acct.codehash, codeHash, "code changed");
    }

    function _noAccessOnce(address acct, uint256 value, bytes memory data, bytes memory err) private {
        uint256 bal = acct.balance;
        startDiff();
        _revertOnce(acct, address(this), value, data, err);
        Vm.AccountAccess[] memory a = stopDiff();
        (uint256 reads, uint256 writes,) = _slotAccesses(a, acct);
        assertEq(reads + writes, 0, "PUBLISHED_SLOT accessed by a failure of steps 1-3");
        assertEq(acct.balance, bal, "balance changed by a rejected publishConfig");
    }

    function _po08Duplicate(address acct, EHashOpening memory h) private {
        uint256[5] memory before = _snap5(acct);
        bytes32 codeHash = acct.codehash;
        vm.recordLogs();
        _po08DuplicateOnce(acct, 0, h);
        _po08DuplicateOnce(acct, PO_VALUE, h);
        assertNoLogs(vm.getRecordedLogs());
        _assertSnap5(acct, before);
        assertEq(acct.codehash, codeHash, "code changed");
    }

    function _po08DuplicateOnce(address acct, uint256 value, EHashOpening memory h) private {
        bytes memory data = _publishData(h);
        startDiff();
        _revertOnce(acct, address(this), value, data, errDuplicate());
        Vm.AccountAccess[] memory a = stopDiff();
        (uint256 reads, uint256 writes,) = _slotAccesses(a, acct);
        assertGe(reads, 1, "Duplicate without a read of PUBLISHED_SLOT");
        assertEq(writes, 0, "Duplicate attempted a write of PUBLISHED_SLOT");
    }

    function _po08Success(address acct, EHashOpening memory h) private {
        _publishOk(acct, PO_VALUE, h, address(this));
    }

    function _po09Initialize(BBirth memory b) private {
        createClone(b.c);
        vm.recordLogs();
        startDiff();
        callOkValue(b.acct, 0, initCalldata(b.segment));
        Vm.AccountAccess[] memory a = stopDiff();
        Vm.Log[] memory initLogs = vm.getRecordedLogs();
        assertEq(stateOf(b.acct), birthWord(b.c), "initialize did not anchor the account");
        (uint256 reads, uint256 writes,) = _slotAccesses(a, b.acct);
        assertEq(reads + writes, 0, "initialize accessed PUBLISHED_SLOT");
        assertEq(publishedOf(b.acct), 0, "PUBLISHED_SLOT after initialize");
        // The Configured of initialize and the one of the publication carry the same data: both match b.h. Only
        // initialize adds the n Discover logs.
        _assertBirthLogs(initLogs, b.acct, b.h);
        _publishOk(b.acct, 0, b.h, CALLER);
        _expectPublishRevert(b.acct, address(this), _publishData(b.h), errDuplicate());
    }

    function _po09Entry(BBirth memory b, uint256 value) private {
        bytes memory tail = _publishData(b.h);
        vm.recordLogs();
        startDiff();
        bytes memory ret = callOkValue(ENTRY_ADDR, value, entryCalldata(b.c, b.segment, tail));
        _assertEntryPublishWrite(stopDiff(), b.acct);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(stateOf(b.acct), birthWord(b.c), "Entry did not anchor the account");
        assertEq(publishedOf(b.acct), KEY_0_0_LIT, "PUBLISHED_SLOT after the publication through Entry");
        // initialize: Configured, then n Discover; the publication: one Configured and no Discover.
        uint256 n = b.h.n;
        assertEq(logs.length, 2 + n, "2 + n logs expected: initialize (Configured, n Discover) and the publication");
        _assertConfiguredAt(logs[0], b.acct, b.h);
        for (uint256 j = 0; j < n; j++) {
            _assertDiscoverAt(logs[1 + j], b.acct, b.h.slotHashes[j]);
        }
        _assertConfiguredAt(logs[1 + n], b.acct, b.h);
        assertEq(ret.length, 0, "returndata of the forwarded publishConfig");
        assertEq(b.acct.balance, value, "forwarded value not credited");
        _expectPublishRevert(b.acct, CALLER, tail, errDuplicate());
        expectRevertExactKeepsBalances(ENTRY_ADDR, 0, entryCalldata(b.c, "", tail), errDuplicate());
        expectRevertExactKeepsBalances(ENTRY_ADDR, PO_VALUE, entryCalldata(b.c, "", tail), errDuplicate());
    }

    function _assertEntryPublishWrite(Vm.AccountAccess[] memory a, address acct) private pure {
        (uint256 begin, uint256 end) = _entryPublishRange(a, acct);
        uint256 writes;
        for (uint256 i = 0; i < a.length; i++) {
            Vm.StorageAccess[] memory s = a[i].storageAccesses;
            for (uint256 j = 0; j < s.length; j++) {
                if (!s[j].isWrite || s[j].reverted) continue;
                assertEq(s[j].account, acct, "write outside the born account");
                if (i >= begin) {
                    assertLt(i, end, "write after forwarded publish");
                    assertEq(s[j].slot, bytes32(PUBLISHED_SLOT), "forwarded publish wrote another slot");
                    assertEq(s[j].previousValue, bytes32(0), "publication slot was already written");
                    assertEq(s[j].newValue, bytes32(KEY_0_0_LIT), "wrong publication key");
                    writes++;
                } else {
                    assertTrue(
                        s[j].slot == bytes32(STATE_SLOT) || s[j].slot == bytes32(PQ_ROOT_SLOT),
                        "write outside the initialization whitelist"
                    );
                }
            }
        }
        assertEq(writes, 1, "expected exactly one forwarded publication write");
    }

    function _entryPublishRange(Vm.AccountAccess[] memory a, address acct)
        private
        pure
        returns (uint256 begin, uint256 end)
    {
        for (begin = 0; begin < a.length; begin++) {
            Vm.AccountAccess memory frame = a[begin];
            if (
                frame.kind != VmSafe.AccountAccessKind.Call || frame.accessor != ENTRY_ADDR || frame.account != acct
                    || bytes4(frame.data) != SEL_PUBLISH || frame.reverted
            ) continue;

            for (end = begin + 1; end < a.length; end++) {
                Vm.AccountAccess memory next = a[end];
                if (next.depth < frame.depth) break;
                if (next.depth != frame.depth) continue;

                VmSafe.AccountAccessKind kind = next.kind;
                if (
                    kind == VmSafe.AccountAccessKind.Call || kind == VmSafe.AccountAccessKind.DelegateCall
                        || kind == VmSafe.AccountAccessKind.CallCode || kind == VmSafe.AccountAccessKind.StaticCall
                        || kind == VmSafe.AccountAccessKind.Create
                        || (kind == VmSafe.AccountAccessKind.Resume && next.account == ENTRY_ADDR)
                ) break;
            }
            return (begin, end);
        }
        revert("forwarded publish call missing");
    }

    /// @dev A forged certificate in MODE_PQ (root of epoch + 1, STATE_SLOT unchanged): the old opening fails the root
    /// comparison, the opening rebuilt on the new root fails checkCommitment; PUBLISHED_SLOT stays `expected`.
    function _po10Certificate(address acct, EHashOpening memory h, uint256 expected) private {
        EHashOpening memory h2 = _copy(h);
        h2.pqEpoch = h.pqEpoch + 1;
        h2.keyIds[_firstZero(h.keyIds)] = keccak256(abi.encode("po10.fingerprint", h.salt));
        vm.store(acct, bytes32(PQ_ROOT_SLOT), rootOf(h2));
        _expectPublishRevert(acct, address(this), _publishData(h), errBadConfig());
        _expectPublishRevert(acct, CALLER, _publishData(h2), errBadConfig());
        assertEq(publishedOf(acct), expected, "PUBLISHED_SLOT changed after the certificate");
    }

    function _po11Lock(address acct, EHashOpening memory h) private {
        uint256 st = stateOf(acct);
        bytes memory data = _publishData(h);
        orState(acct, LOCK);
        _expectPublishRevert(acct, CALLER, data, errBadState());

        vm.store(acct, bytes32(STATE_SLOT), bytes32(st));
        _publishOk(acct, 0, h, CALLER);
        _expectPublishRevert(acct, CALLER, data, errDuplicate());
        orState(acct, LOCK);
        _expectPublishRevert(acct, CALLER, data, errBadState());
    }

    // ========================================================================================== accounts

    /// @dev A real birth: Nick creates the clone, initialize runs directly on it with value 0.
    function _bornViaInit(BBirth memory b) private {
        if (b.acct.code.length == 0) createClone(b.c);
        callOkValue(b.acct, 0, initCalldata(b.segment));
        assertEq(stateOf(b.acct), birthWord(b.c), "setup: initialize did not anchor the account");
    }

    /// @dev A reachable anchored copy with its opening: half the draws in the birth shape (n 3 or 4, m 0 to 4), the
    /// others after 1 to 65535 curve changes with a random salt.
    function _reachable() private returns (address acct, EHashOpening memory h) {
        uint256 r = uint256(nextWord());
        h = randomBirthOpening(uint8(3 + (r & 1)), uint8((r >> 32) % 5));
        uint16 u;
        if (((r >> 8) & 1) == 1) {
            h.salt = nextWord();
            u = uint16(1 + ((r >> 16) % 65_535));
        }
        (acct,) = anchoredClone(h, u);
    }

    /// @dev A forged anchored copy: n 3 or 4 and m from mMin to mMax drawn, pqEpoch 0 with m = 0 and from 1 to
    /// 2^32 - 2 otherwise, a random salt, updateNonce `u`.
    function _drawForged(uint16 u, uint8 mMin, uint8 mMax) private returns (address acct, EHashOpening memory h) {
        uint256 r = uint256(nextWord());
        uint8 m = mMin + uint8((r >> 8) % (mMax - mMin + 1));
        h = randomBirthOpening(uint8(3 + (r & 1)), m);
        if (m != 0) h.pqEpoch = uint32(1 + ((r >> 16) % (uint256(type(uint32).max) - 1)));
        h.salt = nextWord();
        (acct,) = anchoredClone(h, u);
    }

    /// @dev A forged anchored copy with the given n, m, updateNonce, pqEpoch and salt.
    function _forged(uint8 n, uint8 m, uint16 u, uint32 e, bytes32 salt)
        private
        returns (address acct, EHashOpening memory h)
    {
        require((m == 0) == (e == 0), "_forged: pqEpoch 0 iff m = 0");
        h = randomBirthOpening(n, m);
        h.pqEpoch = e;
        h.salt = salt;
        (acct,) = anchoredClone(h, u);
    }

    /// @dev An address without code above the precompiles, other than `avoid`; CALLER when the draw misses.
    function _eoa(uint160 bits, address avoid) private view returns (address c) {
        c = address(uint160(bound(uint256(bits), 0x10000, type(uint160).max)));
        if (c.code.length != 0 || c == avoid || c == address(vm)) c = CALLER;
    }

    /// @dev The account itself, this contract, a third party or a random address.
    function _pickCaller(uint256 w, address acct) private view returns (address) {
        uint256 sel = w % 4;
        if (sel == 0) return acct;
        if (sel == 1) return address(this);
        if (sel == 2) return CALLER;
        return _eoa(uint160(w >> 8), acct);
    }

    // ===================================================================================== publication calls

    /// @dev A publication from `caller` with `value` that must succeed: exactly one surviving storage write, on
    /// PUBLISHED_SLOT of the account, from its previous value to the key; one Configured from the account with the
    /// opening's arguments; the other four slots and the code unchanged; the value credited; empty returndata.
    function _publishOk(address acct, uint256 value, EHashOpening memory h, address caller)
        private
        returns (uint256 key)
    {
        uint256[4] memory before = snapshotSlots(acct);
        key = publishKey(before[0], h.pqEpoch);
        bytes32 codeHash = acct.codehash;
        uint256 balBefore = acct.balance;
        _publishChecked(acct, value, h, caller, key);
        assertSlotsUnchanged(acct, before);
        assertEq(acct.codehash, codeHash, "code changed");
        assertEq(acct.balance, balBefore + (caller == acct ? 0 : value), "value not credited");
    }

    /// @dev The recorded part of _publishOk: the single write, the slot, the event and the returndata.
    function _publishChecked(address acct, uint256 value, EHashOpening memory h, address caller, uint256 key) private {
        uint256 old = publishedOf(acct);
        (Vm.AccountAccess[] memory a, Vm.Log[] memory logs, bytes memory ret) = _callPublish(acct, value, h, caller);
        _assertOneWrite(a, acct, caller, old, key);
        (uint256 reads, uint256 writes,) = _slotAccesses(a, acct);
        assertGe(reads, 1, "step 4 did not read PUBLISHED_SLOT");
        assertEq(writes, 1, "exactly one write of PUBLISHED_SLOT expected");
        assertEq(publishedOf(acct), key, "PUBLISHED_SLOT is not the key after a publication");
        _assertConfigured(logs, acct, h);
        assertEq(ret.length, 0, "publishConfig returned data");
    }

    function _callPublish(address acct, uint256 value, EHashOpening memory h, address caller)
        private
        returns (Vm.AccountAccess[] memory a, Vm.Log[] memory logs, bytes memory ret)
    {
        bytes memory data = _publishData(h);
        if (caller != address(this) && caller.balance < value) vm.deal(caller, value);
        vm.recordLogs();
        startDiff();
        if (caller != address(this)) vm.prank(caller);
        bool ok;
        (ok, ret) = acct.call{value: value}(data);
        a = stopDiff();
        logs = vm.getRecordedLogs();
        if (!ok) assertEq(ret, bytes(""), "publishConfig reverted");
        assertTrue(ok, "publishConfig reverted");
    }

    /// @dev Value 0 and value > 0 from `caller` revert with exactly `err`; the five slots, the code and the balances
    /// unchanged; no log.
    function _expectPublishRevert(address acct, address caller, bytes memory data, bytes memory err) private {
        uint256[5] memory before = _snap5(acct);
        bytes32 codeHash = acct.codehash;
        vm.recordLogs();
        _revertOnce(acct, caller, 0, data, err);
        _revertOnce(acct, caller, PO_VALUE, data, err);
        assertNoLogs(vm.getRecordedLogs());
        _assertSnap5(acct, before);
        assertEq(acct.codehash, codeHash, "code changed by a rejected publishConfig");
    }

    function _revertOnce(address acct, address caller, uint256 value, bytes memory data, bytes memory err) private {
        if (caller != address(this) && caller.balance < value) vm.deal(caller, value);
        uint256 acctBalance = acct.balance;
        uint256 callerBalance = caller.balance;
        if (caller != address(this)) vm.prank(caller);
        (bool ok, bytes memory ret) = acct.call{value: value}(data);
        assertFalse(ok, "call succeeded, a revert was expected");
        assertEq(ret, err, "revert data differs");
        assertEq(acct.balance, acctBalance, "account balance changed by a rejected call");
        assertEq(caller.balance, callerBalance, "caller balance changed by a rejected call");
    }

    /// @dev The first `len` bytes of `data` with `value` from this contract must revert with exactly `err`. The length
    /// word is lowered for the call and restored; the assertions run only on a mismatch.
    function _rev(address acct, uint256 value, bytes memory data, uint256 len, bytes memory err) private {
        uint256 full = data.length;
        assembly ("memory-safe") {
            mstore(data, len)
        }
        (bool ok, bytes memory ret) = acct.call{value: value}(data);
        assembly ("memory-safe") {
            mstore(data, full)
        }
        if (ok || keccak256(ret) != keccak256(err)) _revFailed(ok, ret, err, len);
    }

    function _revBoth(address acct, bytes memory data, bytes memory err) private {
        _rev(acct, 0, data, data.length, err);
        _rev(acct, PO_VALUE, data, data.length, err);
    }

    function _revFailed(bool ok, bytes memory ret, bytes memory err, uint256 len) private pure {
        string memory at = string.concat(" (calldata length ", vm.toString(len), ")");
        assertFalse(ok, string.concat("call succeeded, a revert was expected", at));
        assertEq(ret, err, string.concat("revert data differs", at));
    }

    // =============================================================================================== checks

    function _assertOneWrite(Vm.AccountAccess[] memory a, address acct, address caller, uint256 old, uint256 key)
        private
        view
    {
        uint256 n;
        for (uint256 i = 0; i < a.length; i++) {
            Vm.StorageAccess[] memory s = a[i].storageAccesses;
            for (uint256 k = 0; k < s.length; k++) {
                if (!s[k].isWrite || s[k].reverted) continue;
                n++;
                assertEq(s[k].account, acct, "surviving write on another account");
                assertEq(s[k].slot, bytes32(PUBLISHED_SLOT), "surviving write outside PUBLISHED_SLOT");
                assertEq(s[k].previousValue, bytes32(old), "previous value of PUBLISHED_SLOT");
                assertEq(s[k].newValue, bytes32(key), "PUBLISHED_SLOT written with another value than the key");
            }
        }
        assertEq(n, 1, "publishConfig: exactly one surviving storage write (PUBLISHED_SLOT) expected");
        // v0.6.0: SEL_PUBLISH is delegated to the cold runtime, so COLD_ADDR is part of the allowed set.
        address[] memory allowed = new address[](6);
        allowed[0] = acct;
        allowed[1] = IMPL_ADDR;
        allowed[2] = address(this);
        allowed[3] = address(vm);
        allowed[4] = caller;
        allowed[5] = COLD_ADDR;
        assertAccessedSubset(a, allowed);
    }

    /// @dev Accesses to PUBLISHED_SLOT on any account: reads, writes (reverted included), surviving writes.
    function _slotAccesses(Vm.AccountAccess[] memory a, address acct)
        private
        pure
        returns (uint256 reads, uint256 writes, uint256 surviving)
    {
        for (uint256 i = 0; i < a.length; i++) {
            Vm.StorageAccess[] memory s = a[i].storageAccesses;
            for (uint256 k = 0; k < s.length; k++) {
                if (s[k].slot != bytes32(PUBLISHED_SLOT)) continue;
                assertEq(s[k].account, acct, "PUBLISHED_SLOT accessed on another account");
                if (!s[k].isWrite) {
                    reads++;
                } else {
                    writes++;
                    if (!s[k].reverted) surviving++;
                }
            }
        }
    }

    /// @dev Exactly one log: Configured from the account with the opening's arguments. A publication emits no Discover.
    function _assertConfigured(Vm.Log[] memory logs, address acct, EHashOpening memory h) private pure {
        assertEq(logs.length, 1, "exactly one log expected");
        _assertConfiguredAt(logs[0], acct, h);
    }

    /// @dev The logs of a birth: exactly 1 + n, Configured from the account with the opening's arguments, then one
    /// Discover(slotHashes[j]) for each slot j < n, in slot order (EVENT-DISCOVERY-1, Option 4B).
    function _assertBirthLogs(Vm.Log[] memory logs, address acct, EHashOpening memory h) private pure {
        uint256 n = h.n;
        assertEq(logs.length, 1 + n, "exactly 1 + n logs expected: Configured, then n Discover");
        _assertConfiguredAt(logs[0], acct, h);
        for (uint256 j = 0; j < n; j++) {
            _assertDiscoverAt(logs[1 + j], acct, h.slotHashes[j]);
        }
    }

    /// @dev Discover(slotHash) from the account: LOG2, topic 1 = the slot hash, empty data.
    function _assertDiscoverAt(Vm.Log memory lg, address acct, bytes32 slotHash) private pure {
        assertEq(lg.emitter, acct, "Discover emitter");
        assertEq(lg.topics.length, 2, "Discover topics");
        assertEq(lg.topics[0], DISCOVER_TOPIC, "Discover signature");
        assertEq(lg.topics[1], slotHash, "Discover slot hash");
        assertEq(lg.data.length, 0, "Discover data");
    }

    /// @dev Configured(n, slotHashes[4], pqEpoch, keyIds[4], salt) from the account, not anonymous, n = 3 leaving
    /// slotHashes[3] = 0 (spec §7.10).
    function _assertConfiguredAt(Vm.Log memory lg, address acct, EHashOpening memory h) private pure {
        assertEq(lg.emitter, acct, "Configured emitter");
        assertEq(lg.topics.length, 1, "Configured topics");
        assertEq(lg.topics[0], CONFIGURED_TOPIC, "Configured signature");
        assertEq(lg.data, abi.encode(h.n, _padded(h), h.pqEpoch, h.keyIds, h.salt), "Configured data");
    }

    /// @dev The four slots of snapshotSlots, then PUBLISHED_SLOT.
    function _snap5(address acct) private view returns (uint256[5] memory s) {
        uint256[4] memory f = snapshotSlots(acct);
        s[0] = f[0];
        s[1] = f[1];
        s[2] = f[2];
        s[3] = f[3];
        s[4] = publishedOf(acct);
    }

    function _assertSnap5(address acct, uint256[5] memory before) private view {
        uint256[5] memory cur = _snap5(acct);
        assertEq(cur[0], before[0], "STATE_SLOT changed");
        assertEq(cur[1], before[1], "PQ_ROOT_SLOT changed");
        assertEq(cur[2], before[2], "MODULE_SLOT changed");
        assertEq(cur[3], before[3], "MODULE_HASH_SLOT changed");
        assertEq(cur[4], before[4], "PUBLISHED_SLOT changed");
    }

    // ============================================================================================ encodings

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

    function _firstNonZero(bytes32[4] memory keyIds) private pure returns (uint256) {
        for (uint256 p = 0; p < 4; p++) {
            if (keyIds[p] != 0) return p;
        }
        revert("_firstNonZero: zero vector");
    }

    /// @dev The first zero position of the vector, or 0 when the vector is full (the fingerprint there is replaced).
    function _firstZero(bytes32[4] memory keyIds) private pure returns (uint256) {
        for (uint256 p = 0; p < 4; p++) {
            if (keyIds[p] == 0) return p;
        }
        return 0;
    }
}
