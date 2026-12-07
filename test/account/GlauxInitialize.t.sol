// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {Expect} from "../lib/Expect.sol";
import {EHashOpening} from "../lib/GlauxEncoder.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {BirthKit, BKey, BBirth} from "../base/BirthKit.sol";

/// @notice Blind tests of initialize (SEL_INIT) called directly on an uninitialized clone, against spec §5.8
/// (lines 1251-1303) and the normative check order INIT steps 1-8.
/// @dev Every birth here has m = 0 (zero PQ vector, pqEpoch 0): the PQ proofs of step 7 wait for the PQ study and
/// no test needs them to pass step 2. Each negative changes one field, keeps the CREATE2 binding of the target clone
/// valid unless the binding is the property under test, expects the exact error data, and compares the pre-state:
/// the four account slots, the code, the balances (value 0 and > 0) and the logs.
contract GlauxInitializeTest is BirthKit {
    /// @dev Spec §7.10, line 2206. No indexed field: the topic list holds only the signature hash.
    bytes32 private constant INIT_T_CONFIGURED_TOPIC =
        keccak256("Configured(uint8,bytes32[4],uint32,bytes32[4],bytes32)");
    /// @dev EVENT-DISCOVERY-1, Option 4B: Discover(bytes32 indexed slotHash), topics = signature hash and slot hash,
    /// empty data.
    bytes32 private constant INIT_T_DISCOVER_TOPIC = keccak256("Discover(bytes32)");
    /// @dev Spec §5.7, lines 1192-1193, written from the spec text (not taken from the kit).
    bytes32 private constant INIT_T_BIRTH_TYPEHASH =
        keccak256("GlauxBirth(bytes32 config,uint8 index,bytes32 subject)");
    bytes32 private constant INIT_T_BIRTHPQ_TYPEHASH =
        keccak256("GlauxBirthPq(bytes32 config,uint8 index,bytes32 subject)");
    /// @dev Group orders: P-256 (NIST) and secp256k1.
    uint256 private constant INIT_T_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    uint256 private constant INIT_T_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF;
    uint256 private constant INIT_T_SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    uint256 private constant INIT_T_VALUE = 1 ether;
    /// @dev clientDataJSON = prefix (81 B) || fields || "}" (spec §5.2, lines 939, 948): 1,966 B of fields
    /// make 2,048 B.
    uint256 private constant INIT_T_CF_MAX = 1966;
    uint256 private constant INIT_T_AD_MIN = 37;
    uint256 private constant INIT_T_AD_MAX = 255;

    // =========================================================================================== positive births

    /// @notice INIT step 8: n = 3, three secp256k1 raw keys, value 0. STATE_SLOT = withCommitment(ANCHORED, c),
    /// PQ_ROOT_SLOT = 0, one exact Configured (spec §5.8, lines 1267, 1301-1303; §5.4, lines 1035, 1047).
    function test_INIT_8_n3_kinds333_born() public {
        _bornOk(makeBirth(3, [uint8(3), 3, 3, 0], 0x3330), 0);
    }

    /// @notice INIT step 8: n = 3, secp256k1 EIP-712 in two slots and raw in one (spec §5.2, lines 940-941;
    /// §5.8, line 1267).
    function test_INIT_8_n3_kinds434_born() public {
        _bornOk(makeBirth(3, [uint8(4), 3, 4, 0], 0x4340), 0);
    }

    /// @notice INIT step 8: n = 3 with P-256 raw, P-256 WebAuthn and secp256k1 raw (spec §5.2, lines 938-940;
    /// §5.8, line 1267).
    function test_INIT_8_n3_kinds123_born() public {
        _bornOk(makeBirth(3, [uint8(1), 2, 3, 0], 0x1230), 0);
    }

    /// @notice INIT step 8: n = 4, every kind once (spec §5.2, lines 936-941; §5.8, line 1218).
    function test_INIT_8_n4_kinds1234_born() public {
        _bornOk(makeBirth(4, [uint8(1), 2, 3, 4], 0x1234), 0);
    }

    /// @notice INIT step 8: n = 4 with kinds of the same curve in different slots, distinct keys (spec §5.8,
    /// lines 1257-1258: only the same point or address is a duplicate).
    function test_INIT_8_n4_kinds2211_born() public {
        _bornOk(makeBirth(4, [uint8(2), 2, 1, 1], 0x2211), 0);
    }

    /// @notice INIT step 8: n = 4, two EIP-712 and two raw secp256k1 keys (spec §5.8, line 1267).
    function test_INIT_8_n4_kinds4433_born() public {
        _bornOk(makeBirth(4, [uint8(4), 4, 3, 3], 0x4433), 0);
    }

    /// @notice S-23 (spec §11.3, line 3047) with m = 0: for any n in {3,4} and any kind 1-4 in each slot, a
    /// birth with all proofs succeeds and lands exactly on withCommitment(ANCHORED, c), root 0 and one Configured;
    /// any value is credited (call value, spec §11.1, line 2831).
    function testFuzz_S23_INIT_8_anyKinds_born(uint256 seed, bool four, uint32 kindBits, uint256 value) public {
        uint8 n = four ? uint8(4) : uint8(3);
        uint8[4] memory kinds;
        for (uint256 j = 0; j < n; j++) {
            kinds[j] = uint8(1 + ((kindBits >> (8 * j)) & 0xFF) % 4);
        }
        _bornOk(makeBirth(n, kinds, seed), bound(value, 0, 10 ether));
    }

    /// @notice WebAuthn boundaries accepted at birth: adLen 255 and clientDataJSON of 2,048 B (cfLen 1,966) verify
    /// (spec §5.2, line 948; WebAuthn bounds, §11.1, line 2818). Pairs with the BadEncoding tests at 36 and 1,967.
    function test_INIT_8_webAuthnMaxLengths_born() public {
        BBirth memory b = makeBirth(3, [uint8(2), 3, 3, 0], 0x2AD0);
        bytes memory ad = _authData(INIT_T_AD_MAX, 0x05);
        bytes memory fields = _fields(INIT_T_CF_MAX);
        b.proofs[0] = curveProof(b.keys[0], signWebAuthn(b.keys[0], _digest(b, 0), ad, fields));
        b.segment = _seg(b);
        _bornOk(b, 0);
    }

    /// @notice P-256 malleability: (r, n - s) is accepted at birth (spec §5.2, lines 945, 953).
    function test_INIT_6_p256Malleated_born() public {
        BBirth memory b = makeBirth(3, [uint8(1), 3, 3, 0], 0x5A11);
        (bytes32 r, bytes32 s) = abi.decode(signCurve(b.keys[0], b.acct, _digest(b, 0)), (bytes32, bytes32));
        b.proofs[0] = curveProof(b.keys[0], abi.encodePacked(r, bytes32(INIT_T_P256_N - uint256(s))));
        b.segment = _seg(b);
        _bornOk(b, 0);
    }

    /// @notice initialize has no permission: any caller completes the birth, with value (spec §5.8, lines
    /// 1251-1267; §5.10, lines 1399-1403; I-01, §11.3: it only fixes the authority already in the address).
    function test_INIT_8_anyCaller_withValue_born() public {
        BBirth memory b = makeBirth(4, [uint8(3), 4, 3, 4], 0xCA11);
        _clone(b);
        vm.deal(CALLER, INIT_T_VALUE);
        uint256 balBefore = b.acct.balance;
        vm.recordLogs();
        vm.prank(CALLER);
        (bool ok,) = b.acct.call{value: INIT_T_VALUE}(initCalldata(b.segment));
        assertTrue(ok, "initialize from a third party reverted");
        _assertConfigured(vm.getRecordedLogs(), b.acct, b.h);
        assertEq(stateOf(b.acct), _bornWord(b.c), "STATE_SLOT");
        assertEq(b.acct.balance, balBefore + INIT_T_VALUE, "value not credited");
    }

    /// @notice call value on SEL_INIT (spec §11.1, line 2831; §5.10, lines 1399-1403): from one snapshot, value 0
    /// and value > 0 give the same slots and the same Configured; the value is credited and nothing else moves.
    function test_F21_INIT_8_valueZeroAndPositive_sameOutcome() public {
        BBirth memory b = makeBirth(3, [uint8(3), 4, 4, 0], 0xF021);
        _clone(b);
        uint256 snap = vm.snapshotState();
        _bornOk(b, 0);
        uint256[4] memory zeroValue = snapshotSlots(b.acct);
        vm.revertToState(snap);
        _bornOk(b, 7 ether);
        uint256[4] memory withValue = snapshotSlots(b.acct);
        for (uint256 i = 0; i < 4; i++) {
            assertEq(withValue[i], zeroValue[i], "slot differs between value 0 and value > 0");
        }
    }

    // ========================================================================================== I-06, I-07, views

    /// @notice I-06 (spec §11.3, line 3114) on the born word: bits 61-63 zero, UPGRADED (59) zero, MODE_PQ and
    /// LOCK off, ANCHORED and ROTATED on together, nonce 0, updateNonce 0, commitmentHigh = c >> 64 (spec §5.4,
    /// lines 1018-1026, 1035, 1047).
    function testFuzz_I06_INIT_bornWord_bits(uint256 seed, bool four) public {
        uint8 n = four ? uint8(4) : uint8(3);
        BBirth memory b = makeBirth(n, [uint8(3), 4, 3, four ? uint8(4) : uint8(0)], seed);
        _bornOk(b, 0);
        uint256 st = stateOf(b.acct);
        assertEq(st & RESERVED_BITS, 0, "bits 61-63");
        assertEq(st & UPGRADED, 0, "UPGRADED");
        assertEq(st & MODE_PQ, 0, "MODE_PQ");
        assertEq(st & LOCK, 0, "LOCK");
        assertEq(st & ANCHORED, ANCHORED, "ANCHORED");
        assertEq(st & ROTATED, ROTATED, "ROTATED");
        assertEq(st & (2 ** 40 - 1), 0, "nonce");
        assertEq((st >> 40) & 0xFFFF, 0, "updateNonce");
        assertEq(st >> 64, uint256(b.c) >> 64, "commitmentHigh");
    }

    /// @notice I-07 (spec §11.3, line 3116; §5.5, line 1065): initialize writes only STATE_SLOT and PQ_ROOT_SLOT
    /// of the account and nothing else anywhere; it touches only the clone, the implementation and the verification
    /// backends (no ERC-1820 registry, no SLH verifier at m = 0, spec §5.9, line 1384); one DELEGATECALL (the
    /// clone's) and no value moved.
    function test_I07_INIT_8_allKinds_writesOnlyBirthSlots() public {
        _assertBirthDiff(makeBirth(4, [uint8(1), 2, 3, 4], 0x1071));
    }

    /// @notice Same as above with secp256k1 slots only: the only backend reachable is ecrecover.
    function test_I07_INIT_8_secpOnly_writesOnlyBirthSlots() public {
        _assertBirthDiff(makeBirth(3, [uint8(3), 4, 3, 0], 0x1072));
    }

    /// @notice The views after a birth (spec §5.10, line 1398; §5.4, lines 1042, 1057-1059): state() is the
    /// stored word withCommitment(ANCHORED, c), pqRoot() the zero root, initHash() keccak256 of the clone creation
    /// code, module() three zero words.
    function test_VIEWS_INIT_afterBirth_coherent() public {
        BBirth memory b = makeBirth(4, [uint8(4), 3, 3, 4], 0x7155);
        _bornOk(b, 0);
        assertEq(_view(b.acct, abi.encodeCall(IGlauxAccount.state, ())), abi.encode(_bornWord(b.c)), "state()");
        assertEq(_view(b.acct, abi.encodeCall(IGlauxAccount.pqRoot, ())), abi.encode(bytes32(0)), "pqRoot()");
        assertEq(
            _view(b.acct, abi.encodeCall(IGlauxAccount.initHash, ())), abi.encode(initHashOf(IMPL_ADDR)), "initHash()"
        );
        assertEq(
            _view(b.acct, abi.encodeCall(IGlauxAccount.module, ())),
            abi.encode(address(0), uint32(0), bytes32(0)),
            "module()"
        );
    }

    // ========================================================================================= step 1: BadState

    /// @notice INIT step 1 / T6-aggiunta (spec §11.3, line 3194): initialize repeated with the same segment
    /// after a valid birth is BadState, value 0 and > 0, zero writes, zero events.
    function test_INIT_1_repeatSameSegment_badState() public {
        BBirth memory b = makeBirth(3, [uint8(3), 4, 3, 0], 0x1001);
        _bornOk(b, 0);
        _expectInitRevert(b.acct, initCalldata(b.segment), errBadState());
    }

    /// @notice INIT step 1 / T6-aggiunta: on a born account, a complete valid segment of another configuration is
    /// BadState, not BadConfig: the state check precedes the CREATE2 binding (spec §5.8, lines 1252, 1255).
    function test_INIT_1_bornAccount_otherConfigSegment_badState() public {
        BBirth memory b = makeBirth(3, [uint8(3), 3, 4, 0], 0x1002);
        BBirth memory other = makeBirth(4, [uint8(4), 4, 3, 3], 0x1003);
        _bornOk(b, 0);
        _expectInitRevert(b.acct, initCalldata(other.segment), errBadState());
    }

    /// @notice INIT step 1 before step 2: on a born account a malformed segment is BadState, not BadEncoding
    /// (spec §5.8, lines 1252-1253).
    function test_INIT_order_1before2_bornAccountTruncated_badState() public {
        BBirth memory b = makeBirth(3, [uint8(3), 3, 3, 0], 0x1004);
        _bornOk(b, 0);
        bytes memory data = initCalldata(b.segment);
        _expectInitRevert(b.acct, _prefix(data, data.length - 1), errBadState());
    }

    /// @notice With UPGRADED alone in STATE_SLOT, both zero and nonzero value calls give NoModule (spec §8.1).
    function test_INIT_1_upgradedOnly_badState() public {
        BBirth memory b = makeBirth(3, [uint8(4), 3, 3, 0], 0x1005);
        _clone(b);
        vm.store(b.acct, bytes32(STATE_SLOT), bytes32(UPGRADED));
        _expectInitRevert(b.acct, initCalldata(b.segment), errNoModule());
    }

    /// @notice A born account with UPGRADED and no module gives NoModule at both call values (spec §8.1).
    function test_INIT_1_bornWithUpgraded_badState() public {
        BBirth memory b = makeBirth(3, [uint8(3), 4, 4, 0], 0x1006);
        _bornOk(b, 0);
        orState(b.acct, UPGRADED);
        _expectInitRevert(b.acct, initCalldata(b.segment), errNoModule());
    }

    /// @notice A valid segment for the clone's own commitment gives BadState for a nonzero base state
    /// (spec §5.8) or NoModule when UPGRADED is set and no module is installed (spec §8.1).
    function testFuzz_INIT_1_anyNonZeroState_badState(uint256 seed, uint256 st) public {
        st = st == 0 ? 1 : st;
        BBirth memory b = makeBirth(3, [uint8(3), 3, 4, 0], seed);
        _clone(b);
        vm.store(b.acct, bytes32(STATE_SLOT), bytes32(st));
        _expectInitRevert(b.acct, initCalldata(b.segment), (st & UPGRADED) != 0 ? errNoModule() : errBadState());
    }

    // ====================================================================================== step 2: BadEncoding

    /// @notice INIT step 2: every truncation of a valid segment, down to the bare selector, is BadEncoding (spec
    /// r2.8 §5.6, lines 1084-1085; §5.8, lines 1228, 1253).
    function test_INIT_2_everyTruncation_badEncoding() public {
        BBirth memory b = makeBirth(3, [uint8(3), 4, 3, 0], 0x2001);
        _clone(b);
        uint256[4] memory before = snapshotSlots(b.acct);
        bytes memory data = initCalldata(b.segment);
        vm.recordLogs();
        for (uint256 len = 4; len < data.length; len++) {
            Expect.expectRevertExactPrefix(b.acct, data, len, errBadEncoding());
        }
        assertNoLogs(vm.getRecordedLogs());
        assertSlotsUnchanged(b.acct, before);
    }

    /// @notice INIT step 2: one extra byte, one extra word, a whole extra proof are BadEncoding (spec §5.6,
    /// line 1084; §5.8, lines 1228-1229).
    function test_INIT_2_extraBytes_badEncoding() public {
        BBirth memory b = makeBirth(3, [uint8(3), 3, 3, 0], 0x2002);
        _clone(b);
        _expectInitRevert(b.acct, abi.encodePacked(initCalldata(b.segment), uint8(0)), errBadEncoding());
        _expectInitRevert(b.acct, abi.encodePacked(initCalldata(b.segment), bytes32(0)), errBadEncoding());
        _expectInitRevert(b.acct, abi.encodePacked(initCalldata(b.segment), b.proofs[0]), errBadEncoding());
    }

    /// @notice INIT step 2: n = 4 in the HashOpening with three proofs (one proof missing) is BadEncoding (spec
    /// §5.8, lines 1224, 1228).
    function test_INIT_2_n4MissingProof_badEncoding() public {
        BBirth memory b = makeBirth(4, [uint8(3), 4, 3, 4], 0x2003);
        _clone(b);
        bytes memory seg = abi.encodePacked(encodeHashOpening(b.h), b.proofs[0], b.proofs[1], b.proofs[2]);
        _expectInitRevert(b.acct, initCalldata(seg), errBadEncoding());
    }

    /// @notice INIT step 2: the n byte outside {3,4} (0, 1, 2, 5, 255), and 3 rewritten as 4 so that the proofs
    /// cannot fill four slots, are BadEncoding (spec §5.6, line 1098; opening grammar, §11.1, line 2807).
    function test_INIT_2_nOutOfDomain_badEncoding() public {
        BBirth memory b = makeBirth(3, [uint8(3), 3, 3, 0], 0x2004);
        _clone(b);
        uint8[6] memory bad = [uint8(0), 1, 2, 5, 255, 4];
        for (uint256 i = 0; i < bad.length; i++) {
            _expectInitRevert(b.acct, initCalldata(_withByte(b.segment, 0, bad[i])), errBadEncoding());
        }
    }

    /// @notice INIT step 2: a proof kind outside 1-4 (0, 5, 255) in each slot is BadEncoding (spec §5.6,
    /// line 1102; birth proofs, §11.1, line 2866).
    function test_INIT_2_proofKindOutOfDomain_badEncoding() public {
        BBirth memory b = makeBirth(3, [uint8(3), 4, 3, 0], 0x2005);
        _clone(b);
        uint8[3] memory bad = [uint8(0), 5, 255];
        for (uint8 j = 0; j < 3; j++) {
            uint256 at = _proofOffset(b, j);
            for (uint256 i = 0; i < bad.length; i++) {
                _expectInitRevert(b.acct, initCalldata(_withByte(b.segment, at, bad[i])), errBadEncoding());
            }
        }
    }

    /// @notice INIT step 2: WebAuthn adLen 36 and 0 are BadEncoding (spec §5.2, line 948; §5.6, line 1095;
    /// WebAuthn bounds, line 2818). The proof is otherwise well formed; the clone binding is valid.
    function test_INIT_2_webAuthnAdLenBelow37_badEncoding() public {
        BBirth memory b = makeBirth(3, [uint8(2), 3, 3, 0], 0x2006);
        _clone(b);
        uint256[2] memory bad = [uint256(36), 0];
        for (uint256 i = 0; i < bad.length; i++) {
            bytes memory sig =
                _rawWebAuthnSig(_authData(bad[i], 0x05), _fields(40), bytes32(uint256(1)), bytes32(uint256(1)));
            _expectInitRevert(b.acct, initCalldata(_segWith(b, 0, curveProof(b.keys[0], sig))), errBadEncoding());
        }
    }

    /// @notice INIT step 2: WebAuthn cfLen 1,967 (clientDataJSON of 2,049 B) is BadEncoding (spec §5.2, line
    /// 948; §5.6, line 1095; WebAuthn bounds, line 2818).
    function test_INIT_2_webAuthnCfLenAboveMax_badEncoding() public {
        BBirth memory b = makeBirth(3, [uint8(2), 3, 3, 0], 0x2007);
        _clone(b);
        bytes memory sig = _rawWebAuthnSig(
            _authData(INIT_T_AD_MIN, 0x05), _fields(INIT_T_CF_MAX + 1), bytes32(uint256(1)), bytes32(uint256(1))
        );
        _expectInitRevert(b.acct, initCalldata(_segWith(b, 0, curveProof(b.keys[0], sig))), errBadEncoding());
    }

    /// @notice INIT step 2: WebAuthn cfLen pointing past the end of the segment is BadEncoding (spec §5.6,
    /// line 1095; WebAuthn bounds, line 2818-2819; R1 of the check order).
    function test_INIT_2_webAuthnCfLenPastEnd_badEncoding() public {
        BBirth memory b = makeBirth(3, [uint8(3), 3, 2, 0], 0x2008);
        _clone(b);
        // The last proof: kind(1) || key(64) || adLen(1) || authData(37) || cfLen(2) at offset 103 of the proof.
        uint256 at = _proofOffset(b, 2) + 1 + 64 + 1 + INIT_T_AD_MIN;
        bytes memory seg = _withByte(_withByte(b.segment, at, 0x07), at + 1, 0xAE); // cfLen = 1,966, past the end
        _expectInitRevert(b.acct, initCalldata(seg), errBadEncoding());
    }

    /// @notice INIT step 2: a zero PQ vector with pqEpoch 1 (and 0xFFFFFFFF) is BadEncoding, even though step 4
    /// would also fail on the changed commitment (spec §5.6, line 1098; §5.8, line 1254; opening grammar, line 2807).
    function test_INIT_2_zeroVectorNonZeroEpoch_badEncoding() public {
        BBirth memory b = makeBirth(3, [uint8(3), 4, 3, 0], 0x2009);
        _clone(b);
        uint256 at = 1 + 32 * uint256(b.h.n) + 3;
        _expectInitRevert(b.acct, initCalldata(_withByte(b.segment, at, 1)), errBadEncoding());
        bytes memory seg = b.segment;
        for (uint256 i = 0; i < 4; i++) {
            seg = _withByte(seg, at - 3 + i, 0xFF);
        }
        _expectInitRevert(b.acct, initCalldata(seg), errBadEncoding());
    }

    /// @notice INIT step 2: a non-zero keyId with pqEpoch 0 is BadEncoding (spec §5.6, line 1098; §5.8, line
    /// 1254). The vector check is grammar: no PQ proof is needed to reach it.
    function test_INIT_2_nonZeroVectorZeroEpoch_badEncoding() public {
        BBirth memory b = makeBirth(4, [uint8(3), 4, 4, 3], 0x200A);
        _clone(b);
        uint256 keyIds = 1 + 32 * uint256(b.h.n) + 4;
        for (uint256 p = 0; p < 4; p++) {
            _expectInitRevert(b.acct, initCalldata(_withByte(b.segment, keyIds + 32 * p + 31, 0x01)), errBadEncoding());
        }
    }

    /// @notice INIT step 2: one non-zero keyId with pqEpoch 1 and no BirthPqProofs is BadEncoding (missing proof,
    /// spec §5.8, lines 1225, 1228). The byte format of BirthPqProofs waits for the PQ study; its absence does
    /// not depend on it.
    function test_INIT_2_fingerprintWithoutPqProof_badEncoding() public {
        BBirth memory b = makeBirth(3, [uint8(3), 3, 4, 0], 0x200B);
        _clone(b);
        uint256 epoch = 1 + 32 * uint256(b.h.n);
        bytes memory seg = _withByte(_withByte(b.segment, epoch + 3, 1), epoch + 4 + 31, 0x01);
        _expectInitRevert(b.acct, initCalldata(seg), errBadEncoding());
    }

    /// @notice INIT step 2 before steps 3-6: a valid-shaped segment with salt != 0 and a trailing byte is
    /// BadEncoding, not BadConfig (spec §5.8, lines 1253-1254).
    function test_INIT_order_2before3_saltAndExtraByte_badEncoding() public {
        BBirth memory b = _salted(0x2101);
        _clone(b);
        _expectInitRevert(b.acct, abi.encodePacked(initCalldata(b.segment), uint8(0)), errBadEncoding());
    }

    /// @notice INIT step 2 before step 5: a slot-key mismatch in slot 0 and an invalid kind in slot 2 is
    /// BadEncoding (spec §5.8, lines 1253, 1256).
    function test_INIT_order_2before5_mismatchAndBadKind_badEncoding() public {
        BBirth memory b = makeBirth(3, [uint8(3), 3, 3, 0], 0x2102);
        _clone(b);
        BKey memory stranger = makeKey(3, 0x2103);
        bytes memory seg = _segWith(b, 0, curveProof(stranger, signCurve(stranger, b.acct, _digest(b, 0))));
        _expectInitRevert(b.acct, initCalldata(_withByte(seg, _proofOffset(b, 2), 0)), errBadEncoding());
    }

    // ========================================================================================= step 3: BadConfig

    /// @notice INIT step 3: salt != 0 is BadConfig. The clone sits at the commitment of the salted opening and every
    /// proof is signed on that commitment, so only the salt rule rejects (spec §5.3, line 981; §5.8, lines 1221,
    /// 1254; opening grammar, line 2808).
    function test_INIT_3_saltNonZero_badConfig() public {
        BBirth memory b = _salted(0x3001);
        _clone(b);
        _expectInitRevert(b.acct, initCalldata(b.segment), errBadConfig());
    }

    /// @notice INIT step 3 before step 5: salt != 0 together with a duplicate key is BadConfig, not Duplicate
    /// (spec §5.8, lines 1254, 1257).
    function test_INIT_order_3before5_saltAndDuplicate_badConfig() public {
        BKey[4] memory keys;
        keys[0] = makeKey(3, 0x3002);
        keys[1] = keys[0];
        keys[2] = makeKey(4, 0x3003);
        BBirth memory b = _build(3, keys, keccak256("salt"));
        _clone(b);
        _expectInitRevert(b.acct, initCalldata(b.segment), errBadConfig());
    }

    /// @notice INIT step 3 before step 6: salt != 0 with a broken signature is BadConfig (spec §5.8, lines
    /// 1254, 1261).
    function test_INIT_order_3before6_saltAndBrokenSig_badConfig() public {
        BBirth memory b = _salted(0x3004);
        _clone(b);
        _expectInitRevert(b.acct, initCalldata(_segWith(b, 1, _flipLast(b.proofs[1]))), errBadConfig());
    }

    // ========================================================================================= step 4: BadConfig

    /// @notice INIT step 4: the complete, validly signed segment of another configuration on this clone is
    /// BadConfig (spec §5.8, line 1255; birth segment, line 2853).
    function test_INIT_4_otherConfigSegment_badConfig() public {
        BBirth memory b = makeBirth(3, [uint8(3), 4, 3, 0], 0x4001);
        BBirth memory other = makeBirth(3, [uint8(3), 4, 3, 0], 0x4002);
        _clone(b);
        _expectInitRevert(b.acct, initCalldata(other.segment), errBadConfig());
    }

    /// @notice INIT step 4: one slotHash of the opening changed, proofs unchanged, is BadConfig on the binding
    /// before any slot check (spec §5.8, lines 1255-1256; birth segment, line 2854).
    function test_INIT_4_slotHashChanged_badConfig() public {
        BBirth memory b = makeBirth(4, [uint8(3), 3, 4, 4], 0x4003);
        _clone(b);
        for (uint256 j = 0; j < 4; j++) {
            _expectInitRevert(b.acct, initCalldata(_withByte(b.segment, 1 + 32 * j + 7, 0x5A)), errBadConfig());
        }
    }

    /// @notice INIT step 4: initialize called on the implementation itself is BadConfig: address(this) is not the
    /// CREATE2 address of the commitment (spec §5.8, line 1255; §5.1, line 924).
    function test_INIT_4_onImplementation_badConfig() public {
        BBirth memory b = makeBirth(3, [uint8(3), 3, 4, 0], 0x4004);
        _expectInitRevert(IMPL_ADDR, initCalldata(b.segment), errBadConfig());
    }

    /// @notice INIT step 4: a segment valid for clone A is BadConfig on clone B of another commitment, and B
    /// stays at state 0 (spec §5.8, line 1255).
    function testFuzz_INIT_4_segmentOnOtherClone_badConfig(uint256 seed, bytes32 otherSalt) public {
        BBirth memory b = makeBirth(3, [uint8(4), 3, 3, 0], seed);
        vm.assume(otherSalt != b.c);
        address otherClone = createClone(otherSalt);
        _expectInitRevert(otherClone, initCalldata(b.segment), errBadConfig());
    }

    /// @notice INIT step 4 before step 5: a wrong clone and a duplicate key is BadConfig (spec §5.8, lines
    /// 1255, 1257).
    function test_INIT_order_4before5_otherCloneAndDuplicate_badConfig() public {
        BKey[4] memory keys;
        keys[0] = makeKey(3, 0x4005);
        keys[1] = makeKey(4, 0x4006);
        keys[2] = keys[1];
        BBirth memory dup = _build(3, keys, 0);
        BBirth memory b = makeBirth(3, [uint8(3), 3, 3, 0], 0x4007);
        _clone(b);
        _expectInitRevert(b.acct, initCalldata(dup.segment), errBadConfig());
    }

    /// @notice INIT step 4 before step 6: a wrong clone and a broken signature is BadConfig (spec §5.8, lines
    /// 1255, 1261).
    function test_INIT_order_4before6_otherCloneAndBrokenSig_badConfig() public {
        BBirth memory b = makeBirth(3, [uint8(3), 4, 3, 0], 0x4008);
        BBirth memory other = makeBirth(3, [uint8(3), 4, 3, 0], 0x4009);
        _clone(b);
        _expectInitRevert(b.acct, initCalldata(_segWith(other, 0, _flipLast(other.proofs[0]))), errBadConfig());
    }

    // ============================================================================== step 5: BadConfig, Duplicate

    /// @notice INIT step 5: a kind 3 slot with the zero address, committed in the opening, is BadConfig before
    /// the slotHash comparison and before any signature (spec §5.2, lines 956, 961; §5.8, line 1256; birth proofs, line
    /// 2869).
    function test_INIT_5_kind3ZeroAddress_badConfig() public {
        _zeroAddress(3);
    }

    /// @notice Same for kind 4 (secp256k1 EIP-712).
    function test_INIT_5_kind4ZeroAddress_badConfig() public {
        _zeroAddress(4);
    }

    /// @notice INIT step 5: a proof whose key differs from the committed one, with a valid signature by that key
    /// on the right digest, is BadConfig (spec §5.8, line 1256; birth proofs, line 2868), for each kind.
    function test_INIT_5_proofKeyNotCommitted_badConfig() public {
        BBirth memory b = makeBirth(4, [uint8(1), 2, 3, 4], 0x5001);
        _clone(b);
        for (uint8 j = 0; j < 4; j++) {
            BKey memory stranger = makeKey(b.keys[j].kind, 0x5100 + uint256(j));
            bytes memory proof = curveProof(stranger, signCurve(stranger, b.acct, _digest(b, j)));
            _expectInitRevert(b.acct, initCalldata(_segWith(b, j, proof)), errBadConfig());
        }
    }

    /// @notice INIT step 5: the committed address proven under the other secp256k1 kind (3 <-> 4, same length,
    /// valid signature) is BadConfig: the slotHash binds the kind (spec §5.3, line 968; §5.8, line 1256; birth proofs,
    /// line 2868).
    function test_INIT_5_secpKindSwapped_badConfig() public {
        BBirth memory b = makeBirth(3, [uint8(3), 4, 3, 0], 0x5002);
        _clone(b);
        for (uint8 j = 0; j < 2; j++) {
            uint8 otherKind = b.keys[j].kind == 3 ? uint8(4) : uint8(3);
            BKey memory swapped = BKey({kind: otherKind, sk: b.keys[j].sk, key: b.keys[j].key});
            bytes memory proof = curveProof(swapped, signCurve(swapped, b.acct, _digest(b, j)));
            _expectInitRevert(b.acct, initCalldata(_segWith(b, j, proof)), errBadConfig());
        }
    }

    /// @notice INIT step 5: the same P-256 point committed as kind 1, proven as kind 2, is BadConfig.
    function test_INIT_5_p256KindSwapped_badConfig() public {
        BBirth memory b = makeBirth(3, [uint8(1), 3, 3, 0], 0x5003);
        _clone(b);
        BKey memory swapped = BKey({kind: 2, sk: b.keys[0].sk, key: b.keys[0].key});
        bytes memory proof = curveProof(swapped, signCurve(swapped, b.acct, _digest(b, 0)));
        _expectInitRevert(b.acct, initCalldata(_segWith(b, 0, proof)), errBadConfig());
    }

    /// @notice INIT step 5: proofs of slots 0 and 1 exchanged is BadConfig (birth proofs, spec §11.1, line 2868).
    function test_INIT_5_proofsPermuted_badConfig() public {
        BBirth memory b = makeBirth(3, [uint8(3), 4, 3, 0], 0x5004);
        _clone(b);
        bytes memory seg = abi.encodePacked(encodeHashOpening(b.h), b.proofs[1], b.proofs[0], b.proofs[2]);
        _expectInitRevert(b.acct, initCalldata(seg), errBadConfig());
    }

    /// @notice INIT step 5: the same secp256k1 key in two slots, same kind, all proofs valid, is Duplicate (spec
    /// r2.8 §5.6, line 1102; §5.8, lines 1257-1258; birth proofs, line 2869).
    function test_INIT_5_sameSecpKeySameKind_duplicate() public {
        BKey[4] memory keys;
        keys[0] = makeKey(3, 0x5005);
        keys[1] = makeKey(4, 0x5006);
        keys[2] = keys[0];
        BBirth memory b = _build(3, keys, 0);
        _clone(b);
        _expectInitRevert(b.acct, initCalldata(b.segment), errDuplicate());
    }

    /// @notice INIT step 5: one secp256k1 address as kind 3 and as kind 4 (different slotHashes) is Duplicate.
    function test_INIT_5_sameAddressKinds3And4_duplicate() public {
        BKey[4] memory keys;
        keys[0] = makeKey(3, 0x5007);
        keys[1] = makeKey(3, 0x5008);
        keys[2] = BKey({kind: 4, sk: keys[0].sk, key: keys[0].key});
        BBirth memory b = _build(3, keys, 0);
        _clone(b);
        _expectInitRevert(b.acct, initCalldata(b.segment), errDuplicate());
    }

    /// @notice INIT step 5: one P-256 point as kind 1 and as kind 2 is Duplicate (spec §5.8, line 1257).
    function test_INIT_5_samePointKinds1And2_duplicate() public {
        BKey[4] memory keys;
        keys[0] = makeKey(1, 0x5009);
        keys[1] = makeKey(3, 0x500A);
        keys[2] = makeKey(4, 0x500B);
        keys[3] = BKey({kind: 2, sk: keys[0].sk, key: keys[0].key});
        BBirth memory b = _build(4, keys, 0);
        _clone(b);
        _expectInitRevert(b.acct, initCalldata(b.segment), errDuplicate());
    }

    /// @notice INIT step 5: a duplicate in every slot pair of n = 4 is Duplicate; no numeric order of keys is
    /// implied (spec §5.8, lines 1257-1258).
    function test_INIT_5_duplicateEveryPair_n4() public {
        for (uint8 j = 0; j < 4; j++) {
            for (uint8 k = j + 1; k < 4; k++) {
                BKey[4] memory keys;
                for (uint8 i = 0; i < 4; i++) {
                    keys[i] = makeKey(3 + (i % 2), 0x5200 + 16 * uint256(j) + 4 * uint256(k) + i);
                }
                keys[k] = BKey({kind: keys[k].kind, sk: keys[j].sk, key: keys[j].key});
                BBirth memory b = _build(4, keys, 0);
                _clone(b);
                _expectInitRevert(b.acct, initCalldata(b.segment), errDuplicate());
            }
        }
    }

    /// @notice INIT step 5 order: a duplicate pair (slots 0, 1) and a slot-key mismatch in a later slot (2) is
    /// BadConfig: the per-slot loop ends before the pairwise check (spec §5.8, line 1257; birth proofs, line 2872).
    function test_INIT_5_duplicateThenLaterMismatch_badConfig() public {
        BKey[4] memory keys;
        keys[0] = makeKey(3, 0x5301);
        keys[1] = keys[0];
        keys[2] = makeKey(4, 0x5302);
        BBirth memory b = _build(3, keys, 0);
        _clone(b);
        BKey memory stranger = makeKey(4, 0x5303);
        bytes memory proof = curveProof(stranger, signCurve(stranger, b.acct, _digest(b, 2)));
        _expectInitRevert(b.acct, initCalldata(_segWith(b, 2, proof)), errBadConfig());
    }

    /// @notice INIT step 5 order: a duplicate pair (slots 0, 1) and a zero address committed in slot 3 is BadConfig
    /// (spec §5.8, lines 1256-1257).
    function test_INIT_5_duplicateThenLaterZeroAddress_badConfig() public {
        BKey[4] memory keys;
        keys[0] = makeKey(4, 0x5304);
        keys[1] = BKey({kind: 3, sk: keys[0].sk, key: keys[0].key});
        keys[2] = makeKey(3, 0x5305);
        keys[3] = BKey({kind: 3, sk: 0, key: abi.encodePacked(address(0))});
        BBirth memory b = _build(4, keys, 0);
        _clone(b);
        _expectInitRevert(b.acct, initCalldata(b.segment), errBadConfig());
    }

    /// @notice INIT step 5 before step 6: a duplicate pair and a broken signature in slot 0 is Duplicate (spec
    /// r2.8 §5.8, lines 1257, 1261).
    function test_INIT_order_5before6_duplicateAndBrokenSig_duplicate() public {
        BKey[4] memory keys;
        keys[0] = makeKey(3, 0x5306);
        keys[1] = makeKey(4, 0x5307);
        keys[2] = keys[1];
        BBirth memory b = _build(3, keys, 0);
        _clone(b);
        _expectInitRevert(b.acct, initCalldata(_segWith(b, 0, _flipLast(b.proofs[0]))), errDuplicate());
    }

    /// @notice INIT step 5 before step 6: a broken signature in slot 0 and a slot-key mismatch in slot 2 is
    /// BadConfig: every opening check ends before the first signature (spec §5.8, lines 1256, 1261).
    function test_INIT_order_5before6_brokenSigThenLaterMismatch_badConfig() public {
        BBirth memory b = makeBirth(3, [uint8(3), 4, 3, 0], 0x5308);
        _clone(b);
        BKey memory stranger = makeKey(3, 0x5309);
        bytes[4] memory proofs = b.proofs;
        proofs[0] = _flipLast(b.proofs[0]);
        proofs[2] = curveProof(stranger, signCurve(stranger, b.acct, _digest(b, 2)));
        bytes memory seg = abi.encodePacked(encodeHashOpening(b.h), proofs[0], proofs[1], proofs[2]);
        _expectInitRevert(b.acct, initCalldata(seg), errBadConfig());
    }

    // ============================================================================================ step 6: BadAuth

    /// @notice INIT step 6: one byte of the signature flipped in each slot, every kind, is BadAuth (spec
    /// §5.8, line 1261; birth proofs, line 2870).
    function test_INIT_6_brokenSignatureEachKind_badAuth() public {
        BBirth memory b = makeBirth(4, [uint8(1), 2, 3, 4], 0x6001);
        _clone(b);
        for (uint8 j = 0; j < 4; j++) {
            _expectInitRevert(b.acct, initCalldata(_segWith(b, j, _flipLast(b.proofs[j]))), errBadAuth());
        }
    }

    /// @notice INIT step 6: each slot's key signs the birth digest of another slot (index and subject of slot
    /// j + 1) instead of its own: BadAuth (spec §5.7, lines 1202-1205; birth proofs, line 2870).
    function test_INIT_6_signatureOfAnotherSlot_badAuth() public {
        BBirth memory b = makeBirth(4, [uint8(1), 2, 3, 4], 0x6002);
        _clone(b);
        for (uint8 j = 0; j < 4; j++) {
            uint8 k = (j + 1) % 4;
            _expectResigned(b, j, birthDigest(b.c, k, b.h.slotHashes[k]), b.acct);
        }
    }

    /// @notice INIT step 6: only the index changed in the signed struct (subject and c of slot j): BadAuth.
    function test_INIT_6_otherIndexSameSubject_badAuth() public {
        BBirth memory b = makeBirth(4, [uint8(1), 2, 3, 4], 0x6003);
        _clone(b);
        for (uint8 j = 0; j < 4; j++) {
            _expectResigned(
                b, j, _wrapBirth(b.acct, INIT_T_BIRTH_TYPEHASH, b.c, (j + 1) % 4, b.h.slotHashes[j]), b.acct
            );
        }
    }

    /// @notice INIT step 6: only the subject changed (the slotHash of another slot): BadAuth.
    function test_INIT_6_otherSubjectSameIndex_badAuth() public {
        BBirth memory b = makeBirth(4, [uint8(1), 2, 3, 4], 0x6004);
        _clone(b);
        for (uint8 j = 0; j < 4; j++) {
            _expectResigned(
                b, j, _wrapBirth(b.acct, INIT_T_BIRTH_TYPEHASH, b.c, j, b.h.slotHashes[(j + 1) % 4]), b.acct
            );
        }
    }

    /// @notice INIT step 6: a signature on the birth struct of another configuration (other c, same account in
    /// the wrap) is BadAuth (spec §5.7, line 1204; birth proofs, line 2870).
    function test_INIT_6_signatureOfAnotherConfig_badAuth() public {
        BBirth memory b = makeBirth(4, [uint8(1), 2, 3, 4], 0x6005);
        _clone(b);
        bytes32 otherC = keccak256(abi.encode(b.c, "other configuration"));
        for (uint8 j = 0; j < 4; j++) {
            _expectResigned(b, j, _wrapBirth(b.acct, INIT_T_BIRTH_TYPEHASH, otherC, j, b.h.slotHashes[j]), b.acct);
        }
    }

    /// @notice INIT step 6: the right struct wrapped with another account (the implementation address) is BadAuth:
    /// the wrap binds address(this) of the clone (spec §5.7, line 1161; §5.8, line 1246).
    function test_INIT_6_wrappedForImplementation_badAuth() public {
        BBirth memory b = makeBirth(4, [uint8(1), 2, 3, 4], 0x6006);
        _clone(b);
        for (uint8 j = 0; j < 4; j++) {
            _expectResigned(b, j, _wrapBirth(IMPL_ADDR, INIT_T_BIRTH_TYPEHASH, b.c, j, b.h.slotHashes[j]), b.acct);
        }
    }

    /// @notice INIT step 6: the same fields under the BIRTHPQ family (another typehash) are BadAuth (spec
    /// §5.7, lines 1193, 1248-1249; birth proofs, line 2870).
    function test_INIT_6_otherFamilyBirthPq_badAuth() public {
        BBirth memory b = makeBirth(4, [uint8(1), 2, 3, 4], 0x6007);
        _clone(b);
        for (uint8 j = 0; j < 4; j++) {
            _expectResigned(b, j, _wrapBirth(b.acct, INIT_T_BIRTHPQ_TYPEHASH, b.c, j, b.h.slotHashes[j]), b.acct);
        }
    }

    /// @notice INIT step 6: the bare structHash signed without the EIP-191 0x19 0x00 wrap (kinds 1 to 3) or without
    /// the EIP-712 domain envelope (kind 4) is BadAuth (spec §5.2, §5.7).
    function test_INIT_6_unwrappedStructHash_badAuth() public {
        BBirth memory b = makeBirth(4, [uint8(1), 2, 3, 4], 0x6008);
        _clone(b);
        for (uint8 j = 0; j < 4; j++) {
            bytes32 structHash = keccak256(abi.encode(INIT_T_BIRTH_TYPEHASH, b.c, j, b.h.slotHashes[j]));
            if (b.keys[j].kind == 4) {
                // Kind 4 signs EIP-712 over structHash directly: signing the raw structHash without EIP-712, or
                // wrapping structHash in EIP-191 before EIP-712, must both fail with BadAuth.
                BKey memory rawSecp = BKey({kind: 3, sk: b.keys[j].sk, key: b.keys[j].key});
                bytes memory rawProof = curveProof(b.keys[j], signCurve(rawSecp, b.acct, structHash));
                _expectInitRevert(b.acct, initCalldata(_segWith(b, j, rawProof)), errBadAuth());
                _expectResigned(b, j, _wrapBirth(b.acct, INIT_T_BIRTH_TYPEHASH, b.c, j, b.h.slotHashes[j]), b.acct);
            } else {
                _expectResigned(b, j, structHash, b.acct);
            }
        }
    }

    /// @notice INIT step 6: kind 4 signed under an EIP-712 domain whose verifyingContract is not the account is
    /// BadAuth (spec §5.2, line 941).
    function test_INIT_6_kind4DomainOfOtherContract_badAuth() public {
        BBirth memory b = makeBirth(3, [uint8(3), 4, 3, 0], 0x6009);
        _clone(b);
        _expectResigned(b, 1, _digest(b, 1), IMPL_ADDR);
    }

    /// @notice INIT step 6: WebAuthn without both UP and UV (flags 0x01, 0x04, 0x00) is BadAuth (spec §5.2,
    /// line 939).
    function test_INIT_6_webAuthnFlagsWithoutUpUv_badAuth() public {
        BBirth memory b = makeBirth(3, [uint8(2), 3, 3, 0], 0x600A);
        _clone(b);
        uint8[3] memory flags = [uint8(0x01), 0x04, 0x00];
        for (uint256 i = 0; i < flags.length; i++) {
            bytes memory sig = signWebAuthn(b.keys[0], _digest(b, 0), _authData(INIT_T_AD_MIN, flags[i]), _fields(40));
            _expectInitRevert(b.acct, initCalldata(_segWith(b, 0, curveProof(b.keys[0], sig))), errBadAuth());
        }
    }

    /// @notice DIGEST-ZERO-1, kind 1: a P-256 signature forged on d = 0 from the public key alone, for a key
    /// committed in slot 1, is BadAuth (spec §5.8, line 1261).
    function test_INIT_6_digestZeroForgery_kind1_badAuth() public {
        _digestZero(1);
    }

    /// @notice DIGEST-ZERO-1, kind 3: a secp256k1 signature forged on d = 0 is BadAuth (spec §5.8, line 1261).
    function test_INIT_6_digestZeroForgery_kind3_badAuth() public {
        _digestZero(3);
    }

    /// @notice DIGEST-ZERO-1, kind 2: the P-256 values forged on the raw zero message, inside a well-formed WebAuthn
    /// envelope, are BadAuth: kind 2 verifies the WebAuthn message, never d itself (spec §5.2, line 939).
    function test_INIT_6_digestZeroForgery_kind2_badAuth() public {
        _digestZero(2);
    }

    /// @notice DIGEST-ZERO-1, kind 4: the secp256k1 values forged on the raw zero message are BadAuth: kind 4
    /// recovers on the EIP-712 message, never on d (spec §5.2, line 941).
    function test_INIT_6_digestZeroForgery_kind4_badAuth() public {
        _digestZero(4);
    }

    /// @notice INIT step 6: malformed P-256 key material committed in the opening ((0,0), (1,1), x = p) is
    /// BadAuth, not BadEncoding or BadConfig, for kind 1 and kind 2 (spec §5.2, lines 951-954, 959-960; §5.8,
    /// lines 1259-1260).
    function test_INIT_6_malformedP256Key_badAuth() public {
        bytes[3] memory bad = [
            abi.encodePacked(uint256(0), uint256(0)),
            abi.encodePacked(uint256(1), uint256(1)),
            abi.encodePacked(INIT_T_P256_P, uint256(2))
        ];
        for (uint8 kind = 1; kind <= 2; kind++) {
            for (uint256 i = 0; i < bad.length; i++) {
                BKey[4] memory keys;
                keys[0] = makeKey(3, 0x6100 + i);
                keys[1] = BKey({kind: kind, sk: 0, key: bad[i]});
                keys[2] = makeKey(4, 0x6110 + i);
                BBirth memory b = _build(3, keys, 0);
                // A well-formed signature by an honest key of the same kind, so only the key material is wrong.
                BKey memory honest = makeKey(kind, 0x6120 + i);
                b.proofs[1] = curveProof(keys[1], signCurve(honest, b.acct, _digest(b, 1)));
                b.segment = _seg(b);
                _clone(b);
                _expectInitRevert(b.acct, initCalldata(b.segment), errBadAuth());
            }
        }
    }

    /// @notice INIT step 6 / SIGV-DISCRIM-1: P-256 r = 0, s = 0, r = n, s = n are BadAuth (spec §5.2, line
    /// 952).
    function test_INIT_6_p256ScalarsOutOfRange_badAuth() public {
        BBirth memory b = makeBirth(3, [uint8(1), 3, 4, 0], 0x6200);
        _clone(b);
        (bytes32 r, bytes32 s) = abi.decode(signCurve(b.keys[0], b.acct, _digest(b, 0)), (bytes32, bytes32));
        bytes[4] memory bad = [
            abi.encodePacked(bytes32(0), s),
            abi.encodePacked(r, bytes32(0)),
            abi.encodePacked(bytes32(INIT_T_P256_N), s),
            abi.encodePacked(r, bytes32(INIT_T_P256_N))
        ];
        for (uint256 i = 0; i < bad.length; i++) {
            _expectInitRevert(b.acct, initCalldata(_segWith(b, 0, curveProof(b.keys[0], bad[i]))), errBadAuth());
        }
    }

    /// @notice INIT step 6: secp256k1 r = 0, r = n, s = 0 (EIP-2098 v bit kept) are BadAuth (spec §5.2,
    /// lines 957-959).
    function test_INIT_6_secpScalarsOutOfRange_badAuth() public {
        BBirth memory b = makeBirth(3, [uint8(3), 4, 3, 0], 0x6201);
        _clone(b);
        (bytes32 r, bytes32 vs) = abi.decode(signCurve(b.keys[0], b.acct, _digest(b, 0)), (bytes32, bytes32));
        bytes32 vBit = vs & bytes32(uint256(1) << 255);
        bytes[3] memory bad =
            [abi.encodePacked(bytes32(0), vs), abi.encodePacked(bytes32(INIT_T_SECP_N), vs), abi.encodePacked(r, vBit)];
        for (uint256 i = 0; i < bad.length; i++) {
            _expectInitRevert(b.acct, initCalldata(_segWith(b, 0, curveProof(b.keys[0], bad[i]))), errBadAuth());
        }
    }

    // ============================================================================== every byte of the opening

    /// @notice birth segment (spec §11.1, lines 2850-2856): one bit flipped in each byte of the HashOpening of a valid
    /// segment, n = 3 and m = 0, gives the error of the lowest failing step: n -> BadEncoding (step 2); slotHash ->
    /// BadConfig (step 4); pqEpoch or keyIds -> BadEncoding (vector/epoch grammar, step 2); salt -> BadConfig (step 3).
    function test_F24_INIT_bitFlipEveryOpeningByte_lowestStep() public {
        BBirth memory b = makeBirth(3, [uint8(3), 4, 3, 0], 0xF024);
        _clone(b);
        uint256[4] memory before = snapshotSlots(b.acct);
        uint256 n = b.h.n;
        uint256 epochAt = 1 + 32 * n;
        uint256 saltAt = epochAt + 4 + 128;
        vm.recordLogs();
        for (uint256 i = 0; i < saltAt + 32; i++) {
            bytes memory err = (i == 0 || (i >= epochAt && i < saltAt)) ? errBadEncoding() : errBadConfig();
            bytes memory seg = _withByte(b.segment, i, uint8(b.segment[i]) ^ 0x01);
            Expect.expectRevertExact(b.acct, 0, initCalldata(seg), err);
        }
        assertNoLogs(vm.getRecordedLogs());
        assertSlotsUnchanged(b.acct, before);
    }

    // ================================================================================================ helpers

    /// @dev Creates the clone of b.c through Nick unless it exists (the kit may already have created it).
    function _clone(BBirth memory b) private {
        if (b.acct.code.length == 0) createClone(b.c);
    }

    function _bornWord(bytes32 c) private pure returns (uint256) {
        // withCommitment(ANCHORED, c) of spec §5.4, line 1035.
        return (ANCHORED & LOW64) | ROTATED | ((uint256(c) >> 64) << 64);
    }

    /// @dev The birth digest of slot j as the spec builds it (§5.8, line 1292), through the kit.
    function _digest(BBirth memory b, uint8 j) private pure returns (bytes32) {
        return birthDigest(b.c, j, b.h.slotHashes[j]);
    }

    function _wrapBirth(address account, bytes32 typehash, bytes32 c, uint8 j, bytes32 subject)
        private
        pure
        returns (bytes32)
    {
        return wrapFor(account, keccak256(abi.encode(typehash, c, j, subject)));
    }

    /// @dev Segment of `b` (HashOpening || the first n proofs), built from its fields.
    function _seg(BBirth memory b) private pure returns (bytes memory out) {
        out = encodeHashOpening(b.h);
        for (uint256 j = 0; j < b.h.n; j++) {
            out = abi.encodePacked(out, b.proofs[j]);
        }
    }

    /// @dev Segment of `b` with proof j replaced; `b` is left unchanged.
    function _segWith(BBirth memory b, uint8 j, bytes memory proof) private pure returns (bytes memory seg) {
        bytes memory saved = b.proofs[j];
        b.proofs[j] = proof;
        seg = _seg(b);
        b.proofs[j] = saved;
    }

    /// @dev Byte offset of proof j inside the segment: HashOpening = 165 + 32n bytes (spec §5.6, line 1098).
    function _proofOffset(BBirth memory b, uint8 j) private pure returns (uint256 at) {
        at = 165 + 32 * uint256(b.h.n);
        for (uint256 i = 0; i < j; i++) {
            at += b.proofs[i].length;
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

    /// @dev The proof with its last byte (the low byte of s, or of vs) flipped.
    function _flipLast(bytes memory proof) private pure returns (bytes memory) {
        return _withByte(proof, proof.length - 1, uint8(proof[proof.length - 1]) ^ 0x01);
    }

    /// @dev A birth from explicit keys: opening with salt `salt` and m = 0, clone address of its commitment, and an
    /// honest proof for each key with a private key; a key with sk = 0 gets a 64-byte filler signature.
    function _build(uint8 n, BKey[4] memory keys, bytes32 salt) private pure returns (BBirth memory b) {
        b.n = n;
        b.keys = keys;
        b.h.n = n;
        for (uint256 j = 0; j < n; j++) {
            b.h.slotHashes[j] = slotHashOf(keys[j]);
        }
        b.h.salt = salt;
        b.c = commitmentOf(b.h);
        b.acct = cloneAddress(b.c);
        for (uint8 j = 0; j < n; j++) {
            b.proofs[j] = keys[j].sk == 0
                ? curveProof(keys[j], abi.encodePacked(bytes32(uint256(1)), bytes32(uint256(1))))
                : curveProof(keys[j], signCurve(keys[j], b.acct, _digest(b, j)));
        }
        b.segment = _seg(b);
    }

    /// @dev A secp256k1 birth (kinds 3, 4, 3) with a non-zero salt and every proof valid on its own commitment.
    function _salted(uint256 seed) private pure returns (BBirth memory) {
        BKey[4] memory keys;
        keys[0] = makeKey(3, seed);
        keys[1] = makeKey(4, seed + 1);
        keys[2] = makeKey(3, seed + 2);
        return _build(3, keys, keccak256(abi.encode("salt", seed)));
    }

    function _zeroAddress(uint8 kind) private {
        BKey[4] memory keys;
        keys[0] = makeKey(3, 0x5400 + uint256(kind));
        keys[1] = BKey({kind: kind, sk: 0, key: abi.encodePacked(address(0))});
        keys[2] = makeKey(4, 0x5410 + uint256(kind));
        BBirth memory b = _build(3, keys, 0);
        _clone(b);
        _expectInitRevert(b.acct, initCalldata(b.segment), errBadConfig());
    }

    function _digestZero(uint8 kind) private {
        (BKey memory forged, bytes memory forgedSig) = forgedZeroDigest(kind);
        BKey[4] memory keys;
        keys[0] = makeKey(3, 0xD000 + uint256(kind));
        keys[1] = forged;
        keys[2] = makeKey(4, 0xD010 + uint256(kind));
        BBirth memory b = _build(3, keys, 0);
        _clone(b);
        _expectInitRevert(b.acct, initCalldata(_segWith(b, 1, curveProof(forged, forgedSig))), errBadAuth());
    }

    /// @dev Slot j re-signed by its own key on `d` (kind 4 under the EIP-712 domain of `domainAccount`); BadAuth.
    function _expectResigned(BBirth memory b, uint8 j, bytes32 d, address domainAccount) private {
        bytes memory proof = curveProof(b.keys[j], signCurve(b.keys[j], domainAccount, d));
        _expectInitRevert(b.acct, initCalldata(_segWith(b, j, proof)), errBadAuth());
    }

    /// @dev authenticatorData of `len` bytes (len >= 33): rpIdHash, flags at byte 32, then counter bytes.
    function _authData(uint256 len, uint8 flags) private pure returns (bytes memory ad) {
        ad = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            ad[i] = bytes1(uint8(0xA0 + (i % 16)));
        }
        if (len > 32) ad[32] = bytes1(flags);
    }

    /// @dev clientDataJSON fields of exactly `len` bytes; the account treats them as opaque bytes.
    function _fields(uint256 len) private pure returns (bytes memory f) {
        f = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            f[i] = "a";
        }
    }

    /// @dev CurveSig(2) laid out as in calldata (spec §5.6, line 1095), with any r and s.
    function _rawWebAuthnSig(bytes memory ad, bytes memory fields, bytes32 r, bytes32 s)
        private
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(uint8(ad.length), ad, uint16(fields.length), fields, r, s);
    }

    function _view(address acct, bytes memory data) private view returns (bytes memory ret) {
        bool ok;
        (ok, ret) = staticRaw(acct, data);
        assertTrue(ok, "view reverted");
    }

    function _padded(EHashOpening memory h) private pure returns (bytes32[4] memory sh) {
        for (uint256 j = 0; j < h.n; j++) {
            sh[j] = h.slotHashes[j];
        }
    }

    /// @dev Exactly 1 + n logs. First Configured from the account, not anonymous, with the arguments of the opening
    /// (spec r2.8 §5.8, line 1303; §7.10, line 2206: n = 3 leaves slotHashes[3] = 0). Then one Discover(slotHashes[j])
    /// from the account for each slot j < n, in slot order (EVENT-DISCOVERY-1, Option 4B).
    function _assertConfigured(Vm.Log[] memory logs, address acct, EHashOpening memory h) private pure {
        assertEq(logs.length, 1 + uint256(h.n), "exactly 1 + n logs expected: Configured, then n Discover");
        assertEq(logs[0].emitter, acct, "Configured emitter");
        assertEq(logs[0].topics.length, 1, "Configured topics");
        assertEq(logs[0].topics[0], INIT_T_CONFIGURED_TOPIC, "Configured signature");
        assertEq(logs[0].data, abi.encode(h.n, _padded(h), h.pqEpoch, h.keyIds, h.salt), "Configured data");
        for (uint256 j = 0; j < h.n; j++) {
            Vm.Log memory d = logs[1 + j];
            assertEq(d.emitter, acct, "Discover emitter");
            assertEq(d.topics.length, 2, "Discover topics");
            assertEq(d.topics[0], INIT_T_DISCOVER_TOPIC, "Discover signature");
            assertEq(d.topics[1], h.slotHashes[j], "Discover slot hash");
            assertEq(d.data.length, 0, "Discover data");
        }
    }

    /// @dev The full positive check of INIT step 8 on a fresh clone of b.c.
    function _bornOk(BBirth memory b, uint256 value) private {
        _clone(b);
        assertEq(stateOf(b.acct), 0, "setup: clone not at state 0");
        uint256 balBefore = b.acct.balance;
        bytes32 codeHash = b.acct.codehash;
        vm.recordLogs();
        callOkValue(b.acct, value, initCalldata(b.segment));
        _assertConfigured(vm.getRecordedLogs(), b.acct, b.h);
        assertEq(stateOf(b.acct), _bornWord(b.c), "STATE_SLOT != withCommitment(ANCHORED, c)");
        assertEq(pqRootOf(b.acct), bytes32(0), "PQ_ROOT_SLOT != 0 for m = 0");
        assertEq(moduleWordOf(b.acct), 0, "MODULE_SLOT written");
        assertEq(moduleHashOf(b.acct), bytes32(0), "MODULE_HASH_SLOT written");
        assertEq(b.acct.balance, balBefore + value, "value not credited");
        assertEq(b.acct.codehash, codeHash, "clone code changed");
    }

    /// @dev Both value 0 and value > 0 revert with exactly `err`; slots, code, balances unchanged; no log.
    function _expectInitRevert(address acct, bytes memory data, bytes memory err) private {
        uint256[4] memory before = snapshotSlots(acct);
        bytes32 codeHash = acct.codehash;
        vm.recordLogs();
        expectRevertExactKeepsBalances(acct, 0, data, err);
        expectRevertExactKeepsBalances(acct, INIT_T_VALUE, data, err);
        assertNoLogs(vm.getRecordedLogs());
        assertSlotsUnchanged(acct, before);
        assertEq(acct.codehash, codeHash, "code changed by a rejected initialize");
    }

    /// @dev I-07 on a birth: diff of a value-0 initialize on a fresh clone.
    function _assertBirthDiff(BBirth memory b) private {
        _clone(b);
        startDiff();
        callOkValue(b.acct, 0, initCalldata(b.segment));
        Vm.AccountAccess[] memory a = stopDiff();
        assertEq(stateOf(b.acct), _bornWord(b.c), "STATE_SLOT");

        uint256 stateWrites;
        for (uint256 i = 0; i < a.length; i++) {
            assertEq(a[i].value, 0, "value moved during initialize");
            Vm.StorageAccess[] memory s = a[i].storageAccesses;
            for (uint256 k = 0; k < s.length; k++) {
                if (!s[k].isWrite || s[k].reverted) continue;
                assertEq(s[k].account, b.acct, "write outside the account");
                uint256 slot = uint256(s[k].slot);
                assertTrue(slot == STATE_SLOT || slot == PQ_ROOT_SLOT, "write outside STATE_SLOT and PQ_ROOT_SLOT");
                if (slot == STATE_SLOT) stateWrites++;
            }
        }
        assertGe(stateWrites, 1, "STATE_SLOT not written");

        address[] memory allowed = new address[](10);
        allowed[0] = b.acct;
        allowed[1] = IMPL_ADDR;
        allowed[2] = address(this);
        allowed[3] = address(vm);
        allowed[4] = address(uint160(0x01)); // ecrecover
        allowed[5] = address(uint160(0x02)); // sha256 (WebAuthn)
        allowed[6] = address(uint160(0x04)); // identity (memory copy)
        allowed[7] = address(uint160(0x05)); // modexp, used inside the software P-256 verifier
        allowed[8] = address(uint160(0x100)); // P-256 precompile, absent under Prague
        allowed[9] = P256_SOFT_ADDR;
        assertAccessedSubset(a, allowed);
        assertNoAccess(a, ERC1820_REGISTRY);
        assertEq(
            countCalls(a, address(0), address(0), VmSafe.AccountAccessKind.DelegateCall, true),
            1,
            "exactly one DELEGATECALL (clone to implementation)"
        );
    }
}
