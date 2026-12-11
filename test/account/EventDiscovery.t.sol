// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {BKey, BBirth} from "../base/BirthKit.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {GlauxEncoder, GlauxRef, ECall, ECert, EHashOpening, EPqOpening, EPqSig} from "../lib/GlauxEncoder.sol";
import {VoteOp} from "../lib/Vote.sol";
import {ReserveRef} from "../config/InitReserveFixture.sol";
import {EconomicPortsKit} from "./EconomicPortsKit.sol";

/// @notice A third-party contract that emits an event with the Discover signature for any slot hash it is given.
/// @dev The signature is the same, so its logs carry the same topic 0 as a Discover of a Glaux account.
contract DiscoverySpammer {
    event Discover(bytes32 indexed slotHash);

    function spam(bytes32 slotHash, uint256 times) external {
        for (uint256 i = 0; i < times; i++) {
            emit Discover(slotHash);
        }
    }
}

/// @notice An implementation that emits Discover for the first calldata word. A clone of it has the 52-byte EIP-1167
/// layout of a Glaux clone but embeds another implementation address.
contract DiscoverySpamImplementation {
    event Discover(bytes32 indexed slotHash);

    fallback() external {
        emit Discover(bytes32(msg.data[0:32]));
    }
}

/// @notice A module target for SEL_PQ_MODULE and SEL_MIGRA. After MIGRA the unknown-selector branch reaches it by
/// DELEGATECALL, so it runs in the frame of the account and its logs carry the account address.
/// - 32 bytes of calldata: it emits Discover(bytes32(msg.data[0:32])) and nothing else.
/// - abi.encode(slotHash, c, n, slotHashes, pqEpoch, keyIds, salt, rewrite), 448 bytes: with `rewrite` it first
///   rewrites commitmentHigh of the state word to the high 192 bits of c; then it emits a forged Configured of that
///   opening, then Discover(slotHash).
/// @dev It never touches the low 64 bits of the state word (nonce, updateNonce, flags). In PQ mode the core still
/// refuses a module frame that changes any state bit outside the nonce (spec §5.10), so a rewrite reverts with
/// BadState and only the non-rewriting form returns.
contract DiscoveryModuleStub {
    event Discover(bytes32 indexed slotHash);
    event Configured(uint8 n, bytes32[4] slotHashes, uint32 pqEpoch, bytes32[4] keyIds, bytes32 salt);

    uint256 private constant STATE_SLOT = uint256(keccak256("glaux.account.state")) - 1;
    uint256 private constant LOW64 = 2 ** 64 - 1;

    fallback() external {
        if (msg.data.length == 32) {
            emit Discover(bytes32(msg.data[0:32]));
            return;
        }
        // The last word is the rewrite flag; the first 416 bytes are the forged opening.
        if (abi.decode(msg.data[416:], (bool))) _rewriteCommitment(bytes32(msg.data[32:64]));
        (
            bytes32 slotHash,,
            uint8 n,
            bytes32[4] memory slotHashes,
            uint32 pqEpoch,
            bytes32[4] memory keyIds,
            bytes32 salt
        ) = abi.decode(msg.data[:416], (bytes32, bytes32, uint8, bytes32[4], uint32, bytes32[4], bytes32));
        emit Configured(n, slotHashes, pqEpoch, keyIds, salt);
        emit Discover(slotHash);
    }

    /// @dev Sets commitmentHigh of the state word to the high 192 bits of `c`, keeping the low 64 bits.
    function _rewriteCommitment(bytes32 c) private {
        uint256 slot = STATE_SLOT;
        uint256 st;
        assembly ("memory-safe") {
            st := sload(slot)
        }
        st = (st & LOW64) | ((uint256(c) >> 64) << 64);
        assembly ("memory-safe") {
            sstore(slot, st)
        }
    }
}

/// @notice EVENT-DISCOVERY-1, Option 4B: `event Discover(bytes32 indexed slotHash)`. A birth emits Configured and then
/// one Discover(slotHashes[i]) for each slot i < n, for every m = 0..4. A REPLACE or ADD block emits KeyChanged and
/// then Discover(subject). No other operation emits Discover: REMOVE, INIT_RESERVE, SEL_SPEND, SEL_PUBLISH,
/// SEL_EXEC4337, decodeValidation, reception, hooks, views, the unknown selector, SEL_PQ_SPEND, SEL_PQ_CERT,
/// SEL_MIGRA, SEL_PQ_MODULE, validateUserOp without a birth, and isValidSignature.
/// A client that filters topic 1 on a slot hash gets untrusted candidates. Spec §7.9 accepts a candidate at block B
/// only when all of these hold:
/// 1. its code is exactly the 52 B EIP-1167 clone runtime of the Glaux implementation;
/// 2. STATE_SLOT has ANCHORED set and MODE_PQ clear (no module has ever run in the clone's frame);
/// 3. the configuration reconstructed from its own Configured, KeyChanged and PqChanged logs passes checkCommitment
///    on the state word, its root equals pqRoot(), and the slot hash sits in an active seat.
/// @dev Blind tests: the account is reached through raw calls, and every expected value comes from the kits and the
/// spec text. Kind 4 (EIP-712) signers appear in births, rotations and bundles through the kit signers.
/// Foundry's log recorder also lists the logs of reverted frames. A rejection is therefore checked on a recording in
/// which the failing check precedes every emission, so that nothing is recorded at all. The rollback of applied
/// blocks is checked on the one reverted frame that emitted their logs (Scenario 3).
/// Births with m >= 1 and the MIGRA of Scenario 5 run against the declared SLH verifier double (`installSlhDouble`).
/// The double accepts only the binding tag of (pk, digest), so it checks what each proof binds, not possession.
contract EventDiscoveryTest is EconomicPortsKit {
    /// @dev topic 0 of Discover(bytes32 indexed slotHash). topic 1 is the slot hash; the data is empty.
    bytes32 private constant D_DISCOVER_TOPIC = keccak256("Discover(bytes32)");
    /// @dev v0.6.0: the module triple (module, moduleCodeHash, initPolicyHash) is logged and signed whole.
    bytes32 private constant D_MODULE_CHANGED_TOPIC = keccak256("ModuleChanged(uint32,address,bytes32,bytes32)");
    bytes32 private constant D_MIGRATED_TOPIC = keccak256("Migrated(address,bytes32,bytes32)");
    bytes32 private constant D_MIGRA_TYPEHASH =
        keccak256("GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)");
    bytes32 private constant D_PQSPEND_TYPEHASH =
        keccak256("GlauxPqSpend(bytes32 pqRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)");
    /// @dev The only function of the SLH-DSA verifier that the checks contract calls.
    bytes4 private constant D_VERIFY_PURE = bytes4(keccak256("verifyPure(bytes,bytes,bytes,bytes)"));
    bytes32 private constant D_UOH = keccak256("glaux.test.discover.userOpHash");
    /// @dev PUSH1 0, PUSH1 0, REVERT: a call target that always reverts with empty data.
    bytes private constant D_REVERT_RUNTIME = hex"60006000fd";
    /// @dev Spec §5.7: the possession digest of a birth fingerprint.
    bytes32 private constant D_BIRTHPQ_TYPEHASH = keccak256("GlauxBirthPq(bytes32 config,uint8 index,bytes32 subject)");
    bytes32 private constant D_PQ_KEY_SEED = keccak256("glaux.test.discover.birth-slh");
    /// @dev The largest SEL_UPDATE_SPEND batch: k is one byte (spec §5.6).
    uint256 private constant D_MAX_BATCH = 255;
    bytes4 private constant D_UNKNOWN_SELECTOR = bytes4(keccak256("glaux.test.discover.unknown()"));
    /// @dev ERC-165 interface id of supportsInterface itself.
    bytes4 private constant D_ERC165_ID = 0x01ffc9a7;

    /// @dev The verdict of each step of the §7.9 rule for one candidate at the current block.
    struct DVerdict {
        bool runtime;
        bool anchored;
        bool modePqClear;
        bool opens;
        bool seated;
    }

    /// @dev A SEL_UPDATE_SPEND bundle: its calldata, its blocks, the model after the last block and the spend digest.
    struct DBundle {
        bytes data;
        PBlock[] ks;
        BBirth last;
        bytes32 base;
    }

    // ================================================================= Scenario 1: birth emits n Discover logs

    /// @notice A birth through GlauxEntry, n = 3: Configured, then Discover(slotHashes[i]) for i = 0, 1, 2. Each is a
    /// LOG2 from the account with empty data, and filtering on each slot hash finds the account alone.
    function test_S1_birthViaEntry_n3_configuredThenThreeDiscover() public {
        _entryBirth(makeBirth(3, _k(3, 1, 2, 0), 0xd131));
    }

    /// @notice The same through GlauxEntry with n = 4: four Discover logs.
    function test_S1_birthViaEntry_n4_configuredThenFourDiscover() public {
        _entryBirth(makeBirth(4, _k(1, 2, 3, 3), 0xd141));
    }

    /// @notice A birth by SEL_INIT called directly on the clone, n = 3.
    function test_S1_birthViaInit_n3_configuredThenThreeDiscover() public {
        _initBirth(makeBirth(3, _k(2, 3, 1, 0), 0xd132));
    }

    /// @notice A birth by SEL_INIT called directly on the clone, n = 4.
    function test_S1_birthViaInit_n4_configuredThenFourDiscover() public {
        _initBirth(makeBirth(4, _k(3, 3, 1, 2), 0xd142));
    }

    /// @notice A birth inside validateUserOp (the self-CALL to SEL_INIT of spec §7.2), n = 3.
    function test_S1_birthViaValidateUserOp_n3_configuredThenThreeDiscover() public {
        _validateBirth(makeBirth(3, _k(3, 1, 3, 0), 0xd133), 0, 2);
    }

    /// @notice A birth inside validateUserOp, n = 4.
    function test_S1_birthViaValidateUserOp_n4_configuredThenFourDiscover() public {
        _validateBirth(makeBirth(4, _k(1, 2, 3, 3), 0xd143), 1, 3);
    }

    /// @notice Any n in {3, 4} and any curve kind 1 to 4 in each slot (kind 4 signs the readable GlauxBirth struct):
    /// exactly n Discover logs after Configured.
    function testFuzz_S1_birthViaInit_anyCurveKinds_exactlyNDiscover(uint256 seed, bool four, uint32 kindBits) public {
        uint8 n = four ? uint8(4) : uint8(3);
        uint8[4] memory kinds;
        for (uint256 j = 0; j < n; j++) {
            kinds[j] = uint8(1 + ((kindBits >> (8 * j)) & 0xff) % 4);
        }
        _initBirth(makeBirth(n, kinds, seed));
    }

    /// @notice Births with m = 1, 2, 3 and 4 PQ fingerprints (epoch 1, one BIRTHPQ proof each), n = 3 for odd m
    /// through GlauxEntry and n = 4 for even m by SEL_INIT: Configured carries the vector, then exactly n Discover
    /// logs follow, one per curve slot. The fingerprints add none.
    function test_S1_birthWithPqFingerprints_m1To4_exactlyNDiscover() public {
        installSlhDouble();
        for (uint256 m = 1; m <= 4; m++) {
            bool four = m % 2 == 0;
            uint8[4] memory kinds = four ? _k(4, 2, 3, 1) : _k(1, 4, 2, 0);
            (BBirth memory b,) = _pqBirth(four ? uint8(4) : uint8(3), kinds, 0xd150 + m, m);
            assertEq(fingerprintCount(b.h.keyIds), m, "setup: m fingerprints");
            if (four) _initBirth(b);
            else _entryBirth(b);
            assertEq(pqRootOf(b.acct), rootOf(b.h), "birth with fingerprints: PQ root");
        }
    }

    // ============================================== Scenario 2: REPLACE and ADD emit, REMOVE and INIT_RESERVE do not

    /// @notice SEL_CONFIG REPLACE: KeyChanged, then exactly one Discover(subject) with the slot hash of the new key.
    function test_S2_config_replace_keyChangedThenOneDiscover() public {
        BBirth memory b = _born(3, _k(3, 1, 3, 0), 0xd201);
        _configApplies(b, replaceOf(1, 0, 2, makeKey(2, 0xd202), keccak256("glaux.test.discover.replace")));
    }

    /// @notice SEL_CONFIG ADD (n = 3 to 4): KeyChanged, then exactly one Discover(subject).
    function test_S2_config_add_keyChangedThenOneDiscover() public {
        BBirth memory b = _born(3, _k(1, 3, 2, 0), 0xd211);
        _configApplies(b, addOf(0, 1, makeKey(3, 0xd212), keccak256("glaux.test.discover.add")));
    }

    /// @notice SEL_CONFIG REMOVE (n = 4 to 3): KeyChanged only, no Discover.
    function test_S2_config_remove_keyChangedOnly_noDiscover() public {
        BBirth memory b = _born(4, _k(3, 1, 2, 3), 0xd221);
        _configApplies(b, removeOf(0, 2, keccak256("glaux.test.discover.remove")));
    }

    /// @notice SEL_CONFIG INIT_RESERVE: PqChanged and KeyChanged, no Discover. The reserve proofs carry the tag of the
    /// declared SLH verifier double: this test is about the events, not about possession.
    function test_S2_config_initReserve_pqChangedThenKeyChanged_noDiscover() public {
        installSlhDouble();
        BBirth memory b = _born(3, _k(3, 1, 3, 0), 0xd231);
        _configApplies(
            b, initReserveOf(0, 1, keccak256("glaux.test.discover.reserve"), keccak256("glaux.test.discover.slh"))
        );
    }

    /// @notice SEL_UPDATE_SPEND with REPLACE then ADD: per block KeyChanged then Discover(subject), then Executed.
    function test_S2_updateSpend_replaceThenAdd_oneDiscoverPerBlock() public {
        BBirth memory b = _born(3, _k(3, 1, 3, 0), 0xd241);
        _bundleApplies(b, _replaceThenAdd(0xd242), 2, 3);
    }

    /// @notice SEL_UPDATE_SPEND with ADD, REPLACE and REMOVE: a Discover follows the KeyChanged of the ADD and of the
    /// REPLACE, none follows the KeyChanged of the REMOVE.
    function test_S2_updateSpend_addReplaceRemove_discoverOnlyAfterReplaceAndAdd() public {
        BBirth memory b = _born(3, _k(1, 3, 2, 0), 0xd251);
        PChange[] memory chs = new PChange[](3);
        chs[0] = addOf(0, 1, makeKey(3, 0xd252), keccak256("glaux.test.discover.bundle.add"));
        chs[1] = replaceOf(2, 1, 3, makeKey(1, 0xd253), keccak256("glaux.test.discover.bundle.replace"));
        chs[2] = removeOf(0, 2, keccak256("glaux.test.discover.bundle.remove"));
        _bundleApplies(b, chs, 0, 1);
    }

    /// @notice SEL_UPDATE_SPEND with k = 255, the largest batch: 85 rounds of ADD (n = 3 to 4), REPLACE of slot
    /// round % 4 and REMOVE (n = 4 to 3). Per block KeyChanged, then Discover(subject) after each ADD and REPLACE,
    /// in block order, all before the Executed of the final spend: 170 Discover logs. Every key is secp256k1 (kinds
    /// 3 and 4), so each block costs ecrecover calls, not software P-256 verifications, and the whole bundle stays
    /// far below the test gas limit.
    function test_S2_updateSpend_maxBatch255_mixedBlocksInOrderBeforeExecuted() public {
        BBirth memory b = _born(3, _k(3, 4, 3, 0), 0xd261);
        PChange[] memory chs = _maxBatchChanges(0xd262);
        assertEq(chs.length, D_MAX_BATCH, "setup: k = 255");
        _bundleApplies(b, chs, 0, 2);
    }

    // ================================================================ Scenario 3: atomicity on revert and rollback

    /// @notice A birth with a proof signed on another digest is BadAuth, through GlauxEntry and directly: no Discover,
    /// no log from the account, the clone of the Entry call rolled back and the direct clone left at state 0.
    function test_S3_birth_badAuth_noDiscover() public {
        BBirth memory b = makeBirth(3, _k(3, 1, 2, 0), 0xd301);
        b.proofs[1] = curveProof(b.keys[1], signCurve(b.keys[1], b.acct, keccak256("not the birth digest")));
        b.segment = rebuildSegment(b);
        _rejected(ENTRY_ADDR, entryCalldata(b.c, b.segment, ""), errBadAuth(), b.acct);
        assertEq(b.acct.code.length, 0, "Entry: the clone survived a rejected birth");
        createClone(b.c);
        _rejected(b.acct, initCalldata(b.segment), errBadAuth(), b.acct);
        assertEq(stateOf(b.acct), 0, "SEL_INIT: state written by a rejected birth");
    }

    /// @notice A birth whose slots 0 and 1 hold the same P-256 point (kinds 1 and 2) is Duplicate: no Discover.
    function test_S3_birth_duplicate_noDiscover() public {
        BKey[4] memory keys;
        keys[0] = makeKey(1, 0xd311);
        keys[1] = BKey(2, keys[0].sk, keys[0].key);
        keys[2] = makeKey(3, 0xd312);
        BBirth memory b = _birthOf(3, keys);
        createClone(b.c);
        _rejected(b.acct, initCalldata(b.segment), errDuplicate(), b.acct);
    }

    /// @notice A valid segment of another configuration on this clone is BadConfig (CREATE2 binding): no Discover.
    function test_S3_birth_badConfig_noDiscover() public {
        BBirth memory b = makeBirth(3, _k(3, 1, 2, 0), 0xd321);
        BBirth memory other = makeBirth(3, _k(3, 1, 2, 0), 0xd322);
        createClone(b.c);
        _rejected(b.acct, initCalldata(other.segment), errBadConfig(), b.acct);
    }

    /// @notice The birth segment replayed on the born account is BadState: no second set of Discover logs.
    function test_S3_birth_badState_replay_noDiscover() public {
        BBirth memory b = _born(3, _k(3, 1, 2, 0), 0xd331);
        _rejected(b.acct, initCalldata(b.segment), errBadState(), b.acct);
    }

    /// @notice A birth inside validateUserOp with a bad proof: validationData 1, the clone stays at state 0, no
    /// Discover and no log from the account.
    function test_S3_birth_inValidation_badProof_noDiscover() public {
        BBirth memory b = makeBirth(3, _k(3, 1, 2, 0), 0xd341);
        b.proofs[0] = curveProof(b.keys[0], signCurve(b.keys[0], b.acct, keccak256("not the birth digest")));
        b.segment = rebuildSegment(b);
        address acct = createClone(b.c);
        bytes memory sig = bytes.concat(_uoSig(b, 0, 1, _vu(), D_UOH), b.segment);
        VRun memory r = _validate(acct, ENTRYPOINT, 0, _userOp(acct, _exec(b.c, 0), sig), D_UOH, 0);
        assertEq(r.vd, 1, "validateUserOp: validationData of a failed birth");
        assertEq(stateOf(acct), 0, "validateUserOp: state written by a failed birth");
        _assertNoDiscover(r.logs);
        assertNoLogsFrom(r.logs, acct);
    }

    /// @notice A REPLACE whose new key signed another digest is BadAuth before any event: no Discover, state
    /// unchanged. The block as signed then applies and emits its one Discover.
    function test_S3_config_replaceBadPossession_badAuth_noDiscover() public {
        BBirth memory b = _born(3, _k(3, 1, 3, 0), 0xd351);
        PChange memory ch = replaceOf(1, 0, 2, makeKey(1, 0xd352), keccak256("glaux.test.discover.badReplace"));
        PBlock memory k = buildChange(b, updateNonceOf(b.acct), ch);
        // The CurveSig(1) of the new key is r || s, the last 64 bytes of the block: re-signed on another digest.
        bytes memory blk = bytes.concat(
            GlauxEncoder.prefix(k.blockBytes, k.blockBytes.length - 64),
            signCurve(ch.cand, b.acct, keccak256("not the configuration digest"))
        );
        _rejected(b.acct, bytes.concat(SEL_CONFIG, blk), errBadAuth(), b.acct);
        _configApplies(b, ch);
    }

    /// @notice An ADD of a key already in slot 2 is Duplicate before any event: no Discover, state unchanged.
    function test_S3_config_addDuplicateKey_duplicate_noDiscover() public {
        BBirth memory b = _born(3, _k(3, 1, 2, 0), 0xd361);
        BKey memory again = BKey(b.keys[2].kind, b.keys[2].sk, b.keys[2].key);
        PBlock memory k =
            buildChange(b, updateNonceOf(b.acct), addOf(0, 1, again, keccak256("glaux.test.discover.dup")));
        _rejected(b.acct, configCalldata(k), errDuplicate(), b.acct);
    }

    /// @notice SEL_UPDATE_SPEND with REPLACE then ADD whose trailing spend call reverts: the blocks ran and emitted
    /// their two Discover logs inside the frame of the call into the account, that frame reverted, and no Discover is
    /// committed. The state word and the root are unchanged, and the same blocks with a call that succeeds then commit
    /// one Discover per block.
    function test_S3_updateSpend_trailingCallReverts_noCommittedDiscover() public {
        vm.etch(REVERTER, D_REVERT_RUNTIME);
        BBirth memory b = _born(3, _k(3, 1, 3, 0), 0xd371);
        vm.deal(b.acct, P_FUNDS);
        PChange[] memory chs = _replaceThenAdd(0xd372);
        _bundleRolledBack(b, _bundle(b, chs, 2, 3, calls1(callOf(REVERTER, 0, P_GAS_PROBE, ""))));
        _bundleApplies(b, chs, 2, 3);
    }

    // ================================================================== Scenario 4: no Discover on other operations

    /// @notice SEL_SPEND: one Executed from the account, no Discover.
    function test_S4_spend_executedOnly_noDiscover() public {
        BBirth memory b = _born(3, _k(3, 1, 3, 0), 0xd401);
        vm.deal(b.acct, P_FUNDS);
        (bytes memory data, bytes32 base) = spendCalldata(b, 0, 1, nonceOf(b.acct), _vu(), calls1(payCall(7)));
        Vm.Log[] memory logs = _recordOk(b.acct, data);
        assertEq(nonceOf(b.acct), 1, "SEL_SPEND: native nonce");
        _assertOnlyAccountLog(logs, b.acct, base, "", "SEL_SPEND");
    }

    /// @notice SEL_PUBLISH: one Configured with the birth opening, which lists every slot hash, and no Discover.
    function test_S4_publish_configuredOnly_noDiscover() public {
        BBirth memory b = _born(4, _k(1, 2, 3, 3), 0xd411);
        Vm.Log[] memory logs = _recordOk(b.acct, abi.encodePacked(SEL_PUBLISH, encodeHashOpening(b.h)));
        bytes memory configured = abi.encode(b.n, b.h.slotHashes, b.h.pqEpoch, b.h.keyIds, b.h.salt);
        _assertOnlyAccountLog(logs, b.acct, W_CONFIGURED_TOPIC, configured, "SEL_PUBLISH");
    }

    /// @notice SEL_PQ_SPEND on an account in PQ mode: one Executed with the PQ spend digest, no Discover. The SLH-DSA
    /// verdicts come from a declared test double (every verifyPure returns 1); MODE_PQ and the root are written by
    /// the test.
    function test_S4_pqSpend_executedOnly_noDiscover() public {
        BBirth memory b = _born(3, _k(3, 1, 3, 0), 0xd421);
        vm.deal(b.acct, P_FUNDS);
        EPqOpening memory v = _pqVector();
        bytes32 root = GlauxRef.pqRoot(v.pqEpoch, v.keyIds);
        _forgePq(b.acct, root, true);
        _acceptEverySlhProof();
        uint40 vu = _vu();
        ECall[] memory cs = calls1(payCall(5));
        bytes32 d = wrapFor(
            b.acct,
            keccak256(abi.encode(D_PQSPEND_TYPEHASH, root, block.chainid, nonceOf(b.acct), vu, GlauxRef.callsHash(cs)))
        );
        Vm.Log[] memory logs = _recordOk(b.acct, GlauxEncoder.opPqSpend(vu, v, _pqLeg(0, 0), _pqLeg(1, 1), cs));
        assertEq(nonceOf(b.acct), 1, "SEL_PQ_SPEND: native nonce");
        _assertOnlyAccountLog(logs, b.acct, d, "", "SEL_PQ_SPEND");
    }

    /// @notice SEL_PQ_CERT on an account in PQ mode, one certificate that adds a fingerprint at position 2: one
    /// PqChanged, no Discover. SLH-DSA verdicts from the declared test double.
    function test_S4_pqCert_pqChangedOnly_noDiscover() public {
        BBirth memory b = _born(3, _k(3, 1, 3, 0), 0xd431);
        EPqOpening memory v = _pqVector();
        _forgePq(b.acct, GlauxRef.pqRoot(v.pqEpoch, v.keyIds), true);
        _acceptEverySlhProof();
        ECert[] memory certs = new ECert[](1);
        certs[0].opening = GlauxEncoder.pqOpening(v);
        certs[0].newKeyIds = v.keyIds;
        certs[0].newKeyIds[2] = keccak256(abi.encodePacked(_pqKey(2)));
        certs[0].a = _pqLeg(0, 0);
        certs[0].b = _pqLeg(1, 1);
        certs[0].proofs = new EPqSig[](1);
        certs[0].proofs[0] = _pqLeg(2, 2);
        Vm.Log[] memory logs = _recordOk(b.acct, GlauxEncoder.opPqCert(certs));
        uint32 epoch = v.pqEpoch + 1;
        assertEq(pqRootOf(b.acct), GlauxRef.pqRoot(epoch, certs[0].newKeyIds), "SEL_PQ_CERT: root");
        _assertOnlyAccountLog(logs, b.acct, P_PQ_CHANGED_TOPIC, abi.encode(epoch, certs[0].newKeyIds), "SEL_PQ_CERT");
    }

    /// @notice SEL_MIGRA without certificates and with the null module pair: one Migrated, no Discover. SLH-DSA
    /// verdicts from the declared test double; the root is written by the test.
    function test_S4_migra_migratedOnly_noDiscover() public {
        BBirth memory b = _born(3, _k(3, 1, 3, 0), 0xd441);
        EPqOpening memory v = _pqVector();
        _forgePq(b.acct, GlauxRef.pqRoot(v.pqEpoch, v.keyIds), false);
        _acceptEverySlhProof();
        uint256 st0 = stateOf(b.acct);
        bytes memory data = GlauxEncoder.opMigra(new ECert[](0), v, address(0), bytes32(0), _pqLeg(0, 0), _pqLeg(1, 1));
        Vm.Log[] memory logs = _recordOk(b.acct, data);
        assertEq(stateOf(b.acct), st0 | MODE_PQ, "SEL_MIGRA: state word");
        _assertOnlyAccountLog(
            logs, b.acct, D_MIGRATED_TOPIC, abi.encode(address(0), bytes32(0), bytes32(0)), "SEL_MIGRA"
        );
    }

    /// @notice SEL_PQ_MODULE on an account in PQ mode at module epoch 7: one ModuleChanged(8, module, codeHash), no
    /// Discover. SLH-DSA verdicts from the declared test double.
    function test_S4_pqModule_moduleChangedOnly_noDiscover() public {
        BBirth memory b = _born(3, _k(3, 1, 3, 0), 0xd451);
        EPqOpening memory v = _pqVector();
        _forgePq(b.acct, GlauxRef.pqRoot(v.pqEpoch, v.keyIds), true);
        vm.store(b.acct, bytes32(MODULE_SLOT), bytes32(uint256(7) << 160));
        address module = address(new DiscoveryModuleStub());
        bytes32 codeHash = module.codehash;
        _acceptEverySlhProof();
        Vm.Log[] memory logs =
            _recordOk(b.acct, GlauxEncoder.opPqModule(v, module, codeHash, _pqLeg(0, 0), _pqLeg(1, 1)));
        assertEq(moduleHashOf(b.acct), codeHash, "SEL_PQ_MODULE: module code hash");
        _assertOnlyAccountLog(
            logs,
            b.acct,
            D_MODULE_CHANGED_TOPIC,
            abi.encode(uint32(8), module, codeHash, bytes32(0)),
            "SEL_PQ_MODULE"
        );
    }

    /// @notice validateUserOp on a born account, without a birth suffix: it validates, emits no log from the account
    /// and no Discover.
    function test_S4_validateUserOp_bornAccount_noDiscover() public {
        BBirth memory b = _born(3, _k(3, 1, 3, 0), 0xd461);
        uint40 vu = _vu();
        bytes memory sig = _uoSig(b, 0, 1, vu, D_UOH);
        VRun memory r = _validate(b.acct, ENTRYPOINT, 0, _userOp(b.acct, _exec(b.c, 0), sig), D_UOH, 0);
        assertEq(r.vd, _vd(vu), "validateUserOp: validationData");
        _assertNoDiscover(r.logs);
        assertNoLogsFrom(r.logs, b.acct);
    }

    /// @notice isValidSignature under CALL on a born account: the magic value, no log from the account, no Discover.
    function test_S4_isValidSignature_noDiscover() public {
        BBirth memory b = _born(3, _k(3, 1, 3, 0), 0xd471);
        bytes32 hash = keccak256("glaux.test.discover.message");
        bytes memory sig = _msgSig(b, 0, 2, _vu(), hash);
        vm.recordLogs();
        (bool ok, bytes memory ret) = callRaw(b.acct, 0, abi.encodeCall(IGlauxAccount.isValidSignature, (hash, sig)));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertTrue(ok, "isValidSignature reverted");
        assertEq(ret, abi.encode(W_MAGIC_OK), "isValidSignature: magic value");
        _assertNoDiscover(logs);
        assertNoLogsFrom(logs, b.acct);
    }

    /// @notice After a rotation (REPLACE of slot 1, which emits its one Discover), the later paths of the closed list
    /// emit no Discover: SEL_PUBLISH of the rotated opening (Configured only), SEL_EXEC4337 from ENTRYPOINT on the
    /// rotated configuration, decodeValidation in modes 1 and 2 under CALL, plain reception with value, the ERC-721,
    /// ERC-1155 (single and batch) and ERC-777 hooks, and the views state, pqRoot, module, initHash and
    /// supportsInterface under CALL. An unknown selector with value is refused with NoModule before any emission.
    /// Apart from SEL_PUBLISH and SEL_EXEC4337, none logs anything from the account, and the state word is unchanged
    /// at the end.
    function test_S4_closedNonEmittingPaths_laterPublishDecodeViewsHooksReception_noDiscover() public {
        BBirth memory b = _born(3, _k(3, 4, 1, 0), 0xd481);
        PChange memory ch = replaceOf(1, 0, 2, makeKey(3, 0xd482), keccak256("glaux.test.discover.closed"));
        BBirth memory post = buildChange(b, updateNonceOf(b.acct), ch).post;
        _configApplies(b, ch);
        vm.deal(post.acct, P_FUNDS);
        uint256 st = stateOf(post.acct);

        Vm.Log[] memory logs = _recordOk(post.acct, abi.encodePacked(SEL_PUBLISH, encodeHashOpening(post.h)));
        bytes memory configured = abi.encode(post.n, post.h.slotHashes, post.h.pqEpoch, post.h.keyIds, post.h.salt);
        _assertOnlyAccountLog(logs, post.acct, W_CONFIGURED_TOPIC, configured, "SEL_PUBLISH after REPLACE");

        _assertQuiet(ENTRYPOINT, post.acct, 0, GlauxEncoder.opExec4337(post.c, 1, calls1(payCall(3))), false, "exec");
        _quietDecode(post);
        _quietHooksAndReception(post.acct);
        _quietViews(post.acct);
        assertEq(stateOf(post.acct), st, "closed paths: state word");
    }

    // ====================================================================== Scenario 5: hostile Discover spam

    /// @notice A contract spams Discover for every slot hash of an account, before and after its birth, and a clone of
    /// a hostile implementation emits Discover for them too. The unfiltered query returns every emitter. Step 1 of
    /// the §7.9 rule keeps an emitter only when keccak256(emitter.code) is the hash of the clone runtime of the Glaux
    /// implementation, and here it already returns the genuine account alone for each slot hash. Steps 2 and 3 are
    /// exercised by test_S5_section79Verification_rejectsUnanchoredReplacedRemovedAndMigratedModuleSpoof.
    function test_S5_hostileSpam_cloneRuntimeFilter_findsOnlyTheGlauxClone() public {
        BBirth memory b = makeBirth(3, _k(3, 1, 2, 0), 0xd501);
        DiscoverySpammer spammer = new DiscoverySpammer();
        address fake = createCloneOf(address(new DiscoverySpamImplementation()), keccak256("glaux.test.discover.fake"));
        vm.recordLogs();
        for (uint256 j = 0; j < b.n; j++) {
            spammer.spam(b.h.slotHashes[j], 2);
            callOkValue(fake, 0, abi.encode(b.h.slotHashes[j]));
        }
        callOkValue(ENTRY_ADDR, 0, entryCalldata(b.c, b.segment, ""));
        spammer.spam(b.h.slotHashes[0], 1);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        _assertSpamFiltered(logs, b, address(spammer), fake);
    }

    /// @notice A Glaux clone emits Discover only for keys that signed its birth. A birth that lists the slot hash of
    /// another account's key, with a proof signed by a different key, is BadAuth and emits nothing; the attacker's own
    /// account resolves only its own slot hashes. With the runtime filter, no clone can claim a key it does not hold.
    function test_S5_glauxCloneCannotClaimAForeignSlotHash() public {
        BBirth memory b = _born(3, _k(3, 1, 2, 0), 0xd511);
        bytes32 target = b.h.slotHashes[0];
        BKey[4] memory keys;
        // Slot 0 reveals the target's kind-3 address; the proof is signed with another secp256k1 key.
        keys[0] = BKey(b.keys[0].kind, makeKey(3, 0xd512).sk, b.keys[0].key);
        keys[1] = makeKey(1, 0xd513);
        keys[2] = makeKey(2, 0xd514);
        BBirth memory hijack = _birthOf(3, keys);
        assertEq(hijack.h.slotHashes[0], target, "setup: the hijacking opening lists the target slot hash");
        _rejected(ENTRY_ADDR, entryCalldata(hijack.c, hijack.segment, ""), errBadAuth(), hijack.acct);

        BBirth memory own = makeBirth(3, _k(1, 3, 2, 0), 0xd515);
        vm.recordLogs();
        callOkValue(ENTRY_ADDR, 0, entryCalldata(own.c, own.segment, ""));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(_glauxDiscoverers(logs, target).length, 0, "the attacker's birth claims the target slot hash");
        _assertBirthLogs(logs, own);
    }

    /// @notice The full §7.9 rule on one queried key. Five accounts held the key at some point, and two hostile
    /// emitters claim it. Each candidate emitted Discover(target) from its own address, and the rule keeps only the
    /// genuine account:
    /// - genuine: born with the key in slot 0; every step holds.
    /// - replaced: born with the key in slot 1, then REPLACE of slot 1. Step 3 fails: no active seat holds the key.
    /// - removed: born n = 4 with the key in slot 3, then REMOVE. Step 3 fails the same way.
    /// - unanchored: born with the key in slot 2, then ANCHORED cleared by a declared store. Step 2 fails.
    /// - migrated: born with m = 2 and without the key. SEL_MIGRA installs DiscoveryModuleStub, and the module runs by
    ///   DELEGATECALL in the clone's frame. It emits Discover(target), then a forged Configured that lists the key with
    ///   the real PQ vector, then Discover(target) again. The core refuses a module frame that rewrites commitmentHigh
    ///   in PQ mode, so the forged opening is never committed. Step 1, the ANCHORED part of step 2 and the seat part of
    ///   step 3 hold on the forged log; the MODE_PQ part of step 2 and the commitment part of step 3 reject it.
    /// - a non-clone contract and a clone of another implementation: step 1 fails.
    /// The clone-runtime filter alone would keep all five accounts.
    function test_S5_section79Verification_rejectsUnanchoredReplacedRemovedAndMigratedModuleSpoof() public {
        installSlhDouble();
        BKey memory key = makeKey(3, 0xd5f0);
        bytes32 target = slotHashOf(key);
        vm.recordLogs();
        address[7] memory c = _section79Candidates(key, target);
        Vm.Log[] memory logs = vm.getRecordedLogs();

        _assertVerdict(logs, c[0], target, DVerdict(true, true, true, true, true), "genuine");
        _assertVerdict(logs, c[1], target, DVerdict(true, true, true, true, false), "replaced key");
        _assertVerdict(logs, c[2], target, DVerdict(true, true, true, true, false), "removed key");
        _assertVerdict(logs, c[3], target, DVerdict(true, false, true, true, true), "unanchored clone");
        _assertVerdict(logs, c[4], target, DVerdict(true, true, false, false, true), "post-MIGRA module spoof");
        _assertVerdict(logs, c[5], target, DVerdict(false, false, true, false, false), "non-clone");
        _assertVerdict(logs, c[6], target, DVerdict(false, false, true, false, false), "clone of another impl");

        assertEq(_rawDiscoverers(logs, target).length, 8, "unfiltered: eight Discover(target) logs");
        assertEq(_glauxDiscoverers(logs, target).length, 6, "runtime filter alone: five accounts, six logs");
        address[] memory found = _verifiedSection79Discoverers(logs, target);
        assertEq(found.length, 1, "section 7.9: one verified account");
        assertEq(found[0], c[0], "section 7.9: the genuine account");

        // Outside the recorded history: the module cannot commit its forged opening to the state word.
        _assertModuleCommitmentRewriteRefused(c[4], target);
    }

    // =================================================================================================== births

    function _entryBirth(BBirth memory b) private {
        assertEq(b.acct.code.length, 0, "setup: the account already exists");
        vm.recordLogs();
        bytes memory ret = callOkValue(ENTRY_ADDR, 0, entryCalldata(b.c, b.segment, ""));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(ret, abi.encode(b.acct), "Entry: returned account");
        assertEq(stateOf(b.acct), birthWord(b.c), "Entry: born state");
        _assertBirthLogs(logs, b);
    }

    function _initBirth(BBirth memory b) private {
        createClone(b.c);
        vm.recordLogs();
        callOkValue(b.acct, 0, initCalldata(b.segment));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(stateOf(b.acct), birthWord(b.c), "SEL_INIT: born state");
        _assertBirthLogs(logs, b);
    }

    function _validateBirth(BBirth memory b, uint8 i0, uint8 i1) private {
        address acct = createClone(b.c);
        uint40 vu = _vu();
        bytes memory sig = bytes.concat(_uoSig(b, i0, i1, vu, D_UOH), b.segment);
        VRun memory r = _validate(acct, ENTRYPOINT, 0, _userOp(acct, _exec(b.c, 0), sig), D_UOH, 0);
        assertEq(r.vd, _vd(vu), "validateUserOp: validationData");
        assertEq(stateOf(acct), birthWord(b.c), "validateUserOp: born state");
        _assertBirthLogs(r.logs, b);
    }

    /// @dev A birth with m = 0 from explicit keys, each proof signed with the key's private key on its birth message
    /// (the wrapped birth digest for kinds 1 to 3, the readable GlauxBirth struct for kind 4). The revealed key
    /// material may belong to another private key: the proof then fails at the account.
    function _birthOf(uint8 n, BKey[4] memory keys) private pure returns (BBirth memory b) {
        b.n = n;
        b.keys = keys;
        b.h = birthOpening(n, keys);
        b.c = commitmentOf(b.h);
        b.acct = cloneAddress(b.c);
        for (uint256 j = 0; j < n; j++) {
            b.proofs[j] = curveProof(keys[j], signBirth(keys[j], b.c, uint8(j), b.h.slotHashes[j]));
        }
        b.segment = rebuildSegment(b);
    }

    /// @dev A birth through GlauxEntry (m = 0) whose slot `slot` holds `key`; every other slot j holds a fresh key of
    /// kind 1, 4, 2 or 3 for j = 0, 1, 2 or 3. It records no logs of its own, so a test can record one history over
    /// several births.
    function _bornHolding(uint8 n, uint8 slot, BKey memory key, uint256 seed) private returns (BBirth memory b) {
        BKey[4] memory keys;
        uint8[4] memory kinds = _k(1, 4, 2, 3);
        for (uint256 j = 0; j < n; j++) {
            keys[j] = j == slot ? key : makeKey(kinds[j], uint256(keccak256(abi.encode(seed, j))));
        }
        b = _birthOf(n, keys);
        callOkValue(ENTRY_ADDR, 0, entryCalldata(b.c, b.segment, ""));
        assertEq(stateOf(b.acct), birthWord(b.c), "setup: born state");
    }

    /// @dev A birth with m fingerprints at positions 0 .. m - 1, epoch 1 when m > 0. Curve slot j holds
    /// makeKey(kinds[j], keccak256(abi.encode(seed, j))) as in makeBirth, and the SLH key of position i is pks[i].
    /// Each BirthPqProof carries the binding tag of the declared verifier double over its BIRTHPQ digest
    /// wrap(account, keccak256(abi.encode(BIRTHPQ_TYPEHASH, c, uint8 i, keyId))) (spec §5.7, §5.8).
    function _pqBirth(uint8 n, uint8[4] memory kinds, uint256 seed, uint256 m)
        private
        pure
        returns (BBirth memory b, bytes32[4] memory pks)
    {
        b.n = n;
        for (uint256 j = 0; j < n; j++) {
            b.keys[j] = makeKey(kinds[j], uint256(keccak256(abi.encode(seed, j))));
        }
        b.h = birthOpening(n, b.keys);
        if (m > 0) b.h.pqEpoch = 1;
        for (uint256 i = 0; i < m; i++) {
            pks[i] = ReserveRef.slhPk(keccak256(abi.encode(D_PQ_KEY_SEED, seed)), i);
            b.h.keyIds[i] = ReserveRef.keyIdOf(pks[i]);
        }
        b.c = commitmentOf(b.h);
        b.acct = cloneAddress(b.c);
        for (uint256 j = 0; j < n; j++) {
            b.proofs[j] = curveProof(b.keys[j], signBirth(b.keys[j], b.c, uint8(j), b.h.slotHashes[j]));
        }
        bytes[] memory parts = new bytes[](1 + m);
        parts[0] = rebuildSegment(b);
        for (uint256 i = 0; i < m; i++) {
            bytes32 d = wrapFor(b.acct, keccak256(abi.encode(D_BIRTHPQ_TYPEHASH, b.c, uint8(i), b.h.keyIds[i])));
            parts[1 + i] = GlauxEncoder.pqSig(_boundLeg(uint8(i), pks[i], d));
        }
        b.segment = GlauxEncoder.concatAll(parts);
    }

    // ==================================================================================== configuration changes

    function _configApplies(BBirth memory b, PChange memory ch) private {
        uint256 st0 = stateOf(b.acct);
        PBlock memory k = buildChange(b, updateNonceOf(b.acct), ch);
        vm.recordLogs();
        callOkValue(b.acct, 0, configCalldata(k));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(stateOf(b.acct), stateAfterChange(st0, k.post.c), "SEL_CONFIG: state word");
        assertEq(pqRootOf(b.acct), rootOf(k.post.h), "SEL_CONFIG: PQ root");
        _assertBlockLogs(logs, b.acct, k, ch);
    }

    /// @dev REPLACE of slot 1 signed by slots 0 and 2, then ADD signed by slots 0 and 1, new keys of kinds 2 and 1.
    function _replaceThenAdd(uint256 seed) private pure returns (PChange[] memory chs) {
        chs = new PChange[](2);
        chs[0] = replaceOf(1, 0, 2, makeKey(2, seed), keccak256(abi.encode("glaux.test.discover.bundle", seed, 0)));
        chs[1] = addOf(0, 1, makeKey(1, seed + 1), keccak256(abi.encode("glaux.test.discover.bundle", seed, 1)));
    }

    /// @dev SEL_UPDATE_SPEND || k || the blocks of `chs`, chained from the current update nonce || a spend by slots
    /// i0 < i1 of the model after the last block, for the current native nonce and the calls `cs`.
    function _bundle(BBirth memory b, PChange[] memory chs, uint8 i0, uint8 i1, ECall[] memory cs)
        private
        view
        returns (DBundle memory u)
    {
        u.ks = new PBlock[](chs.length);
        BBirth memory cur = b;
        uint16 un = updateNonceOf(b.acct);
        // One part per block, joined once: concatenating block by block would copy the batch k times.
        bytes[] memory parts = new bytes[](chs.length + 3);
        parts[0] = abi.encodePacked(SEL_UPDATE_SPEND, uint8(chs.length));
        for (uint256 i = 0; i < chs.length; i++) {
            u.ks[i] = buildChange(cur, un + uint16(i), chs[i]);
            parts[1 + i] = u.ks[i].blockBytes;
            cur = u.ks[i].post;
        }
        u.last = cur;
        uint40 vu = _vu();
        VoteOp memory sv = spendVote(b.acct, block.chainid, nonceOf(b.acct), vu, GlauxRef.callsHash(cs));
        u.base = sv.digest;
        parts[chs.length + 1] = votedPrefix(cur, i0, i1, vu, sv);
        parts[chs.length + 2] = GlauxEncoder.calls(cs);
        u.data = GlauxEncoder.concatAll(parts);
    }

    /// @dev D_MAX_BATCH blocks in rounds of three on an n = 3 account: ADD signed by slots 0 and 1, REPLACE of slot
    /// round % 4 signed by two other slots, REMOVE of slot 3 signed by slots 0 and 2. Each new key is fresh, of kind
    /// 3 or 4, and no voter is the slot its block changes.
    function _maxBatchChanges(uint256 seed) private pure returns (PChange[] memory chs) {
        chs = new PChange[](D_MAX_BATCH);
        for (uint256 i = 0; i < D_MAX_BATCH; i++) {
            bytes32 salt = keccak256(abi.encode("glaux.test.discover.max", seed, i));
            BKey memory fresh = makeKey(uint8(3 + i % 2), seed + i);
            if (i % 3 == 0) {
                chs[i] = addOf(0, 1, fresh, salt);
            } else if (i % 3 == 1) {
                uint8 j = uint8((i / 3) % 4);
                chs[i] = j < 2 ? replaceOf(j, 2, 3, fresh, salt) : replaceOf(j, 0, 1, fresh, salt);
            } else {
                chs[i] = removeOf(0, 2, salt);
            }
        }
    }

    /// @dev The bundle applies: k update nonces and one native nonce more, the payment made, and the logs of
    /// `_assertBundleLogs`.
    function _bundleApplies(BBirth memory b, PChange[] memory chs, uint8 i0, uint8 i1) private {
        vm.deal(b.acct, P_FUNDS);
        uint256 st0 = stateOf(b.acct);
        uint256 paid = RECIPIENT.balance;
        DBundle memory u = _bundle(b, chs, i0, i1, calls1(payCall(1)));
        vm.recordLogs();
        callOkValue(b.acct, 0, u.data);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 expected = withCommitment(st0 + (chs.length << 40), u.last.c) + 1;
        assertEq(stateOf(b.acct), expected, "SEL_UPDATE_SPEND: state word");
        assertEq(RECIPIENT.balance, paid + 1, "SEL_UPDATE_SPEND: payment of the spend");
        _assertBundleLogs(logs, b.acct, u, chs);
    }

    /// @dev The bundle reverts in its trailing call. Every block of `u` is a REPLACE or an ADD, so the frame of the
    /// call into the account emitted one Discover per block before the spend; none of them is committed.
    function _bundleRolledBack(BBirth memory b, DBundle memory u) private {
        uint256[4] memory before = snapshotSlots(b.acct);
        vm.recordLogs();
        startDiff();
        (bool ok, bytes memory ret) = callRaw(b.acct, 0, u.data);
        Vm.AccountAccess[] memory d = stopDiff();
        Vm.Log[] memory recorded = vm.getRecordedLogs();
        assertFalse(ok, "SEL_UPDATE_SPEND: accepted with a reverting call");
        assertEq(ret, bytes(""), "SEL_UPDATE_SPEND: revert data of the trailing call");
        assertSlotsUnchanged(b.acct, before);
        assertEq(_discoverCount(recorded), u.ks.length, "the blocks did not emit Discover inside the reverted frame");
        assertEq(_discoverCount(_committedLogs(recorded, d, b.acct)), 0, "a Discover of a reverted bundle is committed");
    }

    // ============================================================================================ PQ fixtures

    /// @dev An opaque 32-byte SLH-DSA public key. Its fingerprint is keccak256 of its 32 bytes.
    function _pqKey(uint256 keyNo) private pure returns (bytes32) {
        return keccak256(abi.encode("glaux.test.discover.slh", keyNo));
    }

    /// @dev The PQ vector of the PQ tests: epoch 1, the fingerprints of keys 0 and 1 at positions 0 and 1.
    function _pqVector() private pure returns (EPqOpening memory v) {
        v.pqEpoch = 1;
        v.keyIds[0] = keccak256(abi.encodePacked(_pqKey(0)));
        v.keyIds[1] = keccak256(abi.encodePacked(_pqKey(1)));
    }

    /// @dev A PqSig of key `keyNo` at position `index`, with a zero signature of the full length.
    function _pqLeg(uint8 index, uint256 keyNo) private pure returns (EPqSig memory) {
        return EPqSig(index, _pqKey(keyNo), new bytes(GlauxEncoder.SLH_SIG_BYTES));
    }

    /// @dev Declared test double: every verifyPure call to the SLH-DSA verifier returns 1.
    function _acceptEverySlhProof() private {
        vm.mockCall(SLH_VERIFIER_ADDR, abi.encodePacked(D_VERIFY_PURE), abi.encode(uint256(1)));
    }

    /// @dev Writes the PQ root and, with `modePq`, sets MODE_PQ in the state word.
    function _forgePq(address acct, bytes32 root, bool modePq) private {
        vm.store(acct, bytes32(PQ_ROOT_SLOT), root);
        if (modePq) vm.store(acct, bytes32(STATE_SLOT), bytes32(stateOf(acct) | MODE_PQ));
    }

    /// @dev A PqSig of `pk` at position `index` carrying the binding tag of the declared verifier double over `d`.
    function _boundLeg(uint8 index, bytes32 pk, bytes32 d) private pure returns (EPqSig memory) {
        return EPqSig(index, pk, ReserveRef.bindingTag(pk, d));
    }

    /// @dev SEL_MIGRA of `b` (m >= 2 at positions 0 and 1) with no certificate and the module pair (module, its code
    /// hash, initPolicyHash = 0): PqPair of positions 0 and 1 bound to wrap(account, keccak256(abi.encode(
    /// MIGRA_TYPEHASH, pqRoot, module, moduleCodeHash, initPolicyHash))) (spec §5.7, §7.8).
    function _migraTo(BBirth memory b, bytes32[4] memory pks, address module) private view returns (bytes memory) {
        bytes32 codeHash = module.codehash;
        bytes32 d = wrapFor(
            b.acct, keccak256(abi.encode(D_MIGRA_TYPEHASH, rootOf(b.h), module, codeHash, bytes32(0)))
        );
        return GlauxEncoder.opMigra(
            new ECert[](0),
            EPqOpening(b.h.pqEpoch, b.h.keyIds),
            module,
            codeHash,
            _boundLeg(0, pks[0], d),
            _boundLeg(1, pks[1], d)
        );
    }

    /// @dev A clone born with m = 2 and without `target`, migrated by a real SEL_MIGRA to DiscoveryModuleStub. The
    /// module then runs twice in the clone's frame through the unknown-selector branch, without touching the state
    /// word:
    /// - Discover(target) alone;
    /// - a forged Configured of a forged opening (target in slot 0, the other two slot hashes, the real PQ vector, a
    ///   new salt), then Discover(target).
    /// ANCHORED stays set and the forged opening carries the real root, but the state word still commits to the birth
    /// opening: the core refuses a module frame that rewrites commitmentHigh in PQ mode (see
    /// `_assertModuleCommitmentRewriteRefused`), so the forged opening fails checkCommitment.
    function _migratedSpoof(bytes32 target, uint256 seed) private returns (address) {
        (BBirth memory b, bytes32[4] memory pks) = _pqBirth(3, _k(3, 1, 4, 0), seed, 2);
        callOkValue(ENTRY_ADDR, 0, entryCalldata(b.c, b.segment, ""));
        callOkValue(b.acct, 0, _migraTo(b, pks, address(new DiscoveryModuleStub())));
        uint256 st = stateOf(b.acct);
        assertEq(st & (ANCHORED | MODE_PQ), ANCHORED | MODE_PQ, "setup: MIGRA set MODE_PQ");
        callOkValue(b.acct, 0, abi.encode(target));

        EHashOpening memory f;
        f.n = 3;
        f.slotHashes[0] = target;
        f.slotHashes[1] = b.h.slotHashes[1];
        f.slotHashes[2] = b.h.slotHashes[2];
        f.pqEpoch = b.h.pqEpoch;
        for (uint256 i = 0; i < 4; i++) {
            f.keyIds[i] = b.h.keyIds[i];
        }
        f.salt = keccak256("glaux.test.discover.forged-salt");
        bytes32 c = commitmentOf(f);
        callOkValue(b.acct, 0, abi.encode(target, c, f.n, f.slotHashes, f.pqEpoch, f.keyIds, f.salt, false));
        assertEq(stateOf(b.acct), st, "setup: the module frame kept the state word");
        assertTrue((st ^ uint256(c)) >> 64 != 0, "setup: the forged opening differs from the committed one");
        assertEq(rootOf(f), pqRootOf(b.acct), "setup: the forged opening carries the real root");
        return b.acct;
    }

    /// @dev On the migrated account `acct`, a module frame that rewrites commitmentHigh to an opening listing `target`
    /// reverts with exactly BadState (spec §5.10): the four slots are unchanged and none of the logs emitted inside
    /// the reverted frame is committed.
    function _assertModuleCommitmentRewriteRefused(address acct, bytes32 target) private {
        assertEq(stateOf(acct) & (ANCHORED | MODE_PQ), ANCHORED | MODE_PQ, "setup: the account is in PQ mode");
        bytes32[4] memory slotHashes;
        bytes32[4] memory keyIds;
        slotHashes[0] = target;
        bytes32 c = keccak256("glaux.test.discover.rewrite");
        assertTrue((stateOf(acct) ^ uint256(c)) >> 64 != 0, "setup: the rewrite changes commitmentHigh");
        bytes memory data = abi.encode(target, c, uint8(3), slotHashes, uint32(0), keyIds, bytes32(0), true);

        uint256[4] memory before = snapshotSlots(acct);
        vm.recordLogs();
        startDiff();
        (bool ok, bytes memory ret) = callRaw(acct, 0, data);
        Vm.AccountAccess[] memory d = stopDiff();
        Vm.Log[] memory recorded = vm.getRecordedLogs();
        assertFalse(ok, "module frame rewrote commitmentHigh in PQ mode");
        assertEq(ret, errBadState(), "module rewrite: revert data is not BadState()");
        assertSlotsUnchanged(acct, before);
        assertEq(_committedLogs(recorded, d, acct).length, 0, "module rewrite: a log of the reverted frame committed");
    }

    /// @dev The candidates of the §7.9 test, in order: genuine, replaced key, removed key, unanchored clone,
    /// post-MIGRA module spoof, non-clone spammer, clone of another implementation. Each emits Discover(target).
    function _section79Candidates(BKey memory key, bytes32 target) private returns (address[7] memory c) {
        c[0] = _bornHolding(3, 0, key, 0xd5f1).acct;

        BBirth memory b = _bornHolding(3, 1, key, 0xd5f2);
        PChange memory ch = replaceOf(1, 0, 2, makeKey(4, 0xd5f3), keccak256("glaux.test.discover.s79.replace"));
        callOkValue(b.acct, 0, configCalldata(buildChange(b, 0, ch)));
        c[1] = b.acct;

        b = _bornHolding(4, 3, key, 0xd5f4);
        ch = removeOf(0, 1, keccak256("glaux.test.discover.s79.remove"));
        callOkValue(b.acct, 0, configCalldata(buildChange(b, 0, ch)));
        c[2] = b.acct;

        // Declared state harness: the clone, its code and its logs stay; only ANCHORED leaves the state word.
        b = _bornHolding(3, 2, key, 0xd5f5);
        vm.store(b.acct, bytes32(STATE_SLOT), bytes32(stateOf(b.acct) & ~ANCHORED));
        c[3] = b.acct;

        c[4] = _migratedSpoof(target, 0xd5f6);

        DiscoverySpammer spammer = new DiscoverySpammer();
        spammer.spam(target, 1);
        c[5] = address(spammer);
        c[6] = createCloneOf(address(new DiscoverySpamImplementation()), keccak256("glaux.test.discover.s79.fake"));
        callOkValue(c[6], 0, abi.encode(target));
    }

    // =================================================================================================== calls

    /// @dev Calls `acct` with `data`; the call must succeed. Returns the logs recorded during the call.
    function _recordOk(address acct, bytes memory data) private returns (Vm.Log[] memory) {
        vm.recordLogs();
        callOkValue(acct, 0, data);
        return vm.getRecordedLogs();
    }

    /// @dev `data` sent by `sender` with `value` succeeds and no emitter logs a Discover; with `silent`, the account
    /// logs nothing at all. Returns the returndata.
    function _assertQuiet(
        address sender,
        address acct,
        uint256 value,
        bytes memory data,
        bool silent,
        string memory label
    ) private returns (bytes memory ret) {
        vm.recordLogs();
        if (sender != address(this)) {
            if (value != 0) vm.deal(sender, sender.balance + value);
            vm.prank(sender);
        }
        bool ok;
        (ok, ret) = acct.call{value: value}(data);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        if (!ok) assertEq(ret, bytes(""), string.concat(label, ": reverted"));
        assertTrue(ok, string.concat(label, ": reverted"));
        assertEq(_discoverCount(logs), 0, string.concat(label, ": Discover logged"));
        if (silent) assertEq(_logsOf(logs, acct).length, 0, string.concat(label, ": account log"));
    }

    /// @dev decodeValidation under CALL on the rotated model: mode 1 (userOp of the current configuration and
    /// updateNonce) and mode 2 (ERC-1271 message), with the words of spec §7.2.
    function _quietDecode(BBirth memory post) private {
        uint40 vu = _vu();
        bytes32 hash = keccak256("glaux.test.discover.closed.message");
        bytes memory userOp = _decodeData(1, _exec(post.c, 1), pUoSig(post, 0, 1, vu, D_UOH), D_UOH);
        bytes memory ret = _assertQuiet(address(this), post.acct, 0, userOp, true, "decodeValidation mode 1");
        assertEq(ret, abi.encode(_vd(vu), uint256(0), uint256(0)), "decodeValidation mode 1: words");
        bytes memory message = _decodeData(2, "", pMsgSig(post, 0, 1, vu, hash), hash);
        ret = _assertQuiet(address(this), post.acct, 0, message, true, "decodeValidation mode 2");
        assertEq(ret, abi.encode(uint256(1), uint256(0), uint256(0)), "decodeValidation mode 2: words");
    }

    /// @dev Plain reception with value, an unknown selector with value (refused with NoModule outside PQ mode, before
    /// any emission), then the ERC-721, ERC-1155 (single and batch) and ERC-777 hooks.
    function _quietHooksAndReception(address acct) private {
        address me = address(this);
        _assertQuiet(me, acct, 1 ether, "", true, "reception");
        _assertRefusedWithValue(acct, 1, abi.encodePacked(D_UNKNOWN_SELECTOR, uint256(7)), errNoModule());
        uint256[] memory ids = new uint256[](1);
        uint256[] memory amounts = new uint256[](1);
        ids[0] = 7;
        amounts[0] = 1;
        bytes memory none = "";
        _assertQuiet(
            me,
            acct,
            0,
            abi.encodeCall(IGlauxAccount.onERC721Received, (RECIPIENT, RECIPIENT, 7, none)),
            true,
            "onERC721Received"
        );
        _assertQuiet(
            me,
            acct,
            0,
            abi.encodeCall(IGlauxAccount.onERC1155Received, (RECIPIENT, RECIPIENT, 7, 1, none)),
            true,
            "onERC1155Received"
        );
        _assertQuiet(
            me,
            acct,
            0,
            abi.encodeCall(IGlauxAccount.onERC1155BatchReceived, (RECIPIENT, RECIPIENT, ids, amounts, none)),
            true,
            "onERC1155BatchReceived"
        );
        _assertQuiet(
            me,
            acct,
            0,
            abi.encodeCall(IGlauxAccount.tokensReceived, (RECIPIENT, RECIPIENT, acct, 1, none, none)),
            true,
            "tokensReceived"
        );
    }

    /// @dev The five views of spec §5.10 under CALL.
    function _quietViews(address acct) private {
        address me = address(this);
        _assertQuiet(me, acct, 0, abi.encodeCall(IGlauxAccount.state, ()), true, "state()");
        _assertQuiet(me, acct, 0, abi.encodeCall(IGlauxAccount.pqRoot, ()), true, "pqRoot()");
        _assertQuiet(me, acct, 0, abi.encodeCall(IGlauxAccount.module, ()), true, "module()");
        _assertQuiet(me, acct, 0, abi.encodeCall(IGlauxAccount.initHash, ()), true, "initHash()");
        _assertQuiet(
            me, acct, 0, abi.encodeCall(IGlauxAccount.supportsInterface, (D_ERC165_ID)), true, "supportsInterface"
        );
    }

    /// @dev The call reverts with exactly `err`, before any emission: nothing recorded from `acct`, no Discover from
    /// any emitter, and the four slots of `acct` unchanged.
    function _rejected(address target, bytes memory data, bytes memory err, address acct) private {
        uint256[4] memory before = snapshotSlots(acct);
        vm.recordLogs();
        (bool ok, bytes memory ret) = callRaw(target, 0, data);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertFalse(ok, "call accepted, a revert was expected");
        assertEq(ret, err, "revert data");
        _assertNoDiscover(logs);
        assertNoLogsFrom(logs, acct);
        assertSlotsUnchanged(acct, before);
    }

    /// @dev `data` sent by this contract with `value` reverts with exactly `err` before any emission: no Discover from
    /// any emitter, nothing recorded from `acct`, the four slots unchanged and the value not credited.
    function _assertRefusedWithValue(address acct, uint256 value, bytes memory data, bytes memory err) private {
        uint256[4] memory before = snapshotSlots(acct);
        uint256 acctBefore = acct.balance;
        uint256 selfBefore = address(this).balance;
        vm.recordLogs();
        (bool ok, bytes memory ret) = callRaw(acct, value, data);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertFalse(ok, "call with value accepted, a revert was expected");
        assertEq(ret, err, "revert data of the call with value");
        _assertNoDiscover(logs);
        assertNoLogsFrom(logs, acct);
        assertSlotsUnchanged(acct, before);
        assertEq(acct.balance, acctBefore, "value credited by a reverted call");
        assertEq(address(this).balance, selfBefore, "caller balance changed by a reverted call");
    }

    /// @dev The logs that a receipt holds for a recording window with exactly one CALL from this contract into `acct`
    /// and no other call from this contract: all of them when that frame succeeded, none when it reverted. The
    /// recorder lists the logs of reverted frames too, so they are dropped here.
    function _committedLogs(Vm.Log[] memory recorded, Vm.AccountAccess[] memory d, address acct)
        private
        view
        returns (Vm.Log[] memory)
    {
        uint256 calls;
        bool reverted;
        for (uint256 i = 0; i < d.length; i++) {
            if (d[i].kind != VmSafe.AccountAccessKind.Call || d[i].accessor != address(this)) continue;
            if (d[i].account == address(vm)) continue;
            assertEq(d[i].account, acct, "window: a call from the test to another account");
            calls++;
            reverted = d[i].reverted;
        }
        assertEq(calls, 1, "window: exactly one call into the account");
        return reverted ? new Vm.Log[](0) : recorded;
    }

    // ============================================================================================ log checks

    /// @dev The logs of a birth: from the account exactly 1 + n, Configured with the opening, immediately followed by
    /// Discover(slotHashes[j]) for j = 0 .. n - 1. No other Discover from any emitter, and the client filter finds the
    /// account, and only it, for each slot hash.
    function _assertBirthLogs(Vm.Log[] memory logs, BBirth memory b) private view {
        uint256 n = b.n;
        assertEq(_logsOf(logs, b.acct).length, 1 + n, "birth: account logs, Configured then n Discover");
        uint256 at = _indexOf(logs, b.acct, W_CONFIGURED_TOPIC);
        assertLt(at + n, logs.length, "birth: Discover logs missing after Configured");
        _assertConfiguredLog(logs[at], b);
        for (uint256 j = 0; j < n; j++) {
            _assertDiscoverLog(logs[at + 1 + j], b.acct, b.h.slotHashes[j]);
        }
        assertEq(_discoverCount(logs), n, "birth: Discover logs of any emitter");
        for (uint256 j = 0; j < n; j++) {
            address[] memory found = _glauxDiscoverers(logs, b.h.slotHashes[j]);
            assertEq(found.length, 1, "birth: the slot hash resolves to one account");
            assertEq(found[0], b.acct, "birth: the slot hash resolves to the account");
        }
    }

    /// @dev The logs of one SEL_CONFIG block. REPLACE and ADD: KeyChanged immediately followed by Discover(subject),
    /// subject = the slot hash of the new key, which resolves to the account. REMOVE: KeyChanged only. INIT_RESERVE:
    /// PqChanged then KeyChanged. No other log from the account and no other Discover.
    function _assertBlockLogs(Vm.Log[] memory logs, address acct, PBlock memory k, PChange memory ch) private view {
        Vm.Log[] memory own = _logsOf(logs, acct);
        if (_emitsDiscover(ch.op)) {
            assertEq(own.length, 2, "REPLACE/ADD: account logs, KeyChanged then Discover");
            assertEq(k.subject, slotHashOf(ch.cand), "setup: the subject is the slot hash of the new key");
            uint256 at = _indexOf(logs, acct, P_KEY_CHANGED_TOPIC);
            _assertKeyChangedLog(logs[at], k, ch);
            assertLt(at + 1, logs.length, "REPLACE/ADD: Discover missing after KeyChanged");
            _assertDiscoverLog(logs[at + 1], acct, k.subject);
            assertEq(_discoverCount(logs), 1, "REPLACE/ADD: Discover logs of any emitter");
            address[] memory found = _glauxDiscoverers(logs, k.subject);
            assertEq(found.length, 1, "REPLACE/ADD: the new slot hash resolves to one account");
            assertEq(found[0], acct, "REPLACE/ADD: the new slot hash resolves to the account");
        } else if (ch.op == P_REMOVE) {
            assertEq(own.length, 1, "REMOVE: account logs, KeyChanged only");
            _assertKeyChangedLog(own[0], k, ch);
            _assertNoDiscover(logs);
        } else {
            assertEq(own.length, 2, "INIT_RESERVE: account logs, PqChanged then KeyChanged");
            assertEq(own[0].topics[0], P_PQ_CHANGED_TOPIC, "INIT_RESERVE: PqChanged first");
            assertEq(own[0].data, abi.encode(k.post.h.pqEpoch, k.post.h.keyIds), "INIT_RESERVE: PqChanged data");
            _assertKeyChangedLog(own[1], k, ch);
            _assertNoDiscover(logs);
        }
    }

    /// @dev The account logs of a bundle: per block KeyChanged, followed by Discover(subject) for REPLACE and ADD,
    /// then Executed with the spend digest. The Discover count over every emitter equals the REPLACE and ADD blocks.
    function _assertBundleLogs(Vm.Log[] memory logs, address acct, DBundle memory u, PChange[] memory chs)
        private
        pure
    {
        Vm.Log[] memory own = _logsOf(logs, acct);
        uint256 p;
        uint256 discovers;
        for (uint256 i = 0; i < chs.length; i++) {
            assertLt(p, own.length, "SEL_UPDATE_SPEND: KeyChanged missing");
            _assertKeyChangedLog(own[p++], u.ks[i], chs[i]);
            if (_emitsDiscover(chs[i].op)) {
                assertLt(p, own.length, "SEL_UPDATE_SPEND: Discover missing after KeyChanged");
                _assertDiscoverLog(own[p++], acct, u.ks[i].subject);
                discovers++;
            }
        }
        assertEq(own.length, p + 1, "SEL_UPDATE_SPEND: account logs, the block events then Executed");
        assertEq(own[p].topics.length, 1, "Executed: one topic");
        assertEq(own[p].topics[0], u.base, "Executed: the spend digest");
        assertEq(own[p].data.length, 0, "Executed: no data");
        assertEq(_discoverCount(logs), discovers, "SEL_UPDATE_SPEND: Discover logs of any emitter");
    }

    /// @dev Exactly one log from the account, with topic 0 `topic0`, one topic and data `data`; no Discover anywhere.
    function _assertOnlyAccountLog(
        Vm.Log[] memory logs,
        address acct,
        bytes32 topic0,
        bytes memory data,
        string memory label
    ) private pure {
        Vm.Log[] memory own = _logsOf(logs, acct);
        assertEq(own.length, 1, string.concat(label, ": exactly one account log"));
        assertEq(own[0].topics.length, 1, string.concat(label, ": one topic"));
        assertEq(own[0].topics[0], topic0, string.concat(label, ": topic 0"));
        assertEq(own[0].data, data, string.concat(label, ": data"));
        _assertNoDiscover(logs);
    }

    function _assertConfiguredLog(Vm.Log memory l, BBirth memory b) private pure {
        assertEq(l.emitter, b.acct, "Configured: emitter");
        assertEq(l.topics.length, 1, "Configured: no indexed field");
        assertEq(l.topics[0], W_CONFIGURED_TOPIC, "Configured: signature");
        assertEq(l.data, abi.encode(b.n, b.h.slotHashes, b.h.pqEpoch, b.h.keyIds, b.h.salt), "Configured: data");
    }

    function _assertKeyChangedLog(Vm.Log memory l, PBlock memory k, PChange memory ch) private pure {
        assertEq(l.topics.length, 1, "KeyChanged: no indexed field");
        assertEq(l.topics[0], P_KEY_CHANGED_TOPIC, "KeyChanged: signature");
        assertEq(l.data, abi.encode(k.signedUpdateNonce, ch.op, ch.j, k.subject, ch.newSalt), "KeyChanged: data");
    }

    /// @dev Discover(slotHash) from `acct`: LOG2, topic 0 the signature hash, topic 1 the slot hash, empty data.
    function _assertDiscoverLog(Vm.Log memory l, address acct, bytes32 slotHash) private pure {
        assertEq(l.emitter, acct, "Discover: emitter");
        assertEq(l.topics.length, 2, "Discover: LOG2");
        assertEq(l.topics[0], D_DISCOVER_TOPIC, "Discover: signature");
        assertEq(l.topics[1], slotHash, "Discover: slot hash");
        assertEq(l.data.length, 0, "Discover: data");
    }

    function _assertNoDiscover(Vm.Log[] memory logs) private pure {
        assertEq(_discoverCount(logs), 0, "Discover log recorded");
    }

    /// @dev The filters of `test_S5_hostileSpam_cloneRuntimeFilter_findsOnlyTheGlauxClone`. Per slot hash j the
    /// spammer emitted 2 logs (3 for j = 0), the fake clone 1 and the account 1.
    function _assertSpamFiltered(Vm.Log[] memory logs, BBirth memory b, address spammer, address fake) private view {
        bytes32 runtime = keccak256(cloneRuntime(IMPL_ADDR));
        assertEq(keccak256(b.acct.code), runtime, "the account runs the Glaux clone runtime");
        assertTrue(keccak256(spammer.code) != runtime, "the spammer runs the Glaux clone runtime");
        assertEq(fake.code.length, b.acct.code.length, "setup: the fake clone has the clone layout");
        assertTrue(keccak256(fake.code) != runtime, "the fake clone runs the Glaux clone runtime");
        for (uint256 j = 0; j < b.n; j++) {
            address[] memory raw = _rawDiscoverers(logs, b.h.slotHashes[j]);
            assertEq(raw.length, j == 0 ? uint256(5) : uint256(4), "unfiltered: every emitter claims the slot hash");
            address[] memory found = _glauxDiscoverers(logs, b.h.slotHashes[j]);
            assertEq(found.length, 1, "filtered: one Glaux account");
            assertEq(found[0], b.acct, "filtered: the genuine account");
        }
    }

    // ========================================================================================= log filters

    function _emitsDiscover(uint8 op) private pure returns (bool) {
        return op == P_REPLACE || op == P_ADD;
    }

    /// @dev Logs from any emitter whose topic 0 is the Discover signature.
    function _discoverCount(Vm.Log[] memory logs) private pure returns (uint256 n) {
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics.length != 0 && logs[i].topics[0] == D_DISCOVER_TOPIC) n++;
        }
    }

    /// @dev The logs emitted by `emitter`, in order.
    function _logsOf(Vm.Log[] memory logs, address emitter) private pure returns (Vm.Log[] memory out) {
        uint256 k;
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter == emitter) k++;
        }
        out = new Vm.Log[](k);
        k = 0;
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter == emitter) out[k++] = logs[i];
        }
    }

    /// @dev The index of the first log from `emitter` with topic 0 `topic0`; fails when there is none.
    function _indexOf(Vm.Log[] memory logs, address emitter, bytes32 topic0) private pure returns (uint256) {
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter == emitter && logs[i].topics.length != 0 && logs[i].topics[0] == topic0) return i;
        }
        revert("log missing");
    }

    /// @dev The log claims `slotHash`: topic 0 is the Discover signature and topic 1 is the slot hash.
    function _claims(Vm.Log memory l, bytes32 slotHash) private pure returns (bool) {
        return l.topics.length >= 2 && l.topics[0] == D_DISCOVER_TOPIC && l.topics[1] == slotHash;
    }

    /// @dev The unfiltered client query: the emitter of every log that claims `slotHash`, in order, repeats included.
    function _rawDiscoverers(Vm.Log[] memory logs, bytes32 slotHash) private pure returns (address[] memory out) {
        uint256 k;
        for (uint256 i = 0; i < logs.length; i++) {
            if (_claims(logs[i], slotHash)) k++;
        }
        out = new address[](k);
        k = 0;
        for (uint256 i = 0; i < logs.length; i++) {
            if (_claims(logs[i], slotHash)) out[k++] = logs[i].emitter;
        }
    }

    /// @dev The client discovery filter: a log that claims `slotHash` as a LOG2 with empty data, from an emitter whose
    /// runtime is the 52-byte EIP-1167 clone runtime of the Glaux implementation (`cloneRuntime(IMPL_ADDR)`, the
    /// clone creation code without its 10-byte constructor), compared as keccak256(emitter.code).
    function _glauxDiscoverers(Vm.Log[] memory logs, bytes32 slotHash) private view returns (address[] memory out) {
        bytes32 runtime = keccak256(cloneRuntime(IMPL_ADDR));
        uint256 k;
        for (uint256 i = 0; i < logs.length; i++) {
            if (_isGlauxDiscover(logs[i], slotHash, runtime)) k++;
        }
        out = new address[](k);
        k = 0;
        for (uint256 i = 0; i < logs.length; i++) {
            if (_isGlauxDiscover(logs[i], slotHash, runtime)) out[k++] = logs[i].emitter;
        }
    }

    function _isGlauxDiscover(Vm.Log memory l, bytes32 slotHash, bytes32 runtime) private view returns (bool) {
        return
            l.topics.length == 2 && l.data.length == 0 && _claims(l, slotHash) && keccak256(l.emitter.code) == runtime;
    }

    // ============================================================================== §7.9 client verification

    /// @dev The rule of spec §7.9 at the current block B for candidate `acct` and `slotHash`, step by step:
    /// 1. the code is exactly the 52 B clone runtime of IMPL_ADDR;
    /// 2. STATE_SLOT has ANCHORED set and MODE_PQ clear;
    /// 3. the configuration reconstructed from the candidate's own logs passes checkCommitment on the state word (the
    ///    high 192 bits with ROTATED, the CREATE2 relation without) and its root equals pqRoot() (`opens`), and the
    ///    slot hash sits in one of its n seats (`seated`).
    function _section79(Vm.Log[] memory logs, address acct, bytes32 slotHash) private view returns (DVerdict memory v) {
        v.runtime = keccak256(acct.code) == keccak256(cloneRuntime(IMPL_ADDR));
        uint256 st = stateOf(acct);
        v.anchored = st & ANCHORED != 0;
        v.modePqClear = st & MODE_PQ == 0;
        (bool found, EHashOpening memory h) = _reconstruct(logs, acct);
        if (!found) return v;
        bytes32 c = commitmentOf(h);
        bool commits = st & ROTATED != 0 ? (uint256(c) ^ st) >> 64 == 0 : cloneAddress(c) == acct;
        v.opens = commits && rootOf(h) == pqRootOf(acct);
        for (uint256 j = 0; j < h.n && j < 4; j++) {
            if (h.slotHashes[j] == slotHash) v.seated = true;
        }
    }

    function _passesSection79(Vm.Log[] memory logs, address acct, bytes32 slotHash) private view returns (bool) {
        DVerdict memory v = _section79(logs, acct, slotHash);
        return v.runtime && v.anchored && v.modePqClear && v.opens && v.seated;
    }

    /// @dev The client query of spec §7.9: every distinct emitter of a LOG2 with empty data that claims `slotHash`,
    /// in order of first claim, kept only when it passes `_passesSection79`.
    function _verifiedSection79Discoverers(Vm.Log[] memory logs, bytes32 slotHash)
        private
        view
        returns (address[] memory out)
    {
        address[] memory candidates = new address[](logs.length);
        uint256 count;
        for (uint256 i = 0; i < logs.length; i++) {
            Vm.Log memory l = logs[i];
            if (l.topics.length != 2 || l.data.length != 0 || !_claims(l, slotHash)) continue;
            bool listed;
            for (uint256 q = 0; q < count; q++) {
                if (candidates[q] == l.emitter) listed = true;
            }
            if (!listed) candidates[count++] = l.emitter;
        }
        out = new address[](count);
        uint256 k;
        for (uint256 i = 0; i < count; i++) {
            if (_passesSection79(logs, candidates[i], slotHash)) out[k++] = candidates[i];
        }
        assembly ("memory-safe") {
            mstore(out, k)
        }
    }

    /// @dev The configuration of `acct` from its own logs, in chain order. The last Configured is a snapshot. Each
    /// later KeyChanged installs its subject (REPLACE at its index, ADD at slot 3) or clears slot 3 (REMOVE), and sets
    /// the salt. Each later PqChanged sets the vector. `found` is false when the candidate logged no Configured.
    function _reconstruct(Vm.Log[] memory logs, address acct) private pure returns (bool found, EHashOpening memory h) {
        for (uint256 i = 0; i < logs.length; i++) {
            Vm.Log memory l = logs[i];
            if (l.emitter != acct || l.topics.length != 1) continue;
            if (l.topics[0] == W_CONFIGURED_TOPIC) {
                (h.n, h.slotHashes, h.pqEpoch, h.keyIds, h.salt) =
                    abi.decode(l.data, (uint8, bytes32[4], uint32, bytes32[4], bytes32));
                found = true;
            } else if (found && l.topics[0] == P_KEY_CHANGED_TOPIC) {
                (, uint8 op, uint8 index, bytes32 subject, bytes32 newSalt) =
                    abi.decode(l.data, (uint16, uint8, uint8, bytes32, bytes32));
                if (op == P_REPLACE) {
                    h.slotHashes[index] = subject;
                } else if (op == P_ADD) {
                    h.n = 4;
                    h.slotHashes[3] = subject;
                } else if (op == P_REMOVE) {
                    h.n = 3;
                    h.slotHashes[3] = 0;
                }
                h.salt = newSalt;
            } else if (found && l.topics[0] == P_PQ_CHANGED_TOPIC) {
                (h.pqEpoch, h.keyIds) = abi.decode(l.data, (uint32, bytes32[4]));
            }
        }
    }

    /// @dev Every step of `_section79` for `acct` equals `want`, and the candidate passes exactly when every step does.
    function _assertVerdict(
        Vm.Log[] memory logs,
        address acct,
        bytes32 slotHash,
        DVerdict memory want,
        string memory label
    ) private view {
        DVerdict memory got = _section79(logs, acct, slotHash);
        assertEq(got.runtime, want.runtime, string.concat(label, ": step 1, clone runtime"));
        assertEq(got.anchored, want.anchored, string.concat(label, ": step 2, ANCHORED"));
        assertEq(got.modePqClear, want.modePqClear, string.concat(label, ": step 2, MODE_PQ clear"));
        assertEq(got.opens, want.opens, string.concat(label, ": step 3, commitment and root"));
        assertEq(got.seated, want.seated, string.concat(label, ": step 3, active seat"));
        bool all = want.runtime && want.anchored && want.modePqClear && want.opens && want.seated;
        assertEq(_passesSection79(logs, acct, slotHash), all, string.concat(label, ": verdict"));
    }
}
