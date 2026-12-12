// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {GlauxChecks} from "../../src/GlauxChecks.sol";
import {GlauxEntry} from "../../src/GlauxEntry.sol";
import {
    ANCHORED,
    BadAuth,
    BadConfig,
    BadEncoding,
    BadState,
    KIND_P256_RAW,
    KIND_SECP256K1_RAW,
    MODE_PQ,
    MODULE_SLOT,
    OP_ADD,
    OP_INIT_RESERVE,
    OP_REMOVE,
    OP_SET_MODULE,
    PQ_OPENING_LEN,
    PQ_PAIR_LEN,
    PQ_PROOF_LEN,
    ROTATED,
    SEL_CONFIG,
    SEL_INIT,
    SEL_PQ_CERT,
    SEL_PQ_MODULE,
    SEL_UPGRADE,
    STATE_SLOT,
    VOTE_TYPEHASH
} from "../../src/lib/GlauxConstants.sol";
import {GlauxCodec} from "../../src/lib/GlauxCodec.sol";
import {GlauxCommit} from "../../src/lib/GlauxCommit.sol";
import {GlauxDigest} from "../../src/lib/GlauxDigest.sol";
import {GlauxState} from "../../src/lib/GlauxState.sol";
import {GlauxVerify} from "../../src/lib/GlauxVerify.sol";

contract DirectLibHarness {
    function readUint33(bytes calldata) external pure returns (uint256) {
        return GlauxCodec.readUint(4, 33, msg.data.length);
    }

    function updateTailOp(uint8 op, bytes calldata) external pure returns (uint256) {
        return GlauxCodec.updateTail(op, 68, msg.data.length).end;
    }

    function verifyForShort(uint8 kind, bytes calldata key, bytes calldata ad, address soft)
        external
        view
        returns (bool)
    {
        return GlauxVerify.verifyFor(address(this), kind, key, ad, ad[0:0], bytes32(0), bytes32(0), bytes32(0), soft);
    }
}

/// @dev Minimal configurable mock etched at CHECKS_ADDR after GlauxCold deployment to exercise
/// GlauxCold's defense-in-depth cross-check guards against a misbehaving checks reply.
contract ConfigurableChecksMock {
    mapping(bytes4 => bytes) public replies;
    mapping(bytes4 => bool) public shouldRevert;

    function setReply(bytes4 sel, bytes calldata data) external {
        replies[sel] = data;
        shouldRevert[sel] = false;
    }

    function setRevert(bytes4 sel) external {
        shouldRevert[sel] = true;
    }

    fallback() external {
        if (shouldRevert[msg.sig]) revert BadEncoding();
        bytes memory ret = replies[msg.sig];
        assembly {
            return(add(ret, 32), mload(ret))
        }
    }
}

/// @dev Account frame that answers initHash() and delegates cold entries to COLD_ADDR.
contract ColdDelegateFrame {
    address private immutable COLD;
    bytes32 private immutable CREATION_HASH;

    constructor(address cold, bytes32 creationHash) {
        COLD = cold;
        CREATION_HASH = creationHash;
    }

    fallback() external payable {
        if (msg.sig == bytes4(keccak256("initHash()"))) {
            bytes32 h = CREATION_HASH;
            assembly {
                mstore(0, h)
                return(0, 32)
            }
        }
        address target = COLD;
        assembly {
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), target, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            if iszero(ok) { revert(0, returndatasize()) }
            return(0, returndatasize())
        }
    }
}

/// @dev Answers every call with the creation hash of the clones of its own address, as the initHash() view of an
/// implementation does, so GlauxEntry accepts it as an implementation.
contract SelfInitHashImpl {
    bytes32 private immutable HASH;

    constructor() {
        HASH = GlauxCommit.initHash(address(this));
    }

    fallback() external payable {
        bytes32 h = HASH;
        assembly {
            mstore(0, h)
            return(0, 32)
        }
    }
}

/// @notice Targeted negative unit tests exercising every defensive guard branch in src/ libraries,
/// GlauxEntry, GlauxChecks, and GlauxCold's cross-check boundary against CHECKS.
contract SrcBranchCoverageTest is Test {
    address internal constant P256_SOFT_ADDR = 0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3;
    address internal constant SLH_VERIFIER_ADDR = 0x8E54Ce06A80620061bf0c54251F5F888b800CAf9;
    address internal constant CHECKS_ADDR = 0xD09dfd9DAEF8A1c6b89b54c759351913917D3a2d;
    address internal constant COLD_ADDR = 0x3b7A0Ba150d21F5081Ad382E325D26a9536882da;

    uint256 internal constant RESERVE_BODY_MAX = PQ_OPENING_LEN + 128 + 4 * PQ_PROOF_LEN;

    /// @dev PUSH1 1, PUSH0, MSTORE, PUSH1 32, PUSH0, RETURN -> always returns ABI true/1.
    bytes internal constant RETURN_ONE = hex"60015f5260205ff3";

    uint256 internal constant SK0 = 0x1111;
    uint256 internal constant SK1 = 0x2222;
    uint256 internal constant SK2 = 0x3333;

    DirectLibHarness internal lib;
    address internal coldFrame;
    bytes32 internal creationHash;

    function setUp() public {
        lib = new DirectLibHarness();
        deployCodeTo("GlauxSlhVerifier.sol:GlauxSlhVerifier", SLH_VERIFIER_ADDR);
        deployCodeTo("P256Verifier.sol:P256Verifier", P256_SOFT_ADDR);
        deployCodeTo("GlauxChecks.sol:GlauxChecks", abi.encode(P256_SOFT_ADDR, SLH_VERIFIER_ADDR), CHECKS_ADDR);
        deployCodeTo("GlauxCold.sol:GlauxCold", abi.encode(P256_SOFT_ADDR, CHECKS_ADDR), COLD_ADDR);
        creationHash = keccak256("glaux.unit.src-branch-coverage.initHash");
        coldFrame = address(new ColdDelegateFrame(COLD_ADDR, creationHash));
    }

    // --------------------------------------------------------------------------- GlauxEntry & libraries

    function test_entry_stateReadFailure_revertsBadState() public {
        // The constructor requires an implementation that reports the creation hash of its own clones.
        address fakeImpl = address(new SelfInitHashImpl());
        GlauxEntry entry = new GlauxEntry(fakeImpl);
        bytes32 c = keccak256("glaux.unit.entry.bad-state");
        address clone = GlauxCommit.create2Address(c, GlauxCommit.initHash(fakeImpl));
        // Non-empty bytecode that reverts on state() staticcall.
        vm.etch(clone, hex"fe");
        (bool ok, bytes memory ret) = address(entry).call(abi.encodePacked(c, uint16(0)));
        assertFalse(ok);
        assertEq(ret, abi.encodePacked(BadState.selector));
    }

    function test_codec_readUintLengthOver32_and_updateTailBadOp() public {
        vm.expectRevert(BadEncoding.selector);
        lib.readUint33(new bytes(64));

        // v0.6.0: op 5 (OP_SET_MODULE) is a valid tail (84-byte module triple), so the first bad op is 6.
        vm.expectRevert(BadEncoding.selector);
        lib.updateTailOp(6, new bytes(64));

        vm.expectRevert(BadEncoding.selector);
        lib.updateTailOp(0, new bytes(64));

        // Op 5 reads exactly 84 bytes from the cursor (68) when they are there, and is BadEncoding when they are not.
        // msg.data = selector(4) || op(32) || offset(32) || length(32) || 64 data bytes = 164 B.
        assertEq(lib.updateTailOp(5, new bytes(64)), 68 + 84, "op 5 tail end");
        vm.expectRevert(BadEncoding.selector);
        lib.updateTailOp(5, "");
    }

    function test_verifyFor_keyLengths_and_p256RawExtras() public view {
        // P-256 key length != 64 (GlauxVerify.sol:203).
        assertFalse(lib.verifyForShort(KIND_P256_RAW, new bytes(63), "", P256_SOFT_ADDR));
        // P-256 raw with non-empty authenticatorData (GlauxVerify.sol:211).
        assertFalse(lib.verifyForShort(KIND_P256_RAW, new bytes(64), hex"01", P256_SOFT_ADDR));
        // secp256k1 key length != 20 (GlauxVerify.sol:215).
        assertFalse(lib.verifyForShort(KIND_SECP256K1_RAW, new bytes(19), "", P256_SOFT_ADDR));
    }

    // --------------------------------------------------------------------------- GlauxChecks guards

    function test_checks_bodyBounds_nonCanonicalOffsetAndPadding() public view {
        // Canonical ABI offset for the 4th arg (bytes) is 128 (calldata offset 164 after 4+128+32).
        // Pass offset = 160 instead of 128 -> p = 196 != 164 -> empty revert at _bodyBounds.
        bytes memory badOffset = bytes.concat(
            abi.encodePacked(GlauxChecks.checkBirthProofs.selector),
            abi.encode([bytes32(0), bytes32(0), bytes32(0), bytes32(uint256(160)), bytes32(0), bytes32(0)])
        );
        (bool ok, bytes memory ret) = CHECKS_ADDR.staticcall(badOffset);
        assertFalse(ok);
        assertEq(ret.length, 0);

        // Canonical offset = 128, length = 1, non-zero trailing padding byte in the 32-byte word.
        bytes memory badPadding = bytes.concat(
            abi.encodePacked(GlauxChecks.checkBirthProofs.selector),
            abi.encode(
                [bytes32(0), bytes32(0), bytes32(0), bytes32(uint256(128)), bytes32(uint256(1)), bytes32(uint256(1))]
            )
        );
        (ok, ret) = CHECKS_ADDR.staticcall(badPadding);
        assertFalse(ok);
        assertEq(ret.length, 0);
    }

    function test_checks_birthProofs_trailingByte_revertsBadEncoding() public {
        bytes memory birthSeg = _minimalEmptyBirthSegment();
        vm.expectRevert(BadEncoding.selector);
        GlauxChecks(CHECKS_ADDR).checkBirthProofs(0, 0, 0, abi.encodePacked(birthSeg, uint8(0)));
    }

    function test_checks_pqModule_trailingByte_and_invalidModulePair() public {
        bytes32[4] memory ids = [bytes32(uint256(1)), bytes32(uint256(2)), bytes32(0), bytes32(0)];
        bytes32 root = GlauxCommit.pqRoot(1, ids);
        bytes memory opening = abi.encodePacked(uint32(1), ids[0], ids[1], ids[2], ids[3]);
        bytes memory dummyPair = _dummyPqPair(0, bytes32(uint256(10)), 1, bytes32(uint256(20)));

        // v0.6.0: the module tail is the 84-byte triple module(20) || moduleCodeHash(32) || initPolicyHash(32).
        // Trailing byte after valid-length moduleTail -> BadEncoding (GlauxChecks.sol:213).
        bytes memory withTrailing = abi.encodePacked(opening, address(0), bytes32(0), bytes32(0), dummyPair, uint8(0));
        vm.expectRevert(BadEncoding.selector);
        GlauxChecks(CHECKS_ADDR).checkPqModule(0, root, 0, withTrailing);

        // The pre-v0.6.0 52-byte tail is a short frame: the pair is read 32 bytes too early and the frame does not
        // end where the grammar ends -> BadEncoding.
        bytes memory legacy52 = abi.encodePacked(opening, address(0), bytes32(0), dummyPair);
        vm.expectRevert(BadEncoding.selector);
        GlauxChecks(CHECKS_ADDR).checkPqModule(0, root, 0, legacy52);

        // Invalid module pair (module == 0, codeHash != 0) -> BadConfig (GlauxChecks.sol:215).
        bytes memory badPair = abi.encodePacked(opening, address(0), bytes32(uint256(1)), bytes32(0), dummyPair);
        vm.expectRevert(BadConfig.selector);
        GlauxChecks(CHECKS_ADDR).checkPqModule(0, root, 0, badPair);

        // Invalid module triple (module == 0, initPolicyHash != 0) -> BadConfig.
        bytes memory badPolicy = abi.encodePacked(opening, address(0), bytes32(0), bytes32(uint256(1)), dummyPair);
        vm.expectRevert(BadConfig.selector);
        GlauxChecks(CHECKS_ADDR).checkPqModule(0, root, 0, badPolicy);
    }

    function test_checks_certificates_duplicateKeyId_underTwoKeys_badProofKey_and_trailingByte() public {
        vm.etch(SLH_VERIFIER_ADDR, RETURN_ONE);

        bytes32 pk0 = bytes32(uint256(0xA1));
        bytes32 pk1 = bytes32(uint256(0xA2));
        bytes32 id0 = GlauxCommit.keyId(pk0);
        bytes32 id1 = GlauxCommit.keyId(pk1);
        bytes32[4] memory oldIds = [id0, id1, bytes32(0), bytes32(0)];
        bytes32 root = GlauxCommit.pqRoot(1, oldIds);
        bytes memory opening = abi.encodePacked(uint32(1), oldIds[0], oldIds[1], oldIds[2], oldIds[3]);
        bytes memory pair = _dummyPqPair(0, pk0, 1, pk1);
        uint256 stPq = ANCHORED | MODE_PQ;

        // Duplicate keyId in newIds -> BadConfig (GlauxChecks.sol:448).
        bytes memory dupBody =
            bytes.concat(abi.encodePacked(uint8(1), opening), abi.encode([id0, id0, bytes32(0), bytes32(0)]), pair);
        vm.expectRevert(BadConfig.selector);
        GlauxChecks(CHECKS_ADDR).checkCertificates(stPq, root, 0, dupBody);

        // Fewer than 2 non-zero keyIds -> BadConfig (GlauxChecks.sol:451).
        bytes memory oneKeyBody = bytes.concat(
            abi.encodePacked(uint8(1), opening), abi.encode([id0, bytes32(0), bytes32(0), bytes32(0)]), pair
        );
        vm.expectRevert(BadConfig.selector);
        GlauxChecks(CHECKS_ADDR).checkCertificates(stPq, root, 0, oneKeyBody);

        // Added slot 2 with mismatched proof.pk -> BadAuth (GlauxChecks.sol:469).
        bytes32 newId2 = GlauxCommit.keyId(bytes32(uint256(0xA3)));
        bytes memory wrongProof = _dummyPqSig(2, bytes32(uint256(0xDEAD)));
        bytes memory badProofBody = bytes.concat(
            abi.encodePacked(uint8(1), opening), abi.encode([id0, id1, newId2, bytes32(0)]), pair, wrongProof
        );
        vm.expectRevert(BadAuth.selector);
        GlauxChecks(CHECKS_ADDR).checkCertificates(stPq, root, 0, badProofBody);

        // Valid 1-certificate (keep same ids -> 0 new proofs) + 1 trailing byte -> BadEncoding (GlauxChecks.sol:93).
        bytes memory trailingBody = bytes.concat(
            abi.encodePacked(uint8(1), opening), abi.encode([id0, id1, bytes32(0), bytes32(0)]), pair, hex"00"
        );
        vm.expectRevert(BadEncoding.selector);
        GlauxChecks(CHECKS_ADDR).checkCertificates(stPq, root, 0, trailingBody);
    }

    // --------------------------------------------------------------------------- GlauxCold cross-check guards

    function test_cold_birthProofs_badVerdict_revertsBadState() public {
        ConfigurableChecksMock mock = _installChecksMock();
        mock.setReply(GlauxChecks.checkBirthProofs.selector, abi.encode(uint256(0)));
        // v0.6.0: the first byte after SEL_INIT is the opening count n. 0 selects the PQ birth (_initPqBirth), which
        // parses a PQ birth segment and gives BadEncoding on this input. A non-zero first byte reaches _birthProofs
        // and its verdict check.
        _expectColdBadState(abi.encodePacked(SEL_INIT, hex"03"));
    }

    function test_cold_applyUpdate_replyMismatch_badIndexDomain_and_curveChangeMismatch() public {
        ConfigurableChecksMock mock = _installChecksMock();
        (uint256 st, bytes memory opening, bytes memory sigs) = _secpCurveFixture(4);
        vm.store(coldFrame, bytes32(STATE_SLOT), bytes32(st));

        bytes32 newSalt = keccak256("salt.cold.update");

        // 1. Out-of-domain index: OP_ADD on n=4 (or index=0) -> _requireIndexDomain reverts BadState (GlauxCold.sol:189).
        mock.setReply(GlauxChecks.checkChange.selector, new bytes(224));
        bytes memory badDomainCd = bytes.concat(
            abi.encodePacked(SEL_CONFIG, opening, sigs),
            abi.encodePacked(OP_ADD, uint8(0), bytes32(0), bytes32(0), newSalt)
        );
        _expectColdBadState(badDomainCd);

        // 2. Reply mismatch on (op, index, newSalt) -> BadState (GlauxCold.sol:157).
        bytes memory removeCd = bytes.concat(
            abi.encodePacked(SEL_CONFIG, opening, sigs),
            abi.encodePacked(OP_REMOVE, uint8(3), bytes32(0), bytes32(0), newSalt)
        );
        mock.setReply(GlauxChecks.checkChange.selector, new bytes(224)); // reply[1]=0 != OP_REMOVE
        _expectColdBadState(removeCd);

        // 3. INIT_RESERVE with non-zero reserved reply word -> BadState (GlauxCold.sol:159).
        bytes memory initResPrefix = bytes.concat(
            abi.encodePacked(SEL_CONFIG, opening, sigs),
            abi.encodePacked(OP_INIT_RESERVE, uint8(0), bytes32(0), bytes32(0), newSalt)
        );
        bytes memory badInitReply = abi.encode(
            [
                bytes32(uint256(1)), // reply[0] must be 0!
                bytes32(uint256(OP_INIT_RESERVE)),
                bytes32(uint256(0)),
                bytes32(0),
                newSalt,
                bytes32(0),
                bytes32(initResPrefix.length - 4)
            ]
        );
        mock.setReply(GlauxChecks.checkChange.selector, badInitReply);
        _expectColdBadState(initResPrefix);

        // 4. _curveChange reply mismatch (reply[0] != updateNonce) -> BadState (GlauxCold.sol:216).
        bytes memory badCurveReply = abi.encode(
            [
                bytes32(uint256(999)), // wrong updateNonce
                bytes32(uint256(OP_REMOVE)),
                bytes32(uint256(3)),
                bytes32(0),
                newSalt,
                bytes32(0),
                bytes32(removeCd.length - 4)
            ]
        );
        mock.setReply(GlauxChecks.checkChange.selector, badCurveReply);
        _expectColdBadState(removeCd);
    }

    function test_cold_initReserve_bodyCap_and_checkReserveGuards() public {
        ConfigurableChecksMock mock = _installChecksMock();
        (uint256 st, bytes memory opening, bytes memory sigs) = _secpCurveFixture(3);
        vm.store(coldFrame, bytes32(STATE_SLOT), bytes32(st));

        bytes32 newSalt = keccak256("salt.cold.reserve");
        bytes memory prefix = bytes.concat(
            abi.encodePacked(opening, sigs),
            abi.encodePacked(OP_INIT_RESERVE, uint8(0), bytes32(0), bytes32(0), newSalt)
        );
        mock.setReply(
            GlauxChecks.checkChange.selector,
            abi.encode(
                [
                    bytes32(0),
                    bytes32(uint256(OP_INIT_RESERVE)),
                    bytes32(uint256(0)),
                    bytes32(0),
                    newSalt,
                    bytes32(0),
                    bytes32(prefix.length)
                ]
            )
        );

        // 1. length > RESERVE_BODY_MAX branch (GlauxCold.sol:228): revert inside checkReserve after clamping.
        mock.setRevert(GlauxChecks.checkReserve.selector);
        (bool okCap, bytes memory retCap) =
            coldFrame.call(abi.encodePacked(SEL_CONFIG, prefix, new bytes(RESERVE_BODY_MAX + 1)));
        assertFalse(okCap);
        assertEq(retCap, abi.encodePacked(BadEncoding.selector));

        (bytes32 id0, bytes32 id1, bytes32 newRoot, uint256 validConsumed, bytes memory reserveTail) =
            _reserveTailFixture();
        bytes memory fullCd = abi.encodePacked(SEL_CONFIG, prefix, reserveTail);

        // 2. GlauxCold.sol:260 — epoch == 0.
        mock.setReply(
            GlauxChecks.checkReserve.selector,
            abi.encode([newRoot, bytes32(validConsumed), bytes32(uint256(0)), id0, id1, bytes32(0), bytes32(0)])
        );
        _expectColdBadState(fullCd);

        // 3. GlauxCold.sol:268 — consumed mismatch.
        mock.setReply(
            GlauxChecks.checkReserve.selector,
            abi.encode([newRoot, bytes32(uint256(1)), bytes32(uint256(1)), id0, id1, bytes32(0), bytes32(0)])
        );
        _expectColdBadState(fullCd);

        // 4. GlauxCold.sol:269 — epoch != oldEpoch + 1.
        mock.setReply(
            GlauxChecks.checkReserve.selector,
            abi.encode([newRoot, bytes32(validConsumed), bytes32(uint256(2)), id0, id1, bytes32(0), bytes32(0)])
        );
        _expectColdBadState(fullCd);

        // 5. GlauxCold.sol:272 — reply[0] != r.root.
        mock.setReply(
            GlauxChecks.checkReserve.selector,
            abi.encode(
                [bytes32(uint256(0xBAD)), bytes32(validConsumed), bytes32(uint256(1)), id0, id1, bytes32(0), bytes32(0)]
            )
        );
        _expectColdBadState(fullCd);

        // 6. GlauxCold.sol:274 — reply[3 + i] != r.ids[i].
        mock.setReply(
            GlauxChecks.checkReserve.selector,
            abi.encode(
                [
                    newRoot,
                    bytes32(validConsumed),
                    bytes32(uint256(1)),
                    bytes32(uint256(0xBAD)),
                    id1,
                    bytes32(0),
                    bytes32(0)
                ]
            )
        );
        _expectColdBadState(fullCd);
    }

    function test_cold_initReserve_proofVerdictBadState() public {
        ConfigurableChecksMock mock = _installChecksMock();
        (uint256 st, bytes memory opening,) = _secpCurveFixture(3);
        vm.store(coldFrame, bytes32(STATE_SLOT), bytes32(st));

        bytes32 newSalt = keccak256("salt.cold.reserve.verdict");
        (bytes32 id0, bytes32 id1, bytes32 newRoot, uint256 validConsumed, bytes memory reserveTail) =
            _reserveTailFixture();
        bytes32 digest =
            GlauxDigest.wrapFor(coldFrame, GlauxDigest.configStructHash(1, OP_INIT_RESERVE, 0, newRoot, newSalt));
        bytes memory signedPrefix = bytes.concat(
            abi.encodePacked(opening, _signCurvePair(coldFrame, st, digest)),
            abi.encodePacked(OP_INIT_RESERVE, uint8(0), bytes32(0), bytes32(0), newSalt)
        );
        mock.setReply(
            GlauxChecks.checkChange.selector,
            abi.encode(
                [
                    bytes32(0),
                    bytes32(uint256(OP_INIT_RESERVE)),
                    bytes32(uint256(0)),
                    bytes32(0),
                    newSalt,
                    bytes32(0),
                    bytes32(signedPrefix.length)
                ]
            )
        );
        mock.setReply(
            GlauxChecks.checkReserve.selector,
            abi.encode([newRoot, bytes32(validConsumed), bytes32(uint256(1)), id0, id1, bytes32(0), bytes32(0)])
        );
        mock.setReply(GlauxChecks.checkReserveProofs.selector, abi.encode(uint256(0)));
        _expectColdBadState(abi.encodePacked(SEL_CONFIG, signedPrefix, reserveTail));
    }

    function _reserveTailFixture()
        private
        pure
        returns (bytes32 id0, bytes32 id1, bytes32 newRoot, uint256 validConsumed, bytes memory reserveTail)
    {
        id0 = GlauxCommit.keyId(bytes32(uint256(0xB1)));
        id1 = GlauxCommit.keyId(bytes32(uint256(0xB2)));
        bytes32[4] memory newIds = [id0, id1, bytes32(0), bytes32(0)];
        newRoot = GlauxCommit.pqRoot(1, newIds);
        bytes memory oldOpening = abi.encodePacked(uint32(0), bytes32(0), bytes32(0), bytes32(0), bytes32(0));
        bytes memory reserveHead = abi.encodePacked(oldOpening, id0, id1, bytes32(0), bytes32(0));
        validConsumed = reserveHead.length + 2 * PQ_PROOF_LEN;
        reserveTail = abi.encodePacked(reserveHead, new bytes(2 * PQ_PROOF_LEN));
    }

    function test_cold_pqCert_empty_badCount_and_replyLengthMismatch() public {
        ConfigurableChecksMock mock = _installChecksMock();
        vm.store(coldFrame, bytes32(STATE_SLOT), bytes32(ANCHORED | MODE_PQ));

        // 1. msg.data.length == 4 (GlauxCold.sol:351).
        mock.setReply(GlauxChecks.checkCertificates.selector, new bytes(800));
        _expectColdBadState(abi.encodePacked(SEL_PQ_CERT));

        // 2. count == 0 (GlauxCold.sol:353).
        _expectColdBadState(abi.encodePacked(SEL_PQ_CERT, uint8(0)));

        // 3. p != msg.data.length after reading 1 certificate (GlauxCold.sol:361).
        bytes32 id0 = GlauxCommit.keyId(bytes32(uint256(0xC1)));
        bytes32 id1 = GlauxCommit.keyId(bytes32(uint256(0xC2)));
        bytes memory opening = abi.encodePacked(uint32(1), id0, id1, bytes32(0), bytes32(0));
        bytes memory pair = _dummyPqPair(0, bytes32(uint256(0xC1)), 1, bytes32(uint256(0xC2)));
        mock.setReply(GlauxChecks.checkCertificates.selector, _certReplyWithCount(1));
        bytes memory cd = bytes.concat(
            abi.encodePacked(SEL_PQ_CERT, uint8(1), opening),
            abi.encodePacked(id0, id1, bytes32(0), bytes32(0)),
            pair,
            hex"00"
        );
        _expectColdBadState(cd);
    }

    function test_cold_pqSetModule_maxEpoch_and_wrongCalldataLength() public {
        ConfigurableChecksMock mock = _installChecksMock();
        vm.store(coldFrame, bytes32(STATE_SLOT), bytes32(ANCHORED | MODE_PQ));
        mock.setReply(GlauxChecks.checkPqModule.selector, new bytes(128));

        // 1. epoch == type(uint32).max: checked increment reverts with arithmetic overflow Panic(0x11).
        uint256 maxEpochWord = GlauxState.packModule(address(0x1234), type(uint32).max);
        vm.store(coldFrame, bytes32(MODULE_SLOT), bytes32(maxEpochWord));
        (bool ok, bytes memory ret) = coldFrame.call(abi.encodePacked(SEL_PQ_MODULE, new bytes(10)));
        assertFalse(ok, "expected arithmetic overflow panic");
        assertEq(ret, abi.encodeWithSignature("Panic(uint256)", 0x11), "expected Panic(0x11)");

        // 2. msg.data.length != 4 + PQ_OPENING_LEN + 84 + PQ_PAIR_LEN.
        uint256 epoch1Word = GlauxState.packModule(address(0x1234), 1);
        vm.store(coldFrame, bytes32(MODULE_SLOT), bytes32(epoch1Word));
        _expectColdBadState(abi.encodePacked(SEL_PQ_MODULE, new bytes(10)));
    }

    function test_checks_v050_upgradeTrailingByte_and_relayBadSelector() public {
        bytes32 pk0 = bytes32(uint256(0xA1));
        bytes32 pk1 = bytes32(uint256(0xA2));
        bytes32 id0 = GlauxCommit.keyId(pk0);
        bytes32 id1 = GlauxCommit.keyId(pk1);
        bytes32[4] memory ids = [id0, id1, bytes32(0), bytes32(0)];
        bytes32 root = GlauxCommit.pqRoot(1, ids);
        bytes memory head = abi.encodePacked(uint32(1), uint40(2000), address(0x1234), bytes32(uint256(1)));
        bytes memory opening = abi.encodePacked(uint32(1), id0, id1, bytes32(0), bytes32(0));
        bytes memory pair = _dummyPqPair(0, pk0, 1, pk1);
        bytes memory body = bytes.concat(head, opening, pair);
        vm.expectRevert(BadAuth.selector);
        GlauxChecks(CHECKS_ADDR).checkUpgrade(0, root, 0, body);

        bytes memory trailingBody = bytes.concat(body, hex"00");
        vm.expectRevert(BadEncoding.selector);
        GlauxChecks(CHECKS_ADDR).checkUpgrade(0, root, 0, trailingBody);

        vm.expectRevert(BadEncoding.selector);
        GlauxChecks(CHECKS_ADDR).relaySignature(hex"deadbeef", address(this));
    }

    function test_cold_v050_unknownUpgradeTag_and_classifyBadVerdict() public {
        (bool ok, bytes memory ret) = coldFrame.call(abi.encodePacked(SEL_UPGRADE, uint8(2)));
        assertFalse(ok, "expected BadEncoding for unknown upgrade tag");
        assertEq(ret, abi.encodePacked(BadEncoding.selector), "expected BadEncoding");

        ConfigurableChecksMock mock = _installChecksMock();
        mock.setReply(GlauxChecks.classify.selector, abi.encode(uint256(2)));
        _expectColdBadState(abi.encodePacked(SEL_UPGRADE, uint8(1), hex"deadbeef"));
    }

    function test_v060_checksCommitAndSetModuleBadTriple() public {
        // 1. GlauxCommit.checkCommitmentFor: ROTATED clear -> BadConfig.
        (uint256 st, bytes memory opening, bytes memory dummySigs) = _secpCurveFixture(3);
        bytes memory badTripleTail = abi.encodePacked(address(0), bytes32(uint256(1)), bytes32(0));
        bytes memory setModBody = abi.encodePacked(
            opening, dummySigs, OP_SET_MODULE, uint8(0), bytes32(0), bytes32(0), bytes32(0), badTripleTail
        );
        vm.expectRevert(BadConfig.selector);
        GlauxChecks(CHECKS_ADDR).checkChange(ANCHORED, bytes32(0), creationHash, setModBody);

        // 2. GlauxChecks._curveChange OP_SET_MODULE invalid module triple -> BadConfig.
        vm.expectRevert(BadConfig.selector);
        GlauxChecks(CHECKS_ADDR).checkChange(st, bytes32(0), creationHash, setModBody);
    }

    function test_v060_coldPqBirthTrailingAndWrongCreate2() public {
        // GlauxCold._initPqBirth trailing byte -> BadEncoding; wrong CREATE2 address -> BadConfig.
        bytes32 pk0 = bytes32(uint256(0xB1));
        bytes32 pk1 = bytes32(uint256(0xB2));
        bytes memory head =
            abi.encodePacked(uint8(0), uint32(1), GlauxCommit.keyId(pk0), GlauxCommit.keyId(pk1), new bytes(180));
        bytes memory pqBirth = bytes.concat(head, _dummyPqPair(0, pk0, 1, pk1));
        (bool ok, bytes memory ret) = coldFrame.call(abi.encodePacked(SEL_INIT, pqBirth, hex"00"));
        assertFalse(ok, "expected trailing byte rejection");
        assertEq(ret, abi.encodePacked(BadEncoding.selector), "expected BadEncoding");

        (ok, ret) = coldFrame.call(abi.encodePacked(SEL_INIT, pqBirth));
        assertFalse(ok, "expected wrong CREATE2 address rejection");
        assertEq(ret, abi.encodePacked(BadConfig.selector), "expected BadConfig");
    }

    // --------------------------------------------------------------------------- helpers

    function _installChecksMock() private returns (ConfigurableChecksMock mock) {
        ConfigurableChecksMock deployed = new ConfigurableChecksMock();
        vm.etch(CHECKS_ADDR, address(deployed).code);
        mock = ConfigurableChecksMock(CHECKS_ADDR);
    }

    function _expectColdBadState(bytes memory callData) private {
        (bool ok, bytes memory ret) = coldFrame.call(callData);
        assertFalse(ok, "expected cold revert");
        assertEq(ret, abi.encodePacked(BadState.selector), "expected BadState");
    }

    function _certReplyWithCount(uint256 count) private pure returns (bytes memory reply) {
        reply = new bytes(800);
        assembly {
            mstore(add(add(reply, 32), 128), count)
        }
    }

    function _minimalEmptyBirthSegment() private pure returns (bytes memory seg) {
        // n=3 opening (261 B) + 3 interleaved (key(21 B), sig(64 B)) pairs (3 * 85 = 255 B) = 516 B.
        seg = new bytes(516);
        seg[0] = bytes1(uint8(3));
        seg[261] = bytes1(KIND_SECP256K1_RAW);
        seg[346] = bytes1(KIND_SECP256K1_RAW);
        seg[431] = bytes1(KIND_SECP256K1_RAW);
    }

    function _dummyPqSig(uint8 index, bytes32 pk) private pure returns (bytes memory) {
        return abi.encodePacked(index, pk, new bytes(PQ_PROOF_LEN - 33));
    }

    function _dummyPqPair(uint8 i0, bytes32 pk0, uint8 i1, bytes32 pk1) private pure returns (bytes memory) {
        return abi.encodePacked(_dummyPqSig(i0, pk0), _dummyPqSig(i1, pk1));
    }

    function _secpCurveFixture(uint8 n)
        private
        pure
        returns (uint256 st, bytes memory opening, bytes memory dummySigs)
    {
        bytes32[4] memory sh = [
            keccak256(abi.encodePacked(KIND_SECP256K1_RAW, vm.addr(SK0))),
            keccak256(abi.encodePacked(KIND_SECP256K1_RAW, vm.addr(SK1))),
            keccak256(abi.encodePacked(KIND_SECP256K1_RAW, vm.addr(SK2))),
            n == 4 ? keccak256(abi.encodePacked(KIND_SECP256K1_RAW, address(0x4444))) : bytes32(0)
        ];
        bytes32 x = GlauxCommit.commitX(bytes32(0), bytes32(0));
        st = GlauxCommit.withCommitment(ANCHORED | ROTATED, GlauxCommit.commitC(n, sh, x));
        bytes memory head = abi.encodePacked(
            n == 3 ? uint8(0x04) : uint8(0x14), KIND_SECP256K1_RAW, vm.addr(SK0), KIND_SECP256K1_RAW, vm.addr(SK1)
        );
        bytes memory tail = n == 3 ? abi.encodePacked(sh[2], x) : abi.encodePacked(sh[2], sh[3], x);
        opening = bytes.concat(head, tail);
        dummySigs = new bytes(128);
    }

    function _signCurvePair(address account, uint256, bytes32 digest) private pure returns (bytes memory) {
        address a0 = vm.addr(SK0);
        address a1 = vm.addr(SK1);
        bytes32 sh0 = keccak256(abi.encodePacked(KIND_SECP256K1_RAW, a0));
        bytes32 sh1 = keccak256(abi.encodePacked(KIND_SECP256K1_RAW, a1));
        bytes32 d0 = GlauxDigest.wrapFor(account, keccak256(abi.encode(VOTE_TYPEHASH, digest, uint8(0), sh0)));
        bytes32 d1 = GlauxDigest.wrapFor(account, keccak256(abi.encode(VOTE_TYPEHASH, digest, uint8(1), sh1)));
        return abi.encodePacked(_signSecpRaw(SK0, d0), _signSecpRaw(SK1, d1));
    }

    function _signSecpRaw(uint256 sk, bytes32 digest) private pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(sk, digest);
        uint256 vs = uint256(s) | (uint256(v - 27) << 255);
        return abi.encodePacked(r, bytes32(vs));
    }
}
