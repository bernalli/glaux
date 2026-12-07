// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ECall, GlauxRef} from "../lib/GlauxEncoder.sol";
import {VoteOp} from "../lib/Vote.sol";
import {BKey, BBirth} from "../base/BirthKit.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {PqaKit, PqCase} from "./PqaKit.sol";

/// @notice The signing domains of the birth possession proofs: the 18 typehashes, the parity of the possession digest
/// with the oracle, the binding of every field, and the possession digest refused as a vote of every curve family.
/// @dev Spec §5.7, lines 1367, 1381 and 1385-1403; §5.8, lines 1450-1457; §11.2 V-14 (lines 3192-3194) and V-19
/// (lines 3214-3216); spec §11.3 T4 (lines 3460-3462). The opposite direction, a post-quantum signature on a digest of
/// another family offered as a possession proof, is in PqaStep7. A possession signature offered to a certificate,
/// to MIGRA, to a PQ spend or to a PQ module change cannot be tried here: those operations are not available yet.
/// The distinct strings are not a proof of domain separation by themselves (spec line 1457).
contract PqaDomainsTest is PqaKit {
    uint256 private constant T0 = 1_750_000_000;
    bytes4 private constant MAGIC_OK = 0x1626ba7e;
    bytes4 private constant MAGIC_NO = 0xffffffff;

    function setUp() public override {
        super.setUp();
        installEntry();
        installRealSlhVerifier();
        vm.warp(T0);
    }

    // =========================================================================================================
    // V-14: typehashes
    // =========================================================================================================

    uint256 private constant TYPEHASH_COUNT = 18;

    function _names() private pure returns (string[TYPEHASH_COUNT] memory) {
        return [
            "SPEND",
            "CALL",
            "USEROP",
            "MESSAGE",
            "CONFIG",
            "PQCERT",
            "MIGRA",
            "PQSPEND",
            "PQMODULE",
            "CONFIG_VOTE",
            "RESERVE_CONFIG_VOTE",
            "SPEND_VOTE",
            "USEROP_VOTE",
            "MESSAGE_VOTE",
            "BIRTH",
            "BIRTHPQ",
            "PQCERTKEY",
            "PQRESERVEKEY"
        ];
    }

    /// @notice V-14: the 18 strings of spec §5.7 give 18 distinct Keccak values, the five readable kind 4 vote types,
    /// BIRTH, BIRTHPQ, PQCERTKEY and PQRESERVEKEY included; the strings of the test, of the specification text and of
    /// the oracle file agree.
    function test_V14_eighteenTypehashes_distinct_andEqualToTheOracle() public view {
        string[TYPEHASH_COUNT] memory names = _names();
        string memory json = readPinned("pqa-typehashes.json");
        assertEq(vm.parseJsonUint(json, ".count"), TYPEHASH_COUNT, "oracle: 18 typehashes");
        assertFalse(vm.keyExistsJson(json, ".typehashes[18]"), "oracle: a nineteenth typehash");
        for (uint256 i = 0; i < TYPEHASH_COUNT; i++) {
            string memory at = string.concat(".typehashes[", vm.toString(i), "]");
            assertEq(vm.parseJsonString(json, string.concat(at, ".name")), names[i], "oracle: name order");
            bytes32 fromString = keccak256(bytes(vm.parseJsonString(json, string.concat(at, ".string"))));
            assertEq(fromString, typehashOf(names[i]), string.concat(names[i], ": string of the oracle"));
            assertEq(vm.parseJsonBytes32(json, string.concat(at, ".typehash")), fromString, names[i]);
            for (uint256 k = 0; k < i; k++) {
                assertTrue(typehashOf(names[k]) != typehashOf(names[i]), string.concat(names[i], ": repeated"));
            }
        }
    }

    /// @notice The two domain typehashes verified here against Specification §5.7.
    function test_V14_birthPq_and_pqCertKey_strings() public pure {
        assertEq(BIRTHPQ_TYPEHASH, keccak256("GlauxBirthPq(bytes32 config,uint8 index,bytes32 subject)"), "BIRTHPQ");
        assertEq(
            PQCERTKEY_TYPEHASH,
            keccak256("GlauxPqCertKey(bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 subject)"),
            "PQCERTKEY"
        );
        assertTrue(BIRTHPQ_TYPEHASH != BIRTH_TYPEHASH, "BIRTHPQ equals BIRTH");
    }

    /// @notice V-14, second half: none of the 18 values is a typehash of the third-party EIP-712 types listed here.
    function test_V14_noCollisionWithListedThirdPartyTypes() public pure {
        string[9] memory foreign = [
            "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
            "EIP712Domain(string name,string version,address verifyingContract)",
            "EIP712Domain(uint256 chainId,address verifyingContract)",
            "EIP712Domain(string name,uint256 chainId,address verifyingContract)",
            "Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)",
            "SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)",
            "SafeMessage(bytes message)",
            "Delegation(address delegatee,uint256 nonce,uint256 expiry)",
            "PackedUserOperation(address sender,uint256 nonce,bytes initCode,bytes callData,bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData)"
        ];
        string[TYPEHASH_COUNT] memory names = _names();
        for (uint256 i = 0; i < TYPEHASH_COUNT; i++) {
            for (uint256 k = 0; k < foreign.length; k++) {
                assertTrue(typehashOf(names[i]) != keccak256(bytes(foreign[k])), names[i]);
            }
        }
    }

    // =========================================================================================================
    // Possession digest: parity and binding
    // =========================================================================================================

    /// @notice Parity of the possession digest with the oracle vector: structHash = keccak256(abi.encode(
    /// BIRTHPQ_TYPEHASH, c, uint8 index, subject)) and d = keccak256(0x19 || 0x00 || account || structHash) (spec
    /// lines 1367 and 1381), on the generated births, on boundary words and on random inputs.
    function test_digest_birthPq_parityWithOracleVector() public view {
        string memory json = readPinned("pqa-digest-birthPq.json");
        assertEq(vm.parseJsonString(json, ".op"), "digest.birthPq", "vector op");
        assertEq(keccak256(bytes(vm.parseJsonString(json, ".typeString"))), BIRTHPQ_TYPEHASH, "type string");
        assertEq(vm.parseJsonBytes32(json, ".typehash"), BIRTHPQ_TYPEHASH, "typehash");
        uint256 count = vm.parseJsonUint(json, ".count");
        assertEq(count, 38, "digest vectors");
        assertFalse(vm.keyExistsJson(json, ".vectors[38]"), "extra digest vector");
        for (uint256 i = 0; i < count; i++) {
            string memory at = string.concat(".vectors[", vm.toString(i), "]");
            address account = vm.parseJsonAddress(json, string.concat(at, ".account"));
            bytes32 c = vm.parseJsonBytes32(json, string.concat(at, ".c"));
            uint256 index = vm.parseJsonUint(json, string.concat(at, ".index"));
            bytes32 subject = vm.parseJsonBytes32(json, string.concat(at, ".subject"));
            assertLt(index, 4, "index domain");
            bytes32 structHash = keccak256(abi.encode(BIRTHPQ_TYPEHASH, c, uint8(index), subject));
            assertEq(structHash, vm.parseJsonBytes32(json, string.concat(at, ".structHash")), "structHash");
            assertEq(
                pqDigestFor(account, c, uint8(index), subject),
                vm.parseJsonBytes32(json, string.concat(at, ".value")),
                vm.parseJsonString(json, string.concat(at, ".id"))
            );
        }
    }

    /// @notice Each field is bound (spec line 1455: the proof binds the whole configuration through c, its position
    /// and its family): another account, c, position or subject gives another digest, and the same three fields
    /// under BIRTH give another digest.
    function testFuzz_digest_birthPq_bindsEveryField(
        address account,
        bytes32 c,
        uint8 index,
        bytes32 subject,
        uint256 delta
    ) public pure {
        vm.assume(delta != 0);
        index = index % 4;
        bytes32 d = pqDigestFor(account, c, index, subject);
        assertTrue(d != pqDigestFor(address(uint160(account) ^ uint160(delta | 1)), c, index, subject), "account");
        assertTrue(d != pqDigestFor(account, c ^ bytes32(delta), index, subject), "c");
        assertTrue(d != pqDigestFor(account, c, (index + 1 + uint8(delta % 3)) % 4, subject), "index");
        assertTrue(d != pqDigestFor(account, c, index, subject ^ bytes32(delta)), "subject");
        assertTrue(d != wrapFor(account, keccak256(abi.encode(BIRTH_TYPEHASH, c, index, subject))), "family");
        assertTrue(d != keccak256(abi.encode(BIRTHPQ_TYPEHASH, c, index, subject)), "wrap");
    }

    // =========================================================================================================
    // V-19: the possession digest as a vote of a curve family
    // =========================================================================================================

    /// @notice A curve key that signs the possession-family digest of its own slot instead of the birth digest does
    /// not pass step 6: BadAuth (spec §5.8, lines 1451-1456 and 1469). m = 0 and m = 2, one slot at a time.
    function test_V19_possessionDigestAsBirthProof_badAuth() public {
        BBirth memory plain = makeBirth(3, [uint8(3), 4, 3, 0], 0x9019);
        expectBorn(_copyBirth(plain), "control m = 0");
        for (uint8 j = 0; j < plain.n; j++) {
            BBirth memory x = makeBirth(3, [uint8(3), 4, 4, 0], 0x9020 + j);
            bytes32 s = _pqStruct(x.c, j, x.h.slotHashes[j]);
            x.proofs[j] = curveProof(x.keys[j], signStruct(x.keys[j], x.acct, s));
            x.segment = rebuildSegment(x);
            expectDirectRejected(x, errBadAuth(), "m = 0, possession digest as birth proof");
        }

        PqCase memory v = loadCase("n4-mask0101");
        for (uint8 j = 0; j < v.n; j++) {
            BBirth memory b = curveBirth(v);
            bytes32 subject = v.keyIds[j] != 0 ? v.keyIds[j] : b.h.slotHashes[j];
            b.proofs[j] = curveProof(b.keys[j], signStruct(b.keys[j], b.acct, _pqStruct(b.c, j, subject)));
            setPq(b, pqSigs(v, false));
            expectDirectRejected(b, errBadAuth(), "m = 2, possession digest as birth proof");
        }
    }

    /// @notice ERC-1271: two curve keys that sign the possession digest of an installed fingerprint do not validate
    /// any message; the same keys on the message digest do (spec §5.8, line 1456; §7.3, lines 2122-2124).
    function test_V19_possessionDigestAs1271Signature_refused() public {
        (BBirth memory b, PqCase memory v) = _anchored();
        uint40 vu = uint40(block.timestamp + 1 days);
        bytes32 hash = keccak256("glaux.pqa.login");
        bytes32 dPq = pqDigest(b.c, 0, v.keyIds[0]);
        bytes memory pair = _possessionPair(b, _pqStruct(b.c, 0, v.keyIds[0]));

        bytes32[3] memory hashes = [hash, dPq, v.keyIds[0]];
        for (uint256 i = 0; i < hashes.length; i++) {
            assertEq(_isValid(b.acct, hashes[i], abi.encodePacked(vu, pair)), MAGIC_NO, "possession digest accepted");
        }
        bytes memory good = sigPrefix(b, 1, 2, vu, messageVote(b.acct, block.chainid, hash, vu));
        assertEq(_isValid(b.acct, hash, good), MAGIC_OK, "control: message digest");
    }

    /// @notice ERC-4337: the possession digest signed by two curve keys does not validate a userOp; the same keys on
    /// the userOp digest do (spec §5.8, line 1456; §7.2, lines 2075-2076).
    function test_V19_possessionDigestAsUserOpSignature_refused() public {
        (BBirth memory b, PqCase memory v) = _anchored();
        uint40 vu = uint40(block.timestamp + 1 days);
        bytes32 uoh = keccak256("glaux.pqa.userOpHash");
        PackedUserOperation memory op;
        op.sender = b.acct;
        op.callData = abi.encodePacked(SEL_EXEC4337, b.c, uint16(0), uint8(0));

        uint256[4] memory slots = snapshotSlots(b.acct);
        op.signature = abi.encodePacked(vu, _possessionPair(b, _pqStruct(b.c, 2, v.keyIds[2])));
        PqaValidation memory r = validateAsEntryPoint(b.acct, op, uoh);
        assertTrue(r.ok, "validateUserOp reverted");
        assertEq(r.validationData, 1, "possession digest accepted as userOp signature");
        assertSlotsUnchanged(b.acct, slots);

        op.signature = sigPrefix(b, 1, 2, vu, userOpVote(b.acct, uoh, vu));
        r = validateAsEntryPoint(b.acct, op, uoh);
        assertTrue(r.ok, "control: validateUserOp reverted");
        assertEq(r.validationData, uint256(vu) << 160, "control: userOp digest");
    }

    /// @notice Native spend: the possession digest signed by two curve keys is BadAuth; the same keys on the spend
    /// digest spend (spec §5.8, line 1456; §7.1, lines 1959-1960).
    function test_V19_possessionDigestAsSpendVote_badAuth() public {
        (BBirth memory b, PqCase memory v) = _anchored();
        uint40 vu = uint40(block.timestamp + 1 days);
        bytes memory bad = abi.encodePacked(SEL_SPEND, vu, _possessionPair(b, _pqStruct(b.c, 0, v.keyIds[0])), uint8(0));
        _expectRejected(b.acct, bad, errBadAuth());

        VoteOp memory t = spendVote(b.acct, block.chainid, uint64(0), vu, GlauxRef.callsHash(new ECall[](0)));
        callOkValue(b.acct, 0, abi.encodePacked(SEL_SPEND, sigPrefix(b, 1, 2, vu, t), uint8(0)));
        assertEq(stateOf(b.acct), birthWord(b.c) + 1, "control: the spend advanced the nonce");
    }

    /// @notice Configuration: the possession digest signed by two curve keys does not authorize a REMOVE; the same
    /// keys on the configuration digest do (spec §5.8, line 1456; §7.4, lines 2190-2191).
    function test_V19_possessionDigestAsConfigVote_badAuth() public {
        (BBirth memory b, PqCase memory v) = _anchored();
        bytes32 newSalt = keccak256("glaux.pqa.newSalt");
        _expectRejected(b.acct, _remove(b, _possessionPair(b, _pqStruct(b.c, 2, v.keyIds[2])), newSalt), errBadAuth());

        VoteOp memory t = configVote(b.acct, uint16(1), uint8(3), uint8(3), bytes32(0), newSalt);
        callOkValue(
            b.acct,
            0,
            _remove(b, abi.encodePacked(curveOpeningOf(b, 1, 2), signVote(b, 1, t), signVote(b, 2, t)), newSalt)
        );
        assertEq((stateOf(b.acct) >> 40) & 0xffff, 1, "control: the change advanced updateNonce");
        assertEq(pqRootOf(b.acct), v.pqRoot, "control: REMOVE keeps the PQ root");
    }

    // ------------------------------------------------------------------------------------------------ helpers

    /// @dev The account of vector n4-mask0101 in the state that step 8 leaves, written by the test (a declared
    /// synthetic state: STATE_SLOT = withCommitment(ANCHORED, c), PQ_ROOT_SLOT = the root). The curve authorizations
    /// tried here do not depend on how the account was born. Slots 1 and 2 hold secp256k1 keys.
    function _anchored() private returns (BBirth memory b, PqCase memory v) {
        v = loadCase("n4-mask0101");
        b = curveBirth(v);
        (address acct, bytes32 c) = bornClone(b.h);
        assertEq(acct, v.account, "setup: account");
        assertEq(c, v.c, "setup: c");
        assertEq(b.keys[1].kind, 3, "setup: slot 1 kind");
        assertEq(b.keys[2].kind, 4, "setup: slot 2 kind");
        vm.deal(acct, 1 ether);
    }

    /// @dev Slots 1 and 2 sign the possession struct as their kinds sign a struct: the wrapped possession digest for
    /// kind 3, the EIP-712 typed digest of the BIRTHPQ struct for kind 4.
    function _possessionPair(BBirth memory b, bytes32 possessionStruct) private pure returns (bytes memory) {
        return abi.encodePacked(
            curveOpeningOf(b, 1, 2),
            signStruct(b.keys[1], b.acct, possessionStruct),
            signStruct(b.keys[2], b.acct, possessionStruct)
        );
    }

    /// @dev The struct hash of the possession digest of spec §5.7: keccak256(abi.encode(BIRTHPQ_TYPEHASH, c, j, keyId)).
    function _pqStruct(bytes32 c, uint8 j, bytes32 keyId) private pure returns (bytes32) {
        return keccak256(abi.encode(BIRTHPQ_TYPEHASH, c, j, keyId));
    }

    /// @dev SEL_CONFIG || UpdateBlock for REMOVE of slot 3 (spec §5.6, line 1304): CurveOpening || CurveSig ||
    /// CurveSig || op(1) = 3 || index(1) = 3 || oldPqRoot || oldSalt = 0 || newSalt, slots 1 and 2 signing `d`.
    function _remove(BBirth memory b, bytes memory pair, bytes32 newSalt) private pure returns (bytes memory) {
        return abi.encodePacked(SEL_CONFIG, pair, uint8(3), uint8(3), rootOf(b.h), bytes32(0), newSalt);
    }

    function _isValid(address acct, bytes32 hash, bytes memory sig) private view returns (bytes4) {
        (bool ok, bytes memory ret) = acct.staticcall(abi.encodeCall(IGlauxAccount.isValidSignature, (hash, sig)));
        assertTrue(ok, "isValidSignature reverted");
        assertEq(ret.length, 32, "isValidSignature returndata");
        return bytes4(ret);
    }

    function _expectRejected(address acct, bytes memory data, bytes memory err) private {
        uint256[4] memory slots = snapshotSlots(acct);
        vm.recordLogs();
        expectRevertExactKeepsBalances(acct, 0, data, err);
        assertNoLogs(vm.getRecordedLogs());
        assertSlotsUnchanged(acct, slots);
    }

    function _copyBirth(BBirth memory b) private pure returns (BBirth memory) {
        return abi.decode(abi.encode(b), (BBirth));
    }
}
