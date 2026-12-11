// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {VoteOp, openingVote, spendVoteOp, configVoteOp} from "../lib/Vote.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {VectorReader as R} from "../lib/VectorReader.sol";
import {EOpening, ESig, ECall, EUpdate, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {CurveSigner} from "./CurveSigner.sol";
import {
    AccountSpec,
    Acct,
    SpendOp,
    ConfigOp,
    OpeningLayout,
    SigLayout,
    CallsLayout,
    SpendLayout,
    ConfigLayout,
    AccountSnap,
    CurveRef,
    CurveModel,
    CurveOps,
    CurveFixture,
    CurveTokenWorld,
    ExternalSnap,
    TokenEffects
} from "./CurveFixture.sol";
import {
    NICK,
    NONCE_MAX,
    LOCK,
    MODE_PQ,
    ROTATED,
    UPGRADED,
    ANCHORED,
    RESERVED_BITS
} from "../../src/lib/GlauxConstants.sol";

/// @notice Qualifies the curve fixture without the account implementation: the encoders, commitments and digests
/// against the oracle vectors byte for byte, the reference verifier against the signature vectors, each signer
/// against the reference verifier, and the clone creation and injected state on a clone that has no implementation
/// behind it (it is never called).
contract CurveFixtureSelfTest is CurveFixture {
    string internal constant VECTORS = "test/vectors/";
    bytes32 internal constant SEED = keccak256("seed.curve-fixture.self-test");
    bytes32 internal constant D = keccak256("curve fixture self-test digest");
    address internal constant SOME_ACCOUNT = address(uint160(0xC0FFEE));
    address internal constant OTHER_ACCOUNT = address(uint160(0xBADC0DE));
    bytes internal constant CLIENT_DATA_PREFIX = '{"type":"webauthn.get","challenge":"';

    /// @dev One vector file and the bounds of its vectors.
    struct Doc {
        string text;
        uint256[] starts;
        uint256[] ends;
    }

    modifier onlySelf() {
        require(msg.sender == address(this), "self-test: internal entry");
        _;
    }

    /// @dev No account implementation: Nick and the P-256 verifier only.
    function setUp() public override {
        _installCurveEnvironment();
        _installNick();
        _installP256Soft();
    }

    // ===================================================================================== commit vectors

    function test_ref_slotHash_matchesVectors() public view {
        Doc memory d = _open("commit/commit-slotHash.json");
        for (uint256 i = 0; i < d.starts.length; i++) {
            this.checkSlotHash(_at(d, i));
        }
    }

    function test_ref_keyId_matchesVectors() public view {
        Doc memory d = _open("commit/commit-keyId.json");
        for (uint256 i = 0; i < d.starts.length; i++) {
            this.checkKeyId(_at(d, i));
        }
    }

    function test_ref_pqRoot_matchesVectors() public view {
        Doc memory d = _open("commit/commit-pqRoot.json");
        for (uint256 i = 0; i < d.starts.length; i++) {
            this.checkPqRoot(_at(d, i));
        }
    }

    function test_ref_commitX_matchesVectors() public view {
        Doc memory d = _open("commit/commit-x.json");
        for (uint256 i = 0; i < d.starts.length; i++) {
            this.checkCommitX(_at(d, i));
        }
    }

    function test_ref_commitC_matchesVectors() public view {
        Doc memory d = _open("commit/commit-c.json");
        for (uint256 i = 0; i < d.starts.length; i++) {
            this.checkCommitC(_at(d, i));
        }
    }

    function test_ref_withCommitment_matchesVectors() public view {
        Doc memory d = _open("commit/commit-withCommitment.json");
        for (uint256 i = 0; i < d.starts.length; i++) {
            this.checkWithCommitment(_at(d, i));
        }
    }

    function test_ref_checkCommitment_matchesVectors() public view {
        Doc memory d = _open("commit/commit-checkCommitment.json");
        for (uint256 i = 0; i < d.starts.length; i++) {
            this.checkCheckCommitment(_at(d, i));
        }
    }

    function test_ref_cloneInitCodeAndInitHash_matchVectors() public view {
        Doc memory d = _open("commit/commit-initHash.json");
        for (uint256 i = 0; i < d.starts.length; i++) {
            this.checkInitHash(_at(d, i));
        }
    }

    function test_ref_create2Address_matchesVectors() public view {
        Doc memory d = _open("commit/commit-create2Address.json");
        for (uint256 i = 0; i < d.starts.length; i++) {
            this.checkCreate2Address(_at(d, i));
        }
    }

    // ===================================================================================== digest vectors

    function test_ref_spendDigest_matchesVectors() public view {
        Doc memory d = _open("digest/digest-spend.json");
        for (uint256 i = 0; i < d.starts.length; i++) {
            this.checkSpendDigest(_at(d, i));
        }
    }

    function test_ref_configDigest_matchesVectors() public view {
        Doc memory d = _open("digest/digest-config.json");
        for (uint256 i = 0; i < d.starts.length; i++) {
            this.checkConfigDigest(_at(d, i));
        }
    }

    /// @dev The EIP-712 domain separator of kind 4 (unchanged by the readable typed-data signing).
    function test_ref_eip712DomainSeparator_matchesVectors() public view {
        Doc memory d = _open("digest/digest-authorize.json");
        for (uint256 i = 0; i < d.starts.length; i++) {
            this.checkDomainSeparator(_at(d, i));
        }
    }

    function test_ref_callHash_matchesVectors() public view {
        Doc memory d = _open("digest/digest-call.json");
        for (uint256 i = 0; i < d.starts.length; i++) {
            this.checkCallHash(_at(d, i));
        }
    }

    function test_ref_callsHash_matchesVectors() public view {
        Doc memory d = _open("digest/digest-calls.json");
        for (uint256 i = 0; i < d.starts.length; i++) {
            this.checkCallsHash(_at(d, i));
        }
    }

    function test_ref_clientDataJson_matchesVectors() public view {
        Doc memory d = _open("digest/digest-clientDataJson.json");
        for (uint256 i = 0; i < d.starts.length; i++) {
            this.checkClientDataJson(_at(d, i));
        }
    }

    function test_ref_webauthnMessage_matchesVectors() public view {
        Doc memory d = _open("digest/digest-webauthnMessage.json");
        for (uint256 i = 0; i < d.starts.length; i++) {
            this.checkWebauthnMessage(_at(d, i));
        }
    }

    // ====================================================================================== codec vectors
    // Every vector with status "ok" is re-encoded from its parsed value and must equal calldata[offset:end].

    function test_GENC_validUntil_matchesVectors() public view {
        Doc memory d = _open("codec/codec-validUntil.json");
        uint256 checked;
        for (uint256 i = 0; i < d.starts.length; i++) {
            if (this.checkValidUntilEncoding(_at(d, i))) checked++;
        }
        assertGt(checked, 0, "no ok vector");
    }

    function test_GENC_curveOpening_matchesVectors() public view {
        Doc memory d = _open("codec/codec-curveOpening.json");
        uint256 checked;
        for (uint256 i = 0; i < d.starts.length; i++) {
            if (this.checkCurveOpeningEncoding(_at(d, i))) checked++;
        }
        assertGt(checked, 0, "no ok vector");
    }

    function test_GENC_curveSig_matchesVectors() public view {
        Doc memory d = _open("codec/codec-curveSig.json");
        uint256 checked;
        for (uint256 i = 0; i < d.starts.length; i++) {
            if (this.checkCurveSigEncoding(_at(d, i))) checked++;
        }
        assertGt(checked, 0, "no ok vector");
    }

    function test_GENC_calls_matchesVectors() public view {
        Doc memory d = _open("codec/codec-calls.json");
        uint256 checked;
        for (uint256 i = 0; i < d.starts.length; i++) {
            if (this.checkCallsEncoding(_at(d, i))) checked++;
        }
        assertGt(checked, 0, "no ok vector");
    }

    function test_GENC_updateBlock_matchesVectors() public view {
        Doc memory d = _open("codec/codec-updateBlock.json");
        uint256 checked;
        for (uint256 i = 0; i < d.starts.length; i++) {
            if (this.checkUpdateBlockEncoding(_at(d, i))) checked++;
        }
        assertGt(checked, 0, "no ok vector");
    }

    // ================================================================================= signature vectors

    /// @dev The reference verifier gives the oracle verdict on every signature vector (valid and invalid, all kinds).
    function test_GSIG_referenceVerifier_matchesSigVectors() public view {
        Doc memory d = _open("sig/sig-verify.json");
        for (uint256 i = 0; i < d.starts.length; i++) {
            this.checkSigVerify(_at(d, i));
        }
    }

    // =========================================================================================== signers

    function test_GSIG_p256Raw_lowAndHighSBothVerify() public view {
        uint256 sk = CurveModel.deriveKey(SEED, 0);
        bytes memory key = CurveSigner.p256Key(sk);
        assertEq(key.length, 64, "P-256 key length");
        (bytes32 r, bytes32 lo, bytes32 hi) = CurveSigner.p256Sign(sk, D);
        assertLe(uint256(lo), CurveSigner.P256_N / 2, "low s above n/2");
        assertEq(uint256(lo) + uint256(hi), CurveSigner.P256_N, "high s is not n - low s");

        ESig memory low = CurveSigner.p256RawSig(sk, D, false);
        ESig memory high = CurveSigner.p256RawSig(sk, D, true);
        assertEq(low.kind, 1, "kind");
        assertEq(low.r, r, "r of the low form");
        assertEq(high.r, r, "r of the high form");
        assertEq(low.s, lo, "s of the low form");
        assertEq(high.s, hi, "s of the high form");
        assertEq(CurveSigner.flipS(low).s, hi, "flipS of the low form");
        assertTrue(_verify(1, key, D, low, SOME_ACCOUNT), "low s rejected");
        assertTrue(_verify(1, key, D, high, SOME_ACCOUNT), "high s rejected");
        assertFalse(_verify(1, key, keccak256("another digest"), low, SOME_ACCOUNT), "other digest accepted");
        assertFalse(_verify(1, CurveSigner.p256Key(sk + 1), D, low, SOME_ACCOUNT), "other key accepted");
    }

    function test_GSIG_webauthn_defaultAssertionFollowsTheChallengeRule() public view {
        uint256 sk = CurveModel.deriveKey(SEED, 1);
        bytes memory key = CurveSigner.p256Key(sk);
        ESig memory s = CurveSigner.webauthnSigDefault(sk, D);
        assertEq(s.kind, 2, "kind");
        assertEq(s.authenticatorData.length, 37, "authenticatorData length");
        assertEq(uint8(s.authenticatorData[32]), 0x05, "flags UP|UV");
        assertEq(s.fields, CurveSigner.DEFAULT_FIELDS, "fields");

        bytes memory cdj = GlauxRef.clientDataJSON(D, s.fields);
        assertEq(cdj.length, 82 + s.fields.length, "clientDataJSON fixed part is 82 bytes");
        assertEq(_sub(cdj, 0, 36), CLIENT_DATA_PREFIX, "clientDataJSON prefix");
        bytes memory challenge = _sub(cdj, 36, 43);
        assertEq(challenge, GlauxRef.base64url(abi.encodePacked(D)), "challenge is base64url(d)");
        assertEq(_sub(cdj, 79, 2), bytes('",'), "challenge terminator");
        assertEq(uint8(cdj[cdj.length - 1]), uint8(bytes1("}")), "closing brace");

        assertTrue(_verify(2, key, D, s, SOME_ACCOUNT), "assertion rejected");
        assertTrue(_verify(2, key, D, CurveSigner.flipS(s), SOME_ACCOUNT), "high-s assertion rejected");
        assertFalse(_verify(2, key, keccak256("another digest"), s, SOME_ACCOUNT), "other challenge accepted");

        // UP without UV: the P-256 signature over the message is valid, the flags rule rejects it.
        ESig memory upOnly =
            CurveSigner.webauthnSig(sk, D, CurveSigner.authenticatorData(0x01, 37), CurveSigner.DEFAULT_FIELDS, false);
        bytes32 m = CurveSigner.webauthnMessage(D, upOnly.authenticatorData, upOnly.fields);
        assertTrue(_p256Raw(m, upOnly.r, upOnly.s, key), "UP-only message signature invalid");
        assertFalse(_verify(2, key, D, upOnly, SOME_ACCOUNT), "UP-only accepted");
    }

    /// @dev adLen 37 and 255, clientDataJSON of 2,047 and 2,048 bytes accepted; adLen 36 and 2,049 bytes rejected,
    /// each with a signature that is valid over its own message.
    function test_GSIG_webauthn_lengthBoundaries() public view {
        uint256 sk = CurveModel.deriveKey(SEED, 1);
        bytes memory key = CurveSigner.p256Key(sk);
        _checkWebauthnSized(sk, key, 37, 0, true);
        _checkWebauthnSized(sk, key, 255, 0, true);
        _checkWebauthnSized(sk, key, 37, 1965, true);
        _checkWebauthnSized(sk, key, 255, 1966, true);
        _checkWebauthnSized(sk, key, 36, 10, false);
        _checkWebauthnSized(sk, key, 37, 1967, false);
        assertEq(GlauxRef.clientDataJSON(D, CurveSigner.clientFields(1966)).length, 2048, "2,048-byte client data");
        assertEq(GlauxRef.clientDataJSON(D, CurveSigner.clientFields(1967)).length, 2049, "2,049-byte client data");
    }

    function test_GSIG_secpRaw_recoversTheAddressWithLowS() public view {
        uint256 sk = CurveModel.deriveKey(SEED, 2);
        address signer = vm.addr(sk);
        bytes memory key = CurveSigner.secpKey(sk);
        assertEq(key, abi.encodePacked(signer), "key is the 20-byte address");
        for (uint256 i = 0; i < 8; i++) {
            bytes32 d = keccak256(abi.encode(D, i));
            ESig memory s = CurveSigner.secpRawSig(sk, d);
            uint256 sv = uint256(s.s) & ((uint256(1) << 255) - 1);
            assertGt(sv, 0, "s is zero");
            assertLe(sv, CurveSigner.SECP_HALF_N, "s not in the low half");
            uint8 v = uint8(uint256(s.s) >> 255) + 27;
            assertEq(ecrecover(d, v, s.r, bytes32(sv)), signer, "ecrecover");
            assertTrue(_verify(3, key, d, s, SOME_ACCOUNT), "raw signature rejected");
            ESig memory asTyped = ESig(4, "", "", s.r, s.s);
            assertFalse(_verify(4, key, d, asTyped, SOME_ACCOUNT), "raw signature accepted as EIP-712");
        }
    }

    /// @dev D stands for a readable EIP-712 structHash: kind 4 signs keccak256(0x1901 || domainSeparator || D).
    function test_GSIG_eip712_signsTheTypedDigestOfOneAccount() public view {
        uint256 sk = CurveModel.deriveKey(SEED, 3);
        address signer = vm.addr(sk);
        bytes memory key = CurveSigner.secpKey(sk);
        ESig memory s = CurveSigner.signTyped(sk, SOME_ACCOUNT, D);
        assertEq(s.kind, 4, "kind");
        bytes32 e = keccak256(abi.encodePacked(hex"1901", CurveSigner.domainSeparator(SOME_ACCOUNT), D));
        assertEq(CurveSigner.typedDigest(SOME_ACCOUNT, D), e, "typed digest");
        assertEq(CurveSigner.recover(e, s.r, s.s), signer, "recover");
        assertTrue(_verify(4, key, D, s, SOME_ACCOUNT), "typed signature rejected");
        assertFalse(_verify(4, key, D, s, OTHER_ACCOUNT), "typed signature accepted for another account");
        ESig memory asRaw = ESig(3, "", "", s.r, s.s);
        assertFalse(_verify(3, key, D, asRaw, SOME_ACCOUNT), "typed signature accepted as raw");
    }

    function test_GSIG_dispatcher_signsEveryKind() public view {
        for (uint8 kind = 1; kind <= 4; kind++) {
            uint256 sk = CurveModel.deriveKey(SEED, kind);
            ESig memory s = CurveSigner.sign(kind, sk, SOME_ACCOUNT, D);
            assertEq(s.kind, kind, "kind");
            assertTrue(_verify(kind, CurveSigner.keyOf(kind, sk), D, s, SOME_ACCOUNT), "signature rejected");
        }
    }

    // ============================================================================================= model

    function test_GENC_model_matchesTheCommitmentFormulas() public pure {
        for (uint8 n = 3; n <= 4; n++) {
            AccountSpec memory s = CurveModel.defaultSpec(SEED, n, [uint8(1), 2, 3, 4]);
            Acct memory a = CurveModel.build(s, IMPL);
            bytes memory pre = abi.encodePacked(uint8(0x10), n);
            for (uint256 j = 0; j < n; j++) {
                assertEq(a.keys[j].length, j < 2 ? 64 : 20, "key length");
                assertEq(a.slotHashes[j], keccak256(abi.encodePacked(uint8(j + 1), a.keys[j])), "slotHash");
                pre = abi.encodePacked(pre, a.slotHashes[j]);
            }
            if (n == 3) {
                assertEq(a.slotHashes[3], bytes32(0), "slot 3 of n = 3");
                assertEq(a.keys[3].length, 0, "key 3 of n = 3");
            }
            bytes32 root =
                keccak256(abi.encodePacked(uint8(0x12), uint32(1), s.keyIds[0], s.keyIds[1], bytes32(0), bytes32(0)));
            assertEq(a.pqRoot, root, "pqRoot");
            assertEq(a.x, keccak256(abi.encodePacked(uint8(0x11), root, s.salt)), "X");
            assertEq(a.c, keccak256(abi.encodePacked(pre, a.x)), "c");
            bytes32 ih = keccak256(CurveRef.cloneInitCode(IMPL));
            assertEq(
                a.addr,
                address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), NICK, a.c, ih))))),
                "create2 address"
            );
        }
    }

    function test_GENC_model_noReserveHasRootZero() public pure {
        AccountSpec memory s = CurveModel.defaultSpec(SEED, 3, [uint8(1), 1, 3, 0]);
        s.pqEpoch = 0;
        s.keyIds[0] = 0;
        s.keyIds[1] = 0;
        Acct memory a = CurveModel.build(s, IMPL);
        assertEq(a.pqRoot, bytes32(0), "root of the empty vector");
        assertEq(a.x, keccak256(abi.encodePacked(uint8(0x11), bytes32(0), s.salt)), "X with root zero");
    }

    // ===================================================================================== fixture state

    function test_fixture_createAccount_cloneAtCreate2WithInjectedState() public {
        AccountSpec memory s = CurveModel.defaultSpec(SEED, 4, [uint8(1), 2, 3, 4]);
        s.nonce = 7;
        s.updateNonce = 3;
        Acct memory a = _createAccount(s);
        _checkInjectedState(a, 7, 3);

        Acct memory b = _account3(keccak256("seed.self-test.n3"), 4, 3, 2);
        _checkInjectedState(b, 0, 0);
        assertEq(b.n, 3, "n");
    }

    function test_fixture_commitmentCheck_requiresRotatedAndHighBitsBind() public {
        Acct memory a = _account3(keccak256("seed.self-test.commitment"), 1, 2, 3);
        uint256 st = _state(a.addr);
        bytes32 ih = CurveRef.initHash(IMPL);
        assertTrue(CurveRef.commitmentHolds(st, a.c, a.addr, ih), "ROTATED branch");
        assertFalse(CurveRef.commitmentHolds(st & ~ROTATED, a.c, a.addr, ih), "ROTATED clear must fail");
        bytes32 highFlip = bytes32(uint256(a.c) ^ (uint256(1) << 64));
        assertFalse(CurveRef.commitmentHolds(st, highFlip, a.addr, ih), "high bit not bound");
        assertFalse(CurveRef.commitmentHolds(st & ~ROTATED, highFlip, a.addr, ih), "ROTATED clear + high flip");
        // With ROTATED only the 192 high bits are compared (spec 5.4).
        assertTrue(CurveRef.commitmentHolds(st, bytes32(uint256(a.c) ^ 1), a.addr, ih), "low bits compared");
    }

    function test_fixture_stateSetters_changeOnlyTheirField() public {
        Acct memory a = _account3(keccak256("seed.self-test.setters"), 1, 3, 4);
        AccountSnap memory before = _snap(a.addr);
        uint256 st = before.state;

        _setNonce(a.addr, uint64(NONCE_MAX));
        assertEq(_nonce(a.addr), NONCE_MAX, "nonce set");
        assertEq(_state(a.addr) >> 40, st >> 40, "nonce setter touched other bits");
        _setNonce(a.addr, 0);

        _setUpdateNonce(a.addr, type(uint16).max);
        assertEq(_updateNonce(a.addr), type(uint16).max, "updateNonce set");
        assertEq(_nonce(a.addr), 0, "updateNonce setter touched the nonce");
        assertEq(_state(a.addr) >> 56, st >> 56, "updateNonce setter touched the high bits");
        _setUpdateNonce(a.addr, 0);

        _setFlag(a.addr, LOCK | UPGRADED, true);
        assertEq(_flags(a.addr), ANCHORED | ROTATED | LOCK | UPGRADED, "flags set");
        _setFlag(a.addr, LOCK | UPGRADED, false);

        _setPqRoot(a.addr, keccak256("another root"));
        assertEq(_pqRootStored(a.addr), keccak256("another root"), "root set");
        _setPqRoot(a.addr, a.pqRoot);

        _assertUnchanged(a.addr, before);
        assertEq(CurveRef.stateAfterSpend(st), st + 1, "state after a spend");
        uint256 next = CurveRef.stateAfterConfig(st, keccak256("next c"));
        assertEq(CurveRef.updateNonceOf(next), CurveRef.updateNonceOf(st) + 1, "updateNonce after a change");
        assertEq(CurveRef.nonceOf(next), CurveRef.nonceOf(st), "nonce after a change");
        assertEq(CurveRef.commitmentHighOf(next), uint256(keccak256("next c")) >> 64, "commitment after a change");
        assertEq(CurveRef.flagsOf(next), CurveRef.flagsOf(st), "flags after a change");
    }

    // ======================================================================================== operations

    /// @dev Every pair of a four-slot account with all four kinds: the opening commits to c and both signatures
    /// verify over the spend digest of the spec formula.
    function test_GENC_spend_everyPairOpensAndSigns() public {
        Acct memory a = _account4(keccak256("seed.self-test.pairs"), 1, 2, 3, 4);
        ECall[] memory cs = CurveOps.oneCall(address(uint160(0xBEEF)), 1, hex"c0ffee");
        for (uint8 i0 = 0; i0 < 3; i0++) {
            for (uint8 i1 = i0 + 1; i1 < 4; i1++) {
                SpendOp memory op = _spendOp(a, i0, i1, cs);
                assertEq(GlauxRef.openingC(op.opening), a.c, "opening does not commit to c");
                bytes32 d =
                    CurveRef.spendDigest(a.addr, FIXTURE_CHAIN_ID, 0, DEFAULT_VALID_UNTIL, GlauxRef.callsHash(cs));
                assertEq(op.digest, d, "spend digest");
                VoteOp memory t = spendVoteOp(a.addr, FIXTURE_CHAIN_ID, 0, DEFAULT_VALID_UNTIL, GlauxRef.callsHash(cs));
                assertEq(t.digest, d, "voted spend digest");
                bytes32 m0 = CurveSigner.openingVoteMessage(a.addr, t, op.opening, 0);
                bytes32 m1 = CurveSigner.openingVoteMessage(a.addr, t, op.opening, 1);
                assertTrue(_verify(op.opening.kind0, op.opening.key0, m0, op.sig0, a.addr), "sig0");
                assertTrue(_verify(op.opening.kind1, op.opening.key1, m1, op.sig1, a.addr), "sig1");
            }
        }
    }

    function test_GENC_spendLayout_pointsAtEveryField() public {
        Acct memory a = _account4(keccak256("seed.self-test.layout"), 2, 1, 4, 3);
        ECall[] memory cs = new ECall[](2);
        cs[0] = ECall(address(uint160(0xBEEF)), 0, 1_000_000, hex"aabbcc");
        cs[1] = ECall(address(uint160(0xCAFE)), 0x1234, 1_000_000, "");
        SpendOp memory op = _spendOp(a, 0, 2, cs);
        bytes memory cd = _spendCalldata(op);
        SpendLayout memory l = CurveOps.spendLayout(op);

        assertEq(l.end, cd.length, "end");
        assertEq(bytes4(cd), bytes4(keccak256("glaux.spend")), "selector");
        assertEq(uint40(bytes5(_sub(cd, l.validUntilAt, 5))), DEFAULT_VALID_UNTIL, "validUntil");
        _checkOpeningBytes(cd, l.opening, op.opening);
        assertEq(l.sig0.at, l.opening.end, "sig0 start");
        _checkSigBytes(cd, l.sig0, op.sig0);
        assertEq(l.sig1.at, l.sig0.end, "sig1 start");
        _checkSigBytes(cd, l.sig1, op.sig1);
        assertEq(l.calls.countAt, l.sig1.end, "calls start");
        _checkCallsBytes(cd, l.calls, cs);
    }

    /// @dev After a mutation of a signed field, signSpend gives a new digest and signatures that verify over it.
    function test_GENC_signSpend_resignsAfterAMutation() public {
        Acct memory a = _account3(keccak256("seed.self-test.resign"), 3, 2, 1);
        SpendOp memory op = _spendOp(a, 1, 2, CurveOps.noCalls());
        bytes32 before = op.digest;
        op.validUntil = DEFAULT_VALID_UNTIL - 1;
        op.nonce = 9;
        CurveOps.signSpend(a, op);
        bytes32 d = CurveRef.spendDigest(a.addr, FIXTURE_CHAIN_ID, 9, DEFAULT_VALID_UNTIL - 1, keccak256(""));
        assertEq(op.digest, d, "digest after the mutation");
        assertTrue(op.digest != before, "digest unchanged");
        assertTrue(_verify(2, a.keys[1], openingVote(a.addr, d, op.opening, 0), op.sig0, a.addr), "sig0");
        assertTrue(_verify(1, a.keys[2], openingVote(a.addr, d, op.opening, 1), op.sig1, a.addr), "sig1");
    }

    function test_GENC_addRemoveReplace_buildSignedBlocksAndSuccessors() public {
        Acct memory a = _account3(keccak256("seed.self-test.config"), 1, 2, 3);
        _setUpdateNonce(a.addr, 5);
        uint256 newSk = CurveModel.deriveKey(keccak256("seed.self-test.config.new"), 0);

        ConfigOp memory addOp = _addOp(a, 0, 2, 2, newSk, keccak256("salt 1"));
        _checkConfigOp(a, addOp, 6);
        assertEq(addOp.next.n, 4, "n after ADD");
        assertEq(addOp.next.slotHashes[3], GlauxRef.slotHash(2, CurveSigner.p256Key(newSk)), "slot 3 after ADD");
        _checkConfigBytes(addOp);

        ConfigOp memory removeOp = CurveOps.remove(addOp.next, 1, 3, keccak256("salt 2"), 6);
        _checkConfigOp(addOp.next, removeOp, 7);
        assertEq(removeOp.next.n, 3, "n after REMOVE");
        assertEq(removeOp.next.slotHashes[3], bytes32(0), "slot 3 after REMOVE");
        assertEq(
            removeOp.next.c,
            GlauxRef.commitC(3, a.slotHashes, GlauxRef.commitX(a.pqRoot, keccak256("salt 2"))),
            "c after REMOVE"
        );
        _checkConfigBytes(removeOp);

        ConfigOp memory replaceOp = _replaceOp(a, 0, 1, 1, 4, newSk, keccak256("salt 3"));
        _checkConfigOp(a, replaceOp, 6);
        bytes32 replaced = GlauxRef.slotHash(4, CurveSigner.secpKey(newSk));
        assertEq(replaceOp.next.slotHashes[1], replaced, "slot 1 after REPLACE");
        assertEq(replaceOp.next.slotHashes[0], a.slotHashes[0], "slot 0 after REPLACE");
        _checkConfigBytes(replaceOp);

        // Requests that break the index rule are still built and signed, without a successor model.
        assertEq(CurveOps.add(addOp.next, 0, 1, 1, newSk, keccak256("salt 4"), 6).next.n, 0, "ADD with n = 4");
        assertEq(CurveOps.remove(a, 0, 1, keccak256("salt 5"), 5).next.n, 0, "REMOVE with n = 3");
        assertEq(CurveOps.replace(a, 0, 1, 3, 1, newSk, keccak256("salt 6"), 5).next.n, 0, "REPLACE index = n");
    }

    function test_GENC_byteMutations_copyAndPoint() public pure {
        bytes memory b = hex"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff01";
        bytes memory x = CurveOps.xorByte(b, 3, 0x80);
        assertEq(uint8(x[3]), 0x33 ^ 0x80, "xor");
        assertEq(uint8(b[3]), 0x33, "source changed");
        assertEq(CurveOps.appendByte(b, 7).length, b.length + 1, "append length");
        assertEq(uint8(CurveOps.appendByte(b, 7)[b.length]), 7, "appended byte");
        assertEq(CurveOps.wordAt(b, 1), bytes32(_sub(b, 1, 32)), "word");
    }

    // =========================================================================================== checkers

    function checkSlotHash(string calldata v) external view onlySelf {
        bytes32 got = GlauxRef.slotHash(uint8(R.readUint(v, ".pre.kind", 8)), R.readBytes(v, ".pre.key"));
        assertEq(got, R.readBytes32(v, ".expected.value"), R.readId(v, ".id"));
    }

    function checkKeyId(string calldata v) external view onlySelf {
        bytes32 got = CurveRef.keyId(R.readBytes32(v, ".pre.pk"));
        assertEq(got, R.readBytes32(v, ".expected.value"), R.readId(v, ".id"));
    }

    function checkPqRoot(string calldata v) external view onlySelf {
        bytes32 got = GlauxRef.pqRoot(uint32(R.readUint(v, ".pre.pqEpoch", 32)), _ids4(v, ".pre.keyIds"));
        assertEq(got, R.readBytes32(v, ".expected.value"), R.readId(v, ".id"));
    }

    function checkCommitX(string calldata v) external view onlySelf {
        bytes32 got = GlauxRef.commitX(R.readBytes32(v, ".pre.pqRoot"), R.readBytes32(v, ".pre.salt"));
        assertEq(got, R.readBytes32(v, ".expected.value"), R.readId(v, ".id"));
    }

    function checkCommitC(string calldata v) external view onlySelf {
        uint8 n = uint8(R.readUint(v, ".pre.n", 8));
        bytes32[] memory sh = R.readBytes32Array(v, ".pre.slotHashes", n);
        bytes32[4] memory sh4;
        for (uint256 j = 0; j < n; j++) {
            sh4[j] = sh[j];
        }
        bytes32 got = GlauxRef.commitC(n, sh4, R.readBytes32(v, ".pre.x"));
        assertEq(got, R.readBytes32(v, ".expected.value"), R.readId(v, ".id"));
    }

    function checkWithCommitment(string calldata v) external view onlySelf {
        uint256 got = CurveRef.withCommitment(R.readUint(v, ".pre.st", 256), R.readBytes32(v, ".pre.c"));
        assertEq(got, R.readUint(v, ".expected.value", 256), R.readId(v, ".id"));
    }

    function checkCheckCommitment(string calldata v) external view onlySelf {
        bool got = CurveRef.commitmentHolds(
            R.readUint(v, ".pre.st", 256),
            R.readBytes32(v, ".pre.c"),
            R.readAddress(v, ".pre.account"),
            R.readBytes32(v, ".pre.initHash")
        );
        assertEq(got, R.readBool(v, ".expected.value"), R.readId(v, ".id"));
    }

    function checkInitHash(string calldata v) external view onlySelf {
        address impl = R.readAddress(v, ".pre.impl");
        string memory id = R.readId(v, ".id");
        assertEq(CurveRef.cloneInitCode(impl), R.readBytes(v, ".expected.initCode"), id);
        assertEq(CurveRef.initHash(impl), R.readBytes32(v, ".expected.value"), id);
    }

    function checkCreate2Address(string calldata v) external view onlySelf {
        address got = GlauxRef.create2(NICK, R.readBytes32(v, ".pre.salt"), R.readBytes32(v, ".pre.initHash"));
        assertEq(got, R.readAddress(v, ".expected.value"), R.readId(v, ".id"));
    }

    function checkSpendDigest(string calldata v) external view onlySelf {
        uint256 chainId = R.readUint(v, ".pre.chainId", 256);
        uint64 nonce = uint64(R.readUint(v, ".pre.nonce", 64));
        uint40 validUntil = uint40(R.readUint(v, ".pre.validUntil", 40));
        bytes32 callsHash = R.readBytes32(v, ".pre.callsHash");
        string memory id = R.readId(v, ".id");
        assertEq(CurveRef.spendStructHash(chainId, nonce, validUntil, callsHash), _expected(v, "structHash"), id);
        bytes32 got = CurveRef.spendDigest(R.readAddress(v, ".pre.account"), chainId, nonce, validUntil, callsHash);
        assertEq(got, _expected(v, "value"), id);
    }

    function checkConfigDigest(string calldata v) external view onlySelf {
        uint16 updateNonce = uint16(R.readUint(v, ".pre.updateNonce", 16));
        uint8 op = uint8(R.readUint(v, ".pre.op", 8));
        uint8 index = uint8(R.readUint(v, ".pre.index", 8));
        bytes32 subject = R.readBytes32(v, ".pre.subject");
        bytes32 newSalt = R.readBytes32(v, ".pre.newSalt");
        address account = R.readAddress(v, ".pre.account");
        bytes32 structHash = CurveRef.configStructHash(updateNonce, op, index, subject, newSalt);
        assertEq(structHash, _expected(v, "structHash"), R.readId(v, ".id"));
        bytes32 got = CurveRef.configDigest(account, updateNonce, op, index, subject, newSalt);
        assertEq(got, _expected(v, "value"), R.readId(v, ".id"));
    }

    function checkDomainSeparator(string calldata v) external view onlySelf {
        address account = R.readAddress(v, ".pre.account");
        assertEq(CurveSigner.domainSeparator(account), _expected(v, "domainSeparator"), R.readId(v, ".id"));
    }

    function checkCallHash(string calldata v) external view onlySelf {
        ECall memory c = ECall(
            R.readAddress(v, ".pre.to"),
            R.readUint(v, ".pre.value", 256),
            uint32(R.readUint(v, ".pre.minCallGas", 32)),
            R.readBytes(v, ".pre.data")
        );
        assertEq(GlauxRef.callHash(c), _expected(v, "value"), R.readId(v, ".id"));
    }

    function checkCallsHash(string calldata v) external view onlySelf {
        ECall[] memory cs = _calls(v, ".pre.calls");
        assertEq(GlauxRef.callsHash(cs), _expected(v, "value"), R.readId(v, ".id"));
    }

    function checkClientDataJson(string calldata v) external view onlySelf {
        bytes memory got = GlauxRef.clientDataJSON(R.readBytes32(v, ".pre.digest"), R.readBytes(v, ".pre.fields"));
        assertEq(got, R.readBytes(v, ".expected.value"), R.readId(v, ".id"));
    }

    function checkWebauthnMessage(string calldata v) external view onlySelf {
        bytes32 got = CurveSigner.webauthnMessageRaw(
            R.readBytes(v, ".pre.authenticatorData"), R.readBytes(v, ".pre.clientDataJson")
        );
        assertEq(got, _expected(v, "value"), R.readId(v, ".id"));
    }

    function checkValidUntilEncoding(string calldata v) external view onlySelf returns (bool) {
        (bool ok, bytes memory want) = _okSlice(v);
        if (!ok) return false;
        uint40 value = uint40(R.readUint(v, ".expected.value.validUntil", 40));
        assertEq(GlauxEncoder.validUntil(value), want, R.readId(v, ".id"));
        return true;
    }

    function checkCurveOpeningEncoding(string calldata v) external view onlySelf returns (bool) {
        (bool ok, bytes memory want) = _okSlice(v);
        if (!ok) return false;
        string memory id = R.readId(v, ".id");
        EOpening memory e = _opening(v, ".expected.value");
        assertEq(GlauxEncoder.opening(e), want, id);
        assertEq(e.slotHashes[e.i0], GlauxRef.slotHash(e.kind0, e.key0), id);
        assertEq(e.slotHashes[e.i1], GlauxRef.slotHash(e.kind1, e.key1), id);
        assertEq(GlauxRef.openingC(e), R.readBytes32(v, ".expected.value.c"), id);
        return true;
    }

    function checkCurveSigEncoding(string calldata v) external view onlySelf returns (bool) {
        (bool ok, bytes memory want) = _okSlice(v);
        if (!ok) return false;
        ESig memory s = _sig(v, ".expected.value");
        assertEq(s.kind, R.readUint(v, ".pre.kind", 8), "kind");
        assertEq(GlauxEncoder.curveSig(s), want, R.readId(v, ".id"));
        return true;
    }

    function checkCallsEncoding(string calldata v) external view onlySelf returns (bool) {
        (bool ok, bytes memory want) = _okSlice(v);
        if (!ok) return false;
        string memory id = R.readId(v, ".id");
        ECall[] memory cs = _calls(v, ".expected.value.calls");
        assertEq(GlauxEncoder.calls(cs), want, id);
        assertEq(GlauxRef.callsHash(cs), R.readBytes32(v, ".expected.value.callsHash"), id);
        return true;
    }

    function checkUpdateBlockEncoding(string calldata v) external view onlySelf returns (bool) {
        (bool ok, bytes memory want) = _okSlice(v);
        if (!ok) return false;
        EUpdate memory u;
        u.op = uint8(R.readUint(v, ".expected.value.op", 8));
        // Op 4 (INIT_RESERVE) vectors are skipped: they encode the earlier block (newKeyIds only), while the block of
        // spec 5.6 also carries PqOpeningOld and the reserve proofs. This fixture does not build op 4:
        // test/config/InitReserveFixture.sol does, with a provisional proof layout that waits for the post-quantum
        // proof format.
        if (u.op == GlauxEncoder.INIT_RESERVE) return false;
        string memory id = R.readId(v, ".id");
        u.opening = _opening(v, ".expected.value.opening");
        u.sig0 = _sig(v, ".expected.value.sig0");
        u.sig1 = _sig(v, ".expected.value.sig1");
        u.index = uint8(R.readUint(v, ".expected.value.index", 8));
        u.pqRoot = R.readBytes32(v, ".expected.value.pqRoot");
        u.oldSalt = R.readBytes32(v, ".expected.value.oldSalt");
        u.newSalt = R.readBytes32(v, ".expected.value.newSalt");
        if (u.op == GlauxEncoder.REPLACE || u.op == GlauxEncoder.ADD) {
            u.newKind = uint8(R.readUint(v, ".expected.value.newKind", 8));
            u.newKey = R.readBytes(v, ".expected.value.newKey");
            u.newSig = _sig(v, ".expected.value.possessionSig");
        } else if (u.op == GlauxEncoder.SET_MODULE) {
            // Op 5 (OP_SET_MODULE): the tail is module(20) || moduleCodeHash(32) || initPolicyHash(32), 84 B.
            u.module = R.readAddress(v, ".expected.value.module");
            u.moduleCodeHash = R.readBytes32(v, ".expected.value.moduleCodeHash");
            u.initPolicyHash = R.readBytes32(v, ".expected.value.initPolicyHash");
        }
        assertEq(GlauxEncoder.updateBlock(u), want, id);
        assertEq(GlauxRef.openingC(u.opening), R.readBytes32(v, ".expected.value.opening.c"), id);
        return true;
    }

    function checkSigVerify(string calldata v) external view onlySelf {
        bool got = CurveSigner.verifyRef(
            P256_SOFT,
            uint8(R.readUint(v, ".pre.kind", 8)),
            R.readBytes(v, ".pre.key"),
            R.readBytes32(v, ".pre.digest"),
            _sig(v, ".pre.sig"),
            R.readAddress(v, ".pre.account")
        );
        assertEq(got, R.readBool(v, ".expected.valid"), R.readId(v, ".id"));
    }

    // =========================================================================================== helpers

    function _open(string memory path) internal view returns (Doc memory d) {
        d.text = string(vm.readFileBinary(string.concat(VECTORS, path)));
        (d.starts, d.ends) = R.splitArray(d.text, "vectors");
        assertGt(d.starts.length, 0, string.concat("no vectors in ", path));
    }

    function _at(Doc memory d, uint256 i) internal pure returns (string memory) {
        return R.slice(d.text, d.starts[i], d.ends[i]);
    }

    function _expected(string memory v, string memory key) internal pure returns (bytes32) {
        return R.readBytes32(v, R.child(".expected", key));
    }

    function _ids4(string memory v, string memory path) internal pure returns (bytes32[4] memory ids) {
        bytes32[] memory a = R.readBytes32Array(v, path, 4);
        for (uint256 j = 0; j < 4; j++) {
            ids[j] = a[j];
        }
    }

    /// @dev For an "ok" codec vector: true and calldata[offset:end] (end is absolute); false otherwise.
    function _okSlice(string memory v) internal pure returns (bool ok, bytes memory want) {
        if (keccak256(bytes(R.readString(v, ".expected.status"))) != keccak256("ok")) return (false, want);
        bytes memory cd = R.readBytes(v, ".calldata");
        uint256 from = R.readUint(v, ".pre.offset", 32);
        uint256 end = R.readUint(v, ".expected.end", 32);
        return (true, _sub(cd, from, end - from));
    }

    function _sig(string memory v, string memory path) internal pure returns (ESig memory s) {
        s.kind = uint8(R.readUint(v, R.child(path, "kind"), 8));
        s.authenticatorData = R.readBytes(v, R.child(path, "authenticatorData"));
        s.fields = R.readBytes(v, R.child(path, "clientDataFields"));
        s.r = R.readBytes32(v, R.child(path, "word0"));
        s.s = R.readBytes32(v, R.child(path, "word1"));
    }

    function _opening(string memory v, string memory path) internal pure returns (EOpening memory e) {
        e.n = uint8(R.readUint(v, R.child(path, "n"), 8));
        e.i0 = uint8(R.readUint(v, R.child(path, "i0"), 8));
        e.i1 = uint8(R.readUint(v, R.child(path, "i1"), 8));
        e.kind0 = uint8(R.readUint(v, R.child(path, "kind0"), 8));
        e.key0 = R.readBytes(v, R.child(path, "key0"));
        e.kind1 = uint8(R.readUint(v, R.child(path, "kind1"), 8));
        e.key1 = R.readBytes(v, R.child(path, "key1"));
        bytes32[] memory sh = R.readBytes32Array(v, R.child(path, "slotHashes"), e.n);
        for (uint256 j = 0; j < e.n; j++) {
            e.slotHashes[j] = sh[j];
        }
        e.x = R.readBytes32(v, R.child(path, "x"));
    }

    function _calls(string memory v, string memory path) internal view returns (ECall[] memory cs) {
        cs = new ECall[](R.objectArrayLength(v, path));
        for (uint256 i = 0; i < cs.length; i++) {
            string memory p = R.index(path, i);
            cs[i] = ECall(
                R.readAddress(v, R.child(p, "to")),
                R.readUint(v, R.child(p, "value"), 256),
                uint32(R.readUint(v, R.child(p, "minCallGas"), 32)),
                R.readBytes(v, R.child(p, "data"))
            );
        }
    }

    function _sub(bytes memory b, uint256 from, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = b[from + i];
        }
    }

    function _verify(uint8 kind, bytes memory key, bytes32 d, ESig memory s, address account)
        internal
        view
        returns (bool)
    {
        return CurveSigner.verifyRef(P256_SOFT, kind, key, d, s, account);
    }

    function _p256Raw(bytes32 h, bytes32 r, bytes32 s, bytes memory key) internal view returns (bool) {
        (bool ok, bytes memory ret) = P256_SOFT.staticcall(abi.encodePacked(h, r, s, key));
        return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
    }

    function _checkWebauthnSized(uint256 sk, bytes memory key, uint256 adLen, uint256 cfLen, bool accepted)
        internal
        view
    {
        ESig memory s = CurveSigner.webauthnSigSized(sk, D, adLen, cfLen);
        assertEq(s.authenticatorData.length, adLen, "adLen");
        assertEq(s.fields.length, cfLen, "cfLen");
        bytes32 m = CurveSigner.webauthnMessage(D, s.authenticatorData, s.fields);
        assertTrue(_p256Raw(m, s.r, s.s, key), "message signature invalid");
        assertEq(_verify(2, key, D, s, SOME_ACCOUNT), accepted, "length rule");
    }

    function _checkInjectedState(Acct memory a, uint64 nonce, uint16 updateNonce) internal view {
        assertEq(a.addr.code, CurveRef.cloneRuntime(IMPL), "clone runtime");
        assertEq(a.addr.code.length, 52, "clone runtime length");
        assertEq(CurveRef.cloneInitCode(IMPL).length, 62, "clone creation code length");
        uint256 st = _state(a.addr);
        assertEq(st, CurveRef.anchoredState(nonce, updateNonce, a.c), "state word");
        assertEq(_nonce(a.addr), nonce, "nonce");
        assertEq(_updateNonce(a.addr), updateNonce, "updateNonce");
        assertEq(_flags(a.addr), ANCHORED | ROTATED, "flags");
        assertEq(st & (LOCK | MODE_PQ | UPGRADED | RESERVED_BITS), 0, "LOCK, MODE_PQ, UPGRADED or reserved bits on");
        assertEq(_commitmentHigh(a.addr), uint256(a.c) >> 64, "commitmentHigh");
        assertEq(_pqRootStored(a.addr), a.pqRoot, "PQ_ROOT_SLOT");
    }

    function _checkConfigOp(Acct memory a, ConfigOp memory op, uint16 signedNonce) internal view {
        EUpdate memory u = op.u;
        assertEq(op.updateNonce, signedNonce, "signed updateNonce");
        bool withKey = u.op == GlauxEncoder.REPLACE || u.op == GlauxEncoder.ADD;
        assertEq(op.subject, withKey ? GlauxRef.slotHash(u.newKind, u.newKey) : bytes32(0), "subject");
        bytes32 d = CurveRef.configDigest(a.addr, signedNonce, u.op, u.index, op.subject, u.newSalt);
        assertEq(op.digest, d, "config digest");
        assertEq(u.pqRoot, a.pqRoot, "pqRoot field");
        assertEq(u.oldSalt, a.salt, "oldSalt field");
        assertEq(GlauxRef.commitX(u.pqRoot, u.oldSalt), u.opening.x, "X of pqRoot and oldSalt");
        assertEq(GlauxRef.openingC(u.opening), a.c, "opening does not commit to c");
        VoteOp memory t = configVoteOp(a.addr, signedNonce, u.op, u.index, op.subject, u.newSalt);
        assertEq(t.digest, d, "voted config digest");
        bytes32 m0 = CurveSigner.openingVoteMessage(a.addr, t, u.opening, 0);
        bytes32 m1 = CurveSigner.openingVoteMessage(a.addr, t, u.opening, 1);
        assertTrue(_verify(u.opening.kind0, u.opening.key0, m0, u.sig0, a.addr), "sig0");
        assertTrue(_verify(u.opening.kind1, u.opening.key1, m1, u.sig1, a.addr), "sig1");
        if (withKey) {
            // Kinds 1 to 3 sign the CONFIG digest, kind 4 the CONFIG struct itself under the EIP-712 domain.
            bytes32 p = u.newKind == CurveSigner.KIND_SECP256K1_EIP712
                ? CurveRef.configStructHash(signedNonce, u.op, u.index, op.subject, u.newSalt)
                : d;
            assertTrue(_verify(u.newKind, u.newKey, p, u.newSig, a.addr), "possession");
        }
        assertEq(op.next.addr, a.addr, "successor address");
        bytes32 x = GlauxRef.commitX(u.pqRoot, u.newSalt);
        assertEq(op.next.c, GlauxRef.commitC(op.next.n, op.next.slotHashes, x), "successor c");
    }

    function _checkConfigBytes(ConfigOp memory op) internal pure {
        bytes memory cd = CurveOps.encodeConfig(op);
        ConfigLayout memory l = CurveOps.configLayout(op.u);
        EUpdate memory u = op.u;
        assertEq(l.end, cd.length, "end");
        assertEq(bytes4(cd), bytes4(keccak256("glaux.config")), "selector");
        _checkOpeningBytes(cd, l.opening, u.opening);
        _checkSigBytes(cd, l.sig0, u.sig0);
        _checkSigBytes(cd, l.sig1, u.sig1);
        assertEq(l.opAt, l.sig1.end, "op offset");
        assertEq(uint8(cd[l.opAt]), u.op, "op");
        assertEq(uint8(cd[l.indexAt]), u.index, "index");
        assertEq(CurveOps.wordAt(cd, l.pqRootAt), u.pqRoot, "pqRoot");
        assertEq(CurveOps.wordAt(cd, l.oldSaltAt), u.oldSalt, "oldSalt");
        assertEq(CurveOps.wordAt(cd, l.newSaltAt), u.newSalt, "newSalt");
        assertEq(l.tailAt, l.newSaltAt + 32, "tail offset");
        if (u.op == GlauxEncoder.REPLACE || u.op == GlauxEncoder.ADD) {
            assertEq(uint8(cd[l.newKindAt]), u.newKind, "newKind");
            assertEq(_sub(cd, l.newKeyAt, u.newKey.length), u.newKey, "newKey");
            _checkSigBytes(cd, l.newSig, u.newSig);
        } else {
            assertEq(l.end, l.tailAt, "REMOVE has no tail");
        }
    }

    function _checkOpeningBytes(bytes memory cd, OpeningLayout memory l, EOpening memory e) internal pure {
        assertEq(uint8(cd[l.hdrAt]), uint8(GlauxEncoder.hdrByte(e.n, e.i0, e.i1)), "hdr");
        for (uint256 j = 0; j < e.n; j++) {
            if (j == e.i0) {
                assertEq(uint8(cd[l.slotAt[j]]), e.kind0, "kind0");
                assertEq(_sub(cd, l.slotAt[j] + 1, e.key0.length), e.key0, "key0");
            } else if (j == e.i1) {
                assertEq(uint8(cd[l.slotAt[j]]), e.kind1, "kind1");
                assertEq(_sub(cd, l.slotAt[j] + 1, e.key1.length), e.key1, "key1");
            } else {
                assertEq(CurveOps.wordAt(cd, l.slotAt[j]), e.slotHashes[j], "opaque slotHash");
            }
        }
        assertEq(CurveOps.wordAt(cd, l.xAt), e.x, "X");
        assertEq(l.end, l.xAt + 32, "opening end");
    }

    function _checkSigBytes(bytes memory cd, SigLayout memory l, ESig memory s) internal pure {
        if (s.kind == 2) {
            assertEq(uint8(cd[l.adLenAt]), s.authenticatorData.length, "adLen");
            assertEq(_sub(cd, l.adAt, s.authenticatorData.length), s.authenticatorData, "authenticatorData");
            assertEq(uint16(bytes2(_sub(cd, l.cfLenAt, 2))), s.fields.length, "cfLen");
            assertEq(_sub(cd, l.fieldsAt, s.fields.length), s.fields, "fields");
        } else {
            assertEq(l.rAt, l.at, "r offset");
        }
        assertEq(CurveOps.wordAt(cd, l.rAt), s.r, "r");
        assertEq(CurveOps.wordAt(cd, l.sAt), s.s, "s");
        assertEq(l.end, l.sAt + 32, "sig end");
    }

    function _checkCallsBytes(bytes memory cd, CallsLayout memory l, ECall[] memory cs) internal pure {
        assertEq(uint8(cd[l.countAt]), cs.length, "count");
        for (uint256 i = 0; i < cs.length; i++) {
            bytes memory value = GlauxEncoder.valueBytes(cs[i].value);
            assertEq(address(bytes20(_sub(cd, l.toAt[i], 20))), cs[i].to, "to");
            assertEq(uint8(cd[l.vlenAt[i]]), value.length, "vlen");
            assertEq(_sub(cd, l.valueAt[i], value.length), value, "value");
            assertEq(uint32(bytes4(_sub(cd, l.dlenAt[i] - 4, 4))), cs[i].minCallGas, "minCallGas");
            assertEq(uint24(bytes3(_sub(cd, l.dlenAt[i], 3))), cs[i].data.length, "dlen");
            assertEq(_sub(cd, l.dataAt[i], cs[i].data.length), cs[i].data, "data");
        }
        assertEq(l.end, cd.length, "calls end");
    }
}

/// @notice Implementation behind the probe clone: one storage write in the delegated frame, then a CALL out.
contract ProbeDelegateImpl {
    bytes32 internal constant SLOT = keccak256("glaux.test.curve.probe-slot");

    function run(address callee) external {
        bytes32 slot = SLOT;
        assembly ("memory-safe") {
            sstore(slot, 1)
        }
        ProbeCallee(callee).ping();
    }
}

/// @notice Target of the CALL made from the delegated frame.
contract ProbeCallee {
    uint256 public pings;

    function ping() external {
        pings += 1;
    }
}

/// @notice Writes one storage slot, then reverts or not.
contract ProbeStorageWriter {
    uint256 public value;

    function set(uint256 v, bool fail) external {
        value = v;
        require(!fail, "ProbeStorageWriter: revert after the write");
    }
}

/// @notice Qualifies the helpers of CurveTokenWorld without the account implementation: the ERC-20 fixture at TOKEN,
/// the external-state comparison (each single change is seen), the token effects read from a batch, the storage check
/// of a rejected call, and the state-diff shape of a DELEGATECALL from a clone (DELEGATE-ACCESSOR-1).
contract CurveTokenWorldSelfTest is CurveTokenWorld {
    address internal constant HOLDER = address(uint160(uint256(keccak256("glaux.test.curve.self.holder"))));
    address internal constant WATCHED = address(uint160(uint256(keccak256("glaux.test.curve.self.watched"))));
    address internal constant PROBE_CLONE = address(uint160(uint256(keccak256("glaux.test.curve.self.clone"))));

    /// @dev No account implementation: the chain environment and the ERC-20 fixture only.
    function setUp() public override {
        _installCurveEnvironment();
        _installToken();
    }

    modifier onlySelf() {
        require(msg.sender == address(this), "self-test: internal entry");
        _;
    }

    // DELEGATE-ACCESSOR-1 positive probe: a clone with the runtime of spec 5.1 delegating to a test implementation.
    // The recorder shows exactly one DELEGATECALL, with account = the implementation and accessor = the caller of the
    // clone, its storage write attributed to the clone; no DELEGATECALL has the clone as accessor (a negative built
    // on that would be vacuous); the CALL made from the delegated frame has the clone as accessor.
    function test_fixture_stateDiff_cloneDelegateCallSeenAsCodeAndCaller() public {
        ProbeDelegateImpl impl = new ProbeDelegateImpl();
        ProbeCallee callee = new ProbeCallee();
        vm.etch(PROBE_CLONE, CurveRef.cloneRuntime(address(impl)));
        bytes32 slot = keccak256("glaux.test.curve.probe-slot");

        vm.startStateDiffRecording();
        _callOkInDiff(PROBE_CLONE, 0, abi.encodeCall(ProbeDelegateImpl.run, (address(callee))));
        VmSafe.AccountAccess[] memory acc = vm.stopAndReturnStateDiff();

        uint256 delegates;
        uint256 delegatesFromClone;
        uint256 callsFromClone;
        uint256 cloneWrites;
        for (uint256 i = 0; i < acc.length; i++) {
            VmSafe.AccountAccess memory x = acc[i];
            if (x.kind == VmSafe.AccountAccessKind.DelegateCall) {
                if (x.accessor == PROBE_CLONE) delegatesFromClone++;
                if (x.account == address(impl) && x.accessor == address(this)) {
                    delegates++;
                    for (uint256 j = 0; j < x.storageAccesses.length; j++) {
                        assertEq(x.storageAccesses[j].account, PROBE_CLONE, "probe: delegated access not on the clone");
                        if (x.storageAccesses[j].isWrite && x.storageAccesses[j].slot == slot) cloneWrites++;
                    }
                }
            } else if (x.kind == VmSafe.AccountAccessKind.Call && x.accessor == PROBE_CLONE) {
                assertEq(x.account, address(callee), "probe: CALL from the delegated frame");
                callsFromClone++;
            }
        }
        assertEq(delegates, 1, "probe: DELEGATECALL not seen as (code, caller of the clone)");
        assertEq(delegatesFromClone, 0, "probe: DELEGATECALL seen with the clone as accessor");
        assertEq(cloneWrites, 1, "probe: delegated write not attributed to the clone");
        assertEq(callsFromClone, 1, "probe: CALL from the delegated frame not seen with the clone as accessor");
        assertEq(uint256(vm.load(PROBE_CLONE, slot)), 1, "probe: write did not land in the clone");
        assertEq(callee.pings(), 1, "probe: callee not reached");
    }

    // The external-state comparison sees each single change: account, sink and spender token balances, the allowance
    // and a watched ETH balance; with no change it reports nothing.
    function test_fixture_externalDiff_detectsEachChange() public {
        _fundTokens(HOLDER);
        vm.deal(WATCHED, 1 ether);
        address[] memory w = new address[](1);
        w[0] = WATCHED;
        ExternalSnap memory s = _externalSnap(HOLDER, w);
        assertEq(s.allowance, ALLOWANCE_BEFORE, "setup: allowance");
        assertEq(s.accountTokens, TOKEN_FUND, "setup: token balance");
        assertEq(bytes(_externalDiff(s)).length, 0, "no change reported as a change");

        uint256 base = vm.snapshotState();
        _token().fixtureSetBalance(HOLDER, TOKEN_FUND - 1);
        assertEq(_externalDiff(s), "external: account token balance");
        assertTrue(vm.revertToState(base), "setup: revert");

        base = vm.snapshotState();
        _token().fixtureSetBalance(TOKEN_SINK, 1);
        assertEq(_externalDiff(s), "external: sink token balance");
        assertTrue(vm.revertToState(base), "setup: revert");

        base = vm.snapshotState();
        _token().fixtureSetBalance(TOKEN_SPENDER, 1);
        assertEq(_externalDiff(s), "external: spender token balance");
        assertTrue(vm.revertToState(base), "setup: revert");

        base = vm.snapshotState();
        _token().fixtureSetAllowance(HOLDER, TOKEN_SPENDER, TOKEN_APPROVED);
        assertEq(_externalDiff(s), "external: allowance");
        assertTrue(vm.revertToState(base), "setup: revert");

        base = vm.snapshotState();
        vm.deal(WATCHED, 2 ether);
        assertGt(bytes(_externalDiff(s)).length, 0, "ETH change not reported");
        assertTrue(vm.revertToState(base), "setup: revert");

        assertEq(bytes(_externalDiff(s)).length, 0, "restored state reported as a change");
    }

    // The token calls of a batch, run by the holder, give exactly the effects that _tokenEffects reads from the batch,
    // and those effects differ from the state before (the comparison after a rejection is not vacuous).
    function test_fixture_tokenCalls_effectsMatchTheBatch() public {
        _fundTokens(HOLDER);
        ECall[] memory cs = _withTokenCalls(CurveOps.oneCall(WATCHED, 1, ""));
        assertEq(cs.length, 3, "batch length");
        ExternalSnap memory before = _externalSnap(HOLDER, new address[](0));
        for (uint256 i = 0; i < cs.length; i++) {
            if (cs[i].to != TOKEN) continue;
            vm.prank(HOLDER);
            (bool ok, bytes memory ret) = TOKEN.call(cs[i].data);
            assertTrue(ok, "token call failed");
            assertEq(ret, abi.encode(true), "token call result");
        }
        TokenEffects memory e = _assertTokenEffects(before, cs);
        assertEq(e.approvals, 1, "approvals");
        assertEq(e.transfers, 1, "transfers");
        assertEq(e.approved, TOKEN_APPROVED, "approved amount");
        assertEq(e.sent, TOKEN_SENT, "sent amount");
        assertTrue(TOKEN_APPROVED != ALLOWANCE_BEFORE, "approved amount equals the armed allowance");
        assertGt(bytes(_externalDiff(before)).length, 0, "token calls left no trace");
    }

    // The storage check of a rejected call passes on a write undone by the revert and fails on a write that stays.
    function test_fixture_noStorageEffect_passesOnUndoneWriteAndFailsOnKeptWrite() public {
        ProbeStorageWriter writer = new ProbeStorageWriter();
        bytes memory err = abi.encodeWithSignature("Error(string)", "ProbeStorageWriter: revert after the write");
        vm.startStateDiffRecording();
        _expectRevert(address(writer), 0, abi.encodeCall(ProbeStorageWriter.set, (5, true)), err);
        uint256 writes = _assertNoStorageEffect(vm.stopAndReturnStateDiff(), address(writer));
        assertEq(writes, 1, "undone write not seen");

        try this.keptWriteIsRejected(address(writer)) {
            assertTrue(false, "a kept write passed the storage check");
        } catch {}
        assertEq(writer.value(), 0, "setup: kept write leaked out of the check");
    }

    /// @dev Makes a write that stays, then runs the storage check, which must fail (this call then reverts).
    function keptWriteIsRejected(address writer) external onlySelf {
        vm.startStateDiffRecording();
        _callOkInDiff(writer, 0, abi.encodeCall(ProbeStorageWriter.set, (5, false)));
        _assertNoStorageEffect(vm.stopAndReturnStateDiff(), writer);
    }
}

/// @notice Emits an Executed-shaped log (anonymous LOG1, topic d, no data) and reverts. Reached by DELEGATECALL from
/// LogFrameFakeAccount the log carries the fake account as emitter; reached by CALL it carries this contract.
contract LogFrameEmitter {
    function emitAndRevert(bytes32 d) external {
        assembly ("memory-safe") {
            log1(0, 0, d)
        }
        revert("LogFrameEmitter: reverted after the log");
    }
}

/// @notice Stands in for an account in the log-frame self-test, with no account code. Each entry succeeds; the
/// Executed-shaped log of `d` comes from its own frame, from a CALL to itself that reverts, from a DELEGATECALL that
/// reverts, or (control) from its own frame after another contract reverted in a CALL.
contract LogFrameFakeAccount {
    LogFrameEmitter public immutable emitter;

    constructor() {
        emitter = new LogFrameEmitter();
    }

    /// @notice The log in the main frame, with no reverted subframe.
    function emitHere(bytes32 d) external {
        _log(d);
    }

    /// @notice A CALL to itself emits the log and reverts; the failure is ignored and the entry succeeds.
    function emitInRevertedSelfCall(bytes32 d) external {
        (bool ok,) = address(this).call(abi.encodeCall(this.emitAndRevert, (d)));
        require(!ok, "LogFrameFakeAccount: the self-call did not revert");
    }

    /// @notice A DELEGATECALL emits the log as this contract and reverts; the failure is ignored.
    function emitInRevertedDelegateCall(bytes32 d) external {
        (bool ok,) = address(emitter).delegatecall(abi.encodeCall(LogFrameEmitter.emitAndRevert, (d)));
        require(!ok, "LogFrameFakeAccount: the delegatecall did not revert");
    }

    /// @notice Control: another contract emits and reverts in a CALL, then the log in the main frame.
    function emitHereAfterForeignRevert(bytes32 d) external {
        (bool ok,) = address(emitter).call(abi.encodeCall(LogFrameEmitter.emitAndRevert, (d)));
        require(!ok, "LogFrameFakeAccount: the foreign call did not revert");
        _log(d);
    }

    function emitAndRevert(bytes32 d) external {
        _log(d);
        revert("LogFrameFakeAccount: reverted after the log");
    }

    function _log(bytes32 d) private {
        assembly ("memory-safe") {
            log1(0, 0, d)
        }
    }
}

/// @notice Qualifies the reverted-frame check of the log helpers (`_recordedLogs`) on a fake account, without the
/// account artifact. Foundry keeps the logs of reverted frames, so a log that only a reverted CALL to the account or
/// a reverted DELEGATECALL emitted would pass `_expectExecuted` on its own; the check must make it fail, under
/// `_callOk` and under a state diff opened by the caller (`_callOkInDiff`). The same log emitted in the main frame
/// passes, also after a reverted CALL to another contract. A read without a noted state diff, or with only the note of
/// an earlier recording, fails.
contract CurveLogFramesSelfTest is CurveFixture {
    bytes32 internal constant LOG_D = keccak256("glaux.test.curve.log-frames");
    string internal constant ERR_ACCOUNT_CALL = "logs: a reverted call to the account may have emitted logs";
    string internal constant ERR_DELEGATION = "logs: a reverted DELEGATECALL or CALLCODE may have emitted the logs";
    string internal constant ERR_NOT_NOTED = "logs: no state diff noted for the recorded calls";

    LogFrameFakeAccount internal fake;

    modifier onlySelf() {
        require(msg.sender == address(this), "self-test: internal entry");
        _;
    }

    /// @dev No account implementation, no Nick, no verifier: the fake account only.
    function setUp() public override {
        _installCurveEnvironment();
        fake = new LogFrameFakeAccount();
    }

    // ------------------------------------------------------------------------------------------- negatives

    function test_logFrames_callOk_logOnlyInRevertedSelfCall_fails() public {
        bytes memory data = abi.encodeCall(LogFrameFakeAccount.emitInRevertedSelfCall, (LOG_D));
        _assertRecordingAloneLooksExecuted(data);
        _assertFailsWith(abi.encodeCall(this.h_callOkThenExecuted, (data)), ERR_ACCOUNT_CALL);
    }

    function test_logFrames_callOk_logOnlyInRevertedDelegateCall_fails() public {
        bytes memory data = abi.encodeCall(LogFrameFakeAccount.emitInRevertedDelegateCall, (LOG_D));
        _assertRecordingAloneLooksExecuted(data);
        _assertFailsWith(abi.encodeCall(this.h_callOkThenExecuted, (data)), ERR_DELEGATION);
    }

    function test_logFrames_callersDiff_logOnlyInRevertedSelfCall_fails() public {
        bytes memory data = abi.encodeCall(LogFrameFakeAccount.emitInRevertedSelfCall, (LOG_D));
        _assertFailsWith(abi.encodeCall(this.h_inDiffThenExecuted, (data)), ERR_ACCOUNT_CALL);
    }

    function test_logFrames_callersDiff_logOnlyInRevertedDelegateCall_fails() public {
        bytes memory data = abi.encodeCall(LogFrameFakeAccount.emitInRevertedDelegateCall, (LOG_D));
        _assertFailsWith(abi.encodeCall(this.h_inDiffThenExecuted, (data)), ERR_DELEGATION);
    }

    function test_logFrames_callWithoutNotedDiff_fails() public {
        bytes memory data = abi.encodeCall(LogFrameFakeAccount.emitHere, (LOG_D));
        _assertFailsWith(abi.encodeCall(this.h_unnotedThenExecuted, (data)), ERR_NOT_NOTED);
    }

    function test_logFrames_noteOfEarlierRecording_fails() public {
        bytes memory data = abi.encodeCall(LogFrameFakeAccount.emitHere, (LOG_D));
        _assertFailsWith(abi.encodeCall(this.h_staleNoteThenExecuted, (data)), ERR_NOT_NOTED);
    }

    // ------------------------------------------------------------------------------------------- positives

    function test_logFrames_callOk_logInMainFrame_passes() public {
        this.h_callOkThenExecuted(abi.encodeCall(LogFrameFakeAccount.emitHere, (LOG_D)));
    }

    function test_logFrames_callersDiff_logInMainFrame_passes() public {
        this.h_inDiffThenExecuted(abi.encodeCall(LogFrameFakeAccount.emitHere, (LOG_D)));
    }

    function test_logFrames_callOk_revertedCallToAnotherContract_passes() public {
        this.h_callOkThenExecuted(abi.encodeCall(LogFrameFakeAccount.emitHereAfterForeignRevert, (LOG_D)));
    }

    // -------------------------------------------------------------------------------------------- wrappers

    /// @dev The ordinary form: `_recordLogs`, `_callOk`, then the log check.
    function h_callOkThenExecuted(bytes calldata data) external onlySelf {
        _recordLogs();
        _callOk(address(fake), 0, data);
        _expectExecuted(address(fake), LOG_D);
    }

    /// @dev The form for a caller with its own state diff: `_callOkInDiff`, `_stopAndNoteLogFrames`, the log check.
    function h_inDiffThenExecuted(bytes calldata data) external onlySelf {
        _recordLogs();
        vm.startStateDiffRecording();
        _callOkInDiff(address(fake), 0, data);
        _stopAndNoteLogFrames();
        _expectExecuted(address(fake), LOG_D);
    }

    /// @dev A raw call whose state diff nobody noted.
    function h_unnotedThenExecuted(bytes calldata data) external onlySelf {
        _recordLogs();
        (bool ok,) = address(fake).call(data);
        require(ok, "self-test: the fake call reverted");
        _expectExecuted(address(fake), LOG_D);
    }

    /// @dev A noted call before `_recordLogs`, then a raw call: the earlier note must not cover the new recording.
    function h_staleNoteThenExecuted(bytes calldata data) external onlySelf {
        _callOk(address(fake), 0, data);
        _recordLogs();
        (bool ok,) = address(fake).call(data);
        require(ok, "self-test: the fake call reverted");
        _expectExecuted(address(fake), LOG_D);
    }

    // --------------------------------------------------------------------------------------------- helpers

    /// @dev Without the check the negative would pass: read raw, the recording of `data` holds exactly one log of
    /// the fake account, the Executed-shaped log of the reverted subframe.
    function _assertRecordingAloneLooksExecuted(bytes memory data) internal {
        vm.recordLogs();
        (bool ok,) = address(fake).call(data);
        assertTrue(ok, "setup: the fake call reverted");
        VmSafe.Log[] memory all = vm.getRecordedLogs();
        uint256 k;
        for (uint256 i = 0; i < all.length; i++) {
            if (all[i].emitter != address(fake)) continue;
            _assertExecutedLog(all[i], LOG_D);
            k++;
        }
        assertEq(k, 1, "setup: the log of the reverted subframe is not in the recording");
    }

    /// @dev The wrapped check must fail with exactly `err`. A failed forge-std assertion reverts with the cheatcode
    /// error CheatcodeError(string); Error(string) and the bare message are accepted too.
    function _assertFailsWith(bytes memory wrapped, string memory err) internal {
        (bool ok, bytes memory data) = address(this).call(wrapped);
        assertFalse(ok, "self-test: the log check passed");
        bytes32 h = keccak256(data);
        bool exact = h == keccak256(abi.encodeWithSignature("CheatcodeError(string)", err))
            || h == keccak256(abi.encodeWithSignature("Error(string)", err)) || h == keccak256(bytes(err));
        if (!exact) emit log_named_bytes("revert data", data);
        assertTrue(exact, "self-test: the log check failed with another message");
    }
}
