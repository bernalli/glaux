// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {
    HarnessTest,
    GlauxEncoder,
    GlauxRef,
    GlauxGen,
    EOpening,
    ESig,
    ECall,
    EUpdate,
    EHashOpening,
    EPqSig,
    EPqOpening,
    ECert,
    Rng
} from "../lib/GlauxEncoder.sol";
import {Expect} from "../lib/Expect.sol";
import {ILibHarness, OpOut} from "../harness/ILibHarness.sol";
import {ILibHarnessPq, PqOpeningOut} from "../harness/ILibHarnessPq.sol";
import {ILibHarnessPure} from "../harness/ILibHarnessPure.sol";
import {
    HTAG_U8,
    HTAG_U16,
    HTAG_U24,
    HTAG_U32,
    HTAG_U40,
    HTAG_B20,
    HTAG_B32,
    HTAG_VALID_UNTIL,
    HTAG_HDR,
    HTAG_CURVE_OPENING,
    HTAG_CURVE_SIG,
    HTAG_CALLS,
    HTAG_CALLS_HASH,
    HTAG_UPDATE_BLOCK,
    HTAG_HASH_OPENING,
    HTAG_PQ_SIG,
    HTAG_PQ_PAIR,
    HTAG_K_UPDATE_SPEND,
    HTAG_K_PQ_CERT,
    HTAG_K_MIGRA,
    HTAG_OP,
    HTAG_PQ_OPENING,
    HTAG_OP_MODE_PQ,
    HTAG_UPDATE_HEAD
} from "../harness/HarnessTags.sol";
import {
    SPEND_TYPEHASH,
    CALL_TYPEHASH,
    USEROP_TYPEHASH,
    MESSAGE_TYPEHASH,
    CONFIG_TYPEHASH,
    PQCERT_TYPEHASH,
    MIGRA_TYPEHASH,
    PQSPEND_TYPEHASH,
    PQMODULE_TYPEHASH,
    CONFIG_VOTE_TYPEHASH,
    RESERVE_CONFIG_VOTE_TYPEHASH,
    SPEND_VOTE_TYPEHASH,
    USEROP_VOTE_TYPEHASH,
    MESSAGE_VOTE_TYPEHASH,
    DOMAIN_TYPEHASH
} from "../../src/lib/GlauxConstants.sol";
import {PQ_OPENING_LEN} from "../../src/lib/GlauxConstants.sol";

/// @notice The post-quantum parts of the pure libraries (spec 5.3 root checks, 5.6 PqOpening and the PQ operations,
/// 5.7 PqSpend family, 6.2 openPq, 11.1 opening grammar/signature length and index/proof count, 11.2 V-13/V-14/V-19, 11.3 I-08).
/// @dev The harness sits at a fixed address with chain id 10 so the digest known answers apply. Known answers
/// computed with Python `eth_utils.keccak` over the byte strings written next to each literal; `k("s")` is keccak of
/// the UTF-8 bytes of s, `w(x)` the 32-byte big-endian word of x.
contract GlauxPqTest is HarnessTest {
    uint256 internal constant RAW_BASE = 8;
    uint256 internal constant OP_BASE = 4;
    address internal constant A = 0x2000000000000000000000000000000000000002;
    address internal constant B = 0x3000000000000000000000000000000000000003;
    uint256 internal constant CHAIN = 10;
    uint40 internal constant VU = 1_700_000_000;
    address internal constant NICK_ADDR = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    uint256 internal constant ROTATED_BIT = 1 << 58;
    uint256 internal constant MODE_PQ_BIT = 1 << 56;
    uint256 internal constant ANCHORED_BIT = 1 << 60;
    uint256 internal constant LOW_64 = 2 ** 64 - 1;

    bytes32 internal constant PQSPEND_TH =
        keccak256("GlauxPqSpend(bytes32 pqRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)");
    bytes32 internal constant PQCERT_TH = keccak256("GlauxPqCert(bytes32 oldPqRoot,bytes32 newPqRoot)");
    bytes32 internal constant MIGRA_TH =
        keccak256("GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)");
    bytes32 internal constant PQMODULE_TH = keccak256(
        "GlauxPqModule(bytes32 pqRoot,uint32 moduleEpoch,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)"
    );
    // Python: keccak(callHash0 || callHash1) for the two calls of GlauxDigestTest._katCalls.
    bytes32 internal constant KAT_CALLS_HASH = 0xb5b6842884fb42c19500d89d55205624eb83a077bbdd5ea3f8c43edc6d3bdb0e;

    ILibHarnessPq internal hp;
    ILibHarness internal hb;
    ILibHarnessPq internal hpb;

    function setUp() public override {
        deployCodeTo("LibHarness.sol:LibHarness", A);
        deployCodeTo("LibHarness.sol:LibHarness", B);
        h = ILibHarness(A);
        hp = ILibHarnessPq(A);
        hb = ILibHarness(B);
        hpb = ILibHarnessPq(B);
        vm.chainId(CHAIN);
    }

    // ================================================================== fixtures

    function _pair(Rng memory r) internal pure returns (EPqSig memory a, EPqSig memory b) {
        a = GlauxGen.makePqSig(r, 0);
        b = GlauxGen.makePqSig(r, 2);
    }

    function _reserve(Rng memory r) internal pure returns (EPqOpening memory) {
        return GlauxGen.makePqOpening(r, 0xd, 1); // positions 0, 2, 3
    }

    function _pqSpend(Rng memory r, uint256 nCalls) internal pure returns (bytes memory) {
        (EPqSig memory a, EPqSig memory b) = _pair(r);
        return GlauxEncoder.opPqSpend(VU, _reserve(r), a, b, GlauxGen.makeCalls(r, nCalls));
    }

    function _pqModule(Rng memory r) internal pure returns (bytes memory) {
        (EPqSig memory a, EPqSig memory b) = _pair(r);
        return GlauxEncoder.opPqModule(_reserve(r), address(uint160(GlauxGen.next(r))), GlauxGen.word(r), a, b);
    }

    /// @dev A certificate whose CertOpening is a PqOpening (MIGRA prefix, or SEL_PQ_CERT with MODE_PQ on). Its
    /// newKeyIds only move fingerprints of the opening (spec 7.7 r.2065-2066: a moved fingerprint carries no proof),
    /// so newKeyMask is 0 and NewKeyProofs is empty. The certificates with proofs are in GlauxCertProofs.t.sol.
    function _pqCert(Rng memory r) internal pure returns (ECert memory c) {
        EPqOpening memory o = GlauxGen.makePqOpening(r, 0x7, 2);
        c.opening = GlauxEncoder.pqOpening(o);
        c.newKeyIds = [o.keyIds[2], o.keyIds[0], bytes32(0), o.keyIds[1]];
        (c.a, c.b) = _pair(r);
    }

    /// @dev A certificate whose CertOpening is a HashOpening (SEL_PQ_CERT with MODE_PQ off); moved fingerprints
    /// only, as in `_pqCert`.
    function _hashCert(Rng memory r, uint8 n) internal pure returns (ECert memory c) {
        EHashOpening memory e = GlauxGen.makeHashOpening(r, n, true, 1);
        c.opening = GlauxEncoder.hashOpening(e);
        c.newKeyIds = [e.keyIds[3], e.keyIds[0], e.keyIds[2], bytes32(0)];
        (c.a, c.b) = _pair(r);
    }

    function _migra(Rng memory r, uint256 k) internal pure returns (bytes memory) {
        ECert[] memory certs = new ECert[](k);
        for (uint256 i = 0; i < k; i++) {
            certs[i] = _pqCert(r);
        }
        (EPqSig memory a, EPqSig memory b) = _pair(r);
        return GlauxEncoder.opMigra(certs, _reserve(r), address(uint160(GlauxGen.next(r))), GlauxGen.word(r), a, b);
    }

    function _pqCertOp(Rng memory r, uint256 k, bool modePq) internal pure returns (bytes memory) {
        ECert[] memory certs = new ECert[](k);
        for (uint256 i = 0; i < k; i++) {
            certs[i] = modePq ? _pqCert(r) : _hashCert(r, uint8(3 + (i % 2)));
        }
        return GlauxEncoder.opPqCert(certs);
    }

    // ------------------------------------------------------------------ op helpers (both raw tags)

    function _opOkTag(bytes4 tag, bytes memory operation) internal {
        OpOut memory o = abi.decode(rawOk(abi.encodePacked(tag, operation)), (OpOut));
        assertEq(o.selector, bytes4(operation), "op selector");
        assertEq(o.end, operation.length, "op end");
    }

    function _opErrTag(bytes4 tag, bytes memory operation, bytes memory err) internal {
        expectErr(abi.encodePacked(tag, operation), err);
    }

    function _bothOk(bytes memory operation) internal {
        _opOkTag(HTAG_OP, operation);
        _opOkTag(HTAG_OP_MODE_PQ, operation);
    }

    function _bothBadEncoding(bytes memory operation) internal {
        _opErrTag(HTAG_OP, operation, errBadEncoding());
        _opErrTag(HTAG_OP_MODE_PQ, operation, errBadEncoding());
    }

    /// @dev Every strict prefix that keeps the 4-byte selector reverts with BadEncoding under `tag`.
    function _truncations(bytes4 tag, bytes memory operation) internal {
        expectPrefixesRevert(abi.encodePacked(tag, operation), OP_BASE + 4, errBadEncoding());
    }

    // ================================================================== PqOpening element (opening grammar, PD-06)

    function _parsePqOpening(bytes memory input) internal returns (PqOpeningOut memory) {
        return abi.decode(rawOk(rawCall(HTAG_PQ_OPENING, input)), (PqOpeningOut));
    }

    function _checkPqOpening(PqOpeningOut memory o, EPqOpening memory e, uint256 start) internal pure {
        assertEq(o.pqEpoch, e.pqEpoch, "pqOpening.pqEpoch");
        for (uint256 j = 0; j < 4; j++) {
            assertEq(o.keyIds[j], e.keyIds[j], "pqOpening.keyIds");
        }
        assertEq(o.pqRoot, GlauxRef.pqRoot(e.pqEpoch, e.keyIds), "pqOpening.pqRoot");
        assertEq(o.end, start + 132, "pqOpening.end");
    }

    function test_ref_pqOpeningEncoding() public pure {
        EPqOpening memory e;
        e.pqEpoch = 0x01020304;
        e.keyIds[3] = bytes32(uint256(5));
        bytes memory enc = GlauxEncoder.pqOpening(e);
        assertEq(enc.length, 132);
        assertEq(enc, abi.encodePacked(hex"01020304", new bytes(96), bytes32(uint256(5))));
    }

    /// @dev Every pair (epoch, set of non-null positions): valid iff (no keyId) == (epoch == 0).
    function test_F11_pqOpening_everyEpochVectorPair() public {
        Rng memory r = Rng(keccak256("seed.pq.opening.pairs"));
        uint32[5] memory epochs = [uint32(0), 1, 2, 1 << 31, type(uint32).max];
        for (uint256 i = 0; i < 5; i++) {
            for (uint256 mask = 0; mask < 16; mask++) {
                EPqOpening memory e = GlauxGen.makePqOpening(r, mask, epochs[i]);
                bytes memory data = rawCall(HTAG_PQ_OPENING, GlauxEncoder.pqOpening(e));
                if ((mask == 0) == (epochs[i] == 0)) {
                    _checkPqOpening(abi.decode(rawOk(data), (PqOpeningOut)), e, 0);
                } else {
                    expectErr(data, errBadEncoding());
                }
            }
        }
    }

    function test_F11_pqOpening_knownAnswers() public {
        EPqOpening memory e;
        e.keyIds = [
            keccak256(abi.encodePacked(keccak256("pk0"))),
            bytes32(0),
            keccak256(abi.encodePacked(keccak256("pk2"))),
            bytes32(0)
        ];
        e.pqEpoch = 1;
        // Python: keccak(b"\x12" + (1).to_bytes(4, "big") + keccak(k("pk0")) + 32*b"\0" + keccak(k("pk2")) + 32*b"\0")
        assertEq(
            _parsePqOpening(GlauxEncoder.pqOpening(e)).pqRoot,
            0x005559587a54c0086dcaab1ad5531fb1f3cc931086c077c4d5d4019bde5b3c99
        );
        e.pqEpoch = 2;
        // Python: the same with (2).to_bytes(4, "big")
        assertEq(
            _parsePqOpening(GlauxEncoder.pqOpening(e)).pqRoot,
            0x6b24272fa950aee704456ba77f9ed394785100663b9e9419cf0b22c4070864fb
        );
    }

    /// @dev A zero root is grammatical: its rejection on PQ operations is requirePqRoot (BadConfig).
    function test_F11_pqOpening_zeroRootGrammatical() public {
        PqOpeningOut memory o = _parsePqOpening(new bytes(132));
        assertEq(o.pqEpoch, 0);
        assertEq(o.pqRoot, bytes32(0));
        assertEq(o.end, 132);
    }

    function test_F01_pqOpening_truncationEveryByte_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pq.opening.trunc"));
        // All zero: a parser that read zero padding past calldatasize would accept every prefix.
        expectPrefixesRevert(rawCall(HTAG_PQ_OPENING, new bytes(132)), RAW_BASE, errBadEncoding());
        expectPrefixesRevert(
            rawCall(HTAG_PQ_OPENING, GlauxEncoder.pqOpening(GlauxGen.makePqOpening(r, 0xf, 3))),
            RAW_BASE,
            errBadEncoding()
        );
    }

    function test_F02_pqOpening_extraByte_endBeforeInputEnd() public {
        Rng memory r = Rng(keccak256("seed.pq.opening.extra"));
        EPqOpening memory e = GlauxGen.makePqOpening(r, 0x9, 7);
        PqOpeningOut memory o = _parsePqOpening(bytes.concat(GlauxEncoder.pqOpening(e), hex"ff"));
        _checkPqOpening(o, e, 0);
    }

    function test_F01_pqOpening_nonZeroOffset() public {
        Rng memory r = Rng(keccak256("seed.pq.opening.offset"));
        EPqOpening memory e = GlauxGen.makePqOpening(r, 0x2, 4);
        bytes memory input = bytes.concat(hex"010203040506070809", GlauxEncoder.pqOpening(e));
        PqOpeningOut memory o = abi.decode(rawOk(rawCallAt(HTAG_PQ_OPENING, 9, input)), (PqOpeningOut));
        _checkPqOpening(o, e, 9);
        assertEq(o.end, input.length);
        expectErr(rawCallAt(HTAG_PQ_OPENING, 200, input), errBadEncoding()); // base + off > calldatasize
        expectErr(rawCallAt(HTAG_PQ_OPENING, 10, input), errBadEncoding()); // one byte short
    }

    // ================================================================== root checks (spec 5.3, 6.2)

    function test_F11_requireHashRoot_equalAccepted() public view {
        hp.requireHashRoot(keccak256("root"), keccak256("root"));
        hp.requireHashRoot(bytes32(0), bytes32(0)); // a zero root is allowed: publish, update blocks, INIT_RESERVE
    }

    function test_F11_requireHashRoot_different_BadConfig() public {
        bytes32[3][3] memory cases = [
            [keccak256("a"), keccak256("b"), bytes32(0)],
            [bytes32(0), keccak256("b"), bytes32(0)],
            [keccak256("a"), bytes32(0), bytes32(0)]
        ];
        for (uint256 i = 0; i < 3; i++) {
            Expect.expectRevertExact(
                address(hp),
                0,
                abi.encodeCall(ILibHarnessPq.requireHashRoot, (cases[i][0], cases[i][1])),
                errBadConfig()
            );
        }
        bytes32 x = keccak256("root");
        Expect.expectRevertExact(
            address(hp), 0, abi.encodeCall(ILibHarnessPq.requireHashRoot, (x, bytes32(uint256(x) ^ 1))), errBadConfig()
        );
    }

    function test_F11_requireHashRoot_everyBitMismatch_BadConfig() public {
        bytes32 root = keccak256("root");
        hp.requireHashRoot(root, root);

        for (uint256 bit = 0; bit < 256; bit++) {
            bytes32 changed = bytes32(uint256(root) ^ (uint256(1) << bit));
            Expect.expectRevertExact(
                address(hp), 0, abi.encodeCall(ILibHarnessPq.requireHashRoot, (root, changed)), errBadConfig()
            );
        }
    }

    function test_F11_requirePqRoot_nonZeroEqualAccepted() public view {
        hp.requirePqRoot(keccak256("root"), keccak256("root"));
        hp.requirePqRoot(bytes32(uint256(1)), bytes32(uint256(1)));
    }

    function test_F11_requirePqRoot_zeroRoot_BadConfig() public {
        Expect.expectRevertExact(
            address(hp), 0, abi.encodeCall(ILibHarnessPq.requirePqRoot, (bytes32(0), bytes32(0))), errBadConfig()
        );
    }

    function test_F11_requirePqRoot_different_BadConfig() public {
        bytes32 x = keccak256("root");
        bytes32[2][4] memory cases =
            [[x, keccak256("other")], [bytes32(0), x], [x, bytes32(0)], [x, bytes32(uint256(x) ^ (1 << 255))]];
        for (uint256 i = 0; i < 4; i++) {
            Expect.expectRevertExact(
                address(hp), 0, abi.encodeCall(ILibHarnessPq.requirePqRoot, (cases[i][0], cases[i][1])), errBadConfig()
            );
        }
    }

    // ================================================================== PqSpend digest (spec 5.7)

    function test_D4_pqSpendDigest_knownAnswer() public view {
        // Python: keccak(b"\x19\x00" + A + keccak(PQSPEND_TYPEHASH + k("pqRoot") + w(10) + w(7) + w(VU) + callsHash))
        assertEq(
            hp.pqSpendDigest(keccak256("pqRoot"), 7, VU, KAT_CALLS_HASH),
            0xe91a9badc660a2c526ce32c0186fd4a63922bf71631a17858b0298b7155e7f71
        );
    }

    function test_ref_pqSpendDigestFormula() public pure {
        assertEq(
            GlauxRef.wrap(
                A, keccak256(abi.encode(PQSPEND_TH, keccak256("pqRoot"), CHAIN, uint64(7), VU, KAT_CALLS_HASH))
            ),
            0xe91a9badc660a2c526ce32c0186fd4a63922bf71631a17858b0298b7155e7f71
        );
    }

    function _pqSpendRef(address acct, uint256 chain, bytes32 root, uint64 nonce, uint40 vu, bytes32 ch)
        internal
        pure
        returns (bytes32)
    {
        return GlauxRef.wrap(acct, keccak256(abi.encode(PQSPEND_TH, root, chain, nonce, vu, ch)));
    }

    function test_D4_pqSpendDigest_bindsAccountChainRootNonceExpiryCalls() public {
        bytes32 root = keccak256("pqRoot");
        bytes32 d = hp.pqSpendDigest(root, 7, VU, KAT_CALLS_HASH);
        assertEq(d, _pqSpendRef(A, CHAIN, root, 7, VU, KAT_CALLS_HASH));
        // Account.
        bytes32 dB = hpb.pqSpendDigest(root, 7, VU, KAT_CALLS_HASH);
        assertEq(dB, _pqSpendRef(B, CHAIN, root, 7, VU, KAT_CALLS_HASH));
        assertTrue(dB != d);
        // Root, nonce, expiry, calls.
        assertTrue(hp.pqSpendDigest(keccak256("other"), 7, VU, KAT_CALLS_HASH) != d);
        assertTrue(hp.pqSpendDigest(root, 8, VU, KAT_CALLS_HASH) != d);
        assertTrue(hp.pqSpendDigest(root, 7, VU + 1, KAT_CALLS_HASH) != d);
        assertTrue(hp.pqSpendDigest(root, 7, VU, keccak256("")) != d);
        assertEq(
            hp.pqSpendDigest(bytes32(0), type(uint64).max, type(uint40).max, bytes32(0)),
            _pqSpendRef(A, CHAIN, bytes32(0), type(uint64).max, type(uint40).max, bytes32(0))
        );
        // Chain.
        vm.chainId(11);
        bytes32 d11 = hp.pqSpendDigest(root, 7, VU, KAT_CALLS_HASH);
        assertTrue(d11 != d);
        assertEq(d11, _pqSpendRef(A, 11, root, 7, VU, KAT_CALLS_HASH));
    }

    function test_D4_pqSpendDigest_differsFromCurveSpend() public view {
        // Same nonce, expiry and calls: the curve spend and the PQ spend never share a digest.
        assertTrue(h.spendDigest(7, VU, KAT_CALLS_HASH) != hp.pqSpendDigest(keccak256("pqRoot"), 7, VU, KAT_CALLS_HASH));
        assertTrue(h.spendDigest(7, VU, KAT_CALLS_HASH) != hp.pqSpendDigest(bytes32(0), 7, VU, KAT_CALLS_HASH));
    }

    // ================================================================== V-13, V-19 (digest level)

    function test_V13_digestsChangeWithRoot() public view {
        bytes32 r1 = keccak256("root1");
        bytes32 r2 = keccak256("root2");
        address m = 0x3333333333333333333333333333333333333333;
        bytes32 mch = keccak256("moduleCode");
        bytes32 iph = keccak256("initPolicy");
        assertTrue(h.migraDigest(r1, m, mch, iph) != h.migraDigest(r2, m, mch, iph));
        assertTrue(hp.pqSpendDigest(r1, 1, VU, KAT_CALLS_HASH) != hp.pqSpendDigest(r2, 1, VU, KAT_CALLS_HASH));
        assertTrue(h.pqModuleDigest(r1, 2, m, mch, iph) != h.pqModuleDigest(r2, 2, m, mch, iph));
        // The certificate binds both the old and the new root.
        assertTrue(h.pqCertDigest(r1, r2) != h.pqCertDigest(r2, r2));
        assertTrue(h.pqCertDigest(r1, r2) != h.pqCertDigest(r1, r1));
    }

    function test_V19_pqFamiliesPairwiseDistinctOnSameWords() public view {
        Rng memory r = Rng(keccak256("seed.pq.v19"));
        for (uint256 t = 0; t < 8; t++) {
            bytes32 w = GlauxGen.word(r);
            address m = address(uint160(uint256(w)));
            bytes32[4] memory ds = [
                h.pqCertDigest(w, w),
                h.migraDigest(w, m, w, w),
                hp.pqSpendDigest(w, uint64(uint256(w)), uint40(uint256(w)), w),
                h.pqModuleDigest(w, uint32(uint256(w)), m, w, w)
            ];
            for (uint256 i = 0; i < 4; i++) {
                for (uint256 j = i + 1; j < 4; j++) {
                    assertTrue(ds[i] != ds[j], "PQ families collide");
                }
            }
        }
    }

    // ================================================================== V-14 with fourteen typehashes

    function test_V14_fourteenTypehashesExactAndDistinct() public pure {
        bytes32[14] memory v = [
            SPEND_TYPEHASH,
            CALL_TYPEHASH,
            USEROP_TYPEHASH,
            MESSAGE_TYPEHASH,
            CONFIG_TYPEHASH,
            PQCERT_TYPEHASH,
            MIGRA_TYPEHASH,
            PQSPEND_TYPEHASH,
            PQMODULE_TYPEHASH,
            CONFIG_VOTE_TYPEHASH,
            RESERVE_CONFIG_VOTE_TYPEHASH,
            SPEND_VOTE_TYPEHASH,
            USEROP_VOTE_TYPEHASH,
            MESSAGE_VOTE_TYPEHASH
        ];
        string[14] memory s = [
            "GlauxSpend(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)",
            "GlauxCall(address to,uint256 value,uint32 minCallGas,bytes32 dataHash)",
            "GlauxUserOp(bytes32 userOpHash,uint40 validUntil)",
            "GlauxMessage(uint256 chainId,bytes32 hash,uint40 validUntil)",
            "GlauxConfig(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt)",
            "GlauxPqCert(bytes32 oldPqRoot,bytes32 newPqRoot)",
            "GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)",
            "GlauxPqSpend(bytes32 pqRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)",
            "GlauxPqModule(bytes32 pqRoot,uint32 moduleEpoch,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)",
            "GlauxConfigVote(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)",
            "GlauxReserveConfigVote(uint16 updateNonce,bytes32 oldPqRoot,uint32 newPqEpoch,bytes32[4] newKeyIds,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)",
            "GlauxSpendVote(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash,uint8 voterIndex,bytes32 voterSlotHash)",
            "GlauxUserOpVote(bytes32 userOpHash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)",
            "GlauxMessageVote(uint256 chainId,bytes32 hash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)"
        ];
        // Python: keccak(b"GlauxPqSpend(bytes32 pqRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)")
        assertEq(PQSPEND_TYPEHASH, 0x4bdbe0ab7b1810c703d02cbc26a1d042c874a0b092dee3908d2d5e975d7ed1b6);
        // Third-party typehashes of plan D.2 (Python keccak over the type strings; see GlauxConstantsTest).
        bytes32[5] memory t = [
            bytes32(0x8b73c3c69bb8fe3d512ecc4cf759cc79239f7b179b0ffacaa9a75d522b39400f),
            0x91ab3d17e3a50a9d89e63fd30b92be7f5336b03b287bb946787a83a9d62a2766,
            0x6e71edae12b1b97f4d1f60370fef10105fa2faae0126114a169c64845d6126c9,
            0xbb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8,
            0x60b3cbf8b4a223d68d641b3b6ddf9a298e7f33710cf3d3a9d1146b5a6150fbca
        ];
        for (uint256 i = 0; i < 14; i++) {
            assertEq(v[i], keccak256(bytes(s[i])), s[i]);
            for (uint256 j = i + 1; j < 14; j++) {
                assertTrue(v[i] != v[j], "typehashes collide");
            }
            for (uint256 j = 0; j < 5; j++) {
                assertTrue(v[i] != t[j], "typehash equals a third-party typehash");
            }
            assertTrue(v[i] != DOMAIN_TYPEHASH, "typehash equals the domain typehash");
        }
    }

    // ================================================================== I-08 (unit level, MODE_PQ off)

    function test_I08_rotatedAcceptsExactlySameTop192() public {
        Rng memory r = Rng(keccak256("seed.pq.i08.rotated"));
        for (uint256 t = 0; t < 4; t++) {
            uint256 st = (GlauxGen.next(r) & LOW_64 & ~MODE_PQ_BIT) | ANCHORED_BIT;
            bytes32 c = GlauxGen.word(r);
            uint256 w = h.withCommitment(st, c);
            assertEq(w & MODE_PQ_BIT, 0);
            h.checkCommitment(w, c, bytes32(0));
            h.checkCommitment(w, bytes32(uint256(c) ^ (GlauxGen.next(r) & LOW_64)), keccak256("any"));
            for (uint256 b = 64; b < 256; b++) {
                Expect.expectRevertExact(
                    address(h),
                    0,
                    abi.encodeCall(ILibHarness.checkCommitment, (w, bytes32(uint256(c) ^ (1 << b)), bytes32(0))),
                    errBadConfig()
                );
            }
        }
    }

    function test_I08_notRotatedCreate2Relation() public {
        bytes32 initHash = keccak256("init");
        bytes32 c = keccak256("commitment");
        address at = GlauxRef.create2(NICK_ADDR, c, initHash);
        deployCodeTo("LibHarness.sol:LibHarness", at);
        // Without ROTATED, checkCommitment fails closed with BadConfig even at the CREATE2 address.
        uint256 st = ANCHORED_BIT | (uint256(c) & ~LOW_64); // ROTATED and MODE_PQ off
        assertEq(ILibHarness(at).create2Address(c, initHash), at);
        Expect.expectRevertExact(at, 0, abi.encodeCall(ILibHarness.checkCommitment, (st, c, initHash)), errBadConfig());
        Expect.expectRevertExact(
            at, 0, abi.encodeCall(ILibHarness.checkCommitment, (st, bytes32(uint256(c) ^ 1), initHash)), errBadConfig()
        );
        // The same st and c at an address that is not the CREATE2 address.
        Expect.expectRevertExact(
            address(h), 0, abi.encodeCall(ILibHarness.checkCommitment, (st, c, initHash)), errBadConfig()
        );
    }

    // ================================================================== SEL_PQ_SPEND

    function test_F01_op_pqSpend_valid() public {
        Rng memory r = Rng(keccak256("seed.pq.op.spend"));
        for (uint256 i = 0; i < 4; i++) {
            _bothOk(_pqSpend(r, i));
        }
        (EPqSig memory a, EPqSig memory b) = _pair(r);
        // validUntil = 0 and a zero root are not grammar (Expired, requirePqRoot).
        EPqOpening memory zero;
        _bothOk(GlauxEncoder.opPqSpend(0, zero, a, b, new ECall[](0)));
    }

    function test_F01_op_pqSpend_truncationEveryByte_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pq.op.spend.trunc"));
        _truncations(HTAG_OP, _pqSpend(r, 1));
    }

    function test_F02_op_pqSpend_extraByte_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pq.op.spend.extra"));
        _bothBadEncoding(bytes.concat(_pqSpend(r, 0), hex"00"));
        _bothBadEncoding(bytes.concat(_pqSpend(r, 2), hex"ff"));
    }

    function test_F11_op_pqSpend_epochRule_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pq.op.spend.epoch"));
        (EPqSig memory a, EPqSig memory b) = _pair(r);
        _bothBadEncoding(GlauxEncoder.opPqSpend(VU, GlauxGen.makePqOpening(r, 0, 1), a, b, new ECall[](0)));
        _bothBadEncoding(GlauxEncoder.opPqSpend(VU, GlauxGen.makePqOpening(r, 0x8, 0), a, b, new ECall[](0)));
    }

    function test_F12_op_pqSpend_pqSigIndex_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pq.op.spend.index"));
        bytes memory op = _pqSpend(r, 0);
        uint256 aIndex = 4 + 5 + 132;
        uint8[3] memory bad = [uint8(4), 5, 255];
        for (uint256 i = 0; i < 3; i++) {
            _bothBadEncoding(GlauxEncoder.withByte(op, aIndex, bad[i]));
            _bothBadEncoding(GlauxEncoder.withByte(op, aIndex + 7889, bad[i]));
        }
    }

    function test_F08_op_pqSpend_countWrong_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pq.op.spend.count"));
        bytes memory op = _pqSpend(r, 3);
        uint256 countAt = 4 + 5 + 132 + 15778;
        _bothBadEncoding(GlauxEncoder.withByte(op, countAt, 2));
        _bothBadEncoding(GlauxEncoder.withByte(op, countAt, 4));
    }

    // ================================================================== SEL_PQ_MODULE

    function test_F01_op_pqModule_valid() public {
        Rng memory r = Rng(keccak256("seed.pq.op.module"));
        _bothOk(_pqModule(r));
        (EPqSig memory a, EPqSig memory b) = _pair(r);
        // module and moduleCodeHash are only read: zero values and a zero root are grammatical.
        EPqOpening memory zero;
        _bothOk(GlauxEncoder.opPqModule(zero, address(0), bytes32(0), a, b));
        _bothOk(GlauxEncoder.opPqModule(_reserve(r), address(0), keccak256(""), a, b));
    }

    function test_F01_op_pqModule_truncationEveryByte_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pq.op.module.trunc"));
        _truncations(HTAG_OP, _pqModule(r));
    }

    function test_F02_op_pqModule_extraByte_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pq.op.module.extra"));
        _bothBadEncoding(bytes.concat(_pqModule(r), hex"00"));
    }

    function test_F11_op_pqModule_epochRule_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pq.op.module.epoch"));
        (EPqSig memory a, EPqSig memory b) = _pair(r);
        _bothBadEncoding(GlauxEncoder.opPqModule(GlauxGen.makePqOpening(r, 0, 9), address(1), keccak256("c"), a, b));
        _bothBadEncoding(GlauxEncoder.opPqModule(GlauxGen.makePqOpening(r, 0x1, 0), address(1), keccak256("c"), a, b));
    }

    // ================================================================== SEL_MIGRA

    function test_F15_op_migra_k0to4Accepted() public {
        Rng memory r = Rng(keccak256("seed.pq.op.migra"));
        for (uint256 k = 0; k <= 4; k++) {
            _bothOk(_migra(r, k));
        }
    }

    function test_F15_op_migra_kOutOfRange_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pq.op.migra.k"));
        bytes memory op0 = _migra(r, 0);
        bytes memory op1 = _migra(r, 1);
        for (uint256 k = 5; k < 256; k += 25) {
            _bothBadEncoding(GlauxEncoder.withByte(op0, 4, uint8(k)));
        }
        _bothBadEncoding(GlauxEncoder.withByte(op0, 4, 5));
        _bothBadEncoding(GlauxEncoder.withByte(op0, 4, 255));
        _bothBadEncoding(GlauxEncoder.withByte(op0, 4, 1)); // k = 1 with no certificate
        _bothBadEncoding(GlauxEncoder.withByte(op1, 4, 0)); // k = 0 with one certificate
        _bothBadEncoding(GlauxEncoder.withByte(op1, 4, 2));
    }

    function test_F01_op_migra_truncationEveryByte_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pq.op.migra.trunc"));
        _truncations(HTAG_OP, _migra(r, 1));
    }

    function test_F02_op_migra_extraByte_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pq.op.migra.extra"));
        _bothBadEncoding(bytes.concat(_migra(r, 0), hex"00"));
        _bothBadEncoding(bytes.concat(_migra(r, 2), hex"01"));
    }

    function test_F11_op_migra_epochRule_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pq.op.migra.epoch"));
        (EPqSig memory a, EPqSig memory b) = _pair(r);
        ECert[] memory none = new ECert[](0);
        _bothBadEncoding(GlauxEncoder.opMigra(none, GlauxGen.makePqOpening(r, 0, 1), address(1), keccak256("c"), a, b));
        _bothBadEncoding(
            GlauxEncoder.opMigra(none, GlauxGen.makePqOpening(r, 0x4, 0), address(1), keccak256("c"), a, b)
        );
        // The rule applies to the PqOpening of a certificate in the prefix too.
        ECert[] memory one = new ECert[](1);
        one[0] = _pqCert(r);
        one[0].opening = GlauxEncoder.pqOpening(GlauxGen.makePqOpening(r, 0xf, 0));
        _bothBadEncoding(GlauxEncoder.opMigra(one, _reserve(r), address(1), keccak256("c"), a, b));
    }

    /// @dev newKeyIds with fewer than two non-null entries or a duplicate is BadConfig during validation, not grammar.
    function test_PD04_op_migra_newKeyIdsNotGrammar() public {
        Rng memory r = Rng(keccak256("seed.pq.op.migra.newkeyids"));
        ECert[] memory one = new ECert[](1);
        one[0] = _pqCert(r);
        one[0].newKeyIds = [bytes32(0), bytes32(0), bytes32(0), bytes32(0)];
        (EPqSig memory a, EPqSig memory b) = _pair(r);
        _bothOk(GlauxEncoder.opMigra(one, _reserve(r), address(1), keccak256("c"), a, b));
        // Duplicates count by position (spec 7.7 r.2065): three new positions, three NewKeyProofs.
        bytes32 d = keccak256("dup");
        one[0].newKeyIds = [d, d, d, bytes32(0)];
        one[0].proofs = GlauxGen.proofsForMask(r, 0x7);
        _bothOk(GlauxEncoder.opMigra(one, _reserve(r), address(1), keccak256("c"), a, b));
    }

    // ================================================================== SEL_PQ_CERT (CertOpening per mode)

    function test_F15_op_pqCert_modeOff_k1to4Accepted() public {
        Rng memory r = Rng(keccak256("seed.pq.op.cert.off"));
        for (uint256 k = 1; k <= 4; k++) {
            _opOkTag(HTAG_OP, _pqCertOp(r, k, false));
        }
    }

    function test_F15_op_pqCert_modePq_k1to4Accepted() public {
        Rng memory r = Rng(keccak256("seed.pq.op.cert.on"));
        for (uint256 k = 1; k <= 4; k++) {
            _opOkTag(HTAG_OP_MODE_PQ, _pqCertOp(r, k, true));
        }
    }

    function test_F15_op_pqCert_kOutOfRange_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pq.op.cert.k"));
        bytes memory off1 = _pqCertOp(r, 1, false);
        bytes memory on1 = _pqCertOp(r, 1, true);
        uint8[5] memory bad = [uint8(0), 5, 6, 128, 255];
        for (uint256 i = 0; i < 5; i++) {
            _opErrTag(HTAG_OP, GlauxEncoder.withByte(off1, 4, bad[i]), errBadEncoding());
            _opErrTag(HTAG_OP_MODE_PQ, GlauxEncoder.withByte(on1, 4, bad[i]), errBadEncoding());
        }
        // k = 0 with nothing after it.
        _opErrTag(HTAG_OP, abi.encodePacked(GlauxEncoder.PQ_CERT, uint8(0)), errBadEncoding());
        _opErrTag(HTAG_OP_MODE_PQ, abi.encodePacked(GlauxEncoder.PQ_CERT, uint8(0)), errBadEncoding());
        // k = 2 with one certificate.
        _opErrTag(HTAG_OP, GlauxEncoder.withByte(off1, 4, 2), errBadEncoding());
        _opErrTag(HTAG_OP_MODE_PQ, GlauxEncoder.withByte(on1, 4, 2), errBadEncoding());
    }

    /// @dev Spec 5.6: CertOpening is a HashOpening with MODE_PQ off and a PqOpening with MODE_PQ on. Each layout fails
    /// under the other mode: a PqOpening read as a HashOpening has n = 0 (first byte of a small pqEpoch), and a
    /// HashOpening read as a PqOpening leaves 129 bytes unconsumed (261 B against 132 B).
    function test_PQCERT_op_certOpeningPerMode() public {
        Rng memory r = Rng(keccak256("seed.pq.op.cert.mode"));
        _opErrTag(HTAG_OP, _pqCertOp(r, 1, true), errBadEncoding());
        ECert[] memory one = new ECert[](1);
        one[0] = _hashCert(r, 3);
        _opErrTag(HTAG_OP_MODE_PQ, GlauxEncoder.opPqCert(one), errBadEncoding());
    }

    function test_F01_op_pqCert_modeOff_truncationEveryByte_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pq.op.cert.off.trunc"));
        _truncations(HTAG_OP, _pqCertOp(r, 1, false));
    }

    function test_F01_op_pqCert_modePq_truncationEveryByte_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pq.op.cert.on.trunc"));
        _truncations(HTAG_OP_MODE_PQ, _pqCertOp(r, 1, true));
    }

    function test_F02_op_pqCert_extraByte_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pq.op.cert.extra"));
        _opErrTag(HTAG_OP, bytes.concat(_pqCertOp(r, 2, false), hex"00"), errBadEncoding());
        _opErrTag(HTAG_OP_MODE_PQ, bytes.concat(_pqCertOp(r, 2, true), hex"00"), errBadEncoding());
    }

    function test_F11_op_pqCert_epochRule_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pq.op.cert.epoch"));
        ECert[] memory one = new ECert[](1);
        // MODE_PQ off: the HashOpening epoch rule.
        one[0] = _hashCert(r, 4);
        EHashOpening memory e = GlauxGen.makeHashOpening(r, 4, false, 0);
        e.pqEpoch = 3;
        one[0].opening = GlauxEncoder.hashOpening(e);
        _opErrTag(HTAG_OP, GlauxEncoder.opPqCert(one), errBadEncoding());
        // MODE_PQ on: the PqOpening epoch rule.
        one[0] = _pqCert(r);
        one[0].opening = GlauxEncoder.pqOpening(GlauxGen.makePqOpening(r, 0x3, 0));
        _opErrTag(HTAG_OP_MODE_PQ, GlauxEncoder.opPqCert(one), errBadEncoding());
    }

    // ================================================================== opModePq equals op elsewhere

    function _nonCertOps(Rng memory r) internal pure returns (bytes[] memory ops) {
        ops = new bytes[](9);
        EOpening memory o = GlauxGen.randomOpening(r);
        ESig memory s0 = GlauxGen.sig(r, o.kind0);
        ESig memory s1 = GlauxGen.sig(r, o.kind1);
        ECall[] memory cs = GlauxGen.makeCalls(r, 2);
        ops[0] = GlauxEncoder.opSpend(VU, o, s0, s1, cs);
        EUpdate[] memory blocks = new EUpdate[](1);
        blocks[0] = GlauxGen.makeUpdate(r, 1, 3, 1, 2);
        ops[1] = GlauxEncoder.opUpdateSpend(blocks, GlauxEncoder.spendBody(VU, o, s0, s1, cs));
        ops[2] = GlauxEncoder.opConfig(GlauxGen.makeUpdate(r, 4, 4, 0, 0));
        ops[3] = GlauxEncoder.opPublish(GlauxGen.makeHashOpening(r, 3, true, 1));
        ops[4] = GlauxEncoder.opInit(GlauxGen.makeBirth(r, 4, [uint8(1), 3, 2, 4], 0x3));
        ops[5] = GlauxEncoder.opExec4337(GlauxGen.word(r), 3, cs);
        ops[6] = _pqSpend(r, 1);
        ops[7] = _pqModule(r);
        ops[8] = _migra(r, 1);
    }

    function test_PQCERT_opModePq_equalsOpForEveryOtherSelector() public {
        Rng memory r = Rng(keccak256("seed.pq.op.equal"));
        bytes[] memory ops = _nonCertOps(r);
        for (uint256 i = 0; i < ops.length; i++) {
            bytes memory a = rawOk(abi.encodePacked(HTAG_OP, ops[i]));
            bytes memory b = rawOk(abi.encodePacked(HTAG_OP_MODE_PQ, ops[i]));
            assertEq(a, b, "op and opModePq differ");
            OpOut memory o = abi.decode(a, (OpOut));
            assertEq(o.end, ops[i].length);
            _bothBadEncoding(bytes.concat(ops[i], hex"00"));
            _bothBadEncoding(GlauxEncoder.prefix(ops[i], ops[i].length - 1));
        }
    }

    /// @dev Unsupported() remains only for selectors that are not compact selectors of spec 5.6.
    function test_opModePq_nonCompactSelector_Unsupported() public {
        Rng memory r = Rng(keccak256("seed.pq.op.unsupported"));
        bytes memory body = GlauxEncoder.calls(GlauxGen.makeCalls(r, 1));
        bytes4[3] memory sels = [bytes4(0xdeadbeef), bytes4(0x00000000), bytes4(0xffffffff)];
        for (uint256 i = 0; i < 3; i++) {
            _opErrTag(HTAG_OP, abi.encodePacked(sels[i], body), errUnsupported());
            _opErrTag(HTAG_OP_MODE_PQ, abi.encodePacked(sels[i], body), errUnsupported());
        }
    }

    // ================================================================== harness tags

    function test_harness_pqTagsDistinct() public pure {
        bytes4[24] memory t = [
            HTAG_U8,
            HTAG_U16,
            HTAG_U24,
            HTAG_U32,
            HTAG_U40,
            HTAG_B20,
            HTAG_B32,
            HTAG_VALID_UNTIL,
            HTAG_HDR,
            HTAG_CURVE_OPENING,
            HTAG_CURVE_SIG,
            HTAG_CALLS,
            HTAG_CALLS_HASH,
            HTAG_UPDATE_BLOCK,
            HTAG_HASH_OPENING,
            HTAG_PQ_SIG,
            HTAG_PQ_PAIR,
            HTAG_K_UPDATE_SPEND,
            HTAG_K_PQ_CERT,
            HTAG_K_MIGRA,
            HTAG_OP,
            HTAG_UPDATE_HEAD,
            HTAG_PQ_OPENING,
            HTAG_OP_MODE_PQ
        ];
        bytes4[3] memory abiPq = [
            ILibHarnessPq.requireHashRoot.selector,
            ILibHarnessPq.requirePqRoot.selector,
            ILibHarnessPq.pqSpendDigest.selector
        ];
        assertEq(HTAG_PQ_OPENING, bytes4(keccak256("harness.pqOpening")));
        assertEq(HTAG_OP_MODE_PQ, bytes4(keccak256("harness.opModePq")));
        for (uint256 i = 21; i < 24; i++) {
            for (uint256 j = 0; j < i; j++) {
                assertTrue(t[i] != t[j], "raw tags collide");
            }
        }
        for (uint256 i = 0; i < 24; i++) {
            for (uint256 j = 0; j < 3; j++) {
                assertTrue(t[i] != abiPq[j], "raw tag equals a PQ ABI selector");
            }
        }
        // The new raw tags against every ABI selector of ILibHarness (GlauxConstantsTest covers the old tags).
        bytes4[49] memory abiOld = [
            ILibHarness.parseEmbeddedSig.selector,
            ILibHarness.parseEmbeddedExec4337.selector,
            ILibHarness.checkValidUntil.selector,
            ILibHarness.slotHash.selector,
            ILibHarness.keyId.selector,
            ILibHarness.pqRoot.selector,
            ILibHarness.commitX.selector,
            ILibHarness.commitC.selector,
            ILibHarness.create2Address.selector,
            ILibHarness.checkCommitment.selector,
            ILibHarness.withCommitment.selector,
            ILibHarness.cloneInitCode.selector,
            ILibHarness.initHash.selector,
            ILibHarness.checkIndexRule.selector,
            ILibHarness.wrap.selector,
            ILibHarnessPure.checkedCallHash.selector,
            ILibHarness.spendDigest.selector,
            ILibHarness.userOpDigest.selector,
            ILibHarness.messageDigest.selector,
            ILibHarness.configDigest.selector,
            ILibHarness.pqCertDigest.selector,
            ILibHarness.migraDigest.selector,
            ILibHarness.pqModuleDigest.selector,
            ILibHarness.domainSeparator.selector,
            ILibHarness.eip712TypedDigest.selector,
            ILibHarnessPure.clientDataJSON.selector,
            ILibHarnessPure.webauthnMessage.selector,
            ILibHarnessPure.webauthnMessageRaw.selector,
            ILibHarness.nonceOf.selector,
            ILibHarness.updateNonceOf.selector,
            ILibHarness.bumpNonce.selector,
            ILibHarness.bumpUpdateNonce.selector,
            ILibHarness.bumpEpoch.selector,
            ILibHarness.requireAnchored.selector,
            ILibHarness.requireClear.selector,
            ILibHarness.loadState.selector,
            ILibHarness.storeState.selector,
            ILibHarness.loadPqRoot.selector,
            ILibHarness.storePqRoot.selector,
            ILibHarness.decodeState.selector,
            ILibHarness.packModule.selector,
            ILibHarness.unpackModule.selector,
            ILibHarness.raise.selector,
            ILibHarness.emitExecuted.selector,
            ILibHarness.emitKeyChanged.selector,
            ILibHarness.emitPqChanged.selector,
            ILibHarness.emitMigrated.selector,
            ILibHarness.emitModuleChanged.selector,
            ILibHarness.emitConfigured.selector
        ];
        for (uint256 j = 0; j < 49; j++) {
            assertTrue(HTAG_PQ_OPENING != abiOld[j] && HTAG_OP_MODE_PQ != abiOld[j], "raw tag equals an ABI selector");
        }
    }

    function test_F15_op_k5WithCompletePayload_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pq.k5.complete"));

        _bothBadEncoding(_migra(r, 5));
        _opErrTag(HTAG_OP, _pqCertOp(r, 5, false), errBadEncoding());
        _opErrTag(HTAG_OP_MODE_PQ, _pqCertOp(r, 5, true), errBadEncoding());
    }

    function test_F11_requirePqRoot_everyBitMismatch_BadConfig() public {
        bytes32 root = keccak256("root");
        hp.requirePqRoot(root, root);

        for (uint256 bit = 0; bit < 256; bit++) {
            bytes32 changed = bytes32(uint256(root) ^ (uint256(1) << bit));
            Expect.expectRevertExact(
                address(hp), 0, abi.encodeCall(ILibHarnessPq.requirePqRoot, (root, changed)), errBadConfig()
            );
        }
    }

    function _trpqSlhOp(uint256 kind, uint256 aLen, uint256 bLen) internal pure returns (bytes memory) {
        EPqOpening memory opening;
        EPqSig memory a = EPqSig(0, bytes32(0), new bytes(aLen));
        EPqSig memory b = EPqSig(0, bytes32(0), new bytes(bLen));

        if (kind == 0) {
            return GlauxEncoder.opPqSpend(VU, opening, a, b, new ECall[](0));
        }
        if (kind == 1) {
            return GlauxEncoder.opPqModule(opening, address(0), bytes32(0), a, b);
        }
        if (kind == 3) {
            return GlauxEncoder.opMigra(new ECert[](0), opening, address(0), bytes32(0), a, b);
        }

        ECert[] memory certs = new ECert[](1);
        if (kind == 4) {
            EHashOpening memory hashOpening;
            hashOpening.n = 3;
            certs[0].opening = GlauxEncoder.hashOpening(hashOpening);
        } else {
            certs[0].opening = GlauxEncoder.pqOpening(opening);
        }
        certs[0].a = a;
        certs[0].b = b;

        if (kind == 2) {
            EPqSig memory good = EPqSig(0, bytes32(0), new bytes(7856));
            return GlauxEncoder.opMigra(certs, opening, address(0), bytes32(0), good, good);
        }
        return GlauxEncoder.opPqCert(certs);
    }

    function _trpqSlhCheck(uint256 kind, uint256 aLen, uint256 bLen, bool accepted) internal {
        bytes memory operation = _trpqSlhOp(kind, aLen, bLen);
        if (kind < 4) {
            if (accepted) _bothOk(operation);
            else _bothBadEncoding(operation);
        } else {
            bytes4 tag = kind == 4 ? HTAG_OP : HTAG_OP_MODE_PQ;
            if (accepted) _opOkTag(tag, operation);
            else _opErrTag(tag, operation, errBadEncoding());
        }
    }

    function _trpqSlhLengths(uint256 kind) internal {
        _trpqSlhCheck(kind, 7856, 7856, true);
        uint256[2] memory lengths = [uint256(7855), 7857];
        for (uint256 i = 0; i < lengths.length; i++) {
            _trpqSlhCheck(kind, lengths[i], 7856, false);
            _trpqSlhCheck(kind, 7856, lengths[i], false);
        }
    }

    function test_F12_op_pqSpend_slhLengths_BadEncoding() public {
        _trpqSlhLengths(0);
    }

    function test_F12_op_pqModule_slhLengths_BadEncoding() public {
        _trpqSlhLengths(1);
    }

    function test_F12_op_migra_slhLengths_BadEncoding() public {
        _trpqSlhLengths(2); // Certificate pair.
        _trpqSlhLengths(3); // Final pair.
    }

    function test_F12_op_pqCert_slhLengths_BadEncoding() public {
        _trpqSlhLengths(4); // MODE_PQ off.
        _trpqSlhLengths(5); // MODE_PQ on.
    }

    function test_F12_op_pqIndicesEveryNewPath_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pq.indices.paths"));
        bytes[] memory ops = new bytes[](5);
        ops[0] = _pqModule(r);
        ops[1] = _migra(r, 1);
        ops[2] = ops[1];
        ops[3] = _pqCertOp(r, 1, false);
        ops[4] = _pqCertOp(r, 1, true);

        // First index: module; MIGRA certificate; MIGRA final pair;
        // PQ_CERT HashOpening(n=3); PQ_CERT PqOpening.
        uint256[5] memory offsets = [uint256(220), 265, 16259, 394, 265];
        bytes4[2] memory tags = [HTAG_OP, HTAG_OP_MODE_PQ];

        for (uint256 path = 0; path < ops.length; path++) {
            for (uint256 mode = 0; mode < tags.length; mode++) {
                if (path == 3 && mode == 1) continue;
                if (path == 4 && mode == 0) continue;
                _opOkTag(tags[mode], ops[path]);

                // One tagged buffer per path and mode: the index byte is mutated in place and restored after
                // each call, so no copy of the 16-32 KB operation is allocated per mutation.
                bytes memory data = abi.encodePacked(tags[mode], ops[path]);
                for (uint256 side = 0; side < 2; side++) {
                    uint256 at = OP_BASE + offsets[path] + side * 7889;
                    bytes1 original = data[at];
                    for (uint256 index = 0; index < 256; index++) {
                        data[at] = bytes1(uint8(index));
                        if (index < 4) {
                            // Ordering/distinctness belongs to authentication.
                            OpOut memory o = abi.decode(rawOk(data), (OpOut));
                            assertEq(o.selector, bytes4(ops[path]), "op selector");
                            assertEq(o.end, ops[path].length, "op end");
                        } else {
                            expectErr(data, errBadEncoding());
                        }
                    }
                    data[at] = original;
                }
            }
        }
    }

    /// @dev Spec 5.6: the SEL_MIGRA prefix opens PqOpenings only, whatever the tag. A certificate laid out with a
    /// HashOpening (261 B) read as a PqOpening (132 B) misaligns the rest of the operation.
    function test_MIGRA_op_migra_certOpeningIsPqOpening_BadEncoding() public {
        Rng memory r = Rng(keccak256("seed.pq.op.migra.mode"));
        ECert[] memory one = new ECert[](1);
        one[0] = _hashCert(r, 3);
        (EPqSig memory a, EPqSig memory b) = _pair(r);
        _bothBadEncoding(GlauxEncoder.opMigra(one, _reserve(r), address(1), keccak256("c"), a, b));
    }

    /// @dev signature length and index at the end of the input: the PQ spend's second signature is 7855 bytes and nothing follows (no
    /// Calls), so the length rule of that signature is the first check that fails.
    function test_F12_op_pqSpend_lastSigShortAtEnd_BadEncoding() public {
        bytes memory op = _trpqSlhOp(0, 7856, 7856);
        // The operation ends with an empty Calls (one count byte): cut it and the last signature byte.
        _bothBadEncoding(GlauxEncoder.prefix(op, op.length - 2));
    }

    /// @dev signature length and index at the end of the input for a certificate pair: a MIGRA cut one byte before the end of its
    /// certificate's second signature, so the length rule of that signature is the first check that fails.
    function test_F12_op_migra_certSigShortAtEnd_BadEncoding() public {
        bytes memory op = _trpqSlhOp(2, 7856, 7856);
        // selector 4, k 1, PqOpening 132, newKeyIds 128, certificate pair 15778: keep all but its last byte.
        _bothBadEncoding(GlauxEncoder.prefix(op, 4 + 1 + 132 + 128 + 15778 - 1));
    }

    /// @dev Interface 10.1: PQ_OPENING_LEN is the length of pqEpoch(4) || keyId x 4, the bytes the parser consumes.
    function test_D2_pqOpeningLen_isTheElementLength() public {
        assertEq(PQ_OPENING_LEN, 132);
        assertEq(PQ_OPENING_LEN, 4 + 4 * 32);
        assertEq(_parsePqOpening(new bytes(PQ_OPENING_LEN)).end, PQ_OPENING_LEN);
    }
}
