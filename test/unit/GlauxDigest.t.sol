// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {HarnessTest, ExtHarnessTest, GlauxRef, GlauxGen, ECall, Rng} from "../lib/GlauxEncoder.sol";
import {ILibHarnessExt} from "../harness/ILibHarnessExt.sol";
import {ILibHarness} from "../harness/ILibHarness.sol";
import {ILibHarnessPure} from "../harness/ILibHarnessPure.sol";
import {GlauxDigest} from "../../src/lib/GlauxDigest.sol";

/// @notice Plan D.4, digests (spec 5.7, 5.2): the envelope, every family, the EIP-712 envelope of kind 4 with the
/// readable structs it carries, and the WebAuthn message.
/// @dev The harness is deployed at a fixed address and the chain id is set, so the known answers apply. Known answers
/// computed with Python `eth_utils.keccak` / `hashlib.sha256`, ABI words built as 32-byte big-endian integers:
/// d = keccak(0x19 || 0x00 || A || keccak(TYPEHASH || words...)), A = 0x2000...0002, chain id 10, `k("s")` =
/// keccak of the UTF-8 bytes of s, VU = 1_700_000_000.
contract GlauxDigestTest is HarnessTest {
    address internal constant A = 0x2000000000000000000000000000000000000002;
    address internal constant B = 0x3000000000000000000000000000000000000003;
    uint256 internal constant CHAIN = 10;
    uint40 internal constant VU = 1_700_000_000;
    address internal constant MOD = 0x3333333333333333333333333333333333333333;

    bytes32 internal constant SPEND_TH =
        keccak256("GlauxSpend(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)");
    bytes32 internal constant USEROP_TH = keccak256("GlauxUserOp(bytes32 userOpHash,uint40 validUntil)");
    bytes32 internal constant MESSAGE_TH = keccak256("GlauxMessage(uint256 chainId,bytes32 hash,uint40 validUntil)");
    bytes32 internal constant CONFIG_TH =
        keccak256("GlauxConfig(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt)");
    bytes32 internal constant PQCERT_TH = keccak256("GlauxPqCert(bytes32 oldPqRoot,bytes32 newPqRoot)");
    bytes32 internal constant MIGRA_TH =
        keccak256("GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)");
    bytes32 internal constant PQMODULE_TH = keccak256(
        "GlauxPqModule(bytes32 pqRoot,uint32 moduleEpoch,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)"
    );
    bytes32 internal constant DOMAIN_TH =
        keccak256("EIP712Domain(string name,string version,address verifyingContract)");

    ILibHarness internal hb;
    ILibHarnessPure internal ph;

    function setUp() public override {
        deployCodeTo("LibHarness.sol:LibHarness", A);
        deployCodeTo("LibHarness.sol:LibHarness", B);
        h = ILibHarness(A);
        hb = ILibHarness(B);
        ph = ILibHarnessPure(deployCode("LibHarnessPure.sol:LibHarnessPure"));
        vm.chainId(CHAIN);
    }

    function _katCalls() internal pure returns (ECall[] memory cs) {
        cs = new ECall[](2);
        cs[0] = ECall(0x1111111111111111111111111111111111111111, 0, 1_000_000, "");
        cs[1] = ECall(0x2222222222222222222222222222222222222222, 1 ether, 1_000_000, hex"deadbeef");
    }

    /// @dev Checks the in-test reference formulas against the Python known answers (no harness involved).
    function test_ref_digestFormulasMatchKnownAnswers() public pure {
        ECall[] memory cs = _katCalls();
        assertEq(GlauxRef.callHash(cs[0]), 0x72fe09496874709b9238245f9799b18688e039fd90c6d60bcc1d4924c3012566);
        assertEq(GlauxRef.callsHash(cs), KAT_CALLS_HASH);
        assertEq(GlauxRef.callsHash(new ECall[](0)), keccak256(""));
        assertEq(
            GlauxRef.wrap(A, keccak256(abi.encode(SPEND_TH, CHAIN, uint64(7), VU, KAT_CALLS_HASH))),
            0xe282bb98f8e41501a6a28b84a8fe802a08b4efcc4eb6ec47cc6cd39a200188a5
        );
        assertEq(
            GlauxRef.wrap(
                A,
                keccak256(
                    abi.encode(CONFIG_TH, uint16(3), uint8(1), uint8(2), keccak256("subject"), keccak256("newSalt"))
                )
            ),
            0x87f0cbde77e96b7b07b038c1be280b9aadfa59650adb6833268c009eaebc05b2
        );
        assertEq(
            GlauxRef.webauthnMessage(keccak256("digest"), _katAd(), _katFields()),
            0x58935ded0e5a526b07711b1d1b20c500ca6105c335ac5d02fc91f2bb67a30f05
        );
        assertEq(GlauxRef.clientDataJSON(keccak256("digest"), _katFields()).length, 132);
    }

    // ------------------------------------------------------------------ envelope

    function test_D4_wrap_knownAnswer() public view {
        // Python: keccak(b"\x19\x00" + A + k("struct"))
        assertEq(h.wrap(keccak256("struct")), 0x80cf7712c457642cd206e972c923375e3e665c29325f7b54822f25cec63d53f5);
    }

    function test_D4_wrap_boundToHarnessAddress() public view {
        bytes32 s = keccak256("struct");
        assertEq(h.wrap(s), GlauxRef.wrap(A, s));
        assertEq(hb.wrap(s), GlauxRef.wrap(B, s));
        assertTrue(h.wrap(s) != hb.wrap(s));
    }

    // ------------------------------------------------------------------ calls

    function test_D4_callHash_knownAnswers() public view {
        ECall[] memory cs = _katCalls();
        // Python: keccak(CALL_TYPEHASH + pad32(to) + pad32(value) + keccak(data))
        assertEq(
            GlauxRef.checkedCallHash(ph, cs[0]), 0x72fe09496874709b9238245f9799b18688e039fd90c6d60bcc1d4924c3012566
        );
        assertEq(
            GlauxRef.checkedCallHash(ph, cs[1]), 0x3cae835d384ab2960182a543936d00e5149a5a8a0eb152a030ea2344decbaed1
        );
    }

    function test_D4_callHash_matchesFormula() public view {
        Rng memory r = Rng(keccak256("seed.digest.call"));
        ECall[] memory cs = GlauxGen.makeCalls(r, 8);
        for (uint256 i = 0; i < cs.length; i++) {
            assertEq(GlauxRef.checkedCallHash(ph, cs[i]), GlauxRef.callHash(cs[i]));
        }
    }

    // ------------------------------------------------------------------ families with chainId

    bytes32 internal constant KAT_CALLS_HASH = 0xb5b6842884fb42c19500d89d55205624eb83a077bbdd5ea3f8c43edc6d3bdb0e;

    function test_D4_spendDigest_knownAnswer() public view {
        // Python: wrap(keccak(SPEND_TYPEHASH + w(10) + w(7) + w(VU) + callsHash))
        assertEq(
            h.spendDigest(7, VU, KAT_CALLS_HASH), 0xe282bb98f8e41501a6a28b84a8fe802a08b4efcc4eb6ec47cc6cd39a200188a5
        );
        assertEq(KAT_CALLS_HASH, GlauxRef.callsHash(_katCalls()));
    }

    function test_D4_spendDigest_bindsChainNonceExpiryCallsAccount() public {
        bytes32 d = h.spendDigest(7, VU, KAT_CALLS_HASH);
        assertEq(d, GlauxRef.wrap(A, keccak256(abi.encode(SPEND_TH, CHAIN, uint64(7), VU, KAT_CALLS_HASH))));
        assertTrue(h.spendDigest(8, VU, KAT_CALLS_HASH) != d);
        assertTrue(h.spendDigest(7, VU + 1, KAT_CALLS_HASH) != d);
        assertTrue(h.spendDigest(7, VU, keccak256("")) != d);
        assertTrue(hb.spendDigest(7, VU, KAT_CALLS_HASH) != d);
        assertEq(
            h.spendDigest(type(uint64).max, type(uint40).max, 0),
            GlauxRef.wrap(A, keccak256(abi.encode(SPEND_TH, CHAIN, type(uint64).max, type(uint40).max, bytes32(0))))
        );
        vm.chainId(11);
        bytes32 d11 = h.spendDigest(7, VU, KAT_CALLS_HASH);
        assertTrue(d11 != d);
        assertEq(d11, GlauxRef.wrap(A, keccak256(abi.encode(SPEND_TH, uint256(11), uint64(7), VU, KAT_CALLS_HASH))));
    }

    function test_D4_messageDigest_knownAnswer() public view {
        // Python: wrap(keccak(MESSAGE_TYPEHASH + w(10) + k("message") + w(VU)))
        assertEq(
            h.messageDigest(keccak256("message"), VU),
            0xc86597968bae947e2b256c6635a3dbb9d319c89d2efb41286d9313155c89fa82
        );
    }

    function test_D4_messageDigest_bindsChain() public {
        bytes32 d = h.messageDigest(keccak256("message"), VU);
        assertEq(d, GlauxRef.wrap(A, keccak256(abi.encode(MESSAGE_TH, CHAIN, keccak256("message"), VU))));
        assertTrue(hb.messageDigest(keccak256("message"), VU) != d);
        vm.chainId(1);
        assertEq(
            h.messageDigest(keccak256("message"), VU),
            GlauxRef.wrap(A, keccak256(abi.encode(MESSAGE_TH, uint256(1), keccak256("message"), VU)))
        );
    }

    // ------------------------------------------------------------------ families without chainId

    function test_D4_userOpDigest_knownAnswer() public view {
        // Python: wrap(keccak(USEROP_TYPEHASH + k("userop") + w(VU)))
        assertEq(
            h.userOpDigest(keccak256("userop"), VU), 0xc297f3aae6848736385ccbd2b0b8a2841c70c197f70890d6e57afa26e66737b6
        );
    }

    function test_D4_configDigest_knownAnswer() public view {
        // Python: wrap(keccak(CONFIG_TYPEHASH + w(3) + w(1) + w(2) + k("subject") + k("newSalt")))
        assertEq(
            h.configDigest(3, 1, 2, keccak256("subject"), keccak256("newSalt")),
            0x87f0cbde77e96b7b07b038c1be280b9aadfa59650adb6833268c009eaebc05b2
        );
    }

    function test_D4_pqCertDigest_knownAnswer() public view {
        // Python: wrap(keccak(PQCERT_TYPEHASH + k("oldPqRoot") + k("newPqRoot")))
        assertEq(
            h.pqCertDigest(keccak256("oldPqRoot"), keccak256("newPqRoot")),
            0xcbb0d72460b32c7c074333f76b83ff324a040412537230c34a792abc9149c80f
        );
    }

    function test_D4_migraDigest_knownAnswer() public view {
        // Python: wrap(keccak(MIGRA_TYPEHASH + k("pqRoot") + pad32(MOD) + k("moduleCode") + k("initPolicy")))
        assertEq(
            h.migraDigest(keccak256("pqRoot"), MOD, keccak256("moduleCode"), keccak256("initPolicy")),
            0x661577a49387f61bcd1ce777add0ceaea297879fc20dd5e9002e1605a4db3e77
        );
    }

    function test_D4_pqModuleDigest_knownAnswer() public view {
        // Python: wrap(keccak(PQMODULE_TYPEHASH + k("pqRoot") + w(5) + pad32(MOD) + k("moduleCode") + k("initPolicy")))
        assertEq(
            h.pqModuleDigest(keccak256("pqRoot"), 5, MOD, keccak256("moduleCode"), keccak256("initPolicy")),
            0x9da724bbbddf032f214d41223e9370802b4644fd3b0b3d095636a409bf6efb77
        );
    }

    /// @dev Spec 5.7: configuration, PQ certificate, MIGRA, PQ module and userOp structs carry no chainId.
    function test_D4_chainlessFamilies_independentOfChainId() public {
        bytes32 u = h.userOpDigest(keccak256("userop"), VU);
        bytes32 c = h.configDigest(3, 1, 2, keccak256("subject"), keccak256("newSalt"));
        bytes32 p = h.pqCertDigest(keccak256("oldPqRoot"), keccak256("newPqRoot"));
        bytes32 m = h.migraDigest(keccak256("pqRoot"), MOD, keccak256("moduleCode"), keccak256("initPolicy"));
        bytes32 q = h.pqModuleDigest(keccak256("pqRoot"), 5, MOD, keccak256("moduleCode"), keccak256("initPolicy"));
        vm.chainId(8453);
        assertEq(h.userOpDigest(keccak256("userop"), VU), u);
        assertEq(h.configDigest(3, 1, 2, keccak256("subject"), keccak256("newSalt")), c);
        assertEq(h.pqCertDigest(keccak256("oldPqRoot"), keccak256("newPqRoot")), p);
        assertEq(h.migraDigest(keccak256("pqRoot"), MOD, keccak256("moduleCode"), keccak256("initPolicy")), m);
        assertEq(
            h.pqModuleDigest(keccak256("pqRoot"), 5, MOD, keccak256("moduleCode"), keccak256("initPolicy")), q
        );
    }

    function test_D4_chainlessFamilies_matchFormulaAndBindAccount() public view {
        Rng memory r = Rng(keccak256("seed.digest.families"));
        for (uint256 i = 0; i < 6; i++) {
            bytes32[3] memory w;
            w[0] = GlauxGen.word(r);
            w[1] = GlauxGen.word(r);
            w[2] = GlauxGen.word(r);
            address mod = address(uint160(GlauxGen.next(r)));
            uint16 un = uint16(GlauxGen.next(r));
            uint8 op = uint8(GlauxGen.next(r));
            uint8 idx = uint8(GlauxGen.next(r));
            uint32 ep = uint32(GlauxGen.next(r));
            uint40 vu = uint40(GlauxGen.next(r));
            _assertChainlessCurve(w[0], w[1], un, op, idx, vu);
            _assertChainlessPq(w, mod, ep);
        }
    }

    function _assertChainlessCurve(bytes32 w1, bytes32 w2, uint16 un, uint8 op, uint8 idx, uint40 vu) private view {
        assertEq(h.userOpDigest(w1, vu), GlauxRef.wrap(A, keccak256(abi.encode(USEROP_TH, w1, vu))));
        assertEq(
            h.configDigest(un, op, idx, w1, w2),
            GlauxRef.wrap(A, keccak256(abi.encode(CONFIG_TH, un, op, idx, w1, w2)))
        );
        assertEq(hb.userOpDigest(w1, vu), GlauxRef.wrap(B, keccak256(abi.encode(USEROP_TH, w1, vu))));
        assertEq(
            hb.configDigest(un, op, idx, w1, w2),
            GlauxRef.wrap(B, keccak256(abi.encode(CONFIG_TH, un, op, idx, w1, w2)))
        );
    }

    function _assertChainlessPq(bytes32[3] memory w, address mod, uint32 ep) private view {
        bytes32 w1 = w[0];
        bytes32 w2 = w[1];
        bytes32 w3 = w[2];
        assertEq(h.pqCertDigest(w1, w2), GlauxRef.wrap(A, keccak256(abi.encode(PQCERT_TH, w1, w2))));
        assertEq(h.migraDigest(w1, mod, w2, w3), GlauxRef.wrap(A, keccak256(abi.encode(MIGRA_TH, w1, mod, w2, w3))));
        assertEq(
            h.pqModuleDigest(w1, ep, mod, w2, w3),
            GlauxRef.wrap(A, keccak256(abi.encode(PQMODULE_TH, w1, ep, mod, w2, w3)))
        );
        assertEq(hb.pqCertDigest(w1, w2), GlauxRef.wrap(B, keccak256(abi.encode(PQCERT_TH, w1, w2))));
        assertEq(hb.migraDigest(w1, mod, w2, w3), GlauxRef.wrap(B, keccak256(abi.encode(MIGRA_TH, w1, mod, w2, w3))));
        assertEq(
            hb.pqModuleDigest(w1, ep, mod, w2, w3),
            GlauxRef.wrap(B, keccak256(abi.encode(PQMODULE_TH, w1, ep, mod, w2, w3)))
        );
    }

    /// @dev V-05 at digest level: the same words under different families give different digests.
    function test_V05_familiesDistinct() public view {
        bytes32 w = keccak256("w");
        bytes32[4] memory ds = [
            h.pqCertDigest(w, w),
            h.wrap(keccak256(abi.encode(MIGRA_TH, w, address(0), w, w))),
            h.userOpDigest(w, 0),
            h.messageDigest(w, 0)
        ];
        for (uint256 i = 0; i < 4; i++) {
            for (uint256 j = i + 1; j < 4; j++) {
                assertTrue(ds[i] != ds[j]);
            }
        }
        assertTrue(h.spendDigest(0, 0, w) != h.wrap(keccak256(abi.encode(PQCERT_TH, w, w))));
    }

    // ------------------------------------------------------------------ EIP-712 envelope (kind 4)

    function test_D4_domainSeparator_knownAnswer() public view {
        // Python: keccak(DOMAIN_TYPEHASH + k("Glaux") + k("1") + pad32(A))
        assertEq(h.domainSeparator(), 0x6860258c89aafe11323c85cacab5b104e6f72524b4b1e1d5c148842d1931d2c6);
        assertEq(h.domainSeparator(), keccak256(abi.encode(DOMAIN_TH, keccak256("Glaux"), keccak256("1"), A)));
        assertEq(hb.domainSeparator(), keccak256(abi.encode(DOMAIN_TH, keccak256("Glaux"), keccak256("1"), B)));
    }

    /// @dev keccak256(0x19 0x01 || domainSeparator || structHash): the struct hash of the readable struct enters the
    /// envelope as it is. The domain separator of A is the known answer checked above.
    function test_eip712TypedDigest_matchesEnvelope() public view {
        bytes32 s = keccak256("struct");
        bytes32 domainA = 0x6860258c89aafe11323c85cacab5b104e6f72524b4b1e1d5c148842d1931d2c6;
        bytes32 e = h.eip712TypedDigest(s);
        assertEq(e, keccak256(abi.encodePacked(hex"1901", domainA, s)));
        assertEq(e, GlauxDigest.eip712TypedDigestFor(A, s));
        assertEq(hb.eip712TypedDigest(s), GlauxDigest.eip712TypedDigestFor(B, s));
        // The removed blind envelope hashed one more struct around the digest: it gives another value.
        bytes32 blind = keccak256(abi.encode(keccak256("GlauxAuthorize(bytes32 digest)"), s));
        assertTrue(e != keccak256(abi.encodePacked(hex"1901", domainA, blind)));
    }

    function test_eip712TypedDigest_noChainIdBoundToAccount() public {
        bytes32 s = keccak256("struct");
        bytes32 e = h.eip712TypedDigest(s);
        bytes32 expectedB = keccak256(
            abi.encodePacked(hex"1901", keccak256(abi.encode(DOMAIN_TH, keccak256("Glaux"), keccak256("1"), B)), s)
        );
        assertEq(hb.eip712TypedDigest(s), expectedB);
        assertTrue(expectedB != e);
        bytes32 ds = h.domainSeparator();
        vm.chainId(137);
        assertEq(h.eip712TypedDigest(s), e);
        assertEq(h.domainSeparator(), ds);
    }

    // ------------------------------------------------------------------ readable structs of kind 4

    /// @dev The 32-byte word made of `b` repeated.
    function _fill(uint8 b) internal pure returns (bytes32) {
        return bytes32(uint256(b) * 0x0101010101010101010101010101010101010101010101010101010101010101);
    }

    /// @dev Known answer computed outside Solidity with `eth_account.messages.encode_typed_data` on the typed data
    /// GlauxReserveConfigVote, domain ("Glaux", "1", verifyingContract 0x1111...1111), no chainId.
    function test_reserveConfigVoteStructHash_knownAnswer() public {
        address account = 0x1111111111111111111111111111111111111111;
        bytes32[4] memory ids = [_fill(0x10), _fill(0x11), _fill(0x12), _fill(0x13)];
        bytes32 sh = GlauxDigest.reserveConfigVoteStructHash(7, _fill(0xaa), 2, ids, _fill(0x55), 1, _fill(0x77));
        assertEq(sh, 0x3f1fbec6cb01549c7132c9a6c026378095244de7b19bc168b64b749d3877a365);
        bytes32 digest = 0x4bb93c131ed442c5537b693afc8ad6bd3666220cad8310d730dcb39c32ef087d;
        assertEq(GlauxDigest.eip712TypedDigestFor(account, sh), digest);
        deployCodeTo("LibHarness.sol:LibHarness", account);
        assertEq(ILibHarness(account).eip712TypedDigest(sh), digest);
    }

    /// @dev EIP-712 `encodeData`: a fixed-size array is the hash of its members, never the members inline.
    function test_reserveConfigVoteStructHash_arrayIsHashed() public pure {
        bytes32 th = keccak256(
            "GlauxReserveConfigVote(uint16 updateNonce,bytes32 oldPqRoot,uint32 newPqEpoch,bytes32[4] newKeyIds,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)"
        );
        bytes32[4] memory ids = [keccak256("k0"), keccak256("k1"), bytes32(0), keccak256("k3")];
        bytes32 sh = GlauxDigest.reserveConfigVoteStructHash(
            9, keccak256("old"), 4, ids, keccak256("salt"), 3, keccak256("slot")
        );
        bytes32 idsHash = keccak256(abi.encodePacked(ids[0], ids[1], ids[2], ids[3]));
        assertEq(
            sh,
            keccak256(
                abi.encode(
                    th, uint16(9), keccak256("old"), uint32(4), idsHash, keccak256("salt"), uint8(3), keccak256("slot")
                )
            )
        );
        bytes32 inlined = keccak256(
            abi.encode(th, uint16(9), keccak256("old"), uint32(4), ids, keccak256("salt"), uint8(3), keccak256("slot"))
        );
        assertTrue(sh != inlined, "the members were encoded inline");
    }

    function test_configStructHashes_matchTypeStrings() public view {
        bytes32 w1 = keccak256("subject");
        bytes32 w2 = keccak256("newSalt");
        bytes32 w3 = keccak256("slot");
        bytes32 voteTh = keccak256(
            "GlauxConfigVote(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)"
        );
        assertEq(
            GlauxDigest.configStructHash(3, 1, 2, w1, w2),
            keccak256(abi.encode(CONFIG_TH, uint16(3), uint8(1), uint8(2), w1, w2))
        );
        assertEq(
            GlauxDigest.configVoteStructHash(3, 1, 2, w1, w2, 1, w3),
            keccak256(abi.encode(voteTh, uint16(3), uint8(1), uint8(2), w1, w2, uint8(1), w3))
        );
        // The wrapped CONFIG digest is the envelope of the same struct: kinds 1 to 3 and a kind 4 candidate sign
        // one struct under two envelopes.
        bytes32 candidate = GlauxDigest.configStructHash(3, 1, 2, w1, w2);
        assertEq(h.configDigest(3, 1, 2, w1, w2), GlauxRef.wrap(A, candidate));
        assertTrue(candidate != GlauxDigest.configVoteStructHash(3, 1, 2, w1, w2, 0, bytes32(0)));
    }

    function test_spendUserOpMessageVoteStructHashes_matchTypeStrings() public pure {
        bytes32 w1 = keccak256("w1");
        bytes32 w2 = keccak256("slot");
        bytes32 spendTh = keccak256(
            "GlauxSpendVote(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash,uint8 voterIndex,bytes32 voterSlotHash)"
        );
        bytes32 userOpTh =
            keccak256("GlauxUserOpVote(bytes32 userOpHash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)");
        bytes32 messageTh = keccak256(
            "GlauxMessageVote(uint256 chainId,bytes32 hash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)"
        );
        assertEq(
            GlauxDigest.spendVoteStructHash(CHAIN, 7, VU, w1, 2, w2),
            keccak256(abi.encode(spendTh, CHAIN, uint64(7), VU, w1, uint8(2), w2))
        );
        assertEq(GlauxDigest.userOpVoteStructHash(w1, VU, 2, w2), keccak256(abi.encode(userOpTh, w1, VU, uint8(2), w2)));
        assertEq(
            GlauxDigest.messageVoteStructHash(CHAIN, w1, VU, 2, w2),
            keccak256(abi.encode(messageTh, CHAIN, w1, VU, uint8(2), w2))
        );
    }

    function test_birthStructHash_matchesTypeString() public pure {
        bytes32 c = keccak256("c");
        bytes32 subject = keccak256("subject");
        bytes32 sh = GlauxDigest.birthStructHash(c, 2, subject);
        assertEq(sh, keccak256(abi.encode(GlauxRef.BIRTH_TYPEHASH, c, uint8(2), subject)));
        // The struct hash of the birth digest known answer of GlauxBirthDigestTest.
        assertEq(sh, 0x888974feb1b949398bcc15b3abfbedd9ba30f4e91dd68f0bba9dcf7b1d155685);
    }

    // ------------------------------------------------------------------ WebAuthn (kind 2)

    function _katFields() internal pure returns (bytes memory) {
        return bytes('"origin":"https://example.org","crossOrigin":false');
    }

    function _katAd() internal pure returns (bytes memory) {
        // sha256("example.org") || flags 0x05 || signCount 1
        return hex"bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b50500000001";
    }

    function test_D4_base64urlReference_knownAnswer() public pure {
        // Python: base64.urlsafe_b64encode(k("digest")).rstrip(b"=")
        assertEq(
            GlauxRef.base64url(abi.encodePacked(keccak256("digest"))),
            bytes("aCp-JY2AvSQh0xA8vnHj47ghOBFnVrl7glbwYdwvEfs")
        );
    }

    function test_D4_clientDataJSON_knownAnswer() public view {
        bytes memory cdj = ph.clientDataJSON(keccak256("digest"), _katFields());
        // Python: b'{"type":"webauthn.get","challenge":"' + b64url(k("digest")) + b'",' + fields + b"}"
        assertEq(
            cdj,
            bytes(
                '{"type":"webauthn.get","challenge":"aCp-JY2AvSQh0xA8vnHj47ghOBFnVrl7glbwYdwvEfs","origin":"https://example.org","crossOrigin":false}'
            )
        );
        assertEq(cdj.length, 132);
        assertEq(cdj.length, 82 + _katFields().length);
    }

    function test_D4_clientDataJSON_matchesFormula() public view {
        Rng memory r = Rng(keccak256("seed.digest.cdj"));
        assertEq(ph.clientDataJSON(bytes32(0), "").length, 82);
        assertEq(ph.clientDataJSON(bytes32(0), ""), GlauxRef.clientDataJSON(bytes32(0), ""));
        assertEq(
            ph.clientDataJSON(bytes32(type(uint256).max), ""), GlauxRef.clientDataJSON(bytes32(type(uint256).max), "")
        );
        for (uint256 i = 0; i < 8; i++) {
            bytes32 d = GlauxGen.word(r);
            bytes memory f = GlauxGen.randBytes(r, GlauxGen.next(r) % 200);
            assertEq(ph.clientDataJSON(d, f), GlauxRef.clientDataJSON(d, f));
        }
        bytes memory big = GlauxGen.randBytes(r, 1966);
        assertEq(ph.clientDataJSON(keccak256("d"), big).length, 2048);
    }

    function test_D4_webauthnMessage_knownAnswer() public view {
        // Python: sha256(ad + sha256(clientDataJSON))
        assertEq(
            ph.webauthnMessage(keccak256("digest"), _katAd(), _katFields()),
            0x58935ded0e5a526b07711b1d1b20c500ca6105c335ac5d02fc91f2bb67a30f05
        );
    }

    function test_D4_webauthnMessage_matchesFormula() public view {
        Rng memory r = Rng(keccak256("seed.digest.webauthn"));
        for (uint256 i = 0; i < 8; i++) {
            bytes32 d = GlauxGen.word(r);
            bytes memory ad = GlauxGen.randBytes(r, 37 + GlauxGen.next(r) % 219);
            bytes memory f = GlauxGen.randBytes(r, GlauxGen.next(r) % 120);
            assertEq(ph.webauthnMessage(d, ad, f), GlauxRef.webauthnMessage(d, ad, f));
        }
    }

    function test_D4_webauthnMessageRaw_matchesFormula() public view {
        bytes memory cdj = GlauxRef.clientDataJSON(keccak256("digest"), _katFields());
        assertEq(
            ph.webauthnMessageRaw(_katAd(), cdj), 0x58935ded0e5a526b07711b1d1b20c500ca6105c335ac5d02fc91f2bb67a30f05
        );
        // Arbitrary bytes, not parsed as JSON.
        bytes memory odd = bytes('{"challenge":"x","challenge":"y"}');
        assertEq(ph.webauthnMessageRaw(hex"01", odd), sha256(abi.encodePacked(hex"01", sha256(odd))));
        assertEq(ph.webauthnMessageRaw("", ""), sha256(abi.encodePacked(sha256(""))));
    }
}

/// @notice The Birth family (spec 5.7 r.1174, r.1192, 5.8 r.1244-1246; interface 12.2): birthDigest(c, index, subject)
/// = wrap(keccak256(abi.encode(BIRTH_TYPEHASH, c, uint8 index, subject))), with address(this) and no chainId.
/// @dev LibHarnessExt sits at the fixed addresses A and B. Known answers computed with Python `eth_utils.keccak`:
/// structHash = keccak(BIRTH_TYPEHASH || k("c") || w(2) || k("subject")), d = keccak(0x19 || 0x00 || A ||
/// structHash), `k("s")` = keccak of the UTF-8 bytes of s, `w(x)` the 32-byte big-endian word of x.
contract GlauxBirthDigestTest is ExtHarnessTest {
    address internal constant A = 0x2000000000000000000000000000000000000002;
    address internal constant B = 0x3000000000000000000000000000000000000003;
    bytes32 internal constant CONFIG_TH =
        keccak256("GlauxConfig(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt)");

    ILibHarnessExt internal xa;
    ILibHarnessExt internal xb;

    function setUp() public override {
        super.setUp();
        deployCodeTo("LibHarnessExt.sol:LibHarnessExt", A);
        deployCodeTo("LibHarnessExt.sol:LibHarnessExt", B);
        xa = ILibHarnessExt(A);
        xb = ILibHarnessExt(B);
        vm.chainId(10);
    }

    function test_V14_r1174_birthDigest_knownAnswer() public view {
        bytes32 sh = keccak256(abi.encode(GlauxRef.BIRTH_TYPEHASH, keccak256("c"), uint8(2), keccak256("subject")));
        // Python: keccak(BIRTH_TYPEHASH + k("c") + w(2) + k("subject"))
        assertEq(sh, 0x888974feb1b949398bcc15b3abfbedd9ba30f4e91dd68f0bba9dcf7b1d155685);
        // Python: keccak(b"\x19\x00" + A + structHash)
        assertEq(
            xa.birthDigest(keccak256("c"), 2, keccak256("subject")),
            0xa57be7b58f0e21fc9e906071281fd6910a08b3c65184838e04a21b783cd91aec
        );
        // Python: keccak(b"\x19\x00" + B + structHash)
        assertEq(
            xb.birthDigest(keccak256("c"), 2, keccak256("subject")),
            0xec37e1d5b924b1ee225ac9c10f7432549e37a5241a5dad4ed3e793d2258411d2
        );
        assertEq(xa.wrap(sh), xa.birthDigest(keccak256("c"), 2, keccak256("subject")), "wrap(structHash)");
    }

    /// @dev r.1244-1247 (DS-37): one of account, c, index, subject changed at a time changes the digest; each value
    /// equals the formula.
    function test_r1246_birthDigest_bindsAccountCIndexSubject() public view {
        Rng memory r = Rng(keccak256("seed.digest.birth"));
        for (uint256 t = 0; t < 8; t++) {
            bytes32 c = GlauxGen.word(r);
            uint8 index = uint8(GlauxGen.next(r) % 4);
            bytes32 subject = GlauxGen.word(r);
            bytes32 d = xa.birthDigest(c, index, subject);
            assertEq(d, GlauxRef.birthDigest(A, c, index, subject), "formula");
            assertTrue(xb.birthDigest(c, index, subject) != d, "account");
            assertTrue(xa.birthDigest(bytes32(uint256(c) ^ 1), index, subject) != d, "c");
            assertTrue(xa.birthDigest(c, index ^ 1, subject) != d, "index");
            assertTrue(xa.birthDigest(c, index, bytes32(uint256(subject) ^ (1 << 255))) != d, "subject");
        }
    }

    /// @dev The whole uint8 range of index is encoded as a word (abi.encode), not packed.
    function test_r1174_birthDigest_indexRange() public view {
        uint8[5] memory idx = [uint8(0), 1, 3, 4, 255];
        for (uint256 i = 0; i < 5; i++) {
            assertEq(
                xa.birthDigest(keccak256("c"), idx[i], keccak256("s")),
                GlauxRef.birthDigest(A, keccak256("c"), idx[i], keccak256("s"))
            );
        }
    }

    /// @dev r.1174: no chainId in the Birth family.
    function test_r1174_birthDigest_independentOfChainId() public {
        bytes32 d = xa.birthDigest(keccak256("c"), 1, keccak256("s"));
        vm.chainId(1);
        assertEq(xa.birthDigest(keccak256("c"), 1, keccak256("s")), d);
        vm.chainId(type(uint64).max);
        assertEq(xa.birthDigest(keccak256("c"), 1, keccak256("s")), d);
    }

    /// @dev The Birth digest differs from the Config digest built on the same words (V-05 family separation).
    function test_V05_birthDigest_differsFromConfigOnSameWords() public view {
        bytes32 c = keccak256("c");
        bytes32 s = keccak256("s");
        bytes32 configSame = GlauxRef.wrap(A, keccak256(abi.encode(CONFIG_TH, uint256(c), uint8(2), uint8(0), s, c)));
        assertTrue(xa.birthDigest(c, 2, s) != configSame);
        assertTrue(xa.birthDigest(c, 2, s) != xa.wrap(keccak256(abi.encode(c, uint8(2), s))), "typehash present");
    }
}
