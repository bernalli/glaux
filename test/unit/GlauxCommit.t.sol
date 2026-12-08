// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {HarnessTest, GlauxRef, GlauxGen, Rng} from "../lib/GlauxEncoder.sol";
import {ILibHarness} from "../harness/ILibHarness.sol";
import {Expect} from "../lib/Expect.sol";

/// @notice Plan D.4, commitment (spec 5.3, 5.4 r.794-803, 5.1 clone init code): slotHash, keyId, pqRoot, X, c,
/// the CREATE2 address, checkCommitment in both branches, withCommitment.
/// @dev Known answers computed with Python `eth_utils.keccak` over the byte strings written next to each literal;
/// `k("s")` below means keccak256 of the UTF-8 bytes of s.
contract GlauxCommitTest is HarnessTest {
    address internal constant NICK_ADDR = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    uint256 internal constant ROTATED_BIT = 1 << 58;
    uint256 internal constant ANCHORED_BIT = 1 << 60;
    uint256 internal constant LOW_64 = 2 ** 64 - 1;

    function _keyP() internal pure returns (bytes memory k) {
        k = new bytes(64);
        for (uint256 i = 0; i < 64; i++) {
            k[i] = bytes1(uint8(i + 1)); // 0x01..0x40
        }
    }

    function _addr44() internal pure returns (bytes memory) {
        return abi.encodePacked(address(0x4444444444444444444444444444444444444444));
    }

    /// @dev Checks the in-test reference formulas against the Python known answers (no harness involved).
    function test_ref_commitFormulasMatchKnownAnswers() public pure {
        bytes32[4] memory sh = _katSlotHashes();
        assertEq(GlauxRef.slotHash(1, _keyP()), sh[0]);
        assertEq(GlauxRef.slotHash(3, _addr44()), sh[2]);
        bytes32 root = GlauxRef.pqRoot(1, _kat3KeyIds());
        assertEq(root, 0x005559587a54c0086dcaab1ad5531fb1f3cc931086c077c4d5d4019bde5b3c99);
        assertEq(GlauxRef.commitX(root, keccak256("salt")), KAT_X);
        assertEq(GlauxRef.commitC(3, sh, KAT_X), KAT_C3);
        assertEq(GlauxRef.commitC(4, sh, KAT_X), KAT_C4);
        assertEq(GlauxRef.create2(NICK_ADDR, KAT_C3, keccak256("init")), 0xBdc54A3f6e4a06FA87496d6021C2B8Ffcc3848f2);
        assertEq(keccak256(KAT_CLONE_INIT_5555), 0xb515a5d7c1f9e2e7ca35ff9fb984e03b131d06fdd58f4a166996168fd287eeda);
    }

    // ------------------------------------------------------------------ slotHash, keyId

    function test_D4_slotHash_knownAnswers() public view {
        // Python: keccak(b"\x01" + bytes(range(1, 65)))
        assertEq(h.slotHash(1, _keyP()), 0xa3ef6c69a3c7e4bd9533d4e267bfcdd7bb37deb433fde3fb55b1e9d8d0f45f1a);
        // Python: keccak(b"\x03" + b"\x44" * 20)
        assertEq(h.slotHash(3, _addr44()), 0xd436289ef402ccae29fa9b7a668c9a2ef5109299a5e0b22de9160a175d4d1cb6);
    }

    function test_D4_slotHash_everyKindMatchesFormula() public view {
        Rng memory r = Rng(keccak256("seed.commit.slothash"));
        for (uint8 kind = 1; kind <= 4; kind++) {
            for (uint256 i = 0; i < 4; i++) {
                bytes memory key = GlauxGen.key(r, kind);
                assertEq(h.slotHash(kind, key), GlauxRef.slotHash(kind, key));
            }
        }
        // The kind byte is part of the preimage: the same point under kinds 1 and 2 hashes differently.
        assertTrue(h.slotHash(1, _keyP()) != h.slotHash(2, _keyP()));
        assertTrue(h.slotHash(3, _addr44()) != h.slotHash(4, _addr44()));
    }

    function test_D4_keyId_knownAnswer() public view {
        // Python: keccak(keccak(b"pk0"))
        assertEq(h.keyId(keccak256("pk0")), 0x23e0276bad15d88dfcd56f5f1559bffcbeb4c25b7c699423e65f945c47a63a7c);
        assertEq(h.keyId(bytes32(0)), keccak256(abi.encodePacked(bytes32(0))));
    }

    // ------------------------------------------------------------------ pqRoot, X, c

    function _kat3KeyIds() internal pure returns (bytes32[4] memory) {
        return [
            keccak256(abi.encodePacked(keccak256("pk0"))),
            bytes32(0),
            keccak256(abi.encodePacked(keccak256("pk2"))),
            bytes32(0)
        ];
    }

    function test_D4_pqRoot_knownAnswer() public view {
        // Python: keccak(b"\x12" + (1).to_bytes(4, "big") + keccak(k("pk0")) + 32*b"\0" + keccak(k("pk2")) + 32*b"\0")
        assertEq(h.pqRoot(1, _kat3KeyIds()), 0x005559587a54c0086dcaab1ad5531fb1f3cc931086c077c4d5d4019bde5b3c99);
    }

    function test_D4_pqRoot_zeroVectorIsZeroForAnyEpoch() public view {
        bytes32[4] memory z;
        assertEq(h.pqRoot(0, z), bytes32(0));
        assertEq(h.pqRoot(1, z), bytes32(0));
        assertEq(h.pqRoot(type(uint32).max, z), bytes32(0));
    }

    function test_D4_pqRoot_matchesFormula() public view {
        Rng memory r = Rng(keccak256("seed.commit.pqroot"));
        for (uint256 j = 0; j < 4; j++) {
            bytes32[4] memory k;
            k[j] = GlauxGen.word(r);
            uint32 e = uint32(GlauxGen.next(r));
            assertEq(h.pqRoot(e, k), GlauxRef.pqRoot(e, k));
            assertEq(h.pqRoot(e, k), keccak256(abi.encodePacked(uint8(0x12), e, k[0], k[1], k[2], k[3])));
        }
        // The epoch is part of the preimage.
        bytes32[4] memory kk = _kat3KeyIds();
        assertTrue(h.pqRoot(1, kk) != h.pqRoot(2, kk));
    }

    function test_D4_commitX_knownAnswer() public view {
        bytes32 root = 0x005559587a54c0086dcaab1ad5531fb1f3cc931086c077c4d5d4019bde5b3c99;
        // Python: keccak(b"\x11" + pqRoot + k("salt"))
        assertEq(h.commitX(root, keccak256("salt")), 0x609b98cbbdcdfc804315418201ede481de8235f099bdf4590dc304dde056d313);
        assertEq(h.commitX(bytes32(0), keccak256("salt")), GlauxRef.commitX(bytes32(0), keccak256("salt")));
    }

    function _katSlotHashes() internal pure returns (bytes32[4] memory sh) {
        sh[0] = 0xa3ef6c69a3c7e4bd9533d4e267bfcdd7bb37deb433fde3fb55b1e9d8d0f45f1a; // slotHash(1, 0x01..0x40)
        sh[1] = keccak256("opaque");
        sh[2] = 0xd436289ef402ccae29fa9b7a668c9a2ef5109299a5e0b22de9160a175d4d1cb6; // slotHash(3, 0x44 * 20)
        sh[3] = keccak256("opaque4");
    }

    bytes32 internal constant KAT_X = 0x609b98cbbdcdfc804315418201ede481de8235f099bdf4590dc304dde056d313;
    // Python: keccak(b"\x10" + b"\x03" + sh0 + k("opaque") + sh2 + X)
    bytes32 internal constant KAT_C3 = 0x8b4d7906208e2182f84dd80e1d2140fc2a6d4f0a5172b6ebea342ab676467bfd;
    // Python: keccak(b"\x10" + b"\x04" + sh0 + k("opaque") + sh2 + k("opaque4") + X)
    bytes32 internal constant KAT_C4 = 0x30987185a07ff4087397ecc555a7a3c92b600be7cef25e8c13323fe85684d058;

    function test_D4_commitC_knownAnswers() public view {
        bytes32[4] memory sh = _katSlotHashes();
        assertEq(h.commitC(4, sh, KAT_X), KAT_C4);
        // n = 3 covers slotHash[0..2] only: the fourth entry is ignored.
        assertEq(h.commitC(3, sh, KAT_X), KAT_C3);
        sh[3] = 0;
        assertEq(h.commitC(3, sh, KAT_X), KAT_C3);
    }

    function test_D4_commitC_matchesFormula() public view {
        Rng memory r = Rng(keccak256("seed.commit.c"));
        for (uint256 i = 0; i < 8; i++) {
            bytes32[4] memory sh = [GlauxGen.word(r), GlauxGen.word(r), GlauxGen.word(r), GlauxGen.word(r)];
            bytes32 x = GlauxGen.word(r);
            assertEq(h.commitC(3, sh, x), GlauxRef.commitC(3, sh, x));
            assertEq(h.commitC(4, sh, x), GlauxRef.commitC(4, sh, x));
        }
    }

    // ------------------------------------------------------------------ CREATE2 address and clone init code

    function test_D4_create2Address_knownAnswer() public view {
        // Python: keccak(b"\xff" + NICK + c3 + k("init"))[12:]
        assertEq(h.create2Address(KAT_C3, keccak256("init")), 0xBdc54A3f6e4a06FA87496d6021C2B8Ffcc3848f2);
        assertEq(h.create2Address(KAT_C3, keccak256("init")), GlauxRef.create2(NICK_ADDR, KAT_C3, keccak256("init")));
    }

    bytes internal constant KAT_CLONE_INIT_5555 =
        hex"3d603480600a3d3981f33615603257363d3d373d3d3d363d7355555555555555555555555555555555555555555af43d82803e903d91603057fd5bf35b00";

    function test_D4_cloneInitCode_exactBytes() public view {
        address impl = 0x5555555555555555555555555555555555555555;
        bytes memory code = h.cloneInitCode(impl);
        assertEq(code.length, 62);
        assertEq(code, KAT_CLONE_INIT_5555);
        bytes memory built = abi.encodePacked(
            hex"3d603480600a3d3981f3",
            hex"3615603257",
            hex"363d3d373d3d3d363d73",
            address(0x1234567890123456789012345678901234567890),
            hex"5af43d82803e903d91603057fd5bf3",
            hex"5b00"
        );
        assertEq(h.cloneInitCode(0x1234567890123456789012345678901234567890), built);
    }

    function test_D4_initHash_knownAnswer() public view {
        // Python: keccak(clone init code with impl = 0x55 * 20)
        assertEq(
            h.initHash(0x5555555555555555555555555555555555555555),
            0xb515a5d7c1f9e2e7ca35ff9fb984e03b131d06fdd58f4a166996168fd287eeda
        );
        assertEq(h.initHash(address(0xbeef)), keccak256(h.cloneInitCode(address(0xbeef))));
    }

    function test_D4_cloneInitCode_deploysThe52ByteRuntime() public {
        bytes memory code = h.cloneInitCode(address(0xbeef));
        address clone;
        assembly ("memory-safe") {
            clone := create(0, add(code, 32), mload(code))
        }
        assertTrue(clone != address(0));
        bytes memory runtime = new bytes(52);
        for (uint256 i = 0; i < 52; i++) {
            runtime[i] = code[10 + i];
        }
        assertEq(clone.code, runtime);
    }

    // ------------------------------------------------------------------ checkCommitment

    function _harnessAt(bytes32 c, bytes32 initHash) internal returns (ILibHarness at) {
        address a = GlauxRef.create2(NICK_ADDR, c, initHash);
        deployCodeTo("LibHarness.sol:LibHarness", a);
        at = ILibHarness(a);
    }

    function test_D4_checkCommitment_create2Branch_accepts() public {
        bytes32 initHash = keccak256("init");
        ILibHarness at = _harnessAt(KAT_C3, initHash);
        assertEq(address(at), 0xBdc54A3f6e4a06FA87496d6021C2B8Ffcc3848f2);
        // Without ROTATED, checkCommitment fails closed with BadConfig even at the CREATE2 address.
        _expectBadConfig(address(at), abi.encodeCall(ILibHarness.checkCommitment, (0, KAT_C3, initHash)));
        _expectBadConfig(address(at), abi.encodeCall(ILibHarness.checkCommitment, (ANCHORED_BIT, KAT_C3, initHash)));
        _expectBadConfig(
            address(at),
            abi.encodeCall(
                ILibHarness.checkCommitment, (ANCHORED_BIT | (uint256(keccak256("junk")) << 64), KAT_C3, initHash)
            )
        );
        _expectBadConfig(
            address(at), abi.encodeCall(ILibHarness.checkCommitment, (LOW_64 & ~ROTATED_BIT, KAT_C3, initHash))
        );
        _expectBadConfig(
            address(at),
            abi.encodeCall(
                ILibHarness.checkCommitment, (ANCHORED_BIT | ((uint256(KAT_C3) >> 64) << 64), KAT_C3, initHash)
            )
        );
    }

    function test_D4_checkCommitment_create2Branch_BadConfig() public {
        bytes32 initHash = keccak256("init");
        ILibHarness at = _harnessAt(KAT_C3, initHash);
        // Any bit of c matters in this branch, including the low 64.
        uint256[4] memory bits = [uint256(0), 63, 64, 255];
        for (uint256 i = 0; i < 4; i++) {
            bytes32 c2 = bytes32(uint256(KAT_C3) ^ (1 << bits[i]));
            _expectBadConfig(address(at), abi.encodeCall(ILibHarness.checkCommitment, (ANCHORED_BIT, c2, initHash)));
        }
        _expectBadConfig(
            address(at), abi.encodeCall(ILibHarness.checkCommitment, (ANCHORED_BIT, KAT_C3, keccak256("other")))
        );
        // The same commitment checked by a contract at another address.
        _expectBadConfig(address(h), abi.encodeCall(ILibHarness.checkCommitment, (ANCHORED_BIT, KAT_C3, initHash)));
        // High bits of st equal to c do not help without ROTATED.
        uint256 st = ((uint256(KAT_C3) >> 64) << 64) | ANCHORED_BIT;
        _expectBadConfig(address(h), abi.encodeCall(ILibHarness.checkCommitment, (st, KAT_C3, initHash)));
    }

    function test_D4_checkCommitment_rotatedBranch_accepts() public view {
        Rng memory r = Rng(keccak256("seed.commit.rotated"));
        for (uint256 i = 0; i < 8; i++) {
            bytes32 c = GlauxGen.word(r);
            uint256 low = GlauxGen.next(r) & LOW_64;
            uint256 st = ((uint256(c) >> 64) << 64) | low | ROTATED_BIT;
            h.checkCommitment(st, c, keccak256("whatever"));
            // The low 64 bits of c are not compared.
            h.checkCommitment(st, bytes32(uint256(c) ^ LOW_64), bytes32(0));
        }
    }

    function test_D4_checkCommitment_rotatedBranch_BadConfig() public {
        Rng memory r = Rng(keccak256("seed.commit.rotated.bad"));
        bytes32 c = GlauxGen.word(r);
        uint256 st = ((uint256(c) >> 64) << 64) | ROTATED_BIT | ANCHORED_BIT;
        for (uint256 b = 64; b < 256; b += 13) {
            _expectBadConfig(
                address(h), abi.encodeCall(ILibHarness.checkCommitment, (st, bytes32(uint256(c) ^ (1 << b)), 0))
            );
        }
        _expectBadConfig(
            address(h), abi.encodeCall(ILibHarness.checkCommitment, (st, bytes32(uint256(c) ^ (1 << 255)), 0))
        );
        // With ROTATED the CREATE2 branch is not taken, even where it would succeed.
        bytes32 initHash = keccak256("init");
        ILibHarness at = _harnessAt(KAT_C3, initHash);
        uint256 stOther = ((uint256(keccak256("other")) >> 64) << 64) | ROTATED_BIT;
        _expectBadConfig(address(at), abi.encodeCall(ILibHarness.checkCommitment, (stOther, KAT_C3, initHash)));
    }

    function _expectBadConfig(address target, bytes memory data) internal {
        Expect.expectRevertExact(target, 0, data, errBadConfig());
    }

    // ------------------------------------------------------------------ withCommitment

    function _with(uint256 st, bytes32 c) internal pure returns (uint256) {
        return (st & LOW_64) | ROTATED_BIT | ((uint256(c) >> 64) << 64);
    }

    function test_D4_withCommitment_keepsLow64SetsRotated() public view {
        Rng memory r = Rng(keccak256("seed.commit.with"));
        for (uint256 i = 0; i < 16; i++) {
            uint256 st = GlauxGen.next(r);
            if (i % 2 == 0) st &= ~ROTATED_BIT;
            bytes32 c = GlauxGen.word(r);
            uint256 w = h.withCommitment(st, c);
            assertEq(w, _with(st, c));
            assertEq(w & LOW_64 & ~ROTATED_BIT, st & LOW_64 & ~ROTATED_BIT, "low 64 bits");
            assertTrue(w & ROTATED_BIT != 0, "ROTATED");
            assertEq(w >> 64, uint256(c) >> 64, "commitmentHigh");
            // The result passes the rotated branch for c.
            h.checkCommitment(w, c, bytes32(0));
        }
        assertEq(h.withCommitment(0, bytes32(0)), ROTATED_BIT);
        assertEq(h.withCommitment(type(uint256).max, bytes32(0)), LOW_64);
        assertEq(h.withCommitment(0, bytes32(type(uint256).max)), ~LOW_64 | ROTATED_BIT);
    }

    /// @dev c is defined for n in {3, 4} only.
    function test_D4_commitC_nOutOfRange_BadEncoding() public {
        bytes32[4] memory sh = [keccak256("a"), keccak256("b"), keccak256("c"), keccak256("d")];
        uint8[5] memory ns = [uint8(0), 1, 2, 5, 255];
        for (uint256 i = 0; i < 5; i++) {
            expectErr(abi.encodeCall(ILibHarness.commitC, (ns[i], sh, keccak256("x"))), errBadEncoding());
        }
    }
}
