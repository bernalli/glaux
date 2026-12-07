// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {VmSafe} from "forge-std/Vm.sol";
import {BKey, BBirth} from "../base/BirthKit.sol";
import {InitMatrixKit} from "./InitMatrixKit.sol";
import {CurveMath, WCurve} from "./CurveMath.sol";

/// @notice V-22, transplant of an honest birth proof onto a key built from it: from the honest signature (r, s) of a
/// key Q on a message e, the point Y = Q + ((e - h)/r)*G verifies (r, s) on another message h. With h the message of a
/// configuration that holds Q in slot j (it does not bind slotHash(Y)), Y goes into slot j with a consistent slotHash
/// and the transplanted signature as its proof: initialize (SEL_INIT, called directly on the clone) must fail with
/// exactly BadAuth, because the digest it checks binds c and slotHash(Y); code, slots, logs and balances unchanged.
/// The positive: the honest proof of Q on the exact digest of that same configuration is accepted.
/// @dev Spec §11.3 V-22, lines 3182-3189; §5.8, lines 1402-1404 (the birth digest of slot j binds c, the index and
/// slotHash[j]) and line 1419 (step 6); §5.2, lines 1096-1099 (the message each kind verifies). For kinds 2 and 4, e
/// and h are the messages the curve actually signs: sha256(authenticatorData || sha256(clientDataJSON)) with the
/// challenge base64url(d) for kind 2, and for kind 4 the readable EIP-712 digest keccak256(0x1901 || domain(account) ||
/// birthStructHash(c, j, slotHash[j])), which binds the same fields. Kinds 3 and 4 use the kit's low-s signature and
/// take as key the address that ecrecover returns on h for the transplanted signature.
/// Independent checks, before the account is called, with CurveMath (Jacobian arithmetic written from the textbook
/// formulas; no precompile, no code shared with the vendored software verifier, the 0x100 precompile or ecrecover):
/// (r, s) verifies under Q on e (a control of CurveMath itself), under Y on h, and not under Y on the message the
/// account derives for slot j. Y is built twice and the two must agree: Q + t*G by CurveMath.add, with t*G from the
/// cheatcode, and (q + t)*G from the cheatcode alone. For secp256k1 the address of that point must also equal the
/// ecrecover result. A private key of Y exists for the test (q + t) but the configuration never signs with it: the
/// attacker of V-22 knows Q, not q, so no honest proof under Y is part of the positive.
contract GlauxInitializeTransplantTest is InitMatrixKit {
    /// @dev Everything one transplant case needs, kept in memory to stay off the stack.
    struct Transplant {
        uint8 kind;
        uint8 n;
        uint8 j;
        BKey q;
        bytes curveSig; // the honest CurveSig of Q, reused unchanged as the transplanted proof
        uint256 e; // the curve message of Q's honest proof
        uint256 h; // the curve message of slot j in the configuration that holds Q
        uint256 r;
        uint256 s;
        uint256 qx;
        uint256 qy;
        uint256 yx;
        uint256 yy;
        bytes yKey;
        BBirth withQ; // other slots B, Q in slot j, honest proofs: the positive
        BBirth withY; // the same other slots B, Y in slot j with the transplanted proof
    }

    uint256 private constant S_MASK = (1 << 255) - 1;

    function test_V22_transplant_kind1_n3Slot1() public {
        _transplant(1, 3, 1);
    }

    function test_V22_transplant_kind2_n3Slot1() public {
        _transplant(2, 3, 1);
    }

    function test_V22_transplant_kind3_n3Slot1() public {
        _transplant(3, 3, 1);
    }

    function test_V22_transplant_kind4_n3Slot1() public {
        _transplant(4, 3, 1);
    }

    function test_V22_transplant_kind1_n4Slot3() public {
        _transplant(1, 4, 3);
    }

    function test_V22_transplant_kind2_n4Slot3() public {
        _transplant(2, 4, 3);
    }

    function test_V22_transplant_kind3_n4Slot3() public {
        _transplant(3, 4, 3);
    }

    function test_V22_transplant_kind4_n4Slot3() public {
        _transplant(4, 4, 3);
    }

    /// @notice The curve constants of CurveMath are the curves of the kit: G is on the curve and equals 1*G of the
    /// cheatcodes, and the orders equal the kit's.
    function test_V22_curveConstants() public {
        WCurve memory r1 = CurveMath.secp256r1();
        assertTrue(CurveMath.onCurve(r1, r1.gx, r1.gy), "secp256r1: G on the curve");
        (uint256 x, uint256 y) = vm.publicKeyP256(1);
        assertEq(x, r1.gx, "secp256r1: G.x");
        assertEq(y, r1.gy, "secp256r1: G.y");
        assertEq(r1.n, P256_N, "secp256r1: order");
        WCurve memory k1 = CurveMath.secp256k1();
        assertTrue(CurveMath.onCurve(k1, k1.gx, k1.gy), "secp256k1: G on the curve");
        VmSafe.Wallet memory w = vm.createWallet(1);
        assertEq(w.publicKeyX, k1.gx, "secp256k1: G.x");
        assertEq(w.publicKeyY, k1.gy, "secp256k1: G.y");
        assertEq(k1.n, SECP256K1_N, "secp256k1: order");
    }

    // ------------------------------------------------------------------------------------------------ steps

    function _transplant(uint8 kind, uint8 n, uint8 j) private {
        Transplant memory t;
        t.kind = kind;
        t.n = n;
        t.j = j;
        _honest(t);
        _withQ(t);
        if (kind <= 2) _buildY256r1(t);
        else _buildY256k1(t);
        _withY(t);
        _independentChecks(t);
        string memory label = string.concat(labelField("kind=", kind), labelField(" n=", n), labelField(" slot=", j));
        createClone(t.withY.c);
        expectInitRejected(t.withY.acct, initCalldata(t.withY.segment), errBadAuth(), string.concat(label, " Y"));
        expectBorn(t.withQ, string.concat(label, " Q, honest proof on the exact digest"));
    }

    /// @dev Q and its honest proof come from a birth A of their own (other slots A): e is the message of that proof.
    function _honest(Transplant memory t) private pure {
        BBirth memory a = makeBirth(t.n, _kinds(t, true), _seed(t, "A"));
        t.q = copyKey(a.keys[t.j]);
        t.e = uint256(_curveMessage(t.kind, a, t.j));
        t.curveSig = tailFrom(a.proofs[t.j], 1 + t.q.key.length);
        t.r = wordAt(t.curveSig, t.curveSig.length - 64);
        uint256 last = wordAt(t.curveSig, t.curveSig.length - 32);
        t.s = t.kind <= 2 ? last : last & S_MASK;
        if (t.kind >= 3) assertLe(t.s, SECP256K1_HALF_N, "the kit emits low-s");
    }

    /// @dev The configuration with other slots B and Q in slot j, honest proofs everywhere: h is the message of slot j
    /// there, a message that names slotHash(Q), not slotHash(Y).
    function _withQ(Transplant memory t) private pure {
        BBirth memory b = makeBirth(t.n, _kinds(t, false), _seed(t, "B"));
        b.keys[t.j] = copyKey(t.q);
        rebind(b);
        _assertDistinct(b, "with Q");
        t.h = uint256(_curveMessage(t.kind, b, t.j));
        assertTrue(t.h != t.e, "e and h must differ");
        t.withQ = b;
    }

    /// @dev t = (e - h)/r mod n; Y = Q + t*G.
    function _buildY256r1(Transplant memory t) private {
        WCurve memory c = CurveMath.secp256r1();
        uint256 n = c.n;
        uint256 tt = _shift(t, n);
        (t.qx, t.qy) = _xy(t.q.key);
        (uint256 shiftX, uint256 shiftY) = vm.publicKeyP256(tt);
        (t.yx, t.yy) = CurveMath.add(c, t.qx, t.qy, shiftX, shiftY);
        uint256 y = addmod(t.q.sk, tt, n);
        assertTrue(y != 0, "Y is not the point at infinity");
        (uint256 cx, uint256 cy) = vm.publicKeyP256(y);
        assertEq(t.yx, cx, "Y.x: CurveMath sum and cheatcode differ");
        assertEq(t.yy, cy, "Y.y: CurveMath sum and cheatcode differ");
        t.yKey = abi.encodePacked(t.yx, t.yy);
    }

    /// @dev For secp256k1 the key is an address: the one ecrecover returns on h for the transplanted signature; it
    /// must be the address of the point Q + t*G.
    function _buildY256k1(Transplant memory t) private {
        WCurve memory c = CurveMath.secp256k1();
        uint256 n = c.n;
        uint256 tt = _shift(t, n);
        VmSafe.Wallet memory qw = vm.createWallet(t.q.sk);
        assertEq(qw.addr, address(bytes20(t.q.key)), "Q: wallet address");
        (t.qx, t.qy) = (qw.publicKeyX, qw.publicKeyY);
        VmSafe.Wallet memory tw = vm.createWallet(tt);
        (t.yx, t.yy) = CurveMath.add(c, t.qx, t.qy, tw.publicKeyX, tw.publicKeyY);
        address recovered = _recover(t, bytes32(t.h));
        assertTrue(recovered != address(0), "ecrecover on h returned no address");
        assertEq(recovered, _addressOf(t.yx, t.yy), "ecrecover on h differs from the address of Q + t*G");
        uint256 y = addmod(t.q.sk, tt, n);
        assertTrue(y != 0, "Y is not the point at infinity");
        assertEq(vm.createWallet(y).addr, recovered, "Y: cheatcode address differs");
        t.yKey = abi.encodePacked(recovered);
    }

    /// @dev The same other slots B, Y in slot j (no private key), committed consistently; the other slots sign their
    /// digests, slot j carries the honest CurveSig of Q unchanged.
    function _withY(Transplant memory t) private pure {
        BBirth memory b = makeBirth(t.n, _kinds(t, false), _seed(t, "B"));
        b.keys[t.j] = BKey(t.kind, 0, t.yKey);
        rebind(b);
        b.proofs[t.j] = curveProof(b.keys[t.j], t.curveSig);
        b.segment = rebuildSegment(b);
        _assertDistinct(b, "with Y");
        assertTrue(grammarAccepts(b.segment), "the transplanted segment must be well encoded");
        t.withY = b;
    }

    function _independentChecks(Transplant memory t) private pure {
        WCurve memory c = t.kind <= 2 ? CurveMath.secp256r1() : CurveMath.secp256k1();
        assertTrue(CurveMath.onCurve(c, t.yx, t.yy), "Y on the curve");
        assertTrue(CurveMath.verify(c, t.e, t.r, t.s, t.qx, t.qy), "CurveMath: honest signature under Q on e");
        assertFalse(CurveMath.verify(c, t.e ^ 1, t.r, t.s, t.qx, t.qy), "CurveMath: honest signature on another e");
        assertTrue(CurveMath.verify(c, t.h, t.r, t.s, t.yx, t.yy), "CurveMath: transplant under Y on h");
        BBirth memory b = t.withY;
        uint256 effective = uint256(_curveMessage(t.kind, b, t.j));
        assertFalse(CurveMath.verify(c, effective, t.r, t.s, t.yx, t.yy), "CurveMath: transplant on the account digest");
    }

    // ------------------------------------------------------------------------------------------------ helpers

    /// @dev Kinds of a birth with `kind` in slot j and secp256k1 kinds elsewhere; A and B differ, so e != h.
    function _kinds(Transplant memory t, bool forA) private pure returns (uint8[4] memory k) {
        for (uint256 i = 0; i < t.n; i++) {
            k[i] = (i % 2 == 0) == forA ? uint8(4) : uint8(3);
        }
        k[t.j] = t.kind;
    }

    function _seed(Transplant memory t, string memory tag) private pure returns (uint256) {
        return uint256(keccak256(abi.encode("glaux.test.transplant", tag, t.kind, t.n, t.j)));
    }

    /// @dev The value the curve signs for the birth proof of slot j of `b` (spec §5.2, lines 1096-1099): the birth
    /// digest d for kinds 1 and 3, the WebAuthn message of d for kind 2, and for kind 4 the EIP-712 typed digest of
    /// the birth struct with the account as verifyingContract.
    function _curveMessage(uint8 kind, BBirth memory b, uint8 j) private pure returns (bytes32) {
        bytes32 subject = b.h.slotHashes[j];
        if (kind == 4) return typedDigest(b.acct, birthStructHash(b.c, j, subject));
        bytes32 d = birthDigest(b.c, j, subject);
        if (kind == 2) return webauthnHash(d, DEFAULT_AUTH_DATA, DEFAULT_CLIENT_FIELDS);
        return d;
    }

    /// @dev (e - h) * r^-1 mod n; zero would make Y = Q.
    function _shift(Transplant memory t, uint256 n) private pure returns (uint256 tt) {
        uint256 diff = addmod(t.e % n, n - (t.h % n), n);
        tt = mulmod(diff, CurveMath.invMod(t.r, n), n);
        assertTrue(tt != 0, "the shift must be non-zero");
    }

    function _recover(Transplant memory t, bytes32 message) private pure returns (address) {
        uint256 vs = wordAt(t.curveSig, 32);
        uint8 v = uint8(27 + (vs >> 255));
        return ecrecover(message, v, bytes32(t.r), bytes32(t.s));
    }

    function _xy(bytes memory key) private pure returns (uint256 x, uint256 y) {
        x = wordAt(key, 0);
        y = wordAt(key, 32);
    }

    function _addressOf(uint256 x, uint256 y) private pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(x, y)))));
    }

    /// @dev No two slots hold the same material: the only defect of the transplant case is the proof of slot j.
    function _assertDistinct(BBirth memory b, string memory what) private pure {
        for (uint256 i = 0; i < b.n; i++) {
            for (uint256 k = i + 1; k < b.n; k++) {
                assertFalse(sameMaterial(b.keys[i], b.keys[k]), string.concat(what, ": repeated key material"));
            }
        }
    }
}
