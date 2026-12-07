// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {console2} from "forge-std/console2.sol";
import {GlauxRef} from "../lib/GlauxEncoder.sol";
import {IVerifyHarness} from "../harness/IVerifyHarness.sol";

/// @dev One P-256 verification input: h || r || s || x || y.
struct P256Case {
    bytes32 h;
    bytes32 r;
    bytes32 s;
    bytes32 x;
    bytes32 y;
}

// What the code at 0x100 (or at the software verifier address) does when called.
enum P256SlotCond {
    Absent, // no code
    EmptyReturn, // success, no return data
    Ret31, // success, 31 zero bytes
    Ret32NotOne, // success, 32 bytes, word != 1 (lowest bit set)
    Ret64, // success, 64 bytes, first word == 1
    Revert, // revert, 32 bytes equal to 1
    Echo, // success, returns its whole input (160 bytes)
    AlwaysOneOnProbe, // 32 bytes equal to 1 on the known vector and on its negative twin, 32 zero bytes otherwise
    Equivalent // the software verifier runtime
}

/// @notice Shared setup and helpers of the P-256 verifier tests (interface sections 2.0, 2.1, 4, 5).
/// @dev Profiles. Under the default profile (Prague) 0x100 has no code and the tests etch it; under the Osaka profile
/// 0x100 is the native precompile, which forge refuses to etch. `nativePresent` is detected in `setUp` with the known
/// vector PV (success, exactly 32 bytes, word 1) and every test that would etch 0x100 runs its "native present" variant
/// with the same verdicts instead. No test is skipped.
///
/// Presence of 0x100 (interface 2.1 step 2). After a signature that 0x100 does not accept, the verifier sends the
/// known vector PV and, only if 0x100 accepts it, the negative twin of PV (the lowest bit of its hash flipped). 0x100
/// is present when it accepts the first and refuses the second; in every other case the software verifier decides.
///
/// Native and software backend. Under Prague the native backend is simulated by the software verifier runtime etched
/// at 0x100; under Osaka it is the precompile. `_assertBackends` sends one case to: the software verifier alone, the
/// harness with an empty 0x100 (software backend), 0x100 alone, the harness without software (native backend only),
/// and the harness with both, and asserts the same verdict everywhere.
///
/// Boundary vectors (constants below) were computed offline with an affine P-256 implementation and each one was
/// checked twice: by a textbook ECDSA verification and by an independent ECDSA library (prehashed 32-byte digest).
/// Derivation, with tags hashed by SHA-256 and reduced mod n: S1 uses a known private key d and nonce k with
/// h = k - r*d mod n, so s = 1; the others pick u, v and either the key Q (then R = uG + vQ) or the point R (then
/// Q = v^-1 (R - uG)), with r = R.x mod n, s = r * v^-1 mod n, h = u * s mod n. XZ has key x = 0 (the curve has a
/// point with x = 0); Y1 and YM have key y = 1 and y = p - 1 (roots of x^3 - 3x + b - 1); RL has R.x = 5 so r = 5;
/// RH has R.x = n + 3 (a point of the curve, n + 3 < p) so r = 3 only after the reduction R.x mod n.
abstract contract GlauxVerifyP256Base is Test {
    address internal constant P256_SLOT = address(0x100);

    string internal constant SOFT_ARTIFACT_ID = "P256Verifier.sol:P256Verifier";
    string internal constant HARNESS_ARTIFACT_ID = "VerifyHarness.sol:VerifyHarness";

    /// @dev P-256 field prime, group order and curve coefficient b (a = -3).
    uint256 internal constant P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff;
    uint256 internal constant N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;
    uint256 internal constant CURVE_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b;

    // Known vector PV of the interface (a valid P-256 signature).
    bytes32 internal constant PV_H = 0x547c05d9093cf1004d4426a5d03202cf500c22777a87f05c18ac247e38fc572e;
    bytes32 internal constant PV_R = 0x56464d0bb7014173461871178e264acd5e981572bc495d8978bb5b16ca4895bb;
    bytes32 internal constant PV_S = 0x1018fa59ce5f3bdd39e7df090dd93309be390b068a7cd3123a492cccd3524e5d;
    bytes32 internal constant PV_X = 0xc9b91be23306ebbd29f0f1718a1db88a151200eb10c6aad04aa24f8006704de6;
    bytes32 internal constant PV_Y = 0x0accddfa8e09bddc03677b1f83a1d4aced4155d44ca7c1fd5226b8d312b7de6f;

    // S1: valid signature with s = 1 (its twin with s = n - 1 is valid too).
    bytes32 internal constant S1_H = 0xdfe08f5babbf7300141e5593ddb84db39f479a2d93887f48eb79a7bede964cc3;
    bytes32 internal constant S1_R = 0x7643e2a1b07b7cf03bfdcce7bebbbdcf5a95b55cbb6a3729286367c4658f3346;
    bytes32 internal constant S1_S = 0x0000000000000000000000000000000000000000000000000000000000000001;
    bytes32 internal constant S1_X = 0xf1b12075fd03485769ff606d2a31ca8c762dfabc83ff55d147ba8ff3aa23f5d6;
    bytes32 internal constant S1_Y = 0xc9df106cc768959ae6fc88b9b06489d3548bddedcfd6b2b08b29e7aa933a4c5a;

    // XZ: valid signature under the key (0, y0).
    bytes32 internal constant XZ_H = 0x9f13fd6608a56f5c727a20bc6481e0f304380a00273c491c3e250d5d11207c61;
    bytes32 internal constant XZ_R = 0x64a5f19735c301860a39aa6e55f81ecd732372bf57e6486b955c1a8b947cb204;
    bytes32 internal constant XZ_S = 0x52f145a676f837b806bf6d728d9c972af5568f358bdf896eb006e79cb9fc1e9c;
    bytes32 internal constant XZ_X = 0x0000000000000000000000000000000000000000000000000000000000000000;
    bytes32 internal constant XZ_Y = 0x66485c780e2f83d72433bd5d84a06bb6541c2af31dae871728bf856a174f93f4;

    // Y1: valid signature under the key (x1, 1).
    bytes32 internal constant Y1_H = 0xac72a73e5902c431698dd63c80869de28713ffe2f6f95ad5a53b88e2aa04eb76;
    bytes32 internal constant Y1_R = 0x39b2d44f6aafd9dcf034c1284b198bbac5b01ae68e13408ef36694b5c57b5f91;
    bytes32 internal constant Y1_S = 0x8cc67d730502385ce74376b30c00d9d47c0f2b2e55bcd4eddafba5e79d664a78;
    bytes32 internal constant Y1_X = 0x09e78d4ef60d05f750f6636209092bc43cbdd6b47e11a9de20a9feb2a50bb96c;
    bytes32 internal constant Y1_Y = 0x0000000000000000000000000000000000000000000000000000000000000001;

    // YM: valid signature under the key (x1, p - 1).
    bytes32 internal constant YM_H = 0xcd60f09594dd0daba0657c9acaefd4385962712dacc6ec87febe34541b99dc3d;
    bytes32 internal constant YM_R = 0x8784d7a6c891b587904dac4a5804337c3959366a33985f32f5bf6da9a08d1678;
    bytes32 internal constant YM_S = 0x434a8bb3766c9456c9c57abe8b42a434523a55ce35ee1db65149a51556d6d1db;
    bytes32 internal constant YM_X = 0x09e78d4ef60d05f750f6636209092bc43cbdd6b47e11a9de20a9feb2a50bb96c;
    bytes32 internal constant YM_Y = 0xffffffff00000001000000000000000000000000fffffffffffffffffffffffe;

    // RL: valid signature with r = 5 (R.x = 5).
    bytes32 internal constant RL_H = 0xc8e429ad79589a4ec554c53fe8f8450221fbb11a27f59e542202116ae2257059;
    bytes32 internal constant RL_R = 0x0000000000000000000000000000000000000000000000000000000000000005;
    bytes32 internal constant RL_S = 0x3759ececa066199ca6d86c2441b06c56f53e6afff35f8dac2ef96dc6bccbe7ed;
    bytes32 internal constant RL_X = 0x2a4fbabbdf65110b365edc5e2a9facac113eecd3afc1ffd44a1a87f61add520b;
    bytes32 internal constant RL_Y = 0x63ddf5b89404421e05f2e48ed22013394be9d6c5fe092ac010af140e95e10edc;

    // RH: valid signature with r = 3 where R.x = n + 3.
    bytes32 internal constant RH_H = 0x3a81c395c7a5ba6b7c2d8e4f3f47d3be700137b9470bfb6e04772a553cf14f9e;
    bytes32 internal constant RH_R = 0x0000000000000000000000000000000000000000000000000000000000000003;
    bytes32 internal constant RH_S = 0xc764deee9fae70d999a6d4c27e5e47541123af13f10cb7ddc029927cac892848;
    bytes32 internal constant RH_X = 0x0d9405309906fa4513d2279c9a7d0efb6145738358771ee039d3ce0aa732eaf7;
    bytes32 internal constant RH_Y = 0xd03538a76b2f49b4f84e388d552131226e87f3820757e1bcbeae967e6869de63;

    /// @dev Word returned by the "32 bytes != 1" code: lowest bit set, so a check on one bit or on non-zero accepts it.
    bytes32 internal constant NOT_ONE_WORD = 0x8000000000000000000000000000000000000000000000000000000000000001;

    /// @dev Runtime that answers 32 bytes equal to 1 to any call (a software verifier that lies).
    bytes internal constant ALWAYS_ONE_RUNTIME = hex"600160005260206000f3";

    uint8 internal constant F_H = 0;
    uint8 internal constant F_R = 1;
    uint8 internal constant F_S = 2;
    uint8 internal constant F_X = 3;
    uint8 internal constant F_Y = 4;

    uint256 internal constant PK_BASE = uint256(keccak256("glaux.verify.p256.base.key")) % (N - 1) + 1;
    uint256 internal constant PK_V07 = uint256(keccak256("glaux.verify.p256.v07.key")) % (N - 1) + 1;
    uint256 internal constant PK_SEL = uint256(keccak256("glaux.verify.p256.selector.key")) % (N - 1) + 1;

    address internal constant NO_CODE_SOFT = address(uint160(uint256(keccak256("glaux.verify.p256.soft.nocode"))));
    address internal constant LIAR_SOFT = address(uint160(uint256(keccak256("glaux.verify.p256.soft.liar"))));
    address internal constant SHAPE_SOFT = address(uint160(uint256(keccak256("glaux.verify.p256.soft.shape"))));

    bool internal nativePresent;
    address internal soft;
    /// @dev Harness with the software verifier.
    IVerifyHarness internal hv;
    /// @dev Harness with soft == address(0): only 0x100 can accept.
    IVerifyHarness internal hvZero;
    /// @dev Harness with a soft address that has no code.
    IVerifyHarness internal hvNoCode;
    /// @dev Harness whose soft answers 1 to everything: it shows whether step 3 was reached.
    IVerifyHarness internal hvLiar;

    /// @dev Valid signature of a fixed key over a fixed digest.
    P256Case internal base;
    /// @dev Valid signature over h = 1 (last byte 0x01, whole word 1): a lax reader of a short or echoed answer of
    /// 0x100 would see the word 1.
    P256Case internal good1;
    /// @dev `good1` with s changed by one bit: cryptographically invalid, h kept equal to 1.
    P256Case internal bad1;

    function setUp() public virtual {
        nativePresent = _okAt(P256_SLOT, _pvInput());
        if (!nativePresent) {
            assertEq(P256_SLOT.code.length, 0, "setup: 0x100 has code without a native precompile");
        }
        // Two distinct failure messages: a missing software verifier artifact (the build did not compile the
        // 0.8.21 anchor, e.g. a filtered run on a clean build) is not the expected red cause; a missing harness
        // artifact is (the code under test does not exist yet).
        try vm.getCode(SOFT_ARTIFACT_ID) returns (bytes memory) {}
        catch {
            revert("P256Verifier artifact missing: anchor not compiled (run a full forge build first)");
        }
        try vm.getCode(HARNESS_ARTIFACT_ID) returns (bytes memory) {}
        catch {
            revert("VerifyHarness artifact missing: code under test not written yet");
        }
        soft = deployCode(SOFT_ARTIFACT_ID);
        hv = _harness(soft);
        hvZero = _harness(address(0));
        assertEq(NO_CODE_SOFT.code.length, 0, "setup: no-code soft address has code");
        hvNoCode = _harness(NO_CODE_SOFT);
        vm.etch(LIAR_SOFT, ALWAYS_ONE_RUNTIME);
        hvLiar = _harness(LIAR_SOFT);

        base = _signed(PK_BASE, keccak256("glaux.verify.p256.base.digest"));
        good1 = _signed(PK_V07, bytes32(uint256(1)));
        bad1 = _with(good1, F_S, bytes32(uint256(good1.s) ^ 0x100));
    }

    // ------------------------------------------------------------------ construction helpers

    function _harness(address softAddr) internal returns (IVerifyHarness) {
        return IVerifyHarness(deployCode(HARNESS_ARTIFACT_ID, abi.encode(softAddr)));
    }

    function _signed(uint256 pk, bytes32 digest) internal pure returns (P256Case memory c) {
        (uint256 qx, uint256 qy) = vm.publicKeyP256(pk);
        (bytes32 r, bytes32 s) = vm.signP256(pk, digest);
        c = P256Case(digest, r, s, bytes32(qx), bytes32(qy));
    }

    function _pv() internal pure returns (P256Case memory) {
        return P256Case(PV_H, PV_R, PV_S, PV_X, PV_Y);
    }

    function _s1() internal pure returns (P256Case memory) {
        return P256Case(S1_H, S1_R, S1_S, S1_X, S1_Y);
    }

    function _xz() internal pure returns (P256Case memory) {
        return P256Case(XZ_H, XZ_R, XZ_S, XZ_X, XZ_Y);
    }

    function _y1() internal pure returns (P256Case memory) {
        return P256Case(Y1_H, Y1_R, Y1_S, Y1_X, Y1_Y);
    }

    function _ym() internal pure returns (P256Case memory) {
        return P256Case(YM_H, YM_R, YM_S, YM_X, YM_Y);
    }

    function _rl() internal pure returns (P256Case memory) {
        return P256Case(RL_H, RL_R, RL_S, RL_X, RL_Y);
    }

    function _rh() internal pure returns (P256Case memory) {
        return P256Case(RH_H, RH_R, RH_S, RH_X, RH_Y);
    }

    /// @dev Copy of `c` with one field replaced: the only change of a negative.
    function _with(P256Case memory c, uint8 field, bytes32 v) internal pure returns (P256Case memory o) {
        o = P256Case(c.h, c.r, c.s, c.x, c.y);
        if (field == F_H) o.h = v;
        else if (field == F_R) o.r = v;
        else if (field == F_S) o.s = v;
        else if (field == F_X) o.x = v;
        else o.y = v;
    }

    function _get(P256Case memory c, uint8 field) internal pure returns (bytes32) {
        if (field == F_H) return c.h;
        if (field == F_R) return c.r;
        if (field == F_S) return c.s;
        if (field == F_X) return c.x;
        return c.y;
    }

    function _input(P256Case memory c) internal pure returns (bytes memory) {
        return abi.encodePacked(c.h, c.r, c.s, c.x, c.y);
    }

    function _pvInput() internal pure returns (bytes memory) {
        return abi.encodePacked(PV_H, PV_R, PV_S, PV_X, PV_Y);
    }

    /// @dev The negative twin of the known vector: the lowest bit of its hash flipped, the other four words kept. A
    /// backend that accepted the known vector is asked this one, and decides only if it refuses it (interface 2.1).
    function _pvNegInput() internal pure returns (bytes memory) {
        return abi.encodePacked(PV_H ^ bytes32(uint256(1)), PV_R, PV_S, PV_X, PV_Y);
    }

    /// @dev Runtime of a backend that lies on both probes: mstore(0, (calldataload(0) | 1) == (PV_H | 1));
    /// return(0, 32). It answers the word 1 to the known vector and to its negative twin, and the word 0 to any
    /// other hash, a valid signature included.
    function _alwaysOneOnProbeRuntime() internal pure returns (bytes memory) {
        return abi.encodePacked(hex"7f", PV_H | bytes32(uint256(1)), hex"6001600035171460005260206000f3");
    }

    /// @dev Runtime of a backend that knows the known vector only: the word 1 when calldataload(0) == PV_H, and no
    /// return data otherwise, the way the native precompile answers an invalid signature. PUSH32 PV_H; PUSH1 0;
    /// CALLDATALOAD; EQ; PUSH1 0x29; JUMPI; STOP; JUMPDEST; mstore(0, 1); return(0, 32).
    function _pvOnlyRuntime() internal pure returns (bytes memory) {
        return abi.encodePacked(hex"7f", PV_H, hex"60003514602957005b600160005260206000f3");
    }

    /// @dev Affine curve equation y^2 = x^3 - 3x + b over the field; false for coordinates outside the field.
    function _onCurve(uint256 x, uint256 y) internal pure returns (bool) {
        if (x >= P || y >= P) return false;
        uint256 rhs = addmod(addmod(mulmod(mulmod(x, x, P), x, P), mulmod(P - 3, x, P), P), CURVE_B, P);
        return mulmod(y, y, P) == rhs;
    }

    // ------------------------------------------------------------------ call helpers

    function _word0(bytes memory ret) internal pure returns (bytes32 w) {
        if (ret.length >= 32) {
            assembly ("memory-safe") {
                w := mload(add(ret, 32))
            }
        }
    }

    /// @dev ok := success && returndatasize == 32 && word == 1 (interface 2.1).
    function _okAt(address target, bytes memory input) internal view returns (bool) {
        (bool success, bytes memory ret) = target.staticcall(input);
        return success && ret.length == 32 && uint256(_word0(ret)) == 1;
    }

    function _call(IVerifyHarness hh, P256Case memory c) internal view returns (bool) {
        return hh.p256(c.h, c.r, c.s, c.x, c.y);
    }

    /// @dev Same verdict through the software and the native backend (interface 5, V-16).
    function _assertBackends(P256Case memory c, bool expected, string memory label) internal {
        bytes memory input = _input(c);
        assertEq(_okAt(soft, input), expected, string.concat(label, ": software verifier alone"));
        if (!nativePresent) {
            assertEq(P256_SLOT.code.length, 0, string.concat(label, ": 0x100 not empty"));
            assertEq(_call(hv, c), expected, string.concat(label, ": software backend, 0x100 empty"));
            assertFalse(_call(hvZero, c), string.concat(label, ": no backend at all accepted"));
            vm.etch(P256_SLOT, soft.code);
            assertEq(_okAt(P256_SLOT, input), expected, string.concat(label, ": simulated native alone"));
            assertEq(_call(hvZero, c), expected, string.concat(label, ": simulated native backend, no software"));
            assertEq(_call(hv, c), expected, string.concat(label, ": simulated native backend with software"));
            vm.etch(P256_SLOT, "");
        } else {
            assertEq(_okAt(P256_SLOT, input), expected, string.concat(label, ": native precompile alone"));
            assertEq(_call(hvZero, c), expected, string.concat(label, ": native backend, no software"));
            assertEq(_call(hv, c), expected, string.concat(label, ": native backend with software"));
        }
    }

    // ------------------------------------------------------------------ 0x100 and soft conditions

    function _runtime(P256SlotCond c) internal view returns (bytes memory) {
        if (c == P256SlotCond.EmptyReturn) return hex"00";
        if (c == P256SlotCond.Ret31) return hex"601f6000f3";
        if (c == P256SlotCond.Ret32NotOne) return abi.encodePacked(hex"7f", NOT_ONE_WORD, hex"60005260206000f3");
        if (c == P256SlotCond.Ret64) return hex"600160005260406000f3";
        if (c == P256SlotCond.Revert) return hex"600160005260206000fd";
        if (c == P256SlotCond.Echo) return hex"366000600037366000f3";
        if (c == P256SlotCond.AlwaysOneOnProbe) return _alwaysOneOnProbeRuntime();
        if (c == P256SlotCond.Equivalent) return soft.code;
        return "";
    }

    /// @dev Checks that the code at `at` answers the known vector with the shape of condition `c`.
    function _assertShape(address at, P256SlotCond c) internal view {
        (bool success, bytes memory ret) = at.staticcall(_pvInput());
        if (c == P256SlotCond.Absent) {
            assertEq(at.code.length, 0, "shape: code present");
            assertTrue(success && ret.length == 0, "shape: absent must answer empty success");
        } else if (c == P256SlotCond.EmptyReturn) {
            assertTrue(success && ret.length == 0, "shape: empty success expected");
        } else if (c == P256SlotCond.Ret31) {
            assertTrue(success && ret.length == 31, "shape: 31 bytes expected");
        } else if (c == P256SlotCond.Ret32NotOne) {
            assertTrue(success && ret.length == 32 && _word0(ret) == NOT_ONE_WORD, "shape: 32 bytes != 1 expected");
        } else if (c == P256SlotCond.Ret64) {
            assertTrue(success && ret.length == 64 && uint256(_word0(ret)) == 1, "shape: 64 bytes, word0 1 expected");
        } else if (c == P256SlotCond.Revert) {
            assertTrue(!success && ret.length == 32 && uint256(_word0(ret)) == 1, "shape: revert with 1 expected");
        } else if (c == P256SlotCond.Echo) {
            assertTrue(success && keccak256(ret) == keccak256(_pvInput()), "shape: echo expected");
        } else if (c == P256SlotCond.AlwaysOneOnProbe) {
            assertTrue(success && ret.length == 32 && uint256(_word0(ret)) == 1, "shape: lying probe must accept PV");
            assertTrue(_okAt(at, _pvNegInput()), "shape: lying probe must accept the negative twin of PV");
            // Any other hash, with the scalars and the key of the known vector: one word, zero.
            (success, ret) = at.staticcall(abi.encodePacked(~PV_H, PV_R, PV_S, PV_X, PV_Y));
            assertTrue(success && ret.length == 32 && uint256(_word0(ret)) == 0, "shape: lying probe must answer 0");
        } else {
            assertTrue(success && ret.length == 32 && uint256(_word0(ret)) == 1, "shape: equivalent must accept PV");
        }
    }

    /// @dev Prague only: puts condition `c` at 0x100 and checks that it answers as declared.
    function _set0x100(P256SlotCond c) internal {
        if (c != P256SlotCond.Absent) vm.etch(P256_SLOT, _runtime(c));
        _assertShape(P256_SLOT, c);
    }
}

/// @notice V-07: independence from 0x100 (interface 2.1 steps 1-3, 5). Each condition of 0x100 under Prague, and the
/// "native present" variant under Osaka: a good signature accepted, a bad one rejected, and the backend that decided.
contract GlauxVerifyP256V07Test is GlauxVerifyP256Base {
    /// @dev Native present (Osaka, or Prague with the equivalent code at 0x100): 0x100 decides alone, and the
    /// known-vector probe (step 2) stops a bad signature before the software verifier is asked.
    function _v07NativePresent(string memory label) internal view {
        assertTrue(_okAt(P256_SLOT, _pvInput()), string.concat(label, ": native must accept PV"));
        assertTrue(_call(hv, good1), string.concat(label, ": good signature rejected"));
        assertFalse(_call(hv, bad1), string.concat(label, ": bad signature accepted"));
        assertTrue(_call(hvZero, good1), string.concat(label, ": native did not accept without software"));
        assertTrue(_call(hvNoCode, good1), string.concat(label, ": native did not accept with code-less soft"));
        assertFalse(_call(hvZero, bad1), string.concat(label, ": bad accepted without software"));
        assertFalse(_call(hvLiar, bad1), string.concat(label, ": step 2 did not stop a lying soft"));
    }

    function _v07(P256SlotCond c, string memory label) internal {
        if (nativePresent) {
            _v07NativePresent(string.concat(label, " [native present]"));
            return;
        }
        _set0x100(c);
        if (c == P256SlotCond.Equivalent) {
            _v07NativePresent(label);
            return;
        }
        // 0x100 answers neither step 1 nor step 2 with "ok", or answers "ok" to both probes of step 2 and so decides
        // nothing: only the software verifier decides.
        assertTrue(_call(hv, good1), string.concat(label, ": good signature not accepted by software"));
        assertFalse(_call(hv, bad1), string.concat(label, ": bad signature accepted"));
        assertFalse(_call(hvZero, good1), string.concat(label, ": 0x100 answer taken as ok (soft == 0)"));
        assertFalse(_call(hvNoCode, good1), string.concat(label, ": 0x100 answer taken as ok (soft without code)"));
        assertFalse(_call(hvZero, bad1), string.concat(label, ": bad accepted with soft == 0"));
        // Step 2 must classify this 0x100 as absent: the (lying) software verifier is then asked and decides.
        assertTrue(_call(hvLiar, bad1), string.concat(label, ": step 2 took this 0x100 as a native precompile"));
    }

    function test_V07_0x100Absent_goodAcceptedBySoft_badRejected() public {
        _v07(P256SlotCond.Absent, "V07 absent");
    }

    function test_V07_0x100EmptyReturn_goodAcceptedBySoft_badRejected() public {
        _v07(P256SlotCond.EmptyReturn, "V07 empty return");
    }

    function test_V07_0x100Returns31Bytes_goodAcceptedBySoft_badRejected() public {
        _v07(P256SlotCond.Ret31, "V07 31 bytes");
    }

    function test_V07_0x100Returns32BytesNotOne_goodAcceptedBySoft_badRejected() public {
        _v07(P256SlotCond.Ret32NotOne, "V07 32 bytes != 1");
    }

    function test_V07_0x100Returns64Bytes_goodAcceptedBySoft_badRejected() public {
        _v07(P256SlotCond.Ret64, "V07 64 bytes");
    }

    function test_V07_0x100Reverts_goodAcceptedBySoft_badRejected() public {
        _v07(P256SlotCond.Revert, "V07 revert");
    }

    function test_V07_0x100EchoesInput_goodAcceptedBySoft_badRejected() public {
        _v07(P256SlotCond.Echo, "V07 echo");
    }

    /// @notice A 0x100 that answers 1 to the known vector and to its negative twin is not a P-256 backend: step 2
    /// classifies it as absent, a good signature is accepted by the software verifier and a bad one rejected by it.
    function test_V07_0x100AlwaysOneOnProbe_goodAcceptedBySoft_badRejected() public {
        _v07(P256SlotCond.AlwaysOneOnProbe, "V07 always one on probe");
    }

    function test_V07_0x100Equivalent_goodAcceptedByNative_badRejected() public {
        _v07(P256SlotCond.Equivalent, "V07 equivalent");
    }

    /// @notice The native-present variant itself: under Prague simulated by the equivalent code, under Osaka real.
    function test_V07_nativePresent_sameVerdicts() public {
        if (!nativePresent) _set0x100(P256SlotCond.Equivalent);
        _v07NativePresent("V07 native present");
    }

    // ------------------------------------------------------------------ V-07 through verify (kind 1 and kind 2)

    /// @dev One kind-2 (P256_WEBAUTHN) assertion: digest, authenticator data, opaque fields, signature, 64-byte key.
    struct P256WaAssertion {
        bytes32 d;
        bytes ad;
        bytes fields;
        bytes32 r;
        bytes32 s;
        bytes key;
    }

    /// @dev Valid kind-2 assertion of the V-07 key: 37-byte authenticator data with UP and UV set.
    function _waGood() internal pure returns (P256WaAssertion memory a) {
        a.d = keccak256("glaux.verify.p256.v07.webauthn.digest");
        a.ad = abi.encodePacked(keccak256("glaux.verify.p256.v07.rpid"), bytes1(0x05), bytes4(0x00000001));
        a.fields = bytes('"origin":"https://glaux.example","crossOrigin":false');
        (a.r, a.s) = vm.signP256(PK_V07, GlauxRef.webauthnMessage(a.d, a.ad, a.fields));
        (uint256 qx, uint256 qy) = vm.publicKeyP256(PK_V07);
        a.key = abi.encodePacked(bytes32(qx), bytes32(qy));
    }

    function _verifyKind1(IVerifyHarness hh, P256Case memory c) internal view returns (bool) {
        return hh.verify(1, abi.encodePacked(c.x, c.y), "", "", c.r, c.s, c.h);
    }

    function _verifyKind2(IVerifyHarness hh, P256WaAssertion memory a, bytes32 s) internal view returns (bool) {
        return hh.verify(2, a.key, a.ad, a.fields, a.r, s, a.d);
    }

    /// @dev Kind 1 and kind 2 through the dispatcher under the current 0x100. `native` is true when 0x100 decides
    /// (native present or the equivalent code): a good signature needs no software verifier, and the known-vector
    /// probe stops a bad one before a lying software verifier is asked. Otherwise only the software verifier decides.
    function _v07Verify(bool native, string memory label) internal view {
        P256WaAssertion memory wa = _waGood();
        bytes32 waBadS = bytes32(uint256(wa.s) ^ 0x100);

        assertTrue(_verifyKind1(hv, good1), string.concat(label, ": kind 1 good signature rejected"));
        assertFalse(_verifyKind1(hv, bad1), string.concat(label, ": kind 1 bad signature accepted"));
        assertEq(_verifyKind1(hvZero, good1), native, string.concat(label, ": kind 1 good verdict, soft == 0"));
        assertEq(_verifyKind1(hvNoCode, good1), native, string.concat(label, ": kind 1 good verdict, soft no code"));
        assertFalse(_verifyKind1(hvZero, bad1), string.concat(label, ": kind 1 bad accepted, soft == 0"));
        assertEq(_verifyKind1(hvLiar, bad1), !native, string.concat(label, ": kind 1 lying soft verdict (step 2)"));

        assertTrue(_verifyKind2(hv, wa, wa.s), string.concat(label, ": kind 2 good signature rejected"));
        assertFalse(_verifyKind2(hv, wa, waBadS), string.concat(label, ": kind 2 bad signature accepted"));
        assertEq(_verifyKind2(hvZero, wa, wa.s), native, string.concat(label, ": kind 2 good verdict, soft == 0"));
        assertEq(_verifyKind2(hvNoCode, wa, wa.s), native, string.concat(label, ": kind 2 good verdict, soft no code"));
        assertFalse(_verifyKind2(hvZero, wa, waBadS), string.concat(label, ": kind 2 bad accepted, soft == 0"));
        assertEq(
            _verifyKind2(hvLiar, wa, waBadS), !native, string.concat(label, ": kind 2 lying soft verdict (step 2)")
        );
    }

    function _condName(P256SlotCond c) internal pure returns (string memory) {
        if (c == P256SlotCond.Absent) return "absent";
        if (c == P256SlotCond.EmptyReturn) return "empty return";
        if (c == P256SlotCond.Ret31) return "31 bytes";
        if (c == P256SlotCond.Ret32NotOne) return "32 bytes != 1";
        if (c == P256SlotCond.Ret64) return "64 bytes";
        if (c == P256SlotCond.Revert) return "revert";
        if (c == P256SlotCond.Echo) return "echo";
        if (c == P256SlotCond.AlwaysOneOnProbe) return "always one on probe";
        return "equivalent";
    }

    /// @notice V-07 at verifier level: every condition of 0x100 also through `verify` kind 1 (P256_RAW) and kind 2
    /// (P256_WEBAUTHN), so a dispatcher or WebAuthn path with its own reading of the 0x100 answer is caught.
    function test_V07_kind1AndKind2_throughVerify_eachCondition() public {
        if (nativePresent) {
            _v07Verify(true, "V07 verify [native present]");
            return;
        }
        uint256 last = uint256(type(P256SlotCond).max);
        for (uint256 i; i <= last; ++i) {
            P256SlotCond c = P256SlotCond(i);
            vm.etch(P256_SLOT, "");
            _set0x100(c);
            _v07Verify(c == P256SlotCond.Equivalent, string.concat("V07 verify ", _condName(c)));
        }
        vm.etch(P256_SLOT, "");
    }

    /// @notice Interface 2.1 step 2: with a native precompile present, a bad signature is rejected even when the
    /// software verifier would accept it.
    function test_S2_1_step2_knownVectorProbe_rejectsBad_lyingSoftNotAsked() public {
        if (!nativePresent) _set0x100(P256SlotCond.Equivalent);
        assertFalse(_call(hvLiar, bad1), "step 2: lying soft accepted a bad signature (h = 1)");
        assertFalse(_call(hvLiar, _with(base, F_H, ~base.h)), "step 2: lying soft accepted a bad signature (base)");
        assertTrue(_call(hvLiar, good1), "step 2: good signature rejected");
    }

    // ------------------------------------------------------------------ step 3: the software verifier answer

    /// @dev Soft at an address with code of shape `shape`. Without native, step 3 decides and "not ok" means false;
    /// with native present, 0x100 accepts the good signature at step 1.
    function _softShape(P256SlotCond shape, string memory label) internal {
        vm.etch(SHAPE_SOFT, _runtime(shape));
        _assertShape(SHAPE_SOFT, shape);
        IVerifyHarness hs = _harness(SHAPE_SOFT);
        assertEq(hs.soft(), SHAPE_SOFT, string.concat(label, ": harness soft differs"));
        assertEq(_call(hs, good1), nativePresent, string.concat(label, ": good signature verdict"));
        assertFalse(_call(hs, bad1), string.concat(label, ": bad signature accepted"));
    }

    function test_S2_1_step3_softEmptyReturn_notOk() public {
        _softShape(P256SlotCond.EmptyReturn, "step 3 soft empty return");
    }

    function test_S2_1_step3_softReturns31Bytes_notOk() public {
        _softShape(P256SlotCond.Ret31, "step 3 soft 31 bytes");
    }

    function test_S2_1_step3_softReturns32BytesNotOne_notOk() public {
        _softShape(P256SlotCond.Ret32NotOne, "step 3 soft 32 bytes != 1");
    }

    function test_S2_1_step3_softReturns64Bytes_notOk() public {
        _softShape(P256SlotCond.Ret64, "step 3 soft 64 bytes");
    }

    function test_S2_1_step3_softReverts_notOk() public {
        _softShape(P256SlotCond.Revert, "step 3 soft revert");
    }

    function test_S2_1_step3_softEchoesInput_notOk() public {
        _softShape(P256SlotCond.Echo, "step 3 soft echo");
    }

    function test_S2_1_step3_softZeroAddress_falseWithoutNative() public view {
        assertEq(hvZero.soft(), address(0), "soft zero: harness soft differs");
        assertEq(_call(hvZero, good1), nativePresent, "soft zero: good signature verdict");
        assertEq(_call(hvZero, base), nativePresent, "soft zero: base signature verdict");
        assertFalse(_call(hvZero, bad1), "soft zero: bad signature accepted");
    }

    function test_S2_1_step3_softWithoutCode_falseWithoutNative() public view {
        assertEq(hvNoCode.soft(), NO_CODE_SOFT, "soft no code: harness soft differs");
        assertEq(NO_CODE_SOFT.code.length, 0, "soft no code: address has code");
        assertEq(_call(hvNoCode, good1), nativePresent, "soft no code: good signature verdict");
        assertEq(_call(hvNoCode, base), nativePresent, "soft no code: base signature verdict");
        assertFalse(_call(hvNoCode, bad1), "soft no code: bad signature accepted");
    }

    /// @notice Positive control of step 3: a soft that answers exactly 32 bytes equal to 1 is trusted when native is
    /// absent (it accepts even a bad signature); with native present the precompile verdict wins.
    function test_S2_1_step3_softExactly32BytesOne_isOk() public view {
        assertEq(hvLiar.soft(), LIAR_SOFT, "soft liar: harness soft differs");
        assertTrue(_call(hvLiar, good1), "soft liar: good signature rejected");
        assertEq(_call(hvLiar, bad1), !nativePresent, "soft liar: bad signature verdict");
    }

    function test_S3_harness_softGetter_returnsConstructorArgument() public view {
        assertEq(hv.soft(), soft, "harness soft differs");
        assertTrue(soft.code.length > 0, "software verifier has no code");
    }
}

/// @notice V-16 (P-256 side) and V-06 (unit): each malformed case is built from a valid one by changing one field,
/// and every case gets the same verdict through the software and the native backend (interface 2.0, 2.1, 5).
contract GlauxVerifyP256V16Test is GlauxVerifyP256Base {
    // ------------------------------------------------------------------ reference checks of the vectors

    function test_ref_boundaryVectors_keysOnCurve() public pure {
        assertTrue(_onCurve(uint256(PV_X), uint256(PV_Y)), "PV key off curve");
        assertTrue(_onCurve(uint256(S1_X), uint256(S1_Y)), "S1 key off curve");
        assertTrue(_onCurve(uint256(XZ_X), uint256(XZ_Y)), "XZ key off curve");
        assertTrue(_onCurve(uint256(Y1_X), uint256(Y1_Y)), "Y1 key off curve");
        assertTrue(_onCurve(uint256(YM_X), uint256(YM_Y)), "YM key off curve");
        assertTrue(_onCurve(uint256(RL_X), uint256(RL_Y)), "RL key off curve");
        assertTrue(_onCurve(uint256(RH_X), uint256(RH_Y)), "RH key off curve");
        assertEq(uint256(YM_Y), P - 1, "YM y is not p - 1");
        assertTrue(N + 3 < P, "n + 3 is not a field element");
    }

    // ------------------------------------------------------------------ positives

    function test_V16_p256_baseValid_accepted_bothBackends() public {
        assertTrue(_onCurve(uint256(base.x), uint256(base.y)), "base key off curve");
        _assertBackends(base, true, "V16 base");
    }

    function test_V16_p256_knownVectorPV_accepted_bothBackends() public {
        _assertBackends(_pv(), true, "V16 PV");
    }

    function test_V16_p256_sOne_validBoundary_accepted_bothBackends() public {
        _assertBackends(_s1(), true, "V16 s = 1 valid");
    }

    function test_V16_p256_sNMinus1_validBoundary_accepted_bothBackends() public {
        _assertBackends(_with(_s1(), F_S, bytes32(N - 1)), true, "V16 s = n - 1 valid");
    }

    function test_V16_p256_keyXZero_onCurve_accepted_bothBackends() public {
        _assertBackends(_xz(), true, "V16 key x = 0 valid");
    }

    function test_V16_p256_keyYOne_onCurve_accepted_bothBackends() public {
        _assertBackends(_y1(), true, "V16 key y = 1 valid");
    }

    function test_V16_p256_keyYPMinus1_onCurve_accepted_bothBackends() public {
        _assertBackends(_ym(), true, "V16 key y = p - 1 valid");
    }

    function test_V16_p256_rSmallFromLowRx_accepted_bothBackends() public {
        _assertBackends(_rl(), true, "V16 r = 5 valid");
    }

    /// @notice R.x = n + 3: valid only through the reduction R.x mod n (the verdict uses r = 3).
    function test_V16_p256_rSmallFromRxAboveN_accepted_bothBackends() public {
        _assertBackends(_rh(), true, "V16 r = 3 from R.x = n + 3 valid");
    }

    // ------------------------------------------------------------------ V-06 (unit): malleability

    function test_V06_p256_sAndNMinusS_bothAccepted_bothBackends() public {
        _assertBackends(base, true, "V06 base s");
        _assertBackends(_with(base, F_S, bytes32(N - uint256(base.s))), true, "V06 base n - s");
    }

    function test_V06_p256_knownVector_nMinusS_accepted_bothBackends() public {
        _assertBackends(_with(_pv(), F_S, bytes32(N - uint256(PV_S))), true, "V06 PV n - s");
    }

    // ------------------------------------------------------------------ key: point at infinity, off curve

    function test_V16_p256_keyPointAtInfinity_rejected_bothBackends() public {
        P256Case memory c = _with(base, F_X, bytes32(0));
        _assertBackends(_with(c, F_Y, bytes32(0)), false, "V16 key (0, 0)");
    }

    function test_V16_p256_keyOffCurve_rejected_bothBackends() public {
        bytes32 y = bytes32(addmod(uint256(base.y), 1, P));
        assertFalse(_onCurve(uint256(base.x), uint256(y)), "precondition: point on curve");
        _assertBackends(_with(base, F_Y, y), false, "V16 key off curve");
    }

    // ------------------------------------------------------------------ key: x at the field boundaries

    function test_V16_p256_keyXZero_rejected_bothBackends() public {
        assertFalse(_onCurve(0, uint256(base.y)), "precondition: point on curve");
        _assertBackends(_with(base, F_X, bytes32(0)), false, "V16 x = 0");
    }

    function test_V16_p256_keyXPMinus1_rejected_bothBackends() public {
        assertFalse(_onCurve(P - 1, uint256(base.y)), "precondition: point on curve");
        _assertBackends(_with(base, F_X, bytes32(P - 1)), false, "V16 x = p - 1");
    }

    function test_V16_p256_keyXP_rejected_bothBackends() public {
        _assertBackends(_with(base, F_X, bytes32(P)), false, "V16 x = p");
    }

    function test_V16_p256_keyXPPlus1_rejected_bothBackends() public {
        _assertBackends(_with(base, F_X, bytes32(P + 1)), false, "V16 x = p + 1");
    }

    /// @notice x = p is x = 0 modulo p, and (0, y0) is a valid key here: only the range check rejects it.
    function test_V16_p256_keyXP_aliasOfValidXZero_rejected_bothBackends() public {
        assertTrue(_onCurve(0, uint256(XZ_Y)), "precondition: (0, y0) off curve");
        _assertBackends(_with(_xz(), F_X, bytes32(P)), false, "V16 x = p alias of valid x = 0");
    }

    // ------------------------------------------------------------------ key: y at the field boundaries

    function test_V16_p256_keyYZero_rejected_bothBackends() public {
        _assertBackends(_with(base, F_Y, bytes32(0)), false, "V16 y = 0");
    }

    function test_V16_p256_keyYPMinus1_rejected_bothBackends() public {
        assertFalse(_onCurve(uint256(base.x), P - 1), "precondition: point on curve");
        _assertBackends(_with(base, F_Y, bytes32(P - 1)), false, "V16 y = p - 1");
    }

    function test_V16_p256_keyYP_rejected_bothBackends() public {
        _assertBackends(_with(base, F_Y, bytes32(P)), false, "V16 y = p");
    }

    function test_V16_p256_keyYPPlus1_rejected_bothBackends() public {
        _assertBackends(_with(base, F_Y, bytes32(P + 1)), false, "V16 y = p + 1");
    }

    /// @notice y = p + 1 is y = 1 modulo p, and (x1, 1) is a valid key here: only the range check rejects it.
    function test_V16_p256_keyYPPlus1_aliasOfValidYOne_rejected_bothBackends() public {
        _assertBackends(_with(_y1(), F_Y, bytes32(P + 1)), false, "V16 y = p + 1 alias of valid y = 1");
    }

    // ------------------------------------------------------------------ r at the order boundaries

    function test_V16_p256_rZero_rejected_bothBackends() public {
        _assertBackends(_with(base, F_R, bytes32(0)), false, "V16 r = 0");
    }

    /// @dev SIGV-DISCRIM-1: with h = 0 (or h = n) and r = 0 the software verifier computes u = v = 0 and its
    /// ecZZ_mulmuladd returns x = 0, so `x % n == r` holds and only its r == 0 range check rejects. Any valid key,
    /// any s in [1, n - 1]. The native precompile rejects r = 0 by its own range check.
    function test_V16_p256_rZeroDigestZero_uvZero_rejected_bothBackends() public {
        _assertBackends(
            P256Case(bytes32(0), bytes32(0), bytes32(uint256(1)), base.x, base.y), false, "V16 r = 0, h = 0"
        );
        _assertBackends(P256Case(bytes32(N), bytes32(0), base.s, base.x, base.y), false, "V16 r = 0, h = n");
    }

    /// @dev CVE-2022-21449 ("psychic signatures"): r = s = 0 is rejected for any digest and any valid key, through
    /// every backend. A verifier without both range checks computes u = v = 0, gets x = 0 and accepts; r = s = h = n
    /// is the same case for a verifier that reduces r and s modulo n before checking them.
    function test_V16_p256_rZeroSZero_psychic_rejected_bothBackends() public {
        _assertBackends(P256Case(base.h, bytes32(0), bytes32(0), base.x, base.y), false, "V16 r = s = 0");
        _assertBackends(P256Case(bytes32(0), bytes32(0), bytes32(0), base.x, base.y), false, "V16 r = s = h = 0");
        _assertBackends(P256Case(bytes32(N), bytes32(N), bytes32(N), base.x, base.y), false, "V16 r = s = h = n");
    }

    function test_V16_p256_rOne_rejected_bothBackends() public {
        _assertBackends(_with(base, F_R, bytes32(uint256(1))), false, "V16 r = 1");
    }

    function test_V16_p256_rNMinus1_rejected_bothBackends() public {
        _assertBackends(_with(base, F_R, bytes32(N - 1)), false, "V16 r = n - 1");
    }

    function test_V16_p256_rN_rejected_bothBackends() public {
        _assertBackends(_with(base, F_R, bytes32(N)), false, "V16 r = n");
    }

    function test_V16_p256_rNPlus1_rejected_bothBackends() public {
        _assertBackends(_with(base, F_R, bytes32(N + 1)), false, "V16 r = n + 1");
    }

    /// @notice r = n + 3 is r = 3 modulo n and equals R.x unreduced; the valid signature has r = 3.
    function test_V16_p256_rNPlus3_aliasOfValidRThree_rejected_bothBackends() public {
        _assertBackends(_with(_rh(), F_R, bytes32(N + 3)), false, "V16 r = n + 3 alias of valid r = 3");
    }

    /// @notice r = n + 5 is r = 5 modulo n; the valid signature has r = 5.
    function test_V16_p256_rNPlus5_aliasOfValidRFive_rejected_bothBackends() public {
        _assertBackends(_with(_rl(), F_R, bytes32(N + 5)), false, "V16 r = n + 5 alias of valid r = 5");
    }

    // ------------------------------------------------------------------ s at the order boundaries

    function test_V16_p256_sZero_rejected_bothBackends() public {
        _assertBackends(_with(base, F_S, bytes32(0)), false, "V16 s = 0");
    }

    function test_V16_p256_sOne_rejected_bothBackends() public {
        _assertBackends(_with(base, F_S, bytes32(uint256(1))), false, "V16 s = 1");
    }

    function test_V16_p256_sNMinus1_rejected_bothBackends() public {
        _assertBackends(_with(base, F_S, bytes32(N - 1)), false, "V16 s = n - 1");
    }

    function test_V16_p256_sN_rejected_bothBackends() public {
        _assertBackends(_with(base, F_S, bytes32(N)), false, "V16 s = n");
    }

    function test_V16_p256_sNPlus1_rejected_bothBackends() public {
        _assertBackends(_with(base, F_S, bytes32(N + 1)), false, "V16 s = n + 1");
    }

    /// @notice s = n + 1 is s = 1 modulo n; the valid signature has s = 1.
    function test_V16_p256_sNPlus1_aliasOfValidSOne_rejected_bothBackends() public {
        _assertBackends(_with(_s1(), F_S, bytes32(N + 1)), false, "V16 s = n + 1 alias of valid s = 1");
    }

    /// @notice s = n is s = 0 modulo n, on the vector whose valid s is 1.
    function test_V16_p256_sN_onValidSOneVector_rejected_bothBackends() public {
        _assertBackends(_with(_s1(), F_S, bytes32(N)), false, "V16 s = n on the s = 1 vector");
    }

    function test_V16_p256_sZero_onValidSOneVector_rejected_bothBackends() public {
        _assertBackends(_with(_s1(), F_S, bytes32(0)), false, "V16 s = 0 on the s = 1 vector");
    }

    // ------------------------------------------------------------------ the signed digest

    function test_V16_p256_otherDigest_rejected_bothBackends() public {
        _assertBackends(_with(base, F_H, ~base.h), false, "V16 other digest");
    }
}

/// @notice Interface 2.0 and 2.1 step 0 (zero-digest guard): `p256`, and `verify` kind 1 through it, reject a digest
/// congruent to zero modulo n (h = 0 or h = n), because for such a digest a valid signature can be computed from the
/// public key alone. The step applies before any backend call.
/// @dev Forged vectors, computed offline in Python from a public key alone. The key Q = (DZ_X, DZ_Y) is the first
/// x = sha256("glaux.verify.dzero.p256.key" || uint32 ctr) mod p that lies on the curve (ctr = 0), with y even: nobody
/// knows its discrete logarithm. For each digest a nonce k = sha256(tag || uint32 0) mod n, with the tags
/// "glaux.verify.dzero.p256.k.h0" and "glaux.verify.dzero.p256.k.hn", then R = k * Q, r = R.x mod n and
/// s = r * k^-1 mod n. With h = 0 (mod n) the verification computes u1 = h / s = 0 and u2 = r / s = k, so
/// u1 * G + u2 * Q = R and R.x mod n = r: the signature is valid. Each vector, and its twin with n - s, was accepted by
/// a textbook ECDSA verification and by OpenSSL (prehashed 32-byte digest); the same (r, s) over h = 1 was rejected by
/// both. Every test first proves the forgery on the backend itself (the software verifier, and 0x100 when native is
/// present or simulated, answer 32 bytes equal to 1), then requires false from `p256` and from `verify` kind 1.
/// Guard site: interface 2.1 step 0 (and 2.4 kind 1, which reaches it). Expected red cause before the guard exists:
/// the forged vectors verify.
contract GlauxVerifyP256ZeroDigestTest is GlauxVerifyP256Base {
    bytes32 internal constant DZ_X = 0x3d36730c5143c4ca3ba318a5d6e21cd894bdb9a4a38f40d2684e952e53266d73;
    bytes32 internal constant DZ_Y = 0x2fdce4daaa9b6c33eb8ef0ecb1e0a2bf434618eb36c93a0b4ca28845d012b074;

    // Forgery over h = 0.
    bytes32 internal constant DZ0_R = 0xf10daf83af2705d25edd7ecb3ae41033de51189d589b156a2568fe5710295005;
    bytes32 internal constant DZ0_S = 0x73bbb9cd9aac12262f29d1c381da048016c6bdc5ce0f43e6235e167d6ee73166;

    // Forgery over h = n.
    bytes32 internal constant DZN_R = 0xce45797d24456cea495ee56e6208a153858300c690bf109698b9c76b4c94cec1;
    bytes32 internal constant DZN_S = 0x880ff102dbd82333b999d5625e21b0855b389b71c8f63711a59eccee9b52243e;

    function _forged0() internal pure returns (P256Case memory) {
        return P256Case(bytes32(0), DZ0_R, DZ0_S, DZ_X, DZ_Y);
    }

    function _forgedN() internal pure returns (P256Case memory) {
        return P256Case(bytes32(N), DZN_R, DZN_S, DZ_X, DZ_Y);
    }

    function _kind1(IVerifyHarness hh, P256Case memory c) internal view returns (bool) {
        return hh.verify(1, abi.encodePacked(c.x, c.y), "", "", c.r, c.s, c.h);
    }

    function _assertRejected(IVerifyHarness hh, P256Case memory c, string memory label) internal view {
        assertFalse(_call(hh, c), string.concat(label, ": p256 accepted a forgery over a zero digest"));
        assertFalse(_kind1(hh, c), string.concat(label, ": verify kind 1 accepted a forgery over a zero digest"));
    }

    /// @dev Same backend layout as `_assertBackends`: each backend first accepts the forgery alone (precondition),
    /// then `p256` and `verify` kind 1 reject it through the harness with that backend.
    function _assertForgeryRejected(P256Case memory c, string memory label) internal {
        assertEq(uint256(c.h) % N, 0, string.concat(label, ": precondition: digest not congruent to zero"));
        bytes memory input = _input(c);
        assertTrue(_okAt(soft, input), string.concat(label, ": precondition: software verifier rejects the forgery"));
        if (!nativePresent) {
            assertEq(P256_SLOT.code.length, 0, string.concat(label, ": 0x100 not empty"));
            _assertRejected(hv, c, string.concat(label, ": software backend, 0x100 empty"));
            _assertRejected(hvZero, c, string.concat(label, ": no backend at all"));
            vm.etch(P256_SLOT, soft.code);
            assertTrue(
                _okAt(P256_SLOT, input), string.concat(label, ": precondition: simulated native rejects the forgery")
            );
            _assertRejected(hvZero, c, string.concat(label, ": simulated native backend, no software"));
            _assertRejected(hv, c, string.concat(label, ": simulated native backend with software"));
            vm.etch(P256_SLOT, "");
        } else {
            assertTrue(
                _okAt(P256_SLOT, input), string.concat(label, ": precondition: native precompile rejects the forgery")
            );
            _assertRejected(hvZero, c, string.concat(label, ": native backend, no software"));
            _assertRejected(hv, c, string.concat(label, ": native backend with software"));
        }
    }

    function test_ref_zeroDigestForgery_keyOnCurve() public pure {
        assertTrue(_onCurve(uint256(DZ_X), uint256(DZ_Y)), "forgery key off curve");
        assertEq(uint256(DZ_Y) & 1, 0, "forgery key y is not even");
        assertTrue(uint256(DZ0_R) != 0 && uint256(DZ0_R) < N, "h = 0 forgery: r out of range");
        assertTrue(uint256(DZ0_S) != 0 && uint256(DZ0_S) < N, "h = 0 forgery: s out of range");
        assertTrue(uint256(DZN_R) != 0 && uint256(DZN_R) < N, "h = n forgery: r out of range");
        assertTrue(uint256(DZN_S) != 0 && uint256(DZN_S) < N, "h = n forgery: s out of range");
    }

    function test_V16_p256_forgedDigestZero_rejected_bothBackends() public {
        _assertForgeryRejected(_forged0(), "V16 forged h = 0");
    }

    function test_V16_p256_forgedDigestN_rejected_bothBackends() public {
        _assertForgeryRejected(_forgedN(), "V16 forged h = n");
    }

    /// @notice The malleated twins (r, n - s) are forgeries too (constraint: high s is accepted, never normalized).
    function test_V16_p256_forgedDigestZeroAndN_nMinusS_rejected_bothBackends() public {
        _assertForgeryRejected(_with(_forged0(), F_S, bytes32(N - uint256(DZ0_S))), "V16 forged h = 0, n - s");
        _assertForgeryRejected(_with(_forgedN(), F_S, bytes32(N - uint256(DZN_S))), "V16 forged h = n, n - s");
    }

    /// @notice Interface 2.1 step 0 returns false "without any call": no call reaches 0x100 or the software verifier.
    /// With the lying software verifier and 0x100 empty (Prague), a library without step 0 would accept at step 3;
    /// with native present (Osaka) it would accept the forgery at step 1.
    function test_S2_1_step0_zeroDigest_noBackendCall() public {
        vm.expectCall(P256_SLOT, bytes(""), uint64(0));
        vm.expectCall(LIAR_SOFT, bytes(""), uint64(0));
        assertFalse(_call(hvLiar, _forged0()), "step 0: forged h = 0 accepted");
        assertFalse(_call(hvLiar, _forgedN()), "step 0: forged h = n accepted");
        assertFalse(_kind1(hvLiar, _forged0()), "step 0: forged h = 0 accepted through verify kind 1");
        assertFalse(_kind1(hvLiar, _forgedN()), "step 0: forged h = n accepted through verify kind 1");
    }

    // Offline generator SHA-256: a2461f6e21da459e6d2c673ef55cd9c31f92b0ff5c7ab1e21b80d0a338c0305a
    // Scalar labels A through D mean 1 + SHA256(ASCII("glaux.guard." + label)) mod (n - 1), big-endian.
    // k denotes the original signing nonce before selecting the low or high form of s.
    function _guardSamples() private pure returns (P256Case[36] memory) {
        return [
            // d=1 k=1 h=0 s=low
            P256Case(
                0x0000000000000000000000000000000000000000000000000000000000000000,
                0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
                0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
                0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
                0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
            ),
            // d=1 k=1 h=0 s=high
            P256Case(
                0x0000000000000000000000000000000000000000000000000000000000000000,
                0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
                0x94e82e0c1ed3bdb90743191a9c5bbf0d45e37d2c792c6ae3ff18917d23ca62bb,
                0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
                0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
            ),
            // d=1 k=1 h=n s=low
            P256Case(
                0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
                0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
                0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
                0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
                0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
            ),
            // d=1 k=1 h=n s=high
            P256Case(
                0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
                0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
                0x94e82e0c1ed3bdb90743191a9c5bbf0d45e37d2c792c6ae3ff18917d23ca62bb,
                0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
                0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
            ),
            // d=2 k=n-1 h=0 s=low
            P256Case(
                0x0000000000000000000000000000000000000000000000000000000000000000,
                0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
                0x29d05c193da77b710e86323538b77e1acedfffab4b4137430a7758374b31a025,
                0x7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978,
                0x07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1
            ),
            // d=2 k=n-1 h=0 s=high
            P256Case(
                0x0000000000000000000000000000000000000000000000000000000000000000,
                0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
                0xd62fa3e5c258848ff179cdcac74881e4ee06fb025bd66741e942728bb131852c,
                0x7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978,
                0x07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1
            ),
            // d=2 k=n-1 h=n s=low
            P256Case(
                0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
                0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
                0x29d05c193da77b710e86323538b77e1acedfffab4b4137430a7758374b31a025,
                0x7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978,
                0x07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1
            ),
            // d=2 k=n-1 h=n s=high
            P256Case(
                0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
                0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
                0xd62fa3e5c258848ff179cdcac74881e4ee06fb025bd66741e942728bb131852c,
                0x7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978,
                0x07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1
            ),
            // d=n-1 k=C h=0 s=low
            P256Case(
                0x0000000000000000000000000000000000000000000000000000000000000000,
                0x62ab09331a66ce3cac34ed752fcb4a98cdc0bae1643d4f7023df248eb62316fc,
                0x6f79c1cbb442a14d6af5123e38b6776b1f77c89a27719623f9c5ece13b975ac9,
                0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
                0xb01cbd1c01e58065711814b583f061e9d431cca994cea1313449bf97c840ae0a
            ),
            // d=n-1 k=C h=0 s=high
            P256Case(
                0x0000000000000000000000000000000000000000000000000000000000000000,
                0x62ab09331a66ce3cac34ed752fcb4a98cdc0bae1643d4f7023df248eb62316fc,
                0x90863e334bbd5eb3950aedc1c74988949d6f32137fa60860f9f3dde1c0cbca88,
                0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
                0xb01cbd1c01e58065711814b583f061e9d431cca994cea1313449bf97c840ae0a
            ),
            // d=n-1 k=C h=n s=low
            P256Case(
                0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
                0x62ab09331a66ce3cac34ed752fcb4a98cdc0bae1643d4f7023df248eb62316fc,
                0x6f79c1cbb442a14d6af5123e38b6776b1f77c89a27719623f9c5ece13b975ac9,
                0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
                0xb01cbd1c01e58065711814b583f061e9d431cca994cea1313449bf97c840ae0a
            ),
            // d=n-1 k=C h=n s=high
            P256Case(
                0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
                0x62ab09331a66ce3cac34ed752fcb4a98cdc0bae1643d4f7023df248eb62316fc,
                0x90863e334bbd5eb3950aedc1c74988949d6f32137fa60860f9f3dde1c0cbca88,
                0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
                0xb01cbd1c01e58065711814b583f061e9d431cca994cea1313449bf97c840ae0a
            ),
            // d=2^255 k=D h=0 s=low
            P256Case(
                0x0000000000000000000000000000000000000000000000000000000000000000,
                0xcd5db650d40dc5c19d51827d2c2465d4e7962b433bbabc2c46f4071eb1116b6b,
                0x2d18babd15f3cc03c8bf2adb1f66e36fcd11e91568e0faa131a200ccea873b18,
                0x77b20a912e6b23135066e911891524bc4efe3560e3e92350b52dec8f375f2b54,
                0xa3dc291825cea3f7f7b10bfcdd038a72df623da1e850e0f1caa801fcd6cc67ff
            ),
            // d=2^255 k=D h=0 s=high
            P256Case(
                0x0000000000000000000000000000000000000000000000000000000000000000,
                0xcd5db650d40dc5c19d51827d2c2465d4e7962b433bbabc2c46f4071eb1116b6b,
                0xd2e74541ea0c33fd3740d524e0991c8fefd511983e36a3e3c217c9f611dbea39,
                0x77b20a912e6b23135066e911891524bc4efe3560e3e92350b52dec8f375f2b54,
                0xa3dc291825cea3f7f7b10bfcdd038a72df623da1e850e0f1caa801fcd6cc67ff
            ),
            // d=2^255 k=D h=n s=low
            P256Case(
                0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
                0xcd5db650d40dc5c19d51827d2c2465d4e7962b433bbabc2c46f4071eb1116b6b,
                0x2d18babd15f3cc03c8bf2adb1f66e36fcd11e91568e0faa131a200ccea873b18,
                0x77b20a912e6b23135066e911891524bc4efe3560e3e92350b52dec8f375f2b54,
                0xa3dc291825cea3f7f7b10bfcdd038a72df623da1e850e0f1caa801fcd6cc67ff
            ),
            // d=2^255 k=D h=n s=high
            P256Case(
                0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
                0xcd5db650d40dc5c19d51827d2c2465d4e7962b433bbabc2c46f4071eb1116b6b,
                0xd2e74541ea0c33fd3740d524e0991c8fefd511983e36a3e3c217c9f611dbea39,
                0x77b20a912e6b23135066e911891524bc4efe3560e3e92350b52dec8f375f2b54,
                0xa3dc291825cea3f7f7b10bfcdd038a72df623da1e850e0f1caa801fcd6cc67ff
            ),
            // d=A k=2^255 h=0 s=low
            P256Case(
                0x0000000000000000000000000000000000000000000000000000000000000000,
                0x77b20a912e6b23135066e911891524bc4efe3560e3e92350b52dec8f375f2b54,
                0x52aff169adef4e366000e761aa36dc658172649e3b0808fa11642c7839fd6e1c,
                0x40104b74698aeea1dac9f06fa7fab6aefe50cc0ab93ffd1ac20c5ab35cdfd3df,
                0xa72f529cd99b05c072eaad7e10b1ac2928c778239359188190e70ecfb0868c84
            ),
            // d=A k=2^255 h=0 s=high
            P256Case(
                0x0000000000000000000000000000000000000000000000000000000000000000,
                0x77b20a912e6b23135066e911891524bc4efe3560e3e92350b52dec8f375f2b54,
                0xad500e955210b1ca9fff189e55c9239a3b74960f6c0f958ae2559e4ac265b735,
                0x40104b74698aeea1dac9f06fa7fab6aefe50cc0ab93ffd1ac20c5ab35cdfd3df,
                0xa72f529cd99b05c072eaad7e10b1ac2928c778239359188190e70ecfb0868c84
            ),
            // d=A k=2^255 h=n s=low
            P256Case(
                0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
                0x77b20a912e6b23135066e911891524bc4efe3560e3e92350b52dec8f375f2b54,
                0x52aff169adef4e366000e761aa36dc658172649e3b0808fa11642c7839fd6e1c,
                0x40104b74698aeea1dac9f06fa7fab6aefe50cc0ab93ffd1ac20c5ab35cdfd3df,
                0xa72f529cd99b05c072eaad7e10b1ac2928c778239359188190e70ecfb0868c84
            ),
            // d=A k=2^255 h=n s=high
            P256Case(
                0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
                0x77b20a912e6b23135066e911891524bc4efe3560e3e92350b52dec8f375f2b54,
                0xad500e955210b1ca9fff189e55c9239a3b74960f6c0f958ae2559e4ac265b735,
                0x40104b74698aeea1dac9f06fa7fab6aefe50cc0ab93ffd1ac20c5ab35cdfd3df,
                0xa72f529cd99b05c072eaad7e10b1ac2928c778239359188190e70ecfb0868c84
            ),
            // d=B k=C h=0 s=low
            P256Case(
                0x0000000000000000000000000000000000000000000000000000000000000000,
                0x62ab09331a66ce3cac34ed752fcb4a98cdc0bae1643d4f7023df248eb62316fc,
                0x486b62f69ec58d7c2b609a3b5446e75bf0c2b284cc58abd71000b35cbe17369e,
                0x5adea65cb13edc47d21b779cdb18dd9313807eb6ef925292ff092a81f14fd2d3,
                0x7151a90a8bc3bd98da8f77005e249fa1b897459bd4dd86595eebf4be518e4468
            ),
            // d=B k=C h=0 s=high
            P256Case(
                0x0000000000000000000000000000000000000000000000000000000000000000,
                0x62ab09331a66ce3cac34ed752fcb4a98cdc0bae1643d4f7023df248eb62316fc,
                0xb7949d08613a7284d49f65c4abb918a3cc244828dabef2ade3b917663e4beeb3,
                0x5adea65cb13edc47d21b779cdb18dd9313807eb6ef925292ff092a81f14fd2d3,
                0x7151a90a8bc3bd98da8f77005e249fa1b897459bd4dd86595eebf4be518e4468
            ),
            // d=B k=C h=n s=low
            P256Case(
                0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
                0x62ab09331a66ce3cac34ed752fcb4a98cdc0bae1643d4f7023df248eb62316fc,
                0x486b62f69ec58d7c2b609a3b5446e75bf0c2b284cc58abd71000b35cbe17369e,
                0x5adea65cb13edc47d21b779cdb18dd9313807eb6ef925292ff092a81f14fd2d3,
                0x7151a90a8bc3bd98da8f77005e249fa1b897459bd4dd86595eebf4be518e4468
            ),
            // d=B k=C h=n s=high
            P256Case(
                0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
                0x62ab09331a66ce3cac34ed752fcb4a98cdc0bae1643d4f7023df248eb62316fc,
                0xb7949d08613a7284d49f65c4abb918a3cc244828dabef2ade3b917663e4beeb3,
                0x5adea65cb13edc47d21b779cdb18dd9313807eb6ef925292ff092a81f14fd2d3,
                0x7151a90a8bc3bd98da8f77005e249fa1b897459bd4dd86595eebf4be518e4468
            ),
            // d=A k=D h=0 s=low
            P256Case(
                0x0000000000000000000000000000000000000000000000000000000000000000,
                0xcd5db650d40dc5c19d51827d2c2465d4e7962b433bbabc2c46f4071eb1116b6b,
                0x6cbdf97989f668f219b5d1ddd77acbcc682ca92aca76c1744c5902fbcc750984,
                0x40104b74698aeea1dac9f06fa7fab6aefe50cc0ab93ffd1ac20c5ab35cdfd3df,
                0xa72f529cd99b05c072eaad7e10b1ac2928c778239359188190e70ecfb0868c84
            ),
            // d=A k=D h=0 s=high
            P256Case(
                0x0000000000000000000000000000000000000000000000000000000000000000,
                0xcd5db650d40dc5c19d51827d2c2465d4e7962b433bbabc2c46f4071eb1116b6b,
                0x934206857609970ee64a2e222885343354ba5182dca0dd10a760c7c72fee1bcd,
                0x40104b74698aeea1dac9f06fa7fab6aefe50cc0ab93ffd1ac20c5ab35cdfd3df,
                0xa72f529cd99b05c072eaad7e10b1ac2928c778239359188190e70ecfb0868c84
            ),
            // d=A k=D h=n s=low
            P256Case(
                0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
                0xcd5db650d40dc5c19d51827d2c2465d4e7962b433bbabc2c46f4071eb1116b6b,
                0x6cbdf97989f668f219b5d1ddd77acbcc682ca92aca76c1744c5902fbcc750984,
                0x40104b74698aeea1dac9f06fa7fab6aefe50cc0ab93ffd1ac20c5ab35cdfd3df,
                0xa72f529cd99b05c072eaad7e10b1ac2928c778239359188190e70ecfb0868c84
            ),
            // d=A k=D h=n s=high
            P256Case(
                0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
                0xcd5db650d40dc5c19d51827d2c2465d4e7962b433bbabc2c46f4071eb1116b6b,
                0x934206857609970ee64a2e222885343354ba5182dca0dd10a760c7c72fee1bcd,
                0x40104b74698aeea1dac9f06fa7fab6aefe50cc0ab93ffd1ac20c5ab35cdfd3df,
                0xa72f529cd99b05c072eaad7e10b1ac2928c778239359188190e70ecfb0868c84
            ),
            // d=B k=1 h=0 s=low
            P256Case(
                0x0000000000000000000000000000000000000000000000000000000000000000,
                0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
                0x6947aae50bf79e9719615abfacb70be23918886b088be81e3791a301f4d754b3,
                0x5adea65cb13edc47d21b779cdb18dd9313807eb6ef925292ff092a81f14fd2d3,
                0x7151a90a8bc3bd98da8f77005e249fa1b897459bd4dd86595eebf4be518e4468
            ),
            // d=B k=1 h=0 s=high
            P256Case(
                0x0000000000000000000000000000000000000000000000000000000000000000,
                0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
                0x96b85519f4086169e69ea5405348f41d83ce72429e8bb666bc2827c1078bd09e,
                0x5adea65cb13edc47d21b779cdb18dd9313807eb6ef925292ff092a81f14fd2d3,
                0x7151a90a8bc3bd98da8f77005e249fa1b897459bd4dd86595eebf4be518e4468
            ),
            // d=B k=1 h=n s=low
            P256Case(
                0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
                0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
                0x6947aae50bf79e9719615abfacb70be23918886b088be81e3791a301f4d754b3,
                0x5adea65cb13edc47d21b779cdb18dd9313807eb6ef925292ff092a81f14fd2d3,
                0x7151a90a8bc3bd98da8f77005e249fa1b897459bd4dd86595eebf4be518e4468
            ),
            // d=B k=1 h=n s=high
            P256Case(
                0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
                0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
                0x96b85519f4086169e69ea5405348f41d83ce72429e8bb666bc2827c1078bd09e,
                0x5adea65cb13edc47d21b779cdb18dd9313807eb6ef925292ff092a81f14fd2d3,
                0x7151a90a8bc3bd98da8f77005e249fa1b897459bd4dd86595eebf4be518e4468
            ),
            // d=A k=D h=1 s=low
            P256Case(
                0x0000000000000000000000000000000000000000000000000000000000000001,
                0xcd5db650d40dc5c19d51827d2c2465d4e7962b433bbabc2c46f4071eb1116b6b,
                0x159b8b52d9a9c4fc819d71a1e950743ee344d9a2d0d68d0343aaf10b9061bd6d,
                0x40104b74698aeea1dac9f06fa7fab6aefe50cc0ab93ffd1ac20c5ab35cdfd3df,
                0xa72f529cd99b05c072eaad7e10b1ac2928c778239359188190e70ecfb0868c84
            ),
            // d=A k=D h=1 s=high
            P256Case(
                0x0000000000000000000000000000000000000000000000000000000000000001,
                0xcd5db650d40dc5c19d51827d2c2465d4e7962b433bbabc2c46f4071eb1116b6b,
                0xea6474ac26563b047e628e5e16af8bc0d9a2210ad6411181b00ed9b76c0167e4,
                0x40104b74698aeea1dac9f06fa7fab6aefe50cc0ab93ffd1ac20c5ab35cdfd3df,
                0xa72f529cd99b05c072eaad7e10b1ac2928c778239359188190e70ecfb0868c84
            ),
            // d=A k=D h=n+1 s=low
            P256Case(
                0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632552,
                0xcd5db650d40dc5c19d51827d2c2465d4e7962b433bbabc2c46f4071eb1116b6b,
                0x159b8b52d9a9c4fc819d71a1e950743ee344d9a2d0d68d0343aaf10b9061bd6d,
                0x40104b74698aeea1dac9f06fa7fab6aefe50cc0ab93ffd1ac20c5ab35cdfd3df,
                0xa72f529cd99b05c072eaad7e10b1ac2928c778239359188190e70ecfb0868c84
            ),
            // d=A k=D h=n+1 s=high
            P256Case(
                0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632552,
                0xcd5db650d40dc5c19d51827d2c2465d4e7962b433bbabc2c46f4071eb1116b6b,
                0xea6474ac26563b047e628e5e16af8bc0d9a2210ad6411181b00ed9b76c0167e4,
                0x40104b74698aeea1dac9f06fa7fab6aefe50cc0ab93ffd1ac20c5ab35cdfd3df,
                0xa72f529cd99b05c072eaad7e10b1ac2928c778239359188190e70ecfb0868c84
            )
        ];
    }

    /// @notice Rows 0-31 are ordinary signatures over a digest congruent to zero: the backend accepts each one
    /// and the guard rejects it. Rows 32-35 keep the key and nonce of the A/D pair over h = 1 and h = n + 1 and are
    /// accepted: the verdict follows the digest alone.
    /// @dev The array type fixes the row count. The oracle test test_zero_residue_samples.py compares every row
    /// with the JSON fixture and checks the count and the matrix of keys, nonces and digests.
    function test_V16_p256_zeroResidueSamples_bothBackends() public {
        P256Case[36] memory rows = _guardSamples();
        for (uint256 i; i < rows.length; ++i) {
            string memory label = string.concat("P-256 sample ", vm.toString(i));
            if (i < 32) {
                _assertForgeryRejected(rows[i], label);
            } else {
                // Same key and nonce as the A/D zero-residue pair, at each adjacent digest.
                assertEq(uint256(rows[i].h), i < 34 ? 1 : N + 1, label);
                _assertBackends(rows[i], true, label);
                assertTrue(_kind1(hv, rows[i]), label);
            }
        }
    }
}

/// @notice Interface 4: the software verifier alone (32-byte answers, length rule) and PACKED-NO-SELECTOR.
abstract contract GlauxVerifyP256SoftBase is GlauxVerifyP256Base {
    string internal constant SOFT_ARTIFACT = "out/P256Verifier.sol/P256Verifier.json";
    string internal constant SOFT_SOURCE = "lib/p256-verifier/src/P256Verifier.sol";

    /// @dev Answer of the software verifier alone: must succeed with exactly 32 bytes; returns the word.
    function _softWord(bytes memory input, string memory label) internal view returns (uint256) {
        (bool success, bytes memory ret) = soft.staticcall(input);
        assertTrue(success, string.concat(label, ": software verifier reverted"));
        assertEq(ret.length, 32, string.concat(label, ": answer is not 32 bytes"));
        return uint256(_word0(ret));
    }

    function _prefix(bytes memory b, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i; i < len; ++i) {
            out[i] = b[i];
        }
    }

    /// @dev `len` bytes taken from the valid input repeated (so every prefix starts like a valid input).
    function _validStretched(uint256 len) internal view returns (bytes memory) {
        bytes memory v = _input(base);
        return _prefix(bytes.concat(v, v, v), len);
    }
}

contract GlauxVerifyP256SoftLengthTest is GlauxVerifyP256SoftBase {
    function _declaredSelectors() internal pure returns (bytes4[] memory s) {
        s = new bytes4[](8);
        s[0] = IVerifyHarness.soft.selector;
        s[1] = IVerifyHarness.p256.selector;
        s[2] = IVerifyHarness.webauthn.selector;
        s[3] = IVerifyHarness.secp256k1.selector;
        s[4] = IVerifyHarness.verify.selector;
        s[5] = IVerifyHarness.eip712TypedDigest.selector;
        s[6] = 0x1626ba7e;
        s[7] = 0x19822f7c;
    }

    function test_S4_soft_validInput_answers32BytesOne() public view {
        assertEq(_softWord(_input(base), "S4 valid"), 1, "S4: valid input not answered 1");
        assertEq(_softWord(_pvInput(), "S4 PV"), 1, "S4: PV not answered 1");
    }

    function test_S4_soft_invalidInput_answers32BytesZero() public view {
        assertEq(_softWord(_input(bad1), "S4 invalid"), 0, "S4: invalid input not answered 0");
        assertEq(_softWord(_input(_with(base, F_R, bytes32(0))), "S4 r = 0"), 0, "S4: r = 0 not answered 0");
    }

    function test_S4_soft_inputLengthNot160_answers32BytesZero() public view {
        uint256[12] memory lens = [uint256(0), 1, 4, 31, 32, 64, 128, 159, 161, 164, 192, 320];
        for (uint256 i; i < lens.length; ++i) {
            string memory label = string.concat("S4 length ", vm.toString(lens[i]));
            assertEq(_softWord(_validStretched(lens[i]), label), 0, string.concat(label, ": not answered 0"));
        }
        assertEq(_softWord(_validStretched(160), "S4 length 160"), 1, "S4: valid 160-byte input not answered 1");
    }

    function testFuzz_S4_soft_inputLengthNot160_answers32BytesZero(uint256 lenSeed) public view {
        uint256 len = bound(lenSeed, 0, 400);
        if (len == 160) len = 161;
        assertEq(_softWord(_validStretched(len), "S4 fuzz length"), 0, "S4: length != 160 not answered 0");
    }

    /// @notice A call with a selector in front of a valid packed input is not a valid input (164 bytes).
    function test_PACKED_NO_SELECTOR_soft_selectorPrefixedCalls_answerZero() public view {
        bytes4[] memory sels = _declaredSelectors();
        bytes memory v = _input(base);
        for (uint256 i; i < sels.length; ++i) {
            string memory label = string.concat("selector ", vm.toString(bytes32(sels[i])));
            assertEq(_softWord(abi.encodePacked(sels[i]), label), 0, string.concat(label, ": bare selector"));
            assertEq(_softWord(abi.encodePacked(sels[i], v), label), 0, string.concat(label, ": selector + input"));
        }
        bytes memory abiCall = abi.encodeCall(IVerifyHarness.p256, (base.h, base.r, base.s, base.x, base.y));
        assertEq(_softWord(abiCall, "harness p256 call"), 0, "PACKED-NO-SELECTOR: ABI call to the verifier answered 1");
    }
}

contract GlauxVerifyP256SoftTest is GlauxVerifyP256SoftBase {
    // ------------------------------------------------------------------ build output (artifact) checks

    function _readOut(string memory path) internal view returns (bool readable, string memory json) {
        try vm.readFile(path) returns (string memory s) {
            return (true, s);
        } catch {
            return (false, "");
        }
    }

    /// @dev Artifact inspection is mandatory under both profiles.
    function _requireReadable(bool readable, string memory what) internal pure {
        assertTrue(readable, string.concat(what, ": required build output unreadable"));
    }

    function _startsWith(string memory s, string memory pre) internal pure returns (bool) {
        bytes memory a = bytes(s);
        bytes memory b = bytes(pre);
        if (a.length < b.length) return false;
        for (uint256 i; i < b.length; ++i) {
            if (a[i] != b[i]) return false;
        }
        return true;
    }

    function _endsWith(string memory s, string memory suf) internal pure returns (bool) {
        bytes memory a = bytes(s);
        bytes memory b = bytes(suf);
        if (a.length < b.length) return false;
        uint256 off = a.length - b.length;
        for (uint256 i; i < b.length; ++i) {
            if (a[off + i] != b[i]) return false;
        }
        return true;
    }

    /// @dev Source path relative to the project root.
    function _rel(string memory p) internal view returns (string memory) {
        return vm.replace(p, string.concat(vm.projectRoot(), "/"), "");
    }

    function test_PACKED_NO_SELECTOR_softArtifact_hasNoMethodIdentifiers() public view {
        (bool readable, string memory json) = _readOut(SOFT_ARTIFACT);
        _requireReadable(readable, "PACKED-NO-SELECTOR artifact");
        if (readable) {
            assertTrue(vm.keyExistsJson(json, ".methodIdentifiers"), "artifact without methodIdentifiers");
            assertEq(vm.parseJsonKeys(json, ".methodIdentifiers").length, 0, "software verifier has a selector");
            string[] memory targets = vm.parseJsonKeys(json, ".metadata.settings.compilationTarget");
            assertEq(targets.length, 1, "artifact compilation target count");
            assertEq(_rel(targets[0]), SOFT_SOURCE, "artifact compiled from another source");
            assertEq(
                keccak256(vm.parseJsonBytes(json, ".deployedBytecode.object")),
                keccak256(soft.code),
                "artifact runtime differs from the deployed software verifier"
            );
        }
        // Behaviour: no selector-only call is answered with 1.
        bytes4[] memory sels = _declaredSelectors();
        for (uint256 i; i < sels.length; ++i) {
            assertEq(_softWord(abi.encodePacked(sels[i]), "bare selector"), 0, "bare selector answered 1");
        }
    }

    function test_S4_softArtifact_solc0821_viaIR_shanghai() public view {
        (bool readable, string memory json) = _readOut(SOFT_ARTIFACT);
        _requireReadable(readable, "S4 artifact settings");
        if (readable) {
            string memory version = vm.parseJsonString(json, ".metadata.compiler.version");
            assertTrue(_startsWith(version, "0.8.21+"), string.concat("compiler version ", version));
            assertTrue(vm.keyExistsJson(json, ".metadata.settings.viaIR"), "viaIR setting missing");
            assertTrue(vm.parseJsonBool(json, ".metadata.settings.viaIR"), "not compiled via IR");
            assertEq(vm.parseJsonString(json, ".metadata.settings.evmVersion"), "shanghai", "evm version");
        }
        assertEq(_softWord(_pvInput(), "S4 PV"), 1, "S4: PV not answered 1");
    }

    // ------------------------------------------------------------------ digest whose first 4 bytes are a selector

    /// @dev Declared list of interface 4: every IVerifyHarness selector, isValidSignature, validateUserOp.
    function _declaredSelectors() internal pure returns (bytes4[] memory s) {
        s = new bytes4[](8);
        s[0] = IVerifyHarness.soft.selector;
        s[1] = IVerifyHarness.p256.selector;
        s[2] = IVerifyHarness.webauthn.selector;
        s[3] = IVerifyHarness.secp256k1.selector;
        s[4] = IVerifyHarness.verify.selector;
        s[5] = IVerifyHarness.eip712TypedDigest.selector;
        s[6] = 0x1626ba7e;
        s[7] = 0x19822f7c;
    }

    /// @dev A valid signature over h whose first 4 bytes equal `sel` gets the verdict of a valid signature over the
    /// same h without the collision (true); the colliding signature with s changed is rejected.
    function _assertSelectorCollision(bytes4 sel, bool full) internal {
        string memory label = string.concat("selector ", vm.toString(bytes32(sel)));
        uint256 low = uint256(keccak256(abi.encode("glaux.verify.p256.selector", sel))) >> 32;
        bytes32 hCol = bytes32((uint256(uint32(sel)) << 224) | low);
        bytes32 hPlain = bytes32((uint256(uint32(~sel)) << 224) | low);
        assertEq(bytes4(hCol), sel, string.concat(label, ": digest does not start with the selector"));
        P256Case memory col = _signed(PK_SEL, hCol);
        P256Case memory plain = _signed(PK_SEL, hPlain);
        assertEq(_okAt(soft, _input(col)), _okAt(soft, _input(plain)), string.concat(label, ": verdict changed"));
        _assertBackends(col, true, string.concat(label, ": colliding digest"));
        _assertBackends(_with(col, F_S, bytes32(uint256(col.s) ^ 0x100)), false, string.concat(label, ": bad s"));
        if (full) _assertBackends(plain, true, string.concat(label, ": plain digest"));
    }

    function test_PACKED_NO_SELECTOR_declaredSelectorDigests_sameVerdict() public {
        assertEq(bytes4(keccak256("isValidSignature(bytes32,bytes)")), bytes4(0x1626ba7e), "isValidSignature id");
        bytes4[] memory sels = _declaredSelectors();
        for (uint256 i; i < sels.length; ++i) {
            _assertSelectorCollision(sels[i], true);
        }
    }

    /// @notice Selectors of every compiled artifact whose source is under src/ or lib/p256-verifier/src/, read from
    /// the build output: each one as the first 4 bytes of a signed digest gets the same verdict.
    function test_PACKED_NO_SELECTOR_compiledArtifactSelectorDigests_sameVerdict() public {
        bool readable;
        bytes4[] memory sels;
        vm.pauseGasMetering();
        try vm.readDir("out", 2) returns (Vm.DirEntry[] memory entries) {
            readable = true;
            sels = _scopedSelectors(entries);
        } catch {}
        vm.resumeGasMetering();
        _requireReadable(readable, "PACKED-NO-SELECTOR compiled selectors");
        console2.log("PACKED-NO-SELECTOR compiled selectors:", sels.length);
        for (uint256 i; i < sels.length; ++i) {
            _assertSelectorCollision(sels[i], false);
        }
    }

    /// @dev Walks the build output and collects the distinct selectors of the artifacts in scope. Requires at least
    /// one artifact from src/ and one from lib/p256-verifier/src/, so that an unreadable layout cannot pass empty.
    function _scopedSelectors(Vm.DirEntry[] memory entries) internal view returns (bytes4[] memory acc) {
        acc = new bytes4[](1024);
        uint256 count;
        uint256 srcHits;
        uint256 p256Hits;
        for (uint256 i; i < entries.length; ++i) {
            Vm.DirEntry memory e = entries[i];
            if (e.isDir || !_endsWith(e.path, ".json")) continue;
            if (vm.contains(e.path, "build-info") || vm.contains(e.path, ".t.sol")) continue;
            (uint8 scope, bytes4[] memory s) = this.scopedArtifactSelectors(e.path);
            if (scope == 1) srcHits++;
            else if (scope == 2) p256Hits++;
            for (uint256 j; j < s.length; ++j) {
                bool seen;
                for (uint256 k; k < count; ++k) {
                    if (acc[k] == s[j]) {
                        seen = true;
                        break;
                    }
                }
                if (!seen) {
                    assertLt(count, acc.length, "too many selectors");
                    acc[count++] = s[j];
                }
            }
        }
        assertGt(srcHits, 0, "no artifact compiled from src/ found in the build output");
        assertGt(p256Hits, 0, "no artifact compiled from lib/p256-verifier/src/ found in the build output");
        assembly ("memory-safe") {
            mstore(acc, count)
        }
    }

    /// @notice Helper, not a test: reads one artifact in its own call frame (its memory is released on return).
    /// @return scope 0 out of scope, 1 source under src/, 2 source under lib/p256-verifier/src/.
    /// @return sels Selectors of the artifact's method identifiers.
    function scopedArtifactSelectors(string calldata path) external view returns (uint8 scope, bytes4[] memory sels) {
        string memory json = vm.readFile(path);
        if (!vm.keyExistsJson(json, ".metadata.settings.compilationTarget")) return (0, sels);
        string[] memory targets = vm.parseJsonKeys(json, ".metadata.settings.compilationTarget");
        for (uint256 i; i < targets.length; ++i) {
            string memory rel = _rel(targets[i]);
            if (_startsWith(rel, "src/")) scope = 1;
            else if (_startsWith(rel, "lib/p256-verifier/src/")) scope = 2;
        }
        if (scope == 0 || !vm.keyExistsJson(json, ".methodIdentifiers")) return (scope, sels);
        string[] memory sigs = vm.parseJsonKeys(json, ".methodIdentifiers");
        sels = new bytes4[](sigs.length);
        for (uint256 i; i < sigs.length; ++i) {
            sels[i] = bytes4(keccak256(bytes(sigs[i])));
        }
    }
}

/// @notice Property tests: totality (interface 2.0), malleability (V-06), single changes and out-of-range values
/// (V-16), each through both backends.
contract GlauxVerifyP256FuzzTest is GlauxVerifyP256Base {
    function _assertTotal(IVerifyHarness hh, bytes32 a, bytes32 b, bytes32 c, bytes32 d, bytes32 e) internal view {
        (bool success, bytes memory ret) = address(hh).staticcall(abi.encodeCall(IVerifyHarness.p256, (a, b, c, d, e)));
        assertTrue(success, "2.0: p256 reverted");
        assertEq(ret.length, 32, "2.0: p256 answer is not one word");
        assertLe(uint256(_word0(ret)), 1, "2.0: p256 answer is not a bool");
    }

    /// @notice p256 never reverts, for any input, any harness, and (under Prague) any condition of 0x100.
    function testFuzz_S2_0_p256_neverReverts_anyInputAnyCondition(
        bytes32 a,
        bytes32 b,
        bytes32 c,
        bytes32 d,
        bytes32 e,
        uint256 condSeed
    ) public {
        if (!nativePresent) {
            _set0x100(P256SlotCond(bound(condSeed, 0, uint256(type(P256SlotCond).max))));
        }
        _assertTotal(hv, a, b, c, d, e);
        _assertTotal(hvZero, a, b, c, d, e);
        _assertTotal(hvNoCode, a, b, c, d, e);
        _assertTotal(hvLiar, a, b, c, d, e);
        (bool success, bytes memory ret) = soft.staticcall(abi.encodePacked(a, b, c, d, e));
        assertTrue(success && ret.length == 32 && uint256(_word0(ret)) <= 1, "4: software verifier answer shape");
    }

    /// @notice p256 never reverts on a valid key and signature with one arbitrary word.
    function testFuzz_S2_0_p256_neverReverts_validKeyArbitraryScalars(bytes32 r, bytes32 s) public view {
        _assertTotal(hv, base.h, r, s, base.x, base.y);
        _assertTotal(hvZero, base.h, r, s, base.x, base.y);
    }

    function testFuzz_V06_p256_sAndNMinusS_bothAccepted_bothBackends(uint256 pkSeed, bytes32 digest) public {
        // Interface 2.1 step 0 rejects a digest congruent to zero modulo n (GlauxVerifyP256ZeroDigestTest): this
        // positive property holds on the other digests only.
        if (uint256(digest) % N == 0) digest = bytes32(uint256(digest) ^ 1);
        P256Case memory c = _signed(bound(pkSeed, 1, N - 1), digest);
        _assertBackends(c, true, "V06 fuzz s");
        _assertBackends(_with(c, F_S, bytes32(N - uint256(c.s))), true, "V06 fuzz n - s");
    }

    function testFuzz_V16_p256_singleBitFlip_rejected_bothBackends(
        uint256 pkSeed,
        bytes32 digest,
        uint256 fieldSeed,
        uint256 bitSeed
    ) public {
        P256Case memory c = _signed(bound(pkSeed, 1, N - 1), digest);
        uint8 field = uint8(bound(fieldSeed, 0, 4));
        bytes32 v = _get(c, field) ^ bytes32(uint256(1) << bound(bitSeed, 0, 255));
        _assertBackends(_with(c, field, v), false, "V16 fuzz single bit flip");
    }

    function testFuzz_V16_p256_scalarAtOrAboveN_rejected_bothBackends(
        uint256 pkSeed,
        bytes32 digest,
        uint256 value,
        bool onR
    ) public {
        P256Case memory c = _signed(bound(pkSeed, 1, N - 1), digest);
        bytes32 v = bytes32(bound(value, N, type(uint256).max));
        _assertBackends(_with(c, onR ? F_R : F_S, v), false, "V16 fuzz scalar >= n");
    }

    function testFuzz_V16_p256_coordinateAtOrAboveP_rejected_bothBackends(
        uint256 pkSeed,
        bytes32 digest,
        uint256 value,
        bool onX
    ) public {
        P256Case memory c = _signed(bound(pkSeed, 1, N - 1), digest);
        bytes32 v = bytes32(bound(value, P, type(uint256).max));
        _assertBackends(_with(c, onX ? F_X : F_Y, v), false, "V16 fuzz coordinate >= p");
    }
}

contract GlauxVerifyP256RoutingTest is GlauxVerifyP256Base {
    function _installNative() internal {
        if (!nativePresent) vm.etch(P256_SLOT, soft.code);
    }

    function test_S21_goodNative_noProbeNoSoft() public {
        _installNative();
        vm.expectCall(P256_SLOT, _input(good1), uint64(1));
        vm.expectCall(P256_SLOT, _pvInput(), uint64(0));
        vm.expectCall(P256_SLOT, _pvNegInput(), uint64(0));
        vm.expectCall(LIAR_SOFT, bytes(""), uint64(0));
        assertTrue(_call(hvLiar, good1));
    }

    function test_S21_badNative_exactPV_noSoft() public {
        _installNative();
        vm.expectCall(P256_SLOT, _input(bad1), uint64(1));
        vm.expectCall(P256_SLOT, _pvInput(), uint64(1));
        vm.expectCall(P256_SLOT, _pvNegInput(), uint64(1));
        vm.expectCall(LIAR_SOFT, bytes(""), uint64(0));
        assertFalse(_call(hvLiar, bad1));
    }

    // ------------------------------------------------------------------ step 2: the negative twin of PV

    /// @dev Prague only: puts at 0x100 the backend that accepts the known vector alone, and checks its answers to the
    /// known vector, to its negative twin and to a valid signature.
    function _installPvOnly() internal {
        vm.etch(P256_SLOT, _pvOnlyRuntime());
        assertTrue(_okAt(P256_SLOT, _pvInput()), "fixture: the stub rejects the known vector");
        _assertEmptySuccess(_pvNegInput(), "fixture: the stub answers the negative twin");
        _assertEmptySuccess(_input(good1), "fixture: the stub answers a valid signature");
    }

    function _assertEmptySuccess(bytes memory input, string memory label) internal view {
        (bool success, bytes memory ret) = P256_SLOT.staticcall(input);
        assertTrue(success && ret.length == 0, label);
    }

    /// @notice A 0x100 that answers 1 to the known vector and to its negative twin does not decide: a valid signature
    /// that it refuses makes exactly the four calls of the group and is accepted by the software verifier. Native
    /// present: the precompile accepts the signature at step 1 and no probe is made.
    function test_S21_lyingProbe_validSignature_acceptedBySoft() public {
        if (nativePresent) {
            vm.expectCall(P256_SLOT, _input(good1), uint64(1));
            vm.expectCall(P256_SLOT, _pvInput(), uint64(0));
            vm.expectCall(P256_SLOT, _pvNegInput(), uint64(0));
            vm.expectCall(soft, bytes(""), uint64(0));
            assertTrue(_call(hv, good1), "native: valid signature rejected");
            return;
        }
        _set0x100(P256SlotCond.AlwaysOneOnProbe);
        assertFalse(_okAt(P256_SLOT, _input(good1)), "fixture: the lying backend accepts the signature");
        vm.expectCall(P256_SLOT, _input(good1), uint64(1));
        vm.expectCall(P256_SLOT, _pvInput(), uint64(1));
        vm.expectCall(P256_SLOT, _pvNegInput(), uint64(1));
        vm.expectCall(soft, _input(good1), uint64(1));
        assertTrue(_call(hv, good1), "lying probe: valid signature not accepted by the software verifier");
    }

    /// @notice The same lying 0x100 with an invalid signature: the four calls of the group, and the software verifier
    /// rejects. Native present: the precompile refuses the negative twin, so its verdict stands and the software
    /// verifier is not asked.
    function test_S21_lyingProbe_invalidSignature_rejectedBySoft() public {
        // The stub is placed and its answers are checked before any expectation is armed.
        if (!nativePresent) _set0x100(P256SlotCond.AlwaysOneOnProbe);
        vm.expectCall(P256_SLOT, _input(bad1), uint64(1));
        vm.expectCall(P256_SLOT, _pvInput(), uint64(1));
        vm.expectCall(P256_SLOT, _pvNegInput(), uint64(1));
        if (nativePresent) {
            vm.expectCall(soft, bytes(""), uint64(0));
            assertFalse(_call(hv, bad1), "native: invalid signature accepted");
            return;
        }
        vm.expectCall(soft, _input(bad1), uint64(1));
        assertFalse(_call(hv, bad1), "lying probe: invalid signature accepted");
    }

    /// @notice The fallback after a lying probe is the software verifier and nothing else: with a software verifier
    /// that answers 1 to everything, the invalid signature is accepted. Native present: the precompile verdict wins.
    function test_S21_lyingProbe_softVerdictIsFinal() public {
        if (!nativePresent) _set0x100(P256SlotCond.AlwaysOneOnProbe);
        assertEq(_call(hvLiar, bad1), !nativePresent, "lying probe: verdict of the lying software verifier");
        assertTrue(_call(hvLiar, good1), "lying probe: valid signature rejected");
    }

    /// @notice A conformant 0x100 accepts the known vector and refuses its negative twin: it is present, its verdict
    /// on an invalid signature stands, and the software verifier, which would accept anything here, is not asked.
    /// Prague: a backend that answers 1 to the known vector alone and nothing otherwise, as the precompile does on an
    /// invalid signature, so only the length term keeps the word 1 left by the first probe from counting.
    function test_S21_conformantProbe_invalidSignature_noSoft() public {
        if (!nativePresent) _installPvOnly();
        vm.expectCall(P256_SLOT, _input(bad1), uint64(1));
        vm.expectCall(P256_SLOT, _pvInput(), uint64(1));
        vm.expectCall(P256_SLOT, _pvNegInput(), uint64(1));
        vm.expectCall(LIAR_SOFT, bytes(""), uint64(0));
        assertFalse(_call(hvLiar, bad1), "conformant probe: the software verifier decided");
    }

    /// @notice Prague: the conformant backend that knows the known vector only refuses a valid signature, and that
    /// verdict stands: no call reaches the software verifier, which would accept it. Native present: the precompile
    /// cannot refuse a valid signature, so the variant is the invalid signature with the real software verifier.
    function test_S21_conformantProbe_backendVerdictStands_noSoft() public {
        if (nativePresent) {
            vm.expectCall(soft, bytes(""), uint64(0));
            assertFalse(_call(hv, bad1), "native: invalid signature accepted");
            assertTrue(_call(hv, good1), "native: valid signature rejected");
            return;
        }
        _installPvOnly();
        assertTrue(_okAt(soft, _input(good1)), "fixture: the software verifier rejects the valid signature");
        vm.expectCall(P256_SLOT, _input(good1), uint64(1));
        vm.expectCall(P256_SLOT, _pvInput(), uint64(1));
        vm.expectCall(P256_SLOT, _pvNegInput(), uint64(1));
        vm.expectCall(soft, bytes(""), uint64(0));
        assertFalse(_call(hv, good1), "conformant probe: fell back to the software verifier");
    }

    /// @notice A 0x100 that does not accept the known vector is absent, and the negative twin is never sent: absent,
    /// empty return, 31 bytes, a word other than 1, 64 bytes, a revert and an echo. Native present: a valid signature
    /// is accepted at step 1 with no probe at all.
    function test_S21_absentBackend_noNegativeProbe() public {
        vm.expectCall(P256_SLOT, _pvNegInput(), uint64(0));
        if (nativePresent) {
            assertTrue(_call(hv, good1), "native: valid signature rejected");
            return;
        }
        for (uint256 i; i <= uint256(P256SlotCond.Echo); ++i) {
            vm.etch(P256_SLOT, "");
            _set0x100(P256SlotCond(i));
            assertTrue(_call(hv, good1), "absent backend: valid signature not accepted by the software verifier");
            assertFalse(_call(hv, bad1), "absent backend: invalid signature accepted");
        }
    }

    function test_S21_sAndNMinusS_forwardedUnchanged() public {
        P256Case memory lo = _s1();
        P256Case memory hi = _with(lo, F_S, bytes32(N - 1));
        vm.expectCall(P256_SLOT, _input(lo), uint64(1));
        vm.expectCall(P256_SLOT, _input(hi), uint64(1));
        assertTrue(_call(hv, lo));
        assertTrue(_call(hv, hi));
    }

    function test_S20_noP256ScalarOrCoordinatePrechecks() public {
        for (uint8 field = F_R; field <= F_Y; field++) {
            P256Case memory c = _with(base, field, field <= F_S ? bytes32(0) : bytes32(P));
            vm.expectCall(P256_SLOT, _input(c), uint64(1));
            if (!nativePresent) {
                vm.expectCall(LIAR_SOFT, _input(c), uint64(1));
            }
            assertEq(_call(hvLiar, c), !nativePresent);
        }
    }

    function _stale(address sh, P256Case memory c, address softAddr) internal view returns (bool, bytes memory) {
        bytes4 sel = bytes4(keccak256("p256StaleScratch(bytes32,bytes32,bytes32,bytes32,bytes32,address)"));
        return sh.staticcall(abi.encodePacked(sel, _input(c), uint256(uint160(softAddr))));
    }

    /// @dev 2.1 with 2.0: an answer shorter than 32 bytes (0x100 without code, a native precompile that rejects, a
    /// soft address without code) leaves scratch word 0x00 as the caller left it. A caller may hold the word 1 there
    /// (0x00-0x3f is Solidity scratch space); the verdict must still be false. Kills a verifier that reads 0x00
    /// without the returndatasize == 32 term on call 1 or call 3.
    function test_S2_1_shortAnswers_staleScratchOne_rejected() public {
        address sh = deployCode("VerifyScratchHarness.sol:VerifyScratchHarness");
        (bool ok, bytes memory ret) = _stale(sh, base, soft);
        assertTrue(ok && ret.length == 32 && abi.decode(ret, (bool)), "control: valid signature through the harness");
        (ok, ret) = _stale(sh, bad1, NO_CODE_SOFT);
        assertTrue(ok && ret.length == 32, "call must return one word");
        assertFalse(abi.decode(ret, (bool)), "stale scratch word 1 accepted after short backend answers");
    }
}
