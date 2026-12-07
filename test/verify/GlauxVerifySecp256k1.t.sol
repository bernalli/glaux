// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {IVerifyHarness} from "../harness/IVerifyHarness.sol";

/// @notice secp256k1 verifier (interface 2.3), the kind-4 EIP-712 envelope (interface 2.4), the context test of
/// interface 3 (EIP-1167 clone) and the harness `eip712TypedDigest`.
/// @dev Spec 5.2 (kinds 3 and 4, EIP-2098 rules), 5.7 (readable vote struct hashes), 11.2 V-08, V-10, V-16
/// (secp256k1 side). For kind 4, `d` is the readable EIP-712 struct hash, wrapped directly.
/// Every negative is an assertFalse on the returned bool: the library never reverts.
/// Signatures come from `vm.sign` (RFC 6979) with fixed private keys. Boundary scalars that no real signature can
/// produce (s = 1, s = floor(N/2), r = N - 2, high s) are built from a valid (h, r) pair: the signer of the case is
/// the address that the ecrecover precompile returns for that exact (h, v, r, s). The case is then a valid ECDSA
/// signature for that signer, and only the range guard of the library can decide the verdict.
/// The EIP-712 domain known answer was computed with Python `Crypto.Hash.keccak`:
/// domain = keccak(DOMAIN_TYPEHASH || k("Glaux") || k("1") || pad32(H)), H = 0x4000...0004.
/// The envelope known answers are e = keccak(0x1901 || domain || structHash), built on the domain literal.
/// The tests are split into two concrete contracts so that each runtime stays below the EIP-170 limit, which the
/// Osaka profile enforces on the test contracts themselves: GlauxVerifySecp256k1RangeTest (interface 2.3: positives,
/// r/s range, signer, totality) and GlauxVerifySecp256k1Kind4Test (interface 2.4 kind 4, eip712TypedDigest, V-10,
/// 3).
/// GlauxVerifySecp256k1ZeroDigestTest holds the zero-digest guard (interface 2.3 step 0).
/// Negatives whose guard is EQUIVALENT (another step rejects the same input, so a mutant that removes the guard
/// survives) say so in their comment: 2.3 step 1 on r == 0 and r >= N, 2.3 step 3 on s == 0 and s >= N (the
/// ecrecover precompile fails, so step 4 rejects), and the 2.4 check address(bytes20(key)) != 0 (step 4 already
/// requires q != address(0) and q == signer).
abstract contract GlauxVerifySecp256k1Base is Test {
    // ------------------------------------------------------------------ constants

    /// @dev secp256k1 group order (interface 2.5).
    uint256 internal constant N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
    /// @dev floor(N / 2) = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0.
    uint256 internal constant HALF = N / 2;
    /// @dev Mask that removes the EIP-2098 parity bit.
    uint256 internal constant S_MASK = (uint256(1) << 255) - 1;

    uint8 internal constant KIND_SECP256K1_RAW = 3;
    uint8 internal constant KIND_SECP256K1_EIP712 = 4;

    bytes32 internal constant DOMAIN_TH =
        keccak256("EIP712Domain(string name,string version,address verifyingContract)");
    bytes32 internal constant DOMAIN_CHAIN_TH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    /// @dev Fixed address of the harness, so the EIP-712 known answers apply.
    address internal constant H_ADDR = 0x4000000000000000000000000000000000000004;
    /// @dev Second harness at another address (other verifyingContract).
    address internal constant H2_ADDR = 0x5000000000000000000000000000000000000005;

    /// @dev Python known answer for the domain of H_ADDR.
    bytes32 internal constant KAT_DOMAIN_H = 0xf3ef34f49fb11861779fc1b56eaf29e448ffc5c292b43f0e60752306845e1fcc;
    /// @dev Envelope known answers for H_ADDR: keccak256(0x1901 || KAT_DOMAIN_H || structHash), anchored on the
    /// domain literal above (independent of `_domain`), with structHash = k("digest") and structHash = 0.
    bytes32 internal constant KAT_E_DIGEST = keccak256(abi.encodePacked(hex"1901", KAT_DOMAIN_H, keccak256("digest")));
    bytes32 internal constant KAT_E_ZERO = keccak256(abi.encodePacked(hex"1901", KAT_DOMAIN_H, bytes32(0)));

    /// @dev Fixed private keys.
    uint256 internal constant PK_A = 0xA11CE;
    uint256 internal constant PK_B = 0xB0B;

    /// @dev x = 5 is not the x-coordinate of a point of secp256k1 (5^3 + 7 is a non-residue mod p, checked with Python
    /// Euler's criterion): ecrecover returns address(0) for r = 5 with any v and any valid s.
    uint256 internal constant R_NOT_ON_CURVE = 5;

    // ------------------------------------------------------------------ state

    address internal softV;
    IVerifyHarness internal hv;
    IVerifyHarness internal hv2;

    /// @dev A valid signature of PK_A over a fixed digest, parity 27 (vs has the top bit clear).
    bytes32 internal d27;
    bytes32 internal r27;
    bytes32 internal s27;
    /// @dev A valid signature of PK_A over a fixed digest, parity 28 (vs has the top bit set).
    bytes32 internal d28;
    bytes32 internal r28;
    bytes32 internal s28;
    address internal signerA;
    address internal signerB;

    function setUp() public {
        softV = deployCode("P256Verifier.sol:P256Verifier");
        deployCodeTo("VerifyHarness.sol:VerifyHarness", abi.encode(softV), H_ADDR);
        deployCodeTo("VerifyHarness.sol:VerifyHarness", abi.encode(softV), H2_ADDR);
        hv = IVerifyHarness(H_ADDR);
        hv2 = IVerifyHarness(H2_ADDR);
        signerA = vm.addr(PK_A);
        signerB = vm.addr(PK_B);
        (d27, r27, s27) = _digestWithParity(PK_A, 27, "glaux.verify.k1.base");
        (d28, r28, s28) = _digestWithParity(PK_A, 28, "glaux.verify.k1.base");
    }

    // ------------------------------------------------------------------ helpers

    /// @dev Signs with RFC 6979 and returns the low-s form (s <= floor(N/2)), flipping the parity if needed.
    function _signLow(uint256 pk, bytes32 dg) internal pure returns (uint8 v, bytes32 r, bytes32 s) {
        (v, r, s) = vm.sign(pk, dg);
        if (uint256(s) > HALF) {
            s = bytes32(N - uint256(s));
            v = v == 27 ? uint8(28) : uint8(27);
        }
        require(v == 27 || v == 28, "unexpected v from vm.sign");
    }

    /// @dev Deterministic search of a digest whose low-s signature by `pk` has parity `wantV`.
    function _digestWithParity(uint256 pk, uint8 wantV, string memory tag)
        internal
        pure
        returns (bytes32 dg, bytes32 r, bytes32 s)
    {
        for (uint256 i = 0; i < 64; i++) {
            bytes32 cand = keccak256(abi.encode(tag, i));
            (uint8 v, bytes32 rr, bytes32 ss) = _signLow(pk, cand);
            if (v == wantV) return (cand, rr, ss);
        }
        revert("no digest with the requested parity");
    }

    /// @dev EIP-2098 compact form: vs = s | ((v - 27) << 255).
    function _vs(uint8 v, uint256 s) internal pure returns (bytes32) {
        require(v == 27 || v == 28, "v must be 27 or 28");
        return bytes32(s | (uint256(v - 27) << 255));
    }

    function _flip(uint8 v) internal pure returns (uint8) {
        return v == 27 ? uint8(28) : uint8(27);
    }

    function _domain(string memory name, string memory version, address vc) internal pure returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TH, keccak256(bytes(name)), keccak256(bytes(version)), vc));
    }

    function _domainWithChain(string memory name, string memory version, uint256 chain, address vc)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(DOMAIN_CHAIN_TH, keccak256(bytes(name)), keccak256(bytes(version)), chain, vc));
    }

    /// @dev Reference formula of interface 2.4: keccak256(0x1901 || domainSeparator || d), `d` the struct hash.
    function _envelope(bytes32 domainSeparator, bytes32 d) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1901", domainSeparator, d));
    }

    /// @dev Reference EIP-712 digest of the account `account` (no chainId).
    function _refE(address account, bytes32 d) internal pure returns (bytes32) {
        return _envelope(_domain("Glaux", "1", account), d);
    }

    /// @dev Signs `toSign` with `pk` and returns (r, vs) in EIP-2098 form, low s.
    function _sign2098(uint256 pk, bytes32 toSign) internal pure returns (bytes32 r, bytes32 vs) {
        (uint8 v, bytes32 rr, bytes32 ss) = _signLow(pk, toSign);
        return (rr, _vs(v, uint256(ss)));
    }

    function _k4(IVerifyHarness t, bytes memory key, bytes32 r, bytes32 vs, bytes32 d) internal view returns (bool) {
        return t.verify(KIND_SECP256K1_EIP712, key, "", "", r, vs, d);
    }

    /// @dev Deploys an EIP-1167 minimal proxy of `impl` with its creation code and checks its runtime.
    function _clone(address impl) internal returns (address c) {
        bytes memory init = abi.encodePacked(
            hex"3d602d80600a3d3981f3", hex"363d3d373d3d3d363d73", impl, hex"5af43d82803e903d91602b57fd5bf3"
        );
        assembly ("memory-safe") {
            c := create(0, add(init, 0x20), mload(init))
        }
        assertTrue(c != address(0), "clone creation failed");
        assertEq(
            c.code,
            abi.encodePacked(hex"363d3d373d3d3d363d73", impl, hex"5af43d82803e903d91602b57fd5bf3"),
            "clone runtime differs from EIP-1167"
        );
    }

    /// @dev Deterministic search of a private key whose address ends with the byte 0x00. A 19-byte key made of the
    /// first 19 bytes of that address reads back, zero padded, as the same address: only the length check can reject
    /// it. Each candidate has probability 1/256; 4096 candidates fail with probability below 2^-23.
    function _keyWithZeroLastAddressByte() internal pure returns (uint256 pk, address a) {
        for (uint256 i = 0; i < 4096; i++) {
            uint256 k = (uint256(keccak256(abi.encode("glaux.verify.k4.key19", i))) % (N - 1)) + 1;
            address cand = vm.addr(k);
            if (uint160(cand) & 0xff == 0) return (k, cand);
        }
        revert("no key with a zero last address byte");
    }
}

/// @notice Interface 2.3: EIP-2098 positives, r and s range, signer, totality of secp256k1.
contract GlauxVerifySecp256k1RangeTest is GlauxVerifySecp256k1Base {
    // ================================================================== 2.3 positives (EIP-2098)

    /// @dev Both fixture signatures are real RFC 6979 signatures of PK_A, low s.
    function test_fixture_parityDigestsAreDistinctAndLowS() public view {
        assertTrue(d27 != d28);
        assertLe(uint256(s27), HALF);
        assertLe(uint256(s28), HALF);
        assertEq(ecrecover(d27, 27, r27, s27), signerA);
        assertEq(ecrecover(d28, 28, r28, s28), signerA);
    }

    function test_EIP2098_validSignature_parity27_accepted() public view {
        bytes32 vs = _vs(27, uint256(s27));
        assertEq(uint256(vs) >> 255, 0);
        assertTrue(hv.secp256k1(d27, r27, vs, signerA));
    }

    function test_EIP2098_validSignature_parity28_accepted() public view {
        bytes32 vs = _vs(28, uint256(s28));
        assertEq(uint256(vs) >> 255, 1);
        assertTrue(hv.secp256k1(d28, r28, vs, signerA));
    }

    /// @dev Interface 2.3 step 2: the parity bit is removed BEFORE the s check. The raw word vs is at least 2^255, above
    /// floor(N/2): a library that checked the raw word would reject this valid signature.
    function test_V16_k1_parityBitRemovedBeforeSCheck_lowSWithBitSet_accepted() public view {
        bytes32 vs = _vs(28, uint256(s28));
        assertGt(uint256(vs), HALF);
        assertEq(uint256(vs) & S_MASK, uint256(s28));
        assertTrue(hv.secp256k1(d28, r28, vs, signerA));
    }

    /// @dev Interface 2.3 step 2: the parity bit selects v. Flipping only that bit recovers another address.
    function test_EIP2098_parityBitFlipped_rejected() public view {
        assertTrue(ecrecover(d27, 28, r27, s27) != signerA);
        assertFalse(hv.secp256k1(d27, r27, _vs(28, uint256(s27)), signerA));
        assertTrue(ecrecover(d28, 27, r28, s28) != signerA);
        assertFalse(hv.secp256k1(d28, r28, _vs(27, uint256(s28)), signerA));
    }

    // ================================================================== 2.3 step 1: r range

    /// @dev Interface 2.3 step 1. EQUIVALENT guard: the ecrecover precompile also fails on r = 0, so this verdict
    /// follows both from the guard and from step 4 (q == address(0)).
    function test_V16_k1_rZero_rejected() public view {
        assertFalse(hv.secp256k1(d27, bytes32(0), _vs(27, uint256(s27)), signerA));
        assertFalse(hv.secp256k1(d28, bytes32(0), _vs(28, uint256(s28)), signerA));
        assertFalse(hv.secp256k1(d27, bytes32(0), _vs(27, uint256(s27)), address(0)));
    }

    /// @dev r = 1 is in range and x = 1 is on the curve: the case is a valid signature of the recovered address.
    /// Positive boundary of step 1 (r non-zero is enough).
    function test_V16_k1_rOne_accepted() public view {
        address q = ecrecover(d27, 27, bytes32(uint256(1)), s27);
        assertTrue(q != address(0), "precondition: x = 1 recovers");
        assertTrue(hv.secp256k1(d27, bytes32(uint256(1)), _vs(27, uint256(s27)), q));
    }

    /// @dev r = N - 1 passes the guard of step 1, but x = N - 1 is not the x-coordinate of a curve point (checked
    /// with Python, Euler's criterion): the ecrecover precompile returns address(0), so the false verdict follows
    /// from step 4, not from the guard.
    function test_V16_k1_rNminus1_rejected_byEcrecover() public view {
        bytes32 r = bytes32(N - 1);
        assertEq(ecrecover(d27, 27, r, s27), address(0), "precondition: x = N - 1 is not on the curve");
        assertEq(ecrecover(d27, 28, r, s27), address(0), "precondition: x = N - 1 is not on the curve");
        assertFalse(hv.secp256k1(d27, r, _vs(27, uint256(s27)), signerA));
        assertFalse(hv.secp256k1(d27, r, _vs(28, uint256(s27)), signerA));
        assertFalse(hv.secp256k1(d27, r, _vs(27, uint256(s27)), address(0)));
    }

    /// @dev r = N - 2 is the largest r below N that is an x-coordinate of the curve: a valid signature of the
    /// recovered address. Positive boundary of step 1 (r < N accepted).
    function test_V16_k1_rNminus2_accepted() public view {
        bytes32 r = bytes32(N - 2);
        address q27 = ecrecover(d27, 27, r, s27);
        address q28 = ecrecover(d27, 28, r, s27);
        assertTrue(q27 != address(0) && q28 != address(0), "precondition: x = N - 2 recovers");
        assertTrue(hv.secp256k1(d27, r, _vs(27, uint256(s27)), q27));
        assertTrue(hv.secp256k1(d27, r, _vs(28, uint256(s27)), q28));
    }

    /// @dev Interface 2.3 step 1: r = N. EQUIVALENT guard: the ecrecover precompile also rejects r >= N, so the
    /// verdict follows both from the guard and from step 4.
    function test_V16_k1_rN_rejected() public view {
        assertFalse(hv.secp256k1(d27, bytes32(N), _vs(27, uint256(s27)), signerA));
        assertFalse(hv.secp256k1(d28, bytes32(N), _vs(28, uint256(s28)), signerA));
    }

    /// @dev Interface 2.3 step 1: r >= N. r = N + 1 is presented with the signer q recovered for r = 1 (x = 1 is on
    /// the curve): a library that reduced r mod N would accept it. Also p - 1 and the all-ones word. EQUIVALENT guard
    /// for a library that passes r unchanged: the precompile rejects r >= N, so step 4 gives the same verdict.
    function test_V16_k1_rAboveN_rejected() public view {
        bytes32 vs = _vs(27, uint256(s27));
        address q1 = ecrecover(d27, 27, bytes32(uint256(1)), s27);
        assertTrue(q1 != address(0), "precondition: x = 1 recovers");
        assertFalse(hv.secp256k1(d27, bytes32(N + 1), vs, q1));
        assertFalse(hv.secp256k1(d27, bytes32(N + 1), vs, signerA));
        assertFalse(hv.secp256k1(d27, bytes32(type(uint256).max), vs, signerA));
        assertFalse(
            hv.secp256k1(
                d27, bytes32(uint256(0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e)), vs, signerA
            )
        );
    }

    function testFuzz_V16_k1_rAtOrAboveN_rejected(uint256 rRaw, bool parity) public view {
        uint256 r = bound(rRaw, N, type(uint256).max);
        bytes32 dg = parity ? d28 : d27;
        bytes32 s = parity ? s28 : s27;
        bytes32 vs = _vs(parity ? uint8(28) : uint8(27), uint256(s));
        assertFalse(hv.secp256k1(dg, bytes32(r), vs, signerA));
    }

    // ================================================================== 2.3 step 3: s range

    /// @dev Interface 2.3 step 3: s = 0. EQUIVALENT guard: the ecrecover precompile also fails on s = 0, so this
    /// verdict follows both from the guard and from step 4. With the parity bit set the masked s is still 0.
    function test_V16_k1_sZero_rejected() public view {
        assertFalse(hv.secp256k1(d27, r27, _vs(27, 0), signerA));
        assertFalse(hv.secp256k1(d27, r27, _vs(28, 0), signerA));
        assertFalse(hv.secp256k1(d27, r27, bytes32(uint256(1) << 255), signerA));
    }

    /// @dev s = 1 cannot come from a real signature of PK_A. The case is a valid ECDSA signature of the address q
    /// recovered for (d, v, r, 1): the true verdict follows from step 3 accepting s = 1 and from ecrecover matching q.
    function test_V16_k1_sOne_accepted() public view {
        address q27 = ecrecover(d27, 27, r27, bytes32(uint256(1)));
        address q28 = ecrecover(d27, 28, r27, bytes32(uint256(1)));
        assertTrue(q27 != address(0) && q28 != address(0), "precondition: s = 1 recovers");
        assertTrue(hv.secp256k1(d27, r27, _vs(27, 1), q27));
        assertTrue(hv.secp256k1(d27, r27, _vs(28, 1), q28));
    }

    /// @dev s = floor(N/2) is the largest accepted s (step 3 rejects only s > N / 2). The case is a valid ECDSA
    /// signature of the recovered address q: the true verdict follows from the guard accepting the boundary.
    function test_V16_k1_sHalf_accepted() public view {
        address q27 = ecrecover(d27, 27, r27, bytes32(HALF));
        address q28 = ecrecover(d27, 28, r27, bytes32(HALF));
        assertTrue(q27 != address(0) && q28 != address(0), "precondition: s = floor(N/2) recovers");
        assertTrue(hv.secp256k1(d27, r27, _vs(27, HALF), q27));
        assertTrue(hv.secp256k1(d27, r27, _vs(28, HALF), q28));
    }

    /// @dev s = floor(N/2) + 1: the ecrecover precompile accepts high s and returns q != 0, so (d, r, s, q) is a
    /// valid ECDSA signature. Only the guard of step 3 can reject it.
    function test_V16_k1_sHalfPlus1_rejected() public view {
        address q27 = ecrecover(d27, 27, r27, bytes32(HALF + 1));
        assertTrue(q27 != address(0), "precondition: ecrecover accepts high s");
        assertFalse(hv.secp256k1(d27, r27, _vs(27, HALF + 1), q27));
    }

    /// @dev Same as above with the parity bit set: the masked s is high, so the guard rejects it (step 2 then step 3).
    function test_V16_k1_parityBitSet_highS_rejected() public view {
        address q28 = ecrecover(d27, 28, r27, bytes32(HALF + 1));
        assertTrue(q28 != address(0), "precondition: ecrecover accepts high s");
        assertFalse(hv.secp256k1(d27, r27, _vs(28, HALF + 1), q28));
    }

    /// @dev s = N - 1 (valid ECDSA for the recovered address, high half) is rejected by the guard of step 3 only.
    /// s = N and the largest masked s are rejected by the guard and also by ecrecover (s >= N: EQUIVALENT guard part).
    function test_V16_k1_sTopOfRange_rejected() public view {
        address q = ecrecover(d27, 27, r27, bytes32(N - 1));
        assertTrue(q != address(0), "precondition: ecrecover accepts s = N - 1");
        assertFalse(hv.secp256k1(d27, r27, _vs(27, N - 1), q));
        assertFalse(hv.secp256k1(d27, r27, _vs(27, N), signerA));
        assertFalse(hv.secp256k1(d27, r27, _vs(27, S_MASK), signerA));
        assertFalse(hv.secp256k1(d27, r27, bytes32(type(uint256).max), signerA));
    }

    /// @dev The high-s form of a valid signature, (r, N - s) with the parity flipped, recovers the same signer through
    /// the precompile; only the guard of step 3 rejects it.
    function test_V16_k1_highSFormOfValidSignature_rejected() public view {
        bytes32 hs27 = bytes32(N - uint256(s27));
        assertEq(ecrecover(d27, 28, r27, hs27), signerA, "precondition: high-s form recovers the signer");
        assertFalse(hv.secp256k1(d27, r27, _vs(28, uint256(hs27)), signerA));

        bytes32 hs28 = bytes32(N - uint256(s28));
        assertEq(ecrecover(d28, 27, r28, hs28), signerA, "precondition: high-s form recovers the signer");
        assertFalse(hv.secp256k1(d28, r28, _vs(27, uint256(hs28)), signerA));
    }

    function testFuzz_V16_k1_sAboveHalf_rejected(uint256 sRaw, bool parity) public view {
        uint256 s = bound(sRaw, HALF + 1, S_MASK);
        uint8 v = parity ? uint8(28) : uint8(27);
        address q = ecrecover(d27, v, r27, bytes32(s));
        assertFalse(hv.secp256k1(d27, r27, _vs(v, s), q));
        assertFalse(hv.secp256k1(d27, r27, _vs(v, s), signerA));
    }

    /// @dev For s in [1, floor(N/2)] and a fixed on-curve r the verdict equals "ecrecover returns the signer, non-zero".
    function testFuzz_V16_k1_sInLowHalf_matchesEcrecover(uint256 sRaw, bool parity) public view {
        uint256 s = bound(sRaw, 1, HALF);
        uint8 v = parity ? uint8(28) : uint8(27);
        address q = ecrecover(d27, v, r27, bytes32(s));
        assertEq(hv.secp256k1(d27, r27, _vs(v, s), q), q != address(0));
    }

    // ================================================================== 2.3 step 4: signer

    /// @dev 2.3 step 4 with 2.0: a failed ecrecover returns no data and leaves scratch word 0x00 as the caller
    /// left it. A caller may hold the signer there (0x00-0x3f is Solidity scratch space); the verdict must still be
    /// false. Kills a verifier that reads 0x00 without the returndatasize == 32 term.
    function test_V08_k1_failedEcrecover_staleScratchSigner_rejected() public {
        bytes32 r = bytes32(R_NOT_ON_CURVE);
        assertEq(ecrecover(d27, 27, r, s27), address(0), "precondition: x = 5 is not on the curve");
        address sh = deployCode("VerifyScratchHarness.sol:VerifyScratchHarness");
        bytes4 sel = bytes4(keccak256("secp256k1StaleScratch(bytes32,bytes32,bytes32,address)"));
        (bool ok, bytes memory ret) =
            sh.staticcall(abi.encodeWithSelector(sel, d27, r27, _vs(27, uint256(s27)), signerA));
        assertTrue(ok && ret.length == 32 && abi.decode(ret, (bool)), "control: valid signature through the harness");
        (ok, ret) = sh.staticcall(abi.encodeWithSelector(sel, d27, r, _vs(27, uint256(s27)), signerA));
        assertTrue(ok && ret.length == 32, "call must return one word");
        assertFalse(abi.decode(ret, (bool)), "stale scratch signer accepted after a failed ecrecover");
    }

    /// @dev V-08 at verifier level: r = 5 passes step 1 and s passes step 3, but x = 5 is not on the curve, so
    /// ecrecover returns address(0). With signer = address(0) only the "q != address(0)" check of step 4 decides.
    function test_V08_k1_signerZero_ecrecoverZero_rejected() public view {
        bytes32 r = bytes32(R_NOT_ON_CURVE);
        assertEq(ecrecover(d27, 27, r, s27), address(0), "precondition: x = 5 is not on the curve");
        assertEq(ecrecover(d27, 28, r, s27), address(0), "precondition: x = 5 is not on the curve");
        assertFalse(hv.secp256k1(d27, r, _vs(27, uint256(s27)), address(0)));
        assertFalse(hv.secp256k1(d27, r, _vs(28, uint256(s27)), address(0)));
    }

    /// @dev Interface 2.3: signer == address(0) is always false, also for a valid signature of another address.
    function test_V08_k1_signerZero_validSignature_rejected() public view {
        assertFalse(hv.secp256k1(d27, r27, _vs(27, uint256(s27)), address(0)));
        assertFalse(hv.secp256k1(d28, r28, _vs(28, uint256(s28)), address(0)));
    }

    function test_V01_k1_wrongSigner_rejected() public view {
        assertTrue(signerA != signerB);
        assertFalse(hv.secp256k1(d27, r27, _vs(27, uint256(s27)), signerB));
        assertFalse(hv.secp256k1(d28, r28, _vs(28, uint256(s28)), signerB));
    }

    function test_V04_k1_otherDigest_rejected() public view {
        assertFalse(hv.secp256k1(d28, r27, _vs(27, uint256(s27)), signerA));
        assertFalse(hv.secp256k1(keccak256(abi.encode(d27)), r27, _vs(27, uint256(s27)), signerA));
    }

    function testFuzz_EIP2098_k1_validSignature_accepted(uint256 pkRaw, bytes32 dg) public view {
        // Interface 2.3 step 0 rejects a digest congruent to zero modulo N (GlauxVerifySecp256k1ZeroDigestTest): this
        // positive property holds on the other digests only.
        if (uint256(dg) % N == 0) dg = bytes32(uint256(dg) ^ 1);
        uint256 pk = bound(pkRaw, 1, N - 1);
        (bytes32 r, bytes32 vs) = _sign2098(pk, dg);
        assertTrue(hv.secp256k1(dg, r, vs, vm.addr(pk)));
    }

    function testFuzz_V16_k1_highSFormOfValidSignature_rejected(uint256 pkRaw, bytes32 dg) public view {
        uint256 pk = bound(pkRaw, 1, N - 1);
        (uint8 v, bytes32 r, bytes32 s) = _signLow(pk, dg);
        uint256 hs = N - uint256(s);
        assertEq(ecrecover(dg, _flip(v), r, bytes32(hs)), vm.addr(pk), "precondition: high-s form recovers");
        assertFalse(hv.secp256k1(dg, r, _vs(_flip(v), hs), vm.addr(pk)));
    }

    // ================================================================== 2.0 totality

    function testFuzz_V16_k1_neverReverts(bytes32 dg, bytes32 r, bytes32 vs, address signer) public view {
        (bool ok, bytes memory ret) =
            address(hv).staticcall(abi.encodeCall(IVerifyHarness.secp256k1, (dg, r, vs, signer)));
        assertTrue(ok, "secp256k1 reverted");
        assertEq(ret.length, 32);
        assertLe(abi.decode(ret, (uint256)), 1);
    }

    /// @dev Every combination of boundary r, boundary s and parity bit: the call returns a bool and never reverts.
    function test_V16_k1_edgeGrid_neverReverts() public view {
        uint256[8] memory rs =
            [uint256(0), uint256(1), R_NOT_ON_CURVE, uint256(r27), N - 2, N - 1, N, type(uint256).max];
        uint256[8] memory ss = [uint256(0), uint256(1), uint256(s27), HALF, HALF + 1, N - 1, N, S_MASK];
        for (uint256 i = 0; i < rs.length; i++) {
            for (uint256 j = 0; j < ss.length; j++) {
                for (uint256 p = 0; p < 2; p++) {
                    bytes32 vs = bytes32(ss[j] | (p << 255));
                    (bool ok, bytes memory ret) = address(hv)
                        .staticcall(abi.encodeCall(IVerifyHarness.secp256k1, (d27, bytes32(rs[i]), vs, signerA)));
                    assertTrue(ok, "secp256k1 reverted on an edge case");
                    assertEq(ret.length, 32);
                    bool expected = rs[i] == uint256(r27) && ss[j] == uint256(s27) && p == 0;
                    assertEq(abi.decode(ret, (bool)), expected);
                }
            }
        }
    }
}

/// @notice Interface 2.4 (kind 4 envelope and key/extra checks), harness eip712TypedDigest, V-10 domains and the
/// context test of interface 3 (EIP-1167 clone).
contract GlauxVerifySecp256k1Kind4Test is GlauxVerifySecp256k1Base {
    // ================================================================== 2.0 totality (kind 4)

    function testFuzz_K4_verifyNeverReverts(
        bytes memory key,
        bytes memory authenticatorData,
        bytes memory fields,
        bytes32 r,
        bytes32 vs,
        bytes32 d
    ) public view {
        (bool ok, bytes memory ret) = address(hv)
            .staticcall(
                abi.encodeWithSelector(
                    IVerifyHarness.verify.selector, KIND_SECP256K1_EIP712, key, authenticatorData, fields, r, vs, d
                )
            );
        assertTrue(ok, "verify(kind 4) reverted");
        assertEq(ret.length, 32);
        assertLe(abi.decode(ret, (uint256)), 1);
    }

    // ================================================================== harness eip712TypedDigest (2.4)

    function test_K4_referenceFormula_matchesKnownAnswers() public pure {
        assertEq(_domain("Glaux", "1", H_ADDR), KAT_DOMAIN_H);
        assertEq(_refE(H_ADDR, keccak256("digest")), KAT_E_DIGEST);
        assertEq(_refE(H_ADDR, bytes32(0)), KAT_E_ZERO);
    }

    function test_K4_eip712TypedDigest_knownAnswers() public view {
        assertEq(hv.eip712TypedDigest(keccak256("digest")), KAT_E_DIGEST);
        assertEq(hv.eip712TypedDigest(bytes32(0)), KAT_E_ZERO);
    }

    function testFuzz_K4_eip712TypedDigest_matchesReferenceFormula(bytes32 d) public view {
        assertEq(hv.eip712TypedDigest(d), _refE(H_ADDR, d));
        assertEq(hv2.eip712TypedDigest(d), _refE(H2_ADDR, d));
        assertTrue(hv.eip712TypedDigest(d) != hv2.eip712TypedDigest(d));
    }

    /// @dev No chainId in the domain: the digest and the verdict do not change with the chain.
    function test_K4_eip712TypedDigest_noChainId() public {
        bytes32 d = keccak256("glaux.verify.k4.chain");
        vm.chainId(1);
        bytes32 e1 = hv.eip712TypedDigest(d);
        (bytes32 r, bytes32 vs) = _sign2098(PK_A, e1);
        assertTrue(_k4(hv, abi.encodePacked(signerA), r, vs, d));
        vm.chainId(10);
        assertEq(hv.eip712TypedDigest(d), e1);
        assertTrue(_k4(hv, abi.encodePacked(signerA), r, vs, d));
        vm.chainId(137);
        assertEq(hv.eip712TypedDigest(d), e1);
        assertEq(e1, _refE(H_ADDR, d));
        assertTrue(_k4(hv, abi.encodePacked(signerA), r, vs, d));
    }

    // ================================================================== kind 4 (2.4)

    function test_K4_validEnvelope_bothParities_accepted() public view {
        bytes32 d = keccak256("glaux.verify.k4.valid");
        bytes32 e = _refE(H_ADDR, d);
        (bytes32 r, bytes32 vs) = _sign2098(PK_A, e);
        assertTrue(_k4(hv, abi.encodePacked(signerA), r, vs, d));

        // Both parities through kind 4: search d values whose envelope signature has each parity.
        bool seen27;
        bool seen28;
        for (uint256 i = 0; i < 64 && !(seen27 && seen28); i++) {
            bytes32 di = keccak256(abi.encode("glaux.verify.k4.parity.d", i));
            (uint8 v, bytes32 ri, bytes32 si) = _signLow(PK_A, _refE(H_ADDR, di));
            if ((v == 27 && seen27) || (v == 28 && seen28)) continue;
            assertTrue(_k4(hv, abi.encodePacked(signerA), ri, _vs(v, uint256(si)), di));
            if (v == 27) seen27 = true;
            else seen28 = true;
        }
        assertTrue(seen27 && seen28, "both parities exercised");
    }

    function testFuzz_K4_validEnvelope_accepted(uint256 pkRaw, bytes32 d) public view {
        uint256 pk = bound(pkRaw, 1, N - 1);
        (bytes32 r, bytes32 vs) = _sign2098(pk, _refE(H_ADDR, d));
        assertTrue(_k4(hv, abi.encodePacked(vm.addr(pk)), r, vs, d));
    }

    /// @dev Interface 2.4 kind 4: the signed message is the envelope e, not d. A valid signature of d is rejected.
    function test_K4_signatureOverRawDigest_rejected() public view {
        bytes32 d = keccak256("glaux.verify.k4.raw");
        (bytes32 r, bytes32 vs) = _sign2098(PK_A, d);
        assertTrue(hv.secp256k1(d, r, vs, signerA), "control: the raw signature is valid over d");
        assertFalse(_k4(hv, abi.encodePacked(signerA), r, vs, d));
    }

    /// @dev Interface 2.4 kind 3 row: kind 3 verifies d itself. A kind-4 envelope signature is rejected as kind 3,
    /// and the raw signature is accepted as kind 3 (control).
    function test_K4_envelopeSignaturePresentedAsKind3_rejected() public view {
        bytes32 d = keccak256("glaux.verify.k4.askind3");
        (bytes32 re, bytes32 vse) = _sign2098(PK_A, _refE(H_ADDR, d));
        assertTrue(_k4(hv, abi.encodePacked(signerA), re, vse, d), "control: envelope signature valid as kind 4");
        assertFalse(hv.verify(KIND_SECP256K1_RAW, abi.encodePacked(signerA), "", "", re, vse, d));
        (bytes32 rr, bytes32 vsr) = _sign2098(PK_A, d);
        assertTrue(hv.verify(KIND_SECP256K1_RAW, abi.encodePacked(signerA), "", "", rr, vsr, d));
    }

    /// @dev Kind 4 reaches 2.3: the high-s form of a valid envelope signature is rejected through verify.
    function test_V16_K4_highSFormThroughVerify_rejected() public view {
        bytes32 d = keccak256("glaux.verify.k4.highs");
        bytes32 e = _refE(H_ADDR, d);
        (uint8 v, bytes32 r, bytes32 s) = _signLow(PK_A, e);
        assertTrue(_k4(hv, abi.encodePacked(signerA), r, _vs(v, uint256(s)), d), "control");
        uint256 hs = N - uint256(s);
        assertEq(ecrecover(e, _flip(v), r, bytes32(hs)), signerA, "precondition: high-s form recovers");
        assertFalse(_k4(hv, abi.encodePacked(signerA), r, _vs(_flip(v), hs), d));
    }

    function test_V01_K4_wrongSigner_rejected() public view {
        bytes32 d = keccak256("glaux.verify.k4.wrongsigner");
        (bytes32 r, bytes32 vs) = _sign2098(PK_A, _refE(H_ADDR, d));
        assertFalse(_k4(hv, abi.encodePacked(signerB), r, vs, d));
    }

    /// @dev Interface 2.4 kind 4 key check: key.length == 20. Each key below starts with the right 20 bytes and the
    /// signature is valid, so address(bytes20(key)) == signer and only the length check decides (isolated).
    function test_K4_keyLengthAbove20_rejected() public view {
        bytes32 d = keccak256("glaux.verify.k4.keylen");
        (bytes32 r, bytes32 vs) = _sign2098(PK_A, _refE(H_ADDR, d));
        assertTrue(_k4(hv, abi.encodePacked(signerA), r, vs, d), "control");
        assertFalse(_k4(hv, abi.encodePacked(signerA, bytes1(0x00)), r, vs, d), "21 bytes");
        assertFalse(_k4(hv, abi.encodePacked(signerA, bytes12(0)), r, vs, d), "32 bytes");
        assertFalse(_k4(hv, abi.encodePacked(signerA, signerA), r, vs, d), "40 bytes");
    }

    /// @dev Interface 2.4 kind 4 key check, 19 bytes, isolated: the signer address ends with 0x00, so the 19-byte key
    /// read with zero padding is the signer itself and the signature is valid for it. Only the length check decides.
    /// (A read that does not zero-pad gives another address, and the case is still rejected.)
    function test_K4_keyLength19_trailingZeroSigner_rejected() public view {
        (uint256 pk, address a) = _keyWithZeroLastAddressByte();
        bytes32 d = keccak256("glaux.verify.k4.keylen19");
        (bytes32 r, bytes32 vs) = _sign2098(pk, _refE(H_ADDR, d));
        assertTrue(_k4(hv, abi.encodePacked(a), r, vs, d), "control: 20-byte key accepted");
        bytes memory k19 = abi.encodePacked(bytes19(bytes20(a)));
        assertEq(k19.length, 19);
        assertEq(address(bytes20(abi.encodePacked(k19, bytes1(0x00)))), a, "precondition: padded read is the signer");
        assertFalse(_k4(hv, k19, r, vs, d), "19 bytes");
    }

    /// @dev NOT isolated by the length check. signerA does not end with 0x00, so the 19-byte prefix of signerA reads
    /// back as another address and the ecrecover comparison of 2.3 step 4 also rejects it; the empty key reads as
    /// address(0), which the zero-key check and step 4 also reject. The isolated 19-byte case is the test above.
    function test_K4_keyLength19or0_rejected_notIsolated() public view {
        bytes32 d = keccak256("glaux.verify.k4.keylen");
        (bytes32 r, bytes32 vs) = _sign2098(PK_A, _refE(H_ADDR, d));
        assertTrue(_k4(hv, abi.encodePacked(signerA), r, vs, d), "control");
        assertTrue(uint160(signerA) & 0xff != 0, "precondition: signerA does not end with 0x00");
        assertFalse(_k4(hv, abi.encodePacked(bytes19(bytes20(signerA))), r, vs, d), "19 bytes");
        assertFalse(_k4(hv, "", r, vs, d), "0 bytes");
    }

    /// @dev Interface 2.4 kind 4 key check: address(bytes20(key)) != 0. EQUIVALENT guard: 2.3 step 4 returns
    /// q != address(0) && q == signer, which is false for signer == address(0) on every input, so removing this check
    /// does not change any verdict. For the first case ecrecover returns address(0) (r = 5 is not on the curve,
    /// s low); the second case is a valid signature of PK_A presented with the zero key.
    function test_V08_K4_zeroAddressKey_rejected() public view {
        bytes32 d = keccak256("glaux.verify.k4.zerokey");
        bytes32 e = _refE(H_ADDR, d);
        (uint8 v, bytes32 r, bytes32 s) = _signLow(PK_A, e);
        bytes memory zeroKey = abi.encodePacked(address(0));
        assertEq(zeroKey.length, 20);
        assertEq(ecrecover(e, v, bytes32(R_NOT_ON_CURVE), s), address(0), "precondition: x = 5 is not on the curve");
        assertFalse(_k4(hv, zeroKey, bytes32(R_NOT_ON_CURVE), _vs(v, uint256(s)), d));
        assertFalse(_k4(hv, zeroKey, r, _vs(v, uint256(s)), d));
    }

    /// @dev Interface 2.4 kind 4 extra check: authenticatorData and fields must be empty. Valid signature and key.
    function test_K4_nonEmptyAuthenticatorData_rejected() public view {
        bytes32 d = keccak256("glaux.verify.k4.extras");
        (bytes32 r, bytes32 vs) = _sign2098(PK_A, _refE(H_ADDR, d));
        assertTrue(_k4(hv, abi.encodePacked(signerA), r, vs, d), "control");
        assertFalse(hv.verify(KIND_SECP256K1_EIP712, abi.encodePacked(signerA), hex"00", "", r, vs, d));
        assertFalse(hv.verify(KIND_SECP256K1_EIP712, abi.encodePacked(signerA), new bytes(37), "", r, vs, d));
    }

    function test_K4_nonEmptyFields_rejected() public view {
        bytes32 d = keccak256("glaux.verify.k4.extras");
        (bytes32 r, bytes32 vs) = _sign2098(PK_A, _refE(H_ADDR, d));
        assertTrue(_k4(hv, abi.encodePacked(signerA), r, vs, d), "control");
        assertFalse(hv.verify(KIND_SECP256K1_EIP712, abi.encodePacked(signerA), "", hex"00", r, vs, d));
        assertFalse(hv.verify(KIND_SECP256K1_EIP712, abi.encodePacked(signerA), "", "}", r, vs, d));
    }

    // ================================================================== V-10 domains

    /// @dev V-10: a domain with another verifyingContract (the second harness, and an arbitrary address).
    function test_V10_otherVerifyingContract_rejected() public view {
        bytes32 d = keccak256("glaux.verify.v10");
        (bytes32 r, bytes32 vs) = _sign2098(PK_A, _envelope(_domain("Glaux", "1", H2_ADDR), d));
        assertFalse(_k4(hv, abi.encodePacked(signerA), r, vs, d));
        assertTrue(_k4(hv2, abi.encodePacked(signerA), r, vs, d), "control: valid on its own account");
        (r, vs) = _sign2098(PK_A, _envelope(_domain("Glaux", "1", address(uint160(0xBEEF))), d));
        assertFalse(_k4(hv, abi.encodePacked(signerA), r, vs, d));
    }

    function test_V10_otherName_rejected() public view {
        bytes32 d = keccak256("glaux.verify.v10");
        (bytes32 r, bytes32 vs) = _sign2098(PK_A, _envelope(_domain("glaux", "1", H_ADDR), d));
        assertFalse(_k4(hv, abi.encodePacked(signerA), r, vs, d));
        (r, vs) = _sign2098(PK_A, _envelope(_domain("Glaux2", "1", H_ADDR), d));
        assertFalse(_k4(hv, abi.encodePacked(signerA), r, vs, d));
        (r, vs) = _sign2098(PK_A, _envelope(_domain("", "1", H_ADDR), d));
        assertFalse(_k4(hv, abi.encodePacked(signerA), r, vs, d));
    }

    function test_V10_otherVersion_rejected() public view {
        bytes32 d = keccak256("glaux.verify.v10");
        (bytes32 r, bytes32 vs) = _sign2098(PK_A, _envelope(_domain("Glaux", "2", H_ADDR), d));
        assertFalse(_k4(hv, abi.encodePacked(signerA), r, vs, d));
        (r, vs) = _sign2098(PK_A, _envelope(_domain("Glaux", "", H_ADDR), d));
        assertFalse(_k4(hv, abi.encodePacked(signerA), r, vs, d));
    }

    /// @dev V-10 and spec 5.2 kind 4: the domain has no chainId. A domain with the chainId field added (current chain,
    /// same name, version and verifyingContract) is rejected.
    function test_V10_chainIdFieldAdded_rejected() public view {
        bytes32 d = keccak256("glaux.verify.v10");
        (bytes32 r, bytes32 vs) = _sign2098(PK_A, _envelope(_domainWithChain("Glaux", "1", block.chainid, H_ADDR), d));
        assertFalse(_k4(hv, abi.encodePacked(signerA), r, vs, d));
        (r, vs) = _sign2098(PK_A, _envelope(_domainWithChain("Glaux", "1", 0, H_ADDR), d));
        assertFalse(_k4(hv, abi.encodePacked(signerA), r, vs, d));
    }

    /// @dev V-10 control: the same d signed over the correct domain is accepted.
    function test_V10_correctDomain_accepted() public view {
        bytes32 d = keccak256("glaux.verify.v10");
        (bytes32 r, bytes32 vs) = _sign2098(PK_A, _envelope(_domain("Glaux", "1", H_ADDR), d));
        assertTrue(_k4(hv, abi.encodePacked(signerA), r, vs, d));
    }

    // ================================================================== 3: context test (EIP-1167 clone)

    /// @dev Under DELEGATECALL the library runs with address(this) == clone.
    function test_V10_clone_eip712TypedDigestBoundToClone() public {
        address c = _clone(H_ADDR);
        bytes32 d = keccak256("glaux.verify.clone");
        assertEq(IVerifyHarness(c).eip712TypedDigest(d), _refE(c, d));
        assertEq(hv.eip712TypedDigest(d), _refE(H_ADDR, d));
        assertTrue(IVerifyHarness(c).eip712TypedDigest(d) != hv.eip712TypedDigest(d));
    }

    function test_V10_clone_domainOfCloneAcceptedThroughClone() public {
        address c = _clone(H_ADDR);
        bytes32 d = keccak256("glaux.verify.clone");
        (bytes32 r, bytes32 vs) = _sign2098(PK_A, _refE(c, d));
        assertTrue(_k4(IVerifyHarness(c), abi.encodePacked(signerA), r, vs, d));
    }

    function test_V10_clone_domainOfCloneRejectedThroughImplementation() public {
        address c = _clone(H_ADDR);
        bytes32 d = keccak256("glaux.verify.clone");
        (bytes32 r, bytes32 vs) = _sign2098(PK_A, _refE(c, d));
        assertTrue(_k4(IVerifyHarness(c), abi.encodePacked(signerA), r, vs, d), "control");
        assertFalse(_k4(hv, abi.encodePacked(signerA), r, vs, d));
    }

    function test_V10_clone_domainOfImplementationRejectedThroughClone() public {
        address c = _clone(H_ADDR);
        bytes32 d = keccak256("glaux.verify.clone");
        (bytes32 r, bytes32 vs) = _sign2098(PK_A, _refE(H_ADDR, d));
        assertTrue(_k4(hv, abi.encodePacked(signerA), r, vs, d), "control");
        assertFalse(_k4(IVerifyHarness(c), abi.encodePacked(signerA), r, vs, d));
    }

    /// @dev Two clones of the same implementation have distinct domains: a signature for one is rejected by the other.
    function test_V10_clone_otherCloneOfSameImplementation_rejected() public {
        address c1 = _clone(H_ADDR);
        address c2 = _clone(H_ADDR);
        assertTrue(c1 != c2);
        bytes32 d = keccak256("glaux.verify.clone");
        (bytes32 r, bytes32 vs) = _sign2098(PK_A, _refE(c1, d));
        assertTrue(_k4(IVerifyHarness(c1), abi.encodePacked(signerA), r, vs, d), "control");
        assertFalse(_k4(IVerifyHarness(c2), abi.encodePacked(signerA), r, vs, d));
    }
}

/// @notice Interface 2.3 step 0 (zero-digest guard): `secp256k1`, and `verify` kind 3 through it, reject a digest
/// congruent to zero modulo N (h = 0 or h = N), because for such a digest a valid signature can be computed from the
/// public key alone.
/// @dev Forged vectors, computed offline in Python from a public key alone. The key Q = (DZ_QX, DZ_QY) is the first
/// x = sha256("glaux.verify.dzero.k1.key" || uint32 ctr) mod p that lies on the curve (ctr = 4), with y even: nobody
/// knows its discrete logarithm; DZ_SIGNER is its address. For each digest a nonce k = sha256(tag || uint32 0) mod N,
/// with the tags "glaux.verify.dzero.k1.k.h0" and "glaux.verify.dzero.k1.k.hn", then R = k * Q, r = R.x (R.x < N),
/// s = r * k^-1 mod N, and the low-s form: when s > floor(N/2), s = N - s and the parity flips; v = 27 + parity of
/// the y of the point that the signature recovers. With h = 0 (mod N) recovery gives r^-1 * (s * R - h * G) =
/// r^-1 * s * R = Q. Each vector was accepted by a textbook ECDSA verification, by OpenSSL (prehashed 32-byte digest)
/// and by public-key recovery (eth_keys) giving DZ_SIGNER; the other parity recovers another address and the same
/// (r, s) over h = 1 was rejected. Every test first proves the forgery on the EVM itself (ecrecover(h, v, r, s) returns
/// the signer), then requires false from `secp256k1` and from `verify` kind 3.
/// Guard site: interface 2.3 step 0 (and 2.4 kind 3, which reaches it). Expected red cause before the guard exists:
/// the forged vectors verify.
contract GlauxVerifySecp256k1ZeroDigestTest is GlauxVerifySecp256k1Base {
    bytes32 internal constant DZ_QX = 0x8c14a863d55722fc99523d0ae880dcc1eeaae48839cdf7c88650bcb9fdb70261;
    bytes32 internal constant DZ_QY = 0xb944a748953e1305e207db1ec191218afaff81399ba890b21565c8803314b272;
    address internal constant DZ_SIGNER = 0x89F79B8611B44669D41B351f6edF0FE58bb0a3B6;

    // Forgery over h = 0: parity 1 (v = 28), so vs has bit 255 set.
    bytes32 internal constant DZ0_R = 0xc44113ca662396214c89cb231f5ede222fa4b42a9166ee0954b95116d023f92f;
    bytes32 internal constant DZ0_S = 0x6a4ccd2856ab2a301a2b07ccca3bfb9f8a62eb7a8a9687452f662a4e059d9554;
    uint8 internal constant DZ0_V = 28;

    // Forgery over h = N: parity 0 (v = 27).
    bytes32 internal constant DZN_R = 0xc8bce7da9c7bbc97bb5550269cb874fe39339f8043c8cda182586046a68ebfa0;
    bytes32 internal constant DZN_S = 0x44e3fc8e12a0dbc958bcc1023cf36364144938b249771bfa9dd9c93ad47985d2;
    uint8 internal constant DZN_V = 27;

    /// @dev Precondition on the EVM, then false from `secp256k1` and from `verify` kind 3.
    function _assertForgeryRejected(bytes32 h, uint8 v, bytes32 r, bytes32 s, address signer, string memory label)
        internal
        view
    {
        assertEq(uint256(h) % N, 0, string.concat(label, ": precondition: digest not congruent to zero"));
        assertLe(uint256(s), HALF, string.concat(label, ": precondition: s is not low"));
        assertEq(ecrecover(h, v, r, s), signer, string.concat(label, ": precondition: ecrecover rejects the forgery"));
        bytes32 vs = _vs(v, uint256(s));
        assertFalse(hv.secp256k1(h, r, vs, signer), string.concat(label, ": secp256k1 accepted a forgery"));
        assertFalse(
            hv.verify(KIND_SECP256K1_RAW, abi.encodePacked(signer), "", "", r, vs, h),
            string.concat(label, ": verify kind 3 accepted a forgery")
        );
    }

    function test_ref_zeroDigestForgery_signerIsAddressOfKey() public pure {
        assertEq(address(uint160(uint256(keccak256(abi.encodePacked(DZ_QX, DZ_QY))))), DZ_SIGNER, "signer of key");
        assertEq(uint256(DZ_QY) & 1, 0, "forgery key y is not even");
        assertTrue(uint256(DZ0_R) != 0 && uint256(DZ0_R) < N, "h = 0 forgery: r out of range");
        assertTrue(uint256(DZN_R) != 0 && uint256(DZN_R) < N, "h = N forgery: r out of range");
        assertTrue(uint256(DZ0_S) != 0 && uint256(DZ0_S) <= HALF, "h = 0 forgery: s not low");
        assertTrue(uint256(DZN_S) != 0 && uint256(DZN_S) <= HALF, "h = N forgery: s not low");
    }

    function test_V16_k1_forgedDigestZero_rejected() public view {
        _assertForgeryRejected(bytes32(0), DZ0_V, DZ0_R, DZ0_S, DZ_SIGNER, "V16 forged h = 0");
    }

    function test_V16_k1_forgedDigestN_rejected() public view {
        _assertForgeryRejected(bytes32(N), DZN_V, DZN_R, DZN_S, DZ_SIGNER, "V16 forged h = N");
    }

    /// @notice The forgeries are bound to their parity: with the other parity ecrecover returns another address, so
    /// the vectors are not accepted by accident of the recovery.
    function test_ref_zeroDigestForgery_otherParityRecoversAnotherAddress() public pure {
        assertTrue(ecrecover(bytes32(0), _flip(DZ0_V), DZ0_R, DZ0_S) != DZ_SIGNER, "h = 0: other parity");
        assertTrue(ecrecover(bytes32(N), _flip(DZN_V), DZN_R, DZN_S) != DZ_SIGNER, "h = N: other parity");
    }

    struct K1Sample {
        bytes32 h;
        bytes32 r;
        bytes32 s;
        bytes32 x;
        bytes32 y;
        uint8 v;
    }

    // Offline generator SHA-256: a2461f6e21da459e6d2c673ef55cd9c31f92b0ff5c7ab1e21b80d0a338c0305a
    // Scalar labels A through D mean 1 + SHA256(ASCII("glaux.guard." + label)) mod (n - 1), big-endian.
    // k denotes the original signing nonce before selecting the low or high form of s.
    function _guardSamples() private pure returns (K1Sample[18] memory) {
        return [
            // d=1 k=1 h=0 s=low
            K1Sample(
                0x0000000000000000000000000000000000000000000000000000000000000000,
                0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,
                0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,
                0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,
                0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8,
                27
            ),
            // d=1 k=1 h=n s=low
            K1Sample(
                0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141,
                0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,
                0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,
                0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,
                0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8,
                27
            ),
            // d=2 k=n-1 h=0 s=low
            K1Sample(
                0x0000000000000000000000000000000000000000000000000000000000000000,
                0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,
                0x0c8333020c4688a754bf3ad462f1e9f0b576e33053ac4e890bed5bd6a2461211,
                0xc6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5,
                0x1ae168fea63dc339a3c58419466ceaeef7f632653266d0e1236431a950cfe52a,
                28
            ),
            // d=2 k=n-1 h=n s=low
            K1Sample(
                0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141,
                0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,
                0x0c8333020c4688a754bf3ad462f1e9f0b576e33053ac4e890bed5bd6a2461211,
                0xc6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5,
                0x1ae168fea63dc339a3c58419466ceaeef7f632653266d0e1236431a950cfe52a,
                28
            ),
            // d=n-1 k=C h=0 s=low
            K1Sample(
                0x0000000000000000000000000000000000000000000000000000000000000000,
                0x0080cc8f71a11352ce5c0b0ea8612f6d6465d856cc12b6caf7bd68081ce45322,
                0x13053d355aa601b2d268746f5f0bac89a9250c3c50bab7cb1f2d148a5f45e217,
                0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,
                0xb7c52588d95c3b9aa25b0403f1eef75702e84bb7597aabe663b82f6f04ef2777,
                28
            ),
            // d=n-1 k=C h=n s=low
            K1Sample(
                0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141,
                0x0080cc8f71a11352ce5c0b0ea8612f6d6465d856cc12b6caf7bd68081ce45322,
                0x13053d355aa601b2d268746f5f0bac89a9250c3c50bab7cb1f2d148a5f45e217,
                0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,
                0xb7c52588d95c3b9aa25b0403f1eef75702e84bb7597aabe663b82f6f04ef2777,
                28
            ),
            // d=2^255 k=D h=0 s=low
            K1Sample(
                0x0000000000000000000000000000000000000000000000000000000000000000,
                0x614b37086006a12ba9858908e3e4608707b683e3370886cfe7d671ebc81bd5c3,
                0x4b661fa7cab83144510ecb1856312cff7533a540b727feb6dd531681c270ba22,
                0xb23790a42be63e1b251ad6c94fdef07271ec0aada31db6c3e8bd32043f8be384,
                0xfc6b694919d55edbe8d50f88aa81f94517f004f4149ecb58d10a473deb19880e,
                27
            ),
            // d=2^255 k=D h=n s=low
            K1Sample(
                0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141,
                0x614b37086006a12ba9858908e3e4608707b683e3370886cfe7d671ebc81bd5c3,
                0x4b661fa7cab83144510ecb1856312cff7533a540b727feb6dd531681c270ba22,
                0xb23790a42be63e1b251ad6c94fdef07271ec0aada31db6c3e8bd32043f8be384,
                0xfc6b694919d55edbe8d50f88aa81f94517f004f4149ecb58d10a473deb19880e,
                27
            ),
            // d=A k=2^255 h=0 s=low
            K1Sample(
                0x0000000000000000000000000000000000000000000000000000000000000000,
                0xb23790a42be63e1b251ad6c94fdef07271ec0aada31db6c3e8bd32043f8be384,
                0x04604018a1b3f0d3725aa348b20f03ccfd0a1b587480bcb2509c24e4eb11a6bd,
                0xf1e881952430afef9afe851029d3085d5444b2198aa889bcb8e0692899ff8622,
                0x6e78b0c9bafbf52aacf57ca3839fa502933b668596e74e00e93c4029552048b8,
                27
            ),
            // d=A k=2^255 h=n s=low
            K1Sample(
                0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141,
                0xb23790a42be63e1b251ad6c94fdef07271ec0aada31db6c3e8bd32043f8be384,
                0x04604018a1b3f0d3725aa348b20f03ccfd0a1b587480bcb2509c24e4eb11a6bd,
                0xf1e881952430afef9afe851029d3085d5444b2198aa889bcb8e0692899ff8622,
                0x6e78b0c9bafbf52aacf57ca3839fa502933b668596e74e00e93c4029552048b8,
                27
            ),
            // d=B k=C h=0 s=low
            K1Sample(
                0x0000000000000000000000000000000000000000000000000000000000000000,
                0x0080cc8f71a11352ce5c0b0ea8612f6d6465d856cc12b6caf7bd68081ce45322,
                0x15054ca3779713048aefcc02c54a009f5e455f3308d97a995080d5f30601544d,
                0x25a8559f22bb499171ccdbc302f84ee4f87d2a42275343db7644528868223302,
                0x205f7fa81fe40f56b24acb2a0db64ac9bdf762ceafdadc787d7794e5a05b0e6b,
                28
            ),
            // d=B k=C h=n s=low
            K1Sample(
                0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141,
                0x0080cc8f71a11352ce5c0b0ea8612f6d6465d856cc12b6caf7bd68081ce45322,
                0x15054ca3779713048aefcc02c54a009f5e455f3308d97a995080d5f30601544d,
                0x25a8559f22bb499171ccdbc302f84ee4f87d2a42275343db7644528868223302,
                0x205f7fa81fe40f56b24acb2a0db64ac9bdf762ceafdadc787d7794e5a05b0e6b,
                28
            ),
            // d=A k=D h=0 s=low
            K1Sample(
                0x0000000000000000000000000000000000000000000000000000000000000000,
                0x614b37086006a12ba9858908e3e4608707b683e3370886cfe7d671ebc81bd5c3,
                0x74880d14dd64261dbbfe5268c5ad8b148aa9e90079e063cc61f8dad99272a7a0,
                0xf1e881952430afef9afe851029d3085d5444b2198aa889bcb8e0692899ff8622,
                0x6e78b0c9bafbf52aacf57ca3839fa502933b668596e74e00e93c4029552048b8,
                28
            ),
            // d=A k=D h=n s=low
            K1Sample(
                0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141,
                0x614b37086006a12ba9858908e3e4608707b683e3370886cfe7d671ebc81bd5c3,
                0x74880d14dd64261dbbfe5268c5ad8b148aa9e90079e063cc61f8dad99272a7a0,
                0xf1e881952430afef9afe851029d3085d5444b2198aa889bcb8e0692899ff8622,
                0x6e78b0c9bafbf52aacf57ca3839fa502933b668596e74e00e93c4029552048b8,
                28
            ),
            // d=B k=1 h=0 s=low
            K1Sample(
                0x0000000000000000000000000000000000000000000000000000000000000000,
                0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,
                0x42bfadbf87d6fa67523de13551ef0b9da891bfd0dff08aad36d8c2bc6a8ee1b2,
                0x25a8559f22bb499171ccdbc302f84ee4f87d2a42275343db7644528868223302,
                0x205f7fa81fe40f56b24acb2a0db64ac9bdf762ceafdadc787d7794e5a05b0e6b,
                28
            ),
            // d=B k=1 h=n s=low
            K1Sample(
                0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141,
                0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,
                0x42bfadbf87d6fa67523de13551ef0b9da891bfd0dff08aad36d8c2bc6a8ee1b2,
                0x25a8559f22bb499171ccdbc302f84ee4f87d2a42275343db7644528868223302,
                0x205f7fa81fe40f56b24acb2a0db64ac9bdf762ceafdadc787d7794e5a05b0e6b,
                28
            ),
            // d=A k=D h=1 s=low
            K1Sample(
                0x0000000000000000000000000000000000000000000000000000000000000001,
                0x614b37086006a12ba9858908e3e4608707b683e3370886cfe7d671ebc81bd5c3,
                0x098d8f359b10bb0460ff102eee6dacaa7a9adb2e7c10072a9887271b6a49578c,
                0xf1e881952430afef9afe851029d3085d5444b2198aa889bcb8e0692899ff8622,
                0x6e78b0c9bafbf52aacf57ca3839fa502933b668596e74e00e93c4029552048b8,
                28
            ),
            // d=A k=D h=n+1 s=low
            K1Sample(
                0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364142,
                0x614b37086006a12ba9858908e3e4608707b683e3370886cfe7d671ebc81bd5c3,
                0x098d8f359b10bb0460ff102eee6dacaa7a9adb2e7c10072a9887271b6a49578c,
                0xf1e881952430afef9afe851029d3085d5444b2198aa889bcb8e0692899ff8622,
                0x6e78b0c9bafbf52aacf57ca3839fa502933b668596e74e00e93c4029552048b8,
                28
            )
        ];
    }

    /// @notice Rows 0-15 are ordinary signatures over a digest congruent to zero: the backend accepts each one
    /// and the guard rejects it. Rows 16-17 keep the key and nonce of the A/D pair over h = 1 and h = n + 1 and are
    /// accepted: the verdict follows the digest alone.
    /// @dev The array type fixes the row count. The oracle test test_zero_residue_samples.py compares every row
    /// with the JSON fixture and checks the count and the matrix of keys, nonces and digests.
    function test_V16_k1_zeroResidueSamples() public view {
        K1Sample[18] memory rows = _guardSamples();
        for (uint256 i; i < rows.length; ++i) {
            K1Sample memory c = rows[i];
            string memory label = string.concat("secp256k1 sample ", vm.toString(i));
            address signer = address(uint160(uint256(keccak256(abi.encodePacked(c.x, c.y)))));
            assertTrue(signer != address(0), label);
            if (i < 16) {
                _assertForgeryRejected(c.h, c.v, c.r, c.s, signer, label);
            } else {
                // Same key and nonce as the A/D zero-residue pair, at each adjacent digest.
                assertEq(uint256(c.h), i == 16 ? 1 : N + 1, label);
                assertEq(ecrecover(c.h, c.v, c.r, c.s), signer, label);
                bytes32 vs = _vs(c.v, uint256(c.s));
                assertTrue(hv.secp256k1(c.h, c.r, vs, signer), label);
                assertTrue(hv.verify(KIND_SECP256K1_RAW, abi.encodePacked(signer), "", "", c.r, vs, c.h), label);
            }
        }
    }
}
