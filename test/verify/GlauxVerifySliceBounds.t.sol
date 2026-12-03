// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {GlauxRef} from "../lib/GlauxEncoder.sol";
import {IVerifyProbeHarness as Probe} from "../harness/IVerifyProbeHarness.sol";

/// @dev Blind tests of interface 2.0. No production imports or imports from other verifier tests.
/// Ordinary runs prove verdict independence and same-frame memory observations. Discarded illegal
/// reads require the qualification overlay: independent entry bounds, an observer before EACH logical
/// read, and a complete Solidity/Yul AST inventory. Its reserved error must propagate and fail these
/// unchanged tests. A green ordinary run alone is not read-safety qualification.
abstract contract VerifySliceFixture is Test {
    Probe internal probe;
    address internal soft;
    bool internal nativePresent;
    uint256 internal constant PK = 0xA11CE;
    uint256 internal constant KPK = 0xC0FFEE;
    uint256 internal constant KN = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
    bytes32 internal constant D = keccak256("slice-bound diagnostic digest");

    function setUp() public {
        assertLe(address(this).code.length, 24_576, "test runtime exceeds limit");
        soft = deployCode("P256Verifier.sol:P256Verifier");
        probe = Probe(deployCode("VerifyProbeHarness.sol:VerifyProbeHarness", abi.encode(soft)));
        assertLe(address(probe).code.length, 24_576, "probe runtime exceeds limit");
        bytes memory pv = abi.encode(
            bytes32(0x547c05d9093cf1004d4426a5d03202cf500c22777a87f05c18ac247e38fc572e),
            bytes32(0x56464d0bb7014173461871178e264acd5e981572bc495d8978bb5b16ca4895bb),
            bytes32(0x1018fa59ce5f3bdd39e7df090dd93309be390b068a7cd3123a492cccd3524e5d),
            bytes32(0xc9b91be23306ebbd29f0f1718a1db88a151200eb10c6aad04aa24f8006704de6),
            bytes32(0x0accddfa8e09bddc03677b1f83a1d4aced4155d44ca7c1fd5226b8d312b7de6f)
        );
        (bool ok, bytes memory ret) = address(0x100).staticcall(pv);
        nativePresent = ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
        if (!nativePresent) {
            assertTrue(ok, "absent precompile call failed");
            assertEq(ret.length, 0, "unexpected precompile response");
            assertEq(address(0x100).code.length, 0, "Prague slot must start empty");
        }
    }

    function _curve() internal pure returns (Probe.Curve memory c) {
        c.d = D;
        (uint256 x, uint256 y) = vm.publicKeyP256(PK);
        c.x = bytes32(x);
        c.y = bytes32(y);
        (c.r, c.s) = vm.signP256(PK, c.d);
    }

    function _k1(bytes32 digest) internal pure returns (Probe.K1 memory c) {
        c.d = digest;
        c.signer = vm.addr(KPK);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(KPK, digest);
        uint256 parity = v - 27;
        uint256 lowS = uint256(s);
        if (lowS > KN / 2) {
            lowS = KN - lowS;
            parity ^= 1;
        }
        c.r = r;
        c.vs = bytes32(lowS | (parity << 255));
    }

    function _envelope() internal view returns (bytes32) {
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,address verifyingContract)"),
                keccak256("Glaux"),
                keccak256("1"),
                address(probe)
            )
        );
        return keccak256(
            abi.encodePacked(hex"1901", domain, keccak256(abi.encode(keccak256("GlauxAuthorize(bytes32 digest)"), D)))
        );
    }

    function _pattern(uint256 n, uint8 mask) internal pure returns (bytes memory b) {
        b = new bytes(n);
        for (uint256 i; i < n; ++i) {
            b[i] = bytes1(uint8(i) ^ mask);
        }
    }

    function _ad(uint256 n) internal pure returns (bytes memory b) {
        b = _pattern(n, 0x76);
        if (n > 32) b[32] = 0x05;
    }

    /// @dev The ranges need not be word aligned. Each has hostile bytes on both sides, even empty ones.
    function _pack(bytes memory key, bytes memory ad, bytes memory fields, uint256 shift)
        internal
        pure
        returns (Probe.Slices memory b)
    {
        b.key = Probe.Range(33 + shift, key.length);
        b.authenticatorData = Probe.Range(b.key.start + key.length + 35, ad.length);
        b.fields = Probe.Range(b.authenticatorData.start + ad.length + 37, fields.length);
        // Concatenation is associative: two nested groups produce the same bytes as one seven-operand
        // concat, whose packed-encoding helper keeps seven operands live and exceeds the legacy stack.
        b.buffer = bytes.concat(
            bytes.concat(_pattern(33 + shift, 0xa7), key, _pattern(35, 0xb9), ad),
            bytes.concat(_pattern(37, 0xcd), fields, _pattern(39, 0xef))
        );
    }

    function _inside(uint256 i, Probe.Range memory r) internal pure returns (bool) {
        return i >= r.start && i - r.start < r.length;
    }

    /// @dev Move the complete backing buffer without changing any declared slice or signature.
    function _shift(Probe.Slices memory b) internal pure {
        b.buffer = bytes.concat(hex"de", b.buffer);
        ++b.key.start;
        ++b.authenticatorData.start;
        ++b.fields.start;
    }

    /// @dev Mutate one outside region at a time. Never change any byte of a declared slice.
    function _poison(Probe.Slices memory b, uint256 region) internal pure {
        for (uint256 i; i < b.buffer.length; ++i) {
            if (_inside(i, b.key) || _inside(i, b.authenticatorData) || _inside(i, b.fields)) continue;
            uint256 at = i < b.key.start ? 0 : i < b.authenticatorData.start ? 1 : i < b.fields.start ? 2 : 3;
            if (at == region) b.buffer[i] ^= 0xff;
        }
    }

    function _canaryAdjacent(Probe.Report memory q) internal pure returns (bool) {
        return q.canaryEnd == q.beforePtr;
    }

    function _check(Probe.Report memory q, bool expected) internal pure {
        assertEq(q.verdict, expected, "wrong verdict or dependence on outside bytes");
        assertGe(q.beforePtr, 0x80, "invalid pre-call pointer");
        assertTrue(_canaryAdjacent(q), "canary data does not end at pre-call pointer");
        assertGe(q.afterPtr, q.beforePtr, "library lowered free memory pointer");
        // Solidity permits unaligned free memory pointers. Do not add an alignment assertion.
        assertEq(q.zeroSlot, bytes32(0), "library corrupted zero slot");
        assertEq(q.allocationPtr, q.afterPtr, "fresh allocation did not use observed pointer");
        assertLe(q.allocationPtr, type(uint256).max - 128, "allocation range overflow");
        assertGe(q.afterAllocationPtr, q.allocationPtr + 128, "fresh allocation not reserved");
        bytes32 canary = keccak256(_pattern(64, 0x5a));
        assertEq(q.canaryBefore, canary, "bad initial canary");
        assertEq(q.canaryAfter, canary, "live allocation overwritten");
        assertEq(q.allocationHash, keccak256(_pattern(65, 0xa5)), "fresh allocation unusable");
    }

    function _webMaterial(uint256 adLen, uint256 fieldsLen)
        internal
        pure
        returns (Probe.Curve memory c, Probe.Slices memory b)
    {
        c = _curve();
        bytes memory ad = _ad(adLen);
        bytes memory fields = _pattern(fieldsLen, 0x93);
        (c.r, c.s) = vm.signP256(PK, GlauxRef.webauthnMessage(D, ad, fields));
        b = _pack(abi.encodePacked(c.x, c.y), ad, fields, 0);
    }

    function _web(Probe.Curve memory c, Probe.Slices memory b, bool dispatch, bool expected) internal view {
        if (dispatch) _check(probe.verify(2, b, c.r, c.s, c.d), expected);
        else _check(probe.webauthn(c, b), expected);
    }

    function _dispatchMaterial(uint8 kind) internal view returns (Probe.Curve memory c, Probe.Slices memory b) {
        if (kind == 2) return _webMaterial(37, 47);
        c = _curve();
        if (kind == 1) {
            b = _pack(abi.encodePacked(c.x, c.y), "", "", 0);
        } else {
            Probe.K1 memory k = _k1(kind == 4 ? _envelope() : D);
            c.r = k.r;
            c.s = k.vs;
            b = _pack(abi.encodePacked(k.signer), "", "", 0);
        }
    }
}

contract GlauxVerifyScalarMemoryTest is VerifySliceFixture {
    /// @dev Unit test of the shared predicate only; the harness-side measurement is not exercised here.
    function test_S20_canaryAdjacency_rejectsInterveningAllocation() public pure {
        Probe.Report memory q;
        q.canaryEnd = 0x180;
        q.beforePtr = q.canaryEnd;
        assertTrue(_canaryAdjacent(q), "adjacent canary rejected");
        // Model a 32-byte allocation after the canary: its end stays fixed while the pointer advances.
        q.beforePtr += 32;
        assertFalse(_canaryAdjacent(q), "intervening allocation escaped adjacency check");
        // Pointer inside the canary data: part of the canary would lie in unreserved memory.
        q.beforePtr = q.canaryEnd - 1;
        assertFalse(_canaryAdjacent(q), "canary overlapping free memory escaped adjacency check");
    }

    function test_S20_p256_sameFrame_successAndReject_hostileCalldata() public view {
        Probe.Curve memory c = _curve();
        for (uint256 i; i < 3; ++i) {
            bytes memory hostile = _pattern(65 + i * 31, uint8(i));
            _check(probe.p256(c, hostile), true);
            bytes32 saved = c.r;
            c.r = 0;
            _check(probe.p256(c, hostile), false);
            c.r = saved;
        }
    }

    function test_S20_p256_sameFrame_presentBackend_successAndReject() public {
        // On Osaka never etch the native precompile; Prague executes the software runtime at 0x100.
        if (!nativePresent) vm.etch(address(0x100), soft.code);
        Probe.Curve memory c = _curve();
        _check(probe.p256(c, _pattern(97, 0xff)), true);
        c.r = 0;
        _check(probe.p256(c, _pattern(97, 0)), false);
    }

    function test_S20_secp256k1_sameFrame_successAndReject_hostileCalldata() public view {
        Probe.K1 memory c = _k1(D);
        for (uint256 i; i < 3; ++i) {
            bytes memory hostile = _pattern(65 + i * 31, uint8(i));
            _check(probe.secp256k1(c, hostile), true);
            bytes32 saved = c.r;
            c.r = 0;
            _check(probe.secp256k1(c, hostile), false);
            c.r = saved;
        }
    }
}

contract GlauxVerifyDispatchSliceTest is VerifySliceFixture {
    function test_S20_verify_allKinds_everyOffsetAlignment() public view {
        for (uint8 kind = 1; kind <= 4; ++kind) {
            (Probe.Curve memory c, Probe.Slices memory b) = _dispatchMaterial(kind);
            for (uint256 offset; offset < 32; ++offset) {
                _check(probe.verify(kind, b, c.r, c.s, c.d), true);
                _shift(b);
            }
        }
    }

    function test_S20_verify_allKinds_independentSurroundingsAndMemory() public view {
        for (uint8 kind = 1; kind <= 4; ++kind) {
            (Probe.Curve memory c, Probe.Slices memory b) = _dispatchMaterial(kind);
            for (uint256 region; region < 4; ++region) {
                _check(probe.verify(kind, b, c.r, c.s, c.d), true);
                _poison(b, region);
                _check(probe.verify(kind, b, c.r, c.s, c.d), true);
                _check(probe.verify(kind, b, bytes32(0), c.s, c.d), false);
                _poison(b, region);
            }
        }
    }

    /// @dev Targets each exact key-length guard in 2.4. Full valid key remains beyond each limit.
    function test_S20_verify_allKinds_everyShortKey_falseBeforeRead() public view {
        for (uint8 kind = 1; kind <= 4; ++kind) {
            (Probe.Curve memory c, Probe.Slices memory b) = _dispatchMaterial(kind);
            uint256 full = b.key.length;
            _check(probe.verify(kind, b, c.r, c.s, c.d), true);
            for (uint256 n; n < full; ++n) {
                b.key.length = n;
                _check(probe.verify(kind, b, c.r, c.s, c.d), false);
            }
        }
    }

    function test_S20_verify_rawKinds_independentEmptyExtras_falseWhenExtended() public view {
        for (uint8 kind = 1; kind <= 4; ++kind) {
            if (kind == 2) continue;
            (Probe.Curve memory c, Probe.Slices memory b) = _dispatchMaterial(kind);
            _check(probe.verify(kind, b, c.r, c.s, c.d), true);
            b.authenticatorData.length = 1;
            _check(probe.verify(kind, b, c.r, c.s, c.d), false);
            b.authenticatorData.length = 0;
            b.fields.length = 1;
            _check(probe.verify(kind, b, c.r, c.s, c.d), false);
            b.fields.length = 0;
            _check(probe.verify(kind, b, c.r, c.s, c.d), true);
        }
    }

    function test_S20_verify_allKinds_overlongKey_falseBeforeRead() public view {
        for (uint8 kind = 1; kind <= 4; ++kind) {
            (Probe.Curve memory c, Probe.Slices memory b) = _dispatchMaterial(kind);
            _check(probe.verify(kind, b, c.r, c.s, c.d), true);
            ++b.key.length;
            _check(probe.verify(kind, b, c.r, c.s, c.d), false);
        }
    }

    function test_S20_verify_unknownKinds_emptySlices_noReadAndMemory() public view {
        Probe.Slices memory b = _pack("", "", "", 0);
        for (uint256 kind; kind < 256; ++kind) {
            if (kind >= 1 && kind <= 4) continue;
            _check(probe.verify(uint8(kind), b, bytes32(0), bytes32(0), D), false);
        }
    }
}

abstract contract VerifyWebSliceFixture is VerifySliceFixture {
    function _alignments(bool dispatch) internal view {
        (Probe.Curve memory c, Probe.Slices memory b) = _webMaterial(37, 47);
        for (uint256 offset; offset < 32; ++offset) {
            _web(c, b, dispatch, true);
            _shift(b);
        }
    }

    function _surroundings(bool dispatch) internal view {
        // Includes both size boundaries, empty opaque fields, and several non-word-aligned tails.
        uint256[6] memory sizes = [uint256(0), 1, 31, 32, 33, 1966];
        for (uint256 j; j < sizes.length; ++j) {
            (Probe.Curve memory c, Probe.Slices memory b) = _webMaterial(j == 5 ? 255 : 37, sizes[j]);
            for (uint256 region; region < 4; ++region) {
                _web(c, b, dispatch, true);
                _poison(b, region);
                _web(c, b, dispatch, true);
                bytes32 saved = c.r;
                c.r = 0;
                _web(c, b, dispatch, false);
                c.r = saved;
                _poison(b, region);
            }
        }
    }

    /// @dev 2.2 step 1 below 37; above that, exact hashing of the independently bounded AD slice.
    function _authPrefixes(bool dispatch) internal view {
        (Probe.Curve memory c, Probe.Slices memory b) = _webMaterial(255, 47);
        _web(c, b, dispatch, true);
        for (uint256 n; n < 255; ++n) {
            b.authenticatorData.length = n;
            _web(c, b, dispatch, false);
        }
    }

    /// @dev A prefix of fields is not intrinsically malformed. With the ORIGINAL signature it must fail.
    /// Split into bounded ranges to keep each transaction's work and memory growth bounded.
    function _fieldPrefixes(bool dispatch, uint256 start, uint256 end) internal view {
        (Probe.Curve memory c, Probe.Slices memory b) = _webMaterial(37, 1966);
        _web(c, b, dispatch, true);
        for (uint256 n = start; n < end; ++n) {
            b.fields.length = n;
            _web(c, b, dispatch, false);
        }
    }

    /// @dev Sign the exact malformed bytes: removes cryptographic rejection as an alternative cause.
    function _lengthGuards(bool dispatch) internal view {
        (Probe.Curve memory c, Probe.Slices memory b) = _webMaterial(37, 0);
        _web(c, b, dispatch, true);
        for (uint256 n; n < 37; ++n) {
            (c, b) = _webMaterial(n, 0);
            _web(c, b, dispatch, false);
        }
        (c, b) = _webMaterial(255, 1966);
        _web(c, b, dispatch, true);
        (c, b) = _webMaterial(256, 1966);
        _web(c, b, dispatch, false);
        (c, b) = _webMaterial(255, 1967);
        _web(c, b, dispatch, false);
    }
}

contract GlauxVerifyWebDirectSliceTest is VerifyWebSliceFixture {
    function test_S20_webauthn_everyOffsetAlignment() public view {
        _alignments(false);
    }

    function test_S20_webauthn_independentSurroundingsAndMemory() public view {
        _surroundings(false);
    }

    function test_S20_webauthn_everyAuthPrefix_falseBeforeRead() public view {
        _authPrefixes(false);
    }

    function test_S20_webauthn_lengthGuards_exactlySigned() public view {
        _lengthGuards(false);
    }

    function test_S20_webauthn_fieldPrefixes_0000_0255() public view {
        _fieldPrefixes(false, 0, 256);
    }

    function test_S20_webauthn_fieldPrefixes_0256_0511() public view {
        _fieldPrefixes(false, 256, 512);
    }

    function test_S20_webauthn_fieldPrefixes_0512_0767() public view {
        _fieldPrefixes(false, 512, 768);
    }

    function test_S20_webauthn_fieldPrefixes_0768_1023() public view {
        _fieldPrefixes(false, 768, 1024);
    }

    function test_S20_webauthn_fieldPrefixes_1024_1279() public view {
        _fieldPrefixes(false, 1024, 1280);
    }

    function test_S20_webauthn_fieldPrefixes_1280_1535() public view {
        _fieldPrefixes(false, 1280, 1536);
    }

    function test_S20_webauthn_fieldPrefixes_1536_1791() public view {
        _fieldPrefixes(false, 1536, 1792);
    }

    function test_S20_webauthn_fieldPrefixes_1792_1965() public view {
        _fieldPrefixes(false, 1792, 1966);
    }
}

contract GlauxVerifyWebDispatchSliceTest is VerifyWebSliceFixture {
    function test_S20_kind2_independentSurroundingsAndMemory() public view {
        _surroundings(true);
    }

    function test_S20_kind2_everyAuthPrefix_falseBeforeRead() public view {
        _authPrefixes(true);
    }

    function test_S20_kind2_lengthGuards_exactlySigned() public view {
        _lengthGuards(true);
    }

    function test_S20_kind2_fieldPrefixes_0000_0255() public view {
        _fieldPrefixes(true, 0, 256);
    }

    function test_S20_kind2_fieldPrefixes_0256_0511() public view {
        _fieldPrefixes(true, 256, 512);
    }

    function test_S20_kind2_fieldPrefixes_0512_0767() public view {
        _fieldPrefixes(true, 512, 768);
    }

    function test_S20_kind2_fieldPrefixes_0768_1023() public view {
        _fieldPrefixes(true, 768, 1024);
    }

    function test_S20_kind2_fieldPrefixes_1024_1279() public view {
        _fieldPrefixes(true, 1024, 1280);
    }

    function test_S20_kind2_fieldPrefixes_1280_1535() public view {
        _fieldPrefixes(true, 1280, 1536);
    }

    function test_S20_kind2_fieldPrefixes_1536_1791() public view {
        _fieldPrefixes(true, 1536, 1792);
    }

    function test_S20_kind2_fieldPrefixes_1792_1965() public view {
        _fieldPrefixes(true, 1792, 1966);
    }
}
