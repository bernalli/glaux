// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {Expect} from "../lib/Expect.sol";
import {VectorReader as R, VectorV3 as V3} from "../lib/VectorReader.sol";

/// @dev External face of the reader, so that each negative is one call whose revert data is compared exactly.
contract ReaderProbe {
    function keys(string calldata j, string calldata p, string calldata csv) external pure {
        R.requireKeys(j, p, csv);
    }

    function readUint(string calldata j, string calldata p, uint256 bits) external pure returns (uint256) {
        return R.readUint(j, p, bits);
    }

    function readBytes(string calldata j, string calldata p) external pure returns (bytes memory) {
        return R.readBytes(j, p);
    }

    function readBytesK(string calldata j, string calldata p, uint256 k) external pure returns (bytes memory) {
        return R.readBytesK(j, p, k);
    }

    function readBool(string calldata j, string calldata p) external pure returns (bool) {
        return R.readBool(j, p);
    }

    function readEnum(string calldata j, string calldata p, string calldata csv) external pure returns (uint256) {
        return R.readEnum(j, p, csv);
    }

    function readString(string calldata j, string calldata p) external pure returns (string memory) {
        return R.readString(j, p);
    }

    function readId(string calldata j, string calldata p) external pure returns (string memory) {
        return R.readId(j, p);
    }

    function readArray(string calldata j, string calldata p, uint256 len) external pure returns (bytes32[] memory) {
        return R.readBytes32Array(j, p, len);
    }

    function objectArrayLength(string calldata j, string calldata p) external view returns (uint256) {
        return R.objectArrayLength(j, p);
    }

    function isNull(string calldata j, string calldata p) external pure returns (bool) {
        return R.isNull(j, p);
    }

    function split(string calldata doc, string calldata key)
        external
        pure
        returns (uint256[] memory starts, uint256[] memory ends)
    {
        return R.splitArray(doc, key);
    }
}

/// @notice Section 11.3: one negative per rule of the strict reader, each input with a single defect, plus the
/// positives that fix the accepted encodings. All inputs are inline JSON strings.
contract VectorReaderTest is Test {
    ReaderProbe internal p;

    // One object with every value kind the reader distinguishes.
    string internal constant J = '{"u":"0x1a","z":"0x0","nul":null,"num":12,"t":true,"f":false,"st":"true",'
        '"sn":"null","s12":"12","up":"0xAB","g":"0xg1","e":"0x","lz":"0x01","big":"0x100","odd":"0x123",'
        '"w31":"0x00000000000000000000000000000000000000000000000000000000000000","arr":["0x1"],"obj":{"a":"0x1"},'
        '"ok":"ok","maybe":"maybe","id":"codec-hdr/byte-04","idn":"123","idu":"Codec","ide":"",'
        '"ids3":["0x0000000000000000000000000000000000000000000000000000000000000001",'
        '"0x0000000000000000000000000000000000000000000000000000000000000002",'
        '"0x0000000000000000000000000000000000000000000000000000000000000003"],"idsn":[1],"empty":[],'
        '"calls":[{"to":"0x1"},{"to":"0x2"}],"o0":{"0":"0x1"},'
        '"long":"0x10000000000000000000000000000000000000000000000000000000000000000"}';

    function setUp() public {
        p = new ReaderProbe();
    }

    function _bad(string memory rule, string memory path) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("BadVector(string,string)", rule, path);
    }

    function _revert(bytes memory call, string memory rule, string memory path) internal {
        Expect.expectRevertExact(address(p), 0, call, _bad(rule, path));
    }

    // ------------------------------------------------------------ objects

    function test_keys_exactSetAccepted() public view {
        p.keys('{"a":"0x1","b":"0x2"}', "", "b,a");
        p.keys('{"x":{}}', ".x", "");
    }

    function test_keys_missingKey_reverts() public {
        _revert(abi.encodeCall(p.keys, ('{"a":"0x1"}', "", "a,b")), "keys.missing", ".b");
    }

    function test_keys_extraKey_reverts() public {
        _revert(abi.encodeCall(p.keys, ('{"a":"0x1","b":"0x2"}', "", "a")), "keys.extra", ".b");
    }

    function test_keys_ctxNotEmpty_reverts() public {
        _revert(abi.encodeCall(p.keys, ('{"ctx":{"a":"0x1"}}', ".ctx", "")), "keys.extra", ".ctx.a");
    }

    function test_keys_arrayWhereObject_reverts() public {
        _revert(abi.encodeCall(p.keys, ('{"ctx":[]}', ".ctx", "")), "keys.notObject", ".ctx");
    }

    function test_keys_stringWhereObject_reverts() public {
        _revert(abi.encodeCall(p.keys, ('{"ctx":"0x"}', ".ctx", "")), "keys.notObject", ".ctx");
    }

    function test_keys_nullWhereObject_reverts() public {
        _revert(abi.encodeCall(p.keys, ('{"value":null}', ".value", "a")), "keys.notObject", ".value");
    }

    // ------------------------------------------------------------- uintN

    function test_uint_canonicalAccepted() public view {
        assertEq(p.readUint(J, ".u", 8), 0x1a);
        assertEq(p.readUint(J, ".z", 8), 0);
        string memory max = '{"m":"0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}';
        assertEq(p.readUint(max, ".m", 256), type(uint256).max);
    }

    function test_uint_number_reverts() public {
        _revert(abi.encodeCall(p.readUint, (J, ".num", 256)), "type.number", ".num");
    }

    function test_uint_boolean_reverts() public {
        _revert(abi.encodeCall(p.readUint, (J, ".t", 256)), "type.bool", ".t");
    }

    function test_uint_null_reverts() public {
        _revert(abi.encodeCall(p.readUint, (J, ".nul", 256)), "null", ".nul");
    }

    function test_uint_stringWithoutPrefix_reverts() public {
        _revert(abi.encodeCall(p.readUint, (J, ".s12", 256)), "hex.prefix", ".s12");
    }

    function test_uint_array_reverts() public {
        _revert(abi.encodeCall(p.readUint, (J, ".arr", 256)), "type.notScalar", ".arr");
    }

    function test_uint_object_reverts() public {
        _revert(abi.encodeCall(p.readUint, (J, ".obj", 256)), "type.notScalar", ".obj");
    }

    function test_uint_missingKey_reverts() public {
        _revert(abi.encodeCall(p.readUint, (J, ".absent", 256)), "type.notScalar", ".absent");
    }

    function test_uint_uppercase_reverts() public {
        _revert(abi.encodeCall(p.readUint, (J, ".up", 256)), "hex.case", ".up");
    }

    function test_uint_nonHexDigit_reverts() public {
        _revert(abi.encodeCall(p.readUint, (J, ".g", 256)), "hex.char", ".g");
    }

    function test_uint_noDigits_reverts() public {
        _revert(abi.encodeCall(p.readUint, (J, ".e", 256)), "uint.empty", ".e");
    }

    function test_uint_leadingZero_reverts() public {
        _revert(abi.encodeCall(p.readUint, (J, ".lz", 256)), "uint.leadingZero", ".lz");
    }

    function test_uint_atWidth_reverts() public {
        // 0x100 = 2^8: one above the largest uint8.
        _revert(abi.encodeCall(p.readUint, (J, ".big", 8)), "uint.range", ".big");
        assertEq(p.readUint(J, ".big", 9), 0x100);
    }

    function test_uint_moreThan256Bits_reverts() public {
        _revert(abi.encodeCall(p.readUint, (J, ".long", 256)), "uint.range", ".long");
    }

    // ------------------------------------------------------- bytes, bytesK

    function test_bytes_canonicalAccepted() public view {
        assertEq(p.readBytes(J, ".e"), hex"");
        assertEq(p.readBytes(J, ".lz"), hex"01");
        assertEq(p.readBytesK(J, ".lz", 1), hex"01");
    }

    function test_bytes_oddDigits_reverts() public {
        _revert(abi.encodeCall(p.readBytes, (J, ".odd")), "bytes.odd", ".odd");
    }

    function test_bytes_uppercase_reverts() public {
        _revert(abi.encodeCall(p.readBytes, (J, ".up")), "hex.case", ".up");
    }

    function test_bytes_number_reverts() public {
        _revert(abi.encodeCall(p.readBytes, (J, ".num")), "type.number", ".num");
    }

    function test_bytes_null_reverts() public {
        _revert(abi.encodeCall(p.readBytes, (J, ".nul")), "null", ".nul");
    }

    function test_bytesK_wrongLength_reverts() public {
        _revert(abi.encodeCall(p.readBytesK, (J, ".w31", 32)), "bytes.length", ".w31");
    }

    // --------------------------------------------------------------- bool

    function test_bool_literalsAccepted() public view {
        assertTrue(p.readBool(J, ".t"));
        assertFalse(p.readBool(J, ".f"));
    }

    function test_bool_string_reverts() public {
        _revert(abi.encodeCall(p.readBool, (J, ".st")), "type.string", ".st");
    }

    function test_bool_number_reverts() public {
        _revert(abi.encodeCall(p.readBool, (J, ".num")), "type.number", ".num");
    }

    function test_bool_null_reverts() public {
        _revert(abi.encodeCall(p.readBool, (J, ".nul")), "null", ".nul");
    }

    function test_bool_container_reverts() public {
        _revert(abi.encodeCall(p.readBool, (J, ".obj")), "type.notScalar", ".obj");
    }

    // ------------------------------------------------------- enum, string

    function test_enum_memberAccepted() public view {
        assertEq(p.readEnum(J, ".ok", "ok,error"), 0);
    }

    function test_enum_outsideSet_reverts() public {
        _revert(abi.encodeCall(p.readEnum, (J, ".maybe", "ok,error")), "enum.value", ".maybe");
    }

    function test_enum_boolean_reverts() public {
        _revert(abi.encodeCall(p.readEnum, (J, ".f", "ok,error")), "type.bool", ".f");
    }

    function test_enum_null_reverts() public {
        _revert(abi.encodeCall(p.readEnum, (J, ".nul", "ok,error")), "null", ".nul");
    }

    function test_string_textOfOtherTypesAccepted() public view {
        // JSON strings whose text is that of a number, a boolean or null are strings.
        assertEq(p.readString(J, ".s12"), "12");
        assertEq(p.readString(J, ".st"), "true");
        assertEq(p.readString(J, ".sn"), "null");
    }

    function test_string_number_reverts() public {
        _revert(abi.encodeCall(p.readString, (J, ".num")), "type.number", ".num");
    }

    function test_string_boolean_reverts() public {
        _revert(abi.encodeCall(p.readString, (J, ".t")), "type.bool", ".t");
    }

    function test_string_null_reverts() public {
        _revert(abi.encodeCall(p.readString, (J, ".nul")), "null", ".nul");
    }

    function test_id_accepted() public view {
        assertEq(p.readId(J, ".id"), "codec-hdr/byte-04");
        assertEq(p.readId(J, ".idn"), "123");
    }

    function test_id_charset_reverts() public {
        _revert(abi.encodeCall(p.readId, (J, ".idu")), "id.charset", ".idu");
    }

    function test_id_empty_reverts() public {
        _revert(abi.encodeCall(p.readId, (J, ".ide")), "id.charset", ".ide");
    }

    function test_id_number_reverts() public {
        _revert(abi.encodeCall(p.readId, (J, ".num")), "type.number", ".num");
    }

    // ---------------------------------------------------------------- null

    function test_isNull_onlyTheLiteral() public view {
        assertTrue(p.isNull(J, ".nul"));
        assertFalse(p.isNull(J, ".sn"));
        assertFalse(p.isNull(J, ".f"));
        assertFalse(p.isNull(J, ".z"));
        assertFalse(p.isNull(J, ".obj"));
        assertFalse(p.isNull('{"n":0}', ".n"));
    }

    // -------------------------------------------------------------- arrays

    function test_array_statedLengthAccepted() public view {
        bytes32[] memory a = p.readArray(J, ".ids3", 3);
        assertEq(a.length, 3);
        assertEq(a[2], bytes32(uint256(3)));
        assertEq(p.readArray(J, ".empty", 0).length, 0);
    }

    function test_array_wrongLength_reverts() public {
        _revert(abi.encodeCall(p.readArray, (J, ".ids3", 4)), "array.length", ".ids3");
    }

    function test_array_notArray_reverts() public {
        _revert(abi.encodeCall(p.readArray, (J, ".z", 1)), "array.notArray", ".z");
    }

    function test_array_numberElement_reverts() public {
        _revert(abi.encodeCall(p.readArray, (J, ".idsn", 1)), "type.number", ".idsn[0]");
    }

    function test_objectArray_lengthAccepted() public view {
        assertEq(p.objectArrayLength(J, ".calls"), 2);
        assertEq(p.objectArrayLength(J, ".empty"), 0);
    }

    function test_objectArray_string_reverts() public {
        _revert(abi.encodeCall(p.objectArrayLength, (J, ".z")), "array.notArray", ".z");
    }

    function test_objectArray_object_reverts() public {
        _revert(abi.encodeCall(p.objectArrayLength, (J, ".o0")), "array.notArray", ".o0");
    }

    // ------------------------------------------------------------ documents

    function test_split_boundsOfEachElement() public view {
        // Brackets, braces and escaped quotes inside strings do not end an element.
        string memory doc = '{"a":"]","v":0,"vectors": [ {"x":"[\\"}"} ,[1,{"y":2}],"s]",3 ]}';
        (uint256[] memory s, uint256[] memory e) = p.split(doc, "vectors");
        assertEq(s.length, 4);
        assertEq(R.slice(doc, s[0], e[0]), '{"x":"[\\"}"}');
        assertEq(R.slice(doc, s[1], e[1]), '[1,{"y":2}]');
        assertEq(R.slice(doc, s[2], e[2]), '"s]"');
        assertEq(R.slice(doc, s[3], e[3]), "3");
        (s,) = p.split('{"vectors":[]}', "vectors");
        assertEq(s.length, 0);
    }

    function test_split_moreElementsThanTheFirstCapacity() public view {
        string memory doc = '{"vectors":[';
        for (uint256 i; i < 130; ++i) {
            doc = string.concat(doc, i == 0 ? "" : ",", '{"i":"', R.hexUint(i), '"}');
        }
        doc = string.concat(doc, "]}");
        (uint256[] memory s, uint256[] memory e) = p.split(doc, "vectors");
        assertEq(s.length, 130);
        assertEq(R.slice(doc, s[129], e[129]), '{"i":"0x81"}');
    }

    function test_split_notObject_reverts() public {
        _revert(abi.encodeCall(p.split, ('["vectors"]', "vectors")), "doc.notObject", "$");
    }

    function test_split_missingKey_reverts() public {
        _revert(abi.encodeCall(p.split, ('{"format":"x"}', "vectors")), "doc.noKey", ".vectors");
    }

    function test_split_notArray_reverts() public {
        _revert(abi.encodeCall(p.split, ('{"vectors":{}}', "vectors")), "doc.notArray", ".vectors");
    }

    function test_split_truncated_reverts() public {
        _revert(abi.encodeCall(p.split, ('{"vectors":[{"a":"0x1"}', "vectors")), "doc.truncated", "$");
    }

    // ---------------------------------------------------------- canonical text

    function test_canonicalText() public pure {
        assertEq(R.hexUint(0), "0x0");
        assertEq(R.hexUint(0x1a), "0x1a");
        assertEq(R.hexUint(type(uint256).max), string.concat("0x", _repeat("f", 64)));
        assertEq(R.hexBytes(hex""), "0x");
        assertEq(R.hexBytes(hex"00ab"), "0x00ab");
    }

    function _repeat(string memory s, uint256 n) internal pure returns (string memory out) {
        for (uint256 i; i < n; ++i) {
            out = string.concat(out, s);
        }
    }
}

/// @dev External face of the schema v3 additions: the stated length of object arrays, `T | null` objects and the
/// consistency rules of `VectorV3`.
contract ReaderProbeV3 {
    function objectArrayLengthExact(string calldata j, string calldata p, uint256 len) external view returns (uint256) {
        return R.objectArrayLengthExact(j, p, len);
    }

    function keysOrNull(string calldata j, string calldata p, string calldata csv) external pure returns (bool) {
        return R.requireKeysOrNull(j, p, csv);
    }

    function updateBlock(string calldata j, string calldata p) external view {
        V3.checkUpdateBlock(j, p);
    }

    function reserveTail(string calldata j, string calldata p) external view {
        V3.checkReserveTail(j, p);
    }

    function pqProofs(string calldata j, string calldata p, uint256 mask) external view {
        V3.checkPqProofs(j, p, mask);
    }

    function curveProofs(string calldata j, string calldata p, uint256 n) external view {
        V3.checkCurveProofs(j, p, n);
    }

    function birthSegment(string calldata j, string calldata p) external view returns (uint256) {
        return V3.checkBirthSegment(j, p);
    }

    function entryPrefix(string calldata j, string calldata p, uint256 offset, uint256 end) external view {
        V3.checkEntryPrefix(j, p, offset, end);
    }

    function certificate(string calldata j, string calldata p) external view {
        V3.checkCertificate(j, p);
    }

    function userOpSplit(string calldata j, string calldata p, uint256 end) external pure {
        V3.checkUserOpSplit(j, p, end);
    }
}

/// @notice Schema v3 (interface 12.8, reader constraints): one negative per new rule of the reader, each input with a
/// single defect against a consistent positive; all inputs are JSON built in the test.
contract VectorReaderV3Test is Test {
    ReaderProbeV3 internal q;

    bytes32 internal constant A = keccak256("a");
    bytes32 internal constant B = keccak256("b");
    bytes32 internal constant C = keccak256("c");

    function setUp() public {
        q = new ReaderProbeV3();
    }

    function _bad(string memory rule, string memory path) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("BadVector(string,string)", rule, path);
    }

    function _revert(bytes memory call, string memory rule, string memory path) internal {
        Expect.expectRevertExact(address(q), 0, call, _bad(rule, path));
    }

    function _w(bytes32 x) internal pure returns (string memory) {
        return string.concat('"', R.hexBytes(abi.encodePacked(x)), '"');
    }

    function _u(uint256 x) internal pure returns (string memory) {
        return string.concat('"', R.hexUint(x), '"');
    }

    function _arr4(bytes32[4] memory k) internal pure returns (string memory) {
        return string.concat("[", _w(k[0]), ",", _w(k[1]), ",", _w(k[2]), ",", _w(k[3]), "]");
    }

    function _pqSig(uint256 index) internal pure returns (string memory) {
        return string.concat('{"index":', _u(index), ',"pk":', _w(A), ',"sigKeccak":', _w(B), "}");
    }

    /// @dev A PqSig list with the given indices.
    function _sigs(uint256[] memory idx) internal pure returns (string memory s) {
        s = "[";
        for (uint256 i; i < idx.length; ++i) {
            s = string.concat(s, i == 0 ? "" : ",", _pqSig(idx[i]));
        }
        s = string.concat(s, "]");
    }

    function _idx(uint256 a) internal pure returns (uint256[] memory r) {
        r = new uint256[](1);
        r[0] = a;
    }

    function _idx(uint256 a, uint256 b) internal pure returns (uint256[] memory r) {
        r = new uint256[](2);
        (r[0], r[1]) = (a, b);
    }

    function _pqOpening(uint256 epoch, bytes32[4] memory k) internal pure returns (string memory) {
        return string.concat('{"pqEpoch":', _u(epoch), ',"keyIds":', _arr4(k), ',"pqRoot":', _w(C), "}");
    }

    // ------------------------------------------------------------ objects and arrays

    function test_v3_objectArray_statedLength() public {
        string memory j = string.concat('{"v":[', _pqSig(0), ",", _pqSig(1), "]}");
        assertEq(q.objectArrayLengthExact(j, ".v", 2), 2);
        assertEq(q.objectArrayLengthExact(j, ".v", type(uint256).max), 2);
        _revert(abi.encodeCall(q.objectArrayLengthExact, (j, ".v", 3)), "array.length", ".v");
    }

    function test_v3_nullableObject() public {
        assertFalse(q.keysOrNull('{"v":null}', ".v", "a"));
        assertTrue(q.keysOrNull('{"v":{"a":"0x1"}}', ".v", "a"));
        _revert(abi.encodeCall(q.keysOrNull, ('{"v":"0x1"}', ".v", "a")), "keys.notObject", ".v");
        _revert(abi.encodeCall(q.keysOrNull, ('{"v":{"a":"0x1","b":"0x2"}}', ".v", "a")), "keys.extra", ".v.b");
    }

    // ------------------------------------------------------------ UpdateBlock (op 4 tail)

    function _ub(uint256 op, string memory oldOpening, bytes32[4] memory w, bool withIds, string memory proofs)
        internal
        pure
        returns (string memory)
    {
        string memory ids = withIds ? _arr4(w) : "[]";
        return string.concat(
            '{"v":{"op":',
            _u(op),
            ',"oldPqOpening":',
            oldOpening,
            ',"newKeyIds":',
            ids,
            ',"reserveProofs":',
            proofs,
            "}}"
        );
    }

    function test_v3_updateBlock_consistentAccepted() public view {
        bytes32[4] memory v = [A, bytes32(0), bytes32(0), bytes32(0)];
        bytes32[4] memory w = [A, B, bytes32(0), C];
        q.updateBlock(_ub(4, _pqOpening(1, v), w, true, _sigs(_idx(1, 3))), ".v");
        q.updateBlock(_ub(1, "null", w, false, "[]"), ".v");
        q.updateBlock(_ub(4, _pqOpening(1, v), v, true, "[]"), ".v");
    }

    function test_v3_updateBlock_oldPqOpeningPresentForOp1to3_reverts() public {
        bytes32[4] memory v = [A, bytes32(0), bytes32(0), bytes32(0)];
        _revert(
            abi.encodeCall(q.updateBlock, (_ub(3, _pqOpening(1, v), v, false, "[]"), ".v")),
            "inconsistent.oldPqOpening",
            ".v.oldPqOpening"
        );
    }

    function test_v3_updateBlock_oldPqOpeningAbsentForOp4_reverts() public {
        bytes32[4] memory w = [A, B, bytes32(0), C];
        _revert(
            abi.encodeCall(q.updateBlock, (_ub(4, "null", w, true, "[]"), ".v")),
            "inconsistent.oldPqOpening",
            ".v.oldPqOpening"
        );
    }

    function test_v3_updateBlock_proofsForOp1to3_reverts() public {
        bytes32[4] memory w;
        _revert(
            abi.encodeCall(q.updateBlock, (_ub(2, "null", w, false, _sigs(_idx(0))), ".v")),
            "inconsistent.reserveProofs",
            ".v.reserveProofs"
        );
    }

    function test_v3_updateBlock_reserveProofsCount_reverts() public {
        bytes32[4] memory v = [A, bytes32(0), bytes32(0), bytes32(0)];
        bytes32[4] memory w = [A, B, bytes32(0), C];
        _revert(
            abi.encodeCall(q.updateBlock, (_ub(4, _pqOpening(1, v), w, true, _sigs(_idx(1))), ".v")),
            "inconsistent.reserveProofs",
            ".v.reserveProofs"
        );
    }

    function test_v3_updateBlock_reserveProofsIndex_reverts() public {
        bytes32[4] memory v = [A, bytes32(0), bytes32(0), bytes32(0)];
        bytes32[4] memory w = [A, B, bytes32(0), C];
        _revert(
            abi.encodeCall(q.updateBlock, (_ub(4, _pqOpening(1, v), w, true, _sigs(_idx(1, 2))), ".v")),
            "inconsistent.reserveProofs",
            ".v.reserveProofs[1].index"
        );
    }

    // ------------------------------------------------------------ reserveTail, pqProofs

    function _rt(uint256 mask, string memory proofs) internal pure returns (string memory) {
        bytes32[4] memory v = [bytes32(0), A, bytes32(0), bytes32(0)];
        bytes32[4] memory w = [B, A, bytes32(0), bytes32(0)];
        return string.concat(
            '{"v":{"oldPqOpening":',
            _pqOpening(1, v),
            ',"newKeyIds":',
            _arr4(w),
            ',"mask":',
            _u(mask),
            ',"proofs":',
            proofs,
            "}}"
        );
    }

    function test_v3_reserveTail_consistentAccepted() public view {
        q.reserveTail(_rt(1, _sigs(_idx(0))), ".v");
    }

    function test_v3_reserveTail_mask_reverts() public {
        _revert(abi.encodeCall(q.reserveTail, (_rt(3, _sigs(_idx(0))), ".v")), "inconsistent.mask", ".v.mask");
    }

    function test_v3_reserveTail_proofs_reverts() public {
        _revert(abi.encodeCall(q.reserveTail, (_rt(1, "[]"), ".v")), "inconsistent.proofs", ".v.proofs");
    }

    function test_v3_pqProofs_followTheMask() public {
        string memory j = string.concat('{"v":{"proofs":', _sigs(_idx(0, 2)), "}}");
        q.pqProofs(j, ".v", 5);
        _revert(abi.encodeCall(q.pqProofs, (j, ".v", 6)), "inconsistent.proofs", ".v.proofs[0].index");
        _revert(abi.encodeCall(q.pqProofs, (j, ".v", 1)), "inconsistent.proofs", ".v.proofs");
    }

    // ------------------------------------------------------------ birth curve proofs and segment

    function _curve(uint256 kind, bytes memory key, bytes32 sh, uint256 sigKind) internal pure returns (string memory) {
        string memory sig = string.concat(
            '{"kind":',
            _u(sigKind),
            ',"word0":',
            _w(A),
            ',"word1":',
            _w(B),
            ',"authenticatorData":"0x","clientDataFields":"0x"}'
        );
        return
            string.concat(
                '{"kind":', _u(kind), ',"key":"', R.hexBytes(key), '","slotHash":', _w(sh), ',"sig":', sig, "}"
            );
    }

    function _key(uint8 b) internal pure returns (bytes memory k) {
        k = new bytes(20);
        k[0] = bytes1(b);
    }

    function _goodCurve(uint8 b) internal pure returns (string memory) {
        bytes memory key = _key(b);
        return _curve(3, key, keccak256(abi.encodePacked(uint8(3), key)), 3);
    }

    function test_v3_curveProofs_consistentAccepted() public view {
        string memory j =
            string.concat('{"v":{"proofs":[', _goodCurve(1), ",", _goodCurve(2), ",", _goodCurve(3), "]}}");
        q.curveProofs(j, ".v", 3);
    }

    function test_v3_curveProofs_countAgainstN_reverts() public {
        string memory j =
            string.concat('{"v":{"proofs":[', _goodCurve(1), ",", _goodCurve(2), ",", _goodCurve(3), "]}}");
        _revert(abi.encodeCall(q.curveProofs, (j, ".v", 4)), "inconsistent.curveProofs", ".v.proofs");
    }

    function test_v3_curveProofs_slotHash_reverts() public {
        string memory bad = _curve(3, _key(1), keccak256("other"), 3);
        string memory j = string.concat('{"v":{"proofs":[', bad, ",", _goodCurve(2), ",", _goodCurve(3), "]}}");
        _revert(abi.encodeCall(q.curveProofs, (j, ".v", 3)), "inconsistent.slotHash", ".v.proofs[0].slotHash");
    }

    function test_v3_curveProofs_sigKind_reverts() public {
        bytes memory key = _key(2);
        string memory bad = _curve(3, key, keccak256(abi.encodePacked(uint8(3), key)), 4);
        string memory j = string.concat('{"v":{"proofs":[', _goodCurve(1), ",", bad, ",", _goodCurve(3), "]}}");
        _revert(abi.encodeCall(q.curveProofs, (j, ".v", 3)), "inconsistent.sigKind", ".v.proofs[1].sig.kind");
    }

    /// @dev A segment with n = `n` (`curves` curve proofs of kind 3), keyIds `k`, pqMask `mask` and proofs `proofs`.
    function _seg(uint256 n, uint256 curves, bytes32[4] memory k, uint256 mask, string memory proofs)
        internal
        pure
        returns (string memory s)
    {
        s = string.concat('{"opening":{"n":', _u(n), ',"keyIds":', _arr4(k), '},"curveProofs":[');
        for (uint256 i; i < curves; ++i) {
            s = string.concat(s, i == 0 ? "" : ",", _goodCurve(uint8(i + 1)));
        }
        s = string.concat(s, '],"pqMask":', _u(mask), ',"pqProofs":', proofs, "}");
    }

    function test_v3_birthSegment_consistentAcceptedWithEncodedLength() public view {
        bytes32[4] memory k = [A, bytes32(0), bytes32(0), B];
        string memory j = string.concat('{"v":', _seg(3, 3, k, 9, _sigs(_idx(0, 3))), "}");
        // 1 + 3 x 32 + 4 + 128 + 32 = 261; three kind-3 proofs of 85 B; two PQ proofs of 7889 B.
        assertEq(q.birthSegment(j, ".v"), 261 + 3 * 85 + 2 * 7889);
    }

    function test_v3_birthSegment_curveProofsAgainstN_reverts() public {
        bytes32[4] memory k;
        string memory j = string.concat('{"v":', _seg(4, 3, k, 0, "[]"), "}");
        _revert(abi.encodeCall(q.birthSegment, (j, ".v")), "inconsistent.curveProofs", ".v.curveProofs");
    }

    function test_v3_birthSegment_pqMask_reverts() public {
        bytes32[4] memory k = [A, bytes32(0), bytes32(0), bytes32(0)];
        string memory j = string.concat('{"v":', _seg(3, 3, k, 3, _sigs(_idx(0))), "}");
        _revert(abi.encodeCall(q.birthSegment, (j, ".v")), "inconsistent.pqMask", ".v.pqMask");
    }

    function test_v3_birthSegment_pqProofs_reverts() public {
        bytes32[4] memory k = [A, bytes32(0), bytes32(0), bytes32(0)];
        string memory j = string.concat('{"v":', _seg(3, 3, k, 1, _sigs(_idx(1))), "}");
        _revert(abi.encodeCall(q.birthSegment, (j, ".v")), "inconsistent.pqProofs", ".v.pqProofs[0].index");
    }

    // ------------------------------------------------------------ entry prefix

    function _entry(uint256 birthLen, string memory birth, uint256 ado) internal pure returns (string memory) {
        return string.concat(
            '{"v":{"c":',
            _w(C),
            ',"birthLen":',
            _u(birthLen),
            ',"birth":',
            birth,
            ',"accountDataOffset":',
            _u(ado),
            "}}"
        );
    }

    function test_v3_entryPrefix_consistentAccepted() public view {
        bytes32[4] memory k;
        q.entryPrefix(_entry(516, _seg(3, 3, k, 0, "[]"), 1 + 34 + 516), ".v", 1, 1 + 34 + 516);
        q.entryPrefix(_entry(0, "null", 37 + 34), ".v", 37, 37 + 34);
    }

    function test_v3_entryPrefix_birthLenAgainstSegment_reverts() public {
        bytes32[4] memory k;
        _revert(
            abi.encodeCall(q.entryPrefix, (_entry(517, _seg(3, 3, k, 0, "[]"), 34 + 517), ".v", 0, 34 + 517)),
            "inconsistent.birthLen",
            ".v.birthLen"
        );
    }

    function test_v3_entryPrefix_birthLenWithoutSegment_reverts() public {
        _revert(
            abi.encodeCall(q.entryPrefix, (_entry(516, "null", 34 + 516), ".v", 0, 34 + 516)),
            "inconsistent.birthLen",
            ".v.birthLen"
        );
    }

    function test_v3_entryPrefix_accountDataOffset_reverts() public {
        _revert(
            abi.encodeCall(q.entryPrefix, (_entry(0, "null", 34), ".v", 1, 35)),
            "inconsistent.accountDataOffset",
            ".v.accountDataOffset"
        );
    }

    function test_v3_entryPrefix_end_reverts() public {
        _revert(
            abi.encodeCall(q.entryPrefix, (_entry(0, "null", 35), ".v", 1, 36)), "inconsistent.end", ".expected.end"
        );
    }

    // ------------------------------------------------------------ certificate, userOpSplit

    function _cert(bool modePq, string memory ho, string memory po, uint256 newMask, string memory proofs)
        internal
        pure
        returns (string memory)
    {
        bytes32[4] memory w = [B, A, bytes32(0), bytes32(0)];
        return string.concat(
            '{"v":{"modePq":',
            modePq ? "true" : "false",
            ',"hashOpening":',
            ho,
            ',"pqOpening":',
            po,
            ',"newKeyIds":',
            _arr4(w),
            ',"newMask":',
            _u(newMask),
            ',"proofs":',
            proofs,
            "}}"
        );
    }

    function _ho() internal pure returns (string memory) {
        bytes32[4] memory k = [A, bytes32(0), bytes32(0), bytes32(0)];
        return string.concat('{"keyIds":', _arr4(k), "}");
    }

    function test_v3_certificate_consistentAccepted() public view {
        bytes32[4] memory k = [A, bytes32(0), bytes32(0), bytes32(0)];
        q.certificate(_cert(false, _ho(), "null", 1, _sigs(_idx(0))), ".v");
        q.certificate(_cert(true, "null", _pqOpening(1, k), 1, _sigs(_idx(0))), ".v");
    }

    function test_v3_certificate_openingAgainstMode_reverts() public {
        bytes32[4] memory k = [A, bytes32(0), bytes32(0), bytes32(0)];
        _revert(
            abi.encodeCall(q.certificate, (_cert(false, "null", _pqOpening(1, k), 1, _sigs(_idx(0))), ".v")),
            "inconsistent.opening",
            ".v.hashOpening"
        );
        _revert(
            abi.encodeCall(q.certificate, (_cert(true, _ho(), _pqOpening(1, k), 1, _sigs(_idx(0))), ".v")),
            "inconsistent.opening",
            ".v.hashOpening"
        );
        _revert(
            abi.encodeCall(q.certificate, (_cert(true, "null", "null", 1, _sigs(_idx(0))), ".v")),
            "inconsistent.opening",
            ".v.pqOpening"
        );
    }

    function test_v3_certificate_newMask_reverts() public {
        _revert(
            abi.encodeCall(q.certificate, (_cert(false, _ho(), "null", 3, _sigs(_idx(0))), ".v")),
            "inconsistent.newMask",
            ".v.newMask"
        );
    }

    function test_v3_certificate_proofs_reverts() public {
        _revert(
            abi.encodeCall(q.certificate, (_cert(false, _ho(), "null", 1, _sigs(_idx(0, 1))), ".v")),
            "inconsistent.proofs",
            ".v.proofs"
        );
    }

    function test_v3_userOpSplit_endIsPrefixLength() public {
        string memory j = '{"v":{"prefixLength":"0x95","suffixLength":"0x1"}}';
        q.userOpSplit(j, ".v", 0x95);
        _revert(abi.encodeCall(q.userOpSplit, (j, ".v", 0x96)), "inconsistent.end", ".expected.end");
    }

    function test_v3_curveProofs_keyLengthByKind_reverts() public {
        for (uint256 kind = 1; kind <= 4; ++kind) {
            uint256 size = kind <= 2 ? 64 : 20;
            for (uint256 variant; variant < 3; ++variant) {
                uint256 len = variant == 0 ? size : variant == 1 ? size - 1 : size + 1;
                bytes memory key = new bytes(len);
                string memory proof = _curve(kind, key, keccak256(abi.encodePacked(uint8(kind), key)), kind);
                string memory j =
                    string.concat('{"v":{"proofs":[', proof, ",", _goodCurve(2), ",", _goodCurve(3), "]}}");
                if (variant == 0) {
                    q.curveProofs(j, ".v", 3);
                } else {
                    _revert(abi.encodeCall(q.curveProofs, (j, ".v", 3)), "bytes.length", ".v.proofs[0].key");
                }
            }
        }
    }

    function test_v3_curveProofs_kindDomain_reverts() public {
        uint8[4] memory kinds = [uint8(0), 5, 17, 255];
        bytes memory key = _key(1);
        for (uint256 i; i < kinds.length; ++i) {
            uint8 kind = kinds[i];
            string memory proof = _curve(kind, key, keccak256(abi.encodePacked(kind, key)), kind);
            string memory j = string.concat('{"v":{"proofs":[', proof, ",", _goodCurve(2), ",", _goodCurve(3), "]}}");
            _revert(abi.encodeCall(q.curveProofs, (j, ".v", 3)), "enum.value", ".v.proofs[0].kind");
        }
    }

    function test_v3_pqProofs_nonemptyListForZeroMask_reverts() public {
        q.pqProofs('{"v":{"proofs":[]}}', ".v", 0);
        string memory j = string.concat('{"v":{"proofs":', _sigs(_idx(0)), "}}");
        _revert(abi.encodeCall(q.pqProofs, (j, ".v", 0)), "inconsistent.proofs", ".v.proofs");
    }
}
