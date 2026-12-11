// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";

/// @dev Raised for a vector document that breaks the vector schema. `rule` names the broken rule, `path` the JSON
/// path of the offending value (`$` for the document root).
error BadVector(string rule, string path);

/// @notice Strict reader of the parity vector JSON (schema v3 §1-§3; the consistency rules of the v3 objects are in
/// `VectorV3` below).
/// @dev Every function works on a JSON string, so the negatives run on inline strings. The JSON cheatcodes coerce
/// types (a number, `null` or a boolean read as a string gives its text, a string `"true"` read as a boolean gives
/// `true`), so the type of every value is established here: a value read as a string must start with `0x` or be
/// recognised as a JSON string through the untyped `parseJson`, which encodes numbers, booleans and `null` in one
/// word and every non-hex string in more than one. Duplicate keys, NaN, Infinity and trailing data are not visible
/// through the cheatcodes: the strict reader of the vector generator rejects them before this reader runs.
library VectorReader {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    // ------------------------------------------------------------------ paths

    /// @notice The cheatcode form of `path`: `$` for the root (empty path), the path itself otherwise.
    function at(string memory path) internal pure returns (string memory) {
        return bytes(path).length == 0 ? "$" : path;
    }

    function child(string memory path, string memory key) internal pure returns (string memory) {
        return string.concat(path, ".", key);
    }

    function index(string memory path, uint256 i) internal pure returns (string memory) {
        return string.concat(path, "[", VM.toString(i), "]");
    }

    // ---------------------------------------------------------------- objects

    /// @notice The value at `path` is an object whose key set is exactly the comma-separated `csv` (empty: `{}`).
    function requireKeys(string memory json, string memory path, string memory csv) internal pure {
        string[] memory got;
        try VM.parseJsonKeys(json, at(path)) returns (string[] memory k) {
            got = k;
        } catch {
            revert BadVector("keys.notObject", at(path));
        }
        string[] memory want = splitCsv(csv);
        for (uint256 i; i < want.length; ++i) {
            if (!_contains(got, want[i])) revert BadVector("keys.missing", child(path, want[i]));
        }
        for (uint256 i; i < got.length; ++i) {
            if (!_contains(want, got[i])) revert BadVector("keys.extra", child(path, got[i]));
        }
    }

    // ---------------------------------------------------------------- scalars

    /// @notice True if the value at `path` is the JSON literal `null` (never for the string `"null"`).
    function isNull(string memory json, string memory path) internal pure returns (bool) {
        bytes memory inner;
        try VM.parseJson(json, at(path)) returns (bytes memory r) {
            inner = r;
        } catch {
            return false;
        }
        if (inner.length != 32 || abi.decode(inner, (uint256)) != 0) return false;
        return _eq(VM.parseJsonString(json, at(path)), "null");
    }

    /// @notice A `uintN` value: `0x` + lowercase hex, minimal digits (`0x0` for zero), value < 2^bits.
    function readUint(string memory json, string memory path, uint256 bits) internal pure returns (uint256 v) {
        bytes memory s = bytes(_hexText(json, path));
        uint256 digits = s.length - 2;
        if (digits == 0) revert BadVector("uint.empty", at(path));
        if (digits > 1 && s[2] == "0") revert BadVector("uint.leadingZero", at(path));
        if (digits > 64) revert BadVector("uint.range", at(path));
        for (uint256 i = 2; i < s.length; ++i) {
            v = (v << 4) | _nibble(uint8(s[i]), path);
        }
        if (bits < 256 && v >> bits != 0) revert BadVector("uint.range", at(path));
    }

    /// @notice A `bytes` value: `0x` + lowercase hex, even number of digits (`0x` for empty).
    function readBytes(string memory json, string memory path) internal pure returns (bytes memory out) {
        bytes memory s = bytes(_hexText(json, path));
        uint256 digits = s.length - 2;
        if (digits % 2 != 0) revert BadVector("bytes.odd", at(path));
        out = new bytes(digits / 2);
        for (uint256 i; i < out.length; ++i) {
            out[i] = bytes1(uint8((_nibble(uint8(s[2 + 2 * i]), path) << 4) | _nibble(uint8(s[3 + 2 * i]), path)));
        }
    }

    /// @notice A `bytesK` value: a `bytes` value of exactly `k` bytes.
    function readBytesK(string memory json, string memory path, uint256 k) internal pure returns (bytes memory out) {
        out = readBytes(json, path);
        if (out.length != k) revert BadVector("bytes.length", at(path));
    }

    function readBytes32(string memory json, string memory path) internal pure returns (bytes32) {
        return bytes32(readBytesK(json, path, 32));
    }

    function readAddress(string memory json, string memory path) internal pure returns (address) {
        return address(bytes20(readBytesK(json, path, 20)));
    }

    /// @notice A `bool` value: the JSON literal `true` or `false`, never a string.
    function readBool(string memory json, string memory path) internal pure returns (bool) {
        string memory s = _scalarText(json, path);
        bytes memory inner = VM.parseJson(json, at(path));
        bool isTrue = _eq(s, "true");
        if (inner.length == 32 && (isTrue || _eq(s, "false"))) return isTrue;
        revert BadVector(_typeRule(inner, s), at(path));
    }

    /// @notice An `enum` value: a JSON string equal to one of the comma-separated `csv`; returns its position.
    function readEnum(string memory json, string memory path, string memory csv) internal pure returns (uint256) {
        string memory s = _scalarText(json, path);
        string[] memory set = splitCsv(csv);
        for (uint256 i; i < set.length; ++i) {
            // No enum value of the schema is the text of a number, a boolean or null, so a match is a JSON string.
            if (_eq(s, set[i])) return i;
        }
        _requireString(json, path, s);
        revert BadVector("enum.value", at(path));
    }

    /// @notice A JSON string of any content.
    function readString(string memory json, string memory path) internal pure returns (string memory s) {
        s = _scalarText(json, path);
        _requireString(json, path, s);
    }

    /// @notice A vector id: a non-empty JSON string over `[a-z0-9./_-]`.
    function readId(string memory json, string memory path) internal pure returns (string memory s) {
        s = readString(json, path);
        bytes memory b = bytes(s);
        if (b.length == 0) revert BadVector("id.charset", at(path));
        for (uint256 i; i < b.length; ++i) {
            bytes1 c = b[i];
            bool ok = (c >= "a" && c <= "z") || (c >= "0" && c <= "9") || c == "." || c == "/" || c == "_" || c == "-";
            if (!ok) revert BadVector("id.charset", at(path));
        }
    }

    // ----------------------------------------------------------------- arrays

    /// @notice A `bytes32[]` value; `len` is the stated length (`type(uint256).max`: any length).
    function readBytes32Array(string memory json, string memory path, uint256 len)
        internal
        pure
        returns (bytes32[] memory out)
    {
        string[] memory items;
        try VM.parseJsonStringArray(json, at(path)) returns (string[] memory a) {
            items = a;
        } catch {
            revert BadVector("array.notArray", at(path));
        }
        if (len != type(uint256).max && items.length != len) revert BadVector("array.length", at(path));
        out = new bytes32[](items.length);
        for (uint256 i; i < items.length; ++i) {
            out[i] = readBytes32(json, index(path, i));
        }
    }

    /// @notice The length of an array of objects; every element must be an object (checked by the caller's keys).
    function objectArrayLength(string memory json, string memory path) internal view returns (uint256 n) {
        while (VM.keyExistsJson(json, index(path, n))) {
            ++n;
        }
        if (n == 0) {
            // Zero elements: the value must be the empty array, not a scalar or an object.
            try VM.parseJsonStringArray(json, at(path)) returns (string[] memory a) {
                if (a.length != 0) revert BadVector("array.notArray", at(path));
            } catch {
                revert BadVector("array.notArray", at(path));
            }
        }
    }

    /// @notice The length of an array of objects with a stated length (`type(uint256).max`: any length).
    function objectArrayLengthExact(string memory json, string memory path, uint256 len)
        internal
        view
        returns (uint256 n)
    {
        n = objectArrayLength(json, path);
        if (len != type(uint256).max && n != len) revert BadVector("array.length", at(path));
    }

    /// @notice A `T | null` object: false for the JSON literal `null`, true for an object whose key set is exactly
    /// `csv`; any other value reverts as `requireKeys` does.
    function requireKeysOrNull(string memory json, string memory path, string memory csv)
        internal
        pure
        returns (bool present)
    {
        if (isNull(json, path)) return false;
        requireKeys(json, path, csv);
        return true;
    }

    // -------------------------------------------------------- canonical text

    /// @notice The canonical `uintN` text of `v`: `0x` + lowercase hex, minimal digits.
    function hexUint(uint256 v) internal pure returns (string memory) {
        if (v == 0) return "0x0";
        uint256 digits;
        for (uint256 t = v; t != 0; t >>= 4) {
            ++digits;
        }
        bytes memory out = new bytes(2 + digits);
        out[0] = "0";
        out[1] = "x";
        for (uint256 i; i < digits; ++i) {
            out[1 + digits - i] = _HEX[(v >> (4 * i)) & 0xf];
        }
        return string(out);
    }

    /// @notice The canonical `bytes` text of `b`: `0x` + lowercase hex.
    function hexBytes(bytes memory b) internal pure returns (string memory) {
        bytes memory out = new bytes(2 + 2 * b.length);
        out[0] = "0";
        out[1] = "x";
        for (uint256 i; i < b.length; ++i) {
            uint8 x = uint8(b[i]);
            out[2 + 2 * i] = _HEX[x >> 4];
            out[3 + 2 * i] = _HEX[x & 0xf];
        }
        return string(out);
    }

    // -------------------------------------------------------------- documents

    /// @notice Bounds `[starts[i], ends[i])` of the elements of the array that is the value of the top-level key
    /// `key` of the object document `doc`.
    /// @dev A plain scan of the text, so that each element can be parsed alone instead of the whole document per
    /// field. It assumes `doc` is valid JSON (the caller has parsed it with a cheatcode first) and still checks
    /// every bound, so a malformed text reverts instead of reading past the end.
    function splitArray(string memory doc, string memory key)
        internal
        pure
        returns (uint256[] memory starts, uint256[] memory ends)
    {
        bytes memory b = bytes(doc);
        uint256 i = _ws(b, 0);
        if (i >= b.length || b[i] != "{") revert BadVector("doc.notObject", "$");
        i = _ws(b, i + 1);
        bytes32 target = keccak256(bytes(key));
        while (true) {
            if (i >= b.length || b[i] != '"') revert BadVector("doc.noKey", string.concat(".", key));
            uint256 ks = i + 1;
            i = _skipString(b, i);
            bytes32 k = _hashRange(b, ks, i - 1);
            i = _ws(b, i);
            if (i >= b.length || b[i] != ":") revert BadVector("doc.syntax", "$");
            i = _ws(b, i + 1);
            if (k == target) return _elements(b, i, key);
            i = _ws(b, _skipValue(b, i));
            if (i < b.length && b[i] == ",") {
                i = _ws(b, i + 1);
            } else {
                revert BadVector("doc.noKey", string.concat(".", key));
            }
        }
    }

    /// @notice The substring `[start, end)` of `s`.
    function slice(string memory s, uint256 start, uint256 end) internal pure returns (string memory out) {
        bytes memory b = bytes(s);
        if (start > end || end > b.length) revert BadVector("doc.slice", "$");
        uint256 len = end - start;
        out = new string(len);
        assembly ("memory-safe") {
            mcopy(add(out, 0x20), add(add(b, 0x20), start), len)
        }
    }

    /// @notice The comma-separated names of `csv` (empty string: no names).
    function splitCsv(string memory csv) internal pure returns (string[] memory out) {
        bytes memory b = bytes(csv);
        if (b.length == 0) return new string[](0);
        uint256 n = 1;
        for (uint256 i; i < b.length; ++i) {
            if (b[i] == ",") ++n;
        }
        out = new string[](n);
        uint256 start;
        uint256 j;
        for (uint256 i; i <= b.length; ++i) {
            if (i == b.length || b[i] == ",") {
                out[j++] = slice(csv, start, i);
                start = i + 1;
            }
        }
    }

    // ---------------------------------------------------------------- private

    bytes16 private constant _HEX = "0123456789abcdef";

    /// @dev The text of a scalar; an array, an object or an absent key reverts `type.notScalar`.
    function _scalarText(string memory json, string memory path) private pure returns (string memory s) {
        try VM.parseJsonString(json, at(path)) returns (string memory t) {
            s = t;
        } catch {
            revert BadVector("type.notScalar", at(path));
        }
    }

    /// @dev The text of a hex-encoded value, `0x` included. A text without `0x` is never a hex string: the precise
    /// rule (null, number, boolean, or a string without the prefix) is found with the untyped parse.
    function _hexText(string memory json, string memory path) private pure returns (string memory s) {
        s = _scalarText(json, path);
        bytes memory b = bytes(s);
        if (b.length >= 2 && b[0] == "0" && b[1] == "x") return s;
        _requireString(json, path, s);
        revert BadVector("hex.prefix", at(path));
    }

    /// @dev Reverts unless the scalar at `path`, whose text is `s`, is a JSON string.
    function _requireString(string memory json, string memory path, string memory s) private pure {
        bytes memory b = bytes(s);
        if (b.length >= 2 && b[0] == "0" && b[1] == "x") return;
        bytes memory inner = VM.parseJson(json, at(path));
        // Numbers, booleans and null encode in one word; a non-hex string never does.
        if (inner.length != 32) return;
        revert BadVector(_typeRule(inner, s), at(path));
    }

    /// @dev The rule broken by a one-word scalar (`inner.length == 32`) whose text is `s`; a longer encoding is a
    /// string where another type was due.
    function _typeRule(bytes memory inner, string memory s) private pure returns (string memory) {
        if (inner.length != 32) return "type.string";
        if (_eq(s, "null") && abi.decode(inner, (uint256)) == 0) return "null";
        if (_eq(s, "true") || _eq(s, "false")) return "type.bool";
        return "type.number";
    }

    function _nibble(uint8 c, string memory path) private pure returns (uint256) {
        if (c >= 0x30 && c <= 0x39) return c - 0x30;
        if (c >= 0x61 && c <= 0x66) return c - 0x57;
        if (c >= 0x41 && c <= 0x46) revert BadVector("hex.case", at(path));
        revert BadVector("hex.char", at(path));
    }

    function _eq(string memory a, string memory b) private pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }

    function _contains(string[] memory set, string memory s) private pure returns (bool) {
        for (uint256 i; i < set.length; ++i) {
            if (_eq(set[i], s)) return true;
        }
        return false;
    }

    function _elements(bytes memory b, uint256 i, string memory key)
        private
        pure
        returns (uint256[] memory starts, uint256[] memory ends)
    {
        if (i >= b.length || b[i] != "[") revert BadVector("doc.notArray", string.concat(".", key));
        uint256 cap = 64;
        starts = new uint256[](cap);
        ends = new uint256[](cap);
        uint256 n;
        i = _ws(b, i + 1);
        if (i < b.length && b[i] == "]") return (_truncate(starts, 0), _truncate(ends, 0));
        while (true) {
            if (n == cap) {
                cap *= 2;
                starts = _grow(starts, cap);
                ends = _grow(ends, cap);
            }
            starts[n] = i;
            i = _skipValue(b, i);
            ends[n] = i;
            ++n;
            i = _ws(b, i);
            if (i >= b.length) revert BadVector("doc.truncated", "$");
            if (b[i] == "]") break;
            if (b[i] != ",") revert BadVector("doc.syntax", "$");
            i = _ws(b, i + 1);
        }
        return (_truncate(starts, n), _truncate(ends, n));
    }

    function _grow(uint256[] memory a, uint256 cap) private pure returns (uint256[] memory out) {
        out = new uint256[](cap);
        for (uint256 i; i < a.length; ++i) {
            out[i] = a[i];
        }
    }

    function _truncate(uint256[] memory a, uint256 n) private pure returns (uint256[] memory) {
        assembly ("memory-safe") {
            mstore(a, n)
        }
        return a;
    }

    function _hashRange(bytes memory b, uint256 start, uint256 end) private pure returns (bytes32 h) {
        assembly ("memory-safe") {
            h := keccak256(add(add(b, 0x20), start), sub(end, start))
        }
    }

    /// @dev First index at or after `i` that is not JSON whitespace.
    function _ws(bytes memory b, uint256 i) private pure returns (uint256) {
        while (i < b.length) {
            bytes1 c = b[i];
            if (c != " " && c != "\n" && c != "\r" && c != "\t") break;
            ++i;
        }
        return i;
    }

    /// @dev `b[i]` opens a string; returns the index after its closing quote.
    function _skipString(bytes memory b, uint256 i) private pure returns (uint256 j) {
        uint256 len = b.length;
        uint256 bad;
        assembly ("memory-safe") {
            let base := add(b, 0x20)
            j := add(i, 1)
            for {} 1 {} {
                if iszero(lt(j, len)) {
                    bad := 1
                    break
                }
                let c := byte(0, mload(add(base, j)))
                if eq(c, 0x22) {
                    j := add(j, 1)
                    break
                }
                switch eq(c, 0x5c)
                case 1 { j := add(j, 2) }
                default { j := add(j, 1) }
            }
        }
        if (bad != 0) revert BadVector("doc.truncated", "$");
    }

    /// @dev `b[i]` starts a JSON value; returns the index after it.
    function _skipValue(bytes memory b, uint256 i) private pure returns (uint256) {
        if (i >= b.length) revert BadVector("doc.truncated", "$");
        bytes1 c = b[i];
        if (c == '"') return _skipString(b, i);
        if (c == "{" || c == "[") {
            uint256 depth;
            while (i < b.length) {
                c = b[i];
                if (c == '"') {
                    i = _skipString(b, i);
                    continue;
                }
                if (c == "{" || c == "[") {
                    ++depth;
                } else if (c == "}" || c == "]") {
                    --depth;
                    if (depth == 0) return i + 1;
                }
                ++i;
            }
            revert BadVector("doc.truncated", "$");
        }
        while (i < b.length) {
            c = b[i];
            if (c == "," || c == "}" || c == "]" || c == " " || c == "\n" || c == "\r" || c == "\t") break;
            ++i;
        }
        return i;
    }
}

/// @notice Consistency rules of the schema v3 objects (schema §3, §4.1-§4.2, «Reader consistency rules»): the
/// fields an oracle derives from others must agree with them. A broken rule reverts `BadVector("inconsistent.<rule>",
/// path)` at the path of the field. Every function takes the JSON of a vector and the path of the object; the types
/// of the fields it reads are checked by `VectorReader` on the way.
library VectorV3 {
    uint256 internal constant PQ_SIG_BYTES = 7889;

    /// @dev The `bytes32[4]` at `path`.
    function words4(string memory json, string memory path) internal pure returns (bytes32[4] memory out) {
        bytes32[] memory a = VectorReader.readBytes32Array(json, path, 4);
        for (uint256 i; i < 4; ++i) {
            out[i] = a[i];
        }
    }

    function reserveMask(bytes32[4] memory v, bytes32[4] memory w) internal pure returns (uint256 m) {
        for (uint256 i; i < 4; ++i) {
            if (v[i] == 0 && w[i] != 0) m |= 1 << i;
        }
    }

    function newKeyMask(bytes32[4] memory v, bytes32[4] memory w) internal pure returns (uint256 m) {
        for (uint256 j; j < 4; ++j) {
            if (w[j] != 0 && w[j] != v[0] && w[j] != v[1] && w[j] != v[2] && w[j] != v[3]) m |= 1 << j;
        }
    }

    function nonzeroMask(bytes32[4] memory k) internal pure returns (uint256 m) {
        for (uint256 j; j < 4; ++j) {
            if (k[j] != 0) m |= 1 << j;
        }
    }

    /// @notice The PqSig array at `path` has one element per set bit of `mask`, with index = that bit, increasing.
    function checkProofList(string memory json, string memory path, uint256 mask, string memory rule) internal view {
        uint256 n = VectorReader.objectArrayLength(json, path);
        uint256 k;
        for (uint256 i; i < 4; ++i) {
            if (mask & (1 << i) == 0) continue;
            if (k >= n) revert BadVector(rule, VectorReader.at(path));
            string memory q = VectorReader.index(path, k);
            if (VectorReader.readUint(json, VectorReader.child(q, "index"), 8) != i) {
                revert BadVector(rule, VectorReader.child(q, "index"));
            }
            ++k;
        }
        if (k != n) revert BadVector(rule, VectorReader.at(path));
    }

    /// @notice A stored mask equals the recomputed one.
    function checkMask(string memory json, string memory path, uint256 recomputed, string memory rule) internal pure {
        if (VectorReader.readUint(json, path, 8) != recomputed) revert BadVector(rule, VectorReader.at(path));
    }

    /// @notice UpdateBlock: oldPqOpening present iff op 4; reserveProofs empty for op 1-3 and one per bit of
    /// reserveMask(oldPqOpening.keyIds, newKeyIds) for op 4.
    function checkUpdateBlock(string memory json, string memory p) internal view {
        uint256 op = VectorReader.readUint(json, VectorReader.child(p, "op"), 8);
        string memory oldp = VectorReader.child(p, "oldPqOpening");
        bool present = VectorReader.requireKeysOrNull(json, oldp, "pqEpoch,keyIds,pqRoot");
        string memory proofs = VectorReader.child(p, "reserveProofs");
        if (op != 4) {
            if (present) revert BadVector("inconsistent.oldPqOpening", VectorReader.at(oldp));
            if (VectorReader.objectArrayLength(json, proofs) != 0) {
                revert BadVector("inconsistent.reserveProofs", VectorReader.at(proofs));
            }
            return;
        }
        if (!present) revert BadVector("inconsistent.oldPqOpening", VectorReader.at(oldp));
        bytes32[4] memory v = words4(json, VectorReader.child(oldp, "keyIds"));
        bytes32[4] memory w = words4(json, VectorReader.child(p, "newKeyIds"));
        checkProofList(json, proofs, reserveMask(v, w), "inconsistent.reserveProofs");
    }

    /// @notice codec.reserveTail value: mask = reserveMask(V, W), proofs by the mask.
    function checkReserveTail(string memory json, string memory p) internal view {
        bytes32[4] memory v = words4(json, VectorReader.child(VectorReader.child(p, "oldPqOpening"), "keyIds"));
        bytes32[4] memory w = words4(json, VectorReader.child(p, "newKeyIds"));
        uint256 m = reserveMask(v, w);
        checkMask(json, VectorReader.child(p, "mask"), m, "inconsistent.mask");
        checkProofList(json, VectorReader.child(p, "proofs"), m, "inconsistent.proofs");
    }

    /// @notice One BirthCurveProof: slotHash = slotHash(kind, key) and sig.kind = kind.
    function checkCurveProof(string memory json, string memory q) internal pure {
        uint256 kind = VectorReader.readUint(json, VectorReader.child(q, "kind"), 8);
        if (kind < 1 || kind > 4) {
            revert BadVector("enum.value", VectorReader.child(q, "kind"));
        }
        bytes memory key = VectorReader.readBytesK(json, VectorReader.child(q, "key"), kind <= 2 ? 64 : 20);
        bytes32 sh = VectorReader.readBytes32(json, VectorReader.child(q, "slotHash"));
        if (sh != keccak256(abi.encodePacked(uint8(kind), key))) {
            revert BadVector("inconsistent.slotHash", VectorReader.child(q, "slotHash"));
        }
        string memory kp = VectorReader.child(VectorReader.child(q, "sig"), "kind");
        if (VectorReader.readUint(json, kp, 8) != kind) revert BadVector("inconsistent.sigKind", kp);
    }

    /// @notice BirthSegment: curveProofs length = opening.n; each curve proof consistent; pqMask =
    /// nonzeroMask(opening.keyIds); pqProofs by pqMask. Returns the encoded length of the segment.
    function checkBirthSegment(string memory json, string memory p) internal view returns (uint256 len) {
        string memory op = VectorReader.child(p, "opening");
        uint256 n = VectorReader.readUint(json, VectorReader.child(op, "n"), 8);
        string memory cps = VectorReader.child(p, "curveProofs");
        if (VectorReader.objectArrayLength(json, cps) != n) revert BadVector("inconsistent.curveProofs", cps);
        len = n == 0 ? (1 + 4 + 128 + 32 + 84) : (1 + 32 * n + 4 + 128 + 32);
        for (uint256 j; j < n; ++j) {
            string memory q = VectorReader.index(cps, j);
            checkCurveProof(json, q);
            len += curveProofLength(json, q);
        }
        uint256 m = nonzeroMask(words4(json, VectorReader.child(op, "keyIds")));
        checkMask(json, VectorReader.child(p, "pqMask"), m, "inconsistent.pqMask");
        checkProofList(json, VectorReader.child(p, "pqProofs"), m, "inconsistent.pqProofs");
        for (uint256 i; i < 4; ++i) {
            if (m & (1 << i) != 0) len += PQ_SIG_BYTES;
        }
    }

    /// @notice The encoded length of one BirthCurveProof: kind(1) || key || CurveSig(kind).
    function curveProofLength(string memory json, string memory q) internal pure returns (uint256) {
        uint256 keyLen = VectorReader.readBytes(json, VectorReader.child(q, "key")).length;
        string memory sp = VectorReader.child(q, "sig");
        uint256 ad = VectorReader.readBytes(json, VectorReader.child(sp, "authenticatorData")).length;
        uint256 cf = VectorReader.readBytes(json, VectorReader.child(sp, "clientDataFields")).length;
        uint256 kind = VectorReader.readUint(json, VectorReader.child(q, "kind"), 8);
        uint256 sigLen = kind == 2 ? 1 + ad + 2 + cf + 64 : 64;
        return 1 + keyLen + sigLen;
    }

    /// @notice codec.entryPrefix: birthLen = the encoded length of birth (0 iff birth is null); accountDataOffset =
    /// pre.offset + 34 + birthLen; expected.end = accountDataOffset. `v` is the vector, `p` the path of the value.
    function checkEntryPrefix(string memory json, string memory p, uint256 offset, uint256 end) internal view {
        uint256 birthLen = VectorReader.readUint(json, VectorReader.child(p, "birthLen"), 16);
        string memory bp = VectorReader.child(p, "birth");
        uint256 encoded = VectorReader.isNull(json, bp) ? 0 : checkBirthSegment(json, bp);
        if (encoded != birthLen) revert BadVector("inconsistent.birthLen", VectorReader.child(p, "birthLen"));
        string memory ap = VectorReader.child(p, "accountDataOffset");
        if (VectorReader.readUint(json, ap, 32) != offset + 34 + birthLen) {
            revert BadVector("inconsistent.accountDataOffset", ap);
        }
        if (end != offset + 34 + birthLen) revert BadVector("inconsistent.end", ".expected.end");
    }

    /// @notice Certificate: exactly one opening, as modePq says; newMask = newKeyMask(opening keyIds, newKeyIds);
    /// proofs by newMask.
    function checkCertificate(string memory json, string memory p) internal view {
        bool modePq = VectorReader.readBool(json, VectorReader.child(p, "modePq"));
        string memory hp = VectorReader.child(p, "hashOpening");
        string memory qp = VectorReader.child(p, "pqOpening");
        bool hasHash = !VectorReader.isNull(json, hp);
        bool hasPq = !VectorReader.isNull(json, qp);
        if (hasHash == modePq) revert BadVector("inconsistent.opening", VectorReader.at(hp));
        if (hasPq != modePq) revert BadVector("inconsistent.opening", VectorReader.at(qp));
        bytes32[4] memory v = words4(json, VectorReader.child(modePq ? qp : hp, "keyIds"));
        bytes32[4] memory w = words4(json, VectorReader.child(p, "newKeyIds"));
        uint256 m = newKeyMask(v, w);
        checkMask(json, VectorReader.child(p, "newMask"), m, "inconsistent.newMask");
        checkProofList(json, VectorReader.child(p, "proofs"), m, "inconsistent.proofs");
    }

    /// @notice codec.pqProofs: the proofs follow pre.mask.
    function checkPqProofs(string memory json, string memory p, uint256 mask) internal view {
        checkProofList(json, VectorReader.child(p, "proofs"), mask, "inconsistent.proofs");
    }

    /// @notice codec.birthCurveProofs: the proofs count is pre.n, each one consistent.
    function checkCurveProofs(string memory json, string memory p, uint256 n) internal view {
        string memory cps = VectorReader.child(p, "proofs");
        if (VectorReader.objectArrayLength(json, cps) != n) revert BadVector("inconsistent.curveProofs", cps);
        for (uint256 j; j < n; ++j) {
            checkCurveProof(json, VectorReader.index(cps, j));
        }
    }

    /// @notice codec.userOpSplit: expected.end = prefixLength.
    function checkUserOpSplit(string memory json, string memory p, uint256 end) internal pure {
        if (end != VectorReader.readUint(json, VectorReader.child(p, "prefixLength"), 32)) {
            revert BadVector("inconsistent.end", ".expected.end");
        }
    }
}
