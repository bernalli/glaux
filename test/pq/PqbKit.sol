// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// SLH budget (maximum real SLH verifications): this file runs none by itself and none in its setUp. A replay entry
// executes the steps of one vector, whose declared total is at most 64; each test file declares its own maximum per
// test and per setUp.

import {voteFor} from "../lib/Vote.sol";
import {Vm, VmSafe} from "forge-std/Vm.sol";
import {GlauxTestBase} from "../base/GlauxTestBase.sol";
import {GlauxRef} from "../lib/GlauxEncoder.sol";
import {ISlhVerifier} from "../slh/SlhTestBase.sol";
import {PqbVectorPins} from "./PqbVectorPins.sol";

/// @notice A document that the reader of the kit refuses, with the cause.
error PqbRejected(string reason);

/// @dev A parsed JSON document: its bytes and the table of its nodes (two words per node, node 0 unused).
struct Json {
    bytes text;
    uint256[] nodes;
}

/// @notice Strict JSON reader: every value keeps its type and its position in the text.
/// @dev The vector reader is the executable form of the schema, and it tells an integer from a string, refuses a
/// repeated key and refuses text after the document. This library gives the kit the same distinctions: objects
/// refuse repeated keys (compared after decoding the escapes), numbers are INT only without fraction or exponent,
/// strings are valid UTF-8 without raw control characters, and every escape is checked. One deliberate limit: the
/// document is UTF-8 without a byte order mark; UTF-16 and UTF-32 documents are refused.
library PqbJson {
    uint256 internal constant OBJ = 1;
    uint256 internal constant ARR = 2;
    uint256 internal constant STR = 3;
    uint256 internal constant INT = 4;
    uint256 internal constant FLOAT = 5;
    uint256 internal constant TRUE = 6;
    uint256 internal constant FALSE = 7;
    uint256 internal constant NULL = 8;

    uint256 private constant M32 = 0xffffffff;
    uint256 private constant M40 = 0xffffffffff;
    uint256 private constant HIGHS = 0x8080808080808080808080808080808080808080808080808080808080808080;
    uint256 private constant ONES = 0x0101010101010101010101010101010101010101010101010101010101010101;

    // Node word 0: kind [0,8) | start [8,48) | end [48,88) | first child [88,120) | next sibling [120,152)
    // | children [152,184) | value has an escape (184) | some key has an escape (185).
    // Node word 1: key start [0,40) | key end [40,80) | key has an escape (80) | has a key (81).

    // ------------------------------------------------------------------------------------------------- parsing

    /// @notice Parses `source` or reverts with PqbRejected.
    /// @dev The node table grows in place at the end of memory: no helper allocates while the parser runs.
    function parse(bytes memory source) internal pure returns (Json memory j) {
        uint256[] memory nodes;
        assembly {
            nodes := mload(0x40)
            mstore(nodes, 2)
            mstore(add(nodes, 32), 0)
            mstore(add(nodes, 64), 0)
            mstore(0x40, add(nodes, 96))
        }
        uint256 p = _ws(source, 0);
        (p,) = _value(source, p, nodes, 0);
        p = _ws(source, p);
        if (p != source.length) revert PqbRejected("json: extra data");
        j.text = source;
        j.nodes = nodes;
        _escapedKeys(j);
    }

    function _at(bytes memory t, uint256 p) private pure returns (uint256 c) {
        if (p >= t.length) return 256;
        assembly ("memory-safe") {
            c := byte(0, mload(add(add(t, 32), p)))
        }
    }

    function _ws(bytes memory t, uint256 p) private pure returns (uint256 q) {
        assembly ("memory-safe") {
            q := p
            for { let n := mload(t) } lt(q, n) { q := add(q, 1) } {
                let c := byte(0, mload(add(add(t, 32), q)))
                if iszero(or(or(eq(c, 0x20), eq(c, 0x0a)), or(eq(c, 0x0d), eq(c, 0x09)))) { break }
            }
        }
    }

    function _push(uint256[] memory nodes, uint256 w0) private pure returns (uint256 id) {
        assembly {
            let n := mload(nodes)
            id := shr(1, n)
            let q := add(add(nodes, 32), shl(5, n))
            mstore(q, w0)
            mstore(add(q, 32), 0)
            mstore(nodes, add(n, 2))
            mstore(0x40, add(q, 64))
        }
    }

    /// @dev True when the `len` bytes at `p` are the first `len` bytes of `lit`.
    function _lit(bytes memory t, uint256 p, bytes32 lit, uint256 len) private pure returns (bool ok) {
        if (p + len > t.length) return false;
        assembly ("memory-safe") {
            let shift := sub(256, shl(3, len))
            ok := eq(shr(shift, mload(add(add(t, 32), p))), shr(shift, lit))
        }
    }

    function _digit(uint256 c) private pure returns (bool) {
        return c >= 0x30 && c <= 0x39;
    }

    function _value(bytes memory t, uint256 p, uint256[] memory nodes, uint256 depth)
        private
        pure
        returns (uint256, uint256)
    {
        if (depth > 32) revert PqbRejected("json: nesting too deep");
        uint256 c = _at(t, p);
        if (c == 0x7b) return _object(t, p, nodes, depth);
        if (c == 0x5b) return _array(t, p, nodes, depth);
        if (c == 0x22) {
            (uint256 e, uint256 esc) = _string(t, p + 1);
            return (e + 1, _push(nodes, STR | ((p + 1) << 8) | (e << 48) | (esc << 184)));
        }
        if (c == 0x2d || _digit(c)) return _number(t, p, nodes);
        if (_lit(t, p, "true", 4)) return (p + 4, _push(nodes, TRUE | (p << 8) | ((p + 4) << 48)));
        if (_lit(t, p, "false", 5)) return (p + 5, _push(nodes, FALSE | (p << 8) | ((p + 5) << 48)));
        if (_lit(t, p, "null", 4)) return (p + 4, _push(nodes, NULL | (p << 8) | ((p + 4) << 48)));
        if (_lit(t, p, "NaN", 3)) return (p + 3, _push(nodes, FLOAT | (p << 8) | ((p + 3) << 48)));
        if (_lit(t, p, "Infinity", 8)) return (p + 8, _push(nodes, FLOAT | (p << 8) | ((p + 8) << 48)));
        revert PqbRejected("json: unexpected character");
    }

    function _number(bytes memory t, uint256 p, uint256[] memory nodes) private pure returns (uint256, uint256) {
        uint256 s = p;
        uint256 kind = INT;
        if (_at(t, p) == 0x2d) {
            p++;
            if (_lit(t, p, "Infinity", 8)) return (p + 8, _push(nodes, FLOAT | (s << 8) | ((p + 8) << 48)));
        }
        uint256 c = _at(t, p);
        if (c == 0x30) {
            p++;
        } else if (c >= 0x31 && c <= 0x39) {
            while (_digit(_at(t, p))) p++;
        } else {
            revert PqbRejected("json: invalid number");
        }
        if (_at(t, p) == 0x2e && _digit(_at(t, p + 1))) {
            kind = FLOAT;
            p++;
            while (_digit(_at(t, p))) p++;
        }
        c = _at(t, p);
        if (c == 0x65 || c == 0x45) {
            uint256 q = p + 1;
            c = _at(t, q);
            if (c == 0x2b || c == 0x2d) q++;
            if (_digit(_at(t, q))) {
                kind = FLOAT;
                p = q;
                while (_digit(_at(t, p))) p++;
            }
        }
        return (p, _push(nodes, kind | (s << 8) | (p << 48)));
    }

    /// @dev True when none of the 32 bytes of `w` is a quote, a backslash, a control character or above 0x7f.
    function _clean(uint256 w) private pure returns (bool ok) {
        assembly ("memory-safe") {
            let a := xor(w, mul(ONES, 0x22))
            let b := xor(w, mul(ONES, 0x5c))
            let bad := or(and(w, HIGHS), and(and(sub(w, mul(ONES, 0x20)), not(w)), HIGHS))
            bad := or(bad, and(and(sub(a, ONES), not(a)), HIGHS))
            bad := or(bad, and(and(sub(b, ONES), not(b)), HIGHS))
            ok := iszero(bad)
        }
    }

    /// @dev Scans a string body from `p`; returns the position of its closing quote and whether it has an escape.
    /// Plain ASCII runs are skipped 32 bytes at a time, then byte by byte up to the next special byte.
    function _string(bytes memory t, uint256 p) private pure returns (uint256, uint256 esc) {
        uint256 n = t.length;
        for (;;) {
            uint256 c;
            assembly ("memory-safe") {
                let base := add(t, 32)
                for {} 1 {} {
                    if iszero(gt(add(p, 32), n)) {
                        let w := mload(add(base, p))
                        let a := xor(w, mul(ONES, 0x22))
                        let b := xor(w, mul(ONES, 0x5c))
                        let bad := or(and(w, HIGHS), and(and(sub(w, mul(ONES, 0x20)), not(w)), HIGHS))
                        bad := or(bad, and(and(sub(a, ONES), not(a)), HIGHS))
                        bad := or(bad, and(and(sub(b, ONES), not(b)), HIGHS))
                        if iszero(bad) {
                            p := add(p, 32)
                            continue
                        }
                    }
                    for {} 1 {} {
                        c := 256
                        if lt(p, n) { c := byte(0, mload(add(base, p))) }
                        if or(or(lt(c, 0x20), gt(c, 0x7f)), or(eq(c, 0x22), eq(c, 0x5c))) { break }
                        p := add(p, 1)
                    }
                    break
                }
            }
            if (c == 0x22) return (p, esc);
            if (c == 256) revert PqbRejected("json: unterminated string");
            if (c < 0x20) revert PqbRejected("json: control character in a string");
            if (c == 0x5c) {
                esc = 1;
                p = _escape(t, p + 1);
            } else {
                p = _utf8(t, p, c);
            }
        }
        return (p, esc);
    }

    function _hexDigit(uint256 c) private pure returns (bool) {
        return _digit(c) || (c >= 0x61 && c <= 0x66) || (c >= 0x41 && c <= 0x46);
    }

    function _escape(bytes memory t, uint256 p) private pure returns (uint256) {
        uint256 c = _at(t, p);
        if (c == 0x75) {
            for (uint256 i = 1; i <= 4; i++) {
                if (!_hexDigit(_at(t, p + i))) revert PqbRejected("json: invalid unicode escape");
            }
            return p + 5;
        }
        if (c == 0x22 || c == 0x5c || c == 0x2f || c == 0x62 || c == 0x66 || c == 0x6e || c == 0x72 || c == 0x74) {
            return p + 1;
        }
        revert PqbRejected("json: invalid escape");
    }

    function _cont(bytes memory t, uint256 p, uint256 lo, uint256 hi) private pure returns (bool) {
        uint256 c = _at(t, p);
        return c >= lo && c <= hi;
    }

    /// @dev One multi-byte UTF-8 sequence; encoded surrogates pass, as in the reader of the vectors.
    function _utf8(bytes memory t, uint256 p, uint256 c) private pure returns (uint256) {
        bool ok;
        uint256 size;
        if (c >= 0xc2 && c <= 0xdf) {
            (ok, size) = (_cont(t, p + 1, 0x80, 0xbf), 2);
        } else if (c >= 0xe0 && c <= 0xef) {
            ok = _cont(t, p + 1, c == 0xe0 ? 0xa0 : 0x80, 0xbf) && _cont(t, p + 2, 0x80, 0xbf);
            size = 3;
        } else if (c >= 0xf0 && c <= 0xf4) {
            ok = _cont(t, p + 1, c == 0xf0 ? 0x90 : 0x80, c == 0xf4 ? 0x8f : 0xbf) && _cont(t, p + 2, 0x80, 0xbf)
                && _cont(t, p + 3, 0x80, 0xbf);
            size = 4;
        }
        if (!ok) revert PqbRejected("json: invalid UTF-8");
        return p + size;
    }

    function _object(bytes memory t, uint256 p, uint256[] memory nodes, uint256 depth)
        private
        pure
        returns (uint256, uint256 id)
    {
        id = _push(nodes, OBJ | (p << 8));
        p = _ws(t, p + 1);
        // acc: children [0,32) | previous child [32,64) | some key has an escape (64)
        uint256 acc;
        if (_at(t, p) == 0x7d) {
            p++;
        } else {
            for (;;) {
                (p, acc) = _member(t, p, nodes, depth, id, acc);
                uint256 c = _at(t, p);
                p++;
                if (c == 0x7d) break;
                if (c != 0x2c) revert PqbRejected("json: expected a comma or a closing brace");
                p = _ws(t, p);
            }
        }
        nodes[2 * id] |= (p << 48) | ((acc & M32) << 152) | ((acc >> 64) << 185);
        return (p, id);
    }

    function _member(bytes memory t, uint256 p, uint256[] memory nodes, uint256 depth, uint256 id, uint256 acc)
        private
        pure
        returns (uint256, uint256)
    {
        if (_at(t, p) != 0x22) revert PqbRejected("json: expected a key");
        (uint256 ke, uint256 kesc) = _string(t, p + 1);
        uint256 key = (p + 1) | (ke << 40) | (kesc << 80) | (1 << 81);
        p = _ws(t, ke + 1);
        if (_at(t, p) != 0x3a) revert PqbRejected("json: expected a colon");
        uint256 child;
        (p, child) = _value(t, _ws(t, p + 1), nodes, depth + 1);
        nodes[2 * child + 1] = key;
        uint256 prev = (acc >> 32) & M32;
        if (prev == 0) {
            nodes[2 * id] |= child << 88;
        } else {
            nodes[2 * prev] |= child << 120;
            if (kesc == 0) _unique(t, nodes, id, child);
        }
        return (_ws(t, p), ((acc & ~(M32 << 32)) + 1) | (child << 32) | (kesc << 64));
    }

    /// @dev The key of `child` differs from the raw key of every earlier member of `id`.
    function _unique(bytes memory t, uint256[] memory nodes, uint256 id, uint256 child) private pure {
        uint256 key = nodes[2 * child + 1];
        uint256 ks = key & M40;
        uint256 len = ((key >> 40) & M40) - ks;
        for (uint256 other = (nodes[2 * id] >> 88) & M32; other != child; other = (nodes[2 * other] >> 120) & M32) {
            uint256 k2 = nodes[2 * other + 1];
            uint256 s2 = k2 & M40;
            if (((k2 >> 40) & M40) - s2 != len) continue;
            bool same;
            assembly ("memory-safe") {
                same := eq(keccak256(add(add(t, 32), ks), len), keccak256(add(add(t, 32), s2), len))
            }
            if (same) revert PqbRejected("json: duplicate key");
        }
    }

    function _array(bytes memory t, uint256 p, uint256[] memory nodes, uint256 depth)
        private
        pure
        returns (uint256, uint256 id)
    {
        id = _push(nodes, ARR | (p << 8));
        p = _ws(t, p + 1);
        uint256 n;
        uint256 prev;
        if (_at(t, p) == 0x5d) {
            p++;
        } else {
            for (;;) {
                uint256 child;
                (p, child) = _value(t, p, nodes, depth + 1);
                if (prev == 0) nodes[2 * id] |= child << 88;
                else nodes[2 * prev] |= child << 120;
                prev = child;
                n++;
                p = _ws(t, p);
                uint256 c = _at(t, p);
                p++;
                if (c == 0x5d) break;
                if (c != 0x2c) revert PqbRejected("json: expected a comma or a closing bracket");
                p = _ws(t, p);
            }
        }
        nodes[2 * id] |= (p << 48) | (n << 152);
        return (p, id);
    }

    /// @dev Objects with an escaped key: the decoded keys must differ too.
    function _escapedKeys(Json memory j) private pure {
        uint256 total = j.nodes.length / 2;
        for (uint256 id = 1; id < total; id++) {
            uint256 w = j.nodes[2 * id];
            if (w & 0xff != OBJ || (w >> 185) & 1 == 0) continue;
            for (uint256 a = first(j, id); a != 0; a = next(j, a)) {
                bytes32 ka = keccak256(keyOf(j, a));
                for (uint256 b = next(j, a); b != 0; b = next(j, b)) {
                    if (keccak256(keyOf(j, b)) == ka) revert PqbRejected("json: duplicate key");
                }
            }
        }
    }

    // ------------------------------------------------------------------------------------------------ decoding

    function _hex4(bytes memory t, uint256 p) private pure returns (uint256 v) {
        for (uint256 i = 0; i < 4; i++) {
            uint256 c = _at(t, p + i);
            v = (v << 4) | (c <= 0x39 ? c - 0x30 : (c | 0x20) - 0x57);
        }
    }

    function _put(bytes memory out, uint256 n, uint256 cp) private pure returns (uint256) {
        if (cp < 0x80) {
            out[n++] = bytes1(uint8(cp));
        } else if (cp < 0x800) {
            out[n++] = bytes1(uint8(0xc0 | (cp >> 6)));
            out[n++] = bytes1(uint8(0x80 | (cp & 0x3f)));
        } else if (cp < 0x10000) {
            out[n++] = bytes1(uint8(0xe0 | (cp >> 12)));
            out[n++] = bytes1(uint8(0x80 | ((cp >> 6) & 0x3f)));
            out[n++] = bytes1(uint8(0x80 | (cp & 0x3f)));
        } else {
            out[n++] = bytes1(uint8(0xf0 | (cp >> 18)));
            out[n++] = bytes1(uint8(0x80 | ((cp >> 12) & 0x3f)));
            out[n++] = bytes1(uint8(0x80 | ((cp >> 6) & 0x3f)));
            out[n++] = bytes1(uint8(0x80 | (cp & 0x3f)));
        }
        return n;
    }

    function _simple(uint256 c) private pure returns (uint256) {
        if (c == 0x62) return 0x08;
        if (c == 0x66) return 0x0c;
        if (c == 0x6e) return 0x0a;
        if (c == 0x72) return 0x0d;
        if (c == 0x74) return 0x09;
        return c;
    }

    /// @dev The string body [s, e) with its escapes decoded to UTF-8 (a surrogate pair gives one code point).
    function _decoded(bytes memory t, uint256 s, uint256 e, bool esc) private pure returns (bytes memory out) {
        out = new bytes(e - s);
        if (!esc) {
            assembly ("memory-safe") {
                mcopy(add(out, 32), add(add(t, 32), s), sub(e, s))
            }
            return out;
        }
        uint256 n;
        uint256 p = s;
        while (p < e) {
            uint256 c = _at(t, p);
            if (c != 0x5c) {
                out[n++] = bytes1(uint8(c));
                p++;
                continue;
            }
            c = _at(t, p + 1);
            if (c != 0x75) {
                out[n++] = bytes1(uint8(_simple(c)));
                p += 2;
                continue;
            }
            uint256 cp = _hex4(t, p + 2);
            p += 6;
            if (cp >= 0xd800 && cp < 0xdc00 && p + 6 <= e && _at(t, p) == 0x5c && _at(t, p + 1) == 0x75) {
                uint256 low = _hex4(t, p + 2);
                if (low >= 0xdc00 && low < 0xe000) {
                    cp = 0x10000 + ((cp - 0xd800) << 10) + (low - 0xdc00);
                    p += 6;
                }
            }
            n = _put(out, n, cp);
        }
        assembly ("memory-safe") {
            mstore(out, n)
        }
    }

    /// @dev Bytes of the canonical lowercase "0x" string held in src[from, to). False for any other text.
    function unhex(bytes memory src, uint256 from, uint256 to) internal pure returns (bool ok, bytes memory out) {
        uint256 n = to - from;
        if (n < 2 || n & 1 == 1 || _at(src, from) != 0x30 || _at(src, from + 1) != 0x78) return (false, out);
        uint256 len = (n - 2) / 2;
        out = new bytes(len + 32);
        assembly ("memory-safe") {
            mstore(out, len)
            let s := add(add(src, 34), from)
            let d := add(out, 32)
            let end := add(d, len)
            ok := 1
            // 32 characters at a time: every one in '0'..'9' or 'a'..'f', then nibbles packed into 16 bytes.
            for {} iszero(gt(add(d, 16), end)) {} {
                let x := mload(s)
                let lo := and(x, mul(ONES, 127))
                let nx := not(x)
                let dig := and(and(sub(mul(ONES, 185), lo), nx), add(lo, mul(ONES, 80)))
                let alpha := and(and(sub(mul(ONES, 230), lo), nx), add(lo, mul(ONES, 31)))
                if iszero(eq(and(or(dig, alpha), HIGHS), HIGHS)) {
                    ok := 0
                    break
                }
                let z := add(and(x, mul(ONES, 0x0f)), mul(and(shr(6, x), ONES), 9))
                z := and(or(shr(4, z), z), 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff)
                z := and(or(shr(8, z), z), 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff)
                z := and(or(shr(16, z), z), 0x00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff)
                z := and(or(shr(32, z), z), 0x0000000000000000ffffffffffffffff0000000000000000ffffffffffffffff)
                z := or(shr(64, z), z)
                mstore(d, shl(128, z))
                s := add(s, 32)
                d := add(d, 16)
            }
            for {} and(ok, lt(d, end)) {} {
                let x := mload(s)
                let hi := sub(byte(0, x), 0x30)
                if gt(hi, 9) {
                    hi := sub(byte(0, x), 0x57)
                    if or(lt(hi, 10), gt(hi, 15)) { ok := 0 }
                }
                let lw := sub(byte(1, x), 0x30)
                if gt(lw, 9) {
                    lw := sub(byte(1, x), 0x57)
                    if or(lt(lw, 10), gt(lw, 15)) { ok := 0 }
                }
                mstore8(d, or(shl(4, hi), lw))
                s := add(s, 2)
                d := add(d, 1)
            }
        }
    }

    // ----------------------------------------------------------------------------------------------- accessors

    function root(Json memory) internal pure returns (uint256) {
        return 1;
    }

    function kindOf(Json memory j, uint256 id) internal pure returns (uint256) {
        return id == 0 ? 0 : j.nodes[2 * id] & 0xff;
    }

    function count(Json memory j, uint256 id) internal pure returns (uint256) {
        return (j.nodes[2 * id] >> 152) & M32;
    }

    function first(Json memory j, uint256 id) internal pure returns (uint256) {
        return (j.nodes[2 * id] >> 88) & M32;
    }

    function next(Json memory j, uint256 id) internal pure returns (uint256) {
        return (j.nodes[2 * id] >> 120) & M32;
    }

    /// @dev The whole text of the node: quotes included for a string, braces for a container.
    function span(Json memory j, uint256 id) internal pure returns (uint256 s, uint256 e) {
        uint256 w = j.nodes[2 * id];
        s = (w >> 8) & M40;
        e = (w >> 48) & M40;
        if (w & 0xff == STR) (s, e) = (s - 1, e + 1);
    }

    function keyOf(Json memory j, uint256 id) internal pure returns (bytes memory) {
        uint256 k = j.nodes[2 * id + 1];
        return _decoded(j.text, k & M40, (k >> 40) & M40, (k >> 80) & 1 == 1);
    }

    /// @dev The member of `obj` whose key is the `len` bytes of `list` at `from`, or 0. Allocates only for a key
    /// written with an escape.
    function _find(Json memory j, uint256 obj, bytes memory list, uint256 from, uint256 len)
        private
        pure
        returns (uint256 id)
    {
        bytes32 h;
        assembly ("memory-safe") {
            h := keccak256(add(add(list, 32), from), len)
        }
        bytes memory t = j.text;
        for (id = first(j, obj); id != 0; id = next(j, id)) {
            uint256 k = j.nodes[2 * id + 1];
            if ((k >> 80) & 1 == 1) {
                if (keccak256(keyOf(j, id)) == h) return id;
                continue;
            }
            uint256 ks = k & M40;
            if (((k >> 40) & M40) - ks != len) continue;
            bool same;
            assembly ("memory-safe") {
                same := eq(keccak256(add(add(t, 32), ks), len), h)
            }
            if (same) return id;
        }
    }

    /// @notice The member `name` of the object `obj`, or 0 when `obj` is not an object or has no such member.
    function get(Json memory j, uint256 obj, string memory name) internal pure returns (uint256) {
        if (kindOf(j, obj) != OBJ) return 0;
        return _find(j, obj, bytes(name), 0, bytes(name).length);
    }

    /// @notice True when `obj` is an object whose keys are exactly the space-separated `names`.
    function hasOnly(Json memory j, uint256 obj, string memory names) internal pure returns (bool) {
        if (kindOf(j, obj) != OBJ) return false;
        bytes memory list = bytes(names);
        uint256 found;
        uint256 from;
        unchecked {
            for (uint256 i = 0; i <= list.length; i++) {
                if (i < list.length && _at(list, i) != 0x20) continue;
                if (i > from) {
                    if (_find(j, obj, list, from, i - from) == 0) return false;
                    found++;
                }
                from = i + 1;
            }
        }
        return found == count(j, obj);
    }

    /// @notice The ids of the elements of the array (or the members of the object) `id`, in order.
    function items(Json memory j, uint256 id) internal pure returns (uint256[] memory out) {
        out = new uint256[](count(j, id));
        uint256 child = first(j, id);
        for (uint256 i = 0; i < out.length; i++) {
            out[i] = child;
            child = next(j, child);
        }
    }

    /// @notice The decoded text of a string node; empty for any other node.
    function str(Json memory j, uint256 id) internal pure returns (bytes memory) {
        if (kindOf(j, id) != STR) return "";
        uint256 w = j.nodes[2 * id];
        return _decoded(j.text, (w >> 8) & M40, (w >> 48) & M40, (w >> 184) & 1 == 1);
    }

    function isString(Json memory j, uint256 id, string memory value) internal pure returns (bool) {
        return kindOf(j, id) == STR && keccak256(str(j, id)) == keccak256(bytes(value));
    }

    /// @notice The value of an integer node in [0, 2^256 - 1]; false for every other node or value.
    function uintOf(Json memory j, uint256 id) internal pure returns (bool ok, uint256 v) {
        if (kindOf(j, id) != INT) return (false, 0);
        (uint256 s, uint256 e) = span(j, id);
        bytes memory t = j.text;
        if (_at(t, s) == 0x2d) return (e == s + 2 && _at(t, s + 1) == 0x30, 0);
        for (uint256 p = s; p < e; p++) {
            uint256 digit = _at(t, p) - 0x30;
            if (v > (type(uint256).max - digit) / 10) return (false, 0);
            v = v * 10 + digit;
        }
        return (true, v);
    }

    /// @notice The bytes of a canonical "0x" string node; false for every other node or text.
    function hexOf(Json memory j, uint256 id) internal pure returns (bool ok, bytes memory out) {
        if (kindOf(j, id) != STR) return (false, out);
        uint256 w = j.nodes[2 * id];
        if ((w >> 184) & 1 == 1) {
            bytes memory plain = str(j, id);
            return unhex(plain, 0, plain.length);
        }
        return unhex(j.text, (w >> 8) & M40, (w >> 48) & M40);
    }

    /// @notice The node reached from `id` by a path such as "steps[2].expected.outcome"; 0 when a part is absent.
    function path(Json memory j, uint256 id, string memory route) internal pure returns (uint256) {
        bytes memory r = bytes(route);
        uint256 p;
        while (p < r.length && id != 0) {
            if (r[p] == 0x2e) {
                p++;
            } else if (r[p] == 0x5b) {
                uint256 index;
                for (p++; r[p] != 0x5d; p++) {
                    index = index * 10 + uint8(r[p]) - 0x30;
                }
                p++;
                if (kindOf(j, id) != ARR || index >= count(j, id)) return 0;
                id = first(j, id);
                for (; index != 0; index--) {
                    id = next(j, id);
                }
            } else {
                uint256 from = p;
                while (p < r.length && r[p] != 0x2e && r[p] != 0x5b) p++;
                bytes memory name = new bytes(p - from);
                for (uint256 k = from; k < p; k++) {
                    name[k - from] = r[k];
                }
                id = get(j, id, string(name));
            }
        }
        return id;
    }

    // ------------------------------------------------------------------------------- edited copies (for tests)

    function _edit(bytes memory t, uint256 s, uint256 e, bytes memory with) private pure returns (bytes memory out) {
        out = new bytes(t.length - (e - s) + with.length);
        assembly ("memory-safe") {
            let o := add(out, 32)
            let i := add(t, 32)
            mcopy(o, i, s)
            mcopy(add(o, s), add(with, 32), mload(with))
            mcopy(add(add(o, s), mload(with)), add(i, e), sub(mload(t), e))
        }
    }

    /// @notice The document with the whole value of node `id` replaced by the JSON text `with`.
    function replaced(Json memory j, uint256 id, bytes memory with) internal pure returns (bytes memory) {
        (uint256 s, uint256 e) = span(j, id);
        return _edit(j.text, s, e, with);
    }

    /// @notice The document with the member `"name": value` added at the head of the object `obj`.
    function withMember(Json memory j, uint256 obj, string memory name, bytes memory value)
        internal
        pure
        returns (bytes memory)
    {
        (uint256 s,) = span(j, obj);
        bytes memory member = abi.encodePacked('"', name, '":', value, count(j, obj) == 0 ? "" : ",");
        return _edit(j.text, s + 1, s + 1, member);
    }

    /// @notice The document without the member (or the array element) `id` of the container `parent`.
    function without(Json memory j, uint256 parent, uint256 id) internal pure returns (bytes memory) {
        (uint256 s, uint256 e) = span(j, id);
        if (kindOf(j, parent) == OBJ) s = (j.nodes[2 * id + 1] & M40) - 1;
        bytes memory t = j.text;
        if (next(j, id) != 0) {
            (uint256 following,) = span(j, next(j, id));
            if (kindOf(j, parent) == OBJ) following = (j.nodes[2 * next(j, id) + 1] & M40) - 1;
            return _edit(t, s, following, "");
        }
        if (first(j, parent) != id) {
            while (_at(t, s - 1) != 0x2c) s--;
            s--;
        }
        return _edit(t, s, e, "");
    }
}

/// @dev HashOpening: n(1) || slotHash x n || pqEpoch(4) || keyId x 4 || salt(32), with its derived root, X and c.
struct HashOpen {
    uint8 n;
    bytes32[4] slotHashes;
    uint32 pqEpoch;
    bytes32[4] keyIds;
    bytes32 salt;
    bytes32 pqRoot;
    bytes32 x;
    bytes32 c;
    uint256 end;
}

/// @dev PqOpening: pqEpoch(4) || keyId x 4, with its derived root.
struct PqOpen {
    uint32 pqEpoch;
    bytes32[4] keyIds;
    bytes32 pqRoot;
}

/// @dev Compact Calls, element by element, with the callsHash of spec §5.7.
struct CallList {
    address[] to;
    uint256[] amount;
    uint256[] minGas;
    bytes[] data;
    bytes32 callsHash;
    uint256 end;
}

/// @dev One certificate inside a pqCert or at the head of a MIGRA (spec §5.6, §7.7).
struct Cert {
    uint256 at;
    bool hashed;
    uint32 epoch;
    bytes32[4] oldIds;
    bytes32 oldRoot;
    bytes32[4] newIds;
    bytes32 newRoot;
    uint256 pairAt;
    uint256 proofsAt;
    uint256 proofs;
    uint256 end;
}

/// @notice The closed compact grammar of spec §5.6, read from the specification.
/// @dev Every reader answers ok = false instead of reverting: a malformed wire is an input, not an accident.
library PqbWire {
    uint256 internal constant LEG = 7889;
    uint256 internal constant PAIR = 15778;
    uint256 internal constant PQ_OPENING = 132;
    bytes32 internal constant CALL_TYPEHASH =
        keccak256("GlauxCall(address to,uint256 value,uint32 minCallGas,bytes32 dataHash)");

    function fits(bytes memory d, uint256 at, uint256 size) internal pure returns (bool) {
        return at + size <= d.length;
    }

    /// @dev Big-endian integer of `size` bytes at `at`. The caller has checked the range.
    function u(bytes memory d, uint256 at, uint256 size) internal pure returns (uint256 v) {
        require(size <= 32 && at + size <= d.length, "wire: out of range");
        if (size == 0) return 0;
        assembly ("memory-safe") {
            v := shr(sub(256, shl(3, size)), mload(add(add(d, 32), at)))
        }
    }

    function word(bytes memory d, uint256 at) internal pure returns (bytes32) {
        return bytes32(u(d, at, 32));
    }

    function slice(bytes memory d, uint256 from, uint256 to) internal pure returns (bytes memory out) {
        require(from <= to && to <= d.length, "wire: slice out of range");
        out = new bytes(to - from);
        assembly ("memory-safe") {
            mcopy(add(out, 32), add(add(d, 32), from), sub(to, from))
        }
    }

    /// @dev pqEpoch(4) || keyId x 4: all identifiers zero exactly when the epoch is zero.
    function pqVector(bytes memory d, uint256 at) internal pure returns (bool ok, uint32 epoch, bytes32[4] memory ids) {
        if (!fits(d, at, PQ_OPENING)) return (false, 0, ids);
        epoch = uint32(u(d, at, 4));
        bool empty = true;
        for (uint256 i = 0; i < 4; i++) {
            ids[i] = word(d, at + 4 + 32 * i);
            if (ids[i] != 0) empty = false;
        }
        ok = empty == (epoch == 0);
    }

    function pqOpening(bytes memory d, uint256 at) internal pure returns (bool ok, PqOpen memory o) {
        (ok, o.pqEpoch, o.keyIds) = pqVector(d, at);
        if (ok) o.pqRoot = GlauxRef.pqRoot(o.pqEpoch, o.keyIds);
    }

    function hashOpening(bytes memory d, uint256 at) internal pure returns (bool ok, HashOpen memory h) {
        if (!fits(d, at, 1)) return (false, h);
        h.n = uint8(u(d, at, 1));
        if (h.n != 3 && h.n != 4) return (false, h);
        uint256 p = at + 1;
        if (!fits(d, p, 32 * uint256(h.n) + PQ_OPENING + 32)) return (false, h);
        for (uint256 j = 0; j < h.n; j++) {
            h.slotHashes[j] = word(d, p);
            p += 32;
        }
        (ok, h.pqEpoch, h.keyIds) = pqVector(d, p);
        if (!ok) return (false, h);
        h.salt = word(d, p + PQ_OPENING);
        h.end = p + PQ_OPENING + 32;
        h.pqRoot = GlauxRef.pqRoot(h.pqEpoch, h.keyIds);
        h.x = GlauxRef.commitX(h.pqRoot, h.salt);
        h.c = GlauxRef.commitC(h.n, h.slotHashes, h.x);
    }

    /// @dev PqSig: index(1) in [0,3] || pk(32) || sig(7856).
    function pqSig(bytes memory d, uint256 at) internal pure returns (bool) {
        return fits(d, at, LEG) && u(d, at, 1) <= 3;
    }

    function pqPair(bytes memory d, uint256 at) internal pure returns (bool) {
        return pqSig(d, at) && pqSig(d, at + LEG);
    }

    /// @dev Calls: count(1), then to(20) || vlen(1) in [0,32] || value(vlen) canonical || minCallGas(4) in
    /// [1, 2^32 - 1] || dlen(3) || data(dlen) for each element.
    function calls(bytes memory d, uint256 at) internal pure returns (bool ok, CallList memory c) {
        if (!fits(d, at, 1)) return (false, c);
        uint256 n = u(d, at, 1);
        c.to = new address[](n);
        c.amount = new uint256[](n);
        c.minGas = new uint256[](n);
        c.data = new bytes[](n);
        bytes32[] memory hashes = new bytes32[](n);
        uint256 p = at + 1;
        for (uint256 i = 0; i < n; i++) {
            if (!fits(d, p, 21)) return (false, c);
            c.to[i] = address(uint160(u(d, p, 20)));
            uint256 vlen = u(d, p + 20, 1);
            p += 21;
            if (vlen > 32 || !fits(d, p, vlen + 7)) return (false, c);
            if (vlen != 0 && u(d, p, 1) == 0) return (false, c);
            c.amount[i] = u(d, p, vlen);
            p += vlen;
            c.minGas[i] = u(d, p, 4);
            if (c.minGas[i] == 0) return (false, c);
            uint256 dlen = u(d, p + 4, 3);
            p += 7;
            if (!fits(d, p, dlen)) return (false, c);
            c.data[i] = slice(d, p, p + dlen);
            p += dlen;
            hashes[i] =
                keccak256(abi.encode(CALL_TYPEHASH, c.to[i], c.amount[i], uint32(c.minGas[i]), keccak256(c.data[i])));
        }
        c.callsHash = keccak256(abi.encodePacked(hashes));
        c.end = p;
        ok = true;
    }

    function _keyLength(uint256 kind) private pure returns (uint256) {
        return kind <= 2 ? 64 : 20;
    }

    /// @dev CurveOpening: hdr (i0 < i1 < n, bits 5-7 zero), then kind || key at the two voting seats and a
    /// slotHash at the others, then X.
    function curveOpening(bytes memory d, uint256 at)
        internal
        pure
        returns (bool ok, uint256 end, uint256 kind0, uint256 kind1)
    {
        if (!fits(d, at, 1)) return (false, 0, 0, 0);
        uint256 hdr = u(d, at, 1);
        uint256 i0 = hdr & 3;
        uint256 i1 = (hdr >> 2) & 3;
        uint256 n = hdr & 16 != 0 ? 4 : 3;
        if (hdr & 0xe0 != 0 || !(i0 < i1 && i1 < n)) return (false, 0, 0, 0);
        uint256 p = at + 1;
        for (uint256 j = 0; j < n; j++) {
            if (j != i0 && j != i1) {
                p += 32;
                continue;
            }
            if (!fits(d, p, 1)) return (false, 0, 0, 0);
            uint256 kind = u(d, p, 1);
            if (kind < 1 || kind > 4) return (false, 0, 0, 0);
            if (j == i0) kind0 = kind;
            else kind1 = kind;
            p += 1 + _keyLength(kind);
        }
        end = p + 32;
        ok = end <= d.length;
    }

    /// @dev CurveSig: 64 bytes for kinds 1, 3, 4; kind 2 is adLen(1) in [37,255] || authenticatorData ||
    /// cfLen(2) <= 1966 || fields || r || s.
    function curveSig(bytes memory d, uint256 at, uint256 kind) internal pure returns (bool ok, uint256 end) {
        if (kind == 2) {
            if (!fits(d, at, 1)) return (false, 0);
            uint256 adLen = u(d, at, 1);
            if (adLen < 37 || !fits(d, at + 1 + adLen, 2)) return (false, 0);
            uint256 cfLen = u(d, at + 1 + adLen, 2);
            if (cfLen > 1966) return (false, 0);
            at += 3 + adLen + cfLen;
        }
        end = at + 64;
        ok = end <= d.length;
    }

    /// @dev UpdateBlock: CurveOpening || CurveSig || CurveSig || op || index || oldPqRoot || oldSalt || newSalt,
    /// then the tail of the operation (spec §5.6).
    function updateBlock(bytes memory d, uint256 at) internal pure returns (bool ok, uint256 end) {
        uint256 kind0;
        uint256 kind1;
        (ok, end, kind0, kind1) = curveOpening(d, at);
        if (ok) (ok, end) = curveSig(d, end, kind0);
        if (ok) (ok, end) = curveSig(d, end, kind1);
        if (!ok || !fits(d, end, 98)) return (false, 0);
        uint256 op = u(d, end, 1);
        uint256 index = u(d, end + 1, 1);
        end += 98;
        if (op == 1 || op == 2) {
            if (!fits(d, end, 1)) return (false, 0);
            uint256 kind = u(d, end, 1);
            if (kind < 1 || kind > 4) return (false, 0);
            return curveSig(d, end + 1 + _keyLength(kind), kind);
        }
        if (op == 3) return (true, end);
        if (op != 4 || index != 0) return (false, 0);
        (bool vectorOk,, bytes32[4] memory old) = pqVector(d, end);
        if (!vectorOk || !fits(d, end + PQ_OPENING, 128)) return (false, 0);
        uint256 p = end + PQ_OPENING + 128;
        for (uint256 i = 0; i < 4; i++) {
            if (old[i] != 0 || word(d, end + PQ_OPENING + 32 * i) == 0) continue;
            if (!pqSig(d, p) || u(d, p, 1) != i) return (false, 0);
            p += LEG;
        }
        return (true, p);
    }

    /// @dev SEL_PQ_SPEND: validUntil(5) || PqOpening || PqPair || Calls, consumed exactly.
    function pqSpend(bytes memory d)
        internal
        pure
        returns (bool ok, uint256 validUntil, PqOpen memory o, CallList memory c)
    {
        if (!fits(d, 4, 5)) return (false, 0, o, c);
        validUntil = u(d, 4, 5);
        (ok, o) = pqOpening(d, 9);
        if (!ok || !pqPair(d, 9 + PQ_OPENING)) return (false, 0, o, c);
        (ok, c) = calls(d, 9 + PQ_OPENING + PAIR);
        ok = ok && c.end == d.length;
    }

    /// @dev Body of SEL_SPEND from `at`: validUntil(5) || CurveOpening || CurveSig || CurveSig || Calls, to the end.
    function curveSpendAt(bytes memory d, uint256 at)
        internal
        pure
        returns (bool ok, uint256 validUntil, CallList memory c)
    {
        if (!fits(d, at, 5)) return (false, 0, c);
        validUntil = u(d, at, 5);
        uint256 end;
        uint256 kind0;
        uint256 kind1;
        (ok, end, kind0, kind1) = curveOpening(d, at + 5);
        if (ok) (ok, end) = curveSig(d, end, kind0);
        if (ok) (ok, end) = curveSig(d, end, kind1);
        if (!ok) return (false, 0, c);
        (ok, c) = calls(d, end);
        ok = ok && c.end == d.length;
    }

    /// @dev SEL_UPDATE_SPEND: k(1) in [1,255] || UpdateBlock x k || body of SEL_SPEND.
    function updateSpend(bytes memory d) internal pure returns (bool ok, CallList memory c) {
        if (!fits(d, 4, 1)) return (false, c);
        uint256 k = u(d, 4, 1);
        if (k == 0) return (false, c);
        uint256 p = 5;
        for (uint256 i = 0; i < k; i++) {
            (ok, p) = updateBlock(d, p);
            if (!ok) return (false, c);
        }
        (ok,, c) = curveSpendAt(d, p);
    }

    function _isNew(bytes32[4] memory old, bytes32 id) private pure returns (bool) {
        return id != 0 && id != old[0] && id != old[1] && id != old[2] && id != old[3];
    }

    /// @dev One certificate at `at`: CertOpening || newKeyId x 4 || PqPair || NewKeyProofs, with one proof per new
    /// fingerprint (non-zero and absent from every old position), in increasing position, each with its index.
    function cert(bytes memory d, uint256 at, bool hashed) internal pure returns (bool ok, Cert memory c) {
        c.at = at;
        c.hashed = hashed;
        uint256 p;
        if (hashed) {
            HashOpen memory h;
            (ok, h) = hashOpening(d, at);
            (c.epoch, c.oldIds, c.oldRoot, p) = (h.pqEpoch, h.keyIds, h.pqRoot, h.end);
        } else {
            PqOpen memory o;
            (ok, o) = pqOpening(d, at);
            (c.epoch, c.oldIds, c.oldRoot, p) = (o.pqEpoch, o.keyIds, o.pqRoot, at + PQ_OPENING);
        }
        if (!ok || !fits(d, p, 128)) return (false, c);
        for (uint256 i = 0; i < 4; i++) {
            c.newIds[i] = word(d, p + 32 * i);
        }
        c.pairAt = p + 128;
        if (!pqPair(d, c.pairAt)) return (false, c);
        c.proofsAt = c.pairAt + PAIR;
        p = c.proofsAt;
        for (uint256 i = 0; i < 4; i++) {
            if (!_isNew(c.oldIds, c.newIds[i])) continue;
            if (!pqSig(d, p) || u(d, p, 1) != i) return (false, c);
            p += LEG;
            c.proofs++;
        }
        c.end = p;
        // The successor root is defined only below the last epoch (spec §7.7): the caller checks the epoch.
        if (c.epoch != type(uint32).max) c.newRoot = GlauxRef.pqRoot(c.epoch + 1, c.newIds);
        ok = true;
    }

    /// @dev The certificates of a pqCert (`migra` false) or at the head of a MIGRA, and where they end.
    function certs(bytes memory d, bool migra, bool hashed)
        internal
        pure
        returns (bool ok, Cert[] memory list, uint256 end)
    {
        if (!fits(d, 4, 1)) return (false, list, 0);
        uint256 k = u(d, 4, 1);
        if (k > 4 || (!migra && k == 0)) return (false, list, 0);
        list = new Cert[](k);
        end = 5;
        for (uint256 i = 0; i < k; i++) {
            (ok, list[i]) = cert(d, end, hashed && !migra);
            if (!ok) return (false, list, 0);
            end = list[i].end;
        }
        ok = true;
    }
}

/// @dev Records one calldata hash through a read-only probe, then runs the installed verifier
/// in its original storage context. The calling frame may revert (spec §6.2).
contract PqbObservedVerifier {
    address internal constant MARKER = address(0xA0F5);
    address internal constant BACKEND = address(0xA0F6);

    fallback(bytes calldata input) external returns (bytes memory) {
        (bool marked,) = MARKER.staticcall(input);
        require(marked, "verification marker");
        (bool ok, bytes memory result) = BACKEND.delegatecall(input);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(result, 32), mload(result))
            }
        }
        return result;
    }
}

/// @notice A verifier stand-in that always reverts (backend failure).
contract PqbRevertingVerifier {
    fallback() external {
        revert("verifier down");
    }
}

/// @notice A verifier stand-in that answers one fixed 32-byte word to every call.
contract PqbWordVerifier {
    uint256 private immutable WORD;

    constructor(uint256 word_) {
        WORD = word_;
    }

    fallback(bytes calldata) external returns (bytes memory) {
        return abi.encode(WORD);
    }
}

/// @notice A verifier stand-in that answers `SIZE` bytes, the last one set to 1 (non-canonical length).
contract PqbSizedVerifier {
    uint256 private immutable SIZE;

    constructor(uint256 size_) {
        SIZE = size_;
    }

    fallback(bytes calldata) external returns (bytes memory out) {
        out = new bytes(SIZE);
        if (SIZE != 0) out[SIZE - 1] = 0x01;
    }
}

/// @notice The real verifier for every message but one: on the chosen digest (and key) it misbehaves.
/// @dev Storage, written by the test at the verifier address: slot 0 the digest, slot 1 the key (zero for every
/// key), slot 2 the behaviour (1 revert, 2 answer the word in slot 3, 3 answer slot 3 bytes ending in 1). Every
/// other message goes unchanged to the real verifier, placed at another address, and its answer comes back.
contract PqbSelectiveVerifier {
    address private immutable REAL;

    constructor(address real) {
        REAL = real;
    }

    fallback(bytes calldata data) external returns (bytes memory out) {
        (bytes memory pk,, bytes memory m,) = abi.decode(data[4:], (bytes, bytes, bytes, bytes));
        bytes32 digest;
        bytes32 key;
        uint256 mode;
        uint256 arg;
        assembly ("memory-safe") {
            digest := sload(0)
            key := sload(1)
            mode := sload(2)
            arg := sload(3)
        }
        if (m.length == 32 && bytes32(m) == digest && (key == 0 || (pk.length == 32 && bytes32(pk) == key))) {
            if (mode == 1) revert("verifier down");
            if (mode == 2) return abi.encode(arg);
            out = new bytes(arg);
            if (arg != 0) out[arg - 1] = 0x01;
            return out;
        }
        (bool ok, bytes memory ret) = REAL.staticcall(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
        return ret;
    }
}

/// @notice A call target that calls the account back while a spend runs its calls.
/// @dev Driven by the first byte of the calldata it receives: the plan of that byte holds the payload to send back,
/// its value, the call type and whether the answer is bubbled. What it saw stays in its storage when the spend
/// succeeds.
contract PqbReentrant {
    struct Plan {
        bytes payload;
        uint64 value;
        bool armed;
        bool isStatic;
        bool bubble;
        bool fail;
    }

    struct Seen {
        bool entered;
        bool ok;
        bool locked;
        uint32 retLength;
        uint64 gasAtEntry;
        bytes32 retHead;
    }

    uint256 private constant LOCK = 1 << 57;
    mapping(uint256 => Plan) private plans;
    mapping(uint256 => Seen) public seen;

    function arm(uint8 key, bytes calldata payload, uint64 value, bool isStatic, bool bubble, bool fail) external {
        plans[key] = Plan(payload, value, true, isStatic, bubble, fail);
    }

    receive() external payable {}

    fallback() external payable {
        uint256 gasAtEntry = gasleft();
        uint256 key = msg.data.length == 0 ? 256 : uint8(msg.data[0]);
        Plan storage plan = plans[key];
        Seen memory s;
        s.entered = true;
        s.gasAtEntry = uint64(gasAtEntry);
        if (!plan.armed) {
            seen[key] = s;
            return;
        }
        bytes memory payload = plan.payload;
        if (plan.fail) {
            assembly ("memory-safe") {
                revert(add(payload, 32), mload(payload))
            }
        }
        (bool stateOk, bytes memory word) = msg.sender.staticcall(abi.encodeWithSignature("state()"));
        s.locked = stateOk && word.length == 32 && abi.decode(word, (uint256)) & LOCK != 0;
        bytes memory ret;
        if (plan.isStatic) {
            (s.ok, ret) = msg.sender.staticcall(payload);
        } else {
            (s.ok, ret) = msg.sender.call{value: plan.value}(payload);
        }
        if (plan.bubble && !s.ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
        s.retLength = uint32(ret.length);
        bytes32 head;
        assembly ("memory-safe") {
            head := mload(add(ret, 32))
        }
        if (ret.length < 32) head &= bytes32(~(type(uint256).max >> (8 * ret.length)));
        s.retHead = head;
        seen[key] = s;
    }
}

/// @dev The world declared by a history (closed `world` object of the vectors), with the chain of the history.
struct PqbWorld {
    uint256 chainId;
    address account;
    uint256 balance;
    uint256 timestamp;
    address sender;
    address echoModule;
    bytes echoRuntime;
}

/// @dev Fixed-size cache shared by the control histories and cases of one mutation shard.
/// Each occupied bit records the real verifier's answer for the corresponding key, digest and signature.
struct ProofCache {
    bool enabled;
    bytes32[64] keys;
    uint256 count;
    uint256 valid;
}

/// @dev A history carries its wires, prefix balances, snapshots and replay verdicts. In diagnostic mode
/// each disagreement records the actual outcome and return data. An empty error denotes a bare revert.
struct Hist {
    ProofCache proofs;
    uint256 node;
    PqbWorld world;
    bool synthetic;
    bytes32[5] start;
    HashOpen preOpening;
    uint256[] stepNode;
    bytes32[] kind;
    bytes[] data;
    uint256[] value;
    uint256[] funds;
    uint256[] verdict;
    string[] decided;
    bytes[] decidedRet;
    string[] note;
    uint256 endFunds;
}

/// @dev What the world decides for one transaction, and the Calls it settles when it succeeds.
struct Settle {
    bool settles;
    CallList calls;
    uint256 verdict;
    string decided;
    bytes decidedRet;
    string note;
}

/// @dev What one delivered transaction did.
struct Delivery {
    bool ok;
    bytes ret;
    Vm.Log[] logs;
    bytes32[] reads;
    bytes32[] writes;
}

/// @notice The reader of the vector documents, written from the closed schema of the vectors.
/// @dev It accepts and refuses what the normative reader of the generator accepts and refuses, field by field:
/// closed field sets, one JSON type per field, ranges checked before any cast, cardinalities, and the relations
/// between the wire, the verified prefix and the declared world. Replay independently derives the result and
/// all observations. A separate verifier authenticates wire signatures.
abstract contract PqbReader is GlauxTestBase {
    using PqbJson for Json;

    uint256 internal constant LEG = 7889;
    uint256 internal constant PAIR = 15778;
    uint256 internal constant PQ_OPENING = 132;
    uint256 internal constant SLH_BUDGET = 64;
    bytes internal constant ECHO_RUNTIME = hex"366000600037366000f3";
    string internal constant SEED = "account-pq-1";
    /// @dev Spec §8.1: the reserved upgrade selector.
    bytes4 internal constant SEL_UPGRADE = 0x0a802238;

    function _req(bool ok, string memory reason) internal pure {
        if (!ok) revert PqbRejected(reason);
    }

    function eq(string memory a, string memory b) internal pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }

    // ------------------------------------------------------------------------------------------ typed fields

    function _uintIn(Json memory j, uint256 id, uint256 maximum, string memory reason)
        internal
        pure
        returns (uint256 v)
    {
        bool ok;
        (ok, v) = j.uintOf(id);
        if (!ok || v > maximum) revert PqbRejected(reason);
    }

    function _bytesIn(Json memory j, uint256 id, string memory reason) internal pure returns (bytes memory out) {
        bool ok;
        (ok, out) = j.hexOf(id);
        if (!ok) revert PqbRejected(reason);
    }

    function _sizedIn(Json memory j, uint256 id, uint256 size, string memory reason)
        internal
        pure
        returns (bytes memory out)
    {
        out = _bytesIn(j, id, reason);
        if (out.length != size) revert PqbRejected(reason);
    }

    function _wordIn(Json memory j, uint256 id, string memory reason) internal pure returns (bytes32) {
        return bytes32(_sizedIn(j, id, 32, reason));
    }

    function _addressIn(Json memory j, uint256 id, string memory reason) internal pure returns (address) {
        return address(bytes20(_sizedIn(j, id, 20, reason)));
    }

    function _listIn(Json memory j, uint256 id, bool nonempty, string memory reason) internal pure returns (uint256 n) {
        if (j.kindOf(id) != PqbJson.ARR) revert PqbRejected(reason);
        n = j.count(id);
        if (nonempty && n == 0) revert PqbRejected(reason);
    }

    /// @notice The five slots in the order STATE, PQ_ROOT, MODULE, MODULE_HASH, PUBLISHED.
    function _slotsIn(Json memory j, uint256 id) internal pure returns (bytes32[5] memory s) {
        _req(j.hasOnly(id, "state pqRoot module moduleHash published"), "slots: missing or unexpected fields");
        s[0] = _wordIn(j, j.get(id, "state"), "slots.state: incorrect byte length");
        s[1] = _wordIn(j, j.get(id, "pqRoot"), "slots.pqRoot: incorrect byte length");
        s[2] = _wordIn(j, j.get(id, "module"), "slots.module: incorrect byte length");
        s[3] = _wordIn(j, j.get(id, "moduleHash"), "slots.moduleHash: incorrect byte length");
        s[4] = _wordIn(j, j.get(id, "published"), "slots.published: incorrect byte length");
    }

    // ------------------------------------------------------------------------------------- public test seats

    /// @notice The public test key of scalar `s` (1 to 5), kind 3: its address.
    function seatAddress(uint256 scalar) internal pure returns (address) {
        require(scalar >= 1 && scalar <= 5, "seat: scalar out of the public test range");
        return vm.addr(scalar);
    }

    /// @dev slotHash(kind 3, address) of spec §5.3.
    function seatHash(uint256 scalar) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(uint8(3), seatAddress(scalar)));
    }

    /// @notice Raw compact secp256k1 signature on the caller-selected message.
    function curveVote(uint256 scalar, bytes32 d) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(scalar, d);
        return abi.encodePacked(r, bytes32(uint256(s) | (uint256(v - 27) << 255)));
    }

    // ------------------------------------------------------------------------------------- digests (spec §5.7)

    bytes32 internal constant SPEND_TYPEHASH =
        keccak256("GlauxSpend(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)");
    bytes32 internal constant CONFIG_TYPEHASH =
        keccak256("GlauxConfig(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt)");
    bytes32 internal constant USEROP_TYPEHASH = keccak256("GlauxUserOp(bytes32 userOpHash,uint40 validUntil)");
    bytes32 internal constant PQCERT_TYPEHASH = keccak256("GlauxPqCert(bytes32 oldPqRoot,bytes32 newPqRoot)");
    bytes32 internal constant MIGRA_TYPEHASH =
        keccak256("GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash)");
    bytes32 internal constant PQSPEND_TYPEHASH =
        keccak256("GlauxPqSpend(bytes32 pqRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)");
    bytes32 internal constant PQMODULE_TYPEHASH =
        keccak256("GlauxPqModule(bytes32 pqRoot,uint32 moduleEpoch,address module,bytes32 moduleCodeHash)");
    bytes32 internal constant PQCERTKEY_TYPEHASH =
        keccak256("GlauxPqCertKey(bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 subject)");
    bytes32 internal constant VOTE_TYPEHASH =
        keccak256("GlauxVote(bytes32 operationDigest,uint8 voterIndex,bytes32 voterSlotHash)");
    bytes32 internal constant BIRTH_TYPEHASH = keccak256("GlauxBirth(bytes32 config,uint8 index,bytes32 subject)");
    /// @dev Readable kind-4 vote types (spec §5.7): a kind-4 voter signs keccak256(0x1901 || domain || structHash).
    bytes32 internal constant CONFIG_VOTE_TYPEHASH = keccak256(
        "GlauxConfigVote(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)"
    );
    bytes32 internal constant RESERVE_CONFIG_VOTE_TYPEHASH = keccak256(
        "GlauxReserveConfigVote(uint16 updateNonce,bytes32 oldPqRoot,uint32 newPqEpoch,bytes32[4] newKeyIds,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)"
    );
    bytes32 internal constant SPEND_VOTE_TYPEHASH = keccak256(
        "GlauxSpendVote(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash,uint8 voterIndex,bytes32 voterSlotHash)"
    );
    bytes32 internal constant USEROP_VOTE_TYPEHASH =
        keccak256("GlauxUserOpVote(bytes32 userOpHash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)");
    bytes32 internal constant MESSAGE_VOTE_TYPEHASH = keccak256(
        "GlauxMessageVote(uint256 chainId,bytes32 hash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)"
    );

    function wrapFor(address account, bytes32 structHash) internal pure returns (bytes32) {
        return GlauxRef.wrap(account, structHash);
    }

    // --------------------------------------------------------------------------------------------- vocabulary

    function isErrorName(string memory name) internal pure returns (bool) {
        return eq(name, "BadState") || eq(name, "BadEncoding") || eq(name, "BadConfig") || eq(name, "BadAuth")
            || eq(name, "Expired") || eq(name, "Overflow") || eq(name, "Duplicate") || eq(name, "NoModule");
    }

    function errorOf(string memory outcome) internal pure returns (bytes memory) {
        return abi.encodeWithSignature(string.concat(outcome, "()"));
    }

    function isFamilyOfSignatures(string memory f) internal pure returns (bool) {
        return eq(f, "BIRTHPQ") || eq(f, "PQRESERVEKEY") || eq(f, "PQCERTKEY") || eq(f, "PQCERT") || eq(f, "MIGRA")
            || eq(f, "PQSPEND") || eq(f, "PQMODULE");
    }

    /// @dev The row of the vector specification that a family cites (the `spec` field of its documents).
    function specOf(string memory family) internal pure returns (string memory) {
        if (eq(family, "VS-1")) return unicode"spec §6.2:1770";
        if (eq(family, "VS-2")) return unicode"spec §11.2:3445";
        if (eq(family, "VS-3")) return unicode"spec §7.7:2433";
        if (eq(family, "VS-4")) return unicode"spec §7.8:2483";
        if (eq(family, "VS-5")) return unicode"spec §11.3:3614";
        if (eq(family, "VS-6")) return unicode"spec §7.8:2516";
        if (eq(family, "VS-7")) return unicode"spec §11.2:3468";
        if (eq(family, "VS-8")) return unicode"spec §11.3:3566";
        if (eq(family, "VS-9")) return unicode"spec §11.1:3287";
        if (eq(family, "VS-10")) return unicode"spec §5.6:1344";
        if (eq(family, "VS-12")) return unicode"spec §11.2:3480";
        if (eq(family, "VS-13")) return unicode"spec §11.3:3590";
        if (eq(family, "VS-14")) return unicode"spec §5.7";
        return "";
    }

    /// @dev The selectors that the reader of the vectors knows: the ten compact operations and the twelve ABI
    /// functions. Every other non-empty calldata follows the forwarding branch.
    function isReaderKnown(bytes memory data) internal pure returns (bool) {
        if (data.length < 4) return false;
        bytes4 sel = bytes4(data);
        return sel == SEL_SPEND || sel == SEL_UPDATE_SPEND || sel == SEL_CONFIG || sel == SEL_PQ_CERT
            || sel == SEL_MIGRA || sel == SEL_PQ_SPEND || sel == SEL_PQ_MODULE || sel == SEL_PUBLISH || sel == SEL_INIT
            || sel == SEL_EXEC4337 || sel == SEL_VALIDATE_USEROP || sel == SEL_IS_VALID_SIGNATURE
            || sel == SEL_SUPPORTS_INTERFACE || sel == SEL_ON_ERC721_RECEIVED || sel == SEL_ON_ERC1155_RECEIVED
            || sel == SEL_ON_ERC1155_BATCH_RECEIVED || sel == SEL_TOKENS_RECEIVED || sel == SEL_STATE
            || sel == SEL_MODULE || sel == SEL_INIT_HASH || sel == SEL_PQ_ROOT || sel == SEL_DECODE_VALIDATION;
    }

    /// @dev The contracts of every replay world: the four components and the three canonical contracts.
    function isInfrastructure(address a) internal pure returns (bool) {
        return a == IMPL_ADDR || a == ENTRY_ADDR || a == P256_SOFT_ADDR || a == SLH_VERIFIER_ADDR || a == ENTRYPOINT
            || a == SENDER_CREATOR || a == NICK;
    }

    /// @dev The code hash that the document model gives to an infrastructure contract: the hash of the name of its
    /// contract type in the replay world.
    function _modelHash(address a) private pure returns (bytes32) {
        if (a == IMPL_ADDR) return keccak256("glaux_impl");
        if (a == ENTRY_ADDR) return keccak256("glaux_entry");
        if (a == P256_SOFT_ADDR) return keccak256("p256_soft");
        if (a == SLH_VERIFIER_ADDR) return keccak256("slh_verifier");
        if (a == ENTRYPOINT) return keccak256("entrypoint");
        if (a == SENDER_CREATOR) return keccak256("sender_creator");
        return keccak256("nick");
    }

    // -------------------------------------------------------------------------------------------------- header

    /// @notice The closed header of every document: id, family, spec and the SLH budget. Returns the family.
    function readHeader(Json memory j) internal pure returns (string memory family) {
        uint256 v = j.root();
        _req(
            j.kindOf(v) == PqbJson.OBJ && j.kindOf(j.get(v, "id")) == PqbJson.STR
                && j.kindOf(j.get(v, "family")) == PqbJson.STR,
            "invalid vector header"
        );
        family = string(j.str(j.get(v, "family")));
        bytes memory id = j.str(j.get(v, "id"));
        string memory spec = specOf(family);
        _req(bytes(spec).length != 0 && j.isString(j.get(v, "spec"), spec), "unknown vector class or id");
        _req(_idOf(id, bytes(family)), "unknown vector class or id");
        _req(!_hasToken(id, "lock") && !_hasToken(id, "g3") && !_hasToken(id, "stateguard"), "unsupported vector class");
        _uintIn(j, j.get(v, "slhVerifications"), SLH_BUDGET, "invalid unsigned integer");
    }

    /// @dev `id` is the family in lower case, a dash, then one or more of a-z, 0-9 and dash.
    function _idOf(bytes memory id, bytes memory family) private pure returns (bool) {
        if (id.length < family.length + 2) return false;
        for (uint256 i = 0; i < id.length; i++) {
            uint8 c = uint8(id[i]);
            if (i < family.length) {
                uint8 f = uint8(family[i]);
                if (c != (f >= 0x41 && f <= 0x5a ? f + 32 : f)) return false;
            } else if (i == family.length) {
                if (c != 0x2d) return false;
            } else if (!((c >= 0x61 && c <= 0x7a) || (c >= 0x30 && c <= 0x39) || c == 0x2d)) {
                return false;
            }
        }
        return true;
    }

    /// @dev True when `token` is one of the dash-separated parts of `id`.
    function _hasToken(bytes memory id, bytes memory token) private pure returns (bool) {
        uint256 from;
        for (uint256 i = 0; i <= id.length; i++) {
            if (i < id.length && id[i] != 0x2d) continue;
            if (i - from == token.length) {
                bool same = true;
                for (uint256 k = 0; k < token.length; k++) {
                    if (id[from + k] != token[k]) same = false;
                }
                if (same) return true;
            }
            from = i + 1;
        }
        return false;
    }

    // --------------------------------------------------------------------------------------------------- world

    /// @notice The declared world of the history `v`: six fields, each with its type and range, the echo runtime,
    /// and account, sender and echo module distinct from one another and from the infrastructure.
    function readWorld(Json memory j, uint256 v) internal pure returns (PqbWorld memory w) {
        uint256 wd = j.get(v, "world");
        _req(j.kindOf(wd) == PqbJson.OBJ, "world: expected object");
        _req(
            j.hasOnly(wd, "account balance timestamp sender echoModule echoRuntime"),
            "world: missing or unexpected fields"
        );
        w.account = _addressIn(j, j.get(wd, "account"), "world.account: incorrect byte length");
        w.sender = _addressIn(j, j.get(wd, "sender"), "world.sender: incorrect byte length");
        w.echoModule = _addressIn(j, j.get(wd, "echoModule"), "world.echoModule: incorrect byte length");
        w.balance = _uintIn(j, j.get(wd, "balance"), type(uint256).max, "world.balance: invalid unsigned integer");
        w.timestamp = _uintIn(j, j.get(wd, "timestamp"), type(uint64).max, "world.timestamp: invalid unsigned integer");
        _req(
            j.isString(j.get(wd, "echoRuntime"), "0x366000600037366000f3"), "world.echoRuntime: unexpected echo runtime"
        );
        w.echoRuntime = ECHO_RUNTIME;
        _req(
            w.account != w.sender && w.account != w.echoModule && w.sender != w.echoModule
                && !isInfrastructure(w.account) && !isInfrastructure(w.sender) && !isInfrastructure(w.echoModule),
            "world: account, sender, echo module and components must differ"
        );
    }

    /// @dev In every declared state with MODE_PQ on, the module slot names zero, the echo or an address without
    /// code: never a component, a canonical contract or the account (limit of the corpus).
    function _moduleDomain(bytes32[5] memory slots, PqbWorld memory w) private pure {
        if (uint256(slots[0]) & MODE_PQ == 0) return;
        address module = address(uint160(uint256(slots[2])));
        _req(
            module == address(0) || !(isInfrastructure(module) || module == w.account),
            "world.module: outside the corpus domain"
        );
    }

    // ------------------------------------------------------------------------------------ what the world decides

    /// @dev Spec §5.10, base dispatch of an unknown selector in guard order, on the document model of the world.
    function _forward(bytes memory data, uint256 value, bytes32[5] memory before, PqbWorld memory w)
        private
        pure
        returns (string memory, bytes memory)
    {
        if (value != 0) return ("success", "");
        uint256 st = uint256(before[0]);
        if (st & ANCHORED == 0 || st & LOCK != 0 || st & (MODE_PQ | UPGRADED) == 0) {
            return ("NoModule", errorOf("NoModule"));
        }
        if (!_admissible(before, w)) return ("NoModule", errorOf("NoModule"));
        return ("success", data);
    }

    /// @dev Spec §5.10: the module slot names an admissible module when it is non-zero, holds code and its code
    /// hash equals the stored hash. The only admissible module of the corpus is the echo, which returns its
    /// calldata; a delegation to any other one is outside the corpus domain.
    function _admissible(bytes32[5] memory before, PqbWorld memory w) private pure returns (bool) {
        address module = address(uint160(uint256(before[2])));
        bytes32 codeHash;
        if (module == address(0)) return false;
        if (module == w.echoModule) codeHash = keccak256(ECHO_RUNTIME);
        else if (isInfrastructure(module)) codeHash = _modelHash(module);
        else if (module == w.account) codeHash = keccak256(cloneRuntime(IMPL_ADDR));
        else return false;
        if (before[3] != codeHash) return false;
        _req(module == w.echoModule, "world.module: delegation outside the corpus domain");
        return true;
    }

    function _wireCalls(bytes memory data) internal pure returns (Settle memory x) {
        bytes4 sel = bytes4(data);
        if (sel == SEL_PQ_SPEND) (x.settles,,, x.calls) = PqbWire.pqSpend(data);
        else if (sel == SEL_SPEND) (x.settles,, x.calls) = PqbWire.curveSpendAt(data, 4);
        else if (sel == SEL_UPDATE_SPEND) (x.settles, x.calls) = PqbWire.updateSpend(data);
    }

    /// @dev Check the entire decoded list before execution, including calls after a failing leg (plan §3).
    function _callDomain(CallList memory calls, address account) internal pure {
        for (uint256 i; i < calls.to.length; i++) {
            _req(!isInfrastructure(calls.to[i]), "world.calls: a call to infrastructure is outside the corpus domain");
            _req(
                calls.to[i] != account || calls.data[i].length == 0,
                "world.calls: a call into the account dispatch is outside the corpus domain"
            );
        }
    }

    // ----------------------------------------------------------------------------------------- expected object

    struct Expected {
        string outcome;
        bytes ret;
        bytes32[5] slots;
        bool success;
    }

    /// @notice The closed `expected` object: outcome, five slots, events and return data. An outcome other than
    /// "success" is the name of the error whose selector is exactly the return data, and it carries no events.
    function readExpected(Json memory j, uint256 e) internal pure returns (Expected memory x) {
        _req(j.hasOnly(e, "outcome slots events returndata"), "expected: missing or unexpected fields");
        x.slots = _slotsIn(j, j.get(e, "slots"));
        x.ret = _bytesIn(j, j.get(e, "returndata"), "expected.returndata: expected an even-length 0x byte string");
        uint256 events = j.get(e, "events");
        uint256 n = _listIn(j, events, false, "expected.events: invalid array");
        uint256 ev = j.first(events);
        for (uint256 i = 0; i < n; i++) {
            _req(j.hasOnly(ev, "address topics data"), "event: missing or unexpected fields");
            _addressIn(j, j.get(ev, "address"), "event.address: incorrect byte length");
            uint256 topics = j.get(ev, "topics");
            _listIn(j, topics, false, "event.topics: invalid array");
            for (uint256 t = j.first(topics); t != 0; t = j.next(t)) {
                _wordIn(j, t, "event.topics: incorrect byte length");
            }
            _bytesIn(j, j.get(ev, "data"), "event.data: expected an even-length 0x byte string");
            ev = j.next(ev);
        }
        x.outcome = string(j.str(j.get(e, "outcome")));
        x.success = j.isString(j.get(e, "outcome"), "success");
        if (!x.success) {
            _req(
                isErrorName(x.outcome) && keccak256(x.ret) == keccak256(errorOf(x.outcome)) && n == 0,
                "invalid revert outcome"
            );
        }
    }

    // ---------------------------------------------------------------------------------------- curve recipe

    struct Recipe {
        HashOpen opening;
        uint256[2] voters;
        uint256[2] scalars;
        uint256 nonce;
        bool spend;
        uint256 op;
    }

    function _twoIn(
        Json memory j,
        uint256 list,
        uint256 maximum,
        bool scalar,
        string memory reason,
        string memory shape
    ) private pure returns (uint256[2] memory out) {
        uint256 n = _listIn(j, list, false, reason);
        uint256 item = j.first(list);
        for (uint256 i = 0; i < n; i++) {
            uint256 v = _uintIn(j, item, maximum, reason);
            if (scalar && v == 0) revert PqbRejected(reason);
            if (i < 2) out[i] = v;
            item = j.next(item);
        }
        _req(n == 2, shape);
    }

    /// @notice The closed recipe of a curve step, checked against the state before the step and the outcome, and
    /// the transaction rebuilt from the recipe, the account and the chain alone (spec §6.3, §5.6, §5.7).
    function _curve(Json memory j, uint256 c, bytes32[5] memory before, PqbWorld memory w)
        private
        pure
        returns (bytes memory data, Settle memory x)
    {
        _req(j.kindOf(c) == PqbJson.OBJ, "curve: expected object");
        Recipe memory r;
        uint256 action = j.get(c, "action");
        r.spend = j.isString(action, "spend");
        _req(r.spend || j.isString(action, "config"), "curve.action: unknown action");
        string memory fields = "action opening transport voters voterScalars nonce validUntil calls";
        if (!r.spend) {
            bool ok;
            (ok, r.op) = j.uintOf(j.get(c, "op"));
            _req(ok && r.op >= 1 && r.op <= 4, "curve.op: invalid config operation");
            fields = "action opening transport voters voterScalars nonce op index newSalt";
            if (r.op < 3) fields = string.concat(fields, " newKind newKey newKeyScalar");
            if (r.op == 4) fields = string.concat(fields, " newKeyIds reserveProofs");
        }
        _req(j.hasOnly(c, fields), "curve: missing or unexpected fields");
        _recipeCommon(j, c, before, w.account, r);
        if (r.spend) return _recipeSpend(j, c, w, r);
        data = _recipeConfig(j, c, w, r);
    }

    function _recipeCommon(Json memory j, uint256 c, bytes32[5] memory before, address account, Recipe memory r)
        private
        pure
    {
        bytes memory opening = _bytesIn(j, j.get(c, "opening"), "curve.opening: expected an even-length 0x byte string");
        bool ok;
        (ok, r.opening) = PqbWire.hashOpening(opening, 0);
        _req(ok && r.opening.end == opening.length, "curve.opening: invalid hash opening");
        r.voters = _twoIn(
            j,
            j.get(c, "voters"),
            r.opening.n - 1,
            false,
            "curve.voters: invalid unsigned integer",
            "curve.voters: expected two ascending seats"
        );
        _req(r.voters[0] < r.voters[1], "curve.voters: expected two ascending seats");
        r.scalars = _twoIn(
            j,
            j.get(c, "voterScalars"),
            5,
            true,
            "curve.voterScalars: invalid test scalar",
            "curve.voterScalars: expected two scalars"
        );
        _req(
            seatHash(r.scalars[0]) == r.opening.slotHashes[r.voters[0]]
                && seatHash(r.scalars[1]) == r.opening.slotHashes[r.voters[1]],
            "curve.voterScalars: scalars do not open the voting seats"
        );
        uint256 st = uint256(before[0]);
        bool held = _holds(st, r.opening.c, account) && before[1] == r.opening.pqRoot;
        uint256 transport = j.get(c, "transport");
        bool current = j.isString(transport, "current");
        _req(current || j.isString(transport, "stale"), "curve.transport: unknown transport");
        _req(current == held, "curve.transport: does not match the state before the step");
    }

    function _holds(uint256 st, bytes32 c, address) private pure returns (bool) {
        return (st & ROTATED) != 0 && (uint256(c) ^ st) >> 64 == 0;
    }

    function _revealed(Recipe memory r) private pure returns (bytes memory out) {
        HashOpen memory h = r.opening;
        out = abi.encodePacked(uint8(r.voters[0] | (r.voters[1] << 2) | (h.n == 4 ? 16 : 0)));
        for (uint256 s = 0; s < h.n; s++) {
            if (s == r.voters[0] || s == r.voters[1]) {
                out = abi.encodePacked(out, uint8(3), seatAddress(r.scalars[s == r.voters[0] ? 0 : 1]));
            } else {
                out = abi.encodePacked(out, h.slotHashes[s]);
            }
        }
        out = abi.encodePacked(out, h.x);
    }

    function _seatVotes(address account, bytes32 d, uint256[2] memory seats, uint256[2] memory scalars)
        internal
        pure
        returns (bytes memory)
    {
        bytes memory first = curveVote(scalars[0], voteFor(account, d, uint8(seats[0]), seatHash(scalars[0])));
        bytes memory second = curveVote(scalars[1], voteFor(account, d, uint8(seats[1]), seatHash(scalars[1])));
        return bytes.concat(first, second);
    }

    function _recipeSpend(Json memory j, uint256 c, PqbWorld memory w, Recipe memory r)
        private
        pure
        returns (bytes memory data, Settle memory x)
    {
        r.nonce = _uintIn(j, j.get(c, "nonce"), type(uint64).max, "curve.nonce: invalid unsigned integer");
        uint256 validUntil =
            _uintIn(j, j.get(c, "validUntil"), 2 ** 40 - 1, "curve.validUntil: invalid unsigned integer");
        bytes memory calls = _bytesIn(j, j.get(c, "calls"), "curve.calls: expected an even-length 0x byte string");
        (x.settles, x.calls) = PqbWire.calls(calls, 0);
        _req(x.settles && x.calls.end == calls.length, "curve.calls: invalid calls");
        bytes32 d = wrapFor(
            w.account,
            keccak256(abi.encode(SPEND_TYPEHASH, w.chainId, uint64(r.nonce), uint40(validUntil), x.calls.callsHash))
        );
        data = abi.encodePacked(
            SEL_SPEND, uint40(validUntil), _revealed(r), _seatVotes(w.account, d, r.voters, r.scalars), calls
        );
    }

    /// @dev What a config recipe authorizes: index, new salt, subject, tail and, for op 1 and 2, the candidate.
    struct ConfigParts {
        uint256 index;
        bytes32 newSalt;
        bytes32 subject;
        bytes tail;
        uint256 candidate;
    }

    function _recipeConfig(Json memory j, uint256 c, PqbWorld memory w, Recipe memory r)
        private
        pure
        returns (bytes memory)
    {
        ConfigParts memory q;
        r.nonce = _uintIn(j, j.get(c, "nonce"), 2 ** 16 - 1, "curve.nonce: invalid unsigned integer");
        q.index = _uintIn(j, j.get(c, "index"), 3, "curve.index: invalid unsigned integer");
        q.newSalt = _wordIn(j, j.get(c, "newSalt"), "curve.newSalt: incorrect byte length");
        if (r.op < 3) _recipeCandidate(j, c, q);
        else if (r.op == 4) (q.subject, q.tail) = _recipeReserve(j, c, r);
        bytes32 d = wrapFor(
            w.account,
            keccak256(abi.encode(CONFIG_TYPEHASH, uint16(r.nonce), uint8(r.op), uint8(q.index), q.subject, q.newSalt))
        );
        if (r.op < 3) q.tail = abi.encodePacked(q.tail, curveVote(q.candidate, d));
        bytes memory head =
            abi.encodePacked(SEL_CONFIG, _revealed(r), _seatVotes(w.account, d, r.voters, r.scalars), uint8(r.op));
        return abi.encodePacked(head, uint8(q.index), r.opening.pqRoot, r.opening.salt, q.newSalt, q.tail);
    }

    function _recipeCandidate(Json memory j, uint256 c, ConfigParts memory q) private pure {
        (bool ok, uint256 kind) = j.uintOf(j.get(c, "newKind"));
        _req(ok && kind == 3, "curve.newKind: unsupported key kind");
        q.candidate = _uintIn(j, j.get(c, "newKeyScalar"), 5, "curve.newKeyScalar: invalid test scalar");
        _req(q.candidate != 0, "curve.newKeyScalar: invalid test scalar");
        address newKey = _addressIn(j, j.get(c, "newKey"), "curve.newKey: incorrect byte length");
        _req(newKey == seatAddress(q.candidate), "curve.newKey: key does not match its scalar");
        q.tail = abi.encodePacked(uint8(3), newKey);
        q.subject = keccak256(q.tail);
    }

    function _recipeReserve(Json memory j, uint256 c, Recipe memory r)
        private
        pure
        returns (bytes32 subject, bytes memory tail)
    {
        HashOpen memory h = r.opening;
        _req(h.pqEpoch != type(uint32).max, "curve.opening: reserve successor epoch exceeds uint32");
        bytes32[4] memory fresh = _freshIds(j, j.get(c, "newKeyIds"));
        bytes memory proofs = _reserveProofs(j, j.get(c, "reserveProofs"), h, fresh);
        subject = GlauxRef.pqRoot(h.pqEpoch + 1, fresh);
        tail = abi.encodePacked(h.pqEpoch, h.keyIds[0], h.keyIds[1], h.keyIds[2], h.keyIds[3]);
        tail = abi.encodePacked(tail, fresh[0], fresh[1], fresh[2], fresh[3]);
        tail = abi.encodePacked(tail, proofs);
    }

    function _freshIds(Json memory j, uint256 ids) private pure returns (bytes32[4] memory fresh) {
        uint256 n = _listIn(j, ids, false, "curve.newKeyIds: invalid array");
        uint256 item = j.first(ids);
        for (uint256 i = 0; i < n; i++) {
            bytes32 id = _wordIn(j, item, "curve.newKeyIds: incorrect byte length");
            if (i < 4) fresh[i] = id;
            item = j.next(item);
        }
        _req(n == 4, "curve.newKeyIds: expected four identifiers");
    }

    /// @dev One proof for each added seat (empty in the opening, non-zero in the new vector), in seat order.
    function _reserveProofs(Json memory j, uint256 proofs, HashOpen memory h, bytes32[4] memory fresh)
        private
        pure
        returns (bytes memory out)
    {
        _listIn(j, proofs, false, "curve.reserveProofs: invalid array");
        uint256 seat;
        for (uint256 proof = j.first(proofs); proof != 0; proof = j.next(proof)) {
            bytes memory leg = _sizedIn(j, proof, LEG, "curve.reserveProofs: incorrect byte length");
            while (seat < 4 && !(h.keyIds[seat] == 0 && fresh[seat] != 0)) seat++;
            _req(seat < 4 && uint8(leg[0]) == seat, "curve.reserveProofs: expected the added seats in order");
            seat++;
            out = abi.encodePacked(out, leg);
        }
        while (seat < 4 && !(h.keyIds[seat] == 0 && fresh[seat] != 0)) seat++;
        _req(seat == 4, "curve.reserveProofs: expected the added seats in order");
    }

    // ------------------------------------------------------------------------------------------------- history

    function _readPre(Json memory j, uint256 v, Hist memory h) private pure {
        uint256 pre = j.get(v, "pre");
        _req(j.hasOnly(pre, "opening curveKeys slots"), "pre: missing or unexpected fields");
        uint256 keys = j.get(pre, "curveKeys");
        uint256 n = _listIn(j, keys, false, "pre.curveKeys: invalid array");
        bytes memory opening = _bytesIn(j, j.get(pre, "opening"), "pre.opening: expected an even-length 0x byte string");
        (bool ok, HashOpen memory o) = PqbWire.hashOpening(opening, 0);
        _req(ok && o.end == opening.length && n == o.n, "invalid synthetic opening");
        uint256 key = j.first(keys);
        for (uint256 i = 0; i < n; i++) {
            uint256 scalar = _uintIn(j, key, 5, "invalid unsigned integer");
            _req(scalar != 0 && seatHash(scalar) == o.slotHashes[i], "invalid synthetic test key");
            key = j.next(key);
        }
        h.start = _slotsIn(j, j.get(pre, "slots"));
        _moduleDomain(h.start, h.world);
        uint256 st = uint256(h.start[0]);
        _req(st & (LOCK | UPGRADED) == 0 && st & ANCHORED != 0, "unsupported synthetic state");
        _req(st >> 64 == uint256(o.c) >> 64 && h.start[1] == o.pqRoot, "synthetic commitment mismatch");
        h.preOpening = o;
    }

    function _components(Json memory j, uint256 c) private pure {
        _req(
            j.hasOnly(c, "impl entry p256Soft slhVerifier")
                && j.isString(j.get(c, "impl"), "0x000000000000000000000000000000000000a001")
                && j.isString(j.get(c, "entry"), "0x000000000000000000000000000000000000a002")
                && j.isString(j.get(c, "p256Soft"), "0x000000000000000000000000000000000000a003")
                && j.isString(j.get(c, "slhVerifier"), "0x000000000000000000000000000000000000a004"),
            "unexpected component addresses"
        );
    }

    function _signatures(Json memory j, uint256 list) private pure {
        _listIn(j, list, false, "signatures: invalid array");
        for (uint256 s = j.first(list); s != 0; s = j.next(s)) {
            _req(
                j.hasOnly(s, "family pk digest mode pythonVerified opensslVerified"),
                "signature: missing or unexpected fields"
            );
            uint256 mode = j.get(s, "mode");
            _req(
                isFamilyOfSignatures(string(j.str(j.get(s, "family"))))
                    && (j.isString(mode, "det") || j.isString(mode, "hedged")),
                "unknown signature domain"
            );
            _wordIn(j, j.get(s, "pk"), "signature.pk: incorrect byte length");
            _wordIn(j, j.get(s, "digest"), "signature.digest: incorrect byte length");
            _req(
                j.kindOf(j.get(s, "pythonVerified")) == PqbJson.TRUE
                    && j.kindOf(j.get(s, "opensslVerified")) == PqbJson.TRUE,
                "unverified signature"
            );
        }
    }

    address internal fixtureVerifier;
    address internal readerP256;
    bytes32 internal constant CONFIGURED_TOPIC = keccak256("Configured(uint8,bytes32[4],uint32,bytes32[4],bytes32)");
    bytes32 internal constant DISCOVER_TOPIC = keccak256("Discover(bytes32)");
    bytes32 internal constant PQ_CHANGED_TOPIC = keccak256("PqChanged(uint32,bytes32[4])");
    bytes32 internal constant MIGRATED_TOPIC = keccak256("Migrated(address,bytes32)");
    bytes32 internal constant MODULE_CHANGED_TOPIC = keccak256("ModuleChanged(uint32,address,bytes32)");

    /// @dev This verifier is independent of the fault doubles installed in the delivery world (spec §5.2).
    function _fixtureSignature(bytes32 pk, bytes32 digest, bytes memory sig) internal view returns (bool) {
        return ISlhVerifier(fixtureVerifier).verifyPure(abi.encodePacked(pk), "", abi.encodePacked(digest), sig);
    }

    struct Replay {
        ProofCache proofs;
        bytes32[5] slots;
        uint256 funds;
        bytes32 events;
        bytes ret;
    }

    error ReplayFailure(bytes4 code);
    error ReplayUnavailable();
    error UncheckedProof(bytes32 pk, bytes32 digest, bytes signature);

    bytes4 private constant BAD_ENCODING = bytes4(keccak256("BadEncoding()"));
    bytes4 private constant BAD_STATE = bytes4(keccak256("BadState()"));
    bytes4 private constant BAD_AUTH = bytes4(keccak256("BadAuth()"));
    bytes4 private constant BAD_CONFIG = bytes4(keccak256("BadConfig()"));
    bytes4 private constant OVERFLOW = bytes4(keccak256("Overflow()"));
    bytes4 private constant EXPIRED = bytes4(keccak256("Expired()"));
    bytes4 private constant DUPLICATE = bytes4(keccak256("Duplicate()"));

    function _guard(bool condition, bytes4 code) private pure {
        if (!condition) revert ReplayFailure(code);
    }

    function _event(Replay memory r, address account, bytes32 topic, bytes memory data) private pure {
        r.events = keccak256(abi.encode(r.events, account, keccak256(abi.encode(topic)), keccak256(data)));
    }

    function _event2(Replay memory r, address account, bytes32 topic0, bytes32 topic1, bytes memory data) private pure {
        r.events = keccak256(abi.encode(r.events, account, keccak256(abi.encode(topic0, topic1)), keccak256(data)));
    }

    function _realLeg(bytes memory wire, uint256 at, bytes32 id, bytes32 d, ProofCache memory proofs) private view {
        bytes32 pk = PqbWire.word(wire, at + 1);
        _guard(id != 0 && keccak256(abi.encodePacked(pk)) == id, BAD_AUTH);
        bytes memory sig = PqbWire.slice(wire, at + 33, at + LEG);
        if (!proofs.enabled) {
            _guard(_fixtureSignature(pk, d, sig), BAD_AUTH);
            return;
        }
        bytes32 key = keccak256(abi.encodePacked(pk, d, sig));
        for (uint256 i; i < proofs.count; i++) {
            if (proofs.keys[i] == key) {
                _guard((proofs.valid >> i) & 1 == 1, BAD_AUTH);
                return;
            }
        }
        if (proofs.count == 64) _guard(_fixtureSignature(pk, d, sig), BAD_AUTH);
        else revert UncheckedProof(pk, d, sig);
    }

    function _realPair(bytes memory wire, uint256 at, bytes32[4] memory ids, bytes32 d, ProofCache memory proofs)
        private
        view
    {
        _guard(PqbWire.pqPair(wire, at), BAD_ENCODING);
        uint8 a = uint8(wire[at]);
        uint8 b = uint8(wire[at + LEG]);
        _guard(a < b && ids[a] != ids[b] && ids[a] != 0 && ids[b] != 0, BAD_AUTH);
        _guard(
            keccak256(abi.encodePacked(PqbWire.word(wire, at + 1))) == ids[a]
                && keccak256(abi.encodePacked(PqbWire.word(wire, at + LEG + 1))) == ids[b],
            BAD_AUTH
        );
        _realLeg(wire, at, ids[a], d, proofs);
        _realLeg(wire, at + LEG, ids[b], d, proofs);
    }

    function _runCalls(CallList memory calls, PqbWorld memory w, Replay memory r) private pure {
        for (uint256 i; i < calls.to.length; i++) {
            _guard(r.funds >= calls.amount[i], bytes4(0));
            if (calls.to[i] != w.account) r.funds -= calls.amount[i];
            _req(w.echoModule == address(0) || calls.to[i] != w.echoModule, "world: direct call to a module");
        }
    }

    function _pqPayment(bytes memory wire, PqbWorld memory w, Replay memory r) private view {
        (bool ok, uint256 deadline, PqOpen memory o, CallList memory calls) = PqbWire.pqSpend(wire);
        _guard(ok, BAD_ENCODING);
        _guard(deadline != 0 && w.timestamp <= deadline, EXPIRED);
        _guard(o.pqRoot != 0 && o.pqRoot == r.slots[1], BAD_CONFIG);
        uint40 nonce = uint40(uint256(r.slots[0]));
        _guard(nonce < type(uint40).max, OVERFLOW);
        bytes32 d = wrapFor(
            w.account, keccak256(abi.encode(PQSPEND_TYPEHASH, o.pqRoot, w.chainId, nonce, deadline, calls.callsHash))
        );
        _realPair(wire, 9 + PQ_OPENING, o.keyIds, d, r.proofs);
        _runCalls(calls, w, r);
        r.slots[0] = bytes32(uint256(r.slots[0]) + 1);
        _event(r, w.account, d, "");
    }

    function _pqTail(bytes memory wire, uint256 at, PqbWorld memory w, Replay memory r, bool migra) private view {
        (bool ok, PqOpen memory o) = PqbWire.pqOpening(wire, at);
        _guard(ok, BAD_ENCODING);
        if (migra) _guard(o.pqRoot != 0 && o.pqRoot == r.slots[1], BAD_CONFIG);
        uint256 p = at + PQ_OPENING;
        _guard(
            PqbWire.fits(wire, p, 52 + PAIR) && wire.length == p + 52 + PAIR && PqbWire.pqPair(wire, p + 52),
            BAD_ENCODING
        );
        _guard(o.pqRoot != 0 && o.pqRoot == r.slots[1], BAD_CONFIG);
        address module = address(uint160(PqbWire.u(wire, p, 20)));
        bytes32 code = PqbWire.word(wire, p + 20);
        _guard((module == address(0)) == (code == 0) && code != keccak256(""), BAD_CONFIG);
        uint32 epoch;
        bytes32 d;
        if (migra) {
            epoch = module == address(0) ? 0 : 1;
            d = keccak256(abi.encode(MIGRA_TYPEHASH, o.pqRoot, module, code));
            r.slots[0] = bytes32(uint256(r.slots[0]) | MODE_PQ);
            _event(r, w.account, MIGRATED_TOPIC, abi.encode(module, code));
        } else {
            epoch = uint32(uint256(r.slots[2]) >> 160);
            _guard(epoch != type(uint32).max, OVERFLOW);
            epoch++;
            d = keccak256(abi.encode(PQMODULE_TYPEHASH, o.pqRoot, epoch, module, code));
            _event(r, w.account, MODULE_CHANGED_TOPIC, abi.encode(epoch, module, code));
        }
        _realPair(wire, p + 52, o.keyIds, wrapFor(w.account, d), r.proofs);
        r.slots[2] = bytes32(uint256(uint160(module)) | (uint256(epoch) << 160));
        r.slots[3] = code;
    }

    function _distinctIds(bytes32[4] memory ids, bytes4 code) private pure returns (uint256 count) {
        for (uint256 i; i < 4; i++) {
            if (ids[i] == 0) continue;
            for (uint256 k; k < i; k++) {
                _guard(ids[i] != ids[k], code);
            }
            count++;
        }
    }

    function _certStep(bytes memory wire, uint256 at, PqbWorld memory w, Replay memory r, bool hashed)
        private
        view
        returns (uint256)
    {
        HashOpen memory h;
        bool ok;
        if (hashed) {
            (ok, h) = PqbWire.hashOpening(wire, at);
            _guard(ok, BAD_ENCODING);
            _guard(_holds(uint256(r.slots[0]), h.c, w.account), BAD_CONFIG);
        } else {
            (ok, h.pqEpoch, h.keyIds) = PqbWire.pqVector(wire, at);
            _guard(ok, BAD_ENCODING);
            h.pqRoot = GlauxRef.pqRoot(h.pqEpoch, h.keyIds);
            h.end = at + PQ_OPENING;
        }
        _guard(h.pqRoot != 0 && h.pqRoot == r.slots[1], BAD_CONFIG);
        _guard(PqbWire.fits(wire, h.end, 128), BAD_ENCODING);
        bytes32[4] memory fresh;
        for (uint256 i; i < 4; i++) {
            fresh[i] = PqbWire.word(wire, h.end + 32 * i);
        }
        _guard(_distinctIds(fresh, BAD_CONFIG) >= 2, BAD_CONFIG);
        _guard(h.pqEpoch != type(uint32).max, OVERFLOW);
        r.slots[1] = GlauxRef.pqRoot(h.pqEpoch + 1, fresh);
        uint256 p = h.end + 128;
        _realPair(
            wire,
            p,
            h.keyIds,
            wrapFor(w.account, keccak256(abi.encode(PQCERT_TYPEHASH, h.pqRoot, r.slots[1]))),
            r.proofs
        );
        p = _certProofs(wire, w.account, h, fresh, r);
        if (hashed) {
            bytes32 c = GlauxRef.commitC(h.n, h.slotHashes, GlauxRef.commitX(r.slots[1], h.salt));
            r.slots[0] = bytes32((uint256(c) & ~LOW64) | (uint256(r.slots[0]) & LOW64) | ROTATED);
        }
        _event(r, w.account, PQ_CHANGED_TOPIC, abi.encode(h.pqEpoch + 1, fresh));
        return p;
    }

    function _certProofs(
        bytes memory wire,
        address account,
        HashOpen memory h,
        bytes32[4] memory fresh,
        Replay memory r
    ) private view returns (uint256) {
        uint256 p = h.end + 128 + PAIR;
        for (uint256 i; i < 4; i++) {
            bytes32 id = fresh[i];
            if (id == 0 || id == h.keyIds[0] || id == h.keyIds[1] || id == h.keyIds[2] || id == h.keyIds[3]) continue;
            _guard(PqbWire.pqSig(wire, p) && uint8(wire[p]) == i, BAD_ENCODING);
            _realLeg(
                wire,
                p,
                id,
                wrapFor(account, keccak256(abi.encode(PQCERTKEY_TYPEHASH, h.pqRoot, r.slots[1], i, id))),
                r.proofs
            );
            p += LEG;
        }
        return p;
    }

    function _batchReplay(bytes memory wire, PqbWorld memory w, Replay memory r, bool migra) private view {
        _guard(wire.length >= 5, BAD_ENCODING);
        uint256 k = uint8(wire[4]);
        _guard(k <= 4 && (migra || k != 0), BAD_ENCODING);
        uint256 at = 5;
        bool hashed = !migra && uint256(r.slots[0]) & MODE_PQ == 0;
        for (uint256 i; i < k; i++) {
            at = _certStep(wire, at, w, r, hashed);
        }
        if (migra) _pqTail(wire, at, w, r, true);
        else _guard(at == wire.length, BAD_ENCODING);
    }

    struct CurveSeat {
        uint8 kind;
        uint256 keyAt;
        uint256 sigAt;
        bytes32 material;
        bytes32 slotHash;
    }

    function _seatAt(bytes memory wire, uint256 p) private pure returns (CurveSeat memory seat, uint256 end) {
        _guard(p < wire.length, BAD_ENCODING);
        seat.kind = uint8(wire[p]);
        _guard(seat.kind >= 1 && seat.kind <= 4, BAD_ENCODING);
        seat.keyAt = p + 1;
        end = seat.keyAt + (seat.kind < 3 ? 64 : 20);
        _guard(end <= wire.length, BAD_ENCODING);
        seat.material = keccak256(PqbWire.slice(wire, seat.keyAt, end));
        seat.slotHash = keccak256(PqbWire.slice(wire, p, end));
    }

    function _sigAt(bytes memory wire, uint256 p, CurveSeat memory seat) private pure returns (uint256 end) {
        bool ok;
        (ok, end) = PqbWire.curveSig(wire, p, seat.kind);
        _guard(ok, BAD_ENCODING);
        seat.sigAt = p;
    }

    /// @dev `d` is the wrapped digest that kinds 1 to 3 sign; `structHash` is the readable EIP-712 struct hash that a
    /// kind-4 key signs as keccak256(0x1901 || domain(account) || structHash), with no outer authorize struct.
    function _curveProof(bytes memory wire, CurveSeat memory seat, bytes32 d, bytes32 structHash, address account)
        private
        view
    {
        uint256 p = seat.sigAt;
        if (seat.kind <= 2) {
            if (seat.kind == 2) {
                uint256 adLen = uint8(wire[p]);
                uint256 f = p + 1 + adLen;
                uint256 size = PqbWire.u(wire, f, 2);
                _guard(uint8(wire[p + 33]) & 5 == 5, BAD_AUTH);
                d = GlauxRef.webauthnMessage(d, PqbWire.slice(wire, p + 1, f), PqbWire.slice(wire, f + 2, f + 2 + size));
                p = f + 2 + size;
            }
            _guard(d != 0 && uint256(d) != 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551, BAD_AUTH);
            (bool ok, bytes memory ret) = readerP256.staticcall(
                abi.encode(
                    d,
                    PqbWire.word(wire, p),
                    PqbWire.word(wire, p + 32),
                    PqbWire.word(wire, seat.keyAt),
                    PqbWire.word(wire, seat.keyAt + 32)
                )
            );
            _guard(ok && ret.length == 32 && PqbWire.word(ret, 0) == bytes32(uint256(1)), BAD_AUTH);
            return;
        }
        if (seat.kind == 4) {
            bytes32 domain = keccak256(
                abi.encode(
                    keccak256("EIP712Domain(string name,string version,address verifyingContract)"),
                    keccak256("Glaux"),
                    keccak256("1"),
                    account
                )
            );
            d = keccak256(abi.encodePacked(hex"1901", domain, structHash));
        }
        address key = address(uint160(PqbWire.u(wire, seat.keyAt, 20)));
        uint256 vs = uint256(PqbWire.word(wire, p + 32));
        uint256 s = vs & (type(uint256).max >> 1);
        uint256 n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
        _guard(
            key != address(0) && d != 0 && uint256(d) != n && s <= n / 2
                && ecrecover(d, uint8(27 + (vs >> 255)), PqbWire.word(wire, p), bytes32(s)) == key,
            BAD_AUTH
        );
    }

    function _configured(Replay memory r, address account, HashOpen memory h) private pure {
        _event(r, account, CONFIGURED_TOPIC, abi.encode(h.n, h.slotHashes, h.pqEpoch, h.keyIds, h.salt));
    }

    function _birthReplay(bytes memory wire, address account, Replay memory r) private view {
        _guard(r.slots[0] == 0, BAD_STATE);
        (bool ok, HashOpen memory h) = PqbWire.hashOpening(wire, 4);
        _guard(ok, BAD_ENCODING);
        CurveSeat[4] memory seats;
        uint256 p = h.end;
        for (uint256 i; i < h.n; i++) {
            (seats[i], p) = _seatAt(wire, p);
            p = _sigAt(wire, p, seats[i]);
        }
        uint256 pqAt = p;
        for (uint256 i; i < 4; i++) {
            if (h.keyIds[i] == 0) continue;
            _guard(PqbWire.pqSig(wire, p) && uint8(wire[p]) == i, BAD_ENCODING);
            p += LEG;
        }
        _guard(p == wire.length, BAD_ENCODING);
        _guard(h.salt == 0 && h.pqEpoch <= 1, BAD_CONFIG);
        _distinctIds(h.keyIds, BAD_CONFIG);
        _guard(cloneAddress(h.c) == account, BAD_CONFIG);
        for (uint256 i; i < h.n; i++) {
            _guard(
                seats[i].slotHash == h.slotHashes[i]
                    && (seats[i].kind <= 2 || PqbWire.u(wire, seats[i].keyAt, 20) != 0),
                BAD_CONFIG
            );
        }
        for (uint256 i; i < h.n; i++) {
            for (uint256 k; k < i; k++) {
                _guard(seats[i].material != seats[k].material, DUPLICATE);
            }
        }
        for (uint8 i; i < h.n; i++) {
            bytes32 birthStruct = keccak256(abi.encode(BIRTH_TYPEHASH, h.c, i, h.slotHashes[i]));
            _curveProof(wire, seats[i], wrapFor(account, birthStruct), birthStruct, account);
        }
        for (uint256 i; i < 4; i++) {
            if (h.keyIds[i] == 0) continue;
            _realLeg(
                wire,
                pqAt,
                h.keyIds[i],
                wrapFor(
                    account,
                    keccak256(
                        abi.encode(
                            keccak256("GlauxBirthPq(bytes32 config,uint8 index,bytes32 subject)"), h.c, i, h.keyIds[i]
                        )
                    )
                ),
                r.proofs
            );
            pqAt += LEG;
        }
        r.slots[0] = bytes32((uint256(h.c) & ~LOW64) | ANCHORED | ROTATED);
        r.slots[1] = h.pqRoot;
        _configured(r, account, h);
        for (uint256 i; i < h.n; i++) {
            _event2(r, account, DISCOVER_TOPIC, h.slotHashes[i], "");
        }
    }

    struct CurveOpen {
        uint8 i0;
        uint8 i1;
        CurveSeat a;
        CurveSeat b;
        uint8 n;
        bytes32[4] hashes;
        bytes32 x;
        uint256 end;
    }

    function _curveOpeningAt(bytes memory wire, uint256 p) private pure returns (CurveOpen memory o) {
        _guard(p < wire.length, BAD_ENCODING);
        uint8 hdr = uint8(wire[p++]);
        uint8 a = hdr & 3;
        uint8 b = (hdr >> 2) & 3;
        o.i0 = a;
        o.i1 = b;
        o.n = hdr & 16 == 0 ? 3 : 4;
        _guard(hdr < 32 && a < b && b < o.n, BAD_ENCODING);
        for (uint8 i; i < o.n; i++) {
            if (i == a || i == b) {
                CurveSeat memory seat;
                (seat, p) = _seatAt(wire, p);
                o.hashes[i] = seat.slotHash;
                if (i == a) o.a = seat;
                else o.b = seat;
            } else {
                _guard(PqbWire.fits(wire, p, 32), BAD_ENCODING);
                o.hashes[i] = PqbWire.word(wire, p);
                p += 32;
            }
        }
        _guard(PqbWire.fits(wire, p, 32), BAD_ENCODING);
        o.x = PqbWire.word(wire, p);
        o.end = p + 32;
    }

    function _votesAt(bytes memory wire, uint256 p, PqbWorld memory w, Replay memory r)
        private
        pure
        returns (CurveOpen memory o)
    {
        o = _curveOpeningAt(wire, p);
        _guard(_holds(uint256(r.slots[0]), GlauxRef.commitC(o.n, o.hashes, o.x), w.account), BAD_CONFIG);
        p = _sigAt(wire, o.end, o.a);
        o.end = _sigAt(wire, p, o.b);
    }

    /// @dev Both voters sign GlauxVote(d, voterIndex, voterSlotHash) (kinds 1 to 3), or, for kind 4, the readable vote
    /// struct keccak256(voteTypehash || body || voterIndex || voterSlotHash), where `body` is the abi.encode of the
    /// operation fields of the readable vote type (all static, so the concatenation is abi.encode of the whole).
    function _votes(
        bytes memory wire,
        CurveOpen memory o,
        bytes32 d,
        bytes32 voteTypehash,
        bytes memory body,
        address account
    ) private view {
        _guard(o.a.material != o.b.material, BAD_AUTH);
        _curveProof(
            wire,
            o.a,
            voteFor(account, d, o.i0, o.a.slotHash),
            keccak256(bytes.concat(voteTypehash, body, abi.encode(o.i0, o.a.slotHash))),
            account
        );
        _curveProof(
            wire,
            o.b,
            voteFor(account, d, o.i1, o.b.slotHash),
            keccak256(bytes.concat(voteTypehash, body, abi.encode(o.i1, o.b.slotHash))),
            account
        );
    }

    function _curvePayment(bytes memory wire, uint256 p, PqbWorld memory w, Replay memory r) private view {
        _guard(PqbWire.fits(wire, p, 5), BAD_ENCODING);
        uint256 until = PqbWire.u(wire, p, 5);
        _guard(until != 0 && w.timestamp <= until, EXPIRED);
        CurveOpen memory o = _votesAt(wire, p + 5, w, r);
        (bool ok, CallList memory calls) = PqbWire.calls(wire, o.end);
        _guard(ok && calls.end == wire.length, BAD_ENCODING);
        uint40 nonce = uint40(uint256(r.slots[0]));
        _guard(nonce != type(uint40).max, OVERFLOW);
        bytes32 d = wrapFor(w.account, keccak256(abi.encode(SPEND_TYPEHASH, w.chainId, nonce, until, calls.callsHash)));
        _votes(
            wire,
            o,
            d,
            SPEND_VOTE_TYPEHASH,
            abi.encode(w.chainId, uint64(nonce), uint40(until), calls.callsHash),
            w.account
        );
        _runCalls(calls, w, r);
        r.slots[0] = bytes32(uint256(r.slots[0]) + 1);
        _event(r, w.account, d, "");
    }

    struct ConfigReplay {
        uint8 op;
        uint8 index;
        bytes32 oldRoot;
        bytes32 newRoot;
        bytes32 newSalt;
        bytes32 subject;
        CurveSeat candidate;
        uint32 epoch;
        bytes32[4] ids;
        uint256 mask;
        uint256 proofs;
    }

    function _reserveAt(bytes memory wire, uint256 p, ConfigReplay memory c) private pure returns (uint256) {
        (bool ok, PqOpen memory old) = PqbWire.pqOpening(wire, p);
        _guard(ok && PqbWire.fits(wire, p + PQ_OPENING, 128), BAD_ENCODING);
        _guard(old.pqRoot == c.oldRoot && _distinctIds(old.keyIds, BAD_CONFIG) < 2, BAD_CONFIG);
        p += PQ_OPENING;
        for (uint256 i; i < 4; i++) {
            c.ids[i] = PqbWire.word(wire, p + i * 32);
            if (old.keyIds[i] != 0) _guard(c.ids[i] == old.keyIds[i], BAD_CONFIG);
            else if (c.ids[i] != 0) c.mask |= 1 << i;
        }
        _guard(c.mask != 0, BAD_CONFIG);
        _distinctIds(c.ids, BAD_CONFIG);
        _guard(old.pqEpoch != type(uint32).max, OVERFLOW);
        c.epoch = old.pqEpoch + 1;
        c.newRoot = GlauxRef.pqRoot(c.epoch, c.ids);
        c.subject = c.newRoot;
        return p + 128;
    }

    function _candidateAt(bytes memory wire, uint256 p, CurveOpen memory o, ConfigReplay memory c)
        private
        pure
        returns (uint256)
    {
        (c.candidate, p) = _seatAt(wire, p);
        p = _sigAt(wire, p, c.candidate);
        uint8 kind = c.candidate.kind;
        _guard(kind <= 2 || PqbWire.u(wire, c.candidate.keyAt, 20) != 0, BAD_CONFIG);
        bytes memory key = PqbWire.slice(wire, c.candidate.keyAt, c.candidate.keyAt + (kind < 3 ? 64 : 20));
        bytes32 twin = keccak256(abi.encodePacked(uint8(kind % 2 == 1 ? kind + 1 : kind - 1), key));
        c.subject = c.candidate.slotHash;
        for (uint256 i; i < o.n; i++) {
            if (i != c.index) _guard(o.hashes[i] != twin && o.hashes[i] != c.subject, DUPLICATE);
        }
        o.hashes[c.index] = c.subject;
        return p;
    }

    function _updateAt(bytes memory wire, uint256 p, PqbWorld memory w, Replay memory r)
        private
        view
        returns (uint256)
    {
        CurveOpen memory o = _votesAt(wire, p, w, r);
        p = o.end;
        _guard(PqbWire.fits(wire, p, 98), BAD_ENCODING);
        ConfigReplay memory c;
        c.op = uint8(wire[p]);
        c.index = uint8(wire[p + 1]);
        _guard(c.op >= 1 && c.op <= 4, BAD_ENCODING);
        c.oldRoot = PqbWire.word(wire, p + 2);
        _guard(GlauxRef.commitX(c.oldRoot, PqbWire.word(wire, p + 34)) == o.x && c.oldRoot == r.slots[1], BAD_CONFIG);
        c.newSalt = PqbWire.word(wire, p + 66);
        c.newRoot = c.oldRoot;
        p += 98;
        if (c.op == 1) {
            _guard(c.index < o.n, BAD_ENCODING);
        } else if (c.op == 2) {
            _guard(o.n == 3 && c.index == 3, BAD_ENCODING);
            o.n = 4;
        } else if (c.op == 3) {
            _guard(o.n == 4 && c.index == 3, BAD_ENCODING);
            o.n = 3;
            o.hashes[3] = 0;
        } else {
            _guard(c.index == 0, BAD_ENCODING);
        }
        if (c.op < 3) p = _candidateAt(wire, p, o, c);
        else if (c.op == 4) p = _reserveAt(wire, p, c);
        uint16 un = uint16(uint256(r.slots[0]) >> 40);
        _guard(un != type(uint16).max, OVERFLOW);
        un++;
        c.proofs = p;
        for (uint256 i; i < 4; i++) {
            if (c.mask & (1 << i) == 0) continue;
            _guard(PqbWire.pqSig(wire, p) && uint8(wire[p]) == i, BAD_ENCODING);
            p += LEG;
        }
        _finishUpdate(wire, w.account, r, o, c, un);
        return p;
    }

    function _finishUpdate(
        bytes memory wire,
        address account,
        Replay memory r,
        CurveOpen memory o,
        ConfigReplay memory c,
        uint16 un
    ) private view {
        bytes32 configStruct = keccak256(abi.encode(CONFIG_TYPEHASH, un, c.op, c.index, c.subject, c.newSalt));
        bytes32 d = wrapFor(account, configStruct);
        if (c.op == 4) {
            _votes(
                wire,
                o,
                d,
                RESERVE_CONFIG_VOTE_TYPEHASH,
                abi.encode(un, c.oldRoot, c.epoch, keccak256(abi.encodePacked(c.ids)), c.newSalt),
                account
            );
        } else {
            _votes(wire, o, d, CONFIG_VOTE_TYPEHASH, abi.encode(un, c.op, c.index, c.subject, c.newSalt), account);
        }
        if (c.op < 3) _curveProof(wire, c.candidate, d, configStruct, account);
        if (c.op == 4) {
            for (uint256 i; i < 4; i++) {
                if (c.mask & (1 << i) == 0) continue;
                bytes32 proof = keccak256(
                    abi.encode(
                        keccak256(
                            "GlauxPqReserveKey(bytes32 configDigest,bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 keyId)"
                        ),
                        d,
                        c.oldRoot,
                        c.newRoot,
                        i,
                        c.ids[i]
                    )
                );
                _realLeg(wire, c.proofs, c.ids[i], wrapFor(account, proof), r.proofs);
                c.proofs += LEG;
            }
            _event(r, account, PQ_CHANGED_TOPIC, abi.encode(c.epoch, c.ids));
        }
        bytes32 commitment = GlauxRef.commitC(o.n, o.hashes, GlauxRef.commitX(c.newRoot, c.newSalt));
        r.slots[0] = bytes32((uint256(commitment) & ~LOW64) | ((uint256(r.slots[0]) + (1 << 40)) & LOW64) | ROTATED);
        r.slots[1] = c.newRoot;
        _event(
            r,
            account,
            keccak256("KeyChanged(uint16,uint8,uint8,bytes32,bytes32)"),
            abi.encode(un, c.op, c.index, c.subject, c.newSalt)
        );
        if (c.op < 3) {
            _event2(r, account, DISCOVER_TOPIC, c.subject, "");
        }
    }

    function _publishReplay(bytes memory wire, address account, Replay memory r) private pure {
        _guard(uint256(r.slots[0]) & ANCHORED != 0, BAD_STATE);
        (bool ok, HashOpen memory h) = PqbWire.hashOpening(wire, 4);
        _guard(ok && h.end == wire.length, BAD_ENCODING);
        _guard(_holds(uint256(r.slots[0]), h.c, account) && h.pqRoot == r.slots[1], BAD_CONFIG);
        bytes32 key = bytes32(uint256(1 << 48) | (uint256(uint16(uint256(r.slots[0]) >> 40)) << 32) | h.pqEpoch);
        _guard(r.slots[4] != key, DUPLICATE);
        r.slots[4] = key;
        _configured(r, account, h);
    }

    function replayWire(Input memory input, PqbWorld memory w) external view returns (Replay memory r) {
        require(msg.sender == address(this));
        bytes memory wire = input.wire;
        bytes32[5] memory slots = input.slots;
        uint256 value = input.value;
        uint256 funds = input.funds;
        r.proofs = input.proofs;
        r.slots = slots;
        r.funds = funds + value;
        if (wire.length == 0) return r;
        bytes4 sel = bytes4(wire);
        uint256 st = uint256(slots[0]);
        if (sel == SEL_INIT) {
            _birthReplay(wire, w.account, r);
        } else if (sel == SEL_PUBLISH) {
            _publishReplay(wire, w.account, r);
        } else if (sel == SEL_PQ_CERT || sel == SEL_MIGRA) {
            _guard(
                st & ANCHORED != 0 && st & (LOCK | UPGRADED) == 0 && (sel != SEL_MIGRA || st & MODE_PQ == 0), BAD_STATE
            );
            _batchReplay(wire, w, r, sel == SEL_MIGRA);
        } else if (sel == SEL_PQ_SPEND || sel == SEL_PQ_MODULE) {
            _guard(st & (ANCHORED | MODE_PQ | LOCK | UPGRADED) == (ANCHORED | MODE_PQ), BAD_STATE);
            if (sel == SEL_PQ_SPEND) _pqPayment(wire, w, r);
            else _pqTail(wire, 4, w, r, false);
        } else if (sel == SEL_SPEND || sel == SEL_CONFIG || sel == SEL_UPDATE_SPEND) {
            _guard(st & (ANCHORED | MODE_PQ | LOCK | UPGRADED) == ANCHORED, BAD_STATE);
            if (sel == SEL_SPEND) {
                _curvePayment(wire, 4, w, r);
            } else if (sel == SEL_CONFIG) {
                _guard(_updateAt(wire, 4, w, r) == wire.length, BAD_ENCODING);
            } else {
                _guard(wire.length > 4 && uint8(wire[4]) > 0, BAD_ENCODING);
                uint256 p = 5;
                for (uint256 i; i < uint8(wire[4]); i++) {
                    p = _updateAt(wire, p, w, r);
                }
                _curvePayment(wire, p, w, r);
            }
        } else if (!isReaderKnown(wire)) {
            (string memory outcome, bytes memory output) = _forward(wire, value, slots, w);
            if (!eq(outcome, "success")) revert ReplayFailure(bytes4(output));
            r.ret = output;
        } else if (sel == SEL_EXEC4337) {
            revert ReplayFailure(BAD_STATE);
        } else {
            _replayAbi(wire, w, r, value);
        }
    }

    struct UserOperation {
        address sender;
        uint256 nonce;
        bytes initCode;
        bytes callData;
        bytes32 accountGasLimits;
        uint256 preVerificationGas;
        bytes32 gasFees;
        bytes paymasterAndData;
        bytes signature;
    }

    struct ValidationInput {
        uint8 mode;
        bytes callData;
        bytes sig;
        bytes32 message;
    }

    function _canonical(bytes memory body, bytes memory encoding) private pure {
        _req(keccak256(body) == keccak256(encoding), "world: non-canonical ABI input");
    }

    /// @dev Verify heads and tail lengths before ABI decoding can allocate memory. Each tail must start
    /// exactly where the preceding one ends (spec §5.10).
    function _abiTuple(bytes memory body, uint256 start, string memory fields) private pure {
        bytes memory kinds = bytes(fields);
        uint256 head = kinds.length * 32;
        _req(start <= body.length && head <= body.length - start, "world: malformed ABI input");
        uint256 cursor = start + head;
        for (uint256 i; i < kinds.length; i++) {
            uint256 value = uint256(PqbWire.word(body, start + 32 * i));
            bytes1 kind = kinds[i];
            if (kind == "a") {
                _req(value <= type(uint160).max, "world: malformed ABI input");
            } else if (kind == "c") {
                _req(uint224(value) == 0, "world: malformed ABI input");
            } else if (kind == "u") {
                _req(value <= 255, "world: malformed ABI input");
            } else if (kind == "b" || kind == "l" || kind == "t") {
                _req(value == cursor - start && body.length - cursor >= 32, "world: malformed ABI input");
                if (kind == "t") {
                    _abiTuple(body, cursor, "awbbwwwbb");
                    cursor = body.length;
                    continue;
                }
                uint256 length = uint256(PqbWire.word(body, cursor));
                cursor += 32;
                uint256 words = kind == "l" ? length : length / 32 + (length % 32 == 0 ? 0 : 1);
                _req(words <= (body.length - cursor) / 32, "world: malformed ABI input");
                cursor += words * 32;
            }
        }
        _req(cursor == body.length, "world: non-canonical ABI input");
    }

    function _prefixEnd(bytes memory sig) private pure returns (uint256 end) {
        (bool ok, uint256 p, uint256 a, uint256 b) = PqbWire.curveOpening(sig, 5);
        if (ok) (ok, p) = PqbWire.curveSig(sig, p, a);
        if (ok) (ok, end) = PqbWire.curveSig(sig, p, b);
        _guard(ok, BAD_ENCODING);
    }

    function _birthSuffix(bytes memory sig, uint256 p, address account) private pure {
        (bool ok, HashOpen memory h) = PqbWire.hashOpening(sig, p);
        _guard(ok, BAD_ENCODING);
        p = h.end;
        for (uint256 i; i < h.n; i++) {
            CurveSeat memory seat;
            (seat, p) = _seatAt(sig, p);
            p = _sigAt(sig, p, seat);
        }
        for (uint256 i; i < 4; i++) {
            if (h.keyIds[i] == 0) continue;
            _guard(PqbWire.pqSig(sig, p) && uint8(sig[p]) == i, BAD_ENCODING);
            p += LEG;
        }
        _guard(p == sig.length, BAD_ENCODING);
        _guard(cloneAddress(h.c) == account, BAD_CONFIG);
    }

    function _wrapperVote(ValidationInput memory v, PqbWorld memory w, Replay memory r)
        private
        view
        returns (bytes memory)
    {
        _guard(v.mode <= 2, BAD_ENCODING);
        if (v.mode == 0) {
            uint256 end = _prefixEnd(v.sig);
            return abi.encode(end, v.sig.length - end, uint256(0));
        }
        uint256 st = uint256(r.slots[0]);
        _guard(st & (ANCHORED | MODE_PQ | UPGRADED) == ANCHORED, BAD_STATE);
        bytes32 d;
        bytes32 voteTypehash;
        bytes memory body;
        if (v.mode == 1) {
            _guard(st & LOCK == 0, BAD_STATE);
            uint256 end = _prefixEnd(v.sig);
            _guard(v.callData.length >= 38 && bytes4(v.callData) == SEL_EXEC4337, BAD_ENCODING);
            (bool ok, CallList memory calls) = PqbWire.calls(v.callData, 38);
            _guard(ok && calls.end == v.callData.length, BAD_ENCODING);
            if (end != v.sig.length) _birthSuffix(v.sig, end, w.account);
            uint256 until = PqbWire.u(v.sig, 0, 5);
            _guard(until != 0, EXPIRED);
            CurveOpen memory open = _curveOpeningAt(v.sig, 5);
            _guard(
                PqbWire.word(v.callData, 4) == GlauxRef.commitC(open.n, open.hashes, open.x)
                    && PqbWire.u(v.callData, 36, 2) == uint16(st >> 40),
                BAD_CONFIG
            );
            d = wrapFor(w.account, keccak256(abi.encode(USEROP_TYPEHASH, v.message, until)));
            (voteTypehash, body) = (USEROP_VOTE_TYPEHASH, abi.encode(v.message, uint40(until)));
        } else {
            _guard(v.callData.length == 0 && _prefixEnd(v.sig) == v.sig.length, BAD_ENCODING);
            uint256 until = PqbWire.u(v.sig, 0, 5);
            _guard(until != 0 && w.timestamp <= until, EXPIRED);
            d = wrapFor(
                w.account,
                keccak256(
                    abi.encode(
                        keccak256("GlauxMessage(uint256 chainId,bytes32 hash,uint40 validUntil)"),
                        w.chainId,
                        v.message,
                        until
                    )
                )
            );
            (voteTypehash, body) = (MESSAGE_VOTE_TYPEHASH, abi.encode(w.chainId, v.message, uint40(until)));
        }
        _votes(v.sig, _votesAt(v.sig, 5, w, r), d, voteTypehash, body, w.account);
        return abi.encode(v.mode == 1 ? PqbWire.u(v.sig, 0, 5) << 160 : uint256(1), uint256(0), uint256(0));
    }

    function messageVote(bytes memory signature, bytes32 message, PqbWorld memory w, Replay memory r) external view {
        require(msg.sender == address(this));
        _wrapperVote(ValidationInput(2, "", signature, message), w, r);
    }

    function _hook(bytes4 sel, bytes memory body) private pure returns (bytes memory) {
        if (sel == SEL_ON_ERC721_RECEIVED) {
            _abiTuple(body, 0, "aawb");
            (address a, address b, uint256 id, bytes memory d) = abi.decode(body, (address, address, uint256, bytes));
            _canonical(body, abi.encode(a, b, id, d));
        } else if (sel == SEL_ON_ERC1155_RECEIVED) {
            _abiTuple(body, 0, "aawwb");
            (address a, address b, uint256 id, uint256 n, bytes memory d) =
                abi.decode(body, (address, address, uint256, uint256, bytes));
            _canonical(body, abi.encode(a, b, id, n, d));
        } else if (sel == SEL_ON_ERC1155_BATCH_RECEIVED) {
            _abiTuple(body, 0, "aallb");
            (address a, address b, uint256[] memory ids, uint256[] memory ns, bytes memory d) =
                abi.decode(body, (address, address, uint256[], uint256[], bytes));
            _canonical(body, abi.encode(a, b, ids, ns, d));
        } else {
            _abiTuple(body, 0, "aaawbb");
            (address a, address b, address c, uint256 n, bytes memory d, bytes memory more) =
                abi.decode(body, (address, address, address, uint256, bytes, bytes));
            _canonical(body, abi.encode(a, b, c, n, d, more));
            return "";
        }
        return abi.encode(sel);
    }

    /// @dev isValidSignature (spec §7.3). With MODE_PQ or UPGRADED on, the core verifies no curve signature: an
    /// upgraded account, and an anchored one after MIGRA, LOCK included, forwards to its admissible module, which
    /// in the corpus returns the calldata; without one, or unanchored, the answer is 0xffffffff (spec §6.5).
    function _replayMessage(bytes memory wire, bytes memory body, PqbWorld memory w, Replay memory r) private view {
        _abiTuple(body, 0, "wb");
        (bytes32 message, bytes memory sig) = abi.decode(body, (bytes32, bytes));
        _canonical(body, abi.encode(message, sig));
        uint256 st = uint256(r.slots[0]);
        if (st & (MODE_PQ | UPGRADED) != 0) {
            bool forwarded = st & (UPGRADED | ANCHORED) != 0 && _admissible(r.slots, w);
            r.ret = forwarded ? wire : abi.encode(bytes4(0xffffffff));
            return;
        }
        try this.messageVote(sig, message, w, r) {
            r.ret = abi.encode(SEL_IS_VALID_SIGNATURE);
        } catch (bytes memory err) {
            if (bytes4(err) != ReplayFailure.selector) {
                assembly ("memory-safe") { revert(add(err, 32), mload(err)) }
            }
            r.ret = abi.encode(bytes4(0xffffffff));
        }
    }

    function _replayAbi(bytes memory wire, PqbWorld memory w, Replay memory r, uint256 value) private view {
        bytes4 sel = bytes4(wire);
        bool hook =
            sel == SEL_ON_ERC721_RECEIVED || sel == SEL_ON_ERC1155_RECEIVED || sel == SEL_ON_ERC1155_BATCH_RECEIVED;
        if (!hook && sel != SEL_VALIDATE_USEROP) _guard(value == 0, bytes4(0));
        if (sel == SEL_STATE || sel == SEL_PQ_ROOT || sel == SEL_INIT_HASH || sel == SEL_MODULE) {
            _req(wire.length == 4, "world: non-canonical ABI input");
            if (sel == SEL_STATE) r.ret = abi.encode(r.slots[0]);
            if (sel == SEL_PQ_ROOT) r.ret = abi.encode(r.slots[1]);
            if (sel == SEL_INIT_HASH) r.ret = abi.encode(initHashOf(IMPL_ADDR));
            if (sel == SEL_MODULE) {
                r.ret =
                    abi.encode(address(uint160(uint256(r.slots[2]))), uint32(uint256(r.slots[2]) >> 160), r.slots[3]);
            }
            return;
        }
        bytes memory body = PqbWire.slice(wire, 4, wire.length);
        if (hook || sel == SEL_TOKENS_RECEIVED) {
            r.ret = _hook(sel, body);
        } else if (sel == SEL_SUPPORTS_INTERFACE) {
            _abiTuple(body, 0, "c");
            bytes4 id = abi.decode(body, (bytes4));
            _canonical(body, abi.encode(id));
            r.ret = abi.encode(id == IID_ERC165 || id == IID_ERC721_RECEIVER || id == IID_ERC1155_RECEIVER);
        } else if (sel == SEL_VALIDATE_USEROP) {
            _abiTuple(body, 0, "tww");
            (UserOperation memory op, bytes32 hash, uint256 missing) =
                abi.decode(body, (UserOperation, bytes32, uint256));
            _canonical(body, abi.encode(op, hash, missing));
            // The sender is distinct from the entry point in every declared world.
            r.ret = abi.encode(uint256(1));
        } else if (sel == SEL_IS_VALID_SIGNATURE) {
            _replayMessage(wire, body, w, r);
        } else if (sel == SEL_DECODE_VALIDATION) {
            _abiTuple(body, 0, "ubbw");
            ValidationInput memory v;
            (v.mode, v.callData, v.sig, v.message) = abi.decode(body, (uint8, bytes, bytes, bytes32));
            _canonical(body, abi.encode(v.mode, v.callData, v.sig, v.message));
            r.ret = _wrapperVote(v, w, r);
        } else {
            revert PqbRejected("world: unsupported ABI operation");
        }
    }

    function _reasonName(bytes4 code) private pure returns (string memory) {
        if (code == BAD_AUTH) return "BadAuth";
        if (code == BAD_CONFIG) return "BadConfig";
        if (code == BAD_ENCODING) return "BadEncoding";
        if (code == BAD_STATE) return "BadState";
        if (code == DUPLICATE) return "Duplicate";
        if (code == EXPIRED) return "Expired";
        if (code == OVERFLOW) return "Overflow";
        if (code == bytes4(keccak256("NoModule()"))) return "NoModule";
        if (code == 0) return "revert";
        revert PqbRejected("world: unknown replay error");
    }

    function _eventTopicsHash(Json memory j, uint256 topics) private pure returns (bytes32) {
        uint256 nt = j.count(topics);
        _req(nt == 1 || nt == 2, "expected.events: differs from oracle replay");
        uint256 t0 = j.first(topics);
        if (nt == 1) return keccak256(abi.encode(_wordIn(j, t0, "event topic")));
        return keccak256(abi.encode(_wordIn(j, t0, "event topic"), _wordIn(j, j.next(t0), "event topic")));
    }

    function _declaredEvents(Json memory j, uint256 e) private pure returns (bytes32 events) {
        uint256 list = j.get(e, "events");
        for (uint256 ev = j.first(list); ev != 0; ev = j.next(ev)) {
            events = keccak256(
                abi.encode(
                    events,
                    _addressIn(j, j.get(ev, "address"), "event address"),
                    _eventTopicsHash(j, j.get(ev, "topics")),
                    keccak256(_bytesIn(j, j.get(ev, "data"), "event data"))
                )
            );
        }
    }

    struct Input {
        ProofCache proofs;
        bytes wire;
        bytes32[5] slots;
        uint256 funds;
        uint256 value;
    }

    /// @dev The isolated frame rolls back the entire operation on failure. Resolve a missing signature
    /// in the caller so its authenticated verdict survives that rollback and is shared by sibling cases.
    function _result(Input memory input, PqbWorld memory w)
        private
        view
        returns (Replay memory actual, string memory outcome)
    {
        outcome = "success";
        while (true) {
            try this.replayWire(input, w) returns (Replay memory result) {
                return (result, outcome);
            } catch (bytes memory err) {
                if (bytes4(err) == UncheckedProof.selector) {
                    (bytes32 pk, bytes32 d, bytes memory sig) =
                        abi.decode(PqbWire.slice(err, 4, err.length), (bytes32, bytes32, bytes));
                    ProofCache memory cache = input.proofs;
                    uint256 n = cache.count;
                    assert(n < 64);
                    cache.keys[n] = keccak256(abi.encodePacked(pk, d, sig));
                    if (_fixtureSignature(pk, d, sig)) cache.valid |= 1 << n;
                    cache.count = n + 1;
                    continue;
                }
                if (bytes4(err) == PqbRejected.selector) {
                    assembly ("memory-safe") { revert(add(err, 32), mload(err)) }
                }
                if (err.length != 36 || bytes4(err) != ReplayFailure.selector) {
                    revert ReplayUnavailable();
                }
                bytes4 code;
                assembly ("memory-safe") { code := mload(add(err, 36)) }
                outcome = _reasonName(code);
                actual.ret = code == bytes4(0) ? bytes("") : abi.encodePacked(code);
                actual.slots = input.slots;
                actual.funds = input.funds;
                return (actual, outcome);
            }
        }
    }

    function _compareReplay(
        Json memory j,
        uint256 node,
        Expected memory e,
        PqbWorld memory w,
        Input memory input,
        Settle memory x,
        bool strict
    ) internal view returns (bytes32[5] memory, uint256) {
        if (x.settles) _callDomain(x.calls, w.account);
        (Replay memory actual, string memory outcome) = _result(input, w);
        if (
            input.wire.length != 0 && !isReaderKnown(input.wire)
                && (!eq(outcome, e.outcome) || keccak256(e.ret) != keccak256(actual.ret))
        ) {
            x.note = "world.echoModule: forwarding does not match the outcome";
        } else if (!eq(outcome, e.outcome)) {
            x.note = string.concat("expected.outcome: declared ", e.outcome, ", oracle returned ", outcome);
        } else if (keccak256(abi.encode(e.slots)) != keccak256(abi.encode(actual.slots))) {
            x.note = "expected.slots: differs from oracle replay";
        } else if (_declaredEvents(j, node) != actual.events) {
            x.note = "expected.events: differs from oracle replay";
        } else if (keccak256(e.ret) != keccak256(actual.ret)) {
            x.note = "expected.returndata: differs from oracle replay";
        }
        if (bytes(x.note).length != 0) {
            if (strict) revert PqbRejected(x.note);
            x.verdict = 1;
            x.decided = eq(outcome, "revert") ? "" : outcome;
            x.decidedRet = actual.ret;
        }
        return (actual.slots, actual.funds);
    }

    function _replayHistorySteps(Json memory j, Hist memory h, Expected[] memory expected, bool strict) private view {
        bytes32[5] memory slots = h.start;
        uint256 funds = h.world.balance;
        for (uint256 i; i < expected.length; i++) {
            _req(funds <= type(uint256).max - h.value[i], "world.balance: invalid unsigned integer");
            h.funds[i] = funds;
            Input memory input = Input(h.proofs, h.data[i], slots, funds, h.value[i]);
            Settle memory x = _wireCalls(h.data[i]);
            uint256 node = j.get(h.stepNode[i], "expected");
            (slots, funds) = _compareReplay(j, node, expected[i], h.world, input, x, strict);
            h.verdict[i] = x.verdict;
            h.decided[i] = x.decided;
            h.decidedRet[i] = x.decidedRet;
            h.note[i] = x.note;
        }
        h.endFunds = funds;
    }

    function _stepHead(Json memory j, Hist memory h, uint256 i, uint256 s) private pure {
        uint256 kind = j.get(s, "kind");
        bool curve = j.isString(kind, "curve");
        bool birth = j.isString(kind, "birth");
        _req(curve || birth || j.isString(kind, "pq"), "invalid step kind");
        _req(
            j.hasOnly(s, curve ? "kind value expected curve" : "kind value expected calldata"),
            "step: missing or unexpected fields"
        );
        h.kind[i] = curve ? bytes32("curve") : (birth ? bytes32("birth") : bytes32("pq"));
        h.value[i] = _uintIn(j, j.get(s, "value"), type(uint256).max, "step.value: invalid unsigned integer");
    }

    function _stepBody(Json memory j, Hist memory h, uint256 i, bytes32[5] memory before) private pure {
        uint256 s = h.stepNode[i];
        if (h.kind[i] == "curve") {
            (h.data[i],) = _curve(j, j.get(s, "curve"), before, h.world);
        } else {
            h.data[i] = _bytesIn(j, j.get(s, "calldata"), "step.calldata: expected an even-length 0x byte string");
            if (h.kind[i] == "birth") _birth(h.data[i], h.world);
        }
    }

    /// @dev The opening of a birth gives the account: the CREATE2 address from Nick with the commitment as salt.
    function _birth(bytes memory data, PqbWorld memory w) private pure {
        _req(data.length >= 4 && bytes4(data) == SEL_INIT, "invalid birth selector");
        (bool ok, HashOpen memory o) = PqbWire.hashOpening(data, 4);
        _req(ok, "world.account: the birth carries no opening");
        _req(cloneAddress(o.c) == w.account, "world.account: does not match the birth");
    }

    /// @notice Reads the history at node `v` with every check of the reader. With `strict` false, an outcome that
    /// the world decides otherwise is recorded in the verdicts instead of refusing the document.
    function readHistory(Json memory j, uint256 v, bool strict) internal view returns (Hist memory h) {
        ProofCache memory cache;
        return _historyWithProofs(j, v, strict, cache);
    }

    function _historyWithProofs(Json memory j, uint256 v, bool strict, ProofCache memory cache)
        internal
        view
        returns (Hist memory h)
    {
        h.proofs = cache;
        h.node = v;
        string memory fields = "id family spec chainId components world steps signatures slhVerifications";
        if (j.isString(j.get(v, "family"), "VS-12")) fields = string.concat(fields, " exchange");
        if (j.isString(j.get(v, "family"), "VS-13")) fields = string.concat(fields, " counter settlement");
        h.synthetic = j.get(v, "pre") != 0;
        if (h.synthetic) fields = string.concat(fields, " pre");
        _req(j.hasOnly(v, fields), "history: missing or unexpected fields");
        h.world = readWorld(j, v);
        if (h.synthetic) _readPre(j, v, h);
        h.world.chainId = _uintIn(j, j.get(v, "chainId"), type(uint256).max, "chainId: invalid unsigned integer");
        _components(j, j.get(v, "components"));
        uint256 steps = j.get(v, "steps");
        uint256 n = _listIn(j, steps, true, "steps: invalid array");
        h.stepNode = j.items(steps);
        _req(
            j.kindOf(h.stepNode[0]) == PqbJson.OBJ && j.isString(j.get(h.stepNode[0], "kind"), "birth") != h.synthetic,
            "missing birth"
        );
        (h.kind, h.data, h.value, h.funds) = (new bytes32[](n), new bytes[](n), new uint256[](n), new uint256[](n));
        (h.verdict, h.decided, h.decidedRet, h.note) =
        (new uint256[](n), new string[](n), new bytes[](n), new string[](n));
        Expected[] memory expected = _prepareSteps(j, h);
        _signatures(j, j.get(v, "signatures"));
        _replayHistorySteps(j, h, expected, strict);
    }

    function _prepareSteps(Json memory j, Hist memory h) private pure returns (Expected[] memory expected) {
        uint256 n = h.stepNode.length;
        expected = new Expected[](n);
        bytes32[5] memory before = h.start;
        for (uint256 i; i < n; i++) {
            uint256 step = h.stepNode[i];
            _stepHead(j, h, i, step);
            expected[i] = readExpected(j, j.get(step, "expected"));
            _moduleDomain(expected[i].slots, h.world);
            _stepBody(j, h, i, before);
            before = expected[i].slots;
        }
    }

    /// @notice The five slots that the document declares before step `i` of the history.
    function slotsBefore(Json memory j, Hist memory h, uint256 i) internal pure returns (bytes32[5] memory) {
        if (i == 0) return h.start;
        return _slotsIn(j, j.path(h.stepNode[i - 1], "expected.slots"));
    }
}

/// @dev A shard of single-field mutations: its control histories and the nodes of its cases.
struct Shard9 {
    Hist[] bases;
    uint256[] caseNode;
}

/// @dev One mutation case: the control it mutates, the flipped bit, its declared outcome and what the world decides.
struct Case9 {
    uint256 base;
    uint256 offset;
    uint256 mask;
    uint256 slh;
    uint256 mutationSlh;
    PqbReader.Expected expected;
    Settle settle;
}

/// @dev What one traced delivery did, frame by frame. The account is a clone: its own frame delegates to the
/// implementation, whose frame is the core. `coreReads` and `coreWrites` are the storage accesses of that frame
/// alone; `moduleReads` and `moduleWrites` those of every frame below it that runs in the storage of the account.
/// `delegations` counts the DELEGATECALLs made by the core frame; `destination` and `delegated` are the code
/// address and the calldata of the first one. `coreCalls` counts every other call made by the core frame.
struct Trace {
    bool ok;
    bytes ret;
    bytes32[] coreReads;
    bytes32[] coreWrites;
    bytes32[] moduleReads;
    bytes32[] moduleWrites;
    uint256 delegations;
    address destination;
    bytes delegated;
    uint256 coreCalls;
}

/// @notice Shared kit of the account conformance tests driven by the generated vectors: integrity of the corpus,
/// the declared world, the replay of every step kind, the probes of the SLH verifier, and the mutation and
/// synthetic-state helpers.
/// @dev Written from the specification: spec §5.3-§5.7 (commitment, state word, grammar, domains), §5.9-§5.10
/// (reception and dispatch), §6.2-§6.5 and §7.1, §7.7-§7.9 (operations). Nothing here decides an outcome from the
/// account sources. No step of a history is ever executed inside a state-diff recording: storage accesses come
/// from vm.record/vm.accesses and logs from vm.recordLogs. The one traced entry, deliverTraced, is for calls that
/// verify no SLH signature (unknown calldata, views, rejected entries): it attributes each access to its frame.
abstract contract PqbKit is PqbReader {
    using PqbJson for Json;

    // ------------------------------------------------------------------------------------------------ constants

    string internal constant PQB_DIR = "test/vectors/pqb/";
    string internal constant MANIFEST_FILE = "PQB-MANIFEST.json";
    /// @dev One account (n = 3, fingerprints at positions 0 and 1) in every context: certificate with HashOpening,
    /// certificate after MIGRA, MIGRA without and with one certificate, PQ spend, PQ module change.
    string internal constant V_CERT_H = "vs-1-n3-m3-p01-hash-k1-det";
    string internal constant V_CERT_PQ = "vs-1-n3-m3-p01-pq-k1-det";
    string internal constant V_MIGRA0 = "vs-1-n3-m3-p01-migra-k0-det";
    string internal constant V_MIGRA1 = "vs-1-n3-m3-p01-migra-k1-det";
    string internal constant V_SPEND = "vs-1-n3-m3-p01-spend-det";
    string internal constant V_MODULE = "vs-1-n3-m3-p01-module-det";
    /// @dev Spec §8.1 point 4: the two slots of the optional PQ scheme. The base core never touches them.
    uint256 internal constant SCHEME_SLOT = uint256(keccak256("glaux.account.pqScheme")) - 1;
    uint256 internal constant SCHEME_HASH_SLOT = uint256(keccak256("glaux.account.pqSchemeHash")) - 1;
    /// @dev Where the real verifier lives while a selective double stands at the verifier address.
    address internal constant REAL_VERIFIER = address(uint160(0xA0F4));
    /// @dev GAS, SLOAD, POP, STOP: a call target that reads the slot named by its gas at entry, so that the list
    /// of its reads tells every entry and its gas, also when the caller reverts afterwards.
    bytes internal constant GAS_PROBE = hex"5a545000";

    uint256 internal constant W_STATE = 1;
    uint256 internal constant W_ROOT = 2;
    uint256 internal constant W_MODULE = 4;
    uint256 internal constant W_MODULE_HASH = 8;
    uint256 internal constant W_PUBLISHED = 16;

    // ---------------------------------------------------------------------------------------------------- state

    address private observedVerifier;
    address private constant CALL_MARKER = address(0xA0F5);
    address private constant OBSERVED_BACKEND = address(0xA0F6);

    struct ExpectedLeg {
        bytes32 calldataHash;
        uint64 count;
        bool atLeast;
    }

    struct WorldCollision {
        address target;
        string role;
    }

    WorldCollision[] internal worldCollisions;
    ExpectedLeg[] private requiredLegs;
    uint256 private requiredCountPlusOne;
    bool internal countWorldSteps;
    PqbWorld internal world;
    address internal acct;
    /// @dev Identity of every step executed since the world was installed: kind, value, keccak256(calldata).
    bytes32[] internal journal;
    bytes32 internal worldKey;
    /// @dev The PQ vector rebuilt from the Configured and PqChanged events alone (spec §7.9).
    uint32 internal eventEpoch;
    bytes32[4] internal eventKeyIds;
    /// @dev A call target whose storage reads are returned with every delivery (zero: none).
    address internal probed;
    /// @dev Storage reads of `probed` during the last delivery, in order.
    bytes32[] internal probeReads;

    function installReaderVerifier() internal {
        fixtureVerifier = deployCode("GlauxSlhVerifier.sol:GlauxSlhVerifier");
        readerP256 = deployCode(P256_SOFT_ARTIFACT);
    }

    function setUp() public virtual override {
        super.setUp();
        installReaderVerifier();
        observedVerifier = address(new PqbObservedVerifier());
        // CALLDATACOPY; KECCAK256; SLOAD; POP; STOP. One read for each invocation, including reverted frames.
        vm.etch(CALL_MARKER, hex"365f5f37365f20545000");
        deployCodeTo("GlauxSlhVerifier.sol:GlauxSlhVerifier", SLH_VERIFIER_ADDR);
        deployCodeTo("GlauxEntry.sol:GlauxEntry", abi.encode(IMPL_ADDR), ENTRY_ADDR);
        vm.label(SLH_VERIFIER_ADDR, "GlauxSlhVerifier");
        vm.label(ENTRY_ADDR, "GlauxEntry");
    }

    // ------------------------------------------------------------------------------------------------ integrity

    function _vectorPath(bytes memory path) private pure returns (bool ok) {
        // vs-[0-9]+-[a-z0-9-]+\.json
        uint256 n = path.length;
        if (n < 11 || bytes3(path) != "vs-") return false;
        assembly ("memory-safe") {
            let at := add(path, 35)
            let end := add(add(path, 32), n)
            let digits := at
            for {} lt(sub(byte(0, mload(at)), 0x30), 10) {} { at := add(at, 1) }
            // at least one digit, a dash, at least one body byte, then the five bytes of the suffix
            ok := and(and(gt(at, digits), eq(byte(0, mload(at)), 0x2d)), lt(add(at, 6), end))
            ok := and(ok, eq(shr(216, mload(sub(end, 5))), 0x2e6a736f6e))
            for { at := add(at, 1) } and(ok, lt(at, sub(end, 5))) { at := add(at, 1) } {
                let c := byte(0, mload(at))
                ok := or(or(lt(sub(c, 0x61), 26), lt(sub(c, 0x30), 10)), eq(c, 0x2d))
            }
        }
    }

    function _lowerHex64(bytes memory text) private pure returns (bool ok) {
        if (text.length != 64) return false;
        assembly ("memory-safe") {
            ok := 1
            for { let i := 0 } lt(i, 64) { i := add(i, 1) } {
                let c := byte(0, mload(add(add(text, 32), i)))
                if iszero(or(lt(sub(c, 0x30), 10), lt(sub(c, 0x61), 6))) {
                    ok := 0
                    break
                }
            }
        }
    }

    /// @dev Byte order of two strings: -1, 0 or 1.
    function _before(bytes memory a, bytes memory b) internal pure returns (int256 r) {
        assembly ("memory-safe") {
            let la := mload(a)
            let lb := mload(b)
            let n := la
            if lt(lb, la) { n := lb }
            for { let i := 0 } lt(i, n) { i := add(i, 32) } {
                let x := mload(add(add(a, 32), i))
                let y := mload(add(add(b, 32), i))
                if lt(sub(n, i), 32) {
                    let drop := shl(3, sub(32, sub(n, i)))
                    x := shr(drop, x)
                    y := shr(drop, y)
                }
                if iszero(eq(x, y)) {
                    r := 1
                    if lt(x, y) { r := not(0) }
                    break
                }
            }
            if iszero(r) {
                if lt(la, lb) { r := not(0) }
                if gt(la, lb) { r := 1 }
            }
        }
    }

    /// @dev Returns `(true, basename)` only when `path` is a direct child of `PQB_DIR` (no extra `/`).
    function _pqbChildName(bytes memory path) private pure returns (bool, bytes memory) {
        bytes memory dir = bytes(PQB_DIR);
        uint256 dirLen = dir.length;
        if (path.length <= dirLen) return (false, "");
        for (uint256 i; i < dirLen; i++) {
            if (path[i] != dir[i]) return (false, "");
        }
        for (uint256 i = dirLen; i < path.length; i++) {
            if (path[i] == "/") return (false, "");
        }
        return (true, PqbWire.slice(path, dirLen, path.length));
    }

    /// @dev Raw `VmSafe.readFile` call, overridable in tests to simulate absent files without touching disk.
    function _readFileRaw(string memory path) internal view virtual returns (bool ok, bytes memory out) {
        bytes memory request = abi.encodeCall(VmSafe.readFile, (path));
        address cheats = address(vm);
        assembly ("memory-safe") {
            out := mload(0x40)
            ok := staticcall(gas(), cheats, add(request, 32), mload(request), 0, 0)
            switch ok
            case 0 {
                let n := returndatasize()
                mstore(out, n)
                returndatacopy(add(out, 32), 0, n)
                mstore(0x40, add(add(out, 32), and(add(n, 31), not(31))))
            }
            default {
                // Return data: offset, then the length and the bytes of the string.
                returndatacopy(out, 32, sub(returndatasize(), 32))
                mstore(0x40, add(add(out, 32), and(add(mload(out), 31), not(31))))
            }
        }
    }

    function _fileMissing(string memory path) internal view virtual returns (bool) {
        try vm.exists(path) returns (bool exists) {
            return !exists;
        } catch {
            return false;
        }
    }

    /// @notice The bytes of a file, copied once into memory.
    function readBytes(string memory path) internal view returns (bytes memory out) {
        bool ok;
        (ok, out) = _readFileRaw(path);
        if (ok) return out;

        // The same reader also opens the tracked manifest and parity fixtures.
        (bool directChild, bytes memory name) = _pqbChildName(bytes(path));
        if (directChild && keccak256(name) != keccak256(bytes(MANIFEST_FILE)) && _fileMissing(path)) {
            string memory manifestPath = string.concat(PQB_DIR, MANIFEST_FILE);
            (bool manifestOk, bytes memory manifestText) = _readFileRaw(manifestPath);
            if (!manifestOk) {
                if (_fileMissing(manifestPath)) revert(string.concat("PQB manifest missing: ", manifestPath));
                assembly ("memory-safe") {
                    revert(add(manifestText, 32), mload(manifestText))
                }
            }
            (bool listed,,,) = _manifestLookup(manifestText, name);
            if (listed) {
                revert(
                    "PQB vector missing. Prepare the corpus from the repository root.\n"
                    "pqb_dir=$(mktemp -d /tmp/glaux-pqb.XXXXXX)\n"
                    "python3 scripts/oracle/gen_pqb_vectors.py --out \"$pqb_dir\"\n"
                    "find \"$pqb_dir\" -name 'vs-*.json' -exec sh -c 'cp \"$@\" test/vectors/pqb/' sh {} +\n"
                    "python3 scripts/oracle/gen_pqb_vectors.py --verify \"$pqb_dir\" && "
                    "diff -qr -x PQB-MANIFEST.json \"$pqb_dir\" test/vectors/pqb\n"
                    "python3 scripts/oracle/gen_pqb_vectors.py --verify test/vectors/pqb rejects the tracked "
                    "PQB-MANIFEST.json as an extra file."
                );
            }
        }

        assembly ("memory-safe") {
            revert(add(out, 32), mload(out))
        }
    }

    /// @notice SHA-256 of `data`, hashed in place.
    function sha256Of(bytes memory data) internal view returns (bytes32 digest) {
        assembly ("memory-safe") {
            if iszero(staticcall(gas(), 2, add(data, 32), mload(data), 0, 32)) { revert(0, 0) }
            digest := mload(0)
        }
    }

    /// @notice Checks the bytes of a manifest against `pin`, then reads it whole: closed fields, seed, `files`
    /// rows, each row closed, with a vector path and a SHA-256, paths strictly increasing.
    /// @dev The pin, the count and the text are inputs: the tests also give altered ones.
    function readManifest(bytes memory text, bytes32 pin, uint256 files) internal view returns (Json memory m) {
        _req(sha256Of(text) == pin, "manifest: differs from its pin");
        m = PqbJson.parse(text);
        uint256 r = m.root();
        _req(m.hasOnly(r, "files seed"), "manifest: missing or unexpected fields");
        _req(m.isString(m.get(r, "seed"), SEED), "manifest seed mismatch");
        uint256 rows = m.get(r, "files");
        uint256 n = _listIn(m, rows, true, "manifest.files: invalid array");
        _req(n == files, "manifest: entries differ from the pinned count");
        bytes memory previous;
        for (uint256 row = m.first(rows); row != 0; row = m.next(row)) {
            _req(m.hasOnly(row, "path sha256 family spec"), "manifest row: missing or unexpected fields");
            bytes memory path = m.str(m.get(row, "path"));
            _req(_vectorPath(path), "invalid vector path");
            _req(_lowerHex64(m.str(m.get(row, "sha256"))), "invalid sha256");
            if (previous.length != 0) {
                int256 order = _before(previous, path);
                _req(order != 0, "duplicate manifest path");
                _req(order < 0, "manifest paths out of order");
            }
            previous = path;
        }
    }

    /// @notice The row of `file` in a manifest already read: its SHA-256, family and spec.
    function manifestRow(Json memory m, string memory file)
        internal
        pure
        returns (bytes32 sha, string memory family, string memory spec)
    {
        for (uint256 row = m.first(m.get(m.root(), "files")); row != 0; row = m.next(row)) {
            if (!m.isString(m.get(row, "path"), file)) continue;
            (, bytes memory digest) = PqbJson.unhex(abi.encodePacked("0x", m.str(m.get(row, "sha256"))), 0, 66);
            return (bytes32(digest), string(m.str(m.get(row, "family"))), string(m.str(m.get(row, "spec"))));
        }
        revert PqbRejected("corpus inventory mismatch: the manifest has no such file");
    }

    /// @dev How many bytes of `t` equal `c`.
    function _countByte(bytes memory t, uint256 c) private pure returns (uint256 total) {
        assembly ("memory-safe") {
            let ones := 0x0101010101010101010101010101010101010101010101010101010101010101
            let low := mul(ones, 0x7f)
            let pattern := mul(ones, c)
            let n := mload(t)
            let p := add(t, 32)
            let last := add(p, and(n, not(31)))
            for {} lt(p, last) { p := add(p, 32) } {
                let x := xor(mload(p), pattern)
                let z := not(or(or(add(and(x, low), low), x), low))
                total := add(total, shr(248, mul(shr(7, z), ones)))
            }
            for { let end := add(add(t, 32), n) } lt(p, end) { p := add(p, 1) } {
                total := add(total, eq(byte(0, mload(p)), c))
            }
        }
    }

    function _startsRow(bytes memory t, uint256 at) private pure returns (bool) {
        // {"family":
        if (at + 10 > t.length) return false;
        bytes10 head;
        assembly ("memory-safe") {
            head := mload(add(add(t, 32), at))
        }
        return head == bytes10('{"family":');
    }

    function _manifestLookup(bytes memory t, bytes memory file)
        private
        view
        returns (bool, bytes32, string memory, string memory)
    {
        require(sha256Of(t) == PqbVectorPins.MANIFEST_SHA256, "manifest differs from its pin");
        require(
            _countByte(t, 0x7b) == PqbVectorPins.GENERATED_FILES + 1, "manifest entries differ from the pinned count"
        );
        uint256 lo;
        uint256 hi = t.length;
        while (lo < hi) {
            uint256 mid = (lo + hi) / 2;
            uint256 from = mid;
            while (from < hi && !_startsRow(t, from)) from++;
            if (from >= hi) {
                hi = mid;
                continue;
            }
            uint256 to = from;
            while (to < t.length && t[to] != "}") to++;
            _req(to < t.length, "manifest row");
            Json memory row = PqbJson.parse(PqbWire.slice(t, from, to + 1));
            _req(row.hasOnly(1, "path sha256 family spec"), "manifest row: missing or unexpected fields");
            int256 order = _before(row.str(row.get(1, "path")), file);
            if (order < 0) {
                lo = from + 1;
            } else if (order > 0) {
                hi = mid;
            } else {
                bytes memory digest = row.str(row.get(1, "sha256"));
                _req(_lowerHex64(digest), "invalid sha256");
                (, digest) = PqbJson.unhex(abi.encodePacked("0x", digest), 0, 66);
                return
                    (true, bytes32(digest), string(row.str(row.get(1, "family"))), string(row.str(row.get(1, "spec"))));
            }
        }
        return (false, bytes32(0), "", "");
    }

    /// @notice The row of `file` in the pinned manifest on disk.
    /// @dev External so that the manifest occupies memory only inside this frame. The bytes are checked against
    /// the pin and their number of objects against the pinned count; the row is then found by bisection on the
    /// paths (the manifest lists them in increasing order) and read with the strict reader, and its path is
    /// compared with `file`. The whole manifest is read with every check, order and count included, by the tests
    /// of the reader.
    function manifestRowExt(string calldata file)
        external
        view
        returns (bytes32 sha, string memory family, string memory spec)
    {
        bytes memory t = readBytes(string.concat(PQB_DIR, MANIFEST_FILE));
        bool found;
        (found, sha, family, spec) = _manifestLookup(t, bytes(file));
        if (!found) revert("corpus inventory mismatch: the manifest has no such file");
    }

    /// @notice Reads the bytes `text` as the vector file `file` of a manifest row: the SHA-256 of the bytes, the
    /// strict JSON, the header, then the id, family, spec and seed that the row and the manifest declare.
    function readDocument(bytes memory text, string memory file, bytes32 sha, string memory family, string memory spec)
        internal
        view
        returns (Json memory j)
    {
        _req(sha256Of(text) == sha, "sha256 mismatch");
        j = PqbJson.parse(text);
        string memory declared = readHeader(j);
        uint256 v = j.root();
        _req(
            eq(string.concat(string(j.str(j.get(v, "id"))), ".json"), file) && eq(declared, family)
                && j.isString(j.get(v, "spec"), spec),
            "manifest metadata mismatch"
        );
        _req(j.get(v, "seed") == 0 || j.isString(j.get(v, "seed"), SEED), "vector seed mismatch");
    }

    /// @notice Opens the vector `id` of the pinned corpus: manifest pin and count, SHA-256 of the file, strict
    /// JSON, header and manifest metadata.
    function load(string memory id) internal view returns (Json memory) {
        string memory file = string.concat(id, ".json");
        (bytes32 sha, string memory family, string memory spec) = this.manifestRowExt(file);
        return readDocument(readBytes(string.concat(PQB_DIR, file)), file, sha, family, spec);
    }

    /// @notice The history at `at` of a loaded document ("" for the document itself, "bases[1]" inside a shard).
    function historyAt(Json memory j, string memory at, bool strict) internal view returns (Hist memory) {
        uint256 v = j.path(j.root(), at);
        _req(v != 0, "history: no such node");
        return readHistory(j, v, strict);
    }

    // ------------------------------------------------------------------------------- mutation shards (VS-9)

    function _control(bytes memory id) private pure returns (bool) {
        // vs-9-control-(hash|pq|migra|spend|module)-(det|hedged)
        bytes32 h = keccak256(id);
        string[5] memory kinds = ["hash", "pq", "migra", "spend", "module"];
        for (uint256 i = 0; i < 5; i++) {
            if (h == keccak256(abi.encodePacked("vs-9-control-", kinds[i], "-det"))) return true;
            if (h == keccak256(abi.encodePacked("vs-9-control-", kinds[i], "-hedged"))) return true;
        }
        return false;
    }

    /// @notice The closed head of a mutation shard and its control histories, each read as a history.
    function readShard9(Json memory j) internal view virtual returns (Shard9 memory s) {
        ProofCache memory cache;
        return _readShard9(j, cache);
    }

    function _readShard9(Json memory j, ProofCache memory cache) internal view returns (Shard9 memory s) {
        uint256 v = j.root();
        _req(
            j.hasOnly(v, "id family spec seed cases slhVerifications bases slhCases"),
            "shard: missing or unexpected fields"
        );
        uint256 cases = j.get(v, "cases");
        uint256 n = _listIn(j, cases, true, "invalid shard");
        _req(j.kindOf(j.get(v, "seed")) == PqbJson.STR && n <= 1000, "invalid shard");
        uint256 bases = j.get(v, "bases");
        _listIn(j, bases, true, "bases: invalid array");
        uint256[] memory nodes = j.items(bases);
        s.bases = new Hist[](nodes.length);
        cache.enabled = true;
        for (uint256 i = 0; i < nodes.length; i++) {
            uint256 b = nodes[i];
            _controlShape(j, b);
            s.bases[i] = _historyWithProofs(j, b, true, cache);
            _uintIn(j, j.get(b, "slhVerifications"), SLH_BUDGET, "invalid unsigned integer");
        }
        s.caseNode = j.items(cases);
    }

    function _controlShape(Json memory j, uint256 b) private pure {
        _req(
            j.kindOf(b) == PqbJson.OBJ && j.isString(j.get(b, "family"), "VS-9")
                && j.isString(j.get(b, "spec"), specOf("VS-9")) && j.kindOf(j.get(b, "id")) == PqbJson.STR
                && _control(j.str(j.get(b, "id"))),
            "invalid mutation control"
        );
        uint256 steps = j.get(b, "steps");
        uint256 last;
        if (j.kindOf(steps) == PqbJson.ARR) {
            for (uint256 step = j.first(steps); step != 0; step = j.next(step)) {
                last = step;
            }
        }
        _req(j.isString(j.get(last, "kind"), "pq"), "mutation control must end with a compact operation");
    }

    /// @notice One case of a mutation shard, with every check of the reader: the mutated wire replaces only the
    /// calldata of the last step of its control, in the world, slots and funds of that control before that step.
    function readCase9(Json memory j, Shard9 memory s, uint256 index, bool strict)
        internal
        view
        returns (Case9 memory x)
    {
        uint256 c = s.caseNode[index];
        _req(
            j.hasOnly(c, "base field offset xor expected slhVerifications mutationSlhVerifications"),
            "case: missing or unexpected fields"
        );
        x.base = _uintIn(j, j.get(c, "base"), s.bases.length - 1, "case.base: invalid unsigned integer");
        Hist memory b = s.bases[x.base];
        uint256 last = b.data.length - 1;
        bytes memory wire = b.data[last];
        _req(wire.length != 0, "case.offset: invalid unsigned integer");
        x.offset = _uintIn(j, j.get(c, "offset"), wire.length - 1, "case.offset: invalid unsigned integer");
        x.mask = _uintIn(j, j.get(c, "xor"), 255, "case.xor: invalid unsigned integer");
        _req(
            x.mask != 0 && x.mask & (x.mask - 1) == 0 && j.kindOf(j.get(c, "field")) == PqbJson.STR,
            "invalid field mutation"
        );
        x.slh = _uintIn(j, j.get(c, "slhVerifications"), SLH_BUDGET, "invalid unsigned integer");
        x.mutationSlh = _uintIn(j, j.get(c, "mutationSlhVerifications"), x.slh, "invalid unsigned integer");
        x.expected = readExpected(j, j.get(c, "expected"));
        _req(b.funds[last] <= type(uint256).max - b.value[last], "world.balance: invalid unsigned integer");
        _caseDomain(x.expected.slots, b.world);
        wire[x.offset] = bytes1(uint8(wire[x.offset]) ^ uint8(x.mask));
        x.settle = _wireCalls(wire);
        Input memory input = Input(b.proofs, wire, slotsBefore(j, b, last), b.funds[last], b.value[last]);
        _compareReplay(j, j.get(c, "expected"), x.expected, b.world, input, x.settle, strict);
        wire[x.offset] = bytes1(uint8(wire[x.offset]) ^ uint8(x.mask));
    }

    function _caseDomain(bytes32[5] memory slots, PqbWorld memory w) private pure {
        if (uint256(slots[0]) & MODE_PQ == 0) return;
        address module = address(uint160(uint256(slots[2])));
        _req(
            module == address(0) || !(isInfrastructure(module) || module == w.account),
            "world.module: outside the corpus domain"
        );
    }

    /// @notice The totals that a mutation shard declares over all its cases: the number of cases that reach a
    /// verification and the largest budget.
    function readShard9Totals(Json memory j, Shard9 memory s) internal view {
        uint256 reaching;
        uint256 largest;
        for (uint256 i; i < s.caseNode.length; i++) {
            uint256 mark;
            assembly { mark := mload(0x40) }
            Case9 memory x = readCase9(j, s, i, true);
            if (x.mutationSlh != 0) reaching++;
            if (x.slh > largest) largest = x.slh;
            // The fixed-size proof cache lives with the control histories, before this case.
            assembly { mstore(0x40, mark) }
        }
        uint256 v = j.root();
        uint256 declared = _uintIn(j, j.get(v, "slhCases"), s.caseNode.length, "invalid unsigned integer");
        _req(declared == reaching, "incorrect count of cryptographic mutations");
        (, uint256 budget) = j.uintOf(j.get(v, "slhVerifications"));
        _req(budget == largest, "incorrect shard budget");
    }

    // ------------------------------------------------------------------------------- signed fixtures (VS-12, VS-13)

    /// @notice The closed shape of an exchange or counter-limit fixture: two bounded compact transactions, at
    /// most eight signature records, the signing mode in the id, the extra fields of the family, then the history.
    /// @dev Reconstruct both compact transactions, their messages and their state transitions (plan §3).
    /// SLH authentication is delegated to a real verifier independent of the fault-injection backend.
    function readSigned(Json memory j) internal view returns (Hist memory h) {
        uint256 v = j.root();
        uint256 steps = j.get(v, "steps");
        bool bounded = j.kindOf(steps) == PqbJson.ARR && j.count(steps) == 2;
        for (uint256 s = bounded ? j.first(steps) : 0; s != 0; s = j.next(s)) {
            uint256 kind = j.get(s, "kind");
            uint256 data = j.get(s, "calldata");
            (uint256 from, uint256 to) = data == 0 ? (0, 0) : j.span(data);
            bounded = bounded && (j.isString(kind, "birth") || j.isString(kind, "pq")) && j.kindOf(data) == PqbJson.STR
                && to - from - 2 <= 2 + 2 * (4 * LEG + 1024);
        }
        _req(bounded, "expected two bounded compact transactions");
        uint256 signatures = j.get(v, "signatures");
        _req(_listIn(j, signatures, true, "signatures: invalid array") <= 8, "too many signature records");
        bool exchange = j.isString(j.get(v, "family"), "VS-12");
        bytes memory id = j.str(j.get(v, "id"));
        _req(_endsWith(id, "-det") || _endsWith(id, "-hedged"), "unknown signing mode");
        h = readHistory(j, v, true);
        if (exchange) {
            _readExchange(j, j.get(v, "exchange"), h);
        } else {
            _readCounter(j, v, h);
            _counterHistory(j, h);
        }
    }

    function _readExchange(Json memory j, uint256 x, Hist memory h) private view {
        _req(j.hasOnly(x, "origin target form structPreimages"), "exchange: missing or unexpected fields");
        string memory origin = string(j.str(j.get(x, "origin")));
        string memory target = string(j.str(j.get(x, "target")));
        bool single = j.isString(j.get(x, "form"), "single-leg");
        _req(
            isFamilyOfSignatures(origin) && isFamilyOfSignatures(target) && !eq(target, "PQRESERVEKEY")
                && !eq(origin, target),
            "invalid exchange families"
        );
        _req(
            j.isString(j.get(x, "form"), "canonical") || (single && eq(origin, "BIRTHPQ") && eq(target, "MIGRA")),
            "invalid exchange form"
        );
        uint256 preimages = j.get(x, "structPreimages");
        _req(
            _listIn(j, preimages, true, "exchange.structPreimages: invalid array") == (single ? 1 : 2),
            "exchange.structPreimages: one message for each exchanged leg"
        );
        ExchangeLayout memory layout = _exchangeLayout(h.data[1], target);
        uint256 count = single ? 1 : 2;
        _exchangeEnvelope(h, layout.at, count);
        _exchangeHistory(j, h, layout, origin, target, single);
        uint256 node = j.first(preimages);
        for (uint256 i = 0; i < count; i++) {
            bytes memory preimage =
                _bytesIn(j, node, "exchange.structPreimages: expected an even-length 0x byte string");
            _checkExchangeLeg(h, layout, origin, target, i, preimage);
            node = j.next(node);
        }
    }

    function _exchangeEnvelope(Hist memory h, uint256 at, uint256 count) private pure {
        bytes memory rejected = h.data[0];
        bytes memory control = h.data[1];
        _req(rejected.length + (2 - count) * LEG == control.length, "exchange: submitted length");
        _req(
            keccak256(slice(rejected, 0, at)) == keccak256(slice(control, 0, at))
                && keccak256(slice(rejected, at + count * LEG, rejected.length))
                    == keccak256(slice(control, at + PAIR, control.length)),
            "exchange: bytes outside the substituted legs"
        );
    }

    struct ExchangeLayout {
        uint256 at;
        bytes32[4] ids;
    }

    /// @dev Locate the substituted pair from the grammar of the positive control (spec §5.6).
    function _exchangeLayout(bytes memory wire, string memory target) private pure returns (ExchangeLayout memory x) {
        bytes4 selector = bytes4(wire);
        bool ok;
        if (selector == SEL_INIT) {
            HashOpen memory o;
            (ok, o) = PqbWire.hashOpening(wire, 4);
            _req(ok && o.n == 3 && eq(target, "BIRTHPQ"), "exchange: birth control");
            x.ids = o.keyIds;
            // Each of the three fixture seats carries kind 3, a 20-byte key and a 64-byte signature.
            x.at = o.end + 3 * (1 + 20 + 64);
            _req(wire.length == x.at + 4 * LEG, "exchange: birth proofs");
        } else if (selector == SEL_PQ_CERT) {
            Cert memory c;
            (ok, c) = PqbWire.cert(wire, 5, true);
            _req(ok && wire[4] == 0x01 && c.end == wire.length, "exchange: certificate control");
            _req(eq(target, c.proofs == 0 ? "PQCERT" : "PQCERTKEY"), "exchange: certificate target");
            _req(c.proofs == 0 || c.proofs == 2, "exchange: certificate proofs");
            x.ids = c.newIds;
            x.at = c.proofs == 0 ? c.pairAt : c.proofsAt;
        } else {
            uint256 opening;
            if (selector == SEL_PQ_SPEND && eq(target, "PQSPEND")) {
                opening = 9;
                x.at = opening + PQ_OPENING;
                _req(wire.length == x.at + PAIR + 1 && wire[wire.length - 1] == 0, "exchange: spend calls");
            } else {
                bool migration = selector == SEL_MIGRA && eq(target, "MIGRA");
                _req(migration || (selector == SEL_PQ_MODULE && eq(target, "PQMODULE")), "exchange: selector");
                if (migration) _req(wire.length >= 5 && wire[4] == 0, "exchange: migration certificates");
                opening = migration ? 5 : 4;
                x.at = opening + PQ_OPENING + 20 + 32;
                _req(wire.length == x.at + PAIR, "exchange: module pair");
            }
            (ok,, x.ids) = PqbWire.pqVector(wire, opening);
            _req(ok, "exchange: opening");
        }
        for (uint256 i = 0; i < 4; i++) {
            _req(x.ids[i] != 0, "invalid exchange fingerprints");
            for (uint256 k = 0; k < i; k++) {
                _req(x.ids[k] != x.ids[i], "invalid exchange fingerprints");
            }
        }
    }

    /// @dev The seven source messages of plan §3. Every field is derived from the world and the control keys.
    function _exchangeMessage(string memory role, bytes32[4] memory ids, PqbWorld memory w, uint256 seat)
        private
        pure
        returns (bytes memory)
    {
        bytes32 root = GlauxRef.pqRoot(1, ids);
        bytes32 next = GlauxRef.pqRoot(2, ids);
        if (eq(role, "PQCERT")) return abi.encode(PQCERT_TYPEHASH, root, next);
        if (eq(role, "MIGRA")) return abi.encode(MIGRA_TYPEHASH, root, address(0), bytes32(0));
        if (eq(role, "PQMODULE")) return abi.encode(PQMODULE_TYPEHASH, root, uint32(1), address(0), bytes32(0));
        if (eq(role, "PQSPEND")) {
            return abi.encode(PQSPEND_TYPEHASH, root, w.chainId, uint64(0), uint40(2000), keccak256(""));
        }
        if (eq(role, "BIRTHPQ")) {
            bytes32[4] memory hashes = [seatHash(1), seatHash(2), seatHash(3), bytes32(0)];
            bytes32 c = GlauxRef.commitC(3, hashes, GlauxRef.commitX(root, 0));
            return abi.encode(keccak256(bytes(typeText(12))), c, seat, ids[seat]);
        }
        if (eq(role, "PQCERTKEY")) {
            bytes32[4] memory oldIds = [bytes32(0), bytes32(0), ids[2], ids[3]];
            return abi.encode(PQCERTKEY_TYPEHASH, GlauxRef.pqRoot(1, oldIds), next, seat, ids[seat]);
        }
        _req(eq(role, "PQRESERVEKEY"), "invalid exchange families");
        bytes32[4] memory added = [ids[0], ids[1], bytes32(0), bytes32(0)];
        bytes32 addedRoot = GlauxRef.pqRoot(1, added);
        bytes32 config = wrapFor(
            w.account,
            keccak256(abi.encode(CONFIG_TYPEHASH, uint16(1), uint8(4), uint8(0), addedRoot, bytes32(uint256(101))))
        );
        return abi.encode(keccak256(bytes(typeText(14))), config, bytes32(0), addedRoot, seat, ids[seat]);
    }

    function _checkExchangeLeg(
        Hist memory h,
        ExchangeLayout memory x,
        string memory origin,
        string memory target,
        uint256 seat,
        bytes memory preimage
    ) private view {
        uint256 at = x.at + seat * LEG;
        bytes32 pk = wordIn(h.data[1], at + 1);
        _req(
            uint8(h.data[1][at]) == seat && uint8(h.data[0][at]) == seat && wordIn(h.data[0], at + 1) == pk
                && keccak256(abi.encodePacked(pk)) == x.ids[seat],
            "exchange: leg identity"
        );
        bytes32 structHash = keccak256(_exchangeMessage(origin, x.ids, h.world, seat));
        _req(keccak256(preimage) == structHash, "exchange: source preimage");
        bytes32 source = wrapFor(h.world.account, structHash);
        bytes32 destination = wrapFor(h.world.account, keccak256(_exchangeMessage(target, x.ids, h.world, seat)));
        bytes memory submitted = slice(h.data[0], at + 33, at + LEG);
        bytes memory control = slice(h.data[1], at + 33, at + LEG);
        _req(
            _fixtureSignature(pk, source, submitted) && !_fixtureSignature(pk, destination, submitted)
                && _fixtureSignature(pk, destination, control),
            "exchange: leg signature"
        );
    }

    function _readCounter(Json memory j, uint256 v, Hist memory h) private pure {
        _req(h.synthetic, "missing limit pre-state");
        uint256 counter = j.get(v, "counter");
        _req(
            j.isString(counter, "nonce") || j.isString(counter, "pqEpoch") || j.isString(counter, "moduleEpoch"),
            "invalid limit counter"
        );
        bytes32[4] memory ids = h.preOpening.keyIds;
        _req(
            ids[0] != 0 && ids[1] != 0 && ids[0] != ids[1] && ids[2] == 0 && ids[3] == 0, "invalid counter fingerprints"
        );
        _checkSettlement(j, j.get(v, "settlement"), h);
    }

    function _checkSettlement(Json memory j, uint256 settlement, Hist memory h) private pure {
        _req(j.hasOnly(settlement, "recipient recipientBefore after"), "settlement: missing or unexpected fields");
        address recipient = _addressIn(j, j.get(settlement, "recipient"), "settlement.recipient: incorrect byte length");
        _req(recipient == address(1013), "settlement: unexpected recipient");
        _uintIn(j, j.get(settlement, "recipientBefore"), 0, "settlement.recipientBefore: not zero");
        uint256 afterList = j.get(settlement, "after");
        _req(
            _listIn(j, afterList, true, "settlement.after: invalid array") == 2,
            "settlement.after: one entry for each action"
        );
        uint256 paid;
        if (bytes4(h.data[0]) == SEL_PQ_SPEND) {
            (bool ok,,, CallList memory calls) = PqbWire.pqSpend(h.data[0]);
            _req(
                ok && calls.to.length == 1 && calls.to[0] == recipient && calls.amount[0] == 7,
                "settlement: expected payment"
            );
            paid = calls.amount[0];
        }
        _req(h.world.balance >= paid, "settlement: insufficient funds");
        for (uint256 a = j.first(afterList); a != 0; a = j.next(a)) {
            _req(j.hasOnly(a, "account recipient"), "settlement.after: missing or unexpected fields");
            uint256 accountAfter =
                _uintIn(j, j.get(a, "account"), type(uint256).max, "settlement.after: invalid unsigned integer");
            uint256 recipientAfter =
                _uintIn(j, j.get(a, "recipient"), type(uint256).max, "settlement.after: invalid unsigned integer");
            _req(
                accountAfter == h.world.balance - paid && recipientAfter == paid,
                "settlement: balances after the payment and overflow"
            );
        }
    }

    function _fixtureOpening(uint32 epoch, bytes32[4] memory ids) private pure returns (HashOpen memory o) {
        o.n = 3;
        o.slotHashes = [seatHash(1), seatHash(2), seatHash(3), bytes32(0)];
        o.pqEpoch = epoch;
        o.keyIds = ids;
        o.pqRoot = GlauxRef.pqRoot(epoch, ids);
        o.c = GlauxRef.commitC(3, o.slotHashes, GlauxRef.commitX(o.pqRoot, 0));
    }

    function _openingBytes(HashOpen memory o) private pure returns (bytes memory) {
        return abi.encodePacked(o.n, o.slotHashes[0], o.slotHashes[1], o.slotHashes[2], o.pqEpoch, o.keyIds, o.salt);
    }

    function _fixtureMode(Json memory j, string memory stem) private pure returns (string memory mode) {
        bytes memory id = j.str(j.get(j.root(), "id"));
        mode = _endsWith(id, "-det") ? "det" : "hedged";
        bytes memory expected = bytes(string.concat(stem, "-", mode));
        for (uint256 k = 0; k < expected.length; k++) {
            uint8 c = uint8(expected[k]);
            if (c >= 65 && c <= 90) expected[k] = bytes1(c + 32);
        }
        _req(keccak256(id) == keccak256(expected), "signed history: id");
    }

    function _fixtureWorld(Hist memory h, bytes32[4] memory ids, bool birth) private pure {
        _req(
            h.world.account == cloneAddress(_fixtureOpening(1, ids).c) && h.world.chainId == 31337
                && h.world.sender == address(1011) && h.world.echoModule == address(0xA005)
                && h.world.balance == 1_000_000 && h.world.timestamp == 1000,
            "signed history: world"
        );
        bytes32 kind = birth ? bytes32("birth") : bytes32("pq");
        _req(
            h.synthetic != birth && h.kind[0] == kind && h.kind[1] == kind && h.value[0] == 0 && h.value[1] == 0,
            "signed history: steps"
        );
    }

    struct SignedResult {
        bytes32[5] slots;
        bytes32 topic;
        bytes eventData;
    }

    function _checkResult(Json memory j, Hist memory h, uint256 step, string memory outcome, SignedResult memory r)
        private
        pure
    {
        uint256 e = j.get(h.stepNode[step], "expected");
        Expected memory declared = readExpected(j, e);
        _req(
            eq(outcome, declared.outcome) && keccak256(abi.encode(declared.slots)) == keccak256(abi.encode(r.slots)),
            "signed history: outcome or slots"
        );
        if (!eq(outcome, "success")) return; // readExpected already closed the error bytes and empty event list.
        uint256 events = j.get(e, "events");
        _req(declared.ret.length == 0 && j.count(events) == 1, "signed history: result");
        _fixtureEvent(j, j.first(events), h.world.account, r);
    }

    function _fixtureEvent(Json memory j, uint256 ev, address account, SignedResult memory r) private pure {
        uint256 topics = j.get(ev, "topics");
        _req(
            _addressIn(j, j.get(ev, "address"), "event address") == account && j.count(topics) == 1
                && _wordIn(j, j.first(topics), "event topic") == r.topic
                && keccak256(_bytesIn(j, j.get(ev, "data"), "event data")) == keccak256(r.eventData),
            "signed history: event"
        );
    }

    function _record(Json memory j, uint256 node, string memory mode, string memory family, bytes32 pk, bytes32 d)
        private
        pure
        returns (uint256)
    {
        _req(
            node != 0 && j.isString(j.get(node, "family"), family) && j.isString(j.get(node, "mode"), mode)
                && _wordIn(j, j.get(node, "pk"), "record key") == pk
                && _wordIn(j, j.get(node, "digest"), "record digest") == d,
            "signed history: signature record"
        );
        return j.next(node);
    }

    function _verifyFixtureLeg(bytes memory wire, uint256 at, uint256 seat, bytes32 id, bytes32 d)
        private
        view
        returns (bytes32 pk)
    {
        _req(PqbWire.pqSig(wire, at) && uint8(wire[at]) == seat, "signed history: seat");
        pk = wordIn(wire, at + 1);
        _req(
            keccak256(abi.encodePacked(pk)) == id && _fixtureSignature(pk, d, slice(wire, at + 33, at + LEG)),
            "signed history: signature"
        );
    }

    struct ExchangeControl {
        bytes prefix;
        bytes suffix;
        HashOpen opening;
        SignedResult result;
        uint256 legs;
        uint256 displaced;
        uint256 budget;
    }

    function _buildControl(Hist memory h, bytes32[4] memory ids, string memory target)
        private
        pure
        returns (ExchangeControl memory c)
    {
        bool birth = eq(target, "BIRTHPQ");
        bool proofs = eq(target, "PQCERTKEY");
        bytes32[4] memory oldIds = [ids[0], ids[1], ids[2], ids[3]];
        if (proofs) (oldIds[0], oldIds[1]) = (bytes32(0), bytes32(0));
        c.opening = _fixtureOpening(1, oldIds);
        HashOpen memory o = c.opening;
        c.legs = birth || proofs ? 4 : 2;
        c.displaced = proofs ? 2 : 0;
        c.budget = birth ? 5 : proofs ? 7 : 4;
        bool pq = eq(target, "PQSPEND") || eq(target, "PQMODULE");
        if (!birth) {
            _req(h.preOpening.c == o.c, "signed history: opening");
            c.result.slots[0] = bytes32(birthWord(o.c) | (pq ? MODE_PQ : 0));
            c.result.slots[1] = o.pqRoot;
        }
        _req(keccak256(abi.encode(c.result.slots)) == keccak256(abi.encode(h.start)), "signed history: pre-state");
        if (birth) {
            c.prefix = abi.encodePacked(SEL_INIT, _openingBytes(o));
            for (uint256 i = 0; i < 3; i++) {
                bytes32 d = wrapFor(
                    h.world.account, keccak256(abi.encode(keccak256(bytes(typeText(11))), o.c, i, o.slotHashes[i]))
                );
                c.prefix = bytes.concat(c.prefix, abi.encodePacked(uint8(3), seatAddress(i + 1)), curveVote(i + 1, d));
            }
            c.result.slots[0] = bytes32(birthWord(o.c));
            c.result.slots[1] = o.pqRoot;
            c.result.topic = CONFIGURED_TOPIC;
            c.result.eventData = abi.encode(o.n, o.slotHashes, o.pqEpoch, ids, o.salt);
        } else if (proofs || eq(target, "PQCERT")) {
            c.prefix = abi.encodePacked(SEL_PQ_CERT, uint8(1), _openingBytes(o), ids);
            HashOpen memory next = _fixtureOpening(2, ids);
            c.result.slots[0] = bytes32(birthWord(next.c));
            c.result.slots[1] = next.pqRoot;
            c.result.topic = PQ_CHANGED_TOPIC;
            c.result.eventData = abi.encode(uint32(2), ids);
        } else if (eq(target, "MIGRA")) {
            c.prefix = abi.encodePacked(SEL_MIGRA, uint8(0), uint32(1), ids, address(0), bytes32(0));
            c.result.slots[0] |= bytes32(MODE_PQ);
            c.result.topic = MIGRATED_TOPIC;
            c.result.eventData = abi.encode(address(0), bytes32(0));
        } else if (eq(target, "PQMODULE")) {
            c.prefix = abi.encodePacked(SEL_PQ_MODULE, uint32(1), ids, address(0), bytes32(0));
            c.result.slots[2] = bytes32(uint256(1) << 160);
            c.result.topic = MODULE_CHANGED_TOPIC;
            c.result.eventData = abi.encode(uint32(1), address(0), bytes32(0));
        } else {
            c.prefix = abi.encodePacked(SEL_PQ_SPEND, uint40(2000), uint32(1), ids);
            c.suffix = hex"00";
            c.result.slots[0] = bytes32(uint256(c.result.slots[0]) + 1);
            c.result.topic = wrapFor(h.world.account, keccak256(_exchangeMessage(target, ids, h.world, 0)));
        }
    }

    struct ExchangeEvidence {
        string mode;
        string origin;
        string target;
        bool single;
        uint256 record;
    }

    function _exchangeHistory(
        Json memory j,
        Hist memory h,
        ExchangeLayout memory x,
        string memory origin,
        string memory target,
        bool single
    ) private view {
        _fixtureWorld(h, x.ids, eq(target, "BIRTHPQ"));
        ExchangeControl memory c = _buildControl(h, x.ids, target);
        ExchangeEvidence memory evidence;
        evidence.mode =
            _fixtureMode(j, string.concat("vs-12-", origin, "-as-", target, single ? "-single-leg" : "-canonical"));
        evidence.origin = origin;
        evidence.target = target;
        evidence.single = single;
        evidence.record = j.first(j.get(j.root(), "signatures"));
        bytes memory wire = h.data[1];
        _req(
            wire.length == c.prefix.length + c.legs * LEG + c.suffix.length
                && keccak256(slice(wire, 0, c.prefix.length)) == keccak256(c.prefix)
                && keccak256(slice(wire, wire.length - c.suffix.length, wire.length)) == keccak256(c.suffix),
            "signed history: control wire"
        );
        SignedResult memory prior;
        prior.slots = h.start;
        _checkResult(j, h, 0, single ? "BadEncoding" : "BadAuth", prior);
        _checkResult(j, h, 1, "success", c.result);
        _signedBudget(j, single ? 2 : c.budget);
        _exchangeRecords(j, h, x, c, evidence);
    }

    function _signedBudget(Json memory j, uint256 expected) private pure {
        _req(
            _uintIn(j, j.get(j.root(), "slhVerifications"), SLH_BUDGET, "budget") == expected, "signed history: budget"
        );
    }

    function _exchangeRecords(
        Json memory j,
        Hist memory h,
        ExchangeLayout memory x,
        ExchangeControl memory c,
        ExchangeEvidence memory e
    ) private view {
        for (uint256 step = 0; step < 2; step++) {
            uint256 count = step == 0 && e.single ? 1 : c.legs;
            for (uint256 leg = 0; leg < count; leg++) {
                uint256 seat = c.displaced == 0 ? leg : (leg + 2) % 4;
                bool displaced = leg >= c.displaced && leg < c.displaced + 2;
                string memory family = displaced && step == 0 ? e.origin : e.target;
                bytes32 d;
                if (c.displaced != 0 && leg < 2) {
                    family = "PQCERT";
                    d = wrapFor(
                        h.world.account,
                        keccak256(abi.encode(PQCERT_TYPEHASH, c.opening.pqRoot, GlauxRef.pqRoot(2, x.ids)))
                    );
                } else {
                    d = wrapFor(h.world.account, keccak256(_exchangeMessage(family, x.ids, h.world, seat)));
                }
                uint256 at = c.prefix.length + leg * LEG;
                bytes32 pk = wordIn(h.data[step], at + 1);
                // The displaced pair is checked at its two exact positions by the exchange reader.
                // Unchanged legs occur in both wires and the envelope check binds their bytes.
                if (!displaced && step == 1 || (e.single && step == 1 && leg == 1)) {
                    _verifyFixtureLeg(h.data[step], at, seat, x.ids[seat], d);
                }
                e.record = _record(j, e.record, e.mode, family, pk, d);
            }
        }
        _req(e.record == 0, "signed history: extra signatures");
    }

    struct CounterFixture {
        string mode;
        string family;
        uint256 record;
        bytes32[2] digest;
        bytes prefix;
        bytes suffix;
        SignedResult result;
    }

    function _counterHistory(Json memory j, Hist memory h) private view {
        bytes32[4] memory ids = h.preOpening.keyIds;
        _fixtureWorld(h, ids, false);
        string memory counter = string(j.str(j.get(j.root(), "counter")));
        CounterFixture memory f;
        f.mode = _fixtureMode(j, string.concat("vs-13-", counter));
        f.record = j.first(j.get(j.root(), "signatures"));
        bool nonce = eq(counter, "nonce");
        bool epoch = eq(counter, "pqEpoch");
        uint32 max = type(uint32).max;
        HashOpen memory o = _fixtureOpening(epoch ? max - 1 : 1, ids);
        _req(h.preOpening.c == o.c, "signed history: opening");
        f.result.slots[0] = bytes32(birthWord(o.c) | MODE_PQ | (nonce ? uint256(type(uint40).max) - 1 : 0));
        f.result.slots[1] = o.pqRoot;
        if (!nonce && !epoch) {
            f.result.slots[2] = bytes32((uint256(max - 1) << 160) | uint160(h.world.echoModule));
            f.result.slots[3] = keccak256(h.world.echoRuntime);
        }
        _req(keccak256(abi.encode(h.start)) == keccak256(abi.encode(f.result.slots)), "signed history: pre-state");
        if (nonce) {
            f.family = "PQSPEND";
            f.prefix = abi.encodePacked(SEL_PQ_SPEND, uint40(2000), uint32(1), ids);
            f.suffix = bytes.concat(hex"01", compactCall(address(1013), 7, 120000, ""));
            (bool ok, CallList memory calls) = PqbWire.calls(f.suffix, 0);
            _req(ok, "signed history: payment");
            for (uint256 i = 0; i < 2; i++) {
                f.digest[i] = wrapFor(
                    h.world.account,
                    keccak256(
                        abi.encode(
                            PQSPEND_TYPEHASH,
                            o.pqRoot,
                            h.world.chainId,
                            uint64(uint256(type(uint40).max) - 1 + i),
                            uint40(2000),
                            calls.callsHash
                        )
                    )
                );
            }
            f.result.slots[0] = bytes32(uint256(f.result.slots[0]) + 1);
            f.result.topic = f.digest[0];
        } else if (epoch) {
            f.family = "PQCERT";
            f.prefix = abi.encodePacked(SEL_PQ_CERT, uint8(1), max - 1, ids, ids);
            f.result.slots[1] = GlauxRef.pqRoot(max, ids);
            f.digest[0] = wrapFor(h.world.account, keccak256(abi.encode(PQCERT_TYPEHASH, o.pqRoot, f.result.slots[1])));
            f.digest[1] = f.digest[0];
            f.result.topic = PQ_CHANGED_TOPIC;
            f.result.eventData = abi.encode(max, ids);
        } else {
            f.family = "PQMODULE";
            f.prefix = abi.encodePacked(SEL_PQ_MODULE, uint32(1), ids, address(0), bytes32(0));
            f.digest[0] = wrapFor(
                h.world.account, keccak256(abi.encode(PQMODULE_TYPEHASH, o.pqRoot, max, address(0), bytes32(0)))
            );
            f.digest[1] = f.digest[0];
            f.result.slots[2] = bytes32(uint256(max) << 160);
            f.result.slots[3] = 0;
            f.result.topic = MODULE_CHANGED_TOPIC;
            f.result.eventData = abi.encode(max, address(0), bytes32(0));
        }
        _counterWires(j, h, f, ids, epoch);
        _checkResult(j, h, 0, "success", f.result);
        _checkResult(j, h, 1, "Overflow", f.result);
        _signedBudget(j, 2);
    }

    function _counterWires(Json memory j, Hist memory h, CounterFixture memory f, bytes32[4] memory ids, bool epoch)
        private
        view
    {
        for (uint256 step = 0; step < 2; step++) {
            bytes memory wire = h.data[step];
            if (epoch && step == 1) f.prefix = abi.encodePacked(SEL_PQ_CERT, uint8(1), type(uint32).max, ids, ids);
            uint256 at = f.prefix.length;
            _req(
                wire.length == at + PAIR + f.suffix.length && keccak256(slice(wire, 0, at)) == keccak256(f.prefix)
                    && keccak256(slice(wire, at + PAIR, wire.length)) == keccak256(f.suffix),
                "signed history: counter wire"
            );
            if (step == 1 && f.digest[0] == f.digest[1]) {
                _req(
                    keccak256(slice(h.data[0], at, at + PAIR)) == keccak256(slice(wire, at, at + PAIR)),
                    "signed history: repeated epoch signatures"
                );
            }
            for (uint256 seat = 0; seat < 2; seat++) {
                bytes32 pk = _verifyFixtureLeg(wire, at + seat * LEG, seat, ids[seat], f.digest[step]);
                f.record = _record(j, f.record, f.mode, f.family, pk, f.digest[step]);
            }
        }
        _req(f.record == 0, "signed history: extra signatures");
    }

    function _endsWith(bytes memory text, bytes memory tail) private pure returns (bool) {
        if (text.length < tail.length) return false;
        for (uint256 i = 0; i < tail.length; i++) {
            if (text[text.length - tail.length + i] != tail[i]) return false;
        }
        return true;
    }

    /// @notice Validate every case of each recognized document shape (plan §3).
    function validate(Json memory j) internal view {
        string memory family = readHeader(j);
        if (eq(family, "VS-14")) {
            readCatalog(j);
        } else if (eq(family, "VS-12") || eq(family, "VS-13")) {
            readSigned(j);
        } else if (eq(family, "VS-9")) {
            readShard9Totals(j, readShard9(j));
        } else if (eq(family, "VS-10")) {
            uint256[] memory cases = readShard10Head(j);
            for (uint256 i = 0; i < cases.length; i++) {
                uint256 mark;
                assembly {
                    mark := mload(0x40)
                }
                readCase10(j, cases[i]);
                // Only the parsed document and node list survive this case.
                assembly {
                    mstore(0x40, mark)
                }
            }
        } else {
            readHistory(j, j.root(), true);
        }
    }

    /// @notice Parses and validates `text`. External: a refusal is observed by the caller with try/catch.
    function validateExt(bytes calldata text) external view {
        validate(PqbJson.parse(text));
    }

    function readShard10Head(Json memory j) internal pure returns (uint256[] memory cases) {
        uint256 v = j.root();
        _req(j.hasOnly(v, "id family spec seed cases slhVerifications"), "shard: missing or unexpected fields");
        uint256 list = j.get(v, "cases");
        uint256 n = _listIn(j, list, true, "invalid shard");
        _req(j.kindOf(j.get(v, "seed")) == PqbJson.STR && n <= 1000, "invalid shard");
        (, uint256 budget) = j.uintOf(j.get(v, "slhVerifications"));
        _req(budget == 0, "codec calls do not verify signatures");
        return j.items(list);
    }

    /// @dev One case of a codec shard: the parser (keccak256 of its name), the input and where the element
    /// starts, the mask of the proof list, and what the reference decoder gives.
    struct Case10 {
        bytes32 parser;
        bytes input;
        uint256 offset;
        uint256 mask;
        bool success;
        bytes err;
        bytes32 hash;
        uint256 end;
    }

    struct CodecLeg {
        uint8 index;
        bytes32 pk;
        bytes sig;
        uint256 end;
    }

    struct CodecPair {
        CodecLeg a;
        CodecLeg b;
        uint256 end;
    }

    struct CodecProofs {
        CodecLeg[] proofs;
        uint256 end;
    }

    function _codecLeg(bytes memory wire, uint256 p) private pure returns (CodecLeg memory) {
        uint256 end = p + PqbWire.LEG;
        return CodecLeg(uint8(wire[p]), PqbWire.word(wire, p + 1), PqbWire.slice(wire, p + 33, end), end);
    }

    function _codecProofs(Case10 memory x) private pure returns (bool, uint256, bytes32) {
        uint256 n;
        for (uint256 i; i < 4; i++) {
            if (x.mask & (1 << i) != 0) n++;
        }
        CodecLeg[] memory proofs = new CodecLeg[](n);
        uint256 next;
        uint256 p = x.offset;
        for (uint256 i; i < 4; i++) {
            if (x.mask & (1 << i) == 0) continue;
            if (!PqbWire.pqSig(x.input, p) || uint8(x.input[p]) != i) return (false, 0, 0);
            proofs[next++] = _codecLeg(x.input, p);
            p += PqbWire.LEG;
        }
        return (true, p, keccak256(abi.encode(CodecProofs(proofs, p))));
    }

    /// @dev Each return tuple includes the absolute end of every nested element (spec §5.6).
    function _codecResult(Case10 memory x) private pure returns (bool, uint256, bytes32) {
        uint256 p = x.offset;
        if (x.parser == keccak256("pqProofList")) return _codecProofs(x);
        if (x.parser == keccak256("pqSig")) {
            if (!PqbWire.pqSig(x.input, p)) return (false, 0, 0);
            CodecLeg memory leg = _codecLeg(x.input, p);
            return (true, leg.end, keccak256(abi.encode(leg)));
        }
        if (x.parser == keccak256("pqPair")) {
            if (!PqbWire.pqPair(x.input, p)) return (false, 0, 0);
            CodecLeg memory a = _codecLeg(x.input, p);
            CodecLeg memory b = _codecLeg(x.input, a.end);
            return (true, b.end, keccak256(abi.encode(CodecPair(a, b, b.end))));
        }
        if (x.parser == keccak256("pqOpening")) {
            (bool ok, PqOpen memory o) = PqbWire.pqOpening(x.input, p);
            if (!ok) return (false, 0, 0);
            uint256 end = p + PqbWire.PQ_OPENING;
            return (true, end, keccak256(abi.encode(o.pqEpoch, o.keyIds, o.pqRoot, end)));
        }
        if (p == x.input.length) return (false, 0, 0);
        uint256 count = uint8(x.input[p]);
        if (count > 4 || (count == 0 && x.parser == keccak256("kPqCert"))) return (false, 0, 0);
        return (true, p + 1, keccak256(abi.encode(count, p + 1)));
    }

    /// @notice One case of a codec shard, in its closed shape.
    /// @dev The codec tests also compare the returned bytes with the declared hash (spec §5.6).
    function readCase10(Json memory j, uint256 c) internal pure returns (Case10 memory x) {
        _req(j.hasOnly(c, "expected input mask offset parser"), "codec case: missing or unexpected fields");
        uint256 e = j.get(c, "expected");
        _req(j.hasOnly(e, "end hash outcome"), "codec expected: missing or unexpected fields");
        _req(j.kindOf(j.get(c, "parser")) == PqbJson.STR, "codec parser: expected a string");
        x.parser = keccak256(j.str(j.get(c, "parser")));
        _req(
            x.parser == keccak256("pqSig") || x.parser == keccak256("pqPair") || x.parser == keccak256("pqOpening")
                || x.parser == keccak256("pqProofList") || x.parser == keccak256("kPqCert")
                || x.parser == keccak256("kMigra"),
            "unknown parser"
        );
        x.input = _bytesIn(j, j.get(c, "input"), "codec input: expected an even-length 0x byte string");
        x.offset = _uintIn(j, j.get(c, "offset"), x.input.length, "codec offset: invalid unsigned integer");
        x.mask = _uintIn(j, j.get(c, "mask"), 15, "codec mask: invalid unsigned integer");
        string memory outcome = string(j.str(j.get(e, "outcome")));
        x.hash = _wordIn(j, j.get(e, "hash"), "codec hash: incorrect byte length");
        x.end = _uintIn(j, j.get(e, "end"), x.input.length, "codec end: invalid unsigned integer");
        (bool success, uint256 end, bytes32 hash) = _codecResult(x);
        _req(
            eq(outcome, success ? "success" : "BadEncoding") && x.end == end && x.hash == hash,
            "expected codec result differs from the decoded tuple"
        );
        x.success = success;
        if (!success) x.err = errorOf("BadEncoding");
    }

    // --------------------------------------------------------------------------------- type catalog (VS-14)

    function _typeRow(Json memory j, uint256 row, string memory name, string memory text)
        private
        pure
        returns (bytes32)
    {
        _req(j.hasOnly(row, "name text typehash"), "type row: missing or unexpected fields");
        _req(
            j.isString(j.get(row, "name"), name) && j.isString(j.get(row, "text"), text),
            "incorrect signature type catalog"
        );
        bytes32 typehash = _wordIn(j, j.get(row, "typehash"), "typehash: incorrect byte length");
        _req(typehash == keccak256(bytes(text)), "incorrect signature type catalog");
        return typehash;
    }

    /// @notice The fixed catalog of signature types: the twenty strings of spec §5.7 in declaration order, five
    /// third-party EIP-712 types, and the two UPGRADE hashing examples of spec §11.2 V-14. Returns the 25 hashes.
    function readCatalog(Json memory j) internal pure returns (bytes32[25] memory hashes) {
        uint256 v = j.root();
        _req(
            j.hasOnly(v, "id family spec slhVerifications types externalTypes upgrade"),
            "catalog: missing or unexpected fields"
        );
        (, uint256 budget) = j.uintOf(j.get(v, "slhVerifications"));
        _req(j.isString(j.get(v, "id"), "vs-14-signature-types") && budget == 0, "incorrect signature type catalog");
        string[20] memory names = [
            "VOTE",
            "SPEND",
            "CALL",
            "USEROP",
            "MESSAGE",
            "CONFIG",
            "PQCERT",
            "MIGRA",
            "PQSPEND",
            "PQMODULE",
            "UPGRADE",
            "BIRTH",
            "BIRTHPQ",
            "PQCERTKEY",
            "PQRESERVEKEY",
            "CONFIG_VOTE",
            "RESERVE_CONFIG_VOTE",
            "SPEND_VOTE",
            "USEROP_VOTE",
            "MESSAGE_VOTE"
        ];
        uint256 types = j.get(v, "types");
        _req(_listIn(j, types, true, "types: invalid array") == TYPE_COUNT, "incorrect signature type catalog");
        uint256 row = j.first(types);
        for (uint256 i = 0; i < TYPE_COUNT; i++) {
            hashes[i] = _typeRow(j, row, names[i], typeText(i));
            row = j.next(row);
        }
        string[5] memory externalNames = ["DOMAIN", "CHAIN_DOMAIN", "PERMIT", "SAFE_TX", "SAFE_MESSAGE"];
        string[5] memory externalTexts = [
            "EIP712Domain(string name,string version,address verifyingContract)",
            "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
            "Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)",
            "SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)",
            "SafeMessage(bytes message)"
        ];
        uint256 others = j.get(v, "externalTypes");
        _req(_listIn(j, others, true, "externalTypes: invalid array") == 5, "incorrect signature type catalog");
        row = j.first(others);
        for (uint256 i = 0; i < 5; i++) {
            hashes[TYPE_COUNT + i] = _typeRow(j, row, externalNames[i], externalTexts[i]);
            row = j.next(row);
        }
        uint256 upgrade = j.get(v, "upgrade");
        _req(_listIn(j, upgrade, true, "upgrade: invalid array") == 2, "incorrect signature type catalog");
        _upgradeRow(j, j.first(upgrade), bytes32(0), bytes32(uint256(0x44) * (type(uint256).max / 255)), hashes[10]);
        _upgradeRow(
            j, j.next(j.first(upgrade)), bytes32(uint256(0x55) * (type(uint256).max / 255)), bytes32(0), hashes[10]
        );
    }

    /// @notice Number of type strings of spec §5.7 in the catalog (the five readable kind-4 vote types included).
    uint256 internal constant TYPE_COUNT = 20;

    /// @notice The twenty type strings of spec §5.7, in declaration order.
    function typeText(uint256 i) internal pure returns (string memory) {
        if (i == 0) return "GlauxVote(bytes32 operationDigest,uint8 voterIndex,bytes32 voterSlotHash)";
        if (i == 1) return "GlauxSpend(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)";
        if (i == 2) return "GlauxCall(address to,uint256 value,uint32 minCallGas,bytes32 dataHash)";
        if (i == 3) return "GlauxUserOp(bytes32 userOpHash,uint40 validUntil)";
        if (i == 4) return "GlauxMessage(uint256 chainId,bytes32 hash,uint40 validUntil)";
        if (i == 5) return "GlauxConfig(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt)";
        if (i == 6) return "GlauxPqCert(bytes32 oldPqRoot,bytes32 newPqRoot)";
        if (i == 7) return "GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash)";
        if (i == 8) {
            return "GlauxPqSpend(bytes32 pqRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)";
        }
        if (i == 9) return "GlauxPqModule(bytes32 pqRoot,uint32 moduleEpoch,address module,bytes32 moduleCodeHash)";
        if (i == 10) {
            return "GlauxUpgrade(address destination,bytes32 codeHash,uint32 n,uint40 validUntil,bytes32 pqRoot,bytes32 curveConfig)";
        }
        if (i == 11) return "GlauxBirth(bytes32 config,uint8 index,bytes32 subject)";
        if (i == 12) return "GlauxBirthPq(bytes32 config,uint8 index,bytes32 subject)";
        if (i == 13) return "GlauxPqCertKey(bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 subject)";
        if (i == 14) {
            return
                "GlauxPqReserveKey(bytes32 configDigest,bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 keyId)";
        }
        if (i == 15) {
            return "GlauxConfigVote(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)";
        }
        if (i == 16) {
            return "GlauxReserveConfigVote(uint16 updateNonce,bytes32 oldPqRoot,uint32 newPqEpoch,bytes32[4] newKeyIds,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)";
        }
        if (i == 17) {
            return "GlauxSpendVote(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash,uint8 voterIndex,bytes32 voterSlotHash)";
        }
        if (i == 18) {
            return "GlauxUserOpVote(bytes32 userOpHash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)";
        }
        return "GlauxMessageVote(uint256 chainId,bytes32 hash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)";
    }

    function _upgradeRow(Json memory j, uint256 row, bytes32 pqRoot, bytes32 curveConfig, bytes32 typehash)
        private
        pure
    {
        _req(
            j.hasOnly(row, "account destination codeHash n validUntil pqRoot curveConfig structHash base"),
            "upgrade row: missing or unexpected fields"
        );
        address account = address(uint160(0x1111111111111111111111111111111111111111));
        address destination = address(uint160(0x2222222222222222222222222222222222222222));
        bytes32 codeHash = bytes32(uint256(0x33) * (type(uint256).max / 255));
        _req(
            _addressIn(j, j.get(row, "account"), "upgrade.account: incorrect byte length") == account
                && _addressIn(j, j.get(row, "destination"), "upgrade.destination: incorrect byte length") == destination
                && _wordIn(j, j.get(row, "codeHash"), "upgrade.codeHash: incorrect byte length") == codeHash
                && _uintIn(j, j.get(row, "n"), type(uint32).max, "upgrade.n: invalid unsigned integer") == 0x01020304
                && _uintIn(
                    j, j.get(row, "validUntil"), type(uint40).max, "upgrade.validUntil: invalid unsigned integer"
                ) == 0x0102030405 && _wordIn(j, j.get(row, "pqRoot"), "upgrade.pqRoot: incorrect byte length") == pqRoot
                && _wordIn(j, j.get(row, "curveConfig"), "upgrade.curveConfig: incorrect byte length") == curveConfig,
            "incorrect signature type catalog"
        );
        bytes32 structHash = keccak256(
            abi.encode(typehash, destination, codeHash, uint32(0x01020304), uint40(0x0102030405), pqRoot, curveConfig)
        );
        _req(
            _wordIn(j, j.get(row, "structHash"), "upgrade.structHash: incorrect byte length") == structHash
                && _wordIn(j, j.get(row, "base"), "upgrade.base: incorrect byte length")
                    == wrapFor(account, structHash),
            "incorrect signature type catalog"
        );
    }

    // ---------------------------------------------------------------------------------------------------- world

    function _storeSlots(address account, bytes32[5] memory slots) internal {
        vm.store(account, bytes32(STATE_SLOT), slots[0]);
        vm.store(account, bytes32(PQ_ROOT_SLOT), slots[1]);
        vm.store(account, bytes32(MODULE_SLOT), slots[2]);
        vm.store(account, bytes32(MODULE_HASH_SLOT), slots[3]);
        vm.store(account, bytes32(PUBLISHED_SLOT), slots[4]);
    }

    /// @notice The five slots in the order STATE, PQ_ROOT, MODULE, MODULE_HASH, PUBLISHED.
    function fiveSlots(address account) internal view returns (bytes32[5] memory s) {
        s[0] = vm.load(account, bytes32(STATE_SLOT));
        s[1] = vm.load(account, bytes32(PQ_ROOT_SLOT));
        s[2] = vm.load(account, bytes32(MODULE_SLOT));
        s[3] = vm.load(account, bytes32(MODULE_HASH_SLOT));
        s[4] = vm.load(account, bytes32(PUBLISHED_SLOT));
    }

    function assertFiveSlots(bytes32[5] memory expected, string memory label) internal view {
        bytes32[5] memory s = fiveSlots(acct);
        assertEq(s[0], expected[0], string.concat(label, ": STATE_SLOT"));
        assertEq(s[1], expected[1], string.concat(label, ": PQ_ROOT_SLOT"));
        assertEq(s[2], expected[2], string.concat(label, ": MODULE_SLOT"));
        assertEq(s[3], expected[3], string.concat(label, ": MODULE_HASH_SLOT"));
        assertEq(s[4], expected[4], string.concat(label, ": PUBLISHED_SLOT"));
    }

    /// @dev Bench roles are independent of the addresses reserved by the document format.
    function _benchRole(address target) private view returns (string memory) {
        if (target == CHECKS_ADDR) return "GlauxChecks";
        if (target == COLD_ADDR) return "GlauxCold";
        if (target == IMPL_ADDR) return "GlauxAccount";
        if (target == ENTRY_ADDR) return "GlauxEntry";
        if (target == P256_SOFT_ADDR) return "P256SoftVerifier";
        if (target == SLH_VERIFIER_ADDR) return "GlauxSlhVerifier";
        if (target == ENTRYPOINT) return "EntryPoint";
        if (target == SENDER_CREATOR) return "SenderCreator";
        if (target == NICK) return "Nick";
        if (target == CALL_MARKER) return "verifier call marker";
        return string.concat("bench contract ", vm.getLabel(target));
    }

    function _recordWorldCollision(address target) private {
        if (target.code.length == 0) return;
        for (uint256 i; i < worldCollisions.length; i++) {
            if (worldCollisions[i].target == target) return;
        }
        worldCollisions.push(WorldCollision(target, _benchRole(target)));
    }

    /// @notice Installs the world that the history declares: chain, clock, echo module, sender without code, and
    /// the account as the clone of the implementation at the declared address with the declared balance.
    /// @dev Every value comes from the document: nothing here is a convention of the kit. With `pre` the account
    /// takes the declared synthetic slots; otherwise it is created through Nick from the commitment of the birth
    /// opening, which the reader has already matched with world.account.
    function installWorld(Hist memory h) internal {
        require(journal.length == 0 && acct == address(0), "installWorld: a world is already installed");
        PqbWorld memory w = h.world;
        _recordWorldCollision(w.echoModule);
        if (h.synthetic) {
            _recordWorldCollision(w.account);
            address startModule = address(uint160(uint256(h.start[2])));
            if (!isInfrastructure(startModule)) _recordWorldCollision(startModule);
        }
        vm.chainId(w.chainId);
        vm.warp(w.timestamp);
        if (w.echoModule != address(0)) vm.etch(w.echoModule, w.echoRuntime);
        address[7] memory fixed_ =
            [IMPL_ADDR, ENTRY_ADDR, P256_SOFT_ADDR, SLH_VERIFIER_ADDR, ENTRYPOINT, SENDER_CREATOR, NICK];
        for (uint256 i = 0; i < 7; i++) {
            assertGt(fixed_[i].code.length, 0, "world: infrastructure without code");
        }
        assertEq(w.sender.code.length, 0, "world.sender has code");
        if (h.synthetic) {
            // Declared synthetic state: the vector carries no birth, so the clone runtime and the slots are placed.
            vm.etch(w.account, cloneRuntime(IMPL_ADDR));
            _storeSlots(w.account, h.start);
            eventEpoch = h.preOpening.pqEpoch;
            eventKeyIds = h.preOpening.keyIds;
        } else {
            (, HashOpen memory o) = PqbWire.hashOpening(h.data[0], 4);
            if (w.account.code.length == 0) createClone(o.c);
        }
        vm.deal(w.account, w.balance);
        world = w;
        acct = w.account;
        worldKey = keccak256(abi.encode(w, h.start));
        vm.label(acct, "account");
    }

    // ------------------------------------------------------------------------------------------------ delivery

    /// @dev Spec §8.1 point 4: the base core reads and writes neither slot of the optional PQ scheme.
    /// The recorded accesses are those of the storage of the account, by whatever code ran in it. In the base core
    /// the only other code that runs there is a module reached by the forwarding branch; the tests that install a
    /// module able to touch storage attribute the accesses frame by frame with a state diff (no SLH in that window).
    function _noSchemeAccess(bytes32[] memory reads, bytes32[] memory writes) internal pure {
        for (uint256 i = 0; i < reads.length; i++) {
            assertTrue(
                uint256(reads[i]) != SCHEME_SLOT && uint256(reads[i]) != SCHEME_HASH_SLOT,
                "a slot of the PQ scheme was read"
            );
        }
        for (uint256 i = 0; i < writes.length; i++) {
            assertTrue(
                uint256(writes[i]) != SCHEME_SLOT && uint256(writes[i]) != SCHEME_HASH_SLOT,
                "a slot of the PQ scheme was written"
            );
        }
    }

    function _startVerificationWindow() private returns (bytes memory backend) {
        if (requiredCountPlusOne == 0 && requiredLegs.length == 0) return backend;
        backend = SLH_VERIFIER_ADDR.code;
        require(backend.length != 0, "verification window: absent backend");
        require(OBSERVED_BACKEND.code.length == 0, "verification window: backend address occupied");
        vm.etch(OBSERVED_BACKEND, backend);
        vm.etch(SLH_VERIFIER_ADDR, observedVerifier.code);
    }

    function _finishVerificationWindow(bytes memory backend) private {
        if (backend.length == 0) return;
        (bytes32[] memory seen,) = vm.accesses(CALL_MARKER);
        vm.etch(SLH_VERIFIER_ADDR, backend);
        vm.etch(OBSERVED_BACKEND, "");
        if (requiredCountPlusOne != 0) assertEq(seen.length, requiredCountPlusOne - 1, "verifications in delivery");
        for (uint256 i = 0; i < requiredLegs.length; i++) {
            uint256 count;
            for (uint256 j = 0; j < seen.length; j++) {
                if (seen[j] == requiredLegs[i].calldataHash) count++;
            }
            ExpectedLeg memory leg = requiredLegs[i];
            require(leg.atLeast ? count >= leg.count : count == leg.count, "leg verifications in delivery");
        }
        delete requiredLegs;
        delete requiredCountPlusOne;
    }

    function expectNextCount(uint256 count) internal {
        require(requiredCountPlusOne == 0, "two counts armed for one delivery");
        requiredCountPlusOne = count + 1;
    }

    function expectNextLegReached(bytes memory wire, uint256 at, bytes32 digest) internal {
        requiredLegs.push(ExpectedLeg(keccak256(verifierCall(wire, at, digest)), 1, true));
    }

    function expectNextLeg(bytes memory wire, uint256 at, bytes32 digest) internal {
        expectLeg(wire, at, digest, 1);
    }

    /// @dev The one exit of the kit towards the account: every entry below ends here, so that storage accesses,
    /// logs and the two PQ-scheme slots are observed on every call, whatever its caller, type and length.
    function _observe(address from, bytes memory data, uint256 length, uint256 value, uint256 gasLimit, bool isStatic)
        private
        returns (Delivery memory r)
    {
        require(length <= data.length, "delivery: length beyond the data");
        if (!isStatic && from.balance < value) vm.deal(from, value);
        address to = acct;
        bytes memory backend = _startVerificationWindow();
        vm.record();
        vm.recordLogs();
        vm.prank(from, from);
        bool ok;
        bytes memory ret;
        assembly ("memory-safe") {
            switch isStatic
            case 0 { ok := call(gasLimit, to, value, add(data, 32), length, 0, 0) }
            default { ok := staticcall(gasLimit, to, add(data, 32), length, 0, 0) }
            ret := mload(0x40)
            mstore(ret, returndatasize())
            returndatacopy(add(ret, 32), 0, returndatasize())
            mstore(0x40, add(add(ret, 32), and(add(returndatasize(), 31), not(31))))
        }
        (r.ok, r.ret) = (ok, ret);
        r.logs = vm.getRecordedLogs();
        (r.reads, r.writes) = vm.accesses(to);
        if (probed != address(0)) (probeReads,) = vm.accesses(probed);
        _finishVerificationWindow(backend);
        vm.stopRecord();
        _noSchemeAccess(r.reads, r.writes);
    }

    /// @notice Sends `data` to the account as the declared sender and origin. The sender receives only what it
    /// lacks for `value`. No state-diff recording is involved.
    function deliver(bytes memory data, uint256 value) internal returns (Delivery memory) {
        return _observe(world.sender, data, data.length, value, gasleft(), false);
    }

    function deliverGas(bytes memory data, uint256 value, uint256 gasLimit) internal returns (Delivery memory) {
        return _observe(world.sender, data, data.length, value, gasLimit, false);
    }

    /// @notice Sends the first `length` bytes of `data`.
    function deliverPrefix(bytes memory data, uint256 length) internal returns (Delivery memory) {
        return _observe(world.sender, data, length, 0, gasleft(), false);
    }

    /// @notice Sends `data` from `from` (a caller other than the declared sender: EntryPoint, a foreign caller).
    function deliverFrom(address from, bytes memory data, uint256 value) internal returns (Delivery memory) {
        return _observe(from, data, data.length, value, gasleft(), false);
    }

    /// @notice Sends `data` in a STATICCALL (the views and every entry probed without state change).
    function deliverStatic(bytes memory data) internal returns (Delivery memory) {
        return _observe(world.sender, data, data.length, 0, gasleft(), true);
    }

    /// @notice Sends `data` from `from` inside a state-diff recording and attributes every storage access and
    /// every call to its frame. Never used around an SLH verification.
    function deliverTraced(address from, bytes memory data, uint256 value, uint256 gasLimit, bool isStatic)
        internal
        returns (Trace memory t)
    {
        if (!isStatic && from.balance < value) vm.deal(from, value);
        address to = acct;
        vm.startStateDiffRecording();
        vm.prank(from, from);
        bool ok;
        bytes memory ret;
        assembly ("memory-safe") {
            switch isStatic
            case 0 { ok := call(gasLimit, to, value, add(data, 32), mload(data), 0, 0) }
            default { ok := staticcall(gasLimit, to, add(data, 32), mload(data), 0, 0) }
            ret := mload(0x40)
            mstore(ret, returndatasize())
            returndatacopy(add(ret, 32), 0, returndatasize())
            mstore(0x40, add(add(ret, 32), and(add(returndatasize(), 31), not(31))))
        }
        Vm.AccountAccess[] memory seen = vm.stopAndReturnStateDiff();
        (t.ok, t.ret) = (ok, ret);
        _attribute(seen, t);
        _noSchemeAccess(t.coreReads, t.coreWrites);
    }

    function _attribute(Vm.AccountAccess[] memory seen, Trace memory t) private view {
        uint256 total;
        for (uint256 i = 0; i < seen.length; i++) {
            total += seen[i].storageAccesses.length;
        }
        uint256[4] memory n;
        bytes32[][4] memory sets =
            [new bytes32[](total), new bytes32[](total), new bytes32[](total), new bytes32[](total)];
        uint256 top = type(uint256).max;
        for (uint256 i = 0; i < seen.length; i++) {
            Vm.AccountAccess memory e = seen[i];
            // Call, DelegateCall, CallCode, StaticCall and Create open a frame; the other kinds do not.
            bool opens = uint256(e.kind) <= uint256(VmSafe.AccountAccessKind.Create);
            if (top == type(uint256).max) {
                if (!opens || e.account != acct) continue;
                top = e.depth;
            }
            if (opens && e.depth == top + 1) {
                require(
                    e.kind == VmSafe.AccountAccessKind.DelegateCall && e.account == IMPL_ADDR,
                    "trace: the account is not the clone of the implementation"
                );
            }
            if (opens && e.depth == top + 2) {
                if (e.kind == VmSafe.AccountAccessKind.DelegateCall) {
                    if (t.delegations++ == 0) (t.destination, t.delegated) = (e.account, e.data);
                } else {
                    t.coreCalls++;
                }
            }
            if (e.depth <= top) continue;
            uint256 base = e.depth == top + 1 ? 0 : 2;
            for (uint256 k = 0; k < e.storageAccesses.length; k++) {
                Vm.StorageAccess memory a = e.storageAccesses[k];
                if (a.account != acct) continue;
                uint256 set = base + (a.isWrite ? 1 : 0);
                sets[set][n[set]++] = a.slot;
            }
        }
        for (uint256 set = 0; set < 4; set++) {
            bytes32[] memory list = sets[set];
            uint256 length = n[set];
            assembly ("memory-safe") {
                mstore(list, length)
            }
        }
        (t.coreReads, t.coreWrites, t.moduleReads, t.moduleWrites) = (sets[0], sets[1], sets[2], sets[3]);
    }

    function slotBit(bytes32 slot) internal pure returns (uint256) {
        uint256 s = uint256(slot);
        if (s == STATE_SLOT) return W_STATE;
        if (s == PQ_ROOT_SLOT) return W_ROOT;
        if (s == MODULE_SLOT) return W_MODULE;
        if (s == MODULE_HASH_SLOT) return W_MODULE_HASH;
        if (s == PUBLISHED_SLOT) return W_PUBLISHED;
        return 1 << 255;
    }

    /// @notice The slots a successful operation may write (spec §5.5), from its selector and the state before it.
    /// @dev A wire too short to name its certificates has no whitelist: it cannot succeed.
    function writeMaskOf(bytes memory data, uint256 stBefore) internal pure returns (uint256) {
        if (data.length < 4) return 0;
        bytes4 sel = bytes4(data);
        if (sel == SEL_INIT) return W_STATE | W_ROOT;
        if (sel == SEL_SPEND || sel == SEL_PQ_SPEND) return W_STATE;
        if (sel == SEL_CONFIG || sel == SEL_UPDATE_SPEND) return W_STATE | W_ROOT;
        if (sel == SEL_PQ_CERT) return stBefore & MODE_PQ != 0 ? W_ROOT : W_STATE | W_ROOT;
        if (sel == SEL_MIGRA) {
            if (data.length < 5) return 0;
            return W_STATE | W_MODULE | W_MODULE_HASH | (uint8(data[4]) != 0 ? W_ROOT : 0);
        }
        if (sel == SEL_PQ_MODULE) return W_MODULE | W_MODULE_HASH;
        if (sel == SEL_PUBLISH) return W_PUBLISHED;
        return 0;
    }

    function assertWritesWithin(Delivery memory r, uint256 mask, string memory label) internal pure {
        for (uint256 i = 0; i < r.writes.length; i++) {
            assertTrue(slotBit(r.writes[i]) & mask != 0, string.concat(label, ": write outside the path whitelist"));
        }
    }

    /// @notice `data` must be rejected with exactly `err`: five slots and the balances of the account and of the
    /// sender unchanged. A reverted top-level frame leaves no log.
    function rejects(bytes memory data, uint256 value, bytes memory err, string memory label)
        internal
        returns (Delivery memory r)
    {
        bytes32[5] memory before = fiveSlots(acct);
        if (world.sender.balance < value) vm.deal(world.sender, value);
        uint256 accountBalance = acct.balance;
        uint256 senderBalance = world.sender.balance;
        r = deliver(data, value);
        if (r.ok) assertTrue(false, string.concat(label, ": accepted, a rejection was expected"));
        assertEq(r.ret, err, string.concat(label, ": revert data"));
        assertFiveSlots(before, label);
        assertEq(acct.balance, accountBalance, string.concat(label, ": account balance"));
        assertEq(world.sender.balance, senderBalance, string.concat(label, ": sender balance"));
    }

    /// @notice `data` must succeed; the value is credited. Returns the delivery for further checks.
    function accepts(bytes memory data, uint256 value, string memory label) internal returns (Delivery memory r) {
        r = deliver(data, value);
        if (!r.ok) {
            assertEq(r.ret, bytes(""), string.concat(label, ": rejected, success was expected; revert data"));
            assertTrue(false, string.concat(label, ": rejected with empty revert data, success was expected"));
        }
    }

    /// @notice Every prefix of `data` with a length in [from, to) must be rejected with exactly `err`, with no
    /// access to the PQ-scheme slots, and the five slots and the balance of the account unchanged.
    /// @dev One recording window around the whole sweep: the accesses of every prefix are in it.
    function rejectsEveryPrefix(bytes memory data, uint256 from, uint256 to, bytes memory err, string memory label)
        internal
    {
        require(to <= data.length + 1, "prefix: beyond the data");
        bytes32[5] memory before = fiveSlots(acct);
        uint256 accountBalance = acct.balance;
        (address account, address sender) = (acct, world.sender);
        vm.record();
        for (uint256 length = from; length < to; length++) {
            vm.prank(sender, sender);
            bool ok;
            bool same;
            assembly ("memory-safe") {
                ok := call(gas(), account, 0, add(data, 32), length, 0, 0)
                let at := mload(0x40)
                returndatacopy(at, 0, returndatasize())
                same := and(
                    eq(returndatasize(), mload(err)),
                    eq(keccak256(at, returndatasize()), keccak256(add(err, 32), mload(err)))
                )
            }
            if (ok || !same) {
                assertTrue(false, string.concat(label, ": prefix of ", vm.toString(length), " bytes, wrong outcome"));
            }
        }
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(account);
        vm.stopRecord();
        _noSchemeAccess(reads, writes);
        assertFiveSlots(before, label);
        assertEq(acct.balance, accountBalance, string.concat(label, ": account balance"));
    }

    // -------------------------------------------------------------------------------------------------- replay

    function stepIdentity(Hist memory h, uint256 i) internal pure returns (bytes32) {
        return keccak256(abi.encode(h.kind[i], h.value[i], keccak256(h.data[i])));
    }

    /// @dev The working set of one executed step.
    struct Run {
        string label;
        uint256 value;
        Expected expected;
        uint256 verdict;
        string decided;
        bytes decidedRet;
        bytes32[5] before;
        uint256 accountBalance;
        uint256 senderBalance;
        bool settles;
        CallList calls;
        uint256[] recipientBalance;
    }

    /// @dev Number of verifier entries in a branch of the cross-chain histories (spec §5.8, §7.7, §7.8).
    /// Inputs are the control wire and the five slots actually present before this delivery.
    function _worldVerifications(Json memory j, Hist memory h, uint256 i, bytes32[5] memory before)
        internal
        pure
        returns (uint256 count)
    {
        bytes memory data = h.data[i];
        bytes4 sel = bytes4(data);
        if (sel == SEL_INIT) {
            (bool ok, HashOpen memory o) = PqbWire.hashOpening(data, 4);
            _req(ok && before[0] == 0, "world count: expected a fresh birth");
            for (uint256 k = 0; k < 4; k++) {
                if (o.keyIds[k] != 0) count++;
            }
            return count;
        }
        if (h.kind[i] == "curve") {
            uint256 recipe = j.get(h.stepNode[i], "curve");
            _req(
                sel == SEL_CONFIG && j.isString(j.get(recipe, "action"), "config"),
                "world count: expected reserve adoption"
            );
            _req(
                _uintIn(j, j.get(recipe, "op"), 4, "world count: config op") == 4,
                "world count: expected reserve adoption"
            );
            return j.count(j.get(recipe, "reserveProofs"));
        }
        bytes32 root = before[1];
        if (sel == SEL_PQ_MODULE) {
            (bool ok, PqOpen memory o) = PqbWire.pqOpening(data, 4);
            _req(ok && uint256(before[0]) & MODE_PQ != 0, "world count: module opening");
            return o.pqRoot != 0 && o.pqRoot == root ? 2 : 0;
        }
        bool migration = sel == SEL_MIGRA;
        _req(migration || sel == SEL_PQ_CERT, "world count: unsupported operation");
        (bool parsed, Cert[] memory certs, uint256 end) =
            PqbWire.certs(data, migration, uint256(before[0]) & MODE_PQ == 0);
        _req(parsed, "world count: malformed certificates");
        for (uint256 c = 0; c < certs.length; c++) {
            if (root == 0 || root != certs[c].oldRoot) return count;
            count += 2 + certs[c].proofs;
            root = certs[c].newRoot;
        }
        if (migration) {
            (bool ok, PqOpen memory o) = PqbWire.pqOpening(data, end);
            _req(ok, "world count: migration opening");
            if (root != 0 && o.pqRoot == root) count += 2;
        }
    }

    /// @notice Executes step `i` with every check: the outcome and return data, the five slots, the ordered events,
    /// the balances of the account, of the sender and of every recipient, the write whitelist of the path and the
    /// PQ vector rebuilt from the events.
    /// @dev The outcome that the world decides (forwarding guards, expiry, funds before each CALL) was computed
    /// from the specification when the history was read. For a pinned document the reader has already proved the
    /// declared outcome equal to it. When the two disagree (lenient reading, or a value forced by the test) the
    /// chain is held to the specification, and the disagreement is returned.
    /// @return disagrees True when the specification decides another outcome than the declared one.
    function runStep(Json memory j, Hist memory h, uint256 i, bool valueOverride, uint256 value)
        internal
        returns (bool disagrees, Delivery memory r)
    {
        Run memory x;
        x.label = string.concat(string(j.str(j.get(h.node, "id"))), " step ", vm.toString(i));
        x.expected = readExpected(j, j.get(h.stepNode[i], "expected"));
        // The echo and account already had their bench-code checks before installation.
        address stepCollision = _stepCollision(address(uint160(uint256(x.expected.slots[2]))));
        x.before = fiveSlots(acct);
        x.value = valueOverride ? value : h.value[i];
        (x.verdict, x.decided, x.decidedRet) = (h.verdict[i], h.decided[i], h.decidedRet[i]);
        Settle memory s = _wireCalls(h.data[i]);
        (x.settles, x.calls) = (s.settles, s.calls);
        if (valueOverride) {
            Input memory input = Input(h.proofs, h.data[i], x.before, acct.balance, x.value);
            _compareReplay(j, j.get(h.stepNode[i], "expected"), x.expected, world, input, s, false);
            (x.verdict, x.decided, x.decidedRet) = (s.verdict, s.decided, s.decidedRet);
        }
        _closedTargets(x);
        x.accountBalance = acct.balance;
        if (world.sender.balance < x.value) vm.deal(world.sender, x.value);
        x.senderBalance = world.sender.balance;
        if (countWorldSteps) expectNextCount(_worldVerifications(j, h, i, x.before));
        r = deliver(h.data[i], x.value);
        _checkWorldCollision(x, r, stepCollision);
        journal.push(stepIdentity(h, i));
        disagrees = x.verdict != 0;
        if (x.verdict == 2) {
            // The specification only excludes the declared outcome: the caller asserts the outcome it derives.
            assertTrue(
                r.ok || keccak256(r.ret) != keccak256(errorOf(x.decided)),
                string.concat(x.label, ": outcome excluded by the specification")
            );
        } else if (x.verdict == 1 ? eq(x.decided, "success") : x.expected.success) {
            _checkSuccess(j, h, i, x, r);
        } else {
            _checkFailure(x, r);
        }
    }

    function _stepCollision(address target) private view returns (address) {
        if (target == world.echoModule || target == acct || isInfrastructure(target)) return address(0);
        if (target.code.length == 0) return address(0);
        for (uint256 i; i < worldCollisions.length; i++) {
            if (worldCollisions[i].target == target) return address(0);
        }
        return target;
    }

    function _collisionSummary(address stepCollision)
        private
        view
        returns (string memory roles, bool onlyLiteralTargets)
    {
        onlyLiteralTargets = true;
        for (uint256 i; i < worldCollisions.length; i++) {
            WorldCollision storage collision = worldCollisions[i];
            if (collision.target != CHECKS_ADDR && collision.target != COLD_ADDR) onlyLiteralTargets = false;
            roles = string.concat(
                roles, i == 0 ? "" : ", ", vm.toString(abi.encodePacked(collision.target)), " (", collision.role, ")"
            );
        }
        if (stepCollision != address(0)) {
            if (stepCollision != CHECKS_ADDR && stepCollision != COLD_ADDR) onlyLiteralTargets = false;
            roles = string.concat(
                roles,
                worldCollisions.length == 0 ? "" : ", ",
                vm.toString(abi.encodePacked(stepCollision)),
                " (",
                _benchRole(stepCollision),
                ")"
            );
        }
    }

    function _checkWorldCollision(Run memory x, Delivery memory r, address stepCollision) private view {
        if (worldCollisions.length == 0 && stepCollision == address(0)) return;
        string memory expectedDesc;
        bytes memory expectedRet;
        if (x.verdict == 2) {
            expectedRet = errorOf(x.decided);
            if (r.ok || keccak256(r.ret) != keccak256(expectedRet)) return;
            expectedDesc = "any outcome except revert";
        } else {
            bool success = x.verdict == 1 ? eq(x.decided, "success") : x.expected.success;
            expectedRet = x.verdict == 1 ? x.decidedRet : x.expected.ret;
            if (r.ok == success && keccak256(r.ret) == keccak256(expectedRet)) return;
            expectedDesc = success ? "success" : "revert";
        }

        (string memory roles, bool onlyLiteralTargets) = _collisionSummary(stepCollision);
        string memory reason = onlyLiteralTargets
            ? "; possible cause: corpus/bench address collision on 0xa005/0xa006 tied to the COLD_HASH/CHECKS_HASH literals; closes at the canonical recomputation of the literals ["
            : "; possible cause: corpus/bench address collision [";
        revert(
            string.concat(
                x.label,
                ": got ",
                r.ok ? "success" : "revert",
                " ret=",
                vm.toString(r.ret),
                ", expected ",
                expectedDesc,
                " ret=",
                vm.toString(expectedRet),
                reason,
                roles,
                "]"
            )
        );
    }

    /// @dev Closed world: a call target other than the account, the echo and the infrastructure has no code.
    function _closedTargets(Run memory x) private view {
        if (!x.settles) return;
        x.recipientBalance = new uint256[](x.calls.to.length);
        for (uint256 k = 0; k < x.calls.to.length; k++) {
            address to = x.calls.to[k];
            x.recipientBalance[k] = to.balance;
            if (to == acct || to == world.echoModule || isInfrastructure(to)) continue;
            assertEq(to.code.length, 0, string.concat(x.label, ": a call target of the closed world has code"));
        }
    }

    function _checkSuccess(Json memory j, Hist memory h, uint256 i, Run memory x, Delivery memory r) private {
        if (!r.ok) {
            assertEq(r.ret, bytes(""), string.concat(x.label, ": expected success, revert data"));
            assertTrue(false, string.concat(x.label, ": expected success, reverted with empty data"));
        }
        if (x.verdict == 1) {
            // Decided by the world: a reception or a forwarding to the echo. Neither writes a slot or emits.
            assertEq(r.ret, x.decidedRet, string.concat(x.label, ": return data decided by the world"));
            assertEq(r.logs.length, 0, string.concat(x.label, ": events"));
            assertEq(r.writes.length, 0, string.concat(x.label, ": writes"));
            assertFiveSlots(x.before, x.label);
            assertEq(acct.balance, x.accountBalance + x.value, string.concat(x.label, ": account balance"));
            return;
        }
        assertEq(r.ret, x.expected.ret, string.concat(x.label, ": return data"));
        assertWritesWithin(r, writeMaskOf(h.data[i], uint256(x.before[0])), x.label);
        uint256 outflow;
        if (x.settles) {
            for (uint256 k = 0; k < x.calls.to.length; k++) {
                if (x.calls.to[k] != acct) outflow += x.calls.amount[k];
            }
            _checkRecipients(x);
        }
        assertEq(acct.balance, x.accountBalance + x.value - outflow, string.concat(x.label, ": account balance"));
        assertEq(world.sender.balance, x.senderBalance - x.value, string.concat(x.label, ": sender balance"));
        _assertEvents(j, j.path(h.stepNode[i], "expected.events"), r.logs, x.label);
        assertFiveSlots(x.expected.slots, x.label);
        _followEvents(r.logs, x.label);
    }

    /// @dev Every recipient other than the account holds its balance before the step plus every amount sent to it.
    function _checkRecipients(Run memory x) private view {
        for (uint256 k = 0; k < x.calls.to.length; k++) {
            address to = x.calls.to[k];
            if (to == acct) continue;
            uint256 gained;
            for (uint256 m = 0; m < x.calls.to.length; m++) {
                if (x.calls.to[m] == to) gained += x.calls.amount[m];
            }
            assertEq(to.balance, x.recipientBalance[k] + gained, string.concat(x.label, ": recipient balance"));
        }
    }

    function _checkFailure(Run memory x, Delivery memory r) private view {
        if (r.ok) assertTrue(false, string.concat(x.label, ": expected a rejection, the call succeeded"));
        if (x.verdict == 1) {
            assertEq(r.ret, x.decidedRet, string.concat(x.label, ": revert data decided by the world"));
        } else {
            assertEq(r.ret, x.expected.ret, string.concat(x.label, ": expected ", x.expected.outcome, ", revert data"));
            assertFiveSlots(x.expected.slots, x.label);
        }
        assertEq(acct.balance, x.accountBalance, string.concat(x.label, ": account balance"));
        assertEq(world.sender.balance, x.senderBalance, string.concat(x.label, ": sender balance"));
        assertFiveSlots(x.before, x.label);
        if (x.settles) {
            for (uint256 k = 0; k < x.calls.to.length; k++) {
                if (x.calls.to[k] == acct) continue;
                assertEq(x.calls.to[k].balance, x.recipientBalance[k], string.concat(x.label, ": recipient balance"));
            }
        }
    }

    function _assertEvents(Json memory j, uint256 events, Vm.Log[] memory logs, string memory label) private pure {
        assertEq(logs.length, j.count(events), string.concat(label, ": number of events"));
        uint256 e = j.first(events);
        for (uint256 i = 0; i < logs.length; i++) {
            assertEq(
                logs[i].emitter,
                _addressIn(j, j.get(e, "address"), "event.address"),
                string.concat(label, ": event emitter")
            );
            assertEq(logs[i].data, _bytesIn(j, j.get(e, "data"), "event.data"), string.concat(label, ": event data"));
            uint256 topics = j.get(e, "topics");
            assertEq(logs[i].topics.length, j.count(topics), string.concat(label, ": event topics"));
            uint256 t = j.first(topics);
            for (uint256 k = 0; k < logs[i].topics.length; k++) {
                assertEq(logs[i].topics[k], _wordIn(j, t, "event.topics"), string.concat(label, ": event topic"));
                t = j.next(t);
            }
            e = j.next(e);
        }
    }

    /// @dev Spec §7.9: epoch and vector follow from the Configured of the birth and the PqChanged events; the
    /// rebuilt root must equal PQ_ROOT_SLOT at the same point of the chain.
    function _followEvents(Vm.Log[] memory logs, string memory label) private {
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter != acct || logs[i].topics.length != 1) continue;
            if (logs[i].topics[0] == CONFIGURED_TOPIC) {
                (,, uint32 epoch, bytes32[4] memory ids,) =
                    abi.decode(logs[i].data, (uint8, bytes32[4], uint32, bytes32[4], bytes32));
                eventEpoch = epoch;
                eventKeyIds = ids;
            } else if (logs[i].topics[0] == PQ_CHANGED_TOPIC) {
                (uint32 epoch, bytes32[4] memory ids) = abi.decode(logs[i].data, (uint32, bytes32[4]));
                eventEpoch = epoch;
                eventKeyIds = ids;
            }
        }
        assertEq(
            GlauxRef.pqRoot(eventEpoch, eventKeyIds),
            vm.load(acct, bytes32(PQ_ROOT_SLOT)),
            string.concat(label, ": the vector rebuilt from the events does not give the stored root")
        );
    }

    // --------------------------------------------------------------------------- replay entries (own frames)

    /// @notice Installs the world of the history and executes steps [0, upTo); every disagreement fails.
    function replayHistory(Json memory j, Hist memory h, uint256 upTo, bool withValue, uint256 v) internal {
        installWorld(h);
        uint256 n = h.stepNode.length < upTo ? h.stepNode.length : upTo;
        for (uint256 i = 0; i < n; i++) {
            (bool disagrees,) = runStep(j, h, i, withValue, v);
            if (!withValue) assertFalse(disagrees, "a vector disagrees with the specification");
        }
    }

    /// @notice Installs the world of `id` (chain overridden when `chain` is not zero) and executes steps [0, upTo).
    /// @dev External: the document lives only in this frame. `at` selects a history inside a shard ("" otherwise).
    function replayExt(string calldata id, string calldata at, uint256 upTo, uint256 chain, bool withValue, uint256 v)
        external
    {
        require(msg.sender == address(this), "replayExt: internal entry");
        Json memory j = load(id);
        Hist memory h = bytes(at).length == 0 ? readFamily(j) : historyAt(j, at, true);
        if (chain != 0) h.world.chainId = chain;
        replayHistory(j, h, upTo, withValue, v);
    }

    /// @notice The history of a whole document, read with the checks of its family.
    function readFamily(Json memory j) internal view returns (Hist memory) {
        string memory family = readHeader(j);
        _req(!eq(family, "VS-9") && !eq(family, "VS-10") && !eq(family, "VS-14"), "expected a history");
        if (eq(family, "VS-12") || eq(family, "VS-13")) return readSigned(j);
        return readHistory(j, j.root(), true);
    }

    /// @notice Executes only the last step of `id`, inside a snapshot, after proving that its earlier steps are
    /// exactly the history already executed (same world, same kinds, values and calldata).
    function replayTailExt(string calldata id, string calldata at) external {
        require(msg.sender == address(this), "replayTailExt: internal entry");
        Json memory j = load(id);
        Hist memory h = bytes(at).length == 0 ? readFamily(j) : historyAt(j, at, true);
        assertFalse(h.synthetic, "replayTail: histories with pre are replayed whole");
        assertEq(keccak256(abi.encode(h.world, h.start)), worldKey, "replayTail: another world");
        uint256 n = h.stepNode.length;
        assertEq(n, journal.length + 1, "replayTail: the history is not the executed prefix plus one step");
        for (uint256 i = 0; i + 1 < n; i++) {
            assertEq(stepIdentity(h, i), journal[i], "replayTail: prefix differs");
        }
        uint256 snapshot = vm.snapshotState();
        (bool disagrees,) = runStep(j, h, n - 1, false, 0);
        assertFalse(disagrees, "a vector disagrees with the specification");
        assertTrue(vm.revertToStateAndDelete(snapshot), "replayTail: snapshot restore");
    }

    /// @notice Reads `text` leniently and replays it, holding the chain to the specification wherever the world
    /// decides the outcome; returns the number of steps where the document disagrees and the last delivery.
    /// @dev For documents edited by a test: the bytes are not pinned. Everything else is read as usual.
    function replayFollowingSpecExt(bytes calldata text, uint256 upTo)
        external
        returns (uint256 disagreements, bool ok, bytes memory ret)
    {
        require(msg.sender == address(this), "replayFollowingSpecExt: internal entry");
        Json memory j = PqbJson.parse(text);
        readHeader(j);
        Hist memory h = readHistory(j, j.root(), false);
        installWorld(h);
        uint256 n = h.stepNode.length < upTo ? h.stepNode.length : upTo;
        for (uint256 i = 0; i < n; i++) {
            (bool disagrees, Delivery memory r) = runStep(j, h, i, false, 0);
            if (disagrees) disagreements++;
            (ok, ret) = (r.ok, r.ret);
        }
    }

    function stepExt(string calldata id, string calldata at, uint256 i)
        external
        view
        returns (bytes memory data, uint256 value)
    {
        Json memory j = load(id);
        Hist memory h = bytes(at).length == 0 ? readFamily(j) : historyAt(j, at, true);
        return (h.data[i], h.value[i]);
    }

    function expectedSlotsExt(string calldata id, string calldata at, uint256 i)
        external
        view
        returns (bytes32[5] memory)
    {
        Json memory j = load(id);
        Hist memory h = bytes(at).length == 0 ? readFamily(j) : historyAt(j, at, true);
        return _slotsIn(j, j.path(h.stepNode[i], "expected.slots"));
    }

    /// @notice The opening, the voters and their scalars that the curve recipe of step `i` declares.
    function curveRecipeExt(string calldata id, string calldata at, uint256 i)
        external
        view
        returns (bytes memory opening, uint256[2] memory voters, uint256[2] memory scalars)
    {
        Json memory j = load(id);
        Hist memory h = bytes(at).length == 0 ? readFamily(j) : historyAt(j, at, true);
        uint256 c = j.get(h.stepNode[i], "curve");
        opening = _bytesIn(j, j.get(c, "opening"), "curve.opening");
        for (uint256 k = 0; k < 2; k++) {
            (, voters[k]) = j.uintOf(j.path(c, k == 0 ? "voters[0]" : "voters[1]"));
            (, scalars[k]) = j.uintOf(j.path(c, k == 0 ? "voterScalars[0]" : "voterScalars[1]"));
        }
    }

    function worldExt(string calldata id, string calldata at) external view returns (PqbWorld memory) {
        Json memory j = load(id);
        return (bytes(at).length == 0 ? readFamily(j) : historyAt(j, at, true)).world;
    }

    function stepCountExt(string calldata id, string calldata at) external view returns (uint256) {
        Json memory j = load(id);
        return (bytes(at).length == 0 ? readFamily(j) : historyAt(j, at, true)).stepNode.length;
    }

    /// @notice The number of SLH verifications that the vector `id` declares for its whole history.
    function budgetExt(string calldata id) external view returns (uint256 budget) {
        Json memory j = load(id);
        uint256 root = j.root();
        uint256 family = j.get(root, "family");
        _req(
            !j.isString(family, "VS-9") && !j.isString(family, "VS-10") && !j.isString(family, "VS-14"),
            "budget: expected a history"
        );
        budget = _uintIn(j, j.get(root, "slhVerifications"), SLH_BUDGET, "invalid unsigned integer");
    }

    /// @notice The document `j` with step `i` declared as rejected with the error `name`: no events, the return
    /// data of that error, and the slots of the step before it (five zero slots before the first step).
    /// @dev For the tests that give the reader a document whose label disagrees with its world.
    function relabelled(Json memory j, uint256 i, string memory name) internal pure returns (bytes memory) {
        uint256 v = j.root();
        bytes memory slots;
        if (i == 0) {
            bytes memory zero = '"0x0000000000000000000000000000000000000000000000000000000000000000"';
            slots = abi.encodePacked('{"module":', zero, ',"moduleHash":', zero, ',"pqRoot":', zero);
            slots = abi.encodePacked(slots, ',"published":', zero, ',"state":', zero, "}");
        } else {
            uint256 prior = j.path(v, string.concat("steps[", vm.toString(i - 1), "].expected.slots"));
            (uint256 from, uint256 to) = j.span(prior);
            slots = PqbWire.slice(j.text, from, to);
        }
        bytes memory expected = abi.encodePacked(
            '{"events":[],"outcome":"', name, '","returndata":"', vm.toString(errorOf(name)), '","slots":', slots, "}"
        );
        return j.replaced(j.path(v, string.concat("steps[", vm.toString(i), "].expected")), expected);
    }

    /// @notice The pinned bytes of the vector `id`, for the tests that edit a document.
    function textExt(string calldata id) external view returns (bytes memory) {
        string memory file = string.concat(id, ".json");
        (bytes32 sha,,) = this.manifestRowExt(file);
        bytes memory text = readBytes(string.concat(PQB_DIR, file));
        _req(sha256Of(text) == sha, "sha256 mismatch");
        return text;
    }

    /// @notice Replays the whole vector `id` with every check.
    function replay(string memory id) internal {
        this.replayExt(id, "", type(uint256).max, 0, false, 0);
    }

    /// @notice Replays steps [0, upTo) of `id`.
    function replayPrefix(string memory id, uint256 upTo) internal {
        this.replayExt(id, "", upTo, 0, false, 0);
    }

    /// @notice Runs the last step of `id` on the already executed prefix, then restores the state.
    function replayTail(string memory id) internal {
        this.replayTailExt(id, "");
    }

    /// @notice The transaction of step `i` of `id`: its calldata (rebuilt for a curve step).
    function stepData(string memory id, uint256 i) internal view returns (bytes memory data) {
        (data,) = this.stepExt(id, "", i);
    }

    function stepDataIn(string memory id, string memory at, uint256 i) internal view returns (bytes memory data) {
        (data,) = this.stepExt(id, at, i);
    }

    /// @notice Replays the first `prefix` steps of `id`, proves its last step on that state (and restores it), and
    /// returns the calldata of that step: the paired positive of the negatives built from it.
    function context(string memory id, uint256 prefix) internal returns (bytes memory good) {
        replayPrefix(id, prefix);
        good = stepData(id, prefix);
        replayTail(id);
    }

    // ----------------------------------------------------------------------------------------------- mutation

    function slice(bytes memory data, uint256 from, uint256 to) internal pure returns (bytes memory) {
        return PqbWire.slice(data, from, to);
    }

    function wordIn(bytes memory data, uint256 at) internal pure returns (bytes32) {
        return PqbWire.word(data, at);
    }

    function uintIn(bytes memory data, uint256 at, uint256 size) internal pure returns (uint256) {
        return PqbWire.u(data, at, size);
    }

    function flip(bytes memory data, uint256 at, uint8 mask) internal pure returns (bytes memory out) {
        require(at < data.length && mask != 0, "flip: out of range");
        out = bytes.concat(data);
        out[at] = bytes1(uint8(out[at]) ^ mask);
    }

    function setByte(bytes memory data, uint256 at, uint8 v) internal pure returns (bytes memory out) {
        require(at < data.length, "setByte: out of range");
        out = bytes.concat(data);
        out[at] = bytes1(v);
    }

    /// @notice `data` with the bytes [at, at + with.length) replaced by `with`.
    function splice(bytes memory data, uint256 at, bytes memory with) internal pure returns (bytes memory out) {
        require(at + with.length <= data.length, "splice: out of range");
        out = bytes.concat(data);
        assembly ("memory-safe") {
            mcopy(add(add(out, 32), at), add(with, 32), mload(with))
        }
    }

    function truncate(bytes memory data, uint256 length) internal pure returns (bytes memory) {
        return slice(data, 0, length);
    }

    /// @notice The two whole legs of the pair at `start` exchanged: each keeps its own index, key and signature.
    function swapLegs(bytes memory data, uint256 start) internal pure returns (bytes memory) {
        bytes memory a = slice(data, start, start + LEG);
        bytes memory b = slice(data, start + LEG, start + PAIR);
        return splice(splice(data, start, b), start + LEG, a);
    }

    /// @notice The pair at `start` with one leg repeated in both places.
    function repeatLeg(bytes memory data, uint256 start, bool first) internal pure returns (bytes memory) {
        bytes memory leg = first ? slice(data, start, start + LEG) : slice(data, start + LEG, start + PAIR);
        return splice(data, first ? start + LEG : start, leg);
    }

    /// @notice One compact call: to(20) || vlen(1) || value || minCallGas(4) || dlen(3) || data (spec §5.6).
    function compactCall(address to, uint256 amount, uint32 minCallGas, bytes memory data)
        internal
        pure
        returns (bytes memory)
    {
        uint256 vlen;
        for (uint256 v = amount; v != 0; v >>= 8) {
            vlen++;
        }
        bytes memory valueBytes = new bytes(vlen);
        for (uint256 i = 0; i < vlen; i++) {
            valueBytes[vlen - 1 - i] = bytes1(uint8(amount >> (8 * i)));
        }
        return abi.encodePacked(to, uint8(vlen), valueBytes, minCallGas, uint24(data.length), data);
    }

    /// @notice The CurveOpening (spec §5.6) that reveals the seats `seats` of the HashOpening `opening`, held by
    /// the public test scalars `scalars`, and the commitment that the opening gives.
    function curveOpeningData(bytes memory opening, uint256[2] memory seats, uint256[2] memory scalars)
        internal
        pure
        returns (bytes memory revealed, bytes32 c)
    {
        (bool ok, HashOpen memory h) = PqbWire.hashOpening(opening, 0);
        require(ok && seats[0] < seats[1] && seats[1] < h.n, "curve opening: opening or seats");
        revealed = abi.encodePacked(uint8(seats[0] | (seats[1] << 2) | (h.n == 4 ? 16 : 0)));
        for (uint256 s = 0; s < h.n; s++) {
            if (s == seats[0] || s == seats[1]) {
                revealed = abi.encodePacked(revealed, uint8(3), seatAddress(scalars[s == seats[0] ? 0 : 1]));
            } else {
                revealed = abi.encodePacked(revealed, h.slotHashes[s]);
            }
        }
        revealed = abi.encodePacked(revealed, h.x);
        c = h.c;
    }

    /// @notice A native curve spend built and signed by the one curve helper: seats `seats` of `opening` vote with
    /// the public test scalars `scalars` on the chain of the block (spec §7.1).
    function curveSpendData(
        bytes memory opening,
        uint256[2] memory seats,
        uint256[2] memory scalars,
        uint256 nonce,
        uint256 validUntil,
        bytes memory calls
    ) internal view returns (bytes memory) {
        (bytes memory revealed,) = curveOpeningData(opening, seats, scalars);
        (bool callsOk, CallList memory list) = PqbWire.calls(calls, 0);
        require(callsOk && list.end == calls.length, "curve spend: calls");
        bytes32 d = wrapFor(
            acct,
            keccak256(abi.encode(SPEND_TYPEHASH, block.chainid, uint64(nonce), uint40(validUntil), list.callsHash))
        );
        return abi.encodePacked(SEL_SPEND, uint40(validUntil), revealed, _seatVotes(acct, d, seats, scalars), calls);
    }

    /// @notice The signature of a user operation (spec §5.6, §7.2): validUntil || CurveOpening || two votes on
    /// wrap(GlauxUserOp(userOpHash, validUntil)).
    function userOpSignature(
        bytes memory opening,
        uint256[2] memory seats,
        uint256[2] memory scalars,
        bytes32 userOpHash,
        uint256 validUntil
    ) internal view returns (bytes memory) {
        (bytes memory revealed,) = curveOpeningData(opening, seats, scalars);
        bytes32 d = wrapFor(acct, keccak256(abi.encode(USEROP_TYPEHASH, userOpHash, uint40(validUntil))));
        return abi.encodePacked(uint40(validUntil), revealed, _seatVotes(acct, d, seats, scalars));
    }

    // ------------------------------------------------------------------------------------- layout (spec §5.6)

    /// @dev Start of the PqPair of certificate 0 of a pqCert or of a MIGRA: selector(4) || k(1) || CertOpening ||
    /// newKeyId x 4. `hashOpening` selects the HashOpening transport (n read from the wire) over the PqOpening.
    function firstCertPair(bytes memory data, bool hashOpening) internal pure returns (uint256) {
        return 5 + (hashOpening ? 165 + 32 * uint8(data[5]) : PQ_OPENING) + 128;
    }

    /// @dev The final PqPair of a MIGRA or of a pqSetModule ends the calldata.
    function lastPair(bytes memory data) internal pure returns (uint256) {
        return data.length - PAIR;
    }

    /// @dev pqSpend: selector(4) || validUntil(5) || PqOpening(132) || PqPair || Calls.
    function spendPair() internal pure returns (uint256) {
        return 9 + PQ_OPENING;
    }

    function spendCalls() internal pure returns (uint256) {
        return 9 + PQ_OPENING + PAIR;
    }

    /// @notice The first target named by the compact calls `calls`.
    function firstTarget(bytes memory calls) internal pure returns (address) {
        (bool ok, CallList memory list) = PqbWire.calls(calls, 0);
        require(ok && list.to.length != 0, "calls: no target");
        return list.to[0];
    }

    // ------------------------------------------------------------------------- SLH messages (spec §5.7, §7.7)

    function pqCertDigest(bytes32 oldRoot, bytes32 newRoot) internal view returns (bytes32) {
        return wrapFor(acct, keccak256(abi.encode(PQCERT_TYPEHASH, oldRoot, newRoot)));
    }

    function pqCertKeyDigest(bytes32 oldRoot, bytes32 newRoot, uint256 index, bytes32 keyId)
        internal
        view
        returns (bytes32)
    {
        return wrapFor(acct, keccak256(abi.encode(PQCERTKEY_TYPEHASH, oldRoot, newRoot, uint8(index), keyId)));
    }

    function migraDigest(bytes32 root, address module, bytes32 codeHash) internal view returns (bytes32) {
        return wrapFor(acct, keccak256(abi.encode(MIGRA_TYPEHASH, root, module, codeHash)));
    }

    function pqSpendDigest(bytes32 root, uint256 chainId, uint256 nonce, uint256 validUntil, bytes32 callsHash)
        internal
        view
        returns (bytes32)
    {
        return wrapFor(
            acct, keccak256(abi.encode(PQSPEND_TYPEHASH, root, chainId, uint64(nonce), uint40(validUntil), callsHash))
        );
    }

    function pqModuleDigest(bytes32 root, uint256 epoch, address module, bytes32 codeHash)
        internal
        view
        returns (bytes32)
    {
        return wrapFor(acct, keccak256(abi.encode(PQMODULE_TYPEHASH, root, uint32(epoch), module, codeHash)));
    }

    /// @dev One authentication pair inside a wire: where it starts and the digest its two legs sign.
    struct PairAt {
        uint256 at;
        bytes32 digest;
    }

    /// @notice The certificates of a well-formed pqCert or MIGRA `wire`, read for the state of the account now.
    function certsOf(bytes memory wire) internal view returns (Cert[] memory list, uint256 end) {
        bool migra = bytes4(wire) == SEL_MIGRA;
        bool ok;
        (ok, list, end) = PqbWire.certs(wire, migra, stateWord() & MODE_PQ == 0);
        require(ok, "certsOf: malformed wire");
    }

    /// @notice The final pair of a well-formed MIGRA, pqSpend or pqSetModule `wire`, with the digest that the
    /// specification gives it on the state of the account now (spec §5.7, §7.8).
    function finalPair(bytes memory wire) internal view returns (PairAt memory p) {
        bytes4 sel = bytes4(wire);
        bool ok;
        PqOpen memory o;
        if (sel == SEL_MIGRA) {
            (, uint256 end) = certsOf(wire);
            (ok, o) = PqbWire.pqOpening(wire, end);
            require(ok && wire.length == end + PQ_OPENING + 52 + PAIR, "finalPair: malformed MIGRA");
            p.at = end + PQ_OPENING + 52;
            p.digest = migraDigest(
                o.pqRoot, address(uint160(uintIn(wire, end + PQ_OPENING, 20))), wordIn(wire, end + PQ_OPENING + 20)
            );
        } else if (sel == SEL_PQ_MODULE) {
            (ok, o) = PqbWire.pqOpening(wire, 4);
            require(ok && wire.length == 4 + PQ_OPENING + 52 + PAIR, "finalPair: malformed pqSetModule");
            p.at = 4 + PQ_OPENING + 52;
            uint256 epoch = uint256(vm.load(acct, bytes32(MODULE_SLOT))) >> 160;
            p.digest = pqModuleDigest(
                o.pqRoot,
                epoch + 1,
                address(uint160(uintIn(wire, 4 + PQ_OPENING, 20))),
                wordIn(wire, 4 + PQ_OPENING + 20)
            );
        } else {
            require(sel == SEL_PQ_SPEND, "finalPair: no final pair in this operation");
            uint256 validUntil;
            CallList memory calls;
            (ok, validUntil, o, calls) = PqbWire.pqSpend(wire);
            require(ok, "finalPair: malformed pqSpend");
            p.at = spendPair();
            p.digest = pqSpendDigest(o.pqRoot, block.chainid, stateWord() & (2 ** 40 - 1), validUntil, calls.callsHash);
        }
    }

    /// @notice The pair of certificate `c`, with the PQCERT digest of that certificate.
    function certPair(Cert memory c) internal view returns (PairAt memory p) {
        (p.at, p.digest) = (c.pairAt, pqCertDigest(c.oldRoot, c.newRoot));
    }

    /// @notice The exact call that verifies the leg at `legAt` of `wire` on the 32-byte message `d`.
    /// @dev Layout of the verifier interface: verifyPure(pk, empty context, message, signature), ABI-encoded.
    function verifierCall(bytes memory wire, uint256 legAt, bytes32 d) internal pure returns (bytes memory) {
        return abi.encodeCall(
            ISlhVerifier.verifyPure,
            (slice(wire, legAt + 1, legAt + 33), "", abi.encodePacked(d), slice(wire, legAt + 33, legAt + LEG))
        );
    }

    /// @notice Declares that the leg at `legAt` is verified on `d` exactly `times` times in the next delivery.
    function expectLeg(bytes memory wire, uint256 legAt, bytes32 d, uint64 times) internal {
        requiredLegs.push(ExpectedLeg(keccak256(verifierCall(wire, legAt, d)), times, false));
    }

    /// @notice Declares every verification of the first `upTo` certificates of `wire`: both legs of each pair on
    /// its PQCERT digest and each new-key proof on its PQCERTKEY digest, once each. Returns how many they are.
    function expectCertificates(bytes memory wire, uint256 upTo) internal returns (uint64 total) {
        (Cert[] memory list,) = certsOf(wire);
        for (uint256 i = 0; i < upTo; i++) {
            Cert memory c = list[i];
            bytes32 d = pqCertDigest(c.oldRoot, c.newRoot);
            expectLeg(wire, c.pairAt, d, 1);
            expectLeg(wire, c.pairAt + LEG, d, 1);
            for (uint256 q = 0; q < c.proofs; q++) {
                uint256 at = c.proofsAt + q * LEG;
                uint256 seat = uint8(wire[at]);
                expectLeg(wire, at, pqCertKeyDigest(c.oldRoot, c.newRoot, seat, c.newIds[seat]), 1);
            }
            total += uint64(2 + c.proofs);
        }
    }

    /// @notice Positive counts apply to one delivery. A zero also forbids later calls, even to an absent backend.
    function expectVerifierCalls(uint64 count) internal {
        if (count == 0) vm.expectCall(SLH_VERIFIER_ADDR, bytes(""), uint64(0));
        else expectNextCount(count);
    }

    // ------------------------------------------------------------------------------------------ verifier doubles

    function installVerifier(address model) internal {
        vm.etch(SLH_VERIFIER_ADDR, model.code);
    }

    function installRealVerifier() internal {
        deployCodeTo("GlauxSlhVerifier.sol:GlauxSlhVerifier", SLH_VERIFIER_ADDR);
    }

    function removeVerifier() internal {
        vm.etch(SLH_VERIFIER_ADDR, "");
    }

    /// @dev The order-only stand-in: answers the canonical word 1 to every call (spec §11.3: order only).
    function installYesVerifier() internal {
        installVerifier(address(new PqbWordVerifier(1)));
    }

    /// @notice The real verifier for every message but (`digest`, `pk`): there it reverts (mode 1), answers the
    /// word `arg` (mode 2) or answers `arg` bytes ending in 1 (mode 3). A zero `pk` stands for every key.
    function installSelectiveVerifier(bytes32 digest, bytes32 pk, uint256 mode, uint256 arg) internal {
        deployCodeTo("GlauxSlhVerifier.sol:GlauxSlhVerifier", REAL_VERIFIER);
        vm.etch(SLH_VERIFIER_ADDR, address(new PqbSelectiveVerifier(REAL_VERIFIER)).code);
        vm.store(SLH_VERIFIER_ADDR, bytes32(uint256(0)), digest);
        vm.store(SLH_VERIFIER_ADDR, bytes32(uint256(1)), pk);
        vm.store(SLH_VERIFIER_ADDR, bytes32(uint256(2)), bytes32(mode));
        vm.store(SLH_VERIFIER_ADDR, bytes32(uint256(3)), bytes32(arg));
    }

    /// @notice True when the real verifier accepts `sig` of `pk` on the 32-byte message `d` (one verification).
    function slhAccepts(bytes32 pk, bytes32 d, bytes memory sig) internal view returns (bool) {
        return ISlhVerifier(SLH_VERIFIER_ADDR).verifyPure(abi.encodePacked(pk), "", abi.encodePacked(d), sig);
    }

    // ------------------------------------------------------------------------------------------- call targets

    /// @notice Places the re-entering target at `target`, the address that the signed calls of a vector name.
    function placeReentrant(address target) internal returns (PqbReentrant) {
        vm.etch(target, address(new PqbReentrant()).code);
        return PqbReentrant(payable(target));
    }

    function seenBy(PqbReentrant target, uint256 key) internal view returns (PqbReentrant.Seen memory s) {
        (s.entered, s.ok, s.locked, s.retLength, s.gasAtEntry, s.retHead) = target.seen(key);
    }

    /// @notice Places the gas probe at `target`: from now every delivery keeps the gas of each of its entries.
    function placeGasProbe(address target) internal {
        vm.etch(target, GAS_PROBE);
        probed = target;
    }

    /// @notice The gas that each frame of the probe had at its entry during the last delivery, in order.
    /// @dev The probe reads the slot named by GAS, which costs 2: the frame started with that slot plus 2.
    function probeEntries() internal view returns (uint256[] memory gasAtEntry) {
        gasAtEntry = new uint256[](probeReads.length);
        for (uint256 i = 0; i < gasAtEntry.length; i++) {
            gasAtEntry[i] = uint256(probeReads[i]) + 2;
        }
    }

    // ---------------------------------------------------------------------------------------- synthetic states

    /// @notice Writes the state word directly. Every caller declares the synthetic state in its test name.
    function syntheticState(uint256 st) internal {
        vm.store(acct, bytes32(STATE_SLOT), bytes32(st));
    }

    /// @notice Writes the two module slots directly: module with epoch, and the code hash to expect. Synthetic.
    function syntheticModule(address module, uint32 epoch, bytes32 codeHash) internal {
        vm.store(acct, bytes32(MODULE_SLOT), bytes32(uint256(uint160(module)) | (uint256(epoch) << 160)));
        vm.store(acct, bytes32(MODULE_HASH_SLOT), codeHash);
    }

    /// @notice A HashOpening whose commitment and root are written into the account: the test forges the anchored
    /// state that opens with `opening`. Synthetic: every caller declares it in its test name.
    function syntheticAnchor(bytes memory opening) internal {
        (bool ok, HashOpen memory h) = PqbWire.hashOpening(opening, 0);
        require(ok, "syntheticAnchor: malformed opening");
        vm.store(acct, bytes32(STATE_SLOT), bytes32(withCommitment(stateWord(), h.c)));
        vm.store(acct, bytes32(PQ_ROOT_SLOT), h.pqRoot);
    }

    /// @notice The slots written by a delivery, as a mask of W_* bits (bit 255 for any other slot).
    function writeSet(Delivery memory r) internal pure returns (uint256 mask) {
        for (uint256 i = 0; i < r.writes.length; i++) {
            mask |= slotBit(r.writes[i]);
        }
    }

    function hasSlot(bytes32[] memory slots, uint256 slot) internal pure returns (bool) {
        for (uint256 i = 0; i < slots.length; i++) {
            if (uint256(slots[i]) == slot) return true;
        }
        return false;
    }

    function stateWord() internal view returns (uint256) {
        return uint256(vm.load(acct, bytes32(STATE_SLOT)));
    }
}

/// @dev Suites that also execute the mutation branches can verify their shared inputs during setup.
/// The ordinary document reader always starts with an empty cache (plan §3).
abstract contract PqbMutationKit is PqbKit {
    ProofCache private preparedProofs;

    function setUp() public virtual override {
        super.setUp();
        // The two ranges with the largest combined budgets also verify a changed new-key digest.
        // Resolve that check in setup for each signature mode. The tests still replay every branch.
        this.prepareMutationShard("vs-9-fields-00-det", 748);
        this.prepareMutationShard("vs-9-fields-00-hedged", 748);
        this.prepareMutationShard("vs-9-fields-01-det", 40);
        this.prepareMutationShard("vs-9-fields-01-hedged", 40);
    }

    function prepareMutationShard(string calldata id, uint256 row) external {
        require(msg.sender == address(this));
        Json memory j = load(id);
        ProofCache memory cache = preparedProofs;
        Shard9 memory shard = _readShard9(j, cache);
        _req(
            PqbJson.isString(j, PqbJson.get(j, shard.caseNode[row], "field"), "cert0/new_key_id0"),
            "incorrect budget fixture"
        );
        readCase9(j, shard, row, true);
        preparedProofs = cache;
    }

    function readShard9(Json memory j) internal view override returns (Shard9 memory) {
        ProofCache memory cache = preparedProofs;
        return _readShard9(j, cache);
    }
}
