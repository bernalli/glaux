// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @dev A replay document breaks a rule. `rule` names the rule, `at` is the byte offset where the reader stopped.
error ReplayFormat(string rule, uint256 at);

/// @notice Index of one JSON document: one node per value, with its kind, byte span, key and tree links.
/// @dev Parallel arrays, `n` nodes used, node 0 is the root. For a member of an object, `key` is keccak256 of the raw
/// key bytes and `kstart`/`kend` bound those bytes; for the root and for array elements `key` is zero. `first`,
/// `next` and `last` link the children of a container in document order; `count` is the number of children.
/// `pk`, `pks` and `pke` hold the key of the next value while the parser runs.
struct JDoc {
    bytes b;
    uint256 n;
    uint256[] kind;
    uint256[] start;
    uint256[] end;
    bytes32[] key;
    uint256[] kstart;
    uint256[] kend;
    uint256[] parent;
    uint256[] first;
    uint256[] next;
    uint256[] last;
    uint256[] count;
    bytes32 pk;
    uint256 pks;
    uint256 pke;
}

/// @notice Strict reader of the replay documents: the machine shards, the sequences and the MANIFEST.
/// @dev Written for this replay, independent of the cheatcode JSON parser. It rejects what the cheatcodes accept in
/// silence: a key repeated in the same object, a value of the wrong JSON type, trailing data. Every object of a
/// document is enumerated by `parse` at the depth the caller asks for; a container deeper than `maxDepth` is kept as a
/// span and must be parsed again, in full, before its members are read. The full parse rejects escapes and bytes
/// outside the ASCII domain of replay strings, including raw JSON controls.
/// Values follow the vector schema: an unsigned integer is a string `0x` + minimal lowercase hex, a byte string is
/// `0x` + an even number of lowercase hex digits, a boolean is a JSON literal.
library ReplayJson {
    uint256 internal constant NONE = type(uint256).max;
    uint256 internal constant K_OBJECT = 1;
    uint256 internal constant K_ARRAY = 2;
    uint256 internal constant K_STRING = 3;
    uint256 internal constant K_TRUE = 4;
    uint256 internal constant K_FALSE = 5;
    uint256 internal constant K_NULL = 6;
    uint256 internal constant K_NUMBER = 7;
    /// @dev Bound of the nesting of indexed containers.
    uint256 internal constant MAX_DEPTH = 32;
    /// @dev Index every container, at any depth.
    uint256 internal constant FULL = type(uint256).max;

    // ============================================================================================== parser

    /// @notice Index of `b`, which must hold one JSON object and nothing else but whitespace. Containers nested deeper
    /// than `maxDepth` levels (the root is level 1) are indexed as spans, without children.
    function parse(bytes memory b, uint256 maxDepth) internal pure returns (JDoc memory d) {
        d.b = b;
        _alloc(d, 64);
        uint256[] memory stack = new uint256[](MAX_DEPTH);
        uint256 sp;
        uint256 i = _ws(b, 0);
        if (i >= b.length || b[i] != "{") revert ReplayFormat("doc.notObject", i);
        bool more = true;
        while (more) {
            uint256 node = _open(d, sp == 0 ? NONE : stack[sp - 1], i);
            bytes1 c = b[i];
            if (c == "{" || c == "[") {
                d.kind[node] = c == "{" ? K_OBJECT : K_ARRAY;
                if (sp >= maxDepth) {
                    i = _skipContainer(b, i, sp);
                    d.end[node] = i;
                } else {
                    if (sp == MAX_DEPTH) revert ReplayFormat("doc.depth", i);
                    stack[sp] = node;
                    sp++;
                    (i, more) = _enter(d, node, i);
                    if (more) continue;
                    sp--;
                }
            } else {
                i = _scalar(d, node, i);
            }
            (i, sp, more) = _after(d, stack, sp, i);
        }
        if (_ws(b, i) != b.length) revert ReplayFormat("doc.trailing", i);
    }

    /// @dev A new node at `i`, child of `parent`, with the pending key.
    function _open(JDoc memory d, uint256 parent, uint256 i) private pure returns (uint256 node) {
        if (d.n == d.kind.length) _alloc(d, 2 * d.n);
        node = d.n;
        d.n = node + 1;
        d.start[node] = i;
        d.key[node] = d.pk;
        d.kstart[node] = d.pks;
        d.kend[node] = d.pke;
        d.parent[node] = parent;
        d.first[node] = NONE;
        d.next[node] = NONE;
        d.last[node] = NONE;
        d.pk = 0;
        d.pks = 0;
        d.pke = 0;
        if (parent != NONE) {
            if (d.first[parent] == NONE) d.first[parent] = node;
            else d.next[d.last[parent]] = node;
            d.last[parent] = node;
            d.count[parent] += 1;
        }
    }

    /// @dev `i` is at the opening bracket of `node`. Returns the start of its first value (after the first key for an
    /// object) and true, or the index after the closing bracket of an empty container and false.
    function _enter(JDoc memory d, uint256 node, uint256 i) private pure returns (uint256, bool) {
        bytes memory b = d.b;
        bool obj = d.kind[node] == K_OBJECT;
        i = _ws(b, i + 1);
        if (i >= b.length) revert ReplayFormat("doc.truncated", i);
        if (b[i] == (obj ? bytes1("}") : bytes1("]"))) {
            d.end[node] = i + 1;
            return (i + 1, false);
        }
        if (obj) i = _key(d, node, i);
        return (i, true);
    }

    /// @dev After a complete value: closes the finished containers and finds the next value. Returns false when the
    /// root is complete.
    function _after(JDoc memory d, uint256[] memory stack, uint256 sp, uint256 i)
        private
        pure
        returns (uint256, uint256, bool)
    {
        bytes memory b = d.b;
        while (true) {
            i = _ws(b, i);
            if (sp == 0) return (i, 0, false);
            if (i >= b.length) revert ReplayFormat("doc.truncated", i);
            uint256 top = stack[sp - 1];
            bool obj = d.kind[top] == K_OBJECT;
            bytes1 c = b[i];
            if (c == ",") {
                i = _ws(b, i + 1);
                if (i >= b.length) revert ReplayFormat("doc.truncated", i);
                if (obj) i = _key(d, top, i);
                return (i, sp, true);
            }
            if (c != (obj ? bytes1("}") : bytes1("]"))) revert ReplayFormat("doc.syntax", i);
            d.end[top] = i + 1;
            sp--;
            i++;
        }
        return (i, sp, false);
    }

    /// @dev `i` is at a key of `obj`: records it as the pending key, rejects a repeated key, and returns the start of
    /// the value after the colon.
    function _key(JDoc memory d, uint256 obj, uint256 i) private pure returns (uint256) {
        bytes memory b = d.b;
        if (b[i] != '"') revert ReplayFormat("key.notString", i);
        uint256 j = _skipString(b, i, true);
        uint256 ks = i + 1;
        uint256 ke = j - 1;
        bytes32 h = _hash(b, ks, ke);
        for (uint256 c = d.first[obj]; c != NONE; c = d.next[c]) {
            if (d.key[c] == h) revert ReplayFormat("key.duplicate", i);
        }
        d.pk = h;
        d.pks = ks;
        d.pke = ke;
        j = _ws(b, j);
        if (j >= b.length || b[j] != ":") revert ReplayFormat("doc.colon", j);
        j = _ws(b, j + 1);
        if (j >= b.length) revert ReplayFormat("doc.truncated", j);
        return j;
    }

    /// @dev A scalar value at `i`; returns the index after it.
    function _scalar(JDoc memory d, uint256 node, uint256 i) private pure returns (uint256 j) {
        bytes memory b = d.b;
        bytes1 c = b[i];
        if (c == '"') {
            d.kind[node] = K_STRING;
            j = _skipString(b, i, false);
        } else if (c == "t") {
            d.kind[node] = K_TRUE;
            j = _literal(b, i, "true");
        } else if (c == "f") {
            d.kind[node] = K_FALSE;
            j = _literal(b, i, "false");
        } else if (c == "n") {
            d.kind[node] = K_NULL;
            j = _literal(b, i, "null");
        } else if (c == "-" || (c >= "0" && c <= "9")) {
            d.kind[node] = K_NUMBER;
            j = _number(b, i);
        } else {
            revert ReplayFormat("doc.value", i);
        }
        d.end[node] = j;
    }

    function _literal(bytes memory b, uint256 i, bytes memory lit) private pure returns (uint256) {
        if (i + lit.length > b.length) revert ReplayFormat("doc.literal", i);
        for (uint256 k; k < lit.length; ++k) {
            if (b[i + k] != lit[k]) revert ReplayFormat("doc.literal", i);
        }
        return i + lit.length;
    }

    function _number(bytes memory b, uint256 i) private pure returns (uint256 j) {
        j = i;
        if (b[j] == "-") ++j;
        if (j == b.length || !_digit(b[j])) revert ReplayFormat("doc.number", j);
        j = b[j] == "0" ? j + 1 : _digits(b, j);
        if (j < b.length && b[j] == ".") {
            uint256 start = j + 1;
            j = _digits(b, start);
            if (j == start) revert ReplayFormat("doc.number", j);
        }
        if (j < b.length && (b[j] == "e" || b[j] == "E")) {
            ++j;
            if (j < b.length && (b[j] == "-" || b[j] == "+")) ++j;
            uint256 start = j;
            j = _digits(b, start);
            if (j == start) revert ReplayFormat("doc.number", j);
        }
    }

    function _digits(bytes memory b, uint256 j) private pure returns (uint256) {
        while (j < b.length && _digit(b[j])) ++j;
        return j;
    }

    function _digit(bytes1 c) private pure returns (bool) {
        return c >= "0" && c <= "9";
    }

    function _alloc(JDoc memory d, uint256 cap) private pure {
        uint256 n = d.n;
        d.kind = _grow(d.kind, cap, n);
        d.start = _grow(d.start, cap, n);
        d.end = _grow(d.end, cap, n);
        d.kstart = _grow(d.kstart, cap, n);
        d.kend = _grow(d.kend, cap, n);
        d.parent = _grow(d.parent, cap, n);
        d.first = _grow(d.first, cap, n);
        d.next = _grow(d.next, cap, n);
        d.last = _grow(d.last, cap, n);
        d.count = _grow(d.count, cap, n);
        bytes32[] memory k = new bytes32[](cap);
        for (uint256 i; i < n; ++i) {
            k[i] = d.key[i];
        }
        d.key = k;
    }

    function _grow(uint256[] memory a, uint256 cap, uint256 n) private pure returns (uint256[] memory out) {
        out = new uint256[](cap);
        for (uint256 i; i < n; ++i) {
            out[i] = a[i];
        }
    }

    // ========================================================================================= byte scans

    /// @dev First index at or after `i` that is not JSON whitespace.
    function _ws(bytes memory b, uint256 i) private pure returns (uint256 j) {
        assembly ("memory-safe") {
            let len := mload(b)
            let base := add(b, 0x20)
            j := i
            for {} lt(j, len) { j := add(j, 1) } {
                let c := byte(0, mload(add(base, j)))
                if iszero(or(or(eq(c, 0x20), eq(c, 0x0a)), or(eq(c, 0x0d), eq(c, 0x09)))) { break }
            }
        }
    }

    /// @dev `b[i]` opens a string; returns the index after its closing quote. Words of 32 bytes without a quote or a
    /// backslash and with printable ASCII bytes are skipped whole; the rest are scanned byte by byte.
    function _skipString(bytes memory b, uint256 i, bool isKey) private pure returns (uint256 j) {
        uint256 len = b.length;
        uint256 bad;
        assembly ("memory-safe") {
            let base := add(b, 0x20)
            let ones := 0x0101010101010101010101010101010101010101010101010101010101010101
            let high := shl(7, ones)
            let q := mul(ones, 0x22)
            let s := mul(ones, 0x5c)
            j := add(i, 1)
            for {} 1 {} {
                if iszero(gt(add(j, 32), len)) {
                    let w := mload(add(base, j))
                    let x1 := xor(w, q)
                    let x2 := xor(w, s)
                    let z := and(or(and(sub(x1, ones), not(x1)), and(sub(x2, ones), not(x2))), high)
                    if iszero(or(z, or(and(not(or(w, or(shl(1, w), shl(2, w)))), high), and(w, high)))) {
                        j := add(j, 32)
                        continue
                    }
                }
                if iszero(lt(j, len)) {
                    bad := 1
                    break
                }
                let c := byte(0, mload(add(base, j)))
                if eq(c, 0x22) {
                    j := add(j, 1)
                    break
                }
                if or(lt(c, 0x20), gt(c, 0x7f)) {
                    bad := 2
                    break
                }
                if eq(c, 0x5c) {
                    bad := 3
                    break
                }
                j := add(j, 1)
            }
        }
        if (bad == 1) revert ReplayFormat("string.unterminated", i);
        if (bad == 2) revert ReplayFormat("string.character", i);
        if (bad == 3) {
            if (isKey) revert ReplayFormat("key.escape", i);
            revert ReplayFormat("string.escape", i);
        }
    }

    /// @dev `b[i]` opens a container; returns the index after the bracket that closes it. Used for containers deeper
    /// than the parse depth: the full parse of their span checks them later.
    function _skipContainer(bytes memory b, uint256 i, uint256 ancestors) private pure returns (uint256 j) {
        uint256 bad;
        assembly ("memory-safe") {
            function skipBody(base, len, p) -> next, truncated {
                let ones := 0x0101010101010101010101010101010101010101010101010101010101010101
                let high := shl(7, ones)
                let quote := mul(ones, 0x22)
                let slash := mul(ones, 0x5c)
                for {} lt(p, len) {} {
                    if iszero(gt(add(p, 32), len)) {
                        let w := mload(add(base, p))
                        let x1 := xor(w, quote)
                        let x2 := xor(w, slash)
                        if iszero(and(or(and(sub(x1, ones), not(x1)), and(sub(x2, ones), not(x2))), high)) {
                            p := add(p, 32)
                            continue
                        }
                    }
                    let d := byte(0, mload(add(base, p)))
                    if eq(d, 0x22) {
                        next := add(p, 1)
                        leave
                    }
                    p := add(p, add(1, eq(d, 0x5c)))
                }
                next := p
                truncated := 1
            }
            let len := mload(b)
            let base := add(b, 0x20)
            let depth := 0
            let brackets := 0
            j := i
            for {} 1 {} {
                if iszero(lt(j, len)) {
                    bad := 1
                    break
                }
                let c := byte(0, mload(add(base, j)))
                j := add(j, 1)
                if eq(c, 0x22) {
                    j, bad := skipBody(base, len, j)
                    if bad { break }
                    continue
                }
                if or(eq(c, 0x7b), eq(c, 0x5b)) {
                    if iszero(lt(add(ancestors, depth), MAX_DEPTH)) {
                        bad := 3
                        break
                    }
                    brackets := or(shl(1, brackets), eq(c, 0x5b))
                    depth := add(depth, 1)
                    continue
                }
                if or(eq(c, 0x7d), eq(c, 0x5d)) {
                    if or(iszero(depth), iszero(eq(and(brackets, 1), eq(c, 0x5d)))) {
                        bad := 2
                        break
                    }
                    brackets := shr(1, brackets)
                    depth := sub(depth, 1)
                    if iszero(depth) { break }
                }
            }
        }
        if (bad == 1) revert ReplayFormat("doc.truncated", j);
        if (bad == 2) revert ReplayFormat("doc.syntax", j);
        if (bad == 3) revert ReplayFormat("doc.depth", j);
    }

    function _hash(bytes memory b, uint256 s, uint256 e) private pure returns (bytes32 h) {
        assembly ("memory-safe") {
            h := keccak256(add(add(b, 0x20), s), sub(e, s))
        }
    }

    function _copy(bytes memory b, uint256 s, uint256 e) private pure returns (bytes memory out) {
        uint256 len = e - s;
        out = new bytes(len);
        assembly ("memory-safe") {
            mcopy(add(out, 0x20), add(add(b, 0x20), s), len)
        }
    }

    // ========================================================================================= navigation

    function requireKind(JDoc memory d, uint256 node, uint256 kind) internal pure {
        if (d.kind[node] == kind) return;
        if (kind == K_OBJECT) revert ReplayFormat("type.notObject", d.start[node]);
        if (kind == K_ARRAY) revert ReplayFormat("type.notArray", d.start[node]);
        if (kind == K_STRING) revert ReplayFormat("type.notString", d.start[node]);
        revert ReplayFormat("type", d.start[node]);
    }

    /// @notice The member `k` of object `obj`, or NONE.
    function find(JDoc memory d, uint256 obj, string memory k) internal pure returns (uint256) {
        requireKind(d, obj, K_OBJECT);
        bytes32 h = keccak256(bytes(k));
        for (uint256 c = d.first[obj]; c != NONE; c = d.next[c]) {
            if (d.key[c] == h) return c;
        }
        return NONE;
    }

    /// @notice The member `k` of object `obj`; a missing member reverts `key.missing:<k>`.
    function get(JDoc memory d, uint256 obj, string memory k) internal pure returns (uint256 c) {
        c = find(d, obj, k);
        if (c == NONE) revert ReplayFormat(string.concat("key.missing:", k), d.start[obj]);
    }

    /// @notice The key set of object `obj` is exactly the comma-separated `csv` (empty: `{}`).
    function requireKeys(JDoc memory d, uint256 obj, string memory csv) internal pure {
        requireKind(d, obj, K_OBJECT);
        string[] memory want = _csv(csv);
        for (uint256 i; i < want.length; ++i) {
            get(d, obj, want[i]);
        }
        if (d.count[obj] == want.length) return;
        for (uint256 c = d.first[obj]; c != NONE; c = d.next[c]) {
            bool known;
            for (uint256 i; i < want.length; ++i) {
                if (keccak256(bytes(want[i])) == d.key[c]) known = true;
            }
            if (!known) revert ReplayFormat(string.concat("key.extra:", keyText(d, c)), d.start[c]);
        }
    }

    /// @notice The children of a container, in document order.
    function children(JDoc memory d, uint256 node) internal pure returns (uint256[] memory out) {
        out = new uint256[](d.count[node]);
        uint256 k;
        for (uint256 c = d.first[node]; c != NONE; c = d.next[c]) {
            out[k++] = c;
        }
    }

    /// @notice The elements of array `node`.
    function items(JDoc memory d, uint256 node) internal pure returns (uint256[] memory) {
        requireKind(d, node, K_ARRAY);
        return children(d, node);
    }

    /// @notice The members of object `node`.
    function members(JDoc memory d, uint256 node) internal pure returns (uint256[] memory) {
        requireKind(d, node, K_OBJECT);
        return children(d, node);
    }

    /// @notice The raw text of the value of `node`, as a document of its own.
    function text(JDoc memory d, uint256 node) internal pure returns (string memory) {
        return string(_copy(d.b, d.start[node], d.end[node]));
    }

    /// @notice The raw key of `node` in its parent object.
    function keyText(JDoc memory d, uint256 node) internal pure returns (string memory) {
        return string(_copy(d.b, d.kstart[node], d.kend[node]));
    }

    // ============================================================================================ scalars

    /// @notice A JSON string without escapes.
    function str(JDoc memory d, uint256 node) internal pure returns (string memory) {
        requireKind(d, node, K_STRING);
        uint256 s = d.start[node] + 1;
        uint256 e = d.end[node] - 1;
        return string(_copy(d.b, s, e));
    }

    /// @notice True if `node` is the JSON string `s`.
    function isStr(JDoc memory d, uint256 node, string memory s) internal pure returns (bool) {
        if (d.kind[node] != K_STRING) return false;
        return _hash(d.b, d.start[node] + 1, d.end[node] - 1) == keccak256(bytes(s));
    }

    /// @notice A vector id: a non-empty string over `[a-z0-9./_-]`.
    function idAt(JDoc memory d, uint256 node) internal pure returns (string memory s) {
        s = str(d, node);
        bytes memory x = bytes(s);
        if (x.length == 0) revert ReplayFormat("id.charset", d.start[node]);
        for (uint256 i; i < x.length; ++i) {
            bytes1 c = x[i];
            bool ok = (c >= "a" && c <= "z") || (c >= "0" && c <= "9") || c == "." || c == "/" || c == "_" || c == "-";
            if (!ok) revert ReplayFormat("id.charset", d.start[node]);
        }
    }

    /// @notice A string equal to one of the comma-separated `csv`; returns its position.
    function enumAt(JDoc memory d, uint256 node, string memory csv) internal pure returns (uint256) {
        requireKind(d, node, K_STRING);
        string[] memory set = _csv(csv);
        for (uint256 i; i < set.length; ++i) {
            if (isStr(d, node, set[i])) return i;
        }
        revert ReplayFormat("enum.value", d.start[node]);
    }

    function boolAt(JDoc memory d, uint256 node) internal pure returns (bool) {
        if (d.kind[node] == K_TRUE) return true;
        if (d.kind[node] == K_FALSE) return false;
        revert ReplayFormat("type.notBool", d.start[node]);
    }

    function isNull(JDoc memory d, uint256 node) internal pure returns (bool) {
        return d.kind[node] == K_NULL;
    }

    /// @notice A `uintN`: `0x` + minimal lowercase hex, value below 2^bits.
    function uintAt(JDoc memory d, uint256 node, uint256 bits) internal pure returns (uint256) {
        requireKind(d, node, K_STRING);
        return _hexUint(d.b, d.start[node] + 1, d.end[node] - 1, bits, d.start[node]);
    }

    /// @notice A byte string: `0x` + an even number of lowercase hex digits.
    function bytesAt(JDoc memory d, uint256 node) internal pure returns (bytes memory) {
        requireKind(d, node, K_STRING);
        return _hexBytes(d.b, d.start[node] + 1, d.end[node] - 1, d.start[node]);
    }

    function bytesKAt(JDoc memory d, uint256 node, uint256 k) internal pure returns (bytes memory out) {
        out = bytesAt(d, node);
        if (out.length != k) revert ReplayFormat("bytes.length", d.start[node]);
    }

    function b32At(JDoc memory d, uint256 node) internal pure returns (bytes32) {
        return bytes32(bytesKAt(d, node, 32));
    }

    function addrAt(JDoc memory d, uint256 node) internal pure returns (address) {
        return address(bytes20(bytesKAt(d, node, 20)));
    }

    /// @notice The key of `node` read as an address (`0x` + 40 lowercase hex digits).
    function keyAddr(JDoc memory d, uint256 node) internal pure returns (address) {
        bytes memory x = _hexBytes(d.b, d.kstart[node], d.kend[node], d.kstart[node]);
        if (x.length != 20) revert ReplayFormat("key.address", d.kstart[node]);
        return address(bytes20(x));
    }

    /// @notice The key of `node` read as a `uintN`.
    function keyUint(JDoc memory d, uint256 node, uint256 bits) internal pure returns (uint256) {
        return _hexUint(d.b, d.kstart[node], d.kend[node], bits, d.kstart[node]);
    }

    // Shortcuts on a member of an object.

    function getUint(JDoc memory d, uint256 obj, string memory k, uint256 bits) internal pure returns (uint256) {
        return uintAt(d, get(d, obj, k), bits);
    }

    function getBytes(JDoc memory d, uint256 obj, string memory k) internal pure returns (bytes memory) {
        return bytesAt(d, get(d, obj, k));
    }

    function getAddr(JDoc memory d, uint256 obj, string memory k) internal pure returns (address) {
        return addrAt(d, get(d, obj, k));
    }

    function getB32(JDoc memory d, uint256 obj, string memory k) internal pure returns (bytes32) {
        return b32At(d, get(d, obj, k));
    }

    function getStr(JDoc memory d, uint256 obj, string memory k) internal pure returns (string memory) {
        return str(d, get(d, obj, k));
    }

    // ======================================================================================== equality

    /// @notice True if the two values are the same JSON value: same kind, same scalar text, same members (any order) and
    /// same elements (in order).
    function equal(JDoc memory a, uint256 na, JDoc memory b, uint256 nb) internal pure returns (bool) {
        uint256 kind = a.kind[na];
        if (kind != b.kind[nb]) return false;
        if (kind == K_OBJECT) {
            if (a.count[na] != b.count[nb]) return false;
            for (uint256 c = a.first[na]; c != NONE; c = a.next[c]) {
                uint256 m = _findHash(b, nb, a.key[c]);
                if (m == NONE || !equal(a, c, b, m)) return false;
            }
            return true;
        }
        if (kind == K_ARRAY) {
            if (a.count[na] != b.count[nb]) return false;
            uint256 y = b.first[nb];
            for (uint256 x = a.first[na]; x != NONE; x = a.next[x]) {
                if (!equal(a, x, b, y)) return false;
                y = b.next[y];
            }
            return true;
        }
        return _hash(a.b, a.start[na], a.end[na]) == _hash(b.b, b.start[nb], b.end[nb]);
    }

    function _findHash(JDoc memory d, uint256 obj, bytes32 h) private pure returns (uint256) {
        for (uint256 c = d.first[obj]; c != NONE; c = d.next[c]) {
            if (d.key[c] == h) return c;
        }
        return NONE;
    }

    // ============================================================================================ hex

    function _hexUint(bytes memory b, uint256 s, uint256 e, uint256 bits, uint256 at) private pure returns (uint256 v) {
        if (e < s + 3 || b[s] != "0" || b[s + 1] != "x") revert ReplayFormat("uint.text", at);
        uint256 digits = e - s - 2;
        if (digits > 64) revert ReplayFormat("uint.range", at);
        if (digits > 1 && b[s + 2] == "0") revert ReplayFormat("uint.leadingZero", at);
        for (uint256 k = s + 2; k < e; ++k) {
            v = (v << 4) | _nibble(uint8(b[k]), at);
        }
        if (bits < 256 && v >> bits != 0) revert ReplayFormat("uint.range", at);
    }

    function _nibble(uint8 c, uint256 at) private pure returns (uint256) {
        if (c >= 0x30 && c <= 0x39) return c - 0x30;
        if (c >= 0x61 && c <= 0x66) return c - 0x57;
        revert ReplayFormat("hex.char", at);
    }

    function _hexBytes(bytes memory b, uint256 s, uint256 e, uint256 at) private pure returns (bytes memory out) {
        if (e < s + 2 || b[s] != "0" || b[s + 1] != "x") revert ReplayFormat("bytes.text", at);
        uint256 digits = e - s - 2;
        if (digits % 2 != 0) revert ReplayFormat("bytes.odd", at);
        uint256 n = digits / 2;
        out = new bytes(n);
        uint256 bad;
        assembly ("memory-safe") {
            let src := add(add(b, 0x20), add(s, 2))
            let dst := add(out, 0x20)
            for { let k := 0 } lt(k, n) { k := add(k, 1) } {
                let w := mload(add(src, mul(k, 2)))
                let c1 := byte(0, w)
                let c2 := byte(1, w)
                let d1 := and(gt(c1, 0x2f), lt(c1, 0x3a))
                let l1 := and(gt(c1, 0x60), lt(c1, 0x67))
                let d2 := and(gt(c2, 0x2f), lt(c2, 0x3a))
                let l2 := and(gt(c2, 0x60), lt(c2, 0x67))
                if iszero(and(or(d1, l1), or(d2, l2))) {
                    bad := 1
                    break
                }
                let v1 := sub(c1, add(mul(d1, 0x30), mul(l1, 0x57)))
                let v2 := sub(c2, add(mul(d2, 0x30), mul(l2, 0x57)))
                mstore8(add(dst, k), or(shl(4, v1), v2))
            }
        }
        if (bad != 0) revert ReplayFormat("hex.char", at);
    }

    /// @dev The comma-separated names of `csv` (empty string: no names).
    function _csv(string memory csv) private pure returns (string[] memory out) {
        bytes memory b = bytes(csv);
        if (b.length == 0) return new string[](0);
        uint256 n = 1;
        for (uint256 i; i < b.length; ++i) {
            if (b[i] == ",") n++;
        }
        out = new string[](n);
        uint256 start;
        uint256 j;
        for (uint256 i; i <= b.length; ++i) {
            if (i == b.length || b[i] == ",") {
                out[j++] = string(_copy(b, start, i));
                start = i + 1;
            }
        }
    }
}
