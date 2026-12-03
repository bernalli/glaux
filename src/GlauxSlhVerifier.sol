// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @title Pure SLH-DSA-SHA2-128s signature verifier
/// @notice Verifies signatures with the SLH-DSA-SHA2-128s parameter set of FIPS 205.
/// @dev Stateless: no storage, administration or mutable configuration. Algorithm 24 constructs the
/// Pure domain encoding; Algorithm 20 verifies it using the SHA2 instantiation of Section 11.2.1.
/// Parameters are n = 16, h = 63, d = 7, a = 12, k = 14 and lg(w) = 4.
/// All hash calls use the SHA-256 precompile at address 2 and require a successful 32-byte result.
contract GlauxSlhVerifier {
    error Sha256PrecompileFailed();

    /// @notice Verifies a Pure SLH-DSA signature, as specified in FIPS 205 Algorithm 24.
    /// @dev Encodes M' = 0x00 || uint8(ctx.length) || ctx || m, without an external prehash.
    /// Invalid key, signature or context lengths return false. A failed SHA-256 call yields no verdict.
    /// The explicit failure paths use `Sha256PrecompileFailed()` in H_msg and empty revert data in the tree.
    /// An out-of-gas halt can leave revert data empty. Callers treat every failure as "not verified".
    /// @param pk The 32-byte public key, PK.seed || PK.root.
    /// @param ctx The context string, at most 255 bytes.
    /// @param m The message, of arbitrary byte length.
    /// @param sig The 7,856-byte signature.
    /// @return Whether the signature is valid for the key, context and message.
    function verifyPure(bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig)
        external
        view
        returns (bool)
    {
        if (pk.length != 32 || sig.length != 7856 || ctx.length > 255) return false;
        return verify(pk, abi.encodePacked(bytes1(0), uint8(ctx.length), ctx, m), sig);
    }

    /// @notice Verifies an opaque M' according to FIPS 205 Algorithm 20.
    /// @dev Does not add a domain prefix, interpret M' or expose an external entry point.
    /// @param pk The 32-byte public key, PK.seed || PK.root.
    /// @param mPrime The already encoded message M'.
    /// @param sig The 7,856-byte signature.
    /// @return Whether the signature is valid for the key and M'.
    function _verifyInternal(bytes calldata pk, bytes memory mPrime, bytes calldata sig) internal view returns (bool) {
        if (pk.length != 32 || sig.length != 7856) return false;
        return verify(pk, mPrime, sig);
    }

    function sha(bytes memory b) private view returns (bytes32 r) {
        bool ok;
        assembly ("memory-safe") {
            ok := staticcall(gas(), 2, add(b, 32), mload(b), 0, 32)
            ok := and(ok, eq(returndatasize(), 32))
            r := mload(0)
        }
        if (!ok) revert Sha256PrecompileFailed();
    }

    /// @dev Shared Algorithm 20 core. Both callers validate pk and sig lengths before entering.
    function verify(bytes calldata pk, bytes memory mp, bytes calldata sig) private view returns (bool valid) {
        bytes32 inner = sha(abi.encodePacked(sig[:16], pk, mp));
        uint256 digest = uint256(sha(abi.encodePacked(sig[:16], pk[:16], inner, bytes4(0))));
        assembly ("memory-safe") {
            // Every hash output is represented left-aligned, with its low half cleared.
            function h(p, len) -> r {
                if iszero(staticcall(gas(), 2, p, len, 0, 32)) { revert(0, 0) }
                if iszero(eq(returndatasize(), 32)) { revert(0, 0) }
                r := and(mload(0), not(0xffffffffffffffffffffffffffffffff))
            }
            function nodeAt(s, off) -> v {
                v := and(calldataload(add(s, off)), not(0xffffffffffffffffffffffffffffffff))
            }
            function f(p, a, x) -> r {
                mstore(add(p, 64), shl(80, a))
                mstore(add(p, 86), x)
                r := h(p, 102)
            }
            function path(p, s, off, x, base, idx, height) -> r {
                for { let j := 0 } lt(j, height) { j := add(j, 1) } {
                    let other := nodeAt(s, add(off, mul(j, 16)))
                    let right := and(idx, 1)
                    idx := shr(1, idx)
                    mstore(add(p, 64), shl(80, or(base, or(shl(32, add(j, 1)), idx))))
                    switch right
                    case 0 {
                        mstore(add(p, 86), x)
                        mstore(add(p, 102), other)
                    }
                    default {
                        mstore(add(p, 86), other)
                        mstore(add(p, 102), x)
                    }
                    x := h(p, 118)
                }
                r := x
            }
            function compress(p, nodes, a, len) -> r {
                mstore(add(p, 64), shl(80, a))
                mcopy(add(p, 86), nodes, len)
                r := h(p, add(86, len))
            }
            function fors(p, nodes, s, dig, tree, leaf) -> r {
                let base := or(shl(104, tree), or(shl(96, 3), shl(64, leaf)))
                for { let i := 0 } lt(i, 14) { i := add(i, 1) } {
                    let idx := or(shl(12, i), and(shr(sub(256, mul(12, add(i, 1))), dig), 4095))
                    let off := add(16, mul(208, i))
                    let x := f(p, or(base, idx), nodeAt(s, off))
                    x := path(p, s, add(off, 16), x, base, idx, 12)
                    mstore(add(nodes, mul(i, 16)), x)
                }
                r := compress(p, nodes, or(shl(104, tree), or(shl(96, 4), shl(64, leaf))), 224)
            }
            function wots(p, nodes, s, off, msg, base) -> r {
                let digits := shr(128, msg)
                let checksum := 0
                for { let i := 0 } lt(i, 32) { i := add(i, 1) } {
                    checksum := add(checksum, sub(15, and(shr(sub(124, mul(4, i)), digits), 15)))
                }
                digits := or(shl(12, digits), checksum)
                for { let i := 0 } lt(i, 35) { i := add(i, 1) } {
                    let start := and(shr(sub(136, mul(4, i)), digits), 15)
                    // Precompose all 22 ADRS bytes once per chain. The four-byte
                    // hash address starts at p+82; j is in [0,14], so only its final
                    // byte (p+85) varies and the leading three bytes remain zero.
                    mstore(add(p, 64), shl(80, or(base, shl(32, i))))
                    mstore(add(p, 86), nodeAt(s, add(off, mul(i, 16))))
                    for { let j := start } lt(j, 15) { j := add(j, 1) } {
                        mstore8(add(p, 85), j)
                        // SHA reads 102 bytes, ending with the 16-byte chain node.
                        // Its 32-byte output replaces that node in place. The lower
                        // 16 output bytes lie beyond the next hash input and are
                        // deliberately ignored, preserving FIPS 205 truncation.
                        if iszero(staticcall(gas(), 2, p, 102, add(p, 86), 32)) { revert(0, 0) }
                        if iszero(eq(returndatasize(), 32)) { revert(0, 0) }
                    }
                    mstore(add(nodes, mul(i, 16)), and(mload(add(p, 86)), not(0xffffffffffffffffffffffffffffffff)))
                }
                r := compress(p, nodes, or(base, shl(96, 1)), 560)
            }
            function xmss(p, nodes, s, layer, tree, leaf, msg) -> r {
                let base := or(shl(168, layer), shl(104, tree))
                let off := add(2928, mul(704, layer))
                let x := wots(p, nodes, s, off, msg, or(base, shl(64, leaf)))
                r := path(p, s, add(off, 560), x, or(base, shl(96, 2)), leaf, 9)
            }
            // 4096 bytes cover hash prefix+largest payload and the disjoint node buffer.
            let p := mload(0x40)
            mstore(0x40, add(p, 4096))
            let nodes := add(p, 2048)
            mstore(p, nodeAt(pk.offset, 0))
            mstore(add(p, 16), 0)
            mstore(add(p, 48), 0)
            let tree := and(shr(32, digest), 18014398509481983)
            let leaf := and(shr(16, digest), 511)
            let x := fors(p, nodes, sig.offset, digest, tree, leaf)
            for { let layer := 0 } lt(layer, 7) { layer := add(layer, 1) } {
                x := xmss(p, nodes, sig.offset, layer, tree, leaf, x)
                leaf := and(tree, 511)
                tree := shr(9, tree)
            }
            valid := eq(x, nodeAt(pk.offset, 16))
        }
    }
}
