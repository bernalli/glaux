// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @notice The grammar-only vectors of the update point (spec §11.1, selector surface) and small byte helpers.
/// @dev In the spec, x^k is the byte x repeated k times. Offsets count from 0 on the whole frame. The signatures
/// of both vectors are zero bytes: the vectors fix the grammar, not an authorisation.
library UpgradedVectors {
    /// @dev Offsets of the fields of a frame with tag 0x00.
    uint256 internal constant AT_TAG = 4;
    uint256 internal constant AT_EPOCH = 5;
    uint256 internal constant AT_DESTINATION = 9;
    uint256 internal constant AT_CODE_HASH = 29;
    uint256 internal constant AT_OPENING = 61;
    uint256 internal constant AT_VOTES = 193;
    /// @dev The index byte of the second leg of a PqPair that starts at AT_VOTES.
    uint256 internal constant AT_SECOND_LEG = 8082;
    uint256 internal constant CURVE_FRAME_BYTES = 428;
    uint256 internal constant PQ_FRAME_BYTES = 15_971;

    function rep(bytes1 b, uint256 n) internal pure returns (bytes memory out) {
        out = new bytes(n);
        if (b == 0) return out;
        for (uint256 i = 0; i < n; i++) {
            out[i] = b;
        }
    }

    /// @notice Common prefix: selector, tag 0x00, signed epoch 0x01020304, destination 0x22^20, code hash 0x33^32.
    function head() internal pure returns (bytes memory) {
        return abi.encodePacked(hex"0a802238", hex"00", hex"01020304", rep(0x22, 20), rep(0x33, 32));
    }

    /// @notice The curve branch, 428 bytes: the null PqOpening, hdr 0x04 (slots 0 and 1 of three), two keys of
    /// kind 3, one opaque slot hash, X, and two signatures of 64 zero bytes.
    function curveFrame() internal pure returns (bytes memory) {
        return abi.encodePacked(
            head(),
            rep(0x00, 132),
            hex"04",
            hex"03",
            rep(0x11, 20),
            hex"03",
            rep(0x22, 20),
            rep(0x33, 32),
            rep(0x44, 32),
            rep(0x00, 128)
        );
    }

    /// @notice The PQ branch, 15,971 bytes: a PqOpening with epoch 1 and fingerprints 0x11^32 and 0x22^32, then two
    /// legs with indices 0 and 1, keys 0x33^32 and 0x44^32 and zero signatures.
    function pqFrame() internal pure returns (bytes memory) {
        return abi.encodePacked(
            head(),
            hex"00000001",
            rep(0x11, 32),
            rep(0x22, 32),
            rep(0x00, 64),
            hex"00",
            rep(0x33, 32),
            rep(0x00, 7856),
            hex"01",
            rep(0x44, 32),
            rep(0x00, 7856)
        );
    }

    /// @notice A copy of `b` with byte `i` replaced by `v`.
    function withByte(bytes memory b, uint256 i, uint8 v) internal pure returns (bytes memory out) {
        out = bytes.concat(b);
        out[i] = bytes1(v);
    }

    /// @notice The first `len` bytes of `b`.
    function prefix(bytes memory b, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = b[i];
        }
    }

    /// @notice A copy of `b` with the four bytes of the signed epoch replaced by `n`.
    function withEpoch(bytes memory b, uint32 n) internal pure returns (bytes memory out) {
        out = bytes.concat(b);
        for (uint256 i = 0; i < 4; i++) {
            out[AT_EPOCH + i] = bytes1(uint8(n >> (8 * (3 - i))));
        }
    }
}
