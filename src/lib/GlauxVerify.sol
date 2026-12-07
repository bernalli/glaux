// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {GlauxDigest} from "./GlauxDigest.sol";
import {
    KIND_P256_RAW,
    KIND_P256_WEBAUTHN,
    KIND_SECP256K1_RAW,
    KIND_SECP256K1_EIP712,
    AD_LEN_MIN,
    AD_LEN_MAX,
    CF_LEN_MAX
} from "./GlauxConstants.sol";

/// @notice Curve signature verifiers. Every function is total: a reject is `false`, never a revert.
/// @dev A backend or precompile answer counts only when the call succeeds and returns exactly 32 bytes. A shorter
/// answer leaves scratch word 0x00 as the caller left it, so each `returndatasize() == 32` term is what keeps stale
/// memory from deciding a verdict: the P-256 precompile answers an invalid signature with no data, and so does
/// `ecrecover`. Do not relax these terms.
library GlauxVerify {
    bytes32 private constant PV_H = 0x547c05d9093cf1004d4426a5d03202cf500c22777a87f05c18ac247e38fc572e;
    bytes32 private constant PV_R = 0x56464d0bb7014173461871178e264acd5e981572bc495d8978bb5b16ca4895bb;
    bytes32 private constant PV_S = 0x1018fa59ce5f3bdd39e7df090dd93309be390b068a7cd3123a492cccd3524e5d;
    bytes32 private constant PV_X = 0xc9b91be23306ebbd29f0f1718a1db88a151200eb10c6aad04aa24f8006704de6;
    bytes32 private constant PV_Y = 0x0accddfa8e09bddc03677b1f83a1d4aced4155d44ca7c1fd5226b8d312b7de6f;
    uint256 private constant N_P256 = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;
    uint256 private constant K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;

    /// @dev High `s` is accepted on purpose: no signature byte is an identifier, replay is closed by nonces. Scalars
    /// and coordinates are not checked here: both backends enforce them.
    /// A digest congruent to zero modulo n is rejected first: anyone can forge a signature over it from the key alone.
    /// A signature that 0x100 accepts costs one call. Otherwise 0x100 is asked the known vector and, only if it
    /// accepts it, the same vector over another digest: 0x100 is present, and its rejection final, when it accepts
    /// the first and refuses the second. In every other case the software verifier decides.
    function p256(bytes32 h, bytes32 r, bytes32 s, bytes32 x, bytes32 y, address soft) internal view returns (bool ok) {
        if (h == 0 || uint256(h) == N_P256) return false;
        assembly ("memory-safe") {
            let p := mload(0x40)
            mstore(p, h)
            mstore(add(p, 32), r)
            mstore(add(p, 64), s)
            mstore(add(p, 96), x)
            mstore(add(p, 128), y)
            let success := staticcall(gas(), 0x100, p, 160, 0, 32)
            ok := and(success, and(eq(returndatasize(), 32), eq(mload(0), 1)))
            if iszero(ok) {
                // A failed signature cannot distinguish an absent backend from a rejecting one.
                mstore(p, PV_H)
                mstore(add(p, 32), PV_R)
                mstore(add(p, 64), PV_S)
                mstore(add(p, 96), PV_X)
                mstore(add(p, 128), PV_Y)
                success := staticcall(gas(), 0x100, p, 160, 0, 32)
                let present := and(success, and(eq(returndatasize(), 32), eq(mload(0), 1)))
                if present {
                    // A backend that accepts the known vector must also refuse it over another digest: one that
                    // answers 1 to both decides nothing. The other four words are still in place.
                    mstore(p, xor(PV_H, 1))
                    success := staticcall(gas(), 0x100, p, 160, 0, 32)
                    if and(success, and(eq(returndatasize(), 32), eq(mload(0), 1))) { present := 0 }
                }
                if iszero(present) {
                    mstore(p, h)
                    mstore(add(p, 32), r)
                    mstore(add(p, 64), s)
                    mstore(add(p, 96), x)
                    mstore(add(p, 128), y)
                    success := staticcall(gas(), soft, p, 160, 0, 32)
                    ok := and(success, and(eq(returndatasize(), 32), eq(mload(0), 1)))
                }
            }
        }
    }

    function webauthn(
        bytes32 d,
        bytes calldata authenticatorData,
        bytes calldata fields,
        bytes32 r,
        bytes32 s,
        bytes32 x,
        bytes32 y,
        address soft
    ) internal view returns (bool) {
        if (
            authenticatorData.length < AD_LEN_MIN || authenticatorData.length > AD_LEN_MAX || fields.length > CF_LEN_MAX
        ) return false;
        bool ok;
        assembly ("memory-safe") {
            // Copy one byte so even the shortest accepted slice is never overread.
            calldatacopy(0, add(authenticatorData.offset, 32), 1)
            ok := eq(and(byte(0, mload(0)), 5), 5)
        }
        if (!ok) return false;

        bytes32 m;
        assembly ("memory-safe") {
            let j := mload(0x40)
            mstore(j, 0x7b2274797065223a22776562617574686e2e676574222c226368616c6c656e67)
            mstore(add(j, 32), 0x65223a2200000000000000000000000000000000000000000000000000000000)
            // Lookup entries occupy the low byte of each load; restore the overlapped free pointer afterward.
            mstore(0x1f, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef")
            mstore(0x3f, "ghijklmnopqrstuvwxyz0123456789-_")
            for { let i := 0 } lt(i, 42) { i := add(i, 1) } {
                mstore8(add(add(j, 36), i), mload(and(shr(sub(250, mul(6, i)), d), 63)))
            }
            mstore8(add(j, 78), mload(shl(2, and(d, 15))))
            mstore(0x40, j)
            mstore8(add(j, 79), 0x22)
            mstore8(add(j, 80), 0x2c)
            calldatacopy(add(j, 81), fields.offset, fields.length)
            mstore8(add(j, add(81, fields.length)), 0x7d)
            ok := staticcall(gas(), 2, j, add(82, fields.length), 0, 32)
            ok := and(ok, eq(returndatasize(), 32))
            if ok {
                // The JSON is dead after hashing, so its temporary buffer can hold the signed message.
                calldatacopy(j, authenticatorData.offset, authenticatorData.length)
                mstore(add(j, authenticatorData.length), mload(0))
                ok := staticcall(gas(), 2, j, add(authenticatorData.length, 32), 0, 32)
                ok := and(ok, eq(returndatasize(), 32))
                m := mload(0)
            }
        }
        return ok && p256(m, r, s, x, y, soft);
    }

    /// @dev The range checks on `r` and `s` and the non-zero check on the recovered address repeat what `ecrecover`
    /// enforces and stay as defence in depth. The low-`s` rule is the one check the precompile does not make.
    /// A digest congruent to zero modulo N is rejected first: anyone can forge a signature over it from the key alone.
    function secp256k1(bytes32 h, bytes32 r, bytes32 vs, address signer) internal view returns (bool ok) {
        if (h == 0 || uint256(h) == K1_N) return false;
        if (r == 0 || uint256(r) >= K1_N) return false;
        uint256 s = uint256(vs) & ((1 << 255) - 1);
        if (s == 0 || s > K1_N / 2) return false;
        assembly ("memory-safe") {
            let p := mload(0x40)
            mstore(p, h)
            mstore(add(p, 32), add(27, shr(255, vs)))
            mstore(add(p, 64), r)
            mstore(add(p, 96), s)
            let success := staticcall(gas(), 1, p, 128, 0, 32)
            let q := mload(0)
            ok := and(
                and(success, eq(returndatasize(), 32)),
                and(iszero(iszero(q)), eq(q, and(signer, 0xffffffffffffffffffffffffffffffffffffffff)))
            )
        }
    }

    /// @dev Kinds 1 to 3 sign `d` itself, a wrapped digest. Kind 4 signs a readable typed struct: the caller passes
    /// its EIP-712 struct hash as `d`, never a wrapped digest, and the envelope of this account is applied here.
    function verify(
        uint8 kind,
        bytes calldata key,
        bytes calldata authenticatorData,
        bytes calldata fields,
        bytes32 r,
        bytes32 s,
        bytes32 d,
        address soft
    ) internal view returns (bool) {
        if (kind == KIND_P256_RAW || kind == KIND_P256_WEBAUTHN) {
            if (key.length != 64) return false;
            bytes32 x;
            bytes32 y;
            assembly ("memory-safe") {
                x := calldataload(key.offset)
                y := calldataload(add(key.offset, 32))
            }
            if (kind == KIND_P256_WEBAUTHN) return webauthn(d, authenticatorData, fields, r, s, x, y, soft);
            if (authenticatorData.length != 0 || fields.length != 0) return false;
            return p256(d, r, s, x, y, soft);
        }
        if (kind == KIND_SECP256K1_RAW || kind == KIND_SECP256K1_EIP712) {
            if (key.length != 20) return false;
            address signer;
            assembly ("memory-safe") {
                // The following calldata belongs to the caller, not to this key slice.
                calldatacopy(0, key.offset, 20)
                signer := shr(96, mload(0))
            }
            if (signer == address(0) || authenticatorData.length != 0 || fields.length != 0) return false;
            if (kind == KIND_SECP256K1_EIP712) d = GlauxDigest.eip712TypedDigest(d);
            return secp256k1(d, r, s, signer);
        }
        return false;
    }

    /// @dev Same predicate as `verify`, with the EIP-712 domain of `account` instead of this contract (spec §5.1).
    /// For kind 4, `d` is the struct hash here too.
    function verifyFor(
        address account,
        uint8 kind,
        bytes calldata key,
        bytes calldata authenticatorData,
        bytes calldata fields,
        bytes32 r,
        bytes32 s,
        bytes32 d,
        address soft
    ) internal view returns (bool) {
        if (kind == KIND_P256_RAW || kind == KIND_P256_WEBAUTHN) {
            if (key.length != 64) return false;
            bytes32 x;
            bytes32 y;
            assembly ("memory-safe") {
                x := calldataload(key.offset)
                y := calldataload(add(key.offset, 32))
            }
            if (kind == KIND_P256_WEBAUTHN) return webauthn(d, authenticatorData, fields, r, s, x, y, soft);
            if (authenticatorData.length != 0 || fields.length != 0) return false;
            return p256(d, r, s, x, y, soft);
        }
        if (kind == KIND_SECP256K1_RAW || kind == KIND_SECP256K1_EIP712) {
            if (key.length != 20) return false;
            address signer;
            assembly ("memory-safe") {
                // The following calldata belongs to the caller, not to this key slice.
                calldatacopy(0, key.offset, 20)
                signer := shr(96, mload(0))
            }
            if (signer == address(0) || authenticatorData.length != 0 || fields.length != 0) return false;
            if (kind == KIND_SECP256K1_EIP712) d = GlauxDigest.eip712TypedDigestFor(account, d);
            return secp256k1(d, r, s, signer);
        }
        return false;
    }
}
