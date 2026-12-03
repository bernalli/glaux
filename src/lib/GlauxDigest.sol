// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {
    SPEND_TYPEHASH,
    CALL_TYPEHASH,
    USEROP_TYPEHASH,
    MESSAGE_TYPEHASH,
    CONFIG_TYPEHASH,
    PQCERT_TYPEHASH,
    MIGRA_TYPEHASH,
    PQSPEND_TYPEHASH,
    PQMODULE_TYPEHASH,
    AUTHORIZE_TYPEHASH,
    BIRTH_TYPEHASH,
    BIRTHPQ_TYPEHASH,
    DOMAIN_TYPEHASH,
    DOMAIN_NAME_HASH,
    DOMAIN_VERSION_HASH
} from "./GlauxConstants.sol";

/// @notice Signing digests bound to the calling account.
library GlauxDigest {
    function wrap(bytes32 structHash) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1900", address(this), structHash));
    }

    function wrapFor(address account, bytes32 structHash) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1900", account, structHash));
    }

    function callHash(address to, uint256 value, uint32 minCallGas, bytes calldata data)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(CALL_TYPEHASH, to, value, minCallGas, keccak256(data)));
    }

    function spendDigest(uint64 nonce, uint40 validUntil, bytes32 callsHash) internal view returns (bytes32) {
        return wrap(keccak256(abi.encode(SPEND_TYPEHASH, block.chainid, nonce, validUntil, callsHash)));
    }

    function userOpDigest(bytes32 userOpHash, uint40 validUntil) internal view returns (bytes32) {
        return wrap(keccak256(abi.encode(USEROP_TYPEHASH, userOpHash, validUntil)));
    }

    function birthDigest(bytes32 c, uint8 index, bytes32 subject) internal view returns (bytes32) {
        return wrap(keccak256(abi.encode(BIRTH_TYPEHASH, c, index, subject)));
    }

    function birthPqDigest(bytes32 c, uint8 index, bytes32 subject) internal view returns (bytes32) {
        return wrap(keccak256(abi.encode(BIRTHPQ_TYPEHASH, c, index, subject)));
    }

    function messageDigest(bytes32 hash, uint40 validUntil) internal view returns (bytes32) {
        return wrap(keccak256(abi.encode(MESSAGE_TYPEHASH, block.chainid, hash, validUntil)));
    }

    function configDigest(uint16 updateNonce, uint8 op, uint8 index, bytes32 subject, bytes32 newSalt)
        internal
        view
        returns (bytes32)
    {
        return wrap(keccak256(abi.encode(CONFIG_TYPEHASH, updateNonce, op, index, subject, newSalt)));
    }

    function pqCertDigest(bytes32 oldPqRoot, bytes32 newPqRoot) internal view returns (bytes32) {
        return wrap(keccak256(abi.encode(PQCERT_TYPEHASH, oldPqRoot, newPqRoot)));
    }

    function migraDigest(bytes32 pqRoot, address module, bytes32 moduleCodeHash) internal view returns (bytes32) {
        return wrap(keccak256(abi.encode(MIGRA_TYPEHASH, pqRoot, module, moduleCodeHash)));
    }

    /// @dev The caller supplies the root already checked against the stored or staged anchor.
    function pqSpendDigest(bytes32 pqRoot, uint64 nonce, uint40 validUntil, bytes32 callsHash)
        internal
        view
        returns (bytes32)
    {
        return pqSpendDigestFor(address(this), pqRoot, nonce, validUntil, callsHash);
    }

    function pqSpendDigestFor(address account, bytes32 pqRoot, uint64 nonce, uint40 validUntil, bytes32 callsHash)
        internal
        view
        returns (bytes32)
    {
        return
            wrapFor(
                account, keccak256(abi.encode(PQSPEND_TYPEHASH, pqRoot, block.chainid, nonce, validUntil, callsHash))
            );
    }

    function pqModuleDigest(bytes32 pqRoot, uint32 moduleEpoch, address module, bytes32 moduleCodeHash)
        internal
        view
        returns (bytes32)
    {
        return pqModuleDigestFor(address(this), pqRoot, moduleEpoch, module, moduleCodeHash);
    }

    function pqModuleDigestFor(
        address account,
        bytes32 pqRoot,
        uint32 moduleEpoch,
        address module,
        bytes32 moduleCodeHash
    ) internal pure returns (bytes32) {
        return wrapFor(account, keccak256(abi.encode(PQMODULE_TYPEHASH, pqRoot, moduleEpoch, module, moduleCodeHash)));
    }

    function domainSeparator() internal view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, DOMAIN_NAME_HASH, DOMAIN_VERSION_HASH, address(this)));
    }

    function domainSeparatorFor(address account) internal pure returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, DOMAIN_NAME_HASH, DOMAIN_VERSION_HASH, account));
    }

    function eip712Digest(bytes32 d) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1901", domainSeparator(), keccak256(abi.encode(AUTHORIZE_TYPEHASH, d))));
    }

    function eip712DigestFor(address account, bytes32 d) internal pure returns (bytes32) {
        bytes32 domain = domainSeparatorFor(account);
        return keccak256(abi.encodePacked(hex"1901", domain, keccak256(abi.encode(AUTHORIZE_TYPEHASH, d))));
    }

    /// @dev Encodes exactly 256 bits as 43 base64url characters, with no padding.
    function base64url(bytes32 d) internal pure returns (bytes memory out) {
        bytes memory alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        out = new bytes(43);
        for (uint256 i; i < 42; ++i) {
            out[i] = alphabet[(uint256(d) >> (250 - 6 * i)) & 63];
        }
        out[42] = alphabet[(uint256(d) << 2) & 63];
    }

    /// @dev Fields are opaque bytes. Size and authenticator flag checks belong to parsing and verification.
    function clientDataJSON(bytes32 d, bytes calldata fields) internal pure returns (bytes memory) {
        return abi.encodePacked('{"type":"webauthn.get","challenge":"', base64url(d), '",', fields, "}");
    }

    function webauthnMessage(bytes32 d, bytes calldata authenticatorData, bytes calldata fields)
        internal
        pure
        returns (bytes32)
    {
        return sha256(abi.encodePacked(authenticatorData, sha256(clientDataJSON(d, fields))));
    }

    function webauthnMessageRaw(bytes calldata authenticatorData, bytes calldata clientDataJson)
        internal
        pure
        returns (bytes32)
    {
        return sha256(abi.encodePacked(authenticatorData, sha256(clientDataJson)));
    }

    function pqReserveKeyDigest(bytes32 config, bytes32 oldRoot, bytes32 newRoot, uint8 index, bytes32 keyId)
        internal
        view
        returns (bytes32)
    {
        return wrap(keccak256(abi.encode(PQRESERVEKEY_TYPEHASH, config, oldRoot, newRoot, index, keyId)));
    }
}

import {PQRESERVEKEY_TYPEHASH} from "./GlauxConstants.sol";
