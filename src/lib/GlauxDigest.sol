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
    UPGRADE_TYPEHASH,
    PQSPEND_TYPEHASH,
    PQMODULE_TYPEHASH,
    PQRESERVEKEY_TYPEHASH,
    CONFIG_VOTE_TYPEHASH,
    RESERVE_CONFIG_VOTE_TYPEHASH,
    SPEND_VOTE_TYPEHASH,
    USEROP_VOTE_TYPEHASH,
    MESSAGE_VOTE_TYPEHASH,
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

    function migraDigest(bytes32 pqRoot, address module, bytes32 moduleCodeHash, bytes32 initPolicyHash)
        internal
        view
        returns (bytes32)
    {
        return wrap(keccak256(abi.encode(MIGRA_TYPEHASH, pqRoot, module, moduleCodeHash, initPolicyHash)));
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

    function upgradeDigestFor(address account, address target, bytes32 codeHash, uint32 n, uint40 expiry, bytes32 root)
        internal
        pure
        returns (bytes32)
    {
        return wrapFor(account, keccak256(abi.encode(UPGRADE_TYPEHASH, target, codeHash, n, expiry, root, bytes32(0))));
    }

    function pqModuleDigest(
        bytes32 pqRoot,
        uint32 moduleEpoch,
        address module,
        bytes32 moduleCodeHash,
        bytes32 initPolicyHash
    ) internal view returns (bytes32) {
        return pqModuleDigestFor(address(this), pqRoot, moduleEpoch, module, moduleCodeHash, initPolicyHash);
    }

    function pqModuleDigestFor(
        address account,
        bytes32 pqRoot,
        uint32 moduleEpoch,
        address module,
        bytes32 moduleCodeHash,
        bytes32 initPolicyHash
    ) internal pure returns (bytes32) {
        return wrapFor(
            account,
            keccak256(abi.encode(PQMODULE_TYPEHASH, pqRoot, moduleEpoch, module, moduleCodeHash, initPolicyHash))
        );
    }

    function domainSeparator() internal view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, DOMAIN_NAME_HASH, DOMAIN_VERSION_HASH, address(this)));
    }

    function domainSeparatorFor(address account) internal pure returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, DOMAIN_NAME_HASH, DOMAIN_VERSION_HASH, account));
    }

    /// @dev What a kind 4 key signs: the EIP-712 digest of a typed struct in the domain of this account.
    function eip712TypedDigest(bytes32 structHash) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1901", domainSeparator(), structHash));
    }

    function eip712TypedDigestFor(address account, bytes32 structHash) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1901", domainSeparatorFor(account), structHash));
    }

    // Typed structs of kind 4. Each hashStruct follows EIP-712 `encodeData`; none is wrapped.

    /// @dev A birth seat signs the struct of its birth digest.
    function birthStructHash(bytes32 c, uint8 index, bytes32 subject) internal pure returns (bytes32) {
        return keccak256(abi.encode(BIRTH_TYPEHASH, c, index, subject));
    }

    /// @dev The candidate key of REPLACE and ADD signs the struct of the CONFIG digest.
    function configStructHash(uint16 updateNonce, uint8 op, uint8 index, bytes32 subject, bytes32 newSalt)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(CONFIG_TYPEHASH, updateNonce, op, index, subject, newSalt));
    }

    /// @dev The vote of one seat on REPLACE, ADD or REMOVE.
    function configVoteStructHash(
        uint16 updateNonce,
        uint8 op,
        uint8 index,
        bytes32 subject,
        bytes32 newSalt,
        uint8 voterIndex,
        bytes32 voterSlotHash
    ) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(CONFIG_VOTE_TYPEHASH, updateNonce, op, index, subject, newSalt, voterIndex, voterSlotHash)
        );
    }

    /// @dev The vote of one seat on INIT_RESERVE. A fixed-size array is encoded as the hash of its packed members.
    function reserveConfigVoteStructHash(
        uint16 updateNonce,
        bytes32 oldPqRoot,
        uint32 newPqEpoch,
        bytes32[4] memory newKeyIds,
        bytes32 newSalt,
        uint8 voterIndex,
        bytes32 voterSlotHash
    ) internal pure returns (bytes32) {
        bytes32 idsHash = keccak256(abi.encodePacked(newKeyIds[0], newKeyIds[1], newKeyIds[2], newKeyIds[3]));
        return keccak256(
            abi.encode(
                RESERVE_CONFIG_VOTE_TYPEHASH,
                updateNonce,
                oldPqRoot,
                newPqEpoch,
                idsHash,
                newSalt,
                voterIndex,
                voterSlotHash
            )
        );
    }

    /// @dev The vote of one seat on a spend, alone or after update blocks.
    function spendVoteStructHash(
        uint256 chainId,
        uint64 nonce,
        uint40 validUntil,
        bytes32 callsHash,
        uint8 voterIndex,
        bytes32 voterSlotHash
    ) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(SPEND_VOTE_TYPEHASH, chainId, nonce, validUntil, callsHash, voterIndex, voterSlotHash)
        );
    }

    /// @dev The vote of one seat on an ERC-4337 operation.
    function userOpVoteStructHash(bytes32 userOpHash, uint40 validUntil, uint8 voterIndex, bytes32 voterSlotHash)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(USEROP_VOTE_TYPEHASH, userOpHash, validUntil, voterIndex, voterSlotHash));
    }

    /// @dev The vote of one seat on an ERC-1271 message.
    function messageVoteStructHash(
        uint256 chainId,
        bytes32 hash,
        uint40 validUntil,
        uint8 voterIndex,
        bytes32 voterSlotHash
    ) internal pure returns (bytes32) {
        return keccak256(abi.encode(MESSAGE_VOTE_TYPEHASH, chainId, hash, validUntil, voterIndex, voterSlotHash));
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
