// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {PackedUserOperation} from "../interfaces/PackedUserOperation.sol";
import {Execution, IValidator} from "../interfaces/IERC7579Account.sol";
import {
    IGlauxNamespaceAware,
    IGlauxValidatorContext,
    IFalconSessionChargeable
} from "../interfaces/IGlauxNamespaceAware.sol";
import {GlauxState} from "../lib/GlauxState.sol";
import {GlauxExecution} from "./Glaux7579Adapter.sol";

interface IFalconVerifier {
    function verify(bytes32 digest, bytes calldata key, bytes calldata signature) external view returns (bool);
}

/// @notice Account-scoped Falcon-512 sessions with sealed destination, expiry and native spend limits.
contract FalconSessionValidator is IValidator, IGlauxNamespaceAware, IFalconSessionChargeable {
    struct Permission {
        address target;
        bytes4 selector;
    }

    struct SessionConfig {
        bytes32 sessionId;
        bytes publicKey;
        uint48 validUntil;
        uint128 perTx;
        uint128 total;
        address paymaster;
        Permission[] permissions;
    }

    struct Session {
        bytes publicKey;
        uint48 validUntil;
        uint128 perTx;
        uint128 total;
        uint128 spent;
        uint128 reservedGas;
        address paymaster;
    }

    address public immutable VERIFIER;
    bytes32 public immutable VERIFIER_HASH;
    mapping(address account => mapping(bytes32 sessionKey => Session)) private sessions;
    mapping(address account => mapping(bytes32 permissionKey => bool)) private permissions;
    mapping(address account => mapping(bytes32 installation => bool)) private initialized;

    error InvalidSession();
    error BudgetExceeded();

    constructor(address verifier, bytes32 codeHash) {
        if (!GlauxState.admissible(verifier, codeHash)) revert InvalidSession();
        VERIFIER = verifier;
        VERIFIER_HASH = codeHash;
    }

    function supportsGlauxNamespace() external pure returns (bool) {
        return true;
    }

    function isModuleType(uint256 typeId) external pure returns (bool) {
        return typeId == 1;
    }

    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == type(IFalconSessionChargeable).interfaceId || id == 0x01ffc9a7;
    }

    /// @param data ABI-encoded SessionConfig[]. A zero paymaster charges gas to the session.
    function onInstall(bytes calldata data) external payable {
        (bytes32 ns, uint64 generation) = _context();
        bytes32 installation = keccak256(abi.encode(ns, generation));
        if (initialized[msg.sender][installation]) revert InvalidSession();
        initialized[msg.sender][installation] = true;
        SessionConfig[] memory configs = abi.decode(data, (SessionConfig[]));
        for (uint256 i; i < configs.length; ++i) {
            SessionConfig memory c = configs[i];
            bytes32 key = keccak256(abi.encode(ns, generation, c.sessionId));
            Session storage s = sessions[msg.sender][key];
            if (s.validUntil != 0 || c.validUntil == 0 || c.publicKey.length != 1024 || c.perTx > c.total) {
                revert InvalidSession();
            }
            s.publicKey = c.publicKey;
            s.validUntil = c.validUntil;
            s.perTx = c.perTx;
            s.total = c.total;
            s.paymaster = c.paymaster;
            for (uint256 j; j < c.permissions.length; ++j) {
                Permission memory p = c.permissions[j];
                if (p.target == msg.sender) revert InvalidSession();
                permissions[msg.sender][keccak256(abi.encode(key, p.target, p.selector))] = true;
            }
        }
    }

    function onUninstall(bytes calldata) external payable {}

    function _context() private view returns (bytes32, uint64) {
        return IGlauxValidatorContext(msg.sender).validatorContext(address(this));
    }

    function _key(bytes32 sessionId) private view returns (bytes32) {
        (bytes32 ns, uint64 generation) = _context();
        return keccak256(abi.encode(ns, generation, sessionId));
    }

    function _gasCost(address paymaster, PackedUserOperation calldata op) private pure returns (uint256) {
        if (
            paymaster != address(0) && op.paymasterAndData.length >= 52
                && address(bytes20(op.paymasterAndData[:20])) == paymaster
        ) return 0;
        uint256 gasLimits = uint256(op.accountGasLimits);
        uint256 gasUnits = (gasLimits >> 128) + uint128(gasLimits);
        uint256 fee = uint128(uint256(op.gasFees));
        if (fee == 0) return 0;
        if (
            op.preVerificationGas > type(uint256).max / fee
                || gasUnits > type(uint256).max / fee - op.preVerificationGas
        ) return type(uint256).max;
        return (gasUnits + op.preVerificationGas) * fee;
    }

    function executionGasCost(bytes32 sessionId, PackedUserOperation calldata op) external view returns (uint256) {
        return _gasCost(sessions[msg.sender][_key(sessionId)].paymaster, op);
    }

    function _withinPolicy(bytes32 key, Session storage s, bytes calldata payload, uint256 gasCost)
        private
        view
        returns (bool)
    {
        if (gasCost > s.perTx) return false;
        (bytes32 mode, bytes calldata data,) = GlauxExecution.unpack(payload);
        Execution[] memory calls = GlauxExecution.decode(mode, data, msg.sender);
        uint256 remaining = s.total - s.spent - s.reservedGas;
        if (remaining > s.perTx) remaining = s.perTx;
        if (gasCost > remaining) return false;
        remaining -= gasCost;
        for (uint256 i; i < calls.length; ++i) {
            Execution memory item = calls[i];
            if (item.value > remaining || (item.callData.length != 0 && item.callData.length < 4)) return false;
            if (!permissions[msg.sender][keccak256(abi.encode(key, item.target, bytes4(item.callData)))]) return false;
            remaining -= item.value;
        }
        return true;
    }

    function validateUserOp(PackedUserOperation calldata op, bytes32 opHash) external returns (uint256) {
        if (op.sender != msg.sender || op.nonce >> 64 != 0 || op.signature.length != 32 + 666) return 1;
        bytes32 sessionId = bytes32(op.signature[:32]);
        (bytes32 ns, uint64 generation) = _context();
        bytes32 key = keccak256(abi.encode(ns, generation, sessionId));
        Session storage s = sessions[msg.sender][key];
        uint256 cost = _gasCost(s.paymaster, op);
        if (s.validUntil == 0 || !_withinPolicy(key, s, op.callData, cost)) return 1;
        bytes32 digest = keccak256(
            abi.encode(
                "erc7579.glaux.falcon-session.v1",
                block.chainid,
                msg.sender,
                address(this),
                ns,
                generation,
                sessionId,
                opHash
            )
        );
        if (!GlauxState.admissible(VERIFIER, VERIFIER_HASH)) return 1;
        try IFalconVerifier(VERIFIER).verify(digest, s.publicKey, op.signature[32:]) returns (bool valid) {
            if (!valid) return 1;
        } catch {
            return 1;
        }
        // EntryPoint validates the whole bundle before execution. Reserve the gas ceiling here:
        // the account can still be billed when its subsequent execution frame reverts.
        s.reservedGas += uint128(cost);
        return uint256(s.validUntil) << 160;
    }

    function chargeExecution(bytes32 sessionId, uint256 valueSpent, uint256 maxGasCost) external {
        Session storage s = sessions[msg.sender][_key(sessionId)];
        if (
            s.validUntil == 0 || block.timestamp > s.validUntil || maxGasCost > s.reservedGas || maxGasCost > s.perTx
                || valueSpent > s.perTx - maxGasCost || valueSpent > s.total - s.spent - s.reservedGas
        ) revert BudgetExceeded();
        s.reservedGas -= uint128(maxGasCost);
        s.spent += uint128(valueSpent + maxGasCost);
    }

    function isValidSignatureWithSender(address, bytes32, bytes calldata) external pure returns (bytes4) {
        return 0xffffffff;
    }
}
