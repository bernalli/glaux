// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {PackedUserOperation} from "../interfaces/PackedUserOperation.sol";
import {Execution, IValidator} from "../interfaces/IERC7579Account.sol";
import {
    IGlauxInstallContext,
    IGlauxNamespaceAware,
    IGlauxValidatorContext,
    IFalconSessionChargeable
} from "../interfaces/IGlauxNamespaceAware.sol";
import {GlauxState} from "../lib/GlauxState.sol";
import {GlauxExecution} from "./Glaux7579Adapter.sol";

interface IFalconVerifier {
    function verify(bytes32 digest, bytes calldata key, bytes calldata signature) external view returns (bool);
}

interface IGlauxAccountModule {
    function module() external view returns (address moduleAddress, uint32 moduleEpoch, bytes32 moduleCodeHash);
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
        bytes32[32] publicKey;
        uint48 validUntil;
        uint128 perTx;
        uint128 total;
        address paymaster;
        uint128 spent;
    }

    address public immutable VERIFIER;
    bytes32 public immutable VERIFIER_HASH;
    // The final hash preimage starts with the account for ERC-7562 storage association.
    mapping(bytes32 sessionKey => mapping(address account => Session)) private sessions;
    mapping(bytes32 permissionKey => mapping(address account => bool)) private permissions;
    mapping(bytes32 installation => mapping(address account => bool)) private initialized;
    mapping(bytes32 reservationKey => mapping(address account => uint256)) private reservedGas;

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
    /// @dev A whitelisted paymaster must be a pure sponsor that never bills the account.
    function onInstall(bytes calldata data) external payable {
        (bytes32 ns, uint64 generation) = _installContext();
        _installSessions(ns, generation, data);
    }

    /// @dev A locked account still exposes its pinned adapter through module().
    function _installContext() private view returns (bytes32 ns, uint64 generation) {
        (bool ok, bytes memory ret) =
            msg.sender.staticcall(abi.encodeCall(IGlauxValidatorContext.validatorContext, (address(this))));
        if (ok && ret.length == 64) return abi.decode(ret, (bytes32, uint64));
        (address adapter,, bytes32 adapterHash) = IGlauxAccountModule(msg.sender).module();
        if (!GlauxState.admissible(adapter, adapterHash)) revert InvalidSession();
        return IGlauxInstallContext(adapter).installContext(msg.sender, address(this));
    }

    function _installSessions(bytes32 ns, uint64 generation, bytes calldata data) private {
        if (generation == 0) revert InvalidSession();
        bytes32 installation = keccak256(abi.encode(ns, generation));
        if (initialized[installation][msg.sender]) revert InvalidSession();
        initialized[installation][msg.sender] = true;
        SessionConfig[] memory configs = abi.decode(data, (SessionConfig[]));
        for (uint256 i; i < configs.length; ++i) {
            SessionConfig memory c = configs[i];
            bytes32 key = keccak256(abi.encode(ns, generation, c.sessionId));
            Session storage s = sessions[key][msg.sender];
            if (s.validUntil != 0 || c.validUntil == 0 || c.publicKey.length != 1024 || c.perTx > c.total) {
                revert InvalidSession();
            }
            s.publicKey = abi.decode(c.publicKey, (bytes32[32]));
            s.validUntil = c.validUntil;
            s.perTx = c.perTx;
            s.total = c.total;
            s.paymaster = c.paymaster;
            for (uint256 j; j < c.permissions.length; ++j) {
                Permission memory p = c.permissions[j];
                if (p.target == msg.sender) revert InvalidSession();
                permissions[keccak256(abi.encode(key, p.target, p.selector))][msg.sender] = true;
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
        bytes calldata pmd = op.paymasterAndData;
        uint256 gasUnits;
        if (pmd.length != 0) {
            if (pmd.length < 52) return type(uint256).max;
            if (paymaster != address(0) && address(bytes20(pmd[:20])) == paymaster) return 0;
            // A foreign paymaster may bill the account for both verification and postOp gas.
            gasUnits = uint256(uint128(bytes16(pmd[20:36]))) + uint256(uint128(bytes16(pmd[36:52])));
        }
        uint256 gasLimits = uint256(op.accountGasLimits);
        gasUnits += (gasLimits >> 128) + uint128(gasLimits);
        uint256 fee = uint128(uint256(op.gasFees));
        if (fee == 0) return 0;
        if (
            op.preVerificationGas > type(uint256).max / fee
                || gasUnits > type(uint256).max / fee - op.preVerificationGas
        ) return type(uint256).max;
        return (gasUnits + op.preVerificationGas) * fee;
    }

    function executionGasCost(bytes32 sessionId, PackedUserOperation calldata op) external view returns (uint256) {
        return _gasCost(sessions[_key(sessionId)][msg.sender].paymaster, op);
    }

    function _withinPolicy(bytes32 key, Session storage s, bytes calldata payload, uint256 gasCost)
        private
        view
        returns (bool)
    {
        if (gasCost > s.perTx) return false;
        (bytes32 mode, bytes calldata data,) = GlauxExecution.unpack(payload);
        Execution[] memory calls = GlauxExecution.decode(mode, data, msg.sender);
        uint256 remaining = s.total - s.spent - reservedGas[key][msg.sender];
        if (remaining > s.perTx) remaining = s.perTx;
        if (gasCost > remaining) return false;
        remaining -= gasCost;
        for (uint256 i; i < calls.length; ++i) {
            Execution memory item = calls[i];
            if (item.value > remaining || (item.callData.length != 0 && item.callData.length < 4)) return false;
            if (!permissions[keccak256(abi.encode(key, item.target, bytes4(item.callData)))][msg.sender]) return false;
            remaining -= item.value;
        }
        return true;
    }

    function validateUserOp(PackedUserOperation calldata op, bytes32 opHash) external returns (uint256) {
        if (op.sender != msg.sender || op.nonce >> 64 != 0 || op.signature.length != 32 + 666) return 1;
        bytes32 sessionId = bytes32(op.signature[:32]);
        (bytes32 ns, uint64 generation) = _context();
        bytes32 key = keccak256(abi.encode(ns, generation, sessionId));
        Session storage s = sessions[key][msg.sender];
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
        try IFalconVerifier(VERIFIER).verify(digest, abi.encodePacked(s.publicKey), op.signature[32:]) returns (
            bool valid
        ) {
            if (!valid) return 1;
        } catch {
            return 1;
        }
        // EntryPoint validates the whole bundle before execution. Reserve the gas ceiling here:
        // the account can still be billed when its subsequent execution frame reverts.
        reservedGas[key][msg.sender] += cost;
        return uint256(s.validUntil) << 160;
    }

    function chargeExecution(bytes32 sessionId, uint256 valueSpent, uint256 maxGasCost) external {
        bytes32 key = _key(sessionId);
        Session storage s = sessions[key][msg.sender];
        uint256 reserved = reservedGas[key][msg.sender];
        if (
            s.validUntil == 0 || block.timestamp > s.validUntil || maxGasCost > reserved || maxGasCost > s.perTx
                || valueSpent > s.perTx - maxGasCost || valueSpent > s.total - s.spent - reserved
        ) revert BudgetExceeded();
        reservedGas[key][msg.sender] = reserved - maxGasCost;
        s.spent += uint128(valueSpent + maxGasCost);
    }

    function isValidSignatureWithSender(address, bytes32, bytes calldata) external pure returns (bytes4) {
        return 0xffffffff;
    }
}
