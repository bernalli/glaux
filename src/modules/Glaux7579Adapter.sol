// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import "../lib/GlauxConstants.sol" as G;
import {GlauxState} from "../lib/GlauxState.sol";
import {PackedUserOperation} from "../interfaces/PackedUserOperation.sol";
import {
    Execution,
    ModuleInit,
    IERC7579Account,
    IUserOpExecution,
    IModule,
    IValidator,
    IHook
} from "../interfaces/IERC7579Account.sol";
import {
    IGlauxInstallContext,
    IGlauxNamespaceAware,
    IGlauxValidatorContext,
    IFalconSessionChargeable
} from "../interfaces/IGlauxNamespaceAware.sol";

interface IModuleRegistry {
    function check(address module, uint256 moduleType) external view;
}

/// @dev Used by both the account and validator so they authorize the same byte stream.
library GlauxExecution {
    error UnsupportedMode();
    error BadExecution();
    error SelfTarget();

    function supported(bytes32 mode) internal pure returns (bool) {
        return uint8(mode[0]) <= 1 && uint8(mode[1]) <= 1 && uint240(uint256(mode)) == 0;
    }

    /// @dev The v0.7 wrapper selector, when present, precedes the entire native execute call.
    function unpack(bytes calldata payload) internal pure returns (bytes32 mode, bytes calldata data, bool wrapped) {
        wrapped = bytes4(payload) == IUserOpExecution.executeUserOp.selector;
        if (wrapped) payload = payload[4:];
        if (payload.length < 100 || bytes4(payload) != IERC7579Account.execute.selector) revert BadExecution();
        mode = bytes32(payload[4:36]);
        uint256 length = uint256(bytes32(payload[68:100]));
        if (length > payload.length - 100) revert BadExecution();
        data = payload[100:100 + length];
        if (keccak256(payload) != keccak256(abi.encodeCall(IERC7579Account.execute, (mode, data)))) {
            revert BadExecution();
        }
    }

    function decode(bytes32 mode, bytes calldata data, address account)
        internal
        pure
        returns (Execution[] memory calls)
    {
        if (!supported(mode)) revert UnsupportedMode();
        if (mode[0] == 0) {
            if (data.length < 52) revert BadExecution();
            calls = new Execution[](1);
            calls[0] = Execution(address(bytes20(data[:20])), uint256(bytes32(data[20:52])), data[52:]);
        } else {
            calls = abi.decode(data, (Execution[]));
            if (calls.length == 0 || keccak256(data) != keccak256(abi.encode(calls))) revert BadExecution();
        }
        for (uint256 i; i < calls.length; ++i) {
            if (calls[i].target == account) revert SelfTarget();
            bytes memory callData = calls[i].callData;
            if (callData.length >= 4) {
                bytes4 sel;
                assembly ("memory-safe") { sel := mload(add(callData, 32)) }
                if (
                    sel == IModule.onInstall.selector || sel == IModule.onUninstall.selector
                        || sel == IGlauxInstallContext.setInstallContext.selector
                ) revert BadExecution();
            }
        }
    }
}

/// @notice Opt-in ERC-7579 account implementation reached by the core's pinned delegatecall.
contract Glaux7579Adapter is IERC7579Account, IUserOpExecution, IGlauxValidatorContext, IGlauxInstallContext {
    address private immutable SELF;
    address private immutable CHECKS;
    uint256 private constant INIT_POLICY_SLOT = uint256(keccak256("glaux.account.initPolicy")) - 1;
    bytes32 private constant GUARD = keccak256("erc7579.glaux.guard.v1");
    bytes32 private constant HISTORY = keccak256("erc7579.glaux.module-history.v1");

    struct Record {
        bytes32 codeHash;
        uint64 generation;
        bool chargeable;
    }

    struct Handler {
        address module;
        bytes1 callType;
    }

    struct Modules {
        mapping(uint256 typeId => mapping(address module => Record)) records;
        mapping(bytes4 selector => Handler) handlers;
        address hook;
        address registry;
        bool bootstrapped;
    }

    struct Frame {
        bytes32 ns;
        uint256 state;
    }

    struct Ticket {
        address validator;
        uint64 generation;
        bytes32 sessionId;
        uint256 gasCost;
    }

    error Unauthorized();
    error InvalidModule();
    error InvalidPolicy();
    error InvalidTicket();
    error Reentrant();
    error FrameChanged();

    constructor(address checks) {
        if (checks == address(0)) revert Unauthorized();
        SELF = address(this);
        CHECKS = checks;
    }

    modifier guarded() {
        if (_tload(GUARD) != 0) revert Reentrant();
        _tstore(GUARD, 1);
        _;
        _tstore(GUARD, 0);
    }

    modifier onlySelf() {
        if (msg.sender != address(this)) revert Unauthorized();
        _;
    }

    function _frame() private view returns (Frame memory f) {
        f.state = GlauxState.loadState();
        GlauxState.requireAnchored(f.state);
        bool upgraded = f.state & G.UPGRADED != 0;
        uint256 word = uint256(GlauxState.loadWord(upgraded ? G.PQ_SCHEME_SLOT : G.MODULE_SLOT));
        (address module, uint32 epoch) = GlauxState.unpackModule(word);
        bytes32 expected = GlauxState.loadWord(upgraded ? G.PQ_SCHEME_HASH_SLOT : G.MODULE_HASH_SLOT);
        if (address(this) == SELF || module != SELF || !GlauxState.admissible(module, expected)) revert G.NoModule();
        bytes32 policy = GlauxState.loadWord(INIT_POLICY_SLOT);
        if (policy == bytes32(0)) revert InvalidPolicy();
        f.ns = keccak256(abi.encode("erc7579.glaux.v1", f.state & G.MODE_PQ != 0, epoch, policy));
    }

    function _intact(Frame memory f) private view {
        Frame memory live = _frame();
        if (live.state != f.state || live.ns != f.ns) revert FrameChanged();
    }

    function _modules(bytes32 ns) private pure returns (Modules storage m) {
        assembly ("memory-safe") { m.slot := ns }
    }

    function accountId() external pure returns (string memory) {
        return "glaux.Glaux7579Adapter.1.0.0";
    }

    function supportsModule(uint256 typeId) public pure returns (bool) {
        return typeId >= 1 && typeId <= 4;
    }

    function supportsExecutionMode(bytes32 mode) public pure returns (bool) {
        return GlauxExecution.supported(mode);
    }

    function validatorContext(address validator) public view returns (bytes32 ns, uint64 generation) {
        ns = _frame().ns;
        generation = _installed(ns, 1, validator).generation;
    }

    /// @dev The implementation holds the context while the account may be locked against callbacks.
    function setInstallContext(address module, bytes32 namespace, uint64 generation) external {
        if (address(this) != SELF) revert Unauthorized();
        bytes32 key = keccak256(abi.encode("erc7579.glaux.install-ctx.v1", msg.sender, module));
        _tstore(key, uint256(namespace));
        _tstore(bytes32(uint256(key) + 1), generation);
    }

    function installContext(address account, address module)
        external
        view
        returns (bytes32 namespace, uint64 generation)
    {
        if (address(this) != SELF) revert Unauthorized();
        bytes32 key = keccak256(abi.encode("erc7579.glaux.install-ctx.v1", account, module));
        namespace = bytes32(_tload(key));
        generation = uint64(_tload(bytes32(uint256(key) + 1)));
    }

    function _installed(bytes32 ns, uint256 typeId, address module) private view returns (Record storage r) {
        r = _modules(ns).records[typeId][module];
        if (!GlauxState.admissible(module, r.codeHash)) revert InvalidModule();
    }

    function isModuleInstalled(uint256 typeId, address module, bytes calldata context) external view returns (bool) {
        Modules storage m = _modules(_frame().ns);
        if (typeId == 3) {
            if (context.length != 4 || m.handlers[bytes4(context)].module != module) return false;
        } else if (context.length != 0 || !supportsModule(typeId)) {
            return false;
        }
        return GlauxState.admissible(module, m.records[typeId][module].codeHash);
    }

    /// @dev Commit a fresh salted policy even when the initial module list is empty.
    function bootstrapModules(bytes32 salt, ModuleInit[] calldata inits) external guarded {
        Frame memory f = _frame();
        Modules storage m = _modules(f.ns);
        bytes32 policy = GlauxState.loadWord(INIT_POLICY_SLOT);
        if (
            f.state & G.UPGRADED != 0 || m.bootstrapped
                || policy != keccak256(abi.encode("glaux.7579.bootstrap.v1", salt, keccak256(abi.encode(inits))))
        ) revert InvalidPolicy();
        m.bootstrapped = true;
        for (uint256 i; i < inits.length; ++i) {
            ModuleInit calldata item = inits[i];
            _install(f, item.typeId, item.module, item.codeHash, item.initData);
        }
    }

    function installModule(uint256 typeId, address module, bytes calldata data) external payable onlySelf guarded {
        _install(_frame(), typeId, module, module.codehash, data);
    }

    function setRegistry(address registry) external onlySelf guarded {
        if (registry != address(0) && !GlauxState.admissible(registry, registry.codehash)) revert InvalidModule();
        _modules(_frame().ns).registry = registry;
    }

    function _probe(address module, bytes memory query) private view returns (bool) {
        (bool ok, bytes memory result) = module.staticcall(query);
        return ok && result.length == 32 && uint256(bytes32(result)) == 1;
    }

    function _install(Frame memory f, uint256 typeId, address module, bytes32 codeHash, bytes calldata data) private {
        Modules storage m = _modules(f.ns);
        Record storage r = m.records[typeId][module];
        if (
            !supportsModule(typeId) || module == address(this) || r.codeHash != 0
                || !GlauxState.admissible(module, codeHash) || !IModule(module).isModuleType(typeId)
        ) revert InvalidModule();
        if (m.registry != address(0)) IModuleRegistry(m.registry).check(module, typeId);
        // History outlives the namespace. Only an explicitly namespace-aware module can be reused.
        bool nsAware = _probe(module, abi.encodeCall(IGlauxNamespaceAware.supportsGlauxNamespace, ()));
        bytes32 history = keccak256(abi.encode(HISTORY, typeId, module));
        if (GlauxState.loadWord(uint256(history)) != 0 && !nsAware) revert InvalidModule();
        assembly ("memory-safe") { sstore(history, 1) }
        r.codeHash = codeHash;
        ++r.generation;
        if (typeId == 1) {
            r.chargeable =
                _probe(module, abi.encodeWithSelector(bytes4(0x01ffc9a7), type(IFalconSessionChargeable).interfaceId));
        }
        if (typeId == 3) {
            bytes4 sel = bytes4(data);
            if (
                data.length < 5 || _reserved(sel) || m.handlers[sel].module != address(0)
                    || (data[4] != 0 && data[4] != 0xfe)
            ) revert InvalidModule();
            m.handlers[sel] = Handler(module, data[4]);
            data = data[5:];
        } else if (typeId == 4) {
            if (m.hook != address(0)) revert InvalidModule();
            m.hook = module;
        }
        if (nsAware) IGlauxInstallContext(SELF).setInstallContext(module, f.ns, r.generation);
        IModule(module).onInstall(data);
        if (nsAware) IGlauxInstallContext(SELF).setInstallContext(module, bytes32(0), 0);
        _intact(f);
        emit ModuleInstalled(typeId, module);
    }

    function uninstallModule(uint256 typeId, address module, bytes calldata data) external payable onlySelf guarded {
        _uninstall(typeId, module, data, false);
    }

    /// @notice Remove a broken module even when its code or uninstall callback is unavailable.
    function forceUninstallModule(uint256 typeId, address module, bytes calldata data) external onlySelf guarded {
        _uninstall(typeId, module, data, true);
    }

    function _uninstall(uint256 typeId, address module, bytes calldata data, bool force) private {
        Frame memory f = _frame();
        Modules storage m = _modules(f.ns);
        Record storage r = m.records[typeId][module];
        if (r.codeHash == 0 || (!force && !GlauxState.admissible(module, r.codeHash))) revert InvalidModule();
        r.codeHash = 0;
        if (typeId == 3) {
            bytes4 sel = bytes4(data);
            if (data.length < 4 || m.handlers[sel].module != module) revert InvalidModule();
            delete m.handlers[sel];
            data = data[4:];
        } else if (typeId == 4) {
            delete m.hook;
        }
        if (!force) IModule(module).onUninstall(data);
        _intact(f);
        emit ModuleUninstalled(typeId, module);
    }

    function _reserved(bytes4 s) private pure returns (bool) {
        return s == 0 || G.isCompactSelector(s) || s == G.SEL_LAYOUT || s == G.SEL_DECODE_VALIDATION
            || s == this.accountId.selector || s == this.supportsModule.selector
            || s == this.supportsExecutionMode.selector || s == this.isModuleInstalled.selector
            || s == this.installModule.selector || s == this.uninstallModule.selector
            || s == this.forceUninstallModule.selector || s == this.bootstrapModules.selector
            || s == this.setRegistry.selector || s == this.validatorContext.selector
            || s == this.setInstallContext.selector || s == this.installContext.selector || s == this.execute.selector
            || s == this.executeFromExecutor.selector || s == this.validateUserOp.selector
            || s == this.executeUserOp.selector || s == this.isValidSignature.selector || s == 0x01ffc9a7
            || s == 0x150b7a02 || s == 0xf23a6e61 || s == 0xbc197c81 || s == 0x0023de29
            || s == bytes4(keccak256("state()")) || s == bytes4(keccak256("module()"))
            || s == bytes4(keccak256("initHash()")) || s == bytes4(keccak256("isPqMode()"))
            || s == bytes4(keccak256("pqRoot()"));
    }

    /// @dev The relay appends the authenticated caller after the ABI payload.
    /// The signature itself is validator[20] followed by that validator's signature.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (msg.sender != CHECKS || msg.data.length < 20) revert Unauthorized();
        // The signature may be unpadded, but must end before the authenticated sender suffix.
        if (signature.length < 20 || 36 + uint256(bytes32(msg.data[36:68])) + signature.length > msg.data.length - 20) {
            return 0xffffffff;
        }
        address validator = address(bytes20(signature[:20]));
        if (!GlauxState.admissible(validator, _modules(_frame().ns).records[1][validator].codeHash)) return 0xffffffff;
        address sender = address(bytes20(msg.data[msg.data.length - 20:]));
        try IValidator(validator).isValidSignatureWithSender(sender, hash, signature[20:]) returns (bytes4 result) {
            if (result == this.isValidSignature.selector) return result;
        } catch {}
        return 0xffffffff;
    }

    /// @dev Signature prefix: validator[20] || namespace[32] || generation[8].
    /// Generic validators occupy the high 160 nonce bits. Falcon uses the zero nonce key.
    function validateUserOp(PackedUserOperation calldata op, bytes32 opHash, uint256 missingAccountFunds)
        external
        guarded
        returns (uint256 validationData)
    {
        if (msg.sender != G.ENTRYPOINT || op.sender != address(this)) revert Unauthorized();
        Frame memory f = _frame();
        (bytes32 mode, bytes calldata data, bool wrapped) = GlauxExecution.unpack(op.callData);
        GlauxExecution.decode(mode, data, address(this));
        validationData = _validate(f, op, opHash, wrapped);
        if (missingAccountFunds != 0) {
            // EntryPoint checks the resulting deposit, including during gas estimation.
            (bool paid,) = payable(G.ENTRYPOINT).call{value: missingAccountFunds}("");
            (paid);
        }
        _intact(f);
    }

    function _validate(Frame memory f, PackedUserOperation calldata op, bytes32 opHash, bool wrapped)
        private
        returns (uint256 result)
    {
        bytes calldata sig = op.signature;
        if (sig.length < 60) return 1;
        Ticket memory t;
        t.validator = address(bytes20(sig[:20]));
        t.generation = uint64(bytes8(sig[52:60]));
        Record storage r = _modules(f.ns).records[1][t.validator];
        if (
            bytes32(sig[20:52]) != f.ns || t.generation != r.generation
                || !GlauxState.admissible(t.validator, r.codeHash)
        ) return 1;
        if (r.chargeable) {
            if (op.nonce >> 64 != 0 || sig.length < 92) return 1;
            t.sessionId = bytes32(sig[60:92]);
        } else if (address(uint160(op.nonce >> 96)) != t.validator) {
            return 1;
        }
        PackedUserOperation memory clean = op;
        clean.signature = sig[60:];
        result = IValidator(t.validator).validateUserOp(clean, opHash);
        _intact(f);
        if (uint160(result) > 1) revert Unauthorized();
        if (uint160(result) == 0) {
            if (r.chargeable) t.gasCost = IFalconSessionChargeable(t.validator).executionGasCost(t.sessionId, op);
            _issue(_ticketKey(f.ns, op, opHash, wrapped), t);
        }
    }

    function _ticketKey(bytes32 ns, PackedUserOperation calldata op, bytes32 opHash, bool wrapped)
        private
        pure
        returns (bytes32)
    {
        if (!wrapped) return _nativeKey(ns, op.callData);
        return keccak256(
            abi.encode("erc7579.glaux.wrapped-ticket.v1", ns, opHash, keccak256(op.signature), keccak256(op.callData))
        );
    }

    function _nativeKey(bytes32 ns, bytes calldata callData) private pure returns (bytes32) {
        return keccak256(abi.encode("erc7579.glaux.native-ticket.v1", ns, keccak256(callData)));
    }

    function _tload(bytes32 slot) private view returns (uint256 value) {
        assembly ("memory-safe") { value := tload(slot) }
    }

    function _tstore(bytes32 slot, uint256 value) private {
        assembly ("memory-safe") { tstore(slot, value) }
    }

    function _issue(bytes32 key, Ticket memory t) private {
        uint256 count = _tload(key);
        uint256 identity = uint160(t.validator) | (uint256(t.generation) << 160);
        bytes32 slot = bytes32(uint256(key) + 1);
        bytes32 session = bytes32(uint256(key) + 2);
        bytes32 cost = bytes32(uint256(key) + 3);
        // Native execute does not carry an op hash. Identical pending calls may share
        // a counter only when their authority and execution debit are interchangeable.
        if (count == 0) {
            _tstore(slot, identity);
            _tstore(session, uint256(t.sessionId));
            _tstore(cost, t.gasCost);
        } else if (_tload(slot) != identity || _tload(session) != uint256(t.sessionId) || _tload(cost) != t.gasCost) {
            revert InvalidTicket();
        }
        _tstore(key, count + 1);
    }

    function _consume(Frame memory f, bytes32 key, Execution[] memory calls) private {
        uint256 count = _tload(key);
        if (count == 0) revert InvalidTicket();
        _tstore(key, count - 1);
        uint256 identity = _tload(bytes32(uint256(key) + 1));
        address validator = address(uint160(identity));
        Record storage r = _installed(f.ns, 1, validator);
        if (r.generation != uint64(identity >> 160)) revert InvalidTicket();
        if (r.chargeable) {
            uint256 value;
            for (uint256 i; i < calls.length; ++i) {
                value += calls[i].value;
            }
            bytes32 session = bytes32(_tload(bytes32(uint256(key) + 2)));
            IFalconSessionChargeable(validator).chargeExecution(session, value, _tload(bytes32(uint256(key) + 3)));
            _intact(f);
        }
    }

    function execute(bytes32 mode, bytes calldata data) external payable guarded {
        Frame memory f = _frame();
        Execution[] memory calls = GlauxExecution.decode(mode, data, address(this));
        if (msg.sender == G.ENTRYPOINT) _consume(f, _nativeKey(f.ns, msg.data), calls);
        else if (msg.sender != address(this)) revert Unauthorized();
        _run(f, IERC7579Account.execute.selector, mode, data, calls);
    }

    function executeUserOp(PackedUserOperation calldata op, bytes32 opHash) external guarded {
        if (msg.sender != G.ENTRYPOINT || op.sender != address(this)) revert Unauthorized();
        Frame memory f = _frame();
        (bytes32 mode, bytes calldata data, bool wrapped) = GlauxExecution.unpack(op.callData);
        if (!wrapped) revert InvalidTicket();
        Execution[] memory calls = GlauxExecution.decode(mode, data, address(this));
        _consume(f, _ticketKey(f.ns, op, opHash, true), calls);
        _run(f, IERC7579Account.execute.selector, mode, data, calls);
    }

    function executeFromExecutor(bytes32 mode, bytes calldata data) external payable guarded returns (bytes[] memory) {
        Frame memory f = _frame();
        _installed(f.ns, 2, msg.sender);
        return _run(
            f,
            IERC7579Account.executeFromExecutor.selector,
            mode,
            data,
            GlauxExecution.decode(mode, data, address(this))
        );
    }

    function _pre(Frame memory f, bytes memory payload) private returns (address hook, bytes memory context) {
        hook = _modules(f.ns).hook;
        if (hook != address(0)) {
            _installed(f.ns, 4, hook);
            context = IHook(hook).preCheck(msg.sender, msg.value, payload);
            _intact(f);
        }
    }

    function _post(Frame memory f, address hook, bytes memory context) private {
        if (hook != address(0)) {
            _installed(f.ns, 4, hook);
            IHook(hook).postCheck(context);
        }
        _intact(f);
    }

    function _run(Frame memory f, bytes4 entry, bytes32 mode, bytes calldata data, Execution[] memory calls)
        private
        returns (bytes[] memory results)
    {
        (address hook, bytes memory context) = _pre(f, abi.encodeWithSelector(entry, mode, data));
        results = new bytes[](calls.length);
        for (uint256 i; i < calls.length; ++i) {
            Execution memory item = calls[i];
            (bool ok, bytes memory result) = item.target.call{value: item.value}(item.callData);
            if (!ok) {
                if (mode[1] == 0) _bubble(result);
                emit TryExecuteUnsuccessful(i, result);
            }
            _intact(f);
            results[i] = result;
        }
        _post(f, hook, context);
    }

    fallback(bytes calldata input) external payable returns (bytes memory result) {
        Frame memory f = _frame();
        Handler memory h = _modules(f.ns).handlers[msg.sig];
        _installed(f.ns, 3, h.module);
        bytes memory payload = abi.encodePacked(input, msg.sender);
        if (h.callType == 0xfe) {
            if (msg.value != 0) revert Unauthorized();
            (bool ok, bytes memory reply) = h.module.staticcall(payload);
            if (!ok) _bubble(reply);
            return reply;
        }
        return _callFallback(f, h.module, payload);
    }

    function _callFallback(Frame memory f, address handler, bytes memory payload)
        private
        guarded
        returns (bytes memory)
    {
        (address hook, bytes memory context) = _pre(f, msg.data);
        (bool ok, bytes memory result) = handler.call{value: msg.value}(payload);
        if (!ok) _bubble(result);
        _intact(f);
        _post(f, hook, context);
        return result;
    }

    function _bubble(bytes memory result) private pure {
        assembly ("memory-safe") { revert(add(result, 32), mload(result)) }
    }
}
