// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {BirthKit, BBirth} from "../base/BirthKit.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {ECall, EHashOpening, GlauxEncoder, GlauxGen, GlauxRef, Rng} from "../lib/GlauxEncoder.sol";
import {StateWordModule, StateWordPlan} from "../base/fixtures/StateWordModule.sol";

/// @dev One call to a port of the account: the sender and the calldata.
struct PortCall {
    address from;
    bytes data;
}

/// @dev What a rejected frame must leave untouched: the account slots, both PQ scheme slots, the publication slot,
/// the init policy slot (the eight core slots of the module frame snapshot together with `slots`), the scratch slot
/// that the test modules write, the account balance, and on the EntryPoint its balance, the account's deposit and
/// the account's nonce for key 0.
struct Photo {
    uint256[4] slots;
    uint256 pqScheme;
    bytes32 pqSchemeHash;
    uint256 published;
    uint256 initPolicy;
    uint256 side;
    uint256 balance;
    uint256 entryPointBalance;
    uint256 deposit;
    uint256 entryPointNonce;
}

/// @notice Isolated model of the state-mask comparison before the copy of the delegated returndata.
/// @dev The intentionally writable fixture lets self-tests calibrate opcode probes and exercise individual
/// mutations of the mask. Live-account tests exercise the entry guards, static relay and storage-record checks.
contract UpgradedGuardModel {
    uint256 private constant STATE_SLOT = uint256(keccak256("glaux.account.state")) - 1;
    uint256 private constant MODULE_SLOT = uint256(keccak256("glaux.account.module")) - 1;
    uint256 private constant MODULE_HASH_SLOT = uint256(keccak256("glaux.account.moduleHash")) - 1;
    uint256 private constant MODE_PQ = 1 << 56;

    uint256 private immutable MASK;
    uint256 private immutable MONOTONE_BIT;

    constructor(uint256 mask, bool monotone) {
        MASK = mask;
        MONOTONE_BIT = monotone ? MODE_PQ : 0;
    }

    error NoModule();

    function _negativeSignature() internal view virtual returns (bytes4) {
        return 0xffffffff;
    }

    fallback(bytes calldata) external payable returns (bytes memory) {
        uint256 mask = MASK;
        uint256 monotoneBit = MONOTONE_BIT;
        uint256 stateSlot = STATE_SLOT;
        uint256 moduleSlot = MODULE_SLOT;
        uint256 hashSlot = MODULE_HASH_SLOT;
        address module;
        uint256 beforeWord;
        assembly {
            beforeWord := sload(stateSlot)
            module := and(sload(moduleSlot), 0xffffffffffffffffffffffffffffffffffffffff)
        }
        bool admissible = module != address(0) && module.code.length != 0;
        if (admissible) {
            bytes32 expectedHash;
            assembly {
                expectedHash := sload(hashSlot)
            }
            admissible = module.codehash == expectedHash;
        }
        if (!admissible) {
            if (msg.sig == IGlauxAccount.validateUserOp.selector) return abi.encode(uint256(1));
            if (msg.sig == IGlauxAccount.isValidSignature.selector) return abi.encode(_negativeSignature());
            revert NoModule();
        }
        bytes4 badState = bytes4(keccak256("BadState()"));
        assembly {
            let p := mload(0x40)
            calldatacopy(p, 0, calldatasize())
            let ok := delegatecall(gas(), module, p, calldatasize(), 0, 0)
            let afterWord := sload(stateSlot)
            if and(xor(beforeWord, afterWord), or(mask, and(beforeWord, monotoneBit))) {
                mstore(0, badState)
                revert(0, 4)
            }
            returndatacopy(p, 0, returndatasize())
            if iszero(ok) { revert(p, returndatasize()) }
            return(p, returndatasize())
        }
    }
}

/// @dev Same negative signature word, obtained through a second traversal of the clone.
contract WrappedSignatureGuardModel is UpgradedGuardModel {
    constructor(uint256 mask) UpgradedGuardModel(mask, true) {}

    function _negativeSignature() internal view override returns (bytes4) {
        return this.wrapperAnswer();
    }

    function wrapperAnswer() external pure returns (bytes4) {
        return 0xffffffff;
    }
}

/// @notice Contract that, on any call, makes one STATICCALL with fixed target and data and returns
/// abi.encode(success, returndata).
/// @dev Stands for a contract called by a spend that reads the account back, as an ERC-1271 consumer does.
contract UpgradedStaticRelay {
    address private _target;
    bytes private _data;

    constructor(address target, bytes memory data) {
        _target = target;
        _data = data;
    }

    fallback(bytes calldata) external returns (bytes memory) {
        (bool ok, bytes memory ret) = _target.staticcall(_data);
        return abi.encode(ok, ret);
    }
}

/// @notice Shared kit of the tests of the updated branches (UPGRADED on) and of the code channel of spec §8: forged
/// updated accounts, the five ports that reach the module, the pre-state photograph, the trace probes and the
/// expectations on the return from a delegation.
/// @dev The fixture writes UPGRADED and the module pair with vm.store to isolate the forwarding rules.
/// The real activation path is exercised in GlauxV050Upgrade.t.sol.
abstract contract UpgradedKit is BirthKit {
    // ------------------------------------------------------------------------------------------- curve votes

    /// @dev The one switch of the curve-vote scheme of every signature built by this kit. false: both revealed
    /// slots sign the base digest of the family. true: each slot signs its own vote (spec §5.7):
    /// vote_A(d_F, i, h) = wrap_A(keccak256(abi.encode(VOTE_TYPEHASH, d_F, uint8 i, bytes32 h))).
    bool internal constant PER_SLOT_VOTE = true;

    bytes32 internal constant VOTE_TYPEHASH =
        keccak256("GlauxVote(bytes32 operationDigest,uint8 voterIndex,bytes32 voterSlotHash)");

    // ------------------------------------------------------------------------------------------- constants

    uint256 internal constant PQ_SCHEME_SLOT = uint256(keccak256("glaux.account.pqScheme")) - 1;
    uint256 internal constant PQ_SCHEME_HASH_SLOT = uint256(keccak256("glaux.account.pqSchemeHash")) - 1;
    /// @dev v0.6.0: the eighth core slot read by every module frame snapshot (after PUBLISHED_SLOT).
    uint256 internal constant UPG_INIT_POLICY_SLOT = uint256(keccak256("glaux.account.initPolicy")) - 1;

    /// @dev M of spec §5.10: LOCK (57), ROTATED (58), UPGRADED (59), ANCHORED (60) and the reserved bits (61-63).
    uint256 internal constant GUARD_MASK = 0xfe00000000000000;

    /// @dev A selector outside the known set (checked by the kit self-test).
    bytes4 internal constant UNKNOWN_SEL = 0x7a3c91e5;

    /// @dev Scratch slot of the account's storage that the test modules write, to observe a rollback.
    uint256 internal constant SIDE_SLOT = uint256(keccak256("glaux.test.upgraded.side"));

    uint256 internal constant NONCE_FIELD = 2 ** 40 - 1;
    uint256 internal constant UPDATE_NONCE_FIELD = uint256(2 ** 16 - 1) << 40;
    uint256 internal constant COMMITMENT_FIELD = ~uint256(2 ** 64 - 1);

    uint8 internal constant PORT_COMPACT = 0;
    uint8 internal constant PORT_VALIDATE = 1;
    uint8 internal constant PORT_EXEC4337 = 2;
    uint8 internal constant PORT_1271 = 3;
    uint8 internal constant PORT_UNKNOWN = 4;
    uint8 internal constant PORT_COUNT = 5;

    /// @dev The two ABI answers of isValidSignature, as 32-byte words.
    bytes32 internal constant MAGIC_WORD = bytes32(bytes4(0x1626ba7e));
    bytes32 internal constant NOT_MAGIC_WORD = bytes32(bytes4(0xffffffff));

    /// @dev Distinctive, unaligned bytes that the test modules of the flows below return.
    bytes internal constant FLOW_OUT = hex"f10e00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00f10e";

    uint256 internal constant PREFUND = 0.01 ether;

    bytes32 internal constant USER_OPERATION_EVENT =
        keccak256("UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)");
    bytes32 internal constant USER_OPERATION_REVERT_REASON =
        keccak256("UserOperationRevertReason(bytes32,address,uint256,bytes)");

    /// @dev Gas given to a call whose module is expected to halt (a write under STATICCALL): an exceptional halt
    /// burns all the gas of its frame.
    uint256 internal constant HALT_GAS = 3_000_000;

    function setUp() public virtual override {
        super.setUp();
        vm.deal(ENTRYPOINT, 100 ether);
    }

    // ------------------------------------------------------------------------------------------- accounts

    /// @notice A clone forged in the state of an updated account: ANCHORED, ROTATED and UPGRADED on, LOCK off,
    /// updateNonce 3, nonce 5, a PQ root with two fingerprints, 10 ether. MODE_PQ as asked. No module installed.
    /// @dev Forced in fixture. Real path with MODE_PQ off: a first update delivered at the update point of spec
    /// §8.1 point 5, authorised by a PqPair (two fingerprints) on an account that had three curve changes and five
    /// spends. Real path with MODE_PQ on: the same after a MIGRA, delivered before the update by the core (§7.8) or
    /// after it by the module (§8.1 point 4(d)). Both PQ scheme slots start at zero, as before migration or
    /// after a migration with a null pair.
    function upgradedAccount(bool modePq) internal returns (address acct) {
        acct = _anchored();
        vm.store(acct, bytes32(STATE_SLOT), bytes32(stateOf(acct) | UPGRADED | (modePq ? MODE_PQ : 0) | 5));
    }

    /// @notice A clone forged in the state that a MIGRA leaves: ANCHORED, ROTATED and MODE_PQ on, UPGRADED and
    /// LOCK off. No module installed.
    /// @dev Forced in fixture. Real path: birth with two fingerprints, curve changes and spends, then MIGRA with a
    /// non-zero module (spec §7.8), which writes MODE_PQ and the module pair with epoch 1.
    function migratedAccount() internal returns (address acct) {
        acct = _anchored();
        vm.store(acct, bytes32(STATE_SLOT), bytes32(stateOf(acct) | MODE_PQ | 5));
    }

    function _anchored() private returns (address acct) {
        EHashOpening memory h = reachableOpening(3, 2);
        h.salt = nextWord();
        (acct,) = anchoredClone(h, 3);
        vm.deal(acct, 10 ether);
    }

    /// @notice Writes the module pair: MODULE_SLOT = module || epoch << 160 and MODULE_HASH_SLOT = the code hash
    /// that `module` has now (spec §5.4).
    function installModule(address acct, address module, uint32 epoch) internal {
        vm.store(acct, bytes32(MODULE_SLOT), bytes32(uint256(uint160(module)) | (uint256(epoch) << 160)));
        vm.store(acct, bytes32(MODULE_HASH_SLOT), module.codehash);
    }

    function installPqScheme(address acct, address module, uint32 epoch) internal {
        vm.store(acct, bytes32(PQ_SCHEME_SLOT), bytes32(uint256(uint160(module)) | (uint256(epoch) << 160)));
        vm.store(acct, bytes32(PQ_SCHEME_HASH_SLOT), module == address(0) ? bytes32(0) : module.codehash);
    }

    function pqSchemeOf(address acct) internal view returns (uint256) {
        return uint256(vm.load(acct, bytes32(PQ_SCHEME_SLOT)));
    }

    function pqSchemeHashOf(address acct) internal view returns (bytes32) {
        return vm.load(acct, bytes32(PQ_SCHEME_HASH_SLOT));
    }

    function setWord(address acct, uint256 word) internal {
        vm.store(acct, bytes32(STATE_SLOT), bytes32(word));
    }

    function moduleEpochOf(address acct) internal view returns (uint32) {
        return uint32(moduleWordOf(acct) >> 160);
    }

    // ------------------------------------------------------------------------------------------- modules

    function deployModule(StateWordPlan memory p) internal returns (address) {
        return address(new StateWordModule(p));
    }

    /// @notice A module that changes nothing: it logs Reached and returns `out`.
    function conformantPlan(bytes memory out) internal pure returns (StateWordPlan memory p) {
        p.log = true;
        p.out = out;
    }

    /// @notice A module that logs, writes the scratch slot, leaves the state word as (entry & andMask) ^ xorMask and
    /// returns `out`.
    function rewritePlan(uint256 andMask, uint256 xorMask, bytes memory out)
        internal
        pure
        returns (StateWordPlan memory p)
    {
        p.log = true;
        p.side = true;
        p.sideSlot = SIDE_SLOT;
        p.sideValue = uint256(keccak256("glaux.test.upgraded.side.value"));
        p.writeFinal = true;
        p.finalAnd = andMask;
        p.finalXor = xorMask;
        p.out = out;
    }

    /// @notice A module that flips the bits of `mask` in the state word and returns `out`.
    function flipPlan(uint256 mask, bytes memory out) internal pure returns (StateWordPlan memory) {
        return rewritePlan(type(uint256).max, mask, out);
    }

    /// @notice A module that advances the nonce by one and returns `out`: the change of a free field that the
    /// core-slot transition check of spec §5.10 admits on an account in PQ mode, also when repeated.
    function bumpPlan(bytes memory out) internal pure returns (StateWordPlan memory p) {
        p = rewritePlan(type(uint256).max, 0, out);
        p.finalAdd = 1;
    }

    /// @notice Whether `port` delegates to the module of an account in PQ mode with UPGRADED off. The compact
    /// selectors stay with the core, and SEL_EXEC4337 is closed after MIGRA (spec §5.10, §7.2): ERC-4337 execution
    /// of a migrated account reaches the module through a module selector, the unknown port.
    function forwardsInPqMode(uint8 port) internal pure returns (bool) {
        return port == PORT_VALIDATE || port == PORT_1271 || port == PORT_UNKNOWN;
    }

    // ---------------------------------------------------------------------------------------------- ports

    function portName(uint8 port) internal pure returns (string memory) {
        if (port == PORT_COMPACT) return "compact selector";
        if (port == PORT_VALIDATE) return "validateUserOp";
        if (port == PORT_EXEC4337) return "execute4337";
        if (port == PORT_1271) return "isValidSignature";
        return "unknown selector";
    }

    /// @notice A call to `port` of `acct` with value-free, arbitrary content. On an updated account the module
    /// replaces parsing and authorisation (spec §8.1 point 4), so the bytes after the selector carry no meaning;
    /// the two ABI ports get well-formed ABI arguments.
    function portCall(address acct, uint8 port) internal returns (PortCall memory) {
        if (port == PORT_COMPACT) return PortCall(address(this), abi.encodePacked(SEL_SPEND, randBytes(77)));
        if (port == PORT_VALIDATE) return validateCall(acct, 0);
        if (port == PORT_EXEC4337) return PortCall(ENTRYPOINT, abi.encodePacked(SEL_EXEC4337, randBytes(41)));
        if (port == PORT_1271) {
            return PortCall(address(this), abi.encodeCall(IGlauxAccount.isValidSignature, (nextWord(), randBytes(150))));
        }
        return PortCall(address(this), abi.encodePacked(UNKNOWN_SEL, randBytes(33)));
    }

    function validateCall(address acct, uint256 missing) internal returns (PortCall memory) {
        return
            PortCall(ENTRYPOINT, abi.encodeCall(IGlauxAccount.validateUserOp, (anyUserOp(acct), nextWord(), missing)));
    }

    /// @dev v0.6.0: callData that starts with SEL_EXEC4337 is native. With MODE_PQ on and UPGRADED off it is refused
    /// with 1 before any module lookup, and on an anchored unlocked account with both flags off it enters the native
    /// decoder. Every operation of the forwarding tests therefore starts with a non-native selector, which the
    /// account forwards whenever it forwards at all (spec §5.10, §7.2).
    function anyUserOp(address acct) internal returns (PackedUserOperation memory op) {
        op.sender = acct;
        op.callData = abi.encodePacked(UNKNOWN_SEL, randBytes(40));
        op.accountGasLimits = bytes32((uint256(2_000_000) << 128) | 2_000_000);
        op.signature = randBytes(120);
    }

    function send(address acct, PortCall memory p, uint256 value) internal returns (bool ok, bytes memory ret) {
        if (p.from != address(this)) vm.prank(p.from);
        (ok, ret) = acct.call{value: value}(p.data);
    }

    // ------------------------------------------------------------------------------------------ photograph

    function photo(address acct) internal view returns (Photo memory p) {
        p.slots = snapshotSlots(acct);
        p.pqScheme = pqSchemeOf(acct);
        p.pqSchemeHash = pqSchemeHashOf(acct);
        p.published = publishedOf(acct);
        p.initPolicy = uint256(vm.load(acct, bytes32(UPG_INIT_POLICY_SLOT)));
        p.side = uint256(vm.load(acct, bytes32(SIDE_SLOT)));
        p.balance = acct.balance;
        p.entryPointBalance = ENTRYPOINT.balance;
        p.deposit = IEntryPoint(ENTRYPOINT).balanceOf(acct);
        p.entryPointNonce = IEntryPoint(ENTRYPOINT).getNonce(acct, 0);
    }

    function assertPhoto(address acct, Photo memory p, string memory tag) internal view {
        uint256[4] memory s = snapshotSlots(acct);
        assertEq(s[0], p.slots[0], string.concat(tag, ": STATE_SLOT changed"));
        assertEq(s[1], p.slots[1], string.concat(tag, ": PQ_ROOT_SLOT changed"));
        assertEq(s[2], p.slots[2], string.concat(tag, ": MODULE_SLOT changed"));
        assertEq(s[3], p.slots[3], string.concat(tag, ": MODULE_HASH_SLOT changed"));
        assertEq(pqSchemeOf(acct), p.pqScheme, string.concat(tag, ": PQ_SCHEME_SLOT changed"));
        assertEq(pqSchemeHashOf(acct), p.pqSchemeHash, string.concat(tag, ": PQ_SCHEME_HASH_SLOT changed"));
        assertEq(publishedOf(acct), p.published, string.concat(tag, ": PUBLISHED_SLOT changed"));
        assertEq(
            uint256(vm.load(acct, bytes32(UPG_INIT_POLICY_SLOT))),
            p.initPolicy,
            string.concat(tag, ": INIT_POLICY_SLOT changed")
        );
        assertEq(uint256(vm.load(acct, bytes32(SIDE_SLOT))), p.side, string.concat(tag, ": scratch slot changed"));
        assertEq(acct.balance, p.balance, string.concat(tag, ": account balance changed"));
        assertEq(ENTRYPOINT.balance, p.entryPointBalance, string.concat(tag, ": EntryPoint balance changed"));
        assertEq(IEntryPoint(ENTRYPOINT).balanceOf(acct), p.deposit, string.concat(tag, ": deposit changed"));
        assertEq(IEntryPoint(ENTRYPOINT).getNonce(acct, 0), p.entryPointNonce, string.concat(tag, ": EntryPoint nonce"));
    }

    // ------------------------------------------------------------------------------------------ trace probes

    /// @dev DELEGATECALL frames that execute `code`. The recorder puts the code address in `account`.
    function delegateCallsTo(Vm.AccountAccess[] memory a, address code) internal pure returns (uint256 n) {
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i].kind == VmSafe.AccountAccessKind.DelegateCall && a[i].account == code) n++;
        }
    }

    /// @dev Every DELEGATECALL frame in the window.
    function delegateCalls(Vm.AccountAccess[] memory a) internal pure returns (uint256 n) {
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i].kind == VmSafe.AccountAccessKind.DelegateCall) n++;
        }
    }

    /// @dev The clone enters the implementation once, plus any re-entries explicitly allowed by the caller.
    function expectCoreDelegations(Vm.AccountAccess[] memory a, uint256 core, uint256 cold, string memory tag)
        internal
        pure
    {
        assertEq(delegateCallsTo(a, IMPL_ADDR), core, string.concat(tag, ": clone to implementation"));
        assertEq(delegateCallsTo(a, COLD_ADDR), cold, string.concat(tag, ": implementation to cold"));
    }

    /// @dev Pin both STATICCALL edges and the exact calldata passed through the immutable relay (v0.6.0). The account
    /// asks the relay with `relaySignature(bytes,address)` (selector 0x1c499be6) over its own calldata and the sender
    /// of the call, and the relay re-enters the account with that calldata followed by the 20 bytes of the sender.
    function expectSignatureRelay(Vm.AccountAccess[] memory a, address acct, bytes memory payload, address sender)
        internal
        pure
    {
        uint256 relayDepth;
        uint256 relayCalls;
        uint256 callbacks;
        for (uint256 i; i < a.length; ++i) {
            if (a[i].kind != VmSafe.AccountAccessKind.StaticCall) continue;
            if (a[i].account == CHECKS_ADDR) {
                assertEq(
                    a[i].data, abi.encodeWithSelector(bytes4(0x1c499be6), payload, sender), "relay calldata"
                );
                relayDepth = a[i].depth;
                ++relayCalls;
            } else if (a[i].account == acct && relayDepth != 0 && a[i].depth == relayDepth + 1) {
                assertEq(a[i].data, abi.encodePacked(payload, sender), "relay callback calldata");
                ++callbacks;
            }
        }
        assertEq(relayCalls, 1, "STATICCALL to checks");
        assertEq(callbacks, 1, "STATICCALL back to clone");
    }

    /// @dev Each initHash() re-entry by the cold body crosses the clone on its way back to I (spec §5.1).
    function initHashReads(Vm.AccountAccess[] memory a, address acct) internal pure returns (uint256 n) {
        for (uint256 i = 0; i < a.length; i++) {
            if (
                a[i].kind == VmSafe.AccountAccessKind.StaticCall && a[i].account == acct && a[i].data.length == 4
                    && bytes4(a[i].data) == SEL_INIT_HASH
            ) ++n;
        }
    }

    /// @dev A reached checks gate is one STATICCALL from the cold frame. A zero selector means no gate.
    function expectColdChecks(Vm.AccountAccess[] memory a, bytes4 selector, string memory tag) internal pure {
        uint256 coldDepth;
        uint256 count;
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i].kind == VmSafe.AccountAccessKind.DelegateCall && a[i].account == COLD_ADDR) {
                coldDepth = a[i].depth;
            }
            if (a[i].kind != VmSafe.AccountAccessKind.StaticCall || a[i].account != CHECKS_ADDR) continue;
            ++count;
            assertTrue(coldDepth != 0 && a[i].depth == coldDepth + 1, string.concat(tag, ": checks caller"));
            assertTrue(a[i].data.length >= 4, string.concat(tag, ": checks call without a selector"));
            assertEq(bytes32(bytes4(a[i].data)), bytes32(selector), string.concat(tag, ": checks selector"));
        }
        assertEq(count, selector == bytes4(0) ? 0 : 1, string.concat(tag, ": STATICCALLs to checks"));
    }

    /// @dev Writes to `slot` of `owner`'s storage made by frames that execute `code`, reverted ones included. A
    /// frame that resumes after a sub-call is recorded again with kind Resume and the same `account`.
    /// Limit of the recorder: when the sub-call itself ended on a Resume record of a deeper frame, the writes that
    /// follow are attached to that deeper record and carry its `account`, not `code`. The count is therefore exact
    /// for writes made before such a sub-call and a lower bound after it; slotWrites has no such limit. The kit
    /// self-test pins both behaviours.
    function writesByCode(Vm.AccountAccess[] memory a, address code, address owner, uint256 slot)
        internal
        pure
        returns (uint256 n)
    {
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i].account != code) continue;
            VmSafe.AccountAccessKind k = a[i].kind;
            if (k != VmSafe.AccountAccessKind.DelegateCall && k != VmSafe.AccountAccessKind.Resume) continue;
            Vm.StorageAccess[] memory s = a[i].storageAccesses;
            for (uint256 j = 0; j < s.length; j++) {
                if (s[j].account == owner && s[j].isWrite && uint256(s[j].slot) == slot) n++;
            }
        }
    }

    /// @dev Writes to `slot` of the storage of `owner` by any frame, reverted ones included.
    function slotWrites(Vm.AccountAccess[] memory a, address owner, uint256 slot) internal pure returns (uint256 n) {
        for (uint256 i = 0; i < a.length; i++) {
            Vm.StorageAccess[] memory s = a[i].storageAccesses;
            for (uint256 j = 0; j < s.length; j++) {
                if (s[j].account == owner && s[j].isWrite && uint256(s[j].slot) == slot) n++;
            }
        }
    }

    /// @dev Accesses, read or write, to MODULE_SLOT and MODULE_HASH_SLOT of `acct`.
    function moduleSlotAccesses(Vm.AccountAccess[] memory a, address acct) internal pure returns (uint256) {
        return _pairAccesses(a, acct, MODULE_SLOT, MODULE_HASH_SLOT);
    }

    function pqSchemeSlotAccesses(Vm.AccountAccess[] memory a, address acct) internal pure returns (uint256) {
        return _pairAccesses(a, acct, PQ_SCHEME_SLOT, PQ_SCHEME_HASH_SLOT);
    }

    function _pairAccesses(Vm.AccountAccess[] memory a, address acct, uint256 first, uint256 second)
        private
        pure
        returns (uint256 n)
    {
        for (uint256 i = 0; i < a.length; i++) {
            Vm.StorageAccess[] memory s = a[i].storageAccesses;
            for (uint256 j = 0; j < s.length; j++) {
                if (s[j].account != acct) continue;
                uint256 slot = uint256(s[j].slot);
                if (slot == first || slot == second) n++;
            }
        }
    }

    /// @dev Every storage access to `acct`, read or write.
    function storageAccesses(Vm.AccountAccess[] memory a, address acct) internal pure returns (uint256 n) {
        for (uint256 i = 0; i < a.length; i++) {
            Vm.StorageAccess[] memory s = a[i].storageAccesses;
            for (uint256 j = 0; j < s.length; j++) {
                if (s[j].account == acct) n++;
            }
        }
    }

    /// @dev Reached logs emitted in the account's context that carry exactly these fields.
    function reachedLogs(Vm.Log[] memory logs, address acct, bytes32 calldataHash, address caller, uint256 value)
        internal
        pure
        returns (uint256 n)
    {
        bytes32 topic = keccak256("Reached(bytes32,address,uint256,uint256)");
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter != acct || logs[i].topics.length != 1 || logs[i].topics[0] != topic) continue;
            (bytes32 h, address c, uint256 v,) = abi.decode(logs[i].data, (bytes32, address, uint256, uint256));
            if (h == calldataHash && c == caller && v == value) n++;
        }
    }

    // ------------------------------------------------------------------------------------------ expectations

    /// @notice The comparison at the return from the delegation rejected the frame (spec §5.10): the call reverts
    /// with exactly BadState(), and the frame's pre-state is intact.
    /// @dev The cause is pinned by the trace: `module` ran exactly once and its write to the state word is there,
    /// recorded as reverted. A BadState() raised before the delegation fails those two checks.
    function expectGuardBadState(address acct, address module, uint8 port, string memory tag) internal {
        expectGuardBadState(acct, module, portCall(acct, port), tag);
    }

    function expectGuardBadState(address acct, address module, PortCall memory pc, string memory tag) internal {
        expectGuardBadState(acct, module, pc, STATE_SLOT, tag);
    }

    /// @dev The same, for a module whose refused write is to `slot` of the account's storage: a core slot other
    /// than the state word, checked by the core-slot transition rules of an account in PQ mode (spec §5.10).
    function expectGuardBadState(address acct, address module, PortCall memory pc, uint256 slot, string memory tag)
        internal
    {
        Photo memory before = photo(acct);
        startDiff();
        (bool ok, bytes memory ret) = send(acct, pc, 0);
        Vm.AccountAccess[] memory a = stopDiff();
        if (ok || keccak256(ret) != keccak256(errBadState())) _logObserved(tag, ok, ret);
        assertFalse(ok, string.concat(tag, ": the call succeeded, BadState() was expected"));
        assertEq(ret, errBadState(), string.concat(tag, ": revert data is not BadState()"));
        assertEq(delegateCallsTo(a, module), 1, string.concat(tag, ": the module did not run exactly once"));
        assertGe(writesByCode(a, module, acct, slot), 1, string.concat(tag, ": no write of the module in trace"));
        assertPhoto(acct, before, tag);
    }

    /// @notice The delegation was accepted: the call ends as the module ended, with the module's bytes verbatim,
    /// after exactly one DELEGATECALL to the module (spec §5.10; §8.1 points 2 and 4).
    function expectPropagated(
        address acct,
        address module,
        PortCall memory pc,
        uint256 value,
        bool reverts,
        bytes memory out,
        string memory tag
    ) internal returns (Vm.AccountAccess[] memory a) {
        startDiff();
        (bool ok, bytes memory ret) = send(acct, pc, value);
        a = stopDiff();
        if (ok == reverts || keccak256(ret) != keccak256(out)) _logObserved(tag, ok, ret);
        assertEq(ok, !reverts, string.concat(tag, ": outcome differs from the module's"));
        assertEq(ret, out, string.concat(tag, ": returndata differs from the module's bytes"));
        assertEq(delegateCallsTo(a, module), 1, string.concat(tag, ": not exactly one DELEGATECALL to the module"));
    }

    function expectPropagated(address acct, address module, uint8 port, bytes memory out, string memory tag)
        internal
        returns (Vm.AccountAccess[] memory)
    {
        return expectPropagated(acct, module, portCall(acct, port), 0, false, out, tag);
    }

    /// @dev A forbidden opcode in the relayed frame faults with empty returndata for either outer call type.
    function expectStaticSignatureFault(address acct, address module, bool useStatic, string memory tag) internal {
        Photo memory before = photo(acct);
        PortCall memory pc = portCall(acct, PORT_1271);
        bytes memory data = pc.data;
        vm.recordLogs();
        startDiff();
        (bool ok, bytes memory ret) = useStatic ? acct.staticcall{gas: HALT_GAS}(data) : acct.call{gas: HALT_GAS}(data);
        Vm.AccountAccess[] memory a = stopDiff();
        assertFalse(ok, tag);
        assertEq(ret, bytes(""), tag);
        expectCoreDelegations(a, 2, 0, tag);
        // The call is made by this contract (the port call is not impersonated).
        expectSignatureRelay(a, acct, data, address(this));
        assertEq(delegateCallsTo(a, module), 1, tag);
        assertEq(vm.getRecordedLogs().length, 0, tag);
        assertPhoto(acct, before, tag);
    }

    /// @notice A base PQ account or a locked or unanchored upgraded account refuses the EntryPoint's SEL_EXEC4337
    /// with BadState(), before reading the module record. The frame preserves its pre-state.
    function expectExec4337Closed(address acct, address module, string memory tag) internal {
        Photo memory before = photo(acct);
        startDiff();
        (bool ok, bytes memory ret) = send(acct, portCall(acct, PORT_EXEC4337), 0);
        Vm.AccountAccess[] memory a = stopDiff();
        if (ok || keccak256(ret) != keccak256(errBadState())) _logObserved(tag, ok, ret);
        assertFalse(ok, string.concat(tag, ": execute4337 succeeded, BadState() was expected"));
        assertEq(ret, errBadState(), string.concat(tag, ": revert data is not BadState()"));
        assertEq(delegateCallsTo(a, module), 0, string.concat(tag, ": execute4337 reached the module"));
        assertEq(moduleSlotAccesses(a, acct), 0, string.concat(tag, ": execute4337 read the module pair"));
        assertPhoto(acct, before, tag);
    }

    // ---------------------------------------------------------------------------------------------- flows
    //
    // Whole scenarios on an account that already holds its state word. Each one deploys its own module, installs
    // it with epoch 2 and checks the outcome. They take the account as an argument so that the kit self-test can
    // run them on the reference model, and the account tests on a forged updated account.

    /// @notice validateUserOp with LOCK kept: the module's answer comes back and the prefund that the module paid
    /// stays with the EntryPoint as the account's deposit.
    function expectValidateKept(address acct) internal {
        uint256 answer = uint256(block.timestamp + 1 days) << 160;
        StateWordPlan memory p = conformantPlan(abi.encode(answer));
        p.pay = PREFUND;
        address module = deployModule(p);
        installModule(acct, module, 2);
        Photo memory before = photo(acct);
        expectPropagated(acct, module, validateCall(acct, PREFUND), 0, false, abi.encode(answer), "prefund");
        before.balance -= PREFUND;
        before.entryPointBalance += PREFUND;
        before.deposit += PREFUND;
        assertPhoto(acct, before, "prefund");
    }

    /// @notice A spend of the module takes LOCK, a called contract reads the account back through a static
    /// isValidSignature, the module releases LOCK and returns the answer of that contract. Both delegations are
    /// accepted: a change undone before the return on the outer one, LOCK on at both ends on the callback.
    function expectSpendWithStaticCallback(address acct) internal {
        bytes memory check = abi.encodeCall(IGlauxAccount.isValidSignature, (nextWord(), randBytes(150)));
        address relay = address(new UpgradedStaticRelay(acct, check));

        StateWordPlan memory p = bumpPlan("");
        p.quiet = true;
        p.quietSelector = IGlauxAccount.isValidSignature.selector;
        p.quietOut = abi.encode(MAGIC_WORD);
        p.tempXor = LOCK;
        p.callTarget = relay;
        p.relay = true;
        address module = deployModule(p);
        installModule(acct, module, 2);

        uint256 word = stateOf(acct);
        PortCall memory pc = portCall(acct, PORT_COMPACT);
        startDiff();
        (bool ok, bytes memory ret) = send(acct, pc, 0);
        Vm.AccountAccess[] memory a = stopDiff();
        bytes memory expected = abi.encode(true, abi.encode(MAGIC_WORD));
        if (!ok || keccak256(ret) != keccak256(expected)) _logObserved("spend with callback", ok, ret);
        assertEq(delegateCallsTo(a, module), 2, "module frames: the spend and the callback");
        assertTrue(ok, "the spend of the module failed");
        assertEq(ret, expected, "the callback did not keep its outcome");
        // Counted over every frame: the release follows a sub-call that resumed (see writesByCode).
        assertEq(slotWrites(a, acct, STATE_SLOT), 2, "state writes: LOCK taken, LOCK released");
        assertEq(stateOf(acct), word + 1, "final word: LOCK off and the module's nonce change");
    }

    /// @notice During the Calls of a spend of the module, a non-static re-entry on SEL_CONFIG enters with LOCK on
    /// and returns with LOCK off: BadState() for that re-entry. Intercepted, the spend goes on and returns the
    /// record of the refusal; propagated, the spend is undone too.
    function expectReentryReleasesLock(address acct, bool intercepted) internal {
        // Outer behaviour, on the spend: take LOCK, call the account back on SEL_CONFIG, then release LOCK.
        // Inner behaviour, on SEL_CONFIG: turn LOCK off and return.
        StateWordPlan memory p = bumpPlan(FLOW_OUT);
        p.quiet = true;
        p.quietSelector = SEL_CONFIG;
        p.quietXor = LOCK;
        p.quietOut = hex"aabbcc";
        p.tempXor = LOCK;
        p.callTarget = acct;
        p.callData = abi.encodePacked(SEL_CONFIG, randBytes(50));
        p.capture = intercepted;
        p.relay = !intercepted;
        address module = deployModule(p);
        installModule(acct, module, 2);

        uint256 word = stateOf(acct);
        Photo memory before = photo(acct);
        PortCall memory pc = portCall(acct, PORT_COMPACT);
        startDiff();
        (bool ok, bytes memory ret) = send(acct, pc, 0);
        Vm.AccountAccess[] memory a = stopDiff();
        bytes memory expected = intercepted ? abi.encode(false, errBadState()) : errBadState();
        if (ok != intercepted || keccak256(ret) != keccak256(expected)) _logObserved("re-entry", ok, ret);
        assertEq(delegateCallsTo(a, module), 2, "module frames: the spend and the re-entry");
        assertEq(ok, intercepted, "outcome of the spend");
        assertEq(ret, expected, "the re-entry was not rejected with BadState()");
        if (intercepted) {
            assertEq(stateOf(acct), word + 1, "final word: LOCK off and the module's nonce change");
        } else {
            assertPhoto(acct, before, "re-entry propagated");
        }
    }

    /// @dev Upgraded accounts route SEL_EXEC4337 to A. Base PQ accounts use a module selector for execution.
    function flowUserOp(address acct) internal returns (PackedUserOperation memory op) {
        op.sender = acct;
        op.callData = abi.encodePacked(stateOf(acct) & UPGRADED != 0 ? SEL_EXEC4337 : UNKNOWN_SEL, randBytes(40));
        // verificationGasLimit and callGasLimit; fees are zero, so no prefund is due.
        op.accountGasLimits = bytes32((uint256(1_000_000) << 128) | 1_000_000);
        op.signature = randBytes(100);
    }

    function flowHandleOps(PackedUserOperation memory op) internal returns (bool ok, bytes memory ret) {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(ORIGIN, ORIGIN);
        (ok, ret) = ENTRYPOINT.call(abi.encodeCall(IEntryPoint.handleOps, (ops, payable(COINBASE))));
    }

    /// @dev A module that answers 0 to validateUserOp without touching anything and runs `p` on every other call.
    function withValidation(StateWordPlan memory p) internal pure returns (StateWordPlan memory) {
        p.quiet = true;
        p.quietSelector = IGlauxAccount.validateUserOp.selector;
        p.quietOut = abi.encode(uint256(0));
        return p;
    }

    /// @notice Through the real EntryPoint with LOCK kept: the user operation is validated and executed, and the
    /// EntryPoint nonce advances.
    function expectHandleOpsKept(address acct) internal {
        address module = deployModule(withValidation(bumpPlan(FLOW_OUT)));
        installModule(acct, module, 2);
        PackedUserOperation memory op = flowUserOp(acct);
        bytes32 userOpHash = IEntryPoint(ENTRYPOINT).getUserOpHash(op);
        uint256 word = stateOf(acct);

        vm.recordLogs();
        startDiff();
        (bool ok, bytes memory ret) = flowHandleOps(op);
        Vm.AccountAccess[] memory a = stopDiff();
        Vm.Log[] memory logs = vm.getRecordedLogs();
        if (!ok) _logObserved("handleOps", ok, ret);
        assertTrue(ok, "handleOps reverted");
        assertEq(delegateCallsTo(a, module), 2, "module frames: validation and execution");
        assertEq(executionSuccesses(logs, userOpHash, acct), 1, "UserOperationEvent with success");
        assertEq(revertReasons(logs, userOpHash, acct, errBadState()), 0, "a failed execution was recorded");
        assertEq(IEntryPoint(ENTRYPOINT).getNonce(acct, 0), 1, "EntryPoint nonce");
        assertEq(stateOf(acct), word + 1, "the execution's write did not stay");
    }

    /// @notice LOCK changed during validation: validateUserOp reverts with BadState(), the EntryPoint rejects the
    /// bundle, and nothing is left.
    function expectHandleOpsValidationChanged(address acct) internal {
        address module = deployModule(flipPlan(LOCK, abi.encode(uint256(0))));
        installModule(acct, module, 2);
        PackedUserOperation memory op = flowUserOp(acct);
        Photo memory before = photo(acct);

        startDiff();
        (bool ok, bytes memory ret) = flowHandleOps(op);
        Vm.AccountAccess[] memory a = stopDiff();
        bytes memory expected =
            abi.encodeWithSignature("FailedOpWithRevert(uint256,string,bytes)", 0, "AA23 reverted", errBadState());
        if (ok || keccak256(ret) != keccak256(expected)) _logObserved("handleOps", ok, ret);
        assertFalse(ok, "the bundle was accepted");
        assertEq(ret, expected, "the EntryPoint did not see validateUserOp revert with BadState()");
        assertEq(delegateCallsTo(a, module), 1, "module frames: the validation only");
        assertPhoto(acct, before, "validation");
    }

    /// @notice LOCK changed during execution: the execution frame reverts with BadState(), the EntryPoint records
    /// the failed execution, and the validation and its nonce stay.
    function expectHandleOpsExecutionChanged(address acct) internal {
        address module = deployModule(withValidation(flipPlan(LOCK, FLOW_OUT)));
        installModule(acct, module, 2);
        PackedUserOperation memory op = flowUserOp(acct);
        bytes32 userOpHash = IEntryPoint(ENTRYPOINT).getUserOpHash(op);
        Photo memory before = photo(acct);

        vm.recordLogs();
        startDiff();
        (bool ok, bytes memory ret) = flowHandleOps(op);
        Vm.AccountAccess[] memory a = stopDiff();
        Vm.Log[] memory logs = vm.getRecordedLogs();
        if (!ok) _logObserved("handleOps", ok, ret);
        assertTrue(ok, "handleOps reverted: a failed execution must not reject the bundle");
        assertEq(delegateCallsTo(a, module), 2, "module frames: validation and execution");
        assertEq(revertReasons(logs, userOpHash, acct, errBadState()), 1, "execution not recorded as BadState()");
        assertEq(executionSuccesses(logs, userOpHash, acct), 0, "the execution was recorded as successful");
        // The execution frame is undone; the validation and its nonce stay.
        before.entryPointNonce += 1;
        assertPhoto(acct, before, "execution");
    }

    /// @dev UserOperationEvent logs of the EntryPoint for this operation whose success flag is true.
    function executionSuccesses(Vm.Log[] memory logs, bytes32 userOpHash, address acct)
        internal
        pure
        returns (uint256 n)
    {
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter != ENTRYPOINT || logs[i].topics.length != 4) continue;
            if (logs[i].topics[0] != USER_OPERATION_EVENT || logs[i].topics[1] != userOpHash) continue;
            if (logs[i].topics[2] != bytes32(uint256(uint160(acct)))) continue;
            (, bool success,,) = abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
            if (success) n++;
        }
    }

    /// @dev UserOperationRevertReason logs of the EntryPoint for this operation that carry exactly `reason`.
    function revertReasons(Vm.Log[] memory logs, bytes32 userOpHash, address acct, bytes memory reason)
        internal
        pure
        returns (uint256 n)
    {
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter != ENTRYPOINT || logs[i].topics.length != 3) continue;
            if (logs[i].topics[0] != USER_OPERATION_REVERT_REASON || logs[i].topics[1] != userOpHash) continue;
            if (logs[i].topics[2] != bytes32(uint256(uint160(acct)))) continue;
            (, bytes memory got) = abi.decode(logs[i].data, (uint256, bytes));
            if (keccak256(got) == keccak256(reason)) n++;
        }
    }

    // ------------------------------------------------------------------------------- first-update depth fixture

    /// @dev What the innermost level of UpgradeDepthModule returns after its write.
    bytes32 internal constant FX_DELIVERED = keccak256("fixture.upgradeDepth.delivered");
    uint8 internal constant FX_PROPAGATE = 0;
    uint8 internal constant FX_INTERCEPT = 1;

    /// @notice The call that reaches UpgradeDepthModule through the unknown branch and makes it re-enter the
    /// account `reentries` times before the innermost level turns UPGRADED on.
    function fxCall(uint8 reentries, uint8 mode) internal view returns (PortCall memory) {
        return PortCall(address(this), abi.encodePacked(UNKNOWN_SEL, reentries, mode));
    }

    /// @dev Returndata of the outermost level in intercept mode: the level next to the innermost one returns
    /// abi.encode(innerOk, innerRet), and each level above it wraps a successful re-entry.
    function fxInterceptOut(uint8 reentries, bool innerOk, bytes memory innerRet)
        internal
        pure
        returns (bytes memory out)
    {
        out = abi.encode(innerOk, innerRet);
        for (uint256 i = 1; i < reentries; i++) {
            out = abi.encode(true, out);
        }
    }

    /// @notice A first update delivered from inside a delegation to the module is refused (spec §8.1 point 5):
    /// the return of the innermost delegation gives BadState(), and UPGRADED stays off.
    /// @dev With no re-entry, or in propagate mode, the outermost call reverts with exactly BadState(). In
    /// intercept mode with at least one re-entry the outer levels survive and the outermost call returns the
    /// nested record of the refusal. The trace must show `reentries + 1` frames of the module and exactly one
    /// write to the state word, the delivery.
    function expectNestedDeliveryRefused(address acct, address fx, uint8 reentries, uint8 mode, string memory tag)
        internal
    {
        Photo memory before = photo(acct);
        PortCall memory pc = fxCall(reentries, mode);
        startDiff();
        (bool ok, bytes memory ret) = send(acct, pc, 0);
        Vm.AccountAccess[] memory a = stopDiff();
        bool survives = mode == FX_INTERCEPT && reentries > 0;
        bytes memory expected = survives ? fxInterceptOut(reentries, false, errBadState()) : errBadState();
        if (ok != survives || keccak256(ret) != keccak256(expected)) _logObserved(tag, ok, ret);
        assertEq(ok, survives, string.concat(tag, ": outcome of the outermost call"));
        assertEq(ret, expected, string.concat(tag, ": returndata of the outermost call"));
        assertEq(delegateCallsTo(a, fx), uint256(reentries) + 1, string.concat(tag, ": module frames in trace"));
        assertEq(writesByCode(a, fx, acct, STATE_SLOT), 1, string.concat(tag, ": delivery writes in trace"));
        assertPhoto(acct, before, tag);
        assertEq(stateOf(acct) & UPGRADED, 0, string.concat(tag, ": UPGRADED is on"));
    }

    // ------------------------------------------------------------------------------------------- curve votes

    /// @notice The digest that the key of slot `i` signs for the base digest `dF` of a family (spec §5.7).
    function voteDigest(BBirth memory b, uint8 i, bytes32 dF) internal pure returns (bytes32) {
        if (!PER_SLOT_VOTE) return dF;
        return wrapFor(b.acct, keccak256(abi.encode(VOTE_TYPEHASH, dF, i, slotHashOf(b.keys[i]))));
    }

    /// @notice validUntil(5) || CurveOpening || CurveSig(i0) || CurveSig(i1), each key signing its vote on `dF`.
    /// The whole ERC-1271 signature, the ordinary prefix of a 4337 signature, and the head of a spend body.
    function curveVotes(BBirth memory b, uint8 i0, uint8 i1, uint40 validUntil, bytes32 dF)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(
            validUntil,
            curveOpeningOf(b, i0, i1),
            signCurve(b.keys[i0], b.acct, voteDigest(b, i0, dF)),
            signCurve(b.keys[i1], b.acct, voteDigest(b, i1, dF))
        );
    }

    /// @dev Base digest of the Spend family (spec §5.7).
    function spendDigest(address acct, uint64 nonce, uint40 validUntil, ECall[] memory cs)
        internal
        view
        returns (bytes32)
    {
        return wrapFor(
            acct, keccak256(abi.encode(SPEND_TYPEHASH, block.chainid, nonce, validUntil, GlauxRef.callsHash(cs)))
        );
    }

    /// @notice SEL_SPEND || validUntil || CurveOpening || CurveSig || CurveSig || Calls, signed by slots 0 and 1.
    function spendCalldata(BBirth memory b, uint64 nonce, uint40 validUntil, ECall[] memory cs)
        internal
        view
        returns (bytes memory)
    {
        return abi.encodePacked(
            SEL_SPEND,
            sigPrefix(b, 0, 1, validUntil, spendVote(b.acct, block.chainid, nonce, validUntil, GlauxRef.callsHash(cs))),
            GlauxEncoder.calls(cs)
        );
    }

    /// @dev Records what the account answered, so that a red run shows the observed outcome next to the expected.
    function _logObserved(string memory tag, bool ok, bytes memory ret) internal {
        emit log_named_string("case", tag);
        emit log_named_string("observed outcome", ok ? "success" : "revert");
        emit log_named_bytes("observed returndata", ret);
    }

    // ------------------------------------------------------------------------------------------------ bytes

    function randBytes(uint256 len) internal returns (bytes memory out) {
        Rng memory r = rng;
        out = GlauxGen.randBytes(r, len);
        rng = r;
    }
}
