// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {BirthKit} from "../base/BirthKit.sol";
import {ReplayJson as J, JDoc, ReplayFormat} from "./ReplayJson.sol";
import {CoreFrames} from "../lib/CoreFrames.sol";
import {
    PQ_SCHEME_SLOT,
    PQ_SCHEME_HASH_SLOT,
    INIT_POLICY_SLOT,
    SEL_LAYOUT,
    SEL_UPGRADE
} from "../../src/lib/GlauxConstants.sol";

/// @dev The replay could not rebuild the declared world: `cause` names the check, `account` the declared account.
error ReplayReconstruction(string cause, address account);
/// @dev The declared world uses something the replay has no faithful stand-in for.
error ReplayUnsupported(string what, address account);
/// @dev The state diff of the real call does not have the shape the trace reader assumes.
error ReplayTrace(string what, uint256 index);

/// @dev The getters of EntryPoint v0.7 used to check its deposits and nonces.
interface IEntryPointState {
    function deposits(address account)
        external
        view
        returns (uint256 deposit, bool staked, uint112 stake, uint32 unstakeDelaySec, uint48 withdrawTime);

    function getNonce(address sender, uint192 key) external view returns (uint256 nonce);
}

/// @dev The state setters and getters of test/base/fixtures/Erc20Fixture.sol.
interface IErc20FixtureState {
    function fixtureSetMode(uint8 mode) external;
    function fixtureSetBalance(address holder, uint256 amount) external;
    function fixtureSetAllowance(address owner, address spender, uint256 amount) external;
    function balanceOf(address holder) external view returns (uint256);
    function allowance(address owner, address spender) external view returns (uint256);
}

/// @dev One frame of the real call tree as the comparison sees it: the frames the model lists, in pre-order. `kind` is
/// the VmSafe.AccountAccessKind value; `failed` is true when the frame or an ancestor reverted.
struct RpFrame {
    uint256 kind;
    address sender;
    address to;
    address code;
    uint256 value;
    bytes input;
    bool failed;
    uint256 depth;
    bytes deployed;
    uint256 parent;
    bool localFailed;
    bool masked;
}

/// @dev One SSTORE to a glaux account, with the index of the modelled frame it belongs to.
struct RpWrite {
    uint256 frame;
    address account;
    bytes32 slot;
    bytes32 value;
    bool reverted;
}

/// @dev The replayed action and what the real call did.
struct RpRun {
    address sender;
    address to;
    uint256 value;
    uint256 gas;
    bytes data;
    bool ok;
    bytes ret;
    Vm.Log[] logs;
    RpFrame[] frames;
    uint256 nFrames;
    RpWrite[] writes;
    uint256 nWrites;
    bool anyReverted;
    bool nestedEmitter;
    address[] cloneAccounts;
    bool rebuild;
    uint256 probe;
    address target;
}

/// @dev The declared accounts of one world object: address, kind index in KINDS, node of the entry.
struct RpDecl {
    address[] addr;
    uint256[] kind;
    uint256[] node;
}

struct RpExpected {
    RpDecl world;
    bool ok;
    bytes ret;
    RpFrame[] frames;
    RpWrite[] writes;
    bytes32[2][] initialModules;
    uint256[] events;
    uint256[] calls;
}

struct RpDelta {
    JDoc beforeDoc;
    RpDecl beforeWorld;
    JDoc afterDoc;
    RpDecl afterWorld;
}

struct RpVerdict {
    string mismatch;
    string cause;
    uint256 unverified;
}

/// @dev A comparison in progress. `post` false: the reconstruction check, which reverts ReplayReconstruction at the
/// first difference. `post` true: the comparison after the action, which keeps the first difference in `mismatch`.
struct RpCheck {
    bool post;
    string mismatch;
}

/// @dev The open frames of the real call tree while the state diff is read.
struct RpStack {
    uint256[] depth;
    uint256[] frame;
    address[] ctx;
    address[] code;
    bool[] drop;
    bool[] readOnly;
    uint256 sp;
}

/// @notice Rebuilds the supported model world and compares the observations described in CorpusReplay.t.sol.
abstract contract ReplayEngine is BirthKit {
    using J for JDoc;

    string internal constant KINDS = "none,eoa,glaux_account,glaux_impl,glaux_entry,nick,entrypoint,sender_creator,"
        "p256_soft,slh_verifier,erc20,erc721,erc1155,erc777,router,reverter,caller,module,"
        "core_module,glaux_cold,glaux_checks";
    uint256 internal constant K_NONE = 0;
    uint256 internal constant K_EOA = 1;
    uint256 internal constant K_GLAUX = 2;
    uint256 internal constant K_IMPL = 3;
    uint256 internal constant K_ENTRY = 4;
    uint256 internal constant K_NICK = 5;
    uint256 internal constant K_EP = 6;
    uint256 internal constant K_SENDER_CREATOR = 7;
    uint256 internal constant K_P256 = 8;
    uint256 internal constant K_SLH = 9;
    uint256 internal constant K_ERC20 = 10;
    uint256 internal constant K_ROUTER = 14;
    uint256 internal constant K_REVERTER = 15;
    uint256 internal constant K_CALLER = 16;
    uint256 internal constant K_MODULE = 17;
    uint256 internal constant K_CORE_MODULE = 18;
    uint256 internal constant K_COLD = 19;
    uint256 internal constant K_CHECKS = 20;

    string internal constant ACCOUNT_KEYS = "kind,balance,nonce,codeSize,codeHash,storage,fixture";
    string internal constant EXPECTED_KEYS = "status,returndata,error,post,events,frames,writes,userOps";
    string internal constant CONTEXT_KEYS = "chainId,number,timestamp,basefee,coinbase,prevrandao,gasprice";
    string internal constant FRAME_KEYS =
        "depth,kind,sender,to,codeAddress,value,input,status,output,unmodelledInputWords";
    string internal constant ERRORS = "BadState,BadEncoding,BadConfig,BadAuth,Expired,Overflow,Duplicate,NoModule";

    string internal constant ERC20_ARTIFACT = "Erc20Fixture.sol:Erc20Fixture";
    string internal constant REVERTER_ARTIFACT = "ReverterFixture.sol:ReverterFixture";
    string internal constant CALLER_ARTIFACT = "CallerFixture.sol:CallerFixture";
    string internal constant MODULE_ARTIFACT = "ModuleFixture.sol:ModuleFixture";
    string internal constant CORE_MODULE_ARTIFACT = "ModuleFixture.sol:CoreModuleFixture";

    /// @dev UserOperationEvent of EntryPoint v0.7; data words: nonce, success, actualGasCost, actualGasUsed.
    bytes32 internal constant USER_OP_EVENT =
        keccak256("UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)");
    bytes4 internal constant SEL_HANDLE_OPS = 0x765e827f;
    bytes4 internal constant SEL_INNER_HANDLE_OP = 0x0042dc53;

    uint256 internal constant U_FRAME_OUTPUT = 1;
    uint256 internal constant U_FRAME_STATUS = 2;
    uint256 internal constant U_EVENTS = 4;
    uint256 internal constant U_USER_OPS = 8;

    // Causes of a reconstruction or post-state difference.
    string internal constant C_NOT_CLONE = "declared clone code is not the clone runtime of the implementation";
    string internal constant C_CLONE_MISSING = "clone missing";
    string internal constant C_CLONE_CODE = "clone code differs from the declared code";
    string internal constant C_CODELESS = "code present at a codeless account";
    string internal constant C_CONTRACT = "contract missing";
    string internal constant C_BALANCE = "balance differs from the declared state";
    string internal constant C_NONCE = "nonce differs from the declared state";
    string internal constant C_STORAGE = "storage differs from the declared state at slot ";

    // Probes of the reconstruction tests: changes made to `target` right after the build (1-5) or right after the
    // action (POST_PROBE + 1-5).
    uint256 internal constant P_CODE = 1;
    uint256 internal constant P_MISSING = 2;
    uint256 internal constant P_STORAGE = 3;
    uint256 internal constant P_BALANCE = 4;
    uint256 internal constant P_NONCE = 5;
    uint256 internal constant POST_PROBE = 10;

    function setUp() public virtual override {
        super.setUp();
        installEntry();
        vm.label(SLH_VERIFIER_ADDR, "GlauxSlhVerifier");
    }

    // =========================================================================================== world

    /// @notice The accounts of the world object `world`, with the component and fixed-address rules of the model.
    function _declare(JDoc memory d, uint256 world) internal pure returns (RpDecl memory w) {
        d.requireKeys(world, "components,accounts");
        bool splitCore = _checkComponents(d, d.get(world, "components"));
        w.node = d.members(d.get(world, "accounts"));
        w.addr = new address[](w.node.length);
        w.kind = new uint256[](w.node.length);
        uint256 fixedSeen;
        for (uint256 i; i < w.node.length; ++i) {
            uint256 n = w.node[i];
            w.addr[i] = d.keyAddr(n);
            bool runtime = d.find(n, "runtimeCode") != J.NONE;
            d.requireKeys(n, runtime ? string.concat(ACCOUNT_KEYS, ",runtimeCode") : ACCOUNT_KEYS);
            w.kind[i] = d.enumAt(d.get(n, "kind"), KINDS);
            if (_placement(w.addr[i], w.kind[i], splitCore)) fixedSeen++;
        }
        if (fixedSeen != (splitCore ? 9 : 7)) revert ReplayFormat("world.fixedAccounts", d.start[world]);
    }

    function _checkComponents(JDoc memory d, uint256 comp) private pure returns (bool splitCore) {
        splitCore = d.find(comp, "cold") != J.NONE;
        d.requireKeys(
            comp, splitCore ? "impl,entry,p256Soft,slhVerifier,cold,checks" : "impl,entry,p256Soft,slhVerifier"
        );
        if (
            d.getAddr(comp, "impl") != IMPL_ADDR || d.getAddr(comp, "entry") != ENTRY_ADDR
                || d.getAddr(comp, "p256Soft") != P256_SOFT_ADDR || d.getAddr(comp, "slhVerifier") != SLH_VERIFIER_ADDR
                || (splitCore && (d.getAddr(comp, "cold") != COLD_ADDR || d.getAddr(comp, "checks") != CHECKS_ADDR))
        ) revert ReplayUnsupported("component outside its base address", address(0));
    }

    function _validateWorld(JDoc memory d, RpDecl memory w) private pure {
        for (uint256 i; i < w.node.length; ++i) {
            _validateAccount(d, w, i);
        }
    }

    function _validateAccount(JDoc memory d, RpDecl memory w, uint256 i) private pure {
        uint256 n = w.node[i];
        uint256 k = w.kind[i];
        _validateDescriptor(d, n, k);
        _validateStorageShape(d, n, k);
        _validateFixture(d, w, k, d.get(n, "fixture"));
    }

    /// @dev Split from _validateAccount to keep the legacy pipeline within the stack limit.
    function _validateDescriptor(JDoc memory d, uint256 n, uint256 k) private pure {
        uint256 code = d.find(n, "runtimeCode");
        uint256 balance = d.getUint(n, "balance", 256);
        uint256 nonce = d.getUint(n, "nonce", 64);
        uint256 size = d.getUint(n, "codeSize", 64);
        bytes32 hash = d.getB32(n, "codeHash");
        if (k == K_NONE && (balance != 0 || nonce != 0 || size != 0 || hash != 0)) {
            revert ReplayFormat("world.none", d.start[n]);
        }
        if (k == K_EOA && (size != 0 || hash != keccak256(""))) revert ReplayFormat("world.eoa", d.start[n]);
        if (k > K_EOA && size == 0) revert ReplayFormat("world.codeSize", d.start[n]);
        if (code != J.NONE) {
            bytes memory runtime = d.bytesAt(code);
            if (runtime.length != size || (k != K_NONE && keccak256(runtime) != hash)) {
                revert ReplayFormat("world.runtimeCode", d.start[code]);
            }
        }
    }

    function _validateStorageShape(JDoc memory d, uint256 n, uint256 k) private pure {
        uint256[] memory slots = d.members(d.get(n, "storage"));
        if (k != K_GLAUX && slots.length != 0) {
            uint256 fx = d.get(n, "fixture");
            if (
                k != K_MODULE || !d.isStr(d.get(fx, "behavior"), "write") || slots.length != 1
                    || d.keyUint(slots[0], 256) != d.getUint(fx, "slot", 256)
            ) revert ReplayFormat("world.storage", d.start[n]);
        }
        for (uint256 j; j < slots.length; ++j) {
            d.keyUint(slots[j], 256);
            d.uintAt(slots[j], 256);
        }
    }

    function _validateFixture(JDoc memory d, RpDecl memory w, uint256 k, uint256 n) private pure {
        if (k == K_GLAUX) {
            d.requireKeys(n, "impl");
            d.getAddr(n, "impl");
        } else if (k == K_EP || k == K_ERC20) {
            _validateLedger(d, w, k, n);
        } else if (_isModuleKind(k)) {
            d.requireKeys(
                n,
                k == K_CORE_MODULE
                    ? "behavior,slot,value,revertData,layout,layoutRevert"
                    : "behavior,slot,value,revertData"
            );
            d.enumAt(d.get(n, "behavior"), "echo,write,revert");
            d.getUint(n, "slot", 256);
            d.getUint(n, "value", 256);
            d.getBytes(n, "revertData");
            if (k == K_CORE_MODULE) {
                d.getBytes(n, "layout");
                d.boolAt(d.get(n, "layoutRevert"));
            }
        } else if (k == K_CALLER) {
            d.requireKeys(n, "target,data,value,mode");
            _requireDeclared(w, d.getAddr(n, "target"), "fixture.target");
            d.getBytes(n, "data");
            d.getUint(n, "value", 256);
            d.enumAt(d.get(n, "mode"), "bubble,catch");
        } else if (k == K_REVERTER) {
            d.requireKeys(n, "revertData");
            d.getBytes(n, "revertData");
        } else {
            d.requireKeys(n, "");
        }
    }

    function _validateLedger(JDoc memory d, RpDecl memory w, uint256 k, uint256 n) private pure {
        bool ep = k == K_EP;
        d.requireKeys(n, ep ? "deposits,nonces" : "mode,balances,allowances");
        if (!ep) d.enumAt(d.get(n, "mode"), "revert,false");
        uint256[] memory first = d.members(d.get(n, ep ? "deposits" : "balances"));
        for (uint256 i; i < first.length; ++i) {
            _requireDeclared(w, d.keyAddr(first[i]), "fixture.holder");
            if (ep) _depositOf(d, first[i]);
            else d.uintAt(first[i], 256);
        }
        uint256[] memory second = d.members(d.get(n, ep ? "nonces" : "allowances"));
        for (uint256 i; i < second.length; ++i) {
            _requireDeclared(w, d.keyAddr(second[i]), "fixture.holder");
            _validateLedgerEntries(d, w, ep, second[i]);
        }
    }

    function _validateLedgerEntries(JDoc memory d, RpDecl memory w, bool ep, uint256 holder) private pure {
        uint256[] memory entries = d.members(holder);
        for (uint256 j; j < entries.length; ++j) {
            if (ep) d.keyUint(entries[j], 192);
            else _requireDeclared(w, d.keyAddr(entries[j]), "fixture.spender");
            d.uintAt(entries[j], 256);
        }
    }

    function _requireDeclared(RpDecl memory w, address a, string memory rule) private pure {
        if (_indexOf(w.addr, a) == J.NONE) revert ReplayFormat(rule, 0);
    }

    /// @dev True for a fixed account. A fixed kind away from its address, a fixed address with another
    /// kind, and the four token and router kinds have no stand-in here.
    function _placement(address a, uint256 k, bool splitCore) private pure returns (bool) {
        address home = _home(k);
        bool fixedAddr = a == IMPL_ADDR || a == ENTRY_ADDR || a == P256_SOFT_ADDR || a == SLH_VERIFIER_ADDR || a == NICK
            || a == ENTRYPOINT || a == SENDER_CREATOR || a == COLD_ADDR || a == CHECKS_ADDR;
        if (!splitCore && (a == COLD_ADDR || a == CHECKS_ADDR)) revert ReplayUnsupported("undeclared component", a);
        if (home != address(0) && home != a) revert ReplayUnsupported("fixed kind away from its address", a);
        if (fixedAddr && home != a) revert ReplayUnsupported("fixed address with another kind", a);
        if (k >= K_ERC20 + 1 && k <= K_ROUTER) revert ReplayUnsupported("kind without a replay fixture", a);
        return fixedAddr;
    }

    function _home(uint256 k) private pure returns (address) {
        if (k == K_IMPL) return IMPL_ADDR;
        if (k == K_ENTRY) return ENTRY_ADDR;
        if (k == K_P256) return P256_SOFT_ADDR;
        if (k == K_SLH) return SLH_VERIFIER_ADDR;
        if (k == K_NICK) return NICK;
        if (k == K_EP) return ENTRYPOINT;
        if (k == K_SENDER_CREATOR) return SENDER_CREATOR;
        if (k == K_COLD) return COLD_ADDR;
        if (k == K_CHECKS) return CHECKS_ADDR;
        return address(0);
    }

    function _isModuleKind(uint256 k) private pure returns (bool) {
        return k == K_MODULE || k == K_CORE_MODULE;
    }

    /// @notice Rebuilds every declared account of `w`. Deploy fixture code first for clone hash translation.
    function _build(JDoc memory d, RpDecl memory w) internal {
        for (uint256 i; i < w.addr.length; ++i) {
            uint256 k = w.kind[i];
            if (k > K_GLAUX && _home(k) == address(0)) _buildFixtureCode(d, w.node[i], w.addr[i], k);
        }
        for (uint256 i; i < w.addr.length; ++i) {
            _buildAccount(d, w, i);
        }
    }

    function _buildFixtureCode(JDoc memory d, uint256 e, address a, uint256 k) private {
        uint256 runtime = d.find(e, "runtimeCode");
        if (runtime != J.NONE) {
            vm.etch(a, d.bytesAt(runtime));
            return;
        }
        uint256 fx = d.get(e, "fixture");
        if (_isModuleKind(k)) _buildModule(d, fx, a, k == K_CORE_MODULE);
        else if (k == K_ERC20) deployCodeTo(ERC20_ARTIFACT, a);
        else if (k == K_REVERTER) deployCodeTo(REVERTER_ARTIFACT, abi.encode(d.getBytes(fx, "revertData")), a);
        else if (k == K_CALLER) _buildCaller(d, fx, a);
    }

    function _buildAccount(JDoc memory d, RpDecl memory w, uint256 i) private {
        uint256 e = w.node[i];
        address a = w.addr[i];
        uint256 k = w.kind[i];
        uint256 fx = d.get(e, "fixture");
        if (k == K_GLAUX) {
            _buildClone(d, w, e, a);
        } else if (k == K_EP) {
            _buildEntryPoint(d, fx);
        } else if (k == K_ERC20) {
            _buildErc20(d, fx, a);
        } else if (k == K_MODULE && d.isStr(d.get(fx, "behavior"), "write")) {
            bytes32 slot = bytes32(d.getUint(fx, "slot", 256));
            vm.store(a, slot, _slot(d, e, slot));
        }
        vm.deal(a, d.getUint(e, "balance", 256));
        vm.setNonceUnsafe(a, uint64(d.getUint(e, "nonce", 64)));
    }

    function _buildClone(JDoc memory d, RpDecl memory w, uint256 e, address a) private {
        uint256 fx = d.get(e, "fixture");
        d.requireKeys(fx, "impl");
        bytes memory runtime = cloneRuntime(IMPL_ADDR);
        if (
            d.getAddr(fx, "impl") != IMPL_ADDR || d.getUint(e, "codeSize", 64) != runtime.length
                || d.getB32(e, "codeHash") != keccak256(runtime)
        ) revert ReplayReconstruction(C_NOT_CLONE, a);
        vm.etch(a, runtime);
        uint256[] memory slots = d.members(d.get(e, "storage"));
        for (uint256 j; j < slots.length; ++j) {
            bytes32 slot = bytes32(d.keyUint(slots[j], 256));
            bytes32 value = bytes32(d.uintAt(slots[j], 256));
            value = _storageValue(d, w, e, slot, value);
            vm.store(a, slot, value);
        }
    }

    function _slot(JDoc memory d, uint256 account, bytes32 slot) internal pure returns (bytes32) {
        uint256[] memory slots = d.members(d.get(account, "storage"));
        for (uint256 i; i < slots.length; ++i) {
            if (d.keyUint(slots[i], 256) == uint256(slot)) return bytes32(d.uintAt(slots[i], 256));
        }
        return 0;
    }

    /// @dev Translate only a hash that names the fixture at the address in the corresponding module record.
    function _moduleHash(JDoc memory d, RpDecl memory w, bytes32 moduleWord, bytes32 hash)
        internal
        view
        returns (bytes32)
    {
        address module = address(uint160(uint256(moduleWord)));
        if (module == address(0) || hash == 0) return hash;
        uint256 i = _indexOf(w.addr, module);
        if (i == J.NONE || !_isModuleKind(w.kind[i]) || d.getB32(w.node[i], "codeHash") != hash) return hash;
        return module.codehash;
    }

    function _buildModule(JDoc memory d, uint256 fx, address a, bool core) private {
        uint8 behavior = uint8(d.enumAt(d.get(fx, "behavior"), "echo,write,revert"));
        uint256 slot = d.getUint(fx, "slot", 256);
        uint256 value = d.getUint(fx, "value", 256);
        bytes memory data = d.getBytes(fx, "revertData");
        if (core) {
            bytes memory layout = d.getBytes(fx, "layout");
            bool layoutRevert = d.boolAt(d.get(fx, "layoutRevert"));
            bytes memory args = abi.encode(behavior, slot, value, data, layout, layoutRevert);
            deployCodeTo(CORE_MODULE_ARTIFACT, args, a);
        } else {
            deployCodeTo(MODULE_ARTIFACT, abi.encode(behavior, slot, value, data), a);
        }
    }

    function _buildCaller(JDoc memory d, uint256 fx, address a) private {
        d.requireKeys(fx, "target,data,value,mode");
        uint256 mode = d.enumAt(d.get(fx, "mode"), "bubble,catch");
        bytes memory args =
            abi.encode(d.getAddr(fx, "target"), d.getBytes(fx, "data"), d.getUint(fx, "value", 256), uint8(mode));
        deployCodeTo(CALLER_ARTIFACT, args, a);
    }

    function _buildErc20(JDoc memory d, uint256 fx, address a) private {
        d.requireKeys(fx, "mode,balances,allowances");
        IErc20FixtureState t = IErc20FixtureState(a);
        t.fixtureSetMode(uint8(d.enumAt(d.get(fx, "mode"), "revert,false")));
        uint256[] memory bal = d.members(d.get(fx, "balances"));
        for (uint256 j; j < bal.length; ++j) {
            t.fixtureSetBalance(d.keyAddr(bal[j]), d.uintAt(bal[j], 256));
        }
        uint256[] memory owners = d.members(d.get(fx, "allowances"));
        for (uint256 o; o < owners.length; ++o) {
            uint256[] memory sp = d.members(owners[o]);
            for (uint256 s; s < sp.length; ++s) {
                t.fixtureSetAllowance(d.keyAddr(owners[o]), d.keyAddr(sp[s]), d.uintAt(sp[s], 256));
            }
        }
    }

    function _buildEntryPoint(JDoc memory d, uint256 fx) private {
        d.requireKeys(fx, "deposits,nonces");
        uint256[] memory dep = d.members(d.get(fx, "deposits"));
        for (uint256 j; j < dep.length; ++j) {
            _setDeposit(d.keyAddr(dep[j]), _depositOf(d, dep[j]));
        }
        uint256[] memory holders = d.members(d.get(fx, "nonces"));
        for (uint256 h; h < holders.length; ++h) {
            uint256[] memory keys = d.members(holders[h]);
            for (uint256 k; k < keys.length; ++k) {
                _setEpNonce(d.keyAddr(holders[h]), d.keyUint(keys[k], 192), d.uintAt(keys[k], 256));
            }
        }
    }

    /// @dev DepositInfo of the model: (deposit, staked, stake, unstakeDelaySec, withdrawTime).
    function _depositOf(JDoc memory d, uint256 node) private pure returns (uint256[5] memory v) {
        uint256[] memory f = d.items(node);
        if (f.length != 5) revert ReplayFormat("deposit.length", d.start[node]);
        v[0] = d.uintAt(f[0], 256);
        if (d.boolAt(f[1])) v[1] = 1;
        v[2] = d.uintAt(f[2], 112);
        v[3] = d.uintAt(f[3], 32);
        v[4] = d.uintAt(f[4], 48);
    }

    /// @dev EntryPoint v0.7 storage: deposits at slot 0 (deposit, then staked | stake | unstakeDelaySec |
    /// withdrawTime packed in the next word), nonceSequenceNumber at slot 1. The getter reads it back.
    function _setDeposit(address holder, uint256[5] memory v) private {
        bytes32 base = keccak256(abi.encode(holder, uint256(0)));
        vm.store(ENTRYPOINT, base, bytes32(v[0]));
        vm.store(ENTRYPOINT, bytes32(uint256(base) + 1), bytes32(v[1] | (v[2] << 8) | (v[3] << 120) | (v[4] << 152)));
        if (!_depositIs(holder, v)) revert ReplayUnsupported("EntryPoint deposit layout", holder);
    }

    function _depositIs(address holder, uint256[5] memory v) internal view returns (bool) {
        (uint256 dep, bool staked, uint112 stake, uint32 delay, uint48 until) =
            IEntryPointState(ENTRYPOINT).deposits(holder);
        bool stakedWant = v[1] != 0;
        return dep == v[0] && staked == stakedWant && stake == v[2] && delay == v[3] && until == v[4];
    }

    function _setEpNonce(address holder, uint256 key, uint256 seq) private {
        bytes32 slot = keccak256(abi.encode(key, keccak256(abi.encode(holder, uint256(1)))));
        vm.store(ENTRYPOINT, slot, bytes32(seq));
        if (!_epNonceIs(holder, key, seq)) revert ReplayUnsupported("EntryPoint nonce layout", holder);
    }

    function _epNonceIs(address holder, uint256 key, uint256 seq) internal view returns (bool) {
        return IEntryPointState(ENTRYPOINT).getNonce(holder, uint192(key)) == ((key << 64) | seq);
    }

    // ===================================================================================== world checks

    /// @notice Every declared account of `w` against the real state: code, balance, nonce, storage and the fixture
    /// state that the replay can read. Pre mode reverts at the first difference; post mode keeps it.
    function _checkWorld(JDoc memory d, RpDecl memory w, RpCheck memory c) internal view {
        for (uint256 i; i < w.addr.length; ++i) {
            if (_failed(c)) return;
            _checkAccount(d, w, i, c);
        }
    }

    function _checkAccount(JDoc memory d, RpDecl memory w, uint256 i, RpCheck memory c) private view {
        uint256 e = w.node[i];
        address a = w.addr[i];
        uint256 k = w.kind[i];
        if (!_checkCode(d, e, a, k, c)) return;
        if (a.balance != d.getUint(e, "balance", 256)) {
            _bad(c, C_BALANCE, a);
            return;
        }
        if (vm.getNonce(a) != d.getUint(e, "nonce", 64)) {
            _bad(c, C_NONCE, a);
            return;
        }
        if (k == K_GLAUX) {
            _checkStorage(d, w, i, c);
        } else if (k == K_MODULE && d.isStr(d.get(d.get(e, "fixture"), "behavior"), "write")) {
            bytes32 slot = bytes32(d.getUint(d.get(e, "fixture"), "slot", 256));
            if (vm.load(a, slot) != _slot(d, e, slot)) _bad(c, string.concat(C_STORAGE, vm.toString(slot)), a);
        } else if (k == K_EP) {
            _checkEntryPoint(d, d.get(e, "fixture"), c);
        } else if (k == K_ERC20) {
            _checkErc20(d, d.get(e, "fixture"), a, c);
        } else if (k == K_CORE_MODULE) {
            _checkCoreLayout(d, d.get(e, "fixture"), a, c);
        }
    }

    function _checkCoreLayout(JDoc memory d, uint256 fx, address a, RpCheck memory c) private view {
        (bool ok, bytes memory reply) = a.staticcall(abi.encodePacked(SEL_LAYOUT));
        if (ok == d.boolAt(d.get(fx, "layoutRevert")) || keccak256(reply) != keccak256(d.getBytes(fx, "layout"))) {
            _bad(c, "core module layout reply differs", a);
        }
    }

    function _checkCode(JDoc memory d, uint256 e, address a, uint256 k, RpCheck memory c) private view returns (bool) {
        uint256 size = a.code.length;
        if (k == K_NONE || k == K_EOA) {
            if (size == 0) return true;
            _bad(c, C_CODELESS, a);
            return false;
        }
        if (k == K_GLAUX) {
            if (size == 0) {
                _bad(c, C_CLONE_MISSING, a);
                return false;
            }
            if (size != d.getUint(e, "codeSize", 64) || a.codehash != d.getB32(e, "codeHash")) {
                _bad(c, C_CLONE_CODE, a);
                return false;
            }
            return true;
        }
        if (size == 0) {
            _bad(c, C_CONTRACT, a);
            return false;
        }
        if (
            d.find(e, "runtimeCode") != J.NONE
                && (size != d.getUint(e, "codeSize", 64) || a.codehash != d.getB32(e, "codeHash"))
        ) {
            _bad(c, "runtime code differs from the declared code", a);
            return false;
        }
        return true;
    }

    /// @dev Check the declared slots of a clone and require zero for any omitted slot of the account layout.
    /// Other slots are compared through the recorded SSTOREs.
    function _checkStorage(JDoc memory d, RpDecl memory w, uint256 i, RpCheck memory c) private view {
        uint256 e = w.node[i];
        address a = w.addr[i];
        uint256 st = d.get(e, "storage");
        uint256[] memory slots = d.members(st);
        for (uint256 j; j < slots.length; ++j) {
            bytes32 slot = bytes32(d.keyUint(slots[j], 256));
            bytes32 want = bytes32(d.uintAt(slots[j], 256));
            want = _storageValue(d, w, e, slot, want);
            if (vm.load(a, slot) != want) {
                _bad(c, string.concat(C_STORAGE, vm.toString(slot)), a);
                return;
            }
        }
        uint256[8] memory known = [
            STATE_SLOT,
            PQ_ROOT_SLOT,
            MODULE_SLOT,
            MODULE_HASH_SLOT,
            PUBLISHED_SLOT,
            PQ_SCHEME_SLOT,
            PQ_SCHEME_HASH_SLOT,
            INIT_POLICY_SLOT
        ];
        for (uint256 j; j < known.length; ++j) {
            if (_declaresSlot(d, slots, known[j])) continue;
            if (vm.load(a, bytes32(known[j])) != 0) {
                _bad(c, string.concat(C_STORAGE, vm.toString(bytes32(known[j]))), a);
                return;
            }
        }
    }

    /// @dev Resolve synthetic storage hashes through their module pointers. Signed calldata is replayed verbatim.
    function _storageValue(JDoc memory d, RpDecl memory w, uint256 account, bytes32 slot, bytes32 value)
        private
        view
        returns (bytes32)
    {
        if (!_isModuleHash(slot) || value == 0) return value;
        return _moduleHash(d, w, _slot(d, account, _modulePointer(slot)), value);
    }

    function _isModuleHash(bytes32 slot) private pure returns (bool) {
        return uint256(slot) == MODULE_HASH_SLOT || uint256(slot) == PQ_SCHEME_HASH_SLOT;
    }

    function _modulePointer(bytes32 slot) private pure returns (bytes32) {
        return bytes32(uint256(slot) == MODULE_HASH_SLOT ? MODULE_SLOT : PQ_SCHEME_SLOT);
    }

    function _declaresSlot(JDoc memory d, uint256[] memory slots, uint256 slot) private pure returns (bool) {
        for (uint256 j; j < slots.length; ++j) {
            if (d.keyUint(slots[j], 256) == slot) return true;
        }
        return false;
    }

    function _checkEntryPoint(JDoc memory d, uint256 fx, RpCheck memory c) private view {
        d.requireKeys(fx, "deposits,nonces");
        uint256[] memory dep = d.members(d.get(fx, "deposits"));
        for (uint256 j; j < dep.length; ++j) {
            address h = d.keyAddr(dep[j]);
            if (!_depositIs(h, _depositOf(d, dep[j]))) {
                _bad(c, "EntryPoint deposit differs", h);
                return;
            }
        }
        uint256[] memory holders = d.members(d.get(fx, "nonces"));
        for (uint256 i; i < holders.length; ++i) {
            uint256[] memory keys = d.members(holders[i]);
            for (uint256 k; k < keys.length; ++k) {
                address h = d.keyAddr(holders[i]);
                if (!_epNonceIs(h, d.keyUint(keys[k], 192), d.uintAt(keys[k], 256))) {
                    _bad(c, "EntryPoint nonce differs", h);
                    return;
                }
            }
        }
    }

    function _checkErc20(JDoc memory d, uint256 fx, address a, RpCheck memory c) private view {
        d.requireKeys(fx, "mode,balances,allowances");
        IErc20FixtureState t = IErc20FixtureState(a);
        uint256[] memory bal = d.members(d.get(fx, "balances"));
        for (uint256 j; j < bal.length; ++j) {
            if (t.balanceOf(d.keyAddr(bal[j])) != d.uintAt(bal[j], 256)) {
                _bad(c, "ERC-20 balance differs", a);
                return;
            }
        }
        uint256[] memory owners = d.members(d.get(fx, "allowances"));
        for (uint256 o; o < owners.length; ++o) {
            uint256[] memory sp = d.members(owners[o]);
            for (uint256 s; s < sp.length; ++s) {
                if (t.allowance(d.keyAddr(owners[o]), d.keyAddr(sp[s])) != d.uintAt(sp[s], 256)) {
                    _bad(c, "ERC-20 allowance differs", a);
                    return;
                }
            }
        }
    }

    function _bad(RpCheck memory c, string memory cause, address a) internal pure {
        if (!c.post) revert ReplayReconstruction(cause, a);
        if (!_failed(c)) c.mismatch = string.concat("post: ", cause, " at ", vm.toString(a));
    }

    function _mm(RpCheck memory c, string memory what) internal pure {
        if (!_failed(c)) c.mismatch = what;
    }

    function _failed(RpCheck memory c) internal pure returns (bool) {
        return bytes(c.mismatch).length != 0;
    }

    // ============================================================================================ action

    function _applyContext(JDoc memory d, uint256 n, RpDecl memory w) private {
        d.requireKeys(n, CONTEXT_KEYS);
        address coinbase = d.getAddr(n, "coinbase");
        _requireDeclared(w, coinbase, "context.coinbase");
        vm.chainId(d.getUint(n, "chainId", 64));
        vm.roll(d.getUint(n, "number", 64));
        vm.warp(d.getUint(n, "timestamp", 64));
        vm.fee(d.getUint(n, "basefee", 256));
        vm.coinbase(coinbase);
        vm.prevrandao(d.getB32(n, "prevrandao"));
        vm.txGasPrice(d.getUint(n, "gasprice", 256));
    }

    function _validateContext(JDoc memory d, uint256 n) internal pure {
        d.requireKeys(n, CONTEXT_KEYS);
        d.getUint(n, "chainId", 64);
        d.getUint(n, "number", 64);
        d.getUint(n, "timestamp", 64);
        d.getUint(n, "basefee", 256);
        d.getAddr(n, "coinbase");
        d.getB32(n, "prevrandao");
        d.getUint(n, "gasprice", 256);
    }

    /// @dev The action of `a` (sender, to, value, gas) with calldata `data`.
    function _action(JDoc memory d, uint256 a, bytes memory data) internal pure returns (RpRun memory r) {
        r.sender = d.getAddr(a, "sender");
        r.to = d.getAddr(a, "to");
        r.value = d.getUint(a, "value", 256);
        r.gas = d.getUint(a, "gas", 64);
        r.data = data;
    }

    /// @dev One top-level transaction from the sender, who is also the origin.
    function _execute(RpRun memory r, address[] memory glaux) internal {
        vm.recordLogs();
        // Drains whatever an earlier record left, so that only the logs of this action are compared.
        vm.getRecordedLogs();
        startDiff();
        vm.prank(r.sender, r.sender);
        (r.ok, r.ret) = r.to.call{value: r.value, gas: r.gas}(r.data);
        Vm.AccountAccess[] memory acc = stopDiff();
        r.logs = vm.getRecordedLogs();
        _trace(r, acc, glaux);
    }

    /// @dev The clones of the pre-world and of the post-world: the accounts whose SSTOREs the model lists.
    function _glaux(RpDecl memory pw, RpDecl memory ew) internal pure returns (address[] memory out) {
        out = new address[](pw.addr.length + ew.addr.length);
        uint256 n;
        for (uint256 i; i < pw.addr.length; ++i) {
            if (pw.kind[i] == K_GLAUX) out[n++] = pw.addr[i];
        }
        for (uint256 i; i < ew.addr.length; ++i) {
            if (ew.kind[i] == K_GLAUX) out[n++] = ew.addr[i];
        }
        assembly ("memory-safe") {
            mstore(out, n)
        }
    }

    function _probe(uint256 kind, address a) internal {
        if (kind == P_CODE) {
            vm.etch(a, cloneRuntime(address(uint160(0xBAD1))));
        } else if (kind == P_MISSING) {
            vm.etch(a, new bytes(0));
        } else if (kind == P_STORAGE) {
            vm.store(a, bytes32(STATE_SLOT), bytes32(uint256(vm.load(a, bytes32(STATE_SLOT))) ^ 1));
        } else if (kind == P_BALANCE) {
            vm.deal(a, a.balance + 1);
        } else if (kind == P_NONCE) {
            vm.setNonceUnsafe(a, vm.getNonce(a) + 1);
        }
    }

    // ============================================================================================= trace

    /// @dev Reads the state diff into the modelled frames and the SSTOREs to clones. Call entries open a frame at their
    /// depth (a later entry at the same or a lower depth closes it); a Resume entry returns to the open frame of its
    /// depth whose code address it names. A DELEGATECALL to IMPL_ADDR is not a modelled frame (its SSTOREs
    /// belong to the frame of the clone). The model omits calls to precompiles and verifiers except the SLH calls
    /// made through checkUpgrade.
    /// The core of a clone is one logical frame (spec §5.1, line 1425: the frame of I and that of R count together):
    /// the jump of the implementation to COLD_ADDR with the clone frame's whole calldata, for an entry of the closed
    /// list (lines 1365-1366 and 1372-1388), is not a modelled frame either, and the STATICCALLs of that cold frame to
    /// CHECKS_ADDR and to the clone's initHash() (lines 1413-1415 and 1421-1422) are not modelled, nor anything under
    /// them. The upgrade envelope records its cold jump, checks and layout probe as separate frames.
    /// Entries of the cheatcode address are excluded.
    function _trace(RpRun memory r, Vm.AccountAccess[] memory acc, address[] memory glaux) internal pure {
        uint256 len = acc.length;
        r.cloneAccounts = _traceClones(acc, glaux);
        r.frames = new RpFrame[](len);
        uint256 nw;
        for (uint256 i; i < len; ++i) {
            nw += acc[i].storageAccesses.length;
        }
        r.writes = new RpWrite[](nw);
        RpStack memory s = RpStack(
            new uint256[](len + 1),
            new uint256[](len + 1),
            new address[](len + 1),
            new address[](len + 1),
            new bool[](len + 1),
            new bool[](len + 1),
            0
        );
        for (uint256 i; i < len; ++i) {
            if (acc[i].account == address(vm)) continue;
            if (acc[i].reverted) r.anyReverted = true;
            _place(r, s, acc[i], i);
            _collectWrites(r, s, acc[i], i);
        }
    }

    function _traceClones(Vm.AccountAccess[] memory acc, address[] memory declared)
        private
        pure
        returns (address[] memory clones)
    {
        clones = new address[](declared.length + acc.length);
        uint256 n;
        for (; n < declared.length; ++n) {
            clones[n] = declared[n];
        }
        bytes32 runtimeHash = keccak256(cloneRuntime(IMPL_ADDR));
        for (uint256 i; i < acc.length; ++i) {
            if (
                acc[i].kind == VmSafe.AccountAccessKind.Create && keccak256(acc[i].deployedCode) == runtimeHash
                    && !_contains(declared, acc[i].account)
            ) clones[n++] = acc[i].account;
        }
        assembly ("memory-safe") {
            mstore(clones, n)
        }
    }

    function _place(RpRun memory r, RpStack memory s, Vm.AccountAccess memory a, uint256 index) private pure {
        VmSafe.AccountAccessKind k = a.kind;
        if (
            k == VmSafe.AccountAccessKind.Call || k == VmSafe.AccountAccessKind.StaticCall
                || k == VmSafe.AccountAccessKind.DelegateCall || k == VmSafe.AccountAccessKind.CallCode
                || k == VmSafe.AccountAccessKind.Create
        ) {
            while (s.sp > 0 && s.depth[s.sp - 1] >= a.depth) {
                s.sp--;
            }
            _push(r, s, a);
        } else if (k == VmSafe.AccountAccessKind.Resume) {
            while (s.sp > 0 && s.depth[s.sp - 1] > a.depth) {
                s.sp--;
            }
            if (s.sp == 0 || s.depth[s.sp - 1] != a.depth || s.code[s.sp - 1] != a.account) {
                revert ReplayTrace("resume without an open frame", index);
            }
        }
    }

    function _push(RpRun memory r, RpStack memory s, Vm.AccountAccess memory a) private pure {
        uint256 sp = s.sp;
        bool delegated = a.kind == VmSafe.AccountAccessKind.DelegateCall || a.kind == VmSafe.AccountAccessKind.CallCode;
        uint256 f = sp == 0 ? J.NONE : s.frame[sp - 1];
        bool subtree = sp != 0 && (s.drop[sp - 1] || _silent(r, f, a.account) || _coreRead(r, s, a, f));
        bool readOnly = a.kind == VmSafe.AccountAccessKind.StaticCall || (sp != 0 && s.readOnly[sp - 1]);
        bool technicalClone = _technicalCloneFrame(r, s, a, f) || _technicalColdFrame(r, s, a, f);
        if (sp != 0 && !readOnly && !technicalClone && _isPotentialEmitter(r, a, delegated ? s.ctx[sp - 1] : a.account))
        {
            r.nestedEmitter = true;
        }
        if (!subtree && !technicalClone) f = _frame(r, s, a, f, delegated);
        s.readOnly[sp] = readOnly;
        s.depth[sp] = a.depth;
        s.frame[sp] = f;
        s.ctx[sp] = delegated ? (sp == 0 ? address(0) : s.ctx[sp - 1]) : a.account;
        s.code[sp] = a.account;
        s.drop[sp] = subtree;
        s.sp = sp + 1;
    }

    function _technicalCloneFrame(RpRun memory r, RpStack memory s, Vm.AccountAccess memory a, uint256 parent)
        private
        pure
        returns (bool)
    {
        if (parent == J.NONE || a.kind != VmSafe.AccountAccessKind.DelegateCall || a.account != IMPL_ADDR) {
            return false;
        }
        address context = s.ctx[s.sp - 1];
        return s.code[s.sp - 1] == context && _contains(r.cloneAccounts, context) && r.frames[parent].code == context
            && keccak256(r.frames[parent].input) == keccak256(a.data);
    }

    /// @dev The jump of spec §5.1, lines 1365-1366: a DELEGATECALL to COLD_ADDR run from the implementation in a
    /// clone's context, whose call data is the clone frame's whole input, for an entry of the closed list (lines
    /// 1372-1388), SEL_INIT only with at least one fingerprint (`CoreFrames.isColdJump`, spec §5.8). It continues the
    /// clone's frame. Any other delegation to COLD_ADDR is a modelled frame, which the comparison with the model sees.
    function _technicalColdFrame(RpRun memory r, RpStack memory s, Vm.AccountAccess memory a, uint256 parent)
        private
        pure
        returns (bool)
    {
        if (parent == J.NONE || a.kind != VmSafe.AccountAccessKind.DelegateCall || a.account != COLD_ADDR) {
            return false;
        }
        address context = s.ctx[s.sp - 1];
        return s.code[s.sp - 1] == IMPL_ADDR && _contains(r.cloneAccounts, context) && r.frames[parent].code == context
            && bytes4(a.data) != SEL_UPGRADE && keccak256(r.frames[parent].input) == keccak256(a.data)
            && CoreFrames.isColdJump(a.data);
    }

    /// @dev The oracle omits the PQ spend check and the check and initHash() reads of a collapsed cold frame.
    function _coreRead(RpRun memory r, RpStack memory s, Vm.AccountAccess memory a, uint256 parent)
        private
        pure
        returns (bool)
    {
        if (parent == J.NONE || a.kind != VmSafe.AccountAccessKind.StaticCall) return false;
        address context = s.ctx[s.sp - 1];
        if (!_contains(r.cloneAccounts, context)) return false;
        address issuer = s.code[s.sp - 1];
        if (issuer == IMPL_ADDR && a.account == CHECKS_ADDR && bytes4(r.frames[parent].input) == SEL_PQ_SPEND) {
            return true;
        }
        if (issuer != COLD_ADDR || r.frames[parent].code != context) return false;
        if (a.account == CHECKS_ADDR) return true;
        return a.account == context && a.data.length == 4 && bytes4(a.data) == CoreFrames.INIT_HASH_SELECTOR;
    }

    /// @dev The frame as the model describes it (world.py, Frame): msg.sender, address(this), the code address and
    /// msg.value of the context the frame opens. They follow from the open contexts, not from the recorder's accessor:
    /// a CALL, STATICCALL or CREATE2 is sent by the running context; a DELEGATECALL keeps the sender and the value of
    /// the frame it runs in.
    function _frame(RpRun memory r, RpStack memory s, Vm.AccountAccess memory a, uint256 parent, bool delegated)
        private
        pure
        returns (uint256 f)
    {
        f = r.nFrames++;
        RpFrame memory x = r.frames[f];
        x.kind = uint256(uint8(a.kind));
        x.code = a.account;
        x.parent = parent;
        x.input = a.data;
        x.failed = a.reverted
            || (a.kind == VmSafe.AccountAccessKind.Create
                && a.deployedCode.length == 0
                && keccak256(a.data) == keccak256(cloneInitCode(IMPL_ADDR)));
        x.deployed = a.deployedCode;
        if (parent == J.NONE) {
            x.to = a.account;
            x.sender = a.accessor;
            x.value = a.value;
            return f;
        }
        RpFrame memory p = r.frames[parent];
        address running = s.ctx[s.sp - 1];
        x.depth = p.depth + 1;
        if (delegated) {
            x.to = running;
            x.sender = p.sender;
            x.value = p.value;
        } else {
            x.to = a.account;
            x.sender = running;
            x.value = a.value;
        }
    }

    function _isPotentialEmitter(RpRun memory r, Vm.AccountAccess memory a, address context)
        private
        pure
        returns (bool)
    {
        if (a.kind == VmSafe.AccountAccessKind.Create) return r.logs.length != 0;
        for (uint256 i; i < r.logs.length; ++i) {
            if (r.logs[i].emitter == context) return true;
        }
        return false;
    }

    /// @dev The oracle records SLH verification inside the modelled checks frame of an upgrade.
    function _silent(RpRun memory r, uint256 parent, address a) private pure returns (bool) {
        if (a == SLH_VERIFIER_ADDR) return parent == J.NONE || r.frames[parent].code != CHECKS_ADDR;
        uint160 v = uint160(a);
        return (v >= 1 && v <= 0x11) || v == 0x100 || a == P256_SOFT_ADDR;
    }

    /// @dev Foundry 1.7.1's append_storage_access can append a caller's write to the last Resume of a child.
    /// Use the innermost open frame with the write's storage context.
    /// Residual: with two open frames of the same storage context, a write by the inner frame while it runs and a
    /// write by the outer frame after the inner one returned (with no storage access in between) leave the same
    /// record stream. Both are attributed to the inner frame. The second shape is not reachable in the corpus today:
    /// a reentry into a clone reverts on LOCK, and the fixture modules make no external calls.
    function _collectWrites(RpRun memory r, RpStack memory s, Vm.AccountAccess memory a, uint256 index) private pure {
        Vm.StorageAccess[] memory sa = a.storageAccesses;
        for (uint256 j; j < sa.length; ++j) {
            Vm.StorageAccess memory w = sa[j];
            if (!w.isWrite || !_contains(r.cloneAccounts, w.account)) continue;
            uint256 f = _writeFrame(s, w.account, index);
            r.writes[r.nWrites++] = RpWrite(f, w.account, w.slot, w.newValue, w.reverted);
        }
    }

    function _writeFrame(RpStack memory s, address account, uint256 index) private pure returns (uint256) {
        for (uint256 k = s.sp; k > 0; --k) {
            if (s.ctx[k - 1] == account) return s.frame[k - 1];
        }
        revert ReplayTrace("write without an owning frame", index);
    }

    function _contains(address[] memory set, address a) internal pure returns (bool) {
        for (uint256 i; i < set.length; ++i) {
            if (set[i] == a) return true;
        }
        return false;
    }

    // ======================================================================================= comparison

    function _core(JDoc memory pd, RpDecl memory pw, JDoc memory ed, uint256 exp, RpRun memory r, string memory cause)
        internal
        returns (RpVerdict memory v)
    {
        RpExpected memory e = _expected(ed, exp, r);
        string memory shape = _postShape(pd, pw, ed, e.world);
        if (bytes(shape).length != 0) revert ReplayFormat(string.concat("post.shape:", shape), ed.start[exp]);
        _expectedModuleWords(pd, pw, e);
        if (r.rebuild) {
            _build(pd, pw);
            if (r.probe != 0 && r.probe < POST_PROBE) _probe(r.probe, r.target);
            _checkWorld(pd, pw, RpCheck(false, ""));
        }
        _stepOrigin(pw, r);
        _execute(r, _glaux(pw, e.world));
        if (r.probe > POST_PROBE) _probe(r.probe - POST_PROBE, r.target);
        v = _compare(ed, e, r);
        if (bytes(v.mismatch).length != 0 && bytes(cause).length != 0) {
            v.cause = _witness(pd, pw, e, r, cause);
        }
    }

    function _expectedModuleWords(JDoc memory d, RpDecl memory w, RpExpected memory e) private pure {
        for (uint256 i; i < e.writes.length; ++i) {
            RpWrite memory x = e.writes[i];
            if (!_isModuleHash(x.slot) || x.value == 0) continue;
            if (e.initialModules.length == 0) e.initialModules = new bytes32[2][](e.world.addr.length);
            uint256 from = _indexOf(w.addr, x.account);
            uint256 to = _indexOf(e.world.addr, x.account);
            if (from != J.NONE && to != J.NONE && w.kind[from] == K_GLAUX) {
                bytes32 pointer = _modulePointer(x.slot);
                e.initialModules[to][pointer == bytes32(MODULE_SLOT) ? 0 : 1] = _slot(d, w.node[from], pointer);
            }
        }
    }

    function _stepOrigin(RpDecl memory w, RpRun memory r) private {
        if (_indexOf(w.addr, r.sender) == J.NONE) revert ReplayFormat("action.senderUndeclared", 0);
        if (_indexOf(w.addr, r.to) == J.NONE) revert ReplayFormat("action.toUndeclared", 0);
        uint64 nonce = vm.getNonce(r.sender);
        if (nonce == type(uint64).max) revert ReplayFormat("action.senderNonceOverflow", 0);
        vm.setNonceUnsafe(r.sender, nonce + 1);
    }

    function _expected(JDoc memory d, uint256 exp, RpRun memory r) private pure returns (RpExpected memory e) {
        d.requireKeys(exp, EXPECTED_KEYS);
        e.ok = d.enumAt(d.get(exp, "status"), "success,revert") == 0;
        e.ret = d.getBytes(exp, "returndata");
        _validateError(d, d.get(exp, "error"), e.ret);
        e.world = _declare(d, d.get(exp, "post"));
        _validateWorld(d, e.world);
        e.frames = _expectedFrames(d, d.items(d.get(exp, "frames")));
        _validateRoot(d.start[exp], e, r);
        e.writes = _expectedWrites(d, d.items(d.get(exp, "writes")), e);
        e.events = d.items(d.get(exp, "events"));
        if (!e.ok && e.events.length != 0) revert ReplayFormat("expected.events", d.start[e.events[0]]);
        for (uint256 i; i < e.events.length; ++i) {
            _validateEvent(d, e.events[i]);
        }
        e.calls = d.items(d.get(exp, "userOps"));
        _validateUserOps(d, e);
    }

    function _validateError(JDoc memory d, uint256 at, bytes memory output) internal pure {
        if (!d.isNull(at)) d.enumAt(at, ERRORS);
        if (output.length == 4) {
            string[8] memory names = [
                string("BadState"),
                "BadEncoding",
                "BadConfig",
                "BadAuth",
                "Expired",
                "Overflow",
                "Duplicate",
                "NoModule"
            ];
            for (uint256 i; i < names.length; ++i) {
                if (bytes4(output) != bytes4(keccak256(bytes(string.concat(names[i], "()"))))) continue;
                if (!d.isStr(at, names[i])) revert ReplayFormat("expected.error", d.start[at]);
                return;
            }
        }
        if (!d.isNull(at)) revert ReplayFormat("expected.error", d.start[at]);
    }

    function _validateRoot(uint256 at, RpExpected memory e, RpRun memory r) private pure {
        if (e.frames.length == 0) revert ReplayFormat("frame.root", at);
        RpFrame memory f = e.frames[0];
        if (
            f.kind != uint256(VmSafe.AccountAccessKind.Call) || f.sender != r.sender || f.to != r.to || f.code != r.to
                || f.value != r.value || keccak256(f.input) != keccak256(r.data) || f.localFailed == e.ok
                || keccak256(f.deployed) != keccak256(e.ret)
        ) revert ReplayFormat("frame.root", at);
    }

    function _expectedFrames(JDoc memory d, uint256[] memory nodes) private pure returns (RpFrame[] memory frames) {
        frames = new RpFrame[](nodes.length);
        uint256[] memory open = new uint256[](nodes.length);
        uint256 sp;
        for (uint256 i; i < nodes.length; ++i) {
            RpFrame memory f = _readFrame(d, nodes[i]);
            uint256 depth = f.depth;
            if (depth > sp || (i != 0 && depth == 0)) revert ReplayFormat("frame.depth", d.start[nodes[i]]);
            f.parent = depth == 0 ? J.NONE : open[depth - 1];
            f.failed = f.localFailed || (depth != 0 && frames[f.parent].failed);
            frames[i] = f;
            open[depth] = i;
            sp = depth + 1;
        }
    }

    function _readFrame(JDoc memory d, uint256 n) internal pure returns (RpFrame memory f) {
        d.requireKeys(n, FRAME_KEYS);
        f.depth = d.getUint(n, "depth", 64);
        f.kind = _frameKind(d, d.get(n, "kind"));
        f.sender = d.getAddr(n, "sender");
        f.to = d.getAddr(n, "to");
        f.code = d.getAddr(n, "codeAddress");
        f.value = d.getUint(n, "value", 256);
        f.input = d.getBytes(n, "input");
        f.localFailed = d.enumAt(d.get(n, "status"), "success,revert") == 1;
        f.deployed = d.getBytes(n, "output");
        f.masked = f.kind == uint256(VmSafe.AccountAccessKind.Call) && f.sender == ENTRYPOINT && f.to == ENTRYPOINT
            && f.code == ENTRYPOINT && bytes4(f.input) == SEL_INNER_HANDLE_OP && f.input.length >= 4;
        uint256[] memory words = d.items(d.get(n, "unmodelledInputWords"));
        if (f.masked) {
            if (
                words.length != 2 || d.uintAt(words[0], 32) != 13 || d.uintAt(words[1], 32) != 14
                    || f.input.length < 484 || _word(f.input, 420) != 0 || _word(f.input, 452) != 0
            ) revert ReplayFormat("frame.mask", d.start[n]);
        } else if (words.length != 0) {
            revert ReplayFormat("frame.mask", d.start[n]);
        }
    }

    function _expectedWrites(JDoc memory d, uint256[] memory nodes, RpExpected memory e)
        private
        pure
        returns (RpWrite[] memory writes)
    {
        writes = new RpWrite[](nodes.length);
        for (uint256 i; i < nodes.length; ++i) {
            uint256 n = nodes[i];
            d.requireKeys(n, "frameIndex,address,slot,value,reverted");
            RpWrite memory w;
            w.frame = d.getUint(n, "frameIndex", 64);
            w.account = d.getAddr(n, "address");
            w.slot = bytes32(d.getUint(n, "slot", 256));
            w.value = bytes32(d.getUint(n, "value", 256));
            w.reverted = d.boolAt(d.get(n, "reverted"));
            if (
                w.frame >= e.frames.length || w.reverted != e.frames[w.frame].failed
                    || w.account != e.frames[w.frame].to
            ) {
                revert ReplayFormat("write.frame", d.start[n]);
            }
            if (_indexOf(e.world.addr, w.account) == J.NONE) revert ReplayFormat("write.account", d.start[n]);
            writes[i] = w;
        }
    }

    function _validateEvent(JDoc memory d, uint256 n) internal pure {
        d.requireKeys(n, "address,topics,data,unmodelledWords");
        address emitter = d.getAddr(n, "address");
        uint256[] memory topics = d.items(d.get(n, "topics"));
        if (topics.length > 4) revert ReplayFormat("event.topics", d.start[n]);
        for (uint256 i; i < topics.length; ++i) {
            d.b32At(topics[i]);
        }
        bytes memory data = d.getBytes(n, "data");
        uint256[] memory mask = d.items(d.get(n, "unmodelledWords"));
        bool userOp = emitter == ENTRYPOINT && topics.length != 0 && d.b32At(topics[0]) == USER_OP_EVENT;
        if (userOp) {
            if (
                mask.length != 1 || d.uintAt(mask[0], 32) != 3 || topics.length != 4 || data.length != 128
                    || _word(data, 96) != 0
            ) revert ReplayFormat("event.mask", d.start[n]);
        } else if (mask.length != 0) {
            revert ReplayFormat("event.mask", d.start[n]);
        }
    }

    function _validateUserOps(JDoc memory d, RpExpected memory e) internal pure {
        uint256 found;
        for (uint256 i; i < e.frames.length; ++i) {
            RpFrame memory f = e.frames[i];
            if (!_handleOps(f)) continue;
            if (found == e.calls.length) revert ReplayFormat("userOps.missing", i);
            uint256 n = e.calls[found++];
            d.requireKeys(n, "frameIndex,status,results");
            if (d.getUint(n, "frameIndex", 64) != i) revert ReplayFormat("userOps.frameIndex", d.start[n]);
            if ((d.enumAt(d.get(n, "status"), "success,revert") == 1) != f.localFailed) {
                revert ReplayFormat("userOps.status", d.start[n]);
            }
            _validateResults(d, d.items(d.get(n, "results")), f);
        }
        if (found != e.calls.length) revert ReplayFormat("userOps.extra", found);
    }

    function _validateResults(JDoc memory d, uint256[] memory results, RpFrame memory f) private pure {
        if (!f.localFailed && results.length != _handleOpsCount(f.input)) revert ReplayFormat("userOps.count", 0);
        for (uint256 i; i < results.length; ++i) {
            uint256 n = results[i];
            d.requireKeys(n, "index,userOpHash,validated,success,revertReason,actualGasCost,actualGasUsed");
            if (d.getUint(n, "index", 256) != i) revert ReplayFormat("userOps.index", d.start[n]);
            d.getB32(n, "userOpHash");
            bool validated = d.boolAt(d.get(n, "validated"));
            bool success = d.boolAt(d.get(n, "success"));
            bytes memory reason = d.getBytes(n, "revertReason");
            uint256 cost = d.getUint(n, "actualGasCost", 256);
            if (!d.isNull(d.get(n, "actualGasUsed"))) revert ReplayFormat("userOps.gasUsed", d.start[n]);
            if ((!validated && (success || reason.length != 0 || cost != 0)) || (success && reason.length != 0)) {
                revert ReplayFormat("userOps.result", d.start[n]);
            }
        }
    }

    function _handleOps(RpFrame memory f) private pure returns (bool) {
        return (f.kind == uint256(VmSafe.AccountAccessKind.Call)
                || f.kind == uint256(VmSafe.AccountAccessKind.StaticCall)) && f.code == ENTRYPOINT
            && f.input.length >= 4 && bytes4(f.input) == SEL_HANDLE_OPS;
    }

    function _handleOpsCount(bytes memory input) private pure returns (uint256) {
        if (input.length < 100) revert ReplayFormat("userOps.calldata", 0);
        uint256 offset = uint256(_word(input, 4));
        if (offset < 64 || offset > input.length - 36 || offset % 32 != 0) revert ReplayFormat("userOps.calldata", 0);
        uint256 count = uint256(_word(input, offset + 4));
        if (count > (input.length - offset - 36) / 32) revert ReplayFormat("userOps.calldata", 0);
        return count;
    }

    function _compare(JDoc memory d, RpExpected memory e, RpRun memory r) internal view returns (RpVerdict memory v) {
        RpCheck memory c = RpCheck(true, "");
        _compareRoot(e, r, c);
        v.unverified = _unverifiedFrames(e.frames);
        if (r.ok && r.logs.length != 0 && (r.anyReverted || r.nestedEmitter)) v.unverified |= U_EVENTS;
        if (e.calls.length != 0) v.unverified |= U_USER_OPS;
        if (!_failed(c)) _checkFrames(e.frames, r, c);
        if (!_failed(c)) _checkWrites(d, e, r, c);
        if (!_failed(c) && (v.unverified & U_EVENTS) == 0) _checkEvents(d, e.events, r, c);
        if (!_failed(c) && (v.unverified & U_EVENTS) == 0 && e.calls.length == 1 && r.ok) {
            _checkUserOpEvents(d, e, r, c);
        }
        if (!_failed(c)) _checkWorld(d, e.world, c);
        v.mismatch = c.mismatch;
    }

    function _compareRoot(RpExpected memory e, RpRun memory r, RpCheck memory c) private pure {
        if (r.ok == e.ok && keccak256(r.ret) == keccak256(e.ret)) return;
        _mm(
            c,
            string.concat(
                "outcome: expected ",
                e.ok ? "success " : "revert ",
                vm.toString(e.ret),
                ", observed ",
                r.ok ? "success " : "revert ",
                vm.toString(r.ret)
            )
        );
    }

    function _unverifiedFrames(RpFrame[] memory fs) private pure returns (uint256 flags) {
        for (uint256 i = 1; i < fs.length; ++i) {
            if (fs[i].kind != uint256(VmSafe.AccountAccessKind.Create) || fs[i].failed) flags |= U_FRAME_OUTPUT;
            if (fs[fs[i].parent].failed) flags |= U_FRAME_STATUS;
        }
    }

    function _checkFrames(RpFrame[] memory fs, RpRun memory r, RpCheck memory c) private pure {
        if (fs.length != r.nFrames) {
            _mm(c, string.concat("frames: expected ", vm.toString(fs.length), ", observed ", vm.toString(r.nFrames)));
            return;
        }
        for (uint256 i; i < fs.length; ++i) {
            RpFrame memory x = r.frames[i];
            RpFrame memory f = fs[i];
            if (!_sameCall(f, x) || (i != 0 && f.failed != x.failed)) {
                _mm(c, string.concat("frame ", vm.toString(i)));
                return;
            }
            if (
                f.kind == uint256(VmSafe.AccountAccessKind.Create) && !f.localFailed && !fs[f.parent].failed
                    && keccak256(f.deployed) != keccak256(x.deployed)
            ) {
                _mm(c, string.concat("deployed code at frame ", vm.toString(i)));
                return;
            }
        }
    }

    function _sameCall(RpFrame memory f, RpFrame memory x) internal pure returns (bool) {
        if (
            f.kind != x.kind || f.depth != x.depth || f.parent != x.parent || f.sender != x.sender || f.to != x.to
                || f.code != x.code || f.value != x.value || f.input.length != x.input.length
        ) return false;
        if (!f.masked) return keccak256(f.input) == keccak256(x.input);
        bytes memory got = bytes.concat(x.input);
        _zeroWord(got, 420);
        _zeroWord(got, 452);
        return keccak256(f.input) == keccak256(got);
    }

    function _frameKind(JDoc memory d, uint256 n) private pure returns (uint256) {
        uint256 k = d.enumAt(n, "CALL,STATICCALL,DELEGATECALL,CREATE2");
        if (k == 0) return uint256(VmSafe.AccountAccessKind.Call);
        if (k == 1) return uint256(VmSafe.AccountAccessKind.StaticCall);
        if (k == 2) return uint256(VmSafe.AccountAccessKind.DelegateCall);
        return uint256(VmSafe.AccountAccessKind.Create);
    }

    function _word(bytes memory data, uint256 off) private pure returns (bytes32 w) {
        assembly ("memory-safe") {
            w := mload(add(add(data, 0x20), off))
        }
    }

    function _zeroWord(bytes memory data, uint256 off) private pure {
        assembly ("memory-safe") {
            mstore(add(add(data, 0x20), off), 0)
        }
    }

    function _checkWrites(JDoc memory d, RpExpected memory e, RpRun memory r, RpCheck memory c) private view {
        if (e.writes.length != r.nWrites) {
            _mm(
                c,
                string.concat("writes: expected ", vm.toString(e.writes.length), ", observed ", vm.toString(r.nWrites))
            );
            return;
        }
        for (uint256 i; i < e.writes.length; ++i) {
            RpWrite memory w = e.writes[i];
            RpWrite memory x = r.writes[i];
            bytes32 value = w.value;
            if (_isModuleHash(w.slot) && value != 0) {
                value = _moduleHash(d, e.world, _moduleAtWrite(e, i), value);
            }
            if (
                w.frame != x.frame || w.account != x.account || w.slot != x.slot || value != x.value
                    || w.reverted != x.reverted
            ) {
                _mm(c, string.concat("write ", vm.toString(i)));
                return;
            }
        }
    }

    function _moduleAtWrite(RpExpected memory e, uint256 i) private pure returns (bytes32) {
        RpWrite memory w = e.writes[i];
        bytes32 pointer = _modulePointer(w.slot);
        for (uint256 j = i; j > 0;) {
            RpWrite memory preceding = e.writes[--j];
            if (preceding.account != w.account || preceding.slot != pointer) continue;
            if (_writeStillVisible(e.frames, preceding.frame, w.frame)) return preceding.value;
        }
        uint256 account = _indexOf(e.world.addr, w.account);
        return account == J.NONE ? bytes32(0) : e.initialModules[account][pointer == bytes32(MODULE_SLOT) ? 0 : 1];
    }

    function _writeStillVisible(RpFrame[] memory fs, uint256 writer, uint256 reader) private pure returns (bool) {
        for (uint256 a = writer; a != J.NONE; a = fs[a].parent) {
            if (!fs[a].localFailed) continue;
            uint256 b = reader;
            while (b != J.NONE && b != a) b = fs[b].parent;
            if (b == J.NONE) return false;
        }
        return true;
    }

    function _checkEvents(JDoc memory d, uint256[] memory ev, RpRun memory r, RpCheck memory c) internal pure {
        uint256 committed = r.ok ? r.logs.length : 0;
        if (ev.length != committed) {
            _mm(c, string.concat("events: expected ", vm.toString(ev.length), ", observed ", vm.toString(committed)));
            return;
        }
        for (uint256 i; i < ev.length; ++i) {
            if (!_logEq(d, ev[i], r.logs[i])) {
                _mm(c, string.concat("event ", vm.toString(i)));
                return;
            }
        }
    }

    function _logEq(JDoc memory d, uint256 n, Vm.Log memory log) private pure returns (bool) {
        if (d.getAddr(n, "address") != log.emitter) return false;
        uint256[] memory topics = d.items(d.get(n, "topics"));
        if (topics.length != log.topics.length) return false;
        for (uint256 i; i < topics.length; ++i) {
            if (d.b32At(topics[i]) != log.topics[i]) return false;
        }
        bytes memory want = d.getBytes(n, "data");
        if (want.length != log.data.length) return false;
        if (log.emitter != ENTRYPOINT || topics.length == 0 || log.topics[0] != USER_OP_EVENT) {
            return keccak256(want) == keccak256(log.data);
        }
        bytes memory got = bytes.concat(log.data);
        _zeroWord(got, 96);
        return keccak256(want) == keccak256(got);
    }

    /// @dev With one committed handleOps and unambiguous logs, compare the ordered UserOperationEvent projection.
    /// Frame attribution and the rest of each result remain outside the claim.
    function _checkUserOpEvents(JDoc memory d, RpExpected memory e, RpRun memory r, RpCheck memory c) private pure {
        uint256 call = e.calls[0];
        if (e.frames[d.getUint(call, "frameIndex", 64)].failed) return;
        uint256[] memory results = d.items(d.get(call, "results"));
        uint256 next;
        for (uint256 i; i < r.logs.length; ++i) {
            Vm.Log memory log = r.logs[i];
            if (log.emitter != ENTRYPOINT || log.topics.length == 0 || log.topics[0] != USER_OP_EVENT) continue;
            if (next == results.length || !_userOpEventEq(d, results[next], log)) {
                _mm(c, string.concat("user operation event ", vm.toString(next)));
                return;
            }
            ++next;
        }
        if (next != results.length) _mm(c, "user operation event count");
    }

    function _userOpEventEq(JDoc memory d, uint256 n, Vm.Log memory log) private pure returns (bool) {
        return log.topics.length == 4 && log.data.length == 128 && d.boolAt(d.get(n, "validated"))
            && d.getB32(n, "userOpHash") == log.topics[1]
            && (d.boolAt(d.get(n, "success")) ? uint256(1) : 0) == uint256(_word(log.data, 32))
            && d.getUint(n, "actualGasCost", 256) == uint256(_word(log.data, 64));
    }

    function _witness(JDoc memory pd, RpDecl memory pw, RpExpected memory e, RpRun memory r, string memory cause)
        private
        returns (string memory)
    {
        bytes32 requested = keccak256(bytes(cause));
        if (requested == keccak256("inactive:module")) return _moduleWitness(pd, pw, e, r) ? cause : "";
        bool pq = requested == keccak256("pq-birth");
        bytes4 selector = pq ? bytes4(keccak256("glaux.initialize")) : _inactiveSelector(requested);
        if (selector == bytes4(0)) return "";
        return _stubWitness(e.frames, r, selector, pq) ? cause : "";
    }

    function _inactiveSelector(bytes32 cause) private pure returns (bytes4) {
        if (cause == keccak256("inactive:spend")) return bytes4(keccak256("glaux.spend"));
        if (cause == keccak256("inactive:updateAndSpend")) return bytes4(keccak256("glaux.updateAndSpend"));
        if (cause == keccak256("inactive:config")) return bytes4(keccak256("glaux.config"));
        if (cause == keccak256("inactive:pqCert")) return bytes4(keccak256("glaux.pqCert"));
        if (cause == keccak256("inactive:migra")) return bytes4(keccak256("glaux.migra"));
        if (cause == keccak256("inactive:pqSpend")) return bytes4(keccak256("glaux.pqSpend"));
        if (cause == keccak256("inactive:pqSetModule")) return bytes4(keccak256("glaux.pqSetModule"));
        return 0;
    }

    function _stubWitness(RpFrame[] memory frames, RpRun memory r, bytes4 selector, bool pq) private returns (bool) {
        for (uint256 i; i < frames.length && i < r.nFrames; ++i) {
            RpFrame memory f = frames[i];
            RpFrame memory x = r.frames[i];
            if (!_sameCall(f, x)) return false;
            if (
                x.failed && x.kind == uint256(VmSafe.AccountAccessKind.Call) && x.input.length >= 4
                    && bytes4(x.input) == selector && (!pq || _hasPqOpening(x.input)) && _stubDifference(frames, r, i)
                    && _isCloneCall(r, i)
            ) {
                if (pq && vm.load(x.to, bytes32(STATE_SLOT)) != 0) return false;
                if (i == 0) return !r.ok && _errorIs(r.ret, "BadState");
                if (!r.ok && !_errorIs(r.ret, "BadState")) return false;
                if (f.failed == x.failed && (r.ok || _errorIs(frames[0].deployed, "BadState"))) return false;
                if (pq && r.ok && keccak256(r.ret) != keccak256(abi.encode(uint256(1)))) return false;
                return _probeStub(r, x);
            }
        }
        return false;
    }

    function _stubDifference(RpFrame[] memory frames, RpRun memory r, uint256 i) private pure returns (bool) {
        RpFrame memory f = frames[i];
        if (!f.localFailed || !_errorIs(f.deployed, "BadState")) return true;
        // A stub can return the same error as a nested failure that the oracle bubbles. The missing
        // child is observable, even though the two root outcomes are identical.
        return i + 1 < frames.length && frames[i + 1].parent == i && (i + 1 == r.nFrames || r.frames[i + 1].parent != i);
    }

    function _isCloneCall(RpRun memory r, uint256 i) private view returns (bool) {
        bytes32 hash = keccak256(cloneRuntime(IMPL_ADDR));
        address target = r.frames[i].code;
        if (target.codehash == hash) return true;
        for (uint256 f; f < i; ++f) {
            RpFrame memory x = r.frames[f];
            if (x.kind == uint256(VmSafe.AccountAccessKind.Create) && x.to == target && keccak256(x.deployed) == hash) {
                return true;
            }
        }
        return false;
    }

    function _hasPqOpening(bytes memory input) private pure returns (bool) {
        if (input.length < 5) return false;
        uint256 n = uint8(input[4]);
        if (n != 3 && n != 4) return false;
        uint256 firstKey = 9 + n * 32;
        if (input.length < firstKey + 4 * 32) return false;
        return (_word(input, firstKey) | _word(input, firstKey + 32) | _word(input, firstKey + 64)
                    | _word(input, firstKey + 96)) != 0;
    }

    function _probeStub(RpRun memory r, RpFrame memory x) private returns (bool) {
        uint256 snap = vm.snapshotState();
        if (x.to.code.length == 0) vm.etch(x.to, cloneRuntime(IMPL_ADDR));
        // A root revert returns the observed frame's value to the action sender: give it back before repeating the call.
        if (!r.ok && x.sender.balance < x.value) vm.deal(x.sender, x.value);
        vm.prank(x.sender, r.sender);
        (bool ok, bytes memory ret) = x.to.call{value: x.value, gas: r.gas}(x.input);
        _restoreReplaySnapshot(snap, true);
        return !ok && _errorIs(ret, "BadState");
    }

    function _moduleWitness(JDoc memory d, RpDecl memory w, RpExpected memory e, RpRun memory r)
        private
        returns (bool)
    {
        if (
            r.ok || !_errorIs(r.ret, "NoModule") || r.value != 0 || e.frames.length < 2 || r.nFrames != 1
                || !_sameCall(e.frames[0], r.frames[0]) || !_isCloneCall(r, 0)
        ) return false;
        uint256 i = _indexOf(w.addr, r.to);
        if (i == J.NONE || w.kind[i] != K_GLAUX) return false;
        RpFrame memory delegated = e.frames[1];
        bytes32 moduleWord = _slot(d, w.node[i], bytes32(MODULE_SLOT));
        address module = address(uint160(uint256(moduleWord)));
        if (
            delegated.parent != 0 || delegated.kind != uint256(VmSafe.AccountAccessKind.DelegateCall)
                || delegated.to != r.to || delegated.code != module || module.code.length == 0
                || keccak256(delegated.input) != keccak256(r.data)
                || (uint256(_slot(d, w.node[i], bytes32(STATE_SLOT))) & (1 << 56)) == 0
        ) return false;
        bytes32 hash = _slot(d, w.node[i], bytes32(MODULE_HASH_SLOT));
        bytes32 translated = _moduleHash(d, w, moduleWord, hash);
        if (translated != module.codehash) return false;
        return _probeModule(r, moduleWord, translated);
    }

    function _probeModule(RpRun memory r, bytes32 moduleWord, bytes32 hash) private returns (bool) {
        if ((uint256(vm.load(r.to, bytes32(STATE_SLOT))) & (1 << 56)) == 0) return false;
        if (vm.load(r.to, bytes32(MODULE_SLOT)) == moduleWord && vm.load(r.to, bytes32(MODULE_HASH_SLOT)) == hash) {
            return true;
        }
        uint256 snap = vm.snapshotState();
        vm.store(r.to, bytes32(MODULE_SLOT), moduleWord);
        vm.store(r.to, bytes32(MODULE_HASH_SLOT), hash);
        vm.prank(r.sender, r.sender);
        (bool ok, bytes memory ret) = r.to.call{gas: r.gas}(r.data);
        _restoreReplaySnapshot(snap, true);
        return !ok && _errorIs(ret, "NoModule");
    }

    function _errorIs(bytes memory data, string memory name) private pure returns (bool) {
        return data.length == 4 && bytes4(data) == bytes4(keccak256(bytes(string.concat(name, "()"))));
    }

    /// @dev A cascade branch adjusts only net, committed changes to clone slots made by the named oracle step.
    /// Preserve other bits of packed words, so a missing earlier transition in the same slot stays observable.
    function restoreCascadeDelta(bytes memory prev, bool prevIsWorld, bytes memory step)
        external
        returns (bool changed)
    {
        RpDelta memory delta;
        delta.beforeDoc = _parseUnmetered(prev, J.FULL);
        delta.afterDoc = _parseUnmetered(step, J.FULL);
        JDoc memory p = delta.beforeDoc;
        JDoc memory d = delta.afterDoc;
        delta.beforeWorld = _declare(p, prevIsWorld ? 0 : p.get(p.get(0, "expected"), "post"));
        uint256 exp = d.get(0, "expected");
        if (!d.isStr(d.get(exp, "status"), "success")) return false;
        delta.afterWorld = _declare(d, d.get(exp, "post"));
        uint256[] memory writes = d.items(d.get(exp, "writes"));
        // Patch the module pointer before deriving any module hash from it.
        changed = _restoreWrites(delta, writes, false);
        return _restoreWrites(delta, writes, true) || changed;
    }

    function _restoreWrites(RpDelta memory delta, uint256[] memory writes, bool hashes) private returns (bool changed) {
        JDoc memory d = delta.afterDoc;
        for (uint256 i; i < writes.length; ++i) {
            uint256 n = writes[i];
            if (d.boolAt(d.get(n, "reverted"))) continue;
            bytes32 slot = bytes32(d.getUint(n, "slot", 256));
            if (_isModuleHash(slot) != hashes) continue;
            if (_restoreSlot(delta, d.getAddr(n, "address"), slot)) changed = true;
        }
    }

    function _restoreSlot(RpDelta memory delta, address a, bytes32 slot) private returns (bool) {
        RpDecl memory pre = delta.beforeWorld;
        RpDecl memory post = delta.afterWorld;
        uint256 from = _indexOf(pre.addr, a);
        uint256 to = _indexOf(post.addr, a);
        if (from == J.NONE || to == J.NONE || pre.kind[from] != K_GLAUX || post.kind[to] != K_GLAUX) return false;
        bytes32 before = _slotImage(delta.beforeDoc, pre, from, slot);
        bytes32 after_ = _slotImage(delta.afterDoc, post, to, slot);
        return before != after_ && _applyCloneDelta(a, slot, before, after_);
    }

    function _slotImage(JDoc memory d, RpDecl memory w, uint256 i, bytes32 slot) private view returns (bytes32) {
        uint256 node = w.node[i];
        return _storageValue(d, w, node, slot, _slot(d, node, slot));
    }

    function _applyCloneDelta(address a, bytes32 slot, bytes32 before, bytes32 after_) internal returns (bool) {
        bytes32 live = vm.load(a, slot);
        bytes32 mask = before ^ after_;
        if (_isModuleHash(slot)) mask = bytes32(type(uint256).max);
        bytes32 repaired = (live & ~mask) | (after_ & mask);
        if (live == repaired) return false;
        vm.store(a, slot, repaired);
        return true;
    }

    function _restoreReplaySnapshot(uint256 snapshot, bool remove) internal {
        bool restored = remove ? vm.revertToStateAndDelete(snapshot) : vm.revertToState(snapshot);
        if (!restored) revert ReplayTrace("snapshot.restore", snapshot);
    }

    function _deleteReplaySnapshot(uint256 snapshot) internal {
        if (!vm.deleteStateSnapshot(snapshot)) revert ReplayTrace("snapshot.delete", snapshot);
    }

    function _postShape(JDoc memory pd, RpDecl memory pw, JDoc memory ed, RpDecl memory ew)
        private
        pure
        returns (string memory)
    {
        if (ew.addr.length != pw.addr.length) return "the account set differs from the pre-world";
        for (uint256 i; i < ew.addr.length; ++i) {
            uint256 j = _indexOf(pw.addr, ew.addr[i]);
            string memory at = vm.toString(ew.addr[i]);
            if (j == J.NONE) return string.concat("undeclared account ", at);
            uint256 before = pw.kind[j];
            uint256 kind = ew.kind[i];
            bool created = (before == K_NONE || before == K_EOA) && kind == K_GLAUX;
            if (before != kind && !created) return string.concat("kind change at ", at);
            if (!_fixtureKept(pd, pw.node[j], ed, ew.node[i], kind)) {
                return string.concat("fixture state the replay cannot follow at ", at);
            }
        }
        return "";
    }

    function _fixtureKept(JDoc memory pd, uint256 pe, JDoc memory ed, uint256 ee, uint256 kind)
        private
        pure
        returns (bool)
    {
        if (kind == K_REVERTER || kind == K_CALLER || _isModuleKind(kind)) {
            return pd.equal(pd.get(pe, "fixture"), ed, ed.get(ee, "fixture"));
        }
        if (kind == K_ERC20) {
            return pd.equal(pd.get(pd.get(pe, "fixture"), "mode"), ed, ed.get(ed.get(ee, "fixture"), "mode"));
        }
        if (kind == K_GLAUX) {
            uint256 fx = ed.get(ee, "fixture");
            ed.requireKeys(fx, "impl");
            return ed.getAddr(fx, "impl") == IMPL_ADDR;
        }
        if (kind != K_EP) ed.requireKeys(ed.get(ee, "fixture"), "");
        return true;
    }

    function _indexOf(address[] memory set, address a) internal pure returns (uint256) {
        for (uint256 i; i < set.length; ++i) {
            if (set[i] == a) return i;
        }
        return J.NONE;
    }

    /// @dev Only JSON parsing runs with metering paused. Keep it in a separate frame so a parser revert
    /// can be caught, metering restored, and the original revert data propagated. The caller must not be
    /// paused already: metering resumes unconditionally on both paths.
    function _parseUnmetered(bytes memory raw, uint256 depth) internal returns (JDoc memory) {
        vm.pauseGasMetering();
        try this.parseReplayJson(raw, depth) returns (JDoc memory parsed) {
            vm.resumeGasMetering();
            return parsed;
        } catch (bytes memory err) {
            vm.resumeGasMetering();
            assembly ("memory-safe") {
                revert(add(err, 0x20), mload(err))
            }
        }
    }

    function parseReplayJson(bytes calldata raw, uint256 depth) external pure returns (JDoc memory) {
        return J.parse(raw, depth);
    }

    // ===================================================================================== entry points

    /// @notice Replays one machine.tx vector: the JSON text of one element of a shard's `vectors` array.
    function _replayVector(bytes memory b, uint256 probe, address target, string memory cause)
        internal
        returns (string memory id, RpVerdict memory v)
    {
        JDoc memory d = _parseUnmetered(b, J.FULL);
        d.requireKeys(0, "id,op,calldata,ctx,pre,expected");
        if (!d.isStr(d.get(0, "op"), "machine.tx")) revert ReplayFormat("vector.op", 0);
        id = d.idAt(d.get(0, "id"));
        (RpDecl memory w, RpRun memory r) = _prepareVector(d, probe, target);
        v = _core(d, w, d, d.get(0, "expected"), r, cause);
    }

    /// @dev Reads the machine vector's pre-world, context and action before validating its expected result.
    function _prepareVector(JDoc memory d, uint256 probe, address target)
        private
        returns (RpDecl memory w, RpRun memory r)
    {
        uint256 ctx = d.get(0, "ctx");
        uint256 profile = d.find(ctx, "profile");
        d.requireKeys(ctx, profile == J.NONE ? "action,context" : "action,context,profile");
        if (profile != J.NONE) d.enumAt(profile, "spec");
        uint256 pre = d.get(0, "pre");
        d.requireKeys(pre, "world");
        w = _declare(d, d.get(pre, "world"));
        _validateWorld(d, w);
        _applyContext(d, d.get(ctx, "context"), w);
        uint256 action = d.get(ctx, "action");
        d.requireKeys(action, "sender,to,value,gas");
        r = _action(d, action, d.getBytes(0, "calldata"));
        r.rebuild = true;
        r.probe = probe;
        r.target = target;
    }

    /// @notice Builds the initial world of a sequence from its `pre` object and checks the reconstruction.
    function _buildSequenceWorld(bytes memory pre, bytes memory context) internal {
        JDoc memory d = _parseUnmetered(pre, J.FULL);
        RpDecl memory w = _declare(d, 0);
        _validateWorld(d, w);
        _applyContext(_parseUnmetered(context, J.FULL), 0, w);
        _build(d, w);
        _checkWorld(d, w, RpCheck(false, ""));
    }

    /// @notice Replays one step of a sequence on the current world. `prev` is the world before the step: the `pre`
    /// object of the world (`prevIsWorld`) or the previous step on this world, whose `expected.post` is used.
    /// @dev _core increments the origin nonce in the live world before the pranked call.
    function _replayStep(
        bytes memory step,
        bytes memory prev,
        bool prevIsWorld,
        bytes memory context,
        string memory cause
    ) internal returns (RpVerdict memory v) {
        JDoc memory s = _parseUnmetered(step, J.FULL);
        s.requireKeys(0, "world,action,expected");
        JDoc memory p = _parseUnmetered(prev, J.FULL);
        RpDecl memory w = _declare(p, prevIsWorld ? 0 : p.get(p.get(0, "expected"), "post"));
        _applyContext(_parseUnmetered(context, J.FULL), 0, w);
        uint256 a = s.get(0, "action");
        s.requireKeys(a, "data,gas,sender,to,value");
        RpRun memory r = _action(s, a, s.getBytes(a, "data"));
        v = _core(p, w, s, s.get(0, "expected"), r, cause);
    }
}
