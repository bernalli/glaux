// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {VmSafe} from "forge-std/Vm.sol";
import {
    SEL_CONFIG,
    SEL_PQ_CERT,
    SEL_MIGRA,
    SEL_PQ_MODULE,
    SEL_PQ_SPEND,
    SEL_UPDATE_SPEND,
    SEL_INIT
} from "../../src/lib/GlauxConstants.sol";

/// @notice The shape of the core frames of a clone in a recorded state diff (spec §5.1, "GlauxCold", and the
/// "GlauxChecks" roles). The core of a clone runs in up to three runtimes: GlauxAccount (I) by the clone's delegation,
/// GlauxCold (R) by one DELEGATECALL from I, and GlauxChecks (C) by STATICCALL from R. Every entry of the diff is
/// attributed to the frame that issued it, from the call tree (depth and the enclosing frame), never from the
/// recorder's accessor alone: a DELEGATECALL keeps the sender of the frame it runs in, so the accessor of the jump to
/// R is the clone's caller.
/// @dev Fixture addresses: the same in every test world of this suite. One linear pass (`frames`) attributes every
/// entry a rule reads (`attributed`), and the checks read that attribution. Among the accesses that open no frame, a rule reads every
/// BALANCE and SELFDESTRUCT, and EXTCODESIZE, EXTCODEHASH and EXTCODECOPY of C or R: these are attributed by the same
/// rule as the openers. Measured on Forge 1.7.1, in direct, delegated and reverted frames: the recorder gives such an
/// entry the depth of a call the issuing frame would open (one more than the depth of the entry that opened that
/// frame), and the issuing frame's context as accessor. The other accesses read NONE: no rule reads them, and leaving
/// them out keeps the cost of the pass on the long sweeps.
library CoreFrames {
    address internal constant IMPL = address(uint160(0xA001));
    address internal constant P256_SOFT = 0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3;
    address internal constant SLH_VERIFIER = 0x8E54Ce06A80620061bf0c54251F5F888b800CAf9;
    address internal constant CHECKS = 0xe57C6AD3eAac7bf64b8D423aE6B80accD467D8C4;
    address internal constant COLD = 0xa334c6ca01C9747e2c831fc7eB2fEEB47dF23997;

    /// @dev A frame of the core. NONE: no frame of the core of the account (the test, the clone's proxy code, a
    /// backend, a callee of a signed call). SELF_READ: GlauxAccount in the clone, serving initHash() to R.
    uint8 internal constant NONE = 0;
    uint8 internal constant I = 1;
    uint8 internal constant R = 2;
    uint8 internal constant C = 3;
    uint8 internal constant SELF_READ = 4;

    bytes4 internal constant INIT_HASH_SELECTOR = bytes4(keccak256("initHash()"));

    /// @dev Per entry of a diff: `issuer[i]` is the core frame that issued entry i, `opened[i]` the core frame entry i
    /// opens, `parent[i]` + 1 the index of the entry that opened the frame issuing entry i (0: none). Every opener and
    /// every access a rule reads (`attributed`) is attributed. Only a frame opener (call, delegation, creation) opens a frame:
    /// the other entries read NONE in `opened`. `account` is the clone.
    struct Frames {
        address account;
        bytes issuer;
        bytes opened;
        uint256[] parent;
    }

    // ================================================================================================ tree

    /// @dev An entry that opens a frame. Resume, the BALANCE and EXTCODE reads and SELFDESTRUCT do not.
    function opensFrame(VmSafe.AccountAccess memory x) internal pure returns (bool) {
        return x.kind == VmSafe.AccountAccessKind.Call || x.kind == VmSafe.AccountAccessKind.StaticCall
            || x.kind == VmSafe.AccountAccessKind.DelegateCall || x.kind == VmSafe.AccountAccessKind.CallCode
            || x.kind == VmSafe.AccountAccessKind.Create;
    }

    /// @notice The kind and the account of `x`, read from the memory struct (second and third word, forge-std Vm.sol). The
    /// two passes below run on every entry of the long sweeps, so they compare the kind as a number, in the order of
    /// `VmSafe.AccountAccessKind`: 0 to 4 open a frame (Call, DelegateCall, CallCode, StaticCall, Create), 5 is
    /// SelfDestruct, 6 Resume, 7 Balance, 8 to 10 Extcodesize, Extcodehash, Extcodecopy. The order is a test of this
    /// suite (`test_coreFrames_recorderKindOrder`). A rule reads every SelfDestruct and Balance, and an Extcode access
    /// of C or R only.
    function kindAndTarget(VmSafe.AccountAccess memory x) internal pure returns (uint256 k, address target) {
        assembly ("memory-safe") {
            k := mload(add(x, 0x20))
            target := mload(add(x, 0x40))
        }
    }

    /// @notice Whether the entry of kind `k` at `target` is attributed: an opener, or an access a rule reads.
    function attributed(uint256 k, address target) internal pure returns (bool) {
        if (k < 5) return true;
        if (k == 6) return false;
        return k < 8 || target == CHECKS || target == COLD;
    }

    /// @notice Attribute every opener of `d` and every access a rule reads (`attributed`) to the core frame of `account` that
    /// issued it, in one pass over the call tree. The recorder lists entries in execution order: the frame that issued
    /// an entry is the nearest earlier opener one level up, for an access that opens no frame as for an opener.
    function frames(VmSafe.AccountAccess[] memory d, address account) internal pure returns (Frames memory f) {
        uint256 n = d.length;
        f.account = account;
        f.issuer = new bytes(n);
        f.opened = new bytes(n);
        f.parent = new uint256[](n);
        uint256[] memory stack = new uint256[](n);
        uint256 sp;
        for (uint256 i = 0; i < n; i++) {
            VmSafe.AccountAccess memory x = d[i];
            (uint256 k, address target) = kindAndTarget(x);
            if (!attributed(k, target)) continue;
            bool opener = k < 5;
            while (sp > 0 && d[stack[sp - 1]].depth >= x.depth) {
                sp--;
            }
            uint8 from = NONE;
            if (sp > 0 && d[stack[sp - 1]].depth + 1 == x.depth) {
                uint256 p = stack[sp - 1];
                f.parent[i] = p + 1;
                from = uint8(f.opened[p]);
            }
            f.issuer[i] = bytes1(from);
            if (!opener) continue;
            f.opened[i] = bytes1(_opens(d, f, i, from, account));
            stack[sp++] = i;
        }
    }

    /// @dev The core frame entry `i` opens, given the frame `from` that issued it.
    function _opens(VmSafe.AccountAccess[] memory d, Frames memory f, uint256 i, uint8 from, address account)
        private
        pure
        returns (uint8)
    {
        VmSafe.AccountAccess memory x = d[i];
        if (x.kind == VmSafe.AccountAccessKind.DelegateCall && x.account == IMPL) {
            // The clone's delegation: the clone's frame forwards its calldata and keeps its sender.
            if (f.parent[i] == 0) return NONE;
            uint256 q = f.parent[i] - 1;
            VmSafe.AccountAccess memory clone = d[q];
            bool callKind =
                clone.kind == VmSafe.AccountAccessKind.Call || clone.kind == VmSafe.AccountAccessKind.StaticCall;
            if (!callKind || clone.account != account || x.accessor != clone.accessor) return NONE;
            if (keccak256(x.data) != keccak256(clone.data)) return NONE;
            if (clone.accessor == account && uint8(f.issuer[q]) == R) return SELF_READ;
            return I;
        }
        if (x.kind == VmSafe.AccountAccessKind.DelegateCall && x.account == COLD) return from == I ? R : NONE;
        if (x.kind == VmSafe.AccountAccessKind.StaticCall && x.account == CHECKS) {
            if (from == R) return C;
            if (from == I) {
                bytes memory cd = d[f.parent[i] - 1].data;
                if (cd.length >= 4 && bytes4(cd) == SEL_PQ_SPEND) return C;
            }
        }
        return NONE;
    }

    /// @notice The core frame that issued entry `i`.
    function issuerOf(Frames memory f, uint256 i) internal pure returns (uint8) {
        return uint8(f.issuer[i]);
    }

    /// @notice The core frame entry `i` opens.
    function openedBy(Frames memory f, uint256 i) internal pure returns (uint8) {
        return uint8(f.opened[i]);
    }

    /// @notice `frames(d, account)`, then the core frame that issued entry `i`.
    function issuerOf(VmSafe.AccountAccess[] memory d, uint256 i, address account) internal pure returns (uint8) {
        return uint8(frames(d, account).issuer[i]);
    }

    /// @notice Whether entry `i` is issued by the I frame of the account (not by R, C, the initHash() read or another
    /// contract).
    function byAccountFrame(Frames memory f, uint256 i) internal pure returns (bool) {
        return uint8(f.issuer[i]) == I;
    }

    /// @notice Whether the DELEGATECALL at `i` is issued inside the core of the account: the jump of I to R, or the
    /// clone's delegation that serves R's initHash() read (spec §5.1, lines 1365-1366 and 1421-1422). `check` proves
    /// the shape of both; every other delegation of a diff is a clone's delegation of an operation.
    function isCoreDelegation(Frames memory f, VmSafe.AccountAccess[] memory d, uint256 i)
        internal
        pure
        returns (bool)
    {
        if (d[i].kind != VmSafe.AccountAccessKind.DelegateCall) return false;
        return uint8(f.issuer[i]) == I || uint8(f.opened[i]) == SELF_READ;
    }

    // ============================================================================================= checks

    /// @notice Every entry issued by a core frame of the account has the shape of spec §5.1 and of the "GlauxChecks"
    /// roles, and every operation of the clone (every I frame) jumps to R as many times as `jumpBounds` of its
    /// calldata allows. Returns the number of jumps. Precisely:
    /// - I jumps to R only by a DELEGATECALL to COLD with the whole calldata of the clone's frame, untransformed, the
    ///   sender and the value kept, for an entry of the closed list, once per operation at most (spec §5.1, lines
    ///   1365-1366 and 1372-1388; §4.1, line 792);
    /// - I does not reach the SLH verifier, and reaches C only on SEL_PQ_SPEND (spec §5.1, line 1360; §4.1, lines
    ///   786-788);
    /// - R makes STATICCALLs only, to C, P256_SOFT, 0x01, 0x02, 0x100, or to the clone itself for initHash() (spec
    ///   §5.1, lines 1410-1415 and 1421-1422); the curve backends only on the entries that carry blocks;
    /// - C makes STATICCALLs only, to the SLH verifier, P256_SOFT, 0x01, 0x02 or 0x100 (spec §5.1, lines 1262-1263);
    /// - GlauxAccount serving initHash() to R is asked initHash() only and makes no call.
    /// - I never reads the code, the code hash or the balance of C or R. Spec §4.1: no other code of the core puts
    ///   those addresses on the stack, and the hot paths neither call nor inspect them. Spec §5.1: outside the jump,
    ///   I does not access R.
    /// - R and C issue no SELFDESTRUCT and read no balance (spec §5.1, "Limiti di R" and "Purezza di C").
    /// The other calls of I (curve verifiers, the signed Calls, which may also target C or R: spec §4.1, lines
    /// 770-772) are left to the caller's own rules.
    function checkOperation(VmSafe.AccountAccess[] memory d, Frames memory f) internal pure returns (uint256 jumps) {
        uint256 operations;
        for (uint256 i = 0; i < d.length; i++) {
            VmSafe.AccountAccess memory x = d[i];
            (uint256 k, address target) = kindAndTarget(x);
            if (k > 4) {
                if (attributed(k, target)) _checkAccess(x, uint8(f.issuer[i]));
                continue;
            }
            uint8 from = uint8(f.issuer[i]);
            uint8 opened = uint8(f.opened[i]);
            if (opened == I) {
                operations++;
                _requireJumpCount(d, f, i);
            } else if (opened == SELF_READ) {
                require(x.data.length == 4 && bytes4(x.data) == INIT_HASH_SELECTOR, "core: R read more than initHash()");
            }
            if (from == I) {
                require(x.kind != VmSafe.AccountAccessKind.CallCode, "core: the account frame issued CALLCODE");
                if (x.kind == VmSafe.AccountAccessKind.DelegateCall) {
                    _requireJump(d, f, i);
                    jumps++;
                }
                if (x.kind == VmSafe.AccountAccessKind.StaticCall) {
                    require(x.account != COLD, "core: the account frame reached R by STATICCALL");
                    if (x.account == CHECKS) {
                        require(opened == C, "core: the account frame reached C outside SEL_PQ_SPEND");
                    }
                } else if (x.kind == VmSafe.AccountAccessKind.Call && (x.account == CHECKS || x.account == COLD)) {
                    bytes memory cd = d[f.parent[i] - 1].data;
                    bytes4 sel = cd.length >= 4 ? bytes4(cd) : bytes4(0);
                    require(!(isColdEntry(sel) && sel != SEL_UPDATE_SPEND), "core: the account frame called C or R");
                }
                require(x.account != SLH_VERIFIER, "core: the account frame reached the SLH verifier");
            } else if (from == R) {
                require(x.kind == VmSafe.AccountAccessKind.StaticCall, "core: R issued a call other than STATICCALL");
                require(x.accessor == f.account, "core: R call accessor is not the clone");
                require(_inRList(x, f.account), "core: R called outside its closed list");
                if (_isCurveBackend(x.account)) {
                    // The curve pair R verifies is that of INIT_RESERVE, a block of SEL_CONFIG or SEL_UPDATE_SPEND
                    // (spec §5.1, lines 1360-1361 and 1413-1414).
                    bytes memory jump = d[f.parent[i] - 1].data;
                    bytes4 sel = bytes4(jump);
                    require(sel == SEL_CONFIG || sel == SEL_UPDATE_SPEND, "core: R verified a curve outside the blocks");
                }
            } else if (from == C) {
                require(x.kind == VmSafe.AccountAccessKind.StaticCall, "core: C issued a call other than STATICCALL");
                require(x.accessor == CHECKS, "core: C call accessor is not C");
                require(_inCList(x.account), "core: C called outside its closed list");
            } else if (from == SELF_READ) {
                require(false, "core: initHash() made a call");
            }
        }
        require(operations > 0, "core: no operation of the account in the diff");
    }

    /// @notice `checkOperation` on the attribution of `d` for `account`.
    function checkOperation(VmSafe.AccountAccess[] memory d, address account) internal pure returns (uint256) {
        return checkOperation(d, frames(d, account));
    }

    /// @notice The selectors of the closed list of spec §5.1 (lines 1374-1388) present in this source: SEL_CONFIG,
    /// SEL_PQ_CERT, SEL_MIGRA, SEL_PQ_MODULE, SEL_UPDATE_SPEND, SEL_INIT (with m >= 1). SEL_PQ_SPEND is not in the
    /// list (line 1388).
    function isColdEntry(bytes4 sel) internal pure returns (bool) {
        return sel == SEL_CONFIG || sel == SEL_PQ_CERT || sel == SEL_MIGRA || sel == SEL_PQ_MODULE
            || sel == SEL_UPDATE_SPEND || sel == SEL_INIT;
    }

    /// @notice Whether a jump with calldata `data` serves an entry of the closed list: an entry of `isColdEntry`, and
    /// SEL_INIT only with a well-formed birth opening and at least one fingerprint (spec §5.1, the row of SEL_INIT,
    /// and spec §5.8).
    function isColdJump(bytes memory data) internal pure returns (bool) {
        if (data.length < 4 || !isColdEntry(bytes4(data))) return false;
        if (bytes4(data) != SEL_INIT) return true;
        (bool wellFormed, uint256 m) = birthFingerprints(data);
        return wellFormed && m > 0;
    }

    /// @notice The number m of fingerprints of the birth that a SEL_INIT calldata carries (spec §5.8). The birth
    /// opening follows the selector: n(1), n slot hashes of 32 bytes, pqEpoch(4), four keyIds of 32 bytes, salt(32)
    /// (HashOpening, spec §5.6). m counts the nonzero keyIds. `wellFormed` is false when the opening alone already
    /// fails a step before step 7: n is not 3 or 4, the calldata ends inside the opening, or the vector and the epoch
    /// are not canonical (step 2: a zero vector if and only if pqEpoch = 0), or pqEpoch is not m = 0 ? 0 : 1, or the
    /// salt is not zero (step 3).
    function birthFingerprints(bytes memory data) internal pure returns (bool wellFormed, uint256 m) {
        if (data.length < 5) return (false, 0);
        uint256 n = uint8(data[4]);
        if (n != 3 && n != 4) return (false, 0);
        uint256 epochAt = 5 + 32 * n;
        uint256 ids = epochAt + 4;
        if (data.length < ids + 4 * 32 + 32) return (false, 0);
        uint256 epoch;
        bytes32 salt;
        assembly ("memory-safe") {
            let p := add(data, 32)
            epoch := shr(224, mload(add(p, epochAt)))
            salt := mload(add(p, add(ids, 128)))
        }
        bytes32[4] memory keyIds;
        bool distinct = true;
        for (uint256 j = 0; j < 4; j++) {
            bytes32 id;
            assembly ("memory-safe") {
                id := mload(add(add(data, 32), add(ids, mul(j, 32))))
            }
            keyIds[j] = id;
            if (id != bytes32(0)) {
                for (uint256 k = 0; k < j; k++) {
                    if (keyIds[k] == id) distinct = false;
                }
                m++;
            }
        }
        wellFormed = distinct && epoch == (m == 0 ? 0 : 1) && salt == bytes32(0);
    }

    /// @notice The number of jumps one operation with calldata `data` makes. `completed`: the I frame of the operation
    /// did not revert. "Al dispatch" (spec §5.1): SEL_CONFIG, SEL_PQ_CERT, SEL_MIGRA and SEL_UPDATE_SPEND jump before
    /// any check of their body, so exactly once (spec §5.1, the rows of the closed list, line 1378 for SEL_MIGRA).
    /// SEL_INIT jumps only at step 7 and only with m >= 1 (spec §5.8). With m =
    /// 0 it never jumps (spec §4.1: SEL_INIT with m = 0 is a hot path), nor with an opening that already fails a step
    /// before step 7 (`birthFingerprints`).
    /// With m >= 1 a completed birth jumped exactly once, and a refused one at most once, because steps 1 to 6 can
    /// refuse it before the jump. SEL_PQ_MODULE is in the list but this source refuses it in I before the jump: at
    /// most once. Every other entry: never (spec §4.1).
    function jumpBounds(bytes memory data, bool completed) internal pure returns (uint256 least, uint256 most) {
        bytes4 sel = data.length >= 4 ? bytes4(data) : bytes4(0);
        if (sel == SEL_CONFIG || sel == SEL_PQ_CERT || sel == SEL_MIGRA || sel == SEL_UPDATE_SPEND) return (1, 1);
        if (sel == SEL_INIT) {
            (bool wellFormed, uint256 m) = birthFingerprints(data);
            if (!wellFormed || m == 0) return (0, 0);
            return completed ? (1, 1) : (0, 1);
        }
        if (sel == SEL_PQ_MODULE) return (0, 1);
        return (0, 0);
    }

    // ============================================================================================ internals

    /// @dev Entry `i` is the jump of spec §5.1, lines 1365-1366: a DELEGATECALL to COLD issued by I, whose call data
    /// is the whole calldata of the clone's frame, untransformed, with the sender and the value of that frame, for an
    /// entry of the closed list (lines 1372-1388).
    function _requireJump(VmSafe.AccountAccess[] memory d, Frames memory f, uint256 i) private pure {
        VmSafe.AccountAccess memory x = d[i];
        VmSafe.AccountAccess memory p = d[f.parent[i] - 1];
        require(x.account == COLD, "core: jump: unexpected delegation target");
        require(keccak256(x.data) == keccak256(p.data), "core: jump: calldata not the whole frame calldata");
        require(x.accessor == p.accessor, "core: jump: sender not kept");
        require(x.value == p.value, "core: jump: value not kept");
        require(isColdJump(x.data), "core: jump: entry outside the closed list");
    }

    /// @dev An access that opens no frame, issued by the core frame `from`: BALANCE, EXTCODESIZE, EXTCODEHASH,
    /// EXTCODECOPY or SELFDESTRUCT. I never inspects C or R (spec §4.1, §5.1). R and C issue no SELFDESTRUCT and no
    /// BALANCE (spec §5.1). The accesses of other frames are left to the caller's own rules.
    function _checkAccess(VmSafe.AccountAccess memory x, uint8 from) private pure {
        VmSafe.AccountAccessKind k = x.kind;
        bool inspection = k == VmSafe.AccountAccessKind.Balance || k == VmSafe.AccountAccessKind.Extcodesize
            || k == VmSafe.AccountAccessKind.Extcodehash || k == VmSafe.AccountAccessKind.Extcodecopy;
        if (from == I) {
            require(
                !(inspection && (x.account == CHECKS || x.account == COLD)), "core: the account frame inspected C or R"
            );
        } else if (from == R) {
            require(k != VmSafe.AccountAccessKind.SelfDestruct, "core: R issued SELFDESTRUCT");
            require(k != VmSafe.AccountAccessKind.Balance, "core: R read a balance");
        } else if (from == C) {
            require(k != VmSafe.AccountAccessKind.SelfDestruct, "core: C issued SELFDESTRUCT");
            require(k != VmSafe.AccountAccessKind.Balance, "core: C read a balance");
        } else if (from != NONE) {
            require(!(inspection && (x.account == CHECKS || x.account == COLD)), "core: initHash() inspected C or R");
            require(k != VmSafe.AccountAccessKind.SelfDestruct, "core: initHash() issued SELFDESTRUCT");
        }
    }

    /// @dev The jumps issued by the I frame opened at `p` are within `jumpBounds` of its calldata.
    function _requireJumpCount(VmSafe.AccountAccess[] memory d, Frames memory f, uint256 p) private pure {
        uint256 n;
        uint256 checksCalls;
        for (uint256 j = p + 1; j < d.length; j++) {
            if (d[j].depth <= d[p].depth && opensFrame(d[j])) break;
            if (f.parent[j] != p + 1) continue;
            if (d[j].kind == VmSafe.AccountAccessKind.DelegateCall) n++;
            if (d[j].kind == VmSafe.AccountAccessKind.StaticCall && d[j].account == CHECKS) checksCalls++;
        }
        bytes memory cd = d[p].data;
        bytes4 sel = cd.length >= 4 ? bytes4(cd) : bytes4(0);
        (uint256 least, uint256 most) = jumpBounds(cd, !d[p].reverted);
        if (sel == SEL_INIT) {
            (bool wellFormed, uint256 m) = birthFingerprints(cd);
            require(n == 0 || wellFormed, "core: a birth with a malformed opening jumped to R");
            require(n == 0 || m > 0, "core: a birth without fingerprints jumped to R");
            require(n >= least, "core: a completed birth with fingerprints did not jump to R");
        }
        require(n >= least, "core: an entry of the closed list did not jump to R");
        require(n <= most, "core: a jump to R outside the closed list, or twice in one operation");
        if (!d[p].reverted && n > 0) {
            for (uint256 i = p + 1; i < d.length; i++) {
                if (f.parent[i] == p + 1 && uint8(f.opened[i]) == R) {
                    require(!d[i].reverted, "core: the account frame swallowed a reverted jump to R");
                }
            }
        }
        if (sel == SEL_PQ_SPEND) {
            require(checksCalls <= 1, "core: SEL_PQ_SPEND reached C more than once");
        }
    }

    function _inRList(VmSafe.AccountAccess memory x, address account) private pure returns (bool) {
        uint160 t = uint160(x.account);
        if (x.account == account) return x.data.length == 4 && bytes4(x.data) == INIT_HASH_SELECTOR;
        return x.account == CHECKS || x.account == P256_SOFT || t == 1 || t == 2 || t == 0x100;
    }

    function _isCurveBackend(address target) private pure returns (bool) {
        uint160 t = uint160(target);
        return target == P256_SOFT || t == 1 || t == 2 || t == 0x100;
    }

    function _inCList(address target) private pure returns (bool) {
        uint160 t = uint160(target);
        return target == SLH_VERIFIER || target == P256_SOFT || t == 1 || t == 2 || t == 0x100;
    }
}
