// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {PackedUserOperation} from "./interfaces/PackedUserOperation.sol";
import {GlauxChecks} from "./GlauxChecks.sol";
import {CHECKS_HASH} from "./GlauxCold.sol";
import {Configured, Discover, Executed} from "./lib/GlauxConstants.sol";
import "./lib/GlauxConstants.sol" as G;
import {GlauxCommit} from "./lib/GlauxCommit.sol";
import {GlauxChecksBridge} from "./lib/GlauxChecksBridge.sol";
import {GlauxCodec} from "./lib/GlauxCodec.sol";
import {GlauxDigest} from "./lib/GlauxDigest.sol";
import {GlauxVerify} from "./lib/GlauxVerify.sol";
import {GlauxState} from "./lib/GlauxState.sol";

// Runtime hash of GlauxCold with the testnet-candidate NICK addresses (canonical: false). Recompute at the canonical ceremony.
bytes32 constant COLD_HASH = 0xe0ebef9d923004d78916b34db712c86f331fd6ba08d011dd73beb104024ba36d;

/// @notice Account implementation for deterministic clones.
contract GlauxAccount is GlauxChecksBridge {
    /// @dev Key of the last configuration state published on this clone: pqEpoch in bits 0-31, updateNonce in
    /// bits 32-47, bit 48 set; zero until the first publication. Only publishConfig reads or writes this slot.
    uint256 private constant PUBLISHED_SLOT = uint256(keccak256("glaux.account.published")) - 1;

    // Two cold accesses (including delegation), value transfer, account creation and local instructions.
    // Each supported fork must qualify this upper bound against the deployed bytecode.
    uint256 private constant CALL_OVERHEAD = 39_456;

    // Overhead of a value transfer to an account with no balance and no code: the call may create the account, and
    // the bound leaves headroom for a fork that reprices account creation. A zero-value call never pays it.
    uint256 private constant CALL_OVERHEAD_NEW_ACCOUNT = 250_000;

    // Bit 255 of the calls cursor passed to _runCalls: refuse every call after the first once the account is in PQ
    // mode. A calldata cursor never reaches this bit.
    uint256 private constant STOP_ON_PQ = 1 << 255;

    // Largest nonce or module-epoch step that one module frame may make on an account in PQ mode (spec §5.10).
    uint256 private constant STEP_MAX = 255;

    uint256 private constant PQ_CALLS_AT = 4 + 5 + G.PQ_OPENING_LEN + G.PQ_PAIR_LEN;

    address private immutable COLD;
    address private immutable P256_SOFT;
    bytes32 private immutable INIT_HASH;

    struct CurvePair {
        GlauxCodec.CurveOpening opening;
        GlauxCodec.CurveSig sig0;
        GlauxCodec.CurveSig sig1;
    }

    /// @notice Bind the curve backend, the cold runtime, the checks contract and the creation hash of this
    /// implementation's clones. The curve backend and both runtimes must carry the pinned code (spec §5.1).
    constructor(address p256Soft, address cold, address checks) GlauxChecksBridge(checks) {
        if (p256Soft.codehash != G.P256_SOFT_HASH || cold.codehash != COLD_HASH || checks.codehash != CHECKS_HASH) {
            revert G.BadState();
        }
        COLD = cold;
        P256_SOFT = p256Soft;
        INIT_HASH = GlauxCommit.initHash(address(this));
    }

    /// @notice Dispatch compact operations and accept incoming value.
    fallback() external payable {
        if (msg.data.length >= 4) {
            bytes4 sel = msg.sig;
            if (sel == G.SEL_SPEND) {
                _spend(GlauxState.loadState());
                return;
            }
            if (sel == G.SEL_UPDATE_SPEND) {
                _updateAndSpend();
                return;
            }
            if (sel == G.SEL_CONFIG || sel == G.SEL_PQ_CERT || sel == G.SEL_MIGRA || sel == G.SEL_PQ_MODULE) {
                _callCold();
                return;
            }
            if (sel == G.SEL_PQ_SPEND) {
                _pqSpend(GlauxState.loadState());
                return;
            }
            if (sel == G.SEL_INIT) {
                _initialize(GlauxState.loadState());
                return;
            }
            if (sel == G.SEL_PUBLISH) {
                _publishConfig(GlauxState.loadState());
                return;
            }
            if (sel == G.SEL_EXEC4337) {
                _execute4337(GlauxState.loadState());
                return;
            }
        }
        // Spec §5.9: plain value transfers reach the clone with empty calldata, which its runtime accepts without
        // entering this code. Any other unknown selector, with or without value, passes the state guard below and
        // is forwarded to the admissible module with its value, or refused with NoModule (spec §5.10).
        uint256 beforeState = GlauxState.loadState();
        if (beforeState & (G.ANCHORED | G.LOCK | G.MODE_PQ | G.UPGRADED) != (G.ANCHORED | G.MODE_PQ)) {
            revert G.NoModule();
        }
        _forwardIfAdmissible(beforeState);
        revert G.NoModule();
    }

    /// @dev Returns to Solidity only for an inadmissible module. A delegation exits the account frame
    /// with the module's raw result after checking the protected state bits and, on an account in PQ mode, the
    /// transitions of the core slots (spec §5.10).
    function _forwardIfAdmissible(uint256 beforeState) private {
        uint256 beforeWord = GlauxState.loadModuleWord();
        (address target,) = GlauxState.unpackModule(beforeWord);
        if (target == address(0) || target.code.length == 0) return;
        uint256 hashSlot = G.MODULE_HASH_SLOT;
        bytes32 expected;
        assembly ("memory-safe") {
            expected := sload(hashSlot)
        }
        if (target.codehash != expected) return;

        // An EIP-7702 delegation designator (0xef0100 || address) is never admissible: its code hash pins the
        // designator, not the code that a DELEGATECALL to it would run. The three leading code bytes are copied
        // to scratch memory, zero-padded for shorter code, and the shift drops the other 29 bytes of the word.
        uint256 prefix;
        assembly ("memory-safe") {
            extcodecopy(target, 0, 0, 3)
            prefix := shr(232, mload(0))
        }
        if (prefix == 0xef0100) return;

        bool ok;
        assembly ("memory-safe") {
            let buf := mload(0x40)
            calldatacopy(buf, 0, calldatasize())
            ok := delegatecall(gas(), target, buf, calldatasize(), 0, 0)
        }
        // Preserve bits 57–63 and prevent an active PQ mode from being cleared.
        uint256 afterState = GlauxState.loadState();
        uint256 protectedBits = 0xfe00000000000000 | (beforeState & G.MODE_PQ);
        if ((beforeState ^ afterState) & protectedBits != 0) revert G.BadState();
        if (_moduleFrameFault(beforeState, afterState, beforeWord, expected) != 0) revert G.BadState();
        assembly ("memory-safe") {
            let buf := mload(0x40)
            returndatacopy(buf, 0, returndatasize())
            if iszero(ok) { revert(buf, returndatasize()) }
            return(buf, returndatasize())
        }
    }

    /// @dev Nonzero when a module frame left the core slots of an account in PQ mode in a state that no sequence of
    /// at most STEP_MAX core operations reaches (spec §5.10). Every rule is evaluated and the failures are combined
    /// into one word, so a single check follows. `beforeWord` and `expected` are the module word and code hash read
    /// before the delegation; only the slots written by the frame are read again.
    /// S1: only the nonce, bits 0-39, of the state word changes. S2: the nonce advances by at most STEP_MAX, modulo
    /// 2^40. M1: bits 192-255 of the module word stay zero. M2: the epoch advances by at most STEP_MAX, modulo 2^32.
    /// M3: an unchanged epoch keeps the module word and the code hash. M4: a changed epoch stores a valid module
    /// pair. R1: the PQ root stays nonzero.
    function _moduleFrameFault(uint256 beforeState, uint256 afterState, uint256 beforeWord, bytes32 expected)
        private
        view
        returns (uint256 bad)
    {
        uint256 afterWord = GlauxState.loadModuleWord();
        bytes32 root = GlauxState.loadPqRoot();
        uint256 hashSlot = G.MODULE_HASH_SLOT;
        uint256 gate = G.MODE_PQ | G.UPGRADED;
        uint256 pq = G.MODE_PQ;
        assembly ("memory-safe") {
            let afterHash := sload(hashSlot)
            let epochStep := and(sub(shr(160, afterWord), shr(160, beforeWord)), 0xffffffff)
            // S1
            bad := and(xor(beforeState, afterState), not(0xffffffffff))
            // S2
            bad := or(bad, gt(and(sub(afterState, beforeState), 0xffffffffff), STEP_MAX))
            // M1
            bad := or(bad, shr(192, afterWord))
            // M2
            bad := or(bad, gt(epochStep, STEP_MAX))
            // M3
            bad := or(bad, mul(iszero(epochStep), or(xor(afterWord, beforeWord), xor(afterHash, expected))))
            // M4: a zero address goes with a zero hash, a nonzero address with a hash other than zero and keccak256("").
            let noModule := iszero(and(afterWord, 0xffffffffffffffffffffffffffffffffffffffff))
            let emptyHash := eq(afterHash, 0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470)
            bad := or(bad, mul(iszero(iszero(epochStep)), or(xor(noModule, iszero(afterHash)), emptyHash)))
            // R1
            bad := or(bad, iszero(root))
            // The rules hold for PQ mode with UPGRADED clear. Another state keeps the protected-bit check only.
            bad := mul(bad, eq(and(beforeState, gate), pq))
        }
    }

    function _openPair(uint256 st, uint256 p) private view returns (CurvePair memory pair) {
        uint256 limit = msg.data.length;
        pair.opening = GlauxCodec.curveOpening(p, limit);
        GlauxCommit.checkCommitment(st, pair.opening.c, INIT_HASH);
        pair.sig0 = GlauxCodec.curveSig(pair.opening.key0.kind, pair.opening.end, limit);
        pair.sig1 = GlauxCodec.curveSig(pair.opening.key1.kind, pair.sig0.end, limit);
    }

    /// @dev The vote of one seat on a spend. Kinds 1 to 3 sign the wrapped vote over the spend digest. A kind 4 seat
    /// signs the readable GlauxSpendVote struct instead: the fields of the spend, then its own index and slot hash.
    /// @param st The state the spend is checked on: its nonce is the signed one.
    function _requireSpendVote(
        GlauxCodec.Key memory key,
        GlauxCodec.CurveSig memory sig,
        uint256 index,
        bytes32 digest,
        uint256 st,
        uint40 expiry,
        bytes32 callsHash
    ) private view {
        if (key.kind == G.KIND_SECP256K1_EIP712) {
            digest = GlauxDigest.spendVoteStructHash(
                block.chainid, uint64(GlauxState.nonceOf(st)), expiry, callsHash, uint8(index), key.hash
            );
        } else {
            digest = GlauxDigest.wrap(keccak256(abi.encode(G.VOTE_TYPEHASH, digest, uint8(index), key.hash)));
        }
        _requireSignature(key, sig, digest, msg.data.length);
    }

    /// @dev The vote of one seat on an ERC-4337 operation or an ERC-1271 message. Kinds 1 to 3 sign the wrapped vote
    /// over the operation digest. A kind 4 seat signs the readable GlauxUserOpVote or GlauxMessageVote struct instead:
    /// the fields of the operation, then its own index and slot hash.
    function _requireValidationVote(
        GlauxCodec.Key memory key,
        GlauxCodec.CurveSig memory sig,
        uint256 index,
        bytes32 digest,
        bytes32 hash,
        uint40 validUntil,
        bool userOp,
        uint256 limit
    ) private view {
        if (key.kind != G.KIND_SECP256K1_EIP712) {
            digest = GlauxDigest.wrap(keccak256(abi.encode(G.VOTE_TYPEHASH, digest, uint8(index), key.hash)));
        } else if (userOp) {
            digest = GlauxDigest.userOpVoteStructHash(hash, validUntil, uint8(index), key.hash);
        } else {
            digest = GlauxDigest.messageVoteStructHash(block.chainid, hash, validUntil, uint8(index), key.hash);
        }
        _requireSignature(key, sig, digest, limit);
    }

    function _spend(uint256 st) private {
        GlauxState.requireAnchored(st);
        GlauxState.requireClear(st, G.LOCK | G.MODE_PQ | G.UPGRADED);
        (uint256 next, uint256 callsAt, bytes32 digest) = _checkSpend(st, 4);
        _executeSpend(next, callsAt, digest);
    }

    /// @dev The checks contract authenticates the spend. Bind its verdict to the calls executed here (spec §5.6).
    function _pqSpend(uint256 st) private {
        uint256 required = G.ANCHORED | G.MODE_PQ;
        if (st & (required | G.LOCK | G.UPGRADED) != required) revert G.BadState();

        bytes32 root = GlauxState.loadPqRoot();
        uint256 reply = _callChecks(GlauxChecks.checkPqSpend.selector, st, root, 0, msg.data[4:], 32);
        bytes32 authenticated;
        assembly ("memory-safe") {
            authenticated := mload(reply)
        }
        uint40 expiry = GlauxCodec.validUntil(4, msg.data.length);
        (bytes32 callsHash, uint256 end) = GlauxCodec.callsHash(PQ_CALLS_AT, msg.data.length);
        bytes32 digest = GlauxDigest.pqSpendDigest(root, uint64(GlauxState.nonceOf(st)), expiry, callsHash);
        if (end != msg.data.length || digest != authenticated) revert G.BadState();
        _executeSpend(st + 1, PQ_CALLS_AT, digest);
    }

    /// @dev The cold runtime applies the blocks without writing and returns the staged state, the staged root
    /// and the cursor of the final spend (spec §5.1). The spend is verified and executed here, on that state.
    function _updateAndSpend() private {
        (bytes32 st, bytes32 root, bytes32 p) = _callCold();
        // The final spend is checked as a spend (spec §7.4), so the staged state passes the whole state guard of
        // spec §7.1 again, in this runtime: anchored, and neither locked, nor in PQ mode, nor upgraded. A staged
        // state outside the guard is refused before any read of the operation, any write and any call.
        if (uint256(st) & (G.ANCHORED | G.LOCK | G.MODE_PQ | G.UPGRADED) != G.ANCHORED) revert G.BadState();
        (uint256 next, uint256 callsAt, bytes32 digest) = _checkSpend(uint256(st), uint256(p));
        if (root != GlauxState.loadPqRoot()) GlauxState.storePqRoot(root);
        _executeSpend(next, callsAt, digest);
    }

    function _checkSpend(uint256 st, uint256 p) private view returns (uint256 next, uint256 callsAt, bytes32 digest) {
        uint40 expiry = GlauxCodec.validUntil(p, msg.data.length);
        GlauxCodec.checkValidUntil(expiry);
        CurvePair memory pair = _openPair(st, p + 5);
        callsAt = pair.sig1.end;
        (bytes32 callsHash, uint256 end) = GlauxCodec.callsHash(callsAt, msg.data.length);
        if (end != msg.data.length) revert G.BadEncoding();
        next = GlauxState.bumpNonce(st);
        digest = GlauxDigest.spendDigest(uint64(GlauxState.nonceOf(st)), expiry, callsHash);
        // Each revealed pre-state key signs its own slot vote. Both votes require distinct key material.
        if (GlauxCodec.sameKey(pair.opening.key0, pair.opening.key1, msg.data.length)) revert G.BadAuth();
        _requireSpendVote(pair.opening.key0, pair.sig0, pair.opening.header.i0, digest, st, expiry, callsHash);
        _requireSpendVote(pair.opening.key1, pair.sig1, pair.opening.header.i1, digest, st, expiry, callsHash);
    }

    function _executeSpend(uint256 next, uint256 callsAt, bytes32 digest) private {
        GlauxState.storeState(next | G.LOCK);
        _runCalls(callsAt);
        GlauxState.storeState(next);
        emit Executed(digest);
    }

    /// @dev The signed list was fully parsed before taking the lock. Ignore successful return data.
    /// The signed `minCallGas` is the exact gas budget of its call. The EIP-150 63/64 threshold checked before
    /// the call guarantees that the whole budget is available, so a relayer cannot starve a subcall with a low gas
    /// limit, and `call(m, ...)` forwards that budget and no more, so a target fallback cannot drain unbounded gas.
    /// With STOP_ON_PQ set in `p`, every call after the first is refused once the account is in PQ mode, so a batch
    /// authorized by the classical keys ends where an earlier call of the same batch migrated the account.
    function _runCalls(uint256 p) internal {
        bool stopOnPq = p & STOP_ON_PQ != 0;
        p &= ~STOP_ON_PQ;
        uint256 limit = msg.data.length;
        uint256 count = GlauxCodec.u8(p, limit);
        ++p;
        for (uint256 i; i < count; ++i) {
            if (stopOnPq && i != 0 && GlauxState.loadState() & G.MODE_PQ != 0) revert G.BadState();
            GlauxCodec.Call memory item = GlauxCodec.readCall(p, limit);
            p = item.end;
            bytes calldata data = GlauxCodec.bytesAt(item.data, limit);
            address target = item.to;
            uint256 value = item.value;
            uint256 m = item.minCallGas;
            assembly ("memory-safe") {
                let buf := mload(0x40)
                calldatacopy(buf, data.offset, data.length)
                // A value transfer to an account with no balance and no code may create it. An account with a
                // nonzero nonce only is counted as new too, which overstates the bound and is safe.
                let b := CALL_OVERHEAD
                if value {
                    if iszero(or(balance(target), extcodesize(target))) { b := CALL_OVERHEAD_NEW_ACCOUNT }
                }
                // For m > 0 the least x with x - floor(x/64) >= m is m + floor((m-1)/63).
                let threshold := add(b, add(m, div(sub(m, 1), 63)))
                if lt(gas(), threshold) {
                    // BadState(). Keep the selector off the successful path.
                    mstore(0, 0x8523b62a)
                    revert(28, 4)
                }
                if iszero(call(m, target, value, buf, data.length, 0, 0)) {
                    returndatacopy(buf, 0, returndatasize())
                    revert(buf, returndatasize())
                }
            }
        }
    }

    /// @dev Forward the original operation and accept only the four-word cold reply (spec §5.1).
    function _callCold() private returns (bytes32 r1, bytes32 r2, bytes32 r3) {
        address cold = COLD;
        bool valid;
        assembly ("memory-safe") {
            let p := mload(0x40)
            calldatacopy(p, 0, calldatasize())
            if iszero(delegatecall(gas(), cold, p, calldatasize(), 0, 0)) {
                returndatacopy(p, 0, returndatasize())
                revert(p, returndatasize())
            }
            if eq(returndatasize(), 128) {
                returndatacopy(p, 0, 128)
                valid := eq(mload(p), 1)
                r1 := mload(add(p, 32))
                r2 := mload(add(p, 64))
                r3 := mload(add(p, 96))
            }
        }
        if (!valid) revert G.BadState();
    }

    /// @dev Only the clone derived from this opening can initialize, including when called on the implementation.
    function _initialize(uint256 st) private {
        if (st != 0) revert G.BadState();
        uint256 limit = msg.data.length;
        GlauxCodec.BirthSegment memory birth = GlauxCodec.birthSegment(4, limit);
        if (birth.end != limit) revert G.BadEncoding();

        GlauxCodec.HashOpening memory opening = birth.opening;
        if (opening.salt != 0 || opening.pqEpoch != (birth.pqMask == 0 ? 0 : 1)) revert G.BadConfig();
        for (uint256 i; i < opening.keyIds.length; ++i) {
            bytes32 id = opening.keyIds[i];
            if (id == 0) continue;
            for (uint256 j = i + 1; j < opening.keyIds.length; ++j) {
                if (id == opening.keyIds[j]) revert G.BadConfig();
            }
        }
        if (GlauxCommit.create2Address(opening.c, INIT_HASH) != address(this)) revert G.BadConfig();

        GlauxCodec.BirthCurveProof[] memory proofs = birth.curveProofs.items;
        for (uint256 i; i < proofs.length; ++i) {
            GlauxCodec.Key memory key = proofs[i].key;
            if (key.kind >= G.KIND_SECP256K1_RAW && GlauxCodec.b20(key.data.offset, limit) == address(0)) {
                revert G.BadConfig();
            }
            if (key.hash != opening.slotHashes[i]) revert G.BadConfig();
        }
        for (uint256 i; i < proofs.length; ++i) {
            for (uint256 j = i + 1; j < proofs.length; ++j) {
                if (GlauxCodec.sameKey(proofs[i].key, proofs[j].key, limit)) revert G.Duplicate();
            }
        }
        for (uint256 i; i < proofs.length; ++i) {
            // A kind 4 seat signs the readable GlauxBirth struct, not its wrapped digest.
            bytes32 digest;
            if (proofs[i].key.kind == G.KIND_SECP256K1_EIP712) {
                digest = GlauxDigest.birthStructHash(opening.c, uint8(i), opening.slotHashes[i]);
            } else {
                digest = GlauxDigest.birthDigest(opening.c, uint8(i), opening.slotHashes[i]);
            }
            _requireSignature(proofs[i].key, proofs[i].sig, digest, limit);
        }

        // Step 7 of spec §5.8: one proof per nonzero fingerprint, verified through the cold runtime over this same
        // calldata. Without fingerprints the step is empty and the cold runtime is not reached. Nothing is written
        // until every proof has passed.
        if (birth.pqMask != 0) _callCold();
        GlauxState.storePqRoot(opening.pqRoot);
        GlauxState.storeState(GlauxCommit.withCommitment(G.ANCHORED, opening.c));
        _emitConfigured(opening);
        // One discovery log per active slot, in ascending slot order. Only a birth emits them here.
        for (uint256 i; i < opening.n; ++i) {
            emit Discover(opening.slotHashes[i]);
        }
    }

    /// @dev For kind 4, `digest` is the struct hash of what the key signs.
    function _requireSignature(GlauxCodec.Key memory key, GlauxCodec.CurveSig memory sig, bytes32 digest, uint256 limit)
        private
        view
    {
        bool valid = GlauxVerify.verify(
            key.kind,
            GlauxCodec.bytesAt(key.data, limit),
            GlauxCodec.bytesAt(sig.authenticatorData, limit),
            GlauxCodec.bytesAt(sig.fields, limit),
            sig.r,
            sig.s,
            digest,
            P256_SOFT
        );
        if (!valid) revert G.BadAuth();
    }

    function _publishConfig(uint256 st) private {
        GlauxState.requireAnchored(st);
        GlauxCodec.HashOpening memory opening = GlauxCodec.hashOpening(4, msg.data.length);
        if (opening.end != msg.data.length) revert G.BadEncoding();
        GlauxCommit.checkCommitment(st, opening.c, INIT_HASH);
        GlauxCommit.requireHashRoot(opening.pqRoot, GlauxState.loadPqRoot());

        // Bit 48 distinguishes the published birth state (0, 0) from an untouched slot.
        uint256 key = (uint256(1) << 48) | (GlauxState.updateNonceOf(st) << 32) | opening.pqEpoch;
        uint256 slot = PUBLISHED_SLOT;
        uint256 lastPublished;
        assembly ("memory-safe") {
            lastPublished := sload(slot)
        }
        if (lastPublished == key) revert G.Duplicate();
        assembly ("memory-safe") {
            sstore(slot, key)
        }
        _emitConfigured(opening);
    }

    function _emitConfigured(GlauxCodec.HashOpening memory opening) private {
        emit Configured(uint8(opening.n), opening.slotHashes, opening.pqEpoch, opening.keyIds, opening.salt);
    }

    /// @dev The port is open only on an anchored account with LOCK, MODE_PQ and UPGRADED clear, and only for the
    /// EntryPoint. After MIGRA the selector is refused like any other classical operation: ERC-4337 execution of a
    /// migrated account calls a module selector, which the fallback forwards to the admissible module (spec §6.5).
    /// `G.LOCK` is intentionally not acquired here, so a UserOperation batch may call the account itself on
    /// `SEL_CONFIG` or `SEL_SPEND`. Stale execution is prevented instead by re-checking the signed `expectedConfig`
    /// and `expectedUpdateNonce` against the current state before the first call (spec §7.2), and a call that
    /// migrates the account ends the batch: every later call reverts it (spec §7.2).
    function _execute4337(uint256 st) private {
        if (msg.sender != G.ENTRYPOINT) revert G.BadState();
        if (st & (G.ANCHORED | G.LOCK | G.MODE_PQ | G.UPGRADED) != G.ANCHORED) revert G.BadState();
        (bytes32 config, uint16 updateNonce, uint256 callsAt) = _executionBody(4, msg.data.length);
        if (updateNonce != GlauxState.updateNonceOf(st)) revert G.BadConfig();
        GlauxCommit.checkCommitment(st, config, INIT_HASH);

        _runCalls(callsAt | STOP_ON_PQ);
    }

    /// @notice Validate an EntryPoint operation and supply a requested prefund from an anchored account.
    function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        payable
        returns (uint256 validationData)
    {
        uint256 st = GlauxState.loadState();
        if (msg.sender != G.ENTRYPOINT) return 1;
        if (st & (G.LOCK | G.MODE_PQ | G.UPGRADED) != 0) {
            // After MIGRA the EntryPoint reaches the admissible module, never under LOCK, never unanchored and
            // never with UPGRADED set. Every outcome that is not forwarded returns 1 with zero prefund.
            if (st & (G.LOCK | G.ANCHORED | G.UPGRADED) == G.ANCHORED) _forwardIfAdmissible(st);
            return 1;
        }

        bytes calldata signature = op.signature;
        bool ok;
        {
            uint256 prefixEnd;
            uint256 birthLength;
            (ok, prefixEnd, birthLength,) = _selfStatic(
                abi.encodeWithSelector(G.SEL_DECODE_VALIDATION, uint8(0), bytes(""), signature, bytes32(0))
            );
            if (!ok || prefixEnd > signature.length) return 1;
            if (birthLength != signature.length - prefixEnd) return 1;

            if (birthLength != 0 && st == 0) {
                bytes memory input = abi.encodePacked(G.SEL_INIT, signature[prefixEnd:]);
                assembly ("memory-safe") {
                    ok := call(gas(), address(), 0, add(input, 32), mload(input), 0, 0)
                }
            }
        }
        validationData = 1;
        if (ok) {
            uint256 result;
            (ok, result,,) = _selfStatic(
                abi.encodeWithSelector(G.SEL_DECODE_VALIDATION, uint8(1), op.callData, signature, userOpHash)
            );
            if (ok) validationData = result;
        }

        if (GlauxState.loadState() & G.ANCHORED != 0 && missingAccountFunds != 0) {
            address entryPoint = G.ENTRYPOINT;
            assembly ("memory-safe") {
                pop(call(gas(), entryPoint, missingAccountFunds, 0, 0, 0, 0))
            }
        }
    }

    /// @notice Return the ERC-1271 magic value for a valid message signature.
    /// @dev Declared `nonpayable` rather than `view`: Solidity allows the `DELEGATECALL` that forwards to the module
    /// of a `MODE_PQ` account only in a non-view function. External callers still invoke selector
    /// `0x1626ba7e` via `STATICCALL`.
    function isValidSignature(bytes32 hash, bytes calldata signature) external returns (bytes4) {
        uint256 st = GlauxState.loadState();
        if (st & G.MODE_PQ != 0) {
            // After MIGRA the account forwards only when anchored with UPGRADED clear, under LOCK or not.
            if (st & (G.ANCHORED | G.UPGRADED) == G.ANCHORED) _forwardIfAdmissible(st);
            return bytes4(0xffffffff);
        }
        (bool ok, uint256 result,,) =
            _selfStatic(abi.encodeWithSelector(G.SEL_DECODE_VALIDATION, uint8(2), bytes(""), signature, hash));
        return ok && result == 1 ? this.isValidSignature.selector : bytes4(0xffffffff);
    }

    /// @dev An incomplete decoder response must never be interpreted as a validation result.
    function _selfStatic(bytes memory input) private view returns (bool ok, uint256 a, uint256 b, uint256 c) {
        assembly ("memory-safe") {
            let output := mload(0x40)
            ok := staticcall(gas(), address(), add(input, 32), mload(input), output, 96)
            ok := and(ok, eq(returndatasize(), 96))
            if ok {
                a := mload(output)
                b := mload(add(output, 32))
                c := mload(add(output, 64))
            }
        }
    }

    /// @notice Split an ordinary signature or validate it for ERC-4337 or ERC-1271.
    function decodeValidation(uint8 mode, bytes calldata callData, bytes calldata signature, bytes32 digest)
        external
        view
        returns (uint256, uint256, uint256)
    {
        if (mode > 2) revert G.BadEncoding();
        uint256 start = _offset(signature);
        uint256 limit = start + signature.length;
        if (mode == 0) {
            uint256 end = GlauxCodec.userOpSigPrefix(start, limit).end;
            return (end - start, limit - end, 0);
        }

        uint256 st = GlauxState.loadState();
        GlauxState.requireAnchored(st);
        GlauxState.requireClear(st, G.MODE_PQ | G.UPGRADED);
        if (mode == 1) {
            GlauxState.requireClear(st, G.LOCK);
            GlauxCodec.UserOpSigPrefix memory prefix = GlauxCodec.userOpSigPrefix(start, limit);
            _checkOperation(callData, prefix, limit, st);
            _verifyPair(prefix, limit, st, digest, true);
            return (uint256(prefix.validUntil) << 160, 0, 0);
        }

        if (callData.length != 0) revert G.BadEncoding();
        GlauxCodec.UserOpSigPrefix memory message = GlauxCodec.userOpSigPrefix(start, limit);
        if (message.end != limit) revert G.BadEncoding();
        GlauxCodec.checkValidUntil(message.validUntil);
        _verifyPair(message, limit, st, digest, false);
        return (1, 0, 0);
    }

    function _offset(bytes calldata data) private pure returns (uint256 start) {
        assembly ("memory-safe") {
            start := data.offset
        }
    }

    function _checkOperation(bytes calldata data, GlauxCodec.UserOpSigPrefix memory prefix, uint256 limit, uint256 st)
        private
        view
    {
        uint256 start = _offset(data);
        uint256 end = start + data.length;
        if (GlauxCodec.readUint(start, 4, end) != uint32(G.SEL_EXEC4337)) revert G.BadEncoding();
        (bytes32 config, uint16 updateNonce,) = _executionBody(start + 4, end);

        (bool hasBirth, GlauxCodec.BirthSegment memory birth) = GlauxCodec.userOpSigSuffix(prefix.end, limit);
        if (hasBirth && GlauxCommit.create2Address(birth.opening.c, INIT_HASH) != address(this)) revert G.BadConfig();
        if (prefix.validUntil == 0) revert G.Expired();
        if (config != prefix.opening.c || updateNonce != GlauxState.updateNonceOf(st)) revert G.BadConfig();
    }

    function _executionBody(uint256 start, uint256 limit)
        private
        pure
        returns (bytes32 config, uint16 updateNonce, uint256 callsAt)
    {
        config = GlauxCodec.b32(start, limit);
        updateNonce = GlauxCodec.u16(start + 32, limit);
        callsAt = start + 34;
        uint256 count = GlauxCodec.u8(callsAt, limit);
        uint256 end = callsAt + 1;
        for (uint256 i; i < count; ++i) {
            end = GlauxCodec.readCall(end, limit).end;
        }
        if (end != limit) revert G.BadEncoding();
    }

    /// @dev Each revealed pre-state key signs its own slot vote. Both votes require distinct key material.
    function _verifyPair(GlauxCodec.UserOpSigPrefix memory p, uint256 limit, uint256 st, bytes32 hash, bool userOp)
        private
        view
    {
        GlauxCommit.checkCommitment(st, p.opening.c, INIT_HASH);
        if (GlauxCodec.sameKey(p.opening.key0, p.opening.key1, limit)) revert G.BadAuth();
        bytes32 digest =
            userOp ? GlauxDigest.userOpDigest(hash, p.validUntil) : GlauxDigest.messageDigest(hash, p.validUntil);
        _requireValidationVote(p.opening.key0, p.sig0, p.opening.header.i0, digest, hash, p.validUntil, userOp, limit);
        _requireValidationVote(p.opening.key1, p.sig1, p.opening.header.i1, digest, hash, p.validUntil, userOp, limit);
    }

    /// @notice Report support for ERC-165 and the ERC-721 and ERC-1155 receiver interfaces.
    function supportsInterface(bytes4 id) external view returns (bool) {
        return id == 0x01ffc9a7 || id == 0x150b7a02 || id == 0x4e2312e0;
    }

    /// @notice Accept an ERC-721 transfer.
    function onERC721Received(address, address, uint256, bytes calldata) external payable returns (bytes4) {
        return this.onERC721Received.selector;
    }

    /// @notice Accept an ERC-1155 transfer.
    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external payable returns (bytes4) {
        return this.onERC1155Received.selector;
    }

    /// @notice Accept a batch of ERC-1155 transfers.
    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata)
        external
        payable
        returns (bytes4)
    {
        return this.onERC1155BatchReceived.selector;
    }

    /// @notice Accept an ERC-777 receipt notification.
    function tokensReceived(address, address, address, uint256, bytes calldata, bytes calldata) external pure {}

    /// @notice Return the raw account state word.
    function state() external view returns (uint256) {
        return GlauxState.loadState();
    }

    /// @notice Return the module address, epoch and expected runtime code hash.
    function module() external view returns (address moduleAddress, uint32 moduleEpoch, bytes32 moduleCodeHash) {
        uint256 slot = G.MODULE_SLOT;
        uint256 hashSlot = G.MODULE_HASH_SLOT;
        uint256 word;
        assembly ("memory-safe") {
            word := sload(slot)
            moduleCodeHash := sload(hashSlot)
        }
        (moduleAddress, moduleEpoch) = GlauxState.unpackModule(word);
    }

    /// @notice Return the creation code hash used to derive the account address.
    function initHash() external view returns (bytes32) {
        return INIT_HASH;
    }

    /// @notice Return the current post-quantum root.
    function pqRoot() external view returns (bytes32) {
        return GlauxState.loadPqRoot();
    }
}
