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
bytes32 constant COLD_HASH = 0x9e513334a22c454d6ba134572ad2b7c49ce4eb9f3d8f3e4d652c71f8f3804e58;

/// @notice Account implementation for deterministic clones.
contract GlauxAccount is GlauxChecksBridge {
    /// @dev Key of the last configuration state published on this clone: pqEpoch in bits 0-31, updateNonce in
    /// bits 32-47, bit 48 set; zero until the first publication. Module frames under LOCK snapshot its value.
    uint256 private constant PUBLISHED_SLOT = uint256(keccak256("glaux.account.published")) - 1;

    // Two cold accesses (including delegation), value transfer, account creation and local instructions.
    // Each supported fork must qualify this upper bound against the deployed bytecode.
    uint256 private constant CALL_OVERHEAD = 39_456;

    // Overhead of a value transfer to an account with no balance and no code: the call may create the account, and
    // the bound leaves headroom for a fork that reprices account creation. A zero-value call never pays it.
    uint256 private constant CALL_OVERHEAD_NEW_ACCOUNT = 250_000;

    // Bit 255 of the calls cursor passed to _runCalls: refuse every call after the first once the account migrates or upgrades.
    // A calldata cursor never reaches this bit.
    uint256 private constant STOP_ON_MODE_CHANGE = 1 << 255;

    // Largest nonce or module-epoch step that one module frame may make on an account in PQ mode (spec §5.10).
    uint256 private constant STEP_MAX = 255;

    uint256 private constant PQ_CALLS_AT = 4 + 5 + G.PQ_OPENING_LEN + G.PQ_PAIR_LEN;

    address private immutable COLD;
    address private immutable SIGNATURE_RELAY;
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
        SIGNATURE_RELAY = checks;
        P256_SOFT = p256Soft;
        INIT_HASH = GlauxCommit.initHash(address(this));
    }

    /// @notice Dispatch compact operations and accept incoming value.
    fallback() external payable {
        bytes4 sel = msg.sig;
        if (sel == G.SEL_UPGRADE) {
            uint8 tag = GlauxCodec.u8(4, msg.data.length);
            if (tag > 1) revert G.BadEncoding();
            _callCold();
            if (tag == 0 || msg.value != 0) return;
            uint256 schemeState = GlauxState.loadState();
            uint256 required = G.ANCHORED | G.MODE_PQ | G.UPGRADED;
            if (schemeState & (required | G.LOCK) == required) _forwardIfAdmissible(schemeState, true);
            revert G.NoModule();
        }

        uint256 st = GlauxState.loadState();
        if (msg.data.length >= 4 && G.isCompactSelector(sel)) {
            if (st & G.UPGRADED != 0) {
                GlauxState.requireAnchored(st);
                GlauxState.requireClear(st, G.LOCK);
                if (sel == G.SEL_EXEC4337 && msg.sender != G.ENTRYPOINT) revert G.BadState();
                _forwardIfAdmissible(st, false);
                revert G.NoModule();
            }
            if (sel == G.SEL_SPEND) _spend(st);
            else if (sel == G.SEL_UPDATE_SPEND) _updateAndSpend();
            else if (sel == G.SEL_PQ_SPEND) _pqSpend(st);
            else if (sel == G.SEL_INIT) _initialize(st);
            else if (sel == G.SEL_PUBLISH) _publishConfig(st);
            else if (sel == G.SEL_EXEC4337) _execute4337(st);
            else _callCold();
            return;
        }

        if (st & (G.ANCHORED | G.LOCK) == G.ANCHORED && st & (G.MODE_PQ | G.UPGRADED) != 0) {
            _forwardIfAdmissible(st, false);
        }
        revert G.NoModule();
    }

    struct ModuleFrame {
        uint256 st;
        uint256 word;
        bytes32 hash;
        uint256 scheme;
        bytes32 schemeHash;
        bytes32 root;
        bytes32 published;
    }

    /// @dev Read the routing record first. Only admitted frames need an integrity snapshot.
    function _forwardIfAdmissible(uint256 st, bool scheme) private {
        ModuleFrame memory f;
        f.st = st;
        uint256 word = uint256(GlauxState.loadWord(scheme ? G.PQ_SCHEME_SLOT : G.MODULE_SLOT));
        bytes32 hash = GlauxState.loadWord(scheme ? G.PQ_SCHEME_HASH_SLOT : G.MODULE_HASH_SLOT);
        address target = address(uint160(word));
        if (!GlauxState.admissible(target, hash)) return;

        if (scheme) {
            f.scheme = word;
            f.schemeHash = hash;
            f.word = GlauxState.loadModuleWord();
            f.hash = GlauxState.loadWord(G.MODULE_HASH_SLOT);
        } else {
            f.word = word;
            f.hash = hash;
            if (st & (G.LOCK | G.UPGRADED) != 0) {
                f.scheme = uint256(GlauxState.loadWord(G.PQ_SCHEME_SLOT));
                f.schemeHash = GlauxState.loadWord(G.PQ_SCHEME_HASH_SLOT);
            }
        }
        if (scheme || st & G.LOCK != 0) f.root = GlauxState.loadPqRoot();
        if (st & G.LOCK != 0) f.published = GlauxState.loadWord(PUBLISHED_SLOT);

        uint256 start = scheme ? 5 : 0;
        bool ok;
        assembly ("memory-safe") {
            let buf := mload(0x40)
            let size := sub(calldatasize(), start)
            calldatacopy(buf, start, size)
            ok := delegatecall(gas(), target, buf, size, 0, 0)
        }
        if (_moduleFrameFault(f, scheme)) revert G.BadState();
        assembly ("memory-safe") {
            let buf := mload(0x40)
            returndatacopy(buf, 0, returndatasize())
            if iszero(ok) { revert(buf, returndatasize()) }
            return(buf, returndatasize())
        }
    }

    function _moduleFrameFault(ModuleFrame memory f, bool scheme) private view returns (bool) {
        uint256 st = GlauxState.loadState();
        uint256 word = GlauxState.loadModuleWord();
        bytes32 hash = GlauxState.loadWord(G.MODULE_HASH_SLOT);
        bytes32 root = GlauxState.loadPqRoot();
        if (f.st & G.LOCK != 0) {
            return st != f.st || root != f.root || word != f.word || hash != f.hash
                || GlauxState.loadWord(PUBLISHED_SLOT) != f.published
                || GlauxState.loadWord(G.PQ_SCHEME_SLOT) != bytes32(f.scheme)
                || GlauxState.loadWord(G.PQ_SCHEME_HASH_SLOT) != f.schemeHash;
        }

        uint256 delta = st ^ f.st;
        if (delta & (0xfe00000000000000 | (f.st & G.MODE_PQ)) != 0 || root == 0) return true;
        if (f.st & G.MODE_PQ != 0) {
            unchecked {
                if (delta >> 40 != 0 || uint40(st - f.st) > STEP_MAX) return true;
            }
        }
        if (f.st & G.UPGRADED == 0) return _recordFault(f.word, f.hash, word, hash);
        if (word != f.word || hash != f.hash) return true;
        uint256 q = uint256(GlauxState.loadWord(G.PQ_SCHEME_SLOT));
        bytes32 h = GlauxState.loadWord(G.PQ_SCHEME_HASH_SLOT);
        if (scheme) return q != f.scheme || h != f.schemeHash || root != f.root;
        return _recordFault(f.scheme, f.schemeHash, q, h);
    }

    /// @dev M1-M4 apply to the base module record or to the scheme record owned by an upgraded core.
    function _recordFault(uint256 beforeWord, bytes32 beforeHash, uint256 word, bytes32 hash)
        private pure returns (bool)
    {
        uint32 step;
        unchecked { step = uint32((word >> 160) - (beforeWord >> 160)); }
        if (word >> 192 != 0 || step > STEP_MAX) return true;
        if (step == 0) return word != beforeWord || hash != beforeHash;
        return !GlauxState.validModulePair(address(uint160(word)), hash);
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
    /// With STOP_ON_MODE_CHANGE set in `p`, every call after the first is refused once the account migrates or upgrades.
    function _runCalls(uint256 p) internal {
        bool stopOnModeChange = p & STOP_ON_MODE_CHANGE != 0;
        p &= ~STOP_ON_MODE_CHANGE;
        uint256 limit = msg.data.length;
        uint256 count = GlauxCodec.u8(p, limit);
        ++p;
        for (uint256 i; i < count; ++i) {
            if (stopOnModeChange && i != 0 && GlauxState.loadState() & (G.MODE_PQ | G.UPGRADED) != 0) revert G.BadState();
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
        GlauxState.requireClear(st, G.LOCK);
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

        _runCalls(callsAt | STOP_ON_MODE_CHANGE);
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
            if (st & (G.LOCK | G.ANCHORED) == G.ANCHORED) _forwardIfAdmissible(st, false);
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
    /// @dev Only the pinned static relay may enter the module delegatecall on this ABI port.
    function isValidSignature(bytes32 hash, bytes calldata signature) external returns (bytes4) {
        uint256 st = GlauxState.loadState();
        if (st & (G.MODE_PQ | G.UPGRADED) != 0) {
            if (st & G.ANCHORED != 0) {
                if (msg.sender != SIGNATURE_RELAY) _relaySignature();
                _forwardIfAdmissible(st, false);
            }
            return bytes4(0xffffffff);
        }
        (bool ok, uint256 result,,) =
            _selfStatic(abi.encodeWithSelector(G.SEL_DECODE_VALIDATION, uint8(2), bytes(""), signature, hash));
        return ok && result == 1 ? this.isValidSignature.selector : bytes4(0xffffffff);
    }

    function _relaySignature() private view {
        address relay = SIGNATURE_RELAY;
        bytes memory request = abi.encodeCall(GlauxChecks.relaySignature, (msg.data));
        assembly ("memory-safe") {
            let buf := mload(0x40)
            let ok := staticcall(gas(), relay, add(request, 32), mload(request), 0, 0)
            returndatacopy(buf, 0, returndatasize())
            if iszero(ok) { revert(buf, returndatasize()) }
            return(buf, returndatasize())
        }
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
        return id == 0x01ffc9a7 || id == 0x150b7a02 || id == 0x4e2312e0 || id == 0xc73bddda;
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

    /// @notice Whether the account has activated its post-quantum spending mode.
    function isPqMode() external view returns (bool) {
        return GlauxState.loadState() & G.MODE_PQ != 0;
    }

    /// @notice Return the current post-quantum root.
    function pqRoot() external view returns (bytes32) {
        return GlauxState.loadPqRoot();
    }
}
