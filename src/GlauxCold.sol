// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {GlauxChecks} from "./GlauxChecks.sol";
import {Configured, Discover, KeyChanged, Migrated, ModuleChanged, PqChanged} from "./lib/GlauxConstants.sol";
import "./lib/GlauxConstants.sol" as G;
import {GlauxChecksBridge} from "./lib/GlauxChecksBridge.sol";
import {GlauxCodec} from "./lib/GlauxCodec.sol";
import {GlauxCommit} from "./lib/GlauxCommit.sol";
import {GlauxDigest} from "./lib/GlauxDigest.sol";
import {GlauxState} from "./lib/GlauxState.sol";
import {GlauxVerify} from "./lib/GlauxVerify.sol";

// Runtime hash of GlauxChecks with the testnet-candidate NICK verifier addresses (canonical: false).
bytes32 constant CHECKS_HASH = 0xb08ebf8c79fb1ce79dd4013face5b96bc148674ab6a6b3a09df7d916bb5ec351;

/// @notice Cold account operations executed in the calling account's storage context (spec §5.1).
contract GlauxCold is GlauxChecksBridge {
    // Longest block of the grammar: REPLACE with n = 4 and three WebAuthn signatures (spec §5.6).
    uint256 private constant CHANGE_BODY_MAX = 7254;
    // Old opening, new fingerprints and four proofs: the longest reserve tail (spec §5.6).
    uint256 private constant RESERVE_BODY_MAX = G.PQ_OPENING_LEN + 128 + 4 * G.PQ_PROOF_LEN;

    address private immutable P256_SOFT;
    address private immutable SELF;

    struct CurvePair {
        GlauxCodec.CurveOpening opening;
        GlauxCodec.CurveSig sig0;
        GlauxCodec.CurveSig sig1;
    }

    /// @dev What an INIT_RESERVE block changes, recomputed from the calldata, and where the block ends.
    struct Reserve {
        uint32 epoch;
        bytes32[4] ids;
        bytes32 root;
        uint256 end;
    }

    /// @dev The staged state word, the staged root and the cursor while update blocks are applied.
    struct Stage {
        uint256 st;
        bytes32 root;
        uint256 p;
    }

    constructor(address p256Soft, address checks) GlauxChecksBridge(checks) {
        if (p256Soft.codehash != G.P256_SOFT_HASH || checks.codehash != CHECKS_HASH) revert G.BadState();
        P256_SOFT = p256Soft;
        SELF = address(this);
    }

    /// @notice Serve the closed list of cold entries of the delegating account (spec §5.1).
    /// @dev The reply is the word 1 followed by three result words, zero where an entry has none.
    fallback(bytes calldata) external payable returns (bytes memory) {
        if (address(this) == SELF) revert G.BadState();
        bytes4 sel = msg.sig;
        Stage memory s;
        if (sel == G.SEL_UPGRADE) {
            uint8 tag = GlauxCodec.u8(4, msg.data.length);
            if (tag == 0) s = _upgrade();
            else if (tag == 1) _classifyScheme();
            else revert G.BadEncoding();
        } else if (sel == G.SEL_UPDATE_SPEND) {
            s = _updateBlocks();
        } else if (sel == G.SEL_CONFIG) {
            _config();
        } else if (sel == G.SEL_PUBLISH) {
            _publishConfig();
        } else if (sel == G.SEL_PQ_CERT) {
            _pqCert();
        } else if (sel == G.SEL_INIT) {
            if (GlauxCodec.u8(4, msg.data.length) == 0) _initPqBirth();
            else _birthProofs();
        } else if (sel == G.SEL_MIGRA) {
            _migra();
        } else if (sel == G.SEL_PQ_MODULE) {
            _pqSetModule();
        } else {
            revert G.BadState();
        }
        return abi.encode(uint256(1), s.st, s.root, s.p);
    }

    function _classifyScheme() private view {
        bytes calldata payload = msg.data[5:];
        uint256 reply = _callChecks(GlauxChecks.classify.selector, payload.length, bytes4(payload), 0, payload[:0], 32);
        uint256 verdict;
        assembly ("memory-safe") { verdict := mload(reply) }
        if (verdict != 1) revert G.BadState();
    }

    function _upgrade() private view returns (Stage memory s) {
        uint256 st = GlauxState.loadState();
        GlauxState.requireAnchored(st);
        GlauxState.requireClear(st, G.LOCK);
        if (msg.data.length < 14) revert G.BadEncoding();
        uint32 u;
        if (st & G.UPGRADED != 0) (, u) = GlauxState.unpackModule(GlauxState.loadModuleWord());
        if (u == type(uint32).max) revert G.Overflow();
        if (GlauxCodec.u32(5, msg.data.length) <= u) revert G.BadState();
        uint40 expiry = GlauxCodec.u40(9, msg.data.length);
        if (expiry == 0) revert G.BadEncoding();
        GlauxCodec.checkValidUntil(expiry);
        if (msg.data.length != 66 + G.PQ_OPENING_LEN + G.PQ_PAIR_LEN) revert G.BadEncoding();

        bytes32 creationHash = _initHash();
        uint256 data =
            _callChecks(GlauxChecks.checkUpgrade.selector, st, GlauxState.loadPqRoot(), creationHash, msg.data[5:], 64);
        uint256 replyTarget;
        bytes32 replyHash;
        assembly ("memory-safe") {
            replyTarget := mload(data)
            replyHash := mload(add(data, 32))
        }
        GlauxCodec.UpgradeHead memory h = GlauxCodec.upgradeHead(5, msg.data.length);
        if (replyTarget != uint160(h.target) || replyHash != h.codeHash) revert G.BadState();
        _requireCoreTarget(h.target, h.codeHash);
        s.st = uint160(h.target);
        s.root = h.codeHash;
        s.p = h.epoch;
    }

    function _requireCoreTarget(address target, bytes32 expected) private view {
        // The fixed first hop is the PUSH20 immediate at [15,35) in the caller's clone runtime.
        address implementation;
        assembly ("memory-safe") {
            extcodecopy(address(), 0, 15, 20)
            implementation := shr(96, mload(0))
        }
        if (
            !GlauxState.admissible(target, expected) || target == address(this) || target == implementation
                || target == SELF || target == CHECKS
        ) revert G.NoModule();
        if (target.code.length == 52) {
            bytes15 prefix;
            bytes17 suffix;
            assembly ("memory-safe") {
                mstore(0, 0)
                extcodecopy(target, 0, 0, 15)
                prefix := mload(0)
                mstore(0, 0)
                extcodecopy(target, 0, 35, 17)
                suffix := mload(0)
            }
            if (prefix == hex"3615603257363d3d373d3d3d363d73" && suffix == hex"5af43d82803e903d91603057fd5bf35b00") {
                revert G.NoModule();
            }
        }
    }

    /// @dev The creation hash is an immutable of the account implementation: read it through the account.
    function _initHash() private view returns (bytes32) {
        (bool ok, bytes32 hash) = _staticWord(address(this), bytes4(keccak256("initHash()")), gasleft());
        if (!ok) revert G.BadState();
        return hash;
    }

    function _staticWord(address target, bytes4 selector, uint256 budget) private view returns (bool ok, bytes32 word) {
        assembly ("memory-safe") {
            mstore(0, selector)
            ok := staticcall(budget, target, 0, 4, 0, 32)
            ok := and(ok, eq(returndatasize(), 32))
            word := mload(0)
        }
    }

    /// @dev Step 7 of a birth with at least one fingerprint. The account ran steps 1 to 6 on this calldata before
    /// the jump and performs step 8 after it: nothing is read or written here (spec §5.8).
    function _birthProofs() private view {
        uint256 data = _callChecks(GlauxChecks.checkBirthProofs.selector, 0, 0, 0, msg.data[4:], 32);
        uint256 verdict;
        assembly ("memory-safe") { verdict := mload(data) }
        if (verdict != 1) revert G.BadState();
    }

    function _publishConfig() private {
        uint256 st = GlauxState.loadState();
        GlauxState.requireAnchored(st);
        GlauxState.requireClear(st, G.LOCK);
        GlauxCodec.HashOpening memory opening = GlauxCodec.hashOpening(4, msg.data.length);
        if (opening.end != msg.data.length) revert G.BadEncoding();
        GlauxCommit.checkCommitment(st, opening.c, bytes32(0));
        GlauxCommit.requireHashRoot(opening.pqRoot, GlauxState.loadPqRoot());

        // Bit 48 distinguishes the published birth state (0, 0) from an untouched slot.
        uint256 key = (uint256(1) << 48) | (GlauxState.updateNonceOf(st) << 32) | opening.pqEpoch;
        uint256 slot = G.PUBLISHED_SLOT;
        uint256 lastPublished;
        assembly ("memory-safe") {
            lastPublished := sload(slot)
        }
        if (lastPublished == key) revert G.Duplicate();
        assembly ("memory-safe") {
            sstore(slot, key)
        }
        emit Configured(uint8(opening.n), opening.slotHashes, opening.pqEpoch, opening.keyIds, opening.salt);
    }

    function _initPqBirth() private {
        GlauxCodec.BirthSegment memory b = GlauxCodec.pqBirthSegment(4, msg.data.length);
        if (b.end != msg.data.length) revert G.BadEncoding();
        GlauxCodec.HashOpening memory h = b.opening;
        GlauxCodec.ModulePolicy memory m = b.policy;
        if (
            h.salt != 0 || h.pqEpoch != 1 || (b.pqMask & (b.pqMask - 1)) == 0
                || !GlauxState.validModuleTriple(m.module, m.codeHash, m.initPolicyHash)
        ) revert G.BadConfig();
        for (uint256 i; i < 4; ++i) {
            if (h.keyIds[i] == 0) continue;
            for (uint256 j = i + 1; j < 4; ++j) {
                if (h.keyIds[i] == h.keyIds[j]) revert G.BadConfig();
            }
        }
        if (GlauxCommit.create2Address(h.c, _initHash()) != address(this)) revert G.BadConfig();
        _birthProofs();
        GlauxState.storePqRoot(h.pqRoot);
        GlauxState.storeState(G.ANCHORED | G.MODE_PQ);
        GlauxState.storeModulePolicy(m.module, m.module == address(0) ? 0 : 1, m.codeHash, m.initPolicyHash);
        emit Configured(0, h.slotHashes, h.pqEpoch, h.keyIds, h.salt);
        emit Migrated(m.module, m.codeHash, m.initPolicyHash);
    }

    function _requireUpdateState(uint256 st) private pure {
        GlauxState.requireClear(st, G.LOCK | G.MODE_PQ | G.UPGRADED);
        GlauxState.requireAnchored(st);
    }

    /// @dev SEL_CONFIG: one block, exact consumption, then the writes of spec §7.4.
    function _config() private {
        Stage memory s = Stage(GlauxState.loadState(), GlauxState.loadPqRoot(), 4);
        _requireUpdateState(s.st);
        bytes32 root = s.root;
        _applyUpdate(s, _initHash());
        if (s.p != msg.data.length) revert G.BadEncoding();
        GlauxState.storeState(s.st);
        if (root != s.root) GlauxState.storePqRoot(s.root);
    }

    /// @dev SEL_UPDATE_SPEND: apply the k blocks to the staged state and root without writing. The account
    /// verifies and executes the final spend from the returned cursor (spec §5.1).
    /// Memory stays constant across the k blocks: the stage is allocated before the loop and holds three value
    /// words, so nothing a block allocates is referenced after it and its memory is released for the next one.
    /// Without the release the memory-expansion cost would grow quadratically with k.
    function _updateBlocks() private returns (Stage memory s) {
        s.st = GlauxState.loadState();
        _requireUpdateState(s.st);
        uint256 k = GlauxCodec.kUpdateSpend(4, msg.data.length);
        bytes32 creationHash = _initHash();
        s.root = GlauxState.loadPqRoot();
        s.p = 5;
        for (uint256 i; i < k; ++i) {
            uint256 freePtr;
            assembly ("memory-safe") { freePtr := mload(0x40) }
            _applyUpdate(s, creationHash);
            assembly ("memory-safe") { mstore(0x40, freePtr) }
        }
    }

    function _openPair(uint256 st, uint256 p, bytes32 creationHash) private view returns (CurvePair memory pair) {
        uint256 limit = msg.data.length;
        pair.opening = GlauxCodec.curveOpening(p, limit);
        GlauxCommit.checkCommitment(st, pair.opening.c, creationHash);
        pair.sig0 = GlauxCodec.curveSig(pair.opening.key0.kind, pair.opening.end, limit);
        pair.sig1 = GlauxCodec.curveSig(pair.opening.key1.kind, pair.sig0.end, limit);
    }

    /// @dev Apply the block at the cursor to the staged state and root, in place. The checks contract evaluates
    /// the predicate; every value staged or emitted here is recomputed from the calldata and compared with its
    /// reply (spec §5.6). The caller commits the final result.
    /// Recomputing every written or emitted field from the signed calldata after GlauxChecks returns is deliberate
    /// defense-in-depth across the EIP-170 contract split, not redundancy: no word that reaches the account's
    /// storage or a log is taken on trust from the reply of another contract.
    function _applyUpdate(Stage memory s, bytes32 creationHash) private {
        _requireUpdateState(s.st);
        CurvePair memory pair = _openPair(s.st, s.p, creationHash);
        GlauxCodec.UpdateFields memory f = GlauxCodec.updateFields(pair.sig1.end, msg.data.length);
        if (f.op == G.OP_SET_MODULE && msg.sig != G.SEL_CONFIG) revert G.BadEncoding();
        bytes32[7] memory reply = _checkChange(s, creationHash);
        _requireIndexDomain(f.op, f.index, pair.opening.header.n);
        if (uint256(reply[1]) != f.op || uint256(reply[2]) != f.index || reply[4] != f.newSalt) revert G.BadState();
        if (f.op == G.OP_INIT_RESERVE) {
            if ((reply[0] | reply[3] | reply[5]) != 0 || uint256(reply[6]) != f.end - s.p) revert G.BadState();
            _initReserve(s, pair, f);
        } else {
            _curveChange(s, pair.opening, f, reply);
        }
    }

    /// @dev Ask the checks contract for the predicate of the block at the cursor.
    function _checkChange(Stage memory s, bytes32 creationHash) private view returns (bytes32[7] memory reply) {
        uint256 limit = msg.data.length;
        uint256 p = s.p;
        uint256 length = limit - p;
        if (length > CHANGE_BODY_MAX) length = CHANGE_BODY_MAX;
        uint256 data =
            _callChecks(GlauxChecks.checkChange.selector, s.st, s.root, creationHash, msg.data[p:p + length], 224);
        assembly ("memory-safe") { reply := data }
    }

    /// @dev The index domain of a block the checks contract accepted. A reply for another block is a broken reply.
    function _requireIndexDomain(uint8 op, uint8 index, uint256 n) private pure {
        bool inDomain;
        if (op == G.OP_REPLACE) {
            inDomain = index < n;
        } else if (op == G.OP_ADD) {
            inDomain = n == 3 && index == 3;
        } else if (op == G.OP_REMOVE) {
            inDomain = n == 4 && index == 3;
        } else if (op == G.OP_INIT_RESERVE || op == G.OP_SET_MODULE) {
            inDomain = index == 0;
        }
        if (!inDomain) revert G.BadState();
    }

    /// @dev Recompute the signed update and its exact extent before writing the module or emitting logs.
    function _curveChange(
        Stage memory s,
        GlauxCodec.CurveOpening memory o,
        GlauxCodec.UpdateFields memory f,
        bytes32[7] memory reply
    ) private {
        uint256 limit = msg.data.length;
        uint8 n = uint8(o.header.n);
        uint256 end = f.end;
        bytes32 subject;
        GlauxCodec.ModulePolicy memory m;
        if (f.op == G.OP_REMOVE) {
            n = 3;
            o.slotHashes[3] = 0;
        } else if (f.op == G.OP_SET_MODULE) {
            m = GlauxCodec.modulePolicy(end, limit);
            end += 84;
            if (end != limit) revert G.BadEncoding();
            if (!GlauxState.validModuleTriple(m.module, m.codeHash, m.initPolicyHash)) revert G.BadState();
            subject = keccak256(abi.encodePacked(m.module, m.codeHash, m.initPolicyHash));
        } else {
            if (f.op == G.OP_ADD) n = 4;
            GlauxCodec.Key memory key = GlauxCodec.curveKey(end, limit);
            end = GlauxCodec.curveSig(key.kind, key.end, limit).end;
            subject = key.hash;
            o.slotHashes[f.index] = subject;
        }
        uint256 st = GlauxState.bumpUpdateNonce(s.st);
        uint16 updateNonce = uint16(GlauxState.updateNonceOf(st));
        bytes32 c = GlauxCommit.commitC(n, o.slotHashes, GlauxCommit.commitX(s.root, f.newSalt));
        if (uint256(reply[0]) != updateNonce || reply[3] != subject || reply[5] != c || uint256(reply[6]) != end - s.p) revert G.BadState();
        if (f.op == G.OP_SET_MODULE) {
            (, uint32 old) = GlauxState.unpackModule(GlauxState.loadModuleWord());
            // Each classical installation also consumes a 16-bit update nonce.
            unchecked {
                _setModule(m, old + 1);
            }
        }
        emit KeyChanged(updateNonce, f.op, f.index, subject, f.newSalt);
        // REPLACE and ADD bring a new slot hash into the configuration. REMOVE has a zero subject and no log.
        if (f.op == G.OP_ADD || f.op == G.OP_REPLACE) emit Discover(subject);
        s.st = GlauxCommit.withCommitment(st, c);
        s.p = end;
    }

    /// @dev INIT_RESERVE after its prefix: the add-only rule and the proof grammar in the checks contract, the
    /// curve pair here, then the possession proofs in the checks contract, over the same bytes (spec §7.4).
    function _initReserve(Stage memory s, CurvePair memory pair, GlauxCodec.UpdateFields memory f) private {
        uint256 length = msg.data.length - f.end;
        if (length > RESERVE_BODY_MAX) length = RESERVE_BODY_MAX;
        bytes calldata body = msg.data[f.end:f.end + length];
        Reserve memory r = _checkReserve(s, f.end, body);

        uint256 st = GlauxState.bumpUpdateNonce(s.st);
        uint16 updateNonce = uint16(GlauxState.updateNonceOf(st));
        bytes32 digest = GlauxDigest.configDigest(updateNonce, f.op, f.index, r.root, f.newSalt);
        // The stage still holds the state and the root from before this block: a kind 4 vote binds both.
        _requirePair(pair, digest, s, r, f);
        uint256 data = _callChecks(GlauxChecks.checkReserveProofs.selector, 0, digest, 0, body, 32);
        uint256 verdict;
        assembly ("memory-safe") { verdict := mload(data) }
        if (verdict != 1) revert G.BadState();

        emit PqChanged(r.epoch, r.ids);
        bytes32 x = GlauxCommit.commitX(r.root, f.newSalt);
        emit KeyChanged(updateNonce, f.op, f.index, r.root, f.newSalt);
        s.st = GlauxCommit.withCommitment(
            st, GlauxCommit.commitC(uint8(pair.opening.header.n), pair.opening.slotHashes, x)
        );
        s.root = r.root;
        s.p = r.end;
    }

    /// @dev Ask for the reserve predicate, then recompute the new epoch, the new fingerprints, the new root and
    /// the block end from the calldata and compare every word of the reply.
    function _checkReserve(Stage memory s, uint256 from, bytes calldata body) private view returns (Reserve memory r) {
        uint256 data = _callChecks(GlauxChecks.checkReserve.selector, s.st, s.root, 0, body, 224);
        bytes32[7] memory reply;
        assembly ("memory-safe") { reply := data }
        uint256 consumed = uint256(reply[1]);
        uint256 epoch = uint256(reply[2]);
        if (consumed > body.length || epoch == 0 || epoch > G.EPOCH_MAX) revert G.BadState();

        GlauxCodec.ReserveHead memory head = GlauxCodec.reserveHead(from, msg.data.length);
        r.ids = head.newKeyIds;
        uint256 additions;
        for (uint8 mask = GlauxCodec.reserveMask(head.oldOpening.keyIds, r.ids); mask != 0; mask &= mask - 1) {
            ++additions;
        }
        if (additions == 0 || consumed != head.end - from + additions * G.PQ_PROOF_LEN) revert G.BadState();
        if (epoch != uint256(head.oldOpening.pqEpoch) + 1) revert G.BadState();
        r.epoch = uint32(epoch);
        r.root = GlauxCommit.pqRoot(r.epoch, r.ids);
        if (reply[0] != r.root) revert G.BadState();
        for (uint256 i; i < 4; ++i) {
            if (reply[3 + i] != r.ids[i]) revert G.BadState();
        }
        r.end = from + consumed;
    }

    /// @dev Each revealed pre-state key signs its own slot vote. Both votes require distinct key material.
    function _requirePair(
        CurvePair memory pair,
        bytes32 digest,
        Stage memory s,
        Reserve memory r,
        GlauxCodec.UpdateFields memory f
    ) private view {
        if (GlauxCodec.sameKey(pair.opening.key0, pair.opening.key1, msg.data.length)) {
            revert G.BadAuth();
        }
        _requireVote(pair.opening.key0, pair.sig0, pair.opening.header.i0, digest, s, r, f);
        _requireVote(pair.opening.key1, pair.sig1, pair.opening.header.i1, digest, s, r, f);
    }

    /// @dev Kinds 1 to 3 sign the wrapped vote over the CONFIG digest. A kind 4 seat signs the readable
    /// GlauxReserveConfigVote struct instead: the incremented update nonce, the staged root before this block, the
    /// new epoch, the new fingerprints and the new salt, then its own index and slot hash. The old root is the one
    /// the checks contract compared with the block and with the old opening, so the vote binds the custody state it
    /// replaces. The epoch and the fingerprints are the local values, already compared with the reply.
    function _requireVote(
        GlauxCodec.Key memory key,
        GlauxCodec.CurveSig memory sig,
        uint256 index,
        bytes32 digest,
        Stage memory s,
        Reserve memory r,
        GlauxCodec.UpdateFields memory f
    ) private view {
        if (key.kind == G.KIND_SECP256K1_EIP712) {
            digest = GlauxDigest.reserveConfigVoteStructHash(
                uint16(GlauxState.updateNonceOf(GlauxState.bumpUpdateNonce(s.st))),
                s.root,
                r.epoch,
                r.ids,
                f.newSalt,
                uint8(index),
                key.hash
            );
        } else {
            digest = GlauxDigest.wrap(keccak256(abi.encode(G.VOTE_TYPEHASH, digest, uint8(index), key.hash)));
        }
        _requireSignature(key, sig, digest, msg.data.length);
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

    function _pqCert() private {
        uint256 st = GlauxState.loadState();
        GlauxState.requireAnchored(st);
        GlauxState.requireClear(st, G.LOCK | G.UPGRADED);
        uint256 data = _callChecks(
            GlauxChecks.checkCertificates.selector, st, GlauxState.loadPqRoot(), _initHash(), msg.data[4:], 800
        );
        bytes32[25] memory reply;
        assembly ("memory-safe") { reply := data }
        if (msg.data.length == 4) revert G.BadState();
        uint256 count = GlauxCodec.u8(4, msg.data.length);
        if (count == 0 || count > 4 || uint256(reply[4]) != count || (reply[2] | reply[3]) != 0) revert G.BadState();

        GlauxChecks.CertificateBatch memory local;
        local.state = st;
        uint256 p = 5;
        for (uint256 i; i < count; ++i) {
            p = _readCertificate(local, i, p, i + 1 == count, st & G.MODE_PQ == 0);
        }
        if (p != msg.data.length || bytes32(local.state) != reply[0] || local.root != reply[1]) revert G.BadState();
        _emitChanges(reply, local, count);
        GlauxState.storePqRoot(local.root);
        if (st & G.MODE_PQ == 0) GlauxState.storeState(local.state);
    }

    /// @dev SEL_MIGRA (spec §7.8). The state guard runs before the checks contract is reached. The certificates in
    /// front and the fixed fields of the tail are read again here: every value written or emitted is recomputed from
    /// the calldata, and a reply that differs from it in any word is refused (spec §5.6).
    function _migra() private {
        uint256 st = GlauxState.loadState();
        GlauxState.requireAnchored(st);
        GlauxState.requireClear(st, G.LOCK | G.MODE_PQ | G.UPGRADED);
        bytes32 root = GlauxState.loadPqRoot();
        uint256 data = _callChecks(GlauxChecks.checkMigra.selector, 0, root, 0, msg.data[4:], 832);
        bytes32[25] memory reply;
        assembly ("memory-safe") { reply := data }
        uint256 limit = msg.data.length;
        if (limit == 4) revert G.BadState();
        uint256 count = GlauxCodec.u8(4, limit);
        if (count > 4 || uint256(reply[4]) != count || reply[0] != 0) revert G.BadState();

        GlauxChecks.CertificateBatch memory local;
        // Without certificates the final root is the stored one.
        local.root = root;
        uint256 p = 5;
        for (uint256 i; i < count; ++i) {
            p = _readCertificate(local, i, p, i + 1 == count, false);
        }
        // The fixed-size opening is followed by the module triple and two signatures.
        p += G.PQ_OPENING_LEN;
        GlauxCodec.ModulePolicy memory m = GlauxCodec.modulePolicy(p, limit);
        bytes32 policyReply;
        assembly ("memory-safe") { policyReply := mload(add(data, 800)) }
        if (
            p + 84 + G.PQ_PAIR_LEN != limit || reply[1] != local.root || uint256(reply[2]) != uint160(m.module)
                || reply[3] != m.codeHash || policyReply != m.initPolicyHash
                || !GlauxState.validModuleTriple(m.module, m.codeHash, m.initPolicyHash)
        ) revert G.BadState();
        _emitChanges(reply, local, count);

        GlauxState.storeState(st | G.MODE_PQ);
        if (local.root != root) GlauxState.storePqRoot(local.root);
        (, uint32 old) = GlauxState.unpackModule(GlauxState.loadModuleWord());
        uint32 next = old == 0 && m.module == address(0) ? 0 : GlauxState.bumpEpoch(old);
        GlauxState.storeModulePolicy(m.module, next, m.codeHash, m.initPolicyHash);
        emit Migrated(m.module, m.codeHash, m.initPolicyHash);
    }

    function _setModule(GlauxCodec.ModulePolicy memory m, uint32 nextEpoch) private {
        GlauxState.storeModulePolicy(m.module, nextEpoch, m.codeHash, m.initPolicyHash);
        emit ModuleChanged(nextEpoch, m.module, m.codeHash, m.initPolicyHash);
    }

    function _pqSetModule() private {
        uint256 required = G.ANCHORED | G.MODE_PQ;
        if (GlauxState.loadState() & (required | G.LOCK | G.UPGRADED) != required) revert G.BadState();
        uint256 schema = GlauxState.loadModuleWord();
        uint256 data =
            _callChecks(GlauxChecks.checkPqModule.selector, schema, GlauxState.loadPqRoot(), 0, msg.data[4:], 128);
        bytes32[4] memory reply;
        assembly ("memory-safe") { reply := data }
        (, uint32 epoch) = GlauxState.unpackModule(schema);
        // The checked increment also rejects an exhausted epoch if Checks returns successfully.
        uint32 nextEpoch = epoch + 1;
        uint256 p = 4 + G.PQ_OPENING_LEN;
        if (msg.data.length != p + 84 + G.PQ_PAIR_LEN) revert G.BadState();
        GlauxCodec.ModulePolicy memory m = GlauxCodec.modulePolicy(p, msg.data.length);
        if (
            uint256(reply[0]) != nextEpoch || uint256(reply[1]) != uint160(m.module) || reply[2] != m.codeHash
                || reply[3] != m.initPolicyHash || !GlauxState.validModuleTriple(m.module, m.codeHash, m.initPolicyHash)
        ) revert G.BadState();
        _setModule(m, nextEpoch);
    }

    /// @dev Compare the four records of a reply with the local ones, the unused records included: those are zero.
    /// Then emit one PqChanged per certificate, with the local values. Every other word of the reply is compared
    /// before this call.
    function _emitChanges(bytes32[25] memory reply, GlauxChecks.CertificateBatch memory local, uint256 count) private {
        for (uint256 i; i < 4; ++i) {
            GlauxChecks.CertificateChange memory record = local.changes[i];
            uint256 at = 5 + 5 * i;
            if (uint256(reply[at]) != record.epoch) revert G.BadState();
            for (uint256 j; j < 4; ++j) {
                if (reply[at + 1 + j] != record.ids[j]) revert G.BadState();
            }
        }
        for (uint256 i; i < count; ++i) {
            emit PqChanged(local.changes[i].epoch, local.changes[i].ids);
        }
    }

    /// @dev Signatures were verified by the checks contract. Derive their extent from the two local key vectors.
    /// A certificate opens a HashOpening only when it stands alone and the account is not in PQ mode (spec §6.3).
    function _readCertificate(
        GlauxChecks.CertificateBatch memory local,
        uint256 i,
        uint256 p,
        bool last,
        bool hashOpening
    ) private pure returns (uint256) {
        uint256 limit = msg.data.length;
        GlauxCodec.HashOpening memory h;
        GlauxCodec.PqOpening memory o;
        if (hashOpening) {
            h = GlauxCodec.hashOpening(p, limit);
            o = GlauxCodec.PqOpening(h.pqEpoch, h.keyIds, h.pqRoot, h.end);
        } else {
            o = GlauxCodec.pqOpening(p, limit);
        }
        GlauxChecks.CertificateChange memory record = local.changes[i];
        record.epoch = GlauxState.bumpEpoch(o.pqEpoch);
        (record.ids, p) = GlauxCodec.keyIds(o.end, limit);
        if (last) {
            local.root = GlauxCommit.pqRoot(record.epoch, record.ids);
            if (hashOpening) {
                bytes32 x = GlauxCommit.commitX(local.root, h.salt);
                local.state = GlauxCommit.withCommitment(local.state, GlauxCommit.commitC(uint8(h.n), h.slotHashes, x));
            }
        }
        uint8 mask = GlauxCodec.newKeyMask(o.keyIds, record.ids);
        uint256 length = G.PQ_PAIR_LEN;
        while (mask != 0) {
            length += G.PQ_SIG_LEN;
            mask &= mask - 1;
        }
        return GlauxCodec.checkedEnd(p, length, limit);
    }
}
