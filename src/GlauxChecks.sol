// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {GlauxSlhVerifier} from "./GlauxSlhVerifier.sol";
import "./lib/GlauxConstants.sol" as G;
import {GlauxAccount} from "./GlauxAccount.sol";
import {GlauxCommit} from "./lib/GlauxCommit.sol";
import {GlauxCodec} from "./lib/GlauxCodec.sol";
import {GlauxDigest} from "./lib/GlauxDigest.sol";
import {GlauxState} from "./lib/GlauxState.sol";
import {GlauxVerify} from "./lib/GlauxVerify.sol";

/// @notice Pure predicates of the account core, evaluated for the calling account (spec §5.1 and §5.6).
contract GlauxChecks {
    address private immutable P256_SOFT;
    address private immutable SLH_VERIFIER;

    /// @notice Bind the curve backend and the SLH verifier. Both verifiers must carry their pinned runtime code
    /// (spec §5.1).
    constructor(address p256Soft, address slhVerifier) {
        if (p256Soft.codehash != G.P256_SOFT_HASH || slhVerifier.codehash != G.SLH_VERIFIER_HASH) revert G.BadState();
        P256_SOFT = p256Soft;
        SLH_VERIFIER = slhVerifier;
    }

    struct Batch {
        uint256 state;
        bytes32 root;
        bytes32 creationHash;
        uint256 limit;
        // Each certificate opens a PqOpening and leaves the state as it is: PQ mode, or the prefix of MIGRA.
        bool pqOnly;
    }

    struct CertificateChange {
        uint32 epoch;
        bytes32[4] ids;
    }

    struct CertificateBatch {
        uint256 state;
        bytes32 root;
        bytes32 reserved0;
        bytes32 reserved1;
        uint256 count;
        CertificateChange[4] changes;
    }

    /// @dev The certificate prefix is followed by the authenticated module policy hash.
    struct MigraReply {
        uint256 reserved;
        bytes32 root;
        address module;
        bytes32 moduleCodeHash;
        uint256 count;
        CertificateChange[4] changes;
        bytes32 initPolicyHash;
    }

    /// @dev Reply of checkChange. Full-width fields let the account reject dirty high bits.
    struct ChangeReply {
        uint256 updateNonce;
        uint256 op;
        uint256 index;
        bytes32 subject;
        bytes32 newSalt;
        bytes32 commitment;
        uint256 consumed;
    }

    /// @dev Reply of checkReserve. The last five words are the event data of PqChanged.
    struct ReserveReply {
        bytes32 root;
        uint256 consumed;
        uint256 epoch;
        bytes32[4] ids;
    }

    /// @notice A standalone certificate batch (spec §7.7).
    /// @param certificates The compact count followed by exactly that many certificates.
    function checkCertificates(uint256 state, bytes32 root, bytes32 creationHash, bytes calldata certificates)
        external
        view
        returns (CertificateBatch memory result)
    {
        (uint256 p, uint256 end) = _bodyBounds(certificates);
        Batch memory batch = Batch(state, root, creationHash, end, state & G.MODE_PQ != 0);
        uint8 count = GlauxCodec.kPqCert(p, batch.limit);
        ++p;
        result.count = count;
        for (uint256 i; i < count; ++i) {
            (p, result.changes[i]) = _applyCertificate(batch, p);
        }
        if (p != batch.limit) revert G.BadEncoding();
        result.state = batch.state;
        result.root = batch.root;
    }

    /// @notice MIGRA after its state guard (spec §7.8): the certificates in front, then the tail.
    /// @param root The value of the root slot of the calling account.
    /// @param body The account calldata after the selector.
    /// @dev Every certificate opens a PqOpening, whatever the state of the account (spec §6.3).
    function checkMigra(uint256, bytes32 root, bytes32, bytes calldata body)
        external
        view
        returns (MigraReply memory reply)
    {
        (uint256 p, uint256 end) = _bodyBounds(body);
        Batch memory batch = Batch(0, root, 0, end, true);
        uint8 count = GlauxCodec.kMigra(p, batch.limit);
        ++p;
        reply.count = count;
        for (uint256 i; i < count; ++i) {
            (p, reply.changes[i]) = _applyCertificate(batch, p);
        }
        GlauxCodec.ModulePolicy memory m = _migraTail(batch, p);
        reply.module = m.module;
        reply.moduleCodeHash = m.codeHash;
        reply.initPolicyHash = m.initPolicyHash;
        reply.root = batch.root;
    }

    /// @notice Authenticate a complete post-quantum spend for the calling account (spec §5.6 and §7.8).
    function checkPqSpend(uint256 state, bytes32 root, bytes32, bytes calldata body) external view returns (bytes32) {
        (uint256 from, uint256 limit) = _bodyBounds(body);
        uint40 expiry = GlauxCodec.validUntil(from, limit);
        GlauxCodec.PqOpening memory opening = GlauxCodec.pqOpening(from + 5, limit);
        GlauxCodec.PqPair memory pair = GlauxCodec.pqPair(opening.end, limit);
        (bytes32 callsHash, uint256 end) = GlauxCodec.callsHash(pair.end, limit);
        if (end != limit) revert G.BadEncoding();
        GlauxCodec.checkValidUntil(expiry);
        GlauxCommit.requirePqRoot(opening.pqRoot, root);
        uint64 nonce = uint64(GlauxState.nonceOf(state));
        if (nonce == G.NONCE_MAX) revert G.Overflow();
        bytes32 digest = GlauxDigest.pqSpendDigestFor(msg.sender, root, nonce, expiry, callsHash);
        _requirePqPair(pair, opening.keyIds, digest, limit);
        return digest;
    }

    /// @notice Authenticate a deferred, chain-independent replacement against the caller's full reserve.
    function checkUpgrade(uint256, bytes32 root, bytes32, bytes calldata body)
        external
        view
        returns (address, bytes32)
    {
        (uint256 p, uint256 end) = _bodyBounds(body);
        GlauxCodec.UpgradeHead memory h = GlauxCodec.upgradeHead(p, end);
        GlauxCodec.PqOpening memory opening = GlauxCodec.pqOpening(p + 61, end);
        GlauxCodec.PqPair memory pair = GlauxCodec.pqPair(opening.end, end);
        if (pair.end != end) revert G.BadEncoding();
        GlauxCommit.requirePqRoot(opening.pqRoot, root);
        _requireCertKeys(opening.keyIds);
        bytes32 digest = _upgradeDigest(h, root);
        _requirePqPair(pair, opening.keyIds, digest, end);
        return (h.target, h.codeHash);
    }

    function _upgradeDigest(GlauxCodec.UpgradeHead memory h, bytes32 root) private view returns (bytes32) {
        return GlauxDigest.upgradeDigestFor(msg.sender, h.target, h.codeHash, h.epoch, h.expiry, root);
    }

    /// @notice Admit only nonempty, unknown inner calldata. The cold runtime supplies its length and prefix.
    function classify(uint256 length, bytes32 prefix, bytes32 reserved, bytes calldata body)
        external
        pure
        returns (uint256)
    {
        _bodyBounds(body);
        if (body.length != 0 || reserved != 0 || length == 0) revert G.BadEncoding();
        bytes4 sel = bytes4(prefix);
        if (length >= 4 && (G.isCompactSelector(sel) || _isAccountAbi(sel))) revert G.BadEncoding();
        return 1;
    }

    function _isAccountAbi(bytes4 selector) private pure returns (bool) {
        uint32 sel = uint32(selector);
        return sel == uint32(GlauxAccount.supportsInterface.selector)
            || sel == uint32(GlauxAccount.onERC721Received.selector)
            || sel == uint32(GlauxAccount.onERC1155Received.selector)
            || sel == uint32(GlauxAccount.onERC1155BatchReceived.selector)
            || sel == uint32(GlauxAccount.tokensReceived.selector)
            || sel == uint32(GlauxAccount.validateUserOp.selector)
            || sel == uint32(GlauxAccount.isValidSignature.selector)
            || sel == uint32(GlauxAccount.decodeValidation.selector) || sel == uint32(GlauxAccount.state.selector)
            || sel == uint32(GlauxAccount.module.selector) || sel == uint32(GlauxAccount.initHash.selector)
            || sel == uint32(GlauxAccount.pqRoot.selector) || sel == uint32(GlauxAccount.isPqMode.selector);
    }

    /// @notice Re-enter the calling account with the static flag set, preserving its raw ERC-1271 outcome.
    function relaySignature(bytes calldata payload, address sender) external view {
        if (bytes4(payload) != GlauxAccount.isValidSignature.selector) revert G.BadEncoding();
        assembly ("memory-safe") {
            let buf := mload(0x40)
            calldatacopy(buf, payload.offset, payload.length)
            mstore(add(buf, payload.length), shl(96, sender))
            let ok := staticcall(gas(), caller(), buf, add(payload.length, 20), 0, 0)
            returndatacopy(buf, 0, returndatasize())
            if iszero(ok) { revert(buf, returndatasize()) }
            return(buf, returndatasize())
        }
    }

    /// @notice Authenticate the next module and its epoch for the calling account (spec §7.8).
    function checkPqModule(uint256 schema, bytes32 root, bytes32, bytes calldata body)
        external
        view
        returns (uint32 nextEpoch, GlauxCodec.ModulePolicy memory m)
    {
        (uint256 from, uint256 limit) = _bodyBounds(body);
        GlauxCodec.PqOpening memory opening = GlauxCodec.pqOpening(from, limit);
        m = GlauxCodec.modulePolicy(opening.end, limit);
        GlauxCodec.PqPair memory pair = GlauxCodec.pqPair(opening.end + 84, limit);
        if (pair.end != limit) revert G.BadEncoding();
        GlauxCommit.requirePqRoot(opening.pqRoot, root);
        if (!GlauxState.validModuleTriple(m.module, m.codeHash, m.initPolicyHash)) revert G.BadConfig();
        (, uint32 epoch) = GlauxState.unpackModule(schema);
        if (epoch == type(uint32).max) revert G.BadState();
        nextEpoch = epoch + 1;
        bytes32 digest =
            GlauxDigest.pqModuleDigestFor(msg.sender, root, nextEpoch, m.module, m.codeHash, m.initPolicyHash);
        _requirePqPair(pair, opening.keyIds, digest, limit);
    }

    /// @notice One update block of a configuration change (spec §5.6 and §7.4).
    /// @param body The account calldata from the first byte of the block.
    /// @dev An INIT_RESERVE block is checked up to its fixed fields only: the reply carries its prefix length.
    function checkChange(uint256 state, bytes32 root, bytes32 creationHash, bytes calldata body)
        external
        view
        returns (ChangeReply memory reply)
    {
        (uint256 from, uint256 limit) = _bodyBounds(body);
        GlauxCodec.UpdateHead memory head;
        head.opening = GlauxCodec.curveOpening(from, limit);
        GlauxCommit.checkCommitmentFor(msg.sender, state, head.opening.c, creationHash);
        head.sig0 = GlauxCodec.curveSig(head.opening.key0.kind, head.opening.end, limit);
        head.sig1 = GlauxCodec.curveSig(head.opening.key1.kind, head.sig0.end, limit);
        GlauxCodec.UpdateFields memory f = GlauxCodec.updateFields(head.sig1.end, limit);
        if (GlauxCommit.commitX(f.pqRoot, f.oldSalt) != head.opening.x) revert G.BadConfig();
        GlauxCommit.requireHashRoot(f.pqRoot, root);
        GlauxCodec.checkIndexRule(f.op, f.index, head.opening.header.n);
        reply.op = f.op;
        reply.index = f.index;
        reply.newSalt = f.newSalt;
        reply.consumed = f.end - from;
        if (f.op != G.OP_INIT_RESERVE) {
            head.fields = f;
            _curveChange(state, head, limit, reply);
        }
    }

    /// @notice The post-quantum part of an INIT_RESERVE block, before its curve pair (spec §5.6 and §7.4).
    /// @param root The staged root, which checkChange compared with the root field of the block.
    /// @param body The account calldata from the first byte of the old opening.
    function checkReserve(uint256 state, bytes32 root, bytes32, bytes calldata body)
        external
        view
        returns (ReserveReply memory reply)
    {
        (uint256 from, uint256 limit) = _bodyBounds(body);
        GlauxCodec.ReserveHead memory head = GlauxCodec.reserveHead(from, limit);
        GlauxCommit.requireHashRoot(head.oldOpening.pqRoot, root);
        uint8 additions = _reserveAdditions(head.oldOpening.keyIds, head.newKeyIds);
        reply.epoch = GlauxState.bumpEpoch(head.oldOpening.pqEpoch);
        GlauxState.bumpUpdateNonce(state);
        reply.consumed = GlauxCodec.pqProofList(head.end, limit, additions).end - from;
        reply.root = GlauxCommit.pqRoot(uint32(reply.epoch), head.newKeyIds);
        reply.ids = head.newKeyIds;
    }

    /// @notice The possession proofs of the fingerprints an INIT_RESERVE block adds (spec §5.6 and §7.4).
    /// @param digest The wrapped CONFIG digest of the block, computed by the account.
    /// @param body The same interval as checkReserve.
    /// @dev The add-only rule and the overflow checks belong to checkReserve: alone, this port authorizes nothing.
    function checkReserveProofs(uint256, bytes32 digest, bytes32, bytes calldata body) external view returns (uint256) {
        (uint256 from, uint256 limit) = _bodyBounds(body);
        GlauxCodec.ReserveTail memory tail = GlauxCodec.reserveTail(from, limit);
        bytes32 newRoot = GlauxCommit.pqRoot(GlauxState.bumpEpoch(tail.head.oldOpening.pqEpoch), tail.head.newKeyIds);
        for (uint256 i; i < tail.proofs.items.length; ++i) {
            _requireReserveProof(tail.proofs.items[i], tail.head, digest, newRoot, limit);
        }
        return 1;
    }

    /// @dev One addition: the key binds to its fingerprint before the signature is checked.
    function _requireReserveProof(
        GlauxCodec.PqSig memory proof,
        GlauxCodec.ReserveHead memory head,
        bytes32 digest,
        bytes32 newRoot,
        uint256 limit
    ) private view {
        bytes32 id = head.newKeyIds[proof.index];
        if (GlauxCommit.keyId(proof.pk) != id) revert G.BadAuth();
        bytes32 hash =
            keccak256(abi.encode(G.PQRESERVEKEY_TYPEHASH, digest, head.oldOpening.pqRoot, newRoot, proof.index, id));
        _requireSlhProof(proof, GlauxDigest.wrapFor(msg.sender, hash), limit);
    }

    /// @notice The post-quantum proofs of a birth segment (spec §5.8, step 7).
    /// @param body The account calldata after the selector: the whole birth segment.
    /// @dev The codec yields exactly one proof per nonzero fingerprint, in increasing position, and has already
    /// required proof.index to be that position. Walking the proofs therefore covers every fingerprint.
    /// Each key is checked before its signature.
    function checkBirthProofs(uint256, bytes32, bytes32, bytes calldata body) external view returns (uint256) {
        (uint256 from, uint256 limit) = _bodyBounds(body);
        GlauxCodec.BirthSegment memory birth = GlauxCodec.birthSegment(from, limit);
        if (birth.end != limit) revert G.BadEncoding();
        GlauxCodec.HashOpening memory opening = birth.opening;
        GlauxCodec.PqSig[] memory proofs = birth.pqProofs.items;
        for (uint256 i; i < proofs.length; ++i) {
            GlauxCodec.PqSig memory proof = proofs[i];
            bytes32 id = opening.keyIds[proof.index];
            if (GlauxCommit.keyId(proof.pk) != id) revert G.BadAuth();
            bytes32 hash = keccak256(abi.encode(G.BIRTHPQ_TYPEHASH, opening.c, proof.index, id));
            _requireSlhProof(proof, GlauxDigest.wrapFor(msg.sender, hash), limit);
        }
        return 1;
    }

    /// @dev The tail of MIGRA, in the order of spec §7.8: the opening of the staged root comes before any other
    /// field is read, the exact end before the module pair rule, and the pair of signatures last.
    function _migraTail(Batch memory batch, uint256 p) private view returns (GlauxCodec.ModulePolicy memory m) {
        GlauxCodec.PqOpening memory o = GlauxCodec.pqOpening(p, batch.limit);
        GlauxCommit.requirePqRoot(o.pqRoot, batch.root);
        m = GlauxCodec.modulePolicy(o.end, batch.limit);
        GlauxCodec.PqPair memory pair = GlauxCodec.pqPair(o.end + 84, batch.limit);
        if (pair.end != batch.limit) revert G.BadEncoding();
        if (!GlauxState.validModuleTriple(m.module, m.codeHash, m.initPolicyHash)) revert G.BadConfig();
        bytes32 digest = GlauxDigest.wrapFor(
            msg.sender, keccak256(abi.encode(G.MIGRA_TYPEHASH, batch.root, m.module, m.codeHash, m.initPolicyHash))
        );
        _requirePqPair(pair, o.keyIds, digest, batch.limit);
    }

    /// @dev The add-only rule of INIT_RESERVE: at most one old fingerprint, kept in place; at least one addition
    /// into an empty position; distinct results (spec §6.2).
    function _reserveAdditions(bytes32[4] memory oldIds, bytes32[4] memory newIds) private pure returns (uint8 mask) {
        bool hasOldKey;
        for (uint256 i; i < oldIds.length; ++i) {
            if (oldIds[i] != 0) {
                if (hasOldKey || newIds[i] != oldIds[i]) revert G.BadConfig();
                hasOldKey = true;
            }
            if (newIds[i] == 0) continue;
            for (uint256 j = i + 1; j < newIds.length; ++j) {
                if (newIds[i] == newIds[j]) revert G.BadConfig();
            }
        }
        mask = GlauxCodec.reserveMask(oldIds, newIds);
        if (mask == 0) revert G.BadConfig();
    }

    /// @dev Authenticate the classical update tail and recompute its commitment.
    function _curveChange(uint256 state, GlauxCodec.UpdateHead memory head, uint256 limit, ChangeReply memory reply)
        private
        view
    {
        GlauxCodec.CurveOpening memory o = head.opening;
        GlauxCodec.UpdateFields memory f = head.fields;
        uint8 n = uint8(o.header.n);
        GlauxCodec.UpdateTail memory tail;
        if (f.op == G.OP_REMOVE) {
            n = 3;
        } else if (f.op == G.OP_SET_MODULE) {
            tail = GlauxCodec.updateTail(f.op, f.end, limit);
            if (tail.end != limit) revert G.BadEncoding();
            GlauxCodec.ModulePolicy memory m = tail.policy;
            if (!GlauxState.validModuleTriple(m.module, m.codeHash, m.initPolicyHash)) revert G.BadConfig();
            reply.subject = keccak256(abi.encodePacked(m.module, m.codeHash, m.initPolicyHash));
            reply.consumed += 84;
        } else {
            if (f.op == G.OP_ADD) n = 4;
            tail = GlauxCodec.updateTail(f.op, f.end, limit);
            GlauxCodec.Key memory key = tail.newKey;
            if (key.kind >= G.KIND_SECP256K1_RAW && GlauxCodec.b20(key.data.offset, limit) == address(0)) {
                revert G.BadConfig();
            }
            bytes32 twinHash = _twinHash(key);
            for (uint256 i; i < n; ++i) {
                if (i == f.index) continue;
                bytes32 existing = o.slotHashes[i];
                if (existing == key.hash || existing == twinHash) revert G.Duplicate();
            }
            reply.subject = key.hash;
            reply.consumed += tail.end - f.end;
        }
        uint16 updateNonce = uint16(GlauxState.updateNonceOf(GlauxState.bumpUpdateNonce(state)));
        reply.updateNonce = updateNonce;
        bytes32 digest = GlauxDigest.wrapFor(
            msg.sender, keccak256(abi.encode(G.CONFIG_TYPEHASH, updateNonce, f.op, f.index, reply.subject, f.newSalt))
        );
        _requireCurrentPair(head, reply, digest, limit, tail.policy);
        if (f.op == G.OP_REMOVE) {
            o.slotHashes[3] = 0;
        } else if (f.op != G.OP_SET_MODULE) {
            // A kind 4 candidate signs the readable GlauxConfig struct, not its wrapped digest.
            if (tail.newKey.kind == G.KIND_SECP256K1_EIP712) {
                digest = GlauxDigest.configStructHash(updateNonce, f.op, f.index, reply.subject, f.newSalt);
            }
            _requireSignature(tail.newKey, tail.newSig, digest, limit);
            o.slotHashes[f.index] = reply.subject;
        }
        reply.commitment = GlauxCommit.commitC(n, o.slotHashes, GlauxCommit.commitX(f.pqRoot, f.newSalt));
    }

    /// @dev The codec already bounded this key in the current frame and admitted kinds 1 through 4.
    function _twinHash(GlauxCodec.Key memory key) internal pure returns (bytes32 hash) {
        uint256 kind = key.kind;
        uint256 offset = key.data.offset;
        uint256 length = key.data.length;
        assembly ("memory-safe") {
            let p := mload(0x40)
            // Toggle the low bit in the zero-based pair, then restore the one-based kind.
            mstore8(p, add(xor(sub(kind, 1), 1), 1))
            calldatacopy(add(p, 1), offset, length)
            hash := keccak256(p, add(length, 1))
        }
    }

    /// @dev Each revealed pre-state key signs its own slot vote. Both votes require distinct key material.
    /// @param reply The reply under construction: it already carries every signed field of the change.
    function _requireCurrentPair(
        GlauxCodec.UpdateHead memory head,
        ChangeReply memory reply,
        bytes32 digest,
        uint256 limit,
        GlauxCodec.ModulePolicy memory m
    ) private view {
        if (GlauxCodec.sameKey(head.opening.key0, head.opening.key1, limit)) revert G.BadAuth();
        _requireVote(head.opening.key0, head.sig0, head.opening.header.i0, reply, digest, limit, m);
        _requireVote(head.opening.key1, head.sig1, head.opening.header.i1, reply, digest, limit, m);
    }

    /// @dev Kinds 1 to 3 sign the wrapped vote over the CONFIG digest. A kind 4 seat signs the readable
    /// configuration fields, including the module address, code hash and policy when installing a module.
    function _requireVote(
        GlauxCodec.Key memory key,
        GlauxCodec.CurveSig memory sig,
        uint256 index,
        ChangeReply memory reply,
        bytes32 digest,
        uint256 limit,
        GlauxCodec.ModulePolicy memory m
    ) private view {
        if (key.kind == G.KIND_SECP256K1_EIP712 && reply.op == G.OP_SET_MODULE) {
            digest = keccak256(
                abi.encode(
                    G.MODULE_CONFIG_VOTE_TYPEHASH,
                    uint16(reply.updateNonce),
                    m.module,
                    m.codeHash,
                    m.initPolicyHash,
                    reply.newSalt,
                    uint8(index),
                    key.hash
                )
            );
        } else if (key.kind == G.KIND_SECP256K1_EIP712) {
            digest = GlauxDigest.configVoteStructHash(
                uint16(reply.updateNonce),
                uint8(reply.op),
                uint8(reply.index),
                reply.subject,
                reply.newSalt,
                uint8(index),
                key.hash
            );
        } else {
            digest =
                GlauxDigest.wrapFor(msg.sender, keccak256(abi.encode(G.VOTE_TYPEHASH, digest, uint8(index), key.hash)));
        }
        _requireSignature(key, sig, digest, limit);
    }

    /// @dev Curve backends of spec §5.2. The EIP-712 domain of kind 4 names the calling account, and for that kind
    /// `digest` is the struct hash of what the key signs.
    function _requireSignature(GlauxCodec.Key memory key, GlauxCodec.CurveSig memory sig, bytes32 digest, uint256 limit)
        private
        view
    {
        bool valid = GlauxVerify.verifyFor(
            msg.sender,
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

    /// @dev The compiler bounds the slice. Also require the canonical ABI offset, extent and zero padding.
    function _bodyBounds(bytes calldata body) private pure returns (uint256 p, uint256 end) {
        assembly ("memory-safe") { p := body.offset }
        end = p + body.length;
        uint256 padded = (end - 4 + 31) / 32 * 32 + 4;
        uint256 padding;
        assembly ("memory-safe") { padding := calldataload(end) }
        if (p != 164 || msg.data.length != padded || padding != 0) revert();
    }

    function _applyCertificate(Batch memory batch, uint256 p)
        private
        view
        returns (uint256 end, CertificateChange memory change)
    {
        GlauxCodec.HashOpening memory h;
        GlauxCodec.PqOpening memory o;
        bool pqOnly = batch.pqOnly;
        if (pqOnly) {
            o = GlauxCodec.pqOpening(p, batch.limit);
        } else {
            h = GlauxCodec.hashOpening(p, batch.limit);
            GlauxCommit.checkCommitmentFor(msg.sender, batch.state, h.c, batch.creationHash);
            o = GlauxCodec.PqOpening(h.pqEpoch, h.keyIds, h.pqRoot, h.end);
        }
        GlauxCommit.requirePqRoot(o.pqRoot, batch.root);
        (change.ids, p) = GlauxCodec.keyIds(o.end, batch.limit);
        _requireCertKeys(change.ids);
        change.epoch = GlauxState.bumpEpoch(o.pqEpoch);
        batch.root = GlauxCommit.pqRoot(change.epoch, change.ids);
        end = _authorizeCertificate(o, change.ids, batch, p);
        if (!pqOnly) {
            bytes32 x = GlauxCommit.commitX(batch.root, h.salt);
            batch.state = GlauxCommit.withCommitment(batch.state, GlauxCommit.commitC(uint8(h.n), h.slotHashes, x));
        }
    }

    function _requireCertKeys(bytes32[4] memory ids) private pure {
        uint256 count;
        for (uint256 i; i < ids.length; ++i) {
            if (ids[i] == 0) continue;
            ++count;
            for (uint256 j = i + 1; j < ids.length; ++j) {
                if (ids[i] == ids[j]) revert G.BadConfig();
            }
        }
        if (count < 2) revert G.BadConfig();
    }

    function _authorizeCertificate(
        GlauxCodec.PqOpening memory o,
        bytes32[4] memory newIds,
        Batch memory batch,
        uint256 p
    ) private view returns (uint256) {
        GlauxCodec.PqPair memory pair = GlauxCodec.pqPair(p, batch.limit);
        bytes32 digest = GlauxDigest.wrapFor(msg.sender, keccak256(abi.encode(G.PQCERT_TYPEHASH, o.pqRoot, batch.root)));
        _requirePqPair(pair, o.keyIds, digest, batch.limit);
        p = pair.end;
        uint8 mask = GlauxCodec.newKeyMask(o.keyIds, newIds);
        for (uint8 j; j < newIds.length; ++j) {
            if (mask & (1 << j) == 0) continue;
            GlauxCodec.PqSig memory proof = GlauxCodec.pqProof(p, batch.limit, j);
            bytes32 id = newIds[j];
            if (GlauxCommit.keyId(proof.pk) != id) revert G.BadAuth();
            bytes32 hash = keccak256(abi.encode(G.PQCERTKEY_TYPEHASH, o.pqRoot, batch.root, j, id));
            _requireSlhProof(proof, GlauxDigest.wrapFor(msg.sender, hash), batch.limit);
            p = proof.end;
        }
        return p;
    }

    /// @dev Bind both public keys before either call to the signature backend.
    function _requirePqPair(GlauxCodec.PqPair memory pair, bytes32[4] memory ids, bytes32 digest, uint256 limit)
        private
        view
    {
        bytes32 a = ids[pair.a.index];
        bytes32 b = ids[pair.b.index];
        if (pair.a.index >= pair.b.index || a == 0 || b == 0 || a == b) revert G.BadAuth();
        if (GlauxCommit.keyId(pair.a.pk) != a || GlauxCommit.keyId(pair.b.pk) != b) revert G.BadAuth();
        _requireSlhProof(pair.a, digest, limit);
        _requireSlhProof(pair.b, digest, limit);
    }

    function _requireSlhProof(GlauxCodec.PqSig memory proof, bytes32 digest, uint256 limit) private view {
        address verifier = SLH_VERIFIER;
        // Both backend identities belong to the pinned runtime. The constructor refuses a curve backend as the SLH
        // verifier once and for all, so no check is repeated here.
        bytes memory input = abi.encodeCall(
            GlauxSlhVerifier.verifyPure,
            (abi.encodePacked(proof.pk), "", abi.encodePacked(digest), GlauxCodec.bytesAt(proof.sig, limit))
        );
        bool ok;
        uint256 verdict;
        assembly ("memory-safe") {
            ok := staticcall(gas(), verifier, add(input, 32), mload(input), 0, 32)
            ok := and(ok, eq(returndatasize(), 32))
            verdict := mload(0)
        }
        if (!ok || verdict > 1) revert G.BadState();
        if (verdict == 0) revert G.BadAuth();
    }
}
