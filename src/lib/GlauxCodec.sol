// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {
    BadEncoding,
    Expired,
    KIND_P256_RAW,
    KIND_P256_WEBAUTHN,
    KIND_SECP256K1_EIP712,
    OP_REPLACE,
    OP_ADD,
    OP_REMOVE,
    OP_INIT_RESERVE,
    OP_SET_MODULE,
    AD_LEN_MIN,
    AD_LEN_MAX,
    CF_LEN_MAX,
    SLH_SIG_LEN
} from "./GlauxConstants.sol";
import {GlauxCommit} from "./GlauxCommit.sol";
import {GlauxDigest} from "./GlauxDigest.sol";

/// @notice Bounded parsers for the compact elements. Offsets and ends are absolute calldata offsets.
/// @dev Dynamic payloads stay in calldata. Parsers check grammar only. Exact consumption is enforced only
/// within a length-delimited birth segment or signature suffix; operation consumption belongs to the caller.
library GlauxCodec {
    struct Slice {
        uint256 offset;
        uint256 length;
    }

    struct Header {
        uint256 n;
        uint256 i0;
        uint256 i1;
        uint256 end;
    }

    struct Key {
        uint8 kind;
        Slice data;
        /// @dev Slot hash keccak256(kind || key): identity of the commitment only. It is NOT the key identity of the
        /// distinct-keys rule nor of the birth Duplicate rule (one point under kinds 1 and 2 has two hashes): use sameKey.
        bytes32 hash;
        uint256 end;
    }

    struct CurveOpening {
        Header header;
        Key key0;
        Key key1;
        bytes32[4] slotHashes;
        bytes32 x;
        bytes32 c;
        uint256 end;
    }

    struct CurveSig {
        uint8 kind;
        Slice authenticatorData;
        Slice fields;
        bytes32 r;
        bytes32 s;
        uint256 end;
    }

    struct Call {
        address to;
        uint256 value;
        uint32 minCallGas;
        Slice data;
        uint256 end;
    }

    struct Calls {
        Call[] items;
        uint256 end;
    }

    struct UpdateFields {
        uint8 op;
        uint8 index;
        bytes32 pqRoot;
        bytes32 oldSalt;
        bytes32 newSalt;
        uint256 end;
    }

    struct UpdateHead {
        CurveOpening opening;
        CurveSig sig0;
        CurveSig sig1;
        UpdateFields fields;
        uint256 end;
    }

    struct ModulePolicy {
        address module;
        bytes32 codeHash;
        bytes32 initPolicyHash;
    }

    struct UpdateTail {
        ModulePolicy policy;
        Key newKey;
        CurveSig newSig;
        bytes32[4] newKeyIds;
        uint256 end;
    }

    struct UpdateBlock {
        UpdateHead head;
        UpdateTail tail;
        uint256 end;
    }

    struct HashOpening {
        uint256 n;
        bytes32[4] slotHashes;
        uint32 pqEpoch;
        bytes32[4] keyIds;
        bytes32 salt;
        bytes32 pqRoot;
        bytes32 x;
        bytes32 c;
        uint256 end;
    }

    struct PqOpening {
        uint32 pqEpoch;
        bytes32[4] keyIds;
        bytes32 pqRoot;
        uint256 end;
    }

    struct PqSig {
        uint8 index;
        bytes32 pk;
        Slice sig;
        uint256 end;
    }

    struct PqPair {
        PqSig a;
        PqSig b;
        uint256 end;
    }

    struct PqProofs {
        PqSig[] items;
        uint256 end;
    }

    struct ReserveHead {
        PqOpening oldOpening;
        bytes32[4] newKeyIds;
        uint256 end;
    }

    struct ReserveTail {
        ReserveHead head;
        uint8 mask;
        PqProofs proofs;
        uint256 end;
    }

    struct Certificate {
        bool modePq;
        HashOpening hashOpening;
        PqOpening pqOpening;
        bytes32[4] newKeyIds;
        PqPair pair;
        uint8 newMask;
        PqProofs proofs;
        uint256 end;
    }

    struct BirthCurveProof {
        Key key;
        CurveSig sig;
        uint256 end;
    }

    struct BirthCurveProofs {
        BirthCurveProof[] items;
        uint256 end;
    }

    struct BirthSegment {
        ModulePolicy policy;
        HashOpening opening;
        BirthCurveProofs curveProofs;
        uint8 pqMask;
        PqProofs pqProofs;
        uint256 end;
    }

    struct EntryPrefix {
        bytes32 c;
        uint16 birthLen;
        bool hasBirth;
        BirthSegment birth;
        uint256 accountDataOffset;
    }

    struct UserOpSigPrefix {
        uint40 validUntil;
        CurveOpening opening;
        CurveSig sig0;
        CurveSig sig1;
        uint256 end;
    }

    /// @dev Checks before adding, including for zero-length fields. A limit cannot extend calldata.
    function checkedEnd(uint256 p, uint256 len, uint256 limit) internal pure returns (uint256) {
        if (limit > msg.data.length || p > limit) revert BadEncoding();
        if (len > limit - p) revert BadEncoding();
        unchecked {
            return p + len;
        }
    }

    /// @dev Returns a bounded view, never a memory copy; also safe for caller-constructed Slice values.
    function bytesAt(Slice memory s, uint256 limit) internal pure returns (bytes calldata data) {
        checkedEnd(s.offset, s.length, limit);
        uint256 p = s.offset;
        uint256 len = s.length;
        assembly ("memory-safe") {
            data.offset := p
            data.length := len
        }
    }

    /// @dev Reads 0..32 big-endian bytes. Bytes outside the field are shifted out of the result.
    function readUint(uint256 p, uint256 len, uint256 limit) internal pure returns (uint256 v) {
        if (len > 32) revert BadEncoding();
        checkedEnd(p, len, limit);
        if (len == 0) return 0;
        assembly ("memory-safe") {
            v := shr(mul(sub(32, len), 8), calldataload(p))
        }
    }

    function u8(uint256 p, uint256 limit) internal pure returns (uint8) {
        return uint8(readUint(p, 1, limit));
    }

    function u16(uint256 p, uint256 limit) internal pure returns (uint16) {
        return uint16(readUint(p, 2, limit));
    }

    function u24(uint256 p, uint256 limit) internal pure returns (uint24) {
        return uint24(readUint(p, 3, limit));
    }

    function u32(uint256 p, uint256 limit) internal pure returns (uint32) {
        return uint32(readUint(p, 4, limit));
    }

    function u40(uint256 p, uint256 limit) internal pure returns (uint40) {
        return uint40(readUint(p, 5, limit));
    }

    function b20(uint256 p, uint256 limit) internal pure returns (address) {
        return address(uint160(readUint(p, 20, limit)));
    }

    function b32(uint256 p, uint256 limit) internal pure returns (bytes32) {
        return bytes32(readUint(p, 32, limit));
    }

    function validUntil(uint256 p, uint256 limit) internal pure returns (uint40) {
        return u40(p, limit);
    }

    function checkValidUntil(uint40 v) internal view {
        if (v == 0 || block.timestamp > v) revert Expired();
    }

    function hdr(uint256 p, uint256 limit) internal pure returns (Header memory h) {
        uint8 b = u8(p, limit);
        h.n = b & 0x10 == 0 ? 3 : 4;
        h.i0 = b & 3;
        h.i1 = (b >> 2) & 3;
        if (b >> 5 != 0 || h.i0 >= h.i1 || h.i1 >= h.n) revert BadEncoding();
        h.end = p + 1;
    }

    function keyLength(uint8 kind) internal pure returns (uint256) {
        if (kind < KIND_P256_RAW || kind > KIND_SECP256K1_EIP712) revert BadEncoding();
        return kind <= KIND_P256_WEBAUTHN ? 64 : 20;
    }

    /// @dev Reads kind and key material; point validity, nonzero addresses and identity checks are semantic.
    function curveKey(uint256 p, uint256 limit) internal pure returns (Key memory k) {
        k.kind = u8(p, limit);
        uint256 len = keyLength(k.kind);
        ++p;
        k.end = checkedEnd(p, len, limit);
        k.data = Slice(p, len);
        k.hash = GlauxCommit.slotHash(k.kind, bytesAt(k.data, limit));
    }

    /// @dev Key-material identity: kinds 1-2 compare the 64-byte point, kinds 3-4 the 20-byte address, across kinds;
    /// a point and an address never match.
    function sameKey(Key memory a, Key memory b, uint256 limit) internal pure returns (bool) {
        return keccak256(bytesAt(a.data, limit)) == keccak256(bytesAt(b.data, limit));
    }

    function curveOpening(uint256 p, uint256 limit) internal pure returns (CurveOpening memory o) {
        o.header = hdr(p, limit);
        p = o.header.end;
        for (uint256 j; j < o.header.n; ++j) {
            if (j == o.header.i0) {
                o.key0 = curveKey(p, limit);
                o.slotHashes[j] = o.key0.hash;
                p = o.key0.end;
            } else if (j == o.header.i1) {
                o.key1 = curveKey(p, limit);
                o.slotHashes[j] = o.key1.hash;
                p = o.key1.end;
            } else {
                o.slotHashes[j] = b32(p, limit);
                p += 32;
            }
        }
        o.x = b32(p, limit);
        o.end = p + 32;
        o.c = GlauxCommit.commitC(uint8(o.header.n), o.slotHashes, o.x);
    }

    function curveSig(uint8 kind, uint256 p, uint256 limit) internal pure returns (CurveSig memory s) {
        keyLength(kind);
        s.kind = kind;
        if (kind == KIND_P256_WEBAUTHN) {
            uint256 len = u8(p, limit);
            if (len < AD_LEN_MIN || len > AD_LEN_MAX) revert BadEncoding();
            ++p;
            s.authenticatorData = Slice(p, len);
            p = checkedEnd(p, len, limit);
            len = u16(p, limit);
            if (len > CF_LEN_MAX) revert BadEncoding();
            p += 2;
            s.fields = Slice(p, len);
            p = checkedEnd(p, len, limit);
        }
        s.r = b32(p, limit);
        p += 32;
        s.s = b32(p, limit);
        s.end = p + 32;
    }

    /// @dev Reads one call; value has a minimal big-endian encoding, with zero encoded by no bytes.
    function readCall(uint256 p, uint256 limit) internal pure returns (Call memory c) {
        c.to = b20(p, limit);
        p += 20;
        uint256 len = u8(p, limit);
        ++p;
        if (len > 32) revert BadEncoding();
        if (len != 0 && u8(p, limit) == 0) revert BadEncoding();
        c.value = readUint(p, len, limit);
        p += len;
        c.minCallGas = u32(p, limit);
        if (c.minCallGas == 0) revert BadEncoding();
        p += 4;
        len = u24(p, limit);
        p += 3;
        c.end = checkedEnd(p, len, limit);
        c.data = Slice(p, len);
    }

    function calls(uint256 p, uint256 limit) internal pure returns (Calls memory c) {
        uint256 count = u8(p, limit);
        ++p;
        c.items = new Call[](count);
        for (uint256 i; i < count; ++i) {
            c.items[i] = readCall(p, limit);
            p = c.items[i].end;
        }
        c.end = p;
    }

    /// @dev Parses and hashes directly from calldata, allocating only the per-call hashes and hashing inputs.
    function callsHash(uint256 p, uint256 limit) internal pure returns (bytes32 hash, uint256 end) {
        uint256 count = u8(p, limit);
        ++p;
        bytes32[] memory hashes = new bytes32[](count);
        for (uint256 i; i < count; ++i) {
            Call memory c = readCall(p, limit);
            hashes[i] = GlauxDigest.callHash(c.to, c.value, c.minCallGas, bytesAt(c.data, limit));
            p = c.end;
        }
        assembly ("memory-safe") {
            hash := keccak256(add(hashes, 32), mul(count, 32))
        }
        end = p;
    }

    /// @dev Reads the fixed fields after the two signatures. The index rule is deliberately separate.
    function updateFields(uint256 p, uint256 limit) internal pure returns (UpdateFields memory f) {
        f.op = u8(p, limit);
        if (f.op < OP_REPLACE || f.op > OP_SET_MODULE) revert BadEncoding();
        ++p;
        f.index = u8(p, limit);
        ++p;
        f.pqRoot = b32(p, limit);
        p += 32;
        f.oldSalt = b32(p, limit);
        p += 32;
        f.newSalt = b32(p, limit);
        f.end = p + 32;
    }

    /// @dev Grammar-only convenience composition. Accounts interleaving commitment checks use the pieces.
    function updateHead(uint256 p, uint256 limit) internal pure returns (UpdateHead memory h) {
        h.opening = curveOpening(p, limit);
        h.sig0 = curveSig(h.opening.key0.kind, h.opening.end, limit);
        h.sig1 = curveSig(h.opening.key1.kind, h.sig0.end, limit);
        h.fields = updateFields(h.sig1.end, limit);
        h.end = h.fields.end;
    }

    /// @dev n comes from the already validated opening. Call after checking its root and old salt.
    function checkIndexRule(uint8 op, uint8 index, uint256 n) internal pure {
        if (op == OP_REPLACE) {
            if (index < n) return;
        } else if (op == OP_ADD) {
            if (n == 3 && index == 3) return;
        } else if (op == OP_REMOVE) {
            if (n == 4 && index == 3) return;
        } else if (op == OP_INIT_RESERVE || op == OP_SET_MODULE) {
            if (index == 0) return;
        }
        revert BadEncoding();
    }

    function keyIds(uint256 p, uint256 limit) internal pure returns (bytes32[4] memory ids, uint256 end) {
        for (uint256 i; i < 4; ++i) {
            ids[i] = b32(p, limit);
            p += 32;
        }
        end = p;
    }

    /// @dev Grammar-only tail. Callers interleave semantic checks using the separate reserve productions.
    function updateTail(uint8 op, uint256 p, uint256 limit) internal pure returns (UpdateTail memory t) {
        checkedEnd(p, 0, limit);
        if (op == OP_REPLACE || op == OP_ADD) {
            t.newKey = curveKey(p, limit);
            t.newSig = curveSig(t.newKey.kind, t.newKey.end, limit);
            p = t.newSig.end;
        } else if (op == OP_INIT_RESERVE) {
            ReserveTail memory r = reserveTail(p, limit);
            t.newKeyIds = r.head.newKeyIds;
            p = r.end;
        } else if (op == OP_SET_MODULE) {
            t.policy = modulePolicy(p, limit);
            p += 84;
        } else if (op != OP_REMOVE) {
            revert BadEncoding();
        }
        t.end = p;
    }

    /// @dev Element grammar only: the n-dependent index rule is not applied here.
    function updateBlock(uint256 p, uint256 limit) internal pure returns (UpdateBlock memory b) {
        b.head = updateHead(p, limit);
        if ((b.head.fields.op == OP_INIT_RESERVE || b.head.fields.op == OP_SET_MODULE) && b.head.fields.index != 0) {
            revert BadEncoding();
        }
        b.tail = updateTail(b.head.fields.op, b.head.end, limit);
        b.end = b.tail.end;
    }

    function hashOpening(uint256 p, uint256 limit) internal pure returns (HashOpening memory h) {
        h.n = u8(p, limit);
        if (h.n != 3 && h.n != 4) revert BadEncoding();
        ++p;
        for (uint256 i; i < h.n; ++i) {
            h.slotHashes[i] = b32(p, limit);
            p += 32;
        }
        h.pqEpoch = u32(p, limit);
        p += 4;
        (h.keyIds, p) = keyIds(p, limit);
        bool empty = (h.keyIds[0] | h.keyIds[1] | h.keyIds[2] | h.keyIds[3]) == bytes32(0);
        if (empty != (h.pqEpoch == 0)) revert BadEncoding();
        h.salt = b32(p, limit);
        h.end = p + 32;
        h.pqRoot = GlauxCommit.pqRoot(h.pqEpoch, h.keyIds);
        h.x = GlauxCommit.commitX(h.pqRoot, h.salt);
        h.c = GlauxCommit.commitC(uint8(h.n), h.slotHashes, h.x);
    }

    /// @dev Opens only the PQ vector. A zero root is grammatical; authority is checked separately.
    function pqOpening(uint256 p, uint256 limit) internal pure returns (PqOpening memory o) {
        o.pqEpoch = u32(p, limit);
        (o.keyIds, o.end) = keyIds(p + 4, limit);
        bool empty = (o.keyIds[0] | o.keyIds[1] | o.keyIds[2] | o.keyIds[3]) == bytes32(0);
        if (empty != (o.pqEpoch == 0)) revert BadEncoding();
        o.pqRoot = GlauxCommit.pqRoot(o.pqEpoch, o.keyIds);
    }

    struct UpgradeHead {
        uint32 epoch;
        uint40 expiry;
        address target;
        bytes32 codeHash;
    }

    function upgradeHead(uint256 p, uint256 limit) internal pure returns (UpgradeHead memory h) {
        h.epoch = u32(p, limit);
        h.expiry = u40(p + 4, limit);
        h.target = b20(p + 9, limit);
        h.codeHash = b32(p + 29, limit);
    }

    function pqSig(uint256 p, uint256 limit) internal pure returns (PqSig memory s) {
        s.index = u8(p, limit);
        if (s.index > 3) revert BadEncoding();
        ++p;
        s.pk = b32(p, limit);
        p += 32;
        s.end = checkedEnd(p, SLH_SIG_LEN, limit);
        s.sig = Slice(p, SLH_SIG_LEN);
    }

    function modulePolicy(uint256 p, uint256 limit) internal pure returns (ModulePolicy memory m) {
        m.module = b20(p, limit);
        m.codeHash = b32(p + 20, limit);
        m.initPolicyHash = b32(p + 52, limit);
    }

    /// @dev Pair ordering and key identity are authentication rules, not element grammar.
    function pqPair(uint256 p, uint256 limit) internal pure returns (PqPair memory pair) {
        pair.a = pqSig(p, limit);
        pair.b = pqSig(pair.a.end, limit);
        pair.end = pair.b.end;
    }

    function reserveMask(bytes32[4] memory oldKeyIds, bytes32[4] memory newKeyIds) internal pure returns (uint8 mask) {
        for (uint256 i; i < 4; ++i) {
            if (oldKeyIds[i] == 0 && newKeyIds[i] != 0) mask |= uint8(1 << i);
        }
    }

    function newKeyMask(bytes32[4] memory oldKeyIds, bytes32[4] memory newKeyIds) internal pure returns (uint8 mask) {
        for (uint256 i; i < 4; ++i) {
            bytes32 id = newKeyIds[i];
            if (id != 0 && id != oldKeyIds[0] && id != oldKeyIds[1] && id != oldKeyIds[2] && id != oldKeyIds[3]) {
                mask |= uint8(1 << i);
            }
        }
    }

    function nonzeroMask(bytes32[4] memory ids) internal pure returns (uint8 mask) {
        for (uint256 i; i < 4; ++i) {
            if (ids[i] != 0) mask |= uint8(1 << i);
        }
    }

    /// @dev Proof layout: index, public key and a fixed-length signature, in that order.
    function pqProof(uint256 p, uint256 limit, uint8 expected) internal pure returns (PqSig memory s) {
        s.index = u8(p, limit);
        if (s.index > 3 || s.index != expected) revert BadEncoding();
        ++p;
        s.pk = b32(p, limit);
        p += 32;
        s.end = checkedEnd(p, SLH_SIG_LEN, limit);
        s.sig = Slice(p, SLH_SIG_LEN);
    }

    /// @dev Proof layout: one proof per set position, increasing order, without a count field.
    function pqProofList(uint256 p, uint256 limit, uint8 mask) internal pure returns (PqProofs memory list) {
        checkedEnd(p, 0, limit);
        if (mask > 15) revert BadEncoding();
        uint256 count;
        for (uint256 i; i < 4; ++i) {
            if (mask & (1 << i) != 0) ++count;
        }
        list.items = new PqSig[](count);
        uint256 next;
        for (uint8 i; i < 4; ++i) {
            if (mask & (1 << i) != 0) {
                PqSig memory s = pqProof(p, limit, i);
                list.items[next++] = s;
                p = s.end;
            }
        }
        list.end = p;
    }

    function reserveHead(uint256 p, uint256 limit) internal pure returns (ReserveHead memory h) {
        h.oldOpening = pqOpening(p, limit);
        (h.newKeyIds, h.end) = keyIds(h.oldOpening.end, limit);
    }

    function reserveTail(uint256 p, uint256 limit) internal pure returns (ReserveTail memory t) {
        t.head = reserveHead(p, limit);
        t.mask = reserveMask(t.head.oldOpening.keyIds, t.head.newKeyIds);
        t.proofs = pqProofList(t.head.end, limit, t.mask);
        t.end = t.proofs.end;
    }

    function certificate(uint256 p, uint256 limit, bool modePq) internal pure returns (Certificate memory c) {
        c.modePq = modePq;
        bytes32[4] memory oldKeyIds;
        if (modePq) {
            c.pqOpening = pqOpening(p, limit);
            oldKeyIds = c.pqOpening.keyIds;
            p = c.pqOpening.end;
        } else {
            c.hashOpening = hashOpening(p, limit);
            oldKeyIds = c.hashOpening.keyIds;
            p = c.hashOpening.end;
        }
        (c.newKeyIds, p) = keyIds(p, limit);
        c.pair = pqPair(p, limit);
        c.newMask = newKeyMask(oldKeyIds, c.newKeyIds);
        c.proofs = pqProofList(c.pair.end, limit, c.newMask);
        c.end = c.proofs.end;
    }

    function birthCurveProofs(uint256 p, uint256 limit, uint256 n)
        internal
        pure
        returns (BirthCurveProofs memory list)
    {
        if (n != 3 && n != 4) revert BadEncoding();
        list.items = new BirthCurveProof[](n);
        for (uint256 j; j < n; ++j) {
            BirthCurveProof memory proof;
            proof.key = curveKey(p, limit);
            proof.sig = curveSig(proof.key.kind, proof.key.end, limit);
            proof.end = proof.sig.end;
            list.items[j] = proof;
            p = proof.end;
        }
        list.end = p;
    }

    function birthSegment(uint256 p, uint256 limit) internal pure returns (BirthSegment memory b) {
        if (u8(p, limit) == 0) return pqBirthSegment(p, limit);
        return classicBirthSegment(p, limit);
    }

    function pqBirthSegment(uint256 p, uint256 limit) internal pure returns (BirthSegment memory b) {
        PqOpening memory o = pqOpening(p + 1, limit);
        HashOpening memory h = b.opening;
        h.pqEpoch = o.pqEpoch;
        h.keyIds = o.keyIds;
        h.pqRoot = o.pqRoot;
        h.salt = b32(p + 133, limit);
        h.x = GlauxCommit.commitX(h.pqRoot, h.salt);
        b.policy = modulePolicy(p + 165, limit);
        h.c = GlauxCommit.commitPqBirth(h.x, b.policy.module, b.policy.codeHash, b.policy.initPolicyHash);
        h.end = p + 249;
        b.curveProofs.end = h.end;
        b.pqMask = nonzeroMask(o.keyIds);
        b.pqProofs = pqProofList(h.end, limit, b.pqMask);
        b.end = b.pqProofs.end;
    }

    function classicBirthSegment(uint256 p, uint256 limit) internal pure returns (BirthSegment memory b) {
        b.opening = hashOpening(p, limit);
        b.curveProofs = birthCurveProofs(b.opening.end, limit, b.opening.n);
        b.pqMask = nonzeroMask(b.opening.keyIds);
        b.pqProofs = pqProofList(b.curveProofs.end, limit, b.pqMask);
        b.end = b.pqProofs.end;
    }

    /// @dev Only the declared birth segment is exact; the remaining account calldata is not read.
    function entryPrefix(uint256 p, uint256 limit) internal pure returns (EntryPrefix memory e) {
        e.c = b32(p, limit);
        e.birthLen = u16(p + 32, limit);
        p += 34;
        e.accountDataOffset = checkedEnd(p, e.birthLen, limit);
        e.hasBirth = e.birthLen != 0;
        if (e.hasBirth) {
            e.birth = birthSegment(p, e.accountDataOffset);
            if (e.birth.end != e.accountDataOffset) revert BadEncoding();
        }
    }

    /// @dev Splits using only the ordinary prefix grammar. The suffix is deliberately not inspected.
    function userOpSigPrefix(uint256 p, uint256 limit) internal pure returns (UserOpSigPrefix memory s) {
        s.validUntil = validUntil(p, limit);
        s.opening = curveOpening(p + 5, limit);
        s.sig0 = curveSig(s.opening.key0.kind, s.opening.end, limit);
        s.sig1 = curveSig(s.opening.key1.kind, s.sig0.end, limit);
        s.end = s.sig1.end;
    }

    function userOpSigSuffix(uint256 prefixEnd, uint256 limit)
        internal
        pure
        returns (bool hasBirth, BirthSegment memory birth)
    {
        checkedEnd(prefixEnd, 0, limit);
        hasBirth = prefixEnd != limit;
        if (hasBirth) {
            birth = classicBirthSegment(prefixEnd, limit);
            if (birth.end != limit) revert BadEncoding();
        }
    }

    function kUpdateSpend(uint256 p, uint256 limit) internal pure returns (uint8 k) {
        k = u8(p, limit);
        if (k == 0) revert BadEncoding();
    }

    function kPqCert(uint256 p, uint256 limit) internal pure returns (uint8 k) {
        k = u8(p, limit);
        if (k == 0 || k > 4) revert BadEncoding();
    }

    function kMigra(uint256 p, uint256 limit) internal pure returns (uint8 k) {
        k = u8(p, limit);
        if (k > 4) revert BadEncoding();
    }
}
