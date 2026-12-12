// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import "./ILibHarness.sol";
import {ILibHarnessPq, PqOpeningOut} from "./ILibHarnessPq.sol";
import "./HarnessTags.sol";
import "../../src/lib/GlauxConstants.sol";
import {GlauxCodec} from "../../src/lib/GlauxCodec.sol";
import {GlauxCommit} from "../../src/lib/GlauxCommit.sol";
import {GlauxDigest} from "../../src/lib/GlauxDigest.sol";
import {GlauxState} from "../../src/lib/GlauxState.sol";

/// @notice Test adapter. Element grammar is delegated to the libraries; only operation composition lives here.
contract LibHarness is ILibHarness, ILibHarnessPq {
    fallback(bytes calldata) external returns (bytes memory) {
        uint256 limit = msg.data.length;
        // Right-aligned tags keep dispatch constants compact; ABI outputs still use bytes4.
        uint32 tag = GlauxCodec.u32(0, limit);
        if (tag == uint32(HTAG_OP) || tag == uint32(HTAG_OP_MODE_PQ)) {
            return abi.encode(_operation(4, limit, tag == uint32(HTAG_OP_MODE_PQ)));
        }
        if (!_elementTag(tag)) revert UnknownTag();
        uint256 off = GlauxCodec.u32(4, limit);
        uint256 base = tag == uint32(HTAG_CURVE_SIG) ? 9 : 8;
        uint256 p = GlauxCodec.checkedEnd(base, off, limit);
        if (tag == uint32(HTAG_HDR)) {
            GlauxCodec.Header memory h = GlauxCodec.hdr(p, limit);
            return abi.encode(HdrOut(h.n, h.i0, h.i1, h.end - base));
        }
        if (tag == uint32(HTAG_CURVE_OPENING)) {
            return abi.encode(_openingOut(GlauxCodec.curveOpening(p, limit), base, limit));
        }
        if (tag == uint32(HTAG_CURVE_SIG)) {
            uint8 kind = GlauxCodec.u8(8, limit);
            return abi.encode(_sigOut(GlauxCodec.curveSig(kind, p, limit), base, limit));
        }
        if (tag == uint32(HTAG_CALLS)) {
            GlauxCodec.Calls memory c = GlauxCodec.calls(p, limit);
            return abi.encode(CallsOut(_callsOut(c, limit), c.end - base));
        }
        if (tag == uint32(HTAG_CALLS_HASH)) {
            (bytes32 hash, uint256 end) = GlauxCodec.callsHash(p, limit);
            return abi.encode(HashOut(hash, end - base));
        }
        if (tag == uint32(HTAG_UPDATE_BLOCK)) {
            return abi.encode(_updateOut(GlauxCodec.updateBlock(p, limit), base, limit));
        }
        if (tag == uint32(HTAG_UPDATE_HEAD)) {
            GlauxCodec.UpdateHead memory u = GlauxCodec.updateHead(p, limit);
            return abi.encode(ValueOut(u.fields.op, u.end - base));
        }
        if (tag == uint32(HTAG_HASH_OPENING)) {
            return abi.encode(_hashOpeningOut(GlauxCodec.hashOpening(p, limit), base));
        }
        if (tag == uint32(HTAG_PQ_OPENING)) {
            GlauxCodec.PqOpening memory o = GlauxCodec.pqOpening(p, limit);
            return abi.encode(PqOpeningOut(o.pqEpoch, o.keyIds, o.pqRoot, o.end - base));
        }
        if (tag == uint32(HTAG_PQ_SIG)) {
            return abi.encode(_pqSigOut(GlauxCodec.pqSig(p, limit), base, limit));
        }
        if (tag == uint32(HTAG_PQ_PAIR)) {
            GlauxCodec.PqPair memory pair = GlauxCodec.pqPair(p, limit);
            PqPairOut memory o;
            o.a = _pqSigOut(pair.a, base, limit);
            o.b = _pqSigOut(pair.b, base, limit);
            o.end = pair.end - base;
            return abi.encode(o);
        }
        return abi.encode(_valueOut(tag, p, base, limit));
    }

    function _elementTag(uint32 tag) private pure returns (bool) {
        return _containsTag(
            tag,
            (uint256(uint32(HTAG_U8))) | (uint256(uint32(HTAG_U16)) << 32) | (uint256(uint32(HTAG_U24)) << 64)
                | (uint256(uint32(HTAG_U32)) << 96) | (uint256(uint32(HTAG_U40)) << 128)
                | (uint256(uint32(HTAG_B20)) << 160) | (uint256(uint32(HTAG_B32)) << 192)
                | (uint256(uint32(HTAG_VALID_UNTIL)) << 224)
        )
            || _containsTag(
            tag,
            (uint256(uint32(HTAG_HDR))) | (uint256(uint32(HTAG_CURVE_OPENING)) << 32)
                | (uint256(uint32(HTAG_CURVE_SIG)) << 64) | (uint256(uint32(HTAG_CALLS)) << 96)
                | (uint256(uint32(HTAG_CALLS_HASH)) << 128) | (uint256(uint32(HTAG_UPDATE_BLOCK)) << 160)
                | (uint256(uint32(HTAG_UPDATE_HEAD)) << 192) | (uint256(uint32(HTAG_HASH_OPENING)) << 224)
        )
            || _containsTag(
            tag,
            (uint256(uint32(HTAG_PQ_SIG))) | (uint256(uint32(HTAG_PQ_PAIR)) << 32)
                | (uint256(uint32(HTAG_K_UPDATE_SPEND)) << 64) | (uint256(uint32(HTAG_K_PQ_CERT)) << 96)
                | (uint256(uint32(HTAG_K_MIGRA)) << 128) | (uint256(uint32(HTAG_PQ_OPENING)) << 160)
        );
    }

    /// @dev Scan up to eight nonzero tags packed into one compiler constant.
    function _containsTag(uint32 tag, uint256 tags) private pure returns (bool) {
        while (tags != 0) {
            if (tag == uint32(tags)) return true;
            tags >>= 32;
        }
        return false;
    }

    function _valueOut(uint32 tag, uint256 p, uint256 base, uint256 limit) private pure returns (ValueOut memory o) {
        uint256 len;
        if (tag == uint32(HTAG_U8)) {
            len = 1;
        } else if (tag == uint32(HTAG_U16)) {
            len = 2;
        } else if (tag == uint32(HTAG_U24)) {
            len = 3;
        } else if (tag == uint32(HTAG_U32)) {
            len = 4;
        } else if (tag == uint32(HTAG_U40) || tag == uint32(HTAG_VALID_UNTIL)) {
            len = 5;
        } else if (tag == uint32(HTAG_B20)) {
            len = 20;
        } else if (tag == uint32(HTAG_B32)) {
            len = 32;
        } else if (tag == uint32(HTAG_K_UPDATE_SPEND)) {
            o.value = GlauxCodec.kUpdateSpend(p, limit);
        } else if (tag == uint32(HTAG_K_PQ_CERT)) {
            o.value = GlauxCodec.kPqCert(p, limit);
        } else if (tag == uint32(HTAG_K_MIGRA)) {
            o.value = GlauxCodec.kMigra(p, limit);
        } else {
            revert UnknownTag();
        }
        // Each scalar wrapper reads this same bounded unsigned word before narrowing it.
        if (len != 0) o.value = GlauxCodec.readUint(p, len, limit);
        else len = 1;
        o.end = p + len - base;
    }

    function _openingOut(GlauxCodec.CurveOpening memory c, uint256 base, uint256 limit)
        private
        pure
        returns (CurveOpeningOut memory o)
    {
        o.n = c.header.n;
        o.i0 = c.header.i0;
        o.i1 = c.header.i1;
        o.kind0 = c.key0.kind;
        o.key0 = GlauxCodec.bytesAt(c.key0.data, limit);
        o.kind1 = c.key1.kind;
        o.key1 = GlauxCodec.bytesAt(c.key1.data, limit);
        o.slotHashes = c.slotHashes;
        o.x = c.x;
        o.c = c.c;
        o.end = c.end - base;
    }

    function _sigOut(GlauxCodec.CurveSig memory s, uint256 base, uint256 limit)
        private
        pure
        returns (CurveSigOut memory o)
    {
        o.kind = s.kind;
        o.authenticatorData = GlauxCodec.bytesAt(s.authenticatorData, limit);
        o.fields = GlauxCodec.bytesAt(s.fields, limit);
        o.r = s.r;
        o.s = s.s;
        o.end = s.end - base;
    }

    function _callsOut(GlauxCodec.Calls memory c, uint256 limit) private pure returns (CallOut[] memory out) {
        out = new CallOut[](c.items.length);
        for (uint256 i; i < c.items.length; ++i) {
            out[i].to = c.items[i].to;
            out[i].value = c.items[i].value;
            out[i].minCallGas = c.items[i].minCallGas;
            out[i].data = GlauxCodec.bytesAt(c.items[i].data, limit);
        }
    }

    function _updateOut(GlauxCodec.UpdateBlock memory b, uint256 base, uint256 limit)
        private
        pure
        returns (UpdateBlockOut memory o)
    {
        o.opening = _openingOut(b.head.opening, base, limit);
        o.sig0 = _sigOut(b.head.sig0, base, limit);
        o.sig1 = _sigOut(b.head.sig1, base, limit);
        o.op = b.head.fields.op;
        o.index = b.head.fields.index;
        o.pqRoot = b.head.fields.pqRoot;
        o.oldSalt = b.head.fields.oldSalt;
        o.newSalt = b.head.fields.newSalt;
        o.newKind = b.tail.newKey.kind;
        o.newKey = GlauxCodec.bytesAt(b.tail.newKey.data, limit);
        if (o.newKind != 0) o.newSig = _sigOut(b.tail.newSig, base, limit);
        o.newKeyIds = b.tail.newKeyIds;
        o.module = b.tail.policy.module;
        o.moduleCodeHash = b.tail.policy.codeHash;
        o.initPolicyHash = b.tail.policy.initPolicyHash;
        o.end = b.end - base;
    }

    function _hashOpeningOut(GlauxCodec.HashOpening memory h, uint256 base)
        private
        pure
        returns (HashOpeningOut memory o)
    {
        o.n = h.n;
        o.slotHashes = h.slotHashes;
        o.pqEpoch = h.pqEpoch;
        o.keyIds = h.keyIds;
        o.salt = h.salt;
        o.pqRoot = h.pqRoot;
        o.x = h.x;
        o.c = h.c;
        o.end = h.end - base;
    }

    function _pqSigOut(GlauxCodec.PqSig memory s, uint256 base, uint256 limit)
        private
        pure
        returns (PqSigOut memory o)
    {
        o.index = s.index;
        o.pk = s.pk;
        o.sig = GlauxCodec.bytesAt(s.sig, limit);
        o.end = s.end - base;
    }

    /// @dev Parses the common signature body and leaves the following element untouched.
    function _sigBody(uint256 p, uint256 base, uint256 limit) private pure returns (SigBodyOut memory o, uint256 end) {
        o.validUntil = GlauxCodec.validUntil(p, limit);
        GlauxCodec.CurveOpening memory opening = GlauxCodec.curveOpening(p + 5, limit);
        GlauxCodec.CurveSig memory s0 = GlauxCodec.curveSig(opening.key0.kind, opening.end, limit);
        GlauxCodec.CurveSig memory s1 = GlauxCodec.curveSig(opening.key1.kind, s0.end, limit);
        o.opening = _openingOut(opening, base, limit);
        o.sig0 = _sigOut(s0, base, limit);
        o.sig1 = _sigOut(s1, base, limit);
        end = s1.end;
    }

    function _execBody(uint256 p, uint256 limit) private pure returns (Exec4337Out memory o, uint256 end) {
        o.selector = bytes4(GlauxCodec.u32(p, limit));
        p += 4;
        o.expectedConfig = GlauxCodec.b32(p, limit);
        p += 32;
        o.expectedUpdateNonce = GlauxCodec.u16(p, limit);
        GlauxCodec.Calls memory c = GlauxCodec.calls(p + 2, limit);
        o.calls = _callsOut(c, limit);
        end = c.end;
    }

    /// @dev Grammar-only certificate composition; root, epoch increment and authentication checks stay separate.
    function _certificates(uint256 p, uint256 limit, uint256 k, bool modePq) private pure returns (uint256) {
        for (uint256 i; i < k; ++i) {
            GlauxCodec.Certificate memory c = GlauxCodec.certificate(p, limit, modePq);
            p = c.end;
        }
        return p;
    }

    /// @dev Shared grammar of a module change and the final part of migration.
    function _pqModuleBody(uint256 p, uint256 limit) private pure returns (uint256) {
        GlauxCodec.PqOpening memory o = GlauxCodec.pqOpening(p, limit);
        p = o.end;
        GlauxCodec.b20(p, limit);
        p += 20;
        GlauxCodec.b32(p, limit);
        GlauxCodec.b32(p + 32, limit);
        GlauxCodec.PqPair memory pair = GlauxCodec.pqPair(p + 64, limit);
        return pair.end;
    }

    function _operation(uint256 base, uint256 limit, bool modePq) private pure returns (OpOut memory o) {
        uint32 selector = GlauxCodec.u32(base, limit);
        o.selector = bytes4(selector);
        uint256 p = base + 4;
        if (selector == uint32(SEL_SPEND) || selector == uint32(SEL_UPDATE_SPEND)) {
            if (selector == uint32(SEL_UPDATE_SPEND)) {
                uint256 k = GlauxCodec.kUpdateSpend(p, limit);
                ++p;
                for (uint256 i; i < k; ++i) {
                    GlauxCodec.UpdateBlock memory b = GlauxCodec.updateBlock(p, limit);
                    p = b.end;
                }
            }
            (, p) = _sigBody(p, base, limit);
            GlauxCodec.Calls memory c = GlauxCodec.calls(p, limit);
            p = c.end;
        } else if (selector == uint32(SEL_CONFIG)) {
            GlauxCodec.UpdateBlock memory b = GlauxCodec.updateBlock(p, limit);
            p = b.end;
        } else if (selector == uint32(SEL_INIT)) {
            GlauxCodec.BirthSegment memory b = GlauxCodec.birthSegment(p, limit);
            p = b.end;
        } else if (selector == uint32(SEL_PUBLISH)) {
            GlauxCodec.HashOpening memory h = GlauxCodec.hashOpening(p, limit);
            p = h.end;
        } else if (selector == uint32(SEL_EXEC4337)) {
            (, p) = _execBody(base, limit);
        } else if (selector == uint32(SEL_PQ_CERT)) {
            uint256 k = GlauxCodec.kPqCert(p, limit);
            p = _certificates(p + 1, limit, k, modePq);
        } else if (selector == uint32(SEL_MIGRA)) {
            uint256 k = GlauxCodec.kMigra(p, limit);
            p = _certificates(p + 1, limit, k, true);
            p = _pqModuleBody(p, limit);
        } else if (selector == uint32(SEL_PQ_MODULE)) {
            p = _pqModuleBody(p, limit);
        } else if (selector == uint32(SEL_PQ_SPEND)) {
            GlauxCodec.validUntil(p, limit);
            GlauxCodec.PqOpening memory opening = GlauxCodec.pqOpening(p + 5, limit);
            GlauxCodec.PqPair memory pair = GlauxCodec.pqPair(opening.end, limit);
            GlauxCodec.Calls memory c = GlauxCodec.calls(pair.end, limit);
            p = c.end;
        } else if (selector == uint32(SEL_UPGRADE)) {
            p = _upgradeEnvelope(p, limit);
        } else {
            revert Unsupported();
        }
        if (p != limit) revert BadEncoding();
        o.end = p - base;
    }

    function _upgradeEnvelope(uint256 p, uint256 limit) private pure returns (uint256) {
        uint8 tag = GlauxCodec.u8(p, limit);
        ++p;
        if (tag == 1 && p < limit) return limit;
        // The activation head is n(4), validUntil(5), destination(20), and codeHash(32).
        if (tag != 0 || limit - p != 61 + PQ_OPENING_LEN + PQ_PAIR_LEN) revert BadEncoding();
        GlauxCodec.upgradeHead(p, limit);
        GlauxCodec.PqOpening memory opening = GlauxCodec.pqOpening(p + 61, limit);
        return GlauxCodec.pqPair(opening.end, limit).end;
    }

    function parseEmbeddedSig(bytes calldata sig) external pure returns (SigBodyOut memory o) {
        uint256 base;
        assembly ("memory-safe") {
            base := sig.offset
        }
        uint256 limit = GlauxCodec.checkedEnd(base, sig.length, msg.data.length);
        uint256 end;
        (o, end) = _sigBody(base, base, limit);
        if (end != limit) revert BadEncoding();
    }

    function parseEmbeddedExec4337(bytes calldata callData) external pure returns (Exec4337Out memory o) {
        uint256 base;
        assembly ("memory-safe") {
            base := callData.offset
        }
        uint256 limit = GlauxCodec.checkedEnd(base, callData.length, msg.data.length);
        uint256 end;
        (o, end) = _execBody(base, limit);
        if (end != limit) revert BadEncoding();
    }

    function decodeState(uint256 st) external pure returns (StateOut memory o) {
        GlauxState.Decoded memory d = GlauxState.decodeState(st);
        o.nonce = d.nonce;
        o.updateNonce = d.updateNonce;
        o.modePq = d.modePq;
        o.lock = d.lock;
        o.rotated = d.rotated;
        o.upgraded = d.upgraded;
        o.anchored = d.anchored;
        o.reserved = d.reserved;
        o.commitmentHigh = d.commitmentHigh;
    }

    function raise(uint8 i) external pure {
        // Keep errors used only here in the compiler-generated ABI as well.
        if (i == 3) revert BadAuth();
        if (i == 6) revert Duplicate();
        if (i == 7) revert NoModule();
        // Eight four-byte selectors fit in one constant, ordered from the least significant end.
        uint256 selectors = (uint256(uint32(BadState.selector))) | (uint256(uint32(BadEncoding.selector)) << 32)
            | (uint256(uint32(BadConfig.selector)) << 64) | (uint256(uint32(BadAuth.selector)) << 96)
            | (uint256(uint32(Expired.selector)) << 128) | (uint256(uint32(Overflow.selector)) << 160)
            | (uint256(uint32(Duplicate.selector)) << 192) | (uint256(uint32(NoModule.selector)) << 224);
        uint32 selector = i < 8 ? uint32(selectors >> (uint256(i) * 32)) : uint32(UnknownTag.selector);
        assembly ("memory-safe") {
            mstore(0, selector)
            revert(28, 4)
        }
    }

    function checkValidUntil(uint40 v) external view {
        GlauxCodec.checkValidUntil(v);
    }

    function slotHash(uint8 kind, bytes calldata key) external pure returns (bytes32) {
        return GlauxCommit.slotHash(kind, key);
    }

    function keyId(bytes32 pk) external pure returns (bytes32) {
        return GlauxCommit.keyId(pk);
    }

    function pqRoot(uint32 pqEpoch, bytes32[4] calldata keyIds) external pure returns (bytes32) {
        return GlauxCommit.pqRoot(pqEpoch, keyIds);
    }

    function requireHashRoot(bytes32 opened, bytes32 current) external pure {
        GlauxCommit.requireHashRoot(opened, current);
    }

    function requirePqRoot(bytes32 opened, bytes32 current) external pure {
        GlauxCommit.requirePqRoot(opened, current);
    }

    function commitX(bytes32 root, bytes32 salt) external pure returns (bytes32) {
        return GlauxCommit.commitX(root, salt);
    }

    function commitC(uint8 n, bytes32[4] calldata slotHashes, bytes32 x) external pure returns (bytes32) {
        return GlauxCommit.commitC(n, slotHashes, x);
    }

    function create2Address(bytes32 c, bytes32 initHash) external pure returns (address) {
        return GlauxCommit.create2Address(c, initHash);
    }

    function checkCommitment(uint256 st, bytes32 c, bytes32 initHash) external view {
        GlauxCommit.checkCommitment(st, c, initHash);
    }

    function withCommitment(uint256 st, bytes32 c) external pure returns (uint256) {
        return GlauxCommit.withCommitment(st, c);
    }

    function cloneInitCode(address impl) external pure returns (bytes memory) {
        return GlauxCommit.cloneInitCode(impl);
    }

    function initHash(address impl) external pure returns (bytes32) {
        return GlauxCommit.initHash(impl);
    }

    function checkIndexRule(uint8 op, uint8 index, uint256 n) external pure {
        GlauxCodec.checkIndexRule(op, index, n);
    }

    function wrap(bytes32 structHash) external view returns (bytes32) {
        return GlauxDigest.wrap(structHash);
    }

    function spendDigest(uint64 nonce, uint40 validUntil, bytes32 callsHash) external view returns (bytes32) {
        return GlauxDigest.spendDigest(nonce, validUntil, callsHash);
    }

    function userOpDigest(bytes32 userOpHash, uint40 validUntil) external view returns (bytes32) {
        return GlauxDigest.userOpDigest(userOpHash, validUntil);
    }

    function messageDigest(bytes32 hash, uint40 validUntil) external view returns (bytes32) {
        return GlauxDigest.messageDigest(hash, validUntil);
    }

    function configDigest(uint16 updateNonce, uint8 op, uint8 index, bytes32 subject, bytes32 newSalt)
        external
        view
        returns (bytes32)
    {
        return GlauxDigest.configDigest(updateNonce, op, index, subject, newSalt);
    }

    function pqCertDigest(bytes32 oldPqRoot, bytes32 newPqRoot) external view returns (bytes32) {
        return GlauxDigest.pqCertDigest(oldPqRoot, newPqRoot);
    }

    function migraDigest(bytes32 pqRoot, address module, bytes32 moduleCodeHash, bytes32 initPolicyHash)
        external
        view
        returns (bytes32)
    {
        return GlauxDigest.migraDigest(pqRoot, module, moduleCodeHash, initPolicyHash);
    }

    function pqSpendDigest(bytes32 pqRoot, uint64 nonce, uint40 validUntil, bytes32 callsHash)
        external
        view
        returns (bytes32)
    {
        return GlauxDigest.pqSpendDigest(pqRoot, nonce, validUntil, callsHash);
    }

    function pqModuleDigest(
        bytes32 pqRoot,
        uint32 moduleEpoch,
        address module,
        bytes32 moduleCodeHash,
        bytes32 initPolicyHash
    ) external view returns (bytes32) {
        return GlauxDigest.pqModuleDigest(pqRoot, moduleEpoch, module, moduleCodeHash, initPolicyHash);
    }

    function domainSeparator() external view returns (bytes32) {
        return GlauxDigest.domainSeparator();
    }

    function eip712TypedDigest(bytes32 structHash) external view returns (bytes32) {
        return GlauxDigest.eip712TypedDigest(structHash);
    }

    function nonceOf(uint256 st) external pure returns (uint256) {
        return GlauxState.nonceOf(st);
    }

    function updateNonceOf(uint256 st) external pure returns (uint256) {
        return GlauxState.updateNonceOf(st);
    }

    function bumpNonce(uint256 st) external pure returns (uint256) {
        return GlauxState.bumpNonce(st);
    }

    function bumpUpdateNonce(uint256 st) external pure returns (uint256) {
        return GlauxState.bumpUpdateNonce(st);
    }

    function bumpEpoch(uint32 e) external pure returns (uint32) {
        return GlauxState.bumpEpoch(e);
    }

    function requireAnchored(uint256 st) external pure {
        GlauxState.requireAnchored(st);
    }

    function requireClear(uint256 st, uint256 mask) external pure {
        GlauxState.requireClear(st, mask);
    }

    function loadState() external view returns (uint256) {
        return GlauxState.loadState();
    }

    function storeState(uint256 st) external {
        GlauxState.storeState(st);
    }

    function loadPqRoot() external view returns (bytes32) {
        return GlauxState.loadPqRoot();
    }

    function storePqRoot(bytes32 r) external {
        GlauxState.storePqRoot(r);
    }

    function packModule(address module, uint32 moduleEpoch) external pure returns (uint256) {
        return GlauxState.packModule(module, moduleEpoch);
    }

    function unpackModule(uint256 word) external pure returns (address module, uint32 moduleEpoch) {
        return GlauxState.unpackModule(word);
    }

    function emitExecuted(bytes32 digest) external {
        emit Executed(digest);
    }

    function emitKeyChanged(uint16 updateNonce, uint8 op, uint8 index, bytes32 subject, bytes32 newSalt) external {
        emit KeyChanged(updateNonce, op, index, subject, newSalt);
    }

    function emitPqChanged(uint32 pqEpoch, bytes32[4] calldata keyIds) external {
        emit PqChanged(pqEpoch, keyIds);
    }

    function emitMigrated(address module, bytes32 moduleCodeHash, bytes32 initPolicyHash) external {
        emit Migrated(module, moduleCodeHash, initPolicyHash);
    }

    function emitModuleChanged(uint32 moduleEpoch, address module, bytes32 moduleCodeHash, bytes32 initPolicyHash)
        external
    {
        emit ModuleChanged(moduleEpoch, module, moduleCodeHash, initPolicyHash);
    }

    function emitConfigured(
        uint8 n,
        bytes32[4] calldata slotHashes,
        uint32 pqEpoch,
        bytes32[4] calldata keyIds,
        bytes32 salt
    ) external {
        emit Configured(n, slotHashes, pqEpoch, keyIds, salt);
    }
}
