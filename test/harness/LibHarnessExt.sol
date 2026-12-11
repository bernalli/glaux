// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import "./ILibHarness.sol";
import "./ILibHarnessExt.sol";
import {PqOpeningOut} from "./ILibHarnessPq.sol";
import "./HarnessTags.sol";
import {BadEncoding} from "../../src/lib/GlauxConstants.sol";
import {GlauxCodec} from "../../src/lib/GlauxCodec.sol";
import {GlauxDigest} from "../../src/lib/GlauxDigest.sol";

/// @notice Adapts birth, reserve and proof grammar to observable test outputs.
contract LibHarnessExt is ILibHarnessExt {
    fallback(bytes calldata) external returns (bytes memory) {
        uint256 limit = msg.data.length;
        bytes4 tag = bytes4(GlauxCodec.u32(0, limit));
        bool parameterized =
            tag == HTAG_PQ_PROOF || tag == HTAG_PQ_PROOFS || tag == HTAG_BIRTH_CURVE_PROOFS || tag == HTAG_CERTIFICATE;
        if (!parameterized && tag != HTAG_RESERVE_TAIL && tag != HTAG_BIRTH_SEGMENT && tag != HTAG_ENTRY_PREFIX) {
            revert UnknownTag();
        }
        uint256 off = GlauxCodec.u32(4, limit);
        uint8 parameter;
        uint256 base = parameterized ? 9 : 8;
        if (parameterized) parameter = GlauxCodec.u8(8, limit);
        uint256 p = GlauxCodec.checkedEnd(base, off, limit);
        if (tag == HTAG_PQ_PROOF) {
            if (parameter > 3) revert BadEncoding();
            return abi.encode(_pqSigOut(GlauxCodec.pqProof(p, limit, parameter), base, limit));
        }
        if (tag == HTAG_PQ_PROOFS) {
            GlauxCodec.PqProofs memory list = GlauxCodec.pqProofList(p, limit, parameter);
            return abi.encode(PqProofsOut(_pqProofsOut(list, base, limit), list.end - base));
        }
        if (tag == HTAG_BIRTH_CURVE_PROOFS) {
            GlauxCodec.BirthCurveProofs memory list = GlauxCodec.birthCurveProofs(p, limit, parameter);
            return abi.encode(BirthCurveProofsOut(_curveProofsOut(list, base, limit), list.end - base));
        }
        if (tag == HTAG_RESERVE_TAIL) {
            GlauxCodec.ReserveTail memory t = GlauxCodec.reserveTail(p, limit);
            ReserveTailOut memory o;
            o.oldOpening = _pqOpeningOut(t.head.oldOpening, base);
            o.newKeyIds = t.head.newKeyIds;
            o.mask = t.mask;
            o.proofs = _pqProofsOut(t.proofs, base, limit);
            o.end = t.end - base;
            return abi.encode(o);
        }
        if (tag == HTAG_BIRTH_SEGMENT) {
            return abi.encode(_birthOut(GlauxCodec.birthSegment(p, limit), base, limit));
        }
        if (tag == HTAG_ENTRY_PREFIX) {
            GlauxCodec.EntryPrefix memory e = GlauxCodec.entryPrefix(p, limit);
            EntryPrefixOut memory o;
            o.c = e.c;
            o.birthLen = e.birthLen;
            o.hasBirth = e.hasBirth;
            if (e.hasBirth) o.birth = _birthOut(e.birth, base, e.accountDataOffset);
            o.accountDataOffset = e.accountDataOffset - base;
            return abi.encode(o);
        }
        if (parameter > 1) revert BadEncoding();
        return abi.encode(_certificateOut(GlauxCodec.certificate(p, limit, parameter == 1), base, limit));
    }

    function reserveMask(bytes32[4] calldata oldKeyIds, bytes32[4] calldata newKeyIds) external pure returns (uint8) {
        return GlauxCodec.reserveMask(oldKeyIds, newKeyIds);
    }

    function newKeyMask(bytes32[4] calldata oldKeyIds, bytes32[4] calldata newKeyIds) external pure returns (uint8) {
        return GlauxCodec.newKeyMask(oldKeyIds, newKeyIds);
    }

    function nonzeroMask(bytes32[4] calldata keyIds) external pure returns (uint8) {
        return GlauxCodec.nonzeroMask(keyIds);
    }

    function sameKey(bytes calldata a, bytes calldata b) external pure returns (bool same, bool sameHash) {
        uint256 pa;
        uint256 pb;
        assembly ("memory-safe") {
            pa := a.offset
            pb := b.offset
        }
        GlauxCodec.Key memory ka = GlauxCodec.curveKey(pa, pa + a.length);
        GlauxCodec.Key memory kb = GlauxCodec.curveKey(pb, pb + b.length);
        same = GlauxCodec.sameKey(ka, kb, msg.data.length);
        sameHash = ka.hash == kb.hash;
    }

    function splitEmbeddedUserOpSig(bytes calldata sig)
        external
        pure
        returns (SigBodyOut memory body, uint256 prefixLength, uint256 suffixLength)
    {
        uint256 base;
        assembly ("memory-safe") {
            base := sig.offset
        }
        uint256 limit = GlauxCodec.checkedEnd(base, sig.length, msg.data.length);
        GlauxCodec.UserOpSigPrefix memory prefix = GlauxCodec.userOpSigPrefix(base, limit);
        body = _bodyOut(prefix, base, limit);
        prefixLength = prefix.end - base;
        suffixLength = limit - prefix.end;
    }

    function parseEmbeddedUserOpSig(bytes calldata sig)
        external
        pure
        returns (SigBodyOut memory body, bool hasBirth, BirthSegmentOut memory birth)
    {
        uint256 base;
        assembly ("memory-safe") {
            base := sig.offset
        }
        uint256 limit = GlauxCodec.checkedEnd(base, sig.length, msg.data.length);
        GlauxCodec.UserOpSigPrefix memory prefix = GlauxCodec.userOpSigPrefix(base, limit);
        GlauxCodec.BirthSegment memory segment;
        (hasBirth, segment) = GlauxCodec.userOpSigSuffix(prefix.end, limit);
        body = _bodyOut(prefix, base, limit);
        if (hasBirth) birth = _birthOut(segment, base, limit);
    }

    function birthDigest(bytes32 c, uint8 index, bytes32 subject) external view returns (bytes32) {
        return GlauxDigest.birthDigest(c, index, subject);
    }

    function wrap(bytes32 structHash) external view returns (bytes32) {
        return GlauxDigest.wrap(structHash);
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

    function _pqProofsOut(GlauxCodec.PqProofs memory list, uint256 base, uint256 limit)
        private
        pure
        returns (PqSigOut[] memory out)
    {
        out = new PqSigOut[](list.items.length);
        for (uint256 i; i < list.items.length; ++i) {
            out[i] = _pqSigOut(list.items[i], base, limit);
        }
    }

    function _pqOpeningOut(GlauxCodec.PqOpening memory o, uint256 base) private pure returns (PqOpeningOut memory) {
        return PqOpeningOut(o.pqEpoch, o.keyIds, o.pqRoot, o.end - base);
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

    function _curveProofsOut(GlauxCodec.BirthCurveProofs memory list, uint256 base, uint256 limit)
        private
        pure
        returns (BirthCurveProofOut[] memory out)
    {
        out = new BirthCurveProofOut[](list.items.length);
        for (uint256 i; i < list.items.length; ++i) {
            GlauxCodec.BirthCurveProof memory p = list.items[i];
            out[i].kind = p.key.kind;
            out[i].key = GlauxCodec.bytesAt(p.key.data, limit);
            out[i].slotHash = p.key.hash;
            out[i].sig = _sigOut(p.sig, base, limit);
            out[i].end = p.end - base;
        }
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

    function _birthOut(GlauxCodec.BirthSegment memory b, uint256 base, uint256 limit)
        private
        pure
        returns (BirthSegmentOut memory o)
    {
        o.opening = _hashOpeningOut(b.opening, base);
        o.curveProofs = _curveProofsOut(b.curveProofs, base, limit);
        o.pqMask = b.pqMask;
        o.pqProofs = _pqProofsOut(b.pqProofs, base, limit);
        o.initialModule = b.policy.module;
        o.initialModuleCodeHash = b.policy.codeHash;
        o.initPolicyHash = b.policy.initPolicyHash;
        o.end = b.end - base;
    }

    function _certificateOut(GlauxCodec.Certificate memory c, uint256 base, uint256 limit)
        private
        pure
        returns (CertificateOut memory o)
    {
        o.modePq = c.modePq;
        if (c.modePq) o.pqOpening = _pqOpeningOut(c.pqOpening, base);
        else o.hashOpening = _hashOpeningOut(c.hashOpening, base);
        o.newKeyIds = c.newKeyIds;
        o.pair.a = _pqSigOut(c.pair.a, base, limit);
        o.pair.b = _pqSigOut(c.pair.b, base, limit);
        o.pair.end = c.pair.end - base;
        o.newMask = c.newMask;
        o.proofs = _pqProofsOut(c.proofs, base, limit);
        o.end = c.end - base;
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

    function _bodyOut(GlauxCodec.UserOpSigPrefix memory s, uint256 base, uint256 limit)
        private
        pure
        returns (SigBodyOut memory o)
    {
        o.validUntil = s.validUntil;
        o.opening = _openingOut(s.opening, base, limit);
        o.sig0 = _sigOut(s.sig0, base, limit);
        o.sig1 = _sigOut(s.sig1, base, limit);
    }
}
