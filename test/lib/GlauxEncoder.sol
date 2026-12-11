// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ILibHarnessPure} from "../harness/ILibHarnessPure.sol";

import {Test} from "forge-std/Test.sol";
import {Expect} from "./Expect.sol";
import {ILibHarness, CurveOpeningOut, CurveSigOut, CallOut, HashOpeningOut, PqSigOut} from "../harness/ILibHarness.sol";
import {PqOpeningOut} from "../harness/ILibHarnessPq.sol";
import {ILibHarnessExt, BirthCurveProofOut, BirthSegmentOut} from "../harness/ILibHarnessExt.sol";

// Encoders of the compact calldata elements and operations, written from the specification only (big-endian
// integers, no ABI padding), a reference implementation of the commitment and digest formulas, and a
// deterministic generator. Nothing here reads the libraries under test.

/// @dev A CurveOpening as the client builds it. `slotHashes[j]` is used for the opaque positions j not in {i0, i1}.
struct EOpening {
    uint8 n;
    uint8 i0;
    uint8 i1;
    uint8 kind0;
    bytes key0;
    uint8 kind1;
    bytes key1;
    bytes32[4] slotHashes;
    bytes32 x;
}

/// @dev A CurveSig. `authenticatorData` and `fields` are used for kind 2 only.
struct ESig {
    uint8 kind;
    bytes authenticatorData;
    bytes fields;
    bytes32 r;
    bytes32 s;
}

struct ECall {
    address to;
    uint256 value;
    uint32 minCallGas;
    bytes data;
}

/// @dev An UpdateBlock. The tail is `newKind || newKey || newSig` for op 1-2, nothing for op 3, and for op 4
/// `PqOpeningOld (oldPq) || newKeyIds || ReserveProofs (reserveProofs)` (proof layout: one PqSig per
/// position of reserveMask(oldPq.keyIds, newKeyIds), increasing, no count).
struct EUpdate {
    EOpening opening;
    ESig sig0;
    ESig sig1;
    uint8 op;
    uint8 index;
    bytes32 pqRoot;
    bytes32 oldSalt;
    bytes32 newSalt;
    uint8 newKind;
    bytes newKey;
    ESig newSig;
    bytes32[4] newKeyIds;
    EPqOpening oldPq;
    EPqSig[] reserveProofs;
    // Op 5 (SET_MODULE) tail: `module(20) || moduleCodeHash(32) || initPolicyHash(32)` = 84 B. Zero for every other op.
    address module;
    bytes32 moduleCodeHash;
    bytes32 initPolicyHash;
}

struct EHashOpening {
    uint8 n;
    bytes32[4] slotHashes;
    uint32 pqEpoch;
    bytes32[4] keyIds;
    bytes32 salt;
}

struct EPqSig {
    uint8 index;
    bytes32 pk;
    bytes sig;
}

/// @dev A PqOpening: `pqEpoch(4) || keyId x 4`, 132 B.
struct EPqOpening {
    uint32 pqEpoch;
    bytes32[4] keyIds;
}

/// @dev One certificate of SEL_PQ_CERT or of the SEL_MIGRA prefix. `opening` is already encoded: a HashOpening or a
/// PqOpening, depending on the operation and the mode.
struct ECert {
    bytes opening;
    bytes32[4] newKeyIds;
    EPqSig a;
    EPqSig b;
    EPqSig[] proofs; // NewKeyProofs (proof layout): one PqSig per bit of newKeyMask, increasing
}

/// @dev One element of BirthCurveProofs: `kind(1) || key || CurveSig(kind)`.
struct EBirthCurveProof {
    uint8 kind;
    bytes key;
    ESig sig;
}

/// @dev A BirthSegment: `HashOpening || BirthCurveProofs(n) || BirthPqProofs` (proof layout for the
/// last part: one PqSig per non-zero keyId of the opening, increasing, no count).
struct EBirth {
    EHashOpening opening;
    EBirthCurveProof[] curve;
    EPqSig[] pq;
}

/// @dev Deterministic pseudo-random sequence: each draw is the keccak of the previous state.
struct Rng {
    bytes32 s;
}

library GlauxEncoder {
    // Compact selectors: bytes4(keccak256(<string of spec 5.6>)).
    bytes4 internal constant SPEND = bytes4(keccak256("glaux.spend"));
    bytes4 internal constant UPDATE_SPEND = bytes4(keccak256("glaux.updateAndSpend"));
    bytes4 internal constant CONFIG = bytes4(keccak256("glaux.config"));
    bytes4 internal constant PQ_CERT = bytes4(keccak256("glaux.pqCert"));
    bytes4 internal constant MIGRA = bytes4(keccak256("glaux.migra"));
    bytes4 internal constant PQ_SPEND = bytes4(keccak256("glaux.pqSpend"));
    bytes4 internal constant PQ_MODULE = bytes4(keccak256("glaux.pqSetModule"));
    bytes4 internal constant PUBLISH = bytes4(keccak256("glaux.publishConfig"));
    bytes4 internal constant INIT = bytes4(keccak256("glaux.initialize"));
    bytes4 internal constant EXEC4337 = bytes4(keccak256("glaux.execute4337WithCallGas"));

    uint8 internal constant REPLACE = 1;
    uint8 internal constant ADD = 2;
    uint8 internal constant REMOVE = 3;
    uint8 internal constant INIT_RESERVE = 4;
    uint8 internal constant SET_MODULE = 5;

    uint256 internal constant SLH_SIG_BYTES = 7856;

    function keyLen(uint8 kind) internal pure returns (uint256) {
        return kind <= 2 ? 64 : 20;
    }

    function validUntil(uint40 v) internal pure returns (bytes memory) {
        return abi.encodePacked(v);
    }

    function hdrByte(uint8 n, uint8 i0, uint8 i1) internal pure returns (bytes1) {
        return bytes1(i0 | (i1 << 2) | (n == 4 ? 0x10 : 0));
    }

    /// @dev The stream of a CurveOpening after its hdr byte, laid out by `e.n`, `e.i0`, `e.i1`.
    function openingTail(EOpening memory e) internal pure returns (bytes memory out) {
        for (uint256 j = 0; j < e.n; j++) {
            if (j == e.i0) {
                out = abi.encodePacked(out, e.kind0, e.key0);
            } else if (j == e.i1) {
                out = abi.encodePacked(out, e.kind1, e.key1);
            } else {
                out = abi.encodePacked(out, e.slotHashes[j]);
            }
        }
        out = abi.encodePacked(out, e.x);
    }

    function opening(EOpening memory e) internal pure returns (bytes memory) {
        return abi.encodePacked(hdrByte(e.n, e.i0, e.i1), openingTail(e));
    }

    /// @dev Same layout as `opening`, with an arbitrary hdr byte (single-field mutations of hdr).
    function openingWithHdr(bytes1 hdr, EOpening memory e) internal pure returns (bytes memory) {
        return abi.encodePacked(hdr, openingTail(e));
    }

    function curveSig(ESig memory s) internal pure returns (bytes memory) {
        if (s.kind == 2) {
            return abi.encodePacked(
                uint8(s.authenticatorData.length), s.authenticatorData, uint16(s.fields.length), s.fields, s.r, s.s
            );
        }
        return abi.encodePacked(s.r, s.s);
    }

    /// @dev Canonical value encoding: minimal big-endian bytes, empty for 0.
    function valueBytes(uint256 v) internal pure returns (bytes memory b) {
        uint256 len;
        for (uint256 t = v; t != 0; t >>= 8) {
            len++;
        }
        b = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            b[len - 1 - i] = bytes1(uint8(v >> (8 * i)));
        }
    }

    function callBytes(ECall memory c) internal pure returns (bytes memory) {
        bytes memory v = valueBytes(c.value);
        return abi.encodePacked(c.to, uint8(v.length), v, c.minCallGas, uint24(c.data.length), c.data);
    }

    function calls(ECall[] memory cs) internal pure returns (bytes memory out) {
        out = abi.encodePacked(uint8(cs.length));
        for (uint256 i = 0; i < cs.length; i++) {
            out = abi.encodePacked(out, callBytes(cs[i]));
        }
    }

    function updateHead(EUpdate memory u) internal pure returns (bytes memory) {
        return abi.encodePacked(
            opening(u.opening), curveSig(u.sig0), curveSig(u.sig1), u.op, u.index, u.pqRoot, u.oldSalt, u.newSalt
        );
    }

    function updateTail(EUpdate memory u) internal pure returns (bytes memory) {
        if (u.op == REPLACE || u.op == ADD) {
            return abi.encodePacked(u.newKind, u.newKey, curveSig(u.newSig));
        }
        if (u.op == INIT_RESERVE) {
            return reserveTail(u.oldPq, u.newKeyIds, u.reserveProofs);
        }
        if (u.op == SET_MODULE) {
            return abi.encodePacked(u.module, u.moduleCodeHash, u.initPolicyHash);
        }
        return "";
    }

    /// @dev The INIT_RESERVE tail of the previous grammar (newKeyIds only), which is no longer a valid tail.
    function updateBlockOldTail(EUpdate memory u) internal pure returns (bytes memory) {
        return abi.encodePacked(updateHead(u), keyIdsBytes(u.newKeyIds));
    }

    function keyIdsBytes(bytes32[4] memory k) internal pure returns (bytes memory) {
        return abi.encodePacked(k[0], k[1], k[2], k[3]);
    }

    /// @dev `PqOpeningOld(132) || newKeyIds(128) || ReserveProofs`.
    function reserveTail(EPqOpening memory v, bytes32[4] memory w, EPqSig[] memory proofs)
        internal
        pure
        returns (bytes memory)
    {
        bytes[] memory parts = new bytes[](3);
        parts[0] = pqOpening(v);
        parts[1] = keyIdsBytes(w);
        parts[2] = pqProofList(proofs);
        return concatAll(parts);
    }

    /// @dev The head of the reserve tail: `PqOpeningOld(132) || newKeyIds(128)` = 260 B.
    function reserveHead(EPqOpening memory v, bytes32[4] memory w) internal pure returns (bytes memory) {
        return abi.encodePacked(pqOpening(v), keyIdsBytes(w));
    }

    /// @dev A proof list in the proof layout: the PqSigs concatenated, no count field.
    function pqProofList(EPqSig[] memory ps) internal pure returns (bytes memory) {
        bytes[] memory parts = new bytes[](ps.length);
        for (uint256 i = 0; i < ps.length; i++) {
            parts[i] = pqSig(ps[i]);
        }
        return concatAll(parts);
    }

    function birthCurveProof(EBirthCurveProof memory p) internal pure returns (bytes memory) {
        return abi.encodePacked(p.kind, p.key, curveSig(p.sig));
    }

    function birthCurveProofs(EBirthCurveProof[] memory ps) internal pure returns (bytes memory) {
        bytes[] memory parts = new bytes[](ps.length);
        for (uint256 i = 0; i < ps.length; i++) {
            parts[i] = birthCurveProof(ps[i]);
        }
        return concatAll(parts);
    }

    function birthSegment(EBirth memory b) internal pure returns (bytes memory) {
        bytes[] memory parts = new bytes[](3);
        parts[0] = hashOpening(b.opening);
        parts[1] = birthCurveProofs(b.curve);
        parts[2] = pqProofList(b.pq);
        return concatAll(parts);
    }

    /// @dev The Entry prefix `c(32) || birthLen(2) || segment` followed by the account call data.
    function entryPrefix(bytes32 c, uint16 birthLen, bytes memory segment, bytes memory accountData)
        internal
        pure
        returns (bytes memory)
    {
        bytes[] memory parts = new bytes[](3);
        parts[0] = abi.encodePacked(c, birthLen);
        parts[1] = segment;
        parts[2] = accountData;
        return concatAll(parts);
    }

    /// @dev The ERC-4337 signature: the ordinary prefix followed by an optional suffix (a BirthSegment, or test bytes).
    function userOpSig(uint40 vu, EOpening memory o, ESig memory s0, ESig memory s1, bytes memory suffix)
        internal
        pure
        returns (bytes memory)
    {
        return bytes.concat(sigBody(vu, o, s0, s1), suffix);
    }

    function updateBlock(EUpdate memory u) internal pure returns (bytes memory) {
        return abi.encodePacked(updateHead(u), updateTail(u));
    }

    function hashOpening(EHashOpening memory e) internal pure returns (bytes memory out) {
        out = abi.encodePacked(e.n);
        for (uint256 j = 0; j < e.n; j++) {
            out = abi.encodePacked(out, e.slotHashes[j]);
        }
        out = abi.encodePacked(out, e.pqEpoch, e.keyIds[0], e.keyIds[1], e.keyIds[2], e.keyIds[3], e.salt);
    }

    function pqSig(EPqSig memory p) internal pure returns (bytes memory) {
        return abi.encodePacked(p.index, p.pk, p.sig);
    }

    function pqPair(EPqSig memory a, EPqSig memory b) internal pure returns (bytes memory) {
        return abi.encodePacked(pqSig(a), pqSig(b));
    }

    function spendBody(uint40 vu, EOpening memory o, ESig memory s0, ESig memory s1, ECall[] memory cs)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(validUntil(vu), opening(o), curveSig(s0), curveSig(s1), calls(cs));
    }

    function sigBody(uint40 vu, EOpening memory o, ESig memory s0, ESig memory s1)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(validUntil(vu), opening(o), curveSig(s0), curveSig(s1));
    }

    function opSpend(uint40 vu, EOpening memory o, ESig memory s0, ESig memory s1, ECall[] memory cs)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(SPEND, spendBody(vu, o, s0, s1, cs));
    }

    /// @dev Built in linear memory: every block is encoded once, the total length is computed, and the result is
    /// allocated and filled once. Re-concatenating per block grows memory quadratically and runs out of gas at k = 255.
    function opUpdateSpend(EUpdate[] memory blocks, bytes memory body) internal pure returns (bytes memory out) {
        bytes[] memory enc = new bytes[](blocks.length);
        uint256 total = 5 + body.length;
        for (uint256 i = 0; i < blocks.length; i++) {
            enc[i] = updateBlock(blocks[i]);
            total += enc[i].length;
        }
        out = new bytes(total);
        bytes4 sel = UPDATE_SPEND;
        for (uint256 i = 0; i < 4; i++) {
            out[i] = sel[i];
        }
        out[4] = bytes1(uint8(blocks.length));
        uint256 p = 5;
        for (uint256 i = 0; i < blocks.length; i++) {
            p = copyInto(out, p, enc[i]);
        }
        copyInto(out, p, body);
    }

    /// @dev Copies `src` into `dst` at offset `at` (the caller sized `dst`); returns the offset after the copy.
    function copyInto(bytes memory dst, uint256 at, bytes memory src) internal pure returns (uint256) {
        require(at + src.length <= dst.length, "copyInto: out of bounds");
        assembly ("memory-safe") {
            mcopy(add(add(dst, 32), at), add(src, 32), mload(src))
        }
        return at + src.length;
    }

    function opConfig(EUpdate memory u) internal pure returns (bytes memory) {
        return abi.encodePacked(CONFIG, updateBlock(u));
    }

    /// @dev SEL_INIT carries a complete BirthSegment.
    function opInit(EBirth memory b) internal pure returns (bytes memory) {
        return bytes.concat(INIT, birthSegment(b));
    }

    function opPublish(EHashOpening memory e) internal pure returns (bytes memory) {
        return abi.encodePacked(PUBLISH, hashOpening(e));
    }

    function exec4337Body(bytes32 expectedConfig, uint16 expectedUpdateNonce, ECall[] memory cs)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(expectedConfig, expectedUpdateNonce, calls(cs));
    }

    function opExec4337(bytes32 expectedConfig, uint16 expectedUpdateNonce, ECall[] memory cs)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(EXEC4337, exec4337Body(expectedConfig, expectedUpdateNonce, cs));
    }

    function pqOpening(EPqOpening memory e) internal pure returns (bytes memory) {
        return abi.encodePacked(e.pqEpoch, e.keyIds[0], e.keyIds[1], e.keyIds[2], e.keyIds[3]);
    }

    /// @dev Concatenates `parts` in linear memory (one allocation, one copy per part).
    function concatAll(bytes[] memory parts) internal pure returns (bytes memory out) {
        uint256 total;
        for (uint256 i = 0; i < parts.length; i++) {
            total += parts[i].length;
        }
        out = new bytes(total);
        uint256 p;
        for (uint256 i = 0; i < parts.length; i++) {
            p = copyInto(out, p, parts[i]);
        }
    }

    /// @dev `CertOpening || newKeyId x 4 || PqPair || NewKeyProofs`.
    function cert(ECert memory c) internal pure returns (bytes memory) {
        bytes[] memory parts = new bytes[](4);
        parts[0] = c.opening;
        parts[1] = keyIdsBytes(c.newKeyIds);
        parts[2] = pqPair(c.a, c.b);
        parts[3] = pqProofList(c.proofs);
        return concatAll(parts);
    }

    function opPqSpend(uint40 vu, EPqOpening memory o, EPqSig memory a, EPqSig memory b, ECall[] memory cs)
        internal
        pure
        returns (bytes memory)
    {
        bytes[] memory parts = new bytes[](5);
        parts[0] = abi.encodePacked(PQ_SPEND, validUntil(vu));
        parts[1] = pqOpening(o);
        parts[2] = pqSig(a);
        parts[3] = pqSig(b);
        parts[4] = calls(cs);
        return concatAll(parts);
    }

    /// @dev v0.6.0: `PqOpening || module || moduleCodeHash || initPolicyHash (84 B) || PqPair`, initPolicyHash = 0.
    function opPqModule(EPqOpening memory o, address module, bytes32 moduleCodeHash, EPqSig memory a, EPqSig memory b)
        internal
        pure
        returns (bytes memory)
    {
        return opPqModule(o, module, moduleCodeHash, bytes32(0), a, b);
    }

    /// @dev v0.6.0: `PqOpening || module(20) || moduleCodeHash(32) || initPolicyHash(32) || PqPair`.
    function opPqModule(
        EPqOpening memory o,
        address module,
        bytes32 moduleCodeHash,
        bytes32 initPolicyHash,
        EPqSig memory a,
        EPqSig memory b
    ) internal pure returns (bytes memory) {
        bytes[] memory parts = new bytes[](4);
        parts[0] = abi.encodePacked(PQ_MODULE);
        parts[1] = pqOpening(o);
        parts[2] = abi.encodePacked(module, moduleCodeHash, initPolicyHash);
        parts[3] = pqPair(a, b);
        return concatAll(parts);
    }

    /// @dev The pre-v0.6.0 52-byte layout `PqOpening || module(20) || moduleCodeHash(32) || PqPair`. Only for the
    /// legacy `UpgradedMigraReferenceModule` signatures; the v0.6.0 account rejects it.
    function opPqModuleLegacy52(
        EPqOpening memory o,
        address module,
        bytes32 moduleCodeHash,
        EPqSig memory a,
        EPqSig memory b
    ) internal pure returns (bytes memory) {
        bytes[] memory parts = new bytes[](4);
        parts[0] = abi.encodePacked(PQ_MODULE);
        parts[1] = pqOpening(o);
        parts[2] = abi.encodePacked(module, moduleCodeHash);
        parts[3] = pqPair(a, b);
        return concatAll(parts);
    }

    /// @dev v0.6.0, initPolicyHash = 0: `k || certs || PqOpening || module || moduleCodeHash || initPolicyHash || PqPair`.
    function opMigra(
        ECert[] memory certs,
        EPqOpening memory o,
        address module,
        bytes32 moduleCodeHash,
        EPqSig memory a,
        EPqSig memory b
    ) internal pure returns (bytes memory) {
        return opMigra(certs, o, module, moduleCodeHash, bytes32(0), a, b);
    }

    /// @dev `k = certs.length || certs || PqOpening || module(20) || moduleCodeHash(32) || initPolicyHash(32) || PqPair`.
    function opMigra(
        ECert[] memory certs,
        EPqOpening memory o,
        address module,
        bytes32 moduleCodeHash,
        bytes32 initPolicyHash,
        EPqSig memory a,
        EPqSig memory b
    ) internal pure returns (bytes memory) {
        bytes[] memory parts = new bytes[](certs.length + 4);
        parts[0] = abi.encodePacked(MIGRA, uint8(certs.length));
        for (uint256 i = 0; i < certs.length; i++) {
            parts[1 + i] = cert(certs[i]);
        }
        parts[certs.length + 1] = pqOpening(o);
        parts[certs.length + 2] = abi.encodePacked(module, moduleCodeHash, initPolicyHash);
        parts[certs.length + 3] = pqPair(a, b);
        return concatAll(parts);
    }

    /// @dev The pre-v0.6.0 52-byte layout `k || certs || PqOpening || module(20) || moduleCodeHash(32) || PqPair`.
    function opMigraLegacy52(
        ECert[] memory certs,
        EPqOpening memory o,
        address module,
        bytes32 moduleCodeHash,
        EPqSig memory a,
        EPqSig memory b
    ) internal pure returns (bytes memory) {
        bytes[] memory parts = new bytes[](certs.length + 4);
        parts[0] = abi.encodePacked(MIGRA, uint8(certs.length));
        for (uint256 i = 0; i < certs.length; i++) {
            parts[1 + i] = cert(certs[i]);
        }
        parts[certs.length + 1] = pqOpening(o);
        parts[certs.length + 2] = abi.encodePacked(module, moduleCodeHash);
        parts[certs.length + 3] = pqPair(a, b);
        return concatAll(parts);
    }

    /// @dev `k = certs.length || certs`.
    function opPqCert(ECert[] memory certs) internal pure returns (bytes memory) {
        bytes[] memory parts = new bytes[](certs.length + 1);
        parts[0] = abi.encodePacked(PQ_CERT, uint8(certs.length));
        for (uint256 i = 0; i < certs.length; i++) {
            parts[1 + i] = cert(certs[i]);
        }
        return concatAll(parts);
    }

    /// @dev Returns a copy of `b` with byte `i` replaced by `v`.
    function withByte(bytes memory b, uint256 i, uint8 v) internal pure returns (bytes memory out) {
        out = bytes.concat(b);
        out[i] = bytes1(v);
    }

    /// @dev Returns the first `len` bytes of `b` as a new array.
    function prefix(bytes memory b, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = b[i];
        }
    }
}

/// @notice The formulas of spec 5.3, 5.7 and the WebAuthn message, written from the spec only.
library GlauxRef {
    function checkedCallHash(ILibHarnessPure harness, ECall memory c) internal pure returns (bytes32) {
        return harness.checkedCallHash(abi.encodePacked(uint8(1), GlauxEncoder.callBytes(c)), callHash(c));
    }

    bytes32 internal constant CALL_TYPEHASH =
        keccak256("GlauxCall(address to,uint256 value,uint32 minCallGas,bytes32 dataHash)");

    function slotHash(uint8 kind, bytes memory key) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(kind, key));
    }

    function pqRoot(uint32 epoch, bytes32[4] memory k) internal pure returns (bytes32) {
        if (k[0] == 0 && k[1] == 0 && k[2] == 0 && k[3] == 0) return 0;
        return keccak256(abi.encodePacked(uint8(0x12), epoch, k[0], k[1], k[2], k[3]));
    }

    function commitX(bytes32 root, bytes32 salt) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(uint8(0x11), root, salt));
    }

    function commitC(uint8 n, bytes32[4] memory sh, bytes32 x) internal pure returns (bytes32) {
        bytes memory p = abi.encodePacked(uint8(0x10), n);
        for (uint256 j = 0; j < n; j++) {
            p = abi.encodePacked(p, sh[j]);
        }
        return keccak256(abi.encodePacked(p, x));
    }

    /// @dev slotHashes of an opening: computed at i0/i1, given elsewhere, position 3 zero when n = 3.
    function openingSlotHashes(EOpening memory e) internal pure returns (bytes32[4] memory sh) {
        for (uint256 j = 0; j < e.n; j++) {
            if (j == e.i0) sh[j] = slotHash(e.kind0, e.key0);
            else if (j == e.i1) sh[j] = slotHash(e.kind1, e.key1);
            else sh[j] = e.slotHashes[j];
        }
    }

    function openingC(EOpening memory e) internal pure returns (bytes32) {
        return commitC(e.n, openingSlotHashes(e), e.x);
    }

    function hashOpeningSlotHashes(EHashOpening memory e) internal pure returns (bytes32[4] memory sh) {
        for (uint256 j = 0; j < e.n; j++) {
            sh[j] = e.slotHashes[j];
        }
    }

    function hashOpeningC(EHashOpening memory e) internal pure returns (bytes32) {
        return commitC(e.n, hashOpeningSlotHashes(e), commitX(pqRoot(e.pqEpoch, e.keyIds), e.salt));
    }

    function create2(address deployer, bytes32 salt, bytes32 initHash) internal pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), deployer, salt, initHash)))));
    }

    function callHash(ECall memory c) internal pure returns (bytes32) {
        return keccak256(abi.encode(CALL_TYPEHASH, c.to, c.value, c.minCallGas, keccak256(c.data)));
    }

    function callsHash(ECall[] memory cs) internal pure returns (bytes32) {
        bytes memory p;
        for (uint256 i = 0; i < cs.length; i++) {
            p = abi.encodePacked(p, callHash(cs[i]));
        }
        return keccak256(p);
    }

    function wrap(address account, bytes32 structHash) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x19), bytes1(0x00), account, structHash));
    }

    /// @dev RFC 4648 section 5 alphabet, no padding.
    function base64url(bytes memory data) internal pure returns (bytes memory out) {
        bytes memory table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        uint256 len = data.length;
        out = new bytes((len * 4 + 2) / 3);
        uint256 j;
        for (uint256 i = 0; i < len; i += 3) {
            uint256 b1 = i + 1 < len ? uint8(data[i + 1]) : 0;
            uint256 b2 = i + 2 < len ? uint8(data[i + 2]) : 0;
            uint256 t = (uint256(uint8(data[i])) << 16) | (b1 << 8) | b2;
            for (uint256 q = 0; q < 4 && j < out.length; q++) {
                out[j++] = table[(t >> (18 - 6 * q)) & 63];
            }
        }
    }

    function clientDataJSON(bytes32 d, bytes memory fields) internal pure returns (bytes memory) {
        return
            abi.encodePacked('{"type":"webauthn.get","challenge":"', base64url(abi.encodePacked(d)), '",', fields, "}");
    }

    function webauthnMessage(bytes32 d, bytes memory ad, bytes memory fields) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(ad, sha256(clientDataJSON(d, fields))));
    }

    // Masks of the proof lists (they count positions, never distinct values; bit i stands for position i).

    /// @dev Bit i set iff V[i] == 0 and W[i] != 0.
    function reserveMask(bytes32[4] memory v, bytes32[4] memory w) internal pure returns (uint8 m) {
        for (uint256 i = 0; i < 4; i++) {
            if (v[i] == 0 && w[i] != 0) m |= uint8(1 << i);
        }
    }

    /// @dev Bit j set iff W[j] != 0 and W[j] differs from each of V[0], V[1], V[2], V[3].
    function newKeyMask(bytes32[4] memory v, bytes32[4] memory w) internal pure returns (uint8 m) {
        for (uint256 j = 0; j < 4; j++) {
            if (w[j] != 0 && w[j] != v[0] && w[j] != v[1] && w[j] != v[2] && w[j] != v[3]) m |= uint8(1 << j);
        }
    }

    /// @dev Bit j set iff K[j] != 0.
    function nonzeroMask(bytes32[4] memory k) internal pure returns (uint8 m) {
        for (uint256 j = 0; j < 4; j++) {
            if (k[j] != 0) m |= uint8(1 << j);
        }
    }

    function popcount(uint256 m) internal pure returns (uint256 c) {
        for (; m != 0; m >>= 1) {
            c += m & 1;
        }
    }

    bytes32 internal constant BIRTH_TYPEHASH = keccak256("GlauxBirth(bytes32 config,uint8 index,bytes32 subject)");

    /// @dev Birth family: wrap(account, keccak256(abi.encode(BIRTH_TYPEHASH, c, uint8 index, subject))), no chainId.
    function birthDigest(address account, bytes32 c, uint8 index, bytes32 subject) internal pure returns (bytes32) {
        return wrap(account, keccak256(abi.encode(BIRTH_TYPEHASH, c, index, subject)));
    }
}

/// @notice Deterministic generator of valid elements. Every element it returns ends with zero bytes (the low bytes
/// of the last word), so a parser that read zero padding past its limit would accept a truncation.
library GlauxGen {
    function next(Rng memory r) internal pure returns (uint256) {
        r.s = keccak256(abi.encodePacked(r.s));
        return uint256(r.s);
    }

    function word(Rng memory r) internal pure returns (bytes32) {
        return bytes32(next(r));
    }

    /// @dev A word whose low 8 bytes are zero and whose high byte is not.
    function zeroTailWord(Rng memory r) internal pure returns (bytes32) {
        return bytes32((next(r) | (1 << 255)) & ~uint256(type(uint64).max));
    }

    function randBytes(Rng memory r, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i += 32) {
            bytes32 w = word(r);
            for (uint256 j = 0; j < 32 && i + j < len; j++) {
                out[i + j] = w[j];
            }
        }
    }

    function key(Rng memory r, uint8 kind) internal pure returns (bytes memory) {
        return randBytes(r, GlauxEncoder.keyLen(kind));
    }

    function makeOpening(Rng memory r, uint8 n, uint8 i0, uint8 i1, uint8 kind0, uint8 kind1)
        internal
        pure
        returns (EOpening memory e)
    {
        e.n = n;
        e.i0 = i0;
        e.i1 = i1;
        e.kind0 = kind0;
        e.key0 = key(r, kind0);
        e.kind1 = kind1;
        e.key1 = key(r, kind1);
        for (uint256 j = 0; j < n; j++) {
            if (j != i0 && j != i1) e.slotHashes[j] = word(r);
        }
        e.x = zeroTailWord(r);
    }

    function randomOpening(Rng memory r) internal pure returns (EOpening memory) {
        return randomOpeningN(r, next(r) % 2 == 0 ? 3 : 4);
    }

    /// @dev A random valid opening of size `n`: random pair i0 < i1 < n and random kinds.
    function randomOpeningN(Rng memory r, uint8 n) internal pure returns (EOpening memory) {
        uint8 i0 = uint8(next(r) % (n - 1));
        uint8 i1 = i0 + 1 + uint8(next(r) % (n - 1 - i0));
        return makeOpening(r, n, i0, i1, uint8(1 + next(r) % 4), uint8(1 + next(r) % 4));
    }

    function sig(Rng memory r, uint8 kind) internal pure returns (ESig memory s) {
        s.kind = kind;
        if (kind == 2) {
            s.authenticatorData = randBytes(r, 37 + next(r) % 40);
            s.fields = randBytes(r, next(r) % 70);
        }
        s.r = word(r);
        s.s = zeroTailWord(r);
    }

    function webauthnSig(Rng memory r, uint256 adLen, uint256 cfLen) internal pure returns (ESig memory s) {
        s.kind = 2;
        s.authenticatorData = randBytes(r, adLen);
        s.fields = randBytes(r, cfLen);
        s.r = word(r);
        s.s = zeroTailWord(r);
    }

    /// @dev `count` calls; values cover zero and every canonical length; the last data ends with zero bytes.
    function makeCalls(Rng memory r, uint256 count) internal pure returns (ECall[] memory cs) {
        cs = new ECall[](count);
        for (uint256 i = 0; i < count; i++) {
            cs[i].minCallGas = 1_000_000;
            cs[i].to = address(uint160(next(r)));
            uint256 vlen = next(r) % 33;
            cs[i].value = vlen == 0 ? 0 : (next(r) >> (256 - 8 * vlen)) | (1 << (8 * vlen - 1));
            cs[i].data = randBytes(r, next(r) % 48);
        }
        if (count > 0) {
            bytes memory d = cs[count - 1].data;
            if (d.length >= 2) {
                d[d.length - 1] = 0;
                d[d.length - 2] = 0;
            }
        }
    }

    /// @dev An UpdateBlock with a fresh opening of size `n` and the given op and index.
    function makeUpdate(Rng memory r, uint8 op, uint8 n, uint8 index, uint8 newKind)
        internal
        pure
        returns (EUpdate memory u)
    {
        u.opening = randomOpeningN(r, n);
        u.sig0 = sig(r, u.opening.kind0);
        u.sig1 = sig(r, u.opening.kind1);
        u.op = op;
        u.index = index;
        u.pqRoot = word(r);
        u.oldSalt = word(r);
        u.newSalt = zeroTailWord(r);
        if (op == GlauxEncoder.REPLACE || op == GlauxEncoder.ADD) {
            u.newKind = newKind;
            u.newKey = key(r, newKind);
            u.newSig = sig(r, newKind);
        } else if (op == GlauxEncoder.INIT_RESERVE) {
            // Preserved keys (W == V at every non-zero position): reserveMask is 0, the tail carries no proof.
            u.oldPq = makePqOpening(r, 0xb, 1);
            u.newKeyIds = copy4(u.oldPq.keyIds);
        } else if (op == GlauxEncoder.SET_MODULE) {
            // Op 5 tail: module(20) || moduleCodeHash(32) || initPolicyHash(32). Element grammar only: no validity rule.
            u.module = address(uint160(uint256(word(r))));
            u.moduleCodeHash = word(r);
            u.initPolicyHash = word(r);
        }
    }

    /// @dev `len` random bytes, one keccak per 32-byte word (cheap enough for the 7856-byte SLH signatures).
    function fastBytes(Rng memory r, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len + 32);
        bytes32 st = r.s;
        assembly ("memory-safe") {
            let p := add(out, 32)
            for { let i := 0 } lt(i, len) { i := add(i, 32) } {
                mstore(0, st)
                st := keccak256(0, 32)
                mstore(add(p, i), st)
            }
            mstore(out, len)
        }
        r.s = st;
    }

    /// @dev A proof (a PqSig) at `index`; the signature ends with 16 zero bytes.
    function pqProof(Rng memory r, uint8 index) internal pure returns (EPqSig memory p) {
        p.index = index;
        p.pk = word(r);
        p.sig = fastBytes(r, GlauxEncoder.SLH_SIG_BYTES);
        for (uint256 i = GlauxEncoder.SLH_SIG_BYTES - 16; i < GlauxEncoder.SLH_SIG_BYTES; i++) {
            p.sig[i] = 0;
        }
    }

    /// @dev One proof per set bit of `mask`, in increasing position order, each with index = its position.
    function proofsForMask(Rng memory r, uint256 mask) internal pure returns (EPqSig[] memory ps) {
        ps = new EPqSig[](GlauxRef.popcount(mask));
        uint256 k;
        for (uint8 i = 0; i < 4; i++) {
            if (mask & (1 << i) != 0) ps[k++] = pqProof(r, i);
        }
    }

    /// @dev Element-wise copy of a key vector (memory arrays are references).
    function copy4(bytes32[4] memory a) internal pure returns (bytes32[4] memory b) {
        for (uint256 i = 0; i < 4; i++) {
            b[i] = a[i];
        }
    }

    /// @dev A reserve tail case for the patterns (vMask, wMask): V[i] non-zero iff bit i of vMask, W[i] non-zero iff bit
    /// i of wMask; where both are non-zero, W[i] == V[i] iff bit i of `sameMask`, a fresh value otherwise. Epoch of V:
    /// 0 for the zero vector, `epoch` otherwise. The proofs follow reserveMask(V, W).
    function reserveCase(Rng memory r, uint256 vMask, uint256 wMask, uint256 sameMask, uint32 epoch)
        internal
        pure
        returns (EPqOpening memory v, bytes32[4] memory w, EPqSig[] memory proofs)
    {
        v.pqEpoch = vMask == 0 ? 0 : epoch;
        for (uint256 i = 0; i < 4; i++) {
            if (vMask & (1 << i) != 0) v.keyIds[i] = zeroTailWord(r);
            if (wMask & (1 << i) != 0) {
                w[i] = (vMask & (1 << i) != 0 && sameMask & (1 << i) != 0) ? v.keyIds[i] : zeroTailWord(r);
            }
        }
        proofs = proofsForMask(r, GlauxRef.reserveMask(v.keyIds, w));
    }

    /// @dev A birth segment: n posts of the given kinds (slotHash[j] = slotHash(kind, key), salt 0), PQ keyIds at the
    /// positions of `pqMask` (epoch 0 for the zero vector, 1 otherwise) and one PQ proof per non-zero keyId.
    function makeBirth(Rng memory r, uint8 n, uint8[4] memory kinds, uint256 pqMask)
        internal
        pure
        returns (EBirth memory b)
    {
        b.opening.n = n;
        b.curve = new EBirthCurveProof[](n);
        for (uint256 j = 0; j < n; j++) {
            b.curve[j].kind = kinds[j];
            b.curve[j].key = key(r, kinds[j]);
            b.curve[j].sig = sig(r, kinds[j]);
            b.opening.slotHashes[j] = GlauxRef.slotHash(kinds[j], b.curve[j].key);
        }
        for (uint256 j = 0; j < 4; j++) {
            if (pqMask & (1 << j) != 0) b.opening.keyIds[j] = zeroTailWord(r);
        }
        b.opening.pqEpoch = pqMask == 0 ? 0 : 1;
        b.pq = proofsForMask(r, pqMask);
    }

    /// @dev The minimum birth segment of the spec (516 B): n = 3, kinds 3/4, no PQ keyIds.
    function minBirth(Rng memory r) internal pure returns (EBirth memory) {
        return makeBirth(r, 3, [uint8(3), 4, 3, 0], 0);
    }

    function makeHashOpening(Rng memory r, uint8 n, bool reserve, uint32 epoch)
        internal
        pure
        returns (EHashOpening memory e)
    {
        e.n = n;
        for (uint256 j = 0; j < n; j++) {
            e.slotHashes[j] = word(r);
        }
        if (reserve) {
            e.pqEpoch = epoch;
            e.keyIds = [word(r), bytes32(0), word(r), word(r)];
        }
        e.salt = zeroTailWord(r);
    }

    /// @dev A PqOpening with a reserve at the positions set in `mask` (bit j = position j), epoch `epoch`.
    function makePqOpening(Rng memory r, uint256 mask, uint32 epoch) internal pure returns (EPqOpening memory e) {
        e.pqEpoch = epoch;
        for (uint256 j = 0; j < 4; j++) {
            if (mask & (1 << j) != 0) e.keyIds[j] = zeroTailWord(r);
        }
    }

    function makePqSig(Rng memory r, uint8 index) internal pure returns (EPqSig memory p) {
        p.index = index;
        p.pk = word(r);
        p.sig = randBytes(r, GlauxEncoder.SLH_SIG_BYTES);
        for (uint256 i = GlauxEncoder.SLH_SIG_BYTES - 16; i < GlauxEncoder.SLH_SIG_BYTES; i++) {
            p.sig[i] = 0;
        }
    }
}

/// @notice Base of the blind tests: deploys the harness and builds raw calls and expected error bytes.
abstract contract HarnessTest is Test {
    ILibHarness internal h;

    function setUp() public virtual {
        h = ILibHarness(deployCode("LibHarness.sol:LibHarness"));
    }

    function errBadState() internal pure returns (bytes memory) {
        return abi.encodeWithSignature("BadState()");
    }

    function errBadEncoding() internal pure returns (bytes memory) {
        return abi.encodeWithSignature("BadEncoding()");
    }

    function errBadConfig() internal pure returns (bytes memory) {
        return abi.encodeWithSignature("BadConfig()");
    }

    function errExpired() internal pure returns (bytes memory) {
        return abi.encodeWithSignature("Expired()");
    }

    function errOverflow() internal pure returns (bytes memory) {
        return abi.encodeWithSignature("Overflow()");
    }

    function errUnknownTag() internal pure returns (bytes memory) {
        return abi.encodeWithSignature("UnknownTag()");
    }

    function errUnsupported() internal pure returns (bytes memory) {
        return abi.encodeWithSignature("Unsupported()");
    }

    /// @dev Raw element call `tag || off || input` with off = 0.
    function rawCall(bytes4 tag, bytes memory input) internal pure returns (bytes memory) {
        return abi.encodePacked(tag, uint32(0), input);
    }

    function rawCallAt(bytes4 tag, uint32 off, bytes memory input) internal pure returns (bytes memory) {
        return abi.encodePacked(tag, off, input);
    }

    /// @dev Raw curveSig call `tag || off || kind || input` with off = 0.
    function rawSigCall(bytes4 tag, uint8 kind, bytes memory input) internal pure returns (bytes memory) {
        return abi.encodePacked(tag, uint32(0), kind, input);
    }

    function rawOk(bytes memory data) internal returns (bytes memory) {
        return Expect.callOk(address(h), data);
    }

    function expectErr(bytes memory data, bytes memory err) internal {
        Expect.expectRevertExact(address(h), 0, data, err);
    }

    /// @dev Every strict prefix of `data` of length in [from, data.length) reverts with exactly `err`.
    function expectPrefixesRevert(bytes memory data, uint256 from, bytes memory err) internal {
        for (uint256 len = from; len < data.length; len++) {
            Expect.expectRevertExactPrefix(address(h), data, len, err);
        }
    }

    // ------------------------------------------------------------------ output checks against the encoder input

    function checkOpening(CurveOpeningOut memory o, EOpening memory e, uint256 start) internal pure {
        assertEq(o.n, e.n, "opening.n");
        assertEq(o.i0, e.i0, "opening.i0");
        assertEq(o.i1, e.i1, "opening.i1");
        assertEq(o.kind0, e.kind0, "opening.kind0");
        assertEq(o.key0, e.key0, "opening.key0");
        assertEq(o.kind1, e.kind1, "opening.kind1");
        assertEq(o.key1, e.key1, "opening.key1");
        bytes32[4] memory sh = GlauxRef.openingSlotHashes(e);
        for (uint256 j = 0; j < 4; j++) {
            assertEq(o.slotHashes[j], sh[j], "opening.slotHashes");
        }
        assertEq(o.x, e.x, "opening.x");
        assertEq(o.c, GlauxRef.openingC(e), "opening.c");
        assertEq(o.end, start + GlauxEncoder.opening(e).length, "opening.end");
    }

    function checkSig(CurveSigOut memory o, ESig memory e, uint256 start) internal pure {
        assertEq(o.kind, e.kind, "sig.kind");
        if (e.kind == 2) {
            assertEq(o.authenticatorData, e.authenticatorData, "sig.authenticatorData");
            assertEq(o.fields, e.fields, "sig.fields");
        } else {
            assertEq(o.authenticatorData.length, 0, "sig.authenticatorData not empty");
            assertEq(o.fields.length, 0, "sig.fields not empty");
        }
        assertEq(o.r, e.r, "sig.r");
        assertEq(o.s, e.s, "sig.s");
        assertEq(o.end, start + GlauxEncoder.curveSig(e).length, "sig.end");
    }

    function checkZeroSig(CurveSigOut memory o) internal pure {
        assertEq(o.kind, 0, "zero sig.kind");
        assertEq(o.authenticatorData.length, 0, "zero sig.authenticatorData");
        assertEq(o.fields.length, 0, "zero sig.fields");
        assertEq(o.r, bytes32(0), "zero sig.r");
        assertEq(o.s, bytes32(0), "zero sig.s");
        assertEq(o.end, 0, "zero sig.end");
    }

    function checkCalls(CallOut[] memory o, ECall[] memory e) internal pure {
        assertEq(o.length, e.length, "calls.length");
        for (uint256 i = 0; i < e.length; i++) {
            assertEq(o[i].to, e[i].to, "call.to");
            assertEq(o[i].value, e[i].value, "call.value");
            assertEq(o[i].minCallGas, e[i].minCallGas, "call.minCallGas");
            assertEq(o[i].data, e[i].data, "call.data");
        }
    }

    function checkHashOpening(HashOpeningOut memory o, EHashOpening memory e, uint256 start) internal pure {
        assertEq(o.n, e.n, "hashOpening.n");
        bytes32[4] memory sh = GlauxRef.hashOpeningSlotHashes(e);
        for (uint256 j = 0; j < 4; j++) {
            assertEq(o.slotHashes[j], sh[j], "hashOpening.slotHashes");
            assertEq(o.keyIds[j], e.keyIds[j], "hashOpening.keyIds");
        }
        assertEq(o.pqEpoch, e.pqEpoch, "hashOpening.pqEpoch");
        assertEq(o.salt, e.salt, "hashOpening.salt");
        bytes32 root = GlauxRef.pqRoot(e.pqEpoch, e.keyIds);
        assertEq(o.pqRoot, root, "hashOpening.pqRoot");
        assertEq(o.x, GlauxRef.commitX(root, e.salt), "hashOpening.x");
        assertEq(o.c, GlauxRef.hashOpeningC(e), "hashOpening.c");
        assertEq(o.end, start + GlauxEncoder.hashOpening(e).length, "hashOpening.end");
    }
}

/// @notice Base of the blind tests of the birth, reserve-tail and proof-list productions: deploys LibHarness and LibHarnessExt, builds the raw calls
/// of LibHarnessExt and checks its outputs against the encoder input.
abstract contract ExtHarnessTest is HarnessTest {
    ILibHarnessExt internal x;

    uint256 internal constant PQ_SIG_BYTES = 7889; // index(1) || pk(32) || sig(7856)

    function setUp() public virtual override {
        super.setUp();
        x = ILibHarnessExt(deployCode("LibHarnessExt.sol:LibHarnessExt"));
    }

    /// @dev Raw call `tag || off || input` of LibHarnessExt.
    function xCall(bytes4 tag, uint32 off, bytes memory input) internal pure returns (bytes memory) {
        return abi.encodePacked(tag, off, input);
    }

    /// @dev Raw call `tag || off || param || input` of LibHarnessExt.
    function xCallP(bytes4 tag, uint32 off, uint8 param, bytes memory input) internal pure returns (bytes memory) {
        return abi.encodePacked(tag, off, param, input);
    }

    function xOk(bytes memory data) internal returns (bytes memory) {
        return Expect.callOk(address(x), data);
    }

    function xErr(bytes memory data, bytes memory err) internal {
        Expect.expectRevertExact(address(x), 0, data, err);
    }

    /// @dev The prefix of `data` of length `len` reverts on LibHarnessExt with exactly `err`.
    function xPrefixErr(bytes memory data, uint256 len, bytes memory err) internal {
        Expect.expectRevertExactPrefix(address(x), data, len, err);
    }

    /// @dev Every strict prefix of `data` of length in [from, to) reverts on LibHarnessExt with exactly `err`.
    function xPrefixesErr(bytes memory data, uint256 from, uint256 to, bytes memory err) internal {
        for (uint256 len = from; len < to; len++) {
            Expect.expectRevertExactPrefix(address(x), data, len, err);
        }
    }

    /// @dev `input` preceded by `pad` bytes of 0xa5: the element then starts at offset `pad` of the raw input.
    function padded(uint256 pad, bytes memory input) internal pure returns (bytes memory out) {
        out = new bytes(pad);
        for (uint256 i = 0; i < pad; i++) {
            out[i] = 0xa5;
        }
        out = bytes.concat(out, input);
    }

    // ------------------------------------------------------------------ output checks against the encoder input

    function checkPqSig(PqSigOut memory o, EPqSig memory e, uint256 start) internal pure {
        assertEq(o.index, e.index, "pqSig.index");
        assertEq(o.pk, e.pk, "pqSig.pk");
        assertEq(keccak256(o.sig), keccak256(e.sig), "pqSig.sig");
        assertEq(o.sig.length, e.sig.length, "pqSig.sig.length");
        assertEq(o.end, start + PQ_SIG_BYTES, "pqSig.end");
    }

    /// @dev Checks a proof list starting at `start`; returns the offset after it.
    function checkPqSigs(PqSigOut[] memory o, EPqSig[] memory e, uint256 start) internal pure returns (uint256) {
        assertEq(o.length, e.length, "proofs.length");
        for (uint256 i = 0; i < e.length; i++) {
            checkPqSig(o[i], e[i], start);
            start += PQ_SIG_BYTES;
        }
        return start;
    }

    function checkPqOpeningOut(PqOpeningOut memory o, EPqOpening memory e, uint256 start) internal pure {
        assertEq(o.pqEpoch, e.pqEpoch, "pqOpening.pqEpoch");
        for (uint256 j = 0; j < 4; j++) {
            assertEq(o.keyIds[j], e.keyIds[j], "pqOpening.keyIds");
        }
        assertEq(o.pqRoot, GlauxRef.pqRoot(e.pqEpoch, e.keyIds), "pqOpening.pqRoot");
        assertEq(o.end, start + 132, "pqOpening.end");
    }

    function checkZeroPqOpening(PqOpeningOut memory o) internal pure {
        assertEq(o.pqEpoch, 0, "zero pqOpening.pqEpoch");
        for (uint256 j = 0; j < 4; j++) {
            assertEq(o.keyIds[j], bytes32(0), "zero pqOpening.keyIds");
        }
        assertEq(o.pqRoot, bytes32(0), "zero pqOpening.pqRoot");
        assertEq(o.end, 0, "zero pqOpening.end");
    }

    function checkZeroHashOpening(HashOpeningOut memory o) internal pure {
        assertEq(o.n, 0, "zero hashOpening.n");
        for (uint256 j = 0; j < 4; j++) {
            assertEq(o.slotHashes[j], bytes32(0), "zero hashOpening.slotHashes");
            assertEq(o.keyIds[j], bytes32(0), "zero hashOpening.keyIds");
        }
        assertEq(o.pqEpoch, 0, "zero hashOpening.pqEpoch");
        assertEq(o.salt, bytes32(0), "zero hashOpening.salt");
        assertEq(o.pqRoot, bytes32(0), "zero hashOpening.pqRoot");
        assertEq(o.x, bytes32(0), "zero hashOpening.x");
        assertEq(o.c, bytes32(0), "zero hashOpening.c");
        assertEq(o.end, 0, "zero hashOpening.end");
    }

    /// @dev Checks one birth curve proof starting at `start`; returns the offset after it.
    function checkBirthCurveProof(BirthCurveProofOut memory o, EBirthCurveProof memory e, uint256 start)
        internal
        pure
        returns (uint256)
    {
        assertEq(o.kind, e.kind, "curveProof.kind");
        assertEq(o.key, e.key, "curveProof.key");
        assertEq(o.slotHash, GlauxRef.slotHash(e.kind, e.key), "curveProof.slotHash");
        checkSig(o.sig, e.sig, start + 1 + e.key.length);
        uint256 end = start + GlauxEncoder.birthCurveProof(e).length;
        assertEq(o.end, end, "curveProof.end");
        return end;
    }

    function checkBirthCurveProofs(BirthCurveProofOut[] memory o, EBirthCurveProof[] memory e, uint256 start)
        internal
        pure
        returns (uint256)
    {
        assertEq(o.length, e.length, "curveProofs.length");
        for (uint256 j = 0; j < e.length; j++) {
            start = checkBirthCurveProof(o[j], e[j], start);
        }
        return start;
    }

    function checkBirthSegment(BirthSegmentOut memory o, EBirth memory e, uint256 start) internal pure {
        checkHashOpening(o.opening, e.opening, start);
        uint256 p = start + GlauxEncoder.hashOpening(e.opening).length;
        p = checkBirthCurveProofs(o.curveProofs, e.curve, p);
        assertEq(o.pqMask, GlauxRef.nonzeroMask(e.opening.keyIds), "birth.pqMask");
        p = checkPqSigs(o.pqProofs, e.pq, p);
        assertEq(o.end, p, "birth.end");
        assertEq(o.end, start + GlauxEncoder.birthSegment(e).length, "birth.end (encoded length)");
    }

    function checkZeroBirthSegment(BirthSegmentOut memory o) internal pure {
        checkZeroHashOpening(o.opening);
        assertEq(o.curveProofs.length, 0, "zero birth.curveProofs");
        assertEq(o.pqMask, 0, "zero birth.pqMask");
        assertEq(o.pqProofs.length, 0, "zero birth.pqProofs");
        assertEq(o.end, 0, "zero birth.end");
    }
}
