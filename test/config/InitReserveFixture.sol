// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {VoteOp, configVoteOp, reserveVoteBody} from "../lib/Vote.sol";
import {CoreFrames} from "../lib/CoreFrames.sol";
import {Vm, VmSafe} from "forge-std/Vm.sol";
import {EUpdate, EPqSig, EPqOpening, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {CurveSigner} from "../spend/CurveSigner.sol";
import {
    AccountSpec,
    Acct,
    AccountSnap,
    OpeningLayout,
    SigLayout,
    CurveRef,
    CurveModel,
    CurveOps,
    ExternalSnap,
    CurveTokenWorld
} from "../spend/CurveFixture.sol";
import {
    STATE_SLOT,
    PQ_ROOT_SLOT,
    UPGRADED,
    ANCHORED,
    ROTATED,
    SLH_SIG_LEN,
    PQ_OPENING_LEN,
    PqChanged
} from "../../src/lib/GlauxConstants.sol";

// Encoding, signing and checking helpers of the INIT_RESERVE configuration block (op 4, spec 6.2,
// spec 7.4, CONFIG steps 8a-8g, 10b, 12b and 14).
//
// Block layout (spec 5.6): SEL_CONFIG || CurveOpening || CurveSig || CurveSig || op(1) = 4 || index(1) = 0 ||
// pqRoot(32) || oldSalt(32) || newSalt(32) || PqOpeningOld(132) || newKeyIds(128) || ReserveProofs(A).
//
// Provisional proof layout: ReserveProofs(A) is one PqSig, index(1) || pk(32) || sig(7856), for each position of
// A = { i | V[i] == 0 and W[i] != 0 } in increasing order, with no count. The binary format of the proofs waits for
// the PQ proof study; when it changes, only `ReserveOps.proofBytes`, `ReserveOps.proof` and the binding verifier
// double change.
//
// Binding verifier double: the account verifies each proof with the verifier at SLH_VERIFIER through
// verifyPure(pk, ctx, m, sig) (pure SLH-DSA-SHA2-128s, empty context, 32-byte message). These tests put there a
// declared test double, BindingSlhVerifierDouble. These tags exercise the order of the checks and what the account
// binds into each proof digest. They provide no evidence of key possession or PQ security. The planned machine
// corpus replay (test/replay/CorpusReplay.t.sol) covers INIT_RESERVE with genuine SLH-DSA signatures.
// SlhDoubleGuard.t.sol checks that the real verifier returns false on fuzzed and fixed binding tags.

/// @dev What a test chooses for one INIT_RESERVE block. `newKeyIds` is W as sent. `pks[i]` is the SLH public key whose
/// proof is sent for position i when i is in reserveMask(V, W); a valid block has W[i] == keccak256(pks[i]) there.
struct ReserveRequest {
    uint8 i0;
    uint8 i1;
    bytes32[4] newKeyIds;
    bytes32[4] pks;
    bytes32 newSalt;
    uint16 currentUpdateNonce;
}

/// @dev One SEL_CONFIG operation with op 4. `u` holds the head (opening, curve signatures, op, index, the block's
/// pqRoot, oldSalt, newSalt); `u.newKeyIds` is not used by the encoding. `oldEpoch` and `oldKeyIds` are the
/// PqOpeningOld as sent (V), `newKeyIds` is W as sent, `proofs` the ReserveProofs as sent. `updateNonce` is the
/// signed (incremented) update nonce; `newEpoch`, `oldRoot`, `newRoot` (the subject) and `digest` (the CONFIG digest)
/// are the values signed by `ReserveOps.sign`. `next` is the model of the account after the block applies.
struct ReserveOp {
    EUpdate u;
    uint32 oldEpoch;
    bytes32[4] oldKeyIds;
    bytes32[4] newKeyIds;
    bytes32[4] pks;
    EPqSig[] proofs;
    uint16 updateNonce;
    uint32 newEpoch;
    bytes32 oldRoot;
    bytes32 newRoot;
    bytes32 digest;
    Acct next;
}

/// @dev Absolute offsets inside the SEL_CONFIG calldata of an op 4 block (selector at 0). `proofAt[k]` is the index
/// byte of proof k as sent.
struct ReserveLayout {
    OpeningLayout opening;
    SigLayout sig0;
    SigLayout sig1;
    uint256 opAt;
    uint256 indexAt;
    uint256 pqRootAt;
    uint256 oldSaltAt;
    uint256 newSaltAt;
    uint256 oldEpochAt;
    uint256 oldKeyIdsAt;
    uint256 newKeyIdsAt;
    uint256 proofsAt;
    uint256[] proofAt;
    uint256 end;
}

/// @dev The add-only reserve verdict on (V, W), by the first CONFIG step that rejects it.
enum ReserveVerdict {
    Accepted,
    Step8d,
    Step8e,
    Step8f
}

/// @notice Spec formulas of op 4: the reserve key digest (spec 5.7), the masks and the add-only rules, and the
/// binding tag of the test double verifier (not an SLH-DSA signature).
library ReserveRef {
    uint8 internal constant INIT_RESERVE = 4;
    uint256 internal constant PQ_PK_LEN = 32;

    /// @notice keccak256 of the string of spec 5.7 (pending the PQ proof study, kept exactly as written).
    bytes32 internal constant PQRESERVEKEY_TYPEHASH = keccak256(
        "GlauxPqReserveKey(bytes32 configDigest,bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 keyId)"
    );

    /// @notice The certificate key family of spec 5.7, used only to build proofs of another family.
    bytes32 internal constant PQCERTKEY_TYPEHASH =
        keccak256("GlauxPqCertKey(bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 subject)");

    /// @dev Domain of the binding tag stream; 19 bytes.
    bytes internal constant PROOF_DOMAIN = "glaux.test.pq-proof";
    uint256 internal constant PROOF_WORDS = 246; // ceil(7856 / 32)

    /// @notice keyId = keccak256(slhPublicKey) (spec 5.3).
    function keyIdOf(bytes32 pk) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(pk));
    }

    /// @notice A deterministic 32-byte SLH public key for tests.
    function slhPk(bytes32 seed, uint256 i) internal pure returns (bytes32) {
        return keccak256(abi.encode("glaux.test.slh-pk", seed, i));
    }

    /// @notice root(epoch, K) of spec 5.3 (0 for the zero vector).
    function root(uint32 epoch, bytes32[4] memory k) internal pure returns (bytes32) {
        return GlauxRef.pqRoot(epoch, k);
    }

    /// @notice Bit i set iff V[i] == 0 and W[i] != 0 (the positions of A).
    function reserveMask(bytes32[4] memory v, bytes32[4] memory w) internal pure returns (uint8 mask) {
        for (uint256 i = 0; i < 4; i++) {
            if (v[i] == 0 && w[i] != 0) mask |= uint8(1 << i);
        }
    }

    function maskCount(uint8 mask) internal pure returns (uint256 c) {
        for (uint256 i = 0; i < 4; i++) {
            if (mask & (1 << i) != 0) c++;
        }
    }

    /// @notice m(K): the number of non-zero positions.
    function nonzeroCount(bytes32[4] memory k) internal pure returns (uint256 m) {
        for (uint256 i = 0; i < 4; i++) {
            if (k[i] != 0) m++;
        }
    }

    /// @notice No two non-zero positions of `k` hold the same value.
    function distinctNonzero(bytes32[4] memory k) internal pure returns (bool) {
        for (uint256 i = 0; i < 4; i++) {
            for (uint256 j = i + 1; j < 4; j++) {
                if (k[i] != 0 && k[i] == k[j]) return false;
            }
        }
        return true;
    }

    /// @notice Add-only rules on an opening V that matches the anchor, in the order of steps 8d, 8e, 8f.
    function addOnlyVerdict(bytes32[4] memory v, bytes32[4] memory w) internal pure returns (ReserveVerdict) {
        if (!distinctNonzero(v) || nonzeroCount(v) >= 2) return ReserveVerdict.Step8d;
        for (uint256 i = 0; i < 4; i++) {
            if (v[i] != 0 && w[i] != v[i]) return ReserveVerdict.Step8e;
        }
        if (reserveMask(v, w) == 0 || !distinctNonzero(w)) return ReserveVerdict.Step8f;
        return ReserveVerdict.Accepted;
    }

    function reserveKeyStructHash(bytes32 configDigest, bytes32 oldRoot, bytes32 newRoot, uint8 index, bytes32 keyId)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(PQRESERVEKEY_TYPEHASH, configDigest, oldRoot, newRoot, index, keyId));
    }

    /// @notice dk = wrap(account, keccak256(abi.encode(PQRESERVEKEY_TYPEHASH, configDigest, oldRoot, newRoot,
    /// uint8 index, keyId))) (spec 7.4, CONFIG 12b).
    function reserveKeyDigest(
        address account,
        bytes32 configDigest,
        bytes32 oldRoot,
        bytes32 newRoot,
        uint8 index,
        bytes32 keyId
    ) internal pure returns (bytes32) {
        return GlauxRef.wrap(account, reserveKeyStructHash(configDigest, oldRoot, newRoot, index, keyId));
    }

    /// @notice A digest of the certificate key family over the same roots, index and key id (another family).
    function certKeyDigest(address account, bytes32 oldRoot, bytes32 newRoot, uint8 index, bytes32 keyId)
        internal
        pure
        returns (bytes32)
    {
        return GlauxRef.wrap(account, keccak256(abi.encode(PQCERTKEY_TYPEHASH, oldRoot, newRoot, index, keyId)));
    }

    /// @notice The binding tag of (pk, m): the first 7856 bytes of keccak256(PROOF_DOMAIN || pk || m || uint16 i) for
    /// i = 0, 1, 2,.... This synthetic tag has the length of an SLH-DSA-SHA2-128s signature.
    function bindingTag(bytes32 pk, bytes32 m) internal pure returns (bytes memory sig) {
        bytes memory dom = PROOF_DOMAIN;
        uint256 words = PROOF_WORDS;
        uint256 len = SLH_SIG_LEN;
        assembly ("memory-safe") {
            sig := mload(0x40)
            let out := add(sig, 32)
            let buf := add(out, mul(words, 32))
            mcopy(buf, add(dom, 32), 19)
            mstore(add(buf, 19), pk)
            mstore(add(buf, 51), m)
            for { let i := 0 } lt(i, words) { i := add(i, 1) } {
                mstore8(add(buf, 83), shr(8, i))
                mstore8(add(buf, 84), and(i, 0xff))
                mstore(add(out, mul(i, 32)), keccak256(buf, 85))
            }
            mstore(sig, len)
            mstore(0x40, buf)
        }
    }

    /// @notice The acceptance rule of the test double: sig == bindingTag(pk, m) with 32-byte pk and m.
    function bindingTagValid(bytes memory pk, bytes memory m, bytes memory sig) internal pure returns (bool) {
        if (pk.length != PQ_PK_LEN || m.length != 32 || sig.length != SLH_SIG_LEN) return false;
        return keccak256(sig) == keccak256(bindingTag(bytes32(pk), bytes32(m)));
    }
}

/// @notice Builders of op 4 blocks: signing, proofs, encoding, layout and the model after the block.
library ReserveOps {
    uint256 internal constant SELECTOR_LEN = 4;

    /// @notice The block of `q` on `a`: opening of i0 < i1, the account's pqRoot, salt, epoch and vector as
    /// PqOpeningOld, W and the proof keys of `q`, signed for updateNonce = q.currentUpdateNonce + 1 (wrapping at
    /// 2^16 - 1, where the account must stop at Overflow).
    function build(Acct memory a, ReserveRequest memory q) internal pure returns (ReserveOp memory op) {
        op.u.opening = CurveModel.opening(a, q.i0, q.i1);
        op.u.op = ReserveRef.INIT_RESERVE;
        op.u.index = 0;
        op.u.pqRoot = a.pqRoot;
        op.u.oldSalt = a.salt;
        op.u.newSalt = q.newSalt;
        op.oldEpoch = a.pqEpoch;
        for (uint256 i = 0; i < 4; i++) {
            op.oldKeyIds[i] = a.keyIds[i];
            op.newKeyIds[i] = q.newKeyIds[i];
            op.pks[i] = q.pks[i];
        }
        unchecked {
            op.updateNonce = q.currentUpdateNonce + 1;
        }
        sign(a, op);
    }

    /// @notice Recomputes in place, from the fields as they are: newEpoch = oldEpoch + 1 (wrapping), oldRoot =
    /// root(oldEpoch, V), newRoot = root(newEpoch, W), the CONFIG digest with subject newRoot, the two curve
    /// signatures, one proof per position of reserveMask(V, W) with the key of `op.pks` and the binding tag that the
    /// test double accepts, and `next`. Call it after changing a signed field, so that only the intended check fails.
    function sign(Acct memory a, ReserveOp memory op) internal pure returns (ReserveOp memory) {
        unchecked {
            op.newEpoch = op.oldEpoch + 1;
        }
        op.oldRoot = ReserveRef.root(op.oldEpoch, op.oldKeyIds);
        op.newRoot = ReserveRef.root(op.newEpoch, op.newKeyIds);
        op.u.newKeyIds = op.newKeyIds;
        VoteOp memory t = voteOf(a.addr, op);
        op.digest = t.digest;
        op.u.sig0 = CurveSigner.signOpeningVote(a.sks[op.u.opening.i0], a.addr, t, op.u.opening, 0);
        op.u.sig1 = CurveSigner.signOpeningVote(a.sks[op.u.opening.i1], a.addr, t, op.u.opening, 1);
        op.proofs = proofsFor(a.addr, op);
        op.next = modelAfter(a, op);
        return op;
    }

    /// @notice The voted op 4 of `op` on `account`: the CONFIG digest of op.u.op and op.u.index with subject
    /// op.newRoot, and the readable kind 4 body over op.updateNonce, op.oldRoot, op.newEpoch, op.newKeyIds and
    /// op.u.newSalt.
    function voteOf(address account, ReserveOp memory op) internal pure returns (VoteOp memory t) {
        t = configVoteOp(account, op.updateNonce, op.u.op, op.u.index, op.newRoot, op.u.newSalt);
        t.voteBody = reserveVoteBody(op.updateNonce, op.oldRoot, op.newEpoch, op.newKeyIds, op.u.newSalt);
    }

    /// @notice One valid proof per position of reserveMask(oldKeyIds, newKeyIds), increasing, over the digest of the
    /// block's pqRoot (the old root), newRoot and the CONFIG digest of `op`.
    function proofsFor(address account, ReserveOp memory op) internal pure returns (EPqSig[] memory ps) {
        uint8 mask = ReserveRef.reserveMask(op.oldKeyIds, op.newKeyIds);
        ps = new EPqSig[](ReserveRef.maskCount(mask));
        uint256 k;
        for (uint8 i = 0; i < 4; i++) {
            if (mask & (1 << i) == 0) continue;
            ps[k++] = proof(account, op.digest, op.u.pqRoot, op.newRoot, i, op.newKeyIds[i], op.pks[i]);
        }
    }

    /// @notice A proof at header index `index` with key `pk` and the binding tag over
    /// reserveKeyDigest(account, configDigest, oldRoot, newRoot, index, keyId). Every argument can be chosen apart, so
    /// that a test builds a well-formed proof bound to a wrong value.
    function proof(
        address account,
        bytes32 configDigest,
        bytes32 oldRoot,
        bytes32 newRoot,
        uint8 index,
        bytes32 keyId,
        bytes32 pk
    ) internal pure returns (EPqSig memory p) {
        bytes32 dk = ReserveRef.reserveKeyDigest(account, configDigest, oldRoot, newRoot, index, keyId);
        p = EPqSig(index, pk, ReserveRef.bindingTag(pk, dk));
    }

    /// @notice A proof with header index `index`, key `pk` and the binding tag over `dk` itself.
    function proofOver(uint8 index, bytes32 pk, bytes32 dk) internal pure returns (EPqSig memory) {
        return EPqSig(index, pk, ReserveRef.bindingTag(pk, dk));
    }

    /// @notice The model after the block: the vector W at epoch newEpoch, salt newSalt, slots unchanged.
    function modelAfter(Acct memory a, ReserveOp memory op) internal pure returns (Acct memory b) {
        b = CurveModel.copy(a);
        for (uint256 i = 0; i < 4; i++) {
            b.keyIds[i] = op.newKeyIds[i];
        }
        b.pqEpoch = op.newEpoch;
        b.pqRoot = op.newRoot;
        b.salt = op.u.newSalt;
        CurveModel.recommit(b);
    }

    /// @notice ReserveProofs as sent: the concatenation of index || pk || sig of each proof.
    function proofBytes(EPqSig[] memory ps) internal pure returns (bytes memory) {
        bytes[] memory parts = new bytes[](ps.length);
        for (uint256 k = 0; k < ps.length; k++) {
            parts[k] = GlauxEncoder.pqSig(ps[k]);
        }
        return GlauxEncoder.concatAll(parts);
    }

    /// @notice PqOpeningOld || newKeyIds || ReserveProofs.
    function tail(ReserveOp memory op) internal pure returns (bytes memory) {
        bytes[] memory parts = new bytes[](3);
        parts[0] = GlauxEncoder.pqOpening(EPqOpening(op.oldEpoch, op.oldKeyIds));
        parts[1] = abi.encodePacked(op.newKeyIds[0], op.newKeyIds[1], op.newKeyIds[2], op.newKeyIds[3]);
        parts[2] = proofBytes(op.proofs);
        return GlauxEncoder.concatAll(parts);
    }

    /// @notice SEL_CONFIG || UpdateBlock with the op 4 tail.
    function encode(ReserveOp memory op) internal pure returns (bytes memory) {
        bytes[] memory parts = new bytes[](3);
        parts[0] = abi.encodePacked(GlauxEncoder.CONFIG);
        parts[1] = GlauxEncoder.updateHead(op.u);
        parts[2] = tail(op);
        return GlauxEncoder.concatAll(parts);
    }

    function layout(ReserveOp memory op) internal pure returns (ReserveLayout memory l) {
        l.opening = CurveOps.openingLayout(op.u.opening, SELECTOR_LEN);
        l.sig0 = CurveOps.sigLayout(op.u.sig0, l.opening.end);
        l.sig1 = CurveOps.sigLayout(op.u.sig1, l.sig0.end);
        l.opAt = l.sig1.end;
        l.indexAt = l.opAt + 1;
        l.pqRootAt = l.indexAt + 1;
        l.oldSaltAt = l.pqRootAt + 32;
        l.newSaltAt = l.oldSaltAt + 32;
        l.oldEpochAt = l.newSaltAt + 32;
        l.oldKeyIdsAt = l.oldEpochAt + 4;
        l.newKeyIdsAt = l.oldEpochAt + PQ_OPENING_LEN;
        l.proofsAt = l.newKeyIdsAt + 128;
        l.proofAt = new uint256[](op.proofs.length);
        uint256 p = l.proofsAt;
        for (uint256 k = 0; k < op.proofs.length; k++) {
            l.proofAt[k] = p;
            p += 1 + 32 + op.proofs[k].sig.length;
        }
        l.end = p;
    }

    // ------------------------------------------------------------------------------------------ byte helpers

    /// @notice The first `len` bytes of `b` (one copy).
    function cut(bytes memory b, uint256 len) internal pure returns (bytes memory out) {
        require(len <= b.length, "ReserveOps: cut longer than data");
        out = new bytes(len);
        assembly ("memory-safe") {
            mcopy(add(out, 32), add(b, 32), len)
        }
    }

    /// @notice `b` followed by `extra`.
    function append(bytes memory b, bytes memory extra) internal pure returns (bytes memory) {
        return bytes.concat(b, extra);
    }

    /// @notice A copy of `op.proofs` (the entries are shared, the array is new).
    function copyProofs(EPqSig[] memory ps) internal pure returns (EPqSig[] memory out) {
        out = new EPqSig[](ps.length);
        for (uint256 k = 0; k < ps.length; k++) {
            out[k] = ps[k];
        }
    }
}

/// @notice A declared test double of the SLH verifier, placed at SLH_VERIFIER by the op 4 tests. verifyPure accepts
/// exactly the binding tag bindingTag(pk, m) with an empty context, 32-byte pk and 32-byte m. A proof with key
/// POISON_PK makes it revert (a backend failure on purpose).
/// @dev The double checks the order of the account's checks and what the account binds into each proof digest. It
/// provides no evidence of key possession or PQ security. The planned machine corpus replay
/// (test/replay/CorpusReplay.t.sol) covers INIT_RESERVE with genuine signatures. SlhDoubleGuard.t.sol checks rejection
/// of fuzzed and fixed tags by the real verifier, and compatibility of the selector and return data.
contract BindingSlhVerifierDouble {
    bytes32 public constant POISON_PK = keccak256("glaux.test.slh-poison-pk");

    function verifyPure(bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig)
        external
        pure
        returns (bool)
    {
        if (pk.length == ReserveRef.PQ_PK_LEN && bytes32(pk) == POISON_PK) revert();
        if (ctx.length != 0) return false;
        return ReserveRef.bindingTagValid(pk, m, sig);
    }
}

/// @notice A verifier backend that always reverts with empty data.
contract RevertingSlhVerifier {
    fallback() external {
        revert();
    }
}

/// @notice A verifier backend that answers the non-canonical 32-byte word 2.
contract NonCanonicalSlhVerifier {
    fallback() external {
        assembly {
            mstore(0, 2)
            return(0, 32)
        }
    }
}

/// @notice A verifier backend that answers 64 bytes whose first word is 1. Only an answer of exactly 32 bytes equal
/// to 1 is a success (PD-12), so a decoder that reads the first word and ignores the size must not accept it.
contract WideSlhVerifier {
    fallback() external {
        assembly {
            mstore(0, 1)
            mstore(32, 0)
            return(0, 64)
        }
    }
}

/// @notice Base of the op 4 tests: the curve fixture with the ERC-20 fixture at TOKEN (external state of plan C.4),
/// the binding verifier double at SLH_VERIFIER, accounts with a chosen PQ vector and a token balance, valid blocks
/// for the on-chain updateNonce, and the step 14 and rejection expectations.
abstract contract InitReserveFixture is CurveTokenWorld {
    uint8 internal constant INIT_RESERVE = ReserveRef.INIT_RESERVE;
    uint256 internal constant RESERVE_VALUE = 0.25 ether;
    uint256 internal constant RESERVE_PRESENTER_FUND = 1_000_000 ether;
    bytes32 internal constant POISON_PK = keccak256("glaux.test.slh-poison-pk");

    function setUp() public virtual override {
        super.setUp();
        _installBindingSlhVerifierDouble();
        vm.deal(address(this), RESERVE_PRESENTER_FUND);
    }

    // ============================================================================================ verifiers

    /// @notice Puts the declared test double BindingSlhVerifierDouble at SLH_VERIFIER: it accepts only the binding tag
    /// and proves no possession (see the double's natspec).
    function _installBindingSlhVerifierDouble() internal {
        vm.etch(SLH_VERIFIER, address(new BindingSlhVerifierDouble()).code);
    }

    function _installRevertingSlhVerifier() internal {
        vm.etch(SLH_VERIFIER, address(new RevertingSlhVerifier()).code);
    }

    function _installNonCanonicalSlhVerifier() internal {
        vm.etch(SLH_VERIFIER, address(new NonCanonicalSlhVerifier()).code);
    }

    function _installWideSlhVerifier() internal {
        vm.etch(SLH_VERIFIER, address(new WideSlhVerifier()).code);
    }

    /// @notice No code at SLH_VERIFIER (backend absent).
    function _removeSlhVerifier() internal {
        vm.etch(SLH_VERIFIER, "");
    }

    // ============================================================================================= accounts

    /// @notice Rotation `r` of kinds 1-4 over the four slots.
    function _reserveKinds(uint256 r) internal pure returns (uint8[4] memory k) {
        for (uint256 j = 0; j < 4; j++) {
            k[j] = uint8((j + r) % 4 + 1);
        }
    }

    /// @notice A new account with `n` slots of kinds rotation `r`, PQ vector `v` at `epoch` (0 for the zero vector),
    /// both counters zero, TOKEN_FUND tokens and an allowance of ALLOWANCE_BEFORE to TOKEN_SPENDER.
    function _reserveAccount(bytes32 tag, uint8 n, uint256 r, uint32 epoch, bytes32[4] memory v)
        internal
        returns (Acct memory a)
    {
        AccountSpec memory s = CurveModel.defaultSpec(
            keccak256(abi.encode("glaux.test.init-reserve", tag, n, r)), n, _reserveKinds(r)
        );
        s.pqEpoch = epoch;
        for (uint256 i = 0; i < 4; i++) {
            s.keyIds[i] = v[i];
        }
        a = _createAccount(s);
        _fundTokens(a.addr);
    }

    /// @notice A key id that no proof key of `_additions` produces.
    function _foreignKeyId(bytes32 tag, uint256 i) internal pure returns (bytes32) {
        return ReserveRef.keyIdOf(keccak256(abi.encode("glaux.test.foreign-slh-pk", tag, i)));
    }

    /// @notice W = V of `a` plus a fresh key at every position of `mask`, and the proof keys of those positions.
    function _additions(Acct memory a, uint8 mask, bytes32 tag)
        internal
        pure
        returns (bytes32[4] memory w, bytes32[4] memory pks)
    {
        for (uint256 i = 0; i < 4; i++) {
            w[i] = a.keyIds[i];
            if (mask & (1 << i) != 0) {
                pks[i] = ReserveRef.slhPk(keccak256(abi.encode(tag, a.c)), i);
                w[i] = ReserveRef.keyIdOf(pks[i]);
            }
        }
    }

    /// @notice A request by slots i0 < i1 with vector `w`, proof keys `pks` and a fresh salt.
    function _reserveRequest(Acct memory a, uint8 i0, uint8 i1, bytes32[4] memory w, bytes32[4] memory pks)
        internal
        view
        returns (ReserveRequest memory q)
    {
        q.i0 = i0;
        q.i1 = i1;
        q.newKeyIds = w;
        q.pks = pks;
        q.newSalt = keccak256(abi.encode("glaux.test.init-reserve.salt", a.c, w));
        q.currentUpdateNonce = _updateNonce(a.addr);
    }

    /// @notice The valid block adding fresh keys at `mask` to the vector of `a`, signed by i0 < i1 for the on-chain
    /// updateNonce.
    function _reserveOp(Acct memory a, uint8 i0, uint8 i1, uint8 mask, bytes32 tag)
        internal
        view
        returns (ReserveOp memory)
    {
        (bytes32[4] memory w, bytes32[4] memory pks) = _additions(a, mask, tag);
        return ReserveOps.build(a, _reserveRequest(a, i0, i1, w, pks));
    }

    /// @notice The block of vector `w` with proof keys `pks`, signed by i0 < i1 for the on-chain updateNonce.
    function _reserveOpW(Acct memory a, uint8 i0, uint8 i1, bytes32[4] memory w, bytes32[4] memory pks)
        internal
        view
        returns (ReserveOp memory)
    {
        return ReserveOps.build(a, _reserveRequest(a, i0, i1, w, pks));
    }

    function _reserveCalldata(ReserveOp memory op) internal pure returns (bytes memory) {
        return ReserveOps.encode(op);
    }

    // ======================================================================================= step 14 checks

    /// @notice Applies `op` with `value` and checks every effect of step 14, then restores the state.
    function _appliesReserve(address account, ReserveOp memory op, uint256 value) internal {
        uint256 id = vm.snapshotState();
        _applyReserveNow(account, op, value);
        assertTrue(vm.revertToStateAndDelete(id), "control: snapshot not restored");
    }

    /// @notice Applies `op` for real. STATE_SLOT = withCommitment(st + (1 << 40), c'); PQ_ROOT_SLOT = root(newEpoch,
    /// W); exactly two account logs, PqChanged(newEpoch, W) then KeyChanged(updateNonce, 4, 0, newRoot, newSalt);
    /// the only kept storage writes of the call are STATE_SLOT and PQ_ROOT_SLOT of the account, both written (I-07);
    /// reads of those two slots only; callvalue credited, code unchanged; token balances, allowance and the ETH of
    /// the verifiers, IMPL and TOKEN unchanged (op 4 makes no call of its own).
    function _applyReserveNow(address account, ReserveOp memory op, uint256 value) internal {
        AccountSnap memory s = _snap(account);
        ExternalSnap memory ext = _externalSnap(account, _reserveWatched(false));
        bytes memory data = ReserveOps.encode(op);
        _recordLogs();
        _recordAccesses();
        vm.startStateDiffRecording();
        _callOkInDiff(account, value, data);
        VmSafe.AccountAccess[] memory diff = _stopAndNoteLogFrames();
        _assertReserveWrites(account, diff);
        _assertReserveAccesses(account);
        _expectReserveLogs(account, op);
        _assertReserveState(account, s.state, op);
        assertEq(account.balance, s.balance + value, "reserve: callvalue not credited");
        assertEq(account.codehash, s.codeHash, "reserve: code changed");
        _assertExternalUnchanged(ext);
    }

    /// @notice The addresses whose ETH balance an op 4 call must not move: the verifiers, IMPL and TOKEN, and the
    /// presenter (this contract) when `withPresenter` (a rejection returns its callvalue).
    function _reserveWatched(bool withPresenter) internal view returns (address[] memory w) {
        w = new address[](withPresenter ? 5 : 4);
        w[0] = SLH_VERIFIER;
        w[1] = P256_SOFT;
        w[2] = IMPL;
        w[3] = TOKEN;
        if (withPresenter) w[4] = address(this);
    }

    /// @notice State word and PQ root after `op` from `st`: updateNonce + 1 (the signed one), spend nonce unchanged,
    /// flags exactly ANCHORED | ROTATED, the high bits of the new commitment (n and slots unchanged, new root and
    /// salt); PQ_ROOT_SLOT the new root.
    function _assertReserveState(address account, uint256 st, ReserveOp memory op) internal view {
        uint256 stNew = _state(account);
        assertEq(stNew, CurveRef.stateAfterConfig(st, op.next.c), "reserve: state word");
        assertEq(uint256(CurveRef.updateNonceOf(stNew)), uint256(op.updateNonce), "reserve: updateNonce");
        assertEq(uint256(CurveRef.nonceOf(stNew)), uint256(CurveRef.nonceOf(st)), "reserve: spend nonce moved");
        assertEq(CurveRef.flagsOf(stNew), ANCHORED | ROTATED, "reserve: flags");
        assertEq(_pqRootStored(account), op.newRoot, "reserve: PQ root");
        assertTrue(op.newRoot != bytes32(0), "reserve: new root is zero");
    }

    /// @notice After `_recordLogs` and the noted call: the account emitted PqChanged(newEpoch, W) and then KeyChanged,
    /// nothing else.
    function _expectReserveLogs(address account, ReserveOp memory op) internal {
        Vm.Log[] memory logs = _accountLogs(account);
        assertEq(logs.length, 2, "reserve: account log count");
        assertEq(logs[0].topics.length, 1, "PqChanged: topic count");
        assertEq(logs[0].topics[0], PqChanged.selector, "PqChanged: not the first log");
        assertEq(logs[0].data, abi.encode(op.newEpoch, op.newKeyIds), "PqChanged: data");
        _assertKeyChangedLog(logs[1], op.updateNonce, INIT_RESERVE, 0, op.newRoot, op.u.newSalt);
    }

    /// @notice Every kept storage write of the call is STATE_SLOT or PQ_ROOT_SLOT of `account`, and both are written.
    function _assertReserveWrites(address account, VmSafe.AccountAccess[] memory diff) internal pure {
        bool stateWritten;
        bool rootWritten;
        for (uint256 i = 0; i < diff.length; i++) {
            VmSafe.StorageAccess[] memory sa = diff[i].storageAccesses;
            for (uint256 j = 0; j < sa.length; j++) {
                if (!sa[j].isWrite || sa[j].reverted) continue;
                assertEq(sa[j].account, account, "reserve: storage write outside the account");
                if (sa[j].slot == bytes32(STATE_SLOT)) stateWritten = true;
                else if (sa[j].slot == bytes32(PQ_ROOT_SLOT)) rootWritten = true;
                else assertTrue(false, "reserve: write outside STATE_SLOT and PQ_ROOT_SLOT");
            }
        }
        assertTrue(stateWritten, "reserve: STATE_SLOT not written");
        assertTrue(rootWritten, "reserve: PQ_ROOT_SLOT not written");
    }

    /// @notice Since `_recordAccesses`: reads and writes of STATE_SLOT and PQ_ROOT_SLOT only.
    function _assertReserveAccesses(address account) internal view {
        (bytes32[] memory reads, bytes32[] memory writes) = _accountAccesses(account);
        for (uint256 i = 0; i < reads.length; i++) {
            assertTrue(
                reads[i] == bytes32(STATE_SLOT) || reads[i] == bytes32(PQ_ROOT_SLOT),
                "reserve: read outside STATE_SLOT and PQ_ROOT_SLOT"
            );
        }
        for (uint256 i = 0; i < writes.length; i++) {
            assertTrue(
                writes[i] == bytes32(STATE_SLOT) || writes[i] == bytes32(PQ_ROOT_SLOT),
                "reserve: write outside STATE_SLOT and PQ_ROOT_SLOT"
            );
        }
    }

    // ========================================================================================== rejections

    /// @notice `data` reverts with exactly `err` with callvalue 0 and RESERVE_VALUE; nothing changes.
    /// @dev No log assertion on a rejection: the log recorder keeps the logs of reverted frames. Reverted effects
    /// are proven by the state diff and the state comparisons.
    function _rejectsReserve(address account, bytes memory data, bytes memory err) internal {
        _rejectsReserveWith(account, 0, data, err);
        _rejectsReserveWith(account, RESERVE_VALUE, data, err);
    }

    /// @notice One call with `value` reverts with exactly `err`; STATE_SLOT, PQ_ROOT_SLOT, balance and code of the
    /// account and the presenter's balance are unchanged, every storage write of the call was reverted, the call
    /// made no operational call (`_assertNoKeptWrite`), and the ERC-20 balances, the allowance and the watched ETH
    /// balances equal their values before the call (plan C.4). An account without tokens is funded first.
    function _rejectsReserveWith(address account, uint256 value, bytes memory data, bytes memory err) internal {
        if (_token().balanceOf(account) == 0) _fundTokens(account);
        else _armAllowance(account);
        AccountSnap memory s = _snap(account);
        ExternalSnap memory ext = _externalSnap(account, _reserveWatched(true));
        uint256 presenter = address(this).balance;
        vm.startStateDiffRecording();
        _expectRevert(account, value, data, err);
        _assertNoKeptWrite(account, vm.stopAndReturnStateDiff());
        _assertUnchanged(account, s);
        assertEq(address(this).balance, presenter, "rejected: presenter balance changed");
        _assertExternalUnchanged(ext);
    }

    function _rejectsReserveOp(address account, ReserveOp memory op, bytes memory err) internal {
        _rejectsReserve(account, ReserveOps.encode(op), err);
    }

    /// @notice The state diff of a rejected call: every storage write belongs to a reverted frame; no CALLCODE;
    /// exactly one clone's DELEGATECALL, to IMPL (DELEGATE-ACCESSOR-1: account = the code run, accessor = the caller
    /// of the clone, this contract); the core delegations (one jump to R, R's initHash() read) and the calls of R and
    /// C have the shape of `CoreFrames.checkOperation` (spec §5.1, lines 1365-1366, 1372-1388, 1410-1415, 1421-1422;
    /// C: lines 1262-1263); every CALL or STATICCALL of the account frame goes to a curve verifier or a precompile.
    /// SLH_VERIFIER is reached by C only, by STATICCALL (spec §5.1, line 1360; lines 1262-1263). The precompiles
    /// 0x01-0x11, 0x100 and P256_SOFT are accepted by CALL or STATICCALL from the account frame: no spec line fixes
    /// the call kind for them there.
    function _assertNoKeptWrite(address account, VmSafe.AccountAccess[] memory diff) internal view {
        uint256 delegates;
        CoreFrames.Frames memory core = CoreFrames.frames(diff, account);
        for (uint256 i = 0; i < diff.length; i++) {
            VmSafe.AccountAccess memory x = diff[i];
            assertTrue(x.kind != VmSafe.AccountAccessKind.CallCode, "rejected config: CALLCODE");
            // The jump of I to R and the delegation serving R's initHash() read are inside the core: CoreFrames
            // proves their shape below (spec §5.1, lines 1365-1366 and 1421-1422). Every other one is the clone's.
            if (x.kind == VmSafe.AccountAccessKind.DelegateCall && !CoreFrames.isCoreDelegation(core, diff, i)) {
                assertEq(x.account, IMPL, "rejected config: unexpected delegation");
                assertEq(x.accessor, address(this), "rejected config: delegate caller");
                delegates++;
            }
            bool callKind = x.kind == VmSafe.AccountAccessKind.Call || x.kind == VmSafe.AccountAccessKind.StaticCall;
            if (callKind && x.accessor == account && CoreFrames.byAccountFrame(core, i)) {
                uint160 target = uint160(x.account);
                assertTrue(x.account != SLH_VERIFIER, "rejected config: SLH verifier reached by the account frame");
                bool verifier = (target >= 1 && target <= 0x11) || target == 0x100 || x.account == P256_SOFT;
                assertTrue(verifier, "rejected config: operational CALL");
            }
            VmSafe.StorageAccess[] memory sa = x.storageAccesses;
            for (uint256 j = 0; j < sa.length; j++) {
                if (sa[j].isWrite) assertTrue(sa[j].reverted, "rejected: a storage write was kept");
            }
        }
        // R and C: closed call lists, one jump per operation, for the closed list only (spec §5.1, lines 1372-1388,
        // 1410-1415; C: lines 1262-1263). SLH_VERIFIER is reached by C only (line 1360).
        if ((_state(account) & UPGRADED) != 0) {
            for (uint256 i = 0; i < diff.length; i++) {
                assertTrue(diff[i].account != CoreFrames.COLD, "upgraded config reached cold");
                assertTrue(diff[i].account != CoreFrames.CHECKS, "upgraded config reached checks");
            }
        } else {
            CoreFrames.checkOperation(diff, core);
        }
        assertEq(delegates, 1, "rejected config: delegate count");
    }

    /// @notice The expected error of the add-only rules on (V, W) once steps 1-8c pass.
    function _verdictError(ReserveVerdict v) internal pure returns (bytes memory) {
        require(v != ReserveVerdict.Accepted, "no error for an accepted vector");
        return errBadConfig();
    }

    // ============================================================================================== memory

    function _reserveMemMark() internal pure returns (uint256 m) {
        assembly {
            m := mload(0x40)
        }
    }

    function _reserveMemRelease(uint256 m) internal pure {
        assembly {
            mstore(0x40, m)
        }
    }

    function voteOf(address account, ReserveOp memory op) internal pure returns (VoteOp memory) {
        return ReserveOps.voteOf(account, op);
    }
}
