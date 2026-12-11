// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {VoteOp, spendVoteOp, configVoteOp} from "../lib/Vote.sol";
import {CoreFrames} from "../lib/CoreFrames.sol";
import {Test} from "forge-std/Test.sol";
import {Vm, VmSafe} from "forge-std/Vm.sol";
import {Expect} from "../lib/Expect.sol";
import {EOpening, ESig, ECall, EUpdate, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {CurveSigner} from "./CurveSigner.sol";
import {
    STATE_SLOT,
    PQ_ROOT_SLOT,
    NICK,
    NONCE_MAX,
    ANCHORED,
    ROTATED,
    LOW64,
    BadState,
    BadEncoding,
    BadConfig,
    BadAuth,
    Expired,
    Overflow,
    Duplicate,
    NoModule,
    KeyChanged
} from "../../src/lib/GlauxConstants.sol";

// Shared foundation of the curve spend and configuration tests. The account is reached only through raw calls; the
// expected encodings, commitments and digests are computed here from the formulas of spec 5.2-5.7, never by the code
// under test.

/// @dev What a test chooses for a new account. Slots j >= n of `kinds` and `sks` are ignored. `keyIds` are opaque
/// SLH-DSA key identifiers (all zero: no reserve, then `pqEpoch` must be 0). `nonce` must fit in 40 bits.
struct AccountSpec {
    uint8 n;
    uint8[4] kinds;
    uint256[4] sks;
    uint32 pqEpoch;
    bytes32[4] keyIds;
    bytes32 salt;
    uint64 nonce;
    uint16 updateNonce;
}

/// @dev The client-side model of one configuration of an account. `addr` is the CREATE2 address fixed at creation;
/// `c` is the commitment of the current configuration. Entries j >= n are zero.
struct Acct {
    address addr;
    uint8 n;
    uint8[4] kinds;
    uint256[4] sks;
    bytes[4] keys;
    bytes32[4] slotHashes;
    uint32 pqEpoch;
    bytes32[4] keyIds;
    bytes32 pqRoot;
    bytes32 salt;
    bytes32 x;
    bytes32 c;
}

/// @dev A SEL_SPEND operation: its fields, the context it was signed for and the signed digest.
struct SpendOp {
    uint40 validUntil;
    EOpening opening;
    ESig sig0;
    ESig sig1;
    ECall[] calls;
    uint64 nonce;
    uint256 chainId;
    bytes32 digest;
}

/// @dev A curve change request for `CurveOps.change`.
struct ChangeRequest {
    uint8 op;
    uint8 i0;
    uint8 i1;
    uint8 index;
    uint8 newKind;
    uint256 newSk;
    bytes32 newSalt;
    uint16 currentUpdateNonce;
}

/// @dev A SEL_CONFIG operation. `updateNonce` is the signed (incremented) update nonce. `next` is the model after a
/// successful application, or all zero (`next.n == 0`) when the request breaks the index rule of its op.
struct ConfigOp {
    EUpdate u;
    uint16 updateNonce;
    uint256 newSk;
    bytes32 subject;
    bytes32 digest;
    Acct next;
}

/// @dev Absolute calldata offsets inside a CurveOpening. `slotAt[j]` (j < n) is the kind byte of a revealed slot or
/// the first byte of an opaque slotHash.
struct OpeningLayout {
    uint256 hdrAt;
    uint256[4] slotAt;
    uint256 xAt;
    uint256 end;
}

/// @dev Absolute calldata offsets inside a CurveSig. For kinds other than 2, adLenAt = adAt = cfLenAt = fieldsAt =
/// rAt = at (no WebAuthn part).
struct SigLayout {
    uint256 at;
    uint256 adLenAt;
    uint256 adAt;
    uint256 cfLenAt;
    uint256 fieldsAt;
    uint256 rAt;
    uint256 sAt;
    uint256 end;
}

/// @dev Absolute calldata offsets inside Calls; the arrays have one entry per call.
struct CallsLayout {
    uint256 countAt;
    uint256[] toAt;
    uint256[] vlenAt;
    uint256[] valueAt;
    uint256[] dlenAt;
    uint256[] dataAt;
    uint256 end;
}

/// @dev Absolute offsets inside the full SEL_SPEND calldata (selector at 0).
struct SpendLayout {
    uint256 validUntilAt;
    OpeningLayout opening;
    SigLayout sig0;
    SigLayout sig1;
    CallsLayout calls;
    uint256 end;
}

/// @dev Absolute offsets inside the full SEL_CONFIG calldata (selector at 0). `newKindAt`, `newKeyAt` and `newSig` are
/// meaningful for REPLACE and ADD only; otherwise they all point at `tailAt`.
struct ConfigLayout {
    OpeningLayout opening;
    SigLayout sig0;
    SigLayout sig1;
    uint256 opAt;
    uint256 indexAt;
    uint256 pqRootAt;
    uint256 oldSaltAt;
    uint256 newSaltAt;
    uint256 tailAt;
    uint256 newKindAt;
    uint256 newKeyAt;
    SigLayout newSig;
    uint256 end;
}

/// @dev Everything a rejected operation must leave unchanged on the account.
struct AccountSnap {
    uint256 state;
    bytes32 pqRoot;
    uint256 balance;
    bytes32 codeHash;
}

/// @notice Spec formulas of the account model: clone code and address (5.1), commitment check (5.4), state word (5.4)
/// and the spend and configuration digests (5.7).
library CurveRef {
    bytes32 internal constant SPEND_TYPEHASH =
        keccak256("GlauxSpend(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)");
    bytes32 internal constant CONFIG_TYPEHASH =
        keccak256("GlauxConfig(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt)");

    uint256 internal constant UPDATE_NONCE_SHIFT = 40;
    uint256 internal constant NONCE_MASK = (uint256(1) << 40) - 1;
    uint256 internal constant UPDATE_NONCE_MASK = ((uint256(1) << 16) - 1) << 40;
    uint256 internal constant FLAGS_MASK = uint256(0xff) << 56;
    uint256 internal constant COMMITMENT_SHIFT = 64;

    /// @dev Runtime of the deterministic deployment proxy at NICK: CREATE2 with salt = first 32 bytes of calldata and
    /// init code = the rest; returns the 20-byte address.
    bytes internal constant NICK_RUNTIME =
        hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3";

    /// @dev Clone of spec 5.1 ("immediate return" EIP-1167, 52-byte runtime, 62-byte creation code): empty calldata
    /// returns without DELEGATECALL, any other calldata is delegated to the implementation.
    bytes internal constant CLONE_CONSTRUCTOR = hex"3d603480600a3d3981f3";
    bytes internal constant CLONE_HEAD = hex"3615603257363d3d373d3d3d363d73";
    bytes internal constant CLONE_TAIL = hex"5af43d82803e903d91603057fd5bf35b00";

    function cloneRuntime(address impl) internal pure returns (bytes memory) {
        return abi.encodePacked(CLONE_HEAD, impl, CLONE_TAIL);
    }

    function cloneInitCode(address impl) internal pure returns (bytes memory) {
        return abi.encodePacked(CLONE_CONSTRUCTOR, cloneRuntime(impl));
    }

    function initHash(address impl) internal pure returns (bytes32) {
        return keccak256(cloneInitCode(impl));
    }

    /// @notice address(keccak256(0xff || NICK || c || INIT_HASH)[12:]).
    function accountAddress(bytes32 c, address impl) internal pure returns (address) {
        return GlauxRef.create2(NICK, c, initHash(impl));
    }

    /// @notice keyId = keccak256(slhPublicKey).
    function keyId(bytes32 slhPublicKey) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(slhPublicKey));
    }

    function spendStructHash(uint256 chainId, uint64 nonce, uint40 validUntil, bytes32 callsHash)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(SPEND_TYPEHASH, chainId, nonce, validUntil, callsHash));
    }

    /// @notice d = keccak256(0x19 || 0x00 || account || spendStructHash).
    function spendDigest(address account, uint256 chainId, uint64 nonce, uint40 validUntil, bytes32 callsHash)
        internal
        pure
        returns (bytes32)
    {
        return GlauxRef.wrap(account, spendStructHash(chainId, nonce, validUntil, callsHash));
    }

    function configStructHash(uint16 updateNonce, uint8 op, uint8 index, bytes32 subject, bytes32 newSalt)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(CONFIG_TYPEHASH, updateNonce, op, index, subject, newSalt));
    }

    /// @notice d = keccak256(0x19 || 0x00 || account || configStructHash); no chainId, no expiry.
    function configDigest(address account, uint16 updateNonce, uint8 op, uint8 index, bytes32 subject, bytes32 newSalt)
        internal
        pure
        returns (bytes32)
    {
        return GlauxRef.wrap(account, configStructHash(updateNonce, op, index, subject, newSalt));
    }

    /// @notice (st & LOW64) | ROTATED | high 192 bits of c.
    function withCommitment(uint256 st, bytes32 c) internal pure returns (uint256) {
        return (st & LOW64) | ROTATED | ((uint256(c) >> COMMITMENT_SHIFT) << COMMITMENT_SHIFT);
    }

    /// @notice The predicate of checkCommitment: ROTATED must be set and the high 192 bits must match (spec §5.4).
    function commitmentHolds(uint256 st, bytes32 c, address, bytes32) internal pure returns (bool) {
        return (st & ROTATED) != 0 && ((uint256(c) ^ st) >> COMMITMENT_SHIFT) == 0;
    }

    /// @notice flags | nonce | updateNonce << 40 (no commitment).
    function packState(uint256 flags, uint64 nonce, uint16 updateNonce) internal pure returns (uint256) {
        require(nonce <= NONCE_MAX, "CurveRef: nonce exceeds 40 bits");
        return flags | uint256(nonce) | (uint256(updateNonce) << UPDATE_NONCE_SHIFT);
    }

    /// @notice withCommitment(ANCHORED | nonce | updateNonce << 40, c): the injected pre-state of the curve tests.
    function anchoredState(uint64 nonce, uint16 updateNonce, bytes32 c) internal pure returns (uint256) {
        return withCommitment(packState(ANCHORED, nonce, updateNonce), c);
    }

    function nonceOf(uint256 st) internal pure returns (uint64) {
        return uint64(st & NONCE_MASK);
    }

    function updateNonceOf(uint256 st) internal pure returns (uint16) {
        return uint16(st >> UPDATE_NONCE_SHIFT);
    }

    /// @notice Bits 56-63 (MODE_PQ, LOCK, ROTATED, UPGRADED, ANCHORED, reserved) kept in place.
    function flagsOf(uint256 st) internal pure returns (uint256) {
        return st & FLAGS_MASK;
    }

    function commitmentHighOf(uint256 st) internal pure returns (uint256) {
        return st >> COMMITMENT_SHIFT;
    }

    function withNonce(uint256 st, uint64 nonce) internal pure returns (uint256) {
        require(nonce <= NONCE_MAX, "CurveRef: nonce exceeds 40 bits");
        return (st & ~NONCE_MASK) | uint256(nonce);
    }

    function withUpdateNonce(uint256 st, uint16 updateNonce) internal pure returns (uint256) {
        return (st & ~UPDATE_NONCE_MASK) | (uint256(updateNonce) << UPDATE_NONCE_SHIFT);
    }

    /// @notice The state word after a successful spend from `st` (LOCK off again): st + 1.
    function stateAfterSpend(uint256 st) internal pure returns (uint256) {
        return st + 1;
    }

    /// @notice The state word after a successful change from `st` to commitment `cNext`.
    function stateAfterConfig(uint256 st, bytes32 cNext) internal pure returns (uint256) {
        return withCommitment(st + (uint256(1) << UPDATE_NONCE_SHIFT), cNext);
    }
}

/// @notice The client-side account model: deterministic keys, slot hashes, PQ root, X, c and the address.
library CurveModel {
    /// @notice A secret valid on both P-256 and secp256k1 (1 <= sk < order of P-256, the smaller order).
    function deriveKey(bytes32 seed, uint256 j) internal pure returns (uint256) {
        return 1 + uint256(keccak256(abi.encode("glaux.test.curve-key", seed, j))) % (CurveSigner.P256_N - 1);
    }

    /// @notice Keys derived from `seed` for all four slots, a reserve at positions 0 and 1 with pqEpoch 1, a salt
    /// derived from `seed`, both counters at zero.
    function defaultSpec(bytes32 seed, uint8 n, uint8[4] memory kinds) internal pure returns (AccountSpec memory s) {
        s.n = n;
        for (uint256 j = 0; j < 4; j++) {
            s.kinds[j] = kinds[j];
            s.sks[j] = deriveKey(seed, j);
        }
        s.pqEpoch = 1;
        s.keyIds[0] = keccak256(abi.encode("glaux.test.slh-key-id", seed, uint256(0)));
        s.keyIds[1] = keccak256(abi.encode("glaux.test.slh-key-id", seed, uint256(1)));
        s.salt = keccak256(abi.encode("glaux.test.salt", seed));
    }

    /// @notice The model of `s` with the clone address for implementation `impl`.
    function build(AccountSpec memory s, address impl) internal pure returns (Acct memory a) {
        require(s.n == 3 || s.n == 4, "CurveModel: n must be 3 or 4");
        a.n = s.n;
        for (uint256 j = 0; j < s.n; j++) {
            a.kinds[j] = s.kinds[j];
            a.sks[j] = s.sks[j];
            a.keys[j] = CurveSigner.keyOf(s.kinds[j], s.sks[j]);
            a.slotHashes[j] = GlauxRef.slotHash(s.kinds[j], a.keys[j]);
        }
        a.pqEpoch = s.pqEpoch;
        for (uint256 j = 0; j < 4; j++) {
            a.keyIds[j] = s.keyIds[j];
        }
        a.pqRoot = GlauxRef.pqRoot(s.pqEpoch, a.keyIds);
        a.salt = s.salt;
        recommit(a);
        a.addr = CurveRef.accountAddress(a.c, impl);
    }

    /// @notice Recomputes `x` and `c` of `a` in place from its slot hashes, n, pqRoot and salt.
    function recommit(Acct memory a) internal pure {
        a.x = GlauxRef.commitX(a.pqRoot, a.salt);
        a.c = GlauxRef.commitC(a.n, a.slotHashes, a.x);
    }

    /// @notice A deep copy of `a`.
    function copy(Acct memory a) internal pure returns (Acct memory b) {
        b.addr = a.addr;
        b.n = a.n;
        for (uint256 j = 0; j < 4; j++) {
            b.kinds[j] = a.kinds[j];
            b.sks[j] = a.sks[j];
            b.keys[j] = bytes.concat(a.keys[j]);
            b.slotHashes[j] = a.slotHashes[j];
            b.keyIds[j] = a.keyIds[j];
        }
        b.pqEpoch = a.pqEpoch;
        b.pqRoot = a.pqRoot;
        b.salt = a.salt;
        b.x = a.x;
        b.c = a.c;
    }

    /// @notice The model after REPLACE (j < n) or ADD (n == 3, j == 3) of key `sk` of `kind` with salt `newSalt`.
    function withSlot(Acct memory a, uint8 j, uint8 kind, uint256 sk, bytes32 newSalt)
        internal
        pure
        returns (Acct memory b)
    {
        require(j < a.n || (a.n == 3 && j == 3), "CurveModel: slot out of range");
        b = copy(a);
        if (j == b.n) b.n = 4;
        b.kinds[j] = kind;
        b.sks[j] = sk;
        b.keys[j] = CurveSigner.keyOf(kind, sk);
        b.slotHashes[j] = GlauxRef.slotHash(kind, b.keys[j]);
        b.salt = newSalt;
        recommit(b);
    }

    /// @notice The model after REMOVE of slot 3 (n == 4) with salt `newSalt`.
    function withoutLastSlot(Acct memory a, bytes32 newSalt) internal pure returns (Acct memory b) {
        require(a.n == 4, "CurveModel: REMOVE needs n == 4");
        b = copy(a);
        b.n = 3;
        b.kinds[3] = 0;
        b.sks[3] = 0;
        b.keys[3] = "";
        b.slotHashes[3] = 0;
        b.salt = newSalt;
        recommit(b);
    }

    /// @notice The CurveOpening revealing slots i0 < i1 < n with the slot hashes of the others and X.
    function opening(Acct memory a, uint8 i0, uint8 i1) internal pure returns (EOpening memory e) {
        require(i0 < i1 && i1 < a.n, "CurveModel: need i0 < i1 < n");
        e.n = a.n;
        e.i0 = i0;
        e.i1 = i1;
        e.kind0 = a.kinds[i0];
        e.key0 = bytes.concat(a.keys[i0]);
        e.kind1 = a.kinds[i1];
        e.key1 = bytes.concat(a.keys[i1]);
        for (uint256 j = 0; j < 4; j++) {
            e.slotHashes[j] = a.slotHashes[j];
        }
        e.x = a.x;
    }
}

/// @notice Builders of valid SEL_SPEND and SEL_CONFIG operations, their byte layouts and byte mutations.
library CurveOps {
    uint256 internal constant SELECTOR_LEN = 4;
    uint256 internal constant VALID_UNTIL_LEN = 5;

    // ------------------------------------------------------------------------------------------------- calls

    function noCalls() internal pure returns (ECall[] memory) {
        return new ECall[](0);
    }

    function oneCall(address to, uint256 value, bytes memory data) internal pure returns (ECall[] memory cs) {
        cs = new ECall[](1);
        cs[0] = ECall(to, value, 1_000_000, data);
    }

    // ------------------------------------------------------------------------------------------------- spend

    /// @notice A valid spend by slots i0 < i1 of `a`, signed for `nonce` and `chainId`.
    function spend(
        Acct memory a,
        uint8 i0,
        uint8 i1,
        uint40 validUntil,
        ECall[] memory cs,
        uint64 nonce,
        uint256 chainId
    ) internal pure returns (SpendOp memory op) {
        op.validUntil = validUntil;
        op.opening = CurveModel.opening(a, i0, i1);
        op.calls = cs;
        op.nonce = nonce;
        op.chainId = chainId;
        signSpend(a, op);
    }

    /// @notice Recomputes `op.digest` from op.chainId, op.nonce, op.validUntil and op.calls for `a.addr`, and signs
    /// each seat vote in place with the secrets of slots op.opening.i0 / i1 of `a` under the kinds op.opening.kind0 / kind1.
    /// @dev Use it after mutating a signed field, so that the operation reaches the step after signature checks.
    /// The opening indices must be < 4.
    function signSpend(Acct memory a, SpendOp memory op) internal pure returns (SpendOp memory) {
        VoteOp memory t = spendVote(a.addr, op);
        op.digest = t.digest;
        op.sig0 = CurveSigner.signOpeningVote(a.sks[op.opening.i0], a.addr, t, op.opening, 0);
        op.sig1 = CurveSigner.signOpeningVote(a.sks[op.opening.i1], a.addr, t, op.opening, 1);
        return op;
    }

    /// @notice The voted SPEND of `op` on `account` (digest and kind 4 vote body) from op.chainId, op.nonce,
    /// op.validUntil and op.calls.
    function spendVote(address account, SpendOp memory op) internal pure returns (VoteOp memory) {
        return spendVoteOp(account, op.chainId, op.nonce, op.validUntil, GlauxRef.callsHash(op.calls));
    }

    /// @notice SEL_SPEND || validUntil || CurveOpening || CurveSig || CurveSig || Calls.
    function encodeSpend(SpendOp memory op) internal pure returns (bytes memory) {
        return GlauxEncoder.opSpend(op.validUntil, op.opening, op.sig0, op.sig1, op.calls);
    }

    function spendLayout(SpendOp memory op) internal pure returns (SpendLayout memory l) {
        l.validUntilAt = SELECTOR_LEN;
        l.opening = openingLayout(op.opening, SELECTOR_LEN + VALID_UNTIL_LEN);
        l.sig0 = sigLayout(op.sig0, l.opening.end);
        l.sig1 = sigLayout(op.sig1, l.sig0.end);
        l.calls = callsLayout(op.calls, l.sig1.end);
        l.end = l.calls.end;
    }

    // ------------------------------------------------------------------------------------------------ config

    /// @notice A REPLACE of slot `index` by key `newSk` of `newKind`, signed by slots i0 < i1 of `a`.
    function replace(
        Acct memory a,
        uint8 i0,
        uint8 i1,
        uint8 index,
        uint8 newKind,
        uint256 newSk,
        bytes32 newSalt,
        uint16 currentUpdateNonce
    ) internal pure returns (ConfigOp memory) {
        ChangeRequest memory q = request(GlauxEncoder.REPLACE, i0, i1, index);
        q.newKind = newKind;
        q.newSk = newSk;
        q.newSalt = newSalt;
        q.currentUpdateNonce = currentUpdateNonce;
        return change(a, q);
    }

    /// @notice An ADD of key `newSk` of `newKind` at slot 3, signed by slots i0 < i1 of `a`.
    function add(
        Acct memory a,
        uint8 i0,
        uint8 i1,
        uint8 newKind,
        uint256 newSk,
        bytes32 newSalt,
        uint16 currentUpdateNonce
    ) internal pure returns (ConfigOp memory) {
        ChangeRequest memory q = request(GlauxEncoder.ADD, i0, i1, 3);
        q.newKind = newKind;
        q.newSk = newSk;
        q.newSalt = newSalt;
        q.currentUpdateNonce = currentUpdateNonce;
        return change(a, q);
    }

    /// @notice A REMOVE of slot 3, signed by slots i0 < i1 of `a`.
    function remove(Acct memory a, uint8 i0, uint8 i1, bytes32 newSalt, uint16 currentUpdateNonce)
        internal
        pure
        returns (ConfigOp memory)
    {
        ChangeRequest memory q = request(GlauxEncoder.REMOVE, i0, i1, 3);
        q.newSalt = newSalt;
        q.currentUpdateNonce = currentUpdateNonce;
        return change(a, q);
    }

    /// @notice A ChangeRequest with op, signing slots and index set and every other field zero.
    function request(uint8 op, uint8 i0, uint8 i1, uint8 index) internal pure returns (ChangeRequest memory q) {
        q.op = op;
        q.i0 = i0;
        q.i1 = i1;
        q.index = index;
    }

    /// @notice The block of request `q` on `a`: opening of i0/i1, pqRoot and oldSalt of `a`, signatures over the
    /// digest with updateNonce = q.currentUpdateNonce + 1 (wrapping to 0 at 2^16 - 1, where the account must stop at
    /// Overflow before any signature check), and the possession signature for REPLACE and ADD.
    function change(Acct memory a, ChangeRequest memory q) internal pure returns (ConfigOp memory op) {
        require(
            q.op == GlauxEncoder.REPLACE || q.op == GlauxEncoder.ADD || q.op == GlauxEncoder.REMOVE,
            "CurveOps: change builds REPLACE, ADD or REMOVE"
        );
        EUpdate memory u = op.u;
        u.opening = CurveModel.opening(a, q.i0, q.i1);
        u.op = q.op;
        u.index = q.index;
        u.pqRoot = a.pqRoot;
        u.oldSalt = a.salt;
        u.newSalt = q.newSalt;
        if (q.op == GlauxEncoder.REMOVE) {
            if (a.n == 4 && q.index == 3) op.next = CurveModel.withoutLastSlot(a, q.newSalt);
        } else {
            u.newKind = q.newKind;
            u.newKey = CurveSigner.keyOf(q.newKind, q.newSk);
            op.newSk = q.newSk;
            bool fits = q.op == GlauxEncoder.REPLACE ? q.index < a.n : (a.n == 3 && q.index == 3);
            if (fits) op.next = CurveModel.withSlot(a, q.index, q.newKind, q.newSk, q.newSalt);
        }
        unchecked {
            op.updateNonce = q.currentUpdateNonce + 1;
        }
        signConfig(a, op);
    }

    /// @notice slotHash(newKind, newKey) for REPLACE and ADD, zero otherwise.
    // Op 4 (INIT_RESERVE, subject = the new PQ root, spec 5.7) is not built here: its block carries PqOpeningOld,
    // newKeyIds and the reserve proofs, and test/config/InitReserveFixture.sol builds and signs it with its own
    // subject. No spend test needs it; an op 4 block signed through this function would carry subject zero.
    function subjectOf(EUpdate memory u) internal pure returns (bytes32) {
        if (u.op == GlauxEncoder.REPLACE || u.op == GlauxEncoder.ADD) return GlauxRef.slotHash(u.newKind, u.newKey);
        // Op 5 (SET_MODULE, v0.6.0): subject = keccak256(module || moduleCodeHash || initPolicyHash). `change` does not
        // build op 5; this keeps the layout helpers and any caller that signs a hand-built op 5 block consistent.
        if (u.op == GlauxEncoder.SET_MODULE) {
            return keccak256(abi.encodePacked(u.module, u.moduleCodeHash, u.initPolicyHash));
        }
        return 0;
    }

    /// @notice Recomputes op.subject and op.digest (with op.updateNonce, `a.addr` and the fields of op.u) and signs in
    /// place: sig0 / sig1 with the secrets of slots op.u.opening.i0 / i1 of `a` under the opening kinds, and for
    /// REPLACE and ADD the possession signature with op.newSk under op.u.newKind. op.next is not recomputed.
    function signConfig(Acct memory a, ConfigOp memory op) internal pure returns (ConfigOp memory) {
        EUpdate memory u = op.u;
        op.subject = subjectOf(u);
        VoteOp memory t = configVote(a.addr, op);
        op.digest = t.digest;
        u.sig0 = CurveSigner.signOpeningVote(a.sks[u.opening.i0], a.addr, t, u.opening, 0);
        u.sig1 = CurveSigner.signOpeningVote(a.sks[u.opening.i1], a.addr, t, u.opening, 1);
        if (u.op == GlauxEncoder.REPLACE || u.op == GlauxEncoder.ADD) {
            u.newSig = signCandidate(a.addr, op, u.newKind, op.newSk);
        }
        return op;
    }

    /// @notice The voted CONFIG of `op` on `account` from op.updateNonce, op.subject and the fields of op.u.
    function configVote(address account, ConfigOp memory op) internal pure returns (VoteOp memory) {
        EUpdate memory u = op.u;
        return configVoteOp(account, op.updateNonce, u.op, u.index, op.subject, u.newSalt);
    }

    /// @notice The CONFIG struct hash of `op` (no wrap): the candidate of REPLACE and ADD signs it, wrapped for kinds
    /// 1 to 3 and as the kind 4 EIP-712 struct.
    function configStructOf(ConfigOp memory op) internal pure returns (bytes32) {
        EUpdate memory u = op.u;
        return CurveRef.configStructHash(op.updateNonce, u.op, u.index, op.subject, u.newSalt);
    }

    /// @notice The possession signature of `op` by key `sk` of `kind` for `account`.
    function signCandidate(address account, ConfigOp memory op, uint8 kind, uint256 sk)
        internal
        pure
        returns (ESig memory)
    {
        return CurveSigner.signStruct(kind, sk, account, configStructOf(op));
    }

    /// @notice SEL_CONFIG || UpdateBlock.
    function encodeConfig(ConfigOp memory op) internal pure returns (bytes memory) {
        return GlauxEncoder.opConfig(op.u);
    }

    function configLayout(EUpdate memory u) internal pure returns (ConfigLayout memory l) {
        l.opening = openingLayout(u.opening, SELECTOR_LEN);
        l.sig0 = sigLayout(u.sig0, l.opening.end);
        l.sig1 = sigLayout(u.sig1, l.sig0.end);
        l.opAt = l.sig1.end;
        l.indexAt = l.opAt + 1;
        l.pqRootAt = l.indexAt + 1;
        l.oldSaltAt = l.pqRootAt + 32;
        l.newSaltAt = l.oldSaltAt + 32;
        l.tailAt = l.newSaltAt + 32;
        if (u.op == GlauxEncoder.REPLACE || u.op == GlauxEncoder.ADD) {
            l.newKindAt = l.tailAt;
            l.newKeyAt = l.tailAt + 1;
            l.newSig = sigLayout(u.newSig, l.newKeyAt + u.newKey.length);
            l.end = l.newSig.end;
        } else {
            l.newKindAt = l.tailAt;
            l.newKeyAt = l.tailAt;
            l.newSig = SigLayout(l.tailAt, l.tailAt, l.tailAt, l.tailAt, l.tailAt, l.tailAt, l.tailAt, l.tailAt);
            l.end = l.tailAt + GlauxEncoder.updateTail(u).length;
        }
    }

    // ------------------------------------------------------------------------------------------------ layouts

    function openingLayout(EOpening memory e, uint256 at) internal pure returns (OpeningLayout memory l) {
        l.hdrAt = at;
        uint256 p = at + 1;
        for (uint256 j = 0; j < e.n; j++) {
            l.slotAt[j] = p;
            if (j == e.i0) p += 1 + GlauxEncoder.keyLen(e.kind0);
            else if (j == e.i1) p += 1 + GlauxEncoder.keyLen(e.kind1);
            else p += 32;
        }
        l.xAt = p;
        l.end = p + 32;
    }

    function sigLayout(ESig memory s, uint256 at) internal pure returns (SigLayout memory l) {
        l.at = at;
        l.adLenAt = at;
        l.adAt = at;
        l.cfLenAt = at;
        l.fieldsAt = at;
        l.rAt = at;
        if (s.kind == 2) {
            l.adAt = at + 1;
            l.cfLenAt = l.adAt + s.authenticatorData.length;
            l.fieldsAt = l.cfLenAt + 2;
            l.rAt = l.fieldsAt + s.fields.length;
        }
        l.sAt = l.rAt + 32;
        l.end = l.sAt + 32;
    }

    function callsLayout(ECall[] memory cs, uint256 at) internal pure returns (CallsLayout memory l) {
        l.countAt = at;
        l.toAt = new uint256[](cs.length);
        l.vlenAt = new uint256[](cs.length);
        l.valueAt = new uint256[](cs.length);
        l.dlenAt = new uint256[](cs.length);
        l.dataAt = new uint256[](cs.length);
        uint256 p = at + 1;
        for (uint256 i = 0; i < cs.length; i++) {
            l.toAt[i] = p;
            l.vlenAt[i] = p + 20;
            l.valueAt[i] = p + 21;
            l.dlenAt[i] = l.valueAt[i] + GlauxEncoder.valueBytes(cs[i].value).length + 4;
            l.dataAt[i] = l.dlenAt[i] + 3;
            p = l.dataAt[i] + cs[i].data.length;
        }
        l.end = p;
    }

    // ------------------------------------------------------------------------------------------ byte mutations

    /// @notice A copy of `b` with byte `i` XOR `mask`.
    function xorByte(bytes memory b, uint256 i, uint8 mask) internal pure returns (bytes memory out) {
        out = bytes.concat(b);
        out[i] = bytes1(uint8(out[i]) ^ mask);
    }

    /// @notice `b` followed by one byte `v`.
    function appendByte(bytes memory b, uint8 v) internal pure returns (bytes memory) {
        return abi.encodePacked(b, v);
    }

    /// @notice The 32 bytes of `b` at offset `at`.
    function wordAt(bytes memory b, uint256 at) internal pure returns (bytes32 w) {
        require(at + 32 <= b.length, "CurveOps: word out of range");
        assembly ("memory-safe") {
            w := mload(add(add(b, 32), at))
        }
    }
}

/// @notice Base of the curve spend and configuration tests. Installs Nick, the P-256 software verifier and the
/// account implementation at fixed addresses, creates accounts as real clones via Nick at create2(c), injects the
/// ANCHORED and ROTATED pre-state, and gives state, log and storage-access helpers.
abstract contract CurveFixture is Test {
    address internal constant IMPL = address(uint160(0xA001));
    address internal constant ENTRY = address(uint160(0xA002));
    address internal constant P256_SOFT = 0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3;
    address internal constant SLH_VERIFIER = 0x8E54Ce06A80620061bf0c54251F5F888b800CAf9;

    address internal constant CHECKS = 0xD09dfd9DAEF8A1c6b89b54c759351913917D3a2d;
    address internal constant COLD = 0x3b7A0Ba150d21F5081Ad382E325D26a9536882da;

    string internal constant ACCOUNT_ARTIFACT = "GlauxAccount.sol:GlauxAccount";
    string internal constant P256_ARTIFACT = "P256Verifier.sol:P256Verifier";

    uint256 internal constant FIXTURE_CHAIN_ID = 1;
    uint256 internal constant FIXTURE_TIMESTAMP = 1_000_000;
    uint40 internal constant DEFAULT_VALID_UNTIL = 2_000_000;

    /// @dev Fails when the account artifact does not exist, so that no test passes against a clone that delegates to
    /// an address without code.
    function setUp() public virtual {
        _installCurveEnvironment();
        _installNick();
        deployCodeTo("GlauxSlhVerifier.sol:GlauxSlhVerifier", SLH_VERIFIER);
        _installP256Soft();
        _installImplementation();
    }

    function _installCurveEnvironment() internal {
        vm.chainId(FIXTURE_CHAIN_ID);
        vm.warp(FIXTURE_TIMESTAMP);
    }

    function _installNick() internal {
        vm.etch(NICK, CurveRef.NICK_RUNTIME);
    }

    function _installP256Soft() internal {
        deployCodeTo(P256_ARTIFACT, P256_SOFT);
    }

    function _installImplementation() internal {
        deployCodeTo("GlauxChecks.sol:GlauxChecks", abi.encode(P256_SOFT, SLH_VERIFIER), CHECKS);
        deployCodeTo("GlauxCold.sol:GlauxCold", abi.encode(P256_SOFT, CHECKS), COLD);
        deployCodeTo(ACCOUNT_ARTIFACT, abi.encode(P256_SOFT, COLD, CHECKS), IMPL);
    }

    // ------------------------------------------------------------------------------------------------ accounts

    /// @notice Creates the clone of IMPL via Nick with salt c, checks its address and code, then stores
    /// STATE_SLOT = anchoredState(spec.nonce, spec.updateNonce, c) and PQ_ROOT_SLOT = pqRoot.
    function _createAccount(AccountSpec memory s) internal returns (Acct memory a) {
        a = CurveModel.build(s, IMPL);
        (bool ok, bytes memory ret) = NICK.call(abi.encodePacked(a.c, CurveRef.cloneInitCode(IMPL)));
        assertTrue(ok, "fixture: Nick CREATE2 of the clone failed");
        assertEq(ret.length, 20, "fixture: Nick returned no address");
        assertEq(address(bytes20(ret)), a.addr, "fixture: clone not at create2(c)");
        assertEq(a.addr.code, CurveRef.cloneRuntime(IMPL), "fixture: clone runtime differs");
        vm.store(a.addr, bytes32(STATE_SLOT), bytes32(CurveRef.anchoredState(s.nonce, s.updateNonce, a.c)));
        vm.store(a.addr, bytes32(PQ_ROOT_SLOT), a.pqRoot);
    }

    function _account3(bytes32 seed, uint8 k0, uint8 k1, uint8 k2) internal returns (Acct memory) {
        return _createAccount(CurveModel.defaultSpec(seed, 3, [k0, k1, k2, uint8(0)]));
    }

    function _account4(bytes32 seed, uint8 k0, uint8 k1, uint8 k2, uint8 k3) internal returns (Acct memory) {
        return _createAccount(CurveModel.defaultSpec(seed, 4, [k0, k1, k2, k3]));
    }

    // ---------------------------------------------------------------------------------------------- operations

    /// @notice A valid spend for the current on-chain nonce, block.chainid and DEFAULT_VALID_UNTIL.
    function _spendOp(Acct memory a, uint8 i0, uint8 i1, ECall[] memory cs) internal view returns (SpendOp memory) {
        uint64 nonce = _nonce(a.addr);
        return CurveOps.spend(a, i0, i1, DEFAULT_VALID_UNTIL, cs, nonce, block.chainid);
    }

    /// @notice A valid REPLACE for the current on-chain updateNonce.
    function _replaceOp(Acct memory a, uint8 i0, uint8 i1, uint8 index, uint8 newKind, uint256 newSk, bytes32 newSalt)
        internal
        view
        returns (ConfigOp memory)
    {
        uint16 current = _updateNonce(a.addr);
        return CurveOps.replace(a, i0, i1, index, newKind, newSk, newSalt, current);
    }

    /// @notice A valid ADD (slot 3) for the current on-chain updateNonce.
    function _addOp(Acct memory a, uint8 i0, uint8 i1, uint8 newKind, uint256 newSk, bytes32 newSalt)
        internal
        view
        returns (ConfigOp memory)
    {
        uint16 current = _updateNonce(a.addr);
        return CurveOps.add(a, i0, i1, newKind, newSk, newSalt, current);
    }

    /// @notice A valid REMOVE (slot 3) for the current on-chain updateNonce.
    function _removeOp(Acct memory a, uint8 i0, uint8 i1, bytes32 newSalt) internal view returns (ConfigOp memory) {
        return CurveOps.remove(a, i0, i1, newSalt, _updateNonce(a.addr));
    }

    function _spendCalldata(SpendOp memory op) internal pure returns (bytes memory) {
        return CurveOps.encodeSpend(op);
    }

    function _configCalldata(ConfigOp memory op) internal pure returns (bytes memory) {
        return CurveOps.encodeConfig(op);
    }

    /// @notice Calls `target` with `value` and `data`; the call must succeed. Returns the returndata. The call runs
    /// under its own state diff, noted for the log checks (`_noteLogFrames`).
    /// @dev State diff recordings do not nest: a caller that has its own diff open uses `_callOkInDiff` and then
    /// `_stopAndNoteLogFrames` instead.
    function _callOk(address target, uint256 value, bytes memory data) internal returns (bytes memory ret) {
        vm.startStateDiffRecording();
        ret = _callOkInDiff(target, value, data);
        uint256 mark;
        assembly ("memory-safe") {
            mark := mload(0x40)
        }
        _noteLogFrames(vm.stopAndReturnStateDiff());
        // The diff is only needed for the note: release its memory, which loops of calls would otherwise pile up.
        assembly ("memory-safe") {
            mstore(0x40, mark)
        }
    }

    /// @notice `_callOk` without a state diff of its own, for a caller whose state diff is already open. Before the
    /// account logs of the call are read, the caller ends its diff with `_stopAndNoteLogFrames`.
    function _callOkInDiff(address target, uint256 value, bytes memory data) internal returns (bytes memory ret) {
        bool ok;
        (ok, ret) = target.call{value: value}(data);
        if (!ok) {
            emit log_named_bytes("unexpected revert data", ret);
            assertTrue(false, "fixture: call reverted, success was expected");
        }
    }

    /// @notice The call must revert with exactly `err` (no trailing byte).
    function _expectRevert(address target, uint256 value, bytes memory data, bytes memory err) internal {
        Expect.expectRevertExact(target, value, data, err);
    }

    // ------------------------------------------------------------------------------------------- error bytes

    function errBadState() internal pure returns (bytes memory) {
        return abi.encodeWithSelector(BadState.selector);
    }

    function errBadEncoding() internal pure returns (bytes memory) {
        return abi.encodeWithSelector(BadEncoding.selector);
    }

    function errBadConfig() internal pure returns (bytes memory) {
        return abi.encodeWithSelector(BadConfig.selector);
    }

    function errBadAuth() internal pure returns (bytes memory) {
        return abi.encodeWithSelector(BadAuth.selector);
    }

    function errExpired() internal pure returns (bytes memory) {
        return abi.encodeWithSelector(Expired.selector);
    }

    function errOverflow() internal pure returns (bytes memory) {
        return abi.encodeWithSelector(Overflow.selector);
    }

    function errDuplicate() internal pure returns (bytes memory) {
        return abi.encodeWithSelector(Duplicate.selector);
    }

    function errNoModule() internal pure returns (bytes memory) {
        return abi.encodeWithSelector(NoModule.selector);
    }

    // --------------------------------------------------------------------------------------------- state word

    function _state(address account) internal view returns (uint256) {
        return uint256(vm.load(account, bytes32(STATE_SLOT)));
    }

    function _setState(address account, uint256 st) internal {
        vm.store(account, bytes32(STATE_SLOT), bytes32(st));
    }

    function _nonce(address account) internal view returns (uint64) {
        return CurveRef.nonceOf(_state(account));
    }

    function _updateNonce(address account) internal view returns (uint16) {
        return CurveRef.updateNonceOf(_state(account));
    }

    function _flags(address account) internal view returns (uint256) {
        return CurveRef.flagsOf(_state(account));
    }

    function _commitmentHigh(address account) internal view returns (uint256) {
        return CurveRef.commitmentHighOf(_state(account));
    }

    function _pqRootStored(address account) internal view returns (bytes32) {
        return vm.load(account, bytes32(PQ_ROOT_SLOT));
    }

    function _setNonce(address account, uint64 nonce) internal {
        _setState(account, CurveRef.withNonce(_state(account), nonce));
    }

    function _setUpdateNonce(address account, uint16 updateNonce) internal {
        _setState(account, CurveRef.withUpdateNonce(_state(account), updateNonce));
    }

    /// @notice Sets or clears the state bits of `bit` (for example LOCK or MODE_PQ | UPGRADED), nothing else.
    function _setFlag(address account, uint256 bit, bool on) internal {
        uint256 st = _state(account);
        _setState(account, on ? st | bit : st & ~bit);
    }

    function _setPqRoot(address account, bytes32 root) internal {
        vm.store(account, bytes32(PQ_ROOT_SLOT), root);
    }

    // ---------------------------------------------------------------------------------------------- snapshots

    function _snap(address account) internal view returns (AccountSnap memory s) {
        s.state = _state(account);
        s.pqRoot = _pqRootStored(account);
        s.balance = account.balance;
        s.codeHash = account.codehash;
    }

    /// @notice State word, PQ root, balance and code of `account` equal the snapshot (no partial effect).
    function _assertUnchanged(address account, AccountSnap memory s) internal view {
        assertEq(_state(account), s.state, "unchanged: state word");
        assertEq(_pqRootStored(account), s.pqRoot, "unchanged: PQ root");
        assertEq(account.balance, s.balance, "unchanged: balance");
        assertEq(account.codehash, s.codeHash, "unchanged: code");
    }

    // ---------------------------------------------------------------------------------------------------- logs

    // Foundry keeps in the log recording the logs of frames that reverted. A log of the account read there may come
    // from a subframe that reverted while the observed call succeeded, so an "emitted" check could pass on a log that
    // was never committed. Every read of recorded logs (`_recordedLogs`) therefore requires the state diff of the
    // recorded calls, noted with `_noteLogFrames`, and fails when that diff holds a reverted frame that could have
    // emitted a log as the account: a DELEGATECALL or CALLCODE anywhere, or a CALL or CREATE to the account.

    /// @dev Number of the current log recording: bumped by `_recordLogs` and by every `_recordedLogs`, so that the
    /// notes of an earlier recording never count for a later one.
    uint256 private logFramesRecording;
    /// @dev The recording in which a state diff was last noted.
    uint256 private logFramesNotedIn;
    /// @dev The recording in which a noted diff held a reverted DELEGATECALL or CALLCODE.
    uint256 private logFramesDelegationRevertedIn;
    /// @dev Per address: the recording in which a noted diff held a reverted CALL or CREATE to that address.
    mapping(address => uint256) private logFramesCallRevertedIn;

    /// @notice Starts a log recording (vm.recordLogs) and forgets the notes of earlier recordings.
    function _recordLogs() internal {
        vm.recordLogs();
        logFramesRecording++;
    }

    /// @notice Notes the state diff of a call made since `_recordLogs`: its reverted frames that could have emitted
    /// logs as some account.
    function _noteLogFrames(VmSafe.AccountAccess[] memory diff) internal {
        uint256 r = logFramesRecording;
        for (uint256 i = 0; i < diff.length; i++) {
            VmSafe.AccountAccess memory x = diff[i];
            if (!x.reverted) continue;
            if (x.kind == VmSafe.AccountAccessKind.DelegateCall || x.kind == VmSafe.AccountAccessKind.CallCode) {
                logFramesDelegationRevertedIn = r;
            } else if (x.kind == VmSafe.AccountAccessKind.Call || x.kind == VmSafe.AccountAccessKind.Create) {
                logFramesCallRevertedIn[x.account] = r;
            }
        }
        logFramesNotedIn = r;
    }

    /// @notice Ends the state diff opened by the caller, notes it (`_noteLogFrames`) and returns it.
    function _stopAndNoteLogFrames() internal returns (VmSafe.AccountAccess[] memory diff) {
        diff = vm.stopAndReturnStateDiff();
        _noteLogFrames(diff);
    }

    /// @notice Every log recorded since `_recordLogs`; consumes the recording. Fails unless a state diff of the
    /// recorded calls was noted and none of the noted diffs holds a reverted frame that could have emitted a log as
    /// `account`.
    function _recordedLogs(address account) internal returns (Vm.Log[] memory) {
        uint256 r = logFramesRecording;
        assertTrue(r != 0 && logFramesNotedIn == r, "logs: no state diff noted for the recorded calls");
        assertTrue(
            logFramesDelegationRevertedIn != r, "logs: a reverted DELEGATECALL or CALLCODE may have emitted the logs"
        );
        assertTrue(logFramesCallRevertedIn[account] != r, "logs: a reverted call to the account may have emitted logs");
        logFramesRecording = r + 1;
        return vm.getRecordedLogs();
    }

    /// @notice The logs emitted by `account` among those recorded since `_recordLogs`; consumes the recording and
    /// applies the reverted-frame check of `_recordedLogs`.
    function _accountLogs(address account) internal returns (Vm.Log[] memory out) {
        Vm.Log[] memory all = _recordedLogs(account);
        uint256 k;
        for (uint256 i = 0; i < all.length; i++) {
            if (all[i].emitter == account) k++;
        }
        out = new Vm.Log[](k);
        k = 0;
        for (uint256 i = 0; i < all.length; i++) {
            if (all[i].emitter == account) out[k++] = all[i];
        }
    }

    /// @notice `l` is the anonymous LOG1 of Executed(d): one topic equal to d, empty data.
    function _assertExecutedLog(Vm.Log memory l, bytes32 d) internal pure {
        assertEq(l.topics.length, 1, "Executed: not a LOG1");
        assertEq(l.topics[0], d, "Executed: topic is not the digest");
        assertEq(l.data.length, 0, "Executed: data not empty");
    }

    /// @notice `l` is KeyChanged(updateNonce, op, index, subject, newSalt) with no indexed field.
    function _assertKeyChangedLog(
        Vm.Log memory l,
        uint16 updateNonce,
        uint8 op,
        uint8 index,
        bytes32 subject,
        bytes32 newSalt
    ) internal pure {
        assertEq(l.topics.length, 1, "KeyChanged: topic count");
        assertEq(l.topics[0], KeyChanged.selector, "KeyChanged: event signature");
        assertEq(l.data, abi.encode(updateNonce, op, index, subject, newSalt), "KeyChanged: data");
    }

    /// @notice After `_recordLogs` and the noted calls: `account` emitted exactly one log, Executed(d).
    function _expectExecuted(address account, bytes32 d) internal {
        Vm.Log[] memory logs = _accountLogs(account);
        assertEq(logs.length, 1, "Executed: account log count");
        _assertExecutedLog(logs[0], d);
    }

    /// @notice After `_recordLogs` and the noted calls: `account` emitted KeyChanged of `op`, followed by Discover(subject)
    /// when `op` is REPLACE or ADD.
    function _expectKeyChanged(address account, ConfigOp memory op) internal {
        Vm.Log[] memory logs = _accountLogs(account);
        bool emitsDiscover = op.u.op == GlauxEncoder.REPLACE || op.u.op == GlauxEncoder.ADD;
        assertEq(logs.length, emitsDiscover ? 2 : 1, "KeyChanged: account log count");
        _assertKeyChangedLog(logs[0], op.updateNonce, op.u.op, op.u.index, op.subject, op.u.newSalt);
        if (emitsDiscover) {
            assertEq(logs[1].topics.length, 2, "Discover: topic count");
            assertEq(logs[1].topics[0], keccak256("Discover(bytes32)"), "Discover: topic0");
            assertEq(logs[1].topics[1], op.subject, "Discover: slotHash");
            assertEq(logs[1].data.length, 0, "Discover: empty data");
        }
    }

    /// @notice After `_recordLogs` and the noted calls: `account` emitted nothing.
    /// @dev Not valid after a reverted call: the log recorder keeps the logs of reverted frames, so a conforming
    /// account that emits and then reverts would fail it (`_recordedLogs` refuses such a recording). A rejection is
    /// checked on revert data and state instead.
    function _expectNoAccountLogs(address account) internal {
        assertEq(_accountLogs(account).length, 0, "account emitted a log");
    }

    // ------------------------------------------------------------------------------------------ storage access

    /// @notice Starts recording storage reads and writes (vm.record); read them with `_accountAccesses`.
    function _recordAccesses() internal {
        vm.record();
    }

    /// @notice Storage slots of `account` read and written since `_recordAccesses` (an SSTORE also counts as a read).
    function _accountAccesses(address account) internal view returns (bytes32[] memory reads, bytes32[] memory writes) {
        return vm.accesses(account);
    }

    /// @notice Every entry of `slots` equals `allowed`.
    function _assertSlotsOnly(bytes32[] memory slots, bytes32 allowed, string memory what) internal pure {
        for (uint256 i = 0; i < slots.length; i++) {
            assertEq(slots[i], allowed, what);
        }
    }

    /// @notice Since `_recordAccesses`, `account` read and wrote STATE_SLOT only, and wrote it at least once.
    function _assertOnlyStateSlotTouched(address account) internal view {
        (bytes32[] memory reads, bytes32[] memory writes) = _accountAccesses(account);
        assertGt(writes.length, 0, "access: no write");
        _assertSlotsOnly(reads, bytes32(STATE_SLOT), "access: read outside STATE_SLOT");
        _assertSlotsOnly(writes, bytes32(STATE_SLOT), "access: write outside STATE_SLOT");
    }

    /// @notice Since `_recordAccesses`, `account` wrote no storage slot.
    function _assertNoWrites(address account) internal view {
        (, bytes32[] memory writes) = _accountAccesses(account);
        assertEq(writes.length, 0, "access: unexpected write");
    }
}

/// @notice The functions of the ERC-20 fixture (test/base/fixtures/Erc20Fixture.sol) that the curve tests use.
interface ICurveTokenFixture {
    function transfer(address to, uint256 amount) external returns (bool);

    function approve(address spender, uint256 amount) external returns (bool);

    function balanceOf(address holder) external view returns (uint256);

    function allowance(address owner, address spender) external view returns (uint256);

    function fixtureSetBalance(address holder, uint256 amount) external;

    function fixtureSetAllowance(address owner, address spender, uint256 amount) external;
}

/// @dev The external state of one account that a rejection must leave unchanged (plan C.4): the ERC-20 balances of
/// the account, of the token sink and of the token spender, the allowance of the account to the token spender, and
/// the ETH balances of the watched addresses.
struct ExternalSnap {
    address account;
    uint256 accountTokens;
    uint256 sinkTokens;
    uint256 spenderTokens;
    uint256 allowance;
    address[] ethHolders;
    uint256[] ethBalances;
}

/// @dev What the ERC-20 calls of a batch do when the batch runs: `approvals` approve calls to TOKEN_SPENDER, the last
/// one for `approved`, and `transfers` transfer calls to TOKEN_SINK for `sent` in total.
struct TokenEffects {
    uint256 approvals;
    uint256 transfers;
    uint256 approved;
    uint256 sent;
}

/// @notice The curve fixture plus the ERC-20 fixture at TOKEN: the external state of plan C.4 for spend batches
/// (balances and allowance), its snapshot and comparison, and the storage check of a rejected call from the state diff.
abstract contract CurveTokenWorld is CurveFixture {
    address internal constant TOKEN = address(uint160(0xC001));
    string internal constant ERC20_ARTIFACT = "Erc20Fixture.sol:Erc20Fixture";
    address internal constant TOKEN_SINK = address(uint160(uint256(keccak256("glaux.test.curve.token-sink"))));
    address internal constant TOKEN_SPENDER = address(uint160(uint256(keccak256("glaux.test.curve.token-spender"))));
    uint256 internal constant TOKEN_FUND = 1_000_000 ether;
    uint256 internal constant TOKEN_SENT = 3 ether;
    uint256 internal constant TOKEN_APPROVED = 5 ether;
    /// @dev Allowance set before every rejection. No batch approves this amount, so an approve that ran and was not
    /// undone would show in the comparison.
    uint256 internal constant ALLOWANCE_BEFORE = 7;

    bytes4 internal constant SEL_TOKEN_APPROVE = ICurveTokenFixture.approve.selector;
    bytes4 internal constant SEL_TOKEN_TRANSFER = ICurveTokenFixture.transfer.selector;

    function setUp() public virtual override {
        super.setUp();
        _installToken();
    }

    /// @notice Deploys the ERC-20 fixture at TOKEN by artifact name; this contract is its admin.
    function _installToken() internal {
        deployCodeTo(ERC20_ARTIFACT, TOKEN);
        assertGt(TOKEN.code.length, 0, "fixture: no ERC-20 fixture at TOKEN");
    }

    function _token() internal pure returns (ICurveTokenFixture) {
        return ICurveTokenFixture(TOKEN);
    }

    /// @notice Gives `account` TOKEN_FUND tokens and an allowance of ALLOWANCE_BEFORE to TOKEN_SPENDER.
    function _fundTokens(address account) internal {
        _token().fixtureSetBalance(account, TOKEN_FUND);
        _armAllowance(account);
    }

    /// @notice Sets the allowance of `account` to TOKEN_SPENDER back to ALLOWANCE_BEFORE.
    function _armAllowance(address account) internal {
        _token().fixtureSetAllowance(account, TOKEN_SPENDER, ALLOWANCE_BEFORE);
    }

    // ------------------------------------------------------------------------------------------ token calls

    /// @notice approve(TOKEN_SPENDER, TOKEN_APPROVED) and transfer(TOKEN_SINK, TOKEN_SENT) on TOKEN, value 0.
    function _tokenCalls() internal pure returns (ECall[] memory cs) {
        cs = new ECall[](2);
        cs[0] = ECall(TOKEN, 0, 1_000_000, abi.encodeCall(ICurveTokenFixture.approve, (TOKEN_SPENDER, TOKEN_APPROVED)));
        cs[1] = ECall(TOKEN, 0, 1_000_000, abi.encodeCall(ICurveTokenFixture.transfer, (TOKEN_SINK, TOKEN_SENT)));
    }

    /// @notice `cs` followed by the two calls of `_tokenCalls`.
    function _withTokenCalls(ECall[] memory cs) internal pure returns (ECall[] memory out) {
        ECall[] memory t = _tokenCalls();
        out = new ECall[](cs.length + t.length);
        for (uint256 i = 0; i < cs.length; i++) {
            out[i] = cs[i];
        }
        for (uint256 i = 0; i < t.length; i++) {
            out[cs.length + i] = t[i];
        }
    }

    /// @notice The effects of the approve and transfer calls of `cs` on TOKEN. Any other call to TOKEN is refused, so
    /// that the expectation never misses a token effect.
    function _tokenEffects(ECall[] memory cs) internal pure returns (TokenEffects memory e) {
        for (uint256 i = 0; i < cs.length; i++) {
            if (cs[i].to != TOKEN) continue;
            bytes memory d = cs[i].data;
            require(d.length == 68 && cs[i].value == 0, "CurveTokenWorld: unmodelled token call");
            bytes4 sel = bytes4(CurveOps.wordAt(d, 0));
            address who = address(uint160(uint256(CurveOps.wordAt(d, 4))));
            uint256 amount = uint256(CurveOps.wordAt(d, 36));
            if (sel == SEL_TOKEN_APPROVE) {
                require(who == TOKEN_SPENDER, "CurveTokenWorld: approve to another spender");
                e.approvals++;
                e.approved = amount;
            } else {
                require(sel == SEL_TOKEN_TRANSFER && who == TOKEN_SINK, "CurveTokenWorld: unmodelled token call");
                e.transfers++;
                e.sent += amount;
            }
        }
    }

    // ------------------------------------------------------------------------------------- external state

    function _externalSnap(address account, address[] memory ethHolders) internal view returns (ExternalSnap memory s) {
        s.account = account;
        s.accountTokens = _token().balanceOf(account);
        s.sinkTokens = _token().balanceOf(TOKEN_SINK);
        s.spenderTokens = _token().balanceOf(TOKEN_SPENDER);
        s.allowance = _token().allowance(account, TOKEN_SPENDER);
        s.ethHolders = ethHolders;
        s.ethBalances = new uint256[](ethHolders.length);
        for (uint256 i = 0; i < ethHolders.length; i++) {
            s.ethBalances[i] = ethHolders[i].balance;
        }
    }

    /// @notice The first difference between the snapshot and the current external state, or "" when there is none.
    function _externalDiff(ExternalSnap memory s) internal view returns (string memory) {
        if (_token().balanceOf(s.account) != s.accountTokens) return "external: account token balance";
        if (_token().balanceOf(TOKEN_SINK) != s.sinkTokens) return "external: sink token balance";
        if (_token().balanceOf(TOKEN_SPENDER) != s.spenderTokens) return "external: spender token balance";
        if (_token().allowance(s.account, TOKEN_SPENDER) != s.allowance) return "external: allowance";
        for (uint256 i = 0; i < s.ethHolders.length; i++) {
            if (s.ethHolders[i].balance != s.ethBalances[i]) {
                return string.concat("external: ETH balance of ", vm.toString(s.ethHolders[i]));
            }
        }
        return "";
    }

    /// @notice Token balances, allowance and watched ETH balances equal the snapshot.
    function _assertExternalUnchanged(ExternalSnap memory s) internal view {
        string memory diff = _externalDiff(s);
        assertEq(bytes(diff).length, 0, diff);
    }

    /// @notice After a successful batch `cs`: the account sent exactly the transferred tokens to TOKEN_SINK, the
    /// spender's balance is unchanged, and the allowance is the last approved amount (or unchanged without approve).
    function _assertTokenEffects(ExternalSnap memory before, ECall[] memory cs)
        internal
        view
        returns (TokenEffects memory e)
    {
        e = _tokenEffects(cs);
        assertEq(_token().balanceOf(before.account), before.accountTokens - e.sent, "token: account balance");
        assertEq(_token().balanceOf(TOKEN_SINK), before.sinkTokens + e.sent, "token: sink balance");
        assertEq(_token().balanceOf(TOKEN_SPENDER), before.spenderTokens, "token: spender balance");
        assertEq(
            _token().allowance(before.account, TOKEN_SPENDER),
            e.approvals > 0 ? e.approved : before.allowance,
            "token: allowance"
        );
    }

    // --------------------------------------------------------------------------------- rejected storage

    /// @notice The call reverts with exactly `err`, and the state diff of the call shows no effect on the storage of
    /// `account`: every write was reverted and every slot written holds the value it had before the call.
    function _expectRevertNoStorageEffect(address account, uint256 value, bytes memory cd, bytes memory err) internal {
        vm.startStateDiffRecording();
        _expectRevert(account, value, cd, err);
        _assertNoStorageEffect(vm.stopAndReturnStateDiff(), account);
    }

    /// @notice In `acc`, every storage write attributed to `account` is reverted, and each slot it wrote now holds the
    /// value of its first access in `acc`. Returns the number of such writes.
    function _assertNoStorageEffect(VmSafe.AccountAccess[] memory acc, address account)
        internal
        view
        returns (uint256 writes)
    {
        for (uint256 i = 0; i < acc.length; i++) {
            VmSafe.StorageAccess[] memory sa = acc[i].storageAccesses;
            for (uint256 j = 0; j < sa.length; j++) {
                if (sa[j].account != account || !sa[j].isWrite) continue;
                writes++;
                assertTrue(sa[j].reverted, "rejected: account storage write not reverted");
                assertEq(
                    vm.load(account, sa[j].slot),
                    _firstValue(acc, account, sa[j].slot),
                    "rejected: account storage slot changed"
                );
            }
        }
    }

    /// @notice The value of `slot` of `account` before its first access in `acc`.
    function _firstValue(VmSafe.AccountAccess[] memory acc, address account, bytes32 slot)
        internal
        pure
        returns (bytes32)
    {
        for (uint256 i = 0; i < acc.length; i++) {
            VmSafe.StorageAccess[] memory sa = acc[i].storageAccesses;
            for (uint256 j = 0; j < sa.length; j++) {
                if (sa[j].account == account && sa[j].slot == slot) return sa[j].previousValue;
            }
        }
        revert("CurveTokenWorld: slot never accessed");
    }

    function _expectPreAuthReject(address account, uint256 value, bytes memory cd, bytes memory err) internal {
        uint256 freePtr;
        assembly ("memory-safe") {
            freePtr := mload(0x40)
        }

        _armAllowance(account);
        AccountSnap memory before = _snap(account);
        address[] memory watched = new address[](1);
        watched[0] = address(this);
        ExternalSnap memory externalBefore = _externalSnap(account, watched);

        vm.startStateDiffRecording();
        _expectRevert(account, value, cd, err);
        VmSafe.AccountAccess[] memory acc = vm.stopAndReturnStateDiff();

        _assertUnchanged(account, before);
        _assertExternalUnchanged(externalBefore);
        _assertNoStorageEffect(acc, account);

        uint256 delegates;
        CoreFrames.Frames memory core = CoreFrames.frames(acc, account);
        for (uint256 i = 0; i < acc.length; i++) {
            VmSafe.AccountAccess memory x = acc[i];
            // The jump of I to R and the delegation serving R's initHash() read are inside the core: CoreFrames
            // proves their shape below (spec §5.1, lines 1365-1366 and 1421-1422). Every other one is the clone's.
            if (x.kind == VmSafe.AccountAccessKind.DelegateCall && !CoreFrames.isCoreDelegation(core, acc, i)) {
                assertEq(x.account, IMPL, "rejected: unexpected delegation");
                assertEq(x.accessor, address(this), "rejected: delegate caller");
                delegates++;
            }
            assertTrue(x.kind != VmSafe.AccountAccessKind.CallCode, "rejected: CALLCODE");
            bool callKind = x.kind == VmSafe.AccountAccessKind.Call || x.kind == VmSafe.AccountAccessKind.StaticCall;
            if (!callKind || x.accessor != account || !CoreFrames.byAccountFrame(core, i)) continue;

            uint160 target = uint160(x.account);
            bool verifier = (target >= 1 && target <= 0x11) || target == 0x100 || x.account == P256_SOFT;
            assertTrue(verifier, "rejected: application call before authorization");
        }
        // R and C: closed call lists, one jump per operation, for the closed list only (spec §5.1, lines 1372-1388,
        // 1410-1415; C: lines 1262-1263).
        CoreFrames.checkOperation(acc, core);
        assertEq(delegates, 1, "rejected: delegate count");

        assembly ("memory-safe") {
            mstore(0x40, freePtr)
        }
    }

    function spendVote(address account, SpendOp memory op) internal pure returns (VoteOp memory) {
        return CurveOps.spendVote(account, op);
    }

    function configVote(address account, ConfigOp memory op) internal pure returns (VoteOp memory) {
        return CurveOps.configVote(account, op);
    }

    function configStructOf(ConfigOp memory op) internal pure returns (bytes32) {
        return CurveOps.configStructOf(op);
    }

    function signCandidate(address account, ConfigOp memory op, uint8 kind, uint256 sk)
        internal
        pure
        returns (ESig memory)
    {
        return CurveOps.signCandidate(account, op, kind, sk);
    }
}
