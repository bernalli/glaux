// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {openingVote} from "../lib/Vote.sol";
import {CoreFrames} from "../lib/CoreFrames.sol";
import {Test} from "forge-std/Test.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {EPqSig, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {CurveSigner} from "../spend/CurveSigner.sol";
import {AccountSpec, Acct, ConfigOp, SpendOp, CurveRef, CurveModel, CurveOps} from "../spend/CurveFixture.sol";
import {
    ReserveRequest,
    ReserveOp,
    ReserveLayout,
    ReserveVerdict,
    ReserveRef,
    ReserveOps,
    BindingSlhVerifierDouble,
    InitReserveFixture
} from "./InitReserveFixture.sol";
import {
    UPDATE_NONCE_MAX,
    EPOCH_MAX,
    MODE_PQ,
    LOCK,
    UPGRADED,
    ANCHORED,
    SLH_SIG_LEN,
    KIND_P256_RAW,
    KIND_P256_WEBAUTHN,
    KIND_SECP256K1_RAW,
    KIND_SECP256K1_EIP712
} from "../../src/lib/GlauxConstants.sol";

// Blind tests of SEL_CONFIG with op 4 (INIT_RESERVE, spec 6.2 and 7.4) by CONFIG step:
// steps 1-7 on op 4 blocks, every sub-step of step 8 (8a-8g), 10, 10b, 11, 12b, 13, the step 14 effects, the add-only
// state rules (S-17; I-04; I-07; for op 4), and order pairs
// whose expected error would change if two checks ran in the other order.
//
// Every negative starts from a valid block on the injected ANCHORED | ROTATED state, changes one logical field
// (re-signed when the field is signed), and asserts the exact revert data; the state word, PQ root, balance and code
// of the account, its ERC-20 balance and allowance at TOKEN and the watched ETH balances stay unchanged, no storage
// write is kept, and the account made no call other than to verifiers and precompiles (SLH_VERIFIER by STATICCALL
// only). Rejections assert no logs: the log recorder keeps the logs of reverted frames.
//
// Proofs use the provisional proof layout and the binding verifier double of InitReserveFixture.sol, a declared test
// double that accepts only the binding tag: they check the order of the checks and the values bound into each proof
// digest, not possession and not PQ security (the real verifier path: see BindingSlhVerifierDouble).

/// @notice Shared helpers of the op 4 tests: signing pairs, armed defects, and fixed key material.
abstract contract ConfigInitReserveBase is InitReserveFixture {
    uint16 internal constant UN_MAX = uint16(UPDATE_NONCE_MAX);
    uint32 internal constant EPOCH_TOP = uint32(EPOCH_MAX);
    address internal constant OTHER_ACCOUNT =
        address(uint160(uint256(keccak256("glaux.test.init-reserve.other-account"))));
    bytes32 internal constant FOREIGN_ROOT = keccak256("glaux.test.init-reserve.foreign-root");

    /// @dev Defects of an armed block, each named by the CONFIG step that rejects it alone.
    uint256 internal constant D_COMMITMENT = 1 << 0; // 3: BadConfig
    uint256 internal constant D_INDEX = 1 << 1; // 7: BadEncoding
    uint256 internal constant D_EPOCH_RULE = 1 << 2; // 8a: BadEncoding
    uint256 internal constant D_OPENING_ROOT = 1 << 3; // 8c: BadConfig
    uint256 internal constant D_NOT_SUPERSET = 1 << 4; // 8e: BadConfig (m(V) == 1)
    uint256 internal constant D_UN_MAX = 1 << 5; // 10: Overflow
    uint256 internal constant D_PROOFS_MISSING = 1 << 6; // 10b: BadEncoding
    uint256 internal constant D_PROOF_INDEX = 1 << 7; // 10b: BadEncoding
    uint256 internal constant D_CURVE_SIG = 1 << 8; // 11: BadAuth
    uint256 internal constant D_BAD_PROOF = 1 << 9; // 12b: BadAuth
    uint256 internal constant D_KEYID = 1 << 10; // 12b: BadAuth
    uint256 internal constant D_BACKEND = 1 << 11; // 12b: BadState
    uint256 internal constant D_TRAILING = 1 << 12; // 13: BadEncoding

    /// @dev A valid op 4 block: account, signing pair, positions to add, tag of the new keys.
    struct RBase {
        Acct a;
        uint8 i0;
        uint8 i1;
        uint8 mask;
        bytes32 tag;
    }

    /// @dev Number of domain elements a conditional sweep applied to; each such test asserts it is > 0.
    uint256 internal applied;

    // ============================================================================================== domain

    function _pairCount(uint8 n) internal pure returns (uint256) {
        return n == 3 ? 3 : 6;
    }

    /// @notice Signing pair number `p` of `n` slots: (0,1), (0,2), (1,2), (0,3), (1,3), (2,3).
    function _pairAt(uint8 n, uint256 p) internal pure returns (uint8, uint8) {
        uint256 k;
        for (uint8 i1 = 1; i1 < n; i1++) {
            for (uint8 i0 = 0; i0 < i1; i0++) {
                if (k == p) return (i0, i1);
                k++;
            }
        }
        revert("pair out of range");
    }

    function _valueAt(uint256 k) internal pure returns (uint256) {
        return k % 2 == 0 ? 0 : RESERVE_VALUE;
    }

    function _zero() internal pure returns (bytes32[4] memory v) {}

    /// @notice The key id of the single fingerprint of the m = 1 accounts.
    function _singleKeyId(bytes32 tag) internal pure returns (bytes32) {
        return ReserveRef.keyIdOf(ReserveRef.slhPk(keccak256(abi.encode("single", tag)), 0));
    }

    /// @notice The vector with `k` at position `p` only.
    function _single(uint256 p, bytes32 k) internal pure returns (bytes32[4] memory v) {
        v[p] = k;
    }

    /// @notice An m = 0 account (zero vector, epoch 0).
    function _zeroAccount(bytes32 tag, uint8 n, uint256 r) internal returns (Acct memory) {
        return _reserveAccount(tag, n, r, 0, _zero());
    }

    /// @notice An m = 1 account: one fingerprint at position `p`, epoch `epoch`.
    function _singleAccount(bytes32 tag, uint8 n, uint256 r, uint256 p, uint32 epoch) internal returns (Acct memory) {
        return _reserveAccount(tag, n, r, epoch, _single(p, _singleKeyId(tag)));
    }

    /// @notice A copy of `p` with byte `at` of its signature XOR `mask`.
    function _flipProof(EPqSig memory p, uint256 at, uint8 mask) internal pure returns (EPqSig memory) {
        bytes memory s = bytes.concat(p.sig);
        s[at] = bytes1(uint8(s[at]) ^ mask);
        return EPqSig(p.index, p.pk, s);
    }

    /// @notice Four bases with |A| = 2: m = 0 and m = 1, n = 3 and n = 4, kinds and signing pairs moving.
    function _bases(bytes32 tag) internal returns (RBase[] memory bs) {
        bs = new RBase[](4);
        Acct memory a0 = _zeroAccount(keccak256(abi.encode(tag, 0)), 3, 0);
        bs[0] = RBase(a0, 0, 2, 0x5, keccak256(abi.encode(tag, "add", 0)));
        Acct memory a1 = _zeroAccount(keccak256(abi.encode(tag, 1)), 4, 1);
        bs[1] = RBase(a1, 1, 3, 0xa, keccak256(abi.encode(tag, "add", 1)));
        Acct memory a2 = _singleAccount(keccak256(abi.encode(tag, 2)), 4, 2, 1, 1);
        bs[2] = RBase(a2, 0, 3, 0x9, keccak256(abi.encode(tag, "add", 2)));
        Acct memory a3 = _singleAccount(keccak256(abi.encode(tag, 3)), 3, 3, 3, 7);
        bs[3] = RBase(a3, 1, 2, 0x6, keccak256(abi.encode(tag, "add", 3)));
    }

    function _baseOp(RBase memory b) internal view returns (ReserveOp memory) {
        return _reserveOp(b.a, b.i0, b.i1, b.mask, b.tag);
    }

    // ======================================================================================= armed defects

    /// @notice The error of each defect alone.
    function _errOf(uint256 d) internal pure returns (bytes memory) {
        if (d == D_COMMITMENT || d == D_OPENING_ROOT || d == D_NOT_SUPERSET) return errBadConfig();
        if (d == D_UN_MAX) return errOverflow();
        if (d == D_CURVE_SIG || d == D_BAD_PROOF || d == D_KEYID) return errBadAuth();
        if (d == D_BACKEND) return errBadState();
        require(
            d == D_INDEX || d == D_EPOCH_RULE || d == D_PROOFS_MISSING || d == D_PROOF_INDEX || d == D_TRAILING,
            "unknown single defect"
        );
        return errBadEncoding();
    }

    /// @notice Injects the defects of `d` into the block of `b` and expects exactly `err`; the state word, PQ root and
    /// verifier are restored afterwards.
    function _expectArmed(RBase memory b, uint256 d, bytes memory err) internal {
        address account = b.a.addr;
        uint256 st = _state(account);
        bytes32 root = _pqRootStored(account);
        if (d & D_UN_MAX != 0) _setUpdateNonce(account, UN_MAX);
        if (d & D_BACKEND != 0) _installRevertingSlhVerifier();
        uint256 m = _reserveMemMark();
        _rejectsReserve(account, _armedData(b, d), err);
        _reserveMemRelease(m);
        _setState(account, st);
        _setPqRoot(account, root);
        _installBindingSlhVerifierDouble();
    }

    /// @notice First alone, second alone, then both: the error of the pair is `errBoth`.
    function _expectArmedPair(RBase memory b, uint256 first, uint256 second, bytes memory errBoth) internal {
        _expectArmed(b, first, _errOf(first));
        _expectArmed(b, second, _errOf(second));
        _expectArmed(b, first | second, errBoth);
    }

    /// @notice `_expectArmedPair` on every base of `_bases` where the defects apply (D_NOT_SUPERSET needs m = 1).
    function _sweepPair(bytes32 tag, uint256 first, uint256 second, bytes memory errBoth) internal {
        RBase[] memory bs = _bases(tag);
        uint256 count;
        for (uint256 i = 0; i < bs.length; i++) {
            bool needsSingle = (first | second) & D_NOT_SUPERSET != 0;
            if (needsSingle && ReserveRef.nonzeroCount(bs[i].a.keyIds) != 1) continue;
            _expectArmedPair(bs[i], first, second, errBoth);
            count++;
        }
        assertGt(count, 0, "pair: no base applied");
    }

    /// @notice The calldata of `b` with the request defects applied and re-signed, then the proof defects, then the
    /// byte defects, then the length defects. The on-chain updateNonce is read after D_UN_MAX is armed.
    function _armedData(RBase memory b, uint256 d) internal view returns (bytes memory data) {
        (bytes32[4] memory w, bytes32[4] memory pks) = _additions(b.a, b.mask, b.tag);
        if (d & D_NOT_SUPERSET != 0) {
            require(ReserveRef.nonzeroCount(b.a.keyIds) == 1, "D_NOT_SUPERSET needs m == 1");
            for (uint256 i = 0; i < 4; i++) {
                if (b.a.keyIds[i] != 0) w[i] = 0;
            }
        }
        ReserveOp memory op = ReserveOps.build(b.a, _reserveRequest(b.a, b.i0, b.i1, w, pks));
        bool resign;
        if (d & D_INDEX != 0) {
            op.u.index = 1;
            resign = true;
        }
        if (d & D_EPOCH_RULE != 0) {
            op.oldEpoch = ReserveRef.nonzeroCount(op.oldKeyIds) == 0 ? uint32(1) : uint32(0);
            resign = true;
        }
        if (d & D_OPENING_ROOT != 0) {
            if (ReserveRef.nonzeroCount(op.oldKeyIds) == 0) {
                op.oldKeyIds[0] = _foreignKeyId(b.tag, 0);
                op.oldEpoch = 1;
            } else {
                op.oldEpoch = op.oldEpoch + 1;
            }
            resign = true;
        }
        if (resign) ReserveOps.sign(b.a, op);
        if (d & D_KEYID != 0) {
            EPqSig memory p0 = op.proofs[0];
            bytes32 otherPk = keccak256(abi.encode("glaux.test.init-reserve.other-pk", b.tag));
            op.proofs[0] = ReserveOps.proof(
                b.a.addr, op.digest, op.u.pqRoot, op.newRoot, p0.index, op.newKeyIds[p0.index], otherPk
            );
        }
        if (d & D_BAD_PROOF != 0) op.proofs[0] = _flipProof(op.proofs[0], 0, 0x01);
        data = ReserveOps.encode(op);
        ReserveLayout memory l = ReserveOps.layout(op);
        if (d & D_COMMITMENT != 0) data = CurveOps.xorByte(data, l.opening.xAt + 7, 0x01);
        if (d & D_PROOF_INDEX != 0) data = GlauxEncoder.withByte(data, l.proofAt[0], 0xff);
        if (d & D_CURVE_SIG != 0) data = CurveOps.xorByte(data, l.sig0.rAt + 31, 0x01);
        if (d & D_PROOFS_MISSING != 0) data = ReserveOps.cut(data, l.proofsAt);
        if (d & D_TRAILING != 0) data = CurveOps.appendByte(data, 0x00);
    }
}

/// @notice Qualification of the fixture helpers against values computed independently from the oracle formulas
/// (Python, keccak256 of the spec strings). Runs without the account artifact.
contract InitReserveFixtureSelfTest is Test {
    address internal constant IMPL = address(uint160(0xA001));

    // KAT inputs: pk = keccak256("glaux.test.kat.pk"), d = keccak256("glaux.test.kat.d").
    bytes32 internal constant KAT_TYPEHASH = 0xeb0bf4e8c5f17accc57f9204dcbed327c24f1fe156aa079a01b1c238041f6f06;
    bytes32 internal constant KAT_SIG_HASH = 0x9b526b19eb847af7e9e803c741e5d1c25c914fcaec19d2f23666633e12889bb0;
    bytes32 internal constant KAT_SIG_WORD0 = 0x457effec7bc90995aed3216fc6c5bc488f71ef8a89f8c45c66a503e84e338fbe;
    bytes16 internal constant KAT_SIG_LAST16 = 0x317492c5c7c3c6db9a37db71046783a4;
    // reserveKeyDigest(0x…0a1234, keccak("glaux.test.kat.config"), keccak("glaux.test.kat.old"),
    // keccak("glaux.test.kat.new"), 2, keccak256(pk)).
    bytes32 internal constant KAT_DK = 0x072227d5ea63089257af6f1e7d176562be88a0240c93acceb053fb408eb1e3fd;
    // root(3, [0, keccak256(pk), 0, keccak("glaux.test.kat.k3")]).
    bytes32 internal constant KAT_ROOT = 0xdfaa2c676df5f9131cd52778f5f447c5a289392dfe9480897db415c964b3a860;

    function _katPk() internal pure returns (bytes32) {
        return keccak256("glaux.test.kat.pk");
    }

    function _katD() internal pure returns (bytes32) {
        return keccak256("glaux.test.kat.d");
    }

    function test_reserveFixture_typehashMatchesSpecString() public pure {
        assertEq(ReserveRef.PQRESERVEKEY_TYPEHASH, KAT_TYPEHASH);
    }

    function test_reserveFixture_bindingTagMatchesKat() public pure {
        bytes memory sig = ReserveRef.bindingTag(_katPk(), _katD());
        assertEq(sig.length, SLH_SIG_LEN, "binding tag length");
        assertEq(keccak256(sig), KAT_SIG_HASH, "binding tag bytes");
        assertEq(CurveOps.wordAt(sig, 0), KAT_SIG_WORD0, "binding tag first word");
        assertEq(bytes16(CurveOps.wordAt(sig, SLH_SIG_LEN - 32) << 128), KAT_SIG_LAST16, "binding tag last 16 bytes");
    }

    function test_reserveFixture_reserveKeyDigestMatchesKat() public pure {
        bytes32 dk = ReserveRef.reserveKeyDigest(
            address(uint160(0xA1234)),
            keccak256("glaux.test.kat.config"),
            keccak256("glaux.test.kat.old"),
            keccak256("glaux.test.kat.new"),
            2,
            ReserveRef.keyIdOf(_katPk())
        );
        assertEq(dk, KAT_DK);
    }

    function test_reserveFixture_rootMatchesKat() public pure {
        bytes32[4] memory w;
        w[1] = ReserveRef.keyIdOf(_katPk());
        w[3] = keccak256("glaux.test.kat.k3");
        assertEq(ReserveRef.root(3, w), KAT_ROOT);
        bytes32[4] memory z;
        assertEq(ReserveRef.root(0, z), bytes32(0), "zero vector root");
    }

    function test_reserveFixture_bindingSlhVerifierDoubleAcceptsOnlyItsTag() public {
        BindingSlhVerifierDouble v = new BindingSlhVerifierDouble();
        bytes memory pk = abi.encodePacked(_katPk());
        bytes memory m = abi.encodePacked(_katD());
        bytes memory sig = ReserveRef.bindingTag(_katPk(), _katD());
        assertTrue(v.verifyPure(pk, "", m, sig), "own output rejected");
        bytes memory s0 = bytes.concat(sig);
        s0[0] = bytes1(uint8(s0[0]) ^ 0x01);
        assertFalse(v.verifyPure(pk, "", m, s0), "first byte flipped accepted");
        bytes memory s1 = bytes.concat(sig);
        s1[SLH_SIG_LEN - 1] = bytes1(uint8(s1[SLH_SIG_LEN - 1]) ^ 0x80);
        assertFalse(v.verifyPure(pk, "", m, s1), "last byte flipped accepted");
        assertFalse(v.verifyPure(abi.encodePacked(keccak256("other")), "", m, sig), "other pk accepted");
        assertFalse(v.verifyPure(pk, "", abi.encodePacked(keccak256("other")), sig), "other message accepted");
        assertFalse(v.verifyPure(pk, hex"00", m, sig), "non-empty context accepted");
        assertFalse(v.verifyPure(pk, "", m, ReserveOps.cut(sig, SLH_SIG_LEN - 1)), "short signature accepted");
        assertFalse(v.verifyPure(pk, "", m, bytes.concat(sig, hex"00")), "long signature accepted");
        assertFalse(v.verifyPure(ReserveOps.cut(pk, 31), "", m, sig), "short pk accepted");
        bytes memory poison = abi.encodePacked(v.POISON_PK());
        bytes memory probe = abi.encodeCall(BindingSlhVerifierDouble.verifyPure, (poison, new bytes(0), m, sig));
        (bool ok,) = address(v).staticcall(probe);
        assertFalse(ok, "poisoned pk did not revert");
    }

    function test_reserveFixture_addOnlyVerdictFollowsRules() public pure {
        bytes32 k = keccak256("k");
        bytes32 l = keccak256("l");
        bytes32 f = keccak256("f");
        bytes32[4] memory z;
        _expectVerdict(z, [k, z[1], z[2], z[3]], ReserveVerdict.Accepted, "0->1");
        _expectVerdict(z, [k, l, f, z[3]], ReserveVerdict.Accepted, "0->3");
        _expectVerdict(z, z, ReserveVerdict.Step8f, "0->0");
        _expectVerdict(z, [k, k, z[2], z[3]], ReserveVerdict.Step8f, "0->dup");
        bytes32[4] memory v1 = [k, z[1], z[2], z[3]];
        _expectVerdict(v1, [k, l, z[2], z[3]], ReserveVerdict.Accepted, "1->2");
        _expectVerdict(v1, v1, ReserveVerdict.Step8f, "1->1");
        _expectVerdict(v1, [k, k, z[2], z[3]], ReserveVerdict.Step8f, "copy");
        _expectVerdict(v1, [z[0], k, z[2], z[3]], ReserveVerdict.Step8e, "move");
        _expectVerdict(v1, [l, f, z[2], z[3]], ReserveVerdict.Step8e, "replace");
        _expectVerdict([k, l, z[2], z[3]], [k, l, f, z[3]], ReserveVerdict.Step8d, "m=2");
        _expectVerdict([k, k, z[2], z[3]], [k, k, f, z[3]], ReserveVerdict.Step8d, "dup V");
    }

    function _expectVerdict(bytes32[4] memory v, bytes32[4] memory w, ReserveVerdict expected, string memory label)
        internal
        pure
    {
        assertEq(uint8(ReserveRef.addOnlyVerdict(v, w)), uint8(expected), label);
    }

    /// @notice The encoder writes every field at the offset of the layout, and one proof per position of A.
    function test_reserveFixture_encodingFollowsLayout() public {
        AccountSpec memory s = CurveModel.defaultSpec(
            keccak256("glaux.test.init-reserve.layout"), 4, [uint8(2), uint8(1), uint8(4), uint8(3)]
        );
        s.pqEpoch = 5;
        s.keyIds[0] = 0;
        s.keyIds[1] = keccak256("old single");
        Acct memory a = CurveModel.build(s, IMPL);
        ReserveRequest memory q;
        q.i0 = 0;
        q.i1 = 3;
        for (uint256 i = 0; i < 4; i++) {
            q.newKeyIds[i] = a.keyIds[i];
        }
        q.pks[0] = ReserveRef.slhPk("layout", 0);
        q.pks[3] = ReserveRef.slhPk("layout", 3);
        q.newKeyIds[0] = ReserveRef.keyIdOf(q.pks[0]);
        q.newKeyIds[3] = ReserveRef.keyIdOf(q.pks[3]);
        q.newSalt = keccak256("layout salt");
        q.currentUpdateNonce = 41;
        ReserveOp memory op = ReserveOps.build(a, q);
        bytes memory data = ReserveOps.encode(op);
        ReserveLayout memory l = ReserveOps.layout(op);

        assertEq(data.length, l.end, "length");
        assertEq(bytes4(CurveOps.wordAt(data, 0)), GlauxEncoder.CONFIG, "selector");
        assertEq(uint8(data[l.opAt]), 4, "op");
        assertEq(uint8(data[l.indexAt]), 0, "index");
        assertEq(CurveOps.wordAt(data, l.pqRootAt), a.pqRoot, "block root");
        assertEq(CurveOps.wordAt(data, l.oldSaltAt), a.salt, "old salt");
        assertEq(CurveOps.wordAt(data, l.newSaltAt), q.newSalt, "new salt");
        assertEq(uint32(bytes4(CurveOps.wordAt(data, l.oldEpochAt))), 5, "old epoch");
        assertEq(CurveOps.wordAt(data, l.oldKeyIdsAt + 32), a.keyIds[1], "old key id 1");
        assertEq(CurveOps.wordAt(data, l.newKeyIdsAt), q.newKeyIds[0], "new key id 0");
        assertEq(CurveOps.wordAt(data, l.newKeyIdsAt + 96), q.newKeyIds[3], "new key id 3");
        assertEq(op.proofs.length, 2, "one proof per added position");
        assertEq(l.proofAt[0], l.proofsAt, "first proof offset");
        assertEq(uint8(data[l.proofAt[0]]), 0, "first proof index");
        assertEq(CurveOps.wordAt(data, l.proofAt[0] + 1), q.pks[0], "first proof pk");
        assertEq(uint8(data[l.proofAt[1]]), 3, "second proof index");
        assertEq(l.end - l.proofsAt, 2 * (1 + 32 + SLH_SIG_LEN), "proof bytes");
        assertEq(
            GlauxEncoder.prefix(data, l.oldEpochAt),
            abi.encodePacked(GlauxEncoder.CONFIG, GlauxEncoder.updateHead(op.u))
        );

        assertEq(op.updateNonce, 42, "signed updateNonce");
        assertEq(op.newEpoch, 6, "new epoch");
        assertEq(op.oldRoot, a.pqRoot, "old root");
        assertEq(op.newRoot, ReserveRef.root(6, q.newKeyIds), "new root");
        assertEq(op.digest, CurveRef.configDigest(a.addr, 42, 4, 0, op.newRoot, q.newSalt), "config digest");
        bytes32 dk = ReserveRef.reserveKeyDigest(a.addr, op.digest, a.pqRoot, op.newRoot, 3, q.newKeyIds[3]);
        assertTrue(
            ReserveRef.bindingTagValid(abi.encodePacked(q.pks[3]), abi.encodePacked(dk), op.proofs[1].sig),
            "second proof over its digest"
        );
        assertEq(op.next.c, GlauxRef.commitC(4, a.slotHashes, GlauxRef.commitX(op.newRoot, q.newSalt)), "next c");
        assertEq(op.next.addr, a.addr, "next address");
    }
}

/// @notice CONFIG step 14 for op 4: every accepted add-only transition, with all effects checked.
contract ConfigInitReserveApplyTest is ConfigInitReserveBase {
    // CONFIG 14; S-17; I-07. 0->1 at every position, n = 3 and n = 4, kinds rotating, signing pair
    // moving, callvalue alternating. newEpoch is 1, the old (zero) vector needs no proof.
    function test_CONFIG_14_reserveZeroToOne_everyPosition() public {
        uint256 k;
        for (uint8 n = 3; n <= 4; n++) {
            Acct memory a = _zeroAccount(keccak256(abi.encode("zero to one", n)), n, n);
            for (uint8 p = 0; p < 4; p++) {
                (uint8 i0, uint8 i1) = _pairAt(n, (p + n) % _pairCount(n));
                ReserveOp memory op = _reserveOp(a, i0, i1, uint8(1 << p), "zero to one");
                assertEq(op.proofs.length, 1, "setup: one proof");
                assertEq(op.newEpoch, 1, "setup: new epoch");
                _appliesReserve(a.addr, op, _valueAt(k++));
            }
        }
        assertEq(k, 8, "cases");
    }

    // CONFIG 14; S-17. 0->2, 0->3 and 0->4 on every subset of two or more positions.
    function test_CONFIG_14_reserveZeroToTwoThreeFour_everySubset() public {
        Acct memory a3 = _zeroAccount("zero to many 3", 3, 1);
        Acct memory a4 = _zeroAccount("zero to many 4", 4, 2);
        uint256 k;
        for (uint8 mask = 1; mask < 16; mask++) {
            if (ReserveRef.maskCount(mask) < 2) continue;
            Acct memory a = mask % 2 == 0 ? a3 : a4;
            (uint8 i0, uint8 i1) = _pairAt(a.n, mask % _pairCount(a.n));
            ReserveOp memory op = _reserveOp(a, i0, i1, mask, "zero to many");
            assertEq(op.proofs.length, ReserveRef.maskCount(mask), "setup: proofs");
            _appliesReserve(a.addr, op, _valueAt(k++));
        }
        assertEq(k, 11, "cases");
        // 0->4 on both sizes.
        _appliesReserve(a3.addr, _reserveOp(a3, 1, 2, 0xf, "zero to four"), 0);
        _appliesReserve(a4.addr, _reserveOp(a4, 2, 3, 0xf, "zero to four"), RESERVE_VALUE);
    }

    // CONFIG 14; S-17. 1->2, 1->3 and 1->4 with the single fingerprint at every position and
    // every non-empty set of new positions; the old fingerprint stays at its position and has no proof.
    function test_CONFIG_14_reserveOneToTwoThreeFour_everyOldPosition() public {
        uint256 k;
        for (uint256 p = 0; p < 4; p++) {
            uint8 n = uint8(3 + p % 2);
            Acct memory a = _singleAccount(keccak256(abi.encode("one to many", p)), n, p, p, 1);
            for (uint8 mask = 1; mask < 16; mask++) {
                if (mask & (1 << p) != 0) continue;
                (uint8 i0, uint8 i1) = _pairAt(n, (mask + p) % _pairCount(n));
                ReserveOp memory op = _reserveOp(a, i0, i1, mask, "one to many");
                assertEq(op.newKeyIds[p], a.keyIds[p], "setup: old fingerprint kept");
                assertEq(op.proofs.length, ReserveRef.maskCount(mask), "setup: proofs of new positions only");
                assertEq(op.newEpoch, 2, "setup: new epoch");
                _appliesReserve(a.addr, op, _valueAt(k++));
            }
        }
        assertEq(k, 28, "cases");
    }

    // CONFIG 14. 1->2 from epochs 41 and 2^32 - 2: newEpoch is 42 and 2^32 - 1.
    function test_CONFIG_14_reserveEpochPlusOne_fromAnyEpoch() public {
        Acct memory a = _singleAccount("epoch 41", 4, 1, 2, 41);
        ReserveOp memory op = _reserveOp(a, 0, 3, 0x2, "epoch 41");
        assertEq(op.newEpoch, 42, "setup: new epoch");
        _appliesReserve(a.addr, op, 0);
        Acct memory b = _singleAccount("epoch top - 1", 3, 2, 0, EPOCH_TOP - 1);
        ReserveOp memory opB = _reserveOp(b, 1, 2, 0x8, "epoch top - 1");
        assertEq(opB.newEpoch, EPOCH_TOP, "setup: new epoch at the top");
        _appliesReserve(b.addr, opB, RESERVE_VALUE);
    }

    // CONFIG 14. A non-zero spend nonce and an updateNonce of 2^16 - 2: the change applies, updateNonce
    // becomes 2^16 - 1, the spend nonce does not move.
    function test_CONFIG_14_reserveKeepsSpendNonce_atLastUpdateNonce() public {
        Acct memory a = _zeroAccount("last update nonce", 3, 3);
        _setNonce(a.addr, 77);
        _setUpdateNonce(a.addr, UN_MAX - 1);
        ReserveOp memory op = _reserveOp(a, 0, 1, 0x3, "last update nonce");
        assertEq(op.updateNonce, UN_MAX, "setup: signed updateNonce");
        _applyReserveNow(a.addr, op, 0);
        assertEq(_nonce(a.addr), 77, "spend nonce moved");
    }

    // CONFIG 14; spec 5.7 (no chainId in the CONFIG digest nor in the reserve key digest): the same block applies
    // on another chain id.
    function test_CONFIG_14_reserveDigestWithoutChainId_appliesOnAnotherChain() public {
        Acct memory a = _singleAccount("other chain", 4, 0, 3, 1);
        ReserveOp memory op = _reserveOp(a, 1, 2, 0x5, "other chain");
        vm.chainId(10);
        _appliesReserve(a.addr, op, RESERVE_VALUE);
    }

    // CONFIG 14. The same W reached in two steps (0->1->2, epochs 1 then 2) and directly (0->2,
    // epoch 1): both apply, the roots differ, and the second step needs no proof for the first fingerprint.
    function test_CONFIG_14_reserveTwoStepsAndDirect_differentRoots() public {
        Acct memory a = _zeroAccount("two steps", 4, 0);
        bytes32[4] memory pks;
        pks[1] = ReserveRef.slhPk("two steps", 1);
        pks[2] = ReserveRef.slhPk("two steps", 2);
        bytes32[4] memory w1;
        w1[1] = ReserveRef.keyIdOf(pks[1]);
        bytes32[4] memory w2 = [bytes32(0), w1[1], ReserveRef.keyIdOf(pks[2]), bytes32(0)];

        uint256 id = vm.snapshotState();
        ReserveOp memory first = _reserveOpW(a, 0, 1, w1, pks);
        _applyReserveNow(a.addr, first, 0);
        ReserveOp memory second = _reserveOpW(first.next, 2, 3, w2, pks);
        assertEq(second.proofs.length, 1, "setup: one proof in the second step");
        assertEq(second.proofs[0].index, 2, "setup: proof of the new position");
        _applyReserveNow(a.addr, second, RESERVE_VALUE);
        bytes32 rootTwoSteps = _pqRootStored(a.addr);
        assertEq(second.newEpoch, 2, "two steps: epoch");
        assertEq(_updateNonce(a.addr), 2, "two steps: updateNonce");
        assertTrue(vm.revertToStateAndDelete(id), "snapshot not restored");

        ReserveOp memory direct = _reserveOpW(a, 1, 3, w2, pks);
        _applyReserveNow(a.addr, direct, 0);
        assertEq(direct.newEpoch, 1, "direct: epoch");
        assertTrue(_pqRootStored(a.addr) != rootTwoSteps, "same vector, same root");
        assertEq(_updateNonce(a.addr), 1, "direct: updateNonce");
    }

    // CONFIG 14; I-04, I-07. After 0->1, a REPLACE of the new configuration applies and copies the new root
    // (STATE_SLOT only), then a curve spend applies: the single fingerprint gives no PQ authority and blocks nothing.
    function test_CONFIG_14_reserveThenReplaceAndSpend() public {
        Acct memory a = _zeroAccount("then replace", 3, 0);
        ReserveOp memory op = _reserveOp(a, 0, 2, 0x4, "then replace");
        _applyReserveNow(a.addr, op, 0);
        bytes32 root = _pqRootStored(a.addr);

        uint256 newSk = CurveModel.deriveKey("glaux.test.init-reserve.replace", 0);
        ConfigOp memory rep = _replaceOp(op.next, 1, 2, 0, KIND_SECP256K1_RAW, newSk, keccak256("replace salt"));
        _recordLogs();
        _recordAccesses();
        _callOk(a.addr, 0, CurveOps.encodeConfig(rep));
        _assertOnlyStateSlotWritten(a.addr);
        _expectKeyChanged(a.addr, rep);
        assertEq(_pqRootStored(a.addr), root, "REPLACE changed the PQ root");
        assertEq(_state(a.addr), CurveRef.stateAfterConfig(CurveRef.anchoredState(0, 1, op.next.c), rep.next.c));

        SpendOp memory sp = _spendOp(rep.next, 0, 1, CurveOps.noCalls());
        _callOk(a.addr, 0, CurveOps.encodeSpend(sp));
        assertEq(_nonce(a.addr), 1, "spend after the reserve");
        assertEq(_pqRootStored(a.addr), root, "spend changed the PQ root");
    }

    /// @notice Since `_recordAccesses`: writes on STATE_SLOT only (at least one).
    function _assertOnlyStateSlotWritten(address account) internal view {
        (, bytes32[] memory writes) = _accountAccesses(account);
        assertGt(writes.length, 0, "no write");
        for (uint256 i = 0; i < writes.length; i++) {
            assertEq(writes[i], bytes32(uint256(keccak256("glaux.account.state")) - 1), "write outside STATE_SLOT");
        }
    }

    // CONFIG 8d BadConfig. After 0->1->2 and after 0->2 have applied (m = 2), every further op 4
    // is rejected, also one that only adds.
    function test_CONFIG_8d_badConfig_reserveAgainAfterTwoFingerprints() public {
        Acct memory a = _zeroAccount("again", 4, 3);
        ReserveOp memory first = _reserveOp(a, 0, 1, 0x1, "again 1");
        _applyReserveNow(a.addr, first, 0);
        ReserveOp memory second = _reserveOp(first.next, 2, 3, 0x2, "again 2");
        _applyReserveNow(a.addr, second, 0);
        _rejectsReserveOp(a.addr, _reserveOp(second.next, 0, 3, 0x4, "again 3"), errBadConfig());
        _rejectsReserveOp(a.addr, _reserveOp(second.next, 1, 2, 0xc, "again 3"), errBadConfig());

        Acct memory b = _zeroAccount("again direct", 3, 1);
        ReserveOp memory direct = _reserveOp(b, 0, 2, 0x6, "again direct");
        _applyReserveNow(b.addr, direct, 0);
        _rejectsReserveOp(b.addr, _reserveOp(direct.next, 1, 2, 0x1, "again direct 2"), errBadConfig());
    }

    // CONFIG 3 BadConfig. The applied block sent again: its opening commits the old X,
    // so the commitment check fails.
    function test_CONFIG_3_badConfig_reserveReplayOfAppliedBlock() public {
        Acct memory a = _singleAccount("replay", 3, 2, 0, 1);
        ReserveOp memory op = _reserveOp(a, 0, 1, 0x6, "replay");
        _applyReserveNow(a.addr, op, 0);
        _rejectsReserveOp(a.addr, op, errBadConfig());
    }
}

/// @notice CONFIG step 8 (8c-8g): the add-only rules on the old opening and the new vector.
contract ConfigInitReserveStateRulesTest is ConfigInitReserveBase {
    // CONFIG 8d, 8e, 8f, 14. Every vector W over {0, K, fresh} at each position (81 patterns) from the zero
    // vector and from K at each position (405 blocks). The expected result follows the add-only rules: accepted
    // blocks apply with every effect checked, the others are BadConfig.
    function test_CONFIG_8_badConfig_addOnlyRulesOnEveryPattern() public {
        // The pattern context lives in memory: the loop and the call below would otherwise exceed the stack.
        PatternCtx memory c;
        c.pkK = ReserveRef.slhPk("pattern K", 0);
        // counts[0] accepted, counts[1] rejected at 8e, counts[2] rejected at 8f.
        uint256[3] memory counts;
        for (uint256 v = 0; v < 5; v++) {
            bytes32[4] memory vec;
            uint32 epoch;
            if (v > 0) {
                vec[v - 1] = ReserveRef.keyIdOf(c.pkK);
                epoch = 1;
            }
            uint8 n = uint8(3 + v % 2);
            c.v = v;
            c.vec = vec;
            c.a = _reserveAccount(keccak256(abi.encode("pattern", v)), n, v, epoch, vec);
            (c.i0, c.i1) = _pairAt(n, v % _pairCount(n));
            for (uint256 code = 0; code < 81; code++) {
                ReserveVerdict verdict = _runPattern(c, code);
                if (verdict == ReserveVerdict.Accepted) counts[0]++;
                else if (verdict == ReserveVerdict.Step8e) counts[1]++;
                else if (verdict == ReserveVerdict.Step8f) counts[2]++;
            }
        }
        assertEq(counts[0] + counts[1] + counts[2], 405, "patterns");
        assertGt(counts[0], 0, "no accepted pattern");
        assertGt(counts[1], 0, "no 8e pattern");
        assertGt(counts[2], 0, "no 8f pattern");
    }

    /// @notice Account, signing pair, prior vector and K of one starting vector of the pattern sweep.
    struct PatternCtx {
        Acct a;
        uint8 i0;
        uint8 i1;
        bytes32[4] vec;
        bytes32 pkK;
        uint256 v;
    }

    /// @notice Builds the block for pattern `code` in context `c`, applies it when the add-only rules accept it and
    /// checks the BadConfig rejection otherwise. Returns the reference verdict.
    function _runPattern(PatternCtx memory c, uint256 code) internal returns (ReserveVerdict verdict) {
        uint256 m = _reserveMemMark();
        (bytes32[4] memory w, bytes32[4] memory pks) = _pattern(code, ReserveRef.keyIdOf(c.pkK), c.pkK, c.v);
        ReserveOp memory op = _reserveOpW(c.a, c.i0, c.i1, w, pks);
        verdict = ReserveRef.addOnlyVerdict(c.vec, w);
        if (verdict == ReserveVerdict.Accepted) {
            _appliesReserve(c.a.addr, op, _valueAt(code));
        } else {
            _rejectsReserveWith(c.a.addr, _valueAt(code), ReserveOps.encode(op), errBadConfig());
        }
        _reserveMemRelease(m);
    }

    /// @notice Digit i of `code` in base 3 chooses W[i]: 0, K (with its key), or a fresh key of position i.
    function _pattern(uint256 code, bytes32 keyK, bytes32 pkK, uint256 v)
        internal
        pure
        returns (bytes32[4] memory w, bytes32[4] memory pks)
    {
        for (uint256 i = 0; i < 4; i++) {
            uint256 digit = code % 3;
            code /= 3;
            if (digit == 1) {
                w[i] = keyK;
                pks[i] = pkK;
            } else if (digit == 2) {
                pks[i] = ReserveRef.slhPk(keccak256(abi.encode("pattern fresh", v)), i);
                w[i] = ReserveRef.keyIdOf(pks[i]);
            }
        }
    }

    // CONFIG 8c BadConfig. m = 1: PqOpeningOld with the right vector and epoch + 1 or epoch - 1, re-signed
    // (the new epoch and root follow it); the block's pqRoot still matches X and PQ_ROOT_SLOT.
    function test_CONFIG_8c_badConfig_oldOpeningEpochDiffers() public {
        for (uint256 p = 0; p < 4; p++) {
            Acct memory a = _singleAccount(keccak256(abi.encode("8c epoch", p)), uint8(3 + p % 2), p, p, 5);
            ReserveOp memory op = _reserveOp(a, 0, 1, uint8(0xf ^ (1 << p)), "8c epoch");
            uint32[2] memory epochs = [uint32(6), uint32(4)];
            for (uint256 e = 0; e < 2; e++) {
                op.oldEpoch = epochs[e];
                ReserveOps.sign(a, op);
                _rejectsReserveOp(a.addr, op, errBadConfig());
            }
        }
    }

    // CONFIG 8c BadConfig. m = 1: PqOpeningOld with another key at the same position, the same key at
    // another position, or the zero vector with epoch 0; re-signed.
    function test_CONFIG_8c_badConfig_oldOpeningVectorDiffers() public {
        for (uint256 p = 0; p < 4; p++) {
            Acct memory a = _singleAccount(keccak256(abi.encode("8c vector", p)), uint8(4 - p % 2), p + 1, p, 1);
            uint8 mask = uint8(1 << ((p + 2) % 4));
            ReserveOp memory op = _reserveOp(a, 0, 2, mask, "8c vector");
            bytes32 k = a.keyIds[p];

            op.oldKeyIds[p] = _foreignKeyId("8c vector", p);
            ReserveOps.sign(a, op);
            _rejectsReserveOp(a.addr, op, errBadConfig());

            op.oldKeyIds[p] = 0;
            op.oldKeyIds[(p + 1) % 4] = k;
            ReserveOps.sign(a, op);
            _rejectsReserveOp(a.addr, op, errBadConfig());

            op.oldKeyIds[(p + 1) % 4] = 0;
            op.oldEpoch = 0;
            ReserveOps.sign(a, op);
            _rejectsReserveOp(a.addr, op, errBadConfig());
        }
    }

    // CONFIG 8c BadConfig. m = 0 (anchor zero): PqOpeningOld with one fingerprint and epoch 1 or 9,
    // re-signed.
    function test_CONFIG_8c_badConfig_oldOpeningNonZeroOnZeroAnchor() public {
        for (uint8 n = 3; n <= 4; n++) {
            Acct memory a = _zeroAccount(keccak256(abi.encode("8c zero", n)), n, n);
            ReserveOp memory op = _reserveOp(a, 0, 1, 0x2, "8c zero");
            for (uint32 e = 1; e <= 9; e += 8) {
                op.oldKeyIds[0] = _foreignKeyId("8c zero", e);
                op.oldEpoch = e;
                ReserveOps.sign(a, op);
                _rejectsReserveOp(a.addr, op, errBadConfig());
            }
        }
    }

    // CONFIG 8d BadConfig. m(V) = 2, 3 and 4 (the anchor opened correctly), also when the block only adds,
    // and on n = 3 and n = 4.
    function test_CONFIG_8d_badConfig_reserveFromTwoOrMore() public {
        uint8[3] memory filled = [uint8(0x3), uint8(0xb), uint8(0xf)];
        for (uint256 c = 0; c < 3; c++) {
            for (uint8 n = 3; n <= 4; n++) {
                bytes32[4] memory vec;
                for (uint256 i = 0; i < 4; i++) {
                    if (filled[c] & (1 << i) != 0) vec[i] = _foreignKeyId(keccak256(abi.encode("8d", c)), i);
                }
                Acct memory a = _reserveAccount(keccak256(abi.encode("8d", c, n)), n, c + n, 1, vec);
                uint8 free = uint8(0xf ^ filled[c]);
                ReserveOp memory op = _reserveOp(a, 0, n - 1, free, "8d");
                _rejectsReserveOp(a.addr, op, errBadConfig());
            }
        }
    }

    // CONFIG 8d BadConfig. An anchored vector with a repeated fingerprint ([K, K, 0, 0] and [K, 0, 0, K]): the
    // opening matches the anchor, the duplicate is rejected.
    function test_CONFIG_8d_badConfig_reserveFromDuplicateVector() public {
        bytes32 k = _foreignKeyId("8d dup", 0);
        bytes32[4][2] memory vecs = [[k, k, bytes32(0), bytes32(0)], [k, bytes32(0), bytes32(0), k]];
        for (uint256 c = 0; c < 2; c++) {
            Acct memory a = _reserveAccount(keccak256(abi.encode("8d dup", c)), uint8(3 + c), c, 1, vecs[c]);
            _rejectsReserveOp(a.addr, _reserveOp(a, 0, 1, c == 0 ? uint8(0x4) : uint8(0x2), "8d dup"), errBadConfig());
        }
    }

    // CONFIG 8e BadConfig. From a single fingerprint K at each position, with a valid proof for every new
    // position: K replaced by a fresh key, K removed, K moved to another position.
    function test_CONFIG_8e_badConfig_singleFingerprintChanged() public {
        bytes32 pkK = ReserveRef.slhPk("8e", 0);
        bytes32 keyK = ReserveRef.keyIdOf(pkK);
        for (uint256 p = 0; p < 4; p++) {
            Acct memory a = _reserveAccount(keccak256(abi.encode("8e", p)), uint8(3 + p % 2), p, 1, _single(p, keyK));
            uint256 q = (p + 1) % 4;
            bytes32[4] memory pks;
            pks[p] = ReserveRef.slhPk("8e fresh", p);
            pks[q] = ReserveRef.slhPk("8e fresh", q);
            // Replaced, with an addition at q.
            bytes32[4] memory w;
            w[p] = ReserveRef.keyIdOf(pks[p]);
            w[q] = ReserveRef.keyIdOf(pks[q]);
            _rejectsReserveOp(a.addr, _reserveOpW(a, 0, 1, w, pks), errBadConfig());
            // Removed, with an addition at q.
            w[p] = 0;
            _rejectsReserveOp(a.addr, _reserveOpW(a, 0, 2, w, pks), errBadConfig());
            // Moved to q.
            w[q] = keyK;
            pks[q] = pkK;
            _rejectsReserveOp(a.addr, _reserveOpW(a, 1, 2, w, pks), errBadConfig());
        }
    }

    // CONFIG 8f BadConfig. Nothing added: 0->0 and 1->1, on n = 3 and n = 4.
    function test_CONFIG_8f_badConfig_reserveAddsNothing() public {
        for (uint8 n = 3; n <= 4; n++) {
            Acct memory a = _zeroAccount(keccak256(abi.encode("8f zero", n)), n, n);
            bytes32[4] memory none;
            _rejectsReserveOp(a.addr, _reserveOpW(a, 0, 1, none, none), errBadConfig());
            Acct memory b = _singleAccount(keccak256(abi.encode("8f one", n)), n, n + 1, n - 1, 3);
            _rejectsReserveOp(b.addr, _reserveOpW(b, 1, 2, b.keyIds, none), errBadConfig());
        }
    }

    // CONFIG 8f BadConfig. Duplicates in W: two equal new keys from 0 and from 1, and the single
    // fingerprint copied to a second position while kept at its own; every new position has a valid proof.
    function test_CONFIG_8f_badConfig_reserveDuplicateInNewVector() public {
        bytes32 pkN = ReserveRef.slhPk("8f dup", 0);
        bytes32 keyN = ReserveRef.keyIdOf(pkN);
        bytes32 pkK = ReserveRef.slhPk("8f dup K", 0);
        bytes32 keyK = ReserveRef.keyIdOf(pkK);

        Acct memory a = _zeroAccount("8f dup zero", 4, 0);
        bytes32[4] memory w = [keyN, bytes32(0), keyN, bytes32(0)];
        bytes32[4] memory pks = [pkN, bytes32(0), pkN, bytes32(0)];
        _rejectsReserveOp(a.addr, _reserveOpW(a, 0, 3, w, pks), errBadConfig());

        Acct memory b = _reserveAccount("8f dup one", 3, 1, 1, _single(1, keyK));
        bytes32[4] memory w2 = [keyN, keyK, bytes32(0), keyN];
        bytes32[4] memory pks2 = [pkN, bytes32(0), bytes32(0), pkN];
        _rejectsReserveOp(b.addr, _reserveOpW(b, 0, 2, w2, pks2), errBadConfig());

        bytes32[4] memory w3 = [bytes32(0), keyK, keyK, bytes32(0)];
        bytes32[4] memory pks3 = [bytes32(0), bytes32(0), pkK, bytes32(0)];
        _rejectsReserveOp(b.addr, _reserveOpW(b, 1, 2, w3, pks3), errBadConfig());
    }

    // CONFIG 8g Overflow. m = 1 with pqEpoch = 2^32 - 1 and a valid addition: Overflow before the sum,
    // on every position of the fingerprint, n = 3 and n = 4.
    function test_CONFIG_8g_overflow_reserveEpochAtMax() public {
        for (uint256 p = 0; p < 4; p++) {
            uint8 n = uint8(4 - p % 2);
            Acct memory a = _singleAccount(keccak256(abi.encode("8g", p)), n, p, p, EPOCH_TOP);
            _rejectsReserveOp(a.addr, _reserveOp(a, 0, n - 1, uint8(1 << ((p + 3) % 4)), "8g"), errOverflow());
        }
    }
}

/// @notice CONFIG steps 4, 7, 8a, 8b, 10b and 13 on op 4: grammar of the op 4 tail.
contract ConfigInitReserveGrammarTest is ConfigInitReserveBase {
    // CONFIG 4; (op 4 is in the domain). A block with op 4 and one later defect gives the error of that later
    // step, never BadEncoding of step 4: old salt (5, BadConfig), nothing added (8f, BadConfig), updateNonce at the
    // maximum (10, Overflow), altered proof (12b, BadAuth).
    function test_CONFIG_4_opInitReserveInDomain_reachesLaterSteps() public {
        RBase[] memory bs = _bases("op in domain");
        for (uint256 i = 0; i < bs.length; i++) {
            RBase memory b = bs[i];
            ReserveOp memory op = _baseOp(b);
            ReserveLayout memory l = ReserveOps.layout(op);
            _rejectsReserve(b.a.addr, CurveOps.xorByte(ReserveOps.encode(op), l.oldSaltAt + 31, 0x01), errBadConfig());
            bytes32[4] memory none;
            _rejectsReserveOp(b.a.addr, _reserveOpW(b.a, b.i0, b.i1, b.a.keyIds, none), errBadConfig());
            _expectArmed(b, D_UN_MAX, errOverflow());
            _expectArmed(b, D_BAD_PROOF, errBadAuth());
        }
    }

    // CONFIG 7 BadEncoding;. op 4 with index 1, 2, 3, 0x80 or 0xff, re-signed (the index is signed), from
    // m = 0 and m = 1.
    function test_CONFIG_7_badEncoding_reserveIndexNotZero() public {
        RBase[] memory bs = _bases("index");
        uint8[5] memory indices = [uint8(1), 2, 3, 0x80, 0xff];
        for (uint256 i = 0; i < bs.length; i++) {
            ReserveOp memory op = _baseOp(bs[i]);
            for (uint256 j = 0; j < indices.length; j++) {
                op.u.index = indices[j];
                ReserveOps.sign(bs[i].a, op);
                _rejectsReserveOp(bs[i].a.addr, op, errBadEncoding());
            }
        }
    }

    // CONFIG 8a BadEncoding;. PqOpeningOld cut: nothing of it, part of the epoch, the epoch only, part of the
    // key ids, one byte short.
    function test_CONFIG_8a_badEncoding_oldOpeningTruncated() public {
        RBase[] memory bs = _bases("8a cut");
        for (uint256 i = 0; i < bs.length; i++) {
            ReserveOp memory op = _baseOp(bs[i]);
            bytes memory data = ReserveOps.encode(op);
            ReserveLayout memory l = ReserveOps.layout(op);
            uint256[5] memory cuts =
                [l.oldEpochAt, l.oldEpochAt + 3, l.oldKeyIdsAt, l.oldKeyIdsAt + 64, l.newKeyIdsAt - 1];
            for (uint256 c = 0; c < cuts.length; c++) {
                _rejectsReserve(bs[i].a.addr, ReserveOps.cut(data, cuts[c]), errBadEncoding());
            }
        }
    }

    // CONFIG 8a BadEncoding. Zero PqOpeningOld with epoch 1, 2 or 2^32 - 1 (m = 0), re-signed.
    function test_CONFIG_8a_badEncoding_zeroVectorWithNonZeroEpoch() public {
        uint32[3] memory epochs = [uint32(1), 2, EPOCH_TOP];
        for (uint8 n = 3; n <= 4; n++) {
            Acct memory a = _zeroAccount(keccak256(abi.encode("8a zero", n)), n, n);
            ReserveOp memory op = _reserveOp(a, 0, 1, 0x9, "8a zero");
            for (uint256 e = 0; e < epochs.length; e++) {
                op.oldEpoch = epochs[e];
                ReserveOps.sign(a, op);
                _rejectsReserveOp(a.addr, op, errBadEncoding());
            }
        }
    }

    // CONFIG 8a BadEncoding. Non-zero PqOpeningOld (the anchored single fingerprint) with epoch 0,
    // re-signed.
    function test_CONFIG_8a_badEncoding_nonZeroVectorWithEpochZero() public {
        for (uint256 p = 0; p < 4; p++) {
            Acct memory a = _singleAccount(keccak256(abi.encode("8a one", p)), uint8(3 + p % 2), p, p, 1);
            ReserveOp memory op = _reserveOp(a, 0, 1, uint8(1 << ((p + 1) % 4)), "8a one");
            op.oldEpoch = 0;
            ReserveOps.sign(a, op);
            _rejectsReserveOp(a.addr, op, errBadEncoding());
        }
    }

    // CONFIG 8b BadEncoding;. newKeyIds cut: none of it, one byte, one key id, one byte short.
    function test_CONFIG_8b_badEncoding_newKeyIdsTruncated() public {
        RBase[] memory bs = _bases("8b cut");
        for (uint256 i = 0; i < bs.length; i++) {
            ReserveOp memory op = _baseOp(bs[i]);
            bytes memory data = ReserveOps.encode(op);
            ReserveLayout memory l = ReserveOps.layout(op);
            uint256[4] memory cuts = [l.newKeyIdsAt, l.newKeyIdsAt + 1, l.newKeyIdsAt + 32, l.proofsAt - 1];
            for (uint256 c = 0; c < cuts.length; c++) {
                _rejectsReserve(bs[i].a.addr, ReserveOps.cut(data, cuts[c]), errBadEncoding());
            }
        }
    }

    // CONFIG 10b BadEncoding. Every proof of A missing, the last one missing, and each
    // proof cut after its index, inside and after its pk, inside its signature, and one byte short.
    function test_CONFIG_10b_badEncoding_reserveProofMissingOrTruncated() public {
        RBase[] memory bs = _bases("10b cut");
        for (uint256 i = 0; i < bs.length; i++) {
            ReserveOp memory op = _baseOp(bs[i]);
            bytes memory data = ReserveOps.encode(op);
            ReserveLayout memory l = ReserveOps.layout(op);
            assertEq(l.proofAt.length, 2, "setup: two proofs");
            for (uint256 k = 0; k < 2; k++) {
                uint256 at = l.proofAt[k];
                uint256[7] memory cuts =
                    [at, at + 1, at + 17, at + 33, at + 34, at + 33 + SLH_SIG_LEN / 2, at + 33 + SLH_SIG_LEN - 1];
                for (uint256 c = 0; c < cuts.length; c++) {
                    uint256 m = _reserveMemMark();
                    _rejectsReserve(bs[i].a.addr, ReserveOps.cut(data, cuts[c]), errBadEncoding());
                    _reserveMemRelease(m);
                }
            }
        }
    }

    // CONFIG 10b BadEncoding. The index byte of each proof set to every other position 0-3 (an unchanged
    // or null position, or the other position of A) and to 4, 0x80, 0xff.
    function test_CONFIG_10b_badEncoding_reserveProofIndexWrong() public {
        RBase[] memory bs = _bases("10b index");
        applied = 0;
        for (uint256 i = 0; i < bs.length; i++) {
            ReserveOp memory op = _baseOp(bs[i]);
            bytes memory data = ReserveOps.encode(op);
            ReserveLayout memory l = ReserveOps.layout(op);
            for (uint256 k = 0; k < l.proofAt.length; k++) {
                uint8[7] memory values = [uint8(0), 1, 2, 3, 4, 0x80, 0xff];
                for (uint256 v = 0; v < values.length; v++) {
                    if (values[v] == op.proofs[k].index) continue;
                    uint256 m = _reserveMemMark();
                    _rejectsReserve(
                        bs[i].a.addr, GlauxEncoder.withByte(data, l.proofAt[k], values[v]), errBadEncoding()
                    );
                    _reserveMemRelease(m);
                    applied++;
                }
            }
        }
        assertEq(applied, 4 * 2 * 6, "index variants");
    }

    // CONFIG 10b BadEncoding. The two valid proofs swapped, the first or the
    // second sent twice, and a valid-looking proof of a position outside A sent first.
    function test_CONFIG_10b_badEncoding_reserveProofsReorderedOrRepeated() public {
        RBase[] memory bs = _bases("10b order");
        for (uint256 i = 0; i < bs.length; i++) {
            RBase memory b = bs[i];
            ReserveOp memory op = _baseOp(b);
            EPqSig memory p0 = op.proofs[0];
            EPqSig memory p1 = op.proofs[1];

            op.proofs = _two(p1, p0);
            _rejectsReserveOp(b.a.addr, op, errBadEncoding());
            op.proofs = _two(p0, p0);
            _rejectsReserveOp(b.a.addr, op, errBadEncoding());
            op.proofs = _two(p1, p1);
            _rejectsReserveOp(b.a.addr, op, errBadEncoding());

            uint8 outside = _firstOutside(b.mask);
            bytes32 pkX = ReserveRef.slhPk("10b outside", outside);
            EPqSig memory extra =
                ReserveOps.proof(b.a.addr, op.digest, op.u.pqRoot, op.newRoot, outside, ReserveRef.keyIdOf(pkX), pkX);
            EPqSig[] memory three = new EPqSig[](3);
            three[0] = extra;
            three[1] = p0;
            three[2] = p1;
            op.proofs = three;
            _rejectsReserveOp(b.a.addr, op, errBadEncoding());
        }
    }

    function _two(EPqSig memory a, EPqSig memory b) internal pure returns (EPqSig[] memory ps) {
        ps = new EPqSig[](2);
        ps[0] = a;
        ps[1] = b;
    }

    function _firstOutside(uint8 mask) internal pure returns (uint8) {
        for (uint8 i = 0; i < 4; i++) {
            if (mask & (1 << i) == 0) return i;
        }
        revert("no position outside the mask");
    }

    // CONFIG 13 BadEncoding; (end == limit for each operation). A valid op 4 block followed by one byte 0x00
    // or 0xff, or by a whole extra proof: 0->1 at every position and 1->2, n = 3 and n = 4. Step 10b reads exactly
    // the proofs of A, so the extra bytes are left for the end check.
    function test_CONFIG_13_badEncoding_reserveTrailingBytes() public {
        for (uint8 n = 3; n <= 4; n++) {
            Acct memory a = _zeroAccount(keccak256(abi.encode("13 zero", n)), n, n);
            Acct memory b = _singleAccount(keccak256(abi.encode("13 one", n)), n, n + 1, 1, 2);
            for (uint8 p = 0; p < 4; p++) {
                _checkTrailing(a, uint8(1 << p));
                if (p != 1) _checkTrailing(b, uint8(1 << p));
            }
        }
    }

    function _checkTrailing(Acct memory a, uint8 mask) internal {
        uint256 m = _reserveMemMark();
        ReserveOp memory op = _reserveOp(a, 0, a.n - 1, mask, "13");
        bytes memory data = ReserveOps.encode(op);
        _rejectsReserve(a.addr, CurveOps.appendByte(data, 0x00), errBadEncoding());
        _rejectsReserve(a.addr, CurveOps.appendByte(data, 0xff), errBadEncoding());
        _rejectsReserve(a.addr, ReserveOps.append(data, GlauxEncoder.pqSig(op.proofs[0])), errBadEncoding());
        _reserveMemRelease(m);
    }
}

/// @notice CONFIG steps 1-3, 5, 6, 10, 11 and 12b on op 4: state guards, anchor, counters, signatures and proofs.
contract ConfigInitReserveAuthTest is ConfigInitReserveBase {
    // LOCK and MODE_PQ give BadState. UPGRADED without a module gives NoModule (spec §8.1).
    function test_CONFIG_1_badState_reserveFlagsSet() public {
        RBase[] memory bs = _bases("1 flags");
        uint256[3] memory flags = [LOCK, MODE_PQ, UPGRADED];
        for (uint256 i = 0; i < bs.length; i++) {
            bytes memory data = ReserveOps.encode(_baseOp(bs[i]));
            for (uint256 f = 0; f < 3; f++) {
                _setFlag(bs[i].a.addr, flags[f], true);
                _rejectsReserve(bs[i].a.addr, data, flags[f] == UPGRADED ? errNoModule() : errBadState());
                _setFlag(bs[i].a.addr, flags[f], false);
            }
        }
    }

    // CONFIG 2 BadState; S-17. ANCHORED off with the rest of the word kept, and the zero state word.
    function test_CONFIG_2_badState_reserveUnanchored() public {
        RBase[] memory bs = _bases("2 anchored");
        for (uint256 i = 0; i < bs.length; i++) {
            address account = bs[i].a.addr;
            uint256 st = _state(account);
            bytes memory data = ReserveOps.encode(_baseOp(bs[i]));
            _setFlag(account, ANCHORED, false);
            _rejectsReserve(account, data, errBadState());
            _setState(account, 0);
            _rejectsReserve(account, data, errBadState());
            _setState(account, st);
        }
    }

    // CONFIG 3 BadConfig; S-17. A byte of X in the opening changed: the commitment check fails.
    function test_CONFIG_3_badConfig_reserveCommitment() public {
        RBase[] memory bs = _bases("3 commitment");
        for (uint256 i = 0; i < bs.length; i++) {
            _expectArmed(bs[i], D_COMMITMENT, errBadConfig());
        }
    }

    // CONFIG 5 BadConfig; S-17 (false salt). The first or last byte of oldSalt changed (not signed).
    function test_CONFIG_5_badConfig_reserveOldSaltMismatch() public {
        RBase[] memory bs = _bases("5 salt");
        for (uint256 i = 0; i < bs.length; i++) {
            ReserveOp memory op = _baseOp(bs[i]);
            bytes memory data = ReserveOps.encode(op);
            uint256 at = ReserveOps.layout(op).oldSaltAt;
            _rejectsReserve(bs[i].a.addr, CurveOps.xorByte(data, at, 0x80), errBadConfig());
            _rejectsReserve(bs[i].a.addr, CurveOps.xorByte(data, at + 31, 0x01), errBadConfig());
        }
    }

    // CONFIG 6 BadConfig; S-17 (root other than the anchor). PQ_ROOT_SLOT holds a foreign root (m = 0 and m = 1),
    // or zero while the configuration commits a non-zero root (m = 1).
    function test_CONFIG_6_badConfig_reserveStoredRootDiffers() public {
        RBase[] memory bs = _bases("6 root");
        for (uint256 i = 0; i < bs.length; i++) {
            address account = bs[i].a.addr;
            bytes32 root = _pqRootStored(account);
            bytes memory data = ReserveOps.encode(_baseOp(bs[i]));
            _setPqRoot(account, FOREIGN_ROOT);
            _rejectsReserve(account, data, errBadConfig());
            if (root != 0) {
                _setPqRoot(account, 0);
                _rejectsReserve(account, data, errBadConfig());
            }
            _setPqRoot(account, root);
        }
    }

    // CONFIG 10 Overflow. updateNonce = 2^16 - 1 on a valid op 4 block.
    function test_CONFIG_10_overflow_reserveUpdateNonceAtMax() public {
        RBase[] memory bs = _bases("10");
        for (uint256 i = 0; i < bs.length; i++) {
            _expectArmed(bs[i], D_UN_MAX, errOverflow());
        }
    }

    // CONFIG 11 BadAuth. One curve signature altered (r of the first or second signer), or replaced by a
    // valid signature of a key that is not in the account.
    function test_CONFIG_11_badAuth_reserveCurveSignatureInvalid() public {
        RBase[] memory bs = _bases("11 sig");
        for (uint256 i = 0; i < bs.length; i++) {
            RBase memory b = bs[i];
            ReserveOp memory op = _baseOp(b);
            bytes memory data = ReserveOps.encode(op);
            ReserveLayout memory l = ReserveOps.layout(op);
            _rejectsReserve(b.a.addr, CurveOps.xorByte(data, l.sig0.rAt + 31, 0x01), errBadAuth());
            _rejectsReserve(b.a.addr, CurveOps.xorByte(data, l.sig1.rAt + 31, 0x01), errBadAuth());
            uint256 otherSk = CurveModel.deriveKey(keccak256("glaux.test.init-reserve.not-a-signer"), i);
            op.u.sig1 = CurveSigner.sign(
                op.u.opening.kind1, otherSk, b.a.addr, openingVote(b.a.addr, op.digest, op.u.opening, 1)
            );
            _rejectsReserveOp(b.a.addr, op, errBadAuth());
        }
    }

    // CONFIG 11 BadAuth. The two curves signed a CONFIG digest of another subject (the old root), of
    // another updateNonce, or of another newSalt; the proofs are bound to the digest the account computes.
    function test_CONFIG_11_badAuth_reserveCurvesSignedOtherDigest() public {
        RBase[] memory bs = _bases("11 digest");
        for (uint256 i = 0; i < bs.length; i++) {
            RBase memory b = bs[i];
            ReserveOp memory op = _baseOp(b);
            bytes32[3] memory others = [
                CurveRef.configDigest(b.a.addr, op.updateNonce, 4, 0, op.oldRoot, op.u.newSalt),
                CurveRef.configDigest(b.a.addr, op.updateNonce + 1, 4, 0, op.newRoot, op.u.newSalt),
                CurveRef.configDigest(b.a.addr, op.updateNonce, 4, 0, op.newRoot, keccak256("other salt"))
            ];
            for (uint256 o = 0; o < 3; o++) {
                op.u.sig0 = CurveSigner.sign(
                    op.u.opening.kind0,
                    b.a.sks[op.u.opening.i0],
                    b.a.addr,
                    openingVote(b.a.addr, others[o], op.u.opening, 0)
                );
                op.u.sig1 = CurveSigner.sign(
                    op.u.opening.kind1,
                    b.a.sks[op.u.opening.i1],
                    b.a.addr,
                    openingVote(b.a.addr, others[o], op.u.opening, 1)
                );
                _rejectsReserveOp(b.a.addr, op, errBadAuth());
            }
        }
    }

    // CONFIG 11 BadAuth (PD-03). The two revealed signers hold the same secret: same
    // kind, the two P-256 kinds, the two secp256k1 kinds.
    function test_CONFIG_11_badAuth_reserveEqualRevealedKeys() public {
        uint8[2][4] memory kindPairs = [
            [KIND_P256_RAW, KIND_P256_RAW],
            [KIND_P256_RAW, KIND_P256_WEBAUTHN],
            [KIND_SECP256K1_RAW, KIND_SECP256K1_EIP712],
            [KIND_SECP256K1_EIP712, KIND_SECP256K1_EIP712]
        ];
        for (uint256 c = 0; c < 4; c++) {
            uint8 n = uint8(3 + c % 2);
            AccountSpec memory s = CurveModel.defaultSpec(
                keccak256(abi.encode("11 equal", c)), n, [uint8(1), uint8(2), uint8(3), uint8(4)]
            );
            s.kinds[0] = kindPairs[c][0];
            s.kinds[n - 1] = kindPairs[c][1];
            s.sks[n - 1] = s.sks[0];
            s.pqEpoch = 0;
            s.keyIds[0] = 0;
            s.keyIds[1] = 0;
            Acct memory a = _createAccount(s);
            _rejectsReserveOp(a.addr, _reserveOp(a, 0, n - 1, 0x4, "11 equal"), errBadAuth());
        }
    }

    // CONFIG 12b BadAuth. Each proof (first and last) replaced by a well-formed proof bound to a wrong
    // value: another account, old root, new root (other epoch), another CONFIG digest (newSalt, updateNonce), another
    // index or key id in the digest, the certificate key family, the CONFIG digest itself as message, old and new root
    // swapped; or with a key that does not hash to W[i]; or with its signature altered at the first or last byte.
    function test_CONFIG_12b_badAuth_reserveProofWrong() public {
        RBase[] memory bs = _bases("12b");
        applied = 0;
        for (uint256 i = 0; i < bs.length; i++) {
            RBase memory b = bs[i];
            ReserveOp memory op = _baseOp(b);
            for (uint256 k = 0; k < op.proofs.length; k++) {
                for (uint256 variant = 0; variant < 13; variant++) {
                    uint256 m = _reserveMemMark();
                    EPqSig[] memory saved = op.proofs;
                    op.proofs = ReserveOps.copyProofs(saved);
                    op.proofs[k] = _wrongProof(b.a, op, k, variant);
                    _rejectsReserveOp(b.a.addr, op, errBadAuth());
                    op.proofs = saved;
                    _reserveMemRelease(m);
                    applied++;
                }
            }
        }
        assertEq(applied, 4 * 2 * 13, "proof variants");
    }

    function _wrongProof(Acct memory a, ReserveOp memory op, uint256 k, uint256 variant)
        internal
        pure
        returns (EPqSig memory)
    {
        EPqSig memory good = op.proofs[k];
        uint8 i = good.index;
        bytes32 keyId = op.newKeyIds[i];
        bytes32 pk = good.pk;
        // op.digest, op.u.pqRoot and op.newRoot are read in place: three more locals exceed the stack.
        if (variant == 0) return ReserveOps.proof(OTHER_ACCOUNT, op.digest, op.u.pqRoot, op.newRoot, i, keyId, pk);
        if (variant == 1) return ReserveOps.proof(a.addr, op.digest, FOREIGN_ROOT, op.newRoot, i, keyId, pk);
        if (variant == 2) {
            return ReserveOps.proof(
                a.addr, op.digest, op.u.pqRoot, ReserveRef.root(op.newEpoch + 1, op.newKeyIds), i, keyId, pk
            );
        }
        if (variant == 3) {
            bytes32 d3 = CurveRef.configDigest(a.addr, op.updateNonce, 4, 0, op.newRoot, keccak256("other salt"));
            return ReserveOps.proof(a.addr, d3, op.u.pqRoot, op.newRoot, i, keyId, pk);
        }
        if (variant == 4) {
            bytes32 d4 = CurveRef.configDigest(a.addr, op.updateNonce + 1, 4, 0, op.newRoot, op.u.newSalt);
            return ReserveOps.proof(a.addr, d4, op.u.pqRoot, op.newRoot, i, keyId, pk);
        }
        if (variant == 5) {
            bytes32 dk5 = ReserveRef.reserveKeyDigest(a.addr, op.digest, op.u.pqRoot, op.newRoot, (i + 1) % 4, keyId);
            return ReserveOps.proofOver(i, pk, dk5);
        }
        if (variant == 6) {
            return ReserveOps.proof(a.addr, op.digest, op.u.pqRoot, op.newRoot, i, keccak256("other key id"), pk);
        }
        if (variant == 7) {
            return ReserveOps.proofOver(i, pk, ReserveRef.certKeyDigest(a.addr, op.u.pqRoot, op.newRoot, i, keyId));
        }
        if (variant == 8) return ReserveOps.proofOver(i, pk, op.digest);
        if (variant == 9) return ReserveOps.proof(a.addr, op.digest, op.newRoot, op.u.pqRoot, i, keyId, pk);
        if (variant == 10) {
            bytes32 otherPk = keccak256(abi.encode("glaux.test.init-reserve.wrong-pk", i));
            return ReserveOps.proof(a.addr, op.digest, op.u.pqRoot, op.newRoot, i, keyId, otherPk);
        }
        if (variant == 11) return _flipProof(good, 0, 0x01);
        return _flipProof(good, SLH_SIG_LEN - 1, 0x80);
    }

    // CONFIG 12b BadState (spec 6.2: backend absent, reverting or with a non-canonical answer; PD-12: success only
    // with returndatasize == 32 and the word 1). The proofs carry the binding tag; the verifier at SLH_VERIFIER
    // reverts, answers the word 2, answers 64 bytes whose first word is 1, or has no code; and a proof key that makes
    // the binding verifier double revert.
    function test_CONFIG_12b_badState_reserveVerifierBackendFails() public {
        RBase[] memory bs = _bases("12b backend");
        for (uint256 i = 0; i < bs.length; i++) {
            RBase memory b = bs[i];
            bytes memory data = ReserveOps.encode(_baseOp(b));
            _installRevertingSlhVerifier();
            _rejectsReserve(b.a.addr, data, errBadState());
            _installNonCanonicalSlhVerifier();
            _rejectsReserve(b.a.addr, data, errBadState());
            _installWideSlhVerifier();
            _rejectsReserve(b.a.addr, data, errBadState());
            _removeSlhVerifier();
            _rejectsReserve(b.a.addr, data, errBadState());
            _installBindingSlhVerifierDouble();
            _rejectsReserveOp(b.a.addr, _poisonedOp(b, 0), errBadState());
        }
    }

    // CONFIG 12b; PD-12; V-17 (positive control on the reserve proofs). On an applied block every call of the
    // account to SLH_VERIFIER is a STATICCALL of verifyPure(pk, "", abi.encodePacked(dk), sig) for a proof of A, in
    // increasing position, and every proof of A is verified: m = 0 and m = 1, n = 3 and n = 4, |A| = 1 and 2.
    // The binding verifier double is pure, so a CALL would also succeed: only the state diff tells the two apart.
    function test_CONFIG_12b_reserveVerifierStaticCall_emptyContextDigestMessage() public {
        RBase[] memory bs = _bases("pd-12");
        for (uint256 i = 0; i < bs.length; i++) {
            _expectVerifierCalls(bs[i].a, _baseOp(bs[i]), _valueAt(i));
        }
        Acct memory a = _singleAccount("pd-12 one", 4, 2, 0, 3);
        ReserveOp memory op = _reserveOp(a, 1, 3, 0x4, "pd-12 one");
        assertEq(op.proofs.length, 1, "setup: one proof");
        _expectVerifierCalls(a, op, RESERVE_VALUE);
    }

    /// @notice Applies `op` with `value` under the state diff recorder, checks every call to SLH_VERIFIER, and
    /// restores the state.
    function _expectVerifierCalls(Acct memory a, ReserveOp memory op, uint256 value) internal {
        uint256 id = vm.snapshotState();
        bytes memory data = ReserveOps.encode(op);
        vm.startStateDiffRecording();
        _callOkInDiff(a.addr, value, data);
        VmSafe.AccountAccess[] memory diff = vm.stopAndReturnStateDiff();
        uint256 seen;
        // The proofs are verified by C, reached from R by STATICCALL; the plumbing is the shape of spec §5.1 (lines
        // 1365-1388, 1410-1415; C: lines 1262-1263; line 1360: R does not call V).
        CoreFrames.Frames memory core = CoreFrames.frames(diff, a.addr);
        CoreFrames.checkOperation(diff, core);
        for (uint256 k = 0; k < diff.length; k++) {
            if (diff[k].account != SLH_VERIFIER || !_isCallKind(diff[k].kind)) continue;
            assertEq(CoreFrames.issuerOf(core, k), CoreFrames.C, "PD-12: verifier call not issued by C");
            seen = _checkVerifierCall(a.addr, op, diff[k], seen);
        }
        assertGt(seen, 0, "PD-12: no verifier call");
        assertEq(seen, op.proofs.length, "PD-12: a proof of A was not verified");
        assertTrue(vm.revertToStateAndDelete(id), "control: snapshot not restored");
    }

    function _isCallKind(VmSafe.AccountAccessKind kind) internal pure returns (bool) {
        return kind == VmSafe.AccountAccessKind.Call || kind == VmSafe.AccountAccessKind.StaticCall
            || kind == VmSafe.AccountAccessKind.DelegateCall || kind == VmSafe.AccountAccessKind.CallCode;
    }

    /// @notice One call to SLH_VERIFIER: a STATICCALL by C (spec §5.1, line 1360; §7.4, line 2919), selector
    /// verifyPure, arguments (pk, "", abi.encodePacked(dk), sig) of proof `seen` (the next proof) or of proof
    /// `seen - 1` (the same proof again: the spec does not forbid a second call). The arguments are decoded, not
    /// compared as bytes, so any valid ABI encoding passes. Returns the number of proofs seen.
    function _checkVerifierCall(address account, ReserveOp memory op, VmSafe.AccountAccess memory x, uint256 seen)
        internal
        pure
        returns (uint256)
    {
        assertTrue(x.kind == VmSafe.AccountAccessKind.StaticCall, "PD-12: verifier not reached by STATICCALL");
        assertEq(x.accessor, CoreFrames.CHECKS, "PD-12: verifier caller");
        assertEq(bytes4(CurveOps.wordAt(x.data, 0)), BindingSlhVerifierDouble.verifyPure.selector, "PD-12: selector");
        (bytes memory pk, bytes memory ctx, bytes memory m, bytes memory sig) =
            abi.decode(_afterSelector(x.data), (bytes, bytes, bytes, bytes));
        assertEq(ctx.length, 0, "PD-12: non-empty context");
        if (seen > 0 && _isProofCall(account, op, seen - 1, pk, m, sig)) return seen;
        assertLt(seen, op.proofs.length, "PD-12: verifier call after the last proof");
        assertTrue(_isProofCall(account, op, seen, pk, m, sig), "PD-12: call not of the next proof of A");
        return seen + 1;
    }

    /// @notice pk, m and sig are those of proof `k`, with m exactly the 32 bytes of its reserve key digest.
    function _isProofCall(
        address account,
        ReserveOp memory op,
        uint256 k,
        bytes memory pk,
        bytes memory m,
        bytes memory sig
    ) internal pure returns (bool) {
        EPqSig memory p = op.proofs[k];
        bytes32 dk =
            ReserveRef.reserveKeyDigest(account, op.digest, op.u.pqRoot, op.newRoot, p.index, op.newKeyIds[p.index]);
        return keccak256(pk) == keccak256(abi.encodePacked(p.pk)) && keccak256(m) == keccak256(abi.encodePacked(dk))
            && keccak256(sig) == keccak256(p.sig);
    }

    /// @notice `b` without its first four bytes.
    function _afterSelector(bytes memory b) internal pure returns (bytes memory out) {
        require(b.length >= 4, "calldata shorter than a selector");
        out = new bytes(b.length - 4);
        assembly ("memory-safe") {
            mcopy(add(out, 32), add(b, 36), mload(out))
        }
    }

    /// @notice The block of `b` with the key of proof `k` set to the poison key (W updated to its key id).
    function _poisonedOp(RBase memory b, uint256 k) internal view returns (ReserveOp memory) {
        (bytes32[4] memory w, bytes32[4] memory pks) = _additions(b.a, b.mask, b.tag);
        uint256 seen;
        for (uint256 i = 0; i < 4; i++) {
            if (b.mask & (1 << i) == 0) continue;
            if (seen++ == k) {
                pks[i] = POISON_PK;
                w[i] = ReserveRef.keyIdOf(POISON_PK);
            }
        }
        return _reserveOpW(b.a, b.i0, b.i1, w, pks);
    }
}

/// @notice Order pairs: two defects whose expected error changes if the account checked them in the other order
/// (inputs that tell the order apart). Each pair also checks each defect alone.
contract ConfigInitReserveOrderTest is ConfigInitReserveBase {
    // CONFIG 3 before 8a: commitment (BadConfig) and old opening epoch rule (BadEncoding).
    function test_CONFIG_order_3over8a_commitmentAndOldOpeningEpoch() public {
        _sweepPair("o 3-8a", D_COMMITMENT, D_EPOCH_RULE, errBadConfig());
    }

    // CONFIG 7 before 8: index 1 (BadEncoding) and an old opening of another root (8c, BadConfig).
    function test_CONFIG_order_7over8c_indexAndOldOpeningRoot() public {
        _sweepPair("o 7-8c", D_INDEX, D_OPENING_ROOT, errBadEncoding());
    }

    // CONFIG 8 before 10: old opening of another root (8c, BadConfig), old opening epoch rule (8a, BadEncoding) and
    // the single fingerprint removed (8e, BadConfig), each with updateNonce at the maximum (Overflow).
    function test_CONFIG_order_8over10_stateRulesAndUpdateNonceMax() public {
        _sweepPair("o 8c-10", D_OPENING_ROOT, D_UN_MAX, errBadConfig());
        _sweepPair("o 8a-10", D_EPOCH_RULE, D_UN_MAX, errBadEncoding());
        _sweepPair("o 8e-10", D_NOT_SUPERSET, D_UN_MAX, errBadConfig());
    }

    // CONFIG 8 before 10b (the state rules precede the proof parsing): 8c or 8e (BadConfig) with the proofs
    // missing or a wrong proof index (BadEncoding).
    function test_CONFIG_order_8over10b_stateRulesAndProofGrammar() public {
        _sweepPair("o 8c-10b", D_OPENING_ROOT, D_PROOFS_MISSING, errBadConfig());
        _sweepPair("o 8e-10b", D_NOT_SUPERSET, D_PROOF_INDEX, errBadConfig());
    }

    // CONFIG 10 before 10b: updateNonce at the maximum (Overflow) with the proofs missing or a wrong proof index
    // (BadEncoding).
    function test_CONFIG_order_10over10b_updateNonceMaxAndProofGrammar() public {
        _sweepPair("o 10-10b missing", D_UN_MAX, D_PROOFS_MISSING, errOverflow());
        _sweepPair("o 10-10b index", D_UN_MAX, D_PROOF_INDEX, errOverflow());
    }

    // CONFIG 10b before 11: a wrong proof index or the proofs missing (BadEncoding) with an altered curve signature
    // (BadAuth).
    function test_CONFIG_order_10bover11_proofGrammarAndCurveSignature() public {
        _sweepPair("o 10b-11 index", D_PROOF_INDEX, D_CURVE_SIG, errBadEncoding());
        _sweepPair("o 10b-11 missing", D_PROOFS_MISSING, D_CURVE_SIG, errBadEncoding());
    }

    // CONFIG 10b before 12b: a wrong proof index (BadEncoding) with a failing verifier backend (BadState).
    function test_CONFIG_order_10bover12b_proofIndexAndBackend() public {
        _sweepPair("o 10b-12b", D_PROOF_INDEX, D_BACKEND, errBadEncoding());
    }

    // CONFIG 11 before 12b: an altered curve signature (BadAuth) with a failing verifier backend (BadState). Step 12
    // (possession of a curve candidate) does not exist for op 4; this is the pair that tells 11 from 12b.
    function test_CONFIG_order_11over12b_curveSignatureAndBackend() public {
        _sweepPair("o 11-12b", D_CURVE_SIG, D_BACKEND, errBadAuth());
    }

    // CONFIG 12b, inside one proof: keccak256(pk) == W[i] (BadAuth) is checked before the verifier call (a reverting
    // backend, BadState).
    function test_CONFIG_order_12b_keyIdBeforeVerifierCall() public {
        _sweepPair("o 12b keyid", D_KEYID, D_BACKEND, errBadAuth());
    }

    // CONFIG 12b before 13: an altered proof (BadAuth) or a failing backend (BadState) with a trailing byte
    // (BadEncoding): the end check runs after the proofs.
    function test_CONFIG_order_12bover13_proofAndTrailingByte() public {
        _sweepPair("o 12b-13 proof", D_BAD_PROOF, D_TRAILING, errBadAuth());
        _sweepPair("o 12b-13 backend", D_BACKEND, D_TRAILING, errBadState());
    }

    // CONFIG 12b, increasing positions: an altered first proof (BadAuth) with a second proof whose key makes the
    // verifier revert (BadState) gives BadAuth; a poisoned first proof (BadState) with a second proof whose key does
    // not hash to W (BadAuth) gives BadState (each proof is checked, key then verifier, before the next).
    function test_CONFIG_order_12b_proofsInIncreasingOrder() public {
        RBase[] memory bs = _bases("o 12b order");
        for (uint256 i = 0; i < bs.length; i++) {
            RBase memory b = bs[i];
            // Second proof poisoned alone: BadState. First proof altered alone: BadAuth. Both: BadAuth.
            ReserveOp memory second = _poisonedSecond(b);
            _rejectsReserveOp(b.a.addr, second, errBadState());
            ReserveOp memory first = _baseOp(b);
            first.proofs[0] = _flipProof(first.proofs[0], 0, 0x01);
            _rejectsReserveOp(b.a.addr, first, errBadAuth());
            second.proofs[0] = _flipProof(second.proofs[0], 0, 0x01);
            _rejectsReserveOp(b.a.addr, second, errBadAuth());

            // First proof poisoned alone: BadState. Second key wrong alone: BadAuth. Both: BadState.
            ReserveOp memory poisoned = _poisonedFirst(b);
            _rejectsReserveOp(b.a.addr, poisoned, errBadState());
            ReserveOp memory wrongKey = _baseOp(b);
            wrongKey.proofs[1] = _withOtherKey(b.a, wrongKey, 1);
            _rejectsReserveOp(b.a.addr, wrongKey, errBadAuth());
            poisoned.proofs[1] = _withOtherKey(b.a, poisoned, 1);
            _rejectsReserveOp(b.a.addr, poisoned, errBadState());
        }
    }

    function _withOtherKey(Acct memory a, ReserveOp memory op, uint256 k) internal pure returns (EPqSig memory) {
        uint8 i = op.proofs[k].index;
        bytes32 otherPk = keccak256(abi.encode("glaux.test.init-reserve.order-pk", i));
        return ReserveOps.proof(a.addr, op.digest, op.u.pqRoot, op.newRoot, i, op.newKeyIds[i], otherPk);
    }

    function _poisonedFirst(RBase memory b) internal view returns (ReserveOp memory) {
        return _poisoned(b, 0);
    }

    function _poisonedSecond(RBase memory b) internal view returns (ReserveOp memory) {
        return _poisoned(b, 1);
    }

    function _poisoned(RBase memory b, uint256 k) internal view returns (ReserveOp memory) {
        (bytes32[4] memory w, bytes32[4] memory pks) = _additions(b.a, b.mask, b.tag);
        uint256 seen;
        for (uint256 i = 0; i < 4; i++) {
            if (b.mask & (1 << i) == 0) continue;
            if (seen++ == k) {
                pks[i] = POISON_PK;
                w[i] = ReserveRef.keyIdOf(POISON_PK);
            }
        }
        return _reserveOpW(b.a, b.i0, b.i1, w, pks);
    }

    // CONFIG 8g before 10b: pqEpoch at 2^32 - 1 (Overflow) with the proofs missing (BadEncoding). The twin account
    // at epoch 1 gives BadEncoding for the missing proofs alone.
    function test_CONFIG_order_8gover10b_epochMaxAndProofsMissing() public {
        for (uint256 p = 0; p < 4; p++) {
            uint8 n = uint8(3 + p % 2);
            Acct memory top = _singleAccount(keccak256(abi.encode("o 8g top", p)), n, p, p, EPOCH_TOP);
            Acct memory low = _singleAccount(keccak256(abi.encode("o 8g low", p)), n, p, p, 1);
            uint8 mask = uint8(0xf ^ (1 << p));
            ReserveOp memory opTop = _reserveOp(top, 0, 1, mask, "o 8g");
            ReserveOp memory opLow = _reserveOp(low, 0, 1, mask, "o 8g");
            _rejectsReserveOp(top.addr, opTop, errOverflow());
            _rejectsReserve(
                low.addr, ReserveOps.cut(ReserveOps.encode(opLow), ReserveOps.layout(opLow).proofsAt), errBadEncoding()
            );
            _rejectsReserve(
                top.addr, ReserveOps.cut(ReserveOps.encode(opTop), ReserveOps.layout(opTop).proofsAt), errOverflow()
            );
        }
    }

    // CONFIG 8d, 8e and 8f before 8g: m = 2 at epoch 2^32 - 1 (BadConfig, not Overflow); m = 1 at 2^32 - 1 with
    // nothing added (8f) or the fingerprint removed (8e): BadConfig. Controls: m = 1 at 2^32 - 1 with an addition is
    // Overflow; m = 2 at epoch 1 is BadConfig.
    function test_CONFIG_order_8defover8g_stateRulesAndEpochMax() public {
        bytes32[4] memory two = [_foreignKeyId("o 8d", 0), _foreignKeyId("o 8d", 1), bytes32(0), bytes32(0)];
        Acct memory twoTop = _reserveAccount("o 8d top", 4, 0, EPOCH_TOP, two);
        Acct memory twoLow = _reserveAccount("o 8d low", 4, 0, 1, two);
        _rejectsReserveOp(twoTop.addr, _reserveOp(twoTop, 0, 1, 0x4, "o 8d"), errBadConfig());
        _rejectsReserveOp(twoLow.addr, _reserveOp(twoLow, 0, 1, 0x4, "o 8d"), errBadConfig());

        Acct memory oneTop = _singleAccount("o 8ef top", 3, 1, 2, EPOCH_TOP);
        _rejectsReserveOp(oneTop.addr, _reserveOp(oneTop, 0, 2, 0x1, "o 8ef"), errOverflow());
        bytes32[4] memory none;
        _rejectsReserveOp(oneTop.addr, _reserveOpW(oneTop, 1, 2, oneTop.keyIds, none), errBadConfig());
        (bytes32[4] memory w, bytes32[4] memory pks) = _additions(oneTop, 0x1, "o 8ef removed");
        w[2] = 0;
        _rejectsReserveOp(oneTop.addr, _reserveOpW(oneTop, 0, 1, w, pks), errBadConfig());
    }
}
