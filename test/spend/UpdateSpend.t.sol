// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {VoteOp, configVoteBody, reserveVoteBody} from "../lib/Vote.sol";
import {CoreFrames} from "../lib/CoreFrames.sol";
import {Vm, VmSafe} from "forge-std/Vm.sol";
import {ECall, ESig, EPqSig, EUpdate, GlauxEncoder} from "../lib/GlauxEncoder.sol";
import {CurveSigner} from "./CurveSigner.sol";
import {
    AccountSpec,
    Acct,
    SpendOp,
    ConfigOp,
    ChangeRequest,
    ConfigLayout,
    SpendLayout,
    AccountSnap,
    ExternalSnap,
    CurveRef,
    CurveModel,
    CurveOps
} from "./CurveFixture.sol";
import {SpendGrammarRef} from "./SpendGrammar.t.sol";
import {
    ReserveRequest,
    ReserveOp,
    ReserveLayout,
    ReserveRef,
    ReserveOps,
    BindingSlhVerifierDouble,
    InitReserveFixture
} from "../config/InitReserveFixture.sol";
import {
    STATE_SLOT,
    PQ_ROOT_SLOT,
    NONCE_MAX,
    UPDATE_NONCE_MAX,
    MODE_PQ,
    LOCK,
    UPGRADED,
    ANCHORED,
    ROTATED,
    OP_REPLACE,
    OP_ADD,
    OP_REMOVE,
    OP_INIT_RESERVE,
    SLH_SIG_LEN,
    PqChanged
} from "../../src/lib/GlauxConstants.sol";

// Tests of SEL_UPDATE_SPEND (spec 5.6: k(1) in [1,255] || UpdateBlock x k || body of SEL_SPEND; spec 7.4
// updateAndSpend; specification order UPDSPEND, CONFIG, SPEND; spec 6.2 R1-c, R1-d, R1-e for op 4 blocks). Every
// bundle is built from the spec formulas: each block is signed for the next updateNonce on the configuration that the
// previous block installs, op 4 blocks carry the PQ opening of the root that the previous block leaves, and the final
// spend is signed on the configuration after the last block. The account is a real clone with the injected
// ANCHORED | ROTATED state of CurveFixture, the binding SLH verifier double of InitReserveFixture at SLH_VERIFIER,
// an ERC-20 balance and an allowance (external state of plan C.4).
// A rejection asserts the exact revert data, with callvalue 0 and > 0, and the absence of every effect: state word,
// PQ root, balance and code of the account, every storage write of the call reverted, token balances, allowance and
// the ETH of the watched addresses. Logs are asserted on applied bundles only (the recorder keeps the logs of reverted
// frames; `_recordedLogs` refuses such a recording), so the KeyChanged and PqChanged of the blocks of a rejected
// bundle are shown discarded by the revert and by the unchanged state. Names carry the dispatch step.
//
// By reference (reserve-proof boundary rule): inside SEL_UPDATE_SPEND no field delimits the proofs of the
// last block from the spend body, so a bundle whose body is read at another offset (an extra proof after the last
// block, k different from the blocks present) is a rejection without effects whose error is the one derived from the
// bytes read there. `UpdSpendRef` derives it from the grammar of spec 5.6 and the steps of the dispatch specification; every fixture
// must give an exact verdict, and a fixture for which the derivation stops before a decided step fails the test.
// The rollback of a rejected bundle whose earlier blocks applied is also asserted on the account frame of the call:
// the CO-08 tests check that the KeyChanged and PqChanged of those blocks are logged only inside reverted frames.

/// @notice The state view of the account, as the call target of a spend reads it.
interface IAccountStateView {
    function state() external view returns (uint256);
}

/// @notice Call target: records each call, its value and the caller's state word read through state() during the call.
contract BundleProbe {
    uint256 public count;
    address public lastSender;
    uint256 public lastValue;
    uint256 public lastStateSeen;

    /// @dev A DELEGATECALL would write these fields into the caller and a STATICCALL would revert, so a recorded call
    /// with the account as sender proves a plain CALL.
    function observe() external payable {
        lastStateSeen = IAccountStateView(msg.sender).state();
        count += 1;
        lastSender = msg.sender;
        lastValue = msg.value;
    }
}

/// @notice Call target that reverts with exactly the bytes it is given.
contract BundleReverter {
    function revertWith(bytes calldata reason) external payable {
        bytes memory r = reason;
        assembly ("memory-safe") {
            revert(add(r, 32), mload(r))
        }
    }
}

/// @notice Call target that calls the armed account with the armed payload and bubbles its revert data unchanged.
contract BundleReenterer {
    address public target;
    bytes public payload;

    function arm(address target_, bytes calldata payload_) external {
        target = target_;
        payload = payload_;
    }

    function poke() external payable {
        (bool ok, bytes memory ret) = target.call(payload);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
    }
}

/// @notice Test-side reference of what the account derives from bytes read at an offset of a SEL_UPDATE_SPEND bundle:
/// a spend body (SPEND steps 3-7) or an UpdateBlock (CONFIG steps 3-7). Written from the spec 5.6 grammar, spec 5.4
/// checkCommitment and the dispatch specification only; the grammar reader is SpendGrammarRef.
library UpdSpendRef {
    /// @dev Unknown: the derivation reaches a step it does not model (a signature check or a later field).
    enum Verdict {
        Unknown,
        Expired,
        BadEncoding,
        BadConfig,
        Overflow
    }

    /// @dev The fixed fields of an UpdateBlock after its signatures: op, index, pqRoot, oldSalt (newSalt skipped).
    struct Head {
        bool ok;
        uint256 op;
        uint256 index;
        uint256 pqRoot;
        uint256 oldSalt;
    }

    uint256 internal constant SPEND_NONCE_MASK = (uint256(1) << 40) - 1;

    /// @notice SPEND steps 3-7 on the bytes of `cd` from `at` to the end, read as a spend body, on the in-memory
    /// state word `st` (the state after the blocks parsed before `at`; steps 1-2 passed at the head of the bundle).
    function spendAt(bytes memory cd, uint256 at, uint256 st, address account, bytes32 initHash_, uint256 ts)
        internal
        pure
        returns (Verdict)
    {
        bytes memory sp = bytes.concat(GlauxEncoder.SPEND, SpendGrammarRef.slice(cd, at, cd.length - at));
        SpendGrammarRef.Verdict g = SpendGrammarRef.steps3to6(sp, st, account, initHash_, ts);
        if (g == SpendGrammarRef.Verdict.Expired) return Verdict.Expired;
        if (g == SpendGrammarRef.Verdict.BadEncoding) return Verdict.BadEncoding;
        if (g == SpendGrammarRef.Verdict.BadConfig) return Verdict.BadConfig;
        if (st & SPEND_NONCE_MASK == NONCE_MAX) return Verdict.Overflow;
        return Verdict.Unknown;
    }

    /// @notice CONFIG steps 3-7 on the bytes of `cd` from `at`, read as an UpdateBlock, on the in-memory state word
    /// `st` and root `root` (steps 1-2 passed at the head of the bundle): CurveOpening and checkCommitment, two
    /// CurveSig, op in {1,2,3,4}, index, pqRoot, oldSalt and newSalt, the X relation, the root, the index rule of
    /// the op.
    function blockAt(bytes memory cd, uint256 at, uint256 st, bytes32 root, address account, bytes32 initHash_)
        internal
        pure
        returns (Verdict)
    {
        SpendGrammarRef.Cursor memory k = SpendGrammarRef.Cursor(cd, at);
        SpendGrammarRef.Opening memory o = SpendGrammarRef.opening(k);
        if (!o.ok) return Verdict.BadEncoding;
        bytes32 x = _word(cd, k.p - 32);
        if (!CurveRef.commitmentHolds(st, o.c, account, initHash_)) return Verdict.BadConfig;
        if (!SpendGrammarRef.curveSig(k, o.kind0) || !SpendGrammarRef.curveSig(k, o.kind1)) return Verdict.BadEncoding;
        Head memory h = _head(k);
        if (!h.ok || h.op < 1 || h.op > 4) return Verdict.BadEncoding;
        if (keccak256(abi.encodePacked(uint8(0x11), h.pqRoot, h.oldSalt)) != x) return Verdict.BadConfig;
        if (bytes32(h.pqRoot) != root) return Verdict.BadConfig;
        if (!_indexFits(h.op, h.index, (uint8(cd[at]) & 0x10) != 0 ? 4 : 3)) return Verdict.BadEncoding;
        return Verdict.Unknown;
    }

    function _head(SpendGrammarRef.Cursor memory k) private pure returns (Head memory h) {
        bool a;
        bool b;
        bool c;
        bool d;
        (a, h.op) = SpendGrammarRef.read(k, 1);
        (b, h.index) = SpendGrammarRef.read(k, 1);
        (c, h.pqRoot) = SpendGrammarRef.read(k, 32);
        (d, h.oldSalt) = SpendGrammarRef.read(k, 32);
        h.ok = a && b && c && d && SpendGrammarRef.skip(k, 32);
    }

    /// @dev REPLACE index < n; ADD n == 3 and index 3; REMOVE n == 4 and index 3; INIT_RESERVE index 0.
    function _indexFits(uint256 op, uint256 index, uint256 n) private pure returns (bool) {
        if (op == 1) return index < n;
        if (op == 4) return index == 0;
        if (op == 2) return n == 3 && index == 3;
        return n == 4 && index == 3;
    }

    function _word(bytes memory b, uint256 at) private pure returns (bytes32 w) {
        assembly ("memory-safe") {
            w := mload(add(add(b, 32), at))
        }
    }
}

/// @notice Bundle builders, layouts and checks shared by the SEL_UPDATE_SPEND tests.
abstract contract UpdateSpendBase is InitReserveFixture {
    uint256 internal constant UPD_ACCOUNT_FUND = 10 ether;
    uint256 internal constant UPD_PROBE_VALUE = 1 gwei;
    address internal constant UPD_PAYEE = address(uint160(uint256(keccak256("glaux.test.update-spend.payee"))));
    uint256 internal constant UPD_HEAD_LEN = 5;

    // Single-field mutations of a block (`_updMutate`) or of the spend body (`_updMutateBody`).
    uint8 internal constant F_X = 1;
    uint8 internal constant F_OP_ZERO = 2;
    uint8 internal constant F_OLD_SALT = 3;
    uint8 internal constant F_INDEX_N = 4;
    uint8 internal constant F_ZERO_KEY = 5;
    uint8 internal constant F_SIGS = 6;
    uint8 internal constant F_POSSESSION = 7;
    uint8 internal constant F_PROOF_INDEX = 8;
    uint8 internal constant F_PROOF_SIG = 9;
    uint8 internal constant F_TRUNC_SIG1 = 10;
    uint8 internal constant F_COUNT_UP = 11;

    // Content of block j in the twin-pair cases.
    uint8 internal constant V_PLAIN = 0;
    uint8 internal constant V_COPY = 1;
    uint8 internal constant V_RESERVE = 2;

    /// @dev One encoded block and what an applied block yields: updateNonce, op, index, subject and newSalt of its
    /// KeyChanged, its PqChanged (op 4), the next commitment. Offsets are relative to the first byte of `enc`. For the
    /// trace checks: the CONFIG digest the block signs, the block as built (`u`: opening, signatures, candidate), and
    /// for op 4 the exact SLH verifier input (`slhIn`), the reserve key digest (`dks`) and the offset (`proofAt`) of
    /// each proof, in the order sent.
    struct BlockRec {
        bytes enc;
        bool reserve;
        uint16 un;
        uint8 op;
        uint8 index;
        bytes32 subject;
        bytes32 newSalt;
        bytes32 cNext;
        uint32 newEpoch;
        bytes32[4] newKeyIds;
        uint256 xAt;
        uint256 sig0RAt;
        uint256 sig1RAt;
        uint256 sig1End;
        uint256 opAt;
        uint256 indexAt;
        uint256 oldSaltAt;
        uint256 newKeyAt;
        uint256 newSigRAt;
        uint256 proof0At;
        bytes32 digest;
        EUpdate u;
        bytes[] slhIn;
        bytes32[] dks;
        uint256[] proofAt;
        // The voted operation of the block: `digest` and the readable kind 4 vote body.
        VoteOp vote;
    }

    /// @dev A block request: op, signing slots, index, candidate kind and secret (0: a fresh secret), op 4 mask.
    struct BlockSpec {
        uint8 op;
        uint8 i0;
        uint8 i1;
        uint8 index;
        uint8 newKind;
        uint256 newSk;
        uint8 mask;
    }

    /// @dev models[0] is the configuration before block 1, models[b] the one after block b; reserves[b] is set for an
    /// op 4 block.
    struct UpdChain {
        Acct[] models;
        BlockRec[] recs;
        ReserveOp[] reserves;
    }

    /// @dev Snapshot of an account before an applied bundle and the state word and root expected after it.
    struct UpdPre {
        uint256 st;
        bytes32 root;
        uint256 balance;
        bytes32 code;
        uint256 fin;
        bytes32 rootEnd;
    }

    BundleProbe internal updProbe;
    BundleReverter internal updReverter;
    BundleReenterer internal updReenterer;

    function setUp() public virtual override {
        super.setUp();
        updProbe = new BundleProbe();
        updReverter = new BundleReverter();
        updReenterer = new BundleReenterer();
    }

    // ============================================================================================= accounts

    /// @notice The account of `s`, with TOKEN_FUND tokens, an allowance and UPD_ACCOUNT_FUND ETH.
    function _updAccount(AccountSpec memory s) internal returns (Acct memory a) {
        a = _createAccount(s);
        _fundTokens(a.addr);
        vm.deal(a.addr, UPD_ACCOUNT_FUND);
    }

    function _updSpec(bytes32 tag, uint8 n, uint8[4] memory kinds) internal pure returns (AccountSpec memory) {
        return CurveModel.defaultSpec(keccak256(abi.encode("glaux.test.update-spend", tag)), n, kinds);
    }

    /// @notice An account with no PQ reserve (m = 0, epoch 0, root zero).
    function _updNoReserve(bytes32 tag, uint8 n, uint8[4] memory kinds) internal returns (Acct memory) {
        AccountSpec memory s = _updSpec(tag, n, kinds);
        s.pqEpoch = 0;
        s.keyIds[0] = 0;
        s.keyIds[1] = 0;
        return _updAccount(s);
    }

    // =============================================================================================== blocks

    function _replaceSpec(uint8 i0, uint8 i1, uint8 index, uint8 newKind) internal pure returns (BlockSpec memory s) {
        s.op = OP_REPLACE;
        s.i0 = i0;
        s.i1 = i1;
        s.index = index;
        s.newKind = newKind;
    }

    /// @notice A REPLACE of slot `index` by the key of secret `newSk` under `newKind`.
    function _replaceKeySpec(uint8 i0, uint8 i1, uint8 index, uint8 newKind, uint256 newSk)
        internal
        pure
        returns (BlockSpec memory s)
    {
        s = _replaceSpec(i0, i1, index, newKind);
        s.newSk = newSk;
    }

    function _addSpec(uint8 i0, uint8 i1, uint8 newKind) internal pure returns (BlockSpec memory s) {
        s = _replaceSpec(i0, i1, 3, newKind);
        s.op = OP_ADD;
    }

    function _removeSpec(uint8 i0, uint8 i1) internal pure returns (BlockSpec memory s) {
        s = _replaceSpec(i0, i1, 3, 0);
        s.op = OP_REMOVE;
    }

    function _reserveSpec(uint8 i0, uint8 i1, uint8 mask) internal pure returns (BlockSpec memory s) {
        s = _replaceSpec(i0, i1, 0, 0);
        s.op = OP_INIT_RESERVE;
        s.mask = mask;
    }

    function _specs1(BlockSpec memory x) internal pure returns (BlockSpec[] memory s) {
        s = new BlockSpec[](1);
        s[0] = x;
    }

    function _specs2(BlockSpec memory x, BlockSpec memory y) internal pure returns (BlockSpec[] memory s) {
        s = new BlockSpec[](2);
        s[0] = x;
        s[1] = y;
    }

    function _specs3(BlockSpec memory x, BlockSpec memory y, BlockSpec memory z)
        internal
        pure
        returns (BlockSpec[] memory s)
    {
        s = new BlockSpec[](3);
        s[0] = x;
        s[1] = y;
        s[2] = z;
    }

    /// @notice The blocks of `s` chained from `a`: block b is signed for updateNonce un + b + 1 (wrapping) on
    /// models[b]; its salt, its candidate secret (newSk 0) and its op 4 keys derive from (tag, b) only.
    function _updBuild(Acct memory a, BlockSpec[] memory s, uint16 un, bytes32 tag)
        internal
        pure
        returns (UpdChain memory c)
    {
        c.models = new Acct[](s.length + 1);
        c.recs = new BlockRec[](s.length);
        c.reserves = new ReserveOp[](s.length);
        c.models[0] = a;
        for (uint256 b = 0; b < s.length; b++) {
            uint16 u;
            unchecked {
                u = un + uint16(b);
            }
            bytes32 bt = keccak256(abi.encode(tag, b));
            if (s[b].op == OP_INIT_RESERVE) _updReserveStep(c, s[b], b, u, bt);
            else _updCurveStep(c, s[b], b, u, bt);
        }
    }

    function _updReserveStep(UpdChain memory c, BlockSpec memory s, uint256 b, uint16 un, bytes32 bt) internal pure {
        ReserveRequest memory q;
        q.i0 = s.i0;
        q.i1 = s.i1;
        (q.newKeyIds, q.pks) = _additions(c.models[b], s.mask, bt);
        q.newSalt = keccak256(abi.encode("glaux.test.update-spend.salt", bt));
        q.currentUpdateNonce = un;
        ReserveOp memory rop = ReserveOps.build(c.models[b], q);
        c.reserves[b] = rop;
        c.recs[b] = _recReserve(rop);
        c.models[b + 1] = rop.next;
    }

    function _updCurveStep(UpdChain memory c, BlockSpec memory s, uint256 b, uint16 un, bytes32 bt) internal pure {
        ChangeRequest memory q = CurveOps.request(s.op, s.i0, s.i1, s.index);
        q.newKind = s.newKind;
        q.newSk = s.newSk != 0 ? s.newSk : CurveModel.deriveKey(bt, 7);
        q.newSalt = keccak256(abi.encode("glaux.test.update-spend.salt", bt));
        q.currentUpdateNonce = un;
        ConfigOp memory cop = CurveOps.change(c.models[b], q);
        require(cop.next.n != 0, "fixture: the block does not fit the configuration");
        c.recs[b] = _recCurve(cop);
        c.models[b + 1] = cop.next;
    }

    function _recCurve(ConfigOp memory cop) internal pure returns (BlockRec memory r) {
        r.enc = GlauxEncoder.updateBlock(cop.u);
        r.un = cop.updateNonce;
        r.op = cop.u.op;
        r.index = cop.u.index;
        r.subject = cop.subject;
        r.newSalt = cop.u.newSalt;
        r.cNext = cop.next.c;
        ConfigLayout memory l = CurveOps.configLayout(cop.u);
        r.xAt = l.opening.xAt - 4;
        r.sig0RAt = l.sig0.rAt - 4;
        r.sig1RAt = l.sig1.rAt - 4;
        r.sig1End = l.sig1.end - 4;
        r.opAt = l.opAt - 4;
        r.indexAt = l.indexAt - 4;
        r.oldSaltAt = l.oldSaltAt - 4;
        r.newKeyAt = l.newKeyAt - 4;
        r.newSigRAt = l.newSig.rAt - 4;
        r.digest = cop.digest;
        r.u = cop.u;
        r.vote = VoteOp(cop.digest, configVoteBody(cop.updateNonce, cop.u.op, cop.u.index, cop.subject, cop.u.newSalt));
    }

    function _recReserve(ReserveOp memory rop) internal pure returns (BlockRec memory r) {
        r.enc = bytes.concat(GlauxEncoder.updateHead(rop.u), ReserveOps.tail(rop));
        r.reserve = true;
        r.un = rop.updateNonce;
        r.op = OP_INIT_RESERVE;
        r.subject = rop.newRoot;
        r.newSalt = rop.u.newSalt;
        r.cNext = rop.next.c;
        r.newEpoch = rop.newEpoch;
        r.newKeyIds = rop.newKeyIds;
        ReserveLayout memory l = ReserveOps.layout(rop);
        r.xAt = l.opening.xAt - 4;
        r.sig0RAt = l.sig0.rAt - 4;
        r.sig1RAt = l.sig1.rAt - 4;
        r.sig1End = l.sig1.end - 4;
        r.opAt = l.opAt - 4;
        r.indexAt = l.indexAt - 4;
        r.oldSaltAt = l.oldSaltAt - 4;
        if (l.proofAt.length > 0) r.proof0At = l.proofAt[0] - 4;
        r.proofAt = new uint256[](l.proofAt.length);
        for (uint256 k = 0; k < l.proofAt.length; k++) {
            r.proofAt[k] = l.proofAt[k] - 4;
        }
        r.digest = rop.digest;
        r.u = rop.u;
        (r.slhIn, r.dks) = _slhInputs(rop);
        r.vote = VoteOp(
            rop.digest, reserveVoteBody(rop.updateNonce, rop.oldRoot, rop.newEpoch, rop.newKeyIds, rop.u.newSalt)
        );
    }

    /// @notice For each proof of `rop`: the input of verifyPure(pk, "", dk, sig) (spec 7.4, CONFIG 12b) and dk, the
    /// reserve key digest of its index and key id over the block's digest, old root and new root.
    function _slhInputs(ReserveOp memory rop) internal pure returns (bytes[] memory ins, bytes32[] memory dks) {
        ins = new bytes[](rop.proofs.length);
        dks = new bytes32[](rop.proofs.length);
        for (uint256 k = 0; k < rop.proofs.length; k++) {
            EPqSig memory p = rop.proofs[k];
            dks[k] = ReserveRef.reserveKeyDigest(
                rop.next.addr, rop.digest, rop.u.pqRoot, rop.newRoot, p.index, rop.newKeyIds[p.index]
            );
            ins[k] = abi.encodeCall(
                BindingSlhVerifierDouble.verifyPure,
                (abi.encodePacked(p.pk), bytes(""), abi.encodePacked(dks[k]), p.sig)
            );
        }
    }

    // ================================================================================================ spends

    function _observeCall() internal view returns (ECall[] memory) {
        return CurveOps.oneCall(address(updProbe), UPD_PROBE_VALUE, abi.encodeCall(BundleProbe.observe, ()));
    }

    /// @notice The probe call, then an ERC-20 approve and transfer (plan C.4).
    function _payCalls() internal view returns (ECall[] memory) {
        return _withTokenCalls(_observeCall());
    }

    function _spendOn(Acct memory m, uint8 i0, uint8 i1, ECall[] memory cs, uint64 nonce)
        internal
        view
        returns (SpendOp memory)
    {
        return CurveOps.spend(m, i0, i1, DEFAULT_VALID_UNTIL, cs, nonce, block.chainid);
    }

    /// @notice `sp` signed again on `m` with validUntil `vu` and nonce `nonce`.
    function _respend(Acct memory m, SpendOp memory sp, uint40 vu, uint64 nonce)
        internal
        pure
        returns (SpendOp memory)
    {
        return CurveOps.spend(m, sp.opening.i0, sp.opening.i1, vu, sp.calls, nonce, sp.chainId);
    }

    function _updBody(SpendOp memory sp) internal pure returns (bytes memory) {
        return GlauxEncoder.spendBody(sp.validUntil, sp.opening, sp.sig0, sp.sig1, sp.calls);
    }

    // =============================================================================================== bundles

    function _updBundle(UpdChain memory c, SpendOp memory sp) internal pure returns (bytes memory) {
        return _updBundleK(uint8(c.recs.length), c.recs, _updBody(sp));
    }

    /// @notice SEL_UPDATE_SPEND || k || the blocks of `recs` || body, with `k` as given.
    function _updBundleK(uint8 k, BlockRec[] memory recs, bytes memory body) internal pure returns (bytes memory) {
        bytes[] memory parts = new bytes[](recs.length + 2);
        parts[0] = abi.encodePacked(GlauxEncoder.UPDATE_SPEND, k);
        for (uint256 i = 0; i < recs.length; i++) {
            parts[i + 1] = recs[i].enc;
        }
        parts[recs.length + 1] = body;
        return GlauxEncoder.concatAll(parts);
    }

    function _recs2(BlockRec memory x, BlockRec memory y) internal pure returns (BlockRec[] memory r) {
        r = new BlockRec[](2);
        r[0] = x;
        r[1] = y;
    }

    /// @notice Offset of block b (0-based) in a bundle of `c`; b = number of blocks gives the offset of the body.
    function _blockAt(UpdChain memory c, uint256 b) internal pure returns (uint256 at) {
        at = UPD_HEAD_LEN;
        for (uint256 i = 0; i < b; i++) {
            at += c.recs[i].enc.length;
        }
    }

    function _bodyAt(UpdChain memory c) internal pure returns (uint256) {
        return _blockAt(c, c.recs.length);
    }

    function _asConfig(bytes memory enc) internal pure returns (bytes memory) {
        return bytes.concat(GlauxEncoder.CONFIG, enc);
    }

    /// @notice The state word after blocks 0.. upto - 1 of `c` from `st`.
    function _stateAfter(uint256 st, UpdChain memory c, uint256 upto) internal pure returns (uint256) {
        for (uint256 b = 0; b < upto; b++) {
            st = CurveRef.stateAfterConfig(st, c.recs[b].cNext);
        }
        return st;
    }

    /// @notice The state word after every block and the spend.
    function _finalState(uint256 st, UpdChain memory c) internal pure returns (uint256) {
        return CurveRef.stateAfterSpend(_stateAfter(st, c, c.recs.length));
    }

    /// @notice A copy of `data` with one field of block b of `c` mutated (`F_*`), the layout unchanged except for
    /// F_TRUNC_SIG1, which cuts the bundle one byte before the end of the second signature of the block.
    function _updMutate(bytes memory data, UpdChain memory c, uint256 b, uint8 field)
        internal
        pure
        returns (bytes memory out)
    {
        BlockRec memory r = c.recs[b];
        uint256 at = _blockAt(c, b);
        if (field == F_X) return CurveOps.xorByte(data, at + r.xAt, 0x01);
        if (field == F_OP_ZERO) return GlauxEncoder.withByte(data, at + r.opAt, 0);
        if (field == F_OLD_SALT) return CurveOps.xorByte(data, at + r.oldSaltAt, 0x01);
        if (field == F_INDEX_N) return GlauxEncoder.withByte(data, at + r.indexAt, c.models[b].n);
        if (field == F_ZERO_KEY) {
            out = bytes.concat(data);
            for (uint256 i = 0; i < 20; i++) {
                out[at + r.newKeyAt + i] = 0;
            }
            return out;
        }
        if (field == F_SIGS) {
            out = CurveOps.xorByte(data, at + r.sig0RAt + 7, 0x01);
            return CurveOps.xorByte(out, at + r.sig1RAt + 7, 0x01);
        }
        if (field == F_POSSESSION) return CurveOps.xorByte(data, at + r.newSigRAt + 7, 0x01);
        if (field == F_PROOF_INDEX) return GlauxEncoder.withByte(data, at + r.proof0At, 1);
        if (field == F_PROOF_SIG) return CurveOps.xorByte(data, at + r.proof0At + 133, 0x01);
        if (field == F_TRUNC_SIG1) return ReserveOps.cut(data, at + r.sig1End - 1);
        revert("fixture: unknown block mutation");
    }

    /// @notice A copy of `data` with one field of the spend body `sp` of a bundle of `c` mutated: F_X (a byte of X),
    /// F_TRUNC_SIG1 (cut one byte before the end of the second signature), F_COUNT_UP (Calls count + 1), F_SIGS (a
    /// byte of r of both signatures).
    function _updMutateBody(bytes memory data, UpdChain memory c, SpendOp memory sp, uint8 field)
        internal
        pure
        returns (bytes memory out)
    {
        SpendLayout memory l = CurveOps.spendLayout(sp);
        uint256 at = _bodyAt(c) - 4;
        if (field == F_X) return CurveOps.xorByte(data, at + l.opening.xAt, 0x01);
        if (field == F_TRUNC_SIG1) return ReserveOps.cut(data, at + l.sig1.end - 1);
        if (field == F_COUNT_UP) return GlauxEncoder.withByte(data, at + l.calls.countAt, uint8(sp.calls.length + 1));
        if (field == F_SIGS) {
            out = CurveOps.xorByte(data, at + l.sig0.rAt + 7, 0x01);
            return CurveOps.xorByte(out, at + l.sig1.rAt + 7, 0x01);
        }
        revert("fixture: unknown body mutation");
    }

    /// @notice The defective bundles for the final spend by slots 1 and 3 after the blocks of `c` (`a` the
    /// account before them), in the order: validUntil 0, validUntil past, opening of the configuration before the
    /// batch, signature of the key replaced at slot 1, trailing byte, Calls count + 1, Calls count - 1.
    function _spendDefects(Acct memory a, UpdChain memory c) internal view returns (bytes[] memory d) {
        Acct memory e = c.models[c.recs.length];
        uint64 nonce = _nonce(a.addr);
        SpendOp memory sp = _spendOn(e, 1, 3, _payCalls(), nonce);
        bytes memory good = _updBundle(c, sp);
        d = new bytes[](7);
        d[0] = _updBundle(c, _respend(e, sp, 0, nonce));
        d[1] = _updBundle(c, _respend(e, sp, uint40(FIXTURE_TIMESTAMP - 1), nonce));
        {
            SpendOp memory oldOpening = _spendOn(e, 0, 3, _payCalls(), nonce);
            oldOpening.opening = CurveModel.opening(a, 0, 3);
            d[2] = _updBundle(c, oldOpening);
        }
        SpendOp memory stale = _spendOn(e, 1, 3, _payCalls(), nonce);
        stale.sig0 = CurveSigner.signVoteAt(
            stale.opening.kind0, a.sks[1], a.addr, CurveOps.spendVote(a.addr, stale), stale.opening, 0
        );
        d[3] = _updBundle(c, stale);
        d[4] = CurveOps.appendByte(good, 0);
        d[5] = _updMutateBody(good, c, sp, F_COUNT_UP);
        SpendLayout memory l = CurveOps.spendLayout(sp);
        d[6] = GlauxEncoder.withByte(good, _bodyAt(c) - 4 + l.calls.countAt, uint8(sp.calls.length - 1));
    }

    // ============================================================================================ acceptance

    /// @notice The bundle applies with `value`: STATE_SLOT written exactly twice, (final | LOCK) then final, with
    /// final = stateAfterSpend of the state after every block; PQ_ROOT_SLOT written once with the final root when
    /// the blocks moved it, never otherwise (committed or reverted); no other slot of the account written; account
    /// logs in block order (PqChanged then KeyChanged for op 4, KeyChanged otherwise) and Executed(d) last; flags
    /// ANCHORED | ROTATED; balance credited and debited exactly; code unchanged; the token calls of the batch applied.
    function _updApplies(address acct, UpdChain memory c, SpendOp memory sp, bytes memory data, uint256 value)
        internal
    {
        UpdPre memory p;
        p.st = _state(acct);
        p.root = _pqRootStored(acct);
        p.balance = acct.balance;
        p.code = acct.codehash;
        p.fin = _finalState(p.st, c);
        p.rootEnd = c.models[c.recs.length].pqRoot;
        ExternalSnap memory ext = _externalSnap(acct, new address[](0));
        _recordLogs();
        vm.startStateDiffRecording();
        _callOkInDiff(acct, value, data);
        VmSafe.AccountAccess[] memory diff = _stopAndNoteLogFrames();
        _assertBundleWrites(diff, acct, p);
        _assertBundleLogs(acct, c, sp.digest);
        assertEq(_state(acct), p.fin, "bundle: state word");
        assertEq(_pqRootStored(acct), p.rootEnd, "bundle: PQ root");
        assertEq(CurveRef.flagsOf(_state(acct)), ANCHORED | ROTATED, "bundle: flags");
        assertEq(acct.balance, p.balance + value - _updOutflow(acct, sp.calls), "bundle: account balance");
        assertEq(acct.codehash, p.code, "bundle: code changed");
        _assertTokenEffects(ext, sp.calls);
    }

    function _assertBundleWrites(VmSafe.AccountAccess[] memory diff, address acct, UpdPre memory p) internal pure {
        uint256 stateWrites;
        uint256 rootWrites;
        uint256 first;
        uint256 last;
        for (uint256 i = 0; i < diff.length; i++) {
            VmSafe.StorageAccess[] memory sa = diff[i].storageAccesses;
            for (uint256 j = 0; j < sa.length; j++) {
                if (sa[j].account != acct || !sa[j].isWrite) continue;
                if (sa[j].slot == bytes32(PQ_ROOT_SLOT)) {
                    rootWrites++;
                    assertFalse(sa[j].reverted, "bundle: reverted write of PQ_ROOT_SLOT");
                    assertEq(sa[j].newValue, p.rootEnd, "bundle: PQ_ROOT_SLOT written with another root");
                    continue;
                }
                assertEq(sa[j].slot, bytes32(STATE_SLOT), "bundle: write outside STATE_SLOT and PQ_ROOT_SLOT");
                assertFalse(sa[j].reverted, "bundle: reverted write of STATE_SLOT");
                if (stateWrites == 0) first = uint256(sa[j].newValue);
                last = uint256(sa[j].newValue);
                stateWrites++;
            }
        }
        assertEq(rootWrites, p.rootEnd != p.root ? 1 : 0, "bundle: PQ_ROOT_SLOT writes");
        assertEq(stateWrites, 2, "bundle: STATE_SLOT is written exactly twice");
        assertEq(first, p.fin | LOCK, "bundle: first state write is not final | LOCK");
        assertEq(last, p.fin, "bundle: last state write is not the final state word");
    }

    function _blockEmitsDiscover(BlockRec memory r) internal pure returns (bool) {
        return !r.reserve && (r.op == GlauxEncoder.REPLACE || r.op == GlauxEncoder.ADD);
    }

    function _assertBundleLogs(address acct, UpdChain memory c, bytes32 d) internal {
        Vm.Log[] memory got = _accountLogs(acct);
        uint256 expected = 1;
        for (uint256 b = 0; b < c.recs.length; b++) {
            expected += (c.recs[b].reserve || _blockEmitsDiscover(c.recs[b])) ? 2 : 1;
        }
        assertEq(got.length, expected, "bundle: account log count");
        uint256 p;
        for (uint256 b = 0; b < c.recs.length; b++) {
            BlockRec memory r = c.recs[b];
            if (r.reserve) {
                assertEq(got[p].topics.length, 1, "PqChanged: topic count");
                assertEq(got[p].topics[0], PqChanged.selector, "PqChanged: not before the KeyChanged of its block");
                assertEq(got[p].data, abi.encode(r.newEpoch, r.newKeyIds), "PqChanged: data");
                p++;
            }
            _assertKeyChangedLog(got[p], r.un, r.op, r.index, r.subject, r.newSalt);
            p++;
            if (_blockEmitsDiscover(r)) {
                assertEq(got[p].topics.length, 2, "Discover: topic count");
                assertEq(got[p].topics[0], keccak256("Discover(bytes32)"), "Discover: topic0");
                assertEq(got[p].topics[1], r.subject, "Discover: slotHash");
                assertEq(got[p].data.length, 0, "Discover: empty data");
                p++;
            }
        }
        _assertExecutedLog(got[p], d);
    }

    /// @notice The bundle applies (call succeeds and the state word is final); the state before is then restored.
    function _appliesLight(address acct, UpdChain memory c, bytes memory data) internal {
        uint256 id = vm.snapshotState();
        uint256 fin = _finalState(_state(acct), c);
        (bool ok, bytes memory ret) = acct.call(data);
        if (!ok) emit log_named_bytes("unexpected revert data", ret);
        assertTrue(ok, "positive control: the bundle is rejected");
        assertEq(_state(acct), fin, "positive control: state word");
        assertTrue(vm.revertToStateAndDelete(id), "fixture: snapshot not restored");
    }

    function _updOutflow(address acct, ECall[] memory cs) internal pure returns (uint256 total) {
        for (uint256 i = 0; i < cs.length; i++) {
            if (cs[i].to != acct) total += cs[i].value;
        }
    }

    // ============================================================================================ rejections

    /// @notice Exact `err` with callvalue 0 and RESERVE_VALUE, no effect, no operational call (InitReserveFixture).
    function _updRejects(address acct, bytes memory data, bytes memory err) internal {
        _rejectsReserve(acct, data, err);
    }

    /// @notice Rejection after the calls of the spend ran: exact `err` with callvalue 0 and RESERVE_VALUE; every
    /// storage write of the call, at any address, belongs to a reverted frame; account, presenter, token balances,
    /// allowance and the ETH of the payee and of the call targets are unchanged.
    function _rejectsAfterCalls(
        address acct,
        bytes memory data,
        bytes memory err,
        ECall[] memory calls,
        bytes memory innerData
    ) internal {
        for (uint256 v = 0; v < 2; v++) {
            uint256 value = v == 0 ? 0 : RESERVE_VALUE;
            _armAllowance(acct);
            AccountSnap memory s = _snap(acct);
            ExternalSnap memory ext = _externalSnap(acct, _callWatch());
            vm.startStateDiffRecording();
            _expectRevert(acct, value, data, err);
            VmSafe.AccountAccess[] memory diff = vm.stopAndReturnStateDiff();
            _assertAllWritesReverted(diff);
            _assertRevertedCalls(diff, acct, calls);
            if (innerData.length != 0) {
                _assertRevertedCalls(diff, address(updReenterer), CurveOps.oneCall(acct, 0, innerData));
            }
            _assertUnchanged(acct, s);
            _assertExternalUnchanged(ext);
        }
    }

    function _assertRevertedCalls(VmSafe.AccountAccess[] memory diff, address from, ECall[] memory calls)
        internal
        pure
    {
        uint256 found;
        for (uint256 i = 0; i < diff.length; i++) {
            VmSafe.AccountAccess memory x = diff[i];
            if (x.kind != VmSafe.AccountAccessKind.Call || x.accessor != from || _updIsVerifier(x.account)) continue;
            assertLt(found, calls.length, "unexpected operational CALL");
            assertEq(x.account, calls[found].to, "CALL target");
            assertEq(x.value, calls[found].value, "CALL value");
            assertEq(x.data, calls[found].data, "CALL data");
            assertTrue(x.reverted, "CALL effects were kept");
            found++;
        }
        assertEq(found, calls.length, "missing operational CALL");
    }

    /// @notice Requires the exact error derived by the reference parser.
    function _rejectsByRef(address acct, bytes memory data, UpdSpendRef.Verdict v) internal {
        assertTrue(v != UpdSpendRef.Verdict.Unknown, "reference: fixture has no exact verdict");
        _updRejects(acct, data, _errOfVerdict(v));
    }

    function _errOfVerdict(UpdSpendRef.Verdict v) internal pure returns (bytes memory) {
        if (v == UpdSpendRef.Verdict.Expired) return errExpired();
        if (v == UpdSpendRef.Verdict.BadEncoding) return errBadEncoding();
        if (v == UpdSpendRef.Verdict.BadConfig) return errBadConfig();
        if (v == UpdSpendRef.Verdict.Overflow) return errOverflow();
        revert("fixture: no error for an unknown verdict");
    }

    function _assertAllWritesReverted(VmSafe.AccountAccess[] memory d) internal pure {
        for (uint256 i = 0; i < d.length; i++) {
            VmSafe.StorageAccess[] memory sa = d[i].storageAccesses;
            for (uint256 j = 0; j < sa.length; j++) {
                if (sa[j].isWrite) assertTrue(sa[j].reverted, "rejected: a storage write was kept");
            }
        }
    }

    function _callWatch() internal view returns (address[] memory w) {
        w = new address[](6);
        w[0] = UPD_PAYEE;
        w[1] = address(updProbe);
        w[2] = address(updReverter);
        w[3] = address(updReenterer);
        w[4] = address(this);
        w[5] = SLH_VERIFIER;
    }

    /// @notice State zero, ANCHORED off, LOCK, MODE_PQ, UPGRADED (mode 0 to 4).
    function _applyGuard(address acct, uint256 mode) internal {
        if (mode == 0) _setState(acct, 0);
        else if (mode == 1) _setFlag(acct, ANCHORED, false);
        else if (mode == 2) _setFlag(acct, LOCK, true);
        else if (mode == 3) _setFlag(acct, MODE_PQ, true);
        else _setFlag(acct, UPGRADED, true);
    }

    /// @notice Base guards and upgraded dispatch (spec §8.1) reject before any verifier call. Restore each state.
    function _guardRows(address acct, bytes[] memory datas) internal {
        Attr memory at;
        at.acct = acct;
        at.recs = new BlockRec[](0);
        Step memory step = _step(S_BEFORE);
        for (uint256 mode = 0; mode < 5; mode++) {
            uint256 id = vm.snapshotState();
            _applyGuard(acct, mode);
            bytes memory expected = (_state(acct) & UPGRADED) != 0 ? errNoModule() : errBadState();
            for (uint256 i = 0; i < datas.length; i++) {
                _rejectsTraced(at, datas[i], expected, step);
            }
            assertTrue(vm.revertToStateAndDelete(id), "fixture: snapshot not restored");
        }
    }

    function _updTwo(bytes memory x, bytes memory y) internal pure returns (bytes[] memory d) {
        d = new bytes[](2);
        d[0] = x;
        d[1] = y;
    }

    // ========================================================================================= verifier calls

    function _updIsVerifier(address t) internal pure returns (bool) {
        uint160 v = uint160(t);
        return (v >= 1 && v <= 0x11) || v == 0x100 || t == P256_SOFT || t == SLH_VERIFIER;
    }

    // =========================================================================================== attribution

    // Known vector of the P-256 interface: after a failed verification on 0x100 the account sends it to 0x100 to tell
    // an absent backend from a rejecting one (spec 5.2, kind 1 row).
    bytes32 internal constant UPD_PV_H = 0x547c05d9093cf1004d4426a5d03202cf500c22777a87f05c18ac247e38fc572e;
    bytes32 internal constant UPD_PV_R = 0x56464d0bb7014173461871178e264acd5e981572bc495d8978bb5b16ca4895bb;
    bytes32 internal constant UPD_PV_S = 0x1018fa59ce5f3bdd39e7df090dd93309be390b068a7cd3123a492cccd3524e5d;
    bytes32 internal constant UPD_PV_X = 0xc9b91be23306ebbd29f0f1718a1db88a151200eb10c6aad04aa24f8006704de6;
    bytes32 internal constant UPD_PV_Y = 0x0accddfa8e09bddc03677b1f83a1d4aced4155d44ca7c1fd5226b8d312b7de6f;

    /// @dev A traced bundle: the account, the blocks as sent, the 0-based index of the target block (the number of
    /// blocks for the final spend) and the final spend as signed.
    struct Attr {
        address acct;
        BlockRec[] recs;
        uint256 target;
        SpendOp sp;
    }

    function _attr(address acct, BlockRec[] memory recs, uint256 target, SpendOp memory sp)
        internal
        pure
        returns (Attr memory at)
    {
        at.acct = acct;
        at.recs = recs;
        at.target = target;
        at.sp = sp;
    }

    /// @notice The hash a signature of `kind` over `d` puts first in its verifier input (spec 5.2): d for kinds 1 and 3,
    /// sha256(authenticatorData || sha256(clientDataJSON)) for kind 2, and for kind 4, where `d` is the readable
    /// EIP-712 structHash, keccak256(0x1901 || domainSeparator(acct) || d).
    function _sigHash(uint8 kind, bytes32 d, ESig memory s, address acct) internal pure returns (bytes32) {
        if (kind == CurveSigner.KIND_P256_WEBAUTHN) {
            return CurveSigner.webauthnMessage(d, s.authenticatorData, s.fields);
        }
        if (kind == CurveSigner.KIND_SECP256K1_EIP712) return CurveSigner.typedDigest(acct, d);
        return d;
    }

    /// @notice The `d` of `_sigHash` for seat `pos` of spend `sp` on `acct`: vote_A(sp.digest, i, h) for kinds 1 to 3,
    /// the readable vote struct hash for kind 4.
    function _spendVoteMessage(address acct, SpendOp memory sp, uint256 pos) internal pure returns (bytes32) {
        VoteOp memory v = CurveOps.spendVote(acct, sp);
        v.digest = sp.digest;
        return CurveSigner.openingVoteMessage(acct, v, sp.opening, pos);
    }

    /// @notice The `d` of `_sigHash` for seat `pos` (0 or 1) of block `r` on `acct`.
    function _blockVoteMessage(address acct, BlockRec memory r, uint256 pos) internal pure returns (bytes32) {
        return CurveSigner.openingVoteMessage(acct, r.vote, r.u.opening, pos);
    }

    /// @notice The `d` of `_sigHash` for the possession signature of block `r`: the CONFIG digest for kinds 1 to 3, the
    /// CONFIG struct hash itself for kind 4.
    function _possessionMessage(BlockRec memory r) internal pure returns (bytes32) {
        if (r.u.newKind != CurveSigner.KIND_SECP256K1_EIP712) return r.digest;
        return CurveRef.configStructHash(r.un, r.op, r.index, r.subject, r.newSalt);
    }

    /// @notice The exact verifier input of a curve signature: h || r || s || x || y for P-256 (0x100 and P256_SOFT),
    /// h || v || r || s with v = 27 + the top bit of vs and s the low 255 bits for secp256k1 (0x01).
    function _sigInput(uint8 kind, bytes memory key, bytes32 d, ESig memory s, address acct)
        internal
        pure
        returns (bytes memory)
    {
        bytes32 h = _sigHash(kind, d, s, acct);
        if (kind <= CurveSigner.KIND_P256_WEBAUTHN) return abi.encodePacked(h, s.r, s.s, key);
        uint256 vs = uint256(s.s);
        return abi.encode(h, 27 + (vs >> 255), s.r, vs & ((uint256(1) << 255) - 1));
    }

    /// @notice `data` reverts with exactly `err` at callvalue 0 and RESERVE_VALUE with no effect (the checks of
    /// `_updRejects`), and the verifier calls of each trace are exactly those `_expect` derives for the step `s` of
    /// the target that fails (`_assertTrace`). The expected calls are derived once, before either call is recorded.
    function _rejectsTraced(Attr memory at, bytes memory data, bytes memory err, Step memory s) internal {
        uint256 mark = _reserveMemMark();
        Expect memory e = _expect(at, data, s);
        _rejectsTracedWith(at, 0, data, err, e);
        _rejectsTracedWith(at, RESERVE_VALUE, data, err, e);
        _reserveMemRelease(mark);
    }

    function _rejectsTracedWith(Attr memory at, uint256 value, bytes memory data, bytes memory err, Expect memory e)
        internal
    {
        uint256 mark = _reserveMemMark();
        address acct = at.acct;
        if (_token().balanceOf(acct) == 0) _fundTokens(acct);
        else _armAllowance(acct);
        AccountSnap memory s = _snap(acct);
        ExternalSnap memory ext = _externalSnap(acct, _reserveWatched(true));
        uint256 presenter = address(this).balance;
        vm.startStateDiffRecording();
        _expectRevert(acct, value, data, err);
        VmSafe.AccountAccess[] memory d = vm.stopAndReturnStateDiff();
        _assertNoKeptWrite(acct, d);
        _assertUnchanged(acct, s);
        assertEq(address(this).balance, presenter, "rejected: presenter balance changed");
        _assertExternalUnchanged(ext);
        _assertTrace(d, acct, e, true);
        _reserveMemRelease(mark);
    }

    /// @notice The isolated defect (`dIso`, distinct pair, failing at step `sIso` of its target) first, then the defect
    /// with the twins (`dTwin`), which always fail before the first verifier call of their target (S_BEFORE).
    function _pairTraced(
        Attr memory atTwin,
        bytes memory dTwin,
        bytes memory eTwin,
        Attr memory atIso,
        bytes memory dIso,
        bytes memory eIso,
        Step memory sIso
    ) internal {
        _rejectsTraced(atIso, dIso, eIso, sIso);
        _rejectsTraced(atTwin, dTwin, eTwin, _step(S_BEFORE));
    }

    /// @notice The bundle of `c` applies at callvalue 0 to its final state word, and its verifier calls are exactly,
    /// in order, every signature, possession signature and proof of every block and both spend signatures, each with
    /// its exact input (`_expectFull`, `_assertTrace`). State restored.
    function _appliesTraced(Attr memory at, UpdChain memory c, bytes memory data) internal {
        uint256 id = vm.snapshotState();
        uint256 mark = _reserveMemMark();
        Expect memory e = _expectFull(at, data);
        uint256 fin = _finalState(_state(at.acct), c);
        vm.startStateDiffRecording();
        (bool ok, bytes memory ret) = at.acct.call(data);
        VmSafe.AccountAccess[] memory d = vm.stopAndReturnStateDiff();
        if (!ok) emit log_named_bytes("unexpected revert data", ret);
        assertTrue(ok, "positive control: the bundle is rejected");
        assertEq(_state(at.acct), fin, "positive control: state word");
        _assertTrace(d, at.acct, e, false);
        _reserveMemRelease(mark);
        assertTrue(vm.revertToStateAndDelete(id), "fixture: snapshot not restored");
    }

    // ===================================================================================== exact attribution

    // The step of the target that fails. The steps of a block are SIG0, SIG1, then POSSESSION for REPLACE and ADD or
    // PROOF 0.. m - 1 for INIT_RESERVE (nothing for REMOVE); the steps of the spend are SIG0 and SIG1. S_BEFORE: the
    // target fails before its first verifier call.
    uint8 internal constant S_BEFORE = 0;
    uint8 internal constant S_SIG0 = 1;
    uint8 internal constant S_SIG1 = 2;
    uint8 internal constant S_POSSESSION = 3;
    uint8 internal constant S_PROOF = 4;

    // How an observed list of verifier calls compares with the expected one.
    uint8 internal constant T_MATCH = 0;
    uint8 internal constant T_OTHER = 1;
    uint8 internal constant T_LENGTH = 2;
    uint8 internal constant T_TARGET = 3;
    uint8 internal constant T_INPUT = 4;
    uint8 internal constant T_FRAME = 5;

    // The frame that makes a verifier call (spec §5.1): the account frame I for the final spend (§4.1, lines 762-766),
    // R for the curve pair of INIT_RESERVE (§5.1, lines 1360-1361; §7.4, lines 2913-2918), C for every other check of
    // a block, the REPLACE, ADD and REMOVE signatures and the reserve proofs (§7.4, lines 2900-2902 and 2919; §5.1,
    // line 1360). F_NONE: a call by no frame of the core.
    uint8 internal constant F_NONE = 0;
    uint8 internal constant F_I = 1;
    uint8 internal constant F_R = 2;
    uint8 internal constant F_C = 3;

    /// @dev Field prime and curve coefficient b of NIST P-256 (a = -3).
    uint256 internal constant P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF;
    uint256 internal constant P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b;

    /// @dev The step of `Attr.target` that fails; `proof` is the 0-based proof (in the order sent) for S_PROOF.
    struct Step {
        uint8 code;
        uint8 proof;
    }

    /// @dev One verifier call: target, keccak256 of its call data, and the frame that makes it (F_I, F_R, F_C).
    struct VCall {
        address to;
        bytes32 input;
        uint8 from;
    }

    /// @dev The calls that must appear, in order (`seq`), then an optional group that appears whole or not at all
    /// (`tail`: the verifier call of a defective secp256k1 step whose input is out of domain).
    struct Expect {
        VCall[] seq;
        VCall[] tail;
    }

    /// @dev A list under construction: `items` has room for every call, `n` are filled.
    struct VList {
        VCall[] items;
        uint256 n;
    }

    function _step(uint8 code) internal pure returns (Step memory) {
        return Step(code, 0);
    }

    function _proofStep(uint8 k) internal pure returns (Step memory) {
        return Step(S_PROOF, k);
    }

    /// @notice The verifier calls of a rejected bundle: every block before the target complete, then on the target the
    /// steps before `s` complete and the step `s` (the defect). Signature scalars and proofs are read from `data`
    /// (the bytes sent); kind, key, digest and dk come from the record. A step before the defect must be in domain; the
    /// defective step follows the domain rule of `_defectiveSig`.
    function _expect(Attr memory at, bytes memory data, Step memory s) internal view returns (Expect memory e) {
        require(at.target <= at.recs.length, "oracle: target past the spend");
        VList memory l = _vlist(_expectCap(at));
        VList memory t = _vlist(1);
        for (uint256 b = 0; b < at.target; b++) {
            _blockFull(l, at, data, b);
        }
        if (s.code != S_BEFORE) {
            uint256 idx = _stepIndex(at, s);
            for (uint256 i = 0; i < idx; i++) {
                _targetStep(l, t, at, data, i, false);
            }
            _targetStep(l, t, at, data, idx, true);
        }
        e.seq = _vlistDone(l);
        e.tail = _vlistDone(t);
    }

    /// @notice The verifier calls of an applied bundle: every step of every block and of the spend, each in domain.
    function _expectFull(Attr memory at, bytes memory data) internal view returns (Expect memory e) {
        VList memory l = _vlist(_expectCap(at));
        VList memory t = _vlist(1);
        for (uint256 b = 0; b < at.recs.length; b++) {
            _blockFull(l, at, data, b);
        }
        _spendStep(l, t, at, data, 0, false);
        _spendStep(l, t, at, data, 1, false);
        e.seq = _vlistDone(l);
        e.tail = _vlistDone(t);
    }

    /// @notice The CALL and STATICCALL entries of `d` made by the core of `acct` (the clone's frames I and R, and C),
    /// in diff order: those to a verifier address (0x01, 0x03 - 0x11, 0x100, P256_SOFT, SLH_VERIFIER) as `obs`, each
    /// with its frame (`_frameOf`). When `rejected`, it also returns the number of the others, a STATICCALL to the
    /// SHA-256 precompile 0x02 excepted (a hash, not a verifier). The core's own STATICCALLs of R to C and to initHash()
    /// are not checks (spec §5.1, lines 1413-1415 and 1421-1422): `_isObservedCall` leaves out those issued by R only,
    /// and `CoreFrames.check` proves them on every recorded diff. DELEGATECALL entries are ignored.
    function _observed(VmSafe.AccountAccess[] memory d, address acct, bool rejected)
        internal
        pure
        returns (VCall[] memory obs, uint256 others)
    {
        uint64 base = _accountFrameDepth(d, acct);
        uint256 n;
        for (uint256 i = 0; i < d.length; i++) {
            if (_isObservedCall(d[i], acct, base) && _inVerifierSet(d[i].account)) n++;
        }
        obs = new VCall[](n);
        n = 0;
        for (uint256 i = 0; i < d.length; i++) {
            VmSafe.AccountAccess memory x = d[i];
            if (!_isObservedCall(x, acct, base)) continue;
            if (_inVerifierSet(x.account)) {
                obs[n++] = VCall(x.account, keccak256(x.data), _frameOf(x, acct, base));
            } else if (rejected && !(x.kind == VmSafe.AccountAccessKind.StaticCall && x.account == address(2))) {
                others++;
            }
        }
    }

    /// @notice The depth of the clone's delegation that opens the account frame I of `acct` in `d` (zero if none).
    function _accountFrameDepth(VmSafe.AccountAccess[] memory d, address acct) internal pure returns (uint64) {
        CoreFrames.Frames memory f = CoreFrames.frames(d, acct);
        for (uint256 i = 0; i < d.length; i++) {
            if (CoreFrames.openedBy(f, i) == CoreFrames.I) return d[i].depth;
        }
        return 0;
    }

    /// @notice The frame of a core call, from its sender and its depth below the account frame opened at `base`: I
    /// calls one level below, as the clone; R one level further, still as the clone (a DELEGATECALL keeps the
    /// context); C one level further, as CHECKS (spec §5.1, lines 1365 and 1413).
    function _frameOf(VmSafe.AccountAccess memory x, address acct, uint64 base) internal pure returns (uint8) {
        if (base == 0) return F_NONE;
        if (x.accessor == acct && x.depth == base + 1) return F_I;
        if (x.accessor == acct && x.depth == base + 2) return F_R;
        if (x.accessor == CoreFrames.CHECKS && x.depth == base + 3) return F_C;
        return F_NONE;
    }

    /// @notice T_OTHER if `others` > 0; T_LENGTH if `obs` has neither the length of `seq` nor, with a non-empty
    /// tail, that of `seq || tail`; then the first entry of `obs` whose target (T_TARGET), input (T_INPUT) or frame
    /// (T_FRAME) differs from `seq || tail`; T_MATCH otherwise. `at` is the first index where the two lists diverge.
    function _traceVerdict(VCall[] memory obs, uint256 others, Expect memory e)
        internal
        pure
        returns (uint8 code, uint256 at)
    {
        if (others > 0) return (T_OTHER, 0);
        uint256 ns = e.seq.length;
        uint256 nt = e.tail.length;
        uint256 common = obs.length < ns + nt ? obs.length : ns + nt;
        at = common;
        uint8 first = T_MATCH;
        for (uint256 i = 0; i < common; i++) {
            VCall memory w = i < ns ? e.seq[i] : e.tail[i - ns];
            if (obs[i].to != w.to) first = T_TARGET;
            else if (obs[i].input != w.input) first = T_INPUT;
            else if (obs[i].from != w.from) first = T_FRAME;
            if (first != T_MATCH) {
                at = i;
                break;
            }
        }
        if (obs.length != ns && (nt == 0 || obs.length != ns + nt)) return (T_LENGTH, at);
        return (first, at);
    }

    /// @notice The verifier calls of `acct` in `d` are exactly `e`; on a mismatch the index, the expected and the
    /// observed targets are logged first.
    function _assertTrace(VmSafe.AccountAccess[] memory d, address acct, Expect memory e, bool rejected) internal {
        // The plumbing the projection leaves out: one jump, closed call lists of R and C (spec §5.1).
        if (rejected && (_state(acct) & UPGRADED) != 0) {
            for (uint256 j = 0; j < d.length; j++) {
                assertTrue(d[j].account != CoreFrames.COLD, "upgraded update-spend reached cold");
                assertTrue(d[j].account != CoreFrames.CHECKS, "upgraded update-spend reached checks");
            }
        } else {
            CoreFrames.checkOperation(d, acct);
        }
        (VCall[] memory obs, uint256 others) = _observed(d, acct, rejected);
        (uint8 code, uint256 i) = _traceVerdict(obs, others, e);
        if (code != T_MATCH) {
            uint256 ns = e.seq.length;
            address want = i < ns ? e.seq[i].to : (i - ns < e.tail.length ? e.tail[i - ns].to : address(0));
            emit log_named_uint("trace: mismatch kind", code);
            emit log_named_uint("trace: first divergent index", i);
            emit log_named_uint("trace: other calls", others);
            emit log_named_uint("trace: expected calls", ns);
            emit log_named_uint("trace: optional calls", e.tail.length);
            emit log_named_uint("trace: observed calls", obs.length);
            emit log_named_address("trace: expected target", want);
            emit log_named_address("trace: observed target", i < obs.length ? obs[i].to : address(0));
        }
        assertEq(code, T_MATCH, "trace: the verifier calls are not the expected sequence");
    }

    /// @notice `data` sent by the test at `value` under its own state diff, in a snapshot restored afterwards.
    function _recordCall(address acct, uint256 value, bytes memory data)
        internal
        returns (bool ok, bytes memory ret, VmSafe.AccountAccess[] memory d)
    {
        uint256 id = vm.snapshotState();
        vm.startStateDiffRecording();
        (ok, ret) = acct.call{value: value}(data);
        d = vm.stopAndReturnStateDiff();
        assertTrue(vm.revertToStateAndDelete(id), "fixture: snapshot not restored");
    }

    /// @notice Whether the rejected trace `d` of `data` is exactly the expected one for the failing step `s`.
    function _traceOk(VmSafe.AccountAccess[] memory d, Attr memory at, bytes memory data, Step memory s)
        internal
        view
        returns (bool)
    {
        (VCall[] memory obs, uint256 others) = _observed(d, at.acct, true);
        (uint8 code,) = _traceVerdict(obs, others, _expect(at, data, s));
        return code == T_MATCH;
    }

    /// @notice Whether the applied trace `d` of `data` is exactly the expected one.
    function _traceOkFull(VmSafe.AccountAccess[] memory d, Attr memory at, bytes memory data)
        internal
        view
        returns (bool)
    {
        (VCall[] memory obs, uint256 others) = _observed(d, at.acct, false);
        (uint8 code,) = _traceVerdict(obs, others, _expectFull(at, data));
        return code == T_MATCH;
    }

    /// @notice Spec 5.2 domain of a curve signature of `kind` over `d` by `key`. Kinds 3, 4: a 20-byte non-zero key,
    /// 0 < r < SECP_N, 0 < (s & (2^255 - 1)) <= SECP_N / 2, h not in {0, SECP_N}. Kinds 1, 2: a 64-byte key on the curve
    /// with coordinates in the field, 0 < r, s < P256_N, h not in {0, P256_N}; kind 2 also 37 <= adLen <= 255, the UP
    /// and UV flags, cfLen <= 1966. h is the hash the verifier receives (`_sigHash`).
    function _inDomain(uint8 kind, bytes memory key, bytes32 d, ESig memory s, address acct)
        internal
        pure
        returns (bool)
    {
        uint256 r = uint256(s.r);
        if (kind == CurveSigner.KIND_P256_RAW || kind == CurveSigner.KIND_P256_WEBAUTHN) {
            if (kind == CurveSigner.KIND_P256_WEBAUTHN && !_webauthnInDomain(s)) return false;
            if (key.length != 64 || !_onP256(key)) return false;
            uint256 sv = uint256(s.s);
            uint256 h = uint256(_sigHash(kind, d, s, acct));
            uint256 n = CurveSigner.P256_N;
            return r > 0 && r < n && sv > 0 && sv < n && h != 0 && h != n;
        }
        if (kind == CurveSigner.KIND_SECP256K1_RAW || kind == CurveSigner.KIND_SECP256K1_EIP712) {
            if (key.length != 20 || bytes20(key) == bytes20(0)) return false;
            uint256 sl = uint256(s.s) & ((uint256(1) << 255) - 1);
            uint256 h = uint256(_sigHash(kind, d, s, acct));
            uint256 n = CurveSigner.SECP_N;
            return r > 0 && r < n && sl > 0 && sl <= n / 2 && h != 0 && h != n;
        }
        return false;
    }

    function _webauthnInDomain(ESig memory s) internal pure returns (bool) {
        bytes memory ad = s.authenticatorData;
        return ad.length >= CurveSigner.AD_LEN_MIN && ad.length <= CurveSigner.AD_LEN_MAX
            && (uint8(ad[CurveSigner.FLAGS_OFFSET]) & CurveSigner.FLAGS_UP_UV) == CurveSigner.FLAGS_UP_UV
            && s.fields.length <= CurveSigner.CF_LEN_MAX;
    }

    /// @dev x, y < P and y^2 = x^3 - 3x + b (mod P).
    function _onP256(bytes memory key) internal pure returns (bool) {
        uint256 x = uint256(CurveOps.wordAt(key, 0));
        uint256 y = uint256(CurveOps.wordAt(key, 32));
        if (x >= P256_P || y >= P256_P) return false;
        uint256 rhs = addmod(mulmod(mulmod(x, x, P256_P), x, P256_P), P256_P - mulmod(3, x, P256_P), P256_P);
        return mulmod(y, y, P256_P) == addmod(rhs, P256_B, P256_P);
    }

    // ------------------------------------------------------------------------------------- model internals

    /// @dev Offsets of r of both spend signatures in the bundle.
    struct SpendRAt {
        uint256 r0;
        uint256 r1;
    }

    function _spendSigAt(SpendOp memory sp, uint256 body) internal pure returns (SpendRAt memory o) {
        SpendLayout memory l = CurveOps.spendLayout(sp);
        o.r0 = body - 4 + l.sig0.rAt;
        o.r1 = body - 4 + l.sig1.rAt;
    }

    /// @dev A CALL or STATICCALL made by the clone's frames (I, R) or by C. The core's own STATICCALLs are left out:
    /// those of R, from its depth below the account frame opened at `base`, to C or to the clone's initHash() (spec
    /// §5.1, lines 1413-1415 and 1421-1422). A STATICCALL of I to the clone or to C, or of R to the clone with another
    /// input, is kept: on a rejected bundle it counts among the others.
    function _isObservedCall(VmSafe.AccountAccess memory x, address acct, uint64 base) internal pure returns (bool) {
        bool callKind = x.kind == VmSafe.AccountAccessKind.Call || x.kind == VmSafe.AccountAccessKind.StaticCall;
        if (!callKind || (x.accessor != acct && x.accessor != CoreFrames.CHECKS)) return false;
        bool fromR = x.kind == VmSafe.AccountAccessKind.StaticCall && _frameOf(x, acct, base) == F_R;
        bool initHashRead = x.account == acct && x.data.length == 4 && bytes4(x.data) == CoreFrames.INIT_HASH_SELECTOR;
        bool plumbing = fromR && (x.account == CoreFrames.CHECKS || initHashRead);
        return !plumbing;
    }

    /// @dev 0x01, 0x03 - 0x11, 0x100, P256_SOFT, SLH_VERIFIER.
    function _inVerifierSet(address t) internal pure returns (bool) {
        uint160 v = uint160(t);
        return v == 1 || (v >= 3 && v <= 0x11) || v == 0x100 || t == P256_SOFT || t == SLH_VERIFIER;
    }

    /// @dev Offset of block b in the bundle of `at`; b = number of blocks gives the offset of the spend body.
    function _attrBlockAt(Attr memory at, uint256 b) internal pure returns (uint256 o) {
        o = UPD_HEAD_LEN;
        for (uint256 i = 0; i < b; i++) {
            o += at.recs[i].enc.length;
        }
    }

    /// @dev Room for every call of every step: three per signature, one per proof.
    function _expectCap(Attr memory at) internal pure returns (uint256 cap) {
        cap = 6;
        for (uint256 b = 0; b < at.recs.length; b++) {
            cap += 9 + at.recs[b].dks.length;
        }
    }

    function _vlist(uint256 cap) internal pure returns (VList memory l) {
        l.items = new VCall[](cap);
    }

    function _vpush(VList memory l, address to, bytes memory input, uint8 from) internal pure {
        require(l.n < l.items.length, "oracle: expected list overflow");
        l.items[l.n++] = VCall(to, keccak256(input), from);
    }

    function _vlistDone(VList memory l) internal pure returns (VCall[] memory out) {
        out = new VCall[](l.n);
        for (uint256 i = 0; i < l.n; i++) {
            out[i] = l.items[i];
        }
    }

    /// @dev The index of `s` among the steps of the target (0 sig0, 1 sig1, 2 possession, 2 + k proof k).
    function _stepIndex(Attr memory at, Step memory s) internal pure returns (uint256) {
        if (s.code == S_SIG0) return 0;
        if (s.code == S_SIG1) return 1;
        require(at.target < at.recs.length, "oracle: the spend has no possession or proof step");
        BlockRec memory r = at.recs[at.target];
        if (s.code == S_POSSESSION) {
            require(r.op == OP_REPLACE || r.op == OP_ADD, "oracle: the target has no possession step");
            return 2;
        }
        require(s.code == S_PROOF, "oracle: unknown step");
        require(r.reserve, "oracle: the target has no proof step");
        require(r.proofAt.length == r.dks.length, "oracle: proof offsets and digests differ in number");
        require(s.proof < r.dks.length, "oracle: no such proof");
        return 2 + s.proof;
    }

    /// @dev Every step of block b, each in domain.
    function _blockFull(VList memory l, Attr memory at, bytes memory data, uint256 b) internal view {
        BlockRec memory r = at.recs[b];
        uint256 steps = 2;
        if (r.op == OP_REPLACE || r.op == OP_ADD) steps = 3;
        else if (r.reserve) steps = 2 + r.dks.length;
        VList memory none = _vlist(0);
        for (uint256 i = 0; i < steps; i++) {
            _blockStep(l, none, at, data, b, i, false);
        }
    }

    /// @dev Step `i` of the target (a block or the spend).
    function _targetStep(VList memory l, VList memory t, Attr memory at, bytes memory data, uint256 i, bool defect)
        internal
        view
    {
        if (at.target < at.recs.length) _blockStep(l, t, at, data, at.target, i, defect);
        else _spendStep(l, t, at, data, i, defect);
    }

    /// @dev A curve signature step: kind, key, digest and signature as recorded, the offset of r in the bundle, and
    /// whether an earlier mandatory signature of the same target precedes it.
    struct SigRef {
        uint8 kind;
        bytes key;
        bytes32 d;
        ESig rec;
        uint256 rAt;
        bool earlier;
        uint8 from;
    }

    /// @dev Step `i` of the spend: 0 sig0, 1 sig1.
    function _spendStep(VList memory l, VList memory t, Attr memory at, bytes memory data, uint256 i, bool defect)
        internal
        view
    {
        SpendRAt memory o = _spendSigAt(at.sp, _attrBlockAt(at, at.recs.length));
        SpendOp memory sp = at.sp;
        SigRef memory g = i == 0
            ? SigRef(sp.opening.kind0, sp.opening.key0, sp.digest, sp.sig0, o.r0, false, F_I)
            : SigRef(sp.opening.kind1, sp.opening.key1, sp.digest, sp.sig1, o.r1, true, F_I);
        g.d = _spendVoteMessage(at.acct, sp, i);
        _sigStep(l, t, g, data, at.acct, defect);
    }

    /// @dev Step `i` of block b: 0 sig0, 1 sig1, 2 the possession signature (REPLACE, ADD) or proof i - 2 (op 4).
    function _blockStep(
        VList memory l,
        VList memory t,
        Attr memory at,
        bytes memory data,
        uint256 b,
        uint256 i,
        bool defect
    ) internal view {
        BlockRec memory r = at.recs[b];
        EUpdate memory u = r.u;
        uint256 o = _attrBlockAt(at, b);
        if (r.reserve && i >= 2) {
            _proofCall(l, r, data, o, i - 2);
            return;
        }
        SigRef memory g;
        // The curve pair of INIT_RESERVE is verified by R, every other signature of a block by C (spec §5.1, lines
        // 1360-1361; §7.4, lines 2900-2902 and 2913-2918).
        uint8 pairFrom = r.reserve ? F_R : F_C;
        if (i == 0) {
            g = SigRef(u.opening.kind0, u.opening.key0, r.digest, u.sig0, o + r.sig0RAt, false, pairFrom);
        } else if (i == 1) {
            g = SigRef(u.opening.kind1, u.opening.key1, r.digest, u.sig1, o + r.sig1RAt, true, pairFrom);
        } else {
            require(u.op == OP_REPLACE || u.op == OP_ADD, "oracle: no possession step in this block");
            g = SigRef(u.newKind, u.newKey, _possessionMessage(r), u.newSig, o + r.newSigRAt, true, F_C);
        }
        if (i < 2) g.d = _blockVoteMessage(at.acct, r, i);
        _sigStep(l, t, g, data, at.acct, defect);
    }

    /// @dev Proof k of block `r` at block offset `o`: pk is the 32 bytes after the index byte, sig the SLH_SIG_LEN bytes
    /// after pk, both read from `data`; dk from the record. Never out of domain.
    function _proofCall(VList memory l, BlockRec memory r, bytes memory data, uint256 o, uint256 k) internal pure {
        uint256 p = o + r.proofAt[k];
        require(p + 33 + SLH_SIG_LEN <= data.length, "oracle: read past the calldata");
        bytes32 pk = CurveOps.wordAt(data, p + 1);
        bytes memory sig = _cutOut(data, p + 33, SLH_SIG_LEN);
        // The reserve proofs are verified by C (spec §7.4, line 2919; §5.1, line 1360).
        _vpush(
            l,
            SLH_VERIFIER,
            abi.encodeCall(
                BindingSlhVerifierDouble.verifyPure, (abi.encodePacked(pk), bytes(""), abi.encodePacked(r.dks[k]), sig)
            ),
            F_C
        );
    }

    /// @dev A signature step: the record's ESig with r and s read at `g.rAt` of `data`. A step that is not the defect
    /// must be in domain and adds its verifier calls. The defect: a P-256 step adds its calls unless h is 0 or P256_N
    /// (then none), whatever its point and scalars (kind 2 with out-of-domain WebAuthn fields: revert); a secp256k1
    /// step in domain adds its call, out of domain its call is the optional tail, allowed only after an earlier
    /// mandatory signature of the same target (`g.earlier`).
    function _sigStep(VList memory l, VList memory t, SigRef memory g, bytes memory data, address acct, bool defect)
        internal
        view
    {
        require(g.rAt + 64 <= data.length, "oracle: read past the calldata");
        ESig memory s = ESig(
            g.rec.kind,
            g.rec.authenticatorData,
            g.rec.fields,
            CurveOps.wordAt(data, g.rAt),
            CurveOps.wordAt(data, g.rAt + 32)
        );
        bool inDomain = _inDomain(g.kind, g.key, g.d, s, acct);
        if (!defect) {
            require(inDomain, "oracle: a step before the defect is out of domain");
            _verifierCalls(l, g.kind, g.key, g.d, s, acct, g.from);
            return;
        }
        if (g.kind == CurveSigner.KIND_P256_RAW || g.kind == CurveSigner.KIND_P256_WEBAUTHN) {
            require(
                g.kind == CurveSigner.KIND_P256_RAW || _webauthnInDomain(s),
                "oracle: the WebAuthn fields of the defective step are out of domain"
            );
            uint256 h = uint256(_sigHash(g.kind, g.d, s, acct));
            if (h == 0 || h == CurveSigner.P256_N) return;
            _verifierCalls(l, g.kind, g.key, g.d, s, acct, g.from);
            return;
        }
        if (inDomain) {
            _verifierCalls(l, g.kind, g.key, g.d, s, acct, g.from);
            return;
        }
        require(
            g.kind == CurveSigner.KIND_SECP256K1_RAW || g.kind == CurveSigner.KIND_SECP256K1_EIP712,
            "oracle: unknown signature kind"
        );
        require(g.earlier, "oracle: the defective secp256k1 step is out of domain with no earlier signature");
        _verifierCalls(t, g.kind, g.key, g.d, s, acct, g.from);
    }

    /// @dev Kinds 3, 4: (0x01, I). Kinds 1, 2 (spec 5.2): (0x100, I); if 0x100 does not answer I as valid, (0x100, PV);
    /// if it answers PV as valid, (0x100, PV with the lowest bit of its hash flipped), and the group ends there unless
    /// 0x100 answers that one as valid too; in every other case (P256_SOFT, I) ends the group. The answers of 0x100 are
    /// asked by the test. Every call of the group is made by the frame `from`.
    function _verifierCalls(
        VList memory l,
        uint8 kind,
        bytes memory key,
        bytes32 d,
        ESig memory s,
        address acct,
        uint8 from
    ) internal view {
        bytes memory input = _sigInput(kind, key, d, s, acct);
        if (kind != CurveSigner.KIND_P256_RAW && kind != CurveSigner.KIND_P256_WEBAUTHN) {
            _vpush(l, address(1), input, from);
            return;
        }
        _vpush(l, address(0x100), input, from);
        if (_p256AnswersValid(input)) return;
        bytes memory pv = abi.encodePacked(UPD_PV_H, UPD_PV_R, UPD_PV_S, UPD_PV_X, UPD_PV_Y);
        _vpush(l, address(0x100), pv, from);
        if (_p256AnswersValid(pv)) {
            // A backend that accepts the known vector is asked the same vector over another hash, and decides only
            // if it refuses that one.
            bytes memory pvNeg =
                abi.encodePacked(UPD_PV_H ^ bytes32(uint256(1)), UPD_PV_R, UPD_PV_S, UPD_PV_X, UPD_PV_Y);
            _vpush(l, address(0x100), pvNeg, from);
            if (!_p256AnswersValid(pvNeg)) return;
        }
        _vpush(l, P256_SOFT, input, from);
    }

    /// @dev 0x100 answers `input` with exactly the 32-byte word 1 (spec 5.2: the only valid answer).
    function _p256AnswersValid(bytes memory input) internal view returns (bool) {
        (bool ok, bytes memory ret) = address(0x100).staticcall(input);
        return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
    }

    function _cutOut(bytes memory b, uint256 from, uint256 len) internal pure returns (bytes memory out) {
        require(from + len <= b.length, "oracle: read past the calldata");
        out = new bytes(len);
        assembly ("memory-safe") {
            mcopy(add(out, 32), add(add(b, 32), from), len)
        }
    }

    function _siblingKind(uint8 kind) internal pure returns (uint8) {
        if (kind == CurveSigner.KIND_P256_RAW) return CurveSigner.KIND_P256_WEBAUTHN;
        if (kind == CurveSigner.KIND_P256_WEBAUTHN) return CurveSigner.KIND_P256_RAW;
        if (kind == CurveSigner.KIND_SECP256K1_RAW) return CurveSigner.KIND_SECP256K1_EIP712;
        return CurveSigner.KIND_SECP256K1_RAW;
    }

    /// @notice On the configuration of `a`: block 1 tries to replace slot 1 by the twin of slot 0 (slots 2 and 3
    /// sign), a duplicate candidate at CONFIG step 9; the spend body reveals slots 0 and 1 of the configuration
    /// that block would have installed.
    function _twinSpendBundle(Acct memory a) internal view returns (bytes memory) {
        BlockSpec memory twin = _replaceKeySpec(2, 3, 1, _siblingKind(a.kinds[0]), a.sks[0]);
        UpdChain memory c = _updBuild(a, _specs2(twin, _reserveSpec(2, 3, 1)), _updateNonce(a.addr), "twin-spend");
        return _updBundle(c, _spendOn(c.models[2], 0, 1, _payCalls(), _nonce(a.addr)));
    }

    /// @dev k = 1: REPLACE of slot 1 by a fresh P-256 key, signed by slots 0 and 2; k = 2: then op 4 0->1 signed by 0, 2.
    function _tu5Chain(Acct memory a, uint256 k) internal view returns (UpdChain memory) {
        BlockSpec memory r = _replaceSpec(0, 2, 1, CurveSigner.KIND_P256_RAW);
        BlockSpec[] memory s = k == 1 ? _specs1(r) : _specs2(r, _reserveSpec(0, 2, 1));
        return _updBuild(a, s, _updateNonce(a.addr), keccak256(abi.encode("tu5", k)));
    }
}

/// @notice UPDSPEND 3-5: blocks applied in order on the result of the previous one, the final spend on the final
/// configuration, writes and logs of an applied bundle, and the rollback of everything on a later failure.
contract UpdateSpendEffectsTest is UpdateSpendBase {
    // UPDSPEND 3; spec 6.2 R1-c and R1-e ("0->1->2 is valid in one batch"): block 1 is op 4 0->1, block 2 is
    // op 4 1->2 built on the result of block 1 (opening of c1, pqRoot = root(1, W1), oldSalt = newSalt1, PqOpeningOld
    // = (1, W1), updateNonce + 2); the spend runs on the configuration after block 2. PQ_ROOT_SLOT ends at root(2, W2)
    // with exactly one write; the account logs PqChanged(1, W1), KeyChanged(un+1, 4, 0, root1, salt1), PqChanged(2,
    // W2), KeyChanged(un+2, 4, 0, root2, salt2), Executed(d) (`_updApplies`); the state word is
    // stateAfterSpend(stateAfterConfig(stateAfterConfig(st, c1), c2)). Callvalue 0 and > 0.
    function test_UPDSPEND_3_reserveZeroToOneToTwo_sameBatch_applies() public {
        _reserveZeroToOneToTwo(0);
        _reserveZeroToOneToTwo(1);
    }

    function _reserveZeroToOneToTwo(uint256 v) internal {
        Acct memory a = _updNoReserve(keccak256(abi.encode("tu1", v)), 4, [uint8(3), 1, 4, 2]);
        uint16 un = _updateNonce(a.addr);
        UpdChain memory c = _updBuild(a, _specs2(_reserveSpec(0, 1, 1), _reserveSpec(1, 3, 2)), un, bytes32(v));
        _assertChainedReserves(c, un);
        uint256 expected = CurveRef.stateAfterSpend(
            CurveRef.stateAfterConfig(CurveRef.stateAfterConfig(_state(a.addr), c.models[1].c), c.models[2].c)
        );
        SpendOp memory sp = _spendOn(c.models[2], 0, 2, _payCalls(), _nonce(a.addr));
        _updApplies(a.addr, c, sp, _updBundle(c, sp), v == 0 ? 0 : RESERVE_VALUE);
        assertEq(_state(a.addr), expected, "update and spend: state word");
        bytes32 w2Root = ReserveRef.root(2, c.reserves[1].newKeyIds);
        assertEq(_pqRootStored(a.addr), w2Root, "update and spend: PQ_ROOT_SLOT is not root(2, W2)");
        assertTrue(
            w2Root != ReserveRef.root(1, c.reserves[1].newKeyIds), "update and spend: 0->1->2 and 0->2 share the root"
        );
    }

    /// @dev Block 2 is built on the result of block 1 (spec 7.4: each block receives its predecessor's root).
    function _assertChainedReserves(UpdChain memory c, uint16 un) internal pure {
        ReserveOp memory r1 = c.reserves[0];
        ReserveOp memory r2 = c.reserves[1];
        assertEq(uint256(r1.updateNonce), uint256(un) + 1, "fixture: block 1 updateNonce");
        assertEq(uint256(r2.updateNonce), uint256(un) + 2, "fixture: block 2 updateNonce");
        assertEq(uint256(r1.newEpoch), 1, "fixture: epoch after block 1");
        assertEq(uint256(r2.oldEpoch), 1, "fixture: PqOpeningOld epoch of block 2");
        assertEq(keccak256(abi.encode(r2.oldKeyIds)), keccak256(abi.encode(r1.newKeyIds)), "fixture: V of block 2");
        assertEq(r2.u.pqRoot, r1.newRoot, "fixture: pqRoot of block 2");
        assertEq(r2.u.oldSalt, r1.u.newSalt, "fixture: oldSalt of block 2");
        assertEq(r2.u.opening.x, c.models[1].x, "fixture: block 2 does not open c1");
        assertEq(ReserveRef.nonzeroCount(r2.newKeyIds), 2, "fixture: W2 has two fingerprints");
        assertEq(r2.newRoot, ReserveRef.root(2, r2.newKeyIds), "fixture: root2 is not root(2, W2)");
    }

    // UPDSPEND 3 / CONFIG 8d; spec 6.2 R1-e ("0->2->3 is not"): block 1 op 4 0->2, block 2 op 4 2->3 built
    // on the result of block 1. Block 2 opens V with two fingerprints: BadConfig, nothing written. Control: block 1
    // alone and the spend apply.
    function test_UPDSPEND_3_badConfig_reserveZeroToTwoThenThree_sameBatch() public {
        Acct memory a = _updNoReserve("tu2", 3, [uint8(4), 3, 1, 0]);
        uint16 un = _updateNonce(a.addr);
        UpdChain memory c = _updBuild(a, _specs2(_reserveSpec(0, 2, 3), _reserveSpec(1, 2, 4)), un, "tu2");
        assertEq(ReserveRef.nonzeroCount(c.reserves[1].oldKeyIds), 2, "fixture: block 2 opens V with m = 2");
        SpendOp memory sp = _spendOn(c.models[2], 0, 1, _payCalls(), _nonce(a.addr));
        _updRejects(a.addr, _updBundle(c, sp), errBadConfig());

        UpdChain memory one = _updBuild(a, _specs1(_reserveSpec(0, 2, 3)), un, "tu2");
        SpendOp memory sp1 = _spendOn(one.models[1], 0, 1, _payCalls(), _nonce(a.addr));
        _updApplies(a.addr, one, sp1, _updBundle(one, sp1), 0);
    }

    // UPDSPEND 5 (spec 7.4: PQ_ROOT_SLOT is written only if the root changed; the spend runs with LOCK on the
    // final state word): k = 1, 2, 3 blocks of REPLACE, ADD and REMOVE, then a spend with one call. No write of
    // PQ_ROOT_SLOT, committed or reverted; exactly two writes of STATE_SLOT, final | LOCK then final, both with
    // nonce + 1 and the final commitment (`_updApplies`); the call reads state() == final | LOCK.
    function test_UPDSPEND_5_rootWrittenOnlyIfChanged_singleLock() public {
        for (uint256 k = 1; k <= 3; k++) {
            _curveOnlyBundle(k);
        }
    }

    function _curveOnlyBundle(uint256 k) internal {
        Acct memory a = _updAccount(_updSpec(keccak256(abi.encode("tu3", k)), 3, [uint8(3), 4, 1, 0]));
        BlockSpec[] memory s;
        if (k == 1) s = _specs1(_replaceSpec(0, 1, 2, 3));
        else if (k == 2) s = _specs2(_addSpec(0, 1, 4), _replaceSpec(0, 3, 3, 1));
        else s = _specs3(_addSpec(0, 1, 2), _removeSpec(1, 2), _replaceSpec(0, 2, 0, 3));
        UpdChain memory c = _updBuild(a, s, _updateNonce(a.addr), bytes32(k));
        assertEq(c.models[k].pqRoot, a.pqRoot, "fixture: curve blocks keep the root");
        SpendOp memory sp = _spendOn(c.models[k], 0, 1, _observeCall(), _nonce(a.addr));
        uint256 st = _state(a.addr);
        uint256 fin = _finalState(st, c);
        assertEq(uint256(CurveRef.nonceOf(fin)), uint256(CurveRef.nonceOf(st)) + 1, "fixture: final nonce");
        uint256 seen = updProbe.count();
        _updApplies(a.addr, c, sp, _updBundle(c, sp), k == 2 ? RESERVE_VALUE : 0);
        assertEq(updProbe.count(), seen + 1, "update and spend: the call did not run once");
        assertEq(updProbe.lastSender(), a.addr, "update and spend: the call was not made by the account");
        assertEq(updProbe.lastValue(), UPD_PROBE_VALUE, "update and spend: call value");
        assertEq(updProbe.lastStateSeen(), fin | LOCK, "update and spend: state() during the call is not final | LOCK");
        assertEq(_commitmentHigh(a.addr), uint256(c.models[k].c) >> 64, "update and spend: final commitment");
    }

    // UPDSPEND 5; spec 6.2 R1-e ("every CALL failure undoes everything, events included"): REPLACE then op 4
    // 0->1, and a spend whose last call reverts with data R (empty, one byte, a custom error, Error(string), Panic,
    // 1,000 bytes). The bundle reverts with exactly R; STATE_SLOT, PQ_ROOT_SLOT, balances and token state are
    // unchanged; every storage write of the frame is reverted. Control: the same bundle without the reverting call
    // applies.
    function test_UPDSPEND_5_finalCallReverts_everythingUndone() public {
        Acct memory a = _updNoReserve("tu4", 4, [uint8(1), 3, 2, 4]);
        UpdChain memory c =
            _updBuild(a, _specs2(_replaceSpec(1, 3, 0, 3), _reserveSpec(1, 2, 1)), _updateNonce(a.addr), "tu4");
        bytes[] memory reasons = _revertReasons();
        uint256 payee = UPD_PAYEE.balance;
        uint256 seen = updProbe.count();
        for (uint256 i = 0; i < reasons.length; i++) {
            SpendOp memory sp = _spendOn(c.models[2], 0, 1, _revertingBatch(reasons[i], true), _nonce(a.addr));
            _rejectsAfterCalls(a.addr, _updBundle(c, sp), reasons[i], sp.calls, "");
        }
        assertEq(UPD_PAYEE.balance, payee, "update and spend: the ETH transfer was not undone");
        assertEq(updProbe.count(), seen, "update and spend: the probe call was not undone");
        SpendOp memory ok = _spendOn(c.models[2], 0, 1, _revertingBatch("", false), _nonce(a.addr));
        _updApplies(a.addr, c, ok, _updBundle(c, ok), 0);
        assertEq(UPD_PAYEE.balance, payee + 1 ether, "rollback control: the transfer did not run");
    }

    function _revertReasons() internal pure returns (bytes[] memory r) {
        r = new bytes[](6);
        r[0] = "";
        r[1] = hex"2a";
        r[2] = abi.encodeWithSelector(bytes4(keccak256("CallFailed(uint256,address)")), 7, address(0xBEEF));
        r[3] = abi.encodeWithSignature("Error(string)", "inner call failed");
        r[4] = abi.encodeWithSignature("Panic(uint256)", 0x11);
        r[5] = new bytes(1000);
        r[5][0] = 0xAB;
        r[5][999] = 0xCD;
    }

    /// @notice An ETH transfer to UPD_PAYEE, the probe call, an ERC-20 approve and transfer, and (with `withRevert`)
    /// last a call that reverts with `reason`.
    function _revertingBatch(bytes memory reason, bool withRevert) internal view returns (ECall[] memory cs) {
        ECall[] memory t = _tokenCalls();
        cs = new ECall[](withRevert ? 5 : 4);
        cs[0] = ECall(UPD_PAYEE, 1 ether, 1_000_000, "");
        cs[1] = ECall(address(updProbe), UPD_PROBE_VALUE, 1_000_000, abi.encodeCall(BundleProbe.observe, ()));
        cs[2] = t[0];
        cs[3] = t[1];
        if (withRevert) {
            cs[4] = ECall(address(updReverter), 0, 1_000_000, abi.encodeCall(BundleReverter.revertWith, (reason)));
        }
    }

    // UPDSPEND 4 (the final spend is checked as in spec 7.1 against the final state word): after k = 1 and
    // k = 2 valid blocks (REPLACE of slot 1, then op 4 0->1), one defect at a time in the final spend signed by slots
    // 1 and 3: validUntil 0 and past -> Expired (SPEND 3); the opening of the configuration before the batch ->
    // BadConfig (4); a signature of the key the batch replaced -> BadAuth (9); a trailing byte and a call count of one
    // more or one less -> BadEncoding (6); the nonce at 2^40 - 1 -> Overflow (7). Nothing written in every case.
    // Control: the valid bundle applies.
    function test_UPDSPEND_4_finalSpendDefectsAfterValidBlocks() public {
        for (uint256 k = 1; k <= 2; k++) {
            Acct memory a = _updNoReserve(keccak256(abi.encode("tu5", k)), 4, [uint8(3), 1, 4, 2]);
            UpdChain memory c = _tu5Chain(a, k);
            bytes[] memory bad = _spendDefects(a, c);
            _updRejects(a.addr, bad[0], errExpired());
            _updRejects(a.addr, bad[1], errExpired());
            _updRejects(a.addr, bad[2], errBadConfig());
            _updRejects(a.addr, bad[3], errBadAuth());
            _updRejects(a.addr, bad[4], errBadEncoding());
            _updRejects(a.addr, bad[5], errBadEncoding());
            _updRejects(a.addr, bad[6], errBadEncoding());
            _nonceAtMaxOverflow(a, c, k);
            SpendOp memory good = _spendOn(c.models[k], 1, 3, _payCalls(), _nonce(a.addr));
            _updApplies(a.addr, c, good, _updBundle(c, good), 0);
        }
    }

    function _nonceAtMaxOverflow(Acct memory a, UpdChain memory c, uint256 k) internal {
        uint256 id = vm.snapshotState();
        _setNonce(a.addr, uint64(NONCE_MAX));
        SpendOp memory atMax = _spendOn(c.models[k], 1, 3, _payCalls(), uint64(NONCE_MAX));
        _updRejects(a.addr, _updBundle(c, atMax), errOverflow());
        assertTrue(vm.revertToStateAndDelete(id), "fixture: snapshot not restored");
    }

    // Seed the repeated material in the fixture to test the final spend's pair check after valid updates.
    function test_UPDSPEND_4_badAuth_finalSpendEqualRevealedKeysNoVerifierCall() public {
        for (uint256 k = 1; k <= 2; k++) {
            AccountSpec memory spec = _updSpec(keccak256(abi.encode("tu5-twin", k)), 4, [uint8(3), 4, 1, 2]);
            spec.sks[1] = spec.sks[0];
            spec.pqEpoch = 0;
            spec.keyIds[0] = 0;
            spec.keyIds[1] = 0;
            Acct memory a = _updAccount(spec);
            BlockSpec memory fresh = _replaceSpec(2, 3, 2, 1);
            BlockSpec[] memory s = k == 1 ? _specs1(fresh) : _specs2(fresh, _reserveSpec(2, 3, 1));
            UpdChain memory c = _updBuild(a, s, _updateNonce(a.addr), bytes32(k));
            assertEq(keccak256(c.models[k].keys[0]), keccak256(c.models[k].keys[1]), "fixture: slots 0, 1 not twins");
            SpendOp memory neg = _spendOn(c.models[k], 0, 1, _payCalls(), _nonce(a.addr));
            SpendOp memory pos = _spendOn(c.models[k], 0, 2, _payCalls(), _nonce(a.addr));
            bytes memory dn = _updBundle(c, neg);
            bytes memory dp = _updBundle(c, pos);
            _rejectsTraced(_attr(a.addr, c.recs, k, neg), dn, errBadAuth(), _step(S_BEFORE));
            _appliesTraced(_attr(a.addr, c.recs, k, pos), c, dp);
            _updApplies(a.addr, c, pos, dp, RESERVE_VALUE);
        }
    }
}

/// @notice UPDSPEND 2 and 3: the grammar of the bundle (every strict prefix, k against the blocks present, an extra
/// reserve proof after the last block) and the order of dependent blocks.
contract UpdateSpendGrammarTest is UpdateSpendBase {
    // UPDSPEND 2-4 (rule R1: every read past calldatasize is BadEncoding): a valid bundle with two blocks
    // (REPLACE, op 4 0->1) and a spend with two calls; every strict prefix from the selector alone (k missing) to the
    // last byte but one is BadEncoding and writes nothing. Every prefix reads the spend body, if any, at its own
    // offset, so the spec fixes the error. Callvalue alternates between 0 and > 0 over the prefixes. Control: the whole
    // bundle applies. The prefix lengths are split in two halves so that each test stays well under the gas cap.
    function test_UPDSPEND_2_3_4_badEncoding_everyStrictPrefix_part1of2() public {
        _everyStrictPrefix(1);
    }

    function test_UPDSPEND_2_3_4_badEncoding_everyStrictPrefix_part2of2() public {
        _everyStrictPrefix(2);
    }

    /// @dev Part 1 covers the lengths [4, mid), part 2 the lengths [mid, full), with mid = 4 + (full - 4) / 2.
    function _everyStrictPrefix(uint256 part) internal {
        (Acct memory a, UpdChain memory c, SpendOp memory sp) = _twoBlockGrammarBundle();
        bytes memory data = _updBundle(c, sp);
        AccountSnap memory before = _snap(a.addr);
        uint256 mid = 4 + (data.length - 4) / 2;
        uint256 from = part == 1 ? 4 : mid;
        uint256 to = part == 1 ? mid : data.length;
        for (uint256 len = from; len < to; len++) {
            _rejectsPrefix(a.addr, data, len, len % 2 == 0 ? 0 : RESERVE_VALUE);
            _assertUnchanged(a.addr, before);
        }
        _updApplies(a.addr, c, sp, data, 0);
    }

    function _twoBlockGrammarBundle() internal returns (Acct memory a, UpdChain memory c, SpendOp memory sp) {
        a = _updNoReserve("tu6", 3, [uint8(3), 4, 3, 0]);
        c = _updBuild(a, _specs2(_replaceSpec(0, 1, 2, 3), _reserveSpec(1, 2, 1)), _updateNonce(a.addr), "tu6");
        ECall[] memory cs = new ECall[](2);
        cs[0] = _observeCall()[0];
        cs[1] = ECall(UPD_PAYEE, 1 gwei, 1_000_000, "");
        sp = _spendOn(c.models[2], 0, 2, cs, _nonce(a.addr));
    }

    /// @dev The first `len` bytes of `data` revert with exactly BadEncoding and keep no storage write.
    function _rejectsPrefix(address acct, bytes memory data, uint256 len, uint256 value) internal {
        uint256 full = data.length;
        uint256 mark = _reserveMemMark();
        assembly ("memory-safe") {
            mstore(data, len)
        }
        vm.startStateDiffRecording();
        (bool ok, bytes memory ret) = acct.call{value: value}(data);
        VmSafe.AccountAccess[] memory d = vm.stopAndReturnStateDiff();
        assembly ("memory-safe") {
            mstore(data, full)
        }
        if (ok || keccak256(ret) != keccak256(errBadEncoding())) {
            emit log_named_uint("prefix length", len);
            assertFalse(ok, "update and spend: a strict prefix is accepted");
            assertEq(ret, errBadEncoding(), "update and spend: a strict prefix is not BadEncoding");
        }
        _assertAllWritesReverted(d);
        _reserveMemRelease(mark);
    }

    // UPDSPEND 2 by reference (reserve-proof boundary rule): the same bundles, with 2 and 3 blocks,
    // sent with k = blocks + 1 (the spend body is read as one more UpdateBlock) and with k = blocks - 1 (the last
    // block is read as the spend body). Revert, nothing written, and the error that `UpdSpendRef` derives from the
    // bytes read at that offset on the state after the parsed blocks (BadEncoding for this body read as a block: its
    // validUntil starts with a zero byte, an invalid hdr). Every fixture must give an exact verdict: a derivation that
    // stops fails the test. Control: the bundle with the right k applies.
    function test_UPDSPEND_2_byReference_kAboveOrBelowTheBlocksPresent() public {
        (Acct memory a, UpdChain memory c, SpendOp memory sp) = _twoBlockGrammarBundle();
        bytes memory data = _updBundle(c, sp);
        _kAbove(a, c, data);
        _kBelow(a, c, data);
        _updApplies(a.addr, c, sp, data, 0);
        _kMismatch(2);
        _kMismatch(3);
    }

    function _kMismatch(uint256 blocks) internal {
        Acct memory a = _updNoReserve(keccak256(abi.encode("tu7", blocks)), 4, [uint8(3), 1, 4, 2]);
        UpdChain memory c = _tu7Chain(a, blocks);
        SpendOp memory sp = _spendOn(c.models[blocks], 0, 2, _payCalls(), _nonce(a.addr));
        bytes memory data = _updBundle(c, sp);
        _kAbove(a, c, data);
        _kBelow(a, c, data);
        _updApplies(a.addr, c, sp, data, 0);
    }

    function _kAbove(Acct memory a, UpdChain memory c, bytes memory data) internal {
        uint256 blocks = c.recs.length;
        bytes memory above = GlauxEncoder.withByte(data, 4, uint8(blocks + 1));
        uint256 st = _stateAfter(_state(a.addr), c, blocks);
        UpdSpendRef.Verdict v =
            UpdSpendRef.blockAt(above, _bodyAt(c), st, c.models[blocks].pqRoot, a.addr, CurveRef.initHash(IMPL));
        assertTrue(v == UpdSpendRef.Verdict.BadEncoding, "reference: the body read as a block");
        _rejectsByRef(a.addr, above, v);
    }

    function _kBelow(Acct memory a, UpdChain memory c, bytes memory data) internal {
        uint256 blocks = c.recs.length;
        bytes memory below = GlauxEncoder.withByte(data, 4, uint8(blocks - 1));
        uint256 st = _stateAfter(_state(a.addr), c, blocks - 1);
        UpdSpendRef.Verdict v =
            UpdSpendRef.spendAt(below, _blockAt(c, blocks - 1), st, a.addr, CurveRef.initHash(IMPL), block.timestamp);
        _rejectsByRef(a.addr, below, v);
    }

    /// @dev 2 blocks: REPLACE of slot 2 by a P-256 key (slots 0, 1), REPLACE of slot 1 by a secp256k1 key (slots 0, 2).
    /// 3 blocks: REPLACE of slot 2, op 4 0->1, REPLACE of slot 3 by an EIP-712 key (slots 0, 1).
    function _tu7Chain(Acct memory a, uint256 blocks) internal view returns (UpdChain memory) {
        BlockSpec[] memory s = blocks == 2
            ? _specs2(_replaceSpec(0, 1, 2, 1), _replaceSpec(0, 2, 1, 3))
            : _specs3(_replaceSpec(0, 1, 2, 1), _reserveSpec(0, 2, 1), _replaceSpec(0, 1, 3, 4));
        return _updBuild(a, s, _updateNonce(a.addr), keccak256(abi.encode("tu7", blocks)));
    }

    // PROOF-TRAIL-1. UPDSPEND 3 by reference (reserve-proof boundary rule): the last block is op 4
    // 0->1 and one more complete, well-formed PqSig follows it before the spend body: a copy of the block's proof, and
    // a proof at index 3 for a fresh key over the right digest. Revert, nothing written, and the error that
    // `UpdSpendRef` derives from the bytes after the last block read as the spend body, on the state after both blocks.
    // Every fixture must give an exact verdict: a derivation that stops fails the test. Control: the bundle without the
    // extra proof applies.
    function test_UPDSPEND_3_byReference_extraReserveProofAfterTheLastBlock() public {
        Acct memory a = _updNoReserve("tu8", 4, [uint8(1), 3, 4, 2]);
        UpdChain memory c =
            _updBuild(a, _specs2(_replaceSpec(0, 1, 3, 3), _reserveSpec(1, 2, 1)), _updateNonce(a.addr), "tu8");
        SpendOp memory sp = _spendOn(c.models[2], 0, 2, _payCalls(), _nonce(a.addr));
        ReserveOp memory r = c.reserves[1];
        _extraProof(a, c, sp, GlauxEncoder.pqSig(r.proofs[0]));
        bytes32 pk3 = ReserveRef.slhPk("tu8.extra", 3);
        bytes memory p3 = _proofAt3(a, r, pk3);
        _extraProof(a, c, sp, p3);
        _updApplies(a.addr, c, sp, _updBundle(c, sp), RESERVE_VALUE);
    }

    /// @dev A well-formed proof at index 3 for the key `pk3`, over the digest of the block's CONFIG and roots.
    function _proofAt3(Acct memory a, ReserveOp memory r, bytes32 pk3) internal pure returns (bytes memory) {
        bytes32 keyId3 = ReserveRef.keyIdOf(pk3);
        return GlauxEncoder.pqSig(ReserveOps.proof(a.addr, r.digest, r.u.pqRoot, r.newRoot, 3, keyId3, pk3));
    }

    function _extraProof(Acct memory a, UpdChain memory c, SpendOp memory sp, bytes memory extra) internal {
        bytes memory data = _updBundleK(uint8(c.recs.length), c.recs, bytes.concat(extra, _updBody(sp)));
        uint256 st = _stateAfter(_state(a.addr), c, c.recs.length);
        UpdSpendRef.Verdict v =
            UpdSpendRef.spendAt(data, _bodyAt(c), st, a.addr, CurveRef.initHash(IMPL), block.timestamp);
        _rejectsByRef(a.addr, data, v);
    }

    // UPDSPEND 3 / CONFIG 3 (each block opens the configuration its predecessor installs): dependent blocks x
    // (REPLACE of slot 2) and z (REPLACE of slot 1 signed on x's configuration). Order (z, x) -> BadConfig (z opens a
    // configuration the account does not commit); (x, x) -> BadConfig (the second x opens the configuration that x
    // replaced). Nothing written. Control: (x, z) applies.
    function test_UPDSPEND_3_badConfig_blocksSwappedOrRepeated() public {
        Acct memory a = _updAccount(_updSpec("tu9", 3, [uint8(3), 4, 2, 0]));
        UpdChain memory c =
            _updBuild(a, _specs2(_replaceSpec(0, 1, 2, 1), _replaceSpec(0, 2, 1, 3)), _updateNonce(a.addr), "tu9");
        SpendOp memory sp = _spendOn(c.models[2], 1, 2, _payCalls(), _nonce(a.addr));
        bytes memory body = _updBody(sp);
        _updRejects(a.addr, _updBundleK(2, _recs2(c.recs[1], c.recs[0]), body), errBadConfig());
        _updRejects(a.addr, _updBundleK(2, _recs2(c.recs[0], c.recs[0]), body), errBadConfig());
        _updApplies(a.addr, c, sp, _updBundle(c, sp), 0);
    }

    function test_UPDSPEND_2_badEncoding_zeroBlocksWithValidSpendBody() public {
        Acct memory a = _updNoReserve("zero-blocks", 3, [uint8(3), 4, 3, 0]);
        SpendOp memory sp = _spendOn(a, 0, 1, _observeCall(), _nonce(a.addr));
        bytes memory data = _updBundleK(0, new BlockRec[](0), _updBody(sp));
        _updRejects(a.addr, data, errBadEncoding());
        _callOk(a.addr, 0, _spendCalldata(sp));
    }
}

/// @notice UPDSPEND 1: the state guards before any field, for a valid bundle and for every final-spend defect, and the
/// re-entry under LOCK.
contract UpdateSpendGuardTest is UpdateSpendBase {
    // UPDSPEND 1 (PD-05: the state guard precedes every field): the valid bundle (k = 2) and the same
    // bundle with each final-spend defect (validUntil 0 and past, opening before the batch, replaced-key signature,
    // trailing byte, call count + 1 and - 1, the nonce at its maximum) and a duplicate candidate, on state zero, ANCHORED
    // off, LOCK, MODE_PQ and UPGRADED. Both call values give BadState for base guards or NoModule under upgraded
    // dispatch (spec §8.1), with no writes. The valid bundle applies after restoring the state.
    function test_UPDSPEND_1_badState_validBundleUnderEveryGuardFlag() public {
        Acct memory a = _updNoReserve("tu10", 4, [uint8(3), 1, 4, 2]);
        UpdChain memory c = _tu5Chain(a, 2);
        SpendOp memory sp = _spendOn(c.models[2], 1, 3, _payCalls(), _nonce(a.addr));
        bytes memory good = _updBundle(c, sp);
        bytes[] memory all = _guardInputs(a, c, good);
        _guardRows(a.addr, all);
        // The nonce at its maximum under each guard: the guard still wins.
        uint256 id = vm.snapshotState();
        _setNonce(a.addr, uint64(NONCE_MAX));
        bytes[] memory atMax = new bytes[](1);
        atMax[0] = _updBundle(c, _spendOn(c.models[2], 1, 3, _payCalls(), uint64(NONCE_MAX)));
        _guardRows(a.addr, atMax);
        assertTrue(vm.revertToStateAndDelete(id), "fixture: snapshot not restored");
        _updApplies(a.addr, c, sp, good, RESERVE_VALUE);
    }

    function _guardInputs(Acct memory a, UpdChain memory c, bytes memory good)
        internal
        view
        returns (bytes[] memory all)
    {
        bytes[] memory d = _spendDefects(a, c);
        all = new bytes[](9);
        all[0] = good;
        for (uint256 i = 0; i < d.length; i++) {
            all[i + 1] = d[i];
        }
        all[8] = _twinSpendBundle(a);
    }

    // Re-entry (spec 7.1: a re-entry during the calls finds LOCK on): a spend whose call re-enters the account
    // with a valid SEL_UPDATE_SPEND bundle (valid for the state the outer operation leaves) reverts with BadState, the
    // revert of the inner call bubbled by the call target; outer SEL_SPEND and outer SEL_UPDATE_SPEND, callvalue 0 and
    // > 0, nothing written. Control: without the re-entry the outer operation applies, and the inner bundle then
    // applies on its own.
    function test_UPDSPEND_1_badState_reentryWithValidBundleUnderLock() public {
        _reentry(false);
        _reentry(true);
    }

    function _reentry(bool outerIsBundle) internal {
        Acct memory a = _updNoReserve(keccak256(abi.encode("tu10-reentry", outerIsBundle)), 3, [uint8(4), 1, 3, 0]);
        UpdChain memory outer;
        {
            BlockSpec[] memory outerSpecs = outerIsBundle ? _specs1(_replaceSpec(0, 2, 1, 3)) : new BlockSpec[](0);
            outer = _updBuild(a, outerSpecs, _updateNonce(a.addr), "tu10-outer");
        }
        Acct memory mid = outer.models[outer.recs.length];
        UpdChain memory inner = _updBuild(
            mid,
            _specs2(_replaceSpec(0, 1, 2, 4), _reserveSpec(1, 2, 3)),
            _updateNonce(a.addr) + uint16(outer.recs.length),
            "tu10-inner"
        );
        SpendOp memory innerSp = _spendOn(inner.models[2], 0, 2, _observeCall(), _nonce(a.addr) + 1);
        bytes memory innerData = _updBundle(inner, innerSp);
        updReenterer.arm(a.addr, innerData);
        {
            ECall[] memory poke = CurveOps.oneCall(address(updReenterer), 0, abi.encodeCall(BundleReenterer.poke, ()));
            SpendOp memory outerSp = _spendOn(mid, 0, 1, poke, _nonce(a.addr));
            bytes memory outerData = outerIsBundle ? _updBundle(outer, outerSp) : _spendCalldata(outerSp);
            _rejectsAfterCalls(a.addr, outerData, errBadState(), poke, innerData);
        }

        SpendOp memory plain = _spendOn(mid, 0, 1, _observeCall(), _nonce(a.addr));
        if (outerIsBundle) _updApplies(a.addr, outer, plain, _updBundle(outer, plain), 0);
        else _callOk(a.addr, 0, _spendCalldata(plain));
        _updApplies(a.addr, inner, innerSp, innerData, 0);
    }
}

/// @notice Twin-key fixtures for K3b (twins in block j of k) and K3f (twins in the final spend after k valid blocks).
/// @dev Slots i0 and i1 hold the same secret under kinds (ka, kb); the other slots hold independent secp256k1 keys.
/// q is the lowest other slot and (p0, p1) = (min(i0, q), max(i0, q)) is the distinct pair. In K3b the target block
/// uses the twin or distinct pair with the same block contents. The other blocks and the final spend use the distinct
/// pair. In K3f all blocks use the distinct pair, and the final spend uses either pair on the resulting configuration.
abstract contract UpdateSpendTwinBase is UpdateSpendBase {
    /// @dev Whether 0x100 is the native P-256 precompile (Osaka): it answers the known vector with exactly the 32-byte
    /// word 1. Where it does not (Prague), 0x100 must have no code: a fixture that left code there fails here instead
    /// of passing as a native run. Forge refuses to etch a native precompile, so a test that replaces 0x100 runs its
    /// native variant when this is true (the pattern of the verifier tests).
    function _p256Native() internal view returns (bool native) {
        (bool ok, bytes memory ret) =
            address(0x100).staticcall(abi.encodePacked(UPD_PV_H, UPD_PV_R, UPD_PV_S, UPD_PV_X, UPD_PV_Y));
        native = ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
        if (!native) assertEq(address(0x100).code.length, 0, "fixture: 0x100 has code without a native precompile");
    }

    /// @dev A 0x100 that accepts every valid P-256 input. Prague: the software verifier runtime is etched at 0x100.
    /// Osaka (`native`): the precompile already answers, and there is nothing to install.
    function _installP256Model(bool native) internal {
        if (!native) vm.etch(address(0x100), P256_SOFT.code);
    }

    struct Twin {
        uint8 n;
        uint8[4] kinds;
        uint8 i0;
        uint8 i1;
        uint8 q;
        uint8 p0;
        uint8 p1;
        bytes32 tag;
    }

    /// @dev The twin bundle (block j signed by the twins) and its positive control (signed by p0, p1), with the same
    /// block contents, and the final spend signed by p0, p1 on the configuration after the blocks.
    struct Case3 {
        UpdChain n;
        UpdChain p;
        SpendOp sp;
        bytes dataN;
        bytes dataP;
    }

    /// @dev The twin spend (by i0, i1) and the distinct spend (by p0, p1) after k valid blocks.
    struct Final {
        UpdChain c;
        Acct e;
        SpendOp sn;
        SpendOp sd;
        bytes dn;
        bytes dp;
    }

    function _twinCfg(uint8 ka, uint8 kb, uint8 n, uint8 i0, uint8 i1) internal pure returns (Twin memory g) {
        g.n = n;
        for (uint256 j = 0; j < n; j++) {
            g.kinds[j] = CurveSigner.KIND_SECP256K1_RAW;
        }
        g.kinds[i0] = ka;
        g.kinds[i1] = kb;
        g.i0 = i0;
        g.i1 = i1;
        while (g.q == i0 || g.q == i1) {
            g.q++;
        }
        if (i0 < g.q) {
            g.p0 = i0;
            g.p1 = g.q;
        } else {
            g.p0 = g.q;
            g.p1 = i0;
        }
        g.tag = keccak256(abi.encode("glaux.test.update-spend.twin", ka, kb, n, i0, i1));
    }

    function _twinAccount(Twin memory g, bytes32 salt) internal returns (Acct memory) {
        AccountSpec memory s = CurveModel.defaultSpec(keccak256(abi.encode(g.tag, salt)), g.n, g.kinds);
        s.sks[g.i1] = s.sks[g.i0];
        s.pqEpoch = 0;
        s.keyIds[0] = 0;
        s.keyIds[1] = 0;
        return _updAccount(s);
    }

    /// @dev k blocks replacing slot q; block j (1-based; 0 for none) signed by the twins when `twin`, with content
    /// `variant` (V_PLAIN, V_COPY: the kind and secret of slot i0, V_RESERVE: op 4 0->1 at position 0).
    function _k3bSpecs(Twin memory g, Acct memory a, uint8 k, uint8 j, bool twin, uint8 variant)
        internal
        pure
        returns (BlockSpec[] memory s)
    {
        s = new BlockSpec[](k);
        for (uint8 b = 0; b < k; b++) {
            s[b] = b + 1 == j ? _blockJ(g, a, twin, variant) : _replaceSpec(g.p0, g.p1, g.q, 3);
        }
    }

    function _blockJ(Twin memory g, Acct memory a, bool twin, uint8 variant)
        internal
        pure
        returns (BlockSpec memory s)
    {
        uint8 x0 = twin ? g.i0 : g.p0;
        uint8 x1 = twin ? g.i1 : g.p1;
        if (variant == V_RESERVE) return _reserveSpec(x0, x1, 1);
        if (variant == V_COPY) return _replaceKeySpec(x0, x1, g.q, a.kinds[g.i0], a.sks[g.i0]);
        return _replaceSpec(x0, x1, g.q, 3);
    }

    function _chainFor(Twin memory g, Acct memory a, uint8 k, uint8 j, bool twin, uint8 variant)
        internal
        view
        returns (UpdChain memory)
    {
        BlockSpec[] memory s = _k3bSpecs(g, a, k, j, twin, variant);
        return _updBuild(a, s, _updateNonce(a.addr), keccak256(abi.encode(g.tag, k, j, variant)));
    }

    /// @dev The bundles of block j signed by the twins and by (p0, p1), for the on-chain counters of `a`.
    function _case3(Twin memory g, Acct memory a, uint8 k, uint8 j, uint8 variant)
        internal
        view
        returns (Case3 memory c)
    {
        c.n = _chainFor(g, a, k, j, true, variant);
        c.p = _chainFor(g, a, k, j, false, variant);
        _caseSpend(g, a, c, k);
    }

    function _caseSpend(Twin memory g, Acct memory a, Case3 memory c, uint8 k) internal view {
        c.sp = _spendOn(c.p.models[k], g.p0, g.p1, _payCalls(), _nonce(a.addr));
        c.dataN = _updBundle(c.n, c.sp);
        c.dataP = _updBundle(c.p, c.sp);
    }

    /// @dev The twin and distinct final spends after k blocks signed by (p0, p1).
    function _final(Twin memory g, Acct memory a, uint8 k) internal view returns (Final memory f) {
        f.c = _chainFor(g, a, k, 0, false, V_PLAIN);
        f.e = f.c.models[k];
        f.sn = _spendOn(f.e, g.i0, g.i1, _payCalls(), _nonce(a.addr));
        f.sd = _spendOn(f.e, g.p0, g.p1, _payCalls(), _nonce(a.addr));
        f.dn = _updBundle(f.c, f.sn);
        f.dp = _updBundle(f.c, f.sd);
    }

    /// @dev k blocks: block j has op `op`, signed by the twins when `twin` and by (p0, p1) otherwise; every other block
    /// replaces slot q by a fresh secp256k1 key, signed by (p0, p1). Both chains share their contents.
    function _opChain(Twin memory g, Acct memory a, uint8 op, uint8 k, uint8 j, bool twin)
        internal
        view
        returns (UpdChain memory)
    {
        return _specChain(g, a, _opBlock(g, op, twin), k, j, keccak256(abi.encode(g.tag, op, k, j)));
    }

    /// @dev REPLACE of slot q, ADD at slot 3, REMOVE of slot 3 (secp256k1 candidates), or INIT_RESERVE 0->1.
    function _opBlock(Twin memory g, uint8 op, bool twin) internal pure returns (BlockSpec memory) {
        uint8 x0 = twin ? g.i0 : g.p0;
        uint8 x1 = twin ? g.i1 : g.p1;
        if (op == OP_REPLACE) return _replaceSpec(x0, x1, g.q, 3);
        if (op == OP_ADD) return _addSpec(x0, x1, 3);
        if (op == OP_REMOVE) return _removeSpec(x0, x1);
        return _reserveSpec(x0, x1, 1);
    }

    /// @dev k blocks: block j is `t`, every other block replaces slot q by a fresh secp256k1 key, signed by (p0, p1).
    /// The contents derive from `tag` and the position only, so a twin chain and its control share them.
    function _specChain(Twin memory g, Acct memory a, BlockSpec memory t, uint8 k, uint8 j, bytes32 tag)
        internal
        view
        returns (UpdChain memory)
    {
        BlockSpec[] memory s = new BlockSpec[](k);
        for (uint8 b = 0; b < k; b++) {
            s[b] = b + 1 == j ? t : _replaceSpec(g.p0, g.p1, g.q, 3);
        }
        return _updBuild(a, s, _updateNonce(a.addr), tag);
    }

    /// @dev The traced views of a case: the twin bundle and the positive control, with target block `target`.
    function _atN(address acct, Case3 memory c, uint256 target) internal pure returns (Attr memory) {
        return _attr(acct, c.n.recs, target, c.sp);
    }

    function _atP(address acct, Case3 memory c, uint256 target) internal pure returns (Attr memory) {
        return _attr(acct, c.p.recs, target, c.sp);
    }

    /// @dev The traced view of a final spend: the spend is the target.
    function _atF(address acct, Final memory f, bool twin) internal pure returns (Attr memory) {
        return _attr(acct, f.c.recs, f.c.recs.length, twin ? f.sn : f.sd);
    }
}

/// @notice Contexts K3b and K3f: CO-06 and CO-07 precedence rows with the cause read from the trace, duplicate candidates
/// in staged configurations and CO-08 batches. The CO-01 / CO-02 matrix is in UpdateSpendTwinMatrix.t.sol.
/// @dev Each paired row names the failing step of its isolated target. The trace requires the exact verifier calls
/// of each earlier block and of the target through that step, in order, subject to the optional secp256k1 tail rule.
/// The twin variant stops before its target's first verifier call, at the pair check or at an earlier defect.
contract UpdateSpendTwinKeysTest is UpdateSpendTwinBase {
    // ============================================================================================= CO-08

    // The first block installs fresh material. The second tries to reuse it at a different slot.
    function test_UPDSPEND_3_duplicate_twinOfEarlierCandidate() public {
        for (uint8 kind = 1; kind <= 4; kind++) {
            Acct memory a = _updNoReserve(keccak256(abi.encode("co08", kind)), 3, [uint8(1), 3, 4, 0]);
            uint256 sk = CurveModel.deriveKey(a.c, 7);
            BlockSpec memory first = _replaceKeySpec(1, 2, 0, kind, sk);
            BlockSpec memory twin = _replaceKeySpec(1, 2, 1, _siblingKind(kind), sk);
            _co08(a, _specs2(first, twin), 1);
            twin = _addSpec(1, 2, _siblingKind(kind));
            twin.newSk = sk;
            _co08(a, _specs2(first, twin), 1);
        }
    }

    // A duplicate in block two rolls back the preceding reserve update and its events.
    function test_UPDSPEND_3_duplicate_reserveBlockBeforeTwinBlock() public {
        Acct memory a = _updNoReserve("co08-reserve", 4, [uint8(2), 4, 3, 1]);
        BlockSpec memory twin = _replaceKeySpec(2, 3, 1, _siblingKind(a.kinds[0]), a.sks[0]);
        _co08(a, _specs3(_reserveSpec(2, 3, 1), twin, _replaceSpec(0, 2, 3, 3)), 1);
    }

    // V-15 on a staged configuration: block 1 installs fresh material at slot 0; block 2 replaces slot 0 by the same
    // material under the sibling kind, signed by slots 1 and 2, then by slots 0 and 1 (the replaced slot signs).
    function test_UPDSPEND_3_replacedSlotKeepsEarlierCandidateUnderSiblingKind() public {
        for (uint8 kind = 1; kind <= 4; kind++) {
            Acct memory a = _updNoReserve(keccak256(abi.encode("own-twin", kind)), 3, [uint8(1), 3, 4, 0]);
            uint256 sk = CurveModel.deriveKey(a.c, 7);
            BlockSpec memory first = _replaceKeySpec(1, 2, 0, kind, sk);
            _ownTwin(a, _specs2(first, _replaceKeySpec(1, 2, 0, _siblingKind(kind), sk)));
            _ownTwin(a, _specs2(first, _replaceKeySpec(0, 1, 0, _siblingKind(kind), sk)));
        }
    }

    function _ownTwin(Acct memory a, BlockSpec[] memory specs) internal {
        uint256 id = vm.snapshotState();
        UpdChain memory c = _updBuild(a, specs, _updateNonce(a.addr), keccak256(abi.encode("own-twin", a.addr)));
        SpendOp memory sp = _spendOn(c.models[specs.length], 0, 2, _payCalls(), _nonce(a.addr));
        bytes memory data = _updBundle(c, sp);
        _appliesTraced(_attr(a.addr, c.recs, c.recs.length, sp), c, data);
        _updApplies(a.addr, c, sp, data, 0);
        assertTrue(vm.revertToStateAndDelete(id), "fixture: snapshot not restored");
    }

    /// @dev The control changes only the target candidate's secret and signs the resulting chain.
    function _co08(Acct memory a, BlockSpec[] memory specs, uint256 jb) internal {
        uint256 id = vm.snapshotState();
        bytes32 tag = keccak256(abi.encode("co08", a.addr, specs.length, jb));
        UpdChain memory cn = _updBuild(a, specs, _updateNonce(a.addr), tag);
        SpendOp memory sn = _spendOn(cn.models[specs.length], 0, 2, _payCalls(), _nonce(a.addr));
        bytes memory dn = _updBundle(cn, sn);
        _rejectsTraced(_attr(a.addr, cn.recs, jb, sn), dn, errDuplicate(), _step(S_BEFORE));
        _assertRolledBackInFrame(a.addr, cn, jb, dn, 0);
        _assertRolledBackInFrame(a.addr, cn, jb, dn, RESERVE_VALUE);

        specs[jb].newSk = 0;
        UpdChain memory cp = _updBuild(a, specs, _updateNonce(a.addr), tag);
        SpendOp memory sp = _spendOn(cp.models[specs.length], 0, 2, _payCalls(), _nonce(a.addr));
        bytes memory dp = _updBundle(cp, sp);
        _appliesTraced(_attr(a.addr, cp.recs, cp.recs.length, sp), cp, dp);
        _updApplies(a.addr, cp, sp, dp, 0);
        assertTrue(vm.revertToStateAndDelete(id), "fixture: snapshot not restored");
    }

    /// @notice CO-08 rollback on the clone frame: the rejected bundle's CALL into the account and the clone's
    /// DELEGATECALL are reverted frames, and the account logs recorded in them are exactly the events of the blocks
    /// before jb (PqChanged then KeyChanged for op 4, KeyChanged otherwise), in order: those blocks were applied in that
    /// frame and are discarded with it. The log recorder keeps the logs of reverted frames, so this recording is read
    /// directly and never through `_recordedLogs`.
    function _assertRolledBackInFrame(address acct, UpdChain memory c, uint256 jb, bytes memory data, uint256 value)
        internal
    {
        uint256 mark = _reserveMemMark();
        vm.recordLogs();
        vm.startStateDiffRecording();
        (bool ok,) = acct.call{value: value}(data);
        VmSafe.AccountAccess[] memory d = vm.stopAndReturnStateDiff();
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertFalse(ok, "CO-08: the bundle is accepted");
        _assertCloneFramesReverted(d, acct);
        _assertEarlierEvents(logs, acct, c, jb);
        _reserveMemRelease(mark);
    }

    function _assertCloneFramesReverted(VmSafe.AccountAccess[] memory d, address acct) internal view {
        uint256 calls;
        uint256 delegations;
        for (uint256 i = 0; i < d.length; i++) {
            VmSafe.AccountAccess memory x = d[i];
            if (x.accessor != address(this)) continue;
            if (x.kind == VmSafe.AccountAccessKind.Call && x.account == acct) {
                assertTrue(x.reverted, "CO-08: the frame of the call into the account was kept");
                calls++;
            } else if (x.kind == VmSafe.AccountAccessKind.DelegateCall && x.account == IMPL) {
                assertTrue(x.reverted, "CO-08: the frame of the clone's delegation was kept");
                delegations++;
            }
        }
        assertEq(calls, 1, "CO-08: calls into the account");
        assertEq(delegations, 1, "CO-08: delegations of the clone");
    }

    function _assertEarlierEvents(Vm.Log[] memory logs, address acct, UpdChain memory c, uint256 jb) internal pure {
        uint256 expected;
        for (uint256 b = 0; b < jb; b++) {
            expected += (c.recs[b].reserve || _blockEmitsDiscover(c.recs[b])) ? 2 : 1;
        }
        uint256 p;
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter != acct) continue;
            assertLt(p, expected, "CO-08: an event of block j or later in the frame");
            (uint256 b, uint8 kind) = _eventAt(c, p);
            BlockRec memory r = c.recs[b];
            if (kind == 1) {
                assertEq(logs[i].topics.length, 1, "CO-08: PqChanged topic count");
                assertEq(logs[i].topics[0], PqChanged.selector, "CO-08: PqChanged expected");
                assertEq(logs[i].data, abi.encode(r.newEpoch, r.newKeyIds), "CO-08: PqChanged data");
            } else if (kind == 2) {
                assertEq(logs[i].topics.length, 2, "CO-08: Discover topic count");
                assertEq(logs[i].topics[0], keccak256("Discover(bytes32)"), "CO-08: Discover expected");
                assertEq(logs[i].topics[1], r.subject, "CO-08: Discover slotHash");
                assertEq(logs[i].data.length, 0, "CO-08: Discover data");
            } else {
                _assertKeyChangedLog(logs[i], r.un, r.op, r.index, r.subject, r.newSalt);
            }
            p++;
        }
        assertEq(p, expected, "CO-08: the earlier blocks did not run in the frame");
    }

    /// @dev Event `p` (0-based) of the blocks of `c` in emission order: kind 0 = KeyChanged, 1 = PqChanged, 2 = Discover.
    function _eventAt(UpdChain memory c, uint256 p) internal pure returns (uint256 b, uint8 kind) {
        for (b = 0; b < c.recs.length; b++) {
            bool disc = _blockEmitsDiscover(c.recs[b]);
            uint256 count = (c.recs[b].reserve || disc) ? 2 : 1;
            if (p < count) {
                if (c.recs[b].reserve) return (b, p == 0 ? uint8(1) : uint8(0));
                if (disc) return (b, p == 0 ? uint8(0) : uint8(2));
                return (b, uint8(0));
            }
            p -= count;
        }
        revert("fixture: no such event");
    }

    // ======================================================================================= CO-06 and CO-07

    // Precedence rules for twin keys in block j of k (k = 2: j = 1, 2; k = 3:
    // j = 1, 2, 3), P-256 twins (kinds 1/2, n = 4, slots 1 and 3) and secp256k1 twins (kinds 4/3, n = 3, slots 0 and
    // 2). Each row asserts first the defect alone (distinct pair in block j), then the defect with the twins, both at
    // callvalue 0 and > 0 with nothing written: a step before the pair check keeps its error and no verifier call of
    // block j; a step after it gives BadAuth with no verifier call of block j, while the defect alone reaches block j's
    // verifier (or, for a step of a later block or of the spend, verifies block j in full).
    function test_UPDSPEND_3_CO06_CO07_precedenceTwinBlock_p256() public {
        _k3bAllContexts(_twinCfg(1, 2, 4, 1, 3));
    }

    function test_UPDSPEND_3_CO06_CO07_precedenceTwinBlock_secp() public {
        _k3bAllContexts(_twinCfg(4, 3, 3, 0, 2));
    }

    // CO-06 and CO-07 (K3f) after k = 1, 2, 3 valid blocks: the state guards stop before any verifier call. The other
    // defects before the spend pair check keep their errors after the complete update prefix. With both spend
    // signatures altered, the twin trace ends at that prefix and the distinct trace adds exactly the calls for the
    // altered first spend signature. Both revert with BadAuth.
    function test_UPDSPEND_4_CO06_CO07_precedenceTwinSpend_p256() public {
        Twin memory g = _twinCfg(1, 2, 4, 1, 3);
        for (uint8 k = 1; k <= 3; k++) {
            _k3fRows(g, k);
        }
    }

    function test_UPDSPEND_4_CO06_CO07_precedenceTwinSpend_secp() public {
        Twin memory g = _twinCfg(4, 3, 3, 0, 2);
        for (uint8 k = 1; k <= 3; k++) {
            _k3fRows(g, k);
        }
    }

    /// @dev A case of the K3b rows: the account, the bundles and the 0-based index of block j.
    struct Ctx {
        address acct;
        Case3 c;
        uint256 jb;
    }

    function _k3bAllContexts(Twin memory g) internal {
        for (uint8 k = 2; k <= 3; k++) {
            for (uint8 j = 1; j <= k; j++) {
                uint256 mark = _reserveMemMark();
                Acct memory a = _twinAccount(g, keccak256(abi.encode("k3b", k, j)));
                _k3bBefore(g, a, k, j);
                _k3bRebuiltBefore(g, a, k, j);
                _k3bAfter(g, a, k, j);
                _k3bAfterSpend(g, a, k, j);
                _reserveMemRelease(mark);
            }
        }
    }

    function _ctx(Twin memory g, Acct memory a, uint8 k, uint8 j, uint8 variant) internal view returns (Ctx memory x) {
        x.acct = a.addr;
        x.c = _case3(g, a, k, j, variant);
        x.jb = j - 1;
    }

    /// @dev Field `field` of block b mutated in both bundles; the step that fails is in block b for the defect alone,
    /// and in block min(b, j) with the twins.
    function _rowBlock(Ctx memory x, uint256 b, uint8 field, bytes memory eTwin, bytes memory eIso, Step memory sIso)
        internal
    {
        _pairTraced(
            _atN(x.acct, x.c, b < x.jb ? b : x.jb),
            _updMutate(x.c.dataN, x.c.n, b, field),
            eTwin,
            _atP(x.acct, x.c, b),
            _updMutate(x.c.dataP, x.c.p, b, field),
            eIso,
            sIso
        );
    }

    /// @dev Both bundles of `x` changed the same way (`dTwin`, `dIso` given); with the twins the pair of block j fails,
    /// alone the step in the final spend fails before its pair check.
    function _rowAfterBlocks(Ctx memory x, bytes memory dTwin, bytes memory dIso, bytes memory eIso) internal {
        _pairTraced(
            _atN(x.acct, x.c, x.jb),
            dTwin,
            errBadAuth(),
            _atP(x.acct, x.c, x.c.p.recs.length),
            dIso,
            eIso,
            _step(S_BEFORE)
        );
    }

    /// @dev CO-06, column K3b: defects of steps before the pair check of block j, in place.
    function _k3bBefore(Twin memory g, Acct memory a, uint8 k, uint8 j) internal {
        Ctx memory x = _ctx(g, a, k, j, V_PLAIN);
        uint256 jb = x.jb;
        _appliesTraced(_atP(a.addr, x.c, k), x.c.p, x.c.dataP);
        _rejectsTraced(_atN(a.addr, x.c, jb), x.c.dataN, errBadAuth(), _step(S_BEFORE));
        _guardRows(a.addr, _updTwo(x.c.dataP, x.c.dataN));
        _rowBlock(x, jb, F_TRUNC_SIG1, errBadEncoding(), errBadEncoding(), _step(S_BEFORE));
        _rowBlock(x, jb, F_X, errBadConfig(), errBadConfig(), _step(S_BEFORE));
        _rowBlock(x, jb, F_OP_ZERO, errBadEncoding(), errBadEncoding(), _step(S_BEFORE));
        _rowBlock(x, jb, F_OLD_SALT, errBadConfig(), errBadConfig(), _step(S_BEFORE));
        _rowBlock(x, jb, F_INDEX_N, errBadEncoding(), errBadEncoding(), _step(S_BEFORE));
        _rowBlock(x, jb, F_ZERO_KEY, errBadConfig(), errBadConfig(), _step(S_BEFORE));
        if (j > 1) _rowBlock(x, jb - 1, F_X, errBadConfig(), errBadConfig(), _step(S_BEFORE));
    }

    /// @dev CO-06, column K3b: the rows that need another block j or another state.
    function _k3bRebuiltBefore(Twin memory g, Acct memory a, uint8 k, uint8 j) internal {
        if (j == 1) _rowOtherRoot(g, a, k);
        Ctx memory dup = _ctx(g, a, k, j, V_COPY);
        _pairTraced(
            _atN(a.addr, dup.c, dup.jb),
            dup.c.dataN,
            errDuplicate(),
            _atP(a.addr, dup.c, dup.jb),
            dup.c.dataP,
            errDuplicate(),
            _step(S_BEFORE)
        );
        _rowUpdateNonceMax(g, a, k, j);
        Ctx memory res = _ctx(g, a, k, j, V_RESERVE);
        _rowBlock(res, res.jb, F_PROOF_INDEX, errBadEncoding(), errBadEncoding(), _step(S_BEFORE));
    }

    /// @dev CONFIG 6: the pqRoot of block 1 differs from the current root while X and the commitment hold (the
    /// stored root forged). Reachable for j = 1 only: a later block receives the root its predecessor leaves, which
    /// its opening commits.
    function _rowOtherRoot(Twin memory g, Acct memory a, uint8 k) internal {
        uint256 id = vm.snapshotState();
        Case3 memory r = _case3(g, a, k, 1, V_PLAIN);
        _setPqRoot(a.addr, keccak256("glaux.test.update-spend.other-root"));
        _pairTraced(
            _atN(a.addr, r, 0), r.dataN, errBadConfig(), _atP(a.addr, r, 0), r.dataP, errBadConfig(), _step(S_BEFORE)
        );
        assertTrue(vm.revertToStateAndDelete(id), "fixture: snapshot not restored");
    }

    /// @dev CONFIG 10: the updateNonce reaches 2^16 - 1 at block j (the earlier blocks apply).
    function _rowUpdateNonceMax(Twin memory g, Acct memory a, uint8 k, uint8 j) internal {
        uint256 id = vm.snapshotState();
        _setUpdateNonce(a.addr, uint16(UPDATE_NONCE_MAX - (j - 1)));
        Case3 memory top = _case3(g, a, k, j, V_PLAIN);
        _pairTraced(
            _atN(a.addr, top, j - 1),
            top.dataN,
            errOverflow(),
            _atP(a.addr, top, j - 1),
            top.dataP,
            errOverflow(),
            _step(S_BEFORE)
        );
        assertTrue(vm.revertToStateAndDelete(id), "fixture: snapshot not restored");
    }

    /// @dev CO-07, column K3b: defects of steps after the pair check of block j give BadAuth with the twins, whose
    /// verifier calls stop before block j; alone, each gives its own error at the step it names, and the verifier calls
    /// are exactly those up to that step: the first signature of block j (both signatures altered, S_SIG0), its
    /// possession signature (S_POSSESSION), its only reserve proof (S_PROOF, proof 0), or a later block or the spend
    /// failing before its first verifier call (S_BEFORE, block j verified in full).
    function _k3bAfter(Twin memory g, Acct memory a, uint8 k, uint8 j) internal {
        Ctx memory x = _ctx(g, a, k, j, V_PLAIN);
        uint256 jb = x.jb;
        _rowBlock(x, jb, F_SIGS, errBadAuth(), errBadAuth(), _step(S_SIG0));
        _rowAfterBlocks(x, CurveOps.appendByte(x.c.dataN, 0), CurveOps.appendByte(x.c.dataP, 0), errBadEncoding());
        _rowBlock(x, jb, F_POSSESSION, errBadAuth(), errBadAuth(), _step(S_POSSESSION));
        if (j < k) _rowBlock(x, jb + 1, F_X, errBadAuth(), errBadConfig(), _step(S_BEFORE));
        Ctx memory res = _ctx(g, a, k, j, V_RESERVE);
        _rowBlock(res, res.jb, F_PROOF_SIG, errBadAuth(), errBadAuth(), _proofStep(0));
    }

    /// @dev CO-07, column K3b: the final spend with validUntil 0, validUntil past and the nonce at 2^40 - 1.
    function _k3bAfterSpend(Twin memory g, Acct memory a, uint8 k, uint8 j) internal {
        Ctx memory x = _ctx(g, a, k, j, V_PLAIN);
        Acct memory e = x.c.p.models[k];
        uint64 nonce = _nonce(a.addr);
        _spendRow(x, _respend(e, x.c.sp, 0, nonce), errExpired());
        _spendRow(x, _respend(e, x.c.sp, uint40(FIXTURE_TIMESTAMP - 1), nonce), errExpired());
        uint256 id = vm.snapshotState();
        _setNonce(a.addr, uint64(NONCE_MAX));
        _spendRow(x, _respend(e, x.c.sp, DEFAULT_VALID_UNTIL, uint64(NONCE_MAX)), errOverflow());
        assertTrue(vm.revertToStateAndDelete(id), "fixture: snapshot not restored");
    }

    /// @dev The final spend of `x` replaced by `sp` in both bundles.
    function _spendRow(Ctx memory x, SpendOp memory sp, bytes memory eIso) internal {
        x.c.sp = sp;
        _rowAfterBlocks(x, _updBundle(x.c.n, sp), _updBundle(x.c.p, sp), eIso);
    }

    /// @dev Spend body field `field` mutated in both bundles of `f`; the isolated defect first.
    function _rowBody(
        address acct,
        Final memory f,
        uint8 field,
        bytes memory eTwin,
        bytes memory eIso,
        Step memory sIso
    ) internal {
        _pairTraced(
            _atF(acct, f, true),
            _updMutateBody(f.dn, f.c, f.sn, field),
            eTwin,
            _atF(acct, f, false),
            _updMutateBody(f.dp, f.c, f.sd, field),
            eIso,
            sIso
        );
    }

    /// @dev CO-06 and CO-07, column K3f, for twins in the final spend after k valid blocks.
    function _k3fRows(Twin memory g, uint8 k) internal {
        uint256 mark = _reserveMemMark();
        Acct memory a = _twinAccount(g, keccak256(abi.encode("k3f", k)));
        Final memory f = _final(g, a, k);
        _appliesTraced(_atF(a.addr, f, false), f.c, f.dp);
        _rejectsTraced(_atF(a.addr, f, true), f.dn, errBadAuth(), _step(S_BEFORE));
        _guardRows(a.addr, _updTwo(f.dp, f.dn));
        _k3fExpiry(a, f);
        _rowBody(a.addr, f, F_TRUNC_SIG1, errBadEncoding(), errBadEncoding(), _step(S_BEFORE));
        _rowBody(a.addr, f, F_X, errBadConfig(), errBadConfig(), _step(S_BEFORE));
        _pairTraced(
            _atF(a.addr, f, true),
            CurveOps.appendByte(f.dn, 0),
            errBadEncoding(),
            _atF(a.addr, f, false),
            CurveOps.appendByte(f.dp, 0),
            errBadEncoding(),
            _step(S_BEFORE)
        );
        _rowBody(a.addr, f, F_COUNT_UP, errBadEncoding(), errBadEncoding(), _step(S_BEFORE));
        _rowBody(a.addr, f, F_SIGS, errBadAuth(), errBadAuth(), _step(S_SIG0));
        _k3fNonceMax(a, f);
        _reserveMemRelease(mark);
    }

    /// @dev The twin and distinct spends of `f` signed again with validUntil `vu` and nonce `nonce`.
    function _k3fRespent(Final memory f, uint40 vu, uint64 nonce) internal pure returns (Final memory r) {
        r.c = f.c;
        r.e = f.e;
        r.sn = _respend(f.e, f.sn, vu, nonce);
        r.sd = _respend(f.e, f.sd, vu, nonce);
        r.dn = _updBundle(f.c, r.sn);
        r.dp = _updBundle(f.c, r.sd);
    }

    function _k3fSame(address acct, Final memory f, bytes memory err) internal {
        _pairTraced(_atF(acct, f, true), f.dn, err, _atF(acct, f, false), f.dp, err, _step(S_BEFORE));
    }

    function _k3fExpiry(Acct memory a, Final memory f) internal {
        uint64 nonce = _nonce(a.addr);
        _k3fSame(a.addr, _k3fRespent(f, 0, nonce), errExpired());
        _k3fSame(a.addr, _k3fRespent(f, uint40(FIXTURE_TIMESTAMP - 1), nonce), errExpired());
    }

    function _k3fNonceMax(Acct memory a, Final memory f) internal {
        uint256 id = vm.snapshotState();
        _setNonce(a.addr, uint64(NONCE_MAX));
        _k3fSame(a.addr, _k3fRespent(f, DEFAULT_VALID_UNTIL, uint64(NONCE_MAX)), errOverflow());
        assertTrue(vm.revertToStateAndDelete(id), "fixture: snapshot not restored");
    }
}
