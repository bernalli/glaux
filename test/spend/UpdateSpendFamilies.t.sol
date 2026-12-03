// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {openingVote} from "../lib/Vote.sol";
import {ESig, EPqSig, EUpdate, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {CurveSigner} from "./CurveSigner.sol";
import {
    AccountSpec,
    Acct,
    SpendOp,
    ConfigOp,
    ConfigLayout,
    SpendLayout,
    SigLayout,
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
    ReserveVerdict
} from "../config/InitReserveFixture.sol";
import {UpdateSpendTwinBase, UpdSpendRef} from "./UpdateSpend.t.sol";
import {
    NICK,
    STATE_SLOT,
    PQ_ROOT_SLOT,
    OP_REPLACE,
    OP_ADD,
    OP_REMOVE,
    OP_INIT_RESERVE,
    SLH_SIG_LEN
} from "../../src/lib/GlauxConstants.sol";

// Parametric families of precedence rules (composite path of SEL_UPDATE_SPEND). Each sweep
// starts from a twin bundle and its distinct control in one context: K3b (the target is block j of k, after a valid
// prefix that changes the configuration) or K3f (the target is the final spend after k valid blocks). It applies one
// mutation at a time to the target block or the final spend, in both bundles, keeps the prefix unchanged and
// recomputes only what the mutation needs (a re-encoded block or body, a re-signed block for the state rules). Every
// row asserts the exact error at callvalue 0 and > 0, no effect, and the cause in the trace (`_pairTraced`): the row
// names the step of its target that fails (`Step`; S_BEFORE when the target fails before its first verifier call),
// and the verifier calls of the account are exactly, in order, those of the blocks before the target, of the steps of
// the target before the failing one and of the failing step; nothing after it. The twins always fail at their pair
// check, before any verifier call of their target.
// The standalone sweeps of SEL_SPEND and SEL_CONFIG (SpendGrammar.t.sol, ConfigInitReserve.t.sol) are the
// generators: the same domains (hdr, kind, op, index, WebAuthn lengths, Calls, ReserveProofs, add-only vectors) are
// replayed here inside the bundle.

/// @notice Context builders and byte helpers shared by the family sweeps.
abstract contract UpdateSpendFamilyBase is UpdateSpendTwinBase {
    /// @dev A K3b context: the twin chain and its distinct control (same contents), the final spend signed by (p0, p1)
    /// after the blocks, both bundles and the 0-based index of the target block.
    struct K3b {
        address acct;
        Acct a;
        UpdChain n;
        UpdChain p;
        SpendOp sp;
        bytes dN;
        bytes dP;
        uint256 jb;
    }

    /// @dev Secp256k1 twins (kinds 3/4 at slots 0 and 2, n = 4): q = 1, distinct pair (0, 1).
    function _secpTwins() internal pure returns (Twin memory) {
        return _twinCfg(3, 4, 4, 0, 2);
    }

    /// @dev P-256 twins with a WebAuthn signer (kind 2 at slot 0, kind 1 at slot 2, n = 3): q = 1, distinct pair
    /// (0, 1); slot 0 signs first in both pairs.
    function _webauthnTwins() internal pure returns (Twin memory) {
        return _twinCfg(2, 1, 3, 0, 2);
    }

    function _k3b(Twin memory g, uint8 op, uint8 k, uint8 j, bytes32 salt) internal returns (K3b memory x) {
        x.a = _twinAccount(g, salt);
        x.acct = x.a.addr;
        x.n = _opChain(g, x.a, op, k, j, true);
        x.p = _opChain(g, x.a, op, k, j, false);
        _k3bSeal(g, x, k, j);
    }

    function _k3bSeal(Twin memory g, K3b memory x, uint8 k, uint8 j) internal view {
        x.sp = _spendOn(x.p.models[k], g.p0, g.p1, _payCalls(), _nonce(x.acct));
        x.dN = _updBundle(x.n, x.sp);
        x.dP = _updBundle(x.p, x.sp);
        x.jb = j - 1;
    }

    /// @dev The same change in both bundles; the twins fail with `eN` at their pair check, the control with `eP` at
    /// step `sP`. The target is block jb for both.
    function _row(K3b memory x, bytes memory dN, bytes memory eN, bytes memory dP, bytes memory eP, Step memory sP)
        internal
    {
        _pairTraced(_attr(x.acct, x.n.recs, x.jb, x.sp), dN, eN, _attr(x.acct, x.p.recs, x.jb, x.sp), dP, eP, sP);
    }

    /// @dev Both bundles changed by recs (`rn`, `rp`) and the same body: twins and control rejected with `err` at
    /// the target, before its pair check.
    function _rowRecs(K3b memory x, BlockRec[] memory rn, BlockRec[] memory rp, bytes memory err) internal {
        bytes memory body = _updBody(x.sp);
        _pairTraced(
            _attr(x.acct, rn, x.jb, x.sp),
            _updBundleK(uint8(rn.length), rn, body),
            err,
            _attr(x.acct, rp, x.jb, x.sp),
            _updBundleK(uint8(rp.length), rp, body),
            err,
            _step(S_BEFORE)
        );
    }

    /// @dev Byte `v` at offset `rel` of the target block, in both bundles (offsets from each bundle's own layout):
    /// BadEncoding for both, before the pair check.
    function _rowByte(K3b memory x, uint256 relN, uint256 relP, uint8 v) internal {
        uint256 mark = _reserveMemMark();
        bytes memory dN = GlauxEncoder.withByte(x.dN, _blockAt(x.n, x.jb) + relN, v);
        bytes memory dP = GlauxEncoder.withByte(x.dP, _blockAt(x.p, x.jb) + relP, v);
        _row(x, dN, errBadEncoding(), dP, errBadEncoding(), _step(S_BEFORE));
        _reserveMemRelease(mark);
    }

    /// @dev Offsets of the target block of a chain, relative to its first byte.
    function _layoutOf(UpdChain memory c, uint256 b) internal pure returns (ConfigLayout memory l) {
        l = CurveOps.configLayout(c.recs[b].u);
    }

    /// @dev `recs` with entry b replaced by `r` (a new array; the entries are shared).
    function _recsWith(BlockRec[] memory recs, uint256 b, BlockRec memory r)
        internal
        pure
        returns (BlockRec[] memory o)
    {
        o = new BlockRec[](recs.length);
        for (uint256 i = 0; i < recs.length; i++) {
            o[i] = i == b ? r : recs[i];
        }
    }

    /// @dev Block `r` encoded again from `u` (digest, nonce, subject and next commitment kept).
    function _recWith(BlockRec memory r, EUpdate memory u) internal pure returns (BlockRec memory) {
        ConfigOp memory cop;
        cop.u = u;
        cop.updateNonce = r.un;
        cop.subject = r.subject;
        cop.digest = r.digest;
        cop.next.c = r.cNext;
        return _recCurve(cop);
    }

    function _copyUpdate(EUpdate memory u) internal pure returns (EUpdate memory v) {
        v.opening = u.opening;
        v.sig0 = u.sig0;
        v.sig1 = u.sig1;
        v.op = u.op;
        v.index = u.index;
        v.pqRoot = u.pqRoot;
        v.oldSalt = u.oldSalt;
        v.newSalt = u.newSalt;
        v.newKind = u.newKind;
        v.newKey = u.newKey;
        v.newSig = u.newSig;
        v.newKeyIds = u.newKeyIds;
        v.oldPq = u.oldPq;
        v.reserveProofs = u.reserveProofs;
    }

    /// @dev Block b of `c` with its first signature replaced by `s`, as a recs array of `c`.
    function _withSig0(UpdChain memory c, uint256 b, ESig memory s) internal pure returns (BlockRec[] memory) {
        EUpdate memory u = _copyUpdate(c.recs[b].u);
        u.sig0 = s;
        return _recsWith(c.recs, b, _recWith(c.recs[b], u));
    }

    /// @dev `b` with `ins` inserted at `at`.
    function _insert(bytes memory b, uint256 at, bytes memory ins) internal pure returns (bytes memory) {
        return bytes.concat(SpendGrammarRef.slice(b, 0, at), ins, SpendGrammarRef.slice(b, at, b.length - at));
    }

    /// @dev `b` without the `len` bytes at `at`.
    function _remove(bytes memory b, uint256 at, uint256 len) internal pure returns (bytes memory) {
        return bytes.concat(SpendGrammarRef.slice(b, 0, at), SpendGrammarRef.slice(b, at + len, b.length - at - len));
    }

    /// @dev Block b of `c` rebuilt as an INIT_RESERVE signed by (i0, i1) with vector `w` and proof keys `pks`, on the
    /// configuration before it and for its updateNonce.
    function _reserveRec(UpdChain memory c, uint256 b, uint8 i0, uint8 i1, bytes32[4] memory w, bytes32[4] memory pks)
        internal
        pure
        returns (BlockRec memory)
    {
        ReserveRequest memory q;
        q.i0 = i0;
        q.i1 = i1;
        q.newKeyIds = w;
        q.pks = pks;
        q.newSalt = keccak256(abi.encode("glaux.test.update-spend.family-salt", b));
        q.currentUpdateNonce = c.recs[b].un - 1;
        return _recReserve(ReserveOps.build(c.models[b], q));
    }

    /// @dev Whether `v` lies in [lo, hi].
    function _isIn(uint256 v, uint256 lo, uint256 hi) internal pure returns (bool) {
        return v >= lo && v <= hi;
    }
}

/// @notice Types and indices (; CONFIG 3, 4, 7, 9) on the target block of K3b: k = 2, j = 2, the
/// prefix block replacing slot 1; hdr and revealed kinds (SPEND 4) on the final spend of K3f after k = 2 valid
/// blocks. Secp256k1 twins.
contract UpdateSpendTypesTest is UpdateSpendFamilyBase {
    // Every hdr byte with reserved bits set or signer indices equal, inverted or not below n (247 values): BadEncoding
    // with the twins and alone, no verifier call of the target.
    function test_UPDSPEND_3_CONFIG_3_badEncoding_targetHdrInvalidEveryValue() public {
        K3b memory x = _k3b(_secpTwins(), OP_REPLACE, 2, 2, "types-hdr");
        uint256 rows;
        for (uint256 h = 0; h < 256; h++) {
            if (SpendGrammarRef.header(h).ok) continue;
            _rowByte(x, 0, 0, uint8(h));
            rows++;
        }
        assertEq(rows, 247, "family: invalid hdr values");
    }

    // Kind byte of the first revealed slot of the target opening: 0 and 5..255 (252 values), BadEncoding.
    function test_UPDSPEND_3_CONFIG_3_badEncoding_targetFirstRevealedKindOutOfDomain() public {
        _kindSweep(true);
    }

    // Kind byte of the second revealed slot of the target opening: 0 and 5..255, BadEncoding.
    function test_UPDSPEND_3_CONFIG_3_badEncoding_targetSecondRevealedKindOutOfDomain() public {
        _kindSweep(false);
    }

    function _kindSweep(bool first) internal {
        K3b memory x = _k3b(_secpTwins(), OP_REPLACE, 2, 2, "types-kind");
        ConfigLayout memory ln = _layoutOf(x.n, x.jb);
        ConfigLayout memory lp = _layoutOf(x.p, x.jb);
        EUpdate memory un = x.n.recs[x.jb].u;
        EUpdate memory up = x.p.recs[x.jb].u;
        uint256 atN = ln.opening.slotAt[first ? un.opening.i0 : un.opening.i1] - 4;
        uint256 atP = lp.opening.slotAt[first ? up.opening.i0 : up.opening.i1] - 4;
        uint256 rows;
        for (uint256 v = 0; v < 256; v++) {
            if (_isIn(v, 1, 4)) continue;
            _rowByte(x, atN, atP, uint8(v));
            rows++;
        }
        assertEq(rows, 252, "family: out-of-domain kinds");
    }

    // K3f (k = 2), secp256k1 twins: every hdr byte of the final spend opening with reserved bits set or signer indices
    // equal, inverted or not below n (247 values), at the same value in the twin and the distinct spend: BadEncoding
    // with the twins and alone (SPEND 4), the blocks verified in full and no verifier call of the spend.
    function test_UPDSPEND_4_SPEND_4_badEncoding_finalSpendHdrInvalidEveryValue() public {
        Acct memory a = _twinAccount(_secpTwins(), "types-final-hdr");
        Final memory f = _final(_secpTwins(), a, 2);
        uint256 body = _bodyAt(f.c) - 4;
        uint256 atN = body + CurveOps.spendLayout(f.sn).opening.hdrAt;
        uint256 atP = body + CurveOps.spendLayout(f.sd).opening.hdrAt;
        require(SpendGrammarRef.header(uint8(f.dn[atN])).ok, "fixture: the twin hdr offset");
        require(SpendGrammarRef.header(uint8(f.dp[atP])).ok, "fixture: the distinct hdr offset");
        uint256 rows;
        for (uint256 h = 0; h < 256; h++) {
            if (SpendGrammarRef.header(h).ok) continue;
            _spendByteRow(a.addr, f, atN, atP, uint8(h));
            rows++;
        }
        assertEq(rows, 247, "family: invalid final spend hdr values");
    }

    // K3f (k = 2), secp256k1 twins: kind byte of the first revealed slot of the final spend opening, 0 and 5..255
    // (252 values), BadEncoding (SPEND 4).
    function test_UPDSPEND_4_SPEND_4_badEncoding_finalSpendFirstRevealedKindOutOfDomain() public {
        _finalKindSweep(true);
    }

    // K3f (k = 2), secp256k1 twins: kind byte of the second revealed slot of the final spend opening, 0 and 5..255,
    // BadEncoding (SPEND 4).
    function test_UPDSPEND_4_SPEND_4_badEncoding_finalSpendSecondRevealedKindOutOfDomain() public {
        _finalKindSweep(false);
    }

    /// @dev The kind byte of the first or second revealed slot of each final spend (offsets from its own layout).
    function _finalKindSweep(bool first) internal {
        Acct memory a = _twinAccount(_secpTwins(), keccak256(abi.encode("types-final-kind", first)));
        Final memory f = _final(_secpTwins(), a, 2);
        uint256 body = _bodyAt(f.c) - 4;
        uint256 atN = body + CurveOps.spendLayout(f.sn).opening.slotAt[first ? f.sn.opening.i0 : f.sn.opening.i1];
        uint256 atP = body + CurveOps.spendLayout(f.sd).opening.slotAt[first ? f.sd.opening.i0 : f.sd.opening.i1];
        uint8 kindN = first ? f.sn.opening.kind0 : f.sn.opening.kind1;
        uint8 kindP = first ? f.sd.opening.kind0 : f.sd.opening.kind1;
        require(uint8(f.dn[atN]) == kindN, "fixture: the twin kind offset");
        require(uint8(f.dp[atP]) == kindP, "fixture: the distinct kind offset");
        uint256 rows;
        for (uint256 v = 0; v < 256; v++) {
            if (_isIn(v, 1, 4)) continue;
            _spendByteRow(a.addr, f, atN, atP, uint8(v));
            rows++;
        }
        assertEq(rows, 252, "family: out-of-domain final spend kinds");
    }

    function test_finalSpendBindsEveryBudgetByte() public {
        Twin memory g = _secpTwins();
        Acct memory a = _twinAccount(g, keccak256("final call budgets"));
        Final memory f = _final(g, a, 2);
        SpendLayout memory l = CurveOps.spendLayout(f.sd);
        for (uint256 i; i < l.calls.dlenAt.length; ++i) {
            uint256 at = _bodyAt(f.c) - 4 + l.calls.dlenAt[i] - 4;
            for (uint256 j; j < 4; ++j) {
                bytes memory changed = GlauxEncoder.withByte(f.dp, at + j, uint8(f.dp[at + j]) ^ 0x80);
                (bool ok, bytes memory reason) = a.addr.call(changed);
                assertFalse(ok);
                assertEq(reason, errBadAuth());
            }
            bytes memory zero = bytes.concat(f.dp);
            for (uint256 j; j < 4; ++j) {
                zero[at + j] = 0;
            }
            _rejectsTraced(_atF(a.addr, f, false), zero, errBadEncoding(), _step(S_BEFORE));
        }
    }

    /// @dev Byte `v` at `atN` of the twin bundle and at `atP` of the distinct bundle of `f`: BadEncoding for both,
    /// before the first verifier call of the spend.
    function _spendByteRow(address acct, Final memory f, uint256 atN, uint256 atP, uint8 v) internal {
        uint256 mark = _reserveMemMark();
        bytes memory dN = GlauxEncoder.withByte(f.dn, atN, v);
        bytes memory dP = GlauxEncoder.withByte(f.dp, atP, v);
        _pairTraced(
            _atF(acct, f, true), dN, errBadEncoding(), _atF(acct, f, false), dP, errBadEncoding(), _step(S_BEFORE)
        );
        _reserveMemRelease(mark);
    }

    // Kind byte of the REPLACE candidate: 0 and 5..255, BadEncoding (CONFIG 9).
    function test_UPDSPEND_3_CONFIG_9_badEncoding_targetCandidateKindOutOfDomain() public {
        K3b memory x = _k3b(_secpTwins(), OP_REPLACE, 2, 2, "types-candidate");
        uint256 atN = _layoutOf(x.n, x.jb).newKindAt - 4;
        uint256 atP = _layoutOf(x.p, x.jb).newKindAt - 4;
        uint256 rows;
        for (uint256 v = 0; v < 256; v++) {
            if (_isIn(v, 1, 4)) continue;
            _rowByte(x, atN, atP, uint8(v));
            rows++;
        }
        assertEq(rows, 252, "family: out-of-domain candidate kinds");
    }

    function test_laterAddRejectsEveryInvalidKindBeforeVerification() public {
        K3b memory x = _k3b(_webauthnTwins(), OP_ADD, 2, 2, "add-kind");
        uint256 n = _layoutOf(x.n, 1).newKindAt - 4;
        uint256 p = _layoutOf(x.p, 1).newKindAt - 4;
        for (uint256 i; i < 256; ++i) {
            if (!_isIn(i, 1, 4)) _rowByte(x, n, p, uint8(i));
        }
    }

    function test_laterAddCutsBeforeAndAfterMaterial() public {
        Twin memory g = _webauthnTwins();
        K3b memory x = _k3b(g, OP_ADD, 2, 2, "add-cuts");
        for (uint8 kind = 1; kind <= 4; ++kind) {
            x.n = _specChain(g, x.a, _addSpec(g.i0, g.i1, kind), 2, 2, "add-material");
            x.p = _specChain(g, x.a, _addSpec(g.p0, g.p1, kind), 2, 2, "add-material");
            _k3bSeal(g, x, 2, 2);
            uint256 n = _blockAt(x.n, 1) + _layoutOf(x.n, 1).newKindAt - 4;
            uint256 p = _blockAt(x.p, 1) + _layoutOf(x.p, 1).newKindAt - 4;
            uint256 len = kind <= 2 ? 64 : 20;
            uint256[3] memory cuts = [uint256(0), len, 1 + len];
            for (uint256 i; i < cuts.length; ++i) {
                _row(
                    x,
                    ReserveOps.cut(x.dN, n + cuts[i]),
                    errBadEncoding(),
                    ReserveOps.cut(x.dP, p + cuts[i]),
                    errBadEncoding(),
                    _step(S_BEFORE)
                );
            }
        }
    }

    // op byte of the target: 0 and 5..255, BadEncoding (CONFIG 4).
    function test_UPDSPEND_3_CONFIG_4_badEncoding_targetOpOutOfDomain() public {
        K3b memory x = _k3b(_secpTwins(), OP_REPLACE, 2, 2, "types-op");
        uint256 rows;
        for (uint256 v = 0; v < 256; v++) {
            if (_isIn(v, 1, 4)) continue;
            _rowByte(x, x.n.recs[x.jb].opAt, x.p.recs[x.jb].opAt, uint8(v));
            rows++;
        }
        assertEq(rows, 252, "family: out-of-domain ops");
    }

    // index byte of a REPLACE target with n = 4: every value from 4 to 255, BadEncoding (CONFIG 7).
    function test_UPDSPEND_3_CONFIG_7_badEncoding_targetIndexInvalid_replace() public {
        _indexSweep(_secpTwins(), OP_REPLACE, 0, 3, 0, 255);
    }

    // index byte of an ADD target with n = 3: every value but 3, BadEncoding (CONFIG 7).
    function test_UPDSPEND_3_CONFIG_7_badEncoding_targetIndexInvalid_add() public {
        _indexSweep(_twinCfg(3, 4, 3, 0, 2), OP_ADD, 3, 3, 0, 255);
    }

    // index byte of a REMOVE target with n = 4: every value but 3, BadEncoding (CONFIG 7).
    function test_UPDSPEND_3_CONFIG_7_badEncoding_targetIndexInvalid_remove() public {
        _indexSweep(_secpTwins(), OP_REMOVE, 3, 3, 0, 255);
    }

    // index byte of an INIT_RESERVE target: every value but 0, BadEncoding (CONFIG 7).
    function test_UPDSPEND_3_CONFIG_7_badEncoding_targetIndexInvalid_initReserve() public {
        _indexSweep(_secpTwins(), OP_INIT_RESERVE, 0, 0, 0, 255);
    }

    /// @dev Every index in [lo, hi] outside [okLo, okHi].
    function _indexSweep(Twin memory g, uint8 op, uint256 okLo, uint256 okHi, uint256 lo, uint256 hi) internal {
        K3b memory x = _k3b(g, op, 2, 2, keccak256(abi.encode("types-index", op)));
        uint256 rows;
        for (uint256 v = lo; v <= hi; v++) {
            if (_isIn(v, okLo, okHi)) continue;
            _rowByte(x, x.n.recs[x.jb].indexAt, x.p.recs[x.jb].indexAt, uint8(v));
            rows++;
        }
        assertEq(rows, hi - lo + 1 - (okHi - okLo + 1), "family: invalid indices");
    }

    // ADD on a configuration with n = 4 and REMOVE on one with n = 3, signed and well formed: BadEncoding with the
    // twins and alone (CONFIG 7), before the pair check.
    function test_UPDSPEND_3_CONFIG_7_badEncoding_targetAddAtFourRemoveAtThree() public {
        _wrongN(_secpTwins(), OP_ADD);
        _wrongN(_twinCfg(3, 4, 3, 0, 2), OP_REMOVE);
    }

    /// @dev Prefix block 1 replaces slot q; block 2 is `op` on the configuration after it, which the op does not fit.
    function _wrongN(Twin memory g, uint8 op) internal {
        K3b memory x = _k3b(g, OP_REPLACE, 2, 2, keccak256(abi.encode("types-wrong-n", op)));
        BlockRec memory tn = _rawBlock(x.n.models[1], op, g.i0, g.i1, x.n.recs[1].un - 1);
        BlockRec memory tp = _rawBlock(x.p.models[1], op, g.p0, g.p1, x.p.recs[1].un - 1);
        _rowRecs(x, _recsWith(x.n.recs, 1, tn), _recsWith(x.p.recs, 1, tp), errBadEncoding());
    }

    /// @dev A signed ADD (secp256k1 candidate at slot 3) or REMOVE of slot 3 on `m`, whatever its n.
    function _rawBlock(Acct memory m, uint8 op, uint8 i0, uint8 i1, uint16 un) internal pure returns (BlockRec memory) {
        if (op == OP_ADD) {
            return _recCurve(CurveOps.add(m, i0, i1, 3, CurveModel.deriveKey("wrong-n", 1), "wrong-n salt", un));
        }
        return _recCurve(CurveOps.remove(m, i0, i1, "wrong-n salt", un));
    }
}

/// @notice Duplicates and order (CONFIG 8, 10b; UPDSPEND 3) on the target block of K3b. Secp256k1 twins.
contract UpdateSpendOrderTest is UpdateSpendFamilyBase {
    // ReserveProofs of an INIT_RESERVE target adding three keys (0 -> 3), k = 2, j = 2: every other order of the three
    // proofs (5) and every proof sent in place of another (6): BadEncoding with the twins and alone (CONFIG 10b).
    function test_UPDSPEND_3_CONFIG_10b_badEncoding_targetProofsPermutedOrRepeated() public {
        Twin memory g = _secpTwins();
        K3b memory x = _reserveK3b(g, 7, 2, 2, "order-proofs");
        uint8[3][11] memory seqs = [
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
            [1, 1, 2],
            [2, 1, 2],
            [0, 0, 2],
            [0, 2, 2],
            [0, 1, 0],
            [0, 1, 1]
        ];
        for (uint256 i = 0; i < seqs.length; i++) {
            uint256 mark = _reserveMemMark();
            _rowRecs(x, _proofsAs(x.n, x.jb, seqs[i]), _proofsAs(x.p, x.jb, seqs[i]), errBadEncoding());
            _reserveMemRelease(mark);
        }
    }

    // A well-formed proof for a position outside A (a fresh key at position 3 over the right digest) sent first or in
    // place of the first proof of A: BadEncoding with the twins and alone (CONFIG 10b). Sent after the last proof it
    // is an extra proof, read by the next step (UpdateSpendCutsTest).
    function test_UPDSPEND_3_CONFIG_10b_badEncoding_targetProofOutsideTheAddedPositions() public {
        Twin memory g = _secpTwins();
        K3b memory x = _reserveK3b(g, 3, 2, 2, "order-outside");
        for (uint256 v = 0; v < 2; v++) {
            uint256 mark = _reserveMemMark();
            _rowRecs(x, _outside(x.n, x.jb, v), _outside(x.p, x.jb, v), errBadEncoding());
            _reserveMemRelease(mark);
        }
    }

    // W of an INIT_RESERVE target with two equal non-zero key ids, at every pair of positions (6), re-signed:
    // BadConfig with the twins and alone (CONFIG 8).
    function test_UPDSPEND_3_CONFIG_8_badConfig_targetDuplicateKeyIds() public {
        Twin memory g = _secpTwins();
        K3b memory x = _reserveK3b(g, 3, 2, 2, "order-dup");
        bytes32 pk = ReserveRef.slhPk("order-dup", 0);
        uint256 rows;
        for (uint8 p = 0; p < 4; p++) {
            for (uint8 q = p + 1; q < 4; q++) {
                bytes32[4] memory w;
                bytes32[4] memory pks;
                w[p] = ReserveRef.keyIdOf(pk);
                w[q] = w[p];
                pks[p] = pk;
                pks[q] = pk;
                _reserveRow(g, x, w, pks);
                rows++;
            }
        }
        assertEq(rows, 6, "family: duplicate pairs");
    }

    // The twin block and the prefix block it depends on, swapped (k = 2): the first block read opens a configuration
    // the account does not commit. BadConfig with the twins and alone, nothing of either block verified.
    function test_UPDSPEND_3_badConfig_twinBlockSwappedWithItsPrefix() public {
        K3b memory x = _k3b(_secpTwins(), OP_REPLACE, 2, 2, "order-swap");
        BlockRec[] memory rn = _recs2(x.n.recs[1], x.n.recs[0]);
        BlockRec[] memory rp = _recs2(x.p.recs[1], x.p.recs[0]);
        x.jb = 0;
        _rowRecs(x, rn, rp, errBadConfig());
    }

    /// @dev k blocks, block j an INIT_RESERVE adding the positions of `mask` from m = 0.
    function _reserveK3b(Twin memory g, uint8 mask, uint8 k, uint8 j, bytes32 salt) internal returns (K3b memory x) {
        x.a = _twinAccount(g, salt);
        x.acct = x.a.addr;
        bytes32 tag = keccak256(abi.encode(g.tag, salt));
        x.n = _specChain(g, x.a, _reserveSpec(g.i0, g.i1, mask), k, j, tag);
        x.p = _specChain(g, x.a, _reserveSpec(g.p0, g.p1, mask), k, j, tag);
        _k3bSeal(g, x, k, j);
    }

    /// @dev The recs of `c` with the proofs of block b sent in the order `seq` (indices into its proofs).
    function _proofsAs(UpdChain memory c, uint256 b, uint8[3] memory seq) internal pure returns (BlockRec[] memory) {
        ReserveOp memory r = c.reserves[b];
        EPqSig[] memory saved = r.proofs;
        EPqSig[] memory ps = new EPqSig[](3);
        for (uint256 i = 0; i < 3; i++) {
            ps[i] = saved[seq[i]];
        }
        r.proofs = ps;
        BlockRec memory out = _recReserve(r);
        r.proofs = saved;
        return _recsWith(c.recs, b, out);
    }

    /// @dev The proofs of block b with a proof for position 3 first (v = 0) or in place of proof 0 (v = 1).
    function _outside(UpdChain memory c, uint256 b, uint256 v) internal pure returns (BlockRec[] memory) {
        ReserveOp memory r = c.reserves[b];
        EPqSig[] memory saved = r.proofs;
        bytes32 pk3 = ReserveRef.slhPk("order-outside", 3);
        EPqSig memory extra =
            ReserveOps.proof(c.models[0].addr, r.digest, r.u.pqRoot, r.newRoot, 3, ReserveRef.keyIdOf(pk3), pk3);
        EPqSig[] memory ps = new EPqSig[](v == 0 ? 3 : 2);
        if (v == 0) (ps[0], ps[1], ps[2]) = (extra, saved[0], saved[1]);
        else (ps[0], ps[1]) = (extra, saved[1]);
        r.proofs = ps;
        BlockRec memory out = _recReserve(r);
        r.proofs = saved;
        return _recsWith(c.recs, b, out);
    }

    /// @dev Block jb rebuilt and signed as an INIT_RESERVE with vector `w` on the configuration before it.
    function _reserveRow(Twin memory g, K3b memory x, bytes32[4] memory w, bytes32[4] memory pks) internal {
        uint256 mark = _reserveMemMark();
        require(
            ReserveRef.addOnlyVerdict(x.p.models[x.jb].keyIds, w) != ReserveVerdict.Accepted,
            "fixture: the vector is accepted"
        );
        BlockRec memory tn = _reserveRec(x.n, x.jb, g.i0, g.i1, w, pks);
        BlockRec memory tp = _reserveRec(x.p, x.jb, g.p0, g.p1, w, pks);
        _rowRecs(x, _recsWith(x.n.recs, x.jb, tn), _recsWith(x.p.recs, x.jb, tp), errBadConfig());
        _reserveMemRelease(mark);
    }
}

/// @notice Missing fields, extra fields and truncations (; CONFIG 3, 9, 10b; SPEND 3-6; reserve-proof
/// boundary rule) in K3b and K3f.
contract UpdateSpendCutsTest is UpdateSpendFamilyBase {
    // K3b, REPLACE target (k = 2, j = 2), P-256 twins with a WebAuthn signer. The bundle cut at every field boundary of
    // the target block and at every byte of the variable WebAuthn parts (adLen, authenticatorData, cfLen,
    // clientDataJSON fields) of its signatures: BadEncoding with the twins and alone, no verifier call of the target.
    // The bundle cut right after the target block: the twins give BadAuth at their pair check; alone, the target is
    // verified in full and the spend body is missing (BadEncoding).
    function test_UPDSPEND_3_badEncoding_targetBlockCutAtEveryFieldAndWebAuthnByte() public {
        K3b memory x = _k3b(_webauthnTwins(), OP_REPLACE, 2, 2, "cuts-block");
        uint256[] memory cn = _blockCuts(x.n.recs[1].u);
        uint256[] memory cp = _blockCuts(x.p.recs[1].u);
        Attr memory atN = _attr(x.acct, x.n.recs, 1, x.sp);
        Attr memory atP = _attr(x.acct, x.p.recs, 1, x.sp);
        for (uint256 i = 0; i < cn.length; i++) {
            uint256 mark = _reserveMemMark();
            _rejectsTraced(atN, ReserveOps.cut(x.dN, _blockAt(x.n, 1) + cn[i]), errBadEncoding(), _step(S_BEFORE));
            _reserveMemRelease(mark);
        }
        for (uint256 i = 0; i < cp.length; i++) {
            uint256 mark = _reserveMemMark();
            _rejectsTraced(atP, ReserveOps.cut(x.dP, _blockAt(x.p, 1) + cp[i]), errBadEncoding(), _step(S_BEFORE));
            _reserveMemRelease(mark);
        }
        assertGe(cn.length, 60, "family: block cuts");
        _pairTraced(
            atN,
            ReserveOps.cut(x.dN, _bodyAt(x.n)),
            errBadAuth(),
            _attr(x.acct, x.p.recs, 2, x.sp),
            ReserveOps.cut(x.dP, _bodyAt(x.p)),
            errBadEncoding(),
            _step(S_BEFORE)
        );
    }

    /// @dev Cut lengths inside a REPLACE block (offsets from its first byte): each field start and every byte of the
    /// WebAuthn parts of its three signatures, strictly before the block end.
    function _blockCuts(EUpdate memory u) internal pure returns (uint256[] memory out) {
        ConfigLayout memory l = CurveOps.configLayout(u);
        uint256[] memory buf = new uint256[](512);
        uint256 n;
        buf[n++] = l.opening.hdrAt;
        for (uint256 j = 0; j < u.opening.n; j++) {
            buf[n++] = l.opening.slotAt[j];
            buf[n++] = l.opening.slotAt[j] + 1;
        }
        buf[n++] = l.opening.xAt;
        n = _sigCuts(buf, n, l.sig0);
        n = _sigCuts(buf, n, l.sig1);
        uint256[7] memory heads = [l.opAt, l.indexAt, l.pqRootAt, l.oldSaltAt, l.newSaltAt, l.newKindAt, l.newKeyAt];
        for (uint256 i = 0; i < 7; i++) {
            buf[n++] = heads[i];
        }
        n = _sigCuts(buf, n, l.newSig);
        buf[n++] = l.end - 1;
        out = new uint256[](n);
        for (uint256 i = 0; i < n; i++) {
            out[i] = buf[i] - 4;
        }
    }

    /// @dev The start of a CurveSig, every byte of its WebAuthn part (adLen to the end of the fields), r and s.
    function _sigCuts(uint256[] memory buf, uint256 n, SigLayout memory s) internal pure returns (uint256) {
        buf[n++] = s.at;
        for (uint256 p = s.adLenAt + 1; p <= s.rAt; p++) {
            buf[n++] = p;
        }
        buf[n++] = s.rAt + 1;
        buf[n++] = s.sAt;
        buf[n++] = s.end - 1;
        return n;
    }

    // K3f (k = 2), P-256 twins with a WebAuthn signer: the bundle cut at every field boundary of the final spend body
    // and at every byte of the WebAuthn parts of its signatures: BadEncoding with the twins and alone (SPEND 3-6),
    // no verifier call of the spend pair, the blocks verified in full.
    // Split by pair: the twin spend here, the distinct control below.
    function test_UPDSPEND_4_badEncoding_finalSpendCutAtEveryFieldAndWebAuthnByte_twins() public {
        _spendCutsOf(true);
    }

    function test_UPDSPEND_4_badEncoding_finalSpendCutAtEveryFieldAndWebAuthnByte_distinct() public {
        _spendCutsOf(false);
    }

    function _spendCutsOf(bool twin) internal {
        Twin memory g = _webauthnTwins();
        Acct memory a = _twinAccount(g, "cuts-final");
        Final memory f = _final(g, a, 2);
        _spendCuts(a.addr, f, twin);
    }

    function _spendCuts(address acct, Final memory f, bool twin) internal {
        SpendOp memory sp = twin ? f.sn : f.sd;
        bytes memory data = twin ? f.dn : f.dp;
        uint256[] memory cuts = _bodyCuts(sp);
        Attr memory at = _atF(acct, f, twin);
        uint256 body = _bodyAt(f.c);
        for (uint256 i = 0; i < cuts.length; i++) {
            uint256 mark = _reserveMemMark();
            _rejectsTraced(at, ReserveOps.cut(data, body + cuts[i]), errBadEncoding(), _step(S_BEFORE));
            _reserveMemRelease(mark);
        }
        assertGe(cuts.length, 60, "family: body cuts");
    }

    /// @dev Cut lengths inside a spend body (from its first byte): validUntil, the opening fields, both signatures
    /// with every WebAuthn byte, the call count and each field of each call, the last byte.
    function _bodyCuts(SpendOp memory sp) internal pure returns (uint256[] memory out) {
        SpendLayout memory l = CurveOps.spendLayout(sp);
        uint256[] memory buf = new uint256[](512);
        uint256 n;
        buf[n++] = l.validUntilAt;
        buf[n++] = l.validUntilAt + 1;
        buf[n++] = l.opening.hdrAt;
        for (uint256 j = 0; j < sp.opening.n; j++) {
            buf[n++] = l.opening.slotAt[j];
            buf[n++] = l.opening.slotAt[j] + 1;
        }
        buf[n++] = l.opening.xAt;
        n = _sigCuts(buf, n, l.sig0);
        n = _sigCuts(buf, n, l.sig1);
        buf[n++] = l.calls.countAt;
        for (uint256 i = 0; i < l.calls.toAt.length; i++) {
            buf[n++] = l.calls.toAt[i];
            buf[n++] = l.calls.vlenAt[i];
            for (uint256 j = 4; j != 0; --j) {
                buf[n++] = l.calls.dlenAt[i] - j;
            }
            buf[n++] = l.calls.dlenAt[i];
            buf[n++] = l.calls.dataAt[i];
            if (l.calls.valueAt[i] != l.calls.dlenAt[i] - 4) buf[n++] = l.calls.valueAt[i];
        }
        buf[n++] = l.end - 1;
        out = new uint256[](n);
        for (uint256 i = 0; i < n; i++) {
            out[i] = buf[i] - 4;
        }
    }

    // ReserveProofs of an INIT_RESERVE target adding two keys (0 -> 2), secp256k1 twins, at j = 1 of k = 2 (a block
    // follows) and j = 2 of k = 2 (the spend body follows). Proof 0 missing: proof 1 is read in its place
    // (BadEncoding). Proof 1 missing: the byte after the block is read as its index (BadEncoding). Proof 0 one byte
    // short: it takes the index of proof 1, whose key is then read as the index (BadEncoding). Proof 1 one byte short:
    // it takes the next byte; the twins give BadAuth at their pair check, alone the pair and proof 0 are verified and
    // proof 1 fails its SLH check (BadAuth). At j = 2, proof 1 cut after its index byte: the data ends inside it
    // (BadEncoding).
    function test_UPDSPEND_3_CONFIG_10b_targetProofMissingOrTruncatedAtEveryPosition() public {
        _proofCuts(1);
        _proofCuts(2);
    }

    function _proofCuts(uint8 j) internal {
        Twin memory g = _secpTwins();
        K3b memory x = _reserveK3b2(g, j);
        _rowCut(x, 0, SLH_SIG_LEN + 33, errBadEncoding(), errBadEncoding(), _step(S_BEFORE));
        _rowCut(x, 1, SLH_SIG_LEN + 33, errBadEncoding(), errBadEncoding(), _step(S_BEFORE));
        _rowCut(x, 0, 1, errBadEncoding(), errBadEncoding(), _step(S_BEFORE));
        _rowCut(x, 1, 1, errBadAuth(), errBadAuth(), _proofStep(1));
        if (j == 2) _rowCut(x, 1, SLH_SIG_LEN + 32, errBadEncoding(), errBadEncoding(), _step(S_BEFORE));
    }

    function _reserveK3b2(Twin memory g, uint8 j) internal returns (K3b memory x) {
        x.a = _twinAccount(g, keccak256(abi.encode("cuts-proofs", j)));
        x.acct = x.a.addr;
        bytes32 tag = keccak256(abi.encode(g.tag, "cuts-proofs", j));
        x.n = _specChain(g, x.a, _reserveSpec(g.i0, g.i1, 3), 2, j, tag);
        x.p = _specChain(g, x.a, _reserveSpec(g.p0, g.p1, 3), 2, j, tag);
        _k3bSeal(g, x, 2, j);
    }

    /// @dev The last `len` bytes of proof `k` of the target removed from both bundles (the whole proof when len is
    /// its length). The fixture checks that the bytes read in place of the missing ones are not what was removed.
    function _rowCut(K3b memory x, uint256 k, uint256 len, bytes memory eN, bytes memory eP, Step memory sP) internal {
        uint256 mark = _reserveMemMark();
        bytes memory dN = _cutProof(x.dN, x.n, x.jb, k, len);
        bytes memory dP = _cutProof(x.dP, x.p, x.jb, k, len);
        _row(x, dN, eN, dP, eP, sP);
        _reserveMemRelease(mark);
    }

    function _cutProof(bytes memory data, UpdChain memory c, uint256 b, uint256 k, uint256 len)
        internal
        pure
        returns (bytes memory out)
    {
        ReserveLayout memory l = ReserveOps.layout(c.reserves[b]);
        uint256 start = _blockAt(c, b) + l.proofAt[k] - 4;
        uint256 end = start + 33 + SLH_SIG_LEN;
        out = _remove(data, end - len, len);
        if (len == 1) require(out[end - 1] != data[end - 1], "fixture: the byte read in place is the removed one");
        if (len == SLH_SIG_LEN + 33) {
            uint8 expected = c.reserves[b].proofs[k].index;
            require(uint8(out[start]) != expected, "fixture: the byte read as the index is the expected one");
        }
        if (len == 1 && k == 0) {
            uint8 expected = c.reserves[b].proofs[1].index;
            require(uint8(out[end]) != expected, "fixture: the key byte read as the index is the expected one");
        }
        if (len == SLH_SIG_LEN + 32) require(out.length < end, "fixture: no EOF inside the proof");
    }

    // One more complete, well-formed PqSig (a copy of proof 0) after an INIT_RESERVE target that is not the last block
    // (j = 1 of k = 2), and one extra byte after a REPLACE target (j = 1 of k = 2): alone, block 1 is verified in full
    // and the next block is read at the extra bytes, with the error derived by `UpdSpendRef` (no verifier call of the
    // next block); with the twins, BadAuth at the pair check of block 1. The same extra proof after an INIT_RESERVE
    // target that is the last block (j = 2): alone, the spend body is read at the extra bytes (error by reference, no
    // verifier call of the spend); with the twins, BadAuth at block 2.
    function test_UPDSPEND_3_byReference_extraAfterTheTargetBlockWithTwinsAndAlone() public {
        Twin memory g = _secpTwins();
        K3b memory r1 = _reserveK3b2(g, 1);
        _extraRow(r1, GlauxEncoder.pqSig(r1.p.reserves[0].proofs[0]), GlauxEncoder.pqSig(r1.n.reserves[0].proofs[0]));
        K3b memory c1 = _k3b(g, OP_REPLACE, 2, 1, "cuts-extra-byte");
        _extraRow(c1, hex"00", hex"00");
        K3b memory r2 = _reserveK3b2(g, 2);
        _extraRow(r2, GlauxEncoder.pqSig(r2.p.reserves[1].proofs[0]), GlauxEncoder.pqSig(r2.n.reserves[1].proofs[0]));
    }

    function _extraRow(K3b memory x, bytes memory extraP, bytes memory extraN) internal {
        uint256 after_ = _blockAt(x.p, x.jb + 1);
        bytes memory dP = _insert(x.dP, after_, extraP);
        bytes memory dN = _insert(x.dN, _blockAt(x.n, x.jb + 1), extraN);
        uint256 st = _stateAfter(_state(x.acct), x.p, x.jb + 1);
        UpdSpendRef.Verdict v = x.jb + 1 < x.p.recs.length
            ? UpdSpendRef.blockAt(dP, after_, st, x.p.models[x.jb + 1].pqRoot, x.acct, CurveRef.initHash(IMPL))
            : UpdSpendRef.spendAt(dP, after_, st, x.acct, CurveRef.initHash(IMPL), block.timestamp);
        assertTrue(v != UpdSpendRef.Verdict.Unknown, "reference: fixture has no exact verdict");
        _pairTraced(
            _attr(x.acct, x.n.recs, x.jb, x.sp),
            dN,
            errBadAuth(),
            _attr(x.acct, x.p.recs, x.jb + 1, x.sp),
            dP,
            _errOfVerdict(v),
            _step(S_BEFORE)
        );
    }
}

/// @notice Limits and canonical forms (; CONFIG 3, SPEND 5-6), and the separation of format from
/// cryptographic validity (spec 5.2) in K3b and K3f.
contract UpdateSpendLimitsTest is UpdateSpendFamilyBase {
    // K3b, REPLACE target (k = 2, j = 2), WebAuthn signer at slot 0: its signature with authenticatorData of every
    // length 0..36 and with clientDataJSON fields of 1967 and 2048 bytes, re-encoded (CONFIG 3): BadEncoding
    // with the twins and alone, no verifier call of the target.
    function test_UPDSPEND_3_CONFIG_3_badEncoding_targetWebAuthnLengthsOutOfRange() public {
        K3b memory x = _k3b(_webauthnTwins(), OP_REPLACE, 2, 2, "limits-webauthn");
        uint256 sk = x.a.sks[0];
        bytes32 d = openingVote(x.a.addr, x.p.recs[1].digest, x.p.recs[1].u.opening, 0);
        for (uint256 len = 0; len < CurveSigner.AD_LEN_MIN + 2; len++) {
            uint256 mark = _reserveMemMark();
            ESig memory s = len <= CurveSigner.AD_LEN_MIN - 1
                ? CurveSigner.webauthnSig(
                    sk, d, CurveSigner.authenticatorData(5, len), CurveSigner.DEFAULT_FIELDS, false
                )
                : CurveSigner.webauthnSigSized(
                    sk, d, CurveSigner.AD_LEN_MIN, len == CurveSigner.AD_LEN_MIN ? 1967 : 2048
                );
            _rowRecs(x, _withSig0(x.n, 1, s), _withSig0(x.p, 1, s), errBadEncoding());
            _reserveMemRelease(mark);
        }
    }

    // K3f (k = 2), WebAuthn signer at slot 0 of both spend pairs: the same lengths on its spend signature, re-encoded:
    // BadEncoding with the twins and alone (SPEND 5), no verifier call of the spend pair.
    function test_UPDSPEND_4_SPEND_5_badEncoding_finalSpendWebAuthnLengthsOutOfRange() public {
        Twin memory g = _webauthnTwins();
        Acct memory a = _twinAccount(g, "limits-final-webauthn");
        Final memory f = _final(g, a, 2);
        for (uint256 len = 0; len < CurveSigner.AD_LEN_MIN + 2; len++) {
            uint256 mark = _reserveMemMark();
            ESig memory s = len <= CurveSigner.AD_LEN_MIN - 1
                ? CurveSigner.webauthnSig(
                    a.sks[0],
                    openingVote(a.addr, f.sd.digest, f.sd.opening, 0),
                    CurveSigner.authenticatorData(5, len),
                    CurveSigner.DEFAULT_FIELDS,
                    false
                )
                : CurveSigner.webauthnSigSized(
                    a.sks[0],
                    openingVote(a.addr, f.sd.digest, f.sd.opening, 0),
                    CurveSigner.AD_LEN_MIN,
                    len == CurveSigner.AD_LEN_MIN ? 1967 : 2048
                );
            _bodyRow(a.addr, f, _withSpendSig0(f.sn, s), _withSpendSig0(f.sd, s), errBadEncoding());
            _reserveMemRelease(mark);
        }
    }

    // K3f (k = 2), secp256k1 twins: Calls of the final spend with vlen of the first call 33..255, a value with a
    // leading zero byte, a zero value sent with one byte, and the data length of the last call one past the end:
    // BadEncoding with the twins and alone (SPEND 6,), no verifier call of the spend pair.
    function test_UPDSPEND_4_SPEND_6_badEncoding_finalSpendCallsOutOfDomain() public {
        Twin memory g = _secpTwins();
        Acct memory a = _twinAccount(g, "limits-calls");
        Final memory f = _final(g, a, 2);
        uint256 rows;
        for (uint256 v = 33; v < 256; v++) {
            uint256 mark = _reserveMemMark();
            _pairTraced(
                _atF(a.addr, f, true),
                _callsByte(f.dn, f.c, f.sn, v),
                errBadEncoding(),
                _atF(a.addr, f, false),
                _callsByte(f.dp, f.c, f.sd, v),
                errBadEncoding(),
                _step(S_BEFORE)
            );
            _reserveMemRelease(mark);
            rows++;
        }
        assertEq(rows, 223, "family: vlen values");
        for (uint256 m = 0; m < 3; m++) {
            uint256 mark = _reserveMemMark();
            _pairTraced(
                _atF(a.addr, f, true),
                _callsShape(f.dn, f.c, f.sn, m),
                errBadEncoding(),
                _atF(a.addr, f, false),
                _callsShape(f.dp, f.c, f.sd, m),
                errBadEncoding(),
                _step(S_BEFORE)
            );
            _reserveMemRelease(mark);
        }
    }

    /// @dev vlen of call 0 set to `v` in place.
    function _callsByte(bytes memory data, UpdChain memory c, SpendOp memory sp, uint256 v)
        internal
        pure
        returns (bytes memory)
    {
        SpendLayout memory l = CurveOps.spendLayout(sp);
        return GlauxEncoder.withByte(data, _bodyAt(c) - 4 + l.calls.vlenAt[0], uint8(v));
    }

    /// @dev m = 0: call 0 (value 1 gwei) with a leading zero byte in its value; m = 1: call 1 (value 0) sent with
    /// vlen 1 and a zero byte; m = 2: dlen of the last call one past the end of the data.
    function _callsShape(bytes memory data, UpdChain memory c, SpendOp memory sp, uint256 m)
        internal
        pure
        returns (bytes memory out)
    {
        SpendLayout memory l = CurveOps.spendLayout(sp);
        uint256 base = _bodyAt(c) - 4;
        require(sp.calls[0].value != 0 && sp.calls[1].value == 0, "fixture: call values");
        if (m < 2) {
            uint256 i = m;
            out = _insert(data, base + l.calls.valueAt[i], hex"00");
            uint8 vlen = uint8(data[base + l.calls.vlenAt[i]]);
            return GlauxEncoder.withByte(out, base + l.calls.vlenAt[i], vlen + 1);
        }
        uint256 last = sp.calls.length - 1;
        uint256 dlen = data.length - (base + l.calls.dataAt[last]) + 1;
        uint256 at = base + l.calls.dlenAt[last];
        out = GlauxEncoder.withByte(data, at, uint8(dlen >> 16));
        out = GlauxEncoder.withByte(out, at + 1, uint8(dlen >> 8));
        return GlauxEncoder.withByte(out, at + 2, uint8(dlen));
    }

    function _withSpendSig0(SpendOp memory sp, ESig memory s) internal pure returns (SpendOp memory o) {
        o = SpendOp(sp.validUntil, sp.opening, s, sp.sig1, sp.calls, sp.nonce, sp.chainId, sp.digest);
    }

    /// @dev The final spends of `f` replaced by `sn` and `sd`: the same error for both, before the pair check.
    function _bodyRow(address acct, Final memory f, SpendOp memory sn, SpendOp memory sd, bytes memory err) internal {
        _pairTraced(
            _attr(acct, f.c.recs, f.c.recs.length, sn),
            _updBundle(f.c, sn),
            err,
            _attr(acct, f.c.recs, f.c.recs.length, sd),
            _updBundle(f.c, sd),
            err,
            _step(S_BEFORE)
        );
    }

    // Format against validity (spec 5.2): slots 1 and 2 hold the same material of canonical
    // length that verifies nothing (a P-256 point off the curve under kinds 1/1 and 1/2, the zero address under kinds
    // 3/3 and 3/4; a forged state), slots 0 and 3 independent secp256k1 keys. The target pair signs with scalars r = s
    // = 0. K3b (block 1 replaces slot 3 signed by slots 0 and 3, block 2 is the target) and K3f (one such block, then
    // the target spend): the twins (1, 2) give BadAuth at the pair check with no verifier call of the target; alone,
    // the pair (0, 1) fails at its second signature (BadAuth, S_SIG1): the verifier calls of the target are exactly
    // the 0x01 call of slot 0 and then, for the P-256 point, the calls of the spec 5.2 rule for the second signature
    // (0x100, then the known-vector probe and P256_SOFT while 0x100 rejects; its hash is neither 0 nor n); for the zero
    // address, a secp256k1 signature out of domain after an earlier signature of the target, its 0x01 call may appear
    // whole or not at all.
    function test_UPDSPEND_3_4_badAuth_invalidMaterialAndScalars_twinsBeforeVerifier() public {
        bytes memory offCurve = abi.encodePacked(uint256(1), uint256(1));
        bytes memory zeroAddr = new bytes(20);
        _forgedCase([uint8(1), 1], offCurve);
        _forgedCase([uint8(1), 2], offCurve);
        _forgedCase([uint8(3), 3], zeroAddr);
        _forgedCase([uint8(3), 4], zeroAddr);
    }

    function _forgedCase(uint8[2] memory kinds, bytes memory key) internal {
        uint256 mark = _reserveMemMark();
        Acct memory a = _forgedAccount(kinds, key);
        _forgedBlock(a);
        _forgedSpend(a);
        _reserveMemRelease(mark);
    }

    /// @dev n = 4: slot 0 and 3 secp256k1 keys, slots 1 and 2 hold `key` under `kinds`.
    function _forgedAccount(uint8[2] memory kinds, bytes memory key) internal returns (Acct memory a) {
        AccountSpec memory s =
            _updSpec(keccak256(abi.encode("limits-forged", kinds, key)), 4, [uint8(3), kinds[0], kinds[1], 3]);
        s.pqEpoch = 0;
        s.keyIds[0] = 0;
        s.keyIds[1] = 0;
        a = CurveModel.build(s, IMPL);
        for (uint8 j = 1; j <= 2; j++) {
            a.keys[j] = key;
            a.slotHashes[j] = GlauxRef.slotHash(a.kinds[j], key);
        }
        CurveModel.recommit(a);
        a.addr = CurveRef.accountAddress(a.c, IMPL);
        (bool ok,) = NICK.call(abi.encodePacked(a.c, CurveRef.cloneInitCode(IMPL)));
        assertTrue(ok, "fixture: Nick CREATE2 of the clone failed");
        vm.store(a.addr, bytes32(STATE_SLOT), bytes32(CurveRef.anchoredState(0, 0, a.c)));
        vm.store(a.addr, bytes32(PQ_ROOT_SLOT), a.pqRoot);
        _fundTokens(a.addr);
        vm.deal(a.addr, UPD_ACCOUNT_FUND);
    }

    /// @dev A well-formed signature of `kind` with r = s = 0 (out of range for both curves); for kind 2 the default
    /// WebAuthn envelope (UP | UV, 37-byte authenticatorData, the default fields).
    function _zeroSig(uint8 kind) internal pure returns (ESig memory s) {
        if (kind == CurveSigner.KIND_P256_WEBAUTHN) {
            s = CurveSigner.webauthnSigDefault(1, bytes32(uint256(1)));
            s.r = 0;
            s.s = 0;
            return s;
        }
        s.kind = kind;
    }

    function _forgedBlock(Acct memory a) internal {
        uint16 un = _updateNonce(a.addr);
        UpdChain memory c = _updBuild(a, _specs2(_replaceSpec(0, 3, 3, 3), _replaceSpec(0, 3, 3, 3)), un, "forged");
        UpdChain memory cn = _updBuild(a, _specs2(_replaceSpec(0, 3, 3, 3), _replaceSpec(1, 2, 3, 3)), un, "forged");
        UpdChain memory cp = _updBuild(a, _specs2(_replaceSpec(0, 3, 3, 3), _replaceSpec(0, 1, 3, 3)), un, "forged");
        EUpdate memory un_ = _copyUpdate(cn.recs[1].u);
        un_.sig0 = _zeroSig(a.kinds[1]);
        un_.sig1 = _zeroSig(a.kinds[2]);
        EUpdate memory up = _copyUpdate(cp.recs[1].u);
        up.sig1 = _zeroSig(a.kinds[1]);
        BlockRec[] memory rn = _recsWith(cn.recs, 1, _recWith(cn.recs[1], un_));
        BlockRec[] memory rp = _recsWith(cp.recs, 1, _recWith(cp.recs[1], up));
        SpendOp memory sp = _spendOn(c.models[2], 0, 3, _payCalls(), _nonce(a.addr));
        bytes memory body = _updBody(sp);
        _pairTraced(
            _attr(a.addr, rn, 1, sp),
            _updBundleK(2, rn, body),
            errBadAuth(),
            _attr(a.addr, rp, 1, sp),
            _updBundleK(2, rp, body),
            errBadAuth(),
            _step(S_SIG1)
        );
    }

    function _forgedSpend(Acct memory a) internal {
        UpdChain memory c = _updBuild(a, _specs1(_replaceSpec(0, 3, 3, 3)), _updateNonce(a.addr), "forged-final");
        SpendOp memory sn = _spendOn(c.models[1], 1, 2, _payCalls(), _nonce(a.addr));
        SpendOp memory sd = _spendOn(c.models[1], 0, 1, _payCalls(), _nonce(a.addr));
        sn.sig0 = _zeroSig(a.kinds[1]);
        sn.sig1 = _zeroSig(a.kinds[2]);
        sd.sig1 = _zeroSig(a.kinds[1]);
        _pairTraced(
            _attr(a.addr, c.recs, 1, sn),
            _updBundle(c, sn),
            errBadAuth(),
            _attr(a.addr, c.recs, 1, sd),
            _updBundle(c, sd),
            errBadAuth(),
            _step(S_SIG1)
        );
    }

    // Signature scalars out of range on valid keys (spec 5.2), apart from the zero-key and off-curve material above:
    // g = _twinCfg(k, k, 3, 1, 2), slot 0 a valid secp256k1 key, slots 1 and 2 twins of kind k, the distinct pair
    // (0, 1). The second signature of both pairs carries one bad scalar; the other scalar and, for kind 2, the
    // WebAuthn envelope come from the valid signature of the record. P-256 (kinds 1, 2): r = 0, s = 0, r = n, s = n.
    // K3b (k = 2, the REPLACE target block 2 re-encoded) and K3f (k = 2, the final spend): the twins give BadAuth at
    // their pair check with no verifier call of the target; alone, BadAuth at the second signature (S_SIG1), whose
    // calls follow the spec 5.2 rule (its hash is neither 0 nor n). 16 rows.
    function test_UPDSPEND_3_4_badAuth_outOfDomainScalarsValidKeys_p256() public {
        uint256 rows = _scalarRows(CurveSigner.KIND_P256_RAW) + _scalarRows(CurveSigner.KIND_P256_WEBAUTHN);
        assertEq(rows, 16, "family: out-of-domain P-256 scalar rows");
    }

    // The same rows for secp256k1 (kinds 3, 4): r = 0, s = 0, r = n, s = n / 2 + 1 (s is the low 255 bits of vs, the
    // v bit kept; s >= n cannot be encoded). Alone, the 0x01 call of the second signature, out of domain after the
    // first signature of the target, may appear whole or not at all. 16 rows.
    function test_UPDSPEND_3_4_badAuth_outOfDomainScalarsValidKeys_secp() public {
        uint256 rows = _scalarRows(CurveSigner.KIND_SECP256K1_RAW) + _scalarRows(CurveSigner.KIND_SECP256K1_EIP712);
        assertEq(rows, 16, "family: out-of-domain secp256k1 scalar rows");
    }

    /// @dev The four bad scalars of `kind`, each in K3b and in K3f.
    function _scalarRows(uint8 kind) internal returns (uint256 rows) {
        Twin memory g = _twinCfg(kind, kind, 3, 1, 2);
        K3b memory x = _k3b(g, OP_REPLACE, 2, 2, keccak256(abi.encode("limits-scalar-block", kind)));
        Acct memory a = _twinAccount(g, keccak256(abi.encode("limits-scalar-final", kind)));
        Final memory f = _final(g, a, 2);
        for (uint256 c = 0; c < 4; c++) {
            _scalarBlockRow(x, kind, c);
            rows++;
            _scalarSpendRow(a.addr, f, kind, c);
            rows++;
        }
    }

    /// @dev K3b: block jb of both chains with bad scalar `c` in its second signature, the prefix and the body kept.
    function _scalarBlockRow(K3b memory x, uint8 kind, uint256 c) internal {
        uint256 mark = _reserveMemMark();
        BlockRec[] memory rn = _withBadSig1(x.acct, x.n, x.jb, kind, c);
        BlockRec[] memory rp = _withBadSig1(x.acct, x.p, x.jb, kind, c);
        bytes memory body = _updBody(x.sp);
        _pairTraced(
            _attr(x.acct, rn, x.jb, x.sp),
            _updBundleK(uint8(rn.length), rn, body),
            errBadAuth(),
            _attr(x.acct, rp, x.jb, x.sp),
            _updBundleK(uint8(rp.length), rp, body),
            errBadAuth(),
            _step(S_SIG1)
        );
        _reserveMemRelease(mark);
    }

    /// @dev K3f: both final spends of `f` with bad scalar `c` in their second signature, the blocks kept.
    function _scalarSpendRow(address acct, Final memory f, uint8 kind, uint256 c) internal {
        uint256 mark = _reserveMemMark();
        require(f.sn.opening.kind1 == kind && f.sd.opening.kind1 == kind, "fixture: the second signer kind");
        SpendOp memory sn = _withSpendSig1(
            f.sn,
            _checkedBad(kind, f.sn.opening.key1, openingVote(acct, f.sn.digest, f.sn.opening, 1), f.sn.sig1, acct, c)
        );
        SpendOp memory sd = _withSpendSig1(
            f.sd,
            _checkedBad(kind, f.sd.opening.key1, openingVote(acct, f.sd.digest, f.sd.opening, 1), f.sd.sig1, acct, c)
        );
        _pairTraced(
            _attr(acct, f.c.recs, f.c.recs.length, sn),
            _updBundle(f.c, sn),
            errBadAuth(),
            _attr(acct, f.c.recs, f.c.recs.length, sd),
            _updBundle(f.c, sd),
            errBadAuth(),
            _step(S_SIG1)
        );
        _reserveMemRelease(mark);
    }

    /// @dev The recs of `c` with block b re-encoded, its second signature carrying bad scalar `cs`.
    function _withBadSig1(address acct, UpdChain memory c, uint256 b, uint8 kind, uint256 cs)
        internal
        pure
        returns (BlockRec[] memory)
    {
        BlockRec memory r = c.recs[b];
        require(r.u.opening.kind1 == kind, "fixture: the second signer kind");
        EUpdate memory u = _copyUpdate(r.u);
        u.sig1 = _checkedBad(kind, r.u.opening.key1, openingVote(acct, r.digest, r.u.opening, 1), r.u.sig1, acct, cs);
        return _recsWith(c.recs, b, _recWith(r, u));
    }

    /// @dev Bad scalar `cs` of `valid`, after checking that `valid` is in the spec 5.2 domain and the result is not.
    function _checkedBad(uint8 kind, bytes memory key, bytes32 d, ESig memory valid, address acct, uint256 cs)
        internal
        pure
        returns (ESig memory bad)
    {
        bad = _badScalar(valid, kind, cs);
        require(_inDomain(kind, key, d, valid, acct), "fixture: the valid signature is out of domain");
        require(!_inDomain(kind, key, d, bad, acct), "fixture: the bad signature is in domain");
    }

    /// @dev A copy of `v` with one scalar replaced: cs = 0 r = 0, 1 s = 0, 2 r = n, 3 s = n (P-256) or n / 2 + 1
    /// (secp256k1, the v bit of vs kept, as for cs = 1).
    function _badScalar(ESig memory v, uint8 kind, uint256 cs) internal pure returns (ESig memory s) {
        s = ESig(v.kind, v.authenticatorData, v.fields, v.r, v.s);
        bool p256 = kind == CurveSigner.KIND_P256_RAW || kind == CurveSigner.KIND_P256_WEBAUTHN;
        uint256 n = p256 ? CurveSigner.P256_N : CurveSigner.SECP_N;
        if (cs == 0) {
            s.r = 0;
        } else if (cs == 2) {
            s.r = bytes32(n);
        } else if (p256) {
            s.s = cs == 1 ? bytes32(0) : bytes32(n);
        } else {
            uint256 vBit = uint256(v.s) & (uint256(1) << 255);
            s.s = bytes32(vBit | (cs == 1 ? 0 : n / 2 + 1));
        }
    }

    function _withSpendSig1(SpendOp memory sp, ESig memory s) internal pure returns (SpendOp memory o) {
        o = SpendOp(sp.validUntil, sp.opening, sp.sig0, s, sp.calls, sp.nonce, sp.chainId, sp.digest);
    }
}

/// @notice INIT_RESERVE transitions after a valid prefix (CONFIG 8; R1-c): block 1 adds one key (0 -> 1), block 2
/// (the target) changes the vector against the add-only rules. Secp256k1 twins.
contract UpdateSpendTransitionsTest is UpdateSpendFamilyBase {
    // Against V = (K0, 0, 0, 0) after block 1: W = V (no growth), W without K0 (removal), K0 moved to position 1, K0
    // twice, a new key twice; each re-signed with its proofs: BadConfig with the twins and alone, before the pair
    // check, block 1 verified in full.
    function test_UPDSPEND_3_CONFIG_8_badConfig_targetReserveNotAddOnlyAfterValidPrefix() public {
        Twin memory g = _secpTwins();
        K3b memory x;
        x.a = _twinAccount(g, "transitions");
        x.acct = x.a.addr;
        BlockSpec[] memory s = _specs2(_reserveSpec(g.p0, g.p1, 1), _replaceSpec(g.p0, g.p1, g.q, 3));
        x.p = _updBuild(x.a, s, _updateNonce(x.acct), "transitions");
        x.n = _updBuild(x.a, s, _updateNonce(x.acct), "transitions");
        _k3bSeal(g, x, 2, 2);
        bytes32[4] memory v = x.p.models[1].keyIds;
        require(v[0] != 0 && v[1] == 0, "fixture: V = (K0, 0, 0, 0)");
        bytes32 pk1 = ReserveRef.slhPk("transitions", 1);
        bytes32 k1 = ReserveRef.keyIdOf(pk1);
        bytes32 pk0 = x.p.reserves[0].pks[0];
        _transition(g, x, [v[0], bytes32(0), 0, 0], [pk0, bytes32(0), 0, 0]);
        _transition(g, x, [bytes32(0), k1, 0, 0], [bytes32(0), pk1, 0, 0]);
        _transition(g, x, [bytes32(0), v[0], 0, 0], [bytes32(0), pk0, 0, 0]);
        _transition(g, x, [v[0], v[0], 0, 0], [pk0, pk0, 0, 0]);
        _transition(g, x, [v[0], k1, k1, 0], [pk0, pk1, pk1, 0]);
    }

    function _transition(Twin memory g, K3b memory x, bytes32[4] memory w, bytes32[4] memory pks) internal {
        uint256 mark = _reserveMemMark();
        require(
            ReserveRef.addOnlyVerdict(x.p.models[1].keyIds, w) != ReserveVerdict.Accepted,
            "fixture: the vector is accepted"
        );
        BlockRec memory tn = _reserveRec(x.n, 1, g.i0, g.i1, w, pks);
        BlockRec memory tp = _reserveRec(x.p, 1, g.p0, g.p1, w, pks);
        _rowRecs(x, _recsWith(x.n.recs, 1, tn), _recsWith(x.p.recs, 1, tp), errBadConfig());
        _reserveMemRelease(mark);
    }
}
