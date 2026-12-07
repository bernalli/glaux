// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {VoteOp, configVoteBody, configVoteOp, openingVote, openingVoteStructHash, spendVoteOp} from "../lib/Vote.sol";
import {CoreFrames} from "../lib/CoreFrames.sol";
import {Vm, VmSafe} from "forge-std/Vm.sol";
import {ESig, EUpdate, EPqSig, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {CurveSigner} from "../spend/CurveSigner.sol";
import {
    AccountSpec,
    Acct,
    ConfigOp,
    ChangeRequest,
    ConfigLayout,
    SigLayout,
    AccountSnap,
    CurveRef,
    CurveModel,
    CurveOps,
    CurveFixture
} from "../spend/CurveFixture.sol";
import {
    ReserveRequest,
    ReserveOp,
    ReserveLayout,
    ReserveRef,
    ReserveOps,
    BindingSlhVerifierDouble
} from "./InitReserveFixture.sol";
import {
    STATE_SLOT,
    PQ_ROOT_SLOT,
    NICK,
    NONCE_MAX,
    UPDATE_NONCE_MAX,
    MODE_PQ,
    LOCK,
    ROTATED,
    UPGRADED,
    ANCHORED,
    KIND_P256_RAW,
    KIND_P256_WEBAUTHN,
    KIND_SECP256K1_RAW,
    KIND_SECP256K1_EIP712,
    EPOCH_MAX,
    PQ_OPENING_LEN,
    PqChanged
} from "../../src/lib/GlauxConstants.sol";

// Blind tests of SEL_CONFIG by the dispatch specification CONFIG step: one negative per cause for steps 1-13 (with 8, 10b and 12b)
// on REPLACE, ADD, REMOVE and INIT_RESERVE (op 4) blocks, the step 14 controls that prove every negative starts from
// a valid block, and the order tests that pair two defects whose expected error would change if the account checked
// them in another order. The order of CONFIG is 1, 2, 3, 4, 5, 6, 7, then 8 (op 4) or 9 (REPLACE, ADD), 10, 10b,
// 11, 12, 12b, 13, 14.
//
// Every negative starts from a valid block on the injected ANCHORED | ROTATED state, changes one field (or, in the
// order tests, exactly two), and asserts the exact revert data with callvalue 0 and > 0. After each rejection the
// account state word (STATE_SLOT), PQ root (PQ_ROOT_SLOT), balance and code are unchanged, no storage write survives
// the call, and the external state of C.4 is unchanged: the account's token balance and allowance at TOKEN, the
// spender's token and ETH balances, and the presenter's ETH. A rejection asserts no log: the log recorder keeps the
// logs of reverted frames, and spec 7.4 emits KeyChanged inside applyUpdate before config checks the end of
// calldata. Test names carry the dispatch step: test_CONFIG_<step>_<error>_<cause>, and
// test_CONFIG_order_<earlier>over<later>_<defects> for the order pairs.
//
// The defect machine (`_sweepOps`, `_stateFirstOps`) runs on every op, op 4 included: steps 1, 2, 3, 4, 5, 6, 7, 10,
// 11 and 13 and their order pairs apply to op 4 as to the curve ops. Step 9 (candidate) and 12 (possession) run for
// REPLACE and ADD only; step 8 (PqOpeningOld, newKeyIds, add-only rules), 10b (ReserveProofs) and 12b (proofs) for
// op 4 only. The checks that edit a ConfigOp in place (`_forEachOp`, `_forEachSampledOp`) stay on the curve ops; the
// same head checks on op 4 blocks are in ConfigGrammar.t.sol and ConfigInitReserve.t.sol.
// Op 4 blocks use the provisional proof layout and the binding verifier double of InitReserveFixture.sol. Accounts
// for op 4 hold m(V) < 2 (no fingerprint at epoch 0, or one at epoch >= 1); a block adds one or two fingerprints.

/// @notice The ERC-20 fixture at TOKEN, reached through its artifact name (only what the C.4 checks use).
interface IConfigTokenFixture {
    function balanceOf(address holder) external view returns (uint256);
    function allowance(address owner, address spender) external view returns (uint256);
    function fixtureSetBalance(address holder, uint256 amount) external;
    function fixtureSetAllowance(address owner, address spender, uint256 amount) external;
}

/// @notice Accounts, valid blocks, defect injection and expectations shared by the CONFIG step tests.
/// @dev The domain of a sweep is every kind at every slot (four rotations of kinds 1-4), every signing pair i0 < i1,
/// n = 3 and n = 4, REPLACE (n = 3, 4), ADD (n = 3) and REMOVE (n = 4); the REPLACE index and the candidate kind move
/// with the rotation and the pair, so every index and every candidate kind is reached.
abstract contract ConfigStepsBase is CurveFixture {
    uint8 internal constant REPLACE = GlauxEncoder.REPLACE;
    uint8 internal constant ADD = GlauxEncoder.ADD;
    uint8 internal constant REMOVE = GlauxEncoder.REMOVE;
    uint8 internal constant INIT_RESERVE = GlauxEncoder.INIT_RESERVE;

    uint256 internal constant ROTATIONS = 4;
    /// @dev Fingerprints an op 4 block of the sweeps adds at most.
    uint256 internal constant SWEEP_MAX_ADDED = 2;
    uint32 internal constant EPOCH_TOP = uint32(EPOCH_MAX);
    uint256 internal constant VALUE = 0.5 ether;
    uint256 internal constant PRESENTER_FUND = 1_000_000 ether;
    uint16 internal constant UN_MAX = uint16(UPDATE_NONCE_MAX);
    /// @dev The updateNonce of the stale and skipped digest cases: high enough for two older values.
    uint16 internal constant UPDATE_NONCE_IN_USE = 9;
    uint256 internal constant SECP_KEY_LEN = 20;
    uint256 internal constant OTHER_CHAIN_ID = 10;

    bytes32 internal constant SEED = keccak256("glaux.test.config-steps");
    bytes32 internal constant FOREIGN_ROOT = keccak256("glaux.test.config-steps.foreign-root");
    address internal constant OTHER_ACCOUNT =
        address(uint160(uint256(keccak256("glaux.test.config-steps.other-account"))));

    /// @dev C.4 external state: the ERC-20 fixture, a spender with an allowance from every account, the amounts.
    address internal constant TOKEN = address(uint160(0xC001));
    string internal constant TOKEN_ARTIFACT = "Erc20Fixture.sol:Erc20Fixture";
    address internal constant SPENDER = address(uint160(uint256(keccak256("glaux.test.config-steps.spender"))));
    uint256 internal constant TOKEN_BALANCE = 1_000_000e18;
    uint256 internal constant TOKEN_ALLOWANCE = 250_000e18;
    uint256 internal constant SPENDER_TOKENS = 7e18;
    uint256 internal constant SPENDER_ETH = 3 ether;

    /// @dev WebAuthn sizes of (spec 5.2): authenticatorData 37-255 bytes, client data fields 0-1966
    /// bytes (clientDataJSON = 82 fixed bytes || fields, so 2,047 and 2,048 bytes for 1965 and 1966).
    uint256 internal constant AD_LEN_BELOW_MIN = 36;
    uint256 internal constant CF_LEN_BELOW_MAX = 1965;
    uint256 internal constant CF_LEN_FIELD_MAX = 0xffff;
    uint256 internal constant SHORT_FIELDS_LEN = 34;
    bytes32 internal constant FIELD_FILL = 0x6161616161616161616161616161616161616161616161616161616161616161;

    /// @dev Number of domain elements a conditional sweep applied to; each such test asserts it is > 0.
    uint256 internal applied;

    /// @dev The C.4 external state around one rejection.
    struct ExternalSnap {
        uint256 accountTokens;
        uint256 accountAllowance;
        uint256 spenderTokens;
        uint256 spenderEth;
        uint256 presenterEth;
        uint256 tokenEth;
    }

    /// @dev One defect of a valid block, by the CONFIG step that rejects it:
    /// 1 Lock, ModePq, Upgraded; 2 Unanchored; 3 SelectorOnly, TruncatedOpening, Commitment, TruncatedSig;
    /// 4 OpZero, TruncatedFixed; 5 OldSalt; 6 ForeignRoot; 7 IndexBreach; 9 TruncatedTail, NullSecp, Duplicate;
    /// 10 UpdateNonceMax; 11 BadSig; 12 BadPossession; 13 Trailing. Op 4 only: 8a OldOpeningCut; 8b NewIdsCut;
    /// 8c OldOpeningRoot; 8e NotSuperset (needs one fingerprint); 8f NoAddition; 10b ProofCut; 12b BadProof.
    enum Defect {
        None,
        Lock,
        ModePq,
        Upgraded,
        Unanchored,
        SelectorOnly,
        TruncatedOpening,
        Commitment,
        TruncatedSig,
        OpZero,
        TruncatedFixed,
        OldSalt,
        ForeignRoot,
        IndexBreach,
        TruncatedTail,
        NullSecp,
        Duplicate,
        UpdateNonceMax,
        BadSig,
        BadPossession,
        Trailing,
        OldOpeningCut,
        NewIdsCut,
        OldOpeningRoot,
        NotSuperset,
        NoAddition,
        ProofCut,
        BadProof
    }

    /// @dev A valid block of the domain: the account model and the request, built for the on-chain updateNonce.
    /// For op 4, `q` carries the op, the signing pair, index 0 and newSalt, and `mask` the positions it adds.
    struct Base {
        Acct a;
        ChangeRequest q;
        uint256 rotation;
        uint8 mask;
    }

    /// @dev Defects of a sweep: `second` is None for a single-defect sweep; `errBoth` is the expected error of the
    /// defects together (of `first` alone in a single-defect sweep).
    struct Pair {
        Defect first;
        Defect second;
        bytes errBoth;
    }

    /// @dev An account shape with two signing slots i0 < i1 that hold the same secret.
    struct KeyCase {
        uint8 n;
        uint8[4] kinds;
        uint8 i0;
        uint8 i1;
    }

    /// @dev A signing context for every signature of a block: the account the signatures are made for, the seat vote
    /// and the candidate struct hash. With `raw`, the candidate signs `structHash` itself under its kind (no wrap for
    /// kinds 1-3).
    struct SignContext {
        address account;
        VoteOp vote;
        bytes32 structHash;
        bool raw;
    }

    function setUp() public virtual override {
        super.setUp();
        vm.etch(SLH_VERIFIER, address(new BindingSlhVerifierDouble()).code);
        vm.deal(address(this), PRESENTER_FUND);
        deployCodeTo(TOKEN_ARTIFACT, TOKEN);
        IConfigTokenFixture(TOKEN).fixtureSetBalance(SPENDER, SPENDER_TOKENS);
        vm.deal(SPENDER, SPENDER_ETH);
    }

    /// @notice C.4 state of a new account: a token balance at TOKEN and an allowance to SPENDER.
    function _seedExternal(address account) internal {
        IConfigTokenFixture(TOKEN).fixtureSetBalance(account, TOKEN_BALANCE);
        IConfigTokenFixture(TOKEN).fixtureSetAllowance(account, SPENDER, TOKEN_ALLOWANCE);
    }

    /// @notice `_createAccount` followed by the C.4 seeding.
    function _createSeeded(AccountSpec memory s) internal returns (Acct memory a) {
        a = _createAccount(s);
        _seedExternal(a.addr);
    }

    function _hit() internal {
        applied++;
    }

    function _assertApplied(string memory what) internal view {
        assertGt(applied, 0, what);
    }

    // ============================================================================================ accounts

    /// @notice Rotation `r` of kinds 1-4 over the four slots: over the rotations every kind sits at every slot.
    function _kinds(uint256 r) internal pure returns (uint8[4] memory k) {
        for (uint256 j = 0; j < 4; j++) {
            k[j] = uint8((j + r) % 4 + 1);
        }
    }

    /// @notice A new account with `n` slots of rotation `r`; without `reserve` its PQ root is 0.
    function _acct(bytes32 tag, uint8 n, uint256 r, bool reserve) internal returns (Acct memory) {
        AccountSpec memory s = CurveModel.defaultSpec(keccak256(abi.encode(SEED, tag, n, r, reserve)), n, _kinds(r));
        if (!reserve) {
            s.pqEpoch = 0;
            s.keyIds[0] = 0;
            s.keyIds[1] = 0;
        }
        return _createSeeded(s);
    }

    /// @notice The account of `c` with the secret of slot i1 equal to the secret of slot i0.
    function _equalKeyAcct(KeyCase memory c, bytes32 tag) internal returns (Acct memory) {
        AccountSpec memory s = CurveModel.defaultSpec(keccak256(abi.encode(SEED, "equal keys", tag)), c.n, c.kinds);
        s.sks[c.i1] = s.sks[c.i0];
        return _createSeeded(s);
    }

    /// @notice Like `_createAccount`, with the key material of slot `j` replaced by `key` (no secret matches it).
    function _createWithKey(AccountSpec memory s, uint8 j, bytes memory key) internal returns (Acct memory a) {
        a = CurveModel.build(s, IMPL);
        a.keys[j] = key;
        a.slotHashes[j] = GlauxRef.slotHash(a.kinds[j], key);
        CurveModel.recommit(a);
        a.addr = CurveRef.accountAddress(a.c, IMPL);
        (bool ok, bytes memory ret) = NICK.call(abi.encodePacked(a.c, CurveRef.cloneInitCode(IMPL)));
        assertTrue(ok, "setup: Nick CREATE2 of the clone failed");
        assertEq(ret.length, 20, "setup: Nick returned no address");
        assertEq(address(bytes20(ret)), a.addr, "setup: clone not at create2(c)");
        _setState(a.addr, CurveRef.anchoredState(s.nonce, s.updateNonce, a.c));
        _setPqRoot(a.addr, a.pqRoot);
        _seedExternal(a.addr);
    }

    /// @notice Same secret in two signing slots: the same kind twice for each kind, and the two kinds of each curve
    /// in both orders, n = 3 and n = 4, the pair at several positions.
    function _equalKeyCases() internal pure returns (KeyCase[] memory cs) {
        cs = new KeyCase[](10);
        cs[0] = KeyCase(3, [uint8(1), 1, 3, 0], 0, 1);
        cs[1] = KeyCase(3, [uint8(2), 4, 2, 0], 0, 2);
        cs[2] = KeyCase(3, [uint8(4), 3, 3, 0], 1, 2);
        cs[3] = KeyCase(4, [uint8(1), 4, 2, 4], 1, 3);
        cs[4] = KeyCase(4, [uint8(1), 3, 2, 4], 0, 2);
        cs[5] = KeyCase(3, [uint8(3), 2, 1, 0], 1, 2);
        cs[6] = KeyCase(4, [uint8(3), 1, 2, 4], 0, 3);
        cs[7] = KeyCase(3, [uint8(4), 3, 1, 0], 0, 1);
        cs[8] = KeyCase(4, [uint8(2), 3, 4, 1], 0, 3);
        cs[9] = KeyCase(4, [uint8(4), 1, 2, 3], 1, 2);
    }

    // ============================================================================================== blocks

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

    /// @notice The request of `op` by slots i0 < i1 of `a`: REPLACE index and candidate kind from the rotation and
    /// the pair, a fresh candidate secret and a fresh salt. ADD and REMOVE use index 3.
    function _request(Acct memory a, uint8 op, uint8 i0, uint8 i1, uint256 r)
        internal
        pure
        returns (ChangeRequest memory q)
    {
        uint256 v = r + i0 + i1;
        q = CurveOps.request(op, i0, i1, op == REPLACE ? uint8(v % a.n) : uint8(3));
        if (op != REMOVE) {
            q.newKind = uint8(v % 4) + 1;
            q.newSk = CurveModel.deriveKey(keccak256(abi.encode(SEED, "candidate", a.c, op, i0, i1)), 0);
        }
        q.newSalt = keccak256(abi.encode(SEED, "new salt", a.c, op, i0, i1));
    }

    /// @notice A REPLACE of slot 0 by slots 1 and 2 of `next` with a fresh candidate and salt.
    function _followUp(Acct memory next, uint256 r) internal pure returns (ChangeRequest memory q) {
        q = CurveOps.request(REPLACE, 1, 2, 0);
        q.newKind = uint8(r % 4) + 1;
        q.newSk = CurveModel.deriveKey(keccak256(abi.encode(SEED, "follow-up", next.c)), 0);
        q.newSalt = keccak256(abi.encode(SEED, "follow-up salt", next.c));
    }

    /// @notice Every rotation and every signing pair of `op` on `n` slots, one account per rotation.
    function _bases(bytes32 tag, uint8 op, uint8 n, bool reserve) internal returns (Base[] memory bs) {
        uint256 pairs = _pairCount(n);
        bs = new Base[](ROTATIONS * pairs);
        for (uint256 r = 0; r < ROTATIONS; r++) {
            Acct memory a = _acctFor(keccak256(abi.encode(tag, op)), op, n, r, reserve);
            for (uint256 p = 0; p < pairs; p++) {
                (uint8 i0, uint8 i1) = _pairAt(n, p);
                bs[r * pairs + p] = _baseOf(a, op, i0, i1, r);
            }
        }
    }

    /// @notice One base per rotation (one account each), the signing pair moving with the rotation. Used where a
    /// test changes the account for real or multiplies each base by many variants.
    function _sampled(bytes32 tag, uint8 op, uint8 n, bool reserve) internal returns (Base[] memory bs) {
        bs = new Base[](ROTATIONS);
        for (uint256 r = 0; r < ROTATIONS; r++) {
            Acct memory a = _acctFor(keccak256(abi.encode(tag, op, "sampled")), op, n, r, reserve);
            (uint8 i0, uint8 i1) = _pairAt(n, (2 * r + 1) % _pairCount(n));
            bs[r] = _baseOf(a, op, i0, i1, r);
        }
    }

    /// @notice The request of `op` at `index`, signed by a pair that moves with the index and `r`.
    function _requestAtIndex(Acct memory a, uint8 op, uint8 index, uint256 r)
        internal
        pure
        returns (ChangeRequest memory q)
    {
        (uint8 i0, uint8 i1) = _pairAt(a.n, (r + index) % _pairCount(a.n));
        q = _request(a, op, i0, i1, r);
        q.index = index;
    }

    function _copyReq(ChangeRequest memory q) internal pure returns (ChangeRequest memory) {
        return ChangeRequest(q.op, q.i0, q.i1, q.index, q.newKind, q.newSk, q.newSalt, q.currentUpdateNonce);
    }

    /// @notice The signed block of `q` on `a` for the on-chain updateNonce of `a.addr`.
    function _change(Acct memory a, ChangeRequest memory q) internal view returns (ConfigOp memory) {
        ChangeRequest memory c = _copyReq(q);
        c.currentUpdateNonce = _updateNonce(a.addr);
        return CurveOps.change(a, c);
    }

    function _build(Base memory b) internal view returns (ConfigOp memory) {
        return _change(b.a, b.q);
    }

    /// @notice Callvalue 0 or VALUE, alternating over the domain.
    function _value(Base memory b) internal pure returns (uint256) {
        return (b.rotation + b.q.i0 + b.q.i1) % 2 == 0 ? 0 : VALUE;
    }

    // ============================================================================================ op 4 blocks

    /// @notice The account of a sweep for `op`: `_acct`, or for op 4 `_reserveAcct` (`reserve` = one fingerprint).
    function _acctFor(bytes32 tag, uint8 op, uint8 n, uint256 r, bool reserve) internal returns (Acct memory) {
        if (op == INIT_RESERVE) return _reserveAcct(tag, n, r, reserve);
        return _acct(tag, n, r, reserve);
    }

    /// @notice A seeded account of rotation `r` for op 4 blocks: with `single`, one fingerprint at position
    /// (r + 1) mod 4 and epoch 1 + r; otherwise the zero vector at epoch 0. Either way m(V) < 2.
    function _reserveAcct(bytes32 tag, uint8 n, uint256 r, bool single) internal returns (Acct memory) {
        bytes32 seed = keccak256(abi.encode(SEED, "init reserve", tag, n, r, single));
        AccountSpec memory s = CurveModel.defaultSpec(seed, n, _kinds(r));
        s.pqEpoch = 0;
        s.keyIds[0] = 0;
        s.keyIds[1] = 0;
        if (single) {
            s.pqEpoch = uint32(1 + r);
            s.keyIds[(r + 1) % 4] = ReserveRef.keyIdOf(ReserveRef.slhPk(seed, r));
        }
        return _createSeeded(s);
    }

    /// @notice The base of `op` by slots i0 < i1 of `a`; for op 4 the added positions move with the rotation and
    /// the pair over the sets of at most SWEEP_MAX_ADDED free positions.
    function _baseOf(Acct memory a, uint8 op, uint8 i0, uint8 i1, uint256 r) internal pure returns (Base memory) {
        if (op != INIT_RESERVE) return Base(a, _request(a, op, i0, i1, r), r, 0);
        ChangeRequest memory q = CurveOps.request(INIT_RESERVE, i0, i1, 0);
        q.newSalt = keccak256(abi.encode(SEED, "new salt", a.c, op, i0, i1));
        return Base(a, q, r, _sweepMask(a.keyIds, r + 3 * uint256(i0) + i1));
    }

    /// @notice Set number `sel` (modulo their count) among the non-empty sets of zero positions of `v` with at most
    /// SWEEP_MAX_ADDED elements.
    function _sweepMask(bytes32[4] memory v, uint256 sel) internal pure returns (uint8) {
        uint8 free;
        for (uint256 i = 0; i < 4; i++) {
            if (v[i] == 0) free |= uint8(1 << i);
        }
        uint256 count;
        for (uint8 m = 1; m < 16; m++) {
            if ((m & free) == m && ReserveRef.maskCount(m) <= SWEEP_MAX_ADDED) count++;
        }
        require(count > 0, "no free position");
        uint256 k = sel % count;
        for (uint8 m = 1; m < 16; m++) {
            if ((m & free) != m || ReserveRef.maskCount(m) > SWEEP_MAX_ADDED) continue;
            if (k == 0) return m;
            k--;
        }
        revert("unreachable");
    }

    /// @notice W = V of `b` with a fresh fingerprint at every position of `b.mask`, and the proof keys there.
    function _reserveVectors(Base memory b) internal pure returns (bytes32[4] memory w, bytes32[4] memory pks) {
        bytes32 tag = keccak256(abi.encode(SEED, "reserve keys", b.a.c, b.q.i0, b.q.i1, b.mask));
        for (uint256 i = 0; i < 4; i++) {
            w[i] = b.a.keyIds[i];
            if (b.mask & (1 << i) != 0) {
                pks[i] = ReserveRef.slhPk(tag, i);
                w[i] = ReserveRef.keyIdOf(pks[i]);
            }
        }
    }

    /// @notice The op 4 block of `b` for the on-chain updateNonce, with the signed-field defects among `d1`, `d2`
    /// applied before signing (IndexBreach, OldOpeningRoot, NotSuperset, NoAddition) and BadProof after.
    function _reserveOpOf(Base memory b, Defect d1, Defect d2) internal view returns (ReserveOp memory op) {
        (bytes32[4] memory w, bytes32[4] memory pks) = _reserveVectors(b);
        if (_has(d1, d2, Defect.NoAddition)) {
            for (uint256 i = 0; i < 4; i++) {
                w[i] = b.a.keyIds[i];
            }
        }
        if (_has(d1, d2, Defect.NotSuperset)) {
            require(ReserveRef.nonzeroCount(b.a.keyIds) == 1, "NotSuperset needs one fingerprint");
            for (uint256 i = 0; i < 4; i++) {
                if (b.a.keyIds[i] != 0) w[i] = keccak256(abi.encode(SEED, "moved fingerprint", b.a.c, i));
            }
        }
        ReserveRequest memory q;
        q.i0 = b.q.i0;
        q.i1 = b.q.i1;
        q.newKeyIds = w;
        q.pks = pks;
        q.newSalt = b.q.newSalt;
        q.currentUpdateNonce = _updateNonce(b.a.addr);
        op = ReserveOps.build(b.a, q);
        bool resign;
        if (_has(d1, d2, Defect.IndexBreach)) {
            op.u.index = _breachIndex(INIT_RESERVE, b.a.n);
            resign = true;
        }
        if (_has(d1, d2, Defect.OldOpeningRoot)) {
            if (op.oldEpoch == 0) {
                // A canonical non-zero opening at epoch 1, on a position outside the mask.
                uint256 k = _firstZeroOutside(op.oldKeyIds, b.mask);
                op.oldKeyIds[k] = keccak256(abi.encode(SEED, "foreign old fingerprint", b.a.c));
                op.oldEpoch = 1;
            } else {
                op.oldEpoch = op.oldEpoch + 1;
            }
            resign = true;
        }
        if (resign) ReserveOps.sign(b.a, op);
        if (_has(d1, d2, Defect.BadProof)) {
            require(op.proofs.length > 0, "BadProof needs a proof");
            bytes memory sig = bytes.concat(op.proofs[0].sig);
            sig[0] = bytes1(uint8(sig[0]) ^ 0x01);
            op.proofs[0] = EPqSig(op.proofs[0].index, op.proofs[0].pk, sig);
        }
    }

    /// @notice The first position of `v` that is zero and not in `mask`.
    function _firstZeroOutside(bytes32[4] memory v, uint8 mask) internal pure returns (uint256) {
        for (uint256 i = 0; i < 4; i++) {
            if (v[i] == 0 && mask & (1 << i) == 0) return i;
        }
        revert("no zero position outside the mask");
    }

    /// @notice The head offsets of an op 4 block as a ConfigLayout (tail at PqOpeningOld, no candidate).
    function _headLayout(ReserveLayout memory rl) internal pure returns (ConfigLayout memory l) {
        l.opening = rl.opening;
        l.sig0 = rl.sig0;
        l.sig1 = rl.sig1;
        l.opAt = rl.opAt;
        l.indexAt = rl.indexAt;
        l.pqRootAt = rl.pqRootAt;
        l.oldSaltAt = rl.oldSaltAt;
        l.newSaltAt = rl.newSaltAt;
        uint256 t = rl.oldEpochAt;
        l.tailAt = t;
        l.newKindAt = t;
        l.newKeyAt = t;
        l.newSig = SigLayout(t, t, t, t, t, t, t, t);
        l.end = rl.end;
    }

    /// @notice The calldata of the op 4 base `b` with `d1` and `d2` applied: signed-field defects in
    /// `_reserveOpOf`, then the head byte defects, then the length defects (op 4 tail cuts, head cuts, trailing).
    function _armedReserveData(Base memory b, Defect d1, Defect d2) internal view returns (bytes memory data) {
        ReserveOp memory op = _reserveOpOf(b, d1, d2);
        data = ReserveOps.encode(op);
        ReserveLayout memory rl = ReserveOps.layout(op);
        ConfigLayout memory l = _headLayout(rl);
        data = _armBytes(_armBytes(data, l, d1), l, d2);
        data = _armReserveLength(_armReserveLength(data, rl, d1), rl, d2);
        data = _armLength(_armLength(data, l, d1), l, d2);
    }

    /// @notice Cuts of the op 4 tail: one byte short of PqOpeningOld (8a), of newKeyIds (8b), of the last proof (10b).
    function _armReserveLength(bytes memory data, ReserveLayout memory rl, Defect d)
        internal
        pure
        returns (bytes memory)
    {
        if (d == Defect.OldOpeningCut) return GlauxEncoder.prefix(data, rl.oldEpochAt + PQ_OPENING_LEN - 1);
        if (d == Defect.NewIdsCut) return GlauxEncoder.prefix(data, rl.newKeyIdsAt + 127);
        if (d == Defect.ProofCut) {
            require(rl.proofAt.length > 0, "ProofCut needs a proof");
            return GlauxEncoder.prefix(data, rl.end - 1);
        }
        return data;
    }

    /// @notice `op` (op 4) applies with every effect of step 14 checked, then the state is restored.
    function _appliesReserveOp(address account, ReserveOp memory op, uint256 value) internal {
        uint256 id = vm.snapshotState();
        _applyReserveNow(account, op, value);
        assertTrue(vm.revertToStateAndDelete(id), "control: snapshot not restored");
    }

    /// @notice Applies the op 4 block for real (CONFIG 14): STATE_SLOT = withCommitment(st + (1 << 40), c'),
    /// PQ_ROOT_SLOT = root(newEpoch, W), both written and no other slot (I-07), reads of those two only; exactly two
    /// account logs, PqChanged(newEpoch, W) then KeyChanged(updateNonce, 4, 0, root', newSalt); flags ANCHORED |
    /// ROTATED, spend nonce unchanged; callvalue credited, code unchanged.
    function _applyReserveNow(address account, ReserveOp memory op, uint256 value) internal {
        AccountSnap memory s = _snap(account);
        _recordLogs();
        _recordAccesses();
        vm.startStateDiffRecording();
        _callOkInDiff(account, value, ReserveOps.encode(op));
        _stopAndNoteLogFrames();
        (bytes32[] memory reads, bytes32[] memory writes) = _accountAccesses(account);
        bool stateWritten;
        bool rootWritten;
        for (uint256 i = 0; i < writes.length; i++) {
            if (writes[i] == bytes32(STATE_SLOT)) stateWritten = true;
            else if (writes[i] == bytes32(PQ_ROOT_SLOT)) rootWritten = true;
            else assertTrue(false, "reserve: write outside STATE_SLOT and PQ_ROOT_SLOT");
        }
        assertTrue(stateWritten && rootWritten, "reserve: STATE_SLOT and PQ_ROOT_SLOT not both written");
        for (uint256 i = 0; i < reads.length; i++) {
            assertTrue(
                reads[i] == bytes32(STATE_SLOT) || reads[i] == bytes32(PQ_ROOT_SLOT),
                "reserve: read outside STATE_SLOT and PQ_ROOT_SLOT"
            );
        }
        Vm.Log[] memory logs = _accountLogs(account);
        assertEq(logs.length, 2, "reserve: account log count");
        assertEq(logs[0].topics.length, 1, "PqChanged: topic count");
        assertEq(logs[0].topics[0], PqChanged.selector, "PqChanged: not the first log");
        assertEq(logs[0].data, abi.encode(op.newEpoch, op.newKeyIds), "PqChanged: data");
        _assertKeyChangedLog(logs[1], op.updateNonce, INIT_RESERVE, 0, op.newRoot, op.u.newSalt);
        uint256 stNew = _state(account);
        assertEq(stNew, CurveRef.stateAfterConfig(s.state, op.next.c), "reserve: state word");
        assertEq(uint256(CurveRef.nonceOf(stNew)), uint256(CurveRef.nonceOf(s.state)), "reserve: spend nonce moved");
        assertEq(CurveRef.flagsOf(stNew), ANCHORED | ROTATED, "reserve: flags");
        assertEq(_pqRootStored(account), op.newRoot, "reserve: PQ root");
        assertTrue(op.newRoot != s.pqRoot, "setup: the new root equals the old one");
        assertEq(account.balance, s.balance + value, "reserve: callvalue not credited");
        assertEq(account.codehash, s.codeHash, "reserve: code changed");
    }

    // ======================================================================================== expectations

    /// @notice `data` reverts with exactly `err` with callvalue 0 and VALUE, and nothing changes (`_rejectsWith`).
    /// @dev No log assertion: the log recorder keeps the logs of reverted frames, and a conforming account may emit
    /// KeyChanged inside applyUpdate before the end-of-calldata check reverts (spec 7.4). Reverted effects are proven
    /// by the storage diff and the state comparisons instead.
    function _rejects(address account, bytes memory data, bytes memory err) internal {
        _rejectsWith(account, 0, data, err);
        _rejectsWith(account, VALUE, data, err);
    }

    /// @notice One call with `value` reverts with exactly `err`; STATE_SLOT, PQ_ROOT_SLOT, the account balance and
    /// code are unchanged, every storage write of the call was reverted, and the C.4 external state is unchanged.
    function _rejectsWith(address account, uint256 value, bytes memory data, bytes memory err) internal {
        AccountSnap memory s = _snap(account);
        ExternalSnap memory x = _externalSnap(account);
        uint256 m = _memMark();
        vm.startStateDiffRecording();
        _expectRevert(account, value, data, err);
        _assertNoCommittedWrite(account, vm.stopAndReturnStateDiff());
        _memRelease(m);
        _assertUnchanged(account, s);
        _assertExternalUnchanged(account, x);
    }

    /// @notice No operational call by the account and no CALLCODE. The clone's delegation targets IMPL with the
    /// expected clone caller; the core delegations and the calls of R and C have the shape of `CoreFrames.check`.
    /// From the account frame, precompiles 0x01-0x11, 0x100 and P256_SOFT may use CALL or STATICCALL; SLH_VERIFIER
    /// is reached by C only (spec §5.1, line 1360).
    function _assertNoCommittedWrite(address account, VmSafe.AccountAccess[] memory diff) internal view {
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
            if (x.accessor == account && CoreFrames.byAccountFrame(core, i)) {
                uint160 target = uint160(x.account);
                if (x.kind == VmSafe.AccountAccessKind.StaticCall) {
                    bool verifier = (target >= 1 && target <= 0x11) || target == 0x100 || x.account == P256_SOFT;
                    assertTrue(verifier, "rejected config: STATICCALL outside verifiers and precompiles");
                } else if (x.kind == VmSafe.AccountAccessKind.Call) {
                    bool backend = (target >= 1 && target <= 0x11) || target == 0x100 || x.account == P256_SOFT;
                    assertTrue(backend, "rejected config: operational CALL");
                }
            }
            VmSafe.StorageAccess[] memory sa = diff[i].storageAccesses;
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

    /// @notice The C.4 external state of `account`; the account must carry its seeded token balance and allowance,
    /// so that the comparison after the rejection is not made on zeros.
    function _externalSnap(address account) internal view returns (ExternalSnap memory x) {
        IConfigTokenFixture token = IConfigTokenFixture(TOKEN);
        x.accountTokens = token.balanceOf(account);
        x.accountAllowance = token.allowance(account, SPENDER);
        x.spenderTokens = token.balanceOf(SPENDER);
        x.spenderEth = SPENDER.balance;
        x.presenterEth = address(this).balance;
        x.tokenEth = TOKEN.balance;
        assertEq(x.accountTokens, TOKEN_BALANCE, "setup: account token balance not seeded");
        assertEq(x.accountAllowance, TOKEN_ALLOWANCE, "setup: account allowance not seeded");
    }

    /// @notice C.4 after a rejection: token balances, the allowance and the ETH balances equal the snapshot.
    function _assertExternalUnchanged(address account, ExternalSnap memory x) internal view {
        IConfigTokenFixture token = IConfigTokenFixture(TOKEN);
        assertEq(token.balanceOf(account), x.accountTokens, "C.4: account token balance");
        assertEq(token.allowance(account, SPENDER), x.accountAllowance, "C.4: account allowance");
        assertEq(token.balanceOf(SPENDER), x.spenderTokens, "C.4: spender token balance");
        assertEq(SPENDER.balance, x.spenderEth, "C.4: spender ETH");
        assertEq(address(this).balance, x.presenterEth, "C.4: presenter ETH");
        assertEq(TOKEN.balance, x.tokenEth, "C.4: token ETH");
    }

    function _rejectsOp(address account, ConfigOp memory op, bytes memory err) internal {
        _rejects(account, CurveOps.encodeConfig(op), err);
    }

    /// @notice Every prefix of `data` of the first `count` lengths in `cuts` reverts with exactly `err`.
    function _rejectsCuts(address account, bytes memory data, uint256[] memory cuts, uint256 count, bytes memory err)
        internal
    {
        for (uint256 i = 0; i < count; i++) {
            _rejects(account, GlauxEncoder.prefix(data, cuts[i]), err);
        }
    }

    // ===================================================================================== step 14 controls

    function _applies(Base memory b, uint256 value) internal {
        if (b.q.op == INIT_RESERVE) {
            _appliesReserveOp(b.a.addr, _reserveOpOf(b, Defect.None, Defect.None), value);
            return;
        }
        _appliesOp(b.a.addr, _build(b), value);
    }

    /// @notice `op` applies with everything observable checked, then the state is restored.
    function _appliesOp(address account, ConfigOp memory op, uint256 value) internal {
        uint256 id = vm.snapshotState();
        _applyNow(account, op, value);
        assertTrue(vm.revertToStateAndDelete(id), "control: snapshot not restored");
    }

    /// @notice Applies `op` for real: state word of CONFIG step 14, one KeyChanged log, STATE_SLOT the only slot
    /// written (I-07), PQ root and code unchanged, the callvalue credited.
    function _applyNow(address account, ConfigOp memory op, uint256 value) internal {
        assertGt(uint256(op.next.n), 0, "control: the block breaks its index rule");
        AccountSnap memory s = _snap(account);
        _recordLogs();
        _recordAccesses();
        _callOk(account, value, CurveOps.encodeConfig(op));
        _assertConfigAccesses(account);
        _expectKeyChanged(account, op);
        _assertConfigState(account, s.state, op);
        assertEq(_pqRootStored(account), s.pqRoot, "config: PQ root changed");
        assertEq(account.balance, s.balance + value, "config: callvalue not credited");
        assertEq(account.codehash, s.codeHash, "config: code changed");
    }

    /// @notice The state word after `op` from `st`: updateNonce + 1 (the signed one), spend nonce unchanged, flags
    /// exactly ANCHORED | ROTATED (LOCK off, UPGRADED never set), the high bits of the new commitment.
    function _assertConfigState(address account, uint256 st, ConfigOp memory op) internal view {
        uint256 stNew = _state(account);
        assertEq(stNew, CurveRef.stateAfterConfig(st, op.next.c), "config: state word");
        assertEq(uint256(CurveRef.updateNonceOf(stNew)), uint256(op.updateNonce), "config: updateNonce");
        assertEq(uint256(CurveRef.nonceOf(stNew)), uint256(CurveRef.nonceOf(st)), "config: spend nonce moved");
        assertEq(CurveRef.flagsOf(stNew), ANCHORED | ROTATED, "config: flags");
        assertTrue(
            CurveRef.commitmentHolds(stNew, op.next.c, account, CurveRef.initHash(IMPL)),
            "config: the new commitment does not hold"
        );
    }

    /// @notice Since `_recordAccesses`: writes on STATE_SLOT only, reads of STATE_SLOT and PQ_ROOT_SLOT only.
    function _assertConfigAccesses(address account) internal view {
        (bytes32[] memory reads, bytes32[] memory writes) = _accountAccesses(account);
        assertGt(writes.length, 0, "config: no storage write");
        _assertSlotsOnly(writes, bytes32(STATE_SLOT), "config: write outside STATE_SLOT");
        for (uint256 i = 0; i < reads.length; i++) {
            assertTrue(
                reads[i] == bytes32(STATE_SLOT) || reads[i] == bytes32(PQ_ROOT_SLOT),
                "config: read outside STATE_SLOT and PQ_ROOT_SLOT"
            );
        }
    }

    // ======================================================================================= defect machine

    /// @notice Injects `d1` and `d2` into the block of `b` and expects exactly `err`; the account state word and PQ
    /// root are restored afterwards.
    function _expectCase(Base memory b, Defect d1, Defect d2, bytes memory err) internal {
        address account = b.a.addr;
        uint256 st = _state(account);
        bytes32 root = _pqRootStored(account);
        _armState(account, d1);
        _armState(account, d2);
        _rejects(account, _armedData(b, d1, d2), err);
        _setState(account, st);
        _setPqRoot(account, root);
    }

    /// @notice First alone, second alone, then both: the error of the pair is `errBoth`.
    function _expectPair(Base memory b, Defect first, Defect second, bytes memory errBoth) internal {
        _expectCase(b, first, Defect.None, _err(first));
        _expectCase(b, Defect.None, second, _err(second));
        _expectCase(b, first, second, errBoth);
    }

    function _armState(address account, Defect d) internal {
        if (d == Defect.Lock) _setFlag(account, LOCK, true);
        else if (d == Defect.ModePq) _setFlag(account, MODE_PQ, true);
        else if (d == Defect.Upgraded) _setFlag(account, UPGRADED, true);
        else if (d == Defect.Unanchored) _setFlag(account, ANCHORED, false);
        else if (d == Defect.ForeignRoot) _setPqRoot(account, FOREIGN_ROOT);
        else if (d == Defect.UpdateNonceMax) _setUpdateNonce(account, UN_MAX);
    }

    /// @notice The calldata of `b` with the request defects applied before signing (so the signatures stay valid
    /// for what is sent), then the byte defects, then the length defects.
    function _armedData(Base memory b, Defect d1, Defect d2) internal view returns (bytes memory data) {
        if (b.q.op == INIT_RESERVE) return _armedReserveData(b, d1, d2);
        ChangeRequest memory q = _copyReq(b.q);
        q.currentUpdateNonce = _updateNonce(b.a.addr);
        if (_has(d1, d2, Defect.IndexBreach)) q.index = _breachIndex(q.op, b.a.n);
        if (_has(d1, d2, Defect.Duplicate)) {
            uint8 k = uint8((q.index + 1) % b.a.n);
            q.newKind = b.a.kinds[k];
            q.newSk = b.a.sks[k];
        }
        if (_has(d1, d2, Defect.NullSecp)) {
            q.newKind = q.newKind % 2 == 1 ? KIND_SECP256K1_RAW : KIND_SECP256K1_EIP712;
        }
        ConfigOp memory op = CurveOps.change(b.a, q);
        if (_has(d1, d2, Defect.NullSecp)) {
            op.u.newKey = new bytes(SECP_KEY_LEN);
            CurveOps.signConfig(b.a, op);
        }
        data = CurveOps.encodeConfig(op);
        ConfigLayout memory l = CurveOps.configLayout(op.u);
        data = _armBytes(_armBytes(data, l, d1), l, d2);
        data = _armLength(_armLength(data, l, d1), l, d2);
    }

    /// @notice Defects that change bytes in place and keep the layout.
    function _armBytes(bytes memory data, ConfigLayout memory l, Defect d) internal pure returns (bytes memory) {
        if (d == Defect.Commitment) return CurveOps.xorByte(data, l.opening.xAt + 7, 0x01);
        if (d == Defect.OpZero) return GlauxEncoder.withByte(data, l.opAt, 0);
        if (d == Defect.OldSalt) return CurveOps.xorByte(data, l.oldSaltAt + 31, 0x01);
        if (d == Defect.BadSig) return CurveOps.xorByte(data, l.sig0.rAt + 31, 0x01);
        if (d == Defect.BadPossession) {
            require(l.newSig.end > l.newSig.at, "BadPossession needs REPLACE or ADD");
            return CurveOps.xorByte(data, l.newSig.rAt + 31, 0x01);
        }
        return data;
    }

    /// @notice Defects that cut or extend the calldata.
    function _armLength(bytes memory data, ConfigLayout memory l, Defect d) internal pure returns (bytes memory) {
        if (d == Defect.SelectorOnly) return GlauxEncoder.prefix(data, CurveOps.SELECTOR_LEN);
        if (d == Defect.TruncatedOpening) return GlauxEncoder.prefix(data, l.opening.xAt + 31);
        if (d == Defect.TruncatedSig) return GlauxEncoder.prefix(data, l.sig1.end - 1);
        if (d == Defect.TruncatedFixed) return GlauxEncoder.prefix(data, l.newSaltAt + 31);
        if (d == Defect.TruncatedTail) {
            require(l.newSig.end > l.newSig.at, "TruncatedTail needs REPLACE or ADD");
            return GlauxEncoder.prefix(data, l.end - 1);
        }
        if (d == Defect.Trailing) return CurveOps.appendByte(data, 0x00);
        return data;
    }

    /// @notice The error of each defect alone (the dispatch specification CONFIG).
    function _err(Defect d) internal pure returns (bytes memory) {
        require(d != Defect.None, "no error without a defect");
        if (d == Defect.Upgraded) return errNoModule();
        if (d == Defect.Lock || d == Defect.ModePq || d == Defect.Unanchored) {
            return errBadState();
        }
        if (d == Defect.Commitment || d == Defect.OldSalt || d == Defect.ForeignRoot || d == Defect.NullSecp) {
            return errBadConfig();
        }
        if (d == Defect.OldOpeningRoot || d == Defect.NotSuperset || d == Defect.NoAddition) return errBadConfig();
        if (d == Defect.Duplicate) return errDuplicate();
        if (d == Defect.UpdateNonceMax) return errOverflow();
        if (d == Defect.BadSig || d == Defect.BadPossession || d == Defect.BadProof) return errBadAuth();
        return errBadEncoding();
    }

    function _has(Defect d1, Defect d2, Defect x) internal pure returns (bool) {
        return d1 == x || d2 == x;
    }

    /// @notice Candidate defects exist only for REPLACE and ADD: step 9 and the possession check of step 12 run for
    /// those ops only, so no REMOVE or op 4 case assumes step 9. The op 4 defects (steps 8, 10b, 12b) exist for op 4
    /// only.
    function _applicable(uint8 op, Defect d) internal pure returns (bool) {
        bool candidate =
            d == Defect.TruncatedTail || d == Defect.NullSecp || d == Defect.Duplicate || d == Defect.BadPossession;
        bool reserve = d == Defect.OldOpeningCut || d == Defect.NewIdsCut || d == Defect.OldOpeningRoot
            || d == Defect.NotSuperset || d == Defect.NoAddition || d == Defect.ProofCut || d == Defect.BadProof;
        if (op == INIT_RESERVE) return !candidate;
        if (reserve) return false;
        if (op == REMOVE) return !candidate;
        return true;
    }

    /// @notice `_applicable` on the base: NotSuperset also needs an account with one fingerprint.
    function _fits(Base memory b, Defect d) internal pure returns (bool) {
        if (!_applicable(b.q.op, d)) return false;
        return d != Defect.NotSuperset || ReserveRef.nonzeroCount(b.a.keyIds) == 1;
    }

    /// @notice An index that breaks the step 7 rule of a block that fits: n for REPLACE, 0 for ADD and REMOVE, 1 for
    /// op 4.
    function _breachIndex(uint8 op, uint8 n) internal pure returns (uint8) {
        if (op == INIT_RESERVE) return 1;
        return op == REPLACE ? n : 0;
    }

    // ============================================================================================== sweeps

    /// @notice `check` on every base of `op` on `n` slots, after a control on the first base of each account.
    function _forEach(bytes32 tag, uint8 op, uint8 n, bool reserve, function(Base memory) internal check) internal {
        Base[] memory bs = _bases(tag, op, n, reserve);
        for (uint256 i = 0; i < bs.length; i++) {
            uint256 m = _memMark();
            if (i % _pairCount(n) == 0) _applies(bs[i], _value(bs[i]));
            check(bs[i]);
            _memRelease(m);
        }
    }

    /// @notice `check` on REPLACE (3 and 4 slots), ADD (3 slots) and REMOVE (4 slots).
    function _forEachOp(bytes32 tag, bool reserve, function(Base memory) internal check) internal {
        _forEach(tag, REPLACE, 3, reserve, check);
        _forEach(tag, REPLACE, 4, reserve, check);
        _forEach(tag, ADD, 3, reserve, check);
        _forEach(tag, REMOVE, 4, reserve, check);
    }

    /// @notice `check` on the ops with a candidate: REPLACE (3 and 4 slots) and ADD.
    function _forEachCandidateOp(bytes32 tag, bool reserve, function(Base memory) internal check) internal {
        _forEach(tag, REPLACE, 3, reserve, check);
        _forEach(tag, REPLACE, 4, reserve, check);
        _forEach(tag, ADD, 3, reserve, check);
    }

    /// @notice Defect `d` alone on every base of every op where it applies.
    function _sweepDefect(bytes32 tag, bool reserve, Defect d) internal {
        _sweepOps(tag, reserve, Pair(d, Defect.None, _err(d)));
    }

    /// @notice The pair (`first`, `second`) in its three forms on every base of every op where both apply.
    function _sweepPair(bytes32 tag, bool reserve, Defect first, Defect second, bytes memory errBoth) internal {
        _sweepOps(tag, reserve, Pair(first, second, errBoth));
    }

    /// @dev Op 4 runs on n = 3 with the account kind of `reserve` and on n = 4 with the other one, so that every
    /// sweep reaches op 4 accounts with no fingerprint and with one.
    function _sweepOps(bytes32 tag, bool reserve, Pair memory p) internal {
        _sweepOp(tag, REPLACE, 3, reserve, p);
        _sweepOp(tag, REPLACE, 4, reserve, p);
        _sweepOp(tag, ADD, 3, reserve, p);
        _sweepOp(tag, REMOVE, 4, reserve, p);
        _sweepReserveOps(tag, reserve, p);
    }

    /// @notice The pair or defect of `p` on op 4 blocks of n = 3 and n = 4.
    function _sweepReserveOps(bytes32 tag, bool reserve, Pair memory p) internal {
        _sweepOp(tag, INIT_RESERVE, 3, reserve, p);
        _sweepOp(tag, INIT_RESERVE, 4, !reserve, p);
    }

    function _sweepOp(bytes32 tag, uint8 op, uint8 n, bool reserve, Pair memory p) internal {
        if (!_applicable(op, p.first) || !_applicable(op, p.second)) return;
        Base[] memory bs = _bases(tag, op, n, reserve);
        for (uint256 i = 0; i < bs.length; i++) {
            uint256 m = _memMark();
            if (i % _pairCount(n) == 0) _applies(bs[i], _value(bs[i]));
            if (_fits(bs[i], p.first) && _fits(bs[i], p.second)) {
                _hit();
                if (p.second == Defect.None) _expectCase(bs[i], p.first, Defect.None, p.errBoth);
                else _expectPair(bs[i], p.first, p.second, p.errBoth);
            }
            _memRelease(m);
        }
    }

    /// @notice `check` on the sampled bases of every op (one per account).
    function _forEachSampledOp(bytes32 tag, function(Base memory) internal check) internal {
        _forEachSampled(tag, REPLACE, 3, check);
        _forEachSampled(tag, REPLACE, 4, check);
        _forEachSampled(tag, ADD, 3, check);
        _forEachSampled(tag, REMOVE, 4, check);
    }

    function _forEachSampled(bytes32 tag, uint8 op, uint8 n, function(Base memory) internal check) internal {
        Base[] memory bs = _sampled(tag, op, n, true);
        for (uint256 i = 0; i < bs.length; i++) {
            uint256 m = _memMark();
            check(bs[i]);
            _memRelease(m);
        }
    }

    // =================================================================================== signature access

    function _kindAt(ConfigOp memory op, uint256 pos) internal pure returns (uint8) {
        return pos == 0 ? op.u.opening.kind0 : op.u.opening.kind1;
    }

    function _slotAt(ConfigOp memory op, uint256 pos) internal pure returns (uint8) {
        return pos == 0 ? op.u.opening.i0 : op.u.opening.i1;
    }

    function _sigAt(ConfigOp memory op, uint256 pos) internal pure returns (ESig memory) {
        return pos == 0 ? op.u.sig0 : op.u.sig1;
    }

    function _setSig(ConfigOp memory op, uint256 pos, ESig memory s) internal pure {
        if (pos == 0) op.u.sig0 = s;
        else op.u.sig1 = s;
    }

    /// @notice A copy of `v` with `r` and `s` replaced (the WebAuthn parts kept, so the grammar is unchanged).
    function _withRS(ESig memory v, bytes32 r, bytes32 s) internal pure returns (ESig memory o) {
        o.kind = v.kind;
        o.authenticatorData = v.authenticatorData;
        o.fields = v.fields;
        o.r = r;
        o.s = s;
    }

    /// @notice Signs every signature of `op` in context `x`: both seat votes on `x.vote` and the possession signature
    /// on `x.structHash`, all for `x.account`.
    function _signOver(Acct memory a, ConfigOp memory op, SignContext memory x) internal pure {
        EUpdate memory u = op.u;
        u.sig0 = CurveSigner.signOpeningVote(a.sks[u.opening.i0], x.account, x.vote, u.opening, 0);
        u.sig1 = CurveSigner.signOpeningVote(a.sks[u.opening.i1], x.account, x.vote, u.opening, 1);
        if (u.op == REMOVE) return;
        u.newSig = x.raw
            ? CurveSigner.sign(u.newKind, op.newSk, x.account, x.structHash)
            : CurveSigner.signStruct(u.newKind, op.newSk, x.account, x.structHash);
    }

    /// @notice The message that the seat at signature position `pos` of `op` signs for `account` under its kind.
    function _seatMessage(address account, ConfigOp memory op, uint256 pos) internal pure returns (bytes32) {
        return CurveSigner.openingVoteMessage(account, CurveOps.configVote(account, op), op.u.opening, pos);
    }

    /// @notice The seat vote of `op` at signature position `pos`, signed by `sk` for `account` under the seat's kind.
    function _seatSig(uint256 sk, address account, ConfigOp memory op, uint256 pos)
        internal
        pure
        returns (ESig memory)
    {
        return CurveSigner.signOpeningVote(sk, account, CurveOps.configVote(account, op), op.u.opening, pos);
    }

    /// @notice A WebAuthn assertion over `d` with the given flags byte (37-byte authenticatorData, default fields).
    function _webauthnWithFlags(uint256 sk, bytes32 d, uint8 flags) internal pure returns (ESig memory) {
        bytes memory ad = CurveSigner.authenticatorData(flags, CurveSigner.AD_LEN_MIN);
        return CurveSigner.webauthnSig(sk, d, ad, CurveSigner.DEFAULT_FIELDS, false);
    }

    function _isP256(uint8 kind) internal pure returns (bool) {
        return kind == KIND_P256_RAW || kind == KIND_P256_WEBAUTHN;
    }

    /// @notice The other kind of the same curve and key length (1 <-> 2, 3 <-> 4).
    function _sameCurveKind(uint8 kind) internal pure returns (uint8) {
        if (kind == KIND_P256_RAW) return KIND_P256_WEBAUTHN;
        if (kind == KIND_P256_WEBAUTHN) return KIND_P256_RAW;
        if (kind == KIND_SECP256K1_RAW) return KIND_SECP256K1_EIP712;
        return KIND_SECP256K1_RAW;
    }

    // ===================================================================================== WebAuthn sizes

    /// @notice A WebAuthn assertion by `sk` over `d` with UP and UV, `adLen` bytes of authenticatorData and `cfLen`
    /// bytes of client data fields, correctly signed: its encoding is consistent, so an out-of-range size fails only
    /// the range rule (spec 5.2), never a misaligned read.
    function _sizedAssertion(uint256 sk, bytes32 d, uint256 adLen, uint256 cfLen) internal pure returns (ESig memory) {
        bytes memory ad = CurveSigner.authenticatorData(CurveSigner.FLAGS_UP_UV, adLen);
        return CurveSigner.webauthnSig(sk, d, ad, _clientFields(cfLen), false);
    }

    /// @notice The fields of CurveSigner.clientFields(len) (`"p":"aaa…"`), filled a word at a time so that the
    /// 65,535-byte case stays cheap.
    function _clientFields(uint256 len) internal pure returns (bytes memory f) {
        f = new bytes(len);
        uint256 words = len / 32;
        bytes32 fill = FIELD_FILL;
        assembly ("memory-safe") {
            let p := add(f, 32)
            for { let i := 0 } lt(i, words) { i := add(i, 1) } { mstore(add(p, mul(i, 32)), fill) }
        }
        for (uint256 i = words * 32; i < len; i++) {
            f[i] = "a";
        }
        if (len >= 6) {
            f[0] = '"';
            f[1] = "p";
            f[2] = '"';
            f[3] = ":";
            f[4] = '"';
            f[len - 1] = '"';
        }
    }

    /// @notice sizes out of range, as (adLen, cfLen): adLen 36 and 0, cfLen 1967 (clientDataJSON of 2,049
    /// bytes) and 0xffff, each with the other length valid.
    function _rejectedSizes() internal pure returns (uint256[2][4] memory) {
        return [
            [AD_LEN_BELOW_MIN, SHORT_FIELDS_LEN],
            [uint256(0), SHORT_FIELDS_LEN],
            [CurveSigner.AD_LEN_MIN, CurveSigner.CF_LEN_MAX + 1],
            [CurveSigner.AD_LEN_MIN, CF_LEN_FIELD_MAX]
        ];
    }

    /// @notice bounds that apply, as (adLen, cfLen): adLen 255, clientDataJSON of 2,047 and 2,048 bytes
    /// (cfLen 1965 and 1966), and both maxima together.
    function _acceptedSizes() internal pure returns (uint256[2][4] memory) {
        return [
            [CurveSigner.AD_LEN_MAX, SHORT_FIELDS_LEN],
            [CurveSigner.AD_LEN_MIN, CF_LEN_BELOW_MAX],
            [CurveSigner.AD_LEN_MIN, CurveSigner.CF_LEN_MAX],
            [CurveSigner.AD_LEN_MAX, CurveSigner.CF_LEN_MAX]
        ];
    }

    /// @notice The clientDataJSON of an assertion with `cfLen` field bytes over `d` has 82 + cfLen bytes.
    function _assertClientDataLength(bytes32 d, ESig memory s, uint256 cfLen) internal pure {
        assertEq(
            GlauxRef.clientDataJSON(d, s.fields).length,
            cfLen + CurveSigner.CLIENT_DATA_FIXED_LEN,
            "setup: clientDataJSON length"
        );
    }

    /// @notice The block of `b` with a WebAuthn candidate (kind 2, the candidate secret of `b`), signed.
    function _webauthnCandidate(Base memory b) internal view returns (ConfigOp memory) {
        ChangeRequest memory q = _copyReq(b.q);
        q.newKind = KIND_P256_WEBAUTHN;
        return _change(b.a, q);
    }

    /// @notice Cut points inside one CurveSig: nothing of it, one byte of it, one byte short, and for WebAuthn the
    /// starts of authenticatorData, the second cfLen byte, fields and r.
    function _sigCuts(uint256[] memory cuts, uint256 k, SigLayout memory s) internal pure returns (uint256) {
        cuts[k++] = s.at;
        cuts[k++] = s.at + 1;
        cuts[k++] = s.end - 1;
        if (s.adAt != s.at) {
            cuts[k++] = s.adAt;
            cuts[k++] = s.cfLenAt + 1;
            cuts[k++] = s.fieldsAt;
            cuts[k++] = s.rAt;
        }
        return k;
    }

    /// @dev A sweep allocates fresh memory for every block it builds. The free memory pointer is put back after each
    /// block, so the memory of a sweep (and its quadratic expansion cost) stays that of one block. Nothing allocated
    /// inside a block outlives it.
    function _memMark() internal pure returns (uint256 m) {
        assembly {
            m := mload(0x40)
        }
    }

    function _memRelease(uint256 m) internal pure {
        assembly {
            mstore(0x40, m)
        }
    }
}

/// @notice CONFIG step 14 controls: every block the negatives start from applies, with all effects checked.
contract ConfigControlStepsTest is ConfigStepsBase {
    // CONFIG 14; I-02, I-07, N8-1; (callvalue 0 and > 0 alternate). Control of every negative of this file
    // on REPLACE with three slots: every kind at every slot, every signing pair, every index and candidate kind.
    function test_CONFIG_14_replaceN3_appliesOnEveryPairAndKind() public {
        _forEach("control", REPLACE, 3, true, _checkApplies);
    }

    // CONFIG 14; I-02, I-07, N8-1;. REPLACE with four slots.
    function test_CONFIG_14_replaceN4_appliesOnEveryPairAndKind() public {
        _forEach("control", REPLACE, 4, true, _checkApplies);
    }

    // CONFIG 14; I-02, I-07, N8-1;. ADD on three slots (the result has four).
    function test_CONFIG_14_addN3_appliesOnEveryPairAndKind() public {
        _forEach("control", ADD, 3, true, _checkApplies);
    }

    // CONFIG 14; I-02, I-07, N8-1;. REMOVE on four slots (the result has three).
    function test_CONFIG_14_removeN4_appliesOnEveryPairAndKind() public {
        _forEach("control", REMOVE, 4, true, _checkApplies);
    }

    // CONFIG 14;. Accounts without a PQ reserve (root 0): the block carries root 0 and every op applies.
    function test_CONFIG_14_withoutReserve_appliesOnEveryOp() public {
        _forEachOp("control no reserve", false, _checkApplies);
    }

    // CONFIG 14 (spec 7.4: the configuration digest has no chainId; a block replays on every network): the same
    // signed block applies when the chain id differs from the one at signing time.
    function test_CONFIG_14_digestWithoutChainId_appliesOnAnotherChain() public {
        _forEachOp("other chain", true, _checkOtherChain);
    }

    // CONFIG 10 and 14; I-02: the spend nonce at its maximum does not bound a configuration change, and the change
    // does not move it.
    function test_CONFIG_14_spendNonceAtMax_doesNotBlockConfig() public {
        _forEachOp("spend nonce max", true, _checkSpendNonceMax);
    }

    function _checkApplies(Base memory b) internal {
        _applies(b, _value(b) == 0 ? VALUE : 0);
    }

    function _checkOtherChain(Base memory b) internal {
        ConfigOp memory op = _build(b);
        vm.chainId(OTHER_CHAIN_ID);
        _appliesOp(b.a.addr, op, _value(b));
        vm.chainId(FIXTURE_CHAIN_ID);
    }

    function _checkSpendNonceMax(Base memory b) internal {
        uint256 st = _state(b.a.addr);
        _setNonce(b.a.addr, uint64(NONCE_MAX));
        _applies(b, _value(b));
        _setState(b.a.addr, st);
    }
}

/// @notice CONFIG steps 1 and 2: the state guards, before any field is read.
contract ConfigStateStepsTest is ConfigStepsBase {
    // CONFIG 1; S-17 closing sentence (REPLACE/ADD/REMOVE apply the state guards); S-09;. Only LOCK is set
    // (a configuration re-entered from the calls of a spend); the block is otherwise valid.
    function test_CONFIG_1_badState_lockOn() public {
        _sweepDefect("lock", true, Defect.Lock);
    }

    // CONFIG 1; S-17 closing sentence; S-09;. Only MODE_PQ is set.
    function test_CONFIG_1_badState_modePqOn() public {
        _sweepDefect("mode pq", true, Defect.ModePq);
    }

    // Upgraded dispatch gives NoModule at both call values when no module is installed (spec §8.1).
    function test_CONFIG_1_badState_upgradedOn() public {
        _sweepDefect("upgraded", true, Defect.Upgraded);
    }

    // Upgraded dispatch also gives NoModule on accounts without a PQ reserve (spec §8.1).
    function test_CONFIG_1_badState_upgradedOnWithoutReserve() public {
        _sweepDefect("upgraded no reserve", false, Defect.Upgraded);
    }

    // CONFIG 2; S-09;. Only ANCHORED is cleared; step 1 passes (LOCK, MODE_PQ and UPGRADED off).
    function test_CONFIG_2_badState_anchoredOff() public {
        _sweepDefect("anchored off", true, Defect.Unanchored);
    }

    // CONFIG 2; S-09;. A clone whose state word is zero (never anchored) rejects a block that is valid for
    // its configuration.
    function test_CONFIG_2_badState_stateWordZero() public {
        _forEachOp("state zero", true, _checkStateZero);
    }

    function _checkStateZero(Base memory b) internal {
        bytes memory data = CurveOps.encodeConfig(_build(b));
        uint256 st = _state(b.a.addr);
        _setState(b.a.addr, 0);
        _rejects(b.a.addr, data, errBadState());
        _setState(b.a.addr, st);
    }
}

/// @notice CONFIG step 3: CurveOpening grammar, the commitment check, then the two CurveSig grammars.
contract ConfigOpeningStepsTest is ConfigStepsBase {
    // CONFIG 3 BadEncoding;. One reserved hdr bit (5, 6 or 7) set at a time; steps 1-2 pass.
    function test_CONFIG_3_badEncoding_hdrReservedBit() public {
        _forEachOp("hdr reserved", true, _checkHdrReserved);
    }

    // CONFIG 3 BadEncoding;; S-05 (two signatures of the same slot: i0 == i1). The hdr names i0 == i1,
    // i0 > i1, or (three slots) i1 == n; nothing after the hdr is changed.
    function test_CONFIG_3_badEncoding_hdrSignerIndices() public {
        _forEachOp("hdr indices", true, _checkHdrIndices);
    }

    // CONFIG 3 BadEncoding;. The kind byte of each revealed slot set to 0, 5, 0x11 or 0xff.
    function test_CONFIG_3_badEncoding_kindOutOfDomain() public {
        _forEachOp("kind domain", true, _checkKindDomain);
    }

    // CONFIG 3 BadEncoding; (R1 on the opening). Cuts with no hdr, at the start of and inside every slot
    // element, at X and one byte short of the end of X.
    function test_CONFIG_3_badEncoding_openingTruncated() public {
        _forEachOp("opening cut", true, _checkOpeningCut);
    }

    // CONFIG 3 BadConfig; (CurveOpening with ROTATED on). A byte of X, of every opaque slotHash and of each
    // revealed key, and the kind of each revealed slot swapped within its curve (same key length, so the grammar
    // holds and the commitment check fails before the signatures are parsed).
    function test_CONFIG_3_badConfig_openingFieldMismatch() public {
        _forEachOp("opening mismatch", true, _checkOpeningMismatch);
    }

    // CONFIG 3 BadConfig; on accounts without a PQ reserve.
    function test_CONFIG_3_badConfig_openingFieldMismatchWithoutReserve() public {
        _forEachOp("opening mismatch no reserve", false, _checkOpeningMismatch);
    }

    // CONFIG 3 BadConfig; S-07 (ADD and every op on an altered predecessor state). The block is well formed and
    // signed by the slots it reveals, but its opening is another configuration: the same keys with another salt, or
    // one slot holding another key.
    function test_CONFIG_3_badConfig_foreignConfiguration() public {
        _forEachOp("foreign config", true, _checkForeignConfig);
    }

    // CONFIG 3 BadConfig; S-04 (opening of a configuration already replaced); S-09. After a change applies for
    // real, the same calldata and a fresh block on the old model are both rejected, and the new model applies.
    function test_CONFIG_3_badConfig_retiredConfiguration() public {
        _forEachSampledOp("retired", _checkRetired);
    }

    // CONFIG 3 BadConfig; S-05 (the candidate as signer). An ADD (and a REPLACE) whose opening reveals the
    // candidate key in place of slot i1, signed by the candidate: the opening is not the configuration.
    function test_CONFIG_3_badConfig_candidateRevealedAsSigner() public {
        _forEachCandidateOp("candidate revealed", true, _checkCandidateRevealed);
    }

    // CONFIG 3 BadEncoding; (R1 on both CurveSig). Cuts at the start of, inside, and one byte short of each
    // signature, and inside the WebAuthn parts; the opening and the commitment are valid.
    function test_CONFIG_3_badEncoding_signatureTruncated() public {
        _forEachOp("signature cut", true, _checkSigCut);
    }

    // CONFIG 3 BadEncoding; WebAuthn bounds; (adLen 36 and 0, cfLen 1967 and 0xffff in a WebAuthn signer's CurveSig).
    // Each assertion is correctly signed over the block's digest with a consistent encoding, so only the range rule
    // fails; the lengths are never mutated in place.
    function test_CONFIG_3_badEncoding_webauthnLengthOutOfRange() public {
        _forEachOp("webauthn lengths", true, _checkWebauthnLengths);
        _assertApplied("no WebAuthn signer in the domain");
    }

    // CONFIG 14; WebAuthn bounds; bounds on a WebAuthn signer's CurveSig: adLen 255 and clientDataJSON of 2,047 and
    // 2,048 bytes (cfLen 1965 and 1966), correctly signed, apply with every effect checked.
    function test_CONFIG_14_webauthnSignerLengthBoundsApply() public {
        _forEachOp("webauthn bounds", true, _checkWebauthnBounds);
        _assertApplied("no WebAuthn signer in the domain");
    }

    function _checkHdrReserved(Base memory b) internal {
        bytes memory data = CurveOps.encodeConfig(_build(b));
        uint256 at = CurveOps.SELECTOR_LEN;
        uint8 hdr = uint8(data[at]);
        for (uint256 bit = 5; bit <= 7; bit++) {
            _rejects(b.a.addr, GlauxEncoder.withByte(data, at, hdr | uint8(uint256(1) << bit)), errBadEncoding());
        }
    }

    function _checkHdrIndices(Base memory b) internal {
        bytes memory data = CurveOps.encodeConfig(_build(b));
        uint256 at = CurveOps.SELECTOR_LEN;
        uint8 high = uint8(data[at]) & 0xf0;
        uint8 i0 = b.q.i0;
        uint8 i1 = b.q.i1;
        _rejects(b.a.addr, GlauxEncoder.withByte(data, at, high | i0 | (i0 << 2)), errBadEncoding());
        _rejects(b.a.addr, GlauxEncoder.withByte(data, at, high | i1 | (i1 << 2)), errBadEncoding());
        _rejects(b.a.addr, GlauxEncoder.withByte(data, at, high | i1 | (i0 << 2)), errBadEncoding());
        if (b.a.n == 3) _rejects(b.a.addr, GlauxEncoder.withByte(data, at, high | i0 | 12), errBadEncoding());
    }

    function _checkKindDomain(Base memory b) internal {
        ConfigOp memory op = _build(b);
        bytes memory data = CurveOps.encodeConfig(op);
        ConfigLayout memory l = CurveOps.configLayout(op.u);
        uint8[4] memory bad = [uint8(0), 5, 0x11, 0xff];
        for (uint256 v = 0; v < bad.length; v++) {
            _rejects(b.a.addr, GlauxEncoder.withByte(data, l.opening.slotAt[b.q.i0], bad[v]), errBadEncoding());
            _rejects(b.a.addr, GlauxEncoder.withByte(data, l.opening.slotAt[b.q.i1], bad[v]), errBadEncoding());
        }
    }

    function _checkOpeningCut(Base memory b) internal {
        ConfigOp memory op = _build(b);
        bytes memory data = CurveOps.encodeConfig(op);
        ConfigLayout memory l = CurveOps.configLayout(op.u);
        uint256[] memory cuts = new uint256[](12);
        uint256 k;
        cuts[k++] = CurveOps.SELECTOR_LEN;
        for (uint256 j = 0; j < b.a.n; j++) {
            cuts[k++] = l.opening.slotAt[j];
            cuts[k++] = l.opening.slotAt[j] + 1;
        }
        cuts[k++] = l.opening.xAt;
        cuts[k++] = l.opening.xAt + 31;
        _rejectsCuts(b.a.addr, data, cuts, k, errBadEncoding());
    }

    function _checkOpeningMismatch(Base memory b) internal {
        ConfigOp memory op = _build(b);
        bytes memory data = CurveOps.encodeConfig(op);
        ConfigLayout memory l = CurveOps.configLayout(op.u);
        _rejects(b.a.addr, CurveOps.xorByte(data, l.opening.xAt, 0x80), errBadConfig());
        _rejects(b.a.addr, CurveOps.xorByte(data, l.opening.xAt + 31, 0x01), errBadConfig());
        for (uint256 j = 0; j < b.a.n; j++) {
            if (j == b.q.i0 || j == b.q.i1) continue;
            _rejects(b.a.addr, CurveOps.xorByte(data, l.opening.slotAt[j] + 31, 0x01), errBadConfig());
        }
        _checkRevealedMismatch(b, op, data, l);
    }

    /// @notice The first key byte of key0, the last key byte of key1, and the kind of each revealed slot swapped
    /// within its curve: BadConfig.
    function _checkRevealedMismatch(Base memory b, ConfigOp memory op, bytes memory data, ConfigLayout memory l)
        internal
    {
        uint256 at0 = l.opening.slotAt[b.q.i0];
        uint256 at1 = l.opening.slotAt[b.q.i1];
        uint256 last1 = at1 + GlauxEncoder.keyLen(op.u.opening.kind1);
        _rejects(b.a.addr, CurveOps.xorByte(data, at0 + 1, 0x01), errBadConfig());
        _rejects(b.a.addr, CurveOps.xorByte(data, last1, 0x01), errBadConfig());
        _rejects(b.a.addr, GlauxEncoder.withByte(data, at0, _sameCurveKind(op.u.opening.kind0)), errBadConfig());
        _rejects(b.a.addr, GlauxEncoder.withByte(data, at1, _sameCurveKind(op.u.opening.kind1)), errBadConfig());
    }

    function _checkForeignConfig(Base memory b) internal {
        Acct memory resalted = CurveModel.copy(b.a);
        resalted.salt = keccak256(abi.encode(SEED, "foreign salt", b.a.c));
        CurveModel.recommit(resalted);
        _rejectsOp(b.a.addr, _change(resalted, b.q), errBadConfig());

        uint8 j = uint8((b.q.i1 + 1) % b.a.n);
        uint256 otherSk = CurveModel.deriveKey(keccak256(abi.encode(SEED, "sibling", b.a.c)), j);
        Acct memory sibling = CurveModel.withSlot(b.a, j, b.a.kinds[j], otherSk, b.a.salt);
        _rejectsOp(b.a.addr, _change(sibling, b.q), errBadConfig());
    }

    function _checkRetired(Base memory b) internal {
        ConfigOp memory first = _build(b);
        bytes memory data = CurveOps.encodeConfig(first);
        _applyNow(b.a.addr, first, 0);
        _rejects(b.a.addr, data, errBadConfig());
        _rejectsOp(b.a.addr, _change(b.a, b.q), errBadConfig());
        _appliesOp(b.a.addr, _change(first.next, _followUp(first.next, b.rotation)), VALUE);
    }

    function _checkCandidateRevealed(Base memory b) internal {
        ConfigOp memory op = _build(b);
        EUpdate memory u = op.u;
        u.opening.kind1 = u.newKind;
        u.opening.key1 = bytes.concat(u.newKey);
        u.sig1 = CurveSigner.signOpeningVote(op.newSk, b.a.addr, CurveOps.configVote(b.a.addr, op), u.opening, 1);
        _rejectsOp(b.a.addr, op, errBadConfig());
    }

    function _checkSigCut(Base memory b) internal {
        ConfigOp memory op = _build(b);
        bytes memory data = CurveOps.encodeConfig(op);
        ConfigLayout memory l = CurveOps.configLayout(op.u);
        uint256[] memory cuts = new uint256[](14);
        uint256 k = _sigCuts(cuts, 0, l.sig0);
        k = _sigCuts(cuts, k, l.sig1);
        _rejectsCuts(b.a.addr, data, cuts, k, errBadEncoding());
    }

    function _checkWebauthnLengths(Base memory b) internal {
        uint256[2][4] memory sizes = _rejectedSizes();
        for (uint256 pos = 0; pos < 2; pos++) {
            ConfigOp memory probe = _build(b);
            if (_kindAt(probe, pos) != KIND_P256_WEBAUTHN) continue;
            _hit();
            uint256 sk = b.a.sks[_slotAt(probe, pos)];
            for (uint256 i = 0; i < sizes.length; i++) {
                uint256 m = _memMark();
                ConfigOp memory op = _build(b);
                _setSig(op, pos, _sizedAssertion(sk, _seatMessage(b.a.addr, op, pos), sizes[i][0], sizes[i][1]));
                _rejectsOp(b.a.addr, op, errBadEncoding());
                _memRelease(m);
            }
        }
    }

    function _checkWebauthnBounds(Base memory b) internal {
        uint256[2][4] memory sizes = _acceptedSizes();
        for (uint256 pos = 0; pos < 2; pos++) {
            ConfigOp memory probe = _build(b);
            if (_kindAt(probe, pos) != KIND_P256_WEBAUTHN) continue;
            _hit();
            uint256 sk = b.a.sks[_slotAt(probe, pos)];
            for (uint256 i = 0; i < sizes.length; i++) {
                ConfigOp memory op = _build(b);
                bytes32 d = _seatMessage(b.a.addr, op, pos);
                ESig memory s = _sizedAssertion(sk, d, sizes[i][0], sizes[i][1]);
                _assertClientDataLength(d, s, sizes[i][1]);
                _setSig(op, pos, s);
                _appliesOp(b.a.addr, op, i % 2 == 0 ? 0 : VALUE);
            }
        }
    }
}

/// @notice CONFIG steps 4-7: op and fixed fields, X, the stored root, the index rule.
contract ConfigFieldStepsTest is ConfigStepsBase {
    // CONFIG 4 BadEncoding; (op 0 and 5-255). The op byte set to 0, 5, 6, 0x7f, 0x80 and 0xff on every base;
    // steps 1-3 pass.
    function test_CONFIG_4_badEncoding_opOutOfDomain() public {
        _forEachOp("op samples", true, _checkOpSamples);
    }

    // CONFIG 4 BadEncoding;. Every op value outside 1-4 on the sampled bases of every op (callvalue alternates
    // with the value).
    function test_CONFIG_4_badEncoding_opFullDomain() public {
        _forEachSampledOp("op domain", _checkOpFullDomain);
    }

    // CONFIG 4 BadEncoding; (R1 on op, index, pqRoot, oldSalt, newSalt). Cuts with each field missing and one
    // byte short of each word; steps 1-3 pass on the bytes present.
    function test_CONFIG_4_badEncoding_fixedFieldsTruncated() public {
        _forEachOp("fixed cut", true, _checkFixedCut);
    }

    // CONFIG 5 BadConfig. The first or the last byte of oldSalt changed: keccak256(0x11 || pqRoot || oldSalt) no
    // longer equals X. oldSalt is not signed, so the signatures stay valid and only step 5 fails.
    function test_CONFIG_5_badConfig_oldSaltMismatch() public {
        _forEachOp("old salt", true, _checkOldSalt);
    }

    // CONFIG 5 BadConfig on accounts without a PQ reserve (pqRoot 0 in the block).
    function test_CONFIG_5_badConfig_oldSaltMismatchWithoutReserve() public {
        _forEachOp("old salt no reserve", false, _checkOldSalt);
    }

    // CONFIG 5 BadConfig. A byte of the block's pqRoot changed: X is recomputed from it and differs, so step 5
    // fails before step 6 compares the root with PQ_ROOT_SLOT. pqRoot is not signed.
    function test_CONFIG_5_badConfig_pqRootMismatch() public {
        _forEachOp("root bytes", true, _checkRootBytes);
        _forEachOp("root bytes no reserve", false, _checkRootBytes);
    }

    // CONFIG 6 BadConfig. PQ_ROOT_SLOT holds another non-zero root; the block's pqRoot and oldSalt match X, so
    // step 5 passes and step 6 fails.
    function test_CONFIG_6_badConfig_storedRootDiffers() public {
        _sweepDefect("stored root", true, Defect.ForeignRoot);
        _sweepDefect("stored root no reserve", false, Defect.ForeignRoot);
    }

    // CONFIG 6 BadConfig. PQ_ROOT_SLOT is zero while the configuration commits a non-zero root.
    function test_CONFIG_6_badConfig_storedRootZero() public {
        _forEachOp("stored root zero", true, _checkStoredRootZero);
    }

    // CONFIG 7 BadEncoding;. REPLACE with index n and above: re-signed blocks (the index is signed), so the
    // index rule is the only defect.
    function test_CONFIG_7_badEncoding_replaceIndexNotBelowN() public {
        uint8[4] memory forN3 = [uint8(3), 4, 0x80, 0xff];
        uint8[4] memory forN4 = [uint8(4), 5, 0x80, 0xff];
        for (uint256 r = 0; r < ROTATIONS; r++) {
            Acct memory a3 = _acct("replace index", 3, r, true);
            Acct memory a4 = _acct("replace index", 4, r, true);
            for (uint256 i = 0; i < forN3.length; i++) {
                _expectIndexBreach(a3, REPLACE, r, forN3[i]);
                _expectIndexBreach(a4, REPLACE, r, forN4[i]);
            }
        }
    }

    // CONFIG 7 BadEncoding; (ADD with index != 3); S-06 (ADD with n = 4, at index 3 and others).
    function test_CONFIG_7_badEncoding_addIndexRule() public {
        uint8[5] memory forN3 = [uint8(0), 1, 2, 4, 0xff];
        uint8[5] memory forN4 = [uint8(3), 0, 1, 2, 0xff];
        for (uint256 r = 0; r < ROTATIONS; r++) {
            Acct memory a3 = _acct("add index", 3, r, true);
            Acct memory a4 = _acct("add index", 4, r, true);
            for (uint256 i = 0; i < forN3.length; i++) {
                _expectIndexBreach(a3, ADD, r, forN3[i]);
                _expectIndexBreach(a4, ADD, r, forN4[i]);
            }
        }
    }

    // CONFIG 7 BadEncoding; (REMOVE with index != 3); S-06 (REMOVE with n = 3, at index 3 and others; no
    // path brings n to 2 or 5).
    function test_CONFIG_7_badEncoding_removeIndexRule() public {
        uint8[5] memory forN3 = [uint8(3), 0, 1, 2, 0xff];
        uint8[5] memory forN4 = [uint8(0), 1, 2, 4, 0xff];
        for (uint256 r = 0; r < ROTATIONS; r++) {
            Acct memory a3 = _acct("remove index", 3, r, true);
            Acct memory a4 = _acct("remove index", 4, r, true);
            for (uint256 i = 0; i < forN3.length; i++) {
                _expectIndexBreach(a3, REMOVE, r, forN3[i]);
                _expectIndexBreach(a4, REMOVE, r, forN4[i]);
            }
        }
    }

    // CONFIG 7 control: REPLACE of every slot j < n applies, including a signing slot replacing itself.
    function test_CONFIG_7_replaceOfEverySlotApplies() public {
        for (uint256 r = 0; r < ROTATIONS; r++) {
            for (uint8 n = 3; n <= 4; n++) {
                Acct memory a = _acct("replace every slot", n, r, true);
                for (uint8 j = 0; j < n; j++) {
                    uint256 m = _memMark();
                    ChangeRequest memory q = _requestAtIndex(a, REPLACE, j, r);
                    _appliesOp(a.addr, _change(a, q), (r + j) % 2 == 0 ? 0 : VALUE);
                    _memRelease(m);
                }
            }
        }
    }

    function _expectIndexBreach(Acct memory a, uint8 op, uint256 r, uint8 index) internal {
        uint256 m = _memMark();
        ConfigOp memory signed = _change(a, _requestAtIndex(a, op, index, r));
        assertEq(uint256(signed.next.n), 0, "setup: the index fits the rule");
        _rejectsOp(a.addr, signed, errBadEncoding());
        _memRelease(m);
    }

    function _checkOpSamples(Base memory b) internal {
        ConfigOp memory op = _build(b);
        bytes memory data = CurveOps.encodeConfig(op);
        uint256 at = CurveOps.configLayout(op.u).opAt;
        uint8[6] memory samples = [uint8(0), 5, 6, 0x7f, 0x80, 0xff];
        for (uint256 i = 0; i < samples.length; i++) {
            _rejects(b.a.addr, GlauxEncoder.withByte(data, at, samples[i]), errBadEncoding());
        }
    }

    function _checkOpFullDomain(Base memory b) internal {
        ConfigOp memory op = _build(b);
        bytes memory data = CurveOps.encodeConfig(op);
        uint256 at = CurveOps.configLayout(op.u).opAt;
        AccountSnap memory s = _snap(b.a.addr);
        for (uint256 v = 0; v < 256; v++) {
            if (v >= REPLACE && v <= GlauxEncoder.INIT_RESERVE) continue;
            uint256 m = _memMark();
            bytes memory mutated = GlauxEncoder.withByte(data, at, uint8(v));
            _rejectsWith(b.a.addr, v % 2 == 0 ? 0 : VALUE, mutated, errBadEncoding());
            _memRelease(m);
        }
        _assertUnchanged(b.a.addr, s);
    }

    function _checkFixedCut(Base memory b) internal {
        ConfigOp memory op = _build(b);
        bytes memory data = CurveOps.encodeConfig(op);
        ConfigLayout memory l = CurveOps.configLayout(op.u);
        uint256[] memory cuts = new uint256[](8);
        cuts[0] = l.opAt;
        cuts[1] = l.indexAt;
        cuts[2] = l.pqRootAt;
        cuts[3] = l.pqRootAt + 31;
        cuts[4] = l.oldSaltAt;
        cuts[5] = l.oldSaltAt + 31;
        cuts[6] = l.newSaltAt;
        cuts[7] = l.newSaltAt + 31;
        _rejectsCuts(b.a.addr, data, cuts, cuts.length, errBadEncoding());
    }

    function _checkOldSalt(Base memory b) internal {
        _expectCase(b, Defect.OldSalt, Defect.None, errBadConfig());
        ConfigOp memory op = _build(b);
        uint256 at = CurveOps.configLayout(op.u).oldSaltAt;
        _rejects(b.a.addr, CurveOps.xorByte(CurveOps.encodeConfig(op), at, 0x80), errBadConfig());
    }

    function _checkRootBytes(Base memory b) internal {
        ConfigOp memory op = _build(b);
        bytes memory data = CurveOps.encodeConfig(op);
        uint256 at = CurveOps.configLayout(op.u).pqRootAt;
        _rejects(b.a.addr, CurveOps.xorByte(data, at, 0x80), errBadConfig());
        _rejects(b.a.addr, CurveOps.xorByte(data, at + 31, 0x01), errBadConfig());
    }

    function _checkStoredRootZero(Base memory b) internal {
        bytes32 root = _pqRootStored(b.a.addr);
        assertTrue(root != bytes32(0), "setup: the account has no reserve");
        bytes memory data = CurveOps.encodeConfig(_build(b));
        _setPqRoot(b.a.addr, 0);
        _rejects(b.a.addr, data, errBadConfig());
        _setPqRoot(b.a.addr, root);
    }
}

/// @notice CONFIG step 9: candidate kind, key and possession grammar, the null address, Duplicate.
contract ConfigCandidateStepsTest is ConfigStepsBase {
    // CONFIG 9 BadEncoding; on the candidate. newKind set to 0, 5, 0x13 or 0xff; steps 1-7 pass.
    function test_CONFIG_9_badEncoding_newKindOutOfDomain() public {
        _forEachCandidateOp("new kind", true, _checkNewKind);
    }

    // CONFIG 9 BadEncoding; (R1 on newKind, newKey and the possession CurveSig).
    function test_CONFIG_9_badEncoding_candidateTruncated() public {
        _forEachCandidateOp("candidate cut", true, _checkCandidateCut);
    }

    // CONFIG 9 BadEncoding; WebAuthn bounds; on a WebAuthn candidate's possession signature: adLen 36 and 0, cfLen 1967
    // and 0xffff, each a correctly signed assertion by the candidate over the block's digest (the candidate kind is
    // set to 2 on every base), so only the range rule fails; steps 1-7 pass.
    function test_CONFIG_9_badEncoding_possessionWebauthnLengths() public {
        _forEachCandidateOp("possession lengths", true, _checkPossessionLengths);
        _assertApplied("no possession case in the domain");
    }

    // CONFIG 14; WebAuthn bounds; bounds on a WebAuthn candidate's possession signature: adLen 255 and clientDataJSON
    // of 2,047 and 2,048 bytes (cfLen 1965 and 1966) apply with every effect checked.
    function test_CONFIG_14_webauthnPossessionLengthBoundsApply() public {
        _forEachCandidateOp("possession bounds", true, _checkPossessionBounds);
        _assertApplied("no possession case in the domain");
    }

    // CONFIG 9 BadConfig; V-08 (change part: the change refuses the null address). A REPLACE of every slot and an
    // ADD whose candidate of kind 3 or 4 is address 0, n = 3 and n = 4; the block is re-signed for that subject, so
    // only the null address is wrong.
    function test_CONFIG_9_badConfig_nullSecpCandidate() public {
        for (uint256 r = 0; r < ROTATIONS; r++) {
            Acct memory a3 = _acct("null candidate", 3, r, true);
            Acct memory a4 = _acct("null candidate", 4, r, true);
            for (uint8 kind = KIND_SECP256K1_RAW; kind <= KIND_SECP256K1_EIP712; kind++) {
                for (uint8 j = 0; j < 3; j++) {
                    _expectNullCandidate(a3, REPLACE, j, kind, r);
                }
                _expectNullCandidate(a3, ADD, 3, kind, r);
                for (uint8 j = 0; j < 4; j++) {
                    _expectNullCandidate(a4, REPLACE, j, kind, r);
                }
            }
        }
    }

    // CONFIG 9 Duplicate; V-03 (at a change, Duplicate when the hash coincides); V-15 (a candidate equal to another
    // slot). REPLACE of slot j with the key and kind of every other slot k, and ADD with the key and kind of every
    // slot, n = 3 and n = 4; k is a revealed signer for some pairs and opaque for others. The possession signature
    // is valid (the candidate's own secret), so only the duplicate is wrong.
    function test_CONFIG_9_duplicate_candidateEqualsAnotherSlot() public {
        for (uint256 r = 0; r < ROTATIONS; r++) {
            Acct memory a3 = _acct("duplicate", 3, r, true);
            Acct memory a4 = _acct("duplicate", 4, r, true);
            for (uint8 j = 0; j < 4; j++) {
                for (uint8 k = 0; k < 4; k++) {
                    if (k == j) continue;
                    if (j < 3 && k < 3) _expectDuplicate(a3, REPLACE, j, k, r);
                    _expectDuplicate(a4, REPLACE, j, k, r);
                }
            }
            for (uint8 k = 0; k < 3; k++) {
                _expectDuplicate(a3, ADD, 3, k, r);
            }
        }
    }

    // CONFIG 9 control; V-15 (equality with the replaced slot only is not forbidden). REPLACE of slot j with its
    // own key and kind applies, for every slot.
    function test_CONFIG_9_candidateEqualToReplacedSlotApplies() public {
        for (uint256 r = 0; r < ROTATIONS; r++) {
            for (uint8 n = 3; n <= 4; n++) {
                Acct memory a = _acct("own key", n, r, true);
                for (uint8 j = 0; j < n; j++) {
                    uint256 m = _memMark();
                    ChangeRequest memory q = _requestAtIndex(a, REPLACE, j, r);
                    q.newKind = a.kinds[j];
                    q.newSk = a.sks[j];
                    _appliesOp(a.addr, _change(a, q), j % 2 == 0 ? 0 : VALUE);
                    _memRelease(m);
                }
            }
        }
    }

    // V-03 / V-15: each rotation places a different kind at k. Include the fourth slot on ADD. Step 9 keeps its error
    // with sig0 and the possession signature altered (steps 11 and 12) and with the updateNonce at its maximum (step 10).
    function test_CONFIG_9_duplicate_samePointOtherKind() public {
        for (uint256 r = 0; r < ROTATIONS; r++) {
            for (uint8 n = 3; n <= 4; n++) {
                Acct memory a = _acct("same point", n, r, true);
                for (uint8 j = 0; j < 4; j++) {
                    for (uint8 k = 0; k < n; k++) {
                        if (k == j) continue;
                        uint256 m = _memMark();
                        ChangeRequest memory q = _requestAtIndex(a, j == n ? ADD : REPLACE, j, r + k);
                        q.newKind = _sameCurveKind(a.kinds[k]);
                        q.newSk = a.sks[k];
                        ConfigOp memory op = _change(a, q);
                        _rejectsOp(a.addr, op, errDuplicate());
                        _rejectsTwinWithLaterDefects(a.addr, op);
                        _memRelease(m);
                    }
                }
            }
        }
    }

    /// @dev The block of `op` with sig0 and the possession signature altered, then also with the updateNonce at its
    /// maximum: Duplicate both times.
    function _rejectsTwinWithLaterDefects(address account, ConfigOp memory op) internal {
        bytes memory data = CurveOps.encodeConfig(op);
        ConfigLayout memory l = CurveOps.configLayout(op.u);
        data = CurveOps.xorByte(CurveOps.xorByte(data, l.sig0.rAt + 31, 0x01), l.newSig.rAt + 31, 0x01);
        _rejects(account, data, errDuplicate());
        uint256 st = _state(account);
        _setUpdateNonce(account, UN_MAX);
        _rejects(account, data, errDuplicate());
        _setState(account, st);
    }

    // A signer may keep its own material and switch kind. Other slots retain independent keys.
    function test_CONFIG_9_replacedSlotTwinApplies() public {
        for (uint256 r = 0; r < ROTATIONS; r++) {
            for (uint8 n = 3; n <= 4; n++) {
                Acct memory a = _acct("own twin", n, r, true);
                for (uint8 j = 0; j < n; j++) {
                    uint256 m = _memMark();
                    ChangeRequest memory q = _requestAtIndex(a, REPLACE, j, r);
                    q.newKind = _sameCurveKind(a.kinds[j]);
                    q.newSk = a.sks[j];
                    _appliesOp(a.addr, _change(a, q), 0);
                    _memRelease(m);
                }
            }
        }
    }

    function _expectNullCandidate(Acct memory a, uint8 op, uint8 index, uint8 kind, uint256 r) internal {
        uint256 m = _memMark();
        ChangeRequest memory q = _requestAtIndex(a, op, index, r + kind);
        q.newKind = kind;
        ConfigOp memory signed = _change(a, q);
        signed.u.newKey = new bytes(SECP_KEY_LEN);
        CurveOps.signConfig(a, signed);
        _rejectsOp(a.addr, signed, errBadConfig());
        _memRelease(m);
    }

    function _expectDuplicate(Acct memory a, uint8 op, uint8 index, uint8 k, uint256 r) internal {
        uint256 m = _memMark();
        ChangeRequest memory q = _requestAtIndex(a, op, index, r + 4 * uint256(k));
        q.newKind = a.kinds[k];
        q.newSk = a.sks[k];
        ConfigOp memory signed = _change(a, q);
        assertEq(signed.subject, a.slotHashes[k], "setup: the candidate is not slot k");
        _rejectsOp(a.addr, signed, errDuplicate());
        _memRelease(m);
    }

    function _checkNewKind(Base memory b) internal {
        ConfigOp memory op = _build(b);
        bytes memory data = CurveOps.encodeConfig(op);
        uint256 at = CurveOps.configLayout(op.u).newKindAt;
        uint8[4] memory bad = [uint8(0), 5, 0x13, 0xff];
        for (uint256 i = 0; i < bad.length; i++) {
            _rejects(b.a.addr, GlauxEncoder.withByte(data, at, bad[i]), errBadEncoding());
        }
    }

    function _checkCandidateCut(Base memory b) internal {
        ConfigOp memory op = _build(b);
        bytes memory data = CurveOps.encodeConfig(op);
        ConfigLayout memory l = CurveOps.configLayout(op.u);
        uint256[] memory cuts = new uint256[](10);
        cuts[0] = l.newKindAt;
        cuts[1] = l.newKeyAt;
        cuts[2] = l.newKeyAt + 1;
        uint256 k = _sigCuts(cuts, 3, l.newSig);
        _rejectsCuts(b.a.addr, data, cuts, k, errBadEncoding());
    }

    function _checkPossessionLengths(Base memory b) internal {
        uint256[2][4] memory sizes = _rejectedSizes();
        _hit();
        for (uint256 i = 0; i < sizes.length; i++) {
            uint256 m = _memMark();
            ConfigOp memory op = _webauthnCandidate(b);
            op.u.newSig = _sizedAssertion(op.newSk, op.digest, sizes[i][0], sizes[i][1]);
            _rejectsOp(b.a.addr, op, errBadEncoding());
            _memRelease(m);
        }
    }

    function _checkPossessionBounds(Base memory b) internal {
        uint256[2][4] memory sizes = _acceptedSizes();
        _hit();
        for (uint256 i = 0; i < sizes.length; i++) {
            ConfigOp memory op = _webauthnCandidate(b);
            op.u.newSig = _sizedAssertion(op.newSk, op.digest, sizes[i][0], sizes[i][1]);
            _assertClientDataLength(op.digest, op.u.newSig, sizes[i][1]);
            _appliesOp(b.a.addr, op, i % 2 == 0 ? VALUE : 0);
        }
    }
}

/// @notice CONFIG step 10: the updateNonce bound.
contract ConfigNonceStepsTest is ConfigStepsBase {
    // CONFIG 10 Overflow; S-21 (updateNonce). updateNonce = 2^16 - 1 on every base; the block is signed for that
    // state (its signed updateNonce wraps to 0, which the account must never reach), steps 1-9 pass.
    function test_CONFIG_10_overflow_updateNonceAtMax() public {
        _sweepDefect("update nonce max", true, Defect.UpdateNonceMax);
    }

    // CONFIG 10 Overflow; S-21 on accounts without a PQ reserve.
    function test_CONFIG_10_overflow_updateNonceAtMaxWithoutReserve() public {
        _sweepDefect("update nonce max no reserve", false, Defect.UpdateNonceMax);
    }

    // CONFIG 10 and 14; S-21 (updateNonce): from 2^16 - 2 the last change applies and reaches 2^16 - 1 (event
    // and state); the next change, signed on the new configuration, is Overflow with no wrap and no effect.
    function test_CONFIG_10_lastUpdateNonceAppliesThenOverflow() public {
        _forEachSampledOp("last update nonce", _checkLastUpdateNonce);
    }

    function _checkLastUpdateNonce(Base memory b) internal {
        _setUpdateNonce(b.a.addr, UN_MAX - 1);
        ConfigOp memory last = _build(b);
        assertEq(uint256(last.updateNonce), uint256(UN_MAX), "setup: signed updateNonce");
        _applyNow(b.a.addr, last, _value(b));
        ConfigOp memory beyond = _change(last.next, _followUp(last.next, b.rotation));
        _rejectsOp(b.a.addr, beyond, errOverflow());
        assertEq(uint256(_updateNonce(b.a.addr)), uint256(UN_MAX), "updateNonce wrapped");
    }
}

/// @notice CONFIG steps 11 and 12: equal revealed keys, the two curve signatures, the possession signature.
contract ConfigAuthStepsTest is ConfigStepsBase {
    // CONFIG 11 BadAuth; PD-03; V-03 (same key in two slots, same kind and P-256 raw/WebAuthn, secp raw/EIP-712:
    // BadAuth at the signature); S-05 (two signatures of the same key). Both signatures are valid for their slots,
    // so without the check the block would apply; steps 1-10 pass. REPLACE of a third slot, REPLACE of signer i0
    // itself, and ADD (n = 3) or REMOVE (n = 4).
    function test_CONFIG_11_badAuth_equalRevealedKeys() public {
        KeyCase[] memory cs = _equalKeyCases();
        for (uint256 k = 0; k < cs.length; k++) {
            _checkEqualKeys(cs[k], k);
        }
    }

    // CONFIG 11 control; PD-03. The same secret under a P-256 kind and a secp256k1 kind gives a point and an
    // address, which never compare equal: the change applies.
    function test_CONFIG_11_sameSecretAcrossCurvesApplies() public {
        KeyCase[] memory cs = new KeyCase[](3);
        cs[0] = KeyCase(3, [uint8(1), 3, 2, 0], 0, 1);
        cs[1] = KeyCase(4, [uint8(2), 4, 1, 3], 0, 1);
        cs[2] = KeyCase(4, [uint8(3), 1, 4, 2], 2, 3);
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _equalKeyAcct(cs[k], keccak256(abi.encode("across curves", k)));
            ChangeRequest memory q = _keyCaseRequest(a, cs[k], REPLACE, uint8((cs[k].i1 + 1) % cs[k].n), k);
            _appliesOp(a.addr, _change(a, q), VALUE);
        }
    }

    // CONFIG 11 BadAuth; V-01 (a signature by a key not in the slot). The signature at each position made by
    // another key of the same kind.
    function test_CONFIG_11_badAuth_signatureByOtherKey() public {
        _forEachOp("other key", true, _checkOtherKey);
    }

    // CONFIG 11 BadAuth; S-05 (the candidate as signer). The signature at each position made by the candidate's
    // secret over the right digest; the opening still reveals the current keys.
    function test_CONFIG_11_badAuth_candidateAsSigner() public {
        _forEachCandidateOp("candidate signs", true, _checkCandidateSigns);
    }

    // CONFIG 11 BadAuth; S-05 (one signature only). The signature at one position replaced by r = s = 0, which
    // keeps its grammar and is no signature.
    function test_CONFIG_11_badAuth_oneSignatureMissing() public {
        _forEachOp("one signature", true, _checkOneSignatureMissing);
    }

    // CONFIG 11 BadAuth; V-02 (signatures swapped); S-05 (the signature of one slot given twice). Only for pairs
    // whose two signatures have the same grammar, so step 3 passes.
    function test_CONFIG_11_badAuth_signaturesSwappedOrRepeated() public {
        _forEachOp("swapped", true, _checkSwapped);
        _assertApplied("no pair with the same signature grammar");
    }

    // CONFIG 11 BadAuth; V-04 (another account, the implementation address, another op, index, subject or
    // newSalt); V-05 (a spend digest; the struct hash without the 0x1900 account wrap); S-01 (updateNonce equal to
    // or below the current one); S-02 (a skipped updateNonce). Every signature is made over the other digest, one
    // element changed at a time; the same block signed over its own digest applies.
    function test_CONFIG_11_badAuth_signedForOtherContext() public {
        _forEachSampledOp("other context", _checkOtherContext);
    }

    // CONFIG 11 BadAuth; S-01 (replay of an applied change). A REPLACE of a slot with its own key and the old salt
    // keeps the commitment, so its literal replay passes steps 1-10 and fails only on the digest (updateNonce + 1).
    function test_CONFIG_11_badAuth_replayOfAppliedChange() public {
        _forEachSampled("replay", REPLACE, 3, _checkReplay);
        _forEachSampled("replay", REPLACE, 4, _checkReplay);
    }

    // CONFIG 11 BadAuth; S-04 (a change signed by a slot already replaced). After a REPLACE of slot j applies, a
    // block on the new configuration reveals the new key of j but carries the signature of j's old secret.
    function test_CONFIG_11_badAuth_signedByReplacedSlot() public {
        _forEachSampled("replaced signer", REPLACE, 3, _checkReplacedSigner);
        _forEachSampled("replaced signer", REPLACE, 4, _checkReplacedSigner);
    }

    // CONFIG 11 BadAuth; WebAuthn bounds (UP and UV mandatory). A WebAuthn signer's assertion with flags 0x00, UP only or UV
    // only, signed over the right digest.
    function test_CONFIG_11_badAuth_webauthnFlagsMissing() public {
        _forEachOp("flags", true, _checkFlags);
        _assertApplied("no WebAuthn signer in the domain");
    }

    // CONFIG 11 BadAuth; kind 4 envelope (a signature for the same digest on another account or on the
    // implementation address is rejected); kind 3 and kind 4 signatures given for the other kind.
    function test_CONFIG_11_badAuth_secpWrongEnvelope() public {
        _forEachOp("envelope", true, _checkEnvelope);
        _assertApplied("no secp256k1 signer in the domain");
    }

    // CONFIG 11 control (spec 5.2: s and n - s are both accepted for P-256; signature bytes are never an
    // identifier). Every P-256 signature of the block, the possession included, in its high-s form: the block applies.
    function test_CONFIG_11_p256HighSApplies() public {
        _forEachOp("high s", true, _checkHighS);
        _assertApplied("no P-256 signature in the domain");
    }

    // CONFIG 12 BadAuth. The possession signature made by another key of the candidate's kind, or by the secret
    // of a current signer; steps 1-11 pass (both curve signatures are valid).
    function test_CONFIG_12_badAuth_possessionByOtherKey() public {
        _forEachCandidateOp("possession key", true, _checkPossessionKey);
    }

    // CONFIG 12 BadAuth; V-15 (a possession proof on another digest fails): the candidate's own secret signs the
    // digest of another newSalt, another updateNonce, another account, or a spend.
    function test_CONFIG_12_badAuth_possessionOverOtherDigest() public {
        _forEachCandidateOp("possession digest", true, _checkPossessionDigest);
    }

    // CONFIG 12 BadAuth; WebAuthn bounds. Possession by the candidate's secret in a wrong form: r = s = 0, WebAuthn without
    // UP or UV, the kind 4 envelope of another account or of the implementation, the kind 3 and 4 forms swapped.
    function test_CONFIG_12_badAuth_possessionWrongForm() public {
        _forEachCandidateOp("possession form", true, _checkPossessionForm);
    }

    /// @notice The request of `op` at `index` on an equal-key case, signed by its pair, with a fresh candidate.
    function _keyCaseRequest(Acct memory a, KeyCase memory c, uint8 op, uint8 index, uint256 k)
        internal
        pure
        returns (ChangeRequest memory q)
    {
        q = _request(a, op, c.i0, c.i1, k);
        q.index = index;
    }

    function _checkEqualKeys(KeyCase memory c, uint256 k) internal {
        Acct memory a = _equalKeyAcct(c, bytes32(k));
        ChangeRequest memory third = _keyCaseRequest(a, c, REPLACE, uint8((c.i1 + 1) % c.n), k);
        ChangeRequest memory signerItself = _keyCaseRequest(a, c, REPLACE, c.i0, k);
        ChangeRequest memory resize = _keyCaseRequest(a, c, c.n == 3 ? ADD : REMOVE, 3, k);
        _rejectsOp(a.addr, _change(a, third), errBadAuth());
        _rejectsOp(a.addr, _change(a, signerItself), errBadAuth());
        _rejectsOp(a.addr, _change(a, resize), errBadAuth());
    }

    function _intruder(Base memory b, uint256 pos) internal pure returns (uint256) {
        return CurveModel.deriveKey(keccak256(abi.encode(SEED, "intruder", b.a.c, b.q.i0, b.q.i1, pos)), 0);
    }

    function _checkOtherKey(Base memory b) internal {
        for (uint256 pos = 0; pos < 2; pos++) {
            ConfigOp memory op = _build(b);
            _setSig(op, pos, _seatSig(_intruder(b, pos), b.a.addr, op, pos));
            _rejectsOp(b.a.addr, op, errBadAuth());
        }
    }

    function _checkCandidateSigns(Base memory b) internal {
        for (uint256 pos = 0; pos < 2; pos++) {
            ConfigOp memory op = _build(b);
            _setSig(op, pos, _seatSig(op.newSk, b.a.addr, op, pos));
            _rejectsOp(b.a.addr, op, errBadAuth());
        }
    }

    function _checkOneSignatureMissing(Base memory b) internal {
        for (uint256 pos = 0; pos < 2; pos++) {
            ConfigOp memory op = _build(b);
            _setSig(op, pos, _withRS(_sigAt(op, pos), 0, 0));
            _rejectsOp(b.a.addr, op, errBadAuth());
        }
    }

    function _checkSwapped(Base memory b) internal {
        ConfigOp memory op = _build(b);
        bool web0 = op.u.opening.kind0 == KIND_P256_WEBAUTHN;
        bool web1 = op.u.opening.kind1 == KIND_P256_WEBAUTHN;
        if (web0 != web1) return;
        _hit();
        ESig memory s0 = op.u.sig0;
        ESig memory s1 = op.u.sig1;
        op.u.sig0 = s1;
        op.u.sig1 = s0;
        _rejectsOp(b.a.addr, op, errBadAuth());
        op.u.sig0 = s0;
        op.u.sig1 = s0;
        _rejectsOp(b.a.addr, op, errBadAuth());
        op.u.sig0 = s1;
        op.u.sig1 = s1;
        _rejectsOp(b.a.addr, op, errBadAuth());
    }

    function _checkOtherContext(Base memory b) internal {
        uint256 st = _state(b.a.addr);
        _setUpdateNonce(b.a.addr, UPDATE_NONCE_IN_USE);
        ConfigOp memory op = _build(b);
        SignContext[] memory xs = _otherContexts(b.a, op);
        for (uint256 i = 0; i < xs.length; i++) {
            ConfigOp memory bad = _build(b);
            _signOver(b.a, bad, xs[i]);
            _rejectsOp(b.a.addr, bad, errBadAuth());
        }
        _appliesOp(b.a.addr, op, _value(b));
        _setState(b.a.addr, st);
    }

    /// @notice Signing contexts that differ from the one of `op` in exactly one element: the account (another one,
    /// the implementation), the updateNonce, the op, the index, the subject, the newSalt, the family (a spend) and,
    /// while a signature of kinds 1-3 is present, the unwrapped struct hash as the operation digest. Kind 4 signs the
    /// readable vote, which carries no operation digest, so a block whose signatures are all kind 4 has no unwrapped
    /// context.
    function _otherContexts(Acct memory a, ConfigOp memory op) internal view returns (SignContext[] memory xs) {
        EUpdate memory u = op.u;
        uint16 un = op.updateNonce;
        bytes32 subject = op.subject;
        bool unwrapped = u.opening.kind0 != KIND_SECP256K1_EIP712 || u.opening.kind1 != KIND_SECP256K1_EIP712
            || (u.op != REMOVE && u.newKind != KIND_SECP256K1_EIP712);
        xs = new SignContext[](unwrapped ? 11 : 10);
        xs[0] = _configContext(OTHER_ACCOUNT, un, u.op, u.index, subject, u.newSalt);
        xs[1] = _configContext(IMPL, un, u.op, u.index, subject, u.newSalt);
        xs[2] = _configContext(a.addr, un - 1, u.op, u.index, subject, u.newSalt);
        xs[3] = _configContext(a.addr, un - 2, u.op, u.index, subject, u.newSalt);
        xs[4] = _configContext(a.addr, un + 1, u.op, u.index, subject, u.newSalt);
        xs[5] = _configContext(a.addr, un, u.op == REPLACE ? ADD : REPLACE, u.index, subject, u.newSalt);
        xs[6] = _configContext(a.addr, un, u.op, u.index + 1, subject, u.newSalt);
        xs[7] = _configContext(a.addr, un, u.op, u.index, subject ^ bytes32(uint256(1)), u.newSalt);
        xs[8] = _configContext(a.addr, un, u.op, u.index, subject, u.newSalt ^ bytes32(uint256(1)));
        xs[9].account = a.addr;
        xs[9].vote = _spendVoteOf(a.addr);
        xs[9].structHash = _spendStructOf(a.addr);
        if (unwrapped) {
            bytes32 structHash = CurveRef.configStructHash(un, u.op, u.index, subject, u.newSalt);
            xs[10].account = a.addr;
            xs[10].vote = VoteOp(structHash, configVoteBody(un, u.op, u.index, subject, u.newSalt));
            xs[10].structHash = structHash;
            xs[10].raw = true;
        }
    }

    /// @notice The signing context of a CONFIG operation with these fields on `account`.
    function _configContext(address account, uint16 un, uint8 op, uint8 index, bytes32 subject, bytes32 newSalt)
        internal
        pure
        returns (SignContext memory x)
    {
        x.account = account;
        x.vote = configVoteOp(account, un, op, index, subject, newSalt);
        x.structHash = CurveRef.configStructHash(un, op, index, subject, newSalt);
    }

    /// @notice The vote of a spend without calls by `account` at its current nonce.
    function _spendVoteOf(address account) internal view returns (VoteOp memory) {
        bytes32 callsHash = GlauxRef.callsHash(CurveOps.noCalls());
        return spendVoteOp(account, block.chainid, _nonce(account), DEFAULT_VALID_UNTIL, callsHash);
    }

    /// @notice The struct hash of a spend without calls by `account` at its current nonce.
    function _spendStructOf(address account) internal view returns (bytes32) {
        bytes32 callsHash = GlauxRef.callsHash(CurveOps.noCalls());
        return CurveRef.spendStructHash(block.chainid, _nonce(account), DEFAULT_VALID_UNTIL, callsHash);
    }

    function _checkReplay(Base memory b) internal {
        ChangeRequest memory q = _copyReq(b.q);
        q.newKind = b.a.kinds[q.index];
        q.newSk = b.a.sks[q.index];
        // The client picks a fresh salt; reusing it here is what lets a literal replay reach the digest check.
        q.newSalt = b.a.salt;
        ConfigOp memory op = _change(b.a, q);
        assertEq(op.next.c, b.a.c, "setup: the change does not keep the commitment");
        bytes memory data = CurveOps.encodeConfig(op);
        _applyNow(b.a.addr, op, 0);
        _rejects(b.a.addr, data, errBadAuth());
    }

    function _checkReplacedSigner(Base memory b) internal {
        uint8 j = b.q.index;
        ConfigOp memory first = _build(b);
        _applyNow(b.a.addr, first, 0);
        (ConfigOp memory op, uint256 pos) = _blockSignedBy(first.next, j, b.rotation);
        _appliesOp(b.a.addr, op, 0);
        _setSig(op, pos, _seatSig(b.a.sks[j], b.a.addr, op, pos));
        _rejectsOp(b.a.addr, op, errBadAuth());
    }

    /// @notice A valid REPLACE on `next` signed by slot `j` and the slot after it, of a third slot; `pos` is the
    /// signature position of slot `j`.
    function _blockSignedBy(Acct memory next, uint8 j, uint256 r) internal view returns (ConfigOp memory, uint256) {
        uint8 partner = uint8((j + 1) % next.n);
        uint8 i0 = j < partner ? j : partner;
        uint8 i1 = j < partner ? partner : j;
        ChangeRequest memory q = _request(next, REPLACE, i0, i1, r);
        q.index = uint8((j + 2) % next.n);
        return (_change(next, q), i0 == j ? 0 : 1);
    }

    function _checkFlags(Base memory b) internal {
        uint8[3] memory flags = [uint8(0x00), 0x01, 0x04];
        for (uint256 pos = 0; pos < 2; pos++) {
            for (uint256 f = 0; f < flags.length; f++) {
                ConfigOp memory op = _build(b);
                if (_kindAt(op, pos) != KIND_P256_WEBAUTHN) break;
                _hit();
                _setSig(
                    op, pos, _webauthnWithFlags(b.a.sks[_slotAt(op, pos)], _seatMessage(b.a.addr, op, pos), flags[f])
                );
                _rejectsOp(b.a.addr, op, errBadAuth());
            }
        }
    }

    function _checkEnvelope(Base memory b) internal {
        for (uint256 pos = 0; pos < 2; pos++) {
            ConfigOp memory probe = _build(b);
            uint8 kind = _kindAt(probe, pos);
            if (kind != KIND_SECP256K1_RAW && kind != KIND_SECP256K1_EIP712) continue;
            _hit();
            uint256 sk = b.a.sks[_slotAt(probe, pos)];
            _rejectsWithSig(b, pos, _secpForms(sk, b.a.addr, probe, pos, kind));
        }
    }

    /// @notice Wrong-form signatures by the right secret over the right seat vote of `op` at position `pos`: for kind 4
    /// the readable vote in the domain of another account and of the implementation, the readable vote struct hash
    /// signed raw, and the kind 3 form of the vote; for kind 3 the readable kind 4 form of the vote for `account`.
    function _secpForms(uint256 sk, address account, ConfigOp memory op, uint256 pos, uint8 kind)
        internal
        pure
        returns (ESig[] memory forms)
    {
        VoteOp memory t = CurveOps.configVote(account, op);
        bytes32 structHash = openingVoteStructHash(t, op.u.opening, pos);
        if (kind == KIND_SECP256K1_EIP712) {
            forms = new ESig[](4);
            forms[0] = CurveSigner.signTyped(sk, OTHER_ACCOUNT, structHash);
            forms[1] = CurveSigner.signTyped(sk, IMPL, structHash);
            forms[2] = CurveSigner.secpRawSig(sk, structHash);
            forms[3] = CurveSigner.secpRawSig(sk, openingVote(account, t.digest, op.u.opening, pos));
        } else {
            forms = new ESig[](1);
            forms[0] = CurveSigner.signTyped(sk, account, structHash);
        }
    }

    function _rejectsWithSig(Base memory b, uint256 pos, ESig[] memory forms) internal {
        for (uint256 i = 0; i < forms.length; i++) {
            ConfigOp memory op = _build(b);
            _setSig(op, pos, forms[i]);
            _rejectsOp(b.a.addr, op, errBadAuth());
        }
    }

    function _checkHighS(Base memory b) internal {
        ConfigOp memory op = _build(b);
        bool flipped;
        if (_isP256(op.u.opening.kind0)) {
            op.u.sig0 = CurveSigner.flipS(op.u.sig0);
            flipped = true;
        }
        if (_isP256(op.u.opening.kind1)) {
            op.u.sig1 = CurveSigner.flipS(op.u.sig1);
            flipped = true;
        }
        if (op.u.op != REMOVE && _isP256(op.u.newKind)) {
            op.u.newSig = CurveSigner.flipS(op.u.newSig);
            flipped = true;
        }
        if (!flipped) return;
        _hit();
        _appliesOp(b.a.addr, op, _value(b));
    }

    function _checkPossessionKey(Base memory b) internal {
        uint256[2] memory sks = [_intruder(b, 2), b.a.sks[b.q.i0]];
        for (uint256 i = 0; i < sks.length; i++) {
            ConfigOp memory op = _build(b);
            op.u.newSig = CurveOps.signCandidate(b.a.addr, op, op.u.newKind, sks[i]);
            _rejectsOp(b.a.addr, op, errBadAuth());
        }
    }

    /// @notice The possession signature by the right secret on the struct of another salt, another updateNonce,
    /// another account or a spend.
    function _checkPossessionDigest(Base memory b) internal {
        ConfigOp memory probe = _build(b);
        EUpdate memory u = probe.u;
        uint16 un = probe.updateNonce;
        address[4] memory accounts = [b.a.addr, b.a.addr, OTHER_ACCOUNT, b.a.addr];
        bytes32[4] memory structs = [
            CurveRef.configStructHash(un, u.op, u.index, probe.subject, u.newSalt ^ bytes32(uint256(1))),
            CurveRef.configStructHash(un + 1, u.op, u.index, probe.subject, u.newSalt),
            CurveOps.configStructOf(probe),
            _spendStructOf(b.a.addr)
        ];
        for (uint256 i = 0; i < structs.length; i++) {
            ConfigOp memory op = _build(b);
            op.u.newSig = CurveSigner.signStruct(op.u.newKind, op.newSk, accounts[i], structs[i]);
            _rejectsOp(b.a.addr, op, errBadAuth());
        }
    }

    /// @notice Wrong-form possession signatures by the right secret on the right struct: WebAuthn without UP or UV;
    /// for kind 4 the domain of another account and of the implementation, the struct hash signed raw and the kind 3
    /// form; for kind 3 the kind 4 form.
    function _checkPossessionForm(Base memory b) internal {
        ConfigOp memory probe = _build(b);
        uint8 kind = probe.u.newKind;
        uint256 sk = probe.newSk;
        bytes32 d = probe.digest;
        bytes32 structHash = CurveOps.configStructOf(probe);
        _rejectsWithPossession(b, _withRS(probe.u.newSig, 0, 0));
        if (kind == KIND_P256_WEBAUTHN) {
            _rejectsWithPossession(b, _webauthnWithFlags(sk, d, 0x00));
            _rejectsWithPossession(b, _webauthnWithFlags(sk, d, 0x01));
            _rejectsWithPossession(b, _webauthnWithFlags(sk, d, 0x04));
        } else if (kind == KIND_SECP256K1_EIP712) {
            _rejectsWithPossession(b, CurveSigner.signTyped(sk, OTHER_ACCOUNT, structHash));
            _rejectsWithPossession(b, CurveSigner.signTyped(sk, IMPL, structHash));
            _rejectsWithPossession(b, CurveSigner.secpRawSig(sk, structHash));
            _rejectsWithPossession(b, CurveSigner.secpRawSig(sk, d));
        } else if (kind == KIND_SECP256K1_RAW) {
            _rejectsWithPossession(b, CurveSigner.signTyped(sk, b.a.addr, structHash));
        }
    }

    function _rejectsWithPossession(Base memory b, ESig memory s) internal {
        ConfigOp memory op = _build(b);
        op.u.newSig = s;
        _rejectsOp(b.a.addr, op, errBadAuth());
    }
}

/// @notice CONFIG step 13: the end of calldata, checked by `config` after applyUpdate.
contract ConfigEndStepsTest is ConfigStepsBase {
    // CONFIG 13 BadEncoding;; end-of-calldata rule (every operation enforces end == calldatasize). One byte
    // 0x00 or 0xff, or two bytes, after a block whose signatures are all valid: steps 1-12 pass. A conforming account
    // may emit KeyChanged inside applyUpdate before this check reverts (spec 7.4); the rejection is proven by the
    // exact revert data, unchanged STATE_SLOT and PQ_ROOT_SLOT, no kept storage write, and unchanged C.4 state.
    function test_CONFIG_13_badEncoding_trailingBytes() public {
        _forEachOp("trailing", true, _checkTrailing);
    }

    // CONFIG 13 BadEncoding; on accounts without a PQ reserve.
    function test_CONFIG_13_badEncoding_trailingBytesWithoutReserve() public {
        _forEachOp("trailing no reserve", false, _checkTrailing);
    }

    function _checkTrailing(Base memory b) internal {
        bytes memory data = CurveOps.encodeConfig(_build(b));
        _rejects(b.a.addr, CurveOps.appendByte(data, 0x00), errBadEncoding());
        _rejects(b.a.addr, CurveOps.appendByte(data, 0xff), errBadEncoding());
        _rejects(b.a.addr, CurveOps.appendByte(CurveOps.appendByte(data, 0x01), 0x00), errBadEncoding());
    }
}

/// @notice CONFIG rows of INIT_RESERVE (op 4): step 7 (j == 0), 8a-8g, 10b, 12b, 13 and 14, one negative per cause
/// on every op 4 base (n = 3 and n = 4, every rotation and signing pair, accounts with no fingerprint and with one).
/// The rows shared with the curve ops (1-6, 10, 11) run on op 4 through the defect sweeps of the other contracts.
contract ConfigInitReserveStepsTest is ConfigStepsBase {
    // CONFIG 14 (op 4); I-07 (INIT_RESERVE writes STATE_SLOT and PQ_ROOT_SLOT);. Control of every op 4
    // negative of this file: STATE_SLOT and PQ_ROOT_SLOT written and nothing else, PqChanged then KeyChanged.
    function test_CONFIG_14_initReserveAppliesOnEveryPairAndRotation() public {
        _forEachReserveBase("control", _checkReserveApplies);
        _assertApplied("no op 4 base");
    }

    // CONFIG 4 BadEncoding (op 0 on an op 4 block);.
    function test_CONFIG_4_badEncoding_opZeroOnInitReserve() public {
        _sweepReserveDefect("op zero", Defect.OpZero);
    }

    // CONFIG 7 BadEncoding; (INIT_RESERVE j == 0): index 1, re-signed (the index is signed).
    function test_CONFIG_7_badEncoding_initReserveIndexBreach() public {
        _sweepReserveDefect("index", Defect.IndexBreach);
    }

    // CONFIG 8a BadEncoding; (R1 on PqOpeningOld): the calldata ends one byte before the end of PqOpeningOld.
    function test_CONFIG_8a_badEncoding_oldOpeningOneByteShort() public {
        _sweepReserveDefect("old opening cut", Defect.OldOpeningCut);
    }

    // CONFIG 8b BadEncoding; (R1 on newKeyIds): the calldata ends one byte before the end of newKeyIds.
    function test_CONFIG_8b_badEncoding_newKeyIdsOneByteShort() public {
        _sweepReserveDefect("new ids cut", Defect.NewIdsCut);
    }

    // CONFIG 8c BadConfig: PqOpeningOld is canonical but opens another root (epoch + 1 with one fingerprint; one
    // foreign fingerprint at epoch 1 on the zero vector); re-signed, so only root(P) == pqRoot fails.
    function test_CONFIG_8c_badConfig_oldOpeningOtherRoot() public {
        _sweepReserveDefect("old opening root", Defect.OldOpeningRoot);
    }

    // CONFIG 8d BadConfig; S-17 and I-04 (op 4 only from fewer than two fingerprints): V with two, three or four
    // fingerprints, and V with the same fingerprint twice. W keeps V and adds a fresh fingerprint where a position is
    // free; the block is re-signed, so only the rule of 8d fails.
    function test_CONFIG_8d_badConfig_initReserveOnTwoOrMoreFingerprints() public {
        for (uint256 r = 0; r < ROTATIONS; r++) {
            for (uint8 n = 3; n <= 4; n++) {
                _expectReserveOnVector(n, r, 2, false);
                _expectReserveOnVector(n, r, 3, false);
                _expectReserveOnVector(n, r, 4, false);
                _expectReserveOnVector(n, r, 2, true);
            }
        }
    }

    // CONFIG 8e BadConfig; S-17 (add-only): W moves the existing fingerprint to another value; re-signed.
    function test_CONFIG_8e_badConfig_existingFingerprintMoved() public {
        _sweepReserveDefect("moved", Defect.NotSuperset);
    }

    // CONFIG 8f BadConfig; S-17 (an op 4 must add a fingerprint): W = V, re-signed, no proof.
    function test_CONFIG_8f_badConfig_initReserveAddsNothing() public {
        _sweepReserveDefect("adds nothing", Defect.NoAddition);
    }

    // CONFIG 8g Overflow: an account with one fingerprint at epoch 2^32 - 1; the block is otherwise valid. The
    // control: from epoch 2^32 - 2 the same block applies and reaches epoch 2^32 - 1.
    function test_CONFIG_8g_overflow_initReserveAtLastEpoch() public {
        for (uint256 r = 0; r < ROTATIONS; r++) {
            for (uint8 n = 3; n <= 4; n++) {
                uint256 m = _memMark();
                Acct memory top = _epochAcct(n, r, EPOCH_TOP);
                (uint8 i0, uint8 i1) = _pairAt(n, r % _pairCount(n));
                _rejects(
                    top.addr,
                    ReserveOps.encode(_reserveOpOf(_baseOf(top, INIT_RESERVE, i0, i1, r), Defect.None, Defect.None)),
                    errOverflow()
                );
                Acct memory below = _epochAcct(n, r, EPOCH_TOP - 1);
                ReserveOp memory last = _reserveOpOf(_baseOf(below, INIT_RESERVE, i0, i1, r), Defect.None, Defect.None);
                assertEq(uint256(last.newEpoch), uint256(EPOCH_TOP), "setup: new epoch");
                _appliesReserveOp(below.addr, last, VALUE);
                _memRelease(m);
            }
        }
    }

    // CONFIG 10b BadEncoding; (ReserveProofs(A) read exactly): the calldata ends one byte before the end of
    // the last proof.
    function test_CONFIG_10b_badEncoding_lastProofOneByteShort() public {
        _sweepReserveDefect("proof cut", Defect.ProofCut);
    }

    // CONFIG 12b BadAuth: the first signature byte of the first proof flipped; steps 1-11 pass.
    function test_CONFIG_12b_badAuth_proofSignatureFlipped() public {
        _sweepReserveDefect("bad proof", Defect.BadProof);
    }

    // CONFIG 13 BadEncoding;; constraint 2026-11-13 (b) (end == calldatasize for every operation, op 4
    // included): one byte after a valid op 4 block, after the proofs of 12b.
    function test_CONFIG_13_badEncoding_trailingByteAfterInitReserveProofs() public {
        _sweepReserveDefect("trailing", Defect.Trailing);
    }

    function _checkReserveApplies(Base memory b) internal {
        _hit();
        _applies(b, _value(b) == 0 ? VALUE : 0);
    }

    /// @notice `check` on every op 4 base: n = 3 and n = 4, with one fingerprint and with none.
    function _forEachReserveBase(bytes32 tag, function(Base memory) internal check) internal {
        for (uint256 k = 0; k < 4; k++) {
            uint8 n = k % 2 == 0 ? uint8(3) : uint8(4);
            Base[] memory bs = _bases(keccak256(abi.encode(tag, k)), INIT_RESERVE, n, k < 2);
            for (uint256 i = 0; i < bs.length; i++) {
                uint256 m = _memMark();
                check(bs[i]);
                _memRelease(m);
            }
        }
    }

    /// @notice Defect `d` alone on every op 4 base where it fits (with a control per account); asserts it ran.
    function _sweepReserveDefect(bytes32 tag, Defect d) internal {
        Pair memory p = Pair(d, Defect.None, _err(d));
        _sweepReserveOps(tag, true, p);
        _sweepReserveOps(keccak256(abi.encode(tag, "other")), false, p);
        _assertApplied("no op 4 base for the defect");
    }

    /// @notice An account of rotation `r` whose vector holds `m` fingerprints (positions 0.. m - 1) at epoch 1, or
    /// with `twice` the same fingerprint at positions 0 and 1; the op 4 block of a moving pair keeps V and adds a
    /// fresh fingerprint at the first free position (none when m = 4). BadConfig at step 8d.
    function _expectReserveOnVector(uint8 n, uint256 r, uint256 m, bool twice) internal {
        uint256 mark = _memMark();
        bytes32 seed = keccak256(abi.encode(SEED, "two or more", n, r, m, twice));
        AccountSpec memory s = CurveModel.defaultSpec(seed, n, _kinds(r));
        s.pqEpoch = 1;
        for (uint256 i = 0; i < 4; i++) {
            s.keyIds[i] = i < m ? ReserveRef.keyIdOf(ReserveRef.slhPk(seed, i)) : bytes32(0);
        }
        if (twice) s.keyIds[1] = s.keyIds[0];
        Acct memory a = _createSeeded(s);
        (uint8 i0, uint8 i1) = _pairAt(n, (r + m) % _pairCount(n));
        ChangeRequest memory q = CurveOps.request(INIT_RESERVE, i0, i1, 0);
        q.newSalt = keccak256(abi.encode(seed, "new salt"));
        uint8 mask = m < 4 ? uint8(1 << m) : uint8(0);
        ReserveOp memory op = _reserveOpOf(Base(a, q, r, mask), Defect.None, Defect.None);
        _rejects(a.addr, ReserveOps.encode(op), errBadConfig());
        _memRelease(mark);
    }

    /// @notice A seeded account of rotation `r` with one fingerprint at position (r + 1) mod 4 and epoch `epoch`.
    function _epochAcct(uint8 n, uint256 r, uint32 epoch) internal returns (Acct memory) {
        bytes32 seed = keccak256(abi.encode(SEED, "epoch", n, r, epoch));
        AccountSpec memory s = CurveModel.defaultSpec(seed, n, _kinds(r));
        s.pqEpoch = epoch;
        s.keyIds[0] = 0;
        s.keyIds[1] = 0;
        s.keyIds[(r + 1) % 4] = ReserveRef.keyIdOf(ReserveRef.slhPk(seed, r));
        return _createSeeded(s);
    }
}

/// @notice Two-input order tests: the account follows the CONFIG order. Each test pairs two defects whose expected
/// error would change if the order were wrong, in three forms on the same base: the first alone (its own error), the
/// second alone (its own error), and both (the error of the earlier step).
contract ConfigOrderTest is ConfigStepsBase {
    /// @dev A null-address slot `z` (never a signer), the signing pair, and the op and index of the change.
    struct NullCase {
        uint8 n;
        uint8[4] kinds;
        uint8 z;
        uint8 i0;
        uint8 i1;
        uint8 op;
        uint8 index;
    }

    // Order pair "X mismatch + bad index"; (BadEncoding or BadConfig resolved by order). Step 5
    // (oldSalt, BadConfig) runs before step 7 (index rule, BadEncoding): REPLACE with index n, ADD and REMOVE with
    // index 0, then ADD on four slots and REMOVE on three, where the op breaks the rule at its only index.
    function test_CONFIG_order_5over7_oldSaltMismatchAndIndexBreach() public {
        _sweepPair("x and index", true, Defect.OldSalt, Defect.IndexBreach, errBadConfig());
        _sweepPair("x and index no reserve", false, Defect.OldSalt, Defect.IndexBreach, errBadConfig());
        _oldSaltOverWrongSize(ADD, 4);
        _oldSaltOverWrongSize(REMOVE, 3);
    }

    // Order pair "bad commitment + op 0". Step 3 (commitment, BadConfig) runs before step 4 (op
    // domain, BadEncoding).
    function test_CONFIG_order_3over4_commitmentMismatchAndOpZero() public {
        _sweepPair("commitment and op", true, Defect.Commitment, Defect.OpZero, errBadConfig());
    }

    // Order pair "Duplicate + updateNonce max". Step 9 (Duplicate) runs before step 10 (Overflow).
    function test_CONFIG_order_9over10_duplicateAndUpdateNonceMax() public {
        _sweepPair("duplicate and max", true, Defect.Duplicate, Defect.UpdateNonceMax, errDuplicate());
    }

    // Order pair "invalid signatures + trailing byte"; end-of-calldata rule. Step 11 (BadAuth) runs
    // before step 13 (end of calldata, BadEncoding), which config checks only after applyUpdate.
    function test_CONFIG_order_11over13_badSignatureAndTrailingByte() public {
        _sweepPair("signature and trailing", true, Defect.BadSig, Defect.Trailing, errBadAuth());
    }

    // Order pair; end-of-calldata rule. Step 12 (possession, BadAuth) runs before step 13.
    function test_CONFIG_order_12over13_badPossessionAndTrailingByte() public {
        _sweepPair("possession and trailing", true, Defect.BadPossession, Defect.Trailing, errBadAuth());
    }

    // Order pair "bad state + anything"; PD-05 (the state guard runs before any field is read).
    // LOCK on, against every later defect: BadState whatever else is wrong.
    function test_CONFIG_order_1overAll_lockAndEveryLaterDefect() public {
        _stateFirstOps("lock first", Defect.Lock);
    }

    // Order pair "bad state + anything"; PD-05. MODE_PQ on.
    function test_CONFIG_order_1overAll_modePqAndEveryLaterDefect() public {
        _stateFirstOps("mode pq first", Defect.ModePq);
    }

    // NoModule takes precedence over every later configuration defect (spec §8.1).
    function test_CONFIG_order_1overAll_upgradedAndEveryLaterDefect() public {
        _stateFirstOps("upgraded first", Defect.Upgraded);
    }

    // Order pair "bad state + anything"; PD-05. ANCHORED off.
    function test_CONFIG_order_2overAll_anchoredOffAndEveryLaterDefect() public {
        _stateFirstOps("anchored first", Defect.Unanchored);
    }

    // CONFIG 3 internal order: the opening grammar (BadEncoding) is read before the commitment is checked.
    function test_CONFIG_order_3_openingGrammarOverCommitment() public {
        _sweepPair("opening and commitment", true, Defect.Commitment, Defect.TruncatedOpening, errBadEncoding());
    }

    // CONFIG 3 internal order: the commitment (BadConfig) is checked before the two CurveSig are parsed.
    function test_CONFIG_order_3_commitmentOverSignatureGrammar() public {
        _sweepPair("commitment and sig cut", true, Defect.Commitment, Defect.TruncatedSig, errBadConfig());
    }

    // Step 4 (op, BadEncoding) runs before step 5 (X, BadConfig).
    function test_CONFIG_order_4over5_opZeroAndOldSaltMismatch() public {
        _sweepPair("op and x", true, Defect.OpZero, Defect.OldSalt, errBadEncoding());
    }

    // Step 4 (R1 on newSalt, BadEncoding) runs before step 5: all fixed fields are read before X is checked.
    function test_CONFIG_order_4over5_truncatedNewSaltAndOldSaltMismatch() public {
        _sweepPair("cut salt and x", true, Defect.TruncatedFixed, Defect.OldSalt, errBadEncoding());
    }

    // Step 5 (BadConfig) runs before step 9 (R1 on the candidate tail, BadEncoding): REPLACE or ADD with a wrong X
    // and a truncated tail.
    function test_CONFIG_order_5over9_oldSaltMismatchAndTruncatedTail() public {
        _sweepPair("x and tail", true, Defect.OldSalt, Defect.TruncatedTail, errBadConfig());
    }

    // Step 5 (BadConfig) runs before step 10 (Overflow).
    function test_CONFIG_order_5over10_oldSaltMismatchAndUpdateNonceMax() public {
        _sweepPair("x and max", true, Defect.OldSalt, Defect.UpdateNonceMax, errBadConfig());
    }

    // Step 6 (stored root, BadConfig) runs before step 7 (index rule, BadEncoding).
    function test_CONFIG_order_6over7_storedRootAndIndexBreach() public {
        _sweepPair("root and index", true, Defect.ForeignRoot, Defect.IndexBreach, errBadConfig());
    }

    // Step 7 (index rule, BadEncoding) runs before step 9 (Duplicate).
    function test_CONFIG_order_7over9_indexBreachAndDuplicate() public {
        _sweepPair("index and duplicate", true, Defect.IndexBreach, Defect.Duplicate, errBadEncoding());
    }

    // Step 7 (index rule, BadEncoding) runs before step 9 (null candidate, BadConfig).
    function test_CONFIG_order_7over9_indexBreachAndNullCandidate() public {
        _sweepPair("index and null", true, Defect.IndexBreach, Defect.NullSecp, errBadEncoding());
    }

    // CONFIG 9 internal order: newKey and the possession signature are parsed (BadEncoding) before the null
    // address is refused (BadConfig). CONFIG row 9, lists "newKey and possession signature (R1, R2)
    // else BadEncoding" before "newKind in {3,4} => newKey != 0 else BadConfig", and spec 7.4 parses newKind,
    // newKey and possessionSig before `require newKey != 0`. Spec 5.2 ("BadConfig before the proof of possession")
    // places the null check before the possession is verified at row 12, not before it is parsed.
    function test_CONFIG_order_9_candidateGrammarOverNullCheck() public {
        _sweepPair("null and tail cut", true, Defect.NullSecp, Defect.TruncatedTail, errBadEncoding());
    }

    // CONFIG 9 internal order: the null address (BadConfig) is refused before Duplicate. The account holds the
    // null address of kind 3 or 4 in a slot that never signs; the null candidate of that kind is also a duplicate.
    function test_CONFIG_order_9_nullCandidateOverDuplicate() public {
        _nullOverDuplicate(NullCase(3, [uint8(1), 3, 2, 0], 1, 0, 2, REPLACE, 0));
        _nullOverDuplicate(NullCase(3, [uint8(1), 3, 2, 0], 1, 0, 2, ADD, 3));
        _nullOverDuplicate(NullCase(4, [uint8(2), 1, 3, 4], 3, 0, 1, REPLACE, 2));
        _nullOverDuplicate(NullCase(4, [uint8(4), 2, 1, 3], 0, 1, 3, REPLACE, 2));
    }

    // Step 9 (Duplicate) runs before step 11 (BadAuth).
    function test_CONFIG_order_9over11_duplicateAndBadSignature() public {
        _sweepPair("duplicate and signature", true, Defect.Duplicate, Defect.BadSig, errDuplicate());
    }

    // Step 10 (Overflow) runs before step 11 (BadAuth): the bound is checked before any signature.
    function test_CONFIG_order_10over11_updateNonceMaxAndBadSignature() public {
        _sweepPair("max and signature", true, Defect.UpdateNonceMax, Defect.BadSig, errOverflow());
    }

    // Step 10 (Overflow) runs before step 12 (possession).
    function test_CONFIG_order_10over12_updateNonceMaxAndBadPossession() public {
        _sweepPair("max and possession", true, Defect.UpdateNonceMax, Defect.BadPossession, errOverflow());
    }

    // Step 10 (Overflow) runs before step 13 (end of calldata).
    function test_CONFIG_order_10over13_updateNonceMaxAndTrailingByte() public {
        _sweepPair("max and trailing", true, Defect.UpdateNonceMax, Defect.Trailing, errOverflow());
    }

    // PD-03 (equal keys checked just before the signatures): step 10 (Overflow) runs before step 11 (BadAuth).
    function test_CONFIG_order_10over11_updateNonceMaxAndEqualKeys() public {
        _equalKeysAgainst(Defect.UpdateNonceMax, errOverflow());
    }

    // PD-03: step 9 (Duplicate) runs before the equal-key check of step 11.
    function test_CONFIG_order_9over11_duplicateAndEqualKeys() public {
        _equalKeysAgainst(Defect.Duplicate, errDuplicate());
    }

    // PD-03; end-of-calldata rule: the equal-key check of step 11 (BadAuth) runs before step 13.
    function test_CONFIG_order_11over13_equalKeysAndTrailingByte() public {
        _equalKeysAgainst(Defect.Trailing, errBadAuth());
    }

    // ------------------------------------------------------------------- op 4 (order 7, 8a-8g, 10, 10b, 11, 12b, 13)
    // Each pair runs on every op 4 base where both defects fit, in its three forms.

    // Step 5 (X, BadConfig) runs before step 8a (PqOpeningOld, BadEncoding).
    function test_CONFIG_order_5over8a_oldSaltMismatchAndOldOpeningCut() public {
        _reservePair("x and old opening", Defect.OldSalt, Defect.OldOpeningCut, errBadConfig());
    }

    // Step 6 (stored root, BadConfig) runs before step 8a (BadEncoding).
    function test_CONFIG_order_6over8a_storedRootAndOldOpeningCut() public {
        _reservePair("root and old opening", Defect.ForeignRoot, Defect.OldOpeningCut, errBadConfig());
    }

    // Step 7 (INIT_RESERVE j == 0, BadEncoding) runs before step 8e (BadConfig).
    function test_CONFIG_order_7over8e_indexBreachAndFingerprintMoved() public {
        _reservePair("index and moved", Defect.IndexBreach, Defect.NotSuperset, errBadEncoding());
    }

    // Step 7 (BadEncoding) runs before step 8f (BadConfig).
    function test_CONFIG_order_7over8f_indexBreachAndNothingAdded() public {
        _reservePair("index and nothing", Defect.IndexBreach, Defect.NoAddition, errBadEncoding());
    }

    // Step 8 internal order: newKeyIds is read (8b, BadEncoding) before the opening root is compared (8c, BadConfig).
    function test_CONFIG_order_8bover8c_newKeyIdsCutAndOldOpeningRoot() public {
        _reservePair("new ids and root", Defect.NewIdsCut, Defect.OldOpeningRoot, errBadEncoding());
    }

    // Step 8a (BadEncoding) runs before step 10 (Overflow).
    function test_CONFIG_order_8aover10_oldOpeningCutAndUpdateNonceMax() public {
        _reservePair("old opening and max", Defect.OldOpeningCut, Defect.UpdateNonceMax, errBadEncoding());
    }

    // Step 8c (BadConfig) runs before step 10 (Overflow).
    function test_CONFIG_order_8cover10_oldOpeningRootAndUpdateNonceMax() public {
        _reservePair("root and max", Defect.OldOpeningRoot, Defect.UpdateNonceMax, errBadConfig());
    }

    // Step 8f (BadConfig) runs before step 10 (Overflow).
    function test_CONFIG_order_8fover10_nothingAddedAndUpdateNonceMax() public {
        _reservePair("nothing and max", Defect.NoAddition, Defect.UpdateNonceMax, errBadConfig());
    }

    // Step 10 (Overflow) runs before step 10b (BadEncoding).
    function test_CONFIG_order_10over10b_updateNonceMaxAndLastProofCut() public {
        _reservePair("max and proof cut", Defect.UpdateNonceMax, Defect.ProofCut, errOverflow());
    }

    // Step 10 (Overflow) runs before step 12b (BadAuth).
    function test_CONFIG_order_10over12b_updateNonceMaxAndFlippedProof() public {
        _reservePair("max and proof", Defect.UpdateNonceMax, Defect.BadProof, errOverflow());
    }

    // Step 10b (BadEncoding) runs before step 11 (BadAuth): the proofs are read before the curve signatures.
    function test_CONFIG_order_10bover11_lastProofCutAndBadSignature() public {
        _reservePair("proof cut and signature", Defect.ProofCut, Defect.BadSig, errBadEncoding());
    }

    // Step 12b (BadAuth) runs before step 13 (end of calldata, BadEncoding); constraint 2026-11-13 (b).
    function test_CONFIG_order_12bover13_flippedProofAndTrailingByte() public {
        _reservePair("proof and trailing", Defect.BadProof, Defect.Trailing, errBadAuth());
    }

    /// @notice The pair on every op 4 base of both account kinds; asserts it ran.
    function _reservePair(bytes32 tag, Defect first, Defect second, bytes memory errBoth) internal {
        Pair memory p = Pair(first, second, errBoth);
        _sweepReserveOps(tag, true, p);
        _sweepReserveOps(keccak256(abi.encode(tag, "other")), false, p);
        _assertApplied("no op 4 base for the pair");
    }

    /// @notice Blocks whose op does not fit the account at index 3 (ADD on four slots, REMOVE on three), every
    /// rotation and pair: alone the index rule gives BadEncoding, with oldSalt changed BadConfig. The oldSalt alone on
    /// fitting blocks is in the sweeps of the same test. These blocks never apply, so they get no step 14 control.
    function _oldSaltOverWrongSize(uint8 op, uint8 n) internal {
        Base[] memory bs = _bases("x and size", op, n, true);
        for (uint256 i = 0; i < bs.length; i++) {
            uint256 m = _memMark();
            _expectCase(bs[i], Defect.None, Defect.None, errBadEncoding());
            _expectCase(bs[i], Defect.OldSalt, Defect.None, errBadConfig());
            _memRelease(m);
        }
    }

    function _stateFirstOps(bytes32 tag, Defect state) internal {
        _stateFirstOp(tag, REPLACE, 3, state);
        _stateFirstOp(tag, REPLACE, 4, state);
        _stateFirstOp(tag, ADD, 3, state);
        _stateFirstOp(tag, REMOVE, 4, state);
        _stateFirstOp(tag, INIT_RESERVE, 3, state);
        _stateFirstOp(tag, INIT_RESERVE, 4, state);
    }

    /// @dev Op 4 samples alternate between an account with one fingerprint (n = 3) and none (n = 4).
    function _stateFirstOp(bytes32 tag, uint8 op, uint8 n, Defect state) internal {
        Base[] memory bs = _sampled(tag, op, n, op != INIT_RESERVE || n == 3);
        for (uint256 i = 0; i < bs.length; i++) {
            uint256 m = _memMark();
            _applies(bs[i], _value(bs[i]));
            _stateFirstBase(bs[i], op, state);
            _memRelease(m);
        }
    }

    /// @notice Check the state rejection alone, every later defect alone, and the precedence of the state rejection.
    function _stateFirstBase(Base memory b, uint8 op, Defect state) internal {
        require(b.q.op == op, "setup: base op");
        Defect[23] memory later = [
            Defect.SelectorOnly,
            Defect.TruncatedOpening,
            Defect.Commitment,
            Defect.TruncatedSig,
            Defect.OpZero,
            Defect.TruncatedFixed,
            Defect.OldSalt,
            Defect.ForeignRoot,
            Defect.IndexBreach,
            Defect.TruncatedTail,
            Defect.NullSecp,
            Defect.Duplicate,
            Defect.UpdateNonceMax,
            Defect.BadSig,
            Defect.BadPossession,
            Defect.Trailing,
            Defect.OldOpeningCut,
            Defect.NewIdsCut,
            Defect.OldOpeningRoot,
            Defect.NotSuperset,
            Defect.NoAddition,
            Defect.ProofCut,
            Defect.BadProof
        ];
        bytes memory stateError = _err(state);
        _expectCase(b, state, Defect.None, stateError);
        for (uint256 k = 0; k < later.length; k++) {
            if (!_fits(b, later[k])) continue;
            _expectCase(b, Defect.None, later[k], _err(later[k]));
            _expectCase(b, state, later[k], stateError);
        }
    }

    /// @notice On every equal-key case: the equal keys alone (BadAuth), `other` alone on an account of the same
    /// shape with distinct keys (its own error), and both (`errBoth`).
    function _equalKeysAgainst(Defect other, bytes memory errBoth) internal {
        KeyCase[] memory cs = _equalKeyCases();
        for (uint256 k = 0; k < cs.length; k++) {
            uint256 m = _memMark();
            Base memory equal = _keyCaseBase(_equalKeyAcct(cs[k], keccak256(abi.encode("order", other, k))), cs[k], k);
            Base memory plain = _keyCaseBase(_plainAcct(cs[k], keccak256(abi.encode("plain", other, k))), cs[k], k);
            _applies(plain, 0);
            _expectCase(equal, Defect.None, Defect.None, errBadAuth());
            _expectCase(plain, other, Defect.None, _err(other));
            _expectCase(equal, other, Defect.None, errBoth);
            _memRelease(m);
        }
    }

    /// @notice A REPLACE of the slot after i1 with a fresh candidate, signed by the pair of `c`.
    function _keyCaseBase(Acct memory a, KeyCase memory c, uint256 k) internal pure returns (Base memory b) {
        b = Base(a, _request(a, REPLACE, c.i0, c.i1, k), k, 0);
        b.q.index = uint8((c.i1 + 1) % c.n);
    }

    /// @notice An account of the shape of `c` with four distinct secrets.
    function _plainAcct(KeyCase memory c, bytes32 tag) internal returns (Acct memory) {
        return _createSeeded(CurveModel.defaultSpec(keccak256(abi.encode(SEED, tag)), c.n, c.kinds));
    }

    /// @notice The null candidate of the other secp kind alone (BadConfig), a copy of signer i1 alone (Duplicate),
    /// and the null candidate of slot z's kind, which is null and a duplicate at once (BadConfig).
    function _nullOverDuplicate(NullCase memory c) internal {
        AccountSpec memory s = CurveModel.defaultSpec(keccak256(abi.encode(SEED, "null slot", c.n, c.z)), c.n, c.kinds);
        s.salt = keccak256(abi.encode(SEED, "null slot salt", c.op, c.index));
        Acct memory a = _createWithKey(s, c.z, new bytes(SECP_KEY_LEN));
        ChangeRequest memory q = _request(a, c.op, c.i0, c.i1, c.z);
        q.index = c.index;

        _rejectsOp(a.addr, _nullCandidate(a, q, _otherSecpKind(c.kinds[c.z])), errBadConfig());

        ChangeRequest memory dup = _copyReq(q);
        dup.newKind = a.kinds[c.i1];
        dup.newSk = a.sks[c.i1];
        _rejectsOp(a.addr, _change(a, dup), errDuplicate());

        ConfigOp memory both = _nullCandidate(a, q, c.kinds[c.z]);
        assertEq(both.subject, a.slotHashes[c.z], "setup: the null candidate is not a duplicate of slot z");
        _rejectsOp(a.addr, both, errBadConfig());
    }

    function _nullCandidate(Acct memory a, ChangeRequest memory q, uint8 kind)
        internal
        view
        returns (ConfigOp memory op)
    {
        ChangeRequest memory c = _copyReq(q);
        c.newKind = kind;
        op = _change(a, c);
        op.u.newKey = new bytes(SECP_KEY_LEN);
        CurveOps.signConfig(a, op);
    }

    function _otherSecpKind(uint8 kind) internal pure returns (uint8) {
        return kind == KIND_SECP256K1_RAW ? KIND_SECP256K1_EIP712 : KIND_SECP256K1_RAW;
    }
}
