// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// SLH budget: 4 real SLH verifications in setUp (birth 2, MIGRA k = 0 2), none in the tests and none in any call of
// the handler.

import {Vm} from "forge-std/Vm.sol";
import {console} from "forge-std/console.sol";
import {ModLockBase, ProbeCmd, probePayload, ML_SENTINEL, ML_STATE_SLOT, ML_ROOT_SLOT} from "./ModLockBase.sol";

/// @notice Handler of the campaign of I-12: each step sends one admitted forward (unknown selector, value 0, LOCK
/// clear, valid module) of depth 1 or 2. The probe module changes the state word with a mask drawn from the recorded
/// seed, over every field of the word: nonce, updateNonce, MODE_PQ, LOCK, ROTATED, UPGRADED, ANCHORED, the reserved
/// bits, commitmentHigh. The handler predicts the outcome from spec §5.10 alone and checks each frame
/// independently on the words it observes.
/// @dev It never reverts on a disagreement: it counts it, keeps the first message, and the invariant reads the
/// count. Each event of the fixtures is emitted in the frame that writes a counter (sentinel slot of the account,
/// slot 0 of the child), so on a rejected frame the counters stand for its events: the logs of vm.recordLogs hold
/// also the events of frames that a revert undid (forge 1.7.1), and are read only on accepted frames.
contract ModLockHandler {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    bytes32 public constant SEED = keccak256("modlock.campaign.seed.2026-11-30");
    /// @dev Bits that an accepted frame keeps: M = 0xfe00000000000000 and MODE_PQ, which is set after MIGRA and
    /// may only rise (spec §5.10).
    uint256 private constant KEPT = 0xff00000000000000;
    uint256 private constant PUBLISHED_SLOT = uint256(keccak256("glaux.account.published")) - 1;
    bytes32 private constant MODULE_RAN_TOPIC = keccak256("ModuleRan(uint256)");
    bytes32 private constant CHILD_RAN_TOPIC = keccak256("ChildRan(uint256)");

    address private immutable ACCOUNT;
    address private immutable CHILD;
    uint256 private immutable MODULE_SLOT;
    uint256 private immutable MODULE_HASH_SLOT;

    uint256 public accepted;
    uint256 public rejected;
    uint256 public violations;
    uint256 public steps;
    uint256 public nested;
    uint256 public caught;
    uint256 public propagated;
    uint256 public singleBit;
    string public firstViolation;
    uint256 private nonce;

    constructor(address account, address child, uint256 moduleSlot, uint256 moduleHashSlot) {
        ACCOUNT = account;
        CHILD = child;
        MODULE_SLOT = moduleSlot;
        MODULE_HASH_SLOT = moduleHashSlot;
    }

    function step(uint256 entropy) external {
        _step(uint256(keccak256(abi.encode(SEED, entropy, nonce++))));
    }

    /// @notice A mask over the fields of the word. One mask in four is a single bit in 56-63; of the others, about
    /// half touch only the free fields (nonce, updateNonce, commitmentHigh) and half also at least one bit in 56-63.
    function mask(uint256 r) public pure returns (uint256 m) {
        uint256 h = uint256(keccak256(abi.encode(r, "mask")));
        if ((h >> 4) & 3 == 0) return uint256(1) << (56 + (h >> 80) % 8);
        if (h & 1 != 0) m |= (h >> 8) & ((1 << 40) - 1);
        if (h & 2 != 0) m |= ((h >> 48) & 0xffff) << 40;
        if (h & 4 != 0) m |= uint256(keccak256(abi.encode(h))) << 64;
        if (h & 8 != 0) m |= (((h >> 64) & 0xff) | (uint256(1) << ((h >> 72) % 8))) << 56;
        if (m == 0) m = 1;
    }

    struct Pre {
        uint256 st;
        bytes32 root;
        bytes32 moduleWord;
        bytes32 moduleHash;
        bytes32 published;
        bytes32 sentinel;
        bytes32 childCount;
        uint256 balance;
        uint256 childBalance;
    }

    function _pre() private view returns (Pre memory p) {
        p.st = uint256(VM.load(ACCOUNT, bytes32(ML_STATE_SLOT)));
        p.root = VM.load(ACCOUNT, bytes32(ML_ROOT_SLOT));
        p.moduleWord = VM.load(ACCOUNT, bytes32(MODULE_SLOT));
        p.moduleHash = VM.load(ACCOUNT, bytes32(MODULE_HASH_SLOT));
        p.published = VM.load(ACCOUNT, bytes32(PUBLISHED_SLOT));
        p.sentinel = VM.load(ACCOUNT, ML_SENTINEL);
        p.childCount = VM.load(CHILD, bytes32(0));
        p.balance = ACCOUNT.balance;
        p.childBalance = CHILD.balance;
    }

    function _count(Vm.Log[] memory logs, address emitter, bytes32 topic) private pure returns (uint256 n) {
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter == emitter && logs[i].topics.length != 0 && logs[i].topics[0] == topic) n++;
        }
    }

    function _fail(string memory why) private {
        if (violations == 0) firstViolation = why;
        violations++;
    }

    function _check(bool ok, string memory why) private {
        if (!ok) _fail(why);
    }

    /// @dev Independent check of one surviving frame on the words observed at its two ends: each bit of M equal,
    /// bit 56 not falling.
    function _survivor(uint256 a, uint256 b, string memory where) private {
        for (uint256 bit = 57; bit < 64; bit++) {
            _check((a >> bit) & 1 == (b >> bit) & 1, string.concat(where, ": a bit of M changed in a surviving frame"));
        }
        _check((b >> 56) & 1 >= (a >> 56) & 1, string.concat(where, ": bit 56 fell in a surviving frame"));
        accepted++;
    }

    /// @dev A rejected frame: the slots, the counters (its events) and the balances of the account and of the child
    /// at the pre-state.
    function _samePre(Pre memory p, string memory where) private {
        Pre memory q = _pre();
        _check(q.st == p.st, string.concat(where, ": state word not at the pre-state"));
        _check(q.root == p.root, string.concat(where, ": PQ_ROOT_SLOT not at the pre-state"));
        _check(q.moduleWord == p.moduleWord && q.moduleHash == p.moduleHash, string.concat(where, ": module slots"));
        _check(q.published == p.published, string.concat(where, ": PUBLISHED_SLOT not at the pre-state"));
        _check(q.sentinel == p.sentinel, string.concat(where, ": sentinel not at the pre-state"));
        _check(q.childCount == p.childCount, string.concat(where, ": child storage not at the pre-state"));
        _check(q.balance == p.balance, string.concat(where, ": balance of the account not at the pre-state"));
        _check(q.childBalance == p.childBalance, string.concat(where, ": balance of the child not at the pre-state"));
    }

    /// @dev One step: what was drawn, what was sent and what came back.
    struct Step {
        bool deep;
        bool bubble;
        bool innerAccepted;
        uint256 outerMask;
        uint256 innerMask;
        bytes outerOut;
        bytes innerOut;
        bool ok;
        bytes ret;
        Vm.Log[] logs;
        Pre p;
    }

    function _step(uint256 r) private {
        steps++;
        Step memory x;
        x.deep = (r >> 250) & 1 == 1;
        x.bubble = (r >> 251) & 1 == 1;
        x.outerMask = mask(r);
        x.innerMask = mask(r ^ 1);
        x.innerAccepted = x.innerMask & KEPT == 0;
        x.outerOut = abi.encode(r);
        x.innerOut = abi.encode(~r);
        if (_singleBit(x.outerMask) || (x.deep && _singleBit(x.innerMask))) singleBit++;
        _send(x, r);
        if (!x.deep) _depthOne(x);
        else _depthTwo(x);
    }

    function _send(Step memory x, uint256 r) private {
        ProbeCmd memory outer;
        outer.tag = r;
        outer.sentinel = true;
        outer.stateXor = x.outerMask;
        outer.out = x.outerOut;
        if (x.deep) {
            nested++;
            ProbeCmd memory inner;
            inner.tag = ~r;
            inner.child = CHILD;
            inner.stateXor = x.innerMask;
            inner.out = x.innerOut;
            outer.nested = probePayload(inner);
            outer.bubbleNested = x.bubble;
            outer.report = true;
        } else {
            outer.child = CHILD;
        }
        x.p = _pre();
        VM.recordLogs();
        (x.ok, x.ret) = ACCOUNT.call(probePayload(outer));
        x.logs = VM.getRecordedLogs();
    }

    function _isBadState(Step memory x) private pure returns (bool) {
        return !x.ok && keccak256(x.ret) == keccak256(abi.encodeWithSignature("BadState()"));
    }

    function _depthOne(Step memory x) private {
        if (x.outerMask & KEPT != 0) {
            _check(_isBadState(x), "depth 1: rejected frame, not BadState()");
            _samePre(x.p, "depth 1 rejected");
            rejected++;
            return;
        }
        _check(x.ok && keccak256(x.ret) == keccak256(x.outerOut), "depth 1: accepted frame, wrong outcome");
        Pre memory q = _pre();
        _check(q.st == x.p.st ^ x.outerMask, "depth 1: the write of the module is not kept");
        _check(uint256(q.sentinel) == uint256(x.p.sentinel) + 1, "depth 1: sentinel not written");
        _check(uint256(q.childCount) == uint256(x.p.childCount) + 1, "depth 1: child not written");
        _check(_count(x.logs, ACCOUNT, MODULE_RAN_TOPIC) == 1, "depth 1: ModuleRan of the accepted frame");
        _check(_count(x.logs, CHILD, CHILD_RAN_TOPIC) == 1, "depth 1: ChildRan of the accepted frame");
        _survivor(x.p.st, q.st, "depth 1");
    }

    function _depthTwo(Step memory x) private {
        if (!x.innerAccepted && x.bubble) {
            // The inner frame is rejected; the outer module propagates that revert, and its own frame is restored.
            _check(_isBadState(x), "depth 2: propagated inner rejection");
            _samePre(x.p, "depth 2 propagated");
            rejected++;
            propagated++;
            return;
        }
        uint256 afterInner = x.p.st ^ (x.innerAccepted ? x.innerMask : 0);
        uint256 last = afterInner ^ x.outerMask;
        if ((x.p.st ^ last) & KEPT != 0) {
            _check(_isBadState(x), "depth 2: rejected outer frame, not BadState()");
            _samePre(x.p, "depth 2 outer rejected");
            rejected++;
            return;
        }
        _check(x.ok, "depth 2: accepted outer frame reverted");
        if (!x.ok) return;
        _innerSeen(x, afterInner);
        Pre memory q = _pre();
        _check(q.st == last, "depth 2: final word");
        _check(uint256(q.sentinel) == uint256(x.p.sentinel) + 1, "depth 2: outer sentinel");
        _check(
            uint256(q.childCount) == uint256(x.p.childCount) + (x.innerAccepted ? 1 : 0),
            "depth 2: child written by the inner frame only when it survived"
        );
        _check(_count(x.logs, ACCOUNT, MODULE_RAN_TOPIC) == 1, "depth 2: ModuleRan of the outer frame");
        _check(q.published == x.p.published, "depth 2: PUBLISHED_SLOT changed");
        _survivor(x.p.st, q.st, "depth 2 outer");
    }

    /// @dev What the outer module reported of the inner forward, read from its answer.
    function _innerSeen(Step memory x, uint256 afterInner) private {
        (bytes memory out, bool nOk, bytes memory nRet, uint256 w0, uint256 w1) =
            abi.decode(x.ret, (bytes, bool, bytes, uint256, uint256));
        _check(keccak256(out) == keccak256(x.outerOut), "depth 2: data of the outer module");
        _check(w0 == x.p.st, "depth 2: word before the inner forward");
        if (x.innerAccepted) {
            _check(nOk && keccak256(nRet) == keccak256(x.innerOut), "depth 2: accepted inner frame, wrong outcome");
            _check(w1 == afterInner, "depth 2: the write of the inner module is not kept");
            _survivor(w0, w1, "depth 2 inner");
        } else {
            _check(
                !nOk && keccak256(nRet) == keccak256(abi.encodeWithSignature("BadState()")),
                "depth 2: caught inner rejection"
            );
            _check(w1 == w0, "depth 2: the inner rejection did not restore the word");
            rejected++;
            caught++;
        }
    }

    function _singleBit(uint256 m) private pure returns (bool) {
        return m != 0 && m & (m - 1) == 0 && m >> 56 != 0 && m >> 64 == 0;
    }
}

/// @notice I-12 campaign (L21): forge invariants with MIGRA k = 0 in setUp and no SLH verification in the handler.
/// Every frame core -> module that survives keeps each bit of M and does not lower bit 56; every rejected frame is
/// back at its pre-state; the outcome seen by the caller is compared when it catches the revert and when it
/// propagates it. The proof is void, and the test red, when either count (accepted, rejected frames) is zero.
/// @dev The probe module is installed by writing the two module slots after the real MIGRA (`_synthetic_`).
contract ModLockCampaignTest is ModLockBase {
    ModLockHandler internal handler;

    function setUp() public override {
        super.setUp();
        migrated(V1_SPEND);
        installProbe();
        handler = new ModLockHandler(acct, address(child), MODULE_SLOT, MODULE_HASH_SLOT);
        targetContract(address(handler));
    }

    /// forge-config: default.invariant.runs = 32
    /// forge-config: default.invariant.depth = 64
    function invariant_FJ09L_L21_synthetic_everyFrameMatchesTheStateReturn() public view {
        assertEq(handler.violations(), 0, handler.firstViolation());
    }

    /// @notice A void proof is red: each run must see accepted and rejected frames.
    function afterInvariant() public view {
        assertEq(handler.violations(), 0, handler.firstViolation());
        assertGt(handler.accepted(), 0, "L21: no accepted frame in this run");
        assertGt(handler.rejected(), 0, "L21: no rejected frame in this run");
    }

    /// @notice The same campaign replayed from the recorded seed alone (300 steps): counts of accepted and rejected
    /// frames, caught and propagated inner rejections, each greater than zero.
    function test_FJ09L_L21_synthetic_campaign_seededReplay() public {
        for (uint256 i = 0; i < 300; i++) {
            handler.step(i);
        }
        console.log("L21 steps", handler.steps());
        console.log("L21 accepted frames", handler.accepted());
        console.log("L21 rejected frames", handler.rejected());
        console.log("L21 nested steps", handler.nested());
        console.log("L21 inner rejections caught", handler.caught());
        console.log("L21 inner rejections propagated", handler.propagated());
        console.log("L21 steps with a single-bit mask in 56-63", handler.singleBit());
        assertEq(handler.violations(), 0, handler.firstViolation());
        assertGt(handler.accepted(), 0, "L21: no accepted frame");
        assertGt(handler.rejected(), 0, "L21: no rejected frame");
        assertGt(handler.caught(), 0, "L21: no caught inner rejection");
        assertGt(handler.propagated(), 0, "L21: no propagated inner rejection");
        assertGt(handler.singleBit(), 0, "L21: no single-bit mask in 56-63");
    }
}
