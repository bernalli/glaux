// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {ECall, EHashOpening, GlauxEncoder} from "../lib/GlauxEncoder.sol";
import {BirthKit, BBirth} from "../base/BirthKit.sol";
import {Acct, SpendOp, ConfigOp, ChangeRequest, CurveRef, CurveModel, CurveOps} from "../spend/CurveFixture.sol";
import {
    ReserveRequest,
    ReserveOp,
    ReserveRef,
    ReserveOps,
    BindingSlhVerifierDouble
} from "../config/InitReserveFixture.sol";

/// @notice The state view of the account, as a call target of a spend reads it.
interface IPublishStateView {
    function state() external view returns (uint256);
}

/// @notice Call target of a spend: records the state word of its caller, read through state() during the call.
/// @dev A DELEGATECALL would write these fields into the caller and a STATICCALL would revert on the write, so a
/// recorded call proves a plain CALL from the account.
contract PublishStateRecorder {
    uint256 public seen;
    uint256 public calls;

    function observe() external payable {
        seen = IPublishStateView(msg.sender).state();
        calls += 1;
    }
}

/// @notice Call target that reverts with exactly the bytes it is given.
contract PublishRevertTarget {
    function revertWith(bytes calldata reason) external payable {
        bytes memory r = reason;
        assembly ("memory-safe") {
            revert(add(r, 32), mload(r))
        }
    }
}

/// @dev One encoded UpdateBlock (without selector) and what it yields once applied: the updateNonce, op, index,
/// subject and newSalt of its KeyChanged, its PqChanged for op 4, and the next commitment.
struct PubBlock {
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
}

/// @dev A block request for buildChain. newSk 0: a fresh secret derived from the chain tag. Op 4 adds one fresh key
/// at the first zero position of the vector.
struct BlockReq {
    uint8 op;
    uint8 index;
    uint8 newKind;
    uint256 newSk;
}

/// @dev models[0] is the configuration before block 1, models[b] the one after block b.
struct PubChain {
    Acct[] models;
    PubBlock[] blocks;
}

/// @notice Shared kit of the publication tests on real paths: an account born through a real initialize, its
/// client-side model, the update blocks of spec §7.4 (REPLACE, ADD, REMOVE and INIT_RESERVE R1-c) signed on that
/// model, spends and SEL_UPDATE_SPEND bundles, and the checks of a publishConfig (spec §5.4 publication slot, §5.5
/// write whitelist, §7.9 steps 1-5, §7.10).
/// @dev Every expected value comes from the spec formulas: the key of a configuration state is
/// (1 << 48) | (updateNonce << 32) | pqEpoch, the state word after a change is withCommitment(st + (1 << 40), c'),
/// after a spend st + 1. The binding SLH verifier double of the configuration tests sits at SLH_VERIFIER_ADDR, so op 4
/// blocks verify their reserve proofs (it proves no PQ security). Five slots are compared everywhere: STATE_SLOT,
/// PQ_ROOT_SLOT, MODULE_SLOT, MODULE_HASH_SLOT and PUBLISHED_SLOT.
abstract contract PublishPathKit is BirthKit {
    /// @dev Spec §5.4, written out: the fixture constant is checked against it in setUp.
    uint256 internal constant PUBLISHED_SLOT_LIT = 0x950e3542763b5b6397dce247df4262e41d629b8ac6f68d02015a578f47699b6f;
    /// @dev Key of the birth state (updateNonce 0, pqEpoch 0).
    uint256 internal constant KEY_BIRTH_LIT = 0x1000000000000;

    /// @dev Event signatures of spec §7.10.
    bytes32 internal constant CONFIGURED_TOPIC = keccak256("Configured(uint8,bytes32[4],uint32,bytes32[4],bytes32)");
    bytes32 internal constant KEY_CHANGED_TOPIC = keccak256("KeyChanged(uint16,uint8,uint8,bytes32,bytes32)");
    bytes32 internal constant PQ_CHANGED_TOPIC = keccak256("PqChanged(uint32,bytes32[4])");

    uint8 internal constant OP_REPLACE = 1;
    uint8 internal constant OP_ADD = 2;
    uint8 internal constant OP_REMOVE = 3;
    uint8 internal constant OP_INIT_RESERVE = 4;

    uint40 internal constant VALID_UNTIL = 2_000_000;
    uint256 internal constant PUB_VALUE = 1 ether;
    uint256 internal constant ACCOUNT_FUND = 10 ether;
    uint256 internal constant NONCE_MASK_40 = (uint256(1) << 40) - 1;

    PublishStateRecorder internal recorder;
    PublishRevertTarget internal reverter;

    function setUp() public virtual override {
        super.setUp();
        vm.etch(SLH_VERIFIER_ADDR, address(new BindingSlhVerifierDouble()).code);
        recorder = new PublishStateRecorder();
        reverter = new PublishRevertTarget();
        assertEq(PUBLISHED_SLOT, PUBLISHED_SLOT_LIT, "fixture: publication slot constant");
    }

    // ============================================================================================= accounts

    /// @notice An account born through a real initialize (m = 0: updateNonce 0, pqEpoch 0, root 0, salt 0) and its
    /// model. The account holds ACCOUNT_FUND and has never published.
    function bornReal(uint8 n, uint8[4] memory kinds, uint256 seed) internal returns (Acct memory a) {
        BBirth memory b = makeBirth(n, kinds, seed);
        createClone(b.c);
        callOkValue(b.acct, 0, initCalldata(b.segment));
        assertEq(stateOf(b.acct), birthWord(b.c), "birth: state word");
        assertEq(pqRootOf(b.acct), bytes32(0), "birth: PQ root");
        assertEq(publishedOf(b.acct), 0, "birth: initialize wrote PUBLISHED_SLOT");
        a.addr = b.acct;
        a.n = n;
        for (uint256 j = 0; j < n; j++) {
            a.kinds[j] = b.keys[j].kind;
            a.sks[j] = b.keys[j].sk;
            a.keys[j] = b.keys[j].key;
            a.slotHashes[j] = b.h.slotHashes[j];
        }
        CurveModel.recommit(a);
        assertEq(a.c, b.c, "fixture: model commitment differs from the birth commitment");
        vm.deal(a.addr, ACCOUNT_FUND);
    }

    /// @notice The HashOpening of the configuration of `a` (slot hashes padded with zeros above n).
    function openingOf(Acct memory a) internal pure returns (EHashOpening memory h) {
        h.n = a.n;
        for (uint256 j = 0; j < 4; j++) {
            h.slotHashes[j] = j < a.n ? a.slotHashes[j] : bytes32(0);
            h.keyIds[j] = a.keyIds[j];
        }
        h.pqEpoch = a.pqEpoch;
        h.salt = a.salt;
    }

    /// @notice SEL_PUBLISH || HashOpening.
    function publishData(EHashOpening memory h) internal pure returns (bytes memory) {
        return abi.encodePacked(SEL_PUBLISH, encodeHashOpening(h));
    }

    function openingId(EHashOpening memory h) internal pure returns (bytes32) {
        return keccak256(encodeHashOpening(h));
    }

    /// @notice The key of the configuration state (u, e), spec §5.4.
    function pairKey(uint16 u, uint32 e) internal pure returns (uint256) {
        return (uint256(1) << 48) | (uint256(u) << 32) | uint256(e);
    }

    function nonceAt(address acct) internal view returns (uint64) {
        return uint64(stateOf(acct) & NONCE_MASK_40);
    }

    function updateNonceAt(address acct) internal view returns (uint16) {
        return uint16(stateOf(acct) >> 40);
    }

    // ============================================================================================ five slots

    /// @dev STATE_SLOT, PQ_ROOT_SLOT, MODULE_SLOT, MODULE_HASH_SLOT, PUBLISHED_SLOT.
    function snap5(address acct) internal view returns (uint256[5] memory s) {
        uint256[4] memory f = snapshotSlots(acct);
        s[0] = f[0];
        s[1] = f[1];
        s[2] = f[2];
        s[3] = f[3];
        s[4] = publishedOf(acct);
    }

    function assertSnap5(address acct, uint256[5] memory expected) internal view {
        uint256[5] memory cur = snap5(acct);
        assertEq(cur[0], expected[0], "STATE_SLOT");
        assertEq(cur[1], expected[1], "PQ_ROOT_SLOT");
        assertEq(cur[2], expected[2], "MODULE_SLOT");
        assertEq(cur[3], expected[3], "MODULE_HASH_SLOT");
        assertEq(cur[4], expected[4], "PUBLISHED_SLOT");
    }

    // ===================================================================================== direct publication

    /// @notice A publishConfig of `h` from `caller` with `value` that must succeed: empty returndata, exactly one log,
    /// Configured from the account with the opening's arguments, PUBLISHED_SLOT == key, the other four slots and the
    /// code unchanged, the value credited (net zero when the account calls itself).
    function publishDirectOk(address acct, EHashOpening memory h, address caller, uint256 value, uint256 key) internal {
        uint256[5] memory expected = snap5(acct);
        expected[4] = key;
        uint256 balance = acct.balance;
        bytes32 codeHash = acct.codehash;
        if (caller != address(this) && caller.balance < value) vm.deal(caller, value);
        vm.recordLogs();
        if (caller != address(this)) vm.prank(caller);
        (bool ok, bytes memory ret) = acct.call{value: value}(publishData(h));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        if (!ok) assertEq(ret, bytes(""), "publishConfig reverted, success expected");
        assertTrue(ok, "publishConfig reverted, success expected");
        assertEq(ret.length, 0, "publishConfig returned data");
        assertEq(logs.length, 1, "publishConfig: exactly one log expected");
        assertConfigured(logs[0], acct, h);
        assertSnap5(acct, expected);
        assertEq(acct.codehash, codeHash, "publishConfig: code changed");
        assertEq(acct.balance, balance + (caller == acct ? 0 : value), "publishConfig: value not credited");
    }

    /// @notice publishConfig of `h` from `caller` with value 0 and PUB_VALUE reverts with exactly `err`; no log, the
    /// five slots and the balances unchanged.
    function publishDirectRejects(address acct, EHashOpening memory h, address caller, bytes memory err) internal {
        uint256[5] memory before = snap5(acct);
        bytes memory data = publishData(h);
        vm.recordLogs();
        rejectExact(acct, caller, 0, data, err);
        rejectExact(acct, caller, PUB_VALUE, data, err);
        assertEq(vm.getRecordedLogs().length, 0, "rejected publishConfig: unexpected log");
        assertSnap5(acct, before);
    }

    /// @notice A call of `data` from `caller` with `value` that reverts with exactly `err`, both balances unchanged.
    function rejectExact(address acct, address caller, uint256 value, bytes memory data, bytes memory err) internal {
        if (caller != address(this) && caller.balance < value) vm.deal(caller, value);
        uint256 acctBalance = acct.balance;
        uint256 callerBalance = caller.balance;
        if (caller != address(this)) vm.prank(caller);
        (bool ok, bytes memory ret) = acct.call{value: value}(data);
        assertFalse(ok, "call succeeded, a revert was expected");
        assertEq(ret, err, "revert data differs");
        assertEq(acct.balance, acctBalance, "account balance changed by a rejected call");
        assertEq(caller.balance, callerBalance, "caller balance changed by a rejected call");
    }

    // ============================================================================================== logs

    /// @notice Configured(n, slotHashes[4], pqEpoch, keyIds[4], salt) from the account, not anonymous (spec §7.10).
    function assertConfigured(Vm.Log memory lg, address acct, EHashOpening memory h) internal pure {
        assertEq(lg.emitter, acct, "Configured: emitter");
        assertEq(lg.topics.length, 1, "Configured: topic count");
        assertEq(lg.topics[0], CONFIGURED_TOPIC, "Configured: signature");
        assertEq(lg.data, abi.encode(h.n, h.slotHashes, h.pqEpoch, h.keyIds, h.salt), "Configured: data");
    }

    /// @notice The anonymous LOG1 Executed(d): one topic equal to d, empty data.
    function assertExecuted(Vm.Log memory lg, address acct, bytes32 d) internal pure {
        assertEq(lg.emitter, acct, "Executed: emitter");
        assertEq(lg.topics.length, 1, "Executed: not a LOG1");
        assertEq(lg.topics[0], d, "Executed: topic is not the digest");
        assertEq(lg.data.length, 0, "Executed: data not empty");
    }

    /// @notice The events of an applied block, in order: PqChanged then KeyChanged for op 4, KeyChanged otherwise.
    /// Returns the index of the next log.
    function assertBlockLogs(Vm.Log[] memory logs, uint256 at, address acct, PubBlock memory blk)
        internal
        pure
        returns (uint256)
    {
        if (blk.reserve) {
            assertEq(logs[at].emitter, acct, "PqChanged: emitter");
            assertEq(logs[at].topics.length, 1, "PqChanged: topic count");
            assertEq(logs[at].topics[0], PQ_CHANGED_TOPIC, "PqChanged: signature");
            assertEq(logs[at].data, abi.encode(blk.newEpoch, blk.newKeyIds), "PqChanged: data");
            at++;
        }
        assertEq(logs[at].emitter, acct, "KeyChanged: emitter");
        assertEq(logs[at].topics.length, 1, "KeyChanged: topic count");
        assertEq(logs[at].topics[0], KEY_CHANGED_TOPIC, "KeyChanged: signature");
        assertEq(logs[at].data, abi.encode(blk.un, blk.op, blk.index, blk.subject, blk.newSalt), "KeyChanged: data");
        at++;
        if (!blk.reserve && (blk.op == GlauxEncoder.REPLACE || blk.op == GlauxEncoder.ADD)) {
            assertEq(logs[at].emitter, acct, "Discover: emitter");
            assertEq(logs[at].topics.length, 2, "Discover: topic count");
            assertEq(logs[at].topics[0], keccak256("Discover(bytes32)"), "Discover: topic0");
            assertEq(logs[at].topics[1], blk.subject, "Discover: slotHash");
            assertEq(logs[at].data.length, 0, "Discover: empty data");
            at++;
        }
        return at;
    }

    /// @notice The logs of `all` emitted by `emitter`, in order.
    function logsFrom(Vm.Log[] memory all, address emitter) internal pure returns (Vm.Log[] memory out) {
        uint256 k;
        for (uint256 i = 0; i < all.length; i++) {
            if (all[i].emitter == emitter) k++;
        }
        out = new Vm.Log[](k);
        k = 0;
        for (uint256 i = 0; i < all.length; i++) {
            if (all[i].emitter == emitter) out[k++] = all[i];
        }
    }

    // ========================================================================================== state diff

    /// @notice No frame of the account reverted (a CALL to it or the DELEGATECALL of its clone): the recorded logs
    /// of the account are then all committed.
    function assertNoRevertedAccountFrame(VmSafe.AccountAccess[] memory d, address acct) internal pure {
        for (uint256 i = 0; i < d.length; i++) {
            VmSafe.AccountAccess memory x = d[i];
            if (!x.reverted) continue;
            bool intoAccount = x.kind == VmSafe.AccountAccessKind.Call && x.account == acct;
            bool delegation = x.kind == VmSafe.AccountAccessKind.DelegateCall && x.account == IMPL_ADDR;
            assertFalse(intoAccount || delegation, "a frame of the account reverted inside an applied call");
        }
    }

    /// @notice The top-level CALL from this contract into the account exists, once, and reverted: every log and
    /// every write of the call is discarded.
    function assertTopFrameReverted(VmSafe.AccountAccess[] memory d, address acct) internal view {
        uint256 calls;
        for (uint256 i = 0; i < d.length; i++) {
            VmSafe.AccountAccess memory x = d[i];
            if (x.accessor != address(this) || x.kind != VmSafe.AccountAccessKind.Call || x.account != acct) continue;
            assertTrue(x.reverted, "the call into the account was kept");
            calls++;
        }
        assertEq(calls, 1, "calls from this contract into the account");
    }

    /// @notice Writes of PUBLISHED_SLOT on `acct`: all (reverted included) and surviving.
    function publishedWrites(VmSafe.AccountAccess[] memory d, address acct)
        internal
        pure
        returns (uint256 all, uint256 surviving)
    {
        for (uint256 i = 0; i < d.length; i++) {
            VmSafe.StorageAccess[] memory s = d[i].storageAccesses;
            for (uint256 k = 0; k < s.length; k++) {
                if (s[k].account != acct || !s[k].isWrite || s[k].slot != bytes32(PUBLISHED_SLOT)) continue;
                all++;
                if (!s[k].reverted) surviving++;
            }
        }
    }

    // ======================================================================================== update blocks

    /// @notice A REPLACE, ADD or REMOVE block on `a`, signed by slots 0 and 1 for updateNonce `un` + 1, and the model
    /// after it.
    function curveBlock(Acct memory a, BlockReq memory q, bytes32 newSalt, uint16 un)
        internal
        pure
        returns (PubBlock memory blk, Acct memory next)
    {
        ChangeRequest memory r = CurveOps.request(q.op, 0, 1, q.index);
        r.newKind = q.newKind;
        r.newSk = q.newSk;
        r.newSalt = newSalt;
        r.currentUpdateNonce = un;
        ConfigOp memory cop = CurveOps.change(a, r);
        require(cop.next.n != 0, "kit: the block does not fit the configuration");
        next = cop.next;
        blk.enc = GlauxEncoder.updateBlock(cop.u);
        blk.un = cop.updateNonce;
        blk.op = q.op;
        blk.index = q.index;
        blk.subject = cop.subject;
        blk.newSalt = newSalt;
        blk.cNext = next.c;
    }

    /// @notice An INIT_RESERVE block (R1-c) on `a` adding one fresh key at the first zero position of the vector,
    /// signed by slots 0 and 1 for updateNonce `un` + 1, with its reserve proof, and the model after it.
    function reserveBlock(Acct memory a, bytes32 tag, bytes32 newSalt, uint16 un)
        internal
        pure
        returns (PubBlock memory blk, Acct memory next)
    {
        ReserveRequest memory q;
        q.i0 = 0;
        q.i1 = 1;
        uint256 pos = 4;
        for (uint256 i = 0; i < 4; i++) {
            q.newKeyIds[i] = a.keyIds[i];
            if (pos == 4 && a.keyIds[i] == 0) pos = i;
        }
        require(pos < 4, "kit: the PQ vector is full");
        q.pks[pos] = ReserveRef.slhPk(tag, pos);
        q.newKeyIds[pos] = ReserveRef.keyIdOf(q.pks[pos]);
        q.newSalt = newSalt;
        q.currentUpdateNonce = un;
        ReserveOp memory rop = ReserveOps.build(a, q);
        next = rop.next;
        blk.enc = bytes.concat(GlauxEncoder.updateHead(rop.u), ReserveOps.tail(rop));
        blk.reserve = true;
        blk.un = rop.updateNonce;
        blk.op = OP_INIT_RESERVE;
        blk.index = 0;
        blk.subject = rop.newRoot;
        blk.newSalt = newSalt;
        blk.cNext = next.c;
        blk.newEpoch = rop.newEpoch;
        blk.newKeyIds = rop.newKeyIds;
    }

    /// @notice The blocks of `reqs` chained from `a` at updateNonce `u0`: block b signed for u0 + b + 1 on models[b];
    /// salts, fresh secrets and reserve keys derive from (tag, b).
    function buildChain(Acct memory a, uint16 u0, BlockReq[] memory reqs, bytes32 tag)
        internal
        pure
        returns (PubChain memory c)
    {
        c.models = new Acct[](reqs.length + 1);
        c.blocks = new PubBlock[](reqs.length);
        c.models[0] = a;
        for (uint256 b = 0; b < reqs.length; b++) {
            bytes32 bt = keccak256(abi.encode(tag, b));
            bytes32 salt = keccak256(abi.encode("glaux.test.publish.salt", bt));
            uint16 un = u0 + uint16(b);
            BlockReq memory q = reqs[b];
            if (q.op == OP_INIT_RESERVE) {
                (c.blocks[b], c.models[b + 1]) = reserveBlock(c.models[b], bt, salt, un);
            } else {
                if (q.newSk == 0 && q.op != OP_REMOVE) q.newSk = CurveModel.deriveKey(bt, 7);
                (c.blocks[b], c.models[b + 1]) = curveBlock(c.models[b], q, salt, un);
            }
        }
    }

    function reqReplace(uint8 index, uint8 newKind) internal pure returns (BlockReq memory q) {
        q.op = OP_REPLACE;
        q.index = index;
        q.newKind = newKind;
    }

    function reqAdd(uint8 newKind) internal pure returns (BlockReq memory q) {
        q.op = OP_ADD;
        q.index = 3;
        q.newKind = newKind;
    }

    function reqRemove() internal pure returns (BlockReq memory q) {
        q.op = OP_REMOVE;
        q.index = 3;
    }

    function reqReserve() internal pure returns (BlockReq memory q) {
        q.op = OP_INIT_RESERVE;
    }

    /// @notice ADD of a key of `newKind` when n = 3, REMOVE when n = 4.
    function reqResize(Acct memory a, uint8 newKind) internal pure returns (BlockReq memory) {
        return a.n == 3 ? reqAdd(newKind) : reqRemove();
    }

    function reqs1(BlockReq memory x) internal pure returns (BlockReq[] memory r) {
        r = new BlockReq[](1);
        r[0] = x;
    }

    function reqs2(BlockReq memory x, BlockReq memory y) internal pure returns (BlockReq[] memory r) {
        r = new BlockReq[](2);
        r[0] = x;
        r[1] = y;
    }

    function reqs3(BlockReq memory x, BlockReq memory y, BlockReq memory z)
        internal
        pure
        returns (BlockReq[] memory r)
    {
        r = new BlockReq[](3);
        r[0] = x;
        r[1] = y;
        r[2] = z;
    }

    // ============================================================================================ operations

    /// @notice A spend on model `m` by slots 0 and 1, for `nonce`, block.chainid and VALID_UNTIL.
    function spendOn(Acct memory m, ECall[] memory cs, uint64 nonce) internal view returns (SpendOp memory) {
        return CurveOps.spend(m, 0, 1, VALID_UNTIL, cs, nonce, block.chainid);
    }

    /// @notice SEL_UPDATE_SPEND || k || the blocks || the body of the spend `sp`.
    function bundleData(PubBlock[] memory blocks, SpendOp memory sp) internal pure returns (bytes memory) {
        bytes[] memory parts = new bytes[](blocks.length + 2);
        parts[0] = abi.encodePacked(SEL_UPDATE_SPEND, uint8(blocks.length));
        for (uint256 i = 0; i < blocks.length; i++) {
            parts[i + 1] = blocks[i].enc;
        }
        parts[blocks.length + 1] = GlauxEncoder.spendBody(sp.validUntil, sp.opening, sp.sig0, sp.sig1, sp.calls);
        return GlauxEncoder.concatAll(parts);
    }

    /// @notice The state word after the blocks of `blocks` from `st` (spec §7.4).
    function stateAfterBlocks(uint256 st, PubBlock[] memory blocks) internal pure returns (uint256) {
        for (uint256 b = 0; b < blocks.length; b++) {
            st = CurveRef.stateAfterConfig(st, blocks[b].cNext);
        }
        return st;
    }

    /// @notice Applies one block through SEL_CONFIG: state word and root of the model after it, the module slots and
    /// PUBLISHED_SLOT unchanged byte for byte.
    function applyConfig(address acct, PubBlock memory blk, Acct memory next) internal {
        uint256[5] memory expected = snap5(acct);
        expected[0] = CurveRef.stateAfterConfig(expected[0], blk.cNext);
        expected[1] = uint256(next.pqRoot);
        callOkValue(acct, 0, abi.encodePacked(SEL_CONFIG, blk.enc));
        assertSnap5(acct, expected);
    }

    /// @notice Applies a spend: state word st + 1, the other four slots unchanged byte for byte.
    function applySpend(address acct, SpendOp memory sp) internal {
        uint256[5] memory expected = snap5(acct);
        expected[0] = CurveRef.stateAfterSpend(expected[0]);
        callOkValue(acct, 0, CurveOps.encodeSpend(sp));
        assertSnap5(acct, expected);
    }

    /// @notice Applies a SEL_UPDATE_SPEND bundle: the state word after every block and the spend, the root of the
    /// final model, the module slots and PUBLISHED_SLOT unchanged byte for byte.
    function applyBundle(address acct, PubChain memory c, SpendOp memory sp) internal {
        uint256[5] memory expected = snap5(acct);
        expected[0] = CurveRef.stateAfterSpend(stateAfterBlocks(expected[0], c.blocks));
        expected[1] = uint256(c.models[c.models.length - 1].pqRoot);
        callOkValue(acct, 0, bundleData(c.blocks, sp));
        assertSnap5(acct, expected);
    }

    // ================================================================================================ memory

    function memMark() internal pure returns (uint256 m) {
        assembly ("memory-safe") {
            m := mload(0x40)
        }
    }

    /// @dev Releases the memory allocated since `m`. Only after a call whose results are not kept.
    function memRelease(uint256 m) internal pure {
        assembly ("memory-safe") {
            mstore(0x40, m)
        }
    }
}
