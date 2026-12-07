// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {BirthKit, BKey, BBirth} from "../base/BirthKit.sol";

/// @notice Shared helpers of the exhaustive birth tests on initialize (SEL_INIT) called directly on the clone: a birth
/// re-bound after a test changed its keys, the exact rejection check with full rollback, the exact success check, the
/// byte offsets inside BirthCurveProofs, and a test-side reader of the BirthSegment grammar.
/// @dev Written from spec §5.6 (lines 1253-1262), §5.8 (lines 1381-1425) and the event list (line 2413); nothing
/// here reads src/. Every rejection is checked twice, with value 0 and with value > 0, because a compact operation
/// credits the value on entry and a revert must undo that credit too.
abstract contract InitMatrixKit is BirthKit {
    /// @dev topic0 of Configured(uint8 n, bytes32[4] slotHashes, uint32 pqEpoch, bytes32[4] keyIds, bytes32 salt)
    /// (spec, line 2413). No parameter is indexed.
    bytes32 internal constant CONFIGURED_TOPIC = keccak256("Configured(uint8,bytes32[4],uint32,bytes32[4],bytes32)");
    /// @dev topic0 of Discover(bytes32 indexed slotHash) (EVENT-DISCOVERY-1, Option 4B): topic 1 is the slot hash and
    /// the data is empty.
    bytes32 internal constant DISCOVER_TOPIC = keccak256("Discover(bytes32)");
    /// @dev The value > 0 of every rejection.
    uint256 internal constant REJECT_VALUE = 1 ether;
    /// @dev PqSig = index(1) || pk(32) || sig(7,856) (spec §5.6, line 1258).
    uint256 internal constant PQ_SIG_LENGTH = 7889;
    /// @dev cfLen <= 1,966 (spec §5.2, line 1106) and adLen >= 37 (same line).
    uint256 internal constant MAX_CF_LEN = 1966;
    uint256 internal constant MIN_AD_LEN = 37;

    /// @dev What a rejection must leave as it found it.
    struct PreState {
        uint256[4] slots;
        bytes32 codeHash;
        uint256 accountBalance;
        uint256 callerBalance;
    }

    // ------------------------------------------------------------------------------------------------ births

    /// @notice Recomputes from b.keys the birth opening (m = 0), c, the account, every proof whose key has a private
    /// key, and the segment. Keys may repeat (Duplicate negatives). A key with sk = 0 keeps the proof that the caller
    /// sets afterwards, and the caller then calls rebuildSegment.
    function rebind(BBirth memory b) internal pure {
        b.h = birthOpening(b.n, b.keys);
        b.c = commitmentOf(b.h);
        b.acct = cloneAddress(b.c);
        for (uint256 j = 0; j < b.n; j++) {
            if (b.keys[j].sk == 0) continue;
            b.proofs[j] = curveProof(b.keys[j], signBirth(b.keys[j], b.c, uint8(j), b.h.slotHashes[j]));
        }
        b.segment = rebuildSegment(b);
    }

    /// @notice The segment of b with proof j replaced by `proof`; b itself is not changed.
    function segmentWithProof(BBirth memory b, uint256 j, bytes memory proof) internal pure returns (bytes memory) {
        bytes[] memory proofs = new bytes[](b.n);
        for (uint256 q = 0; q < b.n; q++) {
            proofs[q] = q == j ? proof : b.proofs[q];
        }
        return birthSegment(b.h, proofs);
    }

    /// @notice A copy of `k` that shares no memory with it.
    function copyKey(BKey memory k) internal pure returns (BKey memory) {
        return BKey(k.kind, k.sk, bytes.concat(k.key));
    }

    // ------------------------------------------------------------------------------------------------ offsets

    /// @dev HashOpening = n(1) || slotHash x n || pqEpoch(4) || keyId x 4 || salt(32) (spec §5.6, line 1256).
    function openingLength(uint8 n) internal pure returns (uint256) {
        return 1 + 32 * uint256(n) + 4 + 128 + 32;
    }

    /// @dev Offset in b.segment of the first byte (the kind) of proof j.
    function proofOffset(BBirth memory b, uint256 j) internal pure returns (uint256 at) {
        at = openingLength(b.n);
        for (uint256 q = 0; q < j; q++) {
            at += b.proofs[q].length;
        }
    }

    // ------------------------------------------------------------------------------------------------ bytes

    /// @dev A copy of `src` without the byte at `at`.
    function withoutByte(bytes memory src, uint256 at) internal pure returns (bytes memory out) {
        require(at < src.length, "withoutByte: offset past the end");
        out = new bytes(src.length - 1);
        for (uint256 i = 0; i < at; i++) {
            out[i] = src[i];
        }
        for (uint256 i = at + 1; i < src.length; i++) {
            out[i - 1] = src[i];
        }
    }

    /// @dev A copy of `src` with the 32 bytes at `at` replaced by `w`.
    function withWord(bytes memory src, uint256 at, uint256 w) internal pure returns (bytes memory out) {
        require(at + 32 <= src.length, "withWord: word past the end");
        out = bytes.concat(src);
        assembly ("memory-safe") {
            mstore(add(add(out, 32), at), w)
        }
    }

    /// @dev The 32 bytes of `src` at `at` (the caller checks the bounds).
    function wordAt(bytes memory src, uint256 at) internal pure returns (uint256 w) {
        require(at + 32 <= src.length, "wordAt: word past the end");
        assembly ("memory-safe") {
            w := mload(add(add(src, 32), at))
        }
    }

    /// @dev The bytes of `src` from `from` to the end.
    function tailFrom(bytes memory src, uint256 from) internal pure returns (bytes memory out) {
        require(from <= src.length, "tailFrom: offset past the end");
        out = new bytes(src.length - from);
        for (uint256 i = from; i < src.length; i++) {
            out[i - from] = src[i];
        }
    }

    // ------------------------------------------------------------------------------------------------ grammar

    /// @notice True when `s` is a BirthSegment that the byte grammar accepts with exact consumption: HashOpening with
    /// n in {3, 4} and a canonical vector/epoch pair, n BirthCurveProofs, one PqSig per non-zero keyId with that
    /// position as index, in increasing order, and nothing after (spec §5.6, lines 1253, 1256, 1258 and
    /// 1260-1262; §5.8, lines 1382-1387). Semantic rules (step 3 onwards) are not looked at.
    /// @dev The tests use it as an oracle independent of the codec under test: a byte deletion that happens to produce
    /// another string of the grammar is not a grammar defect, and such a fixture is not used for a BadEncoding case.
    function grammarAccepts(bytes memory s) internal pure returns (bool) {
        if (s.length == 0) return false;
        uint8 n = uint8(s[0]);
        if (n != 3 && n != 4) return false;
        uint256 at = openingLength(n);
        if (s.length < at) return false;
        uint256 mask = _openingMask(s, n);
        if (mask == type(uint256).max) return false;
        for (uint256 j = 0; j < n; j++) {
            bool ok;
            (ok, at) = _proofEnd(s, at);
            if (!ok) return false;
        }
        for (uint256 i = 0; i < 4; i++) {
            if ((mask >> i) & 1 == 0) continue;
            if (at + PQ_SIG_LENGTH > s.length || uint8(s[at]) != i) return false;
            at += PQ_SIG_LENGTH;
        }
        return at == s.length;
    }

    /// @dev The non-zero mask of the keyIds, or type(uint256).max when the epoch is not canonical for the vector
    /// (zero vector with epoch != 0, or non-zero vector with epoch 0: spec §5.6, line 1256).
    function _openingMask(bytes memory s, uint8 n) private pure returns (uint256 mask) {
        uint256 epochAt = 1 + 32 * uint256(n);
        uint256 epoch = wordAt(s, epochAt) >> 224;
        for (uint256 i = 0; i < 4; i++) {
            if (wordAt(s, epochAt + 4 + 32 * i) != 0) mask |= 1 << i;
        }
        if ((mask == 0) != (epoch == 0)) return type(uint256).max;
    }

    /// @dev Reads one kind(1) || key || CurveSig(kind) at `at`; returns false when it does not fit or a field is out
    /// of its domain (spec §5.6, lines 1253 and 1260).
    function _proofEnd(bytes memory s, uint256 at) private pure returns (bool, uint256) {
        if (at >= s.length) return (false, 0);
        uint8 kind = uint8(s[at]);
        if (kind == 0 || kind > 4) return (false, 0);
        at += 1 + (kind <= 2 ? 64 : 20);
        if (kind != 2) {
            at += 64;
            return (at <= s.length, at);
        }
        if (at >= s.length) return (false, 0);
        uint256 adLen = uint8(s[at]);
        if (adLen < MIN_AD_LEN) return (false, 0);
        at += 1 + adLen;
        if (at + 2 > s.length) return (false, 0);
        uint256 cfLen = (uint256(uint8(s[at])) << 8) | uint8(s[at + 1]);
        if (cfLen > MAX_CF_LEN) return (false, 0);
        at += 2 + cfLen + 64;
        return (at <= s.length, at);
    }

    // ------------------------------------------------------------------------------------------------ checks

    /// @notice initialize on `acct` with `data` reverts with exactly `err`, with value 0 and with value > 0; each time
    /// the code, the four slots and the balances of the account and of the caller are unchanged and no log is
    /// recorded (spec §11.1 birth proofs, lines 3086-3094; §5.8 step 8, line 1425: nothing is written before all checks).
    function expectInitRejected(address acct, bytes memory data, bytes memory err, string memory label) internal {
        _rejectOnce(acct, 0, data, err, label);
        _rejectOnce(acct, REJECT_VALUE, data, err, string.concat(label, " [value > 0]"));
    }

    function _rejectOnce(address acct, uint256 value, bytes memory data, bytes memory err, string memory label)
        private
    {
        PreState memory pre = _preState(acct);
        vm.recordLogs();
        (bool ok, bytes memory ret) = acct.call{value: value}(data);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertFalse(ok, string.concat(label, ": initialize accepted"));
        assertEq(ret, err, string.concat(label, ": revert data"));
        assertEq(logs.length, 0, string.concat(label, ": log recorded"));
        _assertPreState(acct, pre, label);
    }

    function _preState(address acct) private view returns (PreState memory pre) {
        pre.slots = snapshotSlots(acct);
        pre.codeHash = acct.codehash;
        pre.accountBalance = acct.balance;
        pre.callerBalance = address(this).balance;
    }

    function _assertPreState(address acct, PreState memory pre, string memory label) private view {
        uint256[4] memory slots = snapshotSlots(acct);
        assertEq(slots[0], pre.slots[0], string.concat(label, ": STATE_SLOT changed"));
        assertEq(slots[1], pre.slots[1], string.concat(label, ": PQ_ROOT_SLOT changed"));
        assertEq(slots[2], pre.slots[2], string.concat(label, ": MODULE_SLOT changed"));
        assertEq(slots[3], pre.slots[3], string.concat(label, ": MODULE_HASH_SLOT changed"));
        assertEq(acct.codehash, pre.codeHash, string.concat(label, ": account code changed"));
        assertEq(acct.balance, pre.accountBalance, string.concat(label, ": account balance changed"));
        assertEq(address(this).balance, pre.callerBalance, string.concat(label, ": caller balance changed"));
    }

    /// @notice initialize of b (created through Nick when absent) succeeds with value 0 and leaves exactly the state of
    /// step 8: STATE_SLOT = withCommitment(ANCHORED, c), PQ_ROOT_SLOT = the root of the opening, the module slots
    /// zero, one Configured event from the account with the opening's fields (spec §5.8, line 1425; line 2413: for
    /// n = 3, slotHashes[3] = 0), then one Discover(slotHashes[j]) for each slot j < n (EVENT-DISCOVERY-1).
    function expectBorn(BBirth memory b, string memory label) internal {
        if (b.acct.code.length == 0) createClone(b.c);
        uint256 balance = b.acct.balance;
        vm.recordLogs();
        (bool ok, bytes memory ret) = b.acct.call(initCalldata(b.segment));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertTrue(ok, string.concat(label, ": initialize rejected with ", vm.toString(ret)));
        assertEq(stateOf(b.acct), birthWord(b.c), string.concat(label, ": STATE_SLOT"));
        assertEq(pqRootOf(b.acct), rootOf(b.h), string.concat(label, ": PQ_ROOT_SLOT"));
        assertEq(moduleWordOf(b.acct), 0, string.concat(label, ": MODULE_SLOT"));
        assertEq(moduleHashOf(b.acct), bytes32(0), string.concat(label, ": MODULE_HASH_SLOT"));
        assertEq(b.acct.balance, balance, string.concat(label, ": account balance"));
        _assertConfigured(logs, b, label);
    }

    function _assertConfigured(Vm.Log[] memory logs, BBirth memory b, string memory label) private pure {
        assertEq(logs.length, 1 + uint256(b.n), string.concat(label, ": exactly 1 + n logs"));
        assertEq(logs[0].emitter, b.acct, string.concat(label, ": log emitter"));
        assertEq(logs[0].topics.length, 1, string.concat(label, ": Configured has no indexed field"));
        assertEq(logs[0].topics[0], CONFIGURED_TOPIC, string.concat(label, ": Configured topic"));
        bytes memory expected = abi.encode(b.n, b.h.slotHashes, b.h.pqEpoch, b.h.keyIds, b.h.salt);
        assertEq(logs[0].data, expected, string.concat(label, ": Configured data"));
        for (uint256 j = 0; j < b.n; j++) {
            _assertDiscover(logs[1 + j], b.acct, b.h.slotHashes[j], label);
        }
    }

    /// @dev Discover(slotHash) from the account: two topics (signature hash, slot hash) and empty data.
    function _assertDiscover(Vm.Log memory lg, address acct, bytes32 slotHash, string memory label) private pure {
        assertEq(lg.emitter, acct, string.concat(label, ": Discover emitter"));
        assertEq(lg.topics.length, 2, string.concat(label, ": Discover has one indexed field"));
        assertEq(lg.topics[0], DISCOVER_TOPIC, string.concat(label, ": Discover topic"));
        assertEq(lg.topics[1], slotHash, string.concat(label, ": Discover slot hash"));
        assertEq(lg.data.length, 0, string.concat(label, ": Discover data"));
    }

    // ------------------------------------------------------------------------------------------------ labels

    /// @dev `name` followed by the decimal value of `x`. Labels are built from these short pieces so that no call
    /// keeps many strings on the stack at once (legacy code generation without via_ir).
    function labelField(string memory name, uint256 x) internal pure returns (string memory) {
        return string.concat(name, vm.toString(x));
    }

    /// @dev "n=3 kinds=123".
    function kindsLabel(uint8 n, uint8[4] memory kinds) internal pure returns (string memory s) {
        s = string.concat("n=", vm.toString(uint256(n)), " kinds=");
        for (uint256 j = 0; j < n; j++) {
            s = string.concat(s, vm.toString(uint256(kinds[j])));
        }
    }
}
