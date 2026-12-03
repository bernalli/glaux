// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {GlauxEncoder, GlauxGen, EPqSig, Rng} from "../lib/GlauxEncoder.sol";
import {BirthKit, BBirth} from "./BirthKit.sol";

/// @notice Shared helpers of the SEC-05 and PROOF-TRAIL-1 blind tests: births with fingerprints (m = 1 to 4) and their
/// BirthPqProofs, the three states of the target account, a calldata with bytes inside birthLen after the segment,
/// and the GlauxEntry rejection check with its call trace.
/// @dev Written from spec §5.6 (lines 1242-1262) and §5.8 (lines 1378-1489); nothing here reads src/. The PqSig
/// signatures are random bytes of the right length: every test that uses them stops at the grammar (initialize step
/// 2, GlauxEntry step 2) or at the absent SLH backend (initialize step 7), never at a real SLH verification.
abstract contract TrailKit is BirthKit {
    /// @dev PqSig = index(1) || pk(32) || sig(7,856) = 7,889 B (spec §5.6, line 1258).
    uint256 internal constant PQ_SIG_LEN = 7889;

    // ----------------------------------------------------------------------------------------------- births

    /// @notice A birth with m = 0 and secp256k1 keys only (kinds 3, 4, 3, 4 on the first n places), so that no
    /// property here depends on a P-256 backend.
    function secpBirth(uint8 n, uint256 seed) internal pure returns (BBirth memory) {
        return makeBirth(n, [uint8(3), 4, 3, 4], seed);
    }

    /// @notice Turns the m = 0 birth `b` into a birth with a fingerprint at every set bit of `mask` (0 to 15), in
    /// place: keyId[j] = keccak256(pk_j) (spec §5.8, line 1420), pqEpoch 1 when m > 0 (line 1412), c, the
    /// account and the curve proofs recomputed (birth digest bound to c, lines 1402-1405), and the segment =
    /// HashOpening || BirthCurveProofs || BirthPqProofs (lines 1382-1384: one PqSig per non-zero position,
    /// increasing, no count). Returns the PqSigs.
    /// @dev mask 0 leaves the opening at m = 0 and only re-signs. The PqSig signatures are random bytes.
    function addFingerprints(BBirth memory b, uint8 mask, bytes32 seed) internal pure returns (EPqSig[] memory pq) {
        require(mask <= 15, "addFingerprints: mask above 15");
        require(b.h.pqEpoch == 0 && fingerprintCount(b.h.keyIds) == 0, "addFingerprints: m = 0 birth expected");
        Rng memory r = Rng(seed);
        pq = new EPqSig[](_popcount(mask));
        uint256 k;
        for (uint8 j = 0; j < 4; j++) {
            if (((uint256(mask) >> j) & 1) == 0) continue;
            EPqSig memory p = GlauxGen.makePqSig(r, j);
            bytes32 id = keccak256(abi.encodePacked(p.pk));
            for (uint256 q = 0; q < j; q++) {
                require(b.h.keyIds[q] != id, "addFingerprints: duplicate keyId");
            }
            b.h.keyIds[j] = id;
            pq[k++] = p;
        }
        if (k != 0) b.h.pqEpoch = 1;
        bindBirthProofs(b, pq);
    }

    function bindBirthProofs(BBirth memory b, EPqSig[] memory pq) internal pure {
        b.c = commitmentOf(b.h);
        b.acct = cloneAddress(b.c);
        for (uint8 j = 0; j < b.n; j++) {
            bytes32 d = birthDigest(b.c, j, b.h.slotHashes[j]);
            b.proofs[j] = curveProof(b.keys[j], signCurve(b.keys[j], b.acct, d));
        }
        b.segment = bytes.concat(rebuildSegment(b), pqProofBytes(pq));
    }

    /// @dev Mutates a complete PQ proof list for mask 0x5 (positions 0 and 2).
    function malformedTwoProofs(bytes memory segment, EPqSig[] memory pq, uint16 pick, uint8 defect)
        internal
        pure
        returns (bytes memory)
    {
        uint256 start = segment.length - 2 * PQ_SIG_LEN;
        uint256 at = start + uint256(pick % 2) * PQ_SIG_LEN;
        uint8 mode = defect % 6;
        if (mode == 0) {
            uint256 keep = bound(uint256(pick), 0, 2 * PQ_SIG_LEN - 1);
            return GlauxEncoder.prefix(segment, start + keep);
        }
        if (mode == 1) {
            return GlauxEncoder.withByte(segment, at, pq[1 - uint256(pick % 2)].index);
        }
        if (mode == 2) {
            return GlauxEncoder.withByte(segment, at, uint8(1 + 2 * ((pick / 2) % 2)));
        }
        if (mode == 3) {
            uint8 badIndex = uint8(bound(uint256(pick / 2), 4, 255));
            return GlauxEncoder.withByte(segment, at, badIndex);
        }
        if (mode == 4) {
            return
                bytes.concat(GlauxEncoder.prefix(segment, start), GlauxEncoder.pqSig(pq[1]), GlauxEncoder.pqSig(pq[0]));
        }
        uint256 last = segment.length - 1;
        return bytes.concat(GlauxEncoder.prefix(segment, last), hex"ff", segment[last]);
    }

    /// @notice BirthPqProofs bytes: the PqSigs concatenated, no count field (spec §5.6, line 1261).
    function pqProofBytes(EPqSig[] memory pq) internal pure returns (bytes memory out) {
        for (uint256 i = 0; i < pq.length; i++) {
            out = bytes.concat(out, GlauxEncoder.pqSig(pq[i]));
        }
    }

    /// @notice A well-formed PqSig of 7,889 B with the given index (any 0-255) and a random key and signature.
    function extraPqSig(uint8 index, bytes32 seed) internal pure returns (bytes memory) {
        Rng memory r = Rng(seed);
        return GlauxEncoder.pqSig(GlauxGen.makePqSig(r, index));
    }

    function _popcount(uint8 mask) private pure returns (uint256 m) {
        for (uint256 j = 0; j < 4; j++) {
            m += (uint256(mask) >> j) & 1;
        }
    }

    // ------------------------------------------------------------------------------------ account states

    /// @notice The account of `c` in state 0 (absent), 1 (clone created through Nick, uninitialized) or 2 (clone in
    /// the state a successful initialize leaves: STATE_SLOT = withCommitment(ANCHORED, c), PQ_ROOT_SLOT = root).
    function placeAccount(bytes32 c, uint8 state, bytes32 root) internal returns (address acct) {
        require(state <= 2, "placeAccount: state 0, 1 or 2");
        acct = cloneAddress(c);
        if (state >= 1) createClone(c);
        if (state == 2) forgeBirth(acct, c, root);
    }

    function assertAbsentAccount(address acct) internal view {
        assertEq(acct.code.length, 0, "account code present");
        assertEq(stateOf(acct), 0, "STATE_SLOT written");
        assertEq(pqRootOf(acct), bytes32(0), "PQ_ROOT_SLOT written");
    }

    // ------------------------------------------------------------------------------------------- GlauxEntry

    /// @notice c(32) || birthLen(2) || segment || extra || tail, with birthLen = len(segment) + len(extra): the extra
    /// bytes are inside birthLen after the segment, the tail is accountCallData (spec §5.8, line 1385).
    function trailingCalldata(bytes32 c, bytes memory segment, bytes memory extra, bytes memory tail)
        internal
        pure
        returns (bytes memory)
    {
        uint256 birthLen = segment.length + extra.length;
        require(birthLen <= type(uint16).max, "trailingCalldata: birthLen above 65535");
        return abi.encodePacked(c, uint16(birthLen), segment, extra, tail);
    }

    /// @notice GlauxEntry rejects `data` with exactly `err` (value `value`); the four slots, the code and the balance
    /// of `acct` and the balances of Entry and of the caller are unchanged; and Entry never reached the steps after
    /// GlauxEntry step 2: no CALL to Nick (step 3), no STATICCALL state() and no CALL to the account (steps 4-7).
    /// @dev Order of spec §5.8 (the segment and H.c == c before creation and before the state read; GlauxEntry
    /// steps 2-4). Reverted attempts count too.
    function expectEntryRejected(bytes memory data, address acct, uint256 value, bytes memory err) internal {
        uint256[4] memory before = snapshotSlots(acct);
        bytes32 codeHash = acct.codehash;
        uint256 balance = acct.balance;

        vm.recordLogs();
        startDiff();
        expectRevertExactKeepsBalances(ENTRY_ADDR, value, data, err);
        Vm.AccountAccess[] memory accesses = stopDiff();

        assertNoLogs(vm.getRecordedLogs());
        assertSlotsUnchanged(acct, before);
        assertEq(acct.codehash, codeHash, "account code changed");
        assertEq(acct.balance, balance, "account balance changed");
        assertEntryRejectedTrace(accesses, acct);
    }

    function assertEntryRejectedTrace(Vm.AccountAccess[] memory accesses, address acct) internal pure {
        assertEq(countCalls(accesses, ENTRY_ADDR, NICK, VmSafe.AccountAccessKind.Call), 0, "Nick called");
        assertEq(countCalls(accesses, ENTRY_ADDR, acct, VmSafe.AccountAccessKind.Call), 0, "account called");
        assertEq(countCalls(accesses, ENTRY_ADDR, acct, VmSafe.AccountAccessKind.StaticCall), 0, "account read");
        assertEq(countWrites(accesses, ENTRY_ADDR, true), 0, "Entry attempted a write");
        assertEq(countWrites(accesses, acct, true), 0, "account attempted a write");
    }
}
