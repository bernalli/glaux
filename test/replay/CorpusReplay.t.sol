// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ReplayCorpus, RpShard, RpList, RpGate, RpOutcome} from "./ReplayCorpus.sol";

/// @notice Replays every machine.tx vector and sequence step against the closed list of observed base differences.
/// @dev Scope of the comparison:
/// - Root status and returndata, ordered modelled frame identities, effective rollback status, committed CREATE2
///   runtime, and ordered clone SSTOREs, including rolled-back writes.
/// - Committed events in exact order when attribution is unambiguous. Root reverts commit no logs. Recorded logs
///   with a nested revert or a possible nested emitter are unverified because Vm.Log has no rollback attribution.
/// - Internal call returndata and local status under a reverted ancestor are unverified. AccountAccess supplies
///   effective revert flags and the runtime of successful creations. It supplies no independent halt reason.
/// - UserOps records must cover every modelled handleOps frame exactly once in frame order. When a single committed
///   handleOps has unambiguous logs, its ordered UserOperationEvent projection checks hash, success and actual gas
///   cost. Per-frame log attribution, revert reasons as results, and results in reverted or ambiguous calls remain
///   unverified. The oracle omits actualGasUsed and masks only that event word and the two innerHandleOp input words.
/// - Clone code, declared balance, nonce and storage, and declared EntryPoint and ERC-20 ledger entries are compared.
///   Explicit runtime bytes and core module layout replies are also compared. Full non-clone storage, SLOADs and
///   undeclared state are outside the comparison.
/// A case with unavailable observations is reported and counted as unverified, even when its observable fields agree.
/// Machine shards are bound to their MANIFEST digests. Generator verification covers same-count corpus replacements.
/// The part and lane counts bound the work of each test.
contract CorpusReplayTest is ReplayCorpus {
    uint256 internal constant SHARDS = 12;
    uint256 internal constant MACHINE_VECTORS = 377;
    uint256 internal constant SEQUENCE_FILES = 24;
    uint256 internal constant SEQUENCE_STEPS = 261;
    /// @dev Filename order places the 84-step and 97-step histories in lanes 4 and 5.
    /// The highest measured lane uses about 824M gas against the 2^30 test limit.
    uint256 internal constant SEQUENCE_LANES = 8;

    /// @dev The vector count of shard `index` (machine/machine-tx-<index>.json).
    function _pinnedCount(uint256 index) internal pure returns (uint256) {
        uint16[12] memory c = [uint16(69), 67, 66, 56, 15, 20, 4, 19, 16, 15, 29, 1];
        return c[index - 1];
    }

    /// @dev Keep proof-heavy shards split across multiple tests to bound replay gas.
    function _parts(uint256 index) internal pure returns (uint256) {
        uint8[12] memory p = [uint8(6), 10, 6, 1, 3, 3, 1, 3, 3, 3, 3, 1];
        return p[index - 1];
    }

    // ============================================================================================ inventory

    /// @notice The MANIFEST, the machine directory, the bytes and counts of every shard, unique ids, the sequence files
    /// and steps, and the closed list: every listed entry names exactly one entry of the corpus.
    function test_inventory_corpusAndClosedList() public {
        // Reading and parsing only: the inventory makes no call to the account or the EntryPoint.
        vm.pauseGasMetering();
        RpShard[] memory shards = _inventory(VECTORS_ROOT, SHARDS);
        bytes32[] memory ids = new bytes32[](MACHINE_VECTORS + SEQUENCE_STEPS);
        uint256 used;
        for (uint256 i; i < shards.length; ++i) {
            require(shards[i].count == _pinnedCount(i + 1), "pinned shard count");
            bytes32[] memory chunk = this.inventoryShardIds(VECTORS_ROOT, shards[i]);
            for (uint256 j; j < chunk.length; ++j) {
                used = _insertInventoryId(ids, used, chunk[j]);
            }
        }
        require(used == MACHINE_VECTORS, "pinned machine vector count");

        string[] memory files = _sequenceFiles(SEQUENCES_DIR);
        require(files.length == SEQUENCE_FILES, "pinned sequence file count");
        for (uint256 i; i < files.length; ++i) {
            (string memory id, uint256 count) = this.sequenceSteps(SEQUENCES_DIR, files[i]);
            for (uint256 j; j < count; ++j) {
                bytes32 hash = keccak256(bytes(string.concat(id, "/", vm.toString(j))));
                used = _insertInventoryId(ids, used, hash);
            }
        }
        require(used == ids.length, "pinned sequence step count");

        RpList memory list = _list();
        for (uint256 i; i < list.hash.length; ++i) {
            _requireInventoryId(ids, used, list.hash[i], list.id[i]);
        }
        vm.resumeGasMetering();
    }

    function _insertInventoryId(bytes32[] memory ids, uint256 used, bytes32 hash) private pure returns (uint256) {
        require(used < ids.length, "too many corpus ids");
        require(!_hasInventoryId(ids, used, hash), "duplicate corpus id");
        ids[used] = hash;
        return used + 1;
    }

    // ============================================================================================ machine.tx

    function test_replay_shard01_part0() public {
        _shard(1, 0);
    }

    function test_replay_shard01_part1() public {
        _shard(1, 1);
    }

    function test_replay_shard01_part2() public {
        _shard(1, 2);
    }

    function test_replay_shard01_part3() public {
        _shard(1, 3);
    }

    function test_replay_shard01_part4() public {
        _shard(1, 4);
    }

    function test_replay_shard01_part5() public {
        _shard(1, 5);
    }

    function test_replay_shard02_part0() public {
        _shard(2, 0);
    }

    function test_replay_shard02_part1() public {
        _shard(2, 1);
    }

    function test_replay_shard02_part2() public {
        _shard(2, 2);
    }

    function test_replay_shard02_part3() public {
        _shard(2, 3);
    }

    function test_replay_shard02_part4() public {
        _shard(2, 4);
    }

    function test_replay_shard02_part5() public {
        _shard(2, 5);
    }

    function test_replay_shard02_part6() public {
        _shard(2, 6);
    }

    function test_replay_shard02_part7() public {
        _shard(2, 7);
    }

    function test_replay_shard02_part8() public {
        _shard(2, 8);
    }

    function test_replay_shard02_part9() public {
        _shard(2, 9);
    }

    function test_replay_shard03_part0() public {
        _shard(3, 0);
    }

    function test_replay_shard03_part1() public {
        _shard(3, 1);
    }

    function test_replay_shard03_part2() public {
        _shard(3, 2);
    }

    function test_replay_shard03_part3() public {
        _shard(3, 3);
    }

    function test_replay_shard03_part4() public {
        _shard(3, 4);
    }

    function test_replay_shard03_part5() public {
        _shard(3, 5);
    }

    function test_replay_shard04_part0() public {
        _shard(4, 0);
    }

    function test_replay_shard05_part0() public {
        _shard(5, 0);
    }

    function test_replay_shard05_part1() public {
        _shard(5, 1);
    }

    function test_replay_shard05_part2() public {
        _shard(5, 2);
    }

    function test_replay_shard06_part0() public {
        _shard(6, 0);
    }

    function test_replay_shard06_part1() public {
        _shard(6, 1);
    }

    function test_replay_shard06_part2() public {
        _shard(6, 2);
    }

    function test_replay_shard07_part0() public {
        _shard(7, 0);
    }

    function test_replay_shard08_part0() public {
        _shard(8, 0);
    }

    function test_replay_shard08_part1() public {
        _shard(8, 1);
    }

    function test_replay_shard08_part2() public {
        _shard(8, 2);
    }

    function test_replay_shard09_part0() public {
        _shard(9, 0);
    }

    function test_replay_shard09_part1() public {
        _shard(9, 1);
    }

    function test_replay_shard09_part2() public {
        _shard(9, 2);
    }

    function test_replay_shard10_part0() public {
        _shard(10, 0);
    }

    function test_replay_shard10_part1() public {
        _shard(10, 1);
    }

    function test_replay_shard10_part2() public {
        _shard(10, 2);
    }

    function test_replay_shard11_part0() public {
        _shard(11, 0);
    }

    function test_replay_shard11_part1() public {
        _shard(11, 1);
    }

    function test_replay_shard11_part2() public {
        _shard(11, 2);
    }

    function test_replay_shard12_part0() public {
        _shard(12, 0);
    }

    /// @dev The inventory is read again in every test: the shard replayed is the one of this run's MANIFEST, and this
    /// part must replay exactly its share of the MANIFEST count.
    function _shard(uint256 index, uint256 part) internal {
        // Reading and parsing only, with gas metering paused; it resumes before the first replayed call.
        vm.pauseGasMetering();
        RpShard[] memory sh = _inventory(VECTORS_ROOT, SHARDS);
        RpList memory list = _list();
        vm.resumeGasMetering();
        RpShard memory s = sh[index - 1];
        assertEq(s.count, _pinnedCount(index), "pinned shard count");
        uint256 parts = _parts(index);
        RpGate memory g = _replayShard(VECTORS_ROOT, s, list, part, parts);
        uint256 share = s.count > part ? (s.count - part + parts - 1) / parts : 0;
        assertEq(g.executed, share, "executed vectors differ from this part of the MANIFEST count");
        emit log_named_uint("listed reds met", g.listedRed);
        emit log_named_uint("cases with unverified observations", g.unverified);
        assertEq(g.failures, 0, "replay gate failed: see the logged entries");
    }

    // ============================================================================================= sequences

    function test_replay_sequencesLane0() public {
        _sequences(0);
    }

    function test_replay_sequencesLane1() public {
        _sequences(1);
    }

    function test_replay_sequencesLane2() public {
        _sequences(2);
    }

    function test_replay_sequencesLane3() public {
        _sequences(3);
    }

    function test_replay_sequencesLane4() public {
        _sequences(4);
    }

    function test_replay_sequencesLane5() public {
        _sequences(5);
    }

    function test_replay_sequencesLane6() public {
        _sequences(6);
    }

    function test_replay_sequencesLane7() public {
        _sequences(7);
    }

    /// @dev The files of lane `lane` in name order; each sequence runs on a fresh copy of the base state.
    function _sequences(uint256 lane) internal {
        // Reading and parsing only, with gas metering paused; it resumes before the first replayed call.
        vm.pauseGasMetering();
        string[] memory files = _sequenceFiles(SEQUENCES_DIR);
        RpList memory l = _list();
        vm.resumeGasMetering();
        assertEq(files.length, SEQUENCE_FILES, "pinned sequence file count");
        RpGate memory g;
        uint256 expected;
        for (uint256 i = lane; i < files.length; i += SEQUENCE_LANES) {
            vm.pauseGasMetering();
            (, uint256 n) = this.sequenceSteps(SEQUENCES_DIR, files[i]);
            vm.resumeGasMetering();
            expected += n;
            uint256 snap = vm.snapshotState();
            RpOutcome[] memory out = this.replaySequence(files[i], l);
            _restoreReplaySnapshot(snap, true);
            assertEq(out.length, n, string.concat("executed steps differ from ", files[i]));
            for (uint256 k; k < out.length; ++k) {
                _judge(l, out[k], g);
            }
        }
        assertEq(g.executed, expected, "executed steps differ from the files");
        emit log_named_uint("listed reds met", g.listedRed);
        emit log_named_uint("cases with unverified observations", g.unverified);
        assertEq(g.failures, 0, "replay gate failed: see the logged entries");
    }
}
