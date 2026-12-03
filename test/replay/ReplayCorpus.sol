// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {VmSafe} from "forge-std/Vm.sol";
import {ReplayEngine, RpVerdict, ReplayReconstruction, ReplayUnsupported, ReplayTrace} from "./ReplayEngine.sol";
import {ReplayJson as J, JDoc, ReplayFormat} from "./ReplayJson.sol";
import {ReplayExpectedReds} from "./ReplayExpectedReds.sol";

/// @dev One machine.tx shard as the MANIFEST lists it. `path` is relative to the vectors root.
struct RpShard {
    uint256 index;
    string path;
    bytes32 sha;
    uint256 count;
    string seed;
}

/// @dev The closed list of expected reds: id hashes, ids and causes, in list order.
struct RpList {
    bytes32[] hash;
    string[] id;
    string[] cause;
}

/// @dev The tally of one gate: entries replayed, listed reds met, failures (each one also logged).
struct RpGate {
    uint256 executed;
    uint256 listedRed;
    uint256 failures;
    uint256 unverified;
}

/// @dev A counterfactual shared by steps with the same causal predecessors.
struct RpTrack {
    uint256 first;
    uint256 second;
    uint256 lastUse;
    uint256 snap;
    bool active;
}

struct RpSeq {
    JDoc d;
    string id;
    uint256[] worlds;
    uint256[] steps;
    uint256[] snap;
    uint256[] lane;
    uint256[] prev;
    string[] causes;
    uint256[] trackOf;
    RpTrack[] tracks;
    uint256 nTracks;
}

/// @dev A hard error never counts as a verdict.
struct RpOutcome {
    string id;
    bool hard;
    RpVerdict verdict;
}

/// @notice Inventory of the corpus, the closed list of expected reds and the gate that compares a run with it.
/// @dev Inventory: the MANIFEST at `<root>MANIFEST.json` lists the machine.tx shards as `machine/machine-tx-<n>.json`,
/// n = 1..N without gaps; the `machine` directory beside it holds exactly those files; each file has the MANIFEST's
/// sha256, format, op, seed and count; vector ids are unique across shards. Every check reads the bytes of the same
/// run. The sequences are not in the MANIFEST (the generator writes them without an entry): their files are listed from
/// the directory, and a MANIFEST that starts to list them fails, so that the replay is revised with it.
abstract contract ReplayCorpus is ReplayEngine {
    using J for JDoc;

    string internal constant VECTORS_ROOT = "test/vectors/";
    string internal constant SEQUENCES_DIR = "test/sequences";
    string internal constant MANIFEST_FORMAT = "glaux.manifest/1";
    string internal constant VECTORS_FORMAT = "glaux.vectors/1";
    string internal constant SEQUENCE_FORMAT = "glaux.sequence/1";
    string internal constant MACHINE_OP = "machine.tx";
    string internal constant VECTOR_KEYS = "id,op,calldata,ctx,pre,expected";
    string internal constant SHARD_PREFIX = "machine/machine-tx-";
    string internal constant INACTIVE_NAMES = "spend,updateAndSpend,config,pqCert,migra,pqSpend,pqSetModule,module";

    // ====================================================================================== inventory

    /// @notice The machine.tx shards of the MANIFEST under `root`, ordered by index, checked against the directory.
    /// `shards` is the number of shards the caller replays.
    function _inventory(string memory root, uint256 shards) internal view returns (RpShard[] memory) {
        JDoc memory m = J.parse(vm.readFileBinary(string.concat(root, "MANIFEST.json")), J.FULL);
        m.requireKeys(0, "format,files");
        if (!m.isStr(m.get(0, "format"), MANIFEST_FORMAT)) revert ReplayFormat("manifest.format", 0);
        uint256[] memory files = m.items(m.get(0, "files"));
        RpShard[] memory found = new RpShard[](files.length);
        uint256 n;
        for (uint256 i; i < files.length; ++i) {
            if (_manifestEntry(m, files, i, found[n])) n++;
        }
        RpShard[] memory out = new RpShard[](n);
        for (uint256 i; i < n; ++i) {
            uint256 index = found[i].index;
            if (index == 0 || index > n || out[index - 1].index != 0) {
                revert ReplayFormat("manifest.shardGap", index);
            }
            out[index - 1] = found[i];
        }
        if (n != shards) revert ReplayFormat("manifest.shardCount", n);
        _checkDirectory(string.concat(root, "machine"), out);
        return out;
    }

    /// @dev Checks entry `i` of the MANIFEST; when it is a machine.tx shard, fills `s` and returns true.
    function _manifestEntry(JDoc memory m, uint256[] memory files, uint256 i, RpShard memory s)
        private
        pure
        returns (bool)
    {
        uint256 f = files[i];
        m.requireKeys(f, "path,sha256,seed,op,count");
        bytes memory path = bytes(m.getStr(f, "path"));
        for (uint256 j; j < i; ++j) {
            if (keccak256(bytes(m.getStr(files[j], "path"))) == keccak256(path)) {
                revert ReplayFormat("manifest.duplicatePath", m.start[f]);
            }
        }
        bytes memory op = bytes(m.getStr(f, "op"));
        if (_has(path, "sequence") || _has(op, "sequence")) revert ReplayFormat("manifest.sequences", m.start[f]);
        bool machineOp = keccak256(op) == keccak256(bytes(MACHINE_OP));
        if (machineOp != _startsWith(path, "machine/")) revert ReplayFormat("manifest.machinePath", m.start[f]);
        if (!machineOp) return false;
        s.index = _shardIndex(path, m.start[f]);
        s.path = string(path);
        s.sha = m.getB32(f, "sha256");
        s.count = m.getUint(f, "count", 64);
        s.seed = m.getStr(f, "seed");
        _checkSeed(bytes(s.seed), m.start[f]);
        return true;
    }

    /// @dev Both the generator's minimal hex and the fixture's zero-padded uint64 are valid seeds.
    function _checkSeed(bytes memory seed, uint256 at) private pure {
        if (seed.length < 3 || seed.length > 18 || !_startsWith(seed, "0x")) {
            revert ReplayFormat("manifest.seed", at);
        }
        for (uint256 i = 2; i < seed.length; ++i) {
            bytes1 c = seed[i];
            if (!(c >= "0" && c <= "9") && !(c >= "a" && c <= "f")) revert ReplayFormat("manifest.seed", at);
        }
    }

    /// @dev `machine/machine-tx-<n>.json`, n decimal without leading zero.
    function _shardIndex(bytes memory path, uint256 at) private pure returns (uint256 n) {
        bytes memory prefix = bytes(SHARD_PREFIX);
        uint256 end = path.length;
        if (!_startsWith(path, SHARD_PREFIX) || end < prefix.length + 6 || !_endsWith(path, ".json")) {
            revert ReplayFormat("manifest.machinePath", at);
        }
        uint256 last = end - 5;
        if (path[prefix.length] == "0") revert ReplayFormat("manifest.machinePath", at);
        for (uint256 k = prefix.length; k < last; ++k) {
            uint8 c = uint8(path[k]);
            if (c < 0x30 || c > 0x39 || last - prefix.length > 4) revert ReplayFormat("manifest.machinePath", at);
            n = n * 10 + (c - 0x30);
        }
    }

    /// @dev Every directory entry must be a regular file named by the MANIFEST.
    function _checkDirectory(string memory dir, RpShard[] memory shards) private view {
        VmSafe.DirEntry[] memory e = vm.readDir(dir);
        bool[] memory seen = new bool[](shards.length);
        for (uint256 i; i < e.length; ++i) {
            if (bytes(e[i].errorMessage).length != 0) revert ReplayFormat("inventory.dir", i);
            if (e[i].depth == 0) continue;
            bytes memory name = _basename(bytes(e[i].path));
            if (e[i].isDir || e[i].isSymlink) revert ReplayFormat("inventory.notRegular", i);
            uint256 k = _shardNamed(shards, name);
            if (k == J.NONE) revert ReplayFormat("inventory.unlistedFile", i);
            seen[k] = true;
        }
        for (uint256 k; k < shards.length; ++k) {
            if (!seen[k]) revert ReplayFormat("inventory.missingFile", shards[k].index);
        }
    }

    function _shardNamed(RpShard[] memory shards, bytes memory name) private pure returns (uint256) {
        for (uint256 k; k < shards.length; ++k) {
            if (keccak256(_basename(bytes(shards[k].path))) == keccak256(name)) return k;
        }
        return J.NONE;
    }

    /// @notice Reads one shard, checks its bytes and root against the MANIFEST entry, and indexes it to `depth`.
    function _openShard(string memory root, RpShard memory s, uint256 depth)
        internal
        view
        returns (JDoc memory d, uint256[] memory vectors)
    {
        bytes memory raw = vm.readFileBinary(string.concat(root, s.path));
        if (sha256(raw) != s.sha) revert ReplayFormat("shard.sha256", s.index);
        d = J.parse(raw, depth);
        d.requireKeys(0, "format,op,seed,vectors");
        if (!d.isStr(d.get(0, "format"), VECTORS_FORMAT)) revert ReplayFormat("shard.format", s.index);
        if (!d.isStr(d.get(0, "op"), MACHINE_OP)) revert ReplayFormat("shard.op", s.index);
        if (!d.isStr(d.get(0, "seed"), s.seed)) revert ReplayFormat("shard.seed", s.index);
        vectors = d.items(d.get(0, "vectors"));
        if (vectors.length != s.count) revert ReplayFormat("shard.count", s.index);
    }

    /// @notice The id hashes of one shard, in order, after the key, op and id checks of every vector.
    function shardIds(string memory root, RpShard memory s) external view returns (bytes32[] memory ids) {
        (JDoc memory d, uint256[] memory vectors) = _openShard(root, s, 3);
        ids = new bytes32[](vectors.length);
        for (uint256 i; i < vectors.length; ++i) {
            uint256 v = vectors[i];
            d.requireKeys(v, VECTOR_KEYS);
            if (!d.isStr(d.get(v, "op"), MACHINE_OP)) revert ReplayFormat("vector.op", d.start[v]);
            ids[i] = keccak256(bytes(d.idAt(d.get(v, "id"))));
            for (uint256 j; j < i; ++j) {
                if (ids[j] == ids[i]) revert ReplayFormat("inventory.duplicateId", d.start[v]);
            }
        }
    }

    function inventoryShardIds(string memory root, RpShard memory s) external view returns (bytes32[] memory ids) {
        bytes memory raw = vm.readFileBinary(string.concat(root, s.path));
        if (sha256(raw) != s.sha) revert ReplayFormat("shard.sha256", s.index);
        string memory doc = string(raw);
        string[] memory decoded;
        if (s.count == 0) {
            decoded = vm.parseJsonStringArray(doc, ".vectors");
        } else if (s.count == 1) {
            decoded = new string[](1);
            decoded[0] = vm.parseJsonString(doc, ".vectors[*].id");
        } else {
            decoded = abi.decode(vm.parseJson(doc, ".vectors[*].id"), (string[]));
        }
        if (decoded.length != s.count) revert ReplayFormat("shard.count", s.index);
        ids = new bytes32[](decoded.length);
        for (uint256 i; i < decoded.length; ++i) {
            _checkIdChars(bytes(decoded[i]), i);
            ids[i] = keccak256(bytes(decoded[i]));
        }
    }

    /// @notice The whole inventory under `root`: shards, bytes, counts and ids unique across shards. Returns the
    /// shards and the id hashes in shard order.
    function inventoryAll(string memory root, uint256 shards)
        external
        view
        returns (RpShard[] memory sh, bytes32[] memory ids)
    {
        sh = _inventory(root, shards);
        uint256 total;
        for (uint256 i; i < sh.length; ++i) {
            total += sh[i].count;
        }
        ids = new bytes32[](total);
        uint256 k;
        for (uint256 i; i < sh.length; ++i) {
            bytes32[] memory h = this.shardIds(root, sh[i]);
            for (uint256 j; j < h.length; ++j) {
                for (uint256 q; q < k; ++q) {
                    if (ids[q] == h[j]) revert ReplayFormat("inventory.duplicateId", sh[i].index);
                }
                ids[k++] = h[j];
            }
        }
    }

    function _requireInventoryId(bytes32[] memory ids, uint256 used, bytes32 hash, string memory id) internal pure {
        if (!_hasInventoryId(ids, used, hash)) revert ReplayFormat(string.concat("inventory.orphan:", id), 0);
    }

    function _hasInventoryId(bytes32[] memory ids, uint256 used, bytes32 hash) internal pure returns (bool) {
        for (uint256 i; i < used; ++i) {
            if (ids[i] == hash) return true;
        }
        return false;
    }

    /// @notice Every entry in `dir` must be a regular JSON file. Return the names in order.
    function _sequenceFiles(string memory dir) internal view returns (string[] memory out) {
        VmSafe.DirEntry[] memory e = vm.readDir(dir);
        out = new string[](e.length);
        uint256 n;
        for (uint256 i; i < e.length; ++i) {
            if (bytes(e[i].errorMessage).length != 0) revert ReplayFormat("sequences.dir", i);
            if (e[i].depth == 0) continue;
            bytes memory name = _basename(bytes(e[i].path));
            if (e[i].isDir || e[i].isSymlink || name.length <= 5 || name[0] == "." || !_endsWith(name, ".json")) {
                revert ReplayFormat("sequences.file", i);
            }
            out[n++] = string(name);
        }
        assembly ("memory-safe") {
            mstore(out, n)
        }
        for (uint256 i = 1; i < n; ++i) {
            for (uint256 j = i; j > 0 && _less(bytes(out[j]), bytes(out[j - 1])); --j) {
                (out[j], out[j - 1]) = (out[j - 1], out[j]);
            }
        }
    }

    /// @notice The step count of one sequence file, after its root checks; the id is `sequence/<file stem>`.
    function sequenceSteps(string memory dir, string memory name) external view returns (string memory id, uint256) {
        JDoc memory d = J.parse(vm.readFileBinary(string.concat(dir, "/", name)), 2);
        id = _sequenceRoot(d, name);
        return (id, d.count[d.get(0, "steps")]);
    }

    function _sequenceRoot(JDoc memory d, string memory name) internal pure returns (string memory id) {
        d.requireKeys(0, "format,id,worlds,steps");
        if (!d.isStr(d.get(0, "format"), SEQUENCE_FORMAT)) revert ReplayFormat("sequence.format", 0);
        id = d.idAt(d.get(0, "id"));
        bytes memory n = bytes(name);
        if (n.length <= 5 || !_endsWith(n, ".json")) revert ReplayFormat("sequence.file", 0);
        bytes memory stem = new bytes(n.length - 5);
        for (uint256 i; i < stem.length; ++i) {
            stem[i] = n[i];
        }
        if (keccak256(bytes(id)) != keccak256(bytes.concat("sequence/", stem))) revert ReplayFormat("sequence.id", 0);
        d.requireKind(d.get(0, "worlds"), J.K_OBJECT);
        d.requireKind(d.get(0, "steps"), J.K_ARRAY);
    }

    // ===================================================================================== replay entries

    /// @notice Replays one machine.tx vector (its JSON text). `probe` changes `target` after the build or after the
    /// action (reconstruction tests only; 0 in the corpus replay).
    function replayOne(bytes memory vector, uint256 probe, address target)
        external
        returns (string memory id, bool green, string memory reason)
    {
        RpVerdict memory v;
        (id, v) = _replayVector(vector, probe, target, "");
        green = bytes(v.mismatch).length == 0 && v.unverified == 0;
        reason = v.mismatch;
        if (!green && bytes(reason).length == 0) reason = "unverified observations";
    }

    function replayChecked(bytes memory vector, string memory cause)
        external
        returns (string memory id, RpVerdict memory verdict)
    {
        return _replayVector(vector, 0, address(0), cause);
    }

    function replayStep(
        bytes memory step,
        bytes memory prev,
        bool prevIsWorld,
        bytes memory context,
        string memory cause
    ) external returns (RpVerdict memory) {
        return _replayStep(step, prev, prevIsWorld, context, cause);
    }

    function buildWorld(bytes memory pre, bytes memory context) external {
        _buildSequenceWorld(pre, context);
    }

    /// @notice Replays a sequence with independent live worlds and isolated counterfactual branches.
    function replaySequence(string memory name, RpList memory list) external returns (RpOutcome[] memory) {
        return _replaySequence(SEQUENCES_DIR, name, list);
    }

    function _replaySequence(string memory dir, string memory name, RpList memory list)
        internal
        returns (RpOutcome[] memory out)
    {
        return _replaySequenceDocument(vm.readFileBinary(string.concat(dir, "/", name)), name, list);
    }

    function _replaySequenceDocument(bytes memory raw, string memory name, RpList memory list)
        internal
        returns (RpOutcome[] memory out)
    {
        RpSeq memory q;
        q.d = _parseUnmetered(raw, 3);
        q.id = _sequenceRoot(q.d, name);
        q.worlds = q.d.members(q.d.get(0, "worlds"));
        q.steps = q.d.items(q.d.get(0, "steps"));
        _indexSequence(q, list);
        _validateSequenceContexts(q);
        _startWorlds(q);
        out = new RpOutcome[](q.steps.length);
        for (uint256 k; k < q.steps.length; ++k) {
            out[k] = _sequenceStep(q, k);
        }
        for (uint256 w; w < q.snap.length; ++w) {
            _deleteReplaySnapshot(q.snap[w]);
        }
    }

    function _indexSequence(RpSeq memory q, RpList memory list) private pure {
        uint256 n = q.steps.length;
        if (n == 0) revert ReplayFormat("sequence.empty", 0);
        if (q.worlds.length == 0 || q.worlds.length > 2 || q.d.find(q.d.get(0, "worlds"), "A") == J.NONE) {
            revert ReplayFormat("sequence.worlds", 0);
        }
        for (uint256 w; w < q.worlds.length; ++w) {
            bytes32 name = keccak256(bytes(q.d.keyText(q.worlds[w])));
            if (name != keccak256("A") && name != keccak256("B")) revert ReplayFormat("sequence.worlds", w);
            q.d.requireKeys(q.worlds[w], "context,pre");
        }
        q.lane = new uint256[](n);
        q.prev = new uint256[](n);
        q.causes = new string[](n);
        q.trackOf = new uint256[](n);
        q.tracks = new RpTrack[](n);
        q.snap = new uint256[](q.worlds.length);
        uint256[] memory last = new uint256[](q.worlds.length);
        for (uint256 w; w < last.length; ++w) {
            last[w] = J.NONE;
        }
        for (uint256 k; k < n; ++k) {
            uint256 w = _worldOf(q.d, q.worlds, q.steps[k]);
            q.lane[k] = w;
            q.prev[k] = last[w];
            last[w] = k;
            q.trackOf[k] = J.NONE;
            uint256 entry = _listed(list, _stepId(q.id, k));
            q.causes[k] = entry == J.NONE ? "" : list.cause[entry];
            if (_startsWith(bytes(q.causes[k]), "cascade:")) _indexTrack(q, k);
        }
    }

    function _indexTrack(RpSeq memory q, uint256 k) private pure {
        (uint256 first, uint256 second) = _cascadeRefs(q.id, q.lane, k, bytes(q.causes[k]));
        uint256 t;
        for (; t < q.nTracks; ++t) {
            if (q.tracks[t].first == first && q.tracks[t].second == second) break;
        }
        if (t == q.nTracks) {
            q.tracks[t].first = first;
            q.tracks[t].second = second;
            ++q.nTracks;
        }
        q.tracks[t].lastUse = k;
        q.trackOf[k] = t;
    }

    function _cascadeRefs(string memory id, uint256[] memory lane, uint256 k, bytes memory cause)
        internal
        pure
        returns (uint256 first, uint256 second)
    {
        uint256 split = _cascadeSplit(cause);
        first = _cascadeRef(id, lane, k, _slice(cause, 8, split));
        second = J.NONE;
        if (split != cause.length) {
            second = _cascadeRef(id, lane, k, _slice(cause, split + 1, cause.length));
            if (second <= first) revert ReplayFormat("cascade.order", k);
        }
    }

    function _cascadeRef(string memory id, uint256[] memory lane, uint256 k, bytes memory reference_)
        private
        pure
        returns (uint256)
    {
        bytes32 h = keccak256(reference_);
        for (uint256 j; j < k; ++j) {
            if (keccak256(bytes(_stepId(id, j))) != h) continue;
            if (lane[j] != lane[k]) revert ReplayFormat("cascade.world", k);
            return j;
        }
        revert ReplayFormat("cascade.predecessor", k);
    }

    function _stepId(string memory id, uint256 k) private pure returns (string memory) {
        return string.concat(id, "/", vm.toString(k));
    }

    function _validateSequenceContexts(RpSeq memory q) private pure {
        uint256 previousChain;
        for (uint256 w; w < q.worlds.length; ++w) {
            JDoc memory ctx = J.parse(_context(q, w), J.FULL);
            _validateContext(ctx, 0);
            uint256 chain = ctx.getUint(0, "chainId", 64);
            if (w != 0 && chain == previousChain) revert ReplayFormat("sequence.chainId", w);
            previousChain = chain;
        }
    }

    function _startWorlds(RpSeq memory q) private {
        uint256 base = vm.snapshotState();
        for (uint256 w; w < q.worlds.length; ++w) {
            if (w != 0) _restoreReplaySnapshot(base, false);
            this.buildWorld(bytes(q.d.text(q.d.get(q.worlds[w], "pre"))), _context(q, w));
            q.snap[w] = vm.snapshotState();
        }
        _deleteReplaySnapshot(base);
    }

    function _context(RpSeq memory q, uint256 w) private pure returns (bytes memory) {
        return bytes(q.d.text(q.d.get(q.worlds[w], "context")));
    }

    function _preNode(RpSeq memory q, uint256 k) private pure returns (uint256) {
        uint256 prev = q.prev[k];
        return prev == J.NONE ? q.d.get(q.worlds[q.lane[k]], "pre") : q.steps[prev];
    }

    function _sequenceStep(RpSeq memory q, uint256 k) private returns (RpOutcome memory o) {
        uint256 w = q.lane[k];
        _restoreReplaySnapshot(q.snap[w], true);
        o = _runStep(q, k, q.causes[k]);
        q.snap[w] = vm.snapshotState();
        for (uint256 i; i < q.nTracks; ++i) {
            RpTrack memory t = q.tracks[i];
            if (q.lane[t.first] != w || k < t.first || k > t.lastUse) continue;
            if (k == t.first) {
                if (_proved(o, q.causes[k])) {
                    _restoreReplaySnapshot(q.snap[w], false);
                    _savePatchedBranch(q, t, k);
                }
            } else if (t.active) {
                _advanceBranch(q, t, i, k, o);
            }
        }
    }

    function _runStep(RpSeq memory q, uint256 k, string memory cause) private returns (RpOutcome memory o) {
        o.id = _stepId(q.id, k);
        bytes memory step = bytes(q.d.text(q.steps[k]));
        bytes memory prev = bytes(q.d.text(_preNode(q, k)));
        bytes memory context = _context(q, q.lane[k]);
        try this.replayStep(step, prev, q.prev[k] == J.NONE, context, cause) returns (RpVerdict memory v) {
            o.verdict = v;
        } catch (bytes memory err) {
            o.hard = true;
            o.verdict.mismatch = _describe(err);
        }
    }

    function _savePatchedBranch(RpSeq memory q, RpTrack memory t, uint256 k) private {
        bytes memory prev = bytes(q.d.text(_preNode(q, k)));
        bytes memory step = bytes(q.d.text(q.steps[k]));
        t.active = this.restoreCascadeDelta(prev, q.prev[k] == J.NONE, step);
        if (t.active) t.snap = vm.snapshotState();
    }

    function _advanceBranch(RpSeq memory q, RpTrack memory t, uint256 i, uint256 k, RpOutcome memory live) private {
        _restoreReplaySnapshot(t.snap, true);
        bool patch = k == t.second;
        RpOutcome memory shadow = _runStep(q, k, patch ? q.causes[k] : "");
        t.active = false;
        if (patch) {
            if (_proved(live, q.causes[k]) && _proved(shadow, q.causes[k])) _savePatchedBranch(q, t, k);
            return;
        }
        if (shadow.hard) return;
        if (q.trackOf[k] == i && _cascadeProved(live, shadow)) {
            live.verdict.cause = q.causes[k];
            live.verdict.unverified |= shadow.verdict.unverified;
        }
        if (k != t.lastUse) {
            t.active = true;
            t.snap = vm.snapshotState();
        }
    }

    function _proved(RpOutcome memory o, string memory cause) internal pure returns (bool) {
        return !o.hard && bytes(o.verdict.mismatch).length != 0 && bytes(cause).length != 0
            && keccak256(bytes(o.verdict.cause)) == keccak256(bytes(cause));
    }

    function _cascadeProved(RpOutcome memory live, RpOutcome memory shadow) internal pure returns (bool) {
        return !live.hard && bytes(live.verdict.mismatch).length != 0 && !shadow.hard
            && bytes(shadow.verdict.mismatch).length == 0;
    }

    function _worldOf(JDoc memory d, uint256[] memory worlds, uint256 step) private pure returns (uint256) {
        d.requireKeys(step, "world,action,expected");
        uint256 n = d.get(step, "world");
        for (uint256 w; w < worlds.length; ++w) {
            if (d.isStr(n, d.keyText(worlds[w]))) return w;
        }
        revert ReplayFormat("step.world", d.start[step]);
    }

    /// @notice Replays the vectors of shard `s` under `root` whose index is `part` modulo `parts`, each on a fresh copy of
    /// the base state, and judges each outcome against the closed list.
    function _replayShard(string memory root, RpShard memory s, RpList memory list, uint256 part, uint256 parts)
        internal
        returns (RpGate memory g)
    {
        (JDoc memory d, uint256[] memory vectors) = _openShard(root, s, 3);
        for (uint256 i = part; i < vectors.length; i += parts) {
            uint256 fmp;
            assembly ("memory-safe") {
                fmp := mload(0x40)
            }
            RpOutcome memory o = _tryVector(d, vectors[i], list);
            if (o.hard) o.id = string.concat(s.path, " vector ", vm.toString(i));
            _judge(list, o, g);
            // Nothing allocated after `fmp` is still referenced: the next vector reuses that memory.
            assembly ("memory-safe") {
                mstore(0x40, fmp)
            }
        }
    }

    /// @dev One vector on a fresh copy of the state. The vector text is passed as a view into the shard buffer: the
    /// word before the span is lent as its length word and given back after the call.
    function _tryVector(JDoc memory d, uint256 node, RpList memory list) internal returns (RpOutcome memory o) {
        uint256 entry = _listed(list, d.idAt(d.get(node, "id")));
        string memory cause = entry == J.NONE ? "" : list.cause[entry];
        bytes memory buf = d.b;
        uint256 s = d.start[node];
        uint256 len = d.end[node] - s;
        bytes memory v;
        bytes32 saved;
        assembly ("memory-safe") {
            v := add(buf, s)
            saved := mload(v)
            mstore(v, len)
        }
        uint256 snap = vm.snapshotState();
        try this.replayChecked(v, cause) returns (string memory id, RpVerdict memory verdict) {
            o.id = id;
            o.verdict = verdict;
        } catch (bytes memory err) {
            o.hard = true;
            o.verdict.mismatch = _describe(err);
        }
        assembly ("memory-safe") {
            mstore(v, saved)
        }
        _restoreReplaySnapshot(snap, true);
    }

    // ======================================================================================= closed list

    /// @notice Select and validate the closed list for the implementation and corpus under replay.
    function _list() internal view returns (RpList memory) {
        (string memory text, uint256 count) = ReplayExpectedReds.text(IMPL_ADDR.codehash, _corpusHash());
        return _checkedList(text, count);
    }

    /// @dev The list text must hold exactly the number of entries its base declares.
    function _checkedList(string memory text, uint256 count) internal pure returns (RpList memory list) {
        list = _parseList(bytes(text));
        if (list.hash.length != count) revert ReplayFormat("list.count", list.hash.length);
    }

    function _corpusHash() internal view returns (bytes32 digest) {
        digest = sha256(vm.readFileBinary(string.concat(VECTORS_ROOT, "MANIFEST.json")));
        string[] memory files = _sequenceFiles(SEQUENCES_DIR);
        for (uint256 i; i < files.length; ++i) {
            string memory file = files[i];
            bytes32 content = sha256(vm.readFileBinary(string.concat(SEQUENCES_DIR, "/", file)));
            digest = sha256(abi.encodePacked(digest, sha256(bytes(file)), content));
        }
    }

    function _parseList(bytes memory t) internal pure returns (RpList memory l) {
        uint256 n;
        for (uint256 i; i < t.length; ++i) {
            if (t[i] == "\n") n++;
        }
        if (t.length != 0 && t[t.length - 1] != "\n") revert ReplayFormat("list.line", t.length);
        l.hash = new bytes32[](n);
        l.id = new string[](n);
        l.cause = new string[](n);
        uint256 start;
        uint256 k;
        for (uint256 i; i < t.length; ++i) {
            if (t[i] != "\n") continue;
            _listLine(l, k, _slice(t, start, i), start);
            k++;
            start = i + 1;
        }
    }

    function _listLine(RpList memory l, uint256 k, bytes memory line, uint256 at) private pure {
        uint256 sp = J.NONE;
        for (uint256 i; i < line.length; ++i) {
            if (line[i] == " ") {
                if (sp != J.NONE) revert ReplayFormat("list.line", at);
                sp = i;
            }
        }
        if (sp == J.NONE || sp == 0) revert ReplayFormat("list.line", at);
        bytes memory id = _slice(line, 0, sp);
        bytes memory cause = _slice(line, sp + 1, line.length);
        _checkIdChars(id, at);
        if (!_knownCause(cause)) revert ReplayFormat("list.cause", at);
        bytes32 h = keccak256(id);
        for (uint256 j; j < k; ++j) {
            if (l.hash[j] == h) revert ReplayFormat("list.duplicate", at);
        }
        l.hash[k] = h;
        l.id[k] = string(id);
        l.cause[k] = string(cause);
    }

    function _knownCause(bytes memory c) private pure returns (bool) {
        if (keccak256(c) == keccak256("pq-birth")) return true;
        if (_startsWith(c, "inactive:")) {
            bytes memory name = _slice(c, 9, c.length);
            bytes memory set = bytes(INACTIVE_NAMES);
            uint256 start;
            for (uint256 i; i <= set.length; ++i) {
                if (i == set.length || set[i] == ",") {
                    if (keccak256(_slice(set, start, i)) == keccak256(name)) return true;
                    start = i + 1;
                }
            }
            return false;
        }
        if (_startsWith(c, "cascade:sequence/")) {
            uint256 split = _cascadeSplit(c);
            _checkIdChars(_slice(c, 8, split), 0);
            if (split != c.length) _checkIdChars(_slice(c, split + 1, c.length), 0);
            return true;
        }
        return false;
    }

    function _cascadeSplit(bytes memory cause) private pure returns (uint256 split) {
        split = cause.length;
        for (uint256 i = 8; i < cause.length; ++i) {
            if (cause[i] == "+") return i;
        }
    }

    function _checkIdChars(bytes memory x, uint256 at) private pure {
        if (x.length == 0) revert ReplayFormat("list.id", at);
        for (uint256 i; i < x.length; ++i) {
            bytes1 c = x[i];
            bool ok = (c >= "a" && c <= "z") || (c >= "0" && c <= "9") || c == "." || c == "/" || c == "_" || c == "-";
            if (!ok) revert ReplayFormat("list.id", at);
        }
    }

    function _listed(RpList memory l, string memory id) internal pure returns (uint256) {
        bytes32 h = keccak256(bytes(id));
        for (uint256 i; i < l.hash.length; ++i) {
            if (l.hash[i] == h) return i;
        }
        return J.NONE;
    }

    /// @notice Reject hard errors and unexpected differences. Count incomplete observations explicitly.
    function _judge(RpList memory l, RpOutcome memory o, RpGate memory g) internal {
        g.executed++;
        if (o.hard) {
            g.failures++;
            emit log_named_string("replay error", string.concat(o.id, ": ", o.verdict.mismatch));
            return;
        }
        if (o.verdict.unverified != 0) {
            g.unverified++;
            emit log_named_uint(string.concat("unverified observations: ", o.id), o.verdict.unverified);
        }
        uint256 i = _listed(l, o.id);
        bool red = bytes(o.verdict.mismatch).length != 0;
        if (!red && i == J.NONE) return;
        if (i != J.NONE && _proved(o, l.cause[i])) {
            g.listedRed++;
            emit log_named_string("listed red", string.concat(o.id, " [", l.cause[i], "]: ", o.verdict.mismatch));
            return;
        }
        g.failures++;
        if (i == J.NONE) {
            emit log_named_string("red outside the list", string.concat(o.id, ": ", o.verdict.mismatch));
        } else if (!red) {
            emit log_named_string("listed red lacks observed difference", string.concat(o.id, " [", l.cause[i], "]"));
        } else {
            emit log_named_string(
                "listed cause not proved", string.concat(o.id, " [", l.cause[i], "]: ", o.verdict.mismatch)
            );
        }
    }

    // ============================================================================================= errors

    /// @dev A readable form of the revert data of a replay error.
    function _describe(bytes memory err) internal pure returns (string memory) {
        if (err.length < 4) return string.concat("revert ", vm.toString(err));
        bytes4 sel = bytes4(err);
        bytes memory args = _slice(err, 4, err.length);
        if (sel == ReplayFormat.selector) {
            (string memory rule, uint256 at) = abi.decode(args, (string, uint256));
            return string.concat("format ", rule, " at ", vm.toString(at));
        }
        if (sel == ReplayReconstruction.selector) {
            (string memory cause, address a) = abi.decode(args, (string, address));
            return string.concat("reconstruction: ", cause, " at ", vm.toString(a));
        }
        if (sel == ReplayUnsupported.selector) {
            (string memory what, address a) = abi.decode(args, (string, address));
            return string.concat("unsupported: ", what, " at ", vm.toString(a));
        }
        if (sel == ReplayTrace.selector) {
            (string memory what, uint256 index) = abi.decode(args, (string, uint256));
            return string.concat("trace: ", what, " at entry ", vm.toString(index));
        }
        if (sel == bytes4(keccak256("Error(string)"))) return string.concat("Error: ", abi.decode(args, (string)));
        return string.concat("revert ", vm.toString(err));
    }

    /// @dev The rule of a ReplayFormat revert, or the empty string for any other revert data.
    function _formatRule(bytes memory err) internal pure returns (string memory) {
        if (err.length < 4 || bytes4(err) != ReplayFormat.selector) return "";
        (string memory rule,) = abi.decode(_slice(err, 4, err.length), (string, uint256));
        return rule;
    }

    // ============================================================================================= bytes

    function _slice(bytes memory b, uint256 s, uint256 e) internal pure returns (bytes memory out) {
        out = new bytes(e - s);
        for (uint256 i; i < out.length; ++i) {
            out[i] = b[s + i];
        }
    }

    function _basename(bytes memory p) internal pure returns (bytes memory) {
        uint256 s;
        for (uint256 i; i < p.length; ++i) {
            if (p[i] == "/" || p[i] == "\\") s = i + 1;
        }
        return _slice(p, s, p.length);
    }

    function _startsWith(bytes memory b, string memory p) internal pure returns (bool) {
        bytes memory x = bytes(p);
        if (b.length < x.length) return false;
        for (uint256 i; i < x.length; ++i) {
            if (b[i] != x[i]) return false;
        }
        return true;
    }

    function _endsWith(bytes memory b, string memory p) internal pure returns (bool) {
        bytes memory x = bytes(p);
        if (b.length < x.length) return false;
        uint256 o = b.length - x.length;
        for (uint256 i; i < x.length; ++i) {
            if (b[o + i] != x[i]) return false;
        }
        return true;
    }

    function _has(bytes memory b, string memory p) internal pure returns (bool) {
        bytes memory x = bytes(p);
        if (b.length < x.length) return false;
        for (uint256 o; o + x.length <= b.length; ++o) {
            bool all = true;
            for (uint256 i; i < x.length && all; ++i) {
                if (b[o + i] != x[i]) all = false;
            }
            if (all) return true;
        }
        return false;
    }

    function _less(bytes memory a, bytes memory b) internal pure returns (bool) {
        uint256 n = a.length < b.length ? a.length : b.length;
        for (uint256 i; i < n; ++i) {
            if (a[i] != b[i]) return uint8(a[i]) < uint8(b[i]);
        }
        return a.length < b.length;
    }
}
