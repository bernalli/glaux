// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {ENTRYPOINT} from "../../src/lib/GlauxConstants.sol";
import {WorldStateReader} from "./WorldStateReader.sol";
import {WorldActionRunner} from "./WorldActionRunner.sol";

/// @notice Two independent worlds over one EVM: a base snapshot, two initial contexts and two journals of immutable
/// actions. Activating a world restores the base and replays only that world's journal.
/// @dev An internal library. The Session lives in memory of the test contract's frame and is never written to the
/// storage of the test or of any contract a snapshot restores. Isolation is the full EVM snapshot; the projection of
/// WorldStateReader is an observer only and is never a list of fields to save. No sibling snapshots are kept and an
/// invalidated snapshot id is never reused. Every operation has a `try` form that returns the exact cause bytes
/// (empty on success) and a reverting form that reverts with those bytes. WorldSwap never measures gas.
///
/// Births. A birth of a glaux account in one world is an action of that world's journal, applied with applyAction
/// and replayed with the rest of the journal; it is never a copy of account slots into the EVM. It is an ordinary
/// ACTION_CALL to GlauxEntry with the Entry calldata of the birth kit and no accountCallData, built by
/// WorldBirth.birthAction (test/worlds/WorldBirth.sol), so no birth action kind exists. A world that needs the
/// account journals its own birth; the other world does not see it. WorldBirthQualification.t.sol qualifies it.
library WorldSwap {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    /// @notice `Session.active` when no world is loaded.
    uint8 internal constant NONE = type(uint8).max;

    // Kinds of SharedBuffer.
    uint8 internal constant SHARED_INITIAL = 1;
    uint8 internal constant SHARED_JOURNALS = 2;
    uint8 internal constant SHARED_ACTION = 3;

    // `what` of ReplayMismatch.
    uint8 internal constant REPLAY_OUTCOME = 1;
    uint8 internal constant REPLAY_PROJECTION = 2;

    // `what` of OracleMismatch.
    uint8 internal constant ORACLE_STATUS = 1;
    uint8 internal constant ORACLE_RETURNDATA = 2;
    uint8 internal constant ORACLE_EVENT_COUNT = 3;
    uint8 internal constant ORACLE_EVENT = 4;

    /// @notice Domain string of the world tag.
    string internal constant WORLD_TAG_DOMAIN = "glaux.world";

    /// @notice Domain string of the genesis link of a journal.
    string internal constant GENESIS_DOMAIN = "glaux.world.genesis";

    // ---------------------------------------------------------------------------------------------------------------
    // Types
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice One sealed journal entry. Immutable once appended.
    /// @dev `worldTag` = worldTag(session, world). `index` = position in its journal. `prevLink` = link of the record
    /// at index - 1, or genesisLink(worldTag) at index 0. `actionHash` = keccak256(encodedAction). `outcomeHash` =
    /// hashOutcome of the functional outcome (success, returndata, committed events with the unmodelled words zeroed).
    /// `projectionHash` = WorldStateReader.projectionHash of the projection after the action. `link` =
    /// recordLink(...) of the six fields above. `encodedAction` is fresh bytes from WorldActionRunner.encodeAction,
    /// shared with no other record and no caller buffer. Failed attempts are journaled as well.
    struct JournalRecord {
        bytes32 worldTag;
        uint32 index;
        bytes32 prevLink;
        bytes32 actionHash;
        bytes32 outcomeHash;
        bytes32 projectionHash;
        bytes32 link;
        bytes encodedAction;
    }

    /// @notice The two worlds of a test, in memory.
    /// @dev `open` is true once `baseSnapshot` holds a live snapshot id (an id may be 0, so the id is never a flag).
    /// `baseSnapshot` is a snapshot of the restored base, replaced after each restore. `active` is NONE or the loaded
    /// world. `sessionTag` = keccak256(abi.encode(initial[0], initial[1], domain)) at begin. `initial[w]` is the
    /// initial context of world w; `journals[w]` its journal. `domain` is the comparison domain: the same logical
    /// addresses in both worlds.
    struct Session {
        bool open;
        uint256 baseSnapshot;
        uint8 active;
        bytes32 sessionTag;
        WorldActionRunner.Context[2] initial;
        JournalRecord[][2] journals;
        WorldStateReader.Domain domain;
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Errors
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice `world` is not 0 or 1.
    error WorldOutOfDomain(uint8 world);

    /// @notice The Session holds no base snapshot (never begun): the "non-existent snapshot" case.
    error NoBaseSnapshot();

    /// @notice vm.revertToStateAndDelete(snapshotId) returned false: the "failed restore" case.
    error RestoreFailed(uint256 snapshotId);

    /// @notice A project call with no world loaded.
    error NoActiveWorld();

    /// @notice The two initial contexts carry the same chain id.
    error WorldsShareChainId(uint64 chainId);

    /// @notice A required fixture contract has no code at its canonical address (ENTRYPOINT or SENDER_CREATOR).
    error FixtureNotInstalled(address account);

    /// @notice Code exists at NONCANONICAL_SENDER_CREATOR: EntryPoint was installed without raising its nonce first.
    error FixtureNotCanonical(address account);

    /// @notice An action's context at `position` carries another chain id than its world's initial context.
    error ContextWorldMismatch(uint256 position, uint64 worldChainId, uint64 actionChainId);

    /// @notice Two buffers of the Session share memory. `kind` is a SHARED_* id. SHARED_INITIAL and SHARED_JOURNALS
    /// give (0, 1); SHARED_ACTION gives the flatIndex of the earlier and the later record holding the same
    /// non-empty encodedAction pointer.
    error SharedBuffer(uint8 kind, uint256 first, uint256 second);

    /// @notice The record at `position` belongs to another world or session: its tag differs from the expected one.
    error JournalWorldMismatch(uint256 position, bytes32 expectedTag, bytes32 recordTag);

    /// @notice The record at `position` repeats `index`, which an earlier position already holds (index < position).
    error DuplicateRecordIndex(uint256 position, uint32 index);

    /// @notice The record at `position` carries `index` > position: an index is missing or the records are reordered.
    error MissingOrReorderedIndex(uint256 position, uint32 index);

    /// @notice The record at `position` names the wrong predecessor link.
    error WrongPredecessor(uint256 position, bytes32 expectedPrevLink, bytes32 recordPrevLink);

    /// @notice The stored link of the record at `position` differs from recordLink of its fields.
    error RecordTampered(uint256 position);

    /// @notice keccak256(encodedAction) of the record at `position` differs from its actionHash.
    error ActionHashMismatch(uint256 position);

    /// @notice The replay of the record at `position` gave another outcome or projection (a REPLAY_* id) than recorded.
    error ReplayMismatch(uint256 position, uint8 what);

    /// @notice The outcome of the action at `position` differs from its oracle: `what` is an ORACLE_* id, `item` the
    /// event index for ORACLE_EVENT, else 0.
    error OracleMismatch(uint256 position, uint8 what, uint256 item);

    /// @notice The projection after the action at `position` differs from its oracle; `readerCause` is the exact cause
    /// from WorldStateReader.compare(got, expected.post).
    error OracleProjectionMismatch(uint256 position, bytes readerCause);

    // ---------------------------------------------------------------------------------------------------------------
    // Pure helpers (definitions used to build and to forge journal records)
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice Tag of world `world` in session `s`:
    /// keccak256(abi.encode(WORLD_TAG_DOMAIN, s.sessionTag, world, s.initial[world].chainId)).
    /// @dev `world` must be 0 or 1; another value panics on the array bound.
    function worldTag(Session memory s, uint8 world) internal pure returns (bytes32) {
        return keccak256(abi.encode(WORLD_TAG_DOMAIN, s.sessionTag, world, s.initial[world].chainId));
    }

    /// @notice prevLink of the first record of the journal with tag `tag`: keccak256(abi.encode(GENESIS_DOMAIN, tag)).
    function genesisLink(bytes32 tag) internal pure returns (bytes32) {
        return keccak256(abi.encode(GENESIS_DOMAIN, tag));
    }

    /// @notice Link of a record: keccak256(abi.encode(tag, index, prevLink, actionHash, outcomeHash, projectionHash)).
    function recordLink(
        bytes32 tag,
        uint32 index,
        bytes32 prevLink,
        bytes32 actionHash,
        bytes32 outcomeHash,
        bytes32 projectionHash
    ) internal pure returns (bytes32) {
        return keccak256(abi.encode(tag, index, prevLink, actionHash, outcomeHash, projectionHash));
    }

    /// @notice Builds a consistently sealed record from its fields: actionHash = keccak256(encodedAction), link =
    /// recordLink(...). The record keeps the `encodedAction` pointer as given (no copy).
    function seal(
        bytes32 tag,
        uint32 index,
        bytes32 prevLink,
        bytes memory encodedAction,
        bytes32 outcomeHash,
        bytes32 projectionHash
    ) internal pure returns (JournalRecord memory r) {
        r.worldTag = tag;
        r.index = index;
        r.prevLink = prevLink;
        r.actionHash = keccak256(encodedAction);
        r.outcomeHash = outcomeHash;
        r.projectionHash = projectionHash;
        r.link = recordLink(tag, index, prevLink, r.actionHash, outcomeHash, projectionHash);
        r.encodedAction = encodedAction;
    }

    /// @notice Index of record `position` of journal `world` in the SharedBuffer order: (world << 128) | position.
    function flatIndex(uint8 world, uint256 position) internal pure returns (uint256) {
        return (uint256(world) << 128) | position;
    }

    /// @dev recordLink of the stored fields of `r` (one argument, to keep the callers' stacks shallow).
    function _linkOf(JournalRecord memory r) private pure returns (bytes32) {
        return keccak256(abi.encode(r.worldTag, r.index, r.prevLink, r.actionHash, r.outcomeHash, r.projectionHash));
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Outcome hash
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice Hash of the functional outcome as the journal records it:
    /// keccak256(abi.encode(o.success, o.returndata, events)), where `events` are o.events with the words listed in
    /// `unmodelledWords` set to zero. The state diff is not part of it.
    /// @dev `o` is not modified: the zeroed words live in fresh copies of the event data. A list entry that has no
    /// event, or a word index past the event data, zeroes nothing.
    function hashOutcome(WorldActionRunner.Outcome memory o, uint256[][] memory unmodelledWords)
        internal
        pure
        returns (bytes32)
    {
        Vm.Log[] memory events = new Vm.Log[](o.events.length);
        for (uint256 i = 0; i < events.length; i++) {
            uint256[] memory list = i < unmodelledWords.length ? unmodelledWords[i] : new uint256[](0);
            Vm.Log memory e = o.events[i];
            events[i] = VmSafe.Log(e.topics, _zeroed(e.data, list), e.emitter);
        }
        return keccak256(abi.encode(o.success, o.returndata, events));
    }

    /// @dev A fresh copy of `data` with the 32-byte words listed in `words` set to zero (indices past the end ignored).
    function _zeroed(bytes memory data, uint256[] memory words) private pure returns (bytes memory copy) {
        copy = bytes.concat(data);
        for (uint256 j = 0; j < words.length; j++) {
            uint256 k = words[j];
            if (k >= copy.length / 32) continue;
            assembly ("memory-safe") {
                mstore(add(add(copy, 32), mul(k, 32)), 0)
            }
        }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // begin
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice Opens a session over the installed fixture. Returns the session and an empty cause, or the exact cause.
    /// @dev Call after the fixture contracts are installed and before any world is mutated. Checks, in this order,
    /// with no cheatcode before the snapshot:
    /// 1. WorldActionRunner.validateContext(a, POS_INITIAL_0), then (b, POS_INITIAL_1);
    /// 2. a.chainId != b.chainId, else WorldsShareChainId;
    /// 3. WorldStateReader.validateDomain(d);
    /// 4. code at ENTRYPOINT, then at SENDER_CREATOR (FixtureNotInstalled), none at NONCANONICAL_SENDER_CREATOR
    ///    (FixtureNotCanonical).
    /// Then deep-copies a, b and d (abi round trip), sets sessionTag, baseSnapshot = vm.snapshotState(), open = true,
    /// active = NONE, two empty journals. On a cause the returned session is closed and no cheatcode ran.
    function tryBegin(
        WorldActionRunner.Context memory a,
        WorldActionRunner.Context memory b,
        WorldStateReader.Domain memory d
    ) internal returns (Session memory s, bytes memory cause) {
        cause = _checkBegin(a, b, d);
        if (cause.length != 0) return (s, cause);
        s.initial[0] = abi.decode(abi.encode(a), (WorldActionRunner.Context));
        s.initial[1] = abi.decode(abi.encode(b), (WorldActionRunner.Context));
        s.domain = abi.decode(abi.encode(d), (WorldStateReader.Domain));
        s.sessionTag = keccak256(abi.encode(s.initial[0], s.initial[1], s.domain));
        s.active = NONE;
        s.baseSnapshot = VM.snapshotState();
        s.open = true;
    }

    /// @notice Reverting form of tryBegin: reverts with the exact cause bytes.
    function begin(
        WorldActionRunner.Context memory a,
        WorldActionRunner.Context memory b,
        WorldStateReader.Domain memory d
    ) internal returns (Session memory s) {
        bytes memory cause;
        (s, cause) = tryBegin(a, b, d);
        _revertWith(cause);
    }

    /// @dev Steps 1-4 of tryBegin; reads code sizes only.
    function _checkBegin(
        WorldActionRunner.Context memory a,
        WorldActionRunner.Context memory b,
        WorldStateReader.Domain memory d
    ) private view returns (bytes memory cause) {
        cause = WorldActionRunner.validateContext(a, WorldActionRunner.POS_INITIAL_0);
        if (cause.length != 0) return cause;
        cause = WorldActionRunner.validateContext(b, WorldActionRunner.POS_INITIAL_1);
        if (cause.length != 0) return cause;
        if (a.chainId == b.chainId) return abi.encodeWithSelector(WorldsShareChainId.selector, a.chainId);
        cause = WorldStateReader.validateDomain(d);
        if (cause.length != 0) return cause;
        if (ENTRYPOINT.code.length == 0) return abi.encodeWithSelector(FixtureNotInstalled.selector, ENTRYPOINT);
        address creator = WorldStateReader.SENDER_CREATOR;
        if (creator.code.length == 0) return abi.encodeWithSelector(FixtureNotInstalled.selector, creator);
        address nonCanonical = WorldStateReader.NONCANONICAL_SENDER_CREATOR;
        if (nonCanonical.code.length != 0) return abi.encodeWithSelector(FixtureNotCanonical.selector, nonCanonical);
        return "";
    }

    // ---------------------------------------------------------------------------------------------------------------
    // activate
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice Loads world `world`: restores the base and replays only that world's journal, in order. Returns empty
    /// bytes on success, else the exact cause.
    /// @dev Steps, in this order, stopping at the first cause:
    /// 1. !s.open: NoBaseSnapshot;
    /// 2. world > 1: WorldOutOfDomain(world);
    /// 3. aliasing, by memory pointer, zero-length buffers ignored: initial[0] vs initial[1] (SHARED_INITIAL),
    ///    journals[0] vs journals[1] (SHARED_JOURNALS), every encodedAction of both journals unique (SHARED_ACTION);
    /// 4. for each position p of journals[world], each check in this order: worldTag (JournalWorldMismatch); index
    ///    < p (DuplicateRecordIndex) or > p (MissingOrReorderedIndex); prevLink against genesisLink or the link of
    ///    record p - 1 (WrongPredecessor); link (RecordTampered); actionHash (ActionHashMismatch);
    ///    WorldActionRunner.decodeAction and validateAction at position p; action chainId equal to
    ///    initial[world].chainId (ContextWorldMismatch);
    /// 5. WorldActionRunner.resetInstrumentation();
    /// 6. vm.revertToStateAndDelete(baseSnapshot) must be true, else RestoreFailed(baseSnapshot);
    /// 7. baseSnapshot = vm.snapshotState();
    /// 8. WorldActionRunner.setContext(initial[world]);
    /// 9. for each record p: WorldActionRunner.run at position p; hashOutcome against the record outcomeHash
    ///    (ReplayMismatch REPLAY_OUTCOME); projectionHash of WorldStateReader.read(domain, world) against the record
    ///    (ReplayMismatch REPLAY_PROJECTION); the decoded oracle (OracleMismatch, OracleProjectionMismatch);
    /// 10. active = world.
    /// A cause in steps 1-4 leaves the Session and the EVM unchanged. A cause from step 6 on sets active = NONE; the
    /// Session stays open on the new base when step 7 ran.
    function tryActivate(Session memory s, uint8 world) internal returns (bytes memory cause) {
        WorldActionRunner.Action[] memory actions;
        (actions, cause) = _checkJournal(s, world);
        if (cause.length != 0) return cause;
        WorldActionRunner.resetInstrumentation();
        s.active = NONE;
        if (!VM.revertToStateAndDelete(s.baseSnapshot)) {
            return abi.encodeWithSelector(RestoreFailed.selector, s.baseSnapshot);
        }
        s.baseSnapshot = VM.snapshotState();
        WorldActionRunner.setContext(s.initial[world]);
        JournalRecord[] memory j = s.journals[world];
        for (uint256 p = 0; p < j.length; p++) {
            cause = _replayOne(s, world, actions[p], j[p], p);
            if (cause.length != 0) return cause;
        }
        s.active = world;
    }

    /// @notice Reverting form of tryActivate: reverts with the exact cause bytes.
    function activate(Session memory s, uint8 world) internal {
        _revertWith(tryActivate(s, world));
    }

    /// @dev Steps 1-4 of tryActivate. Returns the decoded action of every record of `world`, in journal order.
    function _checkJournal(Session memory s, uint8 world)
        private
        pure
        returns (WorldActionRunner.Action[] memory actions, bytes memory cause)
    {
        if (!s.open) return (actions, abi.encodeWithSelector(NoBaseSnapshot.selector));
        if (world > 1) return (actions, abi.encodeWithSelector(WorldOutOfDomain.selector, world));
        cause = _checkAliasing(s);
        if (cause.length != 0) return (actions, cause);
        JournalRecord[] memory j = s.journals[world];
        bytes32 tag = worldTag(s, world);
        actions = new WorldActionRunner.Action[](j.length);
        for (uint256 p = 0; p < j.length; p++) {
            cause = _checkChain(j, p, tag);
            if (cause.length != 0) return (actions, cause);
            (actions[p], cause) = _checkRecordAction(s, world, j[p].encodedAction, p);
            if (cause.length != 0) return (actions, cause);
        }
    }

    /// @dev Step 4 of tryActivate for record p, up to the action hash.
    function _checkChain(JournalRecord[] memory j, uint256 p, bytes32 tag) private pure returns (bytes memory) {
        JournalRecord memory r = j[p];
        if (r.worldTag != tag) return abi.encodeWithSelector(JournalWorldMismatch.selector, p, tag, r.worldTag);
        if (r.index < p) return abi.encodeWithSelector(DuplicateRecordIndex.selector, p, r.index);
        if (r.index > p) return abi.encodeWithSelector(MissingOrReorderedIndex.selector, p, r.index);
        bytes32 prev = p == 0 ? genesisLink(tag) : j[p - 1].link;
        if (r.prevLink != prev) return abi.encodeWithSelector(WrongPredecessor.selector, p, prev, r.prevLink);
        if (_linkOf(r) != r.link) return abi.encodeWithSelector(RecordTampered.selector, p);
        if (keccak256(r.encodedAction) != r.actionHash) return abi.encodeWithSelector(ActionHashMismatch.selector, p);
        return "";
    }

    /// @dev Step 4 of tryActivate for record p, from the decoder on.
    function _checkRecordAction(Session memory s, uint8 world, bytes memory encoded, uint256 p)
        private
        pure
        returns (WorldActionRunner.Action memory a, bytes memory cause)
    {
        (a, cause) = WorldActionRunner.decodeAction(encoded, p);
        if (cause.length != 0) return (a, cause);
        cause = WorldActionRunner.validateAction(a, p);
        if (cause.length != 0) return (a, cause);
        uint64 worldChainId = s.initial[world].chainId;
        if (a.ctx.chainId != worldChainId) {
            return (a, abi.encodeWithSelector(ContextWorldMismatch.selector, p, worldChainId, a.ctx.chainId));
        }
    }

    /// @dev Step 3 of tryActivate.
    function _checkAliasing(Session memory s) private pure returns (bytes memory) {
        if (_ptrContext(s.initial[0]) == _ptrContext(s.initial[1])) {
            return abi.encodeWithSelector(SharedBuffer.selector, SHARED_INITIAL, uint256(0), uint256(1));
        }
        JournalRecord[] memory j0 = s.journals[0];
        JournalRecord[] memory j1 = s.journals[1];
        if (j0.length != 0 && _ptrJournal(j0) == _ptrJournal(j1)) {
            return abi.encodeWithSelector(SharedBuffer.selector, SHARED_JOURNALS, uint256(0), uint256(1));
        }
        // Flatten both journals in SharedBuffer order (world 0, then world 1); zero-length buffers get pointer 0.
        uint256 n = j0.length + j1.length;
        uint256[] memory ptrs = new uint256[](n);
        uint256[] memory flats = new uint256[](n);
        for (uint256 k = 0; k < n; k++) {
            bool first = k < j0.length;
            uint256 p = first ? k : k - j0.length;
            bytes memory enc = first ? j0[p].encodedAction : j1[p].encodedAction;
            ptrs[k] = enc.length == 0 ? 0 : _ptrBytes(enc);
            flats[k] = flatIndex(first ? 0 : 1, p);
        }
        for (uint256 later = 1; later < n; later++) {
            if (ptrs[later] == 0) continue;
            for (uint256 earlier = 0; earlier < later; earlier++) {
                if (ptrs[earlier] == ptrs[later]) {
                    return abi.encodeWithSelector(SharedBuffer.selector, SHARED_ACTION, flats[earlier], flats[later]);
                }
            }
        }
        return "";
    }

    function _ptrContext(WorldActionRunner.Context memory c) private pure returns (uint256 p) {
        assembly ("memory-safe") {
            p := c
        }
    }

    function _ptrJournal(JournalRecord[] memory j) private pure returns (uint256 p) {
        assembly ("memory-safe") {
            p := j
        }
    }

    function _ptrBytes(bytes memory b) private pure returns (uint256 p) {
        assembly ("memory-safe") {
            p := b
        }
    }

    /// @dev Step 9 of tryActivate for record p.
    function _replayOne(
        Session memory s,
        uint8 world,
        WorldActionRunner.Action memory a,
        JournalRecord memory r,
        uint256 p
    ) private returns (bytes memory cause) {
        WorldActionRunner.Outcome memory o;
        (o, cause) = WorldActionRunner.run(a, s.domain, p);
        if (cause.length != 0) return cause;
        if (hashOutcome(o, a.expected.unmodelledWords) != r.outcomeHash) {
            return abi.encodeWithSelector(ReplayMismatch.selector, p, REPLAY_OUTCOME);
        }
        WorldStateReader.Projection memory proj = WorldStateReader.read(s.domain, world);
        if (WorldStateReader.projectionHash(proj) != r.projectionHash) {
            return abi.encodeWithSelector(ReplayMismatch.selector, p, REPLAY_PROJECTION);
        }
        return _checkOracle(o, a.expected, proj, p);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // applyAction
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice Activates `world`, runs one new top-level action, compares it with its oracle and journals a copy.
    /// Returns a deep copy of the outcome and an empty cause, or the exact cause.
    /// @dev Steps, in this order:
    /// 1. static, no cheatcode: !s.open (NoBaseSnapshot); world > 1 (WorldOutOfDomain);
    ///    WorldActionRunner.validateAction(a, POS_NEW); a.ctx.chainId == initial[world].chainId
    ///    (ContextWorldMismatch at POS_NEW);
    /// 2. tryActivate(s, world);
    /// 3. encodeAction(a) into fresh bytes before the run, so later edits of `a` cannot reach the journal;
    /// 4. WorldActionRunner.run(a, domain, POS_NEW);
    /// 5. oracle at POS_NEW: status (ORACLE_STATUS), exact returndata (ORACLE_RETURNDATA), event count
    ///    (ORACLE_EVENT_COUNT), each event with its unmodelled words checked for presence only (ORACLE_EVENT, item =
    ///    event index), then the projection when checkProjection is set (OracleProjectionMismatch);
    /// 6. seals a record (index = journal length, prevLink = last link or genesis) and appends it into a new array of
    ///    length + 1. A contract revert is an outcome and is journaled; a runner or comparison cause is never turned
    ///    into an outcome, and on any cause the journal is unchanged.
    /// A cause from step 4 on also sets active = NONE: the EVM then holds a partial or unjournaled action, and only
    /// a new activate makes the world usable again.
    function tryApplyAction(Session memory s, uint8 world, WorldActionRunner.Action memory a)
        internal
        returns (WorldActionRunner.Outcome memory o, bytes memory cause)
    {
        cause = _checkNew(s, world, a);
        if (cause.length != 0) return (o, cause);
        cause = tryActivate(s, world);
        if (cause.length != 0) return (o, cause);
        bytes memory enc = WorldActionRunner.encodeAction(a);
        WorldActionRunner.Outcome memory r;
        (r, cause) = WorldActionRunner.run(a, s.domain, WorldActionRunner.POS_NEW);
        if (cause.length == 0) {
            WorldStateReader.Projection memory proj = WorldStateReader.read(s.domain, world);
            cause = _checkOracle(r, a.expected, proj, WorldActionRunner.POS_NEW);
            if (cause.length == 0) {
                _append(
                    s, world, enc, hashOutcome(r, a.expected.unmodelledWords), WorldStateReader.projectionHash(proj)
                );
                return (abi.decode(abi.encode(r), (WorldActionRunner.Outcome)), "");
            }
        }
        s.active = NONE;
    }

    /// @notice Reverting form of tryApplyAction: reverts with the exact cause bytes.
    function applyAction(Session memory s, uint8 world, WorldActionRunner.Action memory a)
        internal
        returns (WorldActionRunner.Outcome memory o)
    {
        bytes memory cause;
        (o, cause) = tryApplyAction(s, world, a);
        _revertWith(cause);
    }

    /// @dev Step 1 of tryApplyAction.
    function _checkNew(Session memory s, uint8 world, WorldActionRunner.Action memory a)
        private
        pure
        returns (bytes memory cause)
    {
        if (!s.open) return abi.encodeWithSelector(NoBaseSnapshot.selector);
        if (world > 1) return abi.encodeWithSelector(WorldOutOfDomain.selector, world);
        uint256 pos = WorldActionRunner.POS_NEW;
        cause = WorldActionRunner.validateAction(a, pos);
        if (cause.length != 0) return cause;
        uint64 worldChainId = s.initial[world].chainId;
        if (a.ctx.chainId != worldChainId) {
            return abi.encodeWithSelector(ContextWorldMismatch.selector, pos, worldChainId, a.ctx.chainId);
        }
    }

    /// @dev Step 6 of tryApplyAction: a new journal array of length + 1 holding the old records and the new one.
    function _append(Session memory s, uint8 world, bytes memory enc, bytes32 outcomeHash, bytes32 projHash)
        private
        pure
    {
        JournalRecord[] memory j = s.journals[world];
        uint256 n = j.length;
        JournalRecord memory r;
        r.worldTag = worldTag(s, world);
        r.index = uint32(n);
        r.prevLink = n == 0 ? genesisLink(r.worldTag) : j[n - 1].link;
        r.actionHash = keccak256(enc);
        r.outcomeHash = outcomeHash;
        r.projectionHash = projHash;
        r.link = _linkOf(r);
        r.encodedAction = enc;
        JournalRecord[] memory next = new JournalRecord[](n + 1);
        for (uint256 i = 0; i < n; i++) {
            next[i] = j[i];
        }
        next[n] = r;
        s.journals[world] = next;
    }

    /// @dev Step 5 of tryApplyAction and the oracle part of activate step 9. `e` passed validateAction, so
    /// e.unmodelledWords has one list per expected event.
    function _checkOracle(
        WorldActionRunner.Outcome memory o,
        WorldActionRunner.Expected memory e,
        WorldStateReader.Projection memory proj,
        uint256 pos
    ) private pure returns (bytes memory) {
        if (o.success != e.success) return _oracle(pos, ORACLE_STATUS, 0);
        if (keccak256(o.returndata) != keccak256(e.returndata)) return _oracle(pos, ORACLE_RETURNDATA, 0);
        if (o.events.length != e.events.length) return _oracle(pos, ORACLE_EVENT_COUNT, 0);
        for (uint256 i = 0; i < e.events.length; i++) {
            if (!_sameEvent(o.events[i], e.events[i], e.unmodelledWords[i])) return _oracle(pos, ORACLE_EVENT, i);
        }
        if (e.checkProjection) {
            bytes memory readerCause = WorldStateReader.compare(proj, e.post);
            if (readerCause.length != 0) {
                return abi.encodeWithSelector(OracleProjectionMismatch.selector, pos, readerCause);
            }
        }
        return "";
    }

    function _oracle(uint256 pos, uint8 what, uint256 item) private pure returns (bytes memory) {
        return abi.encodeWithSelector(OracleMismatch.selector, pos, what, item);
    }

    /// @dev Exact emitter, topics and data, except that the listed words of `got.data` are only required to exist
    /// (equal data length); the expected data holds zero there (validateAction).
    function _sameEvent(Vm.Log memory got, Vm.Log memory want, uint256[] memory unmodelled)
        private
        pure
        returns (bool)
    {
        if (got.emitter != want.emitter) return false;
        if (got.topics.length != want.topics.length) return false;
        if (keccak256(abi.encodePacked(got.topics)) != keccak256(abi.encodePacked(want.topics))) return false;
        if (got.data.length != want.data.length) return false;
        return keccak256(_zeroed(got.data, unmodelled)) == keccak256(want.data);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // project
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice Projection of the loaded world: WorldStateReader.read(s.domain, s.active). Returns the projection and
    /// an empty cause, or NoActiveWorld when s.active == NONE.
    function tryProject(Session memory s)
        internal
        view
        returns (WorldStateReader.Projection memory p, bytes memory cause)
    {
        if (s.active == NONE) return (p, abi.encodeWithSelector(NoActiveWorld.selector));
        p = WorldStateReader.read(s.domain, s.active);
    }

    /// @notice Reverting form of tryProject: reverts with the exact cause bytes.
    function project(Session memory s) internal view returns (WorldStateReader.Projection memory p) {
        bytes memory cause;
        (p, cause) = tryProject(s);
        _revertWith(cause);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Internal
    // ---------------------------------------------------------------------------------------------------------------

    /// @dev Reverts with `cause` verbatim when it is not empty.
    function _revertWith(bytes memory cause) private pure {
        if (cause.length != 0) {
            assembly ("memory-safe") {
                revert(add(cause, 32), mload(cause))
            }
        }
    }
}
