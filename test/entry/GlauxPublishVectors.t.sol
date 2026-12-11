// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {VectorReader as R} from "../lib/VectorReader.sol";
import {EHashOpening, GlauxEncoder} from "../lib/GlauxEncoder.sol";
import {Expect} from "../lib/Expect.sol";
import {TrailKit} from "../base/TrailKit.sol";
import {PQ_SCHEME_SLOT, PQ_SCHEME_HASH_SLOT, INIT_POLICY_SLOT} from "../../src/lib/GlauxConstants.sol";

/// @notice Every machine.tx vector of the a-publish family, read from the corpus and replayed on GlauxAccount
/// through its clone: status, exact returndata, logs, balances, the storage writes that happened and the post-state of
/// the seven account slots, all compared with the vector. The test fails if the family is absent, if a row is not
/// replayed, if one of the nine known cases is missing, or if no row ends in Duplicate.
/// @dev Sources: `publishConfig` (spec §7.9): 1. ANCHORED and unlocked else BadState, UPGRADED with no core module
/// gives NoModule; 2. HashOpening with exact consumption else BadEncoding; 3. commitment and the whole PQ root
/// else BadConfig; 4. PUBLISHED_SLOT ==
/// publishKey(st, pqEpoch) else Duplicate; 5. write PUBLISHED_SLOT := key, then emit Configured. Any caller, any value.
/// A failure writes nothing and emits nothing; a success writes only PUBLISHED_SLOT and returns empty data.
/// The inventory reads decoded ids from every machine.tx file checked against the MANIFEST, before and independently
/// of the selection. After the replay two pure rules compare the replayed ids with it: _checkFamily (the family is
/// there, every corpus row was replayed once, the nine known cases are among them) and _checkCorpusOrder (the replay
/// followed the inventory one id at a time). Each rule has negative tests on synthetic lists, through an external
/// entry, on its exact revert data. The pre-world is rebuilt at the base
/// addresses: the clone of the commitment c of a well-formed opening of the family (created through Nick),
/// its balance and its seven storage slots. Each row runs on its own snapshot of the world.
contract GlauxPublishVectorsTest is TrailKit {
    string private constant VECTORS = "test/vectors/";
    string private constant MANIFEST = "test/vectors/MANIFEST.json";
    string private constant MACHINE_OP = "machine.tx";
    string private constant FAMILY = "machine-tx/a-publish/";
    string private constant ID_POS = "machine-tx/a-publish/pos";

    /// @dev The nine reference cases: pos, ctx.action.value, pos-lock, n1-not-anchored, n2-truncated,
    /// n2-trailing, n3-commitment, n3-root and n4-duplicate.
    uint256 private constant KNOWN = 9;
    uint256 private constant K_POS = 0;
    uint256 private constant K_VALUE = 1;
    uint256 private constant K_LOCK = 2;
    uint256 private constant K_NOT_ANCHORED = 3;
    uint256 private constant K_TRUNCATED = 4;
    uint256 private constant K_TRAILING = 5;
    uint256 private constant K_COMMITMENT = 6;
    uint256 private constant K_ROOT = 7;
    uint256 private constant K_DUPLICATE = 8;
    /// @dev The base call and its value mutation.
    uint256 private constant KNOWN_SUCCESSES = 2;

    /// @dev Configured(n, slotHash[4], pqEpoch, keyId[4], salt): one topic, 11 static words of data.
    bytes32 private constant CONFIGURED_TOPIC = keccak256("Configured(uint8,bytes32[4],uint32,bytes32[4],bytes32)");
    uint256 private constant CONFIGURED_DATA_LEN = 352;

    /// @dev The revert reasons of the two completeness rules; an id follows the ones ending in ": ".
    string private constant E_ABSENT = "a-publish: family absent from the corpus";
    string private constant E_COUNT = "a-publish: replayed rows differ from the corpus inventory";
    string private constant E_OUTSIDE = "a-publish: id outside the family: ";
    string private constant E_REPEATED = "a-publish: id replayed twice: ";
    string private constant E_KNOWN = "a-publish: known case missing: ";
    string private constant E_ORDER = "a-publish: replay out of inventory order at: ";

    /// @dev Synthetic inputs of the negative tests: a clone address for the four known ids that name it, and a family
    /// id that is none of the nine.
    address private constant SYNTH_ACCT = address(uint160(0xA11CE));
    string private constant ID_TENTH = "machine-tx/a-publish/tenth";

    /// @dev One row of the family as read from the corpus.
    struct Row {
        string id;
        string v;
    }

    /// @dev One row, read and ready to replay, with the pre-state taken right before the call.
    struct Case {
        string id;
        string v;
        bytes data;
        address sender;
        address acct;
        uint256 value;
        uint256 gas;
        bytes32 c;
        uint256[4] pre4;
        uint256 prePublished;
        uint256 preBalance;
    }

    /// @dev What the call did.
    struct Outcome {
        bool ok;
        bytes ret;
        Vm.Log[] logs;
        Vm.AccountAccess[] accesses;
    }

    /// @dev Storage accesses counted by the step-order check of one case.
    struct SpecAccessCount {
        uint256 reads;
        uint256 writes;
        bool stateRead;
        bool rootRead;
    }

    function setUp() public override {
        super.setUp();
        installEntry();
    }

    // =========================================================================================================
    // test
    // =========================================================================================================

    /// @notice OR-06 / E-7: all the a-publish rows of the corpus, the nine known cases among them, replayed on the
    /// clone with the outcome, logs, writes, balances and seven-slot post-state of each vector, and with the step of
    /// N-06 that each known case names. The replayed ids then pass the two completeness rules against the inventory.
    function test_aPublishVectors_everyRowReplaysOnTheClone() public {
        (Row[] memory rows, bytes32[] memory inventory) = _collectFamily();
        bytes32[] memory commitments = _openingCommitments(rows);
        address acct = _accountOfPos(rows);
        (string[KNOWN] memory ids, string[KNOWN] memory errs) = _knownCases(acct);

        (string[] memory replayed, uint256 successes, uint256 duplicates) = _replayAll(rows, commitments, ids, errs);
        _checkFamily(replayed, inventory.length, acct);
        _checkCorpusOrder(replayed, inventory);
        assertGe(successes, KNOWN_SUCCESSES, "a-publish: fewer successful rows than the two known positives");
        assertGe(duplicates, 1, "a-publish: no row replayed to Duplicate");
    }

    /// @dev Each row on its own snapshot of the world, restored after the row. Returns the ids replayed, in order.
    function _replayAll(
        Row[] memory rows,
        bytes32[] memory commitments,
        string[KNOWN] memory ids,
        string[KNOWN] memory errs
    ) private returns (string[] memory replayed, uint256 successes, uint256 duplicates) {
        replayed = new string[](rows.length);
        for (uint256 i = 0; i < rows.length; i++) {
            uint256 snap = vm.snapshotState();
            (bool ok, bytes memory ret) = _replay(rows[i], commitments, ids, errs);
            replayed[i] = rows[i].id;
            if (ok) successes++;
            else if (keccak256(ret) == keccak256(errDuplicate())) duplicates++;
            assertTrue(vm.revertToState(snap), "world snapshot not restored after a row");
        }
    }

    // =========================================================================================================
    // completeness: two pure rules and their negatives on synthetic lists
    // =========================================================================================================

    /// @dev OR-06 completeness. `familyIds`: the ids the replay executed. `corpusFamilyCount`: the family ids decoded
    /// from every machine.tx file of the MANIFEST, counted before the selection and independently of it. `acct`: the
    /// clone of the pos opening, named by four of the nine known ids. The first broken rule decides the reason: the
    /// family is absent, the replayed rows differ from the corpus count, an id is outside the family, an id was
    /// replayed twice, a known case is missing (Duplicate is the ninth). Where a row sits (its shard, its position) is
    /// not a completeness rule; _checkCorpusOrder ties the replay to the inventory.
    function _checkFamily(string[] memory familyIds, uint256 corpusFamilyCount, address acct) private pure {
        if (corpusFamilyCount == 0) revert(E_ABSENT);
        if (familyIds.length != corpusFamilyCount) revert(E_COUNT);
        for (uint256 i = 0; i < familyIds.length; i++) {
            if (!_hasPrefix(familyIds[i], FAMILY)) revert(string.concat(E_OUTSIDE, familyIds[i]));
            for (uint256 j = 0; j < i; j++) {
                if (_eq(familyIds[i], familyIds[j])) revert(string.concat(E_REPEATED, familyIds[i]));
            }
        }
        (string[KNOWN] memory known,) = _knownCases(acct);
        for (uint256 k = 0; k < KNOWN; k++) {
            if (!_contains(familyIds, known[k])) revert(string.concat(E_KNOWN, known[k]));
        }
    }

    /// @dev The replay executed the inventory ids one at a time, in inventory order: the selection and the decoded
    /// inventory read the same rows, in the same order.
    function _checkCorpusOrder(string[] memory replayed, bytes32[] memory corpusIds) private pure {
        if (replayed.length != corpusIds.length) revert(E_COUNT);
        for (uint256 i = 0; i < replayed.length; i++) {
            if (keccak256(bytes(replayed[i])) != corpusIds[i]) revert(string.concat(E_ORDER, replayed[i]));
        }
    }

    /// @dev External entry to _checkFamily, so that a test reads its exact revert data.
    function familyRule(string[] memory familyIds, uint256 corpusFamilyCount, address acct) external pure {
        _checkFamily(familyIds, corpusFamilyCount, acct);
    }

    /// @dev External entry to _checkCorpusOrder, so that a test reads its exact revert data.
    function corpusOrderRule(string[] memory replayed, bytes32[] memory corpusIds) external pure {
        _checkCorpusOrder(replayed, corpusIds);
    }

    /// @notice OR-06 positive: the family of the corpus, its ids as selected and its count from the decoded inventory,
    /// passes both rules.
    function test_familyRule_acceptsTheCorpusFamily() public {
        (Row[] memory rows, bytes32[] memory inventory) = _collectFamily();
        string[] memory ids = _rowIds(rows);
        Expect.callOk(address(this), abi.encodeCall(this.familyRule, (ids, inventory.length, _accountOfPos(rows))));
        Expect.callOk(address(this), abi.encodeCall(this.corpusOrderRule, (ids, inventory)));
    }

    /// @notice OR-06: the test fails when the corpus has no a-publish row, whatever was replayed.
    function test_familyRule_rejectsAnAbsentFamily() public {
        _expectFamilyRule(new string[](0), 0, E_ABSENT);
        _expectFamilyRule(_nine(), 0, E_ABSENT);
    }

    /// @notice OR-06: each of the nine known cases, Duplicate included, is required. Each one in turn is removed from a
    /// corpus that lists the other eight, then replaced by an unknown family row so that the counts still agree.
    function test_familyRule_rejectsEachMissingKnownCase() public {
        string[] memory nine = _nine();
        for (uint256 k = 0; k < KNOWN; k++) {
            string memory reason = string.concat(E_KNOWN, nine[k]);
            _expectFamilyRule(_without(nine, k), KNOWN - 1, reason);
            string[] memory replaced = _copy(nine);
            replaced[k] = ID_TENTH;
            _expectFamilyRule(replaced, KNOWN, reason);
        }
    }

    /// @notice OR-06: the Duplicate case is required even when every other row was replayed and the counts agree.
    function test_familyRule_rejectsAMissingDuplicateCase() public {
        string[] memory nine = _nine();
        string[] memory eight = _without(nine, K_DUPLICATE);
        string memory reason = string.concat(E_KNOWN, nine[K_DUPLICATE]);
        _expectFamilyRule(eight, KNOWN - 1, reason);
        _expectFamilyRule(_with(eight, ID_TENTH), KNOWN, reason);
    }

    /// @notice OR-06: a tenth family row is admitted when it was replayed, and only then.
    function test_familyRule_admitsATenthIdOnlyWhenReplayed() public {
        string[] memory nine = _nine();
        string[] memory ten = _with(nine, ID_TENTH);
        _expectFamilyOk(ten, KNOWN + 1);
        _expectFamilyRule(nine, KNOWN + 1, E_COUNT);
        _expectFamilyRule(ten, KNOWN, E_COUNT);
    }

    /// @notice OR-06: a row replayed twice fails, one of the nine or a new one, with a corpus count that agrees.
    function test_familyRule_rejectsAnIdReplayedTwice() public {
        string[] memory nine = _nine();
        for (uint256 k = 0; k < KNOWN; k++) {
            _expectFamilyRule(_with(nine, nine[k]), KNOWN + 1, string.concat(E_REPEATED, nine[k]));
        }
        string[] memory ten = _with(nine, ID_TENTH);
        _expectFamilyRule(_with(ten, ID_TENTH), KNOWN + 2, string.concat(E_REPEATED, ID_TENTH));
    }

    /// @notice OR-06: a replayed row whose id is outside the a-publish family fails.
    function test_familyRule_rejectsAnIdOutsideTheFamily() public {
        string memory other = "machine-tx/a-publishing/pos";
        _expectFamilyRule(_with(_nine(), other), KNOWN + 1, string.concat(E_OUTSIDE, other));
    }

    /// @notice The replay must match the inventory at every position and in length.
    function test_corpusOrderRule_rejectsAReplayOutOfInventoryOrder() public {
        string[] memory nine = _nine();
        string[] memory ten = _with(nine, ID_TENTH);
        bytes32[] memory corpus = _hashes(ten);
        _expectOrderOk(ten, corpus);
        _expectOrderRevert(nine, corpus, E_COUNT);
        _expectOrderRevert(ten, _hashes(nine), E_COUNT);

        for (uint256 i; i + 1 < ten.length; ++i) {
            string[] memory moved = _copy(ten);
            (moved[i], moved[i + 1]) = (ten[i + 1], ten[i]);
            _expectFamilyOk(moved, ten.length);
            _expectOrderOk(moved, _hashes(moved));
            _expectOrderRevert(moved, corpus, string.concat(E_ORDER, moved[i]));
        }

        string[] memory replaced = _copy(ten);
        replaced[KNOWN] = "machine-tx/a-publish/other";
        _expectFamilyOk(replaced, ten.length);
        _expectOrderRevert(replaced, corpus, string.concat(E_ORDER, replaced[KNOWN]));
    }

    function _expectOrderRevert(string[] memory ids, bytes32[] memory corpus, string memory reason) private {
        Expect.expectRevertExact(address(this), 0, abi.encodeCall(this.corpusOrderRule, (ids, corpus)), _reason(reason));
    }

    function _expectFamilyRule(string[] memory familyIds, uint256 corpusFamilyCount, string memory reason) private {
        Expect.expectRevertExact(
            address(this),
            0,
            abi.encodeCall(this.familyRule, (familyIds, corpusFamilyCount, SYNTH_ACCT)),
            _reason(reason)
        );
    }

    function _expectFamilyOk(string[] memory familyIds, uint256 corpusFamilyCount) private {
        Expect.callOk(address(this), abi.encodeCall(this.familyRule, (familyIds, corpusFamilyCount, SYNTH_ACCT)));
    }

    function _expectOrderOk(string[] memory replayed, bytes32[] memory corpusIds) private {
        Expect.callOk(address(this), abi.encodeCall(this.corpusOrderRule, (replayed, corpusIds)));
    }

    /// @dev The revert data of revert(reason).
    function _reason(string memory reason) private pure returns (bytes memory) {
        return abi.encodeWithSignature("Error(string)", reason);
    }

    /// @dev The nine known ids for the synthetic clone, in the order of _knownCases.
    function _nine() private pure returns (string[] memory ids) {
        (string[KNOWN] memory known,) = _knownCases(SYNTH_ACCT);
        ids = new string[](KNOWN);
        for (uint256 k = 0; k < KNOWN; k++) {
            ids[k] = known[k];
        }
    }

    // =========================================================================================================
    // corpus
    // =========================================================================================================

    /// @dev Every a-publish row of every machine.tx file of the MANIFEST, in manifest and file order.
    function _collectFamily() private view returns (Row[] memory rows, bytes32[] memory inventory) {
        string memory manifest = vm.readFile(MANIFEST);
        uint256 n = R.objectArrayLength(manifest, ".files");
        rows = new Row[](0);
        inventory = new bytes32[](0);
        uint256 machineFiles;
        for (uint256 i = 0; i < n; i++) {
            string memory p = R.index(".files", i);
            if (!_eq(R.readString(manifest, R.child(p, "op")), MACHINE_OP)) continue;
            machineFiles++;
            Row[] memory shardRows;
            (shardRows, inventory) = this.scanFile(manifest, p, inventory);
            for (uint256 j; j < shardRows.length; ++j) {
                rows = _push(rows, shardRows[j]);
            }
        }
        assertGt(machineFiles, 0, "the manifest lists no machine.tx file");
    }

    /// @dev Keep file and parser buffers in one call frame per shard. Return selected rows and inventory hashes.
    function scanFile(string memory manifest, string memory p, bytes32[] memory inventory)
        external
        view
        returns (Row[] memory, bytes32[] memory)
    {
        string memory file = R.readString(manifest, R.child(p, "path"));
        bytes memory raw = vm.readFileBinary(string.concat(VECTORS, file));
        assertEq(
            sha256(raw),
            R.readBytes32(manifest, R.child(p, "sha256")),
            string.concat(file, ": SHA-256 differs from the manifest")
        );
        return _scanShard(string(raw), file, R.readUint(manifest, R.child(p, "count"), 64), new Row[](0), inventory);
    }

    function _scanShard(
        string memory doc,
        string memory file,
        uint256 count,
        Row[] memory rows,
        bytes32[] memory inventory
    ) private view returns (Row[] memory, bytes32[] memory) {
        assertEq(R.readString(doc, ".op"), MACHINE_OP, string.concat(file, ": file op"));
        bytes32[] memory next = _inventory(doc, count, inventory);
        if (next.length == inventory.length) return (rows, next);

        (uint256[] memory starts, uint256[] memory ends) = R.splitArray(doc, "vectors");
        assertEq(starts.length, count, string.concat(file, ": row count differs from the manifest"));
        return (_pickRows(doc, starts, ends, rows), next);
    }

    function shardRule(string memory doc, uint256 count, bytes32[] memory previous) external view {
        _scanShard(doc, "synthetic", count, new Row[](0), previous);
    }

    function test_inventory_decodesEscapedIdsAndRejectsDuplicatesAcrossShards() public {
        string memory first = '{"op":"machine.tx","vectors":[{"id":"\\u006dachine-tx/a-publish/tenth"}]}';
        string memory second = string.concat(
            '{"op":"machine.tx","vectors":[{"id":"machine-tx/other/pos"},', '{"id":"machine-tx/a-publish/other"}]}'
        );
        (Row[] memory rows, bytes32[] memory inventory) = _scanShard(first, "first", 1, new Row[](0), new bytes32[](0));
        (rows, inventory) = _scanShard(second, "second", 2, rows, inventory);
        assertEq(rows.length, 2, "synthetic family size");
        assertEq(rows[0].id, ID_TENTH, "escaped id");
        assertEq(rows[1].id, "machine-tx/a-publish/other", "id from second shard");
        _checkCorpusOrder(_rowIds(rows), inventory);

        for (uint256 i; i < rows.length; ++i) {
            string memory duplicate = string.concat('{"op":"machine.tx","vectors":[{"id":"', rows[i].id, '"}]}');
            Expect.expectRevertExact(
                address(this),
                0,
                abi.encodeCall(this.shardRule, (duplicate, 1, inventory)),
                _reason(string.concat("a-publish: repeated corpus id: ", rows[i].id))
            );
        }
    }

    function _inventory(string memory doc, uint256 count, bytes32[] memory previous)
        private
        view
        returns (bytes32[] memory ids)
    {
        if (count == 0) {
            assertEq(vm.parseJsonStringArray(doc, ".vectors").length, 0, "a-publish: expected an empty shard");
            return previous;
        }
        // Foundry 1.7.1 ABI-encodes a single JSONPath match as a scalar and multiple matches as an array.
        string[] memory decoded;
        if (count == 1) {
            decoded = new string[](1);
            decoded[0] = R.readId(doc, ".vectors[0].id");
        } else {
            decoded = abi.decode(vm.parseJson(doc, ".vectors[*].id"), (string[]));
        }
        assertEq(decoded.length, count, "a-publish: decoded id count differs from the manifest");
        assertFalse(vm.keyExistsJson(doc, R.index(".vectors", count)), "a-publish: shard exceeds manifest count");

        ids = new bytes32[](previous.length + count);
        uint256 n = previous.length;
        for (uint256 i = 0; i < n; ++i) {
            ids[i] = previous[i];
        }
        for (uint256 i = 0; i < decoded.length; ++i) {
            if (bytes21(bytes(decoded[i])) != bytes21(bytes(FAMILY))) continue;
            bytes32 id = keccak256(bytes(decoded[i]));
            for (uint256 j = 0; j < n; ++j) {
                if (ids[j] == id) revert(string.concat("a-publish: repeated corpus id: ", decoded[i]));
            }
            ids[n++] = id;
        }
        assembly ("memory-safe") {
            mstore(ids, n)
        }
    }

    /// @dev Appends to `rows` the rows of `doc` whose id starts with FAMILY.
    function _pickRows(string memory doc, uint256[] memory starts, uint256[] memory ends, Row[] memory rows)
        private
        pure
        returns (Row[] memory)
    {
        for (uint256 i = 0; i < starts.length; i++) {
            string memory v = R.slice(doc, starts[i], ends[i]);
            string memory id = R.readId(v, ".id");
            if (_hasPrefix(id, FAMILY)) rows = _push(rows, Row(id, v));
        }
        return rows;
    }

    /// @dev For each row, the commitment c of its calldata when the calldata is a well-formed publishConfig call;
    /// zero otherwise. The account of every row must be the clone of one of these.
    function _openingCommitments(Row[] memory rows) private pure returns (bytes32[] memory out) {
        out = new bytes32[](rows.length);
        for (uint256 i = 0; i < rows.length; i++) {
            (bool well, EHashOpening memory h) = _decodeOpening(R.readBytes(rows[i].v, ".calldata"));
            if (well) out[i] = commitmentOf(h);
        }
    }

    /// @dev The account of the pos row: the clone of the commitment of its own opening. Zero without a pos row, which
    /// _checkFamily reports as the first known case missing.
    function _accountOfPos(Row[] memory rows) private pure returns (address acct) {
        for (uint256 i = 0; i < rows.length; i++) {
            if (!_eq(rows[i].id, ID_POS)) continue;
            (bool well, EHashOpening memory h) = _decodeOpening(R.readBytes(rows[i].v, ".calldata"));
            assertTrue(well, "pos: the calldata is not a well-formed publishConfig call");
            acct = cloneAddress(commitmentOf(h));
            assertEq(R.readAddress(rows[i].v, ".ctx.action.to"), acct, "pos: the target is not the clone of c");
            return acct;
        }
    }

    /// @dev The nine known ids, built from the account of pos and from the slot constants, with the outcome N-06
    /// prescribes for each ("" = success, otherwise the error name).
    function _knownCases(address acct) private pure returns (string[KNOWN] memory ids, string[KNOWN] memory errs) {
        string memory mutCall = string.concat(ID_POS, "/mut/calldata/");
        string memory mutStore =
            string.concat(ID_POS, "/mut/pre.world.accounts.", R.hexBytes(abi.encodePacked(acct)), ".storage.");
        ids[K_POS] = ID_POS;
        ids[K_VALUE] = string.concat(ID_POS, "/mut/ctx.action.value");
        ids[K_LOCK] = string.concat(mutStore, _slotHex(STATE_SLOT), "/pos-lock");
        ids[K_NOT_ANCHORED] = string.concat(mutStore, _slotHex(STATE_SLOT), "/n1-not-anchored");
        ids[K_TRUNCATED] = string.concat(mutCall, "n2-truncated");
        ids[K_TRAILING] = string.concat(mutCall, "n2-trailing");
        ids[K_COMMITMENT] = string.concat(mutCall, "n3-commitment");
        ids[K_ROOT] = string.concat(mutStore, _slotHex(PQ_ROOT_SLOT), "/n3-root");
        ids[K_DUPLICATE] = string.concat(mutStore, _slotHex(PUBLISHED_SLOT), "/n4-duplicate");
        errs[K_POS] = "";
        errs[K_VALUE] = "";
        errs[K_LOCK] = "BadState";
        errs[K_NOT_ANCHORED] = "BadState";
        errs[K_TRUNCATED] = "BadEncoding";
        errs[K_TRAILING] = "BadEncoding";
        errs[K_COMMITMENT] = "BadConfig";
        errs[K_ROOT] = "BadConfig";
        errs[K_DUPLICATE] = "Duplicate";
    }

    /// @dev The vector of a known case states the outcome N-06 prescribes for it.
    function _checkVectorOutcome(Row memory row, string memory err) private pure {
        string memory status = R.readString(row.v, ".expected.status");
        if (bytes(err).length == 0) {
            assertEq(status, "success", string.concat(row.id, ": the vector does not state success"));
            assertTrue(R.isNull(row.v, ".expected.error"), string.concat(row.id, ": a success with an error"));
            assertEq(R.readBytes(row.v, ".expected.returndata"), bytes(""), string.concat(row.id, ": returndata"));
            return;
        }
        assertEq(status, "revert", string.concat(row.id, ": the vector does not state a revert"));
        assertEq(R.readString(row.v, ".expected.error"), err, string.concat(row.id, ": vector error"));
        assertEq(R.readBytes(row.v, ".expected.returndata"), _errorData(err), string.concat(row.id, ": returndata"));
    }

    // =========================================================================================================
    // replay
    // =========================================================================================================

    function _replay(Row memory row, bytes32[] memory commitments, string[KNOWN] memory ids, string[KNOWN] memory errs)
        private
        returns (bool, bytes memory)
    {
        Case memory x = _load(row, commitments);
        _applyPre(x);
        uint256 k = _knownIndex(ids, x.id);
        if (k < KNOWN) {
            _checkVectorOutcome(row, errs[k]);
            _checkKnownPrecondition(x, k);
        }

        Outcome memory o = _run(x);

        _checkSpec(x, o);
        _checkVectorStatus(x, o);
        _checkEvents(x, o);
        _checkWrites(x, o);
        _checkFrames(x, o);
        _checkPost(x);
        assertEq(R.objectArrayLength(x.v, ".expected.userOps"), 0, _m(x, "the vector has user operations"));
        return (o.ok, o.ret);
    }

    function _load(Row memory row, bytes32[] memory commitments) private pure returns (Case memory x) {
        x.id = row.id;
        x.v = row.v;
        assertEq(R.readString(x.v, ".op"), MACHINE_OP, _m(x, "vector op"));
        x.data = R.readBytes(x.v, ".calldata");
        assertGe(x.data.length, 4, _m(x, "calldata shorter than a selector"));
        assertTrue(bytes4(x.data) == SEL_PUBLISH, _m(x, "the row does not call publishConfig"));
        _checkComponents(x, ".pre.world.components");
        if (vm.parseJsonKeys(x.v, ".ctx").length == 3) {
            R.requireKeys(x.v, ".ctx", "context,action,profile");
            assertEq(R.readString(x.v, ".ctx.profile"), "spec", _m(x, "profile"));
        } else {
            R.requireKeys(x.v, ".ctx", "context,action");
        }
        x.sender = R.readAddress(x.v, ".ctx.action.sender");
        x.acct = R.readAddress(x.v, ".ctx.action.to");
        x.value = R.readUint(x.v, ".ctx.action.value", 256);
        x.gas = R.readUint(x.v, ".ctx.action.gas", 64);
        x.c = _commitmentOf(x, commitments);
        assertTrue(x.sender != x.acct, _m(x, "the sender is the account"));
    }

    function _commitmentOf(Case memory x, bytes32[] memory commitments) private pure returns (bytes32) {
        for (uint256 i = 0; i < commitments.length; i++) {
            if (commitments[i] != 0 && cloneAddress(commitments[i]) == x.acct) return commitments[i];
        }
        assertTrue(false, _m(x, "the target is not the clone of a well-formed opening of the family"));
        return 0;
    }

    /// @dev Block context, the balances of every pre-world account and the account of the row. Run on a fresh
    /// snapshot, so the clone is created here when the vector says it exists.
    function _applyPre(Case memory x) private {
        vm.chainId(R.readUint(x.v, ".ctx.context.chainId", 64));
        vm.roll(R.readUint(x.v, ".ctx.context.number", 64));
        vm.warp(R.readUint(x.v, ".ctx.context.timestamp", 64));
        vm.fee(R.readUint(x.v, ".ctx.context.basefee", 256));
        vm.coinbase(R.readAddress(x.v, ".ctx.context.coinbase"));
        vm.prevrandao(R.readBytes32(x.v, ".ctx.context.prevrandao"));
        vm.txGasPrice(R.readUint(x.v, ".ctx.context.gasprice", 256));

        string[] memory keys = vm.parseJsonKeys(x.v, ".pre.world.accounts");
        bool seen;
        for (uint256 i = 0; i < keys.length; i++) {
            string memory p = string.concat(".pre.world.accounts.", keys[i]);
            address a = vm.parseAddress(keys[i]);
            if (!_eq(R.readString(x.v, R.child(p, "kind")), "glaux_account")) {
                vm.deal(a, R.readUint(x.v, R.child(p, "balance"), 256));
                continue;
            }
            assertEq(a, x.acct, _m(x, "the vector account is not the call target"));
            assertFalse(seen, _m(x, "two glaux accounts in the pre-world"));
            seen = true;
            _setAccount(x, p);
        }
        assertTrue(seen, _m(x, "pre-state omits the clone"));
        x.pre4 = snapshotSlots(x.acct);
        x.prePublished = publishedOf(x.acct);
        x.preBalance = x.acct.balance;
    }

    function _setAccount(Case memory x, string memory p) private {
        bytes memory runtime = cloneRuntime(IMPL_ADDR);
        assertEq(R.readUint(x.v, R.child(p, "codeSize"), 64), runtime.length, _m(x, "account code size"));
        assertEq(R.readBytes32(x.v, R.child(p, "codeHash")), keccak256(runtime), _m(x, "account code hash"));
        if (x.acct.code.length == 0) createClone(x.c);
        assertEq(vm.getNonce(x.acct), R.readUint(x.v, R.child(p, "nonce"), 64), _m(x, "pre clone nonce"));
        vm.deal(x.acct, R.readUint(x.v, R.child(p, "balance"), 256));
        string memory sp = R.child(p, "storage");
        string[] memory slots = _accountSlots(x, sp);
        for (uint256 j = 0; j < slots.length; j++) {
            vm.store(x.acct, vm.parseBytes32(slots[j]), bytes32(R.readUint(x.v, R.child(sp, slots[j]), 256)));
        }
    }

    function _run(Case memory x) private returns (Outcome memory o) {
        vm.recordLogs();
        startDiff();
        vm.prank(x.sender);
        (o.ok, o.ret) = x.acct.call{value: x.value, gas: x.gas}(x.data);
        o.accesses = stopDiff();
        o.logs = vm.getRecordedLogs();
    }

    // =========================================================================================================
    // comparison with the vector
    // =========================================================================================================

    /// @dev Status, exact returndata, and the error name consistent with the returndata.
    function _checkVectorStatus(Case memory x, Outcome memory o) private pure {
        string memory status = R.readString(x.v, ".expected.status");
        assertTrue(_eq(status, "success") || _eq(status, "revert"), _m(x, "vector status"));
        assertEq(o.ok, _eq(status, "success"), _m(x, "status differs from the vector"));
        assertEq(o.ret, R.readBytes(x.v, ".expected.returndata"), _m(x, "returndata differs from the vector"));
        if (o.ok) {
            assertTrue(R.isNull(x.v, ".expected.error"), _m(x, "a success with an error"));
        } else {
            assertEq(o.ret, _errorData(R.readString(x.v, ".expected.error")), _m(x, "error name and returndata"));
        }
    }

    /// @dev The recorded logs are the vector events, in order: emitter, topics and data.
    function _checkEvents(Case memory x, Outcome memory o) private view {
        string memory ep = ".expected.events";
        uint256 n = R.objectArrayLength(x.v, ep);
        assertEq(o.logs.length, n, _m(x, "log count differs from the vector"));
        for (uint256 k = 0; k < n; k++) {
            string memory p = R.index(ep, k);
            assertEq(o.logs[k].emitter, R.readAddress(x.v, R.child(p, "address")), _m(x, "log emitter"));
            bytes32[] memory topics = R.readBytes32Array(x.v, R.child(p, "topics"), type(uint256).max);
            assertEq(o.logs[k].topics.length, topics.length, _m(x, "log topic count"));
            for (uint256 q = 0; q < topics.length; q++) {
                assertEq(o.logs[k].topics[q], topics[q], _m(x, "log topic"));
            }
            assertEq(o.logs[k].data, R.readBytes(x.v, R.child(p, "data")), _m(x, "log data"));
            assertEq(R.objectArrayLength(x.v, R.child(p, "unmodelledWords")), 0, _m(x, "unmodelled log words"));
        }
    }

    /// @dev Every storage write attempted in the call, reverted ones included, is the vector write at the same
    /// position: account, slot, new value and the reverted flag. No other write happened.
    function _checkWrites(Case memory x, Outcome memory o) private view {
        string memory wp = ".expected.writes";
        uint256 n = R.objectArrayLength(x.v, wp);
        uint256 k;
        for (uint256 i = 0; i < o.accesses.length; i++) {
            Vm.StorageAccess[] memory s = o.accesses[i].storageAccesses;
            for (uint256 j = 0; j < s.length; j++) {
                if (!s[j].isWrite) continue;
                assertLt(k, n, _m(x, "storage write absent from the vector"));
                _checkWrite(x, R.index(wp, k), s[j]);
                k++;
            }
        }
        assertEq(k, n, _m(x, "a vector write did not happen"));
    }

    function _checkWrite(Case memory x, string memory p, Vm.StorageAccess memory s) private pure {
        assertEq(R.readUint(x.v, R.child(p, "frameIndex"), 64), 0, _m(x, "write frame index"));
        assertEq(s.account, R.readAddress(x.v, R.child(p, "address")), _m(x, "write account"));
        assertEq(s.slot, R.readBytes32(x.v, R.child(p, "slot")), _m(x, "write slot"));
        assertEq(uint256(s.newValue), R.readUint(x.v, R.child(p, "value"), 256), _m(x, "write value"));
        assertEq(s.reverted, R.readBool(x.v, R.child(p, "reverted")), _m(x, "write reverted flag"));
    }

    /// @dev The root frame of the vector is the call made here; the account issues exactly the child calls the
    /// vector lists (none for a-publish), and the clone delegates exactly once to the implementation.
    function _checkFrames(Case memory x, Outcome memory o) private view {
        string memory fp = ".expected.frames";
        assertEq(R.objectArrayLength(x.v, fp), 1, _m(x, "publish must have one modelled root frame"));
        string memory p = R.index(fp, 0);
        assertEq(R.readUint(x.v, R.child(p, "depth"), 64), 0, _m(x, "root frame depth"));
        assertEq(R.readString(x.v, R.child(p, "kind")), "CALL", _m(x, "root frame kind"));
        assertEq(R.readAddress(x.v, R.child(p, "sender")), x.sender, _m(x, "root frame sender"));
        assertEq(R.readAddress(x.v, R.child(p, "to")), x.acct, _m(x, "root frame target"));
        assertEq(R.readAddress(x.v, R.child(p, "codeAddress")), x.acct, _m(x, "root frame code address"));
        assertEq(R.readUint(x.v, R.child(p, "value"), 256), x.value, _m(x, "root frame value"));
        assertEq(R.readBytes(x.v, R.child(p, "input")), x.data, _m(x, "root frame input"));
        assertEq(
            R.readString(x.v, R.child(p, "status")),
            o.ok ? string("success") : string("revert"),
            _m(x, "root frame status")
        );
        assertEq(R.readBytes(x.v, R.child(p, "output")), o.ret, _m(x, "root frame output"));
        assertEq(R.objectArrayLength(x.v, R.child(p, "unmodelledInputWords")), 0, _m(x, "unmodelled input words"));

        uint256 issued = countCalls(o.accesses, x.acct, address(0), VmSafe.AccountAccessKind.Call, true)
            + countCalls(o.accesses, x.acct, address(0), VmSafe.AccountAccessKind.StaticCall, true)
            + countCalls(o.accesses, x.acct, address(0), VmSafe.AccountAccessKind.Create, true)
            + countCalls(o.accesses, x.acct, address(0), VmSafe.AccountAccessKind.SelfDestruct, true)
            + countCalls(o.accesses, address(0), address(0), VmSafe.AccountAccessKind.CallCode, true);
        assertEq(issued, 0, _m(x, "unexpected child frame during publish"));
        uint256 coldCalls = (stateOf(x.acct) & UPGRADED) == 0 ? 1 : 0;
        assertEq(
            countCalls(o.accesses, address(0), address(0), VmSafe.AccountAccessKind.DelegateCall, true),
            1 + coldCalls,
            _m(x, "expected exactly the clone and cold delegatecalls")
        );
        assertEq(
            countCalls(o.accesses, address(0), IMPL_ADDR, VmSafe.AccountAccessKind.DelegateCall),
            1,
            _m(x, "the clone did not delegate exactly once to the implementation")
        );
        assertEq(
            countCalls(o.accesses, address(0), COLD_ADDR, VmSafe.AccountAccessKind.DelegateCall),
            coldCalls,
            _m(x, "unexpected cold runtime delegatecall count")
        );
    }

    /// @dev The balance of every post-world account, and the code, balance and seven slots of the glaux account.
    function _checkPost(Case memory x) private view {
        string memory pre = ".pre.world.accounts";
        string memory post = ".expected.post.accounts";
        string[] memory keys = vm.parseJsonKeys(x.v, pre);
        assertEq(vm.parseJsonKeys(x.v, post).length, keys.length, _m(x, "post account count"));
        R.requireKeys(x.v, ".expected.post", "components,accounts");
        _checkComponents(x, ".expected.post.components");
        bool seen;
        for (uint256 i = 0; i < keys.length; i++) {
            if (_checkPostAccount(x, keys[i], R.child(pre, keys[i]), R.child(post, keys[i]))) seen = true;
        }
        assertTrue(seen, _m(x, "post-state omits the clone"));
    }

    function _checkComponents(Case memory x, string memory p) private pure {
        R.requireKeys(x.v, p, "impl,entry,p256Soft,slhVerifier,cold,checks");
        assertEq(R.readAddress(x.v, R.child(p, "impl")), IMPL_ADDR, _m(x, R.child(p, "impl")));
        assertEq(R.readAddress(x.v, R.child(p, "entry")), ENTRY_ADDR, _m(x, R.child(p, "entry")));
        assertEq(R.readAddress(x.v, R.child(p, "p256Soft")), P256_SOFT_ADDR, _m(x, R.child(p, "p256Soft")));
        assertEq(R.readAddress(x.v, R.child(p, "slhVerifier")), SLH_VERIFIER_ADDR, _m(x, R.child(p, "slhVerifier")));
        assertEq(R.readAddress(x.v, R.child(p, "cold")), COLD_ADDR, _m(x, R.child(p, "cold")));
        assertEq(R.readAddress(x.v, R.child(p, "checks")), CHECKS_ADDR, _m(x, R.child(p, "checks")));
    }

    function _checkPostAccount(Case memory x, string memory key, string memory pre, string memory post)
        private
        view
        returns (bool clone)
    {
        R.requireKeys(x.v, post, "kind,balance,nonce,codeSize,codeHash,storage,fixture");
        address a = vm.parseAddress(key);
        assertEq(a.balance, R.readUint(x.v, R.child(post, "balance"), 256), _m(x, string.concat("post balance ", key)));
        string memory kind = R.readString(x.v, R.child(post, "kind"));
        assertEq(kind, R.readString(x.v, R.child(pre, "kind")), _m(x, "post account kind"));

        // The model advances the transaction sender's nonce. The replay executes its CALL using prank.
        uint256 nonce = R.readUint(x.v, R.child(pre, "nonce"), 64) + (a == x.sender ? 1 : 0);
        assertEq(R.readUint(x.v, R.child(post, "nonce"), 64), nonce, _m(x, "post model nonce"));
        _checkModelObject(x, R.child(pre, "fixture"), R.child(post, "fixture"));
        clone = _eq(kind, "glaux_account");
        if (clone) {
            assertEq(a, x.acct, _m(x, "post: the vector account is not the call target"));
            assertEq(vm.getNonce(a), nonce, _m(x, "post clone nonce"));
            _checkPostClone(x, post);
        } else {
            // Component code and fixtures can have synthetic model representations.
            assertEq(
                R.readUint(x.v, R.child(post, "codeSize"), 64),
                R.readUint(x.v, R.child(pre, "codeSize"), 64),
                _m(x, "post model code size")
            );
            assertEq(
                R.readBytes32(x.v, R.child(post, "codeHash")),
                R.readBytes32(x.v, R.child(pre, "codeHash")),
                _m(x, "post model code hash")
            );
            _checkModelObject(x, R.child(pre, "storage"), R.child(post, "storage"));
        }
    }

    /// @dev parseJson encodes object values without their keys. Match keys before comparing each field.
    function _checkModelObject(Case memory x, string memory pre, string memory post) private pure {
        string[] memory keys = vm.parseJsonKeys(x.v, pre);
        assertEq(vm.parseJsonKeys(x.v, post).length, keys.length, _m(x, string.concat("model key count ", post)));
        for (uint256 i = 0; i < keys.length; ++i) {
            string memory from = R.child(pre, keys[i]);
            string memory to = R.child(post, keys[i]);
            try vm.parseJsonKeys(x.v, from) returns (string[] memory) {
                _checkModelObject(x, from, to);
            } catch {
                assertEq(
                    vm.parseJson(x.v, to), vm.parseJson(x.v, from), _m(x, string.concat("changed model field ", to))
                );
            }
        }
    }

    function _checkPostClone(Case memory x, string memory p) private view {
        assertEq(x.acct.code.length, R.readUint(x.v, R.child(p, "codeSize"), 64), _m(x, "post: code size"));
        assertEq(x.acct.codehash, R.readBytes32(x.v, R.child(p, "codeHash")), _m(x, "post: code hash"));
        string memory sp = R.child(p, "storage");
        string[] memory slots = _accountSlots(x, sp);
        for (uint256 j = 0; j < slots.length; j++) {
            uint256 got = uint256(vm.load(x.acct, vm.parseBytes32(slots[j])));
            assertEq(got, R.readUint(x.v, R.child(sp, slots[j]), 256), _m(x, string.concat("post slot ", slots[j])));
        }
    }

    // =========================================================================================================
    // N-06, independent of the vector
    // =========================================================================================================

    /// @dev Derive N-06's first failing step from the action and pre-state, independently of vector expected data.
    /// The order of the SSTORE of step 5 and the Configured log inside a successful call is not asserted: no call
    /// leaves the frame between them and a failure reverts both, so nothing outside the frame can observe it.
    function _checkSpec(Case memory x, Outcome memory o) private view {
        (bool well, EHashOpening memory h) = _decodeOpening(x.data);
        uint256 key = publishKey(x.pre4[0], h.pqEpoch);
        (bytes memory expected, bool reachesRoot) = _specError(x, well, h, key);
        bool success = expected.length == 0;
        assertEq(o.ok, success, _m(x, "N-06 status"));
        assertEq(o.ret, expected, _m(x, "N-06 returndata"));
        _checkSpecAccesses(x, o, key, reachesRoot, success || keccak256(expected) == keccak256(errDuplicate()));
        assertSlotsUnchanged(x.acct, x.pre4);

        if (!success) {
            assertNoLogs(o.logs);
            assertEq(publishedOf(x.acct), x.prePublished, _m(x, "PUBLISHED_SLOT changed by a revert"));
            assertEq(x.acct.balance, x.preBalance, _m(x, "account balance changed by a revert"));
            return;
        }
        assertEq(publishedOf(x.acct), key, _m(x, "PUBLISHED_SLOT is not publishKey(st, pqEpoch)"));
        assertEq(x.acct.balance, x.preBalance + x.value, _m(x, "the value was not credited"));
        _checkConfigured(x, o.logs, h);
    }

    function _checkConfigured(Case memory x, Vm.Log[] memory logs, EHashOpening memory h) private pure {
        assertEq(logs.length, 1, _m(x, "a success must emit exactly one log"));
        assertEq(logs[0].emitter, x.acct, _m(x, "Configured not emitted by the account"));
        assertEq(logs[0].topics.length, 1, _m(x, "Configured topic count"));
        assertEq(logs[0].topics[0], CONFIGURED_TOPIC, _m(x, "Configured topic"));
        assertEq(logs[0].data.length, CONFIGURED_DATA_LEN, _m(x, "Configured data length"));
        assertEq(
            logs[0].data, abi.encode(h.n, h.slotHashes, h.pqEpoch, h.keyIds, h.salt), _m(x, "Configured arguments")
        );
    }

    function _specError(Case memory x, bool well, EHashOpening memory h, uint256 key)
        private
        pure
        returns (bytes memory, bool reachesRoot)
    {
        uint256 st = x.pre4[0];
        if (st & (ANCHORED | LOCK) != ANCHORED) return (errBadState(), false);
        if (st & UPGRADED != 0) return (errNoModule(), false);
        if (!well) return (errBadEncoding(), false);

        bytes32 c = commitmentOf(h);
        bool matches = (st & ROTATED) != 0 && (uint256(c) >> 64) == (st >> 64);
        if (!matches) return (errBadConfig(), false);
        if (rootOf(h) != bytes32(x.pre4[1])) return (errBadConfig(), true);
        if (x.prePublished == key) return (errDuplicate(), true);
        return ("", true);
    }

    function _checkSpecAccesses(Case memory x, Outcome memory o, uint256 key, bool reachesRoot, bool reachesStepFour)
        private
        pure
    {
        SpecAccessCount memory c;
        for (uint256 i = 0; i < o.accesses.length; ++i) {
            Vm.StorageAccess[] memory accesses = o.accesses[i].storageAccesses;
            for (uint256 j = 0; j < accesses.length; ++j) {
                Vm.StorageAccess memory s = accesses[j];
                bool publicationSlot = s.account == x.acct && s.slot == bytes32(PUBLISHED_SLOT);
                if (s.isWrite) {
                    ++c.writes;
                    assertTrue(o.ok && publicationSlot && !s.reverted, _m(x, "unexpected storage write"));
                    assertGt(c.reads, 0, _m(x, "PUBLISHED_SLOT written before the duplicate check"));
                    assertEq(s.previousValue, bytes32(x.prePublished), _m(x, "previous publication key"));
                    assertEq(s.newValue, bytes32(key), _m(x, "new publication key"));
                } else if (publicationSlot) {
                    assertTrue(
                        reachesStepFour && c.rootRead && c.writes == 0, _m(x, "PUBLISHED_SLOT read outside step 4")
                    );
                    ++c.reads;
                } else if (s.account == x.acct && s.slot == bytes32(PQ_ROOT_SLOT)) {
                    assertTrue(c.stateRead, _m(x, "PQ_ROOT_SLOT read before STATE_SLOT"));
                    c.rootRead = true;
                } else if (s.account == x.acct && s.slot == bytes32(STATE_SLOT)) {
                    c.stateRead = true;
                }
            }
        }
        assertEq(c.writes, o.ok ? 1 : 0, _m(x, "N-06 write count"));
        assertTrue(c.stateRead, _m(x, "step 1 did not read STATE_SLOT"));
        assertEq(c.rootRead, reachesRoot, _m(x, "PQ_ROOT_SLOT read outside the root check"));
        if (reachesStepFour) assertGt(c.reads, 0, _m(x, "step 4 did not read PUBLISHED_SLOT"));
    }

    /// @dev Each known case exercises the step it names: the pre-state or calldata mutation is really there.
    function _checkKnownPrecondition(Case memory x, uint256 k) private pure {
        (bool well, EHashOpening memory h) = _decodeOpening(x.data);
        if (k == K_TRUNCATED || k == K_TRAILING) {
            assertFalse(well, _m(x, "precondition: the opening is well-formed"));
            assertTrue((x.pre4[0] & ANCHORED) != 0, _m(x, "precondition: not ANCHORED"));
            assertGt(x.data.length, 4, _m(x, "precondition: n is missing"));
            uint8 n = uint8(x.data[4]);
            assertTrue(n == 3 || n == 4, _m(x, "precondition: n is outside the opening domain"));
            uint256 end = 5 + 32 * uint256(n) + 4 + 4 * 32 + 32;
            bytes memory repaired;
            if (k == K_TRUNCATED) {
                assertEq(x.data.length + 1, end, _m(x, "precondition: expected one missing byte"));
                repaired = bytes.concat(x.data, hex"00");
            } else {
                assertEq(x.data.length, end + 1, _m(x, "precondition: expected one trailing byte"));
                repaired = GlauxEncoder.prefix(x.data, end);
            }
            (bool repairedWell,) = _decodeOpening(repaired);
            assertTrue(repairedWell, _m(x, "precondition: the opening has another grammar defect"));
            return;
        }
        assertTrue(well, _m(x, "precondition: the opening is malformed"));
        bool own = cloneAddress(commitmentOf(h)) == x.acct;
        bool rootMatches = rootOf(h) == bytes32(x.pre4[1]);
        uint256 key = publishKey(x.pre4[0], h.pqEpoch);
        if (k == K_NOT_ANCHORED) {
            assertEq(x.pre4[0] & ANCHORED, 0, _m(x, "precondition: ANCHORED is on"));
            return;
        }
        assertTrue((x.pre4[0] & ANCHORED) != 0, _m(x, "precondition: not ANCHORED"));
        if (k == K_COMMITMENT) {
            assertFalse(own, _m(x, "precondition: the opening commits to the account"));
            return;
        }
        assertTrue(own, _m(x, "precondition: the opening does not commit to the account"));
        if (k == K_ROOT) {
            assertFalse(rootMatches, _m(x, "precondition: the PQ root matches"));
            return;
        }
        assertTrue(rootMatches, _m(x, "precondition: the PQ root differs"));
        if (k == K_DUPLICATE) {
            assertEq(x.prePublished, key, _m(x, "precondition: PUBLISHED_SLOT does not hold the key"));
            return;
        }
        assertTrue(x.prePublished != key, _m(x, "precondition: PUBLISHED_SLOT already holds the key"));
        if (k == K_VALUE) assertGt(x.value, 0, _m(x, "precondition: no value"));
        if (k == K_LOCK) assertTrue((x.pre4[0] & LOCK) != 0, _m(x, "precondition: LOCK is off"));
    }

    // =========================================================================================================
    // helpers
    // =========================================================================================================

    /// @dev HashOpening after the selector: n(1) || slotHash x n || pqEpoch(4) || keyId x 4 || salt(32), n 3 or 4,
    /// consumed exactly. slotHashes[3] stays zero when n = 3, as in Configured.
    function _decodeOpening(bytes memory data) private pure returns (bool well, EHashOpening memory h) {
        if (data.length < 5 || bytes4(data) != SEL_PUBLISH) return (false, h);
        uint8 n = uint8(data[4]);
        if (n != 3 && n != 4) return (false, h);
        uint256 o = 5 + 32 * uint256(n);
        if (data.length != o + 4 + 4 * 32 + 32) return (false, h);
        h.n = n;
        for (uint256 j = 0; j < n; j++) {
            h.slotHashes[j] = _word(data, 5 + 32 * j);
        }
        h.pqEpoch = uint32(uint256(_word(data, o)) >> 224);
        for (uint256 i = 0; i < 4; i++) {
            h.keyIds[i] = _word(data, o + 4 + 32 * i);
        }
        if ((fingerprintCount(h.keyIds) == 0) != (h.pqEpoch == 0)) return (false, h);
        h.salt = _word(data, o + 4 + 4 * 32);
        well = true;
    }

    function _word(bytes memory b, uint256 off) private pure returns (bytes32 w) {
        require(off + 32 <= b.length, "word out of range");
        assembly ("memory-safe") {
            w := mload(add(add(b, 0x20), off))
        }
    }

    /// @dev The storage object at `sp` lists exactly the eight account slots (v0.6.0: INIT_POLICY_SLOT is the eighth),
    /// each once.
    function _accountSlots(Case memory x, string memory sp) private pure returns (string[] memory slots) {
        slots = vm.parseJsonKeys(x.v, sp);
        bool[8] memory seen;
        assertEq(slots.length, seen.length, _m(x, string.concat(sp, ": expected eight account slots")));
        for (uint256 j = 0; j < slots.length; j++) {
            uint256 k = _slotIndex(uint256(vm.parseBytes32(slots[j])));
            assertLt(k, seen.length, _m(x, string.concat(sp, ": slot outside the eight account slots")));
            assertFalse(seen[k], _m(x, string.concat(sp, ": slot listed twice")));
            seen[k] = true;
        }
    }

    function _slotIndex(uint256 s) private pure returns (uint256) {
        if (s == STATE_SLOT) return 0;
        if (s == PQ_ROOT_SLOT) return 1;
        if (s == MODULE_SLOT) return 2;
        if (s == MODULE_HASH_SLOT) return 3;
        if (s == PUBLISHED_SLOT) return 4;
        if (s == PQ_SCHEME_SLOT) return 5;
        if (s == PQ_SCHEME_HASH_SLOT) return 6;
        if (s == INIT_POLICY_SLOT) return 7;
        return 8;
    }

    function _slotHex(uint256 s) private pure returns (string memory) {
        return R.hexBytes(abi.encodePacked(bytes32(s)));
    }

    /// @dev The closed error list of publishConfig (N-06).
    function _errorData(string memory name) private pure returns (bytes memory) {
        if (_eq(name, "BadState")) return errBadState();
        if (_eq(name, "NoModule")) return errNoModule();
        if (_eq(name, "BadEncoding")) return errBadEncoding();
        if (_eq(name, "BadConfig")) return errBadConfig();
        if (_eq(name, "Duplicate")) return errDuplicate();
        assertTrue(false, string.concat("error outside the errors of publishConfig: ", name));
        return "";
    }

    function _knownIndex(string[KNOWN] memory ids, string memory id) private pure returns (uint256) {
        for (uint256 j = 0; j < KNOWN; j++) {
            if (_eq(ids[j], id)) return j;
        }
        return KNOWN;
    }

    function _hasPrefix(string memory s, string memory prefix) private pure returns (bool) {
        bytes memory a = bytes(s);
        bytes memory b = bytes(prefix);
        if (a.length < b.length) return false;
        for (uint256 i = 0; i < b.length; i++) {
            if (a[i] != b[i]) return false;
        }
        return true;
    }

    function _push(Row[] memory rows, Row memory row) private pure returns (Row[] memory out) {
        out = new Row[](rows.length + 1);
        for (uint256 i = 0; i < rows.length; i++) {
            out[i] = rows[i];
        }
        out[rows.length] = row;
    }

    function _rowIds(Row[] memory rows) private pure returns (string[] memory ids) {
        ids = new string[](rows.length);
        for (uint256 i = 0; i < rows.length; i++) {
            ids[i] = rows[i].id;
        }
    }

    function _contains(string[] memory ids, string memory id) private pure returns (bool) {
        for (uint256 i = 0; i < ids.length; i++) {
            if (_eq(ids[i], id)) return true;
        }
        return false;
    }

    function _copy(string[] memory ids) private pure returns (string[] memory out) {
        out = new string[](ids.length);
        for (uint256 i = 0; i < ids.length; i++) {
            out[i] = ids[i];
        }
    }

    /// @dev `ids` followed by `id`.
    function _with(string[] memory ids, string memory id) private pure returns (string[] memory out) {
        out = new string[](ids.length + 1);
        for (uint256 i = 0; i < ids.length; i++) {
            out[i] = ids[i];
        }
        out[ids.length] = id;
    }

    /// @dev `ids` without the entry at index `k`, the others in their order.
    function _without(string[] memory ids, uint256 k) private pure returns (string[] memory out) {
        out = new string[](ids.length - 1);
        uint256 n;
        for (uint256 i = 0; i < ids.length; i++) {
            if (i != k) out[n++] = ids[i];
        }
    }

    /// @dev The inventory form of `ids`: the keccak of each id, in order.
    function _hashes(string[] memory ids) private pure returns (bytes32[] memory out) {
        out = new bytes32[](ids.length);
        for (uint256 i = 0; i < ids.length; i++) {
            out[i] = keccak256(bytes(ids[i]));
        }
    }

    function _m(Case memory x, string memory what) private pure returns (string memory) {
        return string.concat(x.id, ": ", what);
    }

    function _eq(string memory a, string memory b) private pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }
}
