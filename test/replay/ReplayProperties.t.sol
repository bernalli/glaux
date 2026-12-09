// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ReplayCorpus, RpShard, RpList, RpGate, RpOutcome} from "./ReplayCorpus.sol";
import {Vm, VmSafe} from "forge-std/Vm.sol";
import {
    ReplayReconstruction,
    ReplayTrace,
    RpDecl,
    RpExpected,
    RpFrame,
    RpRun,
    RpVerdict,
    RpWrite
} from "./ReplayEngine.sol";
import {ReplayJson as J, JDoc} from "./ReplayJson.sol";
import {ReplayExpectedReds, UnknownReplayBase} from "./ReplayExpectedReds.sol";
import {
    BadState,
    SEL_CONFIG as CASCADE_CONFIG_SELECTOR,
    STATE_SLOT as CASCADE_STATE_SLOT
} from "../../src/lib/GlauxConstants.sol";

/// @notice Properties of the replay on synthetic inputs: the strict JSON reader, the inventory gate on malformed
/// corpora (test/replay/fixtures/inventory), the rebuild of every declared clone (test/replay/fixtures/second-clone*),
/// the closed-list parser and the gate.
/// @dev The second-clone vector is the corpus vector machine-tx/a-init/pos with one more glaux_account, inactive
/// (state 0, no storage), in the pre-world and unchanged in the post-world; its expected object was recomputed with the
/// oracle and equals the corpus one plus that account.
contract ReplayPropertiesTest is ReplayCorpus {
    using J for JDoc;

    string internal constant FIXTURES = "test/replay/fixtures/";
    /// @dev The second clone of the fixture and the account the fixture's action calls.
    address internal constant SECOND = 0x2222222222222222222222222222222222222222;
    address internal constant TARGET = 0x39e00c8a138E952680F3328ca5187272d25473D6;

    // =================================================================================== external probes

    function parseDoc(bytes memory b, uint256 depth) external pure returns (uint256) {
        return J.parse(b, depth).n;
    }

    function parseKeys(bytes memory b, string memory csv) external pure {
        J.parse(b, J.FULL).requireKeys(0, csv);
    }

    function parseUint(bytes memory b, uint256 bits) external pure returns (uint256) {
        JDoc memory d = J.parse(b, J.FULL);
        return d.getUint(0, "v", bits);
    }

    function parseBytes(bytes memory b) external pure returns (bytes memory) {
        JDoc memory d = J.parse(b, J.FULL);
        return d.getBytes(0, "v");
    }

    function parseList(bytes memory t) external pure returns (uint256) {
        return _parseList(t).hash.length;
    }

    function checkedList(string memory text, uint256 count) external pure returns (uint256) {
        return _checkedList(text, count).hash.length;
    }

    /// @dev The ReplayFormat rule with which `data`, called on this contract, reverts; a success fails the test.
    function _rule(bytes memory data) internal returns (string memory) {
        (bool ok, bytes memory ret) = address(this).call(data);
        assertFalse(ok, "the call succeeded, a ReplayFormat revert was expected");
        string memory rule = _formatRule(ret);
        assertGt(bytes(rule).length, 0, string.concat("not a ReplayFormat revert: ", _describe(ret)));
        return rule;
    }

    function _expectRule(bytes memory data, string memory rule) internal {
        assertEq(_rule(data), rule, "ReplayFormat rule");
    }

    // ======================================================================================= JSON reader

    function test_json_duplicateKeyRejectedAtEveryDepth() public {
        _expectRule(abi.encodeCall(this.parseDoc, (bytes('{"a":"0x1","a":"0x2"}'), J.FULL)), "key.duplicate");
        _expectRule(
            abi.encodeCall(this.parseDoc, (bytes('{"a":{"b":[{"c":"0x1","d":{},"c":"0x1"}]}}'), J.FULL)),
            "key.duplicate"
        );
        // The same key in two objects is not a duplicate.
        assertEq(this.parseDoc(bytes('{"a":{"k":"0x1"},"b":{"k":"0x1"}}'), J.FULL), 5);
    }

    /// @notice A container beyond the parse depth is kept as a span; its duplicate key is found when the span is
    /// parsed in full, which every reader of its members does.
    function test_json_duplicateKeyInsideSpanFoundByTheFullParse() public {
        bytes memory b = bytes('{"a":{"b":"0x1","b":"0x2"},"c":"0x3"}');
        JDoc memory d = J.parse(b, 1);
        assertEq(d.n, 3, "root and two members");
        uint256 a = d.get(0, "a");
        _expectRule(abi.encodeCall(this.parseDoc, (bytes(d.text(a)), J.FULL)), "key.duplicate");
    }

    function test_json_malformedDocuments() public {
        _expectRule(abi.encodeCall(this.parseDoc, (bytes('{"a":"0x1"} x'), J.FULL)), "doc.trailing");
        _expectRule(abi.encodeCall(this.parseDoc, (bytes('{"a":["0x1"'), J.FULL)), "doc.truncated");
        _expectRule(abi.encodeCall(this.parseDoc, (bytes('{"a":"0x1'), J.FULL)), "string.unterminated");
        _expectRule(abi.encodeCall(this.parseDoc, (bytes('["0x1"]'), J.FULL)), "doc.notObject");
        _expectRule(abi.encodeCall(this.parseDoc, (bytes('{"a\\"b":"0x1"}'), J.FULL)), "key.escape");
        _expectRule(abi.encodeCall(this.parseDoc, (bytes('{"a" "0x1"}'), J.FULL)), "doc.colon");
        _expectRule(abi.encodeCall(this.parseDoc, (bytes('{"a":"0x1" "b":"0x2"}'), J.FULL)), "doc.syntax");
        _expectRule(abi.encodeCall(this.parseDoc, (bytes('{"a":tru}'), J.FULL)), "doc.literal");
        _expectRule(abi.encodeCall(this.parseDoc, (bytes('{"a":]}'), J.FULL)), "doc.value");
        _expectRule(abi.encodeCall(this.parseDoc, (bytes('{"a":{"b":"0x1"]}'), J.FULL)), "doc.syntax");
    }

    function parseUnmeteredProbe(bytes memory raw, uint256 depth) external returns (uint256) {
        return _parseUnmetered(raw, depth).n;
    }

    function test_json_unmeteredParseRestoresGasAfterEveryStrictPrefix() public {
        bytes memory doc = bytes('{"a":{"b":[true,"0x0102"]}}');
        for (uint256 i; i < doc.length; ++i) {
            _rule(abi.encodeCall(this.parseUnmeteredProbe, (_slice(doc, 0, i), J.FULL)));
            uint256 beforeGas = gasleft();
            uint256 afterGas = gasleft();
            assertLt(afterGas, beforeGas, "gas metering after rejected parse");
        }
        assertEq(this.parseUnmeteredProbe(doc, J.FULL), 5);
    }

    function test_json_extraAndMissingKeys() public {
        bytes memory b = bytes('{"a":"0x1","b":"0x2","z":"0x3"}');
        this.parseKeys(b, "a,b,z");
        this.parseKeys(b, "z,a,b");
        _expectRule(abi.encodeCall(this.parseKeys, (b, "a,b")), "key.extra:z");
        _expectRule(abi.encodeCall(this.parseKeys, (b, "a,b,z,c")), "key.missing:c");
        _expectRule(abi.encodeCall(this.parseKeys, (bytes("{}"), "a")), "key.missing:a");
        this.parseKeys(bytes("{}"), "");
    }

    function test_json_uintText() public {
        assertEq(this.parseUint(bytes('{"v":"0x0"}'), 256), 0);
        assertEq(this.parseUint(bytes('{"v":"0xff"}'), 8), 255);
        assertEq(this.parseUint(bytes('{"v":"0x1c9c380"}'), 64), 30_000_000);
        _expectRule(abi.encodeCall(this.parseUint, (bytes('{"v":"0x00"}'), 256)), "uint.leadingZero");
        _expectRule(abi.encodeCall(this.parseUint, (bytes('{"v":"0x"}'), 256)), "uint.text");
        _expectRule(abi.encodeCall(this.parseUint, (bytes('{"v":"12"}'), 256)), "uint.text");
        _expectRule(abi.encodeCall(this.parseUint, (bytes('{"v":"0xA"}'), 256)), "hex.char");
        _expectRule(abi.encodeCall(this.parseUint, (bytes('{"v":"0x100"}'), 8)), "uint.range");
        _expectRule(abi.encodeCall(this.parseUint, (bytes('{"v":7}'), 256)), "type.notString");
        bytes memory wide = bytes.concat('{"v":"0x1', bytes(_repeat("0", 64)), '"}');
        _expectRule(abi.encodeCall(this.parseUint, (wide, 256)), "uint.range");
    }

    /// @notice Hex decoding round-trips every length from 0 to 70 bytes; odd length and uppercase digits are refused.
    function test_json_bytesRoundTrip() public {
        for (uint256 n; n <= 70; ++n) {
            bytes memory x = new bytes(n);
            for (uint256 i; i < n; ++i) {
                x[i] = bytes1(uint8(uint256(keccak256(abi.encode(n, i)))));
            }
            bytes memory doc = bytes.concat('{"v":"', bytes(vm.toString(x)), '"}');
            assertEq(this.parseBytes(doc), x, string.concat("round trip, length ", vm.toString(n)));
        }
        _expectRule(abi.encodeCall(this.parseBytes, (bytes('{"v":"0x123"}'))), "bytes.odd");
        _expectRule(abi.encodeCall(this.parseBytes, (bytes('{"v":"0xAB"}'))), "hex.char");
        _expectRule(abi.encodeCall(this.parseBytes, (bytes('{"v":"ab"}'))), "bytes.text");
    }

    function test_json_stringScanAtWordBoundaries() public {
        uint256[8] memory lens = [uint256(0), 1, 30, 31, 32, 33, 63, 64];
        for (uint256 i; i < lens.length; ++i) {
            bytes memory s = bytes(_repeat("x", lens[i]));
            JDoc memory d = J.parse(bytes.concat('{"s":"', s, '","k":"0x1"}'), J.FULL);
            assertEq(d.getStr(0, "s"), string(s));
            assertEq(d.getUint(0, "k", 8), 1);
            for (uint256 p; p <= s.length; ++p) {
                bytes memory before = _slice(s, 0, p);
                bytes memory after_ = _slice(s, p, s.length);
                bytes memory escaped = bytes.concat('{"s":"', before, hex"5c22", after_, '"}');
                _expectRule(abi.encodeCall(this.parseDoc, (escaped, J.FULL)), "string.escape");
                bytes memory control = bytes.concat('{"s":"', before, hex"0a", after_, '"}');
                _expectRule(abi.encodeCall(this.parseDoc, (control, J.FULL)), "string.character");
            }
        }
    }

    function test_json_numberSyntax() public {
        string[6] memory invalid = [string("-"), "01", "-01", "1.", "1e", "1E+"];
        assertEq(this.parseDoc(bytes('{"v":-1.25e+2}'), J.FULL), 2);
        for (uint256 i; i < invalid.length; ++i) {
            bytes memory doc = bytes.concat('{"v":', bytes(invalid[i]), "}");
            assertGt(bytes(_rule(abi.encodeCall(this.parseDoc, (doc, J.FULL)))).length, 0);
        }
    }

    function test_json_depthBoundAlsoAppliesToSkippedSpans() public {
        bytes memory ok = bytes.concat('{"v":', bytes(_repeat("[", 31)), "null", bytes(_repeat("]", 31)), "}");
        bytes memory tooDeep = bytes.concat('{"v":', bytes(_repeat("[", 32)), "null", bytes(_repeat("]", 32)), "}");
        assertEq(this.parseDoc(ok, J.FULL), 33);
        assertEq(this.parseDoc(ok, 1), 2);
        _expectRule(abi.encodeCall(this.parseDoc, (tooDeep, J.FULL)), "doc.depth");
        _expectRule(abi.encodeCall(this.parseDoc, (tooDeep, 1)), "doc.depth");
        _expectRule(abi.encodeCall(this.parseDoc, (bytes('{"v":[{]]}'), 1)), "doc.syntax");
    }

    function _repeat(string memory c, uint256 n) internal pure returns (string memory out) {
        bytes memory b = new bytes(n);
        for (uint256 i; i < n; ++i) {
            b[i] = bytes(c)[0];
        }
        out = string(b);
    }

    // ======================================================================================== inventory

    function _inv(string memory name, uint256 shards) internal view returns (bytes memory) {
        return abi.encodeCall(this.inventoryAll, (string.concat(FIXTURES, "inventory/", name, "/"), shards));
    }

    function test_inventory_wellFormedFixture() public view {
        (RpShard[] memory sh, bytes32[] memory ids) = this.inventoryAll(string.concat(FIXTURES, "inventory/ok/"), 2);
        assertEq(sh.length, 2, "two machine.tx shards, the other entry ignored");
        assertEq(sh[0].index, 1);
        assertEq(sh[1].index, 2);
        assertEq(ids.length, 3, "three vectors");
        assertEq(ids[0], keccak256("fixture/a"));
        assertEq(ids[2], keccak256("fixture/c"));
        string memory root = string.concat(FIXTURES, "inventory/ok/");
        bytes32[] memory first = this.inventoryShardIds(root, sh[0]);
        bytes32[] memory second = this.inventoryShardIds(root, sh[1]);
        assertEq(first.length, 2);
        assertEq(second.length, 1);
        assertEq(first[0], ids[0]);
        assertEq(first[1], ids[1]);
        assertEq(second[0], ids[2]);
    }

    /// @notice A shard removed from the MANIFEST and from the directory together is caught by the number of shards the
    /// test replays.
    function test_inventory_fewerShardsThanReplayed() public {
        _expectRule(_inv("ok", 3), "manifest.shardCount");
    }

    function test_inventory_listedFileMissing() public {
        _expectRule(_inv("missing-file", 2), "inventory.missingFile");
    }

    function test_inventory_fileNotInManifest() public {
        _expectRule(_inv("unlisted-file", 2), "inventory.unlistedFile");
    }

    function test_inventory_duplicateVectorInOneShard() public {
        _expectRule(_inv("duplicate-vector", 2), "inventory.duplicateId");
    }

    function test_inventory_duplicateIdAcrossShards() public {
        _expectRule(_inv("duplicate-id", 2), "inventory.duplicateId");
    }

    function test_inventory_extraVectorField() public {
        _expectRule(_inv("extra-field", 2), "key.extra:note");
    }

    function test_inventory_missingVectorField() public {
        _expectRule(_inv("missing-field", 2), "key.missing:op");
    }

    function test_inventory_countDiffersFromManifest() public {
        _expectRule(_inv("count", 2), "shard.count");
    }

    function test_inventory_bytesDifferFromManifest() public {
        _expectRule(_inv("sha", 2), "shard.sha256");
    }

    function test_inventory_duplicateKeyInVector() public {
        _expectRule(_inv("duplicate-key", 2), "key.duplicate");
    }

    function test_inventory_duplicateKeyInManifest() public {
        _expectRule(_inv("duplicate-key-manifest", 2), "key.duplicate");
    }

    function test_inventory_duplicateManifestPath() public {
        _expectRule(_inv("duplicate-path", 2), "manifest.duplicatePath");
    }

    function test_inventory_shardIndexGap() public {
        _expectRule(_inv("gap", 2), "manifest.shardGap");
    }

    function test_inventory_manifestListsSequences() public {
        _expectRule(_inv("sequence-listed", 2), "manifest.sequences");
    }

    function test_inventory_seedDiffersFromManifest() public {
        _expectRule(_inv("seed", 2), "shard.seed");
    }

    // ==================================================================================== reconstruction

    function _vector(string memory name) internal view returns (bytes memory) {
        return vm.readFileBinary(string.concat(FIXTURES, name));
    }

    /// @notice A world with a second, inactive glaux_account replays green: the replay rebuilds and checks it like the
    /// target.
    function test_rebuild_secondInactiveCloneReplaysGreen() public {
        (string memory id, bool green, string memory reason) =
            this.replayOne(_vector("second-clone.json"), 0, address(0));
        assertEq(id, "replay-fixture/second-clone");
        assertTrue(green, string.concat("second clone vector is red: ", reason));
        assertEq(SECOND.code, cloneRuntime(IMPL_ADDR), "second clone runtime");
        assertEq(vm.getNonce(SECOND), 1, "second clone nonce");
    }

    function _expectRebuildError(bytes memory vector, uint256 probe, address target, string memory cause) internal {
        (bool ok, bytes memory ret) = address(this).call(abi.encodeCall(this.replayOne, (vector, probe, target)));
        assertFalse(ok, "the replay accepted a world it did not rebuild");
        assertEq(
            ret,
            abi.encodeWithSelector(ReplayReconstruction.selector, cause, target),
            string.concat("reconstruction cause: ", _describe(ret))
        );
    }

    function test_rebuild_declaredCodeNotACloneOfTheImplementation() public {
        _expectRebuildError(_vector("second-clone-bad-code.json"), 0, SECOND, C_NOT_CLONE);
    }

    function test_rebuild_cloneCodeDiffersFromDeclaration() public {
        _expectRebuildError(_vector("second-clone.json"), P_CODE, SECOND, C_CLONE_CODE);
    }

    function test_rebuild_cloneMissing() public {
        _expectRebuildError(_vector("second-clone.json"), P_MISSING, SECOND, C_CLONE_MISSING);
        _expectRebuildError(_vector("second-clone.json"), P_MISSING, TARGET, C_CLONE_MISSING);
    }

    /// @notice A declared account whose state was not rebuilt: storage, balance or nonce of the second clone.
    function test_rebuild_declaredAccountNotRebuilt() public {
        bytes memory v = _vector("second-clone.json");
        _expectRebuildError(v, P_STORAGE, SECOND, string.concat(C_STORAGE, vm.toString(bytes32(STATE_SLOT))));
        _expectRebuildError(v, P_BALANCE, SECOND, C_BALANCE);
        _expectRebuildError(v, P_NONCE, SECOND, C_NONCE);
        _expectRebuildError(v, P_STORAGE, TARGET, string.concat(C_STORAGE, vm.toString(bytes32(STATE_SLOT))));
    }

    /// @notice The post-world comparison covers the second clone too: a change made to it after the action is a red
    /// with the cause named.
    function test_rebuild_postWorldCoversTheSecondClone() public {
        bytes memory v = _vector("second-clone.json");
        _expectPostRed(v, P_MISSING, string.concat("post: ", C_CLONE_MISSING, " at ", vm.toString(SECOND)));
        _expectPostRed(v, P_CODE, string.concat("post: ", C_CLONE_CODE, " at ", vm.toString(SECOND)));
        _expectPostRed(v, P_BALANCE, string.concat("post: ", C_BALANCE, " at ", vm.toString(SECOND)));
        _expectPostRed(v, P_NONCE, string.concat("post: ", C_NONCE, " at ", vm.toString(SECOND)));
        string memory slot = vm.toString(bytes32(STATE_SLOT));
        _expectPostRed(v, P_STORAGE, string.concat("post: ", C_STORAGE, slot, " at ", vm.toString(SECOND)));
    }

    function _expectPostRed(bytes memory v, uint256 probe, string memory reason) internal {
        uint256 snap = vm.snapshotState();
        (, bool green, string memory got) = this.replayOne(v, POST_PROBE + probe, SECOND);
        _restoreReplaySnapshot(snap, true);
        assertFalse(green, "a post-world change to the second clone replayed green");
        assertEq(got, reason, "post-world cause");
    }

    // ================================================================================ closed list and gate

    function test_list_parsesTheClosedList() public view {
        RpList memory l = _list();
        assertEq(l.hash.length, 0, "closed list");
        for (uint256 i; i < l.hash.length; ++i) {
            assertEq(l.hash[i], keccak256(bytes(l.id[i])), "hash of the id");
        }
    }

    function readBaseList() external view returns (uint256) {
        return _list().hash.length;
    }

    function test_list_rejectsUnknownImplementation() public {
        bytes32 corpusHash = _corpusHash();
        vm.etch(IMPL_ADDR, hex"00");
        vm.expectRevert(abi.encodeWithSelector(UnknownReplayBase.selector, IMPL_ADDR.codehash, corpusHash));
        this.readBaseList();
    }

    function test_list_rejectsUnknownCorpus() public {
        _list();
        bytes32 implementationHash = IMPL_ADDR.codehash;
        bytes32 otherCorpusHash = bytes32(uint256(_corpusHash()) ^ 1);
        vm.expectRevert(abi.encodeWithSelector(UnknownReplayBase.selector, implementationHash, otherCorpusHash));
        ReplayExpectedReds.text(implementationHash, otherCorpusHash);
    }

    function test_list_requiresAnExactKnownPair() public {
        bytes32[5] memory implementations = [
            bytes32(0xbdf5dd786f9285fe956b25aed961e8524ded10130dafffbfa56ecd5aefe2fe0f),
            0xdc978dbd1bef24ee771070e3a2c631621875ebeb6e90dcca5d106953dbba8166,
            0x96abc312eed6099c2c2f4aca9e0e6048e24edc6bbb986ae40986d7d09f0c92de,
            0xab36a3c4bc14f7aa2cac2f0a3a619b129db724e2c6cfd1d534ea7945b0b94503,
            0x1e307d65e7fa0bc05ab34dbecd1697609d39d00ebd858631a27a438c4d1b7604
        ];
        bytes32[4] memory corpora = [
            bytes32(0xab830eadde4b409518edc918f433a6c14e48d26fb4dc6b6a0e1922c9ef1e829c),
            0x6e0202e4149da88d2157961ba600d2275fac977fb148cd9ef18d3afb8059920f,
            0x2926feb1fee79502381b9ad453983cc99ea3a303f0101d5097550f6942f722c2,
            0xa1cffda4819aec5097ebc41b0db0c6b5764eb2c058fb59432d72050c5c146aa5
        ];
        uint256[5] memory corpusIndex = [uint256(0), 1, 2, 2, 3];
        uint256[5] memory expectedCounts = [uint256(229), 116, 116, 108, 0];
        // Keccak-256 of the list text each pair selects. The candidate and budget bases share one list.
        bytes32[5] memory listHashes = [
            bytes32(0x7dfb352d7f542f588d13db4159e6c16b7dbb2bfe4785972192a8103c4cbd2b28),
            0x0fb69caaceeb9c0a1f578e3b0240a40fbaf24c7c253a0c8612f81a02a118a81c,
            0x0fb69caaceeb9c0a1f578e3b0240a40fbaf24c7c253a0c8612f81a02a118a81c,
            0x5a508a39623a5962989a232e8f20c2e6b9e52a94ee7a3e89c2b7a3b81fa49a01,
            0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470
        ];
        for (uint256 i; i < implementations.length; ++i) {
            _expectKnownBase(implementations[i], corpora[corpusIndex[i]], expectedCounts[i], listHashes[i]);
            for (uint256 j; j < corpora.length; ++j) {
                // A pinned hash next to an unpinned one, or in the other argument, never selects a list.
                _expectUnknownBase(implementations[i] ^ bytes32(uint256(1)), corpora[j]);
                _expectUnknownBase(implementations[i], corpora[j] ^ bytes32(uint256(1)));
                _expectUnknownBase(corpora[j], implementations[i]);
                if (corpusIndex[i] == j) continue;
                _expectUnknownBase(implementations[i], corpora[j]);
            }
        }
    }

    function _expectKnownBase(bytes32 implementationHash, bytes32 corpusHash, uint256 count, bytes32 listHash)
        private
        pure
    {
        (string memory listText, uint256 listed) = ReplayExpectedReds.text(implementationHash, corpusHash);
        assertEq(listed, count, "entries of the selected list");
        assertEq(keccak256(bytes(listText)), listHash, "text of the selected list");
    }

    function _expectUnknownBase(bytes32 implementationHash, bytes32 corpusHash) private {
        vm.expectRevert(abi.encodeWithSelector(UnknownReplayBase.selector, implementationHash, corpusHash));
        ReplayExpectedReds.text(implementationHash, corpusHash);
    }

    function test_list_malformedLines() public {
        assertEq(this.parseList(bytes("")), 0);
        _expectRule(abi.encodeCall(this.parseList, (bytes("\n"))), "list.line");
        _expectRule(abi.encodeCall(this.parseList, (bytes("machine-tx/a pq-birth\n\n"))), "list.line");
        assertEq(this.parseList(bytes("machine-tx/a pq-birth\nsequence/s-1/1 cascade:sequence/s-1/0\n")), 2);
        _expectRule(
            abi.encodeCall(this.parseList, (bytes("machine-tx/a pq-birth\nmachine-tx/a pq-birth\n"))), "list.duplicate"
        );
        _expectRule(abi.encodeCall(this.parseList, (bytes("machine-tx/a unknown\n"))), "list.cause");
        _expectRule(abi.encodeCall(this.parseList, (bytes("machine-tx/a inactive:publishConfig\n"))), "list.cause");
        _expectRule(abi.encodeCall(this.parseList, (bytes("Machine-tx/a pq-birth\n"))), "list.id");
        _expectRule(abi.encodeCall(this.parseList, (bytes("machine-tx/a\n"))), "list.line");
        _expectRule(abi.encodeCall(this.parseList, (bytes("machine-tx/a pq-birth"))), "list.line");
        _expectRule(abi.encodeCall(this.parseList, (bytes("machine-tx/a pq-birth x\n"))), "list.line");
    }

    function test_list_rejectsCountDifferentFromText() public {
        assertEq(this.checkedList("machine-tx/a pq-birth\n", 1), 1);
        assertEq(this.checkedList("", 0), 0);
        _expectRule(abi.encodeCall(this.checkedList, ("machine-tx/a pq-birth\n", 2)), "list.count");
        _expectRule(abi.encodeCall(this.checkedList, ("machine-tx/a pq-birth\n", 0)), "list.count");
        _expectRule(abi.encodeCall(this.checkedList, ("", 1)), "list.count");
    }

    function _outcome(string memory id, bool hard, string memory mismatch, string memory cause)
        internal
        pure
        returns (RpOutcome memory o)
    {
        o.id = id;
        o.hard = hard;
        o.verdict = RpVerdict(mismatch, cause, 0);
    }

    function test_gate_closedInBothDirections() public {
        RpList memory l = _parseList(bytes("machine-tx/listed pq-birth\n"));
        RpGate memory g;
        _judge(l, _outcome("machine-tx/listed", false, "observed", "pq-birth"), g);
        _judge(l, _outcome("machine-tx/other", false, "", ""), g);
        assertEq(g.failures, 0);
        assertEq(g.listedRed, 1);
        _judge(l, _outcome("machine-tx/listed", false, "", ""), g);
        _judge(l, _outcome("machine-tx/other", false, "unexpected", ""), g);
        _judge(l, _outcome("machine-tx/listed", true, "format error", "pq-birth"), g);
        _judge(l, _outcome("machine-tx/listed", false, "wrong cause", "inactive:spend"), g);
        _judge(l, _outcome("machine-tx/listed", false, "missing evidence", ""), g);
        assertEq(g.failures, 5);
        assertEq(g.executed, 7);
        assertEq(g.listedRed, 1);
    }

    function test_gate_rejectsWrongListForSelectedBase() public {
        JDoc memory d = J.parse(_vector("second-clone.json"), J.FULL);
        RpList memory correct = _list();
        RpOutcome memory o = _tryVector(d, 0, correct);
        assertFalse(o.hard);
        assertEq(o.verdict.mismatch, "");
        RpGate memory gate;
        _judge(correct, o, gate);
        assertEq(gate.failures, 0);

        RpList memory wrong = _parseList(bytes(string.concat(o.id, " pq-birth\n")));
        _judge(wrong, _tryVector(d, 0, wrong), gate);
        assertEq(gate.failures, 1);
    }

    function requireInventory(bytes32[] memory ids, string memory id) external pure {
        _requireInventoryId(ids, ids.length, keccak256(bytes(id)), id);
    }

    function test_inventory_rejectsOrphanClosedListEntry() public {
        bytes32[] memory ids = new bytes32[](1);
        ids[0] = keccak256("machine-tx/exists");
        _expectRule(
            abi.encodeCall(this.requireInventory, (ids, "machine-tx/orphan")), "inventory.orphan:machine-tx/orphan"
        );
    }

    function cascadeRef(uint256[] memory lane, string memory cause) external pure {
        _cascadeRefs("sequence/s-test", lane, 2, bytes(cause));
    }

    function test_cascade_rejectsInvalidPredecessorReferences() public {
        uint256[] memory lane = new uint256[](4);
        lane[1] = 1;
        _expectRule(abi.encodeCall(this.cascadeRef, (lane, "cascade:sequence/s-test/2")), "cascade.predecessor");
        _expectRule(abi.encodeCall(this.cascadeRef, (lane, "cascade:sequence/s-test/3")), "cascade.predecessor");
        _expectRule(abi.encodeCall(this.cascadeRef, (lane, "cascade:sequence/other/0")), "cascade.predecessor");
        _expectRule(abi.encodeCall(this.cascadeRef, (lane, "cascade:sequence/s-test/1")), "cascade.world");
        lane[1] = 0;
        _expectRule(
            abi.encodeCall(this.cascadeRef, (lane, "cascade:sequence/s-test/1+sequence/s-test/0")), "cascade.order"
        );
    }

    /// @dev The control run proves both predecessors and carries the cascade to step 2. The subject fixture serves the
    /// config call, so step 0 is listed but green while step 1 is still a proved red: the cascade must not open at an
    /// unproved first reference, and step 2 stays an unexplained red.
    function test_cascade_rejectsGreenPredecessor() public {
        bytes memory sequence = _vector("cascade-overlap.json");
        string memory both = "cascade:sequence/cascade-overlap/0+sequence/cascade-overlap/1";
        uint256 snap = vm.snapshotState();

        vm.etch(IMPL_ADDR, type(ReplayCascadeFixture).runtimeCode);
        _assertCascadeOverlap(sequence, both, both);
        _restoreReplaySnapshot(snap, true);

        vm.etch(IMPL_ADDR, type(ReplayConfigCascadeFixture).runtimeCode);
        RpOutcome[] memory out = _replayCascadeOverlap(sequence, both);
        assertFalse(out[0].hard);
        assertEq(out[0].verdict.mismatch, "");
        assertEq(out[0].verdict.unverified, 0);
        assertTrue(_proved(out[1], "inactive:migra"));
        assertFalse(out[2].hard);
        assertGt(bytes(out[2].verdict.mismatch).length, 0);
        assertEq(out[2].verdict.cause, "");
    }

    function test_cascade_rejectsMismatchThatPersistsAfterRestoringState() public {
        bytes memory sequence = _vector("cascade-overlap.json");
        string memory both = "cascade:sequence/cascade-overlap/0+sequence/cascade-overlap/1";
        uint256 snap = vm.snapshotState();

        vm.etch(IMPL_ADDR, type(ReplayCascadeFixture).runtimeCode);
        _assertCascadeOverlap(sequence, both, both);
        _restoreReplaySnapshot(snap, true);

        vm.etch(IMPL_ADDR, type(ReplayPersistentCascadeFixture).runtimeCode);
        _assertCascadeOverlap(sequence, both, "");
    }

    function test_cascade_needsBothOverlappingStateTransitions() public {
        vm.etch(IMPL_ADDR, type(ReplayCascadeFixture).runtimeCode);
        bytes memory sequence = _vector("cascade-overlap.json");
        string memory both = "cascade:sequence/cascade-overlap/0+sequence/cascade-overlap/1";
        uint256 snap = vm.snapshotState();
        _assertCascadeOverlap(sequence, both, both);
        _restoreReplaySnapshot(snap, false);
        _assertCascadeOverlap(sequence, "cascade:sequence/cascade-overlap/1", "");
        _restoreReplaySnapshot(snap, true);
        _assertCascadeOverlap(sequence, "cascade:sequence/cascade-overlap/0", "");
    }

    function _assertCascadeOverlap(bytes memory sequence, string memory cause, string memory want) private {
        RpOutcome[] memory out = _replayCascadeOverlap(sequence, cause);
        assertTrue(_proved(out[0], "inactive:config"));
        assertTrue(_proved(out[1], "inactive:migra"));
        assertFalse(out[2].hard);
        assertGt(bytes(out[2].verdict.mismatch).length, 0);
        assertEq(out[2].verdict.cause, want);
    }

    function _replayCascadeOverlap(bytes memory sequence, string memory cause) private returns (RpOutcome[] memory) {
        RpList memory list = _parseList(
            bytes(
                string.concat(
                    "sequence/cascade-overlap/0 inactive:config\n" "sequence/cascade-overlap/1 inactive:migra\n"
                    "sequence/cascade-overlap/2 ",
                    cause,
                    "\n"
                )
            )
        );
        return _replaySequenceDocument(sequence, "cascade-overlap.json", list);
    }

    /// @dev Step 0 of the cascade-overlap sequence is a reverted config call. Naming config proves the red; naming
    /// spend, a selector the step never calls, must leave it unexplained and fail the gate.
    function test_gate_rejectsWrongObservedSelector() public {
        vm.etch(IMPL_ADDR, type(ReplayCascadeFixture).runtimeCode);
        bytes memory sequence = _vector("cascade-overlap.json");
        uint256 snap = vm.snapshotState();

        (RpOutcome memory step, RpGate memory gate) = _judgeCascadeOverlapStep(sequence, "inactive:config");
        assertTrue(_proved(step, "inactive:config"));
        assertEq(gate.listedRed, 1);
        assertEq(gate.failures, 0);
        _restoreReplaySnapshot(snap, true);

        (step, gate) = _judgeCascadeOverlapStep(sequence, "inactive:spend");
        assertFalse(step.hard);
        assertGt(bytes(step.verdict.mismatch).length, 0);
        assertEq(step.verdict.cause, "");
        assertEq(gate.listedRed, 0);
        assertEq(gate.failures, 1);
    }

    function _judgeCascadeOverlapStep(bytes memory sequence, string memory cause)
        private
        returns (RpOutcome memory step, RpGate memory gate)
    {
        RpList memory list = _parseList(bytes(string.concat("sequence/cascade-overlap/0 ", cause, "\n")));
        step = _replaySequenceDocument(sequence, "cascade-overlap.json", list)[0];
        _judge(list, step, gate);
    }

    function test_gate_checksEveryFieldBeforeAcceptingKnownRed() public {
        JDoc memory sequence = J.parse(vm.readFileBinary(string.concat(SEQUENCES_DIR, "/s-20-modules.json")), 3);
        uint256 world = sequence.get(sequence.get(0, "worlds"), "A");
        uint256 step = sequence.items(sequence.get(0, "steps"))[0];
        bytes memory malformed = bytes(vm.replace(sequence.text(step), '"reverted": false', '"reverted": "false"'));
        assertTrue(keccak256(malformed) != keccak256(bytes(sequence.text(step))));
        bytes memory prev = bytes(sequence.text(sequence.get(world, "pre")));
        bytes memory context = bytes(sequence.text(sequence.get(world, "context")));
        _expectRule(
            abi.encodeCall(this.replayStep, (malformed, prev, true, context, "inactive:pqSetModule")), "type.notBool"
        );
    }

    function replaySequenceProbe(bytes memory doc) external {
        RpList memory list;
        list.hash = new bytes32[](0);
        _replaySequenceDocument(doc, "s-test.json", list);
    }

    function test_sequence_rejectsMalformedWorldTransitionsAndUnusedContext() public {
        string memory aStep = '[{"world":"A","action":{},"expected":{}}]';
        _expectSequenceRule('{"A":{"context":{},"pre":{}}}', "[]", "sequence.empty");
        _expectSequenceRule('{"B":{"context":{},"pre":{}}}', aStep, "sequence.worlds");
        _expectSequenceRule('{"A":{"context":{},"pre":{}},"C":{"context":{},"pre":{}}}', aStep, "sequence.worlds");
        _expectSequenceRule('{"A":{"context":{},"pre":{}}}', '[{"world":"B","action":{},"expected":{}}]', "step.world");
        string memory context = string.concat(
            '{"chainId":"0x1","number":"0x1","timestamp":"0x1","basefee":"0x0",'
            '"coinbase":"0x0000000000000000000000000000000000000000","prevrandao":"0x',
            _repeat("0", 64),
            '","gasprice":"0x0"}'
        );
        string memory worlds = string.concat('{"A":{"context":', context, ',"pre":{}},');
        _expectSequenceRule(string.concat(worlds, '"B":{"context":', context, ',"pre":{}}}'), aStep, "sequence.chainId");
        string memory invalid = vm.replace(context, '"gasprice":"0x0"', '"gasprice":false');
        _expectSequenceRule(string.concat(worlds, '"B":{"context":', invalid, ',"pre":{}}}'), aStep, "type.notString");
    }

    function _expectSequenceRule(string memory worlds, string memory steps, string memory rule) private {
        bytes memory doc = bytes(
            string.concat(
                '{"format":"glaux.sequence/1","id":"sequence/s-test","worlds":', worlds, ',"steps":', steps, "}"
            )
        );
        _expectRule(abi.encodeCall(this.replaySequenceProbe, (doc)), rule);
    }

    function validateEvent(bytes memory event_) external pure {
        _validateEvent(J.parse(event_, J.FULL), 0);
    }

    function validateFrame(bytes memory frame) external pure {
        _readFrame(J.parse(frame, J.FULL), 0);
    }

    function validateError(bytes memory doc, bytes memory output) external pure {
        JDoc memory d = J.parse(doc, J.FULL);
        _validateError(d, d.get(0, "error"), output);
    }

    function test_checks_rejectMasksOutsideOracleWordsAndMissingErrorName() public {
        bytes memory event_ = bytes(
            '{"address":"0x0000000000000000000000000000000000002222","topics":[],"data":"0x","unmodelledWords":["0x3"]}'
        );
        _expectRule(abi.encodeCall(this.validateEvent, (event_)), "event.mask");
        bytes memory frame = bytes(
            '{"depth":"0x0","kind":"CALL","sender":"0x0000000000000000000000000000000000001111",'
            '"to":"0x0000000000000000000000000000000000002222","codeAddress":"0x0000000000000000000000000000000000002222",'
            '"value":"0x0","input":"0x","status":"success","output":"0x","unmodelledInputWords":["0xd","0xe"]}'
        );
        _expectRule(abi.encodeCall(this.validateFrame, (frame)), "frame.mask");
        frame = bytes(concatInnerHandleMask('["0xd","0xd"]'));
        _expectRule(abi.encodeCall(this.validateFrame, (frame)), "frame.mask");
        frame = bytes(concatInnerHandleMask('["0xe","0xd"]'));
        _expectRule(abi.encodeCall(this.validateFrame, (frame)), "frame.mask");
        this.validateFrame(bytes(concatInnerHandleMask('["0xd","0xe"]')));
        _expectRule(
            abi.encodeCall(this.validateError, (bytes('{"error":null}'), abi.encodeWithSignature("BadState()"))),
            "expected.error"
        );
    }

    function concatInnerHandleMask(string memory mask) private pure returns (string memory) {
        return string.concat(
            '{"depth":"0x0","kind":"CALL","sender":"0x0000000071727de22e5e9d8baf0edac6f37da032",'
            '"to":"0x0000000071727de22e5e9d8baf0edac6f37da032","codeAddress":"0x0000000071727de22e5e9d8baf0edac6f37da032",'
            '"value":"0x0","input":"0x0042dc53',
            _repeat("0", 960),
            '","status":"success","output":"0x","unmodelledInputWords":',
            mask,
            "}"
        );
    }

    function validateCalls(bytes memory doc, uint256 count) external pure {
        RpExpected memory e;
        e.frames = new RpFrame[](count);
        for (uint256 i; i < count; ++i) {
            e.frames[i].kind = uint256(VmSafe.AccountAccessKind.Call);
            e.frames[i].code = ENTRYPOINT;
            e.frames[i].input = abi.encodePacked(SEL_HANDLE_OPS);
            e.frames[i].localFailed = true;
        }
        JDoc memory d = J.parse(doc, J.FULL);
        e.calls = d.items(d.get(0, "calls"));
        _validateUserOps(d, e);
    }

    function test_userOps_rejectsMissingDuplicateAndReorderedFrames() public {
        bytes memory first = bytes('{"frameIndex":"0x0","status":"revert","results":[]}');
        bytes memory second = bytes('{"frameIndex":"0x1","status":"revert","results":[]}');
        this.validateCalls(bytes.concat('{"calls":[', first, ",", second, "]}"), 2);
        _expectRule(abi.encodeCall(this.validateCalls, (bytes.concat('{"calls":[', first, "]}"), 2)), "userOps.missing");
        _expectRule(
            abi.encodeCall(this.validateCalls, (bytes.concat('{"calls":[', first, ",", first, "]}"), 2)),
            "userOps.frameIndex"
        );
        _expectRule(
            abi.encodeCall(this.validateCalls, (bytes.concat('{"calls":[', second, ",", first, "]}"), 2)),
            "userOps.frameIndex"
        );
    }

    function test_userOps_checksResultTypesInsideRevertedFrames() public {
        bytes memory doc = bytes(
            string.concat(
                '{"calls":[{"frameIndex":"0x0","status":"revert","results":[{"index":"0x0","userOpHash":"0x',
                _repeat("0", 64),
                '","validated":"false","success":false,"revertReason":"0x","actualGasCost":"0x0","actualGasUsed":null}]}]}'
            )
        );
        _expectRule(abi.encodeCall(this.validateCalls, (doc, 1)), "type.notBool");
    }

    function test_events_flagsAmbiguousLogsAndRejectsDifferentCommittedLogs() public view {
        RpExpected memory expected;
        expected.ok = true;
        expected.frames = new RpFrame[](0);
        expected.events = new uint256[](0);
        expected.writes = new RpWrite[](0);
        expected.calls = new uint256[](0);
        expected.world.addr = new address[](0);
        RpRun memory observed;
        observed.ok = true;
        observed.logs = new Vm.Log[](1);
        observed.anyReverted = true;
        JDoc memory d = J.parse(bytes("{}"), J.FULL);
        RpVerdict memory v = _compare(d, expected, observed);
        assertEq(v.unverified, U_EVENTS);
        assertEq(v.mismatch, "");
        observed.anyReverted = false;
        v = _compare(d, expected, observed);
        assertEq(v.unverified, 0);
        assertGt(bytes(v.mismatch).length, 0);
    }

    function readResume(bool wrongDepth) external pure returns (uint256) {
        Vm.AccountAccess[] memory acc = new Vm.AccountAccess[](3);
        acc[0].kind = VmSafe.AccountAccessKind.Call;
        acc[0].account = address(0xaaaa);
        acc[0].depth = 2;
        acc[1].kind = VmSafe.AccountAccessKind.Call;
        acc[1].account = address(0xbbbb);
        acc[1].depth = 3;
        acc[2].kind = VmSafe.AccountAccessKind.Resume;
        acc[2].account = address(0xaaaa);
        acc[2].depth = wrongDepth ? 3 : 2;
        RpRun memory observed;
        observed.logs = new Vm.Log[](0);
        _trace(observed, acc, new address[](0));
        return observed.nFrames;
    }

    function test_trace_rejectsResumeAtWrongDepth() public {
        assertEq(this.readResume(false), 2);
        vm.expectRevert(abi.encodeWithSelector(ReplayTrace.selector, "resume without an open frame", 2));
        this.readResume(true);
    }

    function test_trace_writeAfterCaughtReentryBelongsToRoot() public pure {
        Vm.AccountAccess[] memory acc = new Vm.AccountAccess[](5);
        acc[0] = _access(VmSafe.AccountAccessKind.Call, TARGET, 0);
        acc[1] = _access(VmSafe.AccountAccessKind.DelegateCall, IMPL_ADDR, 1);
        acc[2] = _access(VmSafe.AccountAccessKind.Call, address(0xc004), 2);
        acc[3] = _access(VmSafe.AccountAccessKind.Call, TARGET, 3);
        acc[3].reverted = true;
        acc[4] = _access(VmSafe.AccountAccessKind.Resume, address(0xc004), 2);
        acc[4].storageAccesses = _resumedWrite(address(0xc004), false);
        _assertTraceWrite(_writeTrace(acc), 3, 0, TARGET);
    }

    function test_trace_writeAfterCaughtGrandchildDoesNotInheritRevert() public pure {
        Vm.AccountAccess[] memory acc = new Vm.AccountAccess[](6);
        acc[0] = _access(VmSafe.AccountAccessKind.Call, TARGET, 0);
        acc[1] = _access(VmSafe.AccountAccessKind.DelegateCall, IMPL_ADDR, 1);
        acc[2] = _access(VmSafe.AccountAccessKind.Call, address(0xc004), 2);
        acc[3] = _access(VmSafe.AccountAccessKind.Call, ENTRY_ADDR, 3);
        acc[3].reverted = true;
        acc[4] = _access(VmSafe.AccountAccessKind.Call, TARGET, 4);
        acc[4].reverted = true;
        acc[5] = _access(VmSafe.AccountAccessKind.Resume, ENTRY_ADDR, 3);
        acc[5].reverted = true;
        acc[5].storageAccesses = _resumedWrite(ENTRY_ADDR, true);
        _assertTraceWrite(_writeTrace(acc), 4, 0, TARGET);
    }

    function test_trace_writeInModelledDelegateCallBelongsToDelegateFrame() public pure {
        Vm.AccountAccess[] memory acc = new Vm.AccountAccess[](3);
        acc[0] = _access(VmSafe.AccountAccessKind.Call, TARGET, 0);
        acc[1] = _access(VmSafe.AccountAccessKind.DelegateCall, IMPL_ADDR, 1);
        acc[2] = _access(VmSafe.AccountAccessKind.DelegateCall, address(0xc005), 2);
        _recordWrite(acc[2], TARGET);
        RpRun memory observed = _writeTrace(acc);
        _assertTraceWrite(observed, 2, 1, TARGET);
        assertEq(observed.frames[1].to, TARGET);
        assertEq(observed.frames[1].code, address(0xc005));
    }

    function test_trace_writeInTechnicalDelegateCallBelongsToCloneFrame() public pure {
        Vm.AccountAccess[] memory acc = new Vm.AccountAccess[](2);
        acc[0] = _access(VmSafe.AccountAccessKind.Call, TARGET, 0);
        acc[1] = _access(VmSafe.AccountAccessKind.DelegateCall, IMPL_ADDR, 1);
        _recordWrite(acc[1], TARGET);
        _assertTraceWrite(_writeTrace(acc), 1, 0, TARGET);
    }

    function test_trace_writeBelongsToInnermostOpenCloneContext() public pure {
        Vm.AccountAccess[] memory acc = new Vm.AccountAccess[](8);
        acc[0] = _access(VmSafe.AccountAccessKind.Call, TARGET, 0);
        acc[1] = _access(VmSafe.AccountAccessKind.DelegateCall, IMPL_ADDR, 1);
        acc[2] = _access(VmSafe.AccountAccessKind.Call, address(0xc004), 2);
        acc[3] = _access(VmSafe.AccountAccessKind.Call, TARGET, 3);
        acc[4] = _access(VmSafe.AccountAccessKind.DelegateCall, IMPL_ADDR, 4);
        acc[5] = _access(VmSafe.AccountAccessKind.Call, address(0xc005), 5);
        acc[6] = _access(VmSafe.AccountAccessKind.Call, address(0xc006), 6);
        acc[7] = _access(VmSafe.AccountAccessKind.Resume, address(0xc005), 5);
        acc[7].storageAccesses = _resumedWrite(address(0xc005), false);
        _assertTraceWrite(_writeTrace(acc), 5, 2, TARGET);
    }

    function test_trace_writeInCurrentContextResumeKeepsFrame() public pure {
        Vm.AccountAccess[] memory acc = new Vm.AccountAccess[](3);
        acc[0] = _access(VmSafe.AccountAccessKind.Call, TARGET, 0);
        acc[1] = _access(VmSafe.AccountAccessKind.Call, address(0xc004), 1);
        acc[2] = _access(VmSafe.AccountAccessKind.Resume, TARGET, 0);
        _recordWrite(acc[2], TARGET);
        _assertTraceWrite(_writeTrace(acc), 2, 0, TARGET);
    }

    function test_trace_writeInSecondCloneBelongsToSecondCloneFrame() public pure {
        Vm.AccountAccess[] memory acc = new Vm.AccountAccess[](4);
        acc[0] = _access(VmSafe.AccountAccessKind.Call, TARGET, 0);
        acc[1] = _access(VmSafe.AccountAccessKind.DelegateCall, IMPL_ADDR, 1);
        acc[2] = _access(VmSafe.AccountAccessKind.Call, SECOND, 2);
        acc[3] = _access(VmSafe.AccountAccessKind.DelegateCall, IMPL_ADDR, 3);
        _recordWrite(acc[3], SECOND);
        _assertTraceWrite(_writeTrace(acc), 2, 1, SECOND);
    }

    function test_trace_rejectsWriteWithoutOwningFrame() public {
        vm.expectRevert(abi.encodeWithSelector(ReplayTrace.selector, "write without an owning frame", 1));
        this.readOwnerlessWrite();
    }

    function readOwnerlessWrite() external pure {
        Vm.AccountAccess[] memory acc = new Vm.AccountAccess[](2);
        acc[0] = _access(VmSafe.AccountAccessKind.Call, TARGET, 0);
        acc[1] = _access(VmSafe.AccountAccessKind.Resume, TARGET, 0);
        _recordWrite(acc[1], SECOND);
        _writeTrace(acc);
    }

    function _access(VmSafe.AccountAccessKind kind, address account, uint64 depth)
        private
        pure
        returns (Vm.AccountAccess memory a)
    {
        a.kind = kind;
        a.account = account;
        a.depth = depth;
    }

    function _resumedWrite(address resumed, bool reverted) private pure returns (Vm.StorageAccess[] memory sa) {
        sa = new Vm.StorageAccess[](2);
        sa[0].account = resumed;
        sa[0].reverted = reverted;
        sa[1] = _storageWrite(TARGET);
    }

    function _recordWrite(Vm.AccountAccess memory a, address account) private pure {
        a.storageAccesses = new Vm.StorageAccess[](1);
        a.storageAccesses[0] = _storageWrite(account);
    }

    function _storageWrite(address account) private pure returns (Vm.StorageAccess memory w) {
        w.account = account;
        w.slot = bytes32(STATE_SLOT);
        w.isWrite = true;
        w.newValue = bytes32(uint256(1));
    }

    function _writeTrace(Vm.AccountAccess[] memory acc) private pure returns (RpRun memory observed) {
        address[] memory clones = new address[](2);
        clones[0] = TARGET;
        clones[1] = SECOND;
        observed.logs = new Vm.Log[](0);
        _trace(observed, acc, clones);
    }

    function _assertTraceWrite(RpRun memory observed, uint256 frames, uint256 frame, address account) private pure {
        assertEq(observed.nFrames, frames);
        assertEq(observed.nWrites, 1);
        assertEq(observed.writes[0].frame, frame);
        assertEq(observed.writes[0].account, account);
        assertEq(observed.writes[0].slot, bytes32(STATE_SLOT));
        assertEq(observed.writes[0].value, bytes32(uint256(1)));
        assertFalse(observed.writes[0].reverted);
    }

    function restoreProbe(uint256 snap) external {
        _restoreReplaySnapshot(snap, true);
    }

    function test_restore_rejectsDeletedSnapshot() public {
        uint256 snap = vm.snapshotState();
        _deleteReplaySnapshot(snap);
        vm.expectRevert(abi.encodeWithSelector(ReplayTrace.selector, "snapshot.restore", snap));
        this.restoreProbe(snap);
    }

    function test_restore_isolatesSuccessfulAndHardVectors() public {
        vm.etch(TARGET, hex"6000");
        vm.deal(TARGET, 9);
        vm.setNonceUnsafe(TARGET, 7);
        vm.store(TARGET, bytes32(STATE_SLOT), bytes32(uint256(11)));
        RpList memory empty;
        empty.hash = new bytes32[](0);
        RpOutcome memory o = _tryVector(J.parse(_vector("second-clone.json"), J.FULL), 0, empty);
        assertFalse(o.hard);
        assertEq(o.verdict.mismatch, "");
        _assertSentinel();
        o = _tryVector(J.parse(_vector("second-clone-bad-code.json"), J.FULL), 0, empty);
        assertTrue(o.hard);
        _assertSentinel();
    }

    function _assertSentinel() private view {
        assertEq(TARGET.code, hex"6000");
        assertEq(TARGET.balance, 9);
        assertEq(vm.getNonce(TARGET), 7);
        assertEq(vm.load(TARGET, bytes32(STATE_SLOT)), bytes32(uint256(11)));
    }

    function test_rebuild_moduleHashUsesAddressFromPackedSlot() public {
        address first = address(0xc001);
        address second = address(0xc002);
        vm.etch(first, hex"6000");
        vm.etch(second, hex"6001");
        bytes32 synthetic = keccak256("module");
        JDoc memory d = J.parse(bytes(string.concat('{"codeHash":"', vm.toString(synthetic), '"}')), J.FULL);
        RpDecl memory w;
        w.addr = new address[](2);
        w.addr[0] = first;
        w.addr[1] = second;
        w.kind = new uint256[](2);
        w.kind[0] = K_MODULE;
        w.kind[1] = K_MODULE;
        w.node = new uint256[](2);
        bytes32 packed = bytes32((uint256(3) << 160) | uint160(second));
        assertEq(_moduleHash(d, w, packed, synthetic), second.codehash);
        assertTrue(_moduleHash(d, w, packed, synthetic) != first.codehash);
    }
}

/// @dev The fixture's config and migra calls always revert. The observer reads the clone's packed state word,
/// whose expected transitions are 0 -> 3 -> 6. Applying only the first transition produces 3; only the second, 4.
contract ReplayCascadeFixture {
    function observe() public view virtual returns (bytes32 state) {
        uint256 slot = CASCADE_STATE_SLOT;
        assembly ("memory-safe") {
            state := sload(slot)
        }
    }

    fallback() external virtual {
        revert BadState();
    }
}

/// @dev Config applies the first transition (0 -> 3). The observer is unchanged; other fallback calls revert.
contract ReplayConfigCascadeFixture is ReplayCascadeFixture {
    fallback() external override {
        if (msg.sig != CASCADE_CONFIG_SELECTOR) revert BadState();
        uint256 slot = CASCADE_STATE_SLOT;
        assembly ("memory-safe") {
            sstore(slot, or(sload(slot), 3))
        }
    }
}

/// @dev Only the observation after both transitions have been restored differs from the control fixture.
contract ReplayPersistentCascadeFixture is ReplayCascadeFixture {
    function observe() public view override returns (bytes32) {
        bytes32 state = super.observe();
        return state == bytes32(uint256(6)) ? bytes32(uint256(7)) : state;
    }
}
