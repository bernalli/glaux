// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// SLH budget: at most 56 real verifications per test.
// The observation calibration uses a constant-answer backend. Setup verifies no signatures.

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {PqbKit, PqbJson, Json, PqbRejected, Hist, PqbWorld, Shard9, Case9} from "./PqbKit.sol";
import {PqbVectorPins} from "./PqbVectorPins.sol";

/// @notice The reader of the kit against the closed schema of the vectors: what it accepts and what it refuses,
/// with the cause, on documents and manifests edited by the tests.
/// @dev Every refusal is checked for its exact cause. The classes follow the property tests of the generator:
/// repeated keys, fields in excess or missing, wrong JSON types, values just outside the domain (checked before
/// any cast), fields that contradict one another, the state before the step, the outcome or the declared world.
contract PqbReaderTest is PqbKit {
    using PqbJson for Json;

    string internal constant D_SPEND = "vs-5-chain31337-calls1-det";
    string internal constant D_FORWARD = "vs-6-module-cycle-det";
    string internal constant D_ADOPT = "vs-8-adopt-n3-0-1-det";
    string internal constant D_REPLACE = "vs-8-curve-after-cert-1-31337-det";
    string internal constant D_CURVE_SPEND = "vs-8-single-lost-after-det";
    string internal constant D_SYNTHETIC = "vs-8-synthetic-counter-limit-1-det";
    string internal constant D_SHARD = "vs-9-fields-01-det";
    string internal constant D_LIMIT = "vs-13-nonce-det";
    string internal constant D_EXCHANGE = "vs-12-pqcert-as-migra-canonical-det";
    string internal constant D_CATALOG = "vs-14-signature-types";
    string internal constant MAX_UINT =
        "115792089237316195423570985008687907853269984665640564039457584007913129639935";
    string internal constant OVER_UINT =
        "115792089237316195423570985008687907853269984665640564039457584007913129639936";

    function _list(bytes32 name) private {
        assembly ("memory-safe") {
            tstore(name, 1)
        }
    }

    function _listed(bytes32 name) private view returns (bool yes) {
        assembly ("memory-safe") {
            yes := tload(name)
        }
    }

    // ------------------------------------------------------------------------------------------------ helpers

    function parseExt(bytes calldata text) external pure returns (uint256) {
        return PqbJson.parse(text).nodes.length / 2 - 1;
    }

    function _badJson(bytes memory text, string memory reason) private view {
        try this.parseExt(text) {
            assertTrue(false, string.concat("accepted; expected: ", reason));
        } catch (bytes memory err) {
            assertEq(err, abi.encodeWithSelector(PqbRejected.selector, reason), reason);
        }
    }

    function _refused(bytes memory text, string memory reason) private view {
        try this.validateExt(text) {
            assertTrue(false, string.concat("accepted; expected: ", reason));
        } catch (bytes memory err) {
            assertEq(err, abi.encodeWithSelector(PqbRejected.selector, reason), reason);
        }
    }

    function _doc(string memory id) private view returns (Json memory) {
        return PqbJson.parse(this.textExt(id));
    }

    function _at(Json memory j, string memory route) private pure returns (uint256 id) {
        id = j.path(j.root(), route);
        require(id != 0, string.concat("no node at ", route));
    }

    function _raw(Json memory j, uint256 id) private pure returns (bytes memory) {
        (uint256 s, uint256 e) = j.span(id);
        return slice(j.text, s, e);
    }

    function _with(Json memory j, string memory route, bytes memory value) private pure returns (bytes memory) {
        return j.replaced(_at(j, route), value);
    }

    function _refusedWith(Json memory j, string memory route, bytes memory value, string memory reason) private view {
        _refused(_with(j, route, value), reason);
    }

    // --------------------------------------------------------------------------------------------- JSON text

    function test_json_refusesRepeatedKeysExtraTextAndBrokenTokens() public view {
        _badJson('{"a":1,"a":2}', "json: duplicate key");
        _badJson('{"a":1,"b":{"c":1,"d":2,"c":3}}', "json: duplicate key");
        _badJson('{"a":1,"\\u0061":2}', "json: duplicate key");
        _badJson('{"a":1}x', "json: extra data");
        _badJson('{"a":1}{"a":1}', "json: extra data");
        _badJson('{"a":1,}', "json: expected a key");
        _badJson("[1,]", "json: unexpected character");
        _badJson('{"a":01}', "json: expected a comma or a closing brace");
        _badJson('{"a":1.}', "json: expected a comma or a closing brace");
        _badJson('{"a":"\\x"}', "json: invalid escape");
        _badJson('{"a":"\\u12g4"}', "json: invalid unicode escape");
        _badJson(bytes.concat('{"a":"', hex"01", '"}'), "json: control character in a string");
        _badJson(bytes.concat('{"a":"', hex"c328", '"}'), "json: invalid UTF-8");
        _badJson(bytes.concat('{"a":"', hex"ff", '"}'), "json: invalid UTF-8");
        _badJson('{"a":"b', "json: unterminated string");
        _badJson('{"a" 1}', "json: expected a colon");
        _badJson("{a:1}", "json: expected a key");
        _badJson("", "json: unexpected character");
        _badJson("-", "json: invalid number");
        _badJson("tru", "json: unexpected character");
    }

    function test_json_readsEveryTokenTheReaderReads() public pure {
        Json memory j = PqbJson.parse(
            bytes(' {"a" : [ 1 , -0 , 1.5e3 , true , false, null , "x\\u00a7\\n\\"" , NaN , -Infinity, {} , [] ] } \n')
        );
        uint256[] memory items = j.items(j.get(j.root(), "a"));
        assertEq(items.length, 11, "eleven elements");
        uint256[11] memory kinds = [
            PqbJson.INT,
            PqbJson.INT,
            PqbJson.FLOAT,
            PqbJson.TRUE,
            PqbJson.FALSE,
            PqbJson.NULL,
            PqbJson.STR,
            PqbJson.FLOAT,
            PqbJson.FLOAT,
            PqbJson.OBJ,
            PqbJson.ARR
        ];
        for (uint256 i = 0; i < 11; i++) {
            assertEq(j.kindOf(items[i]), kinds[i], "kind");
        }
        assertEq(j.str(items[6]), bytes(unicode"x§\n\""), "escapes are decoded");
        assertTrue(j.isString(j.path(j.root(), "a[6]"), unicode"x§\n\""), "decoded comparison");
    }

    function test_json_anIntegerIsNotAStringABooleanOrAFraction() public pure {
        Json memory j =
            PqbJson.parse(bytes(string.concat("[", MAX_UINT, ",", OVER_UINT, ',"1",1.0,true,-1,-0,1e2,0,null]')));
        uint256[] memory n = j.items(j.root());
        bool[10] memory accepted = [true, false, false, false, false, false, true, false, true, false];
        for (uint256 i = 0; i < 10; i++) {
            (bool ok, uint256 v) = j.uintOf(n[i]);
            assertEq(ok, accepted[i], "integer or not");
            if (i == 0) assertEq(v, type(uint256).max, "largest value");
            if (i == 6 || i == 8) assertEq(v, 0, "zero");
        }
    }

    function test_json_bytesAreCanonicalLowercaseHex() public pure {
        Json memory j =
            PqbJson.parse(bytes('["0x","0x00ff","0x00FF","0x0","00ff","0x0g",5,"0x\\u0061b"," 0x00","0X00"]'));
        uint256[] memory n = j.items(j.root());
        bool[10] memory accepted = [true, true, false, false, false, false, false, true, false, false];
        for (uint256 i = 0; i < 10; i++) {
            (bool ok, bytes memory out) = j.hexOf(n[i]);
            assertEq(ok, accepted[i], "bytes or not");
            if (i == 1) assertEq(out, hex"00ff", "two bytes");
            if (i == 7) assertEq(out, hex"ab", "an escape spells the same string");
        }
    }

    function test_json_hexDecoding_everyLengthAroundTheWordBoundaries() public pure {
        uint256[14] memory sizes = [uint256(0), 1, 15, 16, 17, 31, 32, 33, 47, 48, 49, 63, 64, 1000];
        for (uint256 k = 0; k < sizes.length; k++) {
            bytes memory data = new bytes(sizes[k]);
            for (uint256 i = 0; i < data.length; i++) {
                data[i] = bytes1(uint8(uint256(keccak256(abi.encode(k, i)))));
            }
            _hexCase(data);
        }
    }

    function testFuzz_json_hexDecoding(bytes memory data, uint256 where, uint8 wrong) public pure {
        _hexCase(data);
        if (data.length == 0) return;
        // One character outside 0-9a-f anywhere in the body is refused.
        bytes memory text = abi.encodePacked('"', vm.toString(data), '"');
        uint256 at = 3 + where % (2 * data.length);
        uint8 c = wrong % 128;
        if (c < 0x20 || c == 0x22 || c == 0x5c || (c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x66)) c = 0x67;
        text[at] = bytes1(c);
        Json memory j = PqbJson.parse(text);
        (bool ok,) = j.hexOf(j.root());
        assertFalse(ok, "a character outside the canonical alphabet is refused");
    }

    function _hexCase(bytes memory data) private pure {
        Json memory j = PqbJson.parse(abi.encodePacked('"', vm.toString(data), '"'));
        (bool ok, bytes memory out) = j.hexOf(j.root());
        assertTrue(ok, "canonical hex is read");
        assertEq(out, data, "decoded bytes");
    }

    // ----------------------------------------------------------------------------------------------- manifest

    function _manifest() private view returns (bytes memory) {
        return readBytes(string.concat(PQB_DIR, MANIFEST_FILE));
    }

    function manifestExt(bytes calldata text, bytes32 pin, uint256 files) external view returns (uint256) {
        return readManifest(text, pin, files).nodes.length;
    }

    function _badManifest(bytes memory text, bytes32 pin, uint256 files, string memory reason) private view {
        try this.manifestExt(text, pin, files) {
            assertTrue(false, string.concat("accepted; expected: ", reason));
        } catch (bytes memory err) {
            assertEq(err, abi.encodeWithSelector(PqbRejected.selector, reason), reason);
        }
    }

    function test_manifest_pinnedDocumentIsReadWholeAndMatchesPinAndCount() public view {
        this.manifestExt(_manifest(), PqbVectorPins.MANIFEST_SHA256, PqbVectorPins.GENERATED_FILES);
    }

    function test_manifest_refusesAnotherPinAnotherCountAndAlteredBytes() public view {
        bytes memory text = _manifest();
        bytes32 pin = PqbVectorPins.MANIFEST_SHA256;
        uint256 files = PqbVectorPins.GENERATED_FILES;
        _badManifest(text, pin ^ bytes32(uint256(1)), files, "manifest: differs from its pin");
        _badManifest(text, pin, files - 1, "manifest: entries differ from the pinned count");
        text[text.length / 2] = text[text.length / 2] == "0" ? bytes1("1") : bytes1("0");
        _badManifest(text, pin, files, "manifest: differs from its pin");
    }

    /// @dev A small manifest written by the test, pinned to its own bytes, so that every refusal after the pin is
    /// reached: the pinned corpus manifest cannot exercise these branches.
    function _rows(bytes memory rows, bytes memory tail) private pure returns (bytes memory) {
        return abi.encodePacked('{"files":[', rows, "]", tail, "}");
    }

    function _row(string memory path, string memory sha) private pure returns (bytes memory) {
        return abi.encodePacked('{"family":"VS-1","path":"', path, '","sha256":"', sha, '","spec":"x"}');
    }

    function test_manifest_refusesRepeatedMissingDisorderedAndMalformedRows() public view {
        string memory sha = "ce4148c10ad6833dc0fec70b505063889bb36b526dea3f90aa0eddfb2fab821e";
        bytes memory seed = ',"seed":"account-pq-1"';
        bytes memory a = _row("vs-1-a.json", sha);
        bytes memory b = _row("vs-1-b.json", sha);
        bytes memory text = _rows(abi.encodePacked(a, ",", b), seed);
        this.manifestExt(text, sha256(text), 2);
        text = _rows(abi.encodePacked(a, ",", a), seed);
        _badManifest(text, sha256(text), 2, "duplicate manifest path");
        text = _rows(abi.encodePacked(b, ",", a), seed);
        _badManifest(text, sha256(text), 2, "manifest paths out of order");
        text = _rows("", seed);
        _badManifest(text, sha256(text), 0, "manifest.files: invalid array");
        text = _rows(abi.encodePacked(a, ",", b), "");
        _badManifest(text, sha256(text), 2, "manifest: missing or unexpected fields");
        text = _rows(abi.encodePacked(a, ",", b), ',"seed":"another"');
        _badManifest(text, sha256(text), 2, "manifest seed mismatch");
        text = _rows(abi.encodePacked(a, ",", b), abi.encodePacked(seed, ',"extra":1'));
        _badManifest(text, sha256(text), 2, "manifest: missing or unexpected fields");
        text = _rows(_row("../vs-1-a.json", sha), seed);
        _badManifest(text, sha256(text), 1, "invalid vector path");
        text = _rows(_row("vs-1-A.json", sha), seed);
        _badManifest(text, sha256(text), 1, "invalid vector path");
        text = _rows(_row("vs-1-a.txt", sha), seed);
        _badManifest(text, sha256(text), 1, "invalid vector path");
        text = _rows(_row("vs-1-a.json", "CE4148c10ad6833dc0fec70b505063889bb36b526dea3f90aa0eddfb2fab821e"), seed);
        _badManifest(text, sha256(text), 1, "invalid sha256");
        text = _rows(_row("vs-1-a.json", "ce41"), seed);
        _badManifest(text, sha256(text), 1, "invalid sha256");
        text = _rows('{"family":"VS-1","path":"vs-1-a.json","sha256":"00","spec":"x","more":1}', seed);
        _badManifest(text, sha256(text), 1, "manifest row: missing or unexpected fields");
        text = _rows('{"family":"VS-1","path":"vs-1-a.json","spec":"x"}', seed);
        _badManifest(text, sha256(text), 1, "manifest row: missing or unexpected fields");
        text = abi.encodePacked('{"files":[', a, '],"seed":"account-pq-1","seed":"account-pq-1"}');
        _badManifest(text, sha256(text), 1, "json: duplicate key");
    }

    function documentExt(
        bytes calldata text,
        string calldata file,
        bytes32 sha,
        string calldata family,
        string calldata spec
    ) external view {
        readDocument(text, file, sha, family, spec);
    }

    function _badDocument(
        bytes memory text,
        string memory file,
        bytes32 sha,
        string memory family,
        string memory spec,
        string memory reason
    ) private view {
        try this.documentExt(text, file, sha, family, spec) {
            assertTrue(false, string.concat("accepted; expected: ", reason));
        } catch (bytes memory err) {
            assertEq(err, abi.encodeWithSelector(PqbRejected.selector, reason), reason);
        }
    }

    function test_manifest_aFileIsBoundToItsRow() public view {
        string memory file = string.concat(D_ADOPT, ".json");
        (bytes32 sha, string memory family, string memory spec) = this.manifestRowExt(file);
        bytes memory text = readBytes(string.concat(PQB_DIR, file));
        this.documentExt(text, file, sha, family, spec);
        _badDocument(text, file, sha ^ bytes32(uint256(1)), family, spec, "sha256 mismatch");
        _badDocument(text, "vs-8-adopt-n3-0-2-det.json", sha, family, spec, "manifest metadata mismatch");
        _badDocument(text, file, sha, "VS-7", spec, "manifest metadata mismatch");
        _badDocument(text, file, sha, family, "spec", "manifest metadata mismatch");
        bytes memory altered = bytes.concat(text);
        altered[altered.length - 3] = altered[altered.length - 3] == "0" ? bytes1("1") : bytes1("0");
        _badDocument(altered, file, sha, family, spec, "sha256 mismatch");
        // A file that the manifest does not list is not part of the corpus.
        try this.manifestRowExt("vs-8-no-such-vector.json") {
            assertTrue(false, "a file outside the manifest was found");
        } catch Error(string memory reason) {
            assertEq(reason, "corpus inventory mismatch: the manifest has no such file", "missing path");
        }
    }

    /// @dev The directory holds exactly the files of the manifest, and the manifest itself (in this repository the
    /// manifest sits inside the directory it describes).
    function test_manifest_theDirectoryHoldsExactlyTheListedFiles() public {
        bytes memory text = _manifest();
        assertEq(sha256Of(text), PqbVectorPins.MANIFEST_SHA256, "the pinned manifest");
        Json memory m = PqbJson.parse(text);
        for (uint256 row = m.first(m.get(m.root(), "files")); row != 0; row = m.next(row)) {
            _list(keccak256(m.str(m.get(row, "path"))));
        }
        VmSafe.DirEntry[] memory entries = vm.readDir(PQB_DIR);
        assertEq(entries.length, PqbVectorPins.GENERATED_FILES + 1, "files in the directory");
        uint256 manifests;
        for (uint256 i = 0; i < entries.length; i++) {
            assertFalse(entries[i].isDir || entries[i].isSymlink, "a regular file");
            bytes memory full = bytes(entries[i].path);
            uint256 from = full.length;
            while (from != 0 && full[from - 1] != "/") from--;
            bytes memory name = slice(full, from, full.length);
            if (keccak256(name) == keccak256(bytes(MANIFEST_FILE))) manifests++;
            else assertTrue(_listed(keccak256(name)), string.concat("not in the manifest: ", string(name)));
        }
        assertEq(manifests, 1, "the manifest itself");
    }

    // ------------------------------------------------------------------------------------------------- header

    function test_header_idFamilySpecAndBudget() public view {
        Json memory j = _doc(D_ADOPT);
        this.validateExt(j.text);
        _refusedWith(j, "id", "7", "invalid vector header");
        _refusedWith(j, "family", "8", "invalid vector header");
        _refusedWith(j, "family", '"VS-11"', "unknown vector class or id");
        _refusedWith(j, "spec", '"spec"', "unknown vector class or id");
        _refusedWith(j, "id", '"vs-7-adopt"', "unknown vector class or id");
        _refusedWith(j, "id", '"vs-8-Adopt"', "unknown vector class or id");
        _refusedWith(j, "id", '"vs-8-"', "unknown vector class or id");
        _refusedWith(j, "id", '"vs-8-lock-1"', "unsupported vector class");
        _refusedWith(j, "id", '"vs-8-a-stateguard"', "unsupported vector class");
        _refusedWith(j, "slhVerifications", "65", "invalid unsigned integer");
        _refusedWith(j, "slhVerifications", '"2"', "invalid unsigned integer");
        _refused(j.without(j.root(), _at(j, "slhVerifications")), "invalid unsigned integer");
        _refused(j.withMember(j.root(), "id", '"vs-8-twice"'), "json: duplicate key");
    }

    // -------------------------------------------------------------------------------------------------- world

    function test_world_sixFieldsAndNoOther() public view {
        Json memory j = _doc(D_ADOPT);
        uint256 w = _at(j, "world");
        string[6] memory fields = ["account", "balance", "timestamp", "sender", "echoModule", "echoRuntime"];
        for (uint256 i = 0; i < 6; i++) {
            _refused(j.without(w, j.get(w, fields[i])), "world: missing or unexpected fields");
        }
        _refused(j.withMember(w, "gas", "1"), "world: missing or unexpected fields");
        _refused(j.withMember(w, "chainId", "31337"), "world: missing or unexpected fields");
        _refusedWith(j, "world", "[]", "world: expected object");
        _refused(j.without(j.root(), w), "history: missing or unexpected fields");
        _refused(j.withMember(j.root(), "timestamp", "1000"), "history: missing or unexpected fields");
    }

    function test_world_everyFieldHasOneTypeAndItsRange() public view {
        Json memory j = _doc(D_ADOPT);
        string[3] memory addresses = ["world.account", "world.sender", "world.echoModule"];
        string[3] memory reasons = [
            "world.account: incorrect byte length",
            "world.sender: incorrect byte length",
            "world.echoModule: incorrect byte length"
        ];
        for (uint256 i = 0; i < 3; i++) {
            _refusedWith(j, addresses[i], "1", reasons[i]);
            _refusedWith(j, addresses[i], '"0x00"', reasons[i]);
            _refusedWith(j, addresses[i], '"0x00000000000000000000000000000000000003F3"', reasons[i]);
            _refusedWith(j, addresses[i], '"0x0000000000000000000000000000000000000003f3"', reasons[i]);
        }
        string[5] memory wrong = ['"1000"', "1.0", "-1", "true", "null"];
        for (uint256 i = 0; i < 5; i++) {
            _refusedWith(j, "world.balance", bytes(wrong[i]), "world.balance: invalid unsigned integer");
            _refusedWith(j, "world.timestamp", bytes(wrong[i]), "world.timestamp: invalid unsigned integer");
        }
        _refusedWith(j, "world.balance", bytes(OVER_UINT), "world.balance: invalid unsigned integer");
        _refusedWith(j, "world.timestamp", "18446744073709551616", "world.timestamp: invalid unsigned integer");
        this.validateExt(_with(j, "world.balance", bytes(MAX_UINT)));
        this.validateExt(_with(j, "world.timestamp", "18446744073709551615"));
        this.validateExt(_with(j, "world.timestamp", "0"));
        _refusedWith(j, "world.echoRuntime", '"0x00"', "world.echoRuntime: unexpected echo runtime");
        _refusedWith(j, "world.echoRuntime", "0", "world.echoRuntime: unexpected echo runtime");
        string memory distinct = "world: account, sender, echo module and components must differ";
        _refusedWith(j, "world.sender", _raw(j, _at(j, "world.account")), distinct);
        _refusedWith(j, "world.echoModule", _raw(j, _at(j, "world.sender")), distinct);
        _refusedWith(j, "world.echoModule", '"0x000000000000000000000000000000000000a001"', distinct);
        _refusedWith(j, "world.sender", '"0x0000000071727de22e5e9d8baf0edac6f37da032"', distinct);
        _refusedWith(j, "world.sender", '"0x4e59b44847b379578588920ca78fbf26c0b4956c"', distinct);
    }

    function test_world_noDataOfTheWorldIsRepeatedInAStepARecipeAPreOrAShard() public view {
        Json memory j = _doc(D_ADOPT);
        _refused(j.withMember(_at(j, "steps[0]"), "timestamp", "1000"), "step: missing or unexpected fields");
        _refused(j.withMember(_at(j, "steps[1]"), "balance", "1"), "step: missing or unexpected fields");
        _refused(j.withMember(_at(j, "steps[1].curve"), "timestamp", "1000"), "curve: missing or unexpected fields");
        _refused(j.withMember(_at(j, "steps[1].curve"), "echoModule", '"0x00"'), "curve: missing or unexpected fields");
        j = _doc(D_SYNTHETIC);
        _refused(
            j.withMember(_at(j, "pre"), "account", _raw(j, _at(j, "world.account"))),
            "pre: missing or unexpected fields"
        );
        _refused(j.withMember(_at(j, "pre"), "balance", "1"), "pre: missing or unexpected fields");
    }

    /// @dev The same document in two worlds, both written in the JSON: the reader returns each world as written.
    function test_world_twoDocumentsWithTwoWorldsAreReadAsWritten() public view {
        Json memory j = _doc(D_ADOPT);
        Hist memory first = readHistory(j, j.root(), true);
        Json memory k = PqbJson.parse(_with(j, "world.timestamp", "777"));
        k = PqbJson.parse(_with(k, "world.balance", "12345"));
        k = PqbJson.parse(_with(k, "world.sender", '"0x00000000000000000000000000000000000004d2"'));
        k = PqbJson.parse(_with(k, "world.echoModule", '"0x000000000000000000000000000000000000beef"'));
        Hist memory second = readHistory(k, k.root(), true);
        assertEq(first.world.timestamp, 1000, "first clock");
        assertEq(first.world.balance, 1_000_000, "first balance");
        assertEq(second.world.timestamp, 777, "second clock");
        assertEq(second.world.balance, 12345, "second balance");
        assertEq(second.world.sender, address(uint160(0x4d2)), "second sender");
        assertEq(second.world.echoModule, address(uint160(0xbeef)), "second echo module");
        assertEq(second.world.account, first.world.account, "the account follows from the birth in both");
        assertEq(second.funds[1], 12345, "the funds before a step start from the declared balance");
    }

    function test_world_decidesExpiryAtItsTwoBoundaries() public view {
        Json memory j = _doc(D_SPEND);
        string memory reason = "expected.outcome: declared success, oracle returned Expired";
        // The spend signs the deadline 2000. On time up to the deadline itself, late after it.
        this.validateExt(_with(j, "world.timestamp", "2000"));
        _refusedWith(j, "world.timestamp", "2001", reason);
        // Declared Expired: refused in the world on time, accepted in the world past the deadline.
        Json memory late = PqbJson.parse(relabelled(j, 2, "Expired"));
        _refused(late.text, "expected.outcome: declared Expired, oracle returned success");
        _refusedWith(late, "world.timestamp", "2000", "expected.outcome: declared Expired, oracle returned success");
        this.validateExt(_with(late, "world.timestamp", "2001"));
        // Declared BadAuth on a spend that is well formed, enabled and late: the deadline comes first.
        Json memory auth = PqbJson.parse(relabelled(j, 2, "BadAuth"));
        _refused(auth.text, "expected.outcome: declared BadAuth, oracle returned success");
        _refusedWith(auth, "world.timestamp", "2001", "expected.outcome: declared BadAuth, oracle returned Expired");
    }

    /// @dev A malformed PQ spend is parsed before its deadline: it is never Expired, whatever the clock.
    function test_world_aMalformedPqSpendIsNeverExpired() public view {
        Json memory j = _doc(D_SPEND);
        bytes memory wire = _raw(j, _at(j, "steps[2].calldata"));
        bytes memory shorter = abi.encodePacked(slice(wire, 0, wire.length - 3), '"');
        Json memory k = PqbJson.parse(_with(j, "steps[2].calldata", shorter));
        Json memory encoding = PqbJson.parse(relabelled(k, 2, "BadEncoding"));
        this.validateExt(encoding.text);
        this.validateExt(_with(encoding, "world.timestamp", "2001"));
        Json memory expired = PqbJson.parse(relabelled(k, 2, "Expired"));
        _refused(expired.text, "expected.outcome: declared Expired, oracle returned BadEncoding");
        _refusedWith(
            expired, "world.timestamp", "2001", "expected.outcome: declared Expired, oracle returned BadEncoding"
        );
    }

    function test_world_decidesFundsBeforeEachCall() public view {
        Json memory j = _doc(D_SPEND);
        this.validateExt(_with(j, "world.balance", "1"));
        _refusedWith(j, "world.balance", "0", "expected.outcome: declared success, oracle returned revert");
        // The value of the transaction is credited at the entry: one wei sent with the spend funds its call.
        Json memory k = PqbJson.parse(_with(j, "world.balance", "0"));
        this.validateExt(_with(k, "steps[2].value", "1"));
        // The entry credit cannot exceed the word, also when the declared outcome is a revert.
        k = PqbJson.parse(_with(j, "world.balance", bytes(MAX_UINT)));
        _refusedWith(k, "steps[1].value", "1", "world.balance: invalid unsigned integer");
    }

    /// @dev Plan §3: a signed call never names the infrastructure, whatever its value. The refusal reads the
    /// well-formed wire alone, before the funds and before the declared outcome.
    function test_world_callsToInfrastructureAreOutsideTheDomain() public view {
        Json memory j = _doc(D_CURVE_SPEND);
        string memory reason = "world.calls: a call to infrastructure is outside the corpus domain";
        string[7] memory infrastructure = [
            "000000000000000000000000000000000000a001",
            "000000000000000000000000000000000000a002",
            "000000000000000000000000000000000000a003",
            "000000000000000000000000000000000000a004",
            "0000000071727de22e5e9d8baf0edac6f37da032",
            "efc2c1444ebcc4db75e7613d20c6a62ff67a167c",
            "4e59b44847b379578588920ca78fbf26c0b4956c"
        ];
        for (uint256 i = 0; i < 7; i++) {
            // One call with empty data and minCallGas 1: without value, then with one wei.
            bytes memory free = abi.encodePacked('"0x01', infrastructure[i], '0000000001000000"');
            bytes memory paid = abi.encodePacked('"0x01', infrastructure[i], '010100000001000000"');
            _refusedWith(j, "steps[5].curve.calls", free, reason);
            _refusedWith(j, "steps[5].curve.calls", paid, reason);
        }
    }

    /// @dev Plan §3: calldata sent to the account itself would enter its dispatch under LOCK (spec §5.10). It is
    /// refused at any value and at any position. No balance and no declared outcome admits a call outside the domain.
    function test_world_callsIntoTheAccountDispatchAreOutsideTheDomain() public view {
        Json memory j = _doc(D_CURVE_SPEND);
        string memory at = "steps[5].curve.calls";
        string memory reason = "world.calls: a call into the account dispatch is outside the corpus domain";
        bytes memory account = slice(_raw(j, _at(j, "world.account")), 3, 43);
        _refusedWith(j, at, abi.encodePacked('"0x01', account, '000000000100000100"'), reason);
        _refusedWith(j, at, abi.encodePacked('"0x01', account, '01010000000100000100"'), reason);
        bytes memory ordinary = '"0x0200000000000000000000000000000000000003f5010100000001000000';
        _refusedWith(j, at, abi.encodePacked(ordinary, account, '000000000100000100"'), reason);
        bytes memory entry = '"0x01000000000000000000000000000000000000a0020000000001000000"';
        reason = "world.calls: a call to infrastructure is outside the corpus domain";
        _refusedWith(PqbJson.parse(_with(j, "world.balance", "0")), at, entry, reason);
        string[8] memory names =
            ["BadState", "BadEncoding", "BadConfig", "BadAuth", "Expired", "Overflow", "Duplicate", "NoModule"];
        for (uint256 i = 0; i < 8; i++) {
            _refusedWith(PqbJson.parse(relabelled(j, 5, names[i])), at, entry, reason);
        }
    }

    /// @dev Spec §7.1: the replay executes every signed call. A call that reaches the echo module is not decided,
    /// a call without funds reverts with empty data, and each observation of the executed spend is compared.
    function test_world_replaysTheCallsAndComparesEveryObservation() public view {
        Json memory j = _doc(D_CURVE_SPEND);
        string memory at = "steps[5].curve.calls";
        assertTrue(j.isString(_at(j, "world.echoModule"), "0x000000000000000000000000000000000000a005"), "echo");
        bytes memory echo = '"0x01000000000000000000000000000000000000a005010100000001000000"';
        _refusedWith(j, at, echo, "world: direct call to a module");
        Json memory poor = PqbJson.parse(_with(j, "world.balance", "0"));
        _refusedWith(poor, at, echo, "expected.outcome: declared success, oracle returned revert");
        // Another signed list changes the digest of the spend: the declared event is no longer the emitted one.
        bytes memory ordinary = '"0x0100000000000000000000000000000000000003f5010100000001000000"';
        _refusedWith(j, at, ordinary, "expected.events: differs from oracle replay");
        bytes memory one = '"0x0000000000000000000000000000000000000000000000000000000000000001"';
        _refusedWith(j, "steps[5].expected.slots.published", one, "expected.slots: differs from oracle replay");
        _refusedWith(j, "steps[5].expected.returndata", '"0x00"', "expected.returndata: differs from oracle replay");
    }

    /// @dev Spec §5.10: a view of the ABI is replayed as well. It takes its canonical input only, and no value.
    function test_world_replaysAnAbiView() public view {
        Json memory j = _doc(D_SPEND);
        bytes memory step = abi.encodePacked(
            '{"calldata":"0xc19d93fb","expected":{"events":[],"outcome":"success","returndata":',
            _raw(j, _at(j, "steps[1].expected.slots.state")),
            ',"slots":',
            _raw(j, _at(j, "steps[1].expected.slots")),
            '},"kind":"pq","value":0}'
        );
        Json memory k = PqbJson.parse(_with(j, "steps[2]", step));
        this.validateExt(k.text);
        _refusedWith(k, "steps[2].calldata", '"0xc19d93fb00"', "world: non-canonical ABI input");
        _refusedWith(k, "steps[2].value", "1", "expected.outcome: declared success, oracle returned revert");
    }

    function test_world_decidesTheAccountAndTheForwarding() public view {
        Json memory j = _doc(D_SPEND);
        _refusedWith(
            j,
            "world.account",
            '"0x73adf2289f3c474490b198bf883f183e564f76b2"',
            "world.account: does not match the birth"
        );
        j = _doc(D_FORWARD);
        this.validateExt(j.text);
        string memory reason = "world.echoModule: forwarding does not match the outcome";
        // The signed module is no longer the echo of the world: nothing is known to answer there.
        _refusedWith(j, "world.echoModule", '"0x000000000000000000000000000000000000a007"', reason);
        // With value the unknown calldata is a reception: success with empty return, not the echo.
        _refusedWith(j, "steps[3].value", "1", reason);
        // The rejected forwarding (module removed) declared as echoed, and the echoed one declared rejected.
        _refused(relabelled(j, 3, "NoModule"), reason);
        _refusedWith(j, "steps[5].expected", _raw(j, _at(j, "steps[3].expected")), reason);
    }

    function test_world_moduleSlotStaysInsideTheCorpusDomain() public view {
        Json memory j = _doc(D_FORWARD);
        string memory reason = "world.module: outside the corpus domain";
        string[3] memory outside = [
            '"0x000000000000000000000001000000000000000000000000000000000000a001"',
            '"0x0000000000000000000000010000000071727de22e5e9d8baf0edac6f37da032"',
            ""
        ];
        outside[2] = string(
            abi.encodePacked('"0x000000000000000000000001', slice(_raw(j, _at(j, "world.account")), 3, 43), '"')
        );
        for (uint256 i = 0; i < 3; i++) {
            _refusedWith(j, "steps[2].expected.slots.module", bytes(outside[i]), reason);
        }
    }

    // -------------------------------------------------------------------------------------------------- steps

    function test_steps_closedShapeKindsAndTypes() public view {
        Json memory j = _doc(D_ADOPT);
        _refusedWith(j, "steps", "[]", "steps: invalid array");
        _refusedWith(j, "steps", "{}", "steps: invalid array");
        _refusedWith(j, "steps[0].kind", '"pq"', "missing birth");
        _refusedWith(j, "steps[1].kind", '"call"', "invalid step kind");
        _refusedWith(j, "steps[1].kind", "1", "invalid step kind");
        // calldata on a curve step, a recipe on a compact step.
        _refused(j.withMember(_at(j, "steps[1]"), "calldata", '"0x"'), "step: missing or unexpected fields");
        _refused(j.withMember(_at(j, "steps[0]"), "curve", "{}"), "step: missing or unexpected fields");
        _refusedWith(j, "steps[1].kind", '"pq"', "step: missing or unexpected fields");
        _refusedWith(j, "steps[0].value", '"0"', "step.value: invalid unsigned integer");
        _refusedWith(j, "steps[0].value", "-1", "step.value: invalid unsigned integer");
        _refusedWith(j, "steps[0].value", bytes(OVER_UINT), "step.value: invalid unsigned integer");
        _refusedWith(j, "steps[0].calldata", "5", "step.calldata: expected an even-length 0x byte string");
        _refusedWith(j, "steps[0].calldata", '"0x3"', "step.calldata: expected an even-length 0x byte string");
        _refusedWith(j, "steps[0].calldata", '"0x3DA5981F"', "step.calldata: expected an even-length 0x byte string");
        _refusedWith(j, "steps[0].calldata", '"0x00000000"', "invalid birth selector");
        _refusedWith(j, "steps[0].calldata", '"0x3da5981f05"', "world.account: the birth carries no opening");
        _refusedWith(j, "chainId", '"31337"', "chainId: invalid unsigned integer");
        _refusedWith(j, "chainId", "-31337", "chainId: invalid unsigned integer");
        _refusedWith(
            j, "components.impl", '"0x000000000000000000000000000000000000a00f"', "unexpected component addresses"
        );
        _refused(j.withMember(_at(j, "components"), "extra", "1"), "unexpected component addresses");
    }

    function test_steps_expectedObjectIsClosedAndCoherent() public view {
        Json memory j = _doc(D_REPLACE);
        _refused(j.withMember(_at(j, "steps[2].expected"), "gas", "1"), "expected: missing or unexpected fields");
        _refused(
            j.without(_at(j, "steps[2].expected"), _at(j, "steps[2].expected.returndata")),
            "expected: missing or unexpected fields"
        );
        _refusedWith(j, "steps[2].expected.outcome", '"Unknown"', "invalid revert outcome");
        _refusedWith(j, "steps[2].expected.outcome", "5", "invalid revert outcome");
        _refusedWith(j, "steps[2].expected.outcome", '"BadAuth"', "invalid revert outcome");
        _refusedWith(j, "steps[2].expected.returndata", '"0x"', "invalid revert outcome");
        _refusedWith(j, "steps[2].expected.returndata", '"0x8523b62a00"', "invalid revert outcome");
        _refusedWith(
            j, "steps[2].expected.events", _raw(j, _at(j, "steps[1].expected.events")), "invalid revert outcome"
        );
        _refusedWith(j, "steps[2].expected.events", "{}", "expected.events: invalid array");
        _refusedWith(j, "steps[1].expected.events[0].topics[0]", '"0x00"', "event.topics: incorrect byte length");
        _refused(
            j.withMember(_at(j, "steps[1].expected.events[0]"), "index", "0"), "event: missing or unexpected fields"
        );
        _refusedWith(j, "steps[1].expected.slots.state", '"0x00"', "slots.state: incorrect byte length");
        _refusedWith(j, "steps[1].expected.slots.pqRoot", "0", "slots.pqRoot: incorrect byte length");
        _refused(
            j.without(_at(j, "steps[1].expected.slots"), _at(j, "steps[1].expected.slots.published")),
            "slots: missing or unexpected fields"
        );
    }

    function test_steps_signatureRecordsAreClosedAndVerified() public view {
        Json memory j = _doc(D_ADOPT);
        _refusedWith(j, "signatures", "{}", "signatures: invalid array");
        _refusedWith(j, "signatures[0].family", '"SPEND"', "unknown signature domain");
        _refusedWith(j, "signatures[0].mode", '"fast"', "unknown signature domain");
        _refusedWith(j, "signatures[0].pythonVerified", "false", "unverified signature");
        _refusedWith(j, "signatures[0].opensslVerified", "1", "unverified signature");
        _refusedWith(j, "signatures[0].opensslVerified", '"true"', "unverified signature");
        _refusedWith(j, "signatures[0].pk", '"0x00"', "signature.pk: incorrect byte length");
        _refusedWith(j, "signatures[0].digest", "0", "signature.digest: incorrect byte length");
        _refused(j.withMember(_at(j, "signatures[0]"), "note", '""'), "signature: missing or unexpected fields");
    }

    // ------------------------------------------------------------------------------------------- curve recipe

    function _everyFieldRequired(Json memory j, string memory recipe, string memory fields) private view {
        uint256 c = _at(j, recipe);
        bytes memory list = bytes(fields);
        uint256 from;
        for (uint256 i = 0; i <= list.length; i++) {
            if (i < list.length && list[i] != " ") continue;
            uint256 member = j.get(c, string(slice(list, from, i)));
            require(member != 0, "recipe field absent from the vector");
            // The discriminating fields change the shape itself: their absence has its own cause.
            if (keccak256(slice(list, from, i)) == keccak256("action")) {
                _refused(j.without(c, member), "curve.action: unknown action");
            } else if (keccak256(slice(list, from, i)) == keccak256("op")) {
                _refused(j.without(c, member), "curve.op: invalid config operation");
            } else {
                _refused(j.without(c, member), "curve: missing or unexpected fields");
            }
            from = i + 1;
        }
    }

    function test_recipe_everyShapeIsClosed() public view {
        Json memory j = _doc(D_ADOPT);
        _everyFieldRequired(
            j,
            "steps[1].curve",
            "action opening transport voters voterScalars nonce op index newSalt newKeyIds reserveProofs"
        );
        // Fields of the other shapes are refused.
        string[5] memory foreign = ["newKind", "newKey", "newKeyScalar", "validUntil", "calls"];
        for (uint256 i = 0; i < 5; i++) {
            _refused(j.withMember(_at(j, "steps[1].curve"), foreign[i], "3"), "curve: missing or unexpected fields");
        }
        _refusedWith(j, "steps[1].curve", "[]", "curve: expected object");
        _refusedWith(j, "steps[1].curve.action", '"upgrade"', "curve.action: unknown action");
        _refusedWith(j, "steps[1].curve.op", '"4"', "curve.op: invalid config operation");
        _refusedWith(j, "steps[1].curve.op", "5", "curve.op: invalid config operation");
        _refusedWith(j, "steps[1].curve.op", "0", "curve.op: invalid config operation");
        j = _doc(D_REPLACE);
        _everyFieldRequired(
            j,
            "steps[3].curve",
            "action opening transport voters voterScalars nonce op index newSalt newKind newKey newKeyScalar"
        );
        _refused(j.withMember(_at(j, "steps[3].curve"), "newKeyIds", "[]"), "curve: missing or unexpected fields");
        // Operation 3 carries no candidate: the fields of operation 1 are in excess there.
        _refusedWith(j, "steps[3].curve.op", "3", "curve: missing or unexpected fields");
        j = _doc(D_CURVE_SPEND);
        _everyFieldRequired(j, "steps[5].curve", "action opening transport voters voterScalars nonce validUntil calls");
        _refused(j.withMember(_at(j, "steps[5].curve"), "op", "1"), "curve: missing or unexpected fields");
        _refused(j.withMember(_at(j, "steps[5].curve"), "newSalt", '"0x00"'), "curve: missing or unexpected fields");
    }

    function test_recipe_commonFieldsTypesAndRanges() public view {
        Json memory j = _doc(D_REPLACE);
        string memory c = "steps[3].curve.";
        _refusedWith(j, string.concat(c, "opening"), "1", "curve.opening: expected an even-length 0x byte string");
        _refusedWith(j, string.concat(c, "opening"), '"0x05"', "curve.opening: invalid hash opening");
        _refusedWith(j, string.concat(c, "voters"), "{}", "curve.voters: invalid unsigned integer");
        _refusedWith(j, string.concat(c, "voters"), "[0]", "curve.voters: expected two ascending seats");
        _refusedWith(j, string.concat(c, "voters"), "[1,0]", "curve.voters: expected two ascending seats");
        _refusedWith(j, string.concat(c, "voters"), "[0,0]", "curve.voters: expected two ascending seats");
        _refusedWith(j, string.concat(c, "voters"), "[0,3]", "curve.voters: invalid unsigned integer");
        _refusedWith(j, string.concat(c, "voters"), '[0,"1"]', "curve.voters: invalid unsigned integer");
        _refusedWith(j, string.concat(c, "voterScalars"), "[1]", "curve.voterScalars: expected two scalars");
        _refusedWith(j, string.concat(c, "voterScalars"), "[0,2]", "curve.voterScalars: invalid test scalar");
        _refusedWith(j, string.concat(c, "voterScalars"), "[1,6]", "curve.voterScalars: invalid test scalar");
        _refusedWith(
            j, string.concat(c, "voterScalars"), "[2,1]", "curve.voterScalars: scalars do not open the voting seats"
        );
        _refusedWith(j, string.concat(c, "transport"), '"fresh"', "curve.transport: unknown transport");
        _refusedWith(j, string.concat(c, "transport"), "0", "curve.transport: unknown transport");
        // The relation of the transport to the state is recomputed: a false label is refused in both directions.
        _refusedWith(
            j, string.concat(c, "transport"), '"stale"', "curve.transport: does not match the state before the step"
        );
        _refusedWith(
            j, "steps[2].curve.transport", '"current"', "curve.transport: does not match the state before the step"
        );
        Json memory altered = PqbJson.parse(_with(j, "steps[2].expected", _raw(j, _at(j, "steps[3].expected"))));
        _refused(altered.text, "curve.transport: does not match the state before the step");
        _refused(
            altered.without(_at(altered, "steps"), _at(altered, "steps[3]")),
            "expected.outcome: declared success, oracle returned BadConfig"
        );
    }

    function test_recipe_configFieldsAndTheNonceOfASuccess() public view {
        Json memory j = _doc(D_REPLACE);
        string memory c = "steps[3].curve.";
        _refusedWith(j, string.concat(c, "nonce"), "65536", "curve.nonce: invalid unsigned integer");
        _refusedWith(j, string.concat(c, "nonce"), '"1"', "curve.nonce: invalid unsigned integer");
        _refusedWith(j, string.concat(c, "nonce"), "2", "expected.outcome: declared success, oracle returned BadAuth");
        _refusedWith(j, string.concat(c, "nonce"), "0", "expected.outcome: declared success, oracle returned BadAuth");
        _refusedWith(j, string.concat(c, "index"), "4", "curve.index: invalid unsigned integer");
        _refusedWith(j, string.concat(c, "index"), "256", "curve.index: invalid unsigned integer");
        _refusedWith(j, string.concat(c, "newSalt"), '"0x00"', "curve.newSalt: incorrect byte length");
        _refusedWith(j, string.concat(c, "newKind"), "1", "curve.newKind: unsupported key kind");
        _refusedWith(j, string.concat(c, "newKind"), '"3"', "curve.newKind: unsupported key kind");
        _refusedWith(j, string.concat(c, "newKeyScalar"), "0", "curve.newKeyScalar: invalid test scalar");
        _refusedWith(j, string.concat(c, "newKeyScalar"), "6", "curve.newKeyScalar: invalid test scalar");
        _refusedWith(j, string.concat(c, "newKey"), '"0x00"', "curve.newKey: incorrect byte length");
        (, uint256 scalar) = j.uintOf(_at(j, string.concat(c, "newKeyScalar")));
        _refusedWith(
            j,
            string.concat(c, "newKeyScalar"),
            bytes(vm.toString(scalar == 5 ? 4 : scalar + 1)),
            "curve.newKey: key does not match its scalar"
        );
    }

    function test_recipe_reserveFieldsAndTheAddedSeats() public view {
        Json memory j = _doc(D_ADOPT);
        string memory c = "steps[1].curve.";
        _refusedWith(j, string.concat(c, "newKeyIds"), "{}", "curve.newKeyIds: invalid array");
        _refused(
            j.without(_at(j, string.concat(c, "newKeyIds")), _at(j, string.concat(c, "newKeyIds[3]"))),
            "curve.newKeyIds: expected four identifiers"
        );
        _refusedWith(j, string.concat(c, "newKeyIds[0]"), '"0x00"', "curve.newKeyIds: incorrect byte length");
        _refusedWith(
            j, string.concat(c, "index"), "1", "expected.outcome: declared success, oracle returned BadEncoding"
        );
        _refusedWith(j, string.concat(c, "reserveProofs"), "{}", "curve.reserveProofs: invalid array");
        _refusedWith(
            j, string.concat(c, "reserveProofs"), "[]", "curve.reserveProofs: expected the added seats in order"
        );
        _refusedWith(j, string.concat(c, "reserveProofs[0]"), '"0x00"', "curve.reserveProofs: incorrect byte length");
        // The proof of the added seat with the index of another seat.
        bytes memory proof = _raw(j, _at(j, string.concat(c, "reserveProofs[0]")));
        proof[4] = proof[4] == "0" ? bytes1("1") : bytes1("0");
        _refusedWith(
            j, string.concat(c, "reserveProofs[0]"), proof, "curve.reserveProofs: expected the added seats in order"
        );
        // One proof in excess.
        bytes memory twice = abi.encodePacked(
            "[",
            _raw(j, _at(j, string.concat(c, "reserveProofs[0]"))),
            ",",
            _raw(j, _at(j, string.concat(c, "reserveProofs[0]"))),
            "]"
        );
        _refusedWith(
            j, string.concat(c, "reserveProofs"), twice, "curve.reserveProofs: expected the added seats in order"
        );
    }

    /// @dev Range before cast: a value that keeps the same transaction bytes once truncated is still refused.
    function test_recipe_spendFieldsAreCheckedBeforeAnyCast() public view {
        Json memory j = _doc(D_CURVE_SPEND);
        string memory c = "steps[5].curve.";
        (, uint256 validUntil) = j.uintOf(_at(j, string.concat(c, "validUntil")));
        (, uint256 nonce) = j.uintOf(_at(j, string.concat(c, "nonce")));
        _refusedWith(
            j,
            string.concat(c, "validUntil"),
            bytes(vm.toString(validUntil + 2 ** 40)),
            "curve.validUntil: invalid unsigned integer"
        );
        _refusedWith(
            j, string.concat(c, "nonce"), bytes(vm.toString(nonce + 2 ** 64)), "curve.nonce: invalid unsigned integer"
        );
        _refusedWith(
            j,
            string.concat(c, "nonce"),
            bytes(vm.toString(nonce + 1)),
            "expected.outcome: declared success, oracle returned BadAuth"
        );
        _refusedWith(j, string.concat(c, "validUntil"), '"2000"', "curve.validUntil: invalid unsigned integer");
        _refusedWith(j, string.concat(c, "calls"), "0", "curve.calls: expected an even-length 0x byte string");
        // Compact Calls: a count without its element, a call with minCallGas zero, a value with a leading zero.
        _refusedWith(j, string.concat(c, "calls"), '"0x01"', "curve.calls: invalid calls");
        _refusedWith(
            j,
            string.concat(c, "calls"),
            '"0x0100000000000000000000000000000000000003f50000000000000000"',
            "curve.calls: invalid calls"
        );
        _refusedWith(
            j,
            string.concat(c, "calls"),
            '"0x0100000000000000000000000000000000000003f502000100000001000000"',
            "curve.calls: invalid calls"
        );
        _refusedWith(j, string.concat(c, "calls"), '"0x0000"', "curve.calls: invalid calls");
        // The deadline of a curve spend follows the clock of the world too.
        _refusedWith(
            j,
            "world.timestamp",
            bytes(vm.toString(validUntil + 1)),
            "expected.outcome: declared success, oracle returned Expired"
        );
        this.validateExt(_with(j, "world.timestamp", bytes(vm.toString(validUntil))));
    }

    // ------------------------------------------------------------------------------------------ synthetic pre

    function test_pre_closedShapeKeysAndCommitment() public view {
        Json memory j = _doc(D_SYNTHETIC);
        this.validateExt(j.text);
        _refused(j.withMember(_at(j, "pre"), "nonce", "1"), "pre: missing or unexpected fields");
        _refusedWith(j, "pre.curveKeys", "{}", "pre.curveKeys: invalid array");
        _refusedWith(j, "pre.curveKeys", "[1,2]", "invalid synthetic opening");
        _refusedWith(j, "pre.curveKeys[0]", "0", "invalid synthetic test key");
        _refusedWith(j, "pre.curveKeys[0]", "6", "invalid unsigned integer");
        _refusedWith(j, "pre.curveKeys", "[2,1,3]", "invalid synthetic test key");
        _refusedWith(j, "pre.opening", '"0x03"', "invalid synthetic opening");
        bytes32 state = _wordIn(j, _at(j, "pre.slots.state"), "state");
        _refusedWith(
            j,
            "pre.slots.state",
            abi.encodePacked('"', vm.toString(bytes32(uint256(state) | LOCK)), '"'),
            "unsupported synthetic state"
        );
        _refusedWith(
            j,
            "pre.slots.state",
            abi.encodePacked('"', vm.toString(bytes32(uint256(state) | UPGRADED)), '"'),
            "unsupported synthetic state"
        );
        _refusedWith(
            j,
            "pre.slots.state",
            abi.encodePacked('"', vm.toString(bytes32(uint256(state) & ~ANCHORED)), '"'),
            "unsupported synthetic state"
        );
        _refusedWith(
            j,
            "pre.slots.state",
            abi.encodePacked('"', vm.toString(bytes32(uint256(state) ^ (1 << 200))), '"'),
            "synthetic commitment mismatch"
        );
        _refusedWith(
            j,
            "pre.slots.pqRoot",
            '"0x0000000000000000000000000000000000000000000000000000000000000001"',
            "synthetic commitment mismatch"
        );
        // A history with pre does not start with a birth, and a history without pre does.
        _refused(j.without(j.root(), _at(j, "pre")), "missing birth");
    }

    /// @dev Spec §5.4: before the first rotation an opening is transported by the CREATE2 binding of the birth,
    /// not by the high bits of the state. The synthetic opening is not the birth commitment of this account.
    function test_pre_transportBeforeTheFirstRotationIsTheBirthBinding() public view {
        Json memory j = _doc(D_SYNTHETIC);
        bytes32 state = _wordIn(j, _at(j, "pre.slots.state"), "state");
        assertTrue(uint256(state) & ROTATED != 0, "the pinned synthetic state is rotated");
        bytes memory unrotated = abi.encodePacked('"', vm.toString(bytes32(uint256(state) & ~ROTATED)), '"');
        Json memory k = PqbJson.parse(_with(j, "pre.slots.state", unrotated));
        _refused(k.text, "curve.transport: does not match the state before the step");
        string memory reason = "expected.outcome: declared Overflow, oracle returned BadConfig";
        _refusedWith(k, "steps[0].curve.transport", '"stale"', reason);
    }

    // ------------------------------------------------------------------------------------------------- shards

    function test_codec_checksDecodedEndWithUnchangedHash() public view {
        bytes memory doc = abi.encodePacked(
            '{"family":"VS-10","id":"vs-10-cursor","spec":"',
            specOf("VS-10"),
            '","seed":"7","slhVerifications":0,"cases":[{"parser":"kPqCert","mask":0,"offset":1,',
            '"input":"0x000100","expected":{"outcome":"success","end":2,"hash":"',
            vm.toString(keccak256(abi.encode(uint256(1), uint256(2)))),
            '"}}]}'
        );
        this.validateExt(doc);
        _refusedWith(
            PqbJson.parse(doc), "cases[0].expected.end", "1", "expected codec result differs from the decoded tuple"
        );
    }

    function shardExt(bytes calldata text, uint256 from, uint256 to) external view returns (uint256 cases) {
        Json memory j = PqbJson.parse(text);
        _req(eq(readHeader(j), "VS-9"), "not a mutation shard");
        Shard9 memory s = readShard9(j);
        for (uint256 i = from; i < to && i < s.caseNode.length; i++) {
            readCase9(j, s, i, true);
        }
        return s.caseNode.length;
    }

    function _badShard(bytes memory text, uint256 from, uint256 to, string memory reason) private view {
        try this.shardExt(text, from, to) {
            assertTrue(false, string.concat("accepted; expected: ", reason));
        } catch (bytes memory err) {
            assertEq(err, abi.encodeWithSelector(PqbRejected.selector, reason), reason);
        }
    }

    function test_shard_vs_9_fields_00_det_everyCaseAndTheTotals() public view {
        validate(load("vs-9-fields-00-det"));
    }

    function test_shard_vs_9_fields_00_hedged_everyCaseAndTheTotals() public view {
        validate(load("vs-9-fields-00-hedged"));
    }

    function test_shard_vs_9_fields_01_det_everyCaseAndTheTotals() public view {
        validate(load("vs-9-fields-01-det"));
    }

    function test_shard_vs_9_fields_01_hedged_everyCaseAndTheTotals() public view {
        validate(load("vs-9-fields-01-hedged"));
    }

    function _smallShard(string memory id) private view returns (Json memory) {
        return _smallShard(id, 0, 1);
    }

    function _smallShard(string memory id, uint256 first, uint256 second) private view returns (Json memory k) {
        Json memory j = _doc(id);
        string[2] memory routes =
            [string.concat("cases[", vm.toString(first), "]"), string.concat("cases[", vm.toString(second), "]")];
        bytes memory two = abi.encodePacked("[", _raw(j, _at(j, routes[0])), ",", _raw(j, _at(j, routes[1])), "]");
        uint256 reaching;
        uint256 largest;
        for (uint256 i = 0; i < 2; i++) {
            string memory at = string.concat(routes[i], ".");
            (, uint256 own) = j.uintOf(_at(j, string.concat(at, "mutationSlhVerifications")));
            (, uint256 all) = j.uintOf(_at(j, string.concat(at, "slhVerifications")));
            if (own != 0) reaching++;
            if (all > largest) largest = all;
        }
        k = PqbJson.parse(_with(j, "cases", two));
        k = PqbJson.parse(_with(k, "slhCases", bytes(vm.toString(reaching))));
        k = PqbJson.parse(_with(k, "slhVerifications", bytes(vm.toString(largest))));
    }

    function test_shard_headControlsAndCasesAreClosed() public view {
        Json memory j = _smallShard(D_SHARD);
        this.validateExt(j.text);
        _badShard(j.withMember(j.root(), "world", "{}"), 0, 0, "shard: missing or unexpected fields");
        _badShard(_with(j, "seed", "1"), 0, 0, "invalid shard");
        _badShard(_with(j, "bases", "[]"), 0, 0, "bases: invalid array");
        _badShard(_with(j, "bases[0].id", '"vs-9-control-other-det"'), 0, 0, "invalid mutation control");
        _badShard(_with(j, "bases[0].family", '"VS-4"'), 0, 0, "invalid mutation control");
        _badShard(j.withMember(_at(j, "bases[0]"), "timestamp", "1"), 0, 0, "history: missing or unexpected fields");
        _badShard(
            j.without(_at(j, "bases[0]"), _at(j, "bases[0].world")), 0, 0, "history: missing or unexpected fields"
        );
        _badShard(j.withMember(_at(j, "cases[0]"), "world", "{}"), 0, 1, "case: missing or unexpected fields");
    }

    function test_shard_caseFieldsAreClosed() public view {
        Json memory j = _smallShard(D_SHARD);
        _badShard(_with(j, "cases[0].base", "3"), 0, 1, "case.base: invalid unsigned integer");
        _badShard(_with(j, "cases[0].base", '"0"'), 0, 1, "case.base: invalid unsigned integer");
        _badShard(_with(j, "cases[0].offset", "1000000"), 0, 1, "case.offset: invalid unsigned integer");
    }

    function test_shard_mutationMasks() public view {
        Json memory j = _smallShard(D_SHARD);
        _badShard(_with(j, "cases[0].xor", "256"), 0, 1, "case.xor: invalid unsigned integer");
        _badShard(_with(j, "cases[0].xor", "3"), 0, 1, "invalid field mutation");
        _badShard(_with(j, "cases[0].xor", "0"), 0, 1, "invalid field mutation");
    }

    function test_shard_mutationObservations() public view {
        Json memory j = _smallShard(D_SHARD);
        _badShard(_with(j, "cases[0].field", "0"), 0, 1, "invalid field mutation");
        _badShard(_with(j, "cases[0].slhVerifications", "65"), 0, 1, "invalid unsigned integer");
        _badShard(_with(j, "cases[0].expected.outcome", '"Unknown"'), 0, 1, "invalid revert outcome");
    }

    /// @notice The world of the control judges each case, whatever its label. In the second control of this shard
    /// (a PQ spend in MODE_PQ with no module) case 338 flips the selector and case 339 flips a bit of the deadline.
    /// The first is NoModule() by the dispatch of spec §5.10: declared as echoed, it is refused. The second is a
    /// spend that parses and is in time: declared Expired, it is refused.
    function test_shard_theWorldOfTheControlJudgesEachCase() public view {
        Json memory j = _smallShard(D_SHARD, 338, 339);
        this.validateExt(j.text);
        assertTrue(j.isString(_at(j, "cases[0].expected.outcome"), "NoModule"), "case 338 is the unknown selector");
        assertTrue(j.isString(_at(j, "cases[1].expected.outcome"), "BadAuth"), "case 339 is a signed field");
        bytes memory slots = _raw(j, _at(j, "cases[0].expected.slots"));
        _badShard(
            _with(
                j,
                "cases[0].expected",
                abi.encodePacked('{"events":[],"outcome":"success","returndata":"0x","slots":', slots, "}")
            ),
            0,
            1,
            "world.echoModule: forwarding does not match the outcome"
        );
        _badShard(
            _with(
                j,
                "cases[1].expected",
                abi.encodePacked(
                    '{"events":[],"outcome":"Expired","returndata":"',
                    vm.toString(errExpired()),
                    '","slots":',
                    slots,
                    "}"
                )
            ),
            1,
            2,
            "expected.outcome: declared Expired, oracle returned BadAuth"
        );
    }

    /// @dev Plan §3: a case branches from the state before the last step of its control. The slots that the
    /// unmodified last step leaves are not the slots of a refused mutation.
    function test_shard_aCaseStartsBeforeTheLastStepOfItsControl() public view {
        Json memory j = _smallShard(D_SHARD, 338, 339);
        assertTrue(j.isString(_at(j, "cases[1].expected.outcome"), "BadAuth"), "case 339 is a signed field");
        bytes memory left = _raw(j, _at(j, "bases[1].steps[2].expected.slots"));
        _badShard(_with(j, "cases[1].expected.slots", left), 1, 2, "expected.slots: differs from oracle replay");
    }

    function test_shard_totalsAreRecomputed() public view {
        Json memory j = _smallShard(D_SHARD);
        (, uint256 reaching) = j.uintOf(_at(j, "slhCases"));
        (, uint256 largest) = j.uintOf(_at(j, "slhVerifications"));
        _refusedWith(
            j,
            "slhCases",
            bytes(vm.toString(reaching == 0 ? 1 : reaching - 1)),
            "incorrect count of cryptographic mutations"
        );
        _refusedWith(j, "slhVerifications", bytes(vm.toString(largest + 1)), "incorrect shard budget");
    }

    // ----------------------------------------------------------------------- signed fixtures and the catalog

    function test_signed_limitFixtureIsClosed() public view {
        Json memory j = _doc(D_LIMIT);
        this.validateExt(j.text);
        _refusedWith(j, "counter", '"updateNonce"', "invalid limit counter");
        _refused(j.without(j.root(), _at(j, "counter")), "history: missing or unexpected fields");
        _refused(j.withMember(_at(j, "settlement"), "token", '"0x00"'), "settlement: missing or unexpected fields");
        _refusedWith(j, "settlement.recipient", '"0x00"', "settlement.recipient: incorrect byte length");
        _refusedWith(j, "settlement.recipientBefore", "1", "settlement.recipientBefore: not zero");
        _refusedWith(j, "settlement.after", "[]", "settlement.after: invalid array");
        _refused(
            j.without(_at(j, "settlement.after"), _at(j, "settlement.after[1]")),
            "settlement.after: one entry for each action"
        );
        _refused(
            j.withMember(_at(j, "settlement.after[0]"), "token", "0"), "settlement.after: missing or unexpected fields"
        );
        _refusedWith(j, "settlement.after[0].account", '"1"', "settlement.after: invalid unsigned integer");
        _refused(j.without(_at(j, "steps"), _at(j, "steps[1]")), "expected two bounded compact transactions");
        _refusedWith(j, "id", '"vs-13-nonce-fast"', "unknown signing mode");
        _refusedWith(j, "signatures", "[]", "signatures: invalid array");
    }

    function test_signed_exchangeFixtureIsClosed() public view {
        Json memory j = _doc(D_EXCHANGE);
        this.validateExt(j.text);
        _refused(j.withMember(_at(j, "exchange"), "note", '""'), "exchange: missing or unexpected fields");
        _refusedWith(j, "exchange.origin", '"MIGRA"', "invalid exchange families");
        _refusedWith(j, "exchange.origin", '"SPEND"', "invalid exchange families");
        _refusedWith(j, "exchange.target", '"PQRESERVEKEY"', "invalid exchange families");
        _refusedWith(j, "exchange.form", '"single-leg"', "invalid exchange form");
        _refusedWith(j, "exchange.form", '"other"', "invalid exchange form");
        _refused(
            j.without(_at(j, "exchange.structPreimages"), _at(j, "exchange.structPreimages[1]")),
            "exchange.structPreimages: one message for each exchanged leg"
        );
        _refusedWith(
            j, "exchange.structPreimages[0]", "0", "exchange.structPreimages: expected an even-length 0x byte string"
        );
        _refused(j.without(j.root(), _at(j, "exchange")), "history: missing or unexpected fields");
    }

    /// @dev The probe reverses the order of the two calls and then reverts its frame.
    function probeCalls(bytes calldata first, bytes calldata second) external {
        if (second.length != 0) {
            (bool ok,) = SLH_VERIFIER_ADDR.staticcall(second);
            require(ok, "probe: second call");
        }
        (bool okFirst,) = SLH_VERIFIER_ADDR.staticcall(first);
        require(okFirst, "probe: first call");
        revert("probe: rolled back");
    }

    function probeMissingLeg(bytes calldata wire) external {
        expectNextLegReached(wire, 0, bytes32(uint256(1)));
        bytes memory other = verifierCall(wire, 0, bytes32(uint256(2)));
        deliver(abi.encodeCall(this.probeCalls, (other, bytes(""))), 0);
    }

    function test_verificationWindowEndsWithItsDelivery() public {
        acct = address(this);
        installYesVerifier();
        bytes memory wire = new bytes(LEG);
        bytes32 first = bytes32(uint256(1));
        bytes32 second = bytes32(uint256(2));
        bytes memory a = verifierCall(wire, 0, first);
        bytes memory b = verifierCall(wire, 0, second);
        expectNextLeg(wire, 0, first);
        expectNextLeg(wire, 0, second);
        expectNextCount(2);
        rejects(
            abi.encodeCall(this.probeCalls, (a, b)),
            0,
            abi.encodeWithSignature("Error(string)", "probe: rolled back"),
            "both legs"
        );
        vm.expectRevert(abi.encodeWithSignature("Error(string)", "leg verifications in delivery"));
        this.probeMissingLeg(wire);
    }

    function _counts(string memory name, bytes memory counts) private view {
        Json memory j = _doc(name);
        Hist memory h = readFamily(j);
        assertEq(h.data.length, counts.length);
        for (uint256 i = 0; i < counts.length; i++) {
            assertEq(_worldVerifications(j, h, i, slotsBefore(j, h, i)), uint8(counts[i]), name);
        }
    }

    function test_worldCountsEachDeliveryFromItsWireAndBeforeState() public view {
        _counts("vs-8-catch-up-31337-det", hex"00020302");
        _counts("vs-8-catch-up-31338-det", hex"000000020302");
        _counts("vs-3-new-1-det", hex"0403");
        _counts("vs-3-new-2-det", hex"0403");
    }

    function test_budgetRequiresAHistory() public view {
        string[3] memory other = [D_SHARD, "vs-10-00", D_CATALOG];
        for (uint256 i = 0; i < other.length; i++) {
            try this.budgetExt(other[i]) returns (uint256) {
                assertTrue(false, "accepted a shard or catalog as a history");
            } catch (bytes memory reason) {
                assertEq(reason, abi.encodeWithSelector(PqbRejected.selector, "budget: expected a history"));
            }
        }
        assertEq(this.budgetExt(D_ADOPT), 1);
    }

    function test_catalog_isTheFixedOne() public view {
        Json memory j = _doc(D_CATALOG);
        this.validateExt(j.text);
        string memory reason = "incorrect signature type catalog";
        _refusedWith(j, "types[0].name", '"SPEND"', reason);
        _refusedWith(
            j, "types[1].text", '"GlauxSpend(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 calls)"', reason
        );
        _refusedWith(j, "types[2].typehash", _raw(j, _at(j, "types[3].typehash")), reason);
        _refused(j.without(_at(j, "types"), _at(j, "types[15]")), reason);
        _refused(j.without(_at(j, "externalTypes"), _at(j, "externalTypes[4]")), reason);
        _refused(j.without(_at(j, "upgrade"), _at(j, "upgrade[1]")), reason);
        _refusedWith(j, "upgrade[0].n", "16909061", reason);
        _refusedWith(j, "upgrade[0].base", _raw(j, _at(j, "upgrade[1].base")), reason);
        _refusedWith(j, "upgrade[1].structHash", _raw(j, _at(j, "upgrade[0].structHash")), reason);
        _refusedWith(j, "slhVerifications", "1", reason);
        _refused(j.withMember(_at(j, "types[0]"), "note", '""'), "type row: missing or unexpected fields");
        _refused(j.withMember(j.root(), "world", "{}"), "catalog: missing or unexpected fields");
    }
}
