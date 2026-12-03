// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {SlhVectorPins} from "./SlhVectorPins.sol";

/// @notice The only external function of the deployed SLH-DSA-SHA2-128s verifier (FIPS 205 Algorithm 24).
interface ISlhVerifier {
    function verifyPure(bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig)
        external
        view
        returns (bool);
}

/// @notice The test harness adds FIPS 205 Algorithm 20 on an opaque M'.
interface ISlhVerifierHarness is ISlhVerifier {
    function exposedVerifyInternal(bytes calldata pk, bytes calldata mPrime, bytes calldata sig)
        external
        view
        returns (bool);
}

/// @notice Integrity check of one vector file, run before any of its cases is used.
contract SlhFileChecker {
    error FileHashMismatch(bytes32 expected, bytes32 actual);
    error CountMismatch(uint256 expected, uint256 actual);
    error NoCases();

    /// @dev Reverts unless `raw` has the manifest's SHA-256, holds exactly the declared numbers of cases
    /// and mutations, and holds at least one case. A file without cases never counts as a pass.
    function check(
        bytes calldata raw,
        bytes32 expectedSha,
        uint256 expectedCases,
        uint256 actualCases,
        uint256 expectedMutations,
        uint256 actualMutations
    ) external pure {
        bytes32 actual = sha256(raw);
        if (actual != expectedSha) revert FileHashMismatch(expectedSha, actual);
        if (actualCases != expectedCases) revert CountMismatch(expectedCases, actualCases);
        if (actualMutations != expectedMutations) revert CountMismatch(expectedMutations, actualMutations);
        if (actualCases == 0) revert NoCases();
    }
}

/// @notice Reading of the vector trees under test/vectors/acvp and test/vectors/slh-diff.
/// @dev The Python strict reader (scripts/slh) rejects duplicate keys, extra or missing fields and
/// non-canonical bytes; forge's JSON parser does not. The Solidity side therefore pins the SHA-256 of both
/// manifests (generated into SlhVectorPins), checks every file against its manifest entry and counts the
/// array elements itself before using a file.
abstract contract SlhVectorReader is Test {
    string internal constant ACVP_ROOT = "test/vectors/acvp/";
    string internal constant DIFF_ROOT = "test/vectors/slh-diff/";

    SlhFileChecker internal checker;

    struct DiffCase {
        string id;
        string category;
        bool internalApi;
        string signer;
        bytes pk;
        bytes ctx;
        bytes m;
        bytes sig;
        bool expected;
        string anchor;
    }

    struct Mutation {
        string id;
        string parent;
        string category;
        string field;
        bool flip;
        uint256 offset;
        uint256 bit;
        bytes value;
        string segment;
        uint256 segA;
        uint256 segB;
        bool expected;
    }

    function setUp() public virtual {
        checker = new SlhFileChecker();
    }

    // ------------------------------------------------------------------ JSON helpers

    function _eq(string memory a, string memory b) internal pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }

    function _key(string memory array, uint256 index, string memory field) internal pure returns (string memory) {
        return string.concat(array, "[", vm.toString(index), "].", field);
    }

    /// @dev Number of elements of the JSON array at `key`, counted by probing indexes.
    function _length(string memory json, string memory key) internal view returns (uint256 n) {
        while (vm.keyExistsJson(json, string.concat(key, "[", vm.toString(n), "]"))) {
            ++n;
        }
    }

    function _manifest(string memory root, bytes32 pin) internal view returns (string memory json) {
        json = vm.readFile(string.concat(root, "MANIFEST.json"));
        assertEq(sha256(bytes(json)), pin, "manifest SHA-256 differs from the pinned value");
    }

    /// @dev Index of the manifest entry whose path is `name`; fails when there is none.
    function _entry(string memory manifest, string memory name) internal view returns (uint256 index) {
        uint256 count = _length(manifest, ".files");
        for (index = 0; index < count; ++index) {
            if (_eq(vm.parseJsonString(manifest, _key(".files", index, "path")), name)) return index;
        }
        revert(string.concat("no manifest entry for ", name));
    }

    /// @dev An ACVP file after the integrity checks; `count` is its number of vectors.
    function _acvpFile(string memory name) internal view returns (string memory json, uint256 count) {
        string memory manifest = _manifest(ACVP_ROOT, SlhVectorPins.ACVP_MANIFEST);
        uint256 entry = _entry(manifest, name);
        json = vm.readFile(string.concat(ACVP_ROOT, name));
        count = vm.parseJsonUint(manifest, _key(".files", entry, "count"));
        checker.check(
            bytes(json),
            vm.parseJsonBytes32(manifest, _key(".files", entry, "sha256")),
            count,
            _length(json, ".vectors"),
            0,
            0
        );
        assertEq(vm.parseJsonUint(json, ".count"), count, "file count differs from the manifest");
    }

    /// @dev A differential file after the integrity checks.
    function _diffFile(string memory name)
        internal
        view
        returns (string memory json, uint256 cases, uint256 mutations)
    {
        string memory manifest = _manifest(DIFF_ROOT, SlhVectorPins.DIFF_MANIFEST);
        uint256 entry = _entry(manifest, name);
        json = vm.readFile(string.concat(DIFF_ROOT, name));
        cases = vm.parseJsonUint(manifest, _key(".files", entry, "caseCount"));
        mutations = vm.parseJsonUint(manifest, _key(".files", entry, "mutationCount"));
        checker.check(
            bytes(json),
            vm.parseJsonBytes32(manifest, _key(".files", entry, "sha256")),
            cases,
            _length(json, ".cases"),
            mutations,
            _length(json, ".mutations")
        );
        assertEq(vm.parseJsonUint(json, ".caseCount"), cases, "case count differs from the manifest");
        assertEq(vm.parseJsonUint(json, ".mutationCount"), mutations, "mutation count differs from the manifest");
    }

    function _case(string memory json, uint256 i) internal pure returns (DiffCase memory c) {
        c.id = vm.parseJsonString(json, _key(".cases", i, "id"));
        c.category = vm.parseJsonString(json, _key(".cases", i, "category"));
        c.internalApi = _eq(vm.parseJsonString(json, _key(".cases", i, "api")), "internal");
        c.signer = vm.parseJsonString(json, _key(".cases", i, "signer"));
        c.pk = vm.parseJsonBytes(json, _key(".cases", i, "pk"));
        c.ctx = vm.parseJsonBytes(json, _key(".cases", i, "ctx"));
        c.m = vm.parseJsonBytes(json, _key(".cases", i, "m"));
        c.sig = vm.parseJsonBytes(json, _key(".cases", i, "sig"));
        c.expected = vm.parseJsonBool(json, _key(".cases", i, "expected"));
        c.anchor = vm.parseJsonString(json, _key(".cases", i, "anchor"));
    }

    function _mutation(string memory json, uint256 i) internal pure returns (Mutation memory x) {
        x.id = vm.parseJsonString(json, _key(".mutations", i, "id"));
        x.parent = vm.parseJsonString(json, _key(".mutations", i, "parent"));
        x.category = vm.parseJsonString(json, _key(".mutations", i, "category"));
        x.field = vm.parseJsonString(json, _key(".mutations", i, "field"));
        x.flip = _eq(vm.parseJsonString(json, _key(".mutations", i, "op")), "flip");
        x.offset = vm.parseJsonUint(json, _key(".mutations", i, "offset"));
        x.bit = vm.parseJsonUint(json, _key(".mutations", i, "bit"));
        x.value = vm.parseJsonBytes(json, _key(".mutations", i, "value"));
        x.segment = vm.parseJsonString(json, _key(".mutations", i, "segment"));
        x.segA = vm.parseJsonUint(json, _key(".mutations", i, "segA"));
        x.segB = vm.parseJsonUint(json, _key(".mutations", i, "segB"));
        x.expected = vm.parseJsonBool(json, _key(".mutations", i, "expected"));
    }

    /// @dev Index of the case with id `id`; fails when there is none.
    function _caseIndex(string memory json, uint256 cases, string memory id) internal pure returns (uint256 i) {
        for (i = 0; i < cases; ++i) {
            if (_eq(vm.parseJsonString(json, _key(".cases", i, "id")), id)) return i;
        }
        revert(string.concat("no case with id ", id));
    }

    /// @dev Index of the mutation with id `id`; fails when there is none.
    function _mutationIndex(string memory json, uint256 mutations, string memory id) internal pure returns (uint256 i) {
        for (i = 0; i < mutations; ++i) {
            if (_eq(vm.parseJsonString(json, _key(".mutations", i, "id")), id)) return i;
        }
        revert(string.concat("no mutation with id ", id));
    }

    /// @dev The parent case with the mutation applied to its declared field.
    function _applied(DiffCase memory parent, Mutation memory x) internal pure returns (DiffCase memory c) {
        c = DiffCase({
            id: x.id,
            category: x.category,
            internalApi: parent.internalApi,
            signer: parent.signer,
            pk: parent.pk,
            ctx: parent.ctx,
            m: parent.m,
            sig: parent.sig,
            expected: x.expected,
            anchor: parent.id
        });
        if (_eq(x.field, "pk")) c.pk = _mutated(parent.pk, x);
        else if (_eq(x.field, "ctx")) c.ctx = _mutated(parent.ctx, x);
        else if (_eq(x.field, "m")) c.m = _mutated(parent.m, x);
        else if (_eq(x.field, "sig")) c.sig = _mutated(parent.sig, x);
        else revert(string.concat("unknown mutation field ", x.field));
    }

    function _mutated(bytes memory original, Mutation memory x) internal pure returns (bytes memory out) {
        if (!x.flip) return x.value;
        out = bytes.concat(original);
        out[x.offset] = bytes1(uint8(out[x.offset]) ^ uint8(1 << x.bit));
    }

    /// @dev M' of Pure SLH-DSA (FIPS 205 Algorithm 24 line 4), built independently of the generator.
    function _pureEncoding(bytes memory ctx, bytes memory m) internal pure returns (bytes memory) {
        require(ctx.length <= 255, "the pure encoding needs a context of at most 255 bytes");
        return abi.encodePacked(bytes1(0x00), uint8(ctx.length), ctx, m);
    }

    function _freeMemoryPointer() internal pure returns (uint256 fmp) {
        assembly ("memory-safe") {
            fmp := mload(0x40)
        }
    }

    /// @dev Releases the memory used by one loop iteration, so long loops keep memory (and its gas) bounded.
    function _restoreMemoryPointer(uint256 fmp) internal pure {
        assembly ("memory-safe") {
            mstore(0x40, fmp)
        }
    }
}

/// @notice Deploys the verifier from its artifact and calls it the way the account will.
abstract contract SlhTestBase is SlhVectorReader {
    string internal constant VERIFIER = "GlauxSlhVerifier.sol:GlauxSlhVerifier";
    /// @dev EIP-7825 per-transaction gas cap: every functional call forwards exactly this much gas, so a
    /// verification that needs more fails.
    uint256 internal constant VERIFY_GAS = 1 << 24;

    address internal verifier;
    /// @dev Zero unless the test contract derives from SlhHarnessTestBase.
    address internal harness;

    function setUp() public virtual override {
        super.setUp();
        verifier = deployCode(VERIFIER);
    }

    function _pureCall(bytes memory pk, bytes memory ctx, bytes memory m, bytes memory sig)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodeCall(ISlhVerifier.verifyPure, (pk, ctx, m, sig));
    }

    /// @dev The account's acceptance predicate: success, exactly 32 bytes of return data, word 1.
    function _accepted(bool ok, bytes memory ret) internal pure returns (bool) {
        return ok && ret.length == 32 && uint256(bytes32(ret)) == 1;
    }

    /// @dev One STATICCALL with VERIFY_GAS. Account shape: no revert, 32 bytes, word 0 or 1.
    function _word(address target, bytes memory data, string memory label) internal view returns (bool) {
        assertTrue(target != address(0), string.concat(label, ": target not deployed"));
        (bool ok, bytes memory ret) = target.staticcall{gas: VERIFY_GAS}(data);
        assertTrue(ok, string.concat(label, ": the call reverted or ran out of gas"));
        assertEq(ret.length, 32, string.concat(label, ": return data is not 32 bytes"));
        uint256 word = uint256(bytes32(ret));
        assertLe(word, 1, string.concat(label, ": the word is neither 0 nor 1"));
        return word == 1;
    }

    function _pure(bytes memory pk, bytes memory ctx, bytes memory m, bytes memory sig, string memory label)
        internal
        view
        returns (bool)
    {
        return _word(verifier, _pureCall(pk, ctx, m, sig), string.concat("verifyPure ", label));
    }

    function _internal(bytes memory pk, bytes memory mPrime, bytes memory sig, string memory label)
        internal
        view
        returns (bool)
    {
        return _word(
            harness,
            abi.encodeCall(ISlhVerifierHarness.exposedVerifyInternal, (pk, mPrime, sig)),
            string.concat("exposedVerifyInternal ", label)
        );
    }

    /// @dev The verdict of a differential case through its interface. With `viaEncoding`, a pure case with a
    /// context of at most 255 bytes must also give the same verdict through the harness on its pure encoding
    /// (Algorithm 24 line 4: verifyPure is Algorithm 20 on M').
    function _verdict(DiffCase memory c, bool viaEncoding) internal view returns (bool verdict) {
        if (c.internalApi) return _internal(c.pk, c.m, c.sig, c.id);
        verdict = _pure(c.pk, c.ctx, c.m, c.sig, c.id);
        if (viaEncoding && c.ctx.length <= 255) {
            assertEq(
                _internal(c.pk, _pureEncoding(c.ctx, c.m), c.sig, c.id),
                verdict,
                string.concat(c.id, ": verifyPure and the harness on M' disagree")
            );
        }
    }

    function _assertCase(DiffCase memory c, bool viaEncoding) internal view {
        assertEq(_verdict(c, viaEncoding), c.expected, string.concat(c.id, ": verdict differs from the oracle"));
    }

    /// @dev Asserts that the case `id` of `json` is accepted (the anchor of a negative).
    function _assertAnchor(string memory json, uint256 cases, string memory id) internal view {
        DiffCase memory anchor = _case(json, _caseIndex(json, cases, id));
        assertTrue(anchor.expected, string.concat(id, ": an anchor must be a positive"));
        assertTrue(_verdict(anchor, true), string.concat(id, ": anchor not accepted"));
    }

    /// @dev Runs every case of `category`: each negative's anchor first, then the case. Returns how many ran.
    function _runCases(string memory json, uint256 cases, string memory category) internal view returns (uint256 ran) {
        for (uint256 i = 0; i < cases; ++i) {
            uint256 fmp = _freeMemoryPointer();
            if (_eq(vm.parseJsonString(json, _key(".cases", i, "category")), category)) {
                DiffCase memory c = _case(json, i);
                if (bytes(c.anchor).length != 0) _assertAnchor(json, cases, c.anchor);
                _assertCase(c, true);
                ++ran;
            }
            _restoreMemoryPointer(fmp);
        }
    }

    /// @dev Runs every mutation of `category` whose segA lies in [segFrom, segTo], after asserting that each
    /// parent is accepted. Returns how many ran.
    function _runMutations(
        string memory json,
        uint256 cases,
        uint256 mutations,
        string memory category,
        uint256 segFrom,
        uint256 segTo
    ) internal view returns (uint256 ran) {
        // Allocated before the loop: the per-iteration memory release below keeps it.
        bytes32[] memory checked = new bytes32[](cases);
        for (uint256 i = 0; i < mutations; ++i) {
            uint256 fmp = _freeMemoryPointer();
            if (_mutationSelected(json, i, category, segFrom, segTo)) {
                _runMutation(json, cases, i, checked);
                ++ran;
            }
            _restoreMemoryPointer(fmp);
        }
    }

    function _mutationSelected(string memory json, uint256 i, string memory category, uint256 segFrom, uint256 segTo)
        internal
        pure
        returns (bool)
    {
        uint256 segA = vm.parseJsonUint(json, _key(".mutations", i, "segA"));
        return
            segA >= segFrom && segA <= segTo
                && _eq(vm.parseJsonString(json, _key(".mutations", i, "category")), category);
    }

    /// @dev Runs mutation `i` of `json` after asserting, once per parent, that its parent is accepted.
    function _runMutation(string memory json, uint256 cases, uint256 i, bytes32[] memory checked) internal view {
        Mutation memory x = _mutation(json, i);
        assertFalse(x.expected, string.concat(x.id, ": a mutation must be a negative"));
        DiffCase memory parent = _case(json, _caseIndex(json, cases, x.parent));
        _assertParentOnce(parent, checked);
        _assertCase(_applied(parent, x), false);
    }

    /// @dev `checked` holds the tags of the parents already asserted, then zero words.
    function _assertParentOnce(DiffCase memory parent, bytes32[] memory checked) internal view {
        bytes32 tag = keccak256(bytes(parent.id));
        uint256 j;
        while (checked[j] != bytes32(0)) {
            if (checked[j] == tag) return;
            ++j;
        }
        assertTrue(_verdict(parent, true), string.concat(parent.id, ": parent not accepted"));
        checked[j] = tag;
    }
}
