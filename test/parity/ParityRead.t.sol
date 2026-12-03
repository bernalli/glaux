// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {console} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {VectorReader as R} from "../lib/VectorReader.sol";
import {ParityContext} from "./ParityContext.sol";
import {ParityJson} from "./ParityJson.sol";
import "./ParityEngines.sol";
import {ENTRYPOINT} from "../../src/lib/GlauxConstants.sol";

/// @notice Shared runner of the two-way parity. Computation and field comparisons use bounded artifact engines.
/// @dev Results come from harness calls; expected values are used only by the comparison engines.
abstract contract ParityBase is ParityContext {
    function setUp() public virtual {
        reader = ParityJson(_bounded("ParityJson.sol:ParityJson"));
        h = deployCode("LibHarness.sol:LibHarness");
        ph = deployCode("LibHarnessPure.sol:LibHarnessPure");
        deployCodeTo("EntryPoint.sol:EntryPoint", ENTRYPOINT);
    }

    // ------------------------------------------------------------- coverage

    /// @dev Section 11.2 and interface 12.8: the closed list of covered op ids (groups codec, commit, digest, sig, state;
    /// machine is tested separately). Each has one or more MANIFEST files named `<group>/<op with "." replaced by
    /// "-">[-<part>].json`; the coverage test fails on a covered file of another op, on a covered op without a file and
    /// on a file name that does not match its op.
    function _coveredOps() internal pure returns (string[46] memory p) {
        p = [
            "codec.calls",
            "codec.curveOpening",
            "codec.curveSig",
            "codec.hashOpening",
            "codec.hdr",
            "codec.operation",
            "codec.pqOpening",
            "codec.pqPair",
            "codec.pqSig",
            "codec.updateBlock",
            "codec.validUntil",
            "codec.reserveTail",
            "codec.pqProofs",
            "codec.birthCurveProofs",
            "codec.birthSegment",
            "codec.entryPrefix",
            "codec.certificate",
            "codec.userOpSplit",
            "commit.c",
            "commit.checkCommitment",
            "commit.create2Address",
            "commit.initHash",
            "commit.keyId",
            "commit.pqRoot",
            "commit.slotHash",
            "commit.withCommitment",
            "commit.x",
            "digest.authorize",
            "digest.call",
            "digest.calls",
            "digest.clientDataJson",
            "digest.config",
            "digest.message",
            "digest.migra",
            "digest.pqCert",
            "digest.pqModule",
            "digest.pqSpend",
            "digest.spend",
            "digest.userOp",
            "digest.userOpHash",
            "digest.webauthnMessage",
            "digest.birth",
            "sig.verify",
            "state.decode",
            "state.packModule",
            "state.unpackModule"
        ];
    }

    /// @dev The position of `op` in the covered list, or 46 when it is not covered.
    function _coveredIndex(string memory op) internal pure returns (uint256) {
        string[46] memory want = _coveredOps();
        for (uint256 i; i < 46; ++i) {
            if (_eq(want[i], op)) return i;
        }
        return 46;
    }

    /// @dev `path` is `<group>/<op with "." replaced by "-">.json` or the same with `-<digits>` before `.json`.
    function _pathMatchesOp(string memory path, string memory op) internal pure returns (bool) {
        bytes memory o = bytes(op);
        uint256 dot;
        while (dot < o.length && o[dot] != ".") {
            ++dot;
        }
        if (dot == o.length) return false;
        bytes memory dashed = bytes.concat(o);
        dashed[dot] = "-";
        bytes memory base = bytes.concat(bytes(R.slice(op, 0, dot)), "/", dashed);
        bytes memory pb = bytes(path);
        if (pb.length < base.length + 5) return false;
        for (uint256 i; i < base.length; ++i) {
            if (pb[i] != base[i]) return false;
        }
        bytes memory rest = bytes(R.slice(path, base.length, pb.length));
        if (keccak256(rest) == keccak256(".json")) return true;
        if (rest.length < 7 || rest[0] != "-") return false;
        for (uint256 i = 1; i < rest.length - 5; ++i) {
            if (rest[i] < "0" || rest[i] > "9") return false;
        }
        return keccak256(bytes(R.slice(string(rest), rest.length - 5, rest.length))) == keccak256(".json");
    }

    /// @dev Every covered MANIFEST entry has a covered op and a matching file name; every covered op has a file.
    function _requireCoverage(string[] memory paths, string[] memory ops) internal pure {
        bool[46] memory seen;
        for (uint256 i; i < paths.length; ++i) {
            uint256 k = _coveredIndex(ops[i]);
            require(k < 46, string.concat("MANIFEST op not covered by this suite: ", ops[i]));
            require(_pathMatchesOp(paths[i], ops[i]), string.concat("file name does not match its op: ", paths[i]));
            seen[k] = true;
        }
        string[46] memory want = _coveredOps();
        for (uint256 k; k < 46; ++k) {
            require(seen[k], string.concat("covered op without a MANIFEST file: ", want[k]));
        }
    }

    /// @dev The covered MANIFEST files of `op`, in MANIFEST order.
    function _filesOf(string memory op) internal view returns (string[] memory out) {
        (string[] memory paths,, string[] memory ops,) = _manifestCovered();
        out = new string[](paths.length);
        uint256 n;
        for (uint256 i; i < paths.length; ++i) {
            if (_eq(ops[i], op)) out[n++] = paths[i];
        }
        assembly ("memory-safe") {
            mstore(out, n)
        }
    }

    /// @dev 0: covered group; 1: skipped by name (machine/); 2: unknown group.
    function _group(string memory path) internal pure returns (uint256) {
        if (_startsWith(path, "codec/") || _startsWith(path, "commit/")) return 0;
        if (_startsWith(path, "state/") || _startsWith(path, "digest/")) return 0;
        if (_startsWith(path, "sig/")) return 0;
        if (_startsWith(path, "machine/")) return 1;
        return 2;
    }

    /// @dev Reads the MANIFEST strictly and returns the covered entries in MANIFEST order.
    function _manifestCovered()
        internal
        view
        returns (string[] memory paths, bytes32[] memory shas, string[] memory ops, uint256[] memory counts)
    {
        string memory m = vm.readFile(MANIFEST);
        R.requireKeys(m, "", "format,files");
        require(_eq(R.readString(m, ".format"), "glaux.manifest/1"), "MANIFEST: format");
        uint256 n = R.objectArrayLength(m, ".files");
        paths = new string[](n);
        shas = new bytes32[](n);
        ops = new string[](n);
        counts = new uint256[](n);
        uint256 k;
        string memory prev;
        for (uint256 i; i < n; ++i) {
            string memory p = R.index(".files", i);
            R.requireKeys(m, p, "path,sha256,seed,op,count");
            string memory path = R.readString(m, R.child(p, "path"));
            bytes32 sha = R.readBytes32(m, R.child(p, "sha256"));
            R.readUint(m, R.child(p, "seed"), 64);
            string memory op = R.readString(m, R.child(p, "op"));
            uint256 count = R.readUint(m, R.child(p, "count"), 32);
            require(i == 0 || _less(prev, path), string.concat("MANIFEST: paths not sorted or repeated at ", path));
            prev = path;
            uint256 g = _group(path);
            require(g != 2, string.concat("MANIFEST: unknown group ", path));
            if (g == 1) continue;
            paths[k] = path;
            shas[k] = sha;
            ops[k] = op;
            counts[k] = count;
            ++k;
        }
        assembly ("memory-safe") {
            mstore(paths, k)
            mstore(shas, k)
            mstore(ops, k)
            mstore(counts, k)
        }
    }

    /// @dev Opens a covered file: the MANIFEST entry, the SHA-256 of the bytes, the file object and the vector bounds.
    function _openFile(string memory path) internal view returns (VectorFile memory f) {
        (string[] memory paths, bytes32[] memory shas, string[] memory ops, uint256[] memory counts) =
            _manifestCovered();
        uint256 hits;
        for (uint256 i; i < paths.length; ++i) {
            if (_eq(paths[i], path)) {
                f.sha = shas[i];
                f.op = ops[i];
                f.count = counts[i];
                ++hits;
            }
        }
        require(hits == 1, string.concat("MANIFEST: covered entry not found exactly once: ", path));
        f.path = path;
        bytes memory raw = vm.readFileBinary(string.concat(VECTORS, path));
        require(sha256(raw) == f.sha, string.concat("sha256 differs from the MANIFEST: ", path));
        f.doc = string(raw);
        R.requireKeys(f.doc, "", "format,op,seed,vectors");
        require(_eq(R.readString(f.doc, ".format"), "glaux.vectors/1"), string.concat("format: ", path));
        require(_eq(R.readString(f.doc, ".op"), f.op), string.concat("file op differs from the MANIFEST: ", path));
        R.readUint(f.doc, ".seed", 64);
        require(f.count > 0, string.concat("MANIFEST count is zero: ", path));
        (f.starts, f.ends) = R.splitArray(f.doc, "vectors");
        require(f.starts.length == f.count, string.concat("vector count differs from the MANIFEST: ", path));
        // Independent of the text scan: the parsed document itself has exactly `count` vectors.
        require(vm.keyExistsJson(f.doc, R.index(".vectors", f.count - 1)), string.concat("count: ", path));
        require(!vm.keyExistsJson(f.doc, R.index(".vectors", f.count)), string.concat("count: ", path));
    }

    // ------------------------------------------------------------ one vector

    /// @notice Processes one vector; the test calls it on itself so that the memory of each vector is released.
    /// @return entry Write mode: `{"id": …, "result": …}`. Read mode: empty (differences are recorded).
    function parityVector(string calldata op, string calldata v, bool write) external returns (string memory entry) {
        require(msg.sender == address(this), "parityVector: internal");
        R.requireKeys(v, "", "id,op,calldata,pre,ctx,expected");
        string memory id = R.readId(v, ".id");
        require(_eq(R.readString(v, ".op"), op), string.concat(id, ": vector op differs from the file op"));
        bytes memory cd = R.readBytes(v, ".calldata");
        R.requireKeys(v, ".ctx", "");
        if (!_startsWith(op, "codec.")) require(cd.length == 0, string.concat(id, ": calldata must be 0x"));
        Outcome memory o = _compute(op, v, cd);
        if (write) {
            require(!o.unrunnable, string.concat(id, ": UNRUNNABLE: ", o.anomaly));
            require(bytes(o.anomaly).length == 0, string.concat(id, ": ", o.anomaly));
            return string.concat('{"id":"', id, '","result":', o.json, "}");
        }
        Cmp memory c = Cmp(v, o.json, id);
        uint256 before = diffFields;
        if (o.unrunnable) {
            ++unrunnable;
            _log(string.concat("UNRUNNABLE ", id, ": ", o.anomaly));
        } else if (bytes(o.anomaly).length != 0) {
            _diff(c, "", o.anomaly, "a representable result");
        } else {
            _compare(op, c);
        }
        if (diffFields > before) ++diffVectors;
    }

    mapping(bytes32 => address) private engines;

    /// @dev The only delegatecall targets are locally deployed artifacts sharing ParityContext's storage layout.
    function _engine(string memory name) internal returns (address target) {
        bytes32 id = keccak256(bytes(name));
        target = engines[id];
        if (target == address(0)) {
            target = _bounded(string.concat("ParityEngines.sol:", name));
            engines[id] = target;
        }
    }

    function _bounded(string memory artifact) internal returns (address target) {
        target = deployCode(artifact);
        require(target.code.length > 0, string.concat("missing artifact: ", artifact));
        reserved[target] = true;
    }

    function _delegate(address target, bytes memory input) internal returns (bytes memory output) {
        bool ok;
        (ok, output) = target.delegatecall(input);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(output, 32), mload(output))
            }
        }
    }

    function _groupEngine(string memory op) internal pure returns (string memory) {
        if (_eq(op, "codec.operation")) return "Operation";
        if (_eq(op, "codec.updateBlock")) return "Update";
        if (_startsWith(op, "codec.")) return "Codec";
        if (_startsWith(op, "commit.")) return "Commit";
        if (_startsWith(op, "state.")) return "State";
        if (_startsWith(op, "digest.")) return "Digest";
        if (_eq(op, "sig.verify")) return "Sig";
        revert(string.concat("op not covered: ", op));
    }

    function _compute(string memory op, string memory v, bytes memory cd) internal returns (Outcome memory) {
        address engine = _engine(string.concat("ParityCompute", _groupEngine(op)));
        return
            abi.decode(
                _delegate(engine, abi.encodeCall(IParityCompute.compute, (keccak256(bytes(op)), v, cd))), (Outcome)
            );
    }

    function _compare(string memory op, Cmp memory c) internal {
        address engine = _engine(string.concat("ParityCompare", _groupEngine(op)));
        _delegate(engine, abi.encodeCall(IParityCompare.compare, (keccak256(bytes(op)), c)));
    }
}

/// @notice Section 11.4: for every covered vector the Solidity result equals the oracle `expected`, field by field.
contract ParityRead is ParityBase {
    mapping(bytes32 => bool) private seenId;

    /// @dev Section 11.2 and interface 12.8: every covered MANIFEST entry belongs to a covered op id and is named after
    /// it, every covered op id has a file; every covered file has its MANIFEST sha256, op and count; vector ops equal
    /// the file op; ids are unique across the covered files; no unlisted file sits in a covered group directory.
    function test_parity_coverage_manifest() public {
        vm.pauseGasMetering();
        (string[] memory paths,, string[] memory ops,) = _manifestCovered();
        _requireCoverage(paths, ops);
        uint256 total;
        for (uint256 i; i < paths.length; ++i) {
            total += this.checkIdsOf(paths[i]);
        }
        string[5] memory groups = ["codec", "commit", "digest", "sig", "state"];
        string memory root = string.concat(vm.projectRoot(), "/", VECTORS);
        for (uint256 g; g < groups.length; ++g) {
            Vm.DirEntry[] memory d = vm.readDir(string.concat(VECTORS, groups[g]));
            for (uint256 i; i < d.length; ++i) {
                require(!d[i].isDir, string.concat("directory inside a covered group: ", d[i].path));
                require(_startsWith(d[i].path, root), string.concat("unexpected path: ", d[i].path));
                string memory rel = R.slice(d[i].path, bytes(root).length, bytes(d[i].path).length);
                bool listed;
                for (uint256 j; j < paths.length; ++j) {
                    if (_eq(paths[j], rel)) listed = true;
                }
                require(listed, string.concat("file not listed in the MANIFEST: ", rel));
            }
        }
        console.log(string.concat("COVERAGE files=", vm.toString(paths.length), " vectors=", vm.toString(total)));
    }

    /// @dev The comparison is not vacuous: a real vector passes, and the same vector with one field of `expected`
    /// changed is exactly one differing vector (uint, bytes, enum, bool and word fields, struct-hash family).
    function test_parity_engine_reportsOneChangedField() public {
        vm.pauseGasMetering();
        _expectOneDifference("codec/codec-hdr.json", 4, '"end": "0x1"', '"end": "0x2"');
        _expectOneDifference("codec/codec-hdr.json", 0, '"status": "error"', '"status": "ok"');
        _expectOneDifference("codec/codec-calls.json", 6, '"data": "0x83', '"data": "0x84');
        (string memory spendFile, uint256 spendAt) = _firstWithSelector("codec.operation", "SEL_SPEND");
        _expectOneDifference(spendFile, spendAt, '"selector": "SEL_SPEND"', '"selector": "SEL_CONFIG"');
        _expectOneDifference("state/state-decode.json", 0, '"modePq": false', '"modePq": true');
        _expectOneDifference("digest/digest-config.json", 0, '"value": "0x1c', '"value": "0x1d');
        _expectOneDifference("sig/sig-verify.json", 0, '"valid": true', '"valid": false');
        assertEq(failures + unrunnable, 0, "engine self-test");
    }

    /// @dev The first vector of `op`, in MANIFEST order, whose `expected.selector` is `selector`: the self-test does
    /// not depend on how the generator splits the op across files. No such vector: the test fails, naming it.
    function _firstWithSelector(string memory op, string memory selector)
        internal
        view
        returns (string memory path, uint256 index)
    {
        string[] memory files = _filesOf(op);
        for (uint256 i; i < files.length; ++i) {
            (bool found, uint256 j) = this.findSelectorIn(files[i], selector);
            if (found) return (files[i], j);
        }
        revert(string.concat("engine self-test: no ", op, " vector has expected selector ", selector));
    }

    /// @notice The index of the first vector of one covered file whose `expected.selector` is `selector`; called by the
    /// test itself so that each file's memory is released.
    function findSelectorIn(string calldata path, string calldata selector) external view returns (bool, uint256) {
        require(msg.sender == address(this), "findSelectorIn: internal");
        VectorFile memory f = _openFile(path);
        for (uint256 j; j < f.count; ++j) {
            string memory v = R.slice(f.doc, f.starts[j], f.ends[j]);
            if (R.isNull(v, ".expected.selector")) continue;
            if (_eq(R.readString(v, ".expected.selector"), selector)) return (true, j);
        }
        return (false, 0);
    }

    function _expectOneDifference(string memory path, uint256 i, string memory from, string memory to) internal {
        VectorFile memory f = _openFile(path);
        string memory v = R.slice(f.doc, f.starts[i], f.ends[i]);
        uint256 before = diffVectors;
        this.parityVector(f.op, v, false);
        assertEq(diffVectors, before, string.concat(path, ": the unchanged vector differs"));
        this.parityVector(f.op, _replaceInExpected(v, from, to), false);
        assertEq(diffVectors, before + 1, string.concat(path, ": the changed field is not reported"));
    }

    /// @dev `v` with the first occurrence of `from` after its `"expected"` key replaced by `to`.
    function _replaceInExpected(string memory v, string memory from, string memory to)
        internal
        pure
        returns (string memory)
    {
        uint256 at = _find(v, '"expected"', 0);
        at = _find(v, from, at);
        return string.concat(R.slice(v, 0, at), to, R.slice(v, at + bytes(from).length, bytes(v).length));
    }

    function _find(string memory s, string memory needle, uint256 from) internal pure returns (uint256) {
        bytes memory a = bytes(s);
        bytes memory n = bytes(needle);
        for (uint256 i = from; i + n.length <= a.length; ++i) {
            bool hit = true;
            for (uint256 j; j < n.length && hit; ++j) {
                hit = a[i + j] == n[j];
            }
            if (hit) return i;
        }
        revert(string.concat("not found: ", needle));
    }

    /// @notice Checks the ids of one covered file; called by the test itself so that each file's memory is released.
    function checkIdsOf(string calldata path) external returns (uint256) {
        require(msg.sender == address(this), "checkIdsOf: internal");
        VectorFile memory f = _openFile(path);
        for (uint256 j; j < f.count; ++j) {
            string memory v = R.slice(f.doc, f.starts[j], f.ends[j]);
            string memory id = R.readId(v, ".id");
            require(_eq(R.readString(v, ".op"), f.op), string.concat(id, ": vector op differs from the file op"));
            bytes32 key = keccak256(bytes(id));
            require(!seenId[key], string.concat("duplicate vector id: ", id));
            seenId[key] = true;
        }
        return f.count;
    }

    /// @notice Runs every vector of one covered file; called by the test itself so that each file's memory is released.
    function runFile(string calldata path) external {
        require(msg.sender == address(this), "runFile: internal");
        VectorFile memory f = _openFile(path);
        for (uint256 i; i < f.count; ++i) {
            string memory v = R.slice(f.doc, f.starts[i], f.ends[i]);
            try this.parityVector(f.op, v, false) {}
            catch (bytes memory err) {
                ++failures;
                _log(string.concat("FAILED vector #", vm.toString(i), " of ", path, ": ", _reason(err)));
            }
        }
        console.log(
            string.concat(
                "PARITY ",
                f.op,
                " ",
                path,
                " compared=",
                vm.toString(f.count),
                " differing=",
                vm.toString(diffVectors),
                " differingFields=",
                vm.toString(diffFields),
                " unrunnable=",
                vm.toString(unrunnable),
                " failed=",
                vm.toString(failures)
            )
        );
    }

    /// @dev Every covered MANIFEST file of `op` (one or more parts), then no difference, no unrunnable vector and no
    /// failure over all of them.
    function _runOp(string memory op) internal {
        vm.pauseGasMetering();
        require(_coveredIndex(op) < 46, string.concat("op not covered: ", op));
        string[] memory files = _filesOf(op);
        require(files.length > 0, string.concat("no MANIFEST file for a covered op: ", op));
        for (uint256 i; i < files.length; ++i) {
            this.runFile(files[i]);
        }
        assertEq(diffVectors, 0, string.concat(op, ": vectors with a difference"));
        assertEq(unrunnable, 0, string.concat(op, ": vectors that cannot run"));
        assertEq(failures, 0, string.concat(op, ": vectors that failed"));
    }

    function test_parity_codec_calls() public {
        _runOp("codec.calls");
    }

    function test_parity_codec_curveOpening() public {
        _runOp("codec.curveOpening");
    }

    function test_parity_codec_curveSig() public {
        _runOp("codec.curveSig");
    }

    function test_parity_codec_hashOpening() public {
        _runOp("codec.hashOpening");
    }

    function test_parity_codec_hdr() public {
        _runOp("codec.hdr");
    }

    function test_parity_codec_operation() public {
        _runOp("codec.operation");
    }

    function test_parity_codec_pqOpening() public {
        _runOp("codec.pqOpening");
    }

    function test_parity_codec_pqPair() public {
        _runOp("codec.pqPair");
    }

    function test_parity_codec_pqSig() public {
        _runOp("codec.pqSig");
    }

    function test_parity_codec_updateBlock() public {
        _runOp("codec.updateBlock");
    }

    function test_parity_codec_validUntil() public {
        _runOp("codec.validUntil");
    }

    function test_parity_codec_reserveTail() public {
        _runOp("codec.reserveTail");
    }

    function test_parity_codec_pqProofs() public {
        _runOp("codec.pqProofs");
    }

    function test_parity_codec_birthCurveProofs() public {
        _runOp("codec.birthCurveProofs");
    }

    function test_parity_codec_birthSegment() public {
        _runOp("codec.birthSegment");
    }

    function test_parity_codec_entryPrefix() public {
        _runOp("codec.entryPrefix");
    }

    function test_parity_codec_certificate() public {
        _runOp("codec.certificate");
    }

    function test_parity_codec_userOpSplit() public {
        _runOp("codec.userOpSplit");
    }

    function test_parity_commit_c() public {
        _runOp("commit.c");
    }

    function test_parity_commit_checkCommitment() public {
        _runOp("commit.checkCommitment");
    }

    function test_parity_commit_create2Address() public {
        _runOp("commit.create2Address");
    }

    function test_parity_commit_initHash() public {
        _runOp("commit.initHash");
    }

    function test_parity_commit_keyId() public {
        _runOp("commit.keyId");
    }

    function test_parity_commit_pqRoot() public {
        _runOp("commit.pqRoot");
    }

    function test_parity_commit_slotHash() public {
        _runOp("commit.slotHash");
    }

    function test_parity_commit_withCommitment() public {
        _runOp("commit.withCommitment");
    }

    function test_parity_commit_x() public {
        _runOp("commit.x");
    }

    function test_parity_digest_authorize() public {
        _runOp("digest.authorize");
    }

    function test_parity_digest_call() public {
        _runOp("digest.call");
    }

    function test_parity_digest_calls() public {
        _runOp("digest.calls");
    }

    function test_parity_digest_clientDataJson() public {
        _runOp("digest.clientDataJson");
    }

    function test_parity_digest_config() public {
        _runOp("digest.config");
    }

    function test_parity_digest_message() public {
        _runOp("digest.message");
    }

    function test_parity_digest_migra() public {
        _runOp("digest.migra");
    }

    function test_parity_digest_pqCert() public {
        _runOp("digest.pqCert");
    }

    function test_parity_digest_pqModule() public {
        _runOp("digest.pqModule");
    }

    function test_parity_digest_pqSpend() public {
        _runOp("digest.pqSpend");
    }

    function test_parity_digest_spend() public {
        _runOp("digest.spend");
    }

    function test_parity_digest_userOp() public {
        _runOp("digest.userOp");
    }

    function test_parity_digest_userOpHash() public {
        _runOp("digest.userOpHash");
    }

    function test_parity_digest_webauthnMessage() public {
        _runOp("digest.webauthnMessage");
    }

    function test_parity_digest_birth() public {
        _runOp("digest.birth");
    }

    function test_parity_sig_verify() public {
        _runOp("sig.verify");
    }

    function test_parity_state_decode() public {
        _runOp("state.decode");
    }

    function test_parity_state_packModule() public {
        _runOp("state.packModule");
    }

    function test_parity_state_unpackModule() public {
        _runOp("state.unpackModule");
    }
}
