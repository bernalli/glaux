// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {ReplayCorpus, RpShard} from "./ReplayCorpus.sol";
import {RpCheck, RpDecl, RpRun} from "./ReplayEngine.sol";
import {ReplayJson as J, JDoc, ReplayFormat} from "./ReplayJson.sol";
import {GlauxRef} from "../lib/GlauxEncoder.sol";
import {ReserveRef} from "../config/InitReserveFixture.sol";

/// @dev One call of the account's core to the SLH verifier, made by C, decoded from verifyPure(pk, ctx, m, sig).
struct NegVerify {
    bytes pk;
    bytes ctx;
    bytes m;
    bytes sig;
}

/// @dev What one call of the action did: outcome, the SLH verifier calls in order, and the storage writes that were
/// not rolled back.
struct NegRun {
    bool ok;
    bytes ret;
    NegVerify[] verify;
    uint256 keptWrites;
}

/// @dev The fields of an op 4 block that enter the proof digests: oldPqRoot, newSalt and PqOpeningOld (epoch, V), and W.
struct NegBlock {
    bytes32 oldRoot;
    bytes32 newSalt;
    uint32 epoch;
    bytes32[4] v;
    bytes32[4] w;
}

/// @dev One INIT_RESERVE vector of the corpus, rebuilt, with the fields of its block read from the end of the calldata.
/// `proofAt[k]` is the offset of the index byte of proof k; `position[k]` is the k-th position of A; `m[k]` is the
/// proof digest of position `position[k]` from the spec formula. `built` is the snapshot of the rebuilt pre-world.
struct NegCase {
    JDoc x;
    RpDecl world;
    RpRun run;
    uint256[] proofAt;
    uint256[] position;
    bytes32[] m;
    uint256 built;
}

/// @notice Negatives of INIT_RESERVE (op 4) with genuine SLH-DSA-SHA2-128s proofs, on the real GlauxSlhVerifier at
/// SLH_VERIFIER, built on two positive vectors of the machine corpus. The corpus has no case for these mutations.
/// @dev Each test first proves that its unmutated positive is not vacuous, in two ways:
/// - the corpus replay of the vector is green;
/// - on the rebuilt pre-world, the unmutated calldata succeeds, and C calls the verifier once per proof with
///   exactly (pk, empty context, m, sig) of that proof, where m is the proof digest derived here from the spec.
/// Then one mutation, at one marked line, is applied and the call must revert with the error that the spec names, with
/// no kept storage write and every declared account of the pre-world unchanged (code, balance, nonce, clone storage,
/// EntryPoint ledger).
/// The expected errors come from spec: the INIT_RESERVE steps of applyUpdate (§7.4, lines 2134-2143) and R1-d
/// (§6.2, lines 1673-1675).
contract ReplayInitReserveSlhNegativesTest is ReplayCorpus {
    using J for JDoc;

    /// @dev The shard count of the MANIFEST and the shard that holds both positives.
    uint256 internal constant SHARDS = 11;
    uint256 internal constant SHARD = 2;
    /// @dev sha256 of test/vectors MANIFEST.json the negatives were built against. Update it whenever MANIFEST.json changes, for any shard: a regenerated corpus must fail here instead of silently replaying different vectors.
    bytes32 internal constant RESERVE_MANIFEST_SHA256 =
        0x1cea502717ae70a88256061ff1932f0aa181c8fdc4b6d8a95427ae9ca919b4cd;
    string internal constant ONE_PROOF = "machine-tx/a-config/pqproof/pos-init-reserve";
    string internal constant TWO_PROOFS = "machine-tx/a-config/pqproof/pos-init-reserve-zero-to-two";

    /// @dev Spec §5.6: PqSig = index(1) || pk(32) || sig(7856); PqOpening = pqEpoch(4) || keyId x 4.
    uint256 internal constant PQ_SIG_BYTES = 7889;
    uint256 internal constant SLH_PK_BYTES = 32;
    uint256 internal constant SLH_SIG_BYTES = 7856;
    uint256 internal constant PQ_OPENING_BYTES = 132;
    /// @dev Spec §5.6, UpdateBlock with the op 4 tail: op(1) || index(1) || oldPqRoot(32) || oldSalt(32) ||
    /// newSalt(32) || PqOpeningOld(132) || newKeyIds(128) || ReserveProofs(A).
    uint256 internal constant OP_TO_PROOFS = 1 + 1 + 32 + 32 + 32 + PQ_OPENING_BYTES + 128;
    uint8 internal constant OP_INIT_RESERVE = 4;
    /// @dev Spec §5.4: updateNonce is bits [40, 56) of the state word.
    uint256 internal constant UPDATE_NONCE_SHIFT = 40;

    bytes4 internal constant VERIFY_PURE = bytes4(keccak256("verifyPure(bytes,bytes,bytes,bytes)"));

    // ======================================================================================== negatives

    /// @notice Two proofs, at positions a < b. Only the two signatures change places: each proof keeps its index and
    /// its pk, so keccak256(pk) == W[i] still holds, and carries the genuine signature of the other position.
    /// Expected (spec §7.4 line 2143, `require slhVerify(proof.pk, dk, proof.sig) else BadAuth`; §6.2 R1-d lines
    /// 1674-1675, a well-formed false proof is BadAuth): BadAuth, with the verifier asked about (pk_a, m_a, sig_b).
    function test_initReserveSlh_swappedSignaturesFailBadAuth() public {
        NegCase memory c = _negPrepare(TWO_PROOFS, 2);
        uint256 a = c.proofAt[0];
        uint256 b = c.proofAt[1];
        // MUTATION: the two signatures change places.
        bytes memory mutated = _negSwap(c.run.data, a + 1 + SLH_PK_BYTES, b + 1 + SLH_PK_BYTES, SLH_SIG_BYTES);
        NegRun memory o = _negReject(c, mutated, _negErr("BadAuth"));
        assertEq(o.verify.length, 1, "the verifier must stop after the first swapped signature");
        _negExpectVerify(o.verify[0], _negPk(c.run.data, a), c.m[0], _negSig(c.run.data, b), "first proof");
        _restoreReplaySnapshot(c.built, true);
    }

    /// @notice Two proofs, at positions a < b. pk and signature change places together; the index bytes stay. The
    /// proof at position a now carries pk_b, whose key id is W[b], not W[a].
    /// Expected (spec §7.4 line 2142, `require keccak256(proof.pk) == W[i] else BadAuth`; §6.2 R1-d line 1675,
    /// another keyId is BadAuth): BadAuth, before any verifier call (line 2142 precedes line 2143).
    function test_initReserveSlh_swappedKeysAndSignaturesFailBadAuth() public {
        NegCase memory c = _negPrepare(TWO_PROOFS, 2);
        // MUTATION: pk and signature of the two proofs change places.
        bytes memory mutated = _negSwap(c.run.data, c.proofAt[0] + 1, c.proofAt[1] + 1, SLH_PK_BYTES + SLH_SIG_BYTES);
        NegRun memory o = _negReject(c, mutated, _negErr("BadAuth"));
        assertEq(o.verify.length, 0, "the verifier was called before the key id check");
        _restoreReplaySnapshot(c.built, true);
    }

    /// @notice Two proofs, at positions a < b. The whole proofs, index included, change places: the first proof sent
    /// names position b.
    /// Expected (spec §7.4 line 2140, `require proof.index == i else BadEncoding`; §6.2 R1-d lines 1673-1674, a
    /// proof out of order is BadEncoding): BadEncoding, before any verifier call.
    function test_initReserveSlh_swappedProofsFailBadEncoding() public {
        NegCase memory c = _negPrepare(TWO_PROOFS, 2);
        // MUTATION: the two proofs change places, index bytes included.
        bytes memory mutated = _negSwap(c.run.data, c.proofAt[0], c.proofAt[1], PQ_SIG_BYTES);
        NegRun memory o = _negReject(c, mutated, _negErr("BadEncoding"));
        assertEq(o.verify.length, 0, "the verifier was called on a proof out of order");
        _restoreReplaySnapshot(c.built, true);
    }

    /// @notice One proof. Its genuine signature is replaced by the binding tag of the declared test double,
    /// ReserveRef.bindingTag(pk, m), on the same pk and the same message m that the account passes to verifyPure in
    /// the positive (checked in `_negPrepare`).
    /// Expected (spec §7.4 line 2143; §6.2 R1-d lines 1674-1675): BadAuth, with the verifier asked about exactly
    /// (pk, m, tag).
    function test_initReserveSlh_bindingTagOfTheDoubleFailsBadAuth() public {
        NegCase memory c = _negPrepare(ONE_PROOF, 1);
        uint256 at = c.proofAt[0];
        bytes memory pk = _negPk(c.run.data, at);
        bytes memory real = _negSig(c.run.data, at);
        // MUTATION: the binding tag of the double replaces the genuine signature.
        bytes memory forged = ReserveRef.bindingTag(bytes32(pk), c.m[0]);
        assertEq(forged.length, SLH_SIG_BYTES, "tag length");
        bytes memory mutated = _negPut(c.run.data, at + 1 + SLH_PK_BYTES, forged);
        NegRun memory o = _negReject(c, mutated, _negErr("BadAuth"));
        assertEq(o.verify.length, 1, "the verifier must be called exactly once for the tag");
        _negExpectVerify(o.verify[0], pk, c.m[0], forged, "tag");
        assertTrue(keccak256(forged) != keccak256(real), "the tag equals the genuine signature");
        _restoreReplaySnapshot(c.built, true);
    }

    // ================================================================================== positive control

    /// @dev Loads vector `id`, checks that its corpus replay is green, rebuilds its pre-world, reads the block and
    /// derives the proof digests, then checks that the unmutated call succeeds with one verifier call per proof on
    /// exactly (pk, empty context, m, sig). Leaves the rebuilt pre-world in place, saved in `built`.
    function _negPrepare(string memory id, uint256 proofs) internal returns (NegCase memory c) {
        vm.pauseGasMetering();
        bytes memory text = this.negVectorText(id);
        vm.resumeGasMetering();

        uint256 snap = vm.snapshotState();
        (string memory gotId, bool green, string memory reason) = this.replayOne(text, 0, address(0));
        _restoreReplaySnapshot(snap, true);
        assertEq(gotId, id, "control: vector id");
        assertTrue(green, string.concat("control: the positive does not replay green: ", reason));

        c.x = _parseUnmetered(text, J.FULL);
        uint256 ctx = c.x.get(0, "ctx");
        uint256 world = c.x.get(c.x.get(0, "pre"), "world");
        c.world = _declare(c.x, world);
        c.run = _action(c.x, c.x.get(ctx, "action"), c.x.getBytes(0, "calldata"));
        this.buildWorld(bytes(c.x.text(world)), bytes(c.x.text(c.x.get(ctx, "context"))));
        c.built = vm.snapshotState();

        _negReadBlock(c, proofs);
        _negPositive(c);
        _restoreReplaySnapshot(c.built, false);
    }

    function _negPositive(NegCase memory c) internal {
        NegRun memory o = _negCall(c.run, c.run.data);
        assertTrue(o.ok, string.concat("control: the unmutated call reverted: ", vm.toString(o.ret)));
        assertGt(o.keptWrites, 0, "control: the unmutated call wrote nothing");
        assertEq(o.verify.length, c.proofAt.length, "control: one verifier call per proof");
        for (uint256 k; k < c.proofAt.length; ++k) {
            uint256 at = c.proofAt[k];
            _negExpectVerify(o.verify[k], _negPk(c.run.data, at), c.m[k], _negSig(c.run.data, at), "control");
        }
    }

    /// @dev Reads the op 4 block from the end of the calldata, given the number of proofs, and checks the reading:
    /// op 4 and index 0, oldPqRoot == root(epoch, V), A from (V, W) equal to the index bytes in order, and
    /// keccak256(pk) == W[i] for each proof. Then derives, from spec §7.4 lines 2131-2141 and §6.2 R1-d lines
    /// 1666-1668: un = updateNonce + 1, newRoot = root(epoch + 1, W), d = wrap(CONFIG_TYPEHASH, un, 4, 0, newRoot,
    /// newSalt) and m_i = wrap(PQRESERVEKEY_TYPEHASH, d, oldPqRoot, newRoot, uint8(i), W[i]).
    function _negReadBlock(NegCase memory c, uint256 proofs) internal view {
        bytes memory data = c.run.data;
        require(data.length > 4 + OP_TO_PROOFS + proofs * PQ_SIG_BYTES, "block: calldata too short");
        uint256 proofsAt = data.length - proofs * PQ_SIG_BYTES;
        uint256 opAt = proofsAt - OP_TO_PROOFS;
        uint256 epochAt = opAt + 2 + 3 * 32;
        assertEq(uint8(data[opAt]), OP_INIT_RESERVE, "block: op");
        assertEq(uint8(data[opAt + 1]), 0, "block: index");
        NegBlock memory blk;
        blk.oldRoot = _negWord(data, opAt + 2);
        blk.newSalt = _negWord(data, opAt + 2 + 2 * 32);
        blk.epoch = uint32(bytes4(_negWord(data, epochAt)));
        for (uint256 i; i < 4; ++i) {
            blk.v[i] = _negWord(data, epochAt + 4 + 32 * i);
            blk.w[i] = _negWord(data, epochAt + PQ_OPENING_BYTES + 32 * i);
        }
        assertEq(GlauxRef.pqRoot(blk.epoch, blk.v), blk.oldRoot, "block: oldPqRoot differs from root(epoch, V)");
        _negPositions(c, data, proofsAt, proofs, blk.v, blk.w);
        _negDigests(c, blk);
    }

    function negReadTwoProofs(bytes memory data) external view {
        NegCase memory c;
        c.run.data = data;
        _negReadBlock(c, 2);
    }

    function test_negReadTwoProofsRejectsShortBlockAndWrongIndices() public {
        vm.pauseGasMetering();
        bytes memory text = this.negVectorText(TWO_PROOFS);
        vm.resumeGasMetering();

        JDoc memory doc = _parseUnmetered(text, J.FULL);
        bytes memory data = doc.getBytes(0, "calldata");
        this.negReadTwoProofs(data);

        uint256 boundary = 4 + OP_TO_PROOFS + 2 * PQ_SIG_BYTES;
        _expectNegReadRevert(_negRange(data, 0, boundary), "block: calldata too short");

        for (uint256 at = data.length - 2 * PQ_SIG_BYTES; at < data.length; at += PQ_SIG_BYTES) {
            bytes1 valid = data[at];
            for (uint256 i; i <= type(uint8).max; ++i) {
                if (bytes1(uint8(i)) == valid) continue;
                data[at] = bytes1(uint8(i));
                _expectNegReadRevert(data, "block: proof index");
            }
            data[at] = valid;
        }
    }

    function _expectNegReadRevert(bytes memory data, string memory reason) internal view {
        (bool ok, bytes memory ret) = address(this).staticcall(abi.encodeCall(this.negReadTwoProofs, (data)));
        assertFalse(ok, "the block reader accepted malformed data");
        assertEq(ret, abi.encodeWithSignature("Error(string)", reason));
    }

    function _negDigests(NegCase memory c, NegBlock memory blk) internal view {
        address account = c.run.to;
        uint16 un = uint16(uint256(vm.load(account, bytes32(STATE_SLOT))) >> UPDATE_NONCE_SHIFT) + 1;
        bytes32 newRoot = GlauxRef.pqRoot(blk.epoch + 1, blk.w);
        bytes32 d = wrapFor(
            account, keccak256(abi.encode(CONFIG_TYPEHASH, un, OP_INIT_RESERVE, uint8(0), newRoot, blk.newSalt))
        );
        c.m = new bytes32[](c.position.length);
        for (uint256 k; k < c.position.length; ++k) {
            uint8 i = uint8(c.position[k]);
            bytes32 structHash =
                keccak256(abi.encode(ReserveRef.PQRESERVEKEY_TYPEHASH, d, blk.oldRoot, newRoot, i, blk.w[i]));
            c.m[k] = wrapFor(account, structHash);
        }
    }

    /// @dev A = { i | V[i] == 0 and W[i] != 0 } in increasing order must be exactly the index bytes of the proofs.
    function _negPositions(
        NegCase memory c,
        bytes memory data,
        uint256 proofsAt,
        uint256 proofs,
        bytes32[4] memory v,
        bytes32[4] memory w
    ) internal pure {
        c.proofAt = new uint256[](proofs);
        c.position = new uint256[](proofs);
        uint256 k;
        for (uint256 i; i < 4; ++i) {
            if (v[i] != 0 || w[i] == 0) continue;
            assertLt(k, proofs, "block: more additions than proofs");
            uint256 at = proofsAt + k * PQ_SIG_BYTES;
            require(uint8(data[at]) == i, "block: proof index");
            assertEq(keccak256(_negPk(data, at)), w[i], "block: keccak256(pk) differs from W[i]");
            c.proofAt[k] = at;
            c.position[k] = i;
            ++k;
        }
        assertEq(k, proofs, "block: fewer additions than proofs");
    }

    // ======================================================================================= rejection

    /// @dev Calls with `mutated` on the rebuilt pre-world and requires: a revert with exactly `err`, no kept storage
    /// write, and every declared account of the pre-world unchanged. Restores the pre-world snapshot only at the end of
    /// the test.
    function _negReject(NegCase memory c, bytes memory mutated, bytes memory err) internal returns (NegRun memory o) {
        o = _negCall(c.run, mutated);
        assertFalse(o.ok, "the mutated call succeeded");
        assertEq(o.ret, err, "the mutated call reverted with another error");
        assertEq(o.keptWrites, 0, "the mutated call kept a storage write");
        RpCheck memory k = RpCheck(true, "");
        _checkWorld(c.x, c.world, k);
        assertEq(k.mismatch, "", "the mutated call changed the pre-world");
    }

    /// @dev One top-level call of the action's sender (also the origin) with `data`, as the corpus replay makes it.
    function _negCall(RpRun memory r, bytes memory data) internal returns (NegRun memory o) {
        vm.startStateDiffRecording();
        vm.prank(r.sender, r.sender);
        (o.ok, o.ret) = r.to.call{value: r.value, gas: r.gas}(data);
        Vm.AccountAccess[] memory acc = vm.stopAndReturnStateDiff();
        _negScan(acc, o);
    }

    function _negScan(Vm.AccountAccess[] memory acc, NegRun memory o) internal pure {
        uint256 n;
        for (uint256 i; i < acc.length; ++i) {
            if (acc[i].account == address(vm)) continue;
            // The proofs are verified by C, by STATICCALL (spec §5.1, lines 1262-1263 and 1360).
            if (_negIsVerifierCall(acc[i])) {
                assertEq(acc[i].accessor, CHECKS_ADDR, "the verifier is called by another contract than C");
                assertTrue(
                    acc[i].kind == VmSafe.AccountAccessKind.StaticCall, "the verifier is not called by STATICCALL"
                );
                ++n;
            }
            Vm.StorageAccess[] memory sa = acc[i].storageAccesses;
            for (uint256 j; j < sa.length; ++j) {
                if (sa[j].isWrite && !sa[j].reverted) ++o.keptWrites;
            }
        }
        o.verify = new NegVerify[](n);
        uint256 k;
        for (uint256 i; i < acc.length; ++i) {
            if (acc[i].account != address(vm) && _negIsVerifierCall(acc[i])) o.verify[k++] = _negDecode(acc[i].data);
        }
    }

    function _negIsVerifierCall(Vm.AccountAccess memory a) internal pure returns (bool) {
        return a.account == SLH_VERIFIER_ADDR
            && (a.kind == VmSafe.AccountAccessKind.StaticCall || a.kind == VmSafe.AccountAccessKind.Call);
    }

    function _negDecode(bytes memory data) internal pure returns (NegVerify memory v) {
        assertGe(data.length, 4, "verifier call without a selector");
        assertEq(bytes4(data), VERIFY_PURE, "verifier call with another selector");
        (v.pk, v.ctx, v.m, v.sig) = abi.decode(_negFrom(data, 4), (bytes, bytes, bytes, bytes));
    }

    function _negExpectVerify(NegVerify memory got, bytes memory pk, bytes32 m, bytes memory sig, string memory label)
        internal
        pure
    {
        assertEq(got.pk, pk, string.concat(label, ": verifier pk"));
        assertEq(got.ctx.length, 0, string.concat(label, ": verifier context not empty"));
        assertEq(got.m, abi.encodePacked(m), string.concat(label, ": verifier message differs from the derived m"));
        assertEq(keccak256(got.sig), keccak256(sig), string.concat(label, ": verifier signature"));
    }

    // ========================================================================================== vectors

    /// @notice The JSON text of vector `id` in shard SHARD, after the MANIFEST and shard checks of the corpus replay.
    function negVectorText(string memory id) external view returns (bytes memory) {
        bytes memory manifest = vm.readFileBinary(string.concat(VECTORS_ROOT, "MANIFEST.json"));
        if (sha256(manifest) != RESERVE_MANIFEST_SHA256) {
            revert ReplayFormat(
                "manifest.changed: update RESERVE_MANIFEST_SHA256 in test/replay/ReplayInitReserveSlhNegatives.t.sol", 0
            );
        }
        RpShard[] memory sh = _inventory(VECTORS_ROOT, SHARDS);
        (JDoc memory d, uint256[] memory vectors) = _openShard(VECTORS_ROOT, sh[SHARD - 1], 3);
        bytes32 want = keccak256(bytes(id));
        for (uint256 i; i < vectors.length; ++i) {
            if (keccak256(bytes(d.idAt(d.get(vectors[i], "id")))) == want) return bytes(d.text(vectors[i]));
        }
        revert ReplayFormat(string.concat("vector.missing:", id), 0);
    }

    // ============================================================================================ bytes

    /// @dev The error data of the spec error `name`, a selector without arguments (spec §7.10).
    function _negErr(string memory name) internal pure returns (bytes memory) {
        return abi.encodePacked(bytes4(keccak256(bytes(string.concat(name, "()")))));
    }

    function _negPk(bytes memory data, uint256 proofAt) internal pure returns (bytes memory) {
        return _negRange(data, proofAt + 1, SLH_PK_BYTES);
    }

    function _negSig(bytes memory data, uint256 proofAt) internal pure returns (bytes memory) {
        return _negRange(data, proofAt + 1 + SLH_PK_BYTES, SLH_SIG_BYTES);
    }

    function _negWord(bytes memory data, uint256 at) internal pure returns (bytes32 w) {
        require(at + 32 <= data.length, "word out of range");
        assembly ("memory-safe") {
            w := mload(add(add(data, 32), at))
        }
    }

    /// @dev `len` bytes of `data` from `at`.
    function _negRange(bytes memory data, uint256 at, uint256 len) internal pure returns (bytes memory out) {
        require(at + len <= data.length, "range out of data");
        out = new bytes(len);
        assembly ("memory-safe") {
            mcopy(add(out, 32), add(add(data, 32), at), len)
        }
    }

    function _negFrom(bytes memory data, uint256 at) internal pure returns (bytes memory) {
        return _negRange(data, at, data.length - at);
    }

    /// @dev A copy of `data` with `part` written at `at`.
    function _negPut(bytes memory data, uint256 at, bytes memory part) internal pure returns (bytes memory out) {
        require(at + part.length <= data.length, "part out of data");
        out = bytes.concat(data);
        assembly ("memory-safe") {
            mcopy(add(add(out, 32), at), add(part, 32), mload(part))
        }
    }

    /// @dev A copy of `data` where the `len` bytes at `a` and the `len` bytes at `b` change places (a + len <= b).
    function _negSwap(bytes memory data, uint256 a, uint256 b, uint256 len) internal pure returns (bytes memory) {
        require(a + len <= b, "overlapping ranges");
        bytes memory first = _negRange(data, a, len);
        bytes memory second = _negRange(data, b, len);
        return _negPut(_negPut(data, a, second), b, first);
    }
}
