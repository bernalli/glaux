// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {EPqSig, GlauxEncoder} from "../lib/GlauxEncoder.sol";
import {BKey, BBirth} from "../base/BirthKit.sol";
import {TrailKit} from "../base/TrailKit.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {InitMatrixKit} from "../account/InitMatrixKit.sol";
import {ISlhVerifier} from "../slh/SlhTestBase.sol";
import {StorageWindow} from "../lib/StorageWindow.sol";
import {PqaVectorPins} from "./PqaVectorPins.sol";

/// @dev One birth possession proof of a vector: the fingerprint position, the SLH public key, its fingerprint, the
/// possession digest and two real signatures on it (deterministic and hedged; `sigHedged` is empty when the vector
/// has none).
struct PqProof {
    uint8 index;
    bytes32 pk;
    bytes32 keyId;
    bytes32 digest;
    bytes sigDet;
    bytes sigHedged;
}

/// @dev One birth vector of test/vectors/birthpq/pqa-birth-<id>.json. The curve keys are not in the file: slot j
/// holds makeKey(kinds[j], keccak256(abi.encode(curveSeed, j))). Every other field is public data of the birth.
struct PqCase {
    string id;
    uint8 n;
    uint8 mask;
    bytes32 curveSeed;
    uint8[4] kinds;
    bytes32[4] slotHashes;
    uint32 pqEpoch;
    bytes32[4] keyIds;
    bytes32 pqRoot;
    bytes32 c;
    address account;
    PqProof[] pq;
}

/// @dev One wrong-domain signature of a negatives file. `signed` is the 32-byte message that was signed. For a
/// family entry it is wrap(account, keccak256(typehash(family) || words)); `family` is empty otherwise.
struct PqNegative {
    string id;
    string mode;
    string family;
    address account;
    bytes32[] words;
    bytes32 signed;
    bytes32 pk;
    bytes sig;
}

/// @notice Shared kit of the tests on births that install post-quantum fingerprints: the two new typehashes, the
/// possession digest, the vector reader with its integrity checks, the real SLH verifier pinned to the code hash
/// lock, births built from the vectors, and the success and rejection checks.
/// @dev Written from the specification: §5.3 (commitment), §5.6 (grammar), §5.7 (domains, lines 1381 and 1400-1403)
/// and §5.8 (birth, lines 1422-1511). Nothing here reads the account sources.
///
/// Curve votes. The curve proofs of every birth built here come from bindCurveVotes, and from nowhere else: it is
/// the one place to change when the digest that the curve keys sign changes. The post-quantum assertions depend
/// only on the possession digest pqDigest and on the fingerprints. No vector holds a curve signature.
abstract contract PqaKit is InitMatrixKit, TrailKit {
    // ----------------------------------------------------------------------------------------- domains (spec §5.7)

    /// @dev Spec §5.7, lines 1395-1398 and 1401-1403. The other seven typehashes are declared by the birth kit.
    bytes32 internal constant PQCERT_TYPEHASH = keccak256("GlauxPqCert(bytes32 oldPqRoot,bytes32 newPqRoot)");
    bytes32 internal constant MIGRA_TYPEHASH =
        keccak256("GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)");
    bytes32 internal constant PQSPEND_TYPEHASH =
        keccak256("GlauxPqSpend(bytes32 pqRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)");
    bytes32 internal constant PQMODULE_TYPEHASH = keccak256(
        "GlauxPqModule(bytes32 pqRoot,uint32 moduleEpoch,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)"
    );
    bytes32 internal constant BIRTHPQ_TYPEHASH = keccak256("GlauxBirthPq(bytes32 config,uint8 index,bytes32 subject)");
    bytes32 internal constant PQCERTKEY_TYPEHASH =
        keccak256("GlauxPqCertKey(bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 subject)");
    bytes32 internal constant PQRESERVEKEY_TYPEHASH = keccak256(
        "GlauxPqReserveKey(bytes32 configDigest,bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 keyId)"
    );
    /// @dev Readable kind-4 vote types (spec §5.7): a kind-4 key signs keccak256(0x1901 || domain || structHash).
    bytes32 internal constant CONFIG_VOTE_TYPEHASH = keccak256(
        "GlauxConfigVote(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)"
    );
    bytes32 internal constant RESERVE_CONFIG_VOTE_TYPEHASH = keccak256(
        "GlauxReserveConfigVote(uint16 updateNonce,bytes32 oldPqRoot,uint32 newPqEpoch,bytes32[4] newKeyIds,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)"
    );
    bytes32 internal constant SPEND_VOTE_TYPEHASH = keccak256(
        "GlauxSpendVote(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash,uint8 voterIndex,bytes32 voterSlotHash)"
    );
    bytes32 internal constant USEROP_VOTE_TYPEHASH =
        keccak256("GlauxUserOpVote(bytes32 userOpHash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)");
    bytes32 internal constant MESSAGE_VOTE_TYPEHASH = keccak256(
        "GlauxMessageVote(uint256 chainId,bytes32 hash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)"
    );

    // ----------------------------------------------------------------------------------------------- constants

    string internal constant PQA_DIR = "test/vectors/birthpq/";
    string internal constant SLH_VERIFIER_ARTIFACT = "GlauxSlhVerifier.sol:GlauxSlhVerifier";
    /// @dev An SLH-DSA-SHA2-128s signature (spec §5.6, line 1307).
    uint256 internal constant SLH_SIG_LENGTH = 7856;
    /// @dev ERC-7562 limits named by the specification (§5.8, line 1552; §7.2, line 2105).
    uint256 internal constant LIM_010_MAX_USEROP_SIZE = 8192;
    uint256 internal constant LIM_060_MAX_VERIFICATION_GAS = 500_000;
    bytes32 internal constant PQA_CONFIGURED_TOPIC =
        keccak256("Configured(uint8,bytes32[4],uint32,bytes32[4],bytes32)");

    // ------------------------------------------------------------------------------------------------ digests

    /// @notice The possession digest of the fingerprint at position j (spec §5.7, line 1381; §5.8, lines 1452-1454
    /// and 1506): wrap(BIRTHPQ_TYPEHASH, c, uint8 j, keyId[j]) with account = create2Address(c).
    function pqDigest(bytes32 c, uint8 j, bytes32 keyId) internal pure returns (bytes32) {
        return pqDigestFor(cloneAddress(c), c, j, keyId);
    }

    function pqDigestFor(address account, bytes32 c, uint8 j, bytes32 keyId) internal pure returns (bytes32) {
        return wrapFor(account, keccak256(abi.encode(BIRTHPQ_TYPEHASH, c, j, keyId)));
    }

    /// @dev The typehash of a family name of the vector files; reverts for an unknown name.
    function typehashOf(string memory family) internal pure returns (bytes32) {
        bytes32 h = keccak256(bytes(family));
        if (h == keccak256("SPEND")) return SPEND_TYPEHASH;
        if (h == keccak256("CALL")) return CALL_TYPEHASH;
        if (h == keccak256("USEROP")) return USEROP_TYPEHASH;
        if (h == keccak256("MESSAGE")) return MESSAGE_TYPEHASH;
        if (h == keccak256("CONFIG")) return CONFIG_TYPEHASH;
        if (h == keccak256("PQCERT")) return PQCERT_TYPEHASH;
        if (h == keccak256("MIGRA")) return MIGRA_TYPEHASH;
        if (h == keccak256("PQSPEND")) return PQSPEND_TYPEHASH;
        if (h == keccak256("PQMODULE")) return PQMODULE_TYPEHASH;
        if (h == keccak256("CONFIG_VOTE")) return CONFIG_VOTE_TYPEHASH;
        if (h == keccak256("RESERVE_CONFIG_VOTE")) return RESERVE_CONFIG_VOTE_TYPEHASH;
        if (h == keccak256("SPEND_VOTE")) return SPEND_VOTE_TYPEHASH;
        if (h == keccak256("USEROP_VOTE")) return USEROP_VOTE_TYPEHASH;
        if (h == keccak256("MESSAGE_VOTE")) return MESSAGE_VOTE_TYPEHASH;
        if (h == keccak256("BIRTH")) return BIRTH_TYPEHASH;
        if (h == keccak256("BIRTHPQ")) return BIRTHPQ_TYPEHASH;
        if (h == keccak256("PQCERTKEY")) return PQCERTKEY_TYPEHASH;
        if (h == keccak256("PQRESERVEKEY")) return PQRESERVEKEY_TYPEHASH;
        revert(string.concat("typehashOf: unknown family ", family));
    }

    /// @dev wrap(account, keccak256(typehash || words)): every domain of spec §5.7 has static ABI words only.
    function familyDigest(string memory family, address account, bytes32[] memory words)
        internal
        pure
        returns (bytes32)
    {
        return wrapFor(account, keccak256(abi.encodePacked(typehashOf(family), words)));
    }

    // ---------------------------------------------------------------------------------------- the SLH verifier

    /// @notice Places the real SLH verifier at SLH_VERIFIER_ADDR and checks its runtime against the code hash lock
    /// (spec §5.8, line 1476: the verifier code must be the canonical one).
    function installRealSlhVerifier() internal {
        deployCodeTo(SLH_VERIFIER_ARTIFACT, SLH_VERIFIER_ADDR);
        assertEq(
            keccak256(SLH_VERIFIER_ADDR.code),
            PqaVectorPins.SLH_VERIFIER_RUNTIME_KECCAK,
            "the SLH verifier runtime differs from the code hash lock"
        );
        vm.label(SLH_VERIFIER_ADDR, "GlauxSlhVerifier");
    }

    /// @notice Places the runtime code of `model` at SLH_VERIFIER_ADDR (a backend stub).
    function installBackend(address model) internal {
        vm.etch(SLH_VERIFIER_ADDR, model.code);
    }

    /// @notice True when the verifier at SLH_VERIFIER_ADDR answers a STATICCALL of verifyPure(pk, ctx, m, sig) with
    /// exactly 32 bytes equal to 1; a revert or any other answer is false.
    function slhAccepts(bytes32 pk, bytes memory ctx, bytes32 m, bytes memory sig) internal view returns (bool) {
        bytes memory data =
            abi.encodeCall(ISlhVerifier.verifyPure, (abi.encodePacked(pk), ctx, abi.encodePacked(m), sig));
        (bool ok, bytes memory ret) = SLH_VERIFIER_ADDR.staticcall(data);
        return ok && ret.length == 32 && uint256(bytes32(ret)) == 1;
    }

    // ------------------------------------------------------------------------------------------------ vectors

    /// @notice Reads a generated file of PQA_DIR after checking it against the pinned manifest.
    function readPinned(string memory name) internal view returns (string memory json) {
        string memory manifest = vm.readFile(string.concat(PQA_DIR, "PQA-MANIFEST.json"));
        assertEq(sha256(bytes(manifest)), PqaVectorPins.MANIFEST_SHA256, "manifest differs from its pin");
        json = vm.readFile(string.concat(PQA_DIR, name));
        for (uint256 i = 0; i < PqaVectorPins.GENERATED_FILES; i++) {
            string memory at = string.concat(".generated[", vm.toString(i), "]");
            if (keccak256(bytes(vm.parseJsonString(manifest, string.concat(at, ".path")))) != keccak256(bytes(name))) {
                continue;
            }
            assertEq(
                sha256(bytes(json)),
                vm.parseJsonBytes32(manifest, string.concat(at, ".sha256")),
                string.concat(name, ": file differs from the manifest")
            );
            return json;
        }
        revert(string.concat("readPinned: no manifest entry for ", name));
    }

    /// @notice The birth vector `id` ("n3-mask0001", "n4-dup-kkl0", ...).
    function loadCase(string memory id) internal view returns (PqCase memory v) {
        string memory json = readPinned(string.concat("pqa-birth-", id, ".json"));
        v.id = vm.parseJsonString(json, ".id");
        assertEq(v.id, id, "vector id");
        v.n = uint8(vm.parseJsonUint(json, ".n"));
        v.mask = uint8(vm.parseJsonUint(json, ".pqMask"));
        v.curveSeed = vm.parseJsonBytes32(json, ".curveSeed");
        v.pqEpoch = uint32(vm.parseJsonUint(json, ".pqEpoch"));
        v.pqRoot = vm.parseJsonBytes32(json, ".pqRoot");
        v.c = vm.parseJsonBytes32(json, ".c");
        v.account = vm.parseJsonAddress(json, ".account");
        _readArrays(json, v);
        uint256 count = vm.parseJsonUint(json, ".pqCount");
        v.pq = new PqProof[](count);
        for (uint256 i = 0; i < count; i++) {
            v.pq[i] = _readProof(json, string.concat(".pq[", vm.toString(i), "]"));
        }
        assertFalse(vm.keyExistsJson(json, string.concat(".pq[", vm.toString(count), "]")), "vector: extra proof");
    }

    function _readArrays(string memory json, PqCase memory v) private pure {
        uint256[] memory kinds = vm.parseJsonUintArray(json, ".kinds");
        bytes32[] memory slotHashes = vm.parseJsonBytes32Array(json, ".slotHashes");
        bytes32[] memory keyIds = vm.parseJsonBytes32Array(json, ".keyIds");
        require(kinds.length == v.n && slotHashes.length == v.n && keyIds.length == 4, "vector: array lengths");
        for (uint256 j = 0; j < v.n; j++) {
            v.kinds[j] = uint8(kinds[j]);
            v.slotHashes[j] = slotHashes[j];
        }
        for (uint256 j = 0; j < 4; j++) {
            v.keyIds[j] = keyIds[j];
        }
    }

    function _readProof(string memory json, string memory at) private view returns (PqProof memory q) {
        q.index = uint8(vm.parseJsonUint(json, string.concat(at, ".index")));
        q.pk = vm.parseJsonBytes32(json, string.concat(at, ".pk"));
        q.keyId = vm.parseJsonBytes32(json, string.concat(at, ".keyId"));
        q.digest = vm.parseJsonBytes32(json, string.concat(at, ".digest"));
        q.sigDet = vm.parseJsonBytes(json, string.concat(at, ".sigDeterministic"));
        require(q.sigDet.length == SLH_SIG_LENGTH, "vector: deterministic signature length");
        if (vm.keyExistsJson(json, string.concat(at, ".sigHedged"))) {
            q.sigHedged = vm.parseJsonBytes(json, string.concat(at, ".sigHedged"));
            require(q.sigHedged.length == SLH_SIG_LENGTH, "vector: hedged signature length");
        }
    }

    /// @notice The wrong-domain signatures of the file `name` ("pqa-negatives-n3-mask0001.json", ...).
    function loadNegatives(string memory name) internal view returns (PqNegative[] memory out) {
        string memory json = readPinned(name);
        uint256 count = vm.parseJsonUint(json, ".count");
        out = new PqNegative[](count);
        for (uint256 i = 0; i < count; i++) {
            string memory at = string.concat(".cases[", vm.toString(i), "]");
            PqNegative memory x = out[i];
            x.id = vm.parseJsonString(json, string.concat(at, ".id"));
            x.mode = vm.parseJsonString(json, string.concat(at, ".mode"));
            x.signed = vm.parseJsonBytes32(json, string.concat(at, ".signed"));
            x.pk = vm.parseJsonBytes32(json, string.concat(at, ".pk"));
            x.sig = vm.parseJsonBytes(json, string.concat(at, ".sig"));
            require(x.sig.length == SLH_SIG_LENGTH, "vector: negative signature length");
            if (vm.keyExistsJson(json, string.concat(at, ".family"))) {
                x.family = vm.parseJsonString(json, string.concat(at, ".family"));
                x.account = vm.parseJsonAddress(json, string.concat(at, ".account"));
                x.words = vm.parseJsonBytes32Array(json, string.concat(at, ".words"));
            }
        }
        assertFalse(vm.keyExistsJson(json, string.concat(".cases[", vm.toString(count), "]")), "vector: extra case");
    }

    /// @notice The negative named `id` of `list`; reverts when there is none.
    function negativeOf(PqNegative[] memory list, string memory id) internal pure returns (PqNegative memory) {
        for (uint256 i = 0; i < list.length; i++) {
            if (keccak256(bytes(list[i].id)) == keccak256(bytes(id))) return list[i];
        }
        revert(string.concat("negativeOf: no case ", id));
    }

    function strEq(string memory a, string memory b) internal pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }

    // ------------------------------------------------------------------------------------------------- births

    /// @notice THE source of the curve proofs of a birth: recomputes c and the account from b.h, then signs the
    /// birth digest of every slot with its key. The segment holds HashOpening || BirthCurveProofs only.
    /// @dev One place to change when the digest of the curve votes changes. b.h must already hold the PQ vector.
    function bindCurveVotes(BBirth memory b) internal pure {
        b.c = commitmentOf(b.h);
        b.acct = cloneAddress(b.c);
        for (uint8 j = 0; j < b.n; j++) {
            if (b.keys[j].sk == 0) continue;
            b.proofs[j] = curveProof(b.keys[j], signBirth(b.keys[j], b.c, j, b.h.slotHashes[j]));
        }
        b.segment = rebuildSegment(b);
    }

    /// @notice The curve part of the birth of `v`: keys from the public seed, the opening with the vector's
    /// fingerprints, c, the account and the curve proofs. The segment still lacks BirthPqProofs.
    function curveBirth(PqCase memory v) internal pure returns (BBirth memory b) {
        b.n = v.n;
        for (uint256 j = 0; j < v.n; j++) {
            b.keys[j] = makeKey(v.kinds[j], uint256(keccak256(abi.encode(v.curveSeed, j))));
        }
        b.h = birthOpening(v.n, b.keys);
        // A fresh copy: the birth must not share the fingerprint array of the vector.
        b.h.keyIds = [v.keyIds[0], v.keyIds[1], v.keyIds[2], v.keyIds[3]];
        b.h.pqEpoch = v.pqEpoch;
        bindCurveVotes(b);
    }

    /// @notice The proofs of `v` as PqSigs, in increasing position, with the deterministic or the hedged signatures.
    function pqSigs(PqCase memory v, bool hedged) internal pure returns (EPqSig[] memory pq) {
        pq = new EPqSig[](v.pq.length);
        for (uint256 i = 0; i < v.pq.length; i++) {
            bytes memory sig = hedged ? v.pq[i].sigHedged : v.pq[i].sigDet;
            require(sig.length == SLH_SIG_LENGTH, "pqSigs: the vector has no such signature");
            pq[i] = EPqSig(v.pq[i].index, v.pq[i].pk, bytes.concat(sig));
        }
    }

    /// @notice b.segment = HashOpening || BirthCurveProofs || the given PqSigs (spec §5.6, lines 1310-1311).
    function setPq(BBirth memory b, EPqSig[] memory pq) internal pure {
        b.segment = bytes.concat(rebuildSegment(b), pqProofBytes(pq));
    }

    /// @notice The complete birth of `v` with real possession signatures.
    function pqBirth(PqCase memory v, bool hedged) internal pure returns (BBirth memory b) {
        b = curveBirth(v);
        setPq(b, pqSigs(v, hedged));
    }

    /// @notice A copy of `sig` with bit `bit` of byte `at` flipped.
    function flipBit(bytes memory sig, uint256 at, uint8 bit) internal pure returns (bytes memory out) {
        require(at < sig.length && bit < 8, "flipBit: out of range");
        out = bytes.concat(sig);
        out[at] = bytes1(uint8(out[at]) ^ uint8(1 << bit));
    }

    // ------------------------------------------------------------------------------------------- success checks

    /// @notice The state that step 8 leaves (spec §5.8, line 1475; §5.4, line 1254): STATE_SLOT =
    /// withCommitment(ANCHORED, c), PQ_ROOT_SLOT = the root of the opening, module slots zero, the clone runtime.
    function assertBornState(BBirth memory b, string memory label) internal view {
        assertEq(stateOf(b.acct), birthWord(b.c), string.concat(label, ": STATE_SLOT"));
        assertEq(pqRootOf(b.acct), rootOf(b.h), string.concat(label, ": PQ_ROOT_SLOT"));
        assertEq(moduleWordOf(b.acct), 0, string.concat(label, ": MODULE_SLOT"));
        assertEq(moduleHashOf(b.acct), bytes32(0), string.concat(label, ": MODULE_HASH_SLOT"));
        assertEq(keccak256(b.acct.code), keccak256(cloneRuntime(IMPL_ADDR)), string.concat(label, ": clone runtime"));
    }

    /// @notice Nothing of the birth exists: no anchor, no root.
    function assertUnbornState(address acct, string memory label) internal view {
        assertEq(stateOf(acct), 0, string.concat(label, ": STATE_SLOT written"));
        assertEq(pqRootOf(acct), bytes32(0), string.concat(label, ": PQ_ROOT_SLOT written"));
    }

    /// @notice Configured from the account with the opening of b, followed by n Discover(slotHash) logs in ascending
    /// slot order (spec §5.8, §7.10; n = 3 leaves slotHashes[3] = 0 with no Discover).
    function assertConfiguredOnly(Vm.Log[] memory logs, BBirth memory b, string memory label) internal pure {
        assertEq(logs.length, 1 + b.n, string.concat(label, ": Configured plus n Discover logs"));
        assertEq(logs[0].emitter, b.acct, string.concat(label, ": log emitter"));
        assertEq(logs[0].topics.length, 1, string.concat(label, ": Configured has no indexed field"));
        assertEq(logs[0].topics[0], PQA_CONFIGURED_TOPIC, string.concat(label, ": Configured topic"));
        assertEq(
            logs[0].data,
            abi.encode(b.n, b.h.slotHashes, b.h.pqEpoch, b.h.keyIds, b.h.salt),
            string.concat(label, ": Configured data")
        );
        bytes32 discoverTopic = keccak256("Discover(bytes32)");
        for (uint256 j = 0; j < b.n; j++) {
            assertEq(logs[1 + j].emitter, b.acct, string.concat(label, ": Discover emitter"));
            assertEq(logs[1 + j].topics.length, 2, string.concat(label, ": Discover topics length"));
            assertEq(logs[1 + j].topics[0], discoverTopic, string.concat(label, ": Discover topic0"));
            assertEq(logs[1 + j].topics[1], b.h.slotHashes[j], string.concat(label, ": Discover slotHash"));
            assertEq(logs[1 + j].data.length, 0, string.concat(label, ": Discover data empty"));
        }
    }

    /// @notice A native birth through GlauxEntry with no accountCallData and value `value` succeeds: the factory
    /// return is abi.encode(acct), the state is the one of step 8, the only log is Configured and the value is
    /// credited (spec §5.8, lines 1513-1530). A rejection fails the test and shows the revert data.
    function expectNativeBirth(BBirth memory b, uint256 value, string memory label) internal {
        if (ENTRY_ADDR.code.length == 0) installEntry();
        uint256 balance = b.acct.balance;
        vm.recordLogs();
        (bool ok, bytes memory ret) = ENTRY_ADDR.call{value: value}(entryCalldata(b.c, b.segment, ""));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        if (!ok) assertEq(ret, bytes(""), string.concat(label, ": native birth rejected, revert data"));
        assertTrue(ok, string.concat(label, ": native birth rejected with empty revert data"));
        assertEq(ret, abi.encode(b.acct), string.concat(label, ": Entry must return abi.encode(acct)"));
        assertBornState(b, label);
        assertConfiguredOnly(logs, b, label);
        assertEq(b.acct.balance, balance + value, string.concat(label, ": account balance"));
    }

    /// @notice The control of a negative: with the real verifier, the birth `b` succeeds through GlauxEntry. The
    /// EVM state is restored afterwards, so the negative starts from the same pre-state.
    function controlBorn(BBirth memory b, string memory label) internal {
        uint256 snapshot = vm.snapshotState();
        installRealSlhVerifier();
        expectNativeBirth(b, 0, string.concat(label, " [control]"));
        assertTrue(vm.revertToState(snapshot), "control: snapshot restore");
    }

    // ----------------------------------------------------------------------------------------- rejection checks

    /// @notice initialize called directly on the clone of b (created through Nick when absent) reverts with exactly
    /// `err`, with value 0 and value > 0; slots, code, balances unchanged and no log. No SSTORE runs in the storage
    /// of the account, not even one that the rejection undoes.
    /// @dev The stores are read through a StorageWindow, not from the state diff: a rejection may run real SLH-DSA
    /// verifications, and the state diff would hold one record for each SHA-256 call. PqaKitWindowEquivalence.t.sol
    /// pins that the window counts the same stores as countWrites(stateDiff, acct, true).
    function expectDirectRejected(BBirth memory b, bytes memory err, string memory label) internal {
        if (b.acct.code.length == 0) createClone(b.c);
        uint256 mark = StorageWindow.open();
        expectInitRejected(b.acct, initCalldata(b.segment), err, label);
        Vm.StorageAccess[] memory w = StorageWindow.read(mark);
        assertEq(StorageWindow.attemptedStoresOf(w, b.acct), 0, string.concat(label, ": write before rejection"));
    }

    /// @notice The native birth of b through GlauxEntry reverts with exactly `err` (value 0 and value > 0): the
    /// account keeps its code hash, slots and balance, the caller its balance, and no log is recorded. With an
    /// absent account nothing is created (spec §5.8, line 1537).
    function expectNativeRejected(BBirth memory b, bytes memory err, string memory label) internal {
        if (ENTRY_ADDR.code.length == 0) installEntry();
        bytes memory data = entryCalldata(b.c, b.segment, "");
        _nativeRejectOnce(b.acct, 0, data, err, label);
        _nativeRejectOnce(b.acct, REJECT_VALUE, data, err, string.concat(label, " [value > 0]"));
    }

    function _nativeRejectOnce(address acct, uint256 value, bytes memory data, bytes memory err, string memory label)
        private
    {
        uint256[4] memory slots = snapshotSlots(acct);
        bytes32 codeHash = acct.codehash;
        uint256 accountBalance = acct.balance;
        uint256 callerBalance = address(this).balance;
        vm.recordLogs();
        (bool ok, bytes memory ret) = ENTRY_ADDR.call{value: value}(data);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertFalse(ok, string.concat(label, ": native birth accepted"));
        assertEq(ret, err, string.concat(label, ": revert data"));
        assertEq(logs.length, 0, string.concat(label, ": log recorded"));
        assertSlotsUnchanged(acct, slots);
        assertEq(acct.codehash, codeHash, string.concat(label, ": account code changed"));
        assertEq(acct.balance, accountBalance, string.concat(label, ": account balance changed"));
        assertEq(address(this).balance, callerBalance, string.concat(label, ": caller balance changed"));
    }

    /// @notice Both paths of a rejected birth: direct initialize on the clone and the native path through Entry.
    /// The native path runs first, on the absent account, inside a snapshot.
    function expectBirthRejected(BBirth memory b, bytes memory err, string memory label) internal {
        uint256 snapshot = vm.snapshotState();
        expectNativeRejected(b, err, string.concat(label, " [native]"));
        assertTrue(vm.revertToState(snapshot), "rejection: snapshot restore");
        expectDirectRejected(b, err, string.concat(label, " [direct]"));
    }

    // ------------------------------------------------------------------------------------------- verifier trace

    /// @dev The fields of a recorded verifyPure(pk, ctx, m, sig) call.
    struct VerifyCall {
        bytes pk;
        bytes ctx;
        bytes m;
        bytes sig;
    }

    /// @notice The verifyPure calls that reached SLH_VERIFIER_ADDR in `a`, in order, reverted frames included.
    function verifierCalls(Vm.AccountAccess[] memory a) internal pure returns (VerifyCall[] memory out) {
        uint256 n;
        for (uint256 i = 0; i < a.length; i++) {
            if (_isVerifierCall(a[i])) n++;
        }
        out = new VerifyCall[](n);
        n = 0;
        for (uint256 i = 0; i < a.length; i++) {
            if (!_isVerifierCall(a[i])) continue;
            require(a[i].data.length >= 4 && bytes4(a[i].data) == ISlhVerifier.verifyPure.selector, "not verifyPure");
            (out[n].pk, out[n].ctx, out[n].m, out[n].sig) =
                abi.decode(tailFrom(a[i].data, 4), (bytes, bytes, bytes, bytes));
            n++;
        }
    }

    function _isVerifierCall(Vm.AccountAccess memory x) private pure returns (bool) {
        return x.account == SLH_VERIFIER_ADDR
            && (x.kind == VmSafe.AccountAccessKind.StaticCall || x.kind == VmSafe.AccountAccessKind.Call);
    }

    // ------------------------------------------------------------------------------------------------- ERC-4337

    /// @dev What one validateUserOp call did.
    struct PqaValidation {
        bool ok;
        uint256 validationData;
        uint256 gasUsed;
        Vm.Log[] logs;
    }

    /// @notice validateUserOp(op, userOpHash, 0) called by EntryPoint. The gas is the difference of gasleft() around
    /// the call: an upper estimate of the validation frame by a few hundred gas, enough against a limit of 500,000.
    function validateAsEntryPoint(address acct, PackedUserOperation memory op, bytes32 userOpHash)
        internal
        returns (PqaValidation memory r)
    {
        bytes memory data = abi.encodeCall(IGlauxAccount.validateUserOp, (op, userOpHash, 0));
        vm.recordLogs();
        vm.prank(ENTRYPOINT);
        uint256 before = gasleft();
        (bool ok, bytes memory ret) = acct.call(data);
        r.gasUsed = before - gasleft();
        r.logs = vm.getRecordedLogs();
        r.ok = ok;
        if (ok && ret.length == 32) r.validationData = abi.decode(ret, (uint256));
        else r.ok = false;
    }
}
