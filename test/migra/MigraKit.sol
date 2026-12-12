// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {ECert, EPqOpening, EPqSig, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {BBirth} from "../base/BirthKit.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {PqaKit, PqCase} from "../pqa/PqaKit.sol";
import {MigraVectorPins} from "./MigraVectorPins.sol";

/// @dev The account of the birth vector n4-mask0101 (fingerprints at positions 0 and 2, epoch 1) and what the three
/// signed MIGRA operations of test/vectors/migra need: the module pair, the three keys and the three vectors of the
/// chain. ids0 is the birth vector, ids1 swaps its two fingerprints (epoch 2), ids2 adds the new fingerprint at
/// position 1 (epoch 3).
struct MigraWorld {
    PqCase v;
    BBirth b;
    string json;
    address module;
    bytes32 moduleCodeHash;
    bytes32 pk0;
    bytes32 pk2;
    bytes32 pkNew;
    bytes32[4] ids0;
    bytes32[4] ids1;
    bytes32[4] ids2;
    bytes32 root0;
    bytes32 root1;
    bytes32 root2;
}

/// @dev A stand-in for the checks contract. It answers every call with the scripted bytes, as return data or as revert
/// data, and verifies nothing.
contract ScriptedChecks {
    bytes private answer;
    bool private reverts;

    function script(bytes calldata data, bool asRevert) external {
        answer = data;
        reverts = asRevert;
    }

    fallback() external {
        bytes memory data = answer;
        bool asRevert = reverts;
        assembly ("memory-safe") {
            if asRevert { revert(add(data, 32), mload(data)) }
            return(add(data, 32), mload(data))
        }
    }
}

/// @dev A stand-in for the cold runtime. It answers every call with `length` bytes whose first word is `first`, as
/// return data or as revert data. Its values are immutable: it gives the same answer when run by delegation.
contract ColdDouble {
    uint256 private immutable FIRST;
    uint256 private immutable LENGTH;
    bool private immutable REVERTS;

    constructor(uint256 first, uint256 length, bool reverts_) {
        FIRST = first;
        LENGTH = length;
        REVERTS = reverts_;
    }

    fallback() external {
        uint256 first = FIRST;
        uint256 length = LENGTH;
        bool asRevert = REVERTS;
        assembly ("memory-safe") {
            let p := mload(0x40)
            calldatacopy(p, calldatasize(), add(length, 32))
            mstore(p, first)
            if asRevert { revert(p, length) }
            return(p, length)
        }
    }
}

/// @notice Shared kit of the MIGRA conformance tests: the world of the signed vectors, the calldata of the three
/// operations, the digests, the reply of the checks contract computed from the specification, and the checks of a
/// success and of a refusal.
/// @dev Written from the specification: §5.6 (grammar of SEL_MIGRA, port 2 and its custody rule), §5.7 (domains),
/// §6.4, §6.5 and §7.8 (MIGRA). The signatures come from test/migra/gen/gen_migra_vectors.py; every digest, root and
/// calldata is rebuilt here, and a signature is used only after its recorded digest equals the one computed here.
abstract contract MigraKit is PqaKit {
    string internal constant MIGRA_BASE = "n4-mask0101";
    string internal constant MIGRA_VECTORS = "test/vectors/migra/migra-conformance.json";
    /// @dev checkMigra(uint256,bytes32,bytes32,bytes) (spec §5.6).
    bytes4 internal constant CHECK_MIGRA = 0xe1d5d0b5;
    /// @dev v0.6.0: word 0 reserved, root, module, moduleCodeHash, k, four records of five words (words 5..24), and
    /// word 25 = initPolicyHash. 26 words = 832 bytes.
    uint256 internal constant MIGRA_REPLY_WORDS = 26;
    uint256 internal constant MIGRA_REPLY_POLICY_WORD = 25;
    bytes32 internal constant MIGRATED_TOPIC = keccak256("Migrated(address,bytes32,bytes32)");
    bytes32 internal constant PQ_CHANGED_TOPIC = keccak256("PqChanged(uint32,bytes32[4])");
    bytes32 internal constant EMPTY_CODE_HASH = keccak256("");

    // -------------------------------------------------------------------------------------------------- world

    /// @notice The world of the signed vectors. Nothing is deployed: `born` gives birth to the account.
    function loadWorld() internal view returns (MigraWorld memory w) {
        w.v = loadCase(MIGRA_BASE);
        w.b = pqBirth(w.v, false);
        w.json = vm.readFile(MIGRA_VECTORS);
        assertEq(sha256(bytes(w.json)), MigraVectorPins.VECTORS_SHA256, "the MIGRA vectors differ from their pin");
        assertEq(vm.parseJsonString(w.json, ".base"), MIGRA_BASE, "world: base vector");
        assertEq(vm.parseJsonAddress(w.json, ".account"), w.v.account, "world: account");
        assertEq(vm.parseJsonUint(w.json, ".count"), MigraVectorPins.SIGNATURES, "world: signature count");
        assertEq(w.b.acct, w.v.account, "world: address from the public data");
        w.module = vm.parseJsonAddress(w.json, ".module");
        w.moduleCodeHash = vm.parseJsonBytes32(w.json, ".moduleCodeHash");
        w.pkNew = vm.parseJsonBytes32(w.json, ".newPk");

        require(w.v.pq.length == 2 && w.v.pq[0].index == 0 && w.v.pq[1].index == 2, "world: positions 0 and 2");
        w.pk0 = w.v.pq[0].pk;
        w.pk2 = w.v.pq[1].pk;
        bytes32 id0 = w.v.keyIds[0];
        bytes32 id2 = w.v.keyIds[2];
        bytes32 idNew = keccak256(abi.encodePacked(w.pkNew));
        assertEq(id0, keccak256(abi.encodePacked(w.pk0)), "world: fingerprint of position 0");
        assertEq(id2, keccak256(abi.encodePacked(w.pk2)), "world: fingerprint of position 2");
        assertEq(idNew, vm.parseJsonBytes32(w.json, ".newKeyId"), "world: new fingerprint");
        assertTrue(w.v.keyIds[1] == 0 && w.v.keyIds[3] == 0 && w.v.pqEpoch == 1, "world: birth vector");
        w.ids0 = [id0, bytes32(0), id2, bytes32(0)];
        w.ids1 = [id2, bytes32(0), id0, bytes32(0)];
        w.ids2 = [id2, idNew, id0, bytes32(0)];
        w.root0 = GlauxRef.pqRoot(1, w.ids0);
        w.root1 = GlauxRef.pqRoot(2, w.ids1);
        w.root2 = GlauxRef.pqRoot(3, w.ids2);
        assertEq(w.root0, w.v.pqRoot, "world: birth root");
    }

    /// @notice Gives birth to the account of `w` through GlauxEntry, with the real possession proofs.
    function born(MigraWorld memory w) internal {
        expectNativeBirth(w.b, 0, "birth of the MIGRA world");
    }

    // ------------------------------------------------------------------------------------------------ digests

    /// @dev Spec §5.7 (v0.6.0): wrap(MIGRA_TYPEHASH, pqRoot, module, moduleCodeHash, initPolicyHash = 0), with neither
    /// chainId nor expiry.
    function migraDigest(address account, bytes32 root, address module, bytes32 moduleCodeHash)
        internal
        pure
        returns (bytes32)
    {
        return migraDigest(account, root, module, moduleCodeHash, bytes32(0));
    }

    bytes32 internal constant V060_MIGRA_TYPEHASH =
        keccak256("GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)");

    /// @dev Spec §5.7 (v0.6.0): wrap(V060_MIGRA_TYPEHASH, pqRoot, module, moduleCodeHash, initPolicyHash).
    function migraDigest(address account, bytes32 root, address module, bytes32 moduleCodeHash, bytes32 initPolicyHash)
        internal
        pure
        returns (bytes32)
    {
        return
            wrapFor(account, keccak256(abi.encode(V060_MIGRA_TYPEHASH, root, module, moduleCodeHash, initPolicyHash)));
    }

    /// @dev Spec §5.7: wrap(PQCERT_TYPEHASH, oldPqRoot, newPqRoot).
    function certDigest(address account, bytes32 oldRoot, bytes32 newRoot) internal pure returns (bytes32) {
        return wrapFor(account, keccak256(abi.encode(PQCERT_TYPEHASH, oldRoot, newRoot)));
    }

    /// @dev Spec §5.7: wrap(PQCERTKEY_TYPEHASH, oldPqRoot, newPqRoot, index, subject).
    function certKeyDigest(address account, bytes32 oldRoot, bytes32 newRoot, uint8 index, bytes32 subject)
        internal
        pure
        returns (bytes32)
    {
        return wrapFor(account, keccak256(abi.encode(PQCERTKEY_TYPEHASH, oldRoot, newRoot, index, subject)));
    }

    // --------------------------------------------------------------------------------------------- signatures

    /// @notice Signature `i` of the vector file, after checking its name, its key and its digest against the
    /// values computed by the caller.
    function vectorSig(MigraWorld memory w, uint256 i, string memory id, bytes32 pk, bytes32 digest)
        internal
        pure
        returns (bytes memory sig)
    {
        string memory at = string.concat(".signatures[", vm.toString(i), "]");
        assertEq(vm.parseJsonString(w.json, string.concat(at, ".id")), id, "vectors: signature name");
        assertEq(vm.parseJsonBytes32(w.json, string.concat(at, ".pk")), pk, string.concat(id, ": key"));
        assertEq(
            vm.parseJsonBytes32(w.json, string.concat(at, ".digest")),
            digest,
            string.concat(id, ": the recorded digest differs from the one computed here")
        );
        sig = vm.parseJsonBytes(w.json, string.concat(at, ".sig"));
        require(sig.length == SLH_SIG_LENGTH, "vectors: signature length");
    }

    /// @dev A well-formed signature field that no key produced.
    function blankSig() internal pure returns (bytes memory) {
        return new bytes(SLH_SIG_LENGTH);
    }

    // ----------------------------------------------------------------------------------------------- calldata

    /// @notice SEL_MIGRA with no certificate in front: the opening of the birth vector, the module pair and the pair
    /// of positions 0 and 2 (spec §5.6).
    function plainMigra(MigraWorld memory w, address module, bytes32 moduleCodeHash, bytes memory a, bytes memory b)
        internal
        pure
        returns (bytes memory)
    {
        return GlauxEncoder.opMigra(
            new ECert[](0), EPqOpening(1, w.ids0), module, moduleCodeHash, EPqSig(0, w.pk0, a), EPqSig(2, w.pk2, b)
        );
    }

    /// @notice The signed operation plain.module of the vector file.
    function signedPlainModule(MigraWorld memory w) internal pure returns (bytes memory) {
        bytes32 d = migraDigest(w.b.acct, w.root0, w.module, w.moduleCodeHash);
        return plainMigra(
            w,
            w.module,
            w.moduleCodeHash,
            vectorSig(w, 0, "plain.module.a", w.pk0, d),
            vectorSig(w, 1, "plain.module.b", w.pk2, d)
        );
    }

    /// @notice The signed operation plain.none of the vector file: no module.
    function signedPlainNone(MigraWorld memory w) internal pure returns (bytes memory) {
        bytes32 d = migraDigest(w.b.acct, w.root0, address(0), bytes32(0));
        return plainMigra(
            w,
            address(0),
            bytes32(0),
            vectorSig(w, 2, "plain.none.a", w.pk0, d),
            vectorSig(w, 3, "plain.none.b", w.pk2, d)
        );
    }

    /// @notice SEL_MIGRA with two certificates in front (spec §5.6 and §6.3). The first swaps the two fingerprints:
    /// no new key, no proof. The second adds the new fingerprint at position 1, with its proof. The tail is signed by
    /// positions 1 and 2 of the final vector. `sigs`: pair of the first certificate, pair of the second, its proof,
    /// pair of the tail.
    function chainMigra(MigraWorld memory w, bytes[7] memory sigs) internal pure returns (bytes memory) {
        ECert[] memory certs = new ECert[](2);
        certs[0] = ECert(
            GlauxEncoder.pqOpening(EPqOpening(1, w.ids0)),
            w.ids1,
            EPqSig(0, w.pk0, sigs[0]),
            EPqSig(2, w.pk2, sigs[1]),
            new EPqSig[](0)
        );
        EPqSig[] memory proofs = new EPqSig[](1);
        proofs[0] = EPqSig(1, w.pkNew, sigs[4]);
        certs[1] = ECert(
            GlauxEncoder.pqOpening(EPqOpening(2, w.ids1)),
            w.ids2,
            EPqSig(0, w.pk2, sigs[2]),
            EPqSig(2, w.pk0, sigs[3]),
            proofs
        );
        return GlauxEncoder.opMigra(
            certs,
            EPqOpening(3, w.ids2),
            w.module,
            w.moduleCodeHash,
            EPqSig(1, w.pkNew, sigs[5]),
            EPqSig(2, w.pk0, sigs[6])
        );
    }

    /// @notice The seven signatures of the operation chain of the vector file.
    function chainSigs(MigraWorld memory w) internal pure returns (bytes[7] memory sigs) {
        address a = w.b.acct;
        bytes32 d0 = certDigest(a, w.root0, w.root1);
        bytes32 d1 = certDigest(a, w.root1, w.root2);
        bytes32 dTail = migraDigest(a, w.root2, w.module, w.moduleCodeHash);
        sigs[0] = vectorSig(w, 4, "chain.cert0.a", w.pk0, d0);
        sigs[1] = vectorSig(w, 5, "chain.cert0.b", w.pk2, d0);
        sigs[2] = vectorSig(w, 6, "chain.cert1.a", w.pk2, d1);
        sigs[3] = vectorSig(w, 7, "chain.cert1.b", w.pk0, d1);
        sigs[4] = vectorSig(w, 8, "chain.cert1.proof", w.pkNew, certKeyDigest(a, w.root1, w.root2, 1, w.ids2[1]));
        sigs[5] = vectorSig(w, 9, "chain.migra.a", w.pkNew, dTail);
        sigs[6] = vectorSig(w, 10, "chain.migra.b", w.pk0, dTail);
    }

    /// @notice Seven well-formed signature fields that no key produced.
    function blankSigs() internal pure returns (bytes[7] memory sigs) {
        for (uint256 i = 0; i < sigs.length; i++) {
            sigs[i] = blankSig();
        }
    }

    // -------------------------------------------------------------------------------- reply of the checks contract

    /// @notice The reply of port 2 (spec §5.6) with initPolicyHash = 0: see the overload with the policy word.
    function migraReply(
        bytes32 root,
        address module,
        bytes32 moduleCodeHash,
        uint256 k,
        uint32[4] memory epochs,
        bytes32[4][4] memory vectors
    ) internal pure returns (bytes memory) {
        return migraReply(root, module, moduleCodeHash, bytes32(0), k, epochs, vectors);
    }

    /// @notice The reply of port 2 (spec §5.6): the word 0, the final root, the module, its code hash, the number k
    /// of certificates, then four records (pqEpoch, keyIds[4]), the first k in the order of the certificates and the
    /// others zero, then the initPolicyHash (word 25). 26 words.
    function migraReply(
        bytes32 root,
        address module,
        bytes32 moduleCodeHash,
        bytes32 initPolicyHash,
        uint256 k,
        uint32[4] memory epochs,
        bytes32[4][4] memory vectors
    ) internal pure returns (bytes memory) {
        bytes32[MIGRA_REPLY_WORDS] memory words;
        words[MIGRA_REPLY_POLICY_WORD] = initPolicyHash;
        words[1] = root;
        words[2] = bytes32(uint256(uint160(module)));
        words[3] = moduleCodeHash;
        words[4] = bytes32(k);
        for (uint256 i = 0; i < 4; i++) {
            words[5 + 5 * i] = bytes32(uint256(epochs[i]));
            for (uint256 j = 0; j < 4; j++) {
                words[6 + 5 * i + j] = vectors[i][j];
            }
        }
        return abi.encodePacked(words);
    }

    /// @notice The reply to a plain operation: no certificate, so the final root is the stored one.
    function plainReply(MigraWorld memory w, address module, bytes32 moduleCodeHash)
        internal
        pure
        returns (bytes memory)
    {
        uint32[4] memory epochs;
        bytes32[4][4] memory vectors;
        return migraReply(w.root0, module, moduleCodeHash, 0, epochs, vectors);
    }

    /// @notice The reply to the operation chain: two records and the root of the last certificate.
    function chainReply(MigraWorld memory w) internal pure returns (bytes memory) {
        uint32[4] memory epochs = [uint32(2), 3, 0, 0];
        bytes32[4][4] memory vectors;
        vectors[0] = w.ids1;
        vectors[1] = w.ids2;
        return migraReply(w.root2, w.module, w.moduleCodeHash, 2, epochs, vectors);
    }

    /// @notice The canonical request of port 2 for the account calldata `data` (spec §5.6): the selector, then
    /// abi.encode(0, value of the root slot, 0, calldata from byte 4).
    function migraRequest(bytes32 storedRoot, bytes memory data) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(CHECK_MIGRA, uint256(0), storedRoot, bytes32(0), tailFrom(data, 4));
    }

    /// @notice `reply` with word `index` replaced by `value`.
    function withReplyWord(bytes memory reply, uint256 index, bytes32 value) internal pure returns (bytes memory out) {
        require(reply.length >= 32 * (index + 1), "withReplyWord: out of range");
        out = bytes.concat(reply);
        assembly ("memory-safe") {
            mstore(add(add(out, 32), mul(index, 32)), value)
        }
    }

    function replyWord(bytes memory reply, uint256 index) internal pure returns (bytes32 value) {
        require(reply.length >= 32 * (index + 1), "replyWord: out of range");
        assembly ("memory-safe") {
            value := mload(add(add(reply, 32), mul(index, 32)))
        }
    }

    // ------------------------------------------------------------------------------------------------ doubles

    /// @notice Replaces the checks contract by a scripted stand-in at the same address. The account and the cold
    /// runtime keep calling that address: their constructors ran before.
    function installScriptedChecks() internal returns (ScriptedChecks scripted) {
        vm.etch(CHECKS_ADDR, address(new ScriptedChecks()).code);
        scripted = ScriptedChecks(CHECKS_ADDR);
    }

    /// @notice Replaces the cold runtime by a stand-in that answers `length` bytes with first word `first`.
    function installColdDouble(uint256 first, uint256 length, bool asRevert) internal {
        vm.etch(COLD_ADDR, address(new ColdDouble(first, length, asRevert)).code);
    }

    // ------------------------------------------------------------------------------------------------- checks

    /// @notice The state that MIGRA leaves (spec §7.8 and §5.5): STATE_SLOT = the previous word with MODE_PQ, the
    /// root slot = `root`, MODULE_SLOT = (module, 1) or (0, 0), MODULE_HASH_SLOT = moduleCodeHash, and the same
    /// through the views.
    function assertMigrated(
        address acct,
        uint256[4] memory before,
        bytes32 root,
        address module,
        bytes32 moduleCodeHash,
        string memory label
    ) internal view {
        assertEq(before[0] & MODE_PQ, 0, string.concat(label, ": MODE_PQ was already set"));
        assertEq(stateOf(acct), before[0] | MODE_PQ, string.concat(label, ": STATE_SLOT"));
        assertEq(pqRootOf(acct), root, string.concat(label, ": PQ_ROOT_SLOT"));
        uint256 word = module == address(0) ? 0 : uint256(uint160(module)) | (uint256(1) << 160);
        assertEq(moduleWordOf(acct), word, string.concat(label, ": MODULE_SLOT"));
        assertEq(moduleHashOf(acct), moduleCodeHash, string.concat(label, ": MODULE_HASH_SLOT"));
        (address m, uint32 epoch, bytes32 hash) = IGlauxAccount(acct).module();
        assertEq(m, module, string.concat(label, ": module()"));
        assertEq(epoch, module == address(0) ? 0 : 1, string.concat(label, ": moduleEpoch"));
        assertEq(hash, moduleCodeHash, string.concat(label, ": moduleCodeHash"));
        assertEq(IGlauxAccount(acct).state(), before[0] | MODE_PQ, string.concat(label, ": state()"));
        assertEq(IGlauxAccount(acct).pqRoot(), root, string.concat(label, ": pqRoot()"));
    }

    /// @notice Log `i` is PqChanged(epoch, ids) from `acct` (spec §7.10).
    function assertPqChanged(Vm.Log memory log, address acct, uint32 epoch, bytes32[4] memory ids) internal pure {
        assertEq(log.emitter, acct, "PqChanged emitter");
        assertEq(log.topics.length, 1, "PqChanged has no indexed field");
        assertEq(log.topics[0], PQ_CHANGED_TOPIC, "PqChanged topic");
        assertEq(log.data, abi.encode(epoch, ids), "PqChanged data");
    }

    /// @notice Log `i` is Migrated(module, moduleCodeHash, initPolicyHash = 0) from `acct` (spec §7.10).
    function assertMigratedLog(Vm.Log memory log, address acct, address module, bytes32 moduleCodeHash) internal pure {
        assertMigratedLog(log, acct, module, moduleCodeHash, bytes32(0));
    }

    /// @notice Log `i` is Migrated(module, moduleCodeHash, initPolicyHash) from `acct` (spec §7.10, v0.6.0): the data
    /// are three words, 96 bytes.
    function assertMigratedLog(
        Vm.Log memory log,
        address acct,
        address module,
        bytes32 moduleCodeHash,
        bytes32 initPolicyHash
    ) internal pure {
        assertEq(log.emitter, acct, "Migrated emitter");
        assertEq(log.topics.length, 1, "Migrated has no indexed field");
        assertEq(log.topics[0], MIGRATED_TOPIC, "Migrated topic");
        assertEq(log.data, abi.encode(module, moduleCodeHash, initPolicyHash), "Migrated data");
    }

    /// @dev How many of the recorded writes target `slot`.
    function writesTo(bytes32[] memory writes, uint256 slot) internal pure returns (uint256 n) {
        for (uint256 i = 0; i < writes.length; i++) {
            if (uint256(writes[i]) == slot) n++;
        }
    }

    /// @notice `data` sent to `acct` by `sender` reverts with exactly `err`. No log is recorded, the four slots and
    /// the publication slot keep their values, and the account executed no SSTORE at all, reverted ones included.
    function expectRefused(address acct, address sender, bytes memory data, bytes memory err, string memory label)
        internal
    {
        uint256[4] memory slots = snapshotSlots(acct);
        uint256 published = publishedOf(acct);
        uint256 balance = acct.balance;
        vm.recordLogs();
        vm.record();
        vm.prank(sender);
        (bool ok, bytes memory ret) = acct.call(data);
        (, bytes32[] memory writes) = vm.accesses(acct);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertFalse(ok, string.concat(label, ": accepted"));
        assertEq(ret, err, string.concat(label, ": revert data"));
        assertEq(logs.length, 0, string.concat(label, ": log recorded"));
        assertEq(writes.length, 0, string.concat(label, ": the account executed a storage write"));
        assertSlotsUnchanged(acct, slots);
        assertEq(publishedOf(acct), published, string.concat(label, ": PUBLISHED_SLOT changed"));
        assertEq(acct.balance, balance, string.concat(label, ": balance changed"));
    }

    function expectRefused(address acct, bytes memory data, bytes memory err, string memory label) internal {
        expectRefused(acct, address(this), data, err, label);
    }
}
