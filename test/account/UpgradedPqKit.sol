// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {ECall, ECert, EPqOpening, EPqSig, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {RecordedSlhVerdicts} from "../base/fixtures/RecordedSlhVerdicts.sol";
import {IPureSlhVerifier} from "../base/fixtures/UpgradedMigraReferenceModule.sol";
import {UpgradedKit, UpgradedGuardModel} from "./UpgradedKit.sol";
import {UpgradedMigraSignatures} from "./UpgradedMigraSignatures.sol";

/// @dev One verification that a delivery must ask of the SLH verifier (spec §6.2): the key, the 32-byte digest and
/// the signature. The context is always empty.
struct SlhCheck {
    bytes32 pk;
    bytes32 digest;
    bytes sig;
}

/// @dev What the second delivery of some bytes left: its outcome, its returndata and one record for each call.
/// `verdicts` are the verdicts that the real verifier gave on the checks of the delivery, in their order.
struct Rehearsal {
    bool ok;
    bytes ret;
    Vm.AccountAccess[] calls;
    bool[] verdicts;
}

/// @notice Kit of the PQ management tests on an updated account (spec §8.1 point 4(a), §7.7, §7.8): one fixed
/// account with real SLH-DSA keys, the certificate chain and the MIGRA and pqSetModule messages signed for it, the
/// two worlds in which a candidate update module runs, and the module qualifier.
/// @dev The fixed account. Real signatures are produced off chain (see UpgradedMigraSignatures), so every signed
/// digest must be known before the test runs: the account is the clone created through the deployment proxy with
/// a constant salt, and its fingerprints are the hashes of five constant public keys. Its state is forced in
/// fixture: ANCHORED and ROTATED on, updateNonce 3, nonce 5, the anchor of the start vector. Real path: a birth with
/// the fingerprints of keys 0 and 1, two certificates, three curve changes and five spends.
/// The certificate chain. Vector k is the one left by the first k certificates: (0, 1, -, -) with epoch 3, then a
/// new fingerprint at position 2, one at position 3, the one at position 0 replaced by key 4, and positions 0 and
/// 1 swapped (a move, which carries no proof of possession).
/// Signatures. `_pqSig` is the single point where SLH-DSA signatures enter a test. It returns the real signature
/// of the table when the digest is there and a placeholder of the right length otherwise, counting the
/// placeholders: a positive that got one stays red until the real signature exists.
/// The model world. `useModelCore` puts the kit's reference model of the forwarding step (spec §5.10) at the
/// implementation address, behind the same clone: the account keeps its address, so the same signed bytes are
/// valid in both worlds, and every call reaches the module installed in MODULE_SLOT.
/// Events. A log recorded by Forge may belong to a frame that was undone, so no test of this kit takes a recorded
/// log as an event of the account: the receipt harness (test/account/receipt) delivers the same signed bytes to a
/// local node and reads the committed events of MIGRA, of pqSetModule and of the fallback spend from the receipt.
/// Here a recording of logs can only show that none was emitted.
/// Two deliveries. A delivery that verifies SLH-DSA signatures on the real verifier is never recorded call by
/// call: one verification calls the SHA-256 precompile about two thousand times. What it stores and reads is
/// taken from the storage-access recorder (`deliverRecording`), and its outcome, returndata and post-state are
/// the ones of the test. The shape of its calls (delegations, their targets and payloads, the verifications asked
/// of the verifier, in order and with their four arguments) is taken from a second delivery of the same bytes
/// from the same pre-state (`rehearse`), in which only the verifier is replaced, by a stand-in that repeats the
/// verdicts of the real one. The second delivery says nothing about logs, gas or what a frame left.
abstract contract UpgradedPqKit is UpgradedKit {
    bytes32 internal constant FIXED_SALT = keccak256("glaux.test.pq.fixedAccount");
    address internal constant FIXED_ACCOUNT = 0x6dc269e11c18e91b7118D68b262CBA034A6F6baf;
    /// @dev Epoch of the update module on the updated copy: seven updates already applied.
    uint32 internal constant UPDATE_EPOCH = 7;
    /// @dev Epoch of the start vector of the fixed account.
    uint32 internal constant START_PQ_EPOCH = 3;
    /// @dev Balance of the fixed account.
    uint256 internal constant FIXED_BALANCE = 10 ether;

    /// @dev Two addresses with constant code, used as PQ scheme pairs whose code hash is known off chain. Each
    /// returns one word, 1 or 2.
    address internal constant PROBE_SCHEME = address(uint160(0xE001));
    address internal constant SECOND_PROBE_SCHEME = address(uint160(0xE002));
    /// @dev Where the real verifier stands while RecordedSlhVerdicts answers at SLH_VERIFIER_ADDR.
    address internal constant REAL_SLH_ADDR = address(uint160(0xA0F4));
    bytes internal constant PROBE_SCHEME_CODE = hex"600160005260206000f3";
    bytes internal constant SECOND_PROBE_SCHEME_CODE = hex"600260005260206000f3";
    bytes32 internal constant PROBE_SCHEME_HASH = keccak256(hex"600160005260206000f3");
    bytes4 private constant CLASSIFY = bytes4(keccak256("classify(uint256,bytes32,bytes32,bytes)"));
    bytes32 internal constant SECOND_PROBE_SCHEME_HASH = keccak256(hex"600260005260206000f3");

    bytes32 internal constant PQCERT_TYPEHASH = keccak256("GlauxPqCert(bytes32 oldPqRoot,bytes32 newPqRoot)");
    bytes32 internal constant PQCERTKEY_TYPEHASH =
        keccak256("GlauxPqCertKey(bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 subject)");
    bytes32 internal constant MIGRA_TYPEHASH =
        keccak256("GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash)");
    bytes32 internal constant PQMODULE_TYPEHASH =
        keccak256("GlauxPqModule(bytes32 pqRoot,uint32 moduleEpoch,address module,bytes32 moduleCodeHash)");

    uint256 internal constant PQ_SIG_BYTES = 7889;

    /// @dev Gas given to each of the two deliveries of the same bytes, so that both run under the same budget.
    uint256 internal constant DELIVERY_GAS = 100_000_000;

    /// @dev Entry of the reference PQ scheme module and the type of its spend digest.
    bytes4 internal constant SEL_SCHEME_SPEND = bytes4(keccak256("glaux.test.pqSchemeSpend"));
    bytes32 internal constant SCHEME_SPEND_TYPEHASH = keccak256(
        "GlauxTestPqSchemeSpend(bytes32 pqRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)"
    );
    uint40 internal constant SPEND_VALID_UNTIL = type(uint40).max;

    /// @dev Fixtures that another step of the plan delivers: the reference PQ scheme module and the module that
    /// is update module and PQ scheme at once. They are read by artifact name.
    string internal constant SCHEME_ARTIFACT = "PqSchemeReferenceModule.sol:PqSchemeReferenceModule";
    string internal constant DUAL_ROLE_ARTIFACT = "DualRoleReferenceModule.sol:DualRoleReferenceModule";

    // Defects that the module qualifier reports, one bit each.
    uint256 internal constant QD_OUTCOME = 1 << 0;
    uint256 internal constant QD_STATE = 1 << 1;
    uint256 internal constant QD_ROOT_VALUE = 1 << 2;
    uint256 internal constant QD_ROOT_WRITES = 1 << 3;
    uint256 internal constant QD_UPDATE_WRITTEN = 1 << 4;
    uint256 internal constant QD_UPDATE_VALUE = 1 << 5;
    uint256 internal constant QD_SCHEME_VALUE = 1 << 6;
    uint256 internal constant QD_SCHEME_WRITES = 1 << 7;
    uint256 internal constant QD_REPLAY = 1 << 8;
    uint256 internal constant QD_TRAIL = 1 << 9;
    uint256 internal constant QD_ORDER = 1 << 10;
    uint256 internal constant QD_STRAY = 1 << 11;
    uint256 internal constant QD_SET_MODULE = 1 << 13;
    uint256 internal constant QD_SIGNATURE = 1 << 14;

    /// @dev Placeholder signatures issued by `_pqSig` since the last state snapshot was taken or restored.
    uint256 internal placeholders;

    // ------------------------------------------------------------------------------------------------- keys

    function pqKey(uint256 keyNo) internal pure returns (bytes32) {
        if (keyNo == 0) return UpgradedMigraSignatures.KEY_0;
        if (keyNo == 1) return UpgradedMigraSignatures.KEY_1;
        if (keyNo == 2) return UpgradedMigraSignatures.KEY_2;
        if (keyNo == 3) return UpgradedMigraSignatures.KEY_3;
        require(keyNo == 4, "pqKey: five test keys");
        return UpgradedMigraSignatures.KEY_4;
    }

    /// @dev The fingerprint of a key: keccak256 of its 32 bytes (spec §6.2).
    function keyIdOf(uint256 keyNo) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(pqKey(keyNo)));
    }

    /// @dev The test key whose fingerprint stands at `position` of chain vector `k`, if any.
    function holderOf(uint256 k, uint256 position) internal pure returns (bool present, uint256 keyNo) {
        require(k <= 4 && position <= 3, "holderOf: chain of four certificates");
        if (position == 0) return (true, k < 3 ? 0 : (k == 3 ? 4 : 1));
        if (position == 1) return (true, k < 4 ? 1 : 4);
        if (position == 2) return (k >= 1, 2);
        return (k >= 2, 3);
    }

    /// @notice The PQ vector left by the first `k` certificates of the chain, with its epoch.
    function chainVector(uint256 k) internal pure returns (EPqOpening memory v) {
        v.pqEpoch = START_PQ_EPOCH + uint32(k);
        for (uint256 position = 0; position < 4; position++) {
            (bool present, uint256 keyNo) = holderOf(k, position);
            if (present) v.keyIds[position] = keyIdOf(keyNo);
        }
    }

    function chainRoot(uint256 k) internal pure returns (bytes32) {
        EPqOpening memory v = chainVector(k);
        return GlauxRef.pqRoot(v.pqEpoch, v.keyIds);
    }

    // ---------------------------------------------------------------------------------------------- digests

    /// @dev Certificate family (spec §5.7): no chainId, no expiry.
    function certDigest(address acct, bytes32 oldRoot, bytes32 newRoot) internal pure returns (bytes32) {
        return wrapFor(acct, keccak256(abi.encode(PQCERT_TYPEHASH, oldRoot, newRoot)));
    }

    /// @dev Possession of a new fingerprint inside a certificate (spec §5.7).
    function certKeyDigest(address acct, bytes32 oldRoot, bytes32 newRoot, uint8 index, bytes32 subject)
        internal
        pure
        returns (bytes32)
    {
        return wrapFor(acct, keccak256(abi.encode(PQCERTKEY_TYPEHASH, oldRoot, newRoot, index, subject)));
    }

    /// @dev MIGRA family (spec §5.7): no chainId, no expiry.
    function migraDigest(address acct, bytes32 root, address module, bytes32 codeHash) internal pure returns (bytes32) {
        return wrapFor(acct, keccak256(abi.encode(MIGRA_TYPEHASH, root, module, codeHash)));
    }

    /// @dev PQ module family (spec §5.7): `epoch` is the epoch that the change installs.
    function pqModuleDigest(address acct, bytes32 root, uint32 epoch, address module, bytes32 codeHash)
        internal
        pure
        returns (bytes32)
    {
        return wrapFor(acct, keccak256(abi.encode(PQMODULE_TYPEHASH, root, epoch, module, codeHash)));
    }

    // ------------------------------------------------------------------------------------------- signatures

    /// @dev The tables of real signatures that this test consults. A test with its own table overrides it.
    function realSignature(bytes32 pk, bytes32 digest) internal pure virtual returns (bytes memory) {
        return UpgradedMigraSignatures.find(pk, digest);
    }

    /// @notice A leg of a PqPair or a proof of possession: position `index`, test key `keyNo`, on `digest`.
    /// @dev The single point where SLH-DSA signatures enter. Real when the table has it; otherwise random bytes of
    /// the right length, counted in `placeholders`.
    function _pqSig(uint8 index, uint256 keyNo, bytes32 digest) internal returns (EPqSig memory s) {
        s.index = index;
        s.pk = pqKey(keyNo);
        s.sig = realSignature(s.pk, digest);
        if (s.sig.length == 0) {
            s.sig = randBytes(GlauxEncoder.SLH_SIG_BYTES);
            placeholders++;
        }
    }

    /// @notice A leg that no key signed: random key and random bytes. For negatives only.
    function unsignedLeg(uint8 index) internal returns (EPqSig memory s) {
        s.index = index;
        s.pk = nextWord();
        s.sig = randBytes(GlauxEncoder.SLH_SIG_BYTES);
    }

    /// @notice The PqPair of chain vector `k` on `digest`: positions 0 and 1, each signed by its holder.
    function chainPair(uint256 k, bytes32 digest) internal returns (EPqSig memory a, EPqSig memory b) {
        (, uint256 first) = holderOf(k, 0);
        (, uint256 second) = holderOf(k, 1);
        a = _pqSig(0, first, digest);
        b = _pqSig(1, second, digest);
    }

    /// @notice A copy of `sig` with one bit flipped in the middle.
    function spoiled(bytes memory sig) internal pure returns (bytes memory out) {
        out = bytes.concat(sig);
        out[sig.length / 2] ^= 0x01;
    }

    // --------------------------------------------------------------------------------------------- messages

    /// @notice Certificate `i` of the chain for `acct`: it opens vector i and leaves vector i + 1, with the PqPair
    /// of positions 0 and 1 and the proof of possession of the fingerprint that is new, if one is.
    function chainCert(address acct, uint256 i) internal returns (ECert memory c) {
        require(i < 4, "chainCert: four certificates");
        EPqOpening memory v = chainVector(i);
        EPqOpening memory w = chainVector(i + 1);
        bytes32 oldRoot = GlauxRef.pqRoot(v.pqEpoch, v.keyIds);
        bytes32 newRoot = GlauxRef.pqRoot(w.pqEpoch, w.keyIds);
        c.opening = GlauxEncoder.pqOpening(v);
        c.newKeyIds = w.keyIds;
        (c.a, c.b) = chainPair(i, certDigest(acct, oldRoot, newRoot));
        if (i == 3) {
            c.proofs = new EPqSig[](0);
            return c;
        }
        uint8 position = i == 0 ? 2 : (i == 1 ? 3 : 0);
        (, uint256 keyNo) = holderOf(i + 1, position);
        c.proofs = new EPqSig[](1);
        c.proofs[0] = _pqSig(position, keyNo, certKeyDigest(acct, oldRoot, newRoot, position, w.keyIds[position]));
    }

    function chainCerts(address acct, uint256 k) internal returns (ECert[] memory certs) {
        certs = new ECert[](k);
        for (uint256 i = 0; i < k; i++) {
            certs[i] = chainCert(acct, i);
        }
    }

    /// @notice SEL_MIGRA for `acct`: the first `k` certificates of the chain, then the tail on vector k with the
    /// signed pair (`module`, `codeHash`).
    function migraCalldata(address acct, uint256 k, address module, bytes32 codeHash) internal returns (bytes memory) {
        ECert[] memory certs = chainCerts(acct, k);
        (EPqSig memory a, EPqSig memory b) = chainPair(k, migraDigest(acct, chainRoot(k), module, codeHash));
        return GlauxEncoder.opMigraLegacy52(certs, chainVector(k), module, codeHash, a, b);
    }

    /// @notice SEL_PQ_MODULE for `acct` on chain vector `k`: the pair (`module`, `codeHash`) installed with
    /// `nextEpoch`.
    function pqModuleCalldata(address acct, uint256 k, uint32 nextEpoch, address module, bytes32 codeHash)
        internal
        returns (bytes memory)
    {
        bytes32 d = pqModuleDigest(acct, chainRoot(k), nextEpoch, module, codeHash);
        (EPqSig memory a, EPqSig memory b) = chainPair(k, d);
        return GlauxEncoder.opPqModuleLegacy52(chainVector(k), module, codeHash, a, b);
    }

    /// @notice The payload for the reference PQ scheme module: its selector, validUntil, the PqOpening of the
    /// start vector, the PqPair of positions 0 and 1 on its spend digest, and one call that pays 1 ether to
    /// RECIPIENT.
    /// @dev The digest binds the account, the anchor, the chain, `nonce`, the expiry and the calls. With
    /// `oneVote` the second leg is spoiled.
    function schemeSpend(address acct, uint64 nonce, bool oneVote) internal returns (bytes memory) {
        (EPqSig memory a, EPqSig memory b) = chainPair(0, schemeSpendDigest(acct, chainRoot(0), nonce));
        if (oneVote) b.sig = spoiled(b.sig);
        return schemeSpendWith(chainVector(0), a, b);
    }

    /// @notice The calls of every spend that this kit signs: one call that pays 1 ether to RECIPIENT.
    function signedCalls() internal pure returns (ECall[] memory cs) {
        cs = new ECall[](1);
        cs[0] = ECall(RECIPIENT, 1 ether, 50_000, "");
    }

    /// @notice The spend digest of the reference PQ scheme module for `acct` on the anchor `root` at `nonce`.
    function schemeSpendDigest(address acct, bytes32 root, uint64 nonce) internal view returns (bytes32) {
        bytes32 callsHash = GlauxRef.callsHash(signedCalls());
        return wrapFor(
            acct, keccak256(abi.encode(SCHEME_SPEND_TYPEHASH, root, block.chainid, nonce, SPEND_VALID_UNTIL, callsHash))
        );
    }

    /// @notice The payload for the reference PQ scheme module with the opening `v` and the two legs as given.
    function schemeSpendWith(EPqOpening memory v, EPqSig memory a, EPqSig memory b)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(
            SEL_SCHEME_SPEND,
            SPEND_VALID_UNTIL,
            GlauxEncoder.pqOpening(v),
            GlauxEncoder.pqPair(a, b),
            GlauxEncoder.calls(signedCalls())
        );
    }

    /// @notice The runtime of a fixture read by artifact name, so that a test compiles before the fixture exists.
    /// @dev A distinct message tells a missing artifact from the red cause of the test.
    function fixtureRuntime(string memory name) internal view returns (bytes memory code) {
        try vm.getDeployedCode(name) returns (bytes memory found) {
            code = found;
        } catch {
            revert(string.concat("artifact missing, delivered with the reference PQ scheme modules: ", name));
        }
        require(code.length != 0, string.concat("artifact without runtime: ", name));
    }

    // ----------------------------------------------------------------------------------------------- worlds

    /// @notice The fixed account, as a copy that was never updated: UPGRADED and MODE_PQ off, no module pair.
    function fixedAccount() internal returns (address acct) {
        acct = createClone(FIXED_SALT);
        assertEq(acct, FIXED_ACCOUNT, "fixed account: address differs from the one the signatures bind");
        setWord(acct, fixedStateWord());
        vm.store(acct, bytes32(PQ_ROOT_SLOT), chainRoot(0));
        vm.deal(acct, FIXED_BALANCE);
    }

    /// @notice The state word of the fixed account: ANCHORED and ROTATED on, updateNonce 3, nonce 5.
    function fixedStateWord() internal pure returns (uint256) {
        uint256 commitment = uint256(keccak256("glaux.test.pq.commitment")) & COMMITMENT_FIELD;
        return ANCHORED | ROTATED | commitment | (uint256(3) << 40) | 5;
    }

    /// @notice The constructor arguments of the implementation of the test world.
    /// @dev The base fixture passes the same three addresses (spec §5.1). The receipt runner builds its world from the words
    /// of this kit, and UpgradedReceiptWorldTest requires that these arguments rebuild the implementation that
    /// the Forge world holds: a change of the constructor fails there, not on the local node.
    function implConstructorArgs() internal pure returns (bytes memory) {
        return abi.encode(P256_SOFT_ADDR, COLD_ADDR, CHECKS_ADDR);
    }

    function checksConstructorArgs() internal pure returns (bytes memory) {
        return abi.encode(P256_SOFT_ADDR, SLH_VERIFIER_ADDR);
    }

    function coldConstructorArgs() internal pure returns (bytes memory) {
        return abi.encode(P256_SOFT_ADDR, CHECKS_ADDR);
    }

    /// @notice The constructor arguments of the model core of `useModelCore`.
    function modelConstructorArgs() internal pure returns (bytes memory) {
        return abi.encode(GUARD_MASK, true);
    }

    /// @notice Step `step` of the four pqSetModule in a row on the start vector: install the first probe scheme,
    /// replace it with the second one, remove it, install the first one again. The scheme epoch of step i is
    /// i + 1: the removal raises it too (spec §7.8).
    function rotationPair(uint256 step) internal pure returns (uint32 epoch, address scheme, bytes32 codeHash) {
        require(step < 4, "rotationPair: four steps");
        epoch = uint32(step) + 1;
        if (step == 2) return (epoch, address(0), bytes32(0));
        if (step == 1) return (epoch, SECOND_PROBE_SCHEME, SECOND_PROBE_SCHEME_HASH);
        return (epoch, PROBE_SCHEME, PROBE_SCHEME_HASH);
    }

    /// @notice Turns a copy into an updated one: UPGRADED on and `updateModule` installed with UPDATE_EPOCH.
    /// @dev Forced in fixture. Real path: seven updates delivered at the update point of spec §8.1 point 5.
    function forceUpdated(address acct, address updateModule) internal {
        setWord(acct, stateOf(acct) | UPGRADED);
        installModule(acct, updateModule, UPDATE_EPOCH);
    }

    /// @notice Places the SLH-DSA verifier of the repository at the address that the implementation was built with.
    function installSlhVerifier() internal {
        deployCodeTo("GlauxSlhVerifier.sol:GlauxSlhVerifier", SLH_VERIFIER_ADDR);
        vm.label(SLH_VERIFIER_ADDR, "SlhVerifier");
    }

    /// @notice Puts the constant code of the two probe schemes at their addresses.
    function installProbeSchemes() internal {
        vm.etch(PROBE_SCHEME, PROBE_SCHEME_CODE);
        vm.etch(SECOND_PROBE_SCHEME, SECOND_PROBE_SCHEME_CODE);
        assertEq(PROBE_SCHEME.codehash, PROBE_SCHEME_HASH, "probe scheme code hash");
        assertEq(SECOND_PROBE_SCHEME.codehash, SECOND_PROBE_SCHEME_HASH, "second probe scheme code hash");
    }

    /// @notice Replaces the implementation behind every clone with the reference model of the forwarding step.
    function useModelCore() internal {
        vm.etch(IMPL_ADDR, address(new UpgradedGuardModel(GUARD_MASK, true)).code);
    }

    /// @notice Moves the real verifier aside and puts the stand-in that repeats recorded verdicts in its place.
    function useRecordedVerdicts() internal {
        deployCodeTo("GlauxSlhVerifier.sol:GlauxSlhVerifier", REAL_SLH_ADDR);
        vm.etch(SLH_VERIFIER_ADDR, address(new RecordedSlhVerdicts(REAL_SLH_ADDR)).code);
    }

    // ------------------------------------------------------------------------------------- the two deliveries

    /// @notice Calls `acct` from this contract with exactly DELIVERY_GAS.
    /// @dev The EVM forwards at most 63/64 of the gas left, without an error: the require keeps the budget exact.
    function deliver(address acct, uint256 value, bytes memory data) internal returns (bool ok, bytes memory ret) {
        require(gasleft() > DELIVERY_GAS + DELIVERY_GAS / 32, "deliver: gas left below the fixed budget");
        (ok, ret) = acct.call{value: value, gas: DELIVERY_GAS}(data);
    }

    /// @notice Delivers `data` once, on the verifier in place, under the storage-access recorder; returns the
    /// outcome and the slots of the storage of `acct` that were read and stored, one entry for each access, in
    /// order, by any frame, also when the frame is undone later.
    /// @dev The recorder lists a slot among the reads also when it is stored: the read list is used only to
    /// require that a slot was not accessed at all (`accessesTo`), or that it was read where nothing stores it.
    /// The lists are cut at their lengths before the call, so they are right whether vm.record empties them or
    /// goes on from them.
    function deliverRecording(address acct, uint256 value, bytes memory data)
        internal
        returns (bool ok, bytes memory ret, bytes32[] memory reads, bytes32[] memory writes)
    {
        vm.record();
        (uint256 readMark, uint256 writeMark) = accessMark(acct);
        (ok, ret) = deliver(acct, value, data);
        (reads, writes) = vm.accesses(acct);
        vm.stopRecord();
        reads = listFrom(reads, readMark);
        writes = listFrom(writes, writeMark);
    }

    /// @dev Drains stale entries if `vm.accesses` clears on read, or returns the prefix length if it retains them.
    function accessMark(address acct) internal returns (uint256 readMark, uint256 writeMark) {
        vm.accesses(acct);
        (bytes32[] memory r, bytes32[] memory w) = vm.accesses(acct);
        readMark = r.length;
        writeMark = w.length;
    }

    /// @dev The entries of an access list from position `mark` on.
    function listFrom(bytes32[] memory list, uint256 mark) internal pure returns (bytes32[] memory tail) {
        tail = new bytes32[](list.length - mark);
        for (uint256 i = 0; i < tail.length; i++) {
            tail[i] = list[mark + i];
        }
    }

    /// @dev Accesses to `slot`, read or store, in the two lists of `deliverRecording`. Zero means no access.
    function accessesTo(bytes32[] memory reads, bytes32[] memory writes, uint256 slot) internal pure returns (uint256) {
        return storesTo(reads, slot) + storesTo(writes, slot);
    }

    function slhCheck(EPqSig memory s, bytes32 d) internal pure returns (SlhCheck memory c) {
        c.pk = s.pk;
        c.digest = d;
        c.sig = s.sig;
    }

    /// @notice The two verifications of a PqPair on `d`, in the order of spec §6.2: first leg, then second leg.
    function pairChecks(EPqSig memory a, EPqSig memory b, bytes32 d) internal pure returns (SlhCheck[] memory checks) {
        checks = new SlhCheck[](2);
        checks[0] = slhCheck(a, d);
        checks[1] = slhCheck(b, d);
    }

    /// @notice The verifications of `migraCalldata(acct, k, module, codeHash)`, in the order of spec §7.7 and
    /// §7.8: for each certificate its PqPair and then its proofs of possession by rising position, then the final
    /// PqPair.
    function migraChecks(address acct, uint256 k, address module, bytes32 codeHash)
        internal
        returns (SlhCheck[] memory checks)
    {
        checks = new SlhCheck[](2 + 2 * k + (k < 3 ? k : 3));
        uint256 at;
        for (uint256 i = 0; i < k; i++) {
            ECert memory c = chainCert(acct, i);
            bytes32 oldRoot = chainRoot(i);
            bytes32 newRoot = chainRoot(i + 1);
            bytes32 d = certDigest(acct, oldRoot, newRoot);
            checks[at++] = slhCheck(c.a, d);
            checks[at++] = slhCheck(c.b, d);
            for (uint256 j = 0; j < c.proofs.length; j++) {
                uint8 position = c.proofs[j].index;
                d = certKeyDigest(acct, oldRoot, newRoot, position, c.newKeyIds[position]);
                checks[at++] = slhCheck(c.proofs[j], d);
            }
        }
        bytes32 last = migraDigest(acct, chainRoot(k), module, codeHash);
        (EPqSig memory a, EPqSig memory b) = chainPair(k, last);
        checks[at++] = slhCheck(a, last);
        checks[at++] = slhCheck(b, last);
        require(at == checks.length, "migraChecks: count");
    }

    /// @notice The calldata of the verification `c` at the verifier: verifyPure on the key, the empty context, the
    /// 32 bytes of the digest and the signature (spec §6.1, §6.2).
    function verifierInput(SlhCheck memory c) internal pure returns (bytes memory) {
        return abi.encodeCall(
            IPureSlhVerifier.verifyPure, (abi.encodePacked(c.pk), bytes(""), abi.encodePacked(c.digest), c.sig)
        );
    }

    /// @notice The second delivery of `data`: from the current state, with the same caller, value and gas, on the
    /// stand-in that repeats the verdict of the real verifier on each of `checks`. The state is restored at the
    /// end, the verifier included.
    /// @dev The real verifier gives its verdicts before the recorded window opens, positive or negative. Inside
    /// the window no SLH-DSA verification runs: the verifier is the stand-in, and a verification outside `checks`
    /// makes it revert. Use the result for the shape of the calls and their counts only.
    function rehearse(address acct, uint256 value, bytes memory data, SlhCheck[] memory checks)
        internal
        returns (Rehearsal memory r)
    {
        uint256 pre = vm.snapshotState();
        useRecordedVerdicts();
        RecordedSlhVerdicts verdicts = RecordedSlhVerdicts(SLH_VERIFIER_ADDR);
        r.verdicts = new bool[](checks.length);
        for (uint256 i = 0; i < checks.length; i++) {
            SlhCheck memory c = checks[i];
            r.verdicts[i] = verdicts.record(abi.encodePacked(c.pk), "", abi.encodePacked(c.digest), c.sig);
        }
        // No SLH: the verifier of this window is the stand-in.
        startDiff();
        (r.ok, r.ret) = deliver(acct, value, data);
        r.calls = stopDiff();
        assertTrue(vm.revertToStateAndDelete(pre), "rehearsal: snapshot");
    }

    /// @notice The two deliveries stored the same slots of `acct` the same number of times: `stores` is the store
    /// list of the delivery on the real verifier, `r` the delivery on the stand-in. Stores of frames undone later
    /// count in both.
    /// @dev A check that the two deliveries ran the same way, not a count of its own: the stand-in keeps its
    /// verdicts in the storage of the verifier address, never in the account.
    function expectSameStores(Rehearsal memory r, address acct, bytes32[] memory stores, string memory tag)
        internal
        pure
    {
        assertEq(countWrites(r.calls, acct, true), stores.length, string.concat(tag, ": stores, the two deliveries"));
        for (uint256 i = 0; i < stores.length; i++) {
            uint256 slot = uint256(stores[i]);
            assertEq(
                slotWrites(r.calls, acct, slot),
                storesTo(stores, slot),
                string.concat(tag, ": stores to one slot, the two deliveries")
            );
        }
    }

    /// @notice Every storage slot accessed in `acct` during the rehearsal appears in `reads` of the real delivery,
    /// with at least one observed access: positive control on `reads` in the same call (VM-ACCESSES-1).
    function expectObservedReads(Rehearsal memory r, address acct, bytes32[] memory reads, string memory tag)
        internal
        pure
    {
        uint256 checked;
        for (uint256 i = 0; i < r.calls.length; i++) {
            Vm.StorageAccess[] memory s = r.calls[i].storageAccesses;
            for (uint256 j = 0; j < s.length; j++) {
                if (s[j].account != acct) continue;
                assertGe(
                    storesTo(reads, uint256(s[j].slot)),
                    1,
                    string.concat(tag, ": slot accessed in rehearsal missing from reads")
                );
                checked++;
            }
        }
        assertGt(checked, 0, string.concat(tag, ": positive control, no observed account access"));
    }

    /// @notice Every check of the rehearsal got a positive verdict from the real verifier.
    function expectAllAccepted(Rehearsal memory r, string memory tag) internal pure {
        for (uint256 i = 0; i < r.verdicts.length; i++) {
            assertTrue(r.verdicts[i], string.concat(tag, ": the real verifier refused signature ", vm.toString(i)));
        }
    }

    /// @notice The calls recorded at the verifier address are exactly `checks`, in order: each one a STATICCALL
    /// with the selector and the four arguments of its check. A call that is missing, added, moved or different
    /// in one byte fails, also when it was made by a frame that was undone.
    /// @dev Records that are no call are skipped: the resumption of the verifier frame after its own sub-call, and
    /// the reads of the balance or of the code of the verifier address.
    function expectVerifierSequence(Vm.AccountAccess[] memory calls, SlhCheck[] memory checks, string memory tag)
        internal
        pure
    {
        uint256 next;
        for (uint256 i = 0; i < calls.length; i++) {
            if (calls[i].account != SLH_VERIFIER_ADDR) continue;
            VmSafe.AccountAccessKind kind = calls[i].kind;
            // Resume, Balance, Extcodesize, Extcodehash and Extcodecopy follow the calls and the creations in the
            // list of kinds.
            if (uint8(kind) >= uint8(VmSafe.AccountAccessKind.Resume)) continue;
            string memory at = string.concat(tag, ": verification ", vm.toString(next));
            assertTrue(kind == VmSafe.AccountAccessKind.StaticCall, string.concat(at, ": not a STATICCALL"));
            assertLt(next, checks.length, string.concat(at, ": beyond the expected ones"));
            bytes memory expected = verifierInput(checks[next]);
            assertEq(keccak256(calls[i].data), keccak256(expected), string.concat(at, ": selector or arguments"));
            next++;
        }
        assertEq(next, checks.length, string.concat(tag, ": verifications asked of the verifier"));
    }

    /// @notice Records the verdict of the real verifier on the leg `s` and the digest `d`, which must be positive.
    function recordVerdict(EPqSig memory s, bytes32 d) internal {
        RecordedSlhVerdicts verdicts = RecordedSlhVerdicts(SLH_VERIFIER_ADDR);
        bool ok = verdicts.record(abi.encodePacked(s.pk), "", abi.encodePacked(d), s.sig);
        assertTrue(ok, "the real verifier refused a signature of the table");
    }

    /// @notice Rehearses the MIGRA of `migraCalldata(acct, k, module, codeHash)` from the current state and
    /// restores that state, the verifier included.
    /// @dev The second delivery of `rehearse`, on the verdicts of `migraChecks`.
    function rehearseMigra(address acct, bytes memory data, uint256 k, address module, bytes32 codeHash)
        internal
        returns (bool completed, Vm.AccountAccess[] memory calls)
    {
        Rehearsal memory r = rehearse(acct, 0, data, migraChecks(acct, k, module, codeHash));
        expectAllAccepted(r, "rehearsal");
        completed = r.ok && r.ret.length == 0;
        calls = r.calls;
    }

    // -------------------------------------------------------------------------------------------- store list
    //
    // The stores of a call are read from the storage-access recorder (vm.record): one entry for each SSTORE
    // executed in the storage of the account, by any frame, also when the value does not change, also when the
    // slot was stored before and also when the frame is undone later. A state diff gives the same count
    // (slotWrites), but it also returns one record for each call of every frame, and one SLH-DSA verification
    // calls the SHA-256 precompile about two thousand times: around a call that verifies signatures it puts
    // megabytes in the memory of the test for each signature, and memory is paid with the square of its size. The
    // store list holds one word for each store to the account, whatever the verifier does. UpgradedMigraTest
    // records the same calls with both and requires equal counts.

    /// @notice Opens the store list of `acct` and returns the mark that `storesSince` needs.
    /// @dev The mark is the length of the list at this point, so the count is right whether vm.record empties the
    /// list or goes on from it.
    function markStores(address acct) internal returns (uint256 mark) {
        vm.record();
        (, bytes32[] memory stored) = vm.accesses(acct);
        mark = stored.length;
    }

    /// @notice The slots of the storage of `acct` stored since `mark`, one entry for each SSTORE.
    function storesSince(address acct, uint256 mark) internal returns (bytes32[] memory stores) {
        (, bytes32[] memory stored) = vm.accesses(acct);
        vm.stopRecord();
        stores = new bytes32[](stored.length - mark);
        for (uint256 i = 0; i < stores.length; i++) {
            stores[i] = stored[mark + i];
        }
    }

    /// @dev Stores to `slot` in a store list.
    function storesTo(bytes32[] memory stores, uint256 slot) internal pure returns (uint256 n) {
        for (uint256 i = 0; i < stores.length; i++) {
            if (uint256(stores[i]) == slot) n++;
        }
    }

    /// @notice Calls `acct` with `data` and no value; returns the outcome and the store list of the call.
    function callListingStores(address acct, bytes memory data)
        internal
        returns (bool ok, bytes memory ret, bytes32[] memory stores)
    {
        uint256 mark = markStores(acct);
        (ok, ret) = callRaw(acct, 0, data);
        stores = storesSince(acct, mark);
    }

    // -------------------------------------------------------------------------------------- module qualifier
    //
    // The qualifier runs a candidate update module through the forwarding step, in the model world, on the fixed
    // account forced updated, and compares what the module leaves and writes with spec §8.1 point 4(a). It reports
    // defects; it asserts nothing, so the same run serves the reference module (no defect) and each mutant (its own
    // defect). Writes are counted on the store list, over every frame of the forwarded call, also when the stored
    // value does not change: in the model world the core writes nothing, so every write is the module's.

    /// @notice Builds the model world with `module` installed as the update module of the fixed account, runs the
    /// probes and returns the defects found.
    function qualifyUpdateModule(address module) internal returns (uint256 defects) {
        address acct = fixedAccount();
        installSlhVerifier();
        installProbeSchemes();
        useModelCore();
        forceUpdated(acct, module);

        bytes memory nullMigra = migraCalldata(acct, 0, address(0), bytes32(0));
        bytes memory schemeMigra = migraCalldata(acct, 0, PROBE_SCHEME, PROBE_SCHEME_HASH);
        bytes memory rootMigra = migraCalldata(acct, 1, address(0), bytes32(0));
        bytes memory setModule = pqModuleCalldata(acct, 0, 1, PROBE_SCHEME, PROBE_SCHEME_HASH);
        assertEq(placeholders, 0, "qualifier: a probe has no real signature");
        uint256 world = vm.snapshotState();

        // MIGRA with the null pair, its replay, then pqSetModule on the migrated account.
        uint256 first = _probeMigra(acct, nullMigra, 0, address(0), bytes32(0));
        defects |= first;
        if (first & QD_OUTCOME == 0) {
            defects |= _probeRefused(acct, nullMigra, errBadState(), QD_REPLAY);
            defects |= _probeSetModule(acct, setModule);
        }

        // MIGRA with a non-null pair: the scheme is installed with epoch 1, by one write to each slot.
        assertTrue(vm.revertToState(world), "qualifier: snapshot");
        defects |= _probeMigra(acct, schemeMigra, 0, PROBE_SCHEME, PROBE_SCHEME_HASH);

        // MIGRA after one certificate: the anchor is written once.
        assertTrue(vm.revertToState(world), "qualifier: snapshot");
        defects |= _probeMigra(acct, rootMigra, 1, address(0), bytes32(0));

        // One more proof of possession after the end.
        assertTrue(vm.revertToState(world), "qualifier: snapshot");
        bytes memory trailed = abi.encodePacked(nullMigra, GlauxEncoder.pqSig(unsignedLeg(2)));
        defects |= _probeRefused(acct, trailed, errBadEncoding(), QD_TRAIL);

        // The two legs in falling order, and the same leg twice.
        assertTrue(vm.revertToState(world), "qualifier: snapshot");
        defects |= _probeRefused(acct, _reorderedMigra(acct, 1, 0), errBadAuth(), QD_ORDER);
        assertTrue(vm.revertToState(world), "qualifier: snapshot");
        defects |= _probeRefused(acct, _reorderedMigra(acct, 0, 0), errBadAuth(), QD_ORDER);

        // Calls that are neither MIGRA nor pqSetModule write none of the five slots.
        assertTrue(vm.revertToState(world), "qualifier: snapshot");
        defects |= _probeStray(acct, abi.encodePacked(SEL_SPEND, randBytes(77)));
        defects |= _probeStray(acct, abi.encodePacked(SEL_PQ_CERT, randBytes(77)));
        defects |= _probeStray(acct, abi.encodePacked(UNKNOWN_SEL, randBytes(33)));

        // The ERC-1271 check in a zero-value CALL stores nothing, emits nothing and moves no value. It is the one
        // probe read from a state diff, and it comes last.
        assertTrue(vm.revertToState(world), "qualifier: snapshot");
        defects |= _probeSignature(acct);
    }

    /// @dev MIGRA with the null pair on the start vector, its two legs taken from positions `first` and `second`
    /// with their real signatures.
    function _reorderedMigra(address acct, uint8 first, uint8 second) private returns (bytes memory) {
        bytes32 d = migraDigest(acct, chainRoot(0), address(0), bytes32(0));
        EPqSig memory a = _pqSig(first, first, d);
        EPqSig memory b = _pqSig(second, second, d);
        return GlauxEncoder.opMigraLegacy52(new ECert[](0), chainVector(0), address(0), bytes32(0), a, b);
    }

    /// @dev Outcome, returndata and account stores from one probe call.
    struct ProbeRun {
        bool ok;
        bytes ret;
        bytes32[] stores;
    }

    function _probeCall(address acct, bytes memory data) private returns (ProbeRun memory run) {
        (run.ok, run.ret, run.stores) = callListingStores(acct, data);
    }

    /// @dev One MIGRA of the probes: `data` carries the first `k` certificates of the chain and the signed pair
    /// (`scheme`, `schemeHash`).
    function _probeMigra(address acct, bytes memory data, uint256 k, address scheme, bytes32 schemeHash)
        private
        returns (uint256 d)
    {
        uint256[4] memory before = snapshotSlots(acct);
        ProbeRun memory run = _probeCall(acct, data);
        if (!run.ok || run.ret.length != 0) return QD_OUTCOME;
        d = _migraSlotDefects(acct, run.stores, before, chainRoot(k), k == 0 ? 0 : 1);
        d |= _migraSchemeDefects(acct, run.stores, scheme, schemeHash);
    }

    /// @dev State word, anchor and destination pair after a MIGRA that succeeded.
    function _migraSlotDefects(
        address acct,
        bytes32[] memory stores,
        uint256[4] memory before,
        bytes32 finalRoot,
        uint256 rootWrites
    ) private view returns (uint256 d) {
        if (stateOf(acct) != (before[0] | MODE_PQ)) d |= QD_STATE;
        if (pqRootOf(acct) != finalRoot) d |= QD_ROOT_VALUE;
        if (storesTo(stores, PQ_ROOT_SLOT) != rootWrites) d |= QD_ROOT_WRITES;
        if (storesTo(stores, MODULE_SLOT) + storesTo(stores, MODULE_HASH_SLOT) != 0) d |= QD_UPDATE_WRITTEN;
        if (moduleWordOf(acct) != before[2] || uint256(moduleHashOf(acct)) != before[3]) d |= QD_UPDATE_VALUE;
    }

    /// @dev The PQ scheme slots after a MIGRA that succeeded: the signed pair with epoch 1, or zero and zero, and
    /// never one slot stored without the other.
    function _migraSchemeDefects(address acct, bytes32[] memory stores, address scheme, bytes32 schemeHash)
        private
        view
        returns (uint256 d)
    {
        uint256 schemeWord = scheme == address(0) ? 0 : uint256(uint160(scheme)) | (uint256(1) << 160);
        if (pqSchemeOf(acct) != schemeWord || pqSchemeHashOf(acct) != schemeHash) d |= QD_SCHEME_VALUE;
        uint256 schemeWrites = storesTo(stores, PQ_SCHEME_SLOT);
        uint256 hashWrites = storesTo(stores, PQ_SCHEME_HASH_SLOT);
        if (schemeWrites != hashWrites || schemeWrites > 1) d |= QD_SCHEME_WRITES;
        if (scheme != address(0) && schemeWrites != 1) d |= QD_SCHEME_WRITES;
    }

    function _probeRefused(address acct, bytes memory data, bytes memory expected, uint256 defect)
        private
        returns (uint256)
    {
        uint256[4] memory slots = snapshotSlots(acct);
        uint256 scheme = pqSchemeOf(acct);
        bytes32 schemeHash = pqSchemeHashOf(acct);
        (bool ok, bytes memory ret) = callRaw(acct, 0, data);
        if (ok || keccak256(ret) != keccak256(expected)) return defect;
        uint256[4] memory left = snapshotSlots(acct);
        for (uint256 i = 0; i < 4; i++) {
            if (left[i] != slots[i]) return defect;
        }
        if (pqSchemeOf(acct) != scheme || pqSchemeHashOf(acct) != schemeHash) return defect;
        return 0;
    }

    function _probeSetModule(address acct, bytes memory data) private returns (uint256) {
        uint256[4] memory slots = snapshotSlots(acct);
        ProbeRun memory run = _probeCall(acct, data);
        if (!run.ok || run.ret.length != 0) return QD_SET_MODULE;
        uint256[4] memory left = snapshotSlots(acct);
        for (uint256 i = 0; i < 4; i++) {
            if (left[i] != slots[i]) return QD_SET_MODULE;
        }
        bytes32[] memory s = run.stores;
        uint256 forbidden = storesTo(s, STATE_SLOT) + storesTo(s, PQ_ROOT_SLOT);
        forbidden += storesTo(s, MODULE_SLOT) + storesTo(s, MODULE_HASH_SLOT);
        if (forbidden != 0) return QD_SET_MODULE;
        if (storesTo(s, PQ_SCHEME_SLOT) != 1 || storesTo(s, PQ_SCHEME_HASH_SLOT) != 1) return QD_SET_MODULE;
        if (pqSchemeOf(acct) != (uint256(uint160(PROBE_SCHEME)) | (uint256(1) << 160))) return QD_SET_MODULE;
        if (pqSchemeHashOf(acct) != PROBE_SCHEME_HASH) return QD_SET_MODULE;
        return 0;
    }

    function _probeStray(address acct, bytes memory data) private returns (uint256) {
        (,, bytes32[] memory s) = callListingStores(acct, data);
        uint256 writes = storesTo(s, PQ_ROOT_SLOT) + storesTo(s, MODULE_SLOT) + storesTo(s, MODULE_HASH_SLOT);
        writes += storesTo(s, PQ_SCHEME_SLOT) + storesTo(s, PQ_SCHEME_HASH_SLOT);
        return writes == 0 ? 0 : QD_STRAY;
    }

    /// @dev The ERC-1271 check forwarded to the module in a CALL with no value (spec §8.1): whatever the module
    /// answers, no frame of the call stores in the account (a store of the value already held counts), emits a
    /// log or makes a CALL with value. The account holds one wei, so that a payment could succeed.
    /// A CALL with value shows only as a call record, so this probe reads a state diff. The diff has one record
    /// for each call of the check and of nothing else: the qualifier runs it after every probe that verifies
    /// signatures.
    /// No SLH: the modules that the qualifier runs do not call the verifier on the ERC-1271 check, and the
    /// signature sent is one byte.
    function _probeSignature(address acct) private returns (uint256) {
        if (acct.balance == 0) vm.deal(acct, 1);
        bytes memory data = abi.encodeCall(IGlauxAccount.isValidSignature, (bytes32(uint256(1)), hex"00"));
        vm.recordLogs();
        startDiff();
        callRaw(acct, 0, data);
        Vm.AccountAccess[] memory a = stopDiff();
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 valueCalls;
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i].kind == VmSafe.AccountAccessKind.Call && a[i].value != 0) valueCalls++;
        }
        bool quiet = countWrites(a, acct, true) == 0 && logs.length == 0 && valueCalls == 0;
        return quiet ? 0 : QD_SIGNATURE;
    }

    /// @dev The tag 0x01 route classifies once in R; a missing or unknown tag never reaches R (spec §8.1).
    function expectTransportRoute(Vm.AccountAccess[] memory a, bool classified, address scheme, string memory tag)
        internal
        pure
    {
        expectCoreDelegations(a, 1, classified ? 1 : 0, tag);
        expectColdChecks(a, classified ? CLASSIFY : bytes4(0), tag);
        uint256 schemeCalls = scheme == address(0) ? 0 : 1;
        assertEq(delegateCallsTo(a, scheme), schemeCalls, string.concat(tag, ": scheme delegations"));
        uint256 coreDepth;
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i].kind != VmSafe.AccountAccessKind.DelegateCall) continue;
            address target = a[i].account;
            if (target == IMPL_ADDR) coreDepth = a[i].depth;
            // Descendants of a module are qualified separately from the account dispatch (spec §8.1).
            if (schemeCalls != 0 && coreDepth != 0 && a[i].depth > coreDepth + 1) continue;
            assertTrue(
                target == IMPL_ADDR || target == COLD_ADDR || target == scheme,
                string.concat(tag, ": unexpected delegation target")
            );
        }
    }
}
