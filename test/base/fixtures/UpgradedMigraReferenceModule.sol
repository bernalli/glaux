// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {GlauxCodec} from "../../../src/lib/GlauxCodec.sol";

/// @dev The pure SLH-DSA-SHA2-128s entry point that the module calls, with an empty context.
interface IPureSlhVerifier {
    function verifyPure(bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig)
        external
        view
        returns (bool);
}

/// @notice Reference update module for the PQ management of an updated account (spec §8.1 point 4(a), §7.7, §7.8):
/// MIGRA and pqSetModule as the update module must execute them once UPGRADED is on.
/// @dev A test fixture written from the spec text, not a deployable module: it offers only SEL_MIGRA and
/// SEL_PQ_MODULE and reverts with empty data on every other call. It runs by DELEGATECALL in the storage of the
/// account, so every slot below is a slot of the account and address(this) is the account.
/// MIGRA (spec §8.1 point 4(a), §7.8): ANCHORED on, LOCK and MODE_PQ off; the leading certificates of §7.7 in
/// order, each on the root left by the one before; the final PqOpening on the resulting root; validModulePair and a
/// PqPair on the signed `module` and `moduleCodeHash`, without chainId. The commit turns MODE_PQ on, writes the
/// anchor only when a certificate changed it, and installs the signed pair as the PQ scheme: (module, 1) and its
/// code hash, or zero and zero for the null pair. It never writes MODULE_SLOT or MODULE_HASH_SLOT.
/// pqSetModule (spec §8.1 point 4(a), §7.8): ANCHORED, MODE_PQ and UPGRADED on, LOCK off; the epoch is read from
/// PQ_SCHEME_SLOT and Overflow precedes the sum, also for a removal; only PQ_SCHEME_SLOT and PQ_SCHEME_HASH_SLOT
/// are written.
/// Parsing uses the element parsers of GlauxCodec, one element at a time, so that each semantic check keeps the
/// place that the pseudocode of §7.7 and §7.8 gives it. Signatures are verified by calling the SLH verifier
/// directly: conditions (1) to (4) of the PqPair predicate (spec §6.2) come before any call to it, a false verdict
/// is BadAuth() and a verifier that does not answer one ABI boolean is BadState().
/// The internal steps are virtual so that the mutants of the module qualifier can break one obligation each.
contract UpgradedMigraReferenceModule {
    uint256 internal constant STATE_SLOT = uint256(keccak256("glaux.account.state")) - 1;
    uint256 internal constant PQ_ROOT_SLOT = uint256(keccak256("glaux.account.pqRoot")) - 1;
    uint256 internal constant MODULE_SLOT = uint256(keccak256("glaux.account.module")) - 1;
    uint256 internal constant MODULE_HASH_SLOT = uint256(keccak256("glaux.account.moduleHash")) - 1;
    uint256 internal constant PQ_SCHEME_SLOT = uint256(keccak256("glaux.account.pqScheme")) - 1;
    uint256 internal constant PQ_SCHEME_HASH_SLOT = uint256(keccak256("glaux.account.pqSchemeHash")) - 1;

    uint256 internal constant MODE_PQ = 1 << 56;
    uint256 internal constant LOCK = 1 << 57;
    uint256 internal constant UPGRADED = 1 << 59;
    uint256 internal constant ANCHORED = 1 << 60;
    uint256 internal constant EPOCH_MAX = 2 ** 32 - 1;
    uint256 internal constant PQ_SIG_BYTES = 7889;

    bytes4 internal constant SEL_MIGRA = bytes4(keccak256("glaux.migra"));
    bytes4 internal constant SEL_PQ_MODULE = bytes4(keccak256("glaux.pqSetModule"));

    bytes32 internal constant PQCERT_TYPEHASH = keccak256("GlauxPqCert(bytes32 oldPqRoot,bytes32 newPqRoot)");
    bytes32 internal constant PQCERTKEY_TYPEHASH =
        keccak256("GlauxPqCertKey(bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 subject)");
    bytes32 internal constant MIGRA_TYPEHASH =
        keccak256("GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash)");
    bytes32 internal constant PQMODULE_TYPEHASH =
        keccak256("GlauxPqModule(bytes32 pqRoot,uint32 moduleEpoch,address module,bytes32 moduleCodeHash)");

    address internal immutable SLH_VERIFIER;

    event PqChanged(uint32 pqEpoch, bytes32[4] keyIds);
    event Migrated(address module, bytes32 moduleCodeHash);
    event ModuleChanged(uint32 moduleEpoch, address module, bytes32 moduleCodeHash);

    error BadState();
    error BadEncoding();
    error BadConfig();
    error BadAuth();
    error Overflow();

    constructor(address slhVerifier) {
        SLH_VERIFIER = slhVerifier;
    }

    fallback() external payable {
        if (msg.data.length >= 4) {
            bytes4 selector = bytes4(msg.data[:4]);
            if (selector == SEL_MIGRA) {
                _migra();
                return;
            }
            if (selector == SEL_PQ_MODULE) {
                _pqSetModule();
                return;
            }
        }
        _other();
    }

    // ------------------------------------------------------------------------------------------------- MIGRA

    function _migra() internal {
        uint256 limit = msg.data.length;
        uint256 st = _load(STATE_SLOT);
        _requireMigraState(st);
        bytes32 anchor = bytes32(_load(PQ_ROOT_SLOT));
        uint256 k = GlauxCodec.kMigra(4, limit);
        uint256 p = 5;
        bytes32 root = anchor;
        for (uint256 i; i < k; ++i) {
            (root, p) = _certificate(root, p, limit);
        }
        (address module, bytes32 codeHash) = _migraTail(root, p, limit);
        _commitMigra(st, root != anchor, root, module, codeHash);
        _announceMigrated(module, codeHash);
    }

    /// @dev One leading certificate (spec §7.7, the MIGRA prefix: PqOpening, no curve commitment). Returns the root
    /// that it leaves and the offset of what follows.
    function _certificate(bytes32 root, uint256 p, uint256 limit) internal returns (bytes32 newRoot, uint256 end) {
        GlauxCodec.PqOpening memory old = GlauxCodec.pqOpening(p, limit);
        if (old.pqRoot != root || root == 0) revert BadConfig();
        bytes32[4] memory ids;
        (ids, end) = GlauxCodec.keyIds(old.end, limit);
        _requireVector(ids);
        if (old.pqEpoch == EPOCH_MAX) revert Overflow();
        uint32 nextEpoch = old.pqEpoch + 1;
        newRoot = keccak256(abi.encodePacked(uint8(0x12), nextEpoch, ids[0], ids[1], ids[2], ids[3]));
        GlauxCodec.PqPair memory pair = GlauxCodec.pqPair(end, limit);
        _requirePair(_wrap(keccak256(abi.encode(PQCERT_TYPEHASH, root, newRoot))), old.keyIds, pair, limit);
        end = pair.end;
        for (uint8 j; j < 4; ++j) {
            if (!_isNew(old.keyIds, ids[j])) continue;
            GlauxCodec.PqSig memory proof = GlauxCodec.pqProof(end, limit, j);
            if (keccak256(abi.encodePacked(proof.pk)) != ids[j]) revert BadAuth();
            bytes32 d = _wrap(keccak256(abi.encode(PQCERTKEY_TYPEHASH, root, newRoot, j, ids[j])));
            if (!_slhVerify(proof, d, limit)) revert BadAuth();
            end = proof.end;
        }
        _announcePqChanged(nextEpoch, ids);
    }

    /// @dev The tail of MIGRA (spec §7.8): the PqOpening on the root in scene, then module, moduleCodeHash and the
    /// PqPair, the exact end, validModulePair and the PqPair predicate on the MIGRA digest.
    function _migraTail(bytes32 root, uint256 p, uint256 limit)
        internal
        view
        returns (address module, bytes32 codeHash)
    {
        GlauxCodec.PqOpening memory opening = GlauxCodec.pqOpening(p, limit);
        if (opening.pqRoot != root || root == 0) revert BadConfig();
        module = GlauxCodec.b20(opening.end, limit);
        codeHash = GlauxCodec.b32(opening.end + 20, limit);
        GlauxCodec.PqPair memory pair = GlauxCodec.pqPair(opening.end + 52, limit);
        _requireEnd(pair.end, limit);
        _requireModulePair(module, codeHash);
        bytes32 d = _wrap(keccak256(abi.encode(MIGRA_TYPEHASH, root, module, codeHash)));
        _requirePair(d, opening.keyIds, pair, limit);
    }

    /// @dev The commit of MIGRA on an updated account (spec §8.1 point 4(a)).
    function _commitMigra(uint256 st, bool rootChanged, bytes32 root, address module, bytes32 codeHash)
        internal
        virtual
    {
        _store(STATE_SLOT, st | MODE_PQ);
        if (rootChanged) _store(PQ_ROOT_SLOT, uint256(root));
        _store(PQ_SCHEME_SLOT, _schemeWord(module, module == address(0) ? 0 : 1));
        _store(PQ_SCHEME_HASH_SLOT, uint256(codeHash));
    }

    function _requireMigraState(uint256 st) internal view virtual {
        if (st & (ANCHORED | LOCK | MODE_PQ) != ANCHORED) revert BadState();
    }

    /// @dev The events of MIGRA (spec §7.8, §7.10): PqChanged when a leading certificate is accepted, Migrated
    /// after the commit, both emitted by the frame that executes MIGRA. Virtual so that a mutant of the module
    /// qualifier can emit them in another order or from a frame that is undone.
    function _announcePqChanged(uint32 pqEpoch, bytes32[4] memory keyIds) internal virtual {
        emit PqChanged(pqEpoch, keyIds);
    }

    function _announceMigrated(address module, bytes32 codeHash) internal virtual {
        emit Migrated(module, codeHash);
    }

    // ------------------------------------------------------------------------------------------- pqSetModule

    function _pqSetModule() internal {
        uint256 limit = msg.data.length;
        uint256 st = _load(STATE_SLOT);
        if (st & (ANCHORED | MODE_PQ | UPGRADED | LOCK) != (ANCHORED | MODE_PQ | UPGRADED)) revert BadState();
        GlauxCodec.PqOpening memory opening = GlauxCodec.pqOpening(4, limit);
        address module = GlauxCodec.b20(opening.end, limit);
        bytes32 codeHash = GlauxCodec.b32(opening.end + 20, limit);
        GlauxCodec.PqPair memory pair = GlauxCodec.pqPair(opening.end + 52, limit);
        _requireEnd(pair.end, limit);
        bytes32 root = bytes32(_load(PQ_ROOT_SLOT));
        if (opening.pqRoot != root || root == 0) revert BadConfig();
        _requireModulePair(module, codeHash);
        uint256 epoch = uint32(_load(PQ_SCHEME_SLOT) >> 160);
        if (epoch == EPOCH_MAX) revert Overflow();
        uint32 nextEpoch = uint32(epoch + 1);
        bytes32 d = _wrap(keccak256(abi.encode(PQMODULE_TYPEHASH, root, nextEpoch, module, codeHash)));
        _requirePair(d, opening.keyIds, pair, limit);
        _store(PQ_SCHEME_SLOT, _schemeWord(module, nextEpoch));
        _store(PQ_SCHEME_HASH_SLOT, uint256(codeHash));
        emit ModuleChanged(nextEpoch, module, codeHash);
    }

    // ------------------------------------------------------------------------------------------ shared steps

    /// @dev A call that is neither MIGRA nor pqSetModule: outside this fixture, empty revert.
    function _other() internal virtual {
        assembly ("memory-safe") {
            revert(0, 0)
        }
    }

    /// @dev Each operation consumes the calldata exactly (spec §5.6). Declared view, like the next step, only so
    /// that a mutant can choose its behaviour from an immutable.
    function _requireEnd(uint256 end, uint256 limit) internal view virtual {
        if (end != limit) revert BadEncoding();
    }

    /// @dev Conditions (1) and (3) of the PqPair predicate (spec §6.2): rising positions, distinct fingerprints.
    function _pairShapeOk(uint8 a, uint8 b, bytes32 idA, bytes32 idB) internal view virtual returns (bool) {
        return a < b && idA != idB;
    }

    /// @dev The PqPair predicate of spec §6.2 on the vector of the opening already checked against the root.
    function _requirePair(bytes32 d, bytes32[4] memory keyIds, GlauxCodec.PqPair memory pair, uint256 limit)
        internal
        view
    {
        bytes32 idA = keyIds[pair.a.index];
        bytes32 idB = keyIds[pair.b.index];
        if (idA == 0 || idB == 0) revert BadAuth();
        if (!_pairShapeOk(pair.a.index, pair.b.index, idA, idB)) revert BadAuth();
        if (keccak256(abi.encodePacked(pair.a.pk)) != idA) revert BadAuth();
        if (keccak256(abi.encodePacked(pair.b.pk)) != idB) revert BadAuth();
        if (!_slhVerify(pair.a, d, limit)) revert BadAuth();
        if (!_slhVerify(pair.b, d, limit)) revert BadAuth();
    }

    /// @dev Pure SLH-DSA-SHA2-128s on the 32-byte digest, empty context (spec §6.1).
    function _slhVerify(GlauxCodec.PqSig memory s, bytes32 d, uint256 limit) internal view returns (bool) {
        address verifier = SLH_VERIFIER;
        if (verifier.code.length == 0) revert BadState();
        bytes memory input = abi.encodeCall(
            IPureSlhVerifier.verifyPure,
            (abi.encodePacked(s.pk), "", abi.encodePacked(d), GlauxCodec.bytesAt(s.sig, limit))
        );
        (bool ok, bytes memory ret) = verifier.staticcall(input);
        if (!ok || ret.length != 32) revert BadState();
        uint256 verdict = abi.decode(ret, (uint256));
        if (verdict > 1) revert BadState();
        return verdict == 1;
    }

    /// @dev At least two fingerprints and no repeated one (spec §7.7).
    function _requireVector(bytes32[4] memory ids) internal pure {
        uint256 count;
        for (uint256 i; i < 4; ++i) {
            if (ids[i] == 0) continue;
            ++count;
            for (uint256 j; j < i; ++j) {
                if (ids[j] == ids[i]) revert BadConfig();
            }
        }
        if (count < 2) revert BadConfig();
    }

    /// @dev A fingerprint is new when it is non-zero and at no position of the old vector (spec §7.7).
    function _isNew(bytes32[4] memory old, bytes32 id) internal pure returns (bool) {
        return id != 0 && id != old[0] && id != old[1] && id != old[2] && id != old[3];
    }

    /// @dev validModulePair of spec §6.5.
    function _requireModulePair(address module, bytes32 codeHash) internal pure {
        bool valid = module == address(0) ? codeHash == 0 : (codeHash != 0 && codeHash != keccak256(""));
        if (!valid) revert BadConfig();
    }

    function _schemeWord(address module, uint256 epoch) internal pure returns (uint256) {
        return uint256(uint160(module)) | (epoch << 160);
    }

    /// @dev wrap_A of spec §5.7: under DELEGATECALL address(this) is the account.
    function _wrap(bytes32 structHash) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x19), bytes1(0x00), address(this), structHash));
    }

    function _load(uint256 slot) internal view returns (uint256 value) {
        assembly ("memory-safe") {
            value := sload(slot)
        }
    }

    function _store(uint256 slot, uint256 value) internal {
        assembly ("memory-safe") {
            sstore(slot, value)
        }
    }
}
