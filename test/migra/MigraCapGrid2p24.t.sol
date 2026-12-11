// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {console2} from "forge-std/console2.sol";
import {voteFor} from "../lib/Vote.sol";
import {ECert, EHashOpening, EPqOpening, EPqSig, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {BBirth, BKey} from "../base/BirthKit.sol";
import {ISlhVerifier} from "../slh/SlhTestBase.sol";
import {PqCase} from "../pqa/PqaKit.sol";
import {MigraKit} from "./MigraKit.sol";

/// @notice Gas of the post-quantum operations against the EIP-7825 per-transaction cap of 2^24 gas (spec §4.3):
/// the 45 MIGRA cells (k certificates in front, q new fingerprints), standalone certificate batches in both modes,
/// INIT_RESERVE, creation with worst-case WebAuthn proofs, and the spread of one SLH-DSA verification.
/// @dev Every operation runs through the account, the cold runtime and the checks contract as deployed, with the
/// real GlauxSlhVerifier and real Pure SLH-DSA-SHA2-128s signatures. No verifier double is installed anywhere.
///
/// Vectors. The MIGRA account is the one of the birth vector n4-mask1111 of test/vectors/birthpq. The signatures of
/// the grid are in test/vectors/migra-grid, one file per cell, written by
/// test/migra/gen/gen_migra_cap_grid_vectors.py. A file holds signatures only: every vector, root, digest and
/// calldata is rebuilt here, and a signature is used only after its recorded key and digest equal the ones
/// computed here. Cell (k, q) follows one path of k certificates: floor(q / 4) certificates that replace the four
/// fingerprints, one that replaces the first q mod 4 positions, then certificates that swap positions 0 and 1 and
/// add no key. A prefix of a path is the path of a smaller cell, so a cell reads the certificates of its prefixes
/// from their files.
///
/// Gas. `gasUsed` is the gas of the whole transaction: intrinsic gas, calldata gas (with the EIP-7623 floor) and
/// execution. A probe call tells whether forge runs each top-level call as its own transaction (`isolate = true`,
/// foundry.osaka.toml). If it does, vm.lastCallGas() already is the transaction gas. If it does not,
/// vm.lastCallGas() is the gas of the call frame and the intrinsic and calldata gas are added from the byte
/// counts of the calldata. `zeroFreeBound` adds 12 gas for every zero byte of the calldata (spec §4.2: fixtures
/// without zero bytes); the signatures and keys of the vectors are not searched for zero-free values.
///
/// Classes. WITHIN_95_PCT: gasUsed <= 95% of 2^24. OVER_95_PCT: above that and <= 2^24. OVER_2P24: above 2^24.
/// An OVER_2P24 operation is still executed and measured, with all the gas of the test frame. Every operation is
/// also executed a second time with a gas limit of exactly 2^24: it must succeed when the class is WITHIN_95_PCT
/// and must fail when the class is OVER_2P24; for OVER_95_PCT the outcome is reported only (the 63/64 rule of the
/// nested calls decides it). `model` is the analytical figure of the specification for the same cell, 0 when the
/// specification gives none.
contract MigraCapGrid2p24Test is MigraKit {
    /// @dev EIP-7825 per-transaction gas cap, 2^24.
    uint256 internal constant EIP7825_CAP = 16_777_216;
    /// @dev 95% of 2^24, rounded down.
    uint256 internal constant CAP_95_PCT = 15_938_355;

    string internal constant GRID_DIR = "test/vectors/migra-grid/";
    string internal constant GRID_BASE = "n4-mask1111";
    string internal constant GRID_REGENERATE = "; regenerate with test/migra/gen/gen_migra_cap_grid_vectors.py";
    /// @dev The module pair of every MIGRA tail, as in the generator: a non-zero pair costs two more storage writes.
    address internal constant GRID_MODULE = address(uint160(uint256(keccak256("glaux.migra.cap-grid.module"))));
    bytes32 internal constant GRID_MODULE_CODE_HASH = keccak256("glaux.migra.cap-grid.module.code");
    /// @dev Target of the probe call: one STOP byte, touched by no measured call.
    address internal constant GRID_PROBE = address(uint160(0xB004));
    uint256 internal constant GRID_T0 = 1_750_000_000;
    /// @dev kind(1) || key(64) || adLen(1) || authenticatorData(255) || cfLen(2) || fields(1966) || r || s.
    uint256 internal constant WORST_PROOF_LEN = 2353;
    uint256 internal constant WORST_AD_LEN = 255;

    /// @dev The account of the MIGRA grid and its vector at birth.
    struct GridBase {
        BBirth b;
        uint32 epoch;
        bytes32[4] ids;
        bytes32[4] pks;
    }

    /// @dev The certificates of one path and the vector they lead to. `lastFresh` is the number of new keys of the
    /// last certificate.
    struct GridChain {
        ECert[] certs;
        uint32 epoch;
        bytes32[4] ids;
        bytes32[4] pks;
        uint256 lastFresh;
    }

    /// @dev What one certificate signs.
    struct GridStep {
        address acct;
        bytes32 oldRoot;
        bytes32 newRoot;
        bytes32 pkA;
        bytes32 pkB;
    }

    /// @dev One measured operation. `okAtCap` is the outcome of the second execution, limited to 2^24 gas.
    struct GridGas {
        bool ok;
        uint256 gasUsed;
        uint256 execGas;
        uint256 zeroBytes;
        uint256 nonZeroBytes;
        bool okAtCap;
    }

    /// @dev One INIT_RESERVE block: the positions added (`mask`), the index of its first proof in the file
    /// (`sigAt`), and what the proofs sign.
    struct ReserveStep {
        uint256 blockIndex;
        uint256 mask;
        uint256 sigAt;
        bytes32 oldRoot;
        bytes32 newRoot;
        bytes32 newSalt;
        bytes32 configDigest;
        bytes32[4] newIds;
        bytes32[4] pks;
    }

    /// @dev Least and greatest execution gas of a set of verifications.
    struct GridSpread {
        uint256 min;
        uint256 max;
        uint256 count;
    }

    /// @dev True when vm.lastCallGas() of a top-level call is the gas of a whole transaction.
    bool internal gridTxGasMeasured;
    /// @dev Operations measured and reported by the running test.
    uint256 internal gridCells;

    function setUp() public override {
        super.setUp();
        installEntry();
        installRealSlhVerifier();
        vm.warp(GRID_T0);
    }

    // =========================================================================================================
    // MIGRA: the 45 cells (k, q), k in [0, 4], q in [0, 4k]
    // =========================================================================================================

    /// @notice k = 0 (two verifications) and k = 1 with q = 0..4 (4 to 8 verifications).
    function test_GRID_migra_k0_k1() public {
        GridBase memory base = _gridBorn();
        _migraRow(base, 0, 0, 0);
        _migraRow(base, 1, 0, 4);
        assertEq(gridCells, 6, "cells of k = 0 and k = 1");
    }

    /// @notice k = 2 with q = 0..8 (6 to 14 verifications).
    function test_GRID_migra_k2() public {
        GridBase memory base = _gridBorn();
        _migraRow(base, 2, 0, 8);
        assertEq(gridCells, 9, "cells of k = 2");
    }

    /// @notice k = 3 with q = 0..12 (8 to 20 verifications).
    function test_GRID_migra_k3() public {
        GridBase memory base = _gridBorn();
        _migraRow(base, 3, 0, 12);
        assertEq(gridCells, 13, "cells of k = 3");
    }

    /// @notice k = 4 with q = 0..8 (10 to 18 verifications).
    function test_GRID_migra_k4_q0_q8() public {
        GridBase memory base = _gridBorn();
        _migraRow(base, 4, 0, 8);
        assertEq(gridCells, 9, "cells of k = 4, q = 0..8");
    }

    /// @notice k = 4 with q = 9..16 (19 to 26 verifications).
    function test_GRID_migra_k4_q9_q16() public {
        GridBase memory base = _gridBorn();
        _migraRow(base, 4, 9, 16);
        assertEq(gridCells, 8, "cells of k = 4, q = 9..16");
    }

    function _migraRow(GridBase memory base, uint256 k, uint256 from, uint256 to) internal {
        for (uint256 q = from; q <= to; q++) {
            _migraCell(base, k, q);
        }
    }

    /// @dev One cell: the calldata carries exactly 2 + 2k + q signatures, the operation succeeds and leaves the
    /// state of MIGRA on the root of the last certificate. Memory used by the cell is released at the end.
    function _migraCell(GridBase memory base, uint256 k, uint256 q) internal {
        uint256 mark = _gridMark();
        GridChain memory ch = _gridChain(base, _gridPath(k, q), false);
        bytes memory data = _migraCalldata(base, ch, _gridCellFile(k, q));
        // selector(4) || k(1) || k x (PqOpening(132) || newKeyIds(128)) || PqOpening(132) || module triple(84:
        // module(20) || moduleCodeHash(32) || initPolicyHash(32)), and one PqSig per verification.
        assertEq(data.length, 221 + 260 * k + (2 + 2 * k + q) * PQ_SIG_LENGTH, "MIGRA: calldata length");
        GridGas memory g = _migraRun(base, ch, data);
        _gridReport(_migraLabel(k, q), g, _gridModel(k, q));
        _gridRelease(mark);
    }

    function _migraRun(GridBase memory base, GridChain memory ch, bytes memory data)
        internal
        returns (GridGas memory g)
    {
        address acct = base.b.acct;
        uint256[4] memory before = snapshotSlots(acct);
        uint256 snap = vm.snapshotState();
        g = _gridMeasure(acct, data, "MIGRA");
        assertMigrated(acct, before, GlauxRef.pqRoot(ch.epoch, ch.ids), GRID_MODULE, GRID_MODULE_CODE_HASH, "MIGRA");
        assertTrue(vm.revertToState(snap), "MIGRA: snapshot restore");
        g.okAtCap = _gridCallAtCap(acct, data, g);
        assertTrue(vm.revertToStateAndDelete(snap), "MIGRA: snapshot restore");
    }

    /// @dev SEL_MIGRA with the certificates of `ch` in front and the tail of the cell whose file is `file`.
    function _migraCalldata(GridBase memory base, GridChain memory ch, string memory file)
        internal
        view
        returns (bytes memory)
    {
        string memory json = vm.readFile(file);
        _gridCheckAccount(json, base.b.acct);
        (EPqSig memory a, EPqSig memory b) = _gridTail(base, ch, json);
        EPqOpening memory o = EPqOpening(ch.epoch, _gridCopy4(ch.ids));
        return GlauxEncoder.opMigra(ch.certs, o, GRID_MODULE, GRID_MODULE_CODE_HASH, a, b);
    }

    /// @dev The pair of the tail: positions 0 and 1 of the final vector, after the signatures of the last
    /// certificate in the file of the cell.
    function _gridTail(GridBase memory base, GridChain memory ch, string memory json)
        internal
        pure
        returns (EPqSig memory a, EPqSig memory b)
    {
        uint256 at = ch.certs.length == 0 ? 0 : 2 + ch.lastFresh;
        bytes32 d = migraDigest(base.b.acct, GlauxRef.pqRoot(ch.epoch, ch.ids), GRID_MODULE, GRID_MODULE_CODE_HASH);
        a = EPqSig(0, ch.pks[0], _gridSig(json, at, "tail.a", ch.pks[0], d));
        b = EPqSig(1, ch.pks[1], _gridSig(json, at + 1, "tail.b", ch.pks[1], d));
    }

    function _migraLabel(uint256 k, uint256 q) internal pure returns (string memory) {
        return
            string.concat("GRID migra", _gridField("k", k), _gridField("q", q), _gridField("verifyPure", 2 + 2 * k + q));
    }

    /// @dev The analytical model of spec §4.3 for cell (k, q), without its unknown term.
    function _gridModel(uint256 k, uint256 q) internal pure returns (uint256) {
        return 3_007_773 + 3_150_121 * k + 1_493_387 * q - (2 + 2 * k + q) * 538_307;
    }

    // =========================================================================================================
    // Standalone certificates: k = 1..4, four new keys per certificate, HashOpening and PqOpening
    // =========================================================================================================

    /// @notice SEL_PQ_CERT with k certificates that each replace the four fingerprints (6k verifications), before
    /// MIGRA with HashOpening (MODE_PQ clear) and after MIGRA with PqOpening (MODE_PQ set).
    function test_GRID_pqCert() public {
        GridBase memory base = _gridBorn();
        for (uint256 k = 1; k <= 4; k++) {
            _pqCertCell(base, k, false);
            _pqCertCell(base, k, true);
        }
        assertEq(gridCells, 8, "certificate batches");
    }

    function _pqCertCell(GridBase memory base, uint256 k, bool modePq) internal {
        uint256 mark = _gridMark();
        uint256 snap = vm.snapshotState();
        if (modePq) _gridMigrate(base);
        GridChain memory ch = _gridChain(base, _gridPath(k, 4 * k), !modePq);
        bytes memory data = GlauxEncoder.opPqCert(ch.certs);
        // selector(4) || k(1) || k x (CertOpening || newKeyIds(128) || PqPair || four NewKeyProofs).
        uint256 openingLen = modePq ? 132 : openingLength(base.b.n);
        assertEq(data.length, 5 + k * (openingLen + 128 + 6 * PQ_SIG_LENGTH), "PQCERT: calldata length");
        GridGas memory g = _pqCertRun(base, ch, data, modePq);
        assertTrue(vm.revertToStateAndDelete(snap), "PQCERT: snapshot restore");
        _gridReport(_pqCertLabel(k, modePq), g, k == 1 ? 5_893_825 : 0);
        _gridRelease(mark);
    }

    function _pqCertRun(GridBase memory base, GridChain memory ch, bytes memory data, bool modePq)
        internal
        returns (GridGas memory g)
    {
        address acct = base.b.acct;
        uint256 snap = vm.snapshotState();
        g = _gridMeasure(acct, data, "PQCERT");
        assertEq(pqRootOf(acct), GlauxRef.pqRoot(ch.epoch, ch.ids), "PQCERT: PQ_ROOT_SLOT");
        assertEq(stateOf(acct) & MODE_PQ, modePq ? MODE_PQ : 0, "PQCERT: MODE_PQ changed");
        assertTrue(vm.revertToState(snap), "PQCERT: snapshot restore");
        g.okAtCap = _gridCallAtCap(acct, data, g);
        assertTrue(vm.revertToStateAndDelete(snap), "PQCERT: snapshot restore");
    }

    /// @dev MIGRA with no certificate in front, with the tail of cell (0, 0): sets MODE_PQ on the birth root.
    function _gridMigrate(GridBase memory base) internal {
        GridChain memory ch = _gridChain(base, new uint256[](0), false);
        (bool ok,) = base.b.acct.call(_migraCalldata(base, ch, _gridCellFile(0, 0)));
        assertTrue(ok, "MIGRA before the certificates rejected");
        assertEq(stateOf(base.b.acct) & MODE_PQ, MODE_PQ, "MODE_PQ not set");
    }

    function _pqCertLabel(uint256 k, bool modePq) internal pure returns (string memory) {
        string memory head = modePq ? "GRID pqCert MODE_PQ=1 PqOpening" : "GRID pqCert MODE_PQ=0 HashOpening";
        return string.concat(head, _gridField("k", k), _gridField("q", 4 * k), _gridField("verifyPure", 6 * k));
    }

    // =========================================================================================================
    // INIT_RESERVE: 0->1, 0->2, 0->3, 0->4, 1->2, 1->3, 1->4 and the two-block 0->1->2
    // =========================================================================================================

    /// @notice One SEL_CONFIG block with op 4 per transition, and SEL_UPDATE_SPEND with two op 4 blocks and an
    /// empty spend for 0->1->2. The account has four WebAuthn slots; the two voters sign with worst-case WebAuthn
    /// lengths. One verification per added fingerprint.
    function test_GRID_initReserve() public {
        _gridProbe();
        _reserveCell("0-to-1", 0, 0x1, 0);
        _reserveCell("0-to-2", 0, 0x3, 0);
        _reserveCell("0-to-3", 0, 0x7, 0);
        _reserveCell("0-to-4", 0, 0xf, 0);
        _reserveCell("1-to-2", 1, 0x2, 0);
        _reserveCell("1-to-3", 1, 0x6, 0);
        _reserveCell("1-to-4", 1, 0xe, 0);
        _reserveCell("batch-0-1-2", 0, 0x1, 0x2);
        assertEq(gridCells, 8, "INIT_RESERVE transitions");
    }

    /// @dev `mask0` and `mask1` are the positions added by the first and by the second block (0: no second block).
    function _reserveCell(string memory name, uint8 start, uint256 mask0, uint256 mask1) internal {
        uint256 mark = _gridMark();
        uint256 snap = vm.snapshotState();
        BBirth memory b = _gridBirth(4, start);
        expectNativeBirth(b, 0, "birth of the reserve account");
        string memory json = vm.readFile(string.concat(GRID_DIR, "reserve-", name, ".json"));
        _gridCheckAccount(json, b.acct);
        // Building the calldata moves the model b.h to the vector, epoch and salt after the last block.
        bytes memory data = _reserveCalldata(b, json, mask0, mask1);
        GridGas memory g = _reserveRun(b, data, mask1 != 0);
        assertTrue(vm.revertToStateAndDelete(snap), "INIT_RESERVE: snapshot restore");
        _gridReport(_reserveLabel(name, mask0, mask1), g, 0);
        _gridRelease(mark);
    }

    function _reserveRun(BBirth memory b, bytes memory data, bool batch) internal returns (GridGas memory g) {
        uint256 blocks = batch ? 2 : 1;
        uint256 spends = batch ? 1 : 0;
        uint256 snap = vm.snapshotState();
        g = _gridMeasure(b.acct, data, "INIT_RESERVE");
        assertEq(pqRootOf(b.acct), rootOf(b.h), "INIT_RESERVE: PQ_ROOT_SLOT");
        assertEq((stateOf(b.acct) >> 40) & 0xffff, blocks, "INIT_RESERVE: updateNonce");
        assertEq(stateOf(b.acct) & (2 ** 40 - 1), spends, "INIT_RESERVE: spend nonce");
        assertTrue(vm.revertToState(snap), "INIT_RESERVE: snapshot restore");
        g.okAtCap = _gridCallAtCap(b.acct, data, g);
        assertTrue(vm.revertToStateAndDelete(snap), "INIT_RESERVE: snapshot restore");
    }

    function _reserveCalldata(BBirth memory b, string memory json, uint256 mask0, uint256 mask1)
        internal
        view
        returns (bytes memory)
    {
        bytes memory first = _reserveBlock(b, json, 0, mask0, 0);
        if (mask1 == 0) return bytes.concat(SEL_CONFIG, first);
        bytes memory second = _reserveBlock(b, json, 1, mask1, GlauxRef.popcount(mask0));
        return bytes.concat(SEL_UPDATE_SPEND, bytes1(uint8(2)), first, second, _reserveSpendBody(b));
    }

    /// @dev One UpdateBlock with op 4 on the model b.h, voted by slots 0 and 1 (spec §5.6): CurveOpening ||
    /// CurveSig || CurveSig || op || index || oldPqRoot || oldSalt || newSalt || PqOpeningOld || newKeyIds ||
    /// ReserveProofs. The model then takes the new vector, epoch and salt.
    function _reserveBlock(BBirth memory b, string memory json, uint256 blockIndex, uint256 mask, uint256 sigAt)
        internal
        pure
        returns (bytes memory out)
    {
        ReserveStep memory s;
        s.blockIndex = blockIndex;
        s.mask = mask;
        s.sigAt = sigAt;
        _reserveStep(b, json, s);
        bytes memory head =
            bytes.concat(curveOpeningOf(b, 0, 1), _worstVote(b, 0, s.configDigest), _worstVote(b, 1, s.configDigest));
        bytes memory words = abi.encodePacked(uint8(4), uint8(0), s.oldRoot, b.h.salt, s.newSalt);
        EPqOpening memory old = EPqOpening(b.h.pqEpoch, _gridCopy4(b.h.keyIds));
        out = bytes.concat(head, words, GlauxEncoder.reserveTail(old, s.newIds, _reserveProofs(b.acct, json, s)));
        b.h.pqEpoch += 1;
        b.h.keyIds = _gridCopy4(s.newIds);
        b.h.salt = s.newSalt;
    }

    /// @dev Reads the salt and the new keys of the block, and computes the roots and the CONFIG digest that the
    /// voters and the proofs bind: updateNonce is the block index plus one on an account that never changed.
    function _reserveStep(BBirth memory b, string memory json, ReserveStep memory s) internal pure {
        string memory at = string.concat(".blocks[", vm.toString(s.blockIndex), "]");
        s.newSalt = vm.parseJsonBytes32(json, string.concat(at, ".newSalt"));
        s.oldRoot = rootOf(b.h);
        s.newIds = _gridCopy4(b.h.keyIds);
        uint256 read;
        for (uint256 i = 0; i < 4; i++) {
            if ((s.mask >> i) & 1 == 0) continue;
            require(s.newIds[i] == 0, "reserve: the position is not empty");
            s.pks[i] = vm.parseJsonBytes32(json, _gridSigKey(s.sigAt + read, "pk"));
            s.newIds[i] = keccak256(abi.encodePacked(s.pks[i]));
            read++;
        }
        s.newRoot = GlauxRef.pqRoot(b.h.pqEpoch + 1, s.newIds);
        s.configDigest = wrapFor(
            b.acct,
            keccak256(abi.encode(CONFIG_TYPEHASH, uint16(s.blockIndex + 1), uint8(4), uint8(0), s.newRoot, s.newSalt))
        );
        assertEq(
            vm.parseJsonBytes32(json, string.concat(at, ".configDigest")),
            s.configDigest,
            string.concat("reserve: the recorded CONFIG digest differs", GRID_REGENERATE)
        );
    }

    /// @dev One proof per added position, increasing, on wrap(PQRESERVEKEY_TYPEHASH, configDigest, oldPqRoot,
    /// newPqRoot, uint8 index, keyId) (spec §6.2).
    function _reserveProofs(address acct, string memory json, ReserveStep memory s)
        internal
        pure
        returns (EPqSig[] memory proofs)
    {
        proofs = new EPqSig[](GlauxRef.popcount(s.mask));
        uint256 read;
        for (uint256 i = 0; i < 4; i++) {
            if ((s.mask >> i) & 1 == 0) continue;
            proofs[read] = _reserveProof(acct, json, s, i, s.sigAt + read);
            read++;
        }
    }

    function _reserveProof(address acct, string memory json, ReserveStep memory s, uint256 i, uint256 at)
        internal
        pure
        returns (EPqSig memory)
    {
        bytes32 d = wrapFor(
            acct,
            keccak256(abi.encode(PQRESERVEKEY_TYPEHASH, s.configDigest, s.oldRoot, s.newRoot, uint8(i), s.newIds[i]))
        );
        string memory id = string.concat("block", vm.toString(s.blockIndex), ".proof.", vm.toString(i));
        bytes memory sig = _gridSig(json, at, id, s.pks[i], d);
        return EPqSig(uint8(i), s.pks[i], sig);
    }

    /// @dev The body of SEL_SPEND with no call, signed on the state after the blocks: nonce 0, the opening of the
    /// final root and salt.
    function _reserveSpendBody(BBirth memory b) internal view returns (bytes memory) {
        uint40 validUntil = uint40(block.timestamp + 1 days);
        bytes32 d =
            wrapFor(b.acct, keccak256(abi.encode(SPEND_TYPEHASH, block.chainid, uint64(0), validUntil, keccak256(""))));
        bytes memory votes = bytes.concat(_worstVote(b, 0, d), _worstVote(b, 1, d));
        return bytes.concat(abi.encodePacked(validUntil), curveOpeningOf(b, 0, 1), votes, hex"00");
    }

    function _reserveLabel(string memory name, uint256 mask0, uint256 mask1) internal pure returns (string memory) {
        uint256 proofs = GlauxRef.popcount(mask0) + GlauxRef.popcount(mask1);
        return string.concat("GRID initReserve ", name, " n=4", _gridField("verifyPure", proofs));
    }

    // =========================================================================================================
    // initialize: m = 0..4, n = 3 and 4, every slot WebAuthn with adLen = 255 and cfLen = 1966
    // =========================================================================================================

    /// @notice Creation through GlauxEntry (clone and initialize in one transaction) with n WebAuthn slots, each
    /// proof at the grammar maximum, and m possession proofs. The curve signatures hold no zero byte.
    function test_GRID_initialize_worstWebAuthn() public {
        _gridProbe();
        for (uint8 n = 3; n <= 4; n++) {
            for (uint8 m = 0; m <= 4; m++) {
                _initCell(n, m);
            }
        }
        assertEq(gridCells, 10, "creations");
    }

    function _initCell(uint8 n, uint8 m) internal {
        uint256 mark = _gridMark();
        BBirth memory b = _gridBirth(n, m);
        assertEq(
            b.segment.length,
            openingLength(n) + uint256(n) * WORST_PROOF_LEN + uint256(m) * PQ_SIG_LENGTH,
            "initialize: segment length"
        );
        uint256 snap = vm.snapshotState();
        GridGas memory g = _gridMeasure(ENTRY_ADDR, entryCalldata(b.c, b.segment, ""), "initialize");
        assertBornState(b, "initialize");
        assertTrue(vm.revertToState(snap), "initialize: snapshot restore");
        g.okAtCap = _gridCallAtCap(ENTRY_ADDR, entryCalldata(b.c, b.segment, ""), g);
        assertTrue(vm.revertToStateAndDelete(snap), "initialize: snapshot restore");
        _gridReport(_initLabel(n, m), g, 0);
        _gridRelease(mark);
    }

    function _initLabel(uint256 n, uint256 m) internal pure returns (string memory) {
        string memory head = string.concat("GRID initialize", _gridField("n", n), _gridField("m", m));
        return string.concat(head, " adLen=255 cfLen=1966", _gridField("verifyPure", m));
    }

    /// @notice The birth with n WebAuthn slots and m fingerprints at positions 0..m-1: the curve keys of
    /// BirthKit.makeBirth, the possession proofs of the vector file, every curve proof at the WebAuthn maximum.
    function _gridBirth(uint8 n, uint8 m) internal view returns (BBirth memory b) {
        uint256 seed = uint256(keccak256(abi.encodePacked("glaux.migra.cap-grid.curve", n, m)));
        b = makeBirth(n, [uint8(2), 2, 2, 2], seed);
        string memory json = m == 0 ? "" : vm.readFile(_gridInitFile(n, m));
        bytes32[4] memory pks = _gridBirthKeys(b, json, m);
        b.c = commitmentOf(b.h);
        b.acct = cloneAddress(b.c);
        if (m != 0) _gridCheckAccount(json, b.acct);
        _worstCurveProofs(b);
        b.segment = bytes.concat(rebuildSegment(b), GlauxEncoder.pqProofList(_gridBirthProofs(b, json, pks, m)));
    }

    function _gridBirthKeys(BBirth memory b, string memory json, uint256 m)
        internal
        pure
        returns (bytes32[4] memory pks)
    {
        for (uint256 j = 0; j < m; j++) {
            pks[j] = vm.parseJsonBytes32(json, _gridSigKey(j, "pk"));
            b.h.keyIds[j] = keccak256(abi.encodePacked(pks[j]));
        }
        b.h.pqEpoch = m == 0 ? 0 : 1;
    }

    function _gridBirthProofs(BBirth memory b, string memory json, bytes32[4] memory pks, uint256 m)
        internal
        pure
        returns (EPqSig[] memory pq)
    {
        pq = new EPqSig[](m);
        for (uint256 j = 0; j < m; j++) {
            bytes32 d = pqDigest(b.c, uint8(j), b.h.keyIds[j]);
            bytes memory sig = _gridSig(json, j, string.concat("pq.", vm.toString(j)), pks[j], d);
            pq[j] = EPqSig(uint8(j), pks[j], sig);
        }
    }

    /// @dev Signs the birth digest of every slot again, with the worst-case WebAuthn envelope.
    function _worstCurveProofs(BBirth memory b) internal pure {
        for (uint256 j = 0; j < b.n; j++) {
            bytes32 d = birthDigest(b.c, uint8(j), b.h.slotHashes[j]);
            b.proofs[j] = curveProof(b.keys[j], _worstWebAuthnSig(b.keys[j], d));
        }
    }

    // ----------------------------------------------------------------------------------- worst-case WebAuthn

    /// @dev 255 bytes without a zero byte: 0xa5 everywhere, and the flags byte 0x05 (UP and UV) at offset 32.
    function _worstAuthData() internal pure returns (bytes memory ad) {
        ad = new bytes(WORST_AD_LEN);
        for (uint256 i = 0; i < WORST_AD_LEN; i++) {
            ad[i] = 0xa5;
        }
        ad[32] = 0x05;
    }

    /// @dev 1,966 bytes, the greatest cfLen: one JSON member, "padding":"aaa...a".
    function _worstFields() internal pure returns (bytes memory fields) {
        bytes memory head = '"padding":"';
        fields = new bytes(MAX_CF_LEN);
        for (uint256 i = 0; i < MAX_CF_LEN; i++) {
            fields[i] = i < head.length ? head[i] : bytes1(0x61);
        }
        fields[MAX_CF_LEN - 1] = '"';
    }

    /// @notice The kind-2 CurveSig of `key` on `d` with adLen = 255 and cfLen = 1,966 and no zero byte in the whole
    /// encoding (spec §4.2). The signature is deterministic, so two letters of the padding change until r and s
    /// hold no zero byte.
    function _worstWebAuthnSig(BKey memory key, bytes32 d) internal pure returns (bytes memory sig) {
        bytes memory ad = _worstAuthData();
        bytes memory fields = _worstFields();
        for (uint256 attempt = 0; attempt < 676; attempt++) {
            fields[11] = bytes1(uint8(0x61 + attempt % 26));
            fields[12] = bytes1(uint8(0x61 + (attempt / 26) % 26));
            sig = signWebAuthn(key, d, ad, fields);
            if (_gridZeroBytes(sig) == 0) return sig;
        }
        revert("no WebAuthn signature without a zero byte in 676 attempts");
    }

    /// @dev The vote of slot `i` of `b` on the operation digest `base`, in the worst-case WebAuthn envelope.
    function _worstVote(BBirth memory b, uint8 i, bytes32 base) internal pure returns (bytes memory) {
        return _worstWebAuthnSig(b.keys[i], voteFor(b.acct, base, i, slotHashOf(b.keys[i])));
    }

    // =========================================================================================================
    // Spread of one verifyPure across distinct real signatures
    // =========================================================================================================

    /// @notice Execution gas of GlauxSlhVerifier.verifyPure, least and greatest, over two sets of real signatures.
    /// Account shape (32-byte message, empty context): the possession proofs of four birth vectors, deterministic
    /// and hedged, and the eleven signatures of the MIGRA conformance vectors. ACVP: the pure sigGen cases of NIST
    /// (deterministic and hedged), with their own messages and contexts. Every signature must be accepted.
    function test_GRID_slhVerifyVariance() public {
        _gridProbe();
        GridSpread memory account = GridSpread(type(uint256).max, 0, 0);
        _varianceBirth(account, "n4-mask1111");
        _varianceBirth(account, "n3-mask1111");
        _varianceBirth(account, "n4-mask1011");
        _varianceBirth(account, "n3-mask0111");
        _varianceMigra(account);
        // 14 deterministic possession proofs and 11 conformance signatures; hedged proofs come on top.
        _varianceReport("GRID verifyPure account-shape", account, 25);

        GridSpread memory acvp = GridSpread(type(uint256).max, 0, 0);
        _varianceAcvp(acvp, "siggen-tg19.json");
        _varianceAcvp(acvp, "siggen-tg55.json");
        _varianceReport("GRID verifyPure ACVP-pure", acvp, 14);
    }

    function _varianceBirth(GridSpread memory s, string memory id) internal {
        uint256 mark = _gridMark();
        PqCase memory v = loadCase(id);
        for (uint256 i = 0; i < v.pq.length; i++) {
            _gridVerify(s, _gridPureCall(v.pq[i].pk, v.pq[i].digest, v.pq[i].sigDet), id);
            if (v.pq[i].sigHedged.length != 0) {
                _gridVerify(s, _gridPureCall(v.pq[i].pk, v.pq[i].digest, v.pq[i].sigHedged), id);
            }
        }
        _gridRelease(mark);
    }

    function _varianceMigra(GridSpread memory s) internal {
        uint256 mark = _gridMark();
        string memory json = vm.readFile(MIGRA_VECTORS);
        uint256 count = vm.parseJsonUint(json, ".count");
        for (uint256 i = 0; i < count; i++) {
            bytes32 pk = vm.parseJsonBytes32(json, _gridSigKey(i, "pk"));
            bytes32 d = vm.parseJsonBytes32(json, _gridSigKey(i, "digest"));
            bytes memory sig = vm.parseJsonBytes(json, _gridSigKey(i, "sig"));
            _gridVerify(s, _gridPureCall(pk, d, sig), "migra-conformance");
        }
        _gridRelease(mark);
    }

    /// @dev The cases of one ACVP sigGen file of the pure interface. The verifier is the judge of the file: a
    /// case that it does not accept fails the test.
    function _varianceAcvp(GridSpread memory s, string memory name) internal {
        uint256 mark = _gridMark();
        string memory json = vm.readFile(string.concat("test/vectors/acvp/", name));
        uint256 count = vm.parseJsonUint(json, ".count");
        for (uint256 i = 0; i < count; i++) {
            _gridVerify(s, _varianceAcvpCall(json, i), name);
        }
        _gridRelease(mark);
    }

    function _varianceAcvpCall(string memory json, uint256 i) internal pure returns (bytes memory) {
        string memory at = string.concat(".vectors[", vm.toString(i), "].");
        assertTrue(vm.parseJsonBool(json, string.concat(at, "expectedPure")), "ACVP: not a pure positive");
        bytes memory pk = vm.parseJsonBytes(json, string.concat(at, "pk"));
        bytes memory ctx = vm.parseJsonBytes(json, string.concat(at, "context"));
        bytes memory m = vm.parseJsonBytes(json, string.concat(at, "message"));
        bytes memory sig = vm.parseJsonBytes(json, string.concat(at, "signature"));
        return abi.encodeCall(ISlhVerifier.verifyPure, (pk, ctx, m, sig));
    }

    /// @dev verifyPure(pk, "", m, sig) as the checks contract calls it: empty context, 32-byte message.
    function _gridPureCall(bytes32 pk, bytes32 m, bytes memory sig) internal pure returns (bytes memory) {
        bytes memory ctx;
        return abi.encodeCall(ISlhVerifier.verifyPure, (abi.encodePacked(pk), ctx, abi.encodePacked(m), sig));
    }

    /// @dev One verification by CALL (the probe calibrates CALL): the answer must be the word 1, and its
    /// execution gas, without intrinsic and calldata gas, enters the spread.
    function _gridVerify(GridSpread memory s, bytes memory data, string memory label) internal {
        (bool ok, bytes memory ret) = SLH_VERIFIER_ADDR.call(data);
        uint256 measured = vm.lastCallGas().gasTotalUsed;
        assertTrue(ok && ret.length == 32 && uint256(bytes32(ret)) == 1, string.concat(label, ": rejected"));
        uint256 zeros = _gridZeroBytes(data);
        (, uint256 execGas) = _gridTxGas(measured, zeros, data.length - zeros);
        if (execGas < s.min) s.min = execGas;
        if (execGas > s.max) s.max = execGas;
        s.count++;
    }

    function _varianceReport(string memory label, GridSpread memory s, uint256 least) internal pure {
        assertGe(s.count, least, string.concat(label, ": signatures verified"));
        assertGt(s.min, 0, string.concat(label, ": least gas"));
        assertLe(s.max, EIP7825_CAP, string.concat(label, ": one verification exceeds 2^24 gas"));
        string memory line = string.concat(label, _gridField("signatures", s.count), _gridField("minGas", s.min));
        console2.log(string.concat(line, _gridField("maxGas", s.max), _gridField("spread", s.max - s.min)));
    }

    // =========================================================================================================
    // The grid account, its paths and its vectors
    // =========================================================================================================

    /// @notice Calibrates the gas source, then gives birth to the account of the grid through GlauxEntry with the
    /// real possession proofs of its vector.
    function _gridBorn() internal returns (GridBase memory base) {
        _gridProbe();
        PqCase memory v = loadCase(GRID_BASE);
        require(v.pq.length == 4, "grid base: four fingerprints");
        base.b = pqBirth(v, false);
        expectNativeBirth(base.b, 0, "birth of the grid account");
        base.epoch = v.pqEpoch;
        for (uint256 i = 0; i < 4; i++) {
            require(v.pq[i].index == i, "grid base: proof order");
            assertEq(keccak256(abi.encodePacked(v.pq[i].pk)), v.keyIds[i], "grid base: fingerprint");
            base.pks[i] = v.pq[i].pk;
            base.ids[i] = v.keyIds[i];
        }
        assertEq(GlauxRef.pqRoot(base.epoch, base.ids), v.pqRoot, "grid base: root");
    }

    /// @dev New fingerprints of each of the k certificates of cell (k, q): 4s, then q mod 4, then 0s.
    function _gridPath(uint256 k, uint256 q) internal pure returns (uint256[] memory path) {
        require(k <= 4 && q <= 4 * k, "grid: cell outside the grid");
        path = new uint256[](k);
        uint256 full = q / 4;
        for (uint256 i = 0; i < k; i++) {
            if (i < full) path[i] = 4;
            else if (i == full) path[i] = q % 4;
        }
    }

    /// @notice The certificates of `path` from the birth vector, each read from the file of the cell that its
    /// prefix of the path names. `hashOpenings`: HashOpening on the staged curve configuration (standalone
    /// certificate before MIGRA) instead of PqOpening.
    function _gridChain(GridBase memory base, uint256[] memory path, bool hashOpenings)
        internal
        view
        returns (GridChain memory ch)
    {
        ch.certs = new ECert[](path.length);
        ch.epoch = base.epoch;
        ch.ids = _gridCopy4(base.ids);
        ch.pks = _gridCopy4(base.pks);
        uint256 total;
        for (uint256 depth = 0; depth < path.length; depth++) {
            total += path[depth];
            string memory json = vm.readFile(_gridCellFile(depth + 1, total));
            ch.certs[depth] = _gridCert(base, ch, json, path[depth], hashOpenings);
            ch.lastFresh = path[depth];
        }
    }

    /// @dev One certificate on the vector of `ch`, which then moves to the new vector: the opening of the old
    /// vector, the new vector, the pair of positions 0 and 1 of the old vector and one proof per new key.
    function _gridCert(GridBase memory base, GridChain memory ch, string memory json, uint256 fresh, bool hashOpening)
        internal
        pure
        returns (ECert memory cert)
    {
        GridStep memory s;
        s.acct = base.b.acct;
        s.oldRoot = GlauxRef.pqRoot(ch.epoch, ch.ids);
        s.pkA = ch.pks[0];
        s.pkB = ch.pks[1];
        cert.opening =
            hashOpening ? _gridHashOpening(base, ch) : GlauxEncoder.pqOpening(EPqOpening(ch.epoch, _gridCopy4(ch.ids)));
        _gridAdvance(ch, json, fresh);
        s.newRoot = GlauxRef.pqRoot(ch.epoch, ch.ids);
        cert.newKeyIds = _gridCopy4(ch.ids);
        _gridPair(cert, s, json);
        cert.proofs = new EPqSig[](fresh);
        for (uint256 j = 0; j < fresh; j++) {
            cert.proofs[j] = _gridProof(ch, s, json, j);
        }
    }

    /// @dev The curve slots and the salt of the birth with the PQ vector of `ch`: the HashOpening that a standalone
    /// certificate carries while MODE_PQ is clear (spec §6.3).
    function _gridHashOpening(GridBase memory base, GridChain memory ch) internal pure returns (bytes memory) {
        EHashOpening memory h;
        h.n = base.b.h.n;
        h.slotHashes = _gridCopy4(base.b.h.slotHashes);
        h.pqEpoch = ch.epoch;
        h.keyIds = _gridCopy4(ch.ids);
        h.salt = base.b.h.salt;
        return GlauxEncoder.hashOpening(h);
    }

    /// @dev The new vector: `fresh` new keys at positions 0..fresh-1, read from the proofs of the file, or
    /// positions 0 and 1 swapped when the certificate adds no key. The epoch grows by one.
    function _gridAdvance(GridChain memory ch, string memory json, uint256 fresh) internal pure {
        if (fresh == 0) {
            bytes32 id = ch.ids[0];
            bytes32 pk = ch.pks[0];
            ch.ids[0] = ch.ids[1];
            ch.pks[0] = ch.pks[1];
            ch.ids[1] = id;
            ch.pks[1] = pk;
        }
        for (uint256 j = 0; j < fresh; j++) {
            ch.pks[j] = vm.parseJsonBytes32(json, _gridSigKey(2 + j, "pk"));
            ch.ids[j] = keccak256(abi.encodePacked(ch.pks[j]));
        }
        ch.epoch += 1;
    }

    function _gridPair(ECert memory cert, GridStep memory s, string memory json) internal pure {
        bytes32 d = certDigest(s.acct, s.oldRoot, s.newRoot);
        cert.a = EPqSig(0, s.pkA, _gridSig(json, 0, "cert.a", s.pkA, d));
        cert.b = EPqSig(1, s.pkB, _gridSig(json, 1, "cert.b", s.pkB, d));
    }

    function _gridProof(GridChain memory ch, GridStep memory s, string memory json, uint256 j)
        internal
        pure
        returns (EPqSig memory)
    {
        bytes32 d = certKeyDigest(s.acct, s.oldRoot, s.newRoot, uint8(j), ch.ids[j]);
        bytes memory sig = _gridSig(json, 2 + j, string.concat("cert.proof.", vm.toString(j)), ch.pks[j], d);
        return EPqSig(uint8(j), ch.pks[j], sig);
    }

    /// @notice Signature `i` of a grid file, after checking its name, its key and its digest against the values
    /// computed by the caller.
    function _gridSig(string memory json, uint256 i, string memory id, bytes32 pk, bytes32 digest)
        internal
        pure
        returns (bytes memory sig)
    {
        assertEq(vm.parseJsonString(json, _gridSigKey(i, "id")), id, "grid vectors: signature name");
        assertEq(vm.parseJsonBytes32(json, _gridSigKey(i, "pk")), pk, string.concat(id, ": key"));
        assertEq(
            vm.parseJsonBytes32(json, _gridSigKey(i, "digest")),
            digest,
            string.concat(id, ": the recorded digest differs from the one computed here", GRID_REGENERATE)
        );
        sig = vm.parseJsonBytes(json, _gridSigKey(i, "sig"));
        require(sig.length == SLH_SIG_LENGTH, "grid vectors: signature length");
    }

    function _gridCheckAccount(string memory json, address acct) internal pure {
        assertEq(
            vm.parseJsonAddress(json, ".account"),
            acct,
            string.concat("grid vectors: the account differs from the one computed here", GRID_REGENERATE)
        );
    }

    function _gridSigKey(uint256 i, string memory field) internal pure returns (string memory) {
        return string.concat(".signatures[", vm.toString(i), "].", field);
    }

    function _gridCellFile(uint256 k, uint256 q) internal pure returns (string memory) {
        return string.concat(GRID_DIR, "cell-k", vm.toString(k), "-q", vm.toString(q), ".json");
    }

    function _gridInitFile(uint256 n, uint256 m) internal pure returns (string memory) {
        return string.concat(GRID_DIR, "init-n", vm.toString(n), "-m", vm.toString(m), ".json");
    }

    function _gridCopy4(bytes32[4] memory a) internal pure returns (bytes32[4] memory b) {
        for (uint256 i = 0; i < 4; i++) {
            b[i] = a[i];
        }
    }

    // =========================================================================================================
    // Gas measurement, classes and report
    // =========================================================================================================

    /// @notice Calls a one-byte contract with empty calldata: a transaction costs 21,000 gas, a call frame none.
    /// Run before any snapshot, so that the result survives the state restores.
    function _gridProbe() internal {
        vm.etch(GRID_PROBE, hex"00");
        (bool ok,) = GRID_PROBE.call("");
        uint256 used = vm.lastCallGas().gasTotalUsed;
        assertTrue(ok, "gas probe failed");
        gridTxGasMeasured = used >= 21_000;
        if (gridTxGasMeasured) {
            console2.log("GRID gas source: isolated transactions, intrinsic and calldata gas measured");
        } else {
            console2.log("GRID gas source: call frames, intrinsic and calldata gas added from the byte counts");
        }
    }

    /// @dev Transaction gas and execution gas from the gas of the last call. EIP-2028 intrinsic gas: 21,000 + 4
    /// per zero byte + 16 per non-zero byte. EIP-7623 floor: 21,000 + 10 per zero byte + 40 per non-zero byte.
    function _gridTxGas(uint256 measured, uint256 zeros, uint256 nonZeros)
        internal
        view
        returns (uint256 txGas, uint256 execGas)
    {
        uint256 intrinsic = 21_000 + 4 * zeros + 16 * nonZeros;
        if (gridTxGasMeasured) {
            txGas = measured;
            execGas = measured > intrinsic ? measured - intrinsic : 0;
        } else {
            uint256 floor = 21_000 + 10 * zeros + 40 * nonZeros;
            execGas = measured;
            txGas = measured + intrinsic;
            if (txGas < floor) txGas = floor;
        }
    }

    /// @notice Executes `data` on `target` with all the gas of the frame; the call must succeed. The gas is read
    /// right after the call, before any other call.
    function _gridMeasure(address target, bytes memory data, string memory label) internal returns (GridGas memory g) {
        g.zeroBytes = _gridZeroBytes(data);
        g.nonZeroBytes = data.length - g.zeroBytes;
        (bool ok, bytes memory ret) = target.call(data);
        uint256 measured = vm.lastCallGas().gasTotalUsed;
        if (!ok) assertEq(ret, bytes(""), string.concat(label, ": rejected, revert data"));
        assertTrue(ok, string.concat(label, ": rejected with empty revert data"));
        g.ok = ok;
        (g.gasUsed, g.execGas) = _gridTxGas(measured, g.zeroBytes, g.nonZeroBytes);
    }

    /// @notice Executes `data` on `target` with a gas limit of 2^24 for the whole transaction. Isolated: the limit
    /// of the call is the limit of the transaction. Not isolated: the frame receives 2^24 less the intrinsic and
    /// calldata gas. The caller restores the state before and after.
    function _gridCallAtCap(address target, bytes memory data, GridGas memory g) internal returns (bool ok) {
        uint256 limit = EIP7825_CAP;
        if (!gridTxGasMeasured) limit -= 21_000 + 4 * g.zeroBytes + 16 * g.nonZeroBytes;
        assertGt(gasleft(), limit + limit / 63 + 1_000_000, "the test frame cannot forward the capped gas");
        (ok,) = target.call{gas: limit}(data);
    }

    function _gridClass(uint256 gasUsed) internal pure returns (string memory) {
        if (gasUsed <= CAP_95_PCT) return "WITHIN_95_PCT";
        if (gasUsed <= EIP7825_CAP) return "OVER_95_PCT";
        return "OVER_2P24";
    }

    /// @notice Logs one measured operation on one line and asserts what its class implies: at most 2^24 unless
    /// OVER_2P24; accepted under a 2^24 gas limit when WITHIN_95_PCT; refused under it when OVER_2P24.
    function _gridReport(string memory label, GridGas memory g, uint256 model) internal {
        string memory line = string.concat(label, _gridField("gasUsed", g.gasUsed), " ", _gridClass(g.gasUsed));
        line = string.concat(line, _gridField("execGas", g.execGas), _gridField("zeroBytes", g.zeroBytes));
        line = string.concat(line, _gridField("calldataBytes", g.zeroBytes + g.nonZeroBytes));
        line =
            string.concat(line, _gridField("zeroFreeBound", g.gasUsed + 12 * g.zeroBytes), _gridField("model", model));
        console2.log(string.concat(line, g.okAtCap ? " capLimit=ok" : " capLimit=fail"));

        assertTrue(g.ok, string.concat(label, ": rejected"));
        if (g.gasUsed > EIP7825_CAP) {
            assertGt(g.gasUsed, EIP7825_CAP, string.concat(label, ": OVER_2P24"));
            assertFalse(g.okAtCap, string.concat(label, ": accepted under a 2^24 gas limit above 2^24 gas"));
        } else {
            assertLe(g.gasUsed, EIP7825_CAP, string.concat(label, ": gasUsed above 2^24"));
            if (g.gasUsed <= CAP_95_PCT) {
                assertTrue(g.okAtCap, string.concat(label, ": WITHIN_95_PCT but refused under a 2^24 gas limit"));
            }
        }
        gridCells++;
    }

    function _gridField(string memory name, uint256 value) internal pure returns (string memory) {
        return string.concat(" ", name, "=", vm.toString(value));
    }

    function _gridZeroBytes(bytes memory data) internal pure returns (uint256 zeros) {
        assembly ("memory-safe") {
            let p := add(data, 32)
            let end := add(p, mload(data))
            for {} lt(p, end) { p := add(p, 1) } { zeros := add(zeros, iszero(byte(0, mload(p)))) }
        }
    }

    function _gridMark() internal pure returns (uint256 mark) {
        assembly ("memory-safe") {
            mark := mload(0x40)
        }
    }

    /// @dev Releases the memory allocated since `mark`: nothing allocated after the mark is used afterwards.
    function _gridRelease(uint256 mark) internal pure {
        assembly ("memory-safe") {
            mstore(0x40, mark)
        }
    }
}
