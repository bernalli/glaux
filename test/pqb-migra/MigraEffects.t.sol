// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

// SLH budget: at most 56 real SLH verifications per test (births included); none in setUp.
// Effects of a successful MIGRA (spec §7.8 migra, §5.5 whitelist, §7.10 events), its verifications counted on a
// second delivery of the same bytes (constraint on state diffs around real SLH frames: storage is observed with
// vm.record/vm.accesses only), the absence of chainId from the MIGRA message (spec §5.7, §6.4), and the absence of
// any ecrecover or 0x100 call on the MIGRA path (spec §6.4).

import {MigraBench, MigraColdScribbleDouble} from "./MigraBench.sol";
import {Delivery} from "../pq/PqbKit.sol";

contract MigraEffectsTest is MigraBench {
    // ------------------------------------------------------------------------ group 3: writes and events

    /// @dev Birth, then one MIGRA with every effect checked (assertMigrated).
    function _effects(string memory id) private {
        bytes memory wire = migraOf(born(id));
        migrates(wire, id);
    }

    /// @dev SLH: 4.
    function test_MIGRA_8_effects_accountA_k0() public {
        _effects(A_K0);
    }

    /// @dev SLH: 6.
    function test_MIGRA_8_effects_accountA_k1() public {
        _effects(A_K1);
    }

    /// @dev SLH: 8.
    function test_MIGRA_8_effects_accountA_k2() public {
        _effects(A_K2);
    }

    /// @dev SLH: 10.
    function test_MIGRA_8_effects_accountA_k3() public {
        _effects(A_K3);
    }

    /// @dev SLH: 12.
    function test_MIGRA_8_effects_accountA_k4() public {
        _effects(A_K4);
    }

    /// @dev Module 0 and code hash 0: MODULE_SLOT = (0, 0), MODULE_HASH_SLOT = 0. SLH: 6.
    function test_MIGRA_8_effects_accountB_k0_module0() public {
        _effects(bVector(0, 0, false));
    }

    /// @dev Non-zero module: MODULE_SLOT = (module, 1), MODULE_HASH_SLOT = moduleCodeHash. The module of the corpus
    /// is 0xA006, which in this tree holds the cold runtime: MIGRA does not look at the code (spec §6.4). SLH: 6.
    function test_MIGRA_8_effects_accountB_k0_module1() public {
        _effects(bVector(0, 0, true));
    }

    /// @dev One certificate with one new fingerprint. SLH: 9.
    function test_MIGRA_8_effects_accountB_k1_q1_module1() public {
        _effects(bVector(1, 1, true));
    }

    /// @dev One certificate with two new fingerprints. SLH: 10.
    function test_MIGRA_8_effects_accountB_k1_q2_module0() public {
        _effects(bVector(1, 2, false));
    }

    /// @dev Two certificates, three new fingerprints. SLH: 13.
    function test_MIGRA_8_effects_accountB_k2_q3_module1() public {
        _effects(bVector(2, 3, true));
    }

    /// @dev Three certificates, twelve new fingerprints. SLH: 24.
    function test_MIGRA_8_effects_accountB_k3_q12_module0() public {
        _effects(bVector(3, 12, false));
    }

    /// @dev Four certificates, sixteen new fingerprints. SLH: 30.
    function test_MIGRA_8_effects_accountB_k4_q16_module1() public {
        _effects(bVector(4, 16, true));
    }

    /// @dev Non-zero module whose address has no code on this chain: MIGRA does not require code (spec §6.4).
    /// Uses the order-only verifier because the signed corpus module (0xA006) holds the cold runtime here. SLH: 4.
    function test_MIGRA_8_effects_moduleWithoutCode_yesVerifier() public {
        bytes memory good = migraOf(born(bVector(0, 0, true)));
        Migra memory m = parseMigra(good);
        address target = address(0xC0FFEE);
        assertEq(target.code.length, 0, "setup: target module has no code");
        installYesVerifier();
        migrates(withModule(good, m, target, keccak256("future module")), "module without code");
    }

    /// @dev A MIGRA without certificates writes neither PQ_ROOT_SLOT nor PUBLISHED_SLOT, and the counters of the
    /// state word (nonce, updateNonce, commitmentHigh) keep their values (spec §5.5, §6.4). Positive control of the
    /// zero, same account, same frame, same method: the write of STATE_SLOT in the same delivery (assertMigrated),
    /// and the MIGRA with one certificate of the same account, on the same state, whose write of PQ_ROOT_SLOT is
    /// recorded. SLH: 2 + 2 + 4.
    function test_MIGRA_8_effects_k0_noRootWrite_countersKept() public {
        (, bytes[] memory one) = readVector(A_K1);
        bytes memory wire = migraOf(born(A_K0));
        uint256 snap = vm.snapshotState();
        uint256 st = stateWord();
        Delivery memory r = migrates(wire, "k = 0");
        for (uint256 i = 0; i < r.writes.length; i++) {
            assertTrue(slotBit(r.writes[i]) != W_ROOT, "PQ_ROOT_SLOT written without certificates");
            assertTrue(slotBit(r.writes[i]) != W_PUBLISHED, "PUBLISHED_SLOT written");
        }
        assertEq(stateWord() & ~MODE_PQ, st, "only MODE_PQ changes in the state word");
        vm.revertToState(snap);
        r = migrates(migraOf(one), "positive control: k = 1 on the same state");
        assertTrue(writeSet(r) & W_ROOT != 0, "positive control: the write of PQ_ROOT_SLOT is recorded");
    }

    /// @dev Synthetic counters: nonce and updateNonce at their maxima, commitmentHigh mutated, PUBLISHED_SLOT set.
    function _maxCounters() private returns (bytes32 published) {
        uint256 st = stateWord() | uint256(type(uint40).max) | (uint256(type(uint16).max) << 40);
        syntheticState(st ^ (uint256(1) << 200));
        published = bytes32((uint256(1) << 48) | (uint256(3) << 32) | uint256(1));
        vm.store(acct, bytes32(PUBLISHED_SLOT), published);
    }

    /// @dev Certificates at the head carry PqOpening and leave the state word to MIGRA (DS-32); MIGRA uses neither
    /// nonce nor updateNonce, so it checks no Overflow on them: nonce 2^40 - 1, updateNonce 2^16 - 1, a mutated
    /// commitmentHigh and a non-zero PUBLISHED_SLOT stay unchanged (spec §5.4, §5.5, §6.4, §7.8: the counters not
    /// used by a path stay unchanged). Synthetic state. SLH: 2 + 4.
    function test_MIGRA_8_effects_synthetic_maxCountersKept_accountA_k1() public {
        bytes memory wire = migraOf(born(A_K1));
        bytes32 published = _maxCounters();
        migrates(wire, "maximal counters, k = 1");
        assertEq(vm.load(acct, bytes32(PUBLISHED_SLOT)), published, "PUBLISHED_SLOT preserved");
    }

    /// @dev The same with a certificate that adds a fingerprint and a non-zero module. Synthetic state. SLH: 4 + 5.
    function test_MIGRA_8_effects_synthetic_maxCountersKept_accountB_k1_q1_module1() public {
        bytes memory wire = migraOf(born(bVector(1, 1, true)));
        bytes32 published = _maxCounters();
        migrates(wire, "maximal counters, k = 1, module");
        assertEq(vm.load(acct, bytes32(PUBLISHED_SLOT)), published, "PUBLISHED_SLOT preserved");
    }

    /// @dev Non-zero nonce, updateNonce, mutated commitmentHigh (DS-32: MIGRA does not open the curve commitment)
    /// and non-zero PUBLISHED_SLOT are preserved unchanged (spec §5.4, §5.5, §6.4). SLH: 4.
    function test_MIGRA_8_effects_nonZeroCountersAndPublishedKept_ds32() public {
        bytes memory wire = migraOf(born(A_K0));
        uint256 st = (stateWord() | uint256(7) | (uint256(3) << 40)) ^ (uint256(1) << 128);
        syntheticState(st);
        bytes32 pubSlot = bytes32(uint256(keccak256("glaux.account.published")) - 1);
        bytes32 pubVal = bytes32((uint256(1) << 48) | (uint256(3) << 32) | uint256(1));
        vm.store(acct, pubSlot, pubVal);
        migrates(wire, "non-zero counters, mutated commitmentHigh, published");
        assertEq(vm.load(acct, pubSlot), pubVal, "PUBLISHED_SLOT preserved");
    }

    // -------------------------------------------------------- group 9: verifications on a second delivery

    /// @dev First delivery: effects. Second delivery of the same bytes on the same state: every verification that
    /// spec §6.2, §7.7 and §7.8 give (each leg and proof on its exact digest, once) and no other, and the same
    /// effects. Storage is observed with vm.record only.
    function _secondDelivery(string memory id) private {
        bytes memory wire = migraOf(born(id));
        uint256 snap = vm.snapshotState();
        Delivery memory first = migrates(wire, string.concat(id, ": first delivery"));
        bytes32[5] memory after1 = fiveSlots(acct);
        vm.revertToState(snap);
        bytes32[5] memory before = fiveSlots(acct);
        uint256 accountBalance = acct.balance;
        uint256 senderBalance = world.sender.balance;
        expectAllVerifications(wire);
        Delivery memory second = deliver(wire, 0);
        assertMigrated(wire, before, accountBalance, senderBalance, second, string.concat(id, ": second delivery"));
        bytes32[5] memory after2 = fiveSlots(acct);
        for (uint256 i = 0; i < 5; i++) {
            assertEq(after2[i], after1[i], "the two deliveries end in the same slots");
        }
        assertEq(second.logs.length, first.logs.length, "the two deliveries emit the same number of events");
    }

    /// @dev SLH: 2 + 2 x 2.
    function test_MIGRA_9_slhCount_accountA_k0() public {
        _secondDelivery(A_K0);
    }

    /// @dev SLH: 2 + 2 x 4.
    function test_MIGRA_9_slhCount_accountA_k1() public {
        _secondDelivery(A_K1);
    }

    /// @dev SLH: 2 + 2 x 10.
    function test_MIGRA_9_slhCount_accountA_k4() public {
        _secondDelivery(A_K4);
    }

    /// @dev SLH: 4 + 2 x 5.
    function test_MIGRA_9_slhCount_accountB_k1_q1_module1() public {
        _secondDelivery(bVector(1, 1, true));
    }

    /// @dev SLH: 4 + 2 x 9.
    function test_MIGRA_9_slhCount_accountB_k2_q3_module1() public {
        _secondDelivery(bVector(2, 3, true));
    }

    /// @dev SLH: 4 + 2 x 26 = 56.
    function test_MIGRA_9_slhCount_accountB_k4_q16_module1() public {
        _secondDelivery(bVector(4, 16, true));
    }

    // ------------------------------------------------------------------------- group 5: no chainId

    /// @dev The same MIGRA bytes on a second world: same account, same state, another chainId. Both succeed with
    /// the same slots and events (spec §5.7: the MIGRA family has no chainId; §6.4). SLH: 4 + 4 x 5.
    function test_MIGRA_noChainId_sameBytesOnAnotherChain() public {
        bytes memory wire = migraOf(born(bVector(1, 1, true)));
        uint256 snap = vm.snapshotState();
        Delivery memory a = migrates(wire, "chain of the vector");
        bytes32[5] memory slotsA = fiveSlots(acct);
        vm.revertToState(snap);
        uint256[3] memory chains = [uint256(1), uint256(10), uint256(8453)];
        for (uint256 i = 0; i < 3; i++) {
            vm.revertToState(snap);
            vm.chainId(chains[i]);
            Delivery memory b = migrates(wire, string.concat("chain ", vm.toString(chains[i])));
            bytes32[5] memory slotsB = fiveSlots(acct);
            for (uint256 s = 0; s < 5; s++) {
                assertEq(slotsB[s], slotsA[s], "the same slots on both chains");
            }
            assertEq(b.logs.length, a.logs.length, "the same number of events on both chains");
            for (uint256 e = 0; e < a.logs.length; e++) {
                assertEq(b.logs[e].data, a.logs[e].data, "the same event data on both chains");
                assertEq(b.logs[e].topics[0], a.logs[e].topics[0], "the same event topic on both chains");
            }
        }
    }

    /// @dev A second chain for a MIGRA without certificates, account A. SLH: 2 + 2 x 2.
    function test_MIGRA_noChainId_accountA_k0_twoChains() public {
        bytes memory wire = migraOf(born(A_K0));
        uint256 snap = vm.snapshotState();
        migrates(wire, "chain of the vector");
        bytes32[5] memory slotsA = fiveSlots(acct);
        vm.revertToState(snap);
        vm.chainId(137);
        migrates(wire, "chain 137");
        bytes32[5] memory slotsB = fiveSlots(acct);
        for (uint256 s = 0; s < 5; s++) {
            assertEq(slotsB[s], slotsA[s], "the same slots on both chains");
        }
    }

    // --------------------------------------------------------- group 6: no ecrecover and no 0x100

    /// @dev The detectors see what they must see: a STATICCALL to 0x01 is an expected call, and a call to the
    /// marker placed at 0x100 leaves one storage read there. Green on any tree (bench control).
    function test_MIGRA_noCurveBackend_detectorsSeeCalls() public {
        vm.expectCall(PRECOMPILE_ECRECOVER, bytes(""), uint64(1));
        (bool ok,) = PRECOMPILE_ECRECOVER.staticcall(new bytes(128));
        assertTrue(ok, "ecrecover answered");
        vm.etch(PRECOMPILE_P256, MARKER_CODE);
        vm.record();
        (ok,) = PRECOMPILE_P256.staticcall(new bytes(160));
        (bytes32[] memory reads,) = vm.accesses(PRECOMPILE_P256);
        vm.stopRecord();
        assertTrue(ok, "marker answered");
        assertEq(reads.length, 1, "the marker counts its call");
    }

    /// @dev MIGRA with certificates and new fingerprints: no call to ecrecover (0x01), none to 0x100, none to the
    /// software P-256 verifier (the pseudocode of spec §7.8 has no curve step). 0x100 without code: MIGRA succeeds
    /// (spec §6.4). Positive control of the two zero read counts first, on the same account and state, same path,
    /// same method: the curve probe at the verifier address calls both markers from the deepest frame of the MIGRA
    /// path (account, cold runtime, checks contract, verifier) once per verification, and both counts see each call.
    /// The calls to 0x01 of the probe precede the expectation of zero calls, which counts only later calls.
    /// SLH: 4 + 5 + 5 + 5.
    function test_MIGRA_noCurveBackend_noEcrecoverNo0x100() public {
        bytes memory wire = migraOf(born(bVector(1, 1, true)));
        uint256 n = verificationsOf(parseMigra(wire));
        uint256 snap = vm.snapshotState();
        assertEq(PRECOMPILE_P256.code.length, 0, "0x100 has no code on this chain");
        migrates(wire, "0x100 without code");
        address[] memory watched = new address[](2);
        (watched[0], watched[1]) = (PRECOMPILE_P256, P256_SOFT_ADDR);
        // Positive control.
        vm.revertToState(snap);
        vm.etch(PRECOMPILE_P256, MARKER_CODE);
        vm.etch(P256_SOFT_ADDR, MARKER_CODE);
        installCurveProbe();
        bytes32[5] memory before = fiveSlots(acct);
        uint256 accountBalance = acct.balance;
        uint256 senderBalance = world.sender.balance;
        (Delivery memory r, bytes32[][] memory reads,) = deliverWatching(wire, watched);
        assertMigrated(wire, before, accountBalance, senderBalance, r, "positive control: curve probe");
        assertEq(reads[0].length, n, "positive control: each call to 0x100 from the MIGRA path is counted");
        assertEq(reads[1].length, n, "positive control: each call to the software P-256 verifier is counted");
        // The zeros.
        vm.revertToState(snap);
        vm.etch(PRECOMPILE_P256, MARKER_CODE);
        vm.etch(P256_SOFT_ADDR, MARKER_CODE);
        before = fiveSlots(acct);
        accountBalance = acct.balance;
        senderBalance = world.sender.balance;
        vm.expectCall(PRECOMPILE_ECRECOVER, bytes(""), uint64(0));
        (r, reads,) = deliverWatching(wire, watched);
        assertMigrated(wire, before, accountBalance, senderBalance, r, "with markers");
        assertEq(reads[0].length, 0, "a call to 0x100 on the MIGRA path");
        assertEq(reads[1].length, 0, "a call to the software P-256 verifier on the MIGRA path");
    }

    /// @dev Positive control of the expectation of zero calls to 0x01 above, with the same cheatcode on the same
    /// path: the curve probe at the verifier address calls ecrecover from the deepest frame of the MIGRA path, once
    /// per verification, and vm.expectCall counts exactly those calls (a counted expectation can be set once per
    /// test, so the control lives in its own test on the same account, state and wire). SLH: 4 + 5.
    function test_MIGRA_noCurveBackend_expectCallSeesNestedCalls() public {
        bytes memory wire = migraOf(born(bVector(1, 1, true)));
        uint256 n = verificationsOf(parseMigra(wire));
        vm.etch(PRECOMPILE_P256, MARKER_CODE);
        vm.etch(P256_SOFT_ADDR, MARKER_CODE);
        installCurveProbe();
        vm.expectCall(PRECOMPILE_ECRECOVER, bytes(""), uint64(n));
        migrates(wire, "curve probe");
    }

    // ------------------------------------------------------------------ group 7: no write outside the account

    /// @dev A successful MIGRA writes the storage of the account only (spec §5.1: the cold runtime has no CALL; the
    /// checks contract and the verifier run under STATICCALL): no write in the storage of the implementation, the
    /// cold runtime, the checks contract, the verifier, the software P-256 verifier, the entry contract, EntryPoint,
    /// the sender or the module that the wire names. Positive control first, same account and state, same frame and
    /// method: a stand-in at the cold address CALLs a writing contract from the frame of the account before running
    /// the real cold runtime; that write is recorded under the address of the writing contract. The check covers the
    /// named addresses only. SLH: 4 + 5 + 5.
    function test_MIGRA_8_effects_noWriteOutsideTheAccount() public {
        bytes memory wire = migraOf(born(bVector(1, 1, true)));
        Migra memory m = parseMigra(wire);
        address[10] memory named = [
            IMPL_ADDR,
            COLD_ADDR,
            CHECKS_ADDR,
            SLH_VERIFIER_ADDR,
            P256_SOFT_ADDR,
            ENTRY_ADDR,
            ENTRYPOINT,
            world.sender,
            m.module,
            SCRIBBLE
        ];
        address[] memory watched = new address[](named.length);
        for (uint256 i = 0; i < named.length; i++) {
            watched[i] = named[i];
        }
        uint256 snap = vm.snapshotState();
        // Positive control.
        vm.etch(REAL_COLD, COLD_ADDR.code);
        vm.etch(SCRIBBLE, SCRIBBLE_CODE);
        vm.etch(COLD_ADDR, address(new MigraColdScribbleDouble(REAL_COLD, SCRIBBLE)).code);
        bytes32[5] memory before = fiveSlots(acct);
        uint256 accountBalance = acct.balance;
        uint256 senderBalance = world.sender.balance;
        (Delivery memory r,, bytes32[][] memory writes) = deliverWatching(wire, watched);
        assertMigrated(wire, before, accountBalance, senderBalance, r, "positive control: writing stand-in");
        assertEq(writes[9].length, 1, "positive control: the write in another contract is recorded");
        assertEq(writes[9][0], keccak256(wire), "positive control: the recorded slot");
        // The zeros.
        vm.revertToState(snap);
        before = fiveSlots(acct);
        accountBalance = acct.balance;
        senderBalance = world.sender.balance;
        (r,, writes) = deliverWatching(wire, watched);
        assertMigrated(wire, before, accountBalance, senderBalance, r, "real cold runtime");
        for (uint256 i = 0; i < named.length; i++) {
            assertEq(
                writes[i].length, 0, string.concat("a write outside the account, watched address ", vm.toString(i))
            );
        }
    }
}
