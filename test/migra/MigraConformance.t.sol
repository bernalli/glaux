// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ECall, ECert, EPqOpening, EPqSig, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {VoteOp} from "../lib/Vote.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {MigraKit, MigraWorld} from "./MigraKit.sol";

/// @notice MIGRA through the account, the cold runtime and the checks contract as deployed, with the real SLH-DSA
/// verifier (spec §5.1, §5.6 port 2, §6.4, §7.8).
/// @dev Frames with real SLH-DSA verifications are measured with vm.record, vm.accesses and vm.expectCall only. The
/// state diff is used around curve operations alone.
contract MigraConformanceTest is MigraKit {
    uint256 private constant T0 = 1_750_000_000;
    bytes32 private constant UOH = keccak256("glaux.migra.userOpHash");
    bytes32 private constant HASH = keccak256("glaux.migra.message");
    bytes4 private constant MAGIC = 0x1626ba7e;
    bytes4 private constant NOT_MAGIC = 0xffffffff;
    /// @dev keccak256("glaux.account.initPolicy") - 1 (src/lib/GlauxConstants.sol).
    uint256 private constant INIT_POLICY_SLOT_ = uint256(keccak256("glaux.account.initPolicy")) - 1;

    /// @dev The curve operations of one account, signed on its state after the birth.
    struct CurveOps {
        uint40 validUntil;
        bytes spend;
        bytes exec;
        PackedUserOperation op;
        bytes message;
    }

    function setUp() public override {
        super.setUp();
        installEntry();
        installRealSlhVerifier();
        vm.warp(T0);
    }

    // =========================================================================================================
    // Success: writes, events and the single path account -> cold runtime -> checks contract
    // =========================================================================================================

    /// @notice No certificate, a module: STATE_SLOT, MODULE_SLOT and MODULE_HASH_SLOT are written once each and the
    /// root slot is not written; one Migrated; the cold runtime is entered once with the calldata of the account,
    /// the checks contract is called once with the canonical request, the verifier twice (spec §5.1, §5.6, §7.8).
    function test_migra_noCertificate_module() public {
        MigraWorld memory w = loadWorld();
        born(w);
        bytes memory data = signedPlainModule(w);
        Vm.Log[] memory logs = _migrate(w, data, w.root0, w.root0, w.module, w.moduleCodeHash, 2);
        assertEq(logs.length, 1, "one event");
        assertMigratedLog(logs[0], w.b.acct, w.module, w.moduleCodeHash);
    }

    /// @notice No certificate, no module: the two module slots are written with zero (spec §7.8).
    function test_migra_noCertificate_noModule() public {
        MigraWorld memory w = loadWorld();
        born(w);
        bytes memory data = signedPlainNone(w);
        Vm.Log[] memory logs = _migrate(w, data, w.root0, w.root0, address(0), bytes32(0), 2);
        assertEq(logs.length, 1, "one event");
        assertMigratedLog(logs[0], w.b.acct, address(0), bytes32(0));
    }

    /// @notice Two certificates in front: one PqChanged per certificate in order, then Migrated; the root slot takes
    /// the root of the last certificate with one write. Seven verifications: two pairs, one proof, the tail pair.
    function test_migra_twoCertificates_module() public {
        MigraWorld memory w = loadWorld();
        born(w);
        bytes memory data = chainMigra(w, chainSigs(w));
        Vm.Log[] memory logs = _migrate(w, data, w.root0, w.root2, w.module, w.moduleCodeHash, 7);
        assertEq(logs.length, 3, "two PqChanged and Migrated");
        assertPqChanged(logs[0], w.b.acct, 2, w.ids1);
        assertPqChanged(logs[1], w.b.acct, 3, w.ids2);
        assertMigratedLog(logs[2], w.b.acct, w.module, w.moduleCodeHash);
    }

    function _migrate(
        MigraWorld memory w,
        bytes memory data,
        bytes32 storedRoot,
        bytes32 finalRoot,
        address module,
        bytes32 moduleCodeHash,
        uint64 verifications
    ) private returns (Vm.Log[] memory logs) {
        address acct = w.b.acct;
        uint256[4] memory before = snapshotSlots(acct);
        assertEq(before[0], birthWord(w.b.c), "pre-state: the word of the birth");
        vm.expectCall(COLD_ADDR, data, 1);
        vm.expectCall(COLD_ADDR, "", 1);
        vm.expectCall(CHECKS_ADDR, migraRequest(storedRoot, data), 1);
        vm.expectCall(CHECKS_ADDR, "", 1);
        vm.expectCall(SLH_VERIFIER_ADDR, "", verifications);
        vm.recordLogs();
        vm.record();
        (bool ok, bytes memory ret) = acct.call(data);
        (, bytes32[] memory writes) = vm.accesses(acct);
        logs = vm.getRecordedLogs();
        assertTrue(ok, "MIGRA rejected");
        assertEq(ret.length, 0, "MIGRA returns nothing");
        assertMigrated(acct, before, finalRoot, module, moduleCodeHash, "MIGRA");
        bool rootChanged = finalRoot != storedRoot;
        // v0.6.0: the initPolicy slot is written with the two module slots (zero here: the signed operations carry
        // initPolicyHash = 0).
        assertEq(writes.length, rootChanged ? 5 : 4, "storage writes");
        assertEq(writesTo(writes, STATE_SLOT), 1, "STATE_SLOT written once");
        assertEq(writesTo(writes, PQ_ROOT_SLOT), rootChanged ? 1 : 0, "root slot written only when it changes");
        assertEq(writesTo(writes, MODULE_SLOT), 1, "MODULE_SLOT written once");
        assertEq(writesTo(writes, MODULE_HASH_SLOT), 1, "MODULE_HASH_SLOT written once");
        assertEq(writesTo(writes, INIT_POLICY_SLOT_), 1, "INIT_POLICY_SLOT written once");
        assertEq(vm.load(acct, bytes32(INIT_POLICY_SLOT_)), bytes32(0), "INIT_POLICY_SLOT value");
        assertEq(publishedOf(acct), 0, "PUBLISHED_SLOT");
    }

    // =========================================================================================================
    // The account in the digests (spec §5.6: the checks contract uses its caller)
    // =========================================================================================================

    /// @notice The signed operation of one account sent to another account with the same stored root: BadAuth.
    function test_migra_signaturesOfAnotherAccount_badAuth() public {
        MigraWorld memory w = loadWorld();
        bytes32 c = keccak256("glaux.migra.other-account");
        address other = createClone(c);
        forgeAnchor(other, c, w.root0, 0);
        assertTrue(other != w.b.acct, "another account");
        expectRefused(other, signedPlainModule(w), errBadAuth(), "signatures of another account");
    }

    /// @notice Port 2 called by a stranger with the request of the account: BadAuth. Called by the account: the 26
    /// words (word 25 is initPolicyHash) of the reference reply of this kit, for no certificate and for two.
    function test_port2_bindsItsCaller_andRepliesAsTheReference() public {
        MigraWorld memory w = loadWorld();
        bytes memory plain = migraRequest(w.root0, signedPlainModule(w));
        (bool ok, bytes memory ret) = CHECKS_ADDR.staticcall(plain);
        assertFalse(ok, "a stranger got a reply");
        assertEq(ret, errBadAuth(), "stranger: revert data");

        vm.prank(w.b.acct);
        (ok, ret) = CHECKS_ADDR.staticcall(plain);
        assertTrue(ok, "port 2 rejected the account");
        assertEq(ret, plainReply(w, w.module, w.moduleCodeHash), "reply without certificates");

        vm.prank(w.b.acct);
        (ok, ret) = CHECKS_ADDR.staticcall(migraRequest(w.root0, chainMigra(w, chainSigs(w))));
        assertTrue(ok, "port 2 rejected the chain");
        assertEq(ret, chainReply(w), "reply with two certificates");
    }

    // =========================================================================================================
    // After MIGRA every curve operation is refused (spec §6.4)
    // =========================================================================================================

    /// @notice The same bytes before and after MIGRA. Before: the spend, the 4337 execution, the userOp validation
    /// and the ERC-1271 check succeed, and the state guard of SEL_CONFIG and SEL_UPDATE_SPEND lets an empty body
    /// reach the grammar. After: BadState with no write and no log, and NoModule for the 4337 execution, which
    /// selects the module of a MIGRA that installed none (spec §6.5); validateUserOp returns 1 and isValidSignature
    /// 0xffffffff; neither ecrecover nor a P-256 verifier is called.
    function test_afterMigra_everyCurveOperation_isRefused() public {
        MigraWorld memory w = loadWorld();
        born(w);
        address acct = w.b.acct;
        vm.deal(acct, 1 ether);
        CurveOps memory o = _curveOps(w);
        bytes memory config = abi.encodePacked(SEL_CONFIG);
        bytes memory updateSpend = abi.encodePacked(SEL_UPDATE_SPEND);

        uint256 snap = vm.snapshotState();
        (bool ok,) = acct.call(o.spend);
        assertTrue(ok, "control: the spend is accepted before MIGRA");
        vm.revertToState(snap);
        vm.prank(ENTRYPOINT);
        (ok,) = acct.call(o.exec);
        assertTrue(ok, "control: the 4337 execution is accepted before MIGRA");
        vm.revertToState(snap);
        PqaValidation memory r = validateAsEntryPoint(acct, o.op, UOH);
        assertTrue(r.ok, "control: validateUserOp reverted before MIGRA");
        assertEq(r.validationData, uint256(o.validUntil) << 160, "control: validationData before MIGRA");
        vm.revertToState(snap);
        assertEq(_isValid(acct, o.message), MAGIC, "control: ERC-1271 before MIGRA");
        expectRefused(acct, config, errBadEncoding(), "control: empty SEL_CONFIG before MIGRA");
        expectRefused(acct, updateSpend, errBadEncoding(), "control: empty SEL_UPDATE_SPEND before MIGRA");
        vm.revertToStateAndDelete(snap);

        bytes memory migra = signedPlainNone(w);
        (ok,) = acct.call(migra);
        assertTrue(ok, "MIGRA rejected");
        assertEq(stateOf(acct), birthWord(w.b.c) | MODE_PQ, "state after MIGRA");

        vm.expectCall(address(1), "", 0);
        vm.expectCall(address(0x100), "", 0);
        vm.expectCall(P256_SOFT_ADDR, "", 0);
        vm.expectCall(SLH_VERIFIER_ADDR, "", 0);
        expectRefused(acct, o.spend, errBadState(), "spend after MIGRA");
        expectRefused(acct, ENTRYPOINT, o.exec, errBadState(), "4337 execution after MIGRA");
        expectRefused(acct, config, errBadState(), "SEL_CONFIG after MIGRA");
        expectRefused(acct, updateSpend, errBadState(), "SEL_UPDATE_SPEND after MIGRA");
        expectRefused(acct, migra, errBadState(), "the same MIGRA again");
        expectRefused(acct, signedPlainModule(w), errBadState(), "another MIGRA");

        uint256[4] memory slots = snapshotSlots(acct);
        vm.record();
        r = validateAsEntryPoint(acct, o.op, UOH);
        (, bytes32[] memory writes) = vm.accesses(acct);
        assertTrue(r.ok, "validateUserOp reverted after MIGRA");
        assertEq(r.validationData, 1, "validateUserOp after MIGRA");
        assertEq(r.logs.length, 0, "validateUserOp after MIGRA: log");
        assertEq(writes.length, 0, "validateUserOp after MIGRA: storage write");
        assertEq(_isValid(acct, o.message), NOT_MAGIC, "ERC-1271 after MIGRA");
        assertSlotsUnchanged(acct, slots);
    }

    function _curveOps(MigraWorld memory w) private view returns (CurveOps memory o) {
        address acct = w.b.acct;
        o.validUntil = uint40(block.timestamp + 1 days);
        ECall[] memory cs = new ECall[](1);
        cs[0] = ECall(RECIPIENT, 1 wei, 40_000, "");
        VoteOp memory spend = spendVote(acct, block.chainid, uint64(0), o.validUntil, GlauxRef.callsHash(cs));
        o.spend = abi.encodePacked(SEL_SPEND, sigPrefix(w.b, 0, 1, o.validUntil, spend), GlauxEncoder.calls(cs));
        o.exec = abi.encodePacked(SEL_EXEC4337, w.b.c, uint16(0), GlauxEncoder.calls(cs));
        o.op.sender = acct;
        o.op.callData = o.exec;
        o.op.signature = sigPrefix(w.b, 0, 1, o.validUntil, userOpVote(acct, UOH, o.validUntil));
        o.message = sigPrefix(w.b, 0, 1, o.validUntil, messageVote(acct, block.chainid, HASH, o.validUntil));
    }

    function _isValid(address acct, bytes memory signature) private view returns (bytes4) {
        (bool ok, bytes memory ret) = acct.staticcall(abi.encodeCall(IGlauxAccount.isValidSignature, (HASH, signature)));
        assertTrue(ok && ret.length == 32, "isValidSignature reverted");
        return abi.decode(ret, (bytes4));
    }

    // =========================================================================================================
    // Curve operations reach neither the checks contract nor the cold runtime (spec §5.1)
    // =========================================================================================================

    function test_curveOperations_reachNeitherChecksNorCold() public {
        MigraWorld memory w = loadWorld();
        born(w);
        address acct = w.b.acct;
        vm.deal(acct, 1 ether);
        CurveOps memory o = _curveOps(w);

        uint256 snap = vm.snapshotState();
        startDiff();
        (bool ok,) = acct.call(o.spend);
        _assertHotOnly(stopDiff(), ok, "spend");
        vm.revertToState(snap);

        startDiff();
        vm.prank(ENTRYPOINT);
        (ok,) = acct.call(o.exec);
        _assertHotOnly(stopDiff(), ok, "4337 execution");
        vm.revertToState(snap);

        bytes memory validate = abi.encodeCall(IGlauxAccount.validateUserOp, (o.op, UOH, 0));
        startDiff();
        vm.prank(ENTRYPOINT);
        (ok,) = acct.call(validate);
        _assertHotOnly(stopDiff(), ok, "validateUserOp");
        vm.revertToStateAndDelete(snap);

        startDiff();
        (ok,) = acct.staticcall(abi.encodeCall(IGlauxAccount.isValidSignature, (HASH, o.message)));
        _assertHotOnly(stopDiff(), ok, "isValidSignature");
    }

    function _assertHotOnly(Vm.AccountAccess[] memory a, bool ok, string memory label) private pure {
        assertTrue(ok, string.concat(label, ": rejected"));
        assertGt(a.length, 0, string.concat(label, ": empty trace"));
        assertNoAccess(a, CHECKS_ADDR);
        assertNoAccess(a, COLD_ADDR);
        assertNoAccess(a, SLH_VERIFIER_ADDR);
    }

    // =========================================================================================================
    // State guard of MIGRA: in the cold runtime, before the checks contract (spec §5.1, §7.8)
    // =========================================================================================================

    /// @notice With a valid signed operation, LOCK or MODE_PQ set or ANCHORED clear give BadState, and the checks
    /// contract is not called. UPGRADED is left to the tests of the upgraded copy.
    function test_guard_refusesBeforeTheChecksContract() public {
        MigraWorld memory w = loadWorld();
        born(w);
        address acct = w.b.acct;
        bytes memory data = signedPlainModule(w);
        uint256 st = stateOf(acct);
        vm.expectCall(CHECKS_ADDR, "", 0);
        uint256[3] memory bits = [LOCK, MODE_PQ, LOCK | MODE_PQ];
        for (uint256 i = 0; i < bits.length; i++) {
            vm.store(acct, bytes32(STATE_SLOT), bytes32(st | bits[i]));
            expectRefused(acct, data, errBadState(), string.concat("guard, flags ", vm.toString(bits[i] >> 56)));
        }
        vm.store(acct, bytes32(STATE_SLOT), bytes32(st & ~ANCHORED));
        expectRefused(acct, data, errBadState(), "guard, ANCHORED clear");
        vm.store(acct, bytes32(STATE_SLOT), bytes32(0));
        expectRefused(acct, data, errBadState(), "guard, state zero");
    }

    // =========================================================================================================
    // Order of the checks after the guard (spec §7.8): with two defects, the error of the earlier check
    // =========================================================================================================

    function testFuzz_migra_strictPrefix(uint256 end) public {
        MigraWorld memory w = loadWorld();
        born(w);
        bytes memory data = signedPlainModule(w);
        end = bound(end, 4, data.length - 1);
        expectRefused(w.b.acct, _cut(data, end), errBadEncoding(), "strict prefix");
    }

    function test_order_prefixDefectsBeforeTail() public {
        MigraWorld memory w = loadWorld();
        born(w);
        bytes memory data = abi.encodePacked(SEL_MIGRA, uint8(5));
        vm.store(w.b.acct, bytes32(STATE_SLOT), bytes32(birthWord(w.b.c) | LOCK));
        expectRefused(w.b.acct, data, errBadState(), "guard before count");
        vm.store(w.b.acct, bytes32(STATE_SLOT), bytes32(birthWord(w.b.c)));
        expectRefused(w.b.acct, data, errBadEncoding(), "count before missing certificates");

        bytes[7] memory sigs = chainSigs(w);
        sigs[0] = blankSig();
        data = bytes.concat(chainMigra(w, sigs), hex"00");
        expectRefused(w.b.acct, data, errBadAuth(), "certificate pair before trailing byte");

        sigs = chainSigs(w);
        sigs[4] = blankSig();
        data = chainMigra(w, sigs);
        // PqOpening(132) || module(20) || moduleCodeHash(32) || initPolicyHash(32) || PqPair.
        uint256 tail = data.length - (132 + 20 + 32 + 32 + 2 * 7889);
        data[tail + 3] ^= bytes1(uint8(1));
        expectRefused(w.b.acct, data, errBadAuth(), "new-key proof before tail root");
    }

    function test_order_grammarOfK_first() public {
        MigraWorld memory w = loadWorld();
        born(w);
        bytes memory data = signedPlainModule(w);
        data[4] = 0x05;
        expectRefused(w.b.acct, data, errBadEncoding(), "k = 5");
        expectRefused(w.b.acct, abi.encodePacked(SEL_MIGRA), errBadEncoding(), "empty body");
    }

    /// @notice The tail opening is compared with the stored root before the rest of the tail is read: a wrong
    /// opening is BadConfig even with a trailing byte, a truncated pair or an invalid module pair behind it.
    function test_order_tailRoot_beforeTailGrammar() public {
        MigraWorld memory w = loadWorld();
        born(w);
        address acct = w.b.acct;
        bytes memory wrong = _tail(EPqOpening(2, w.ids0), w.module, bytes32(0), _blank(0, w.pk0), _blank(2, w.pk2));
        expectRefused(acct, wrong, errBadConfig(), "wrong opening, invalid module pair");
        expectRefused(acct, bytes.concat(wrong, hex"00"), errBadConfig(), "wrong opening, trailing byte");
        expectRefused(acct, _cut(wrong, 4 + 1 + 132 + 10), errBadConfig(), "wrong opening, tail cut");

        bytes memory right = plainMigra(w, w.module, w.moduleCodeHash, blankSig(), blankSig());
        vm.store(acct, bytes32(PQ_ROOT_SLOT), bytes32(0));
        expectRefused(acct, right, errBadConfig(), "stored root zero");
    }

    /// @notice The exact end is checked before the module triple (`module(20) || moduleCodeHash(32) ||
    /// initPolicyHash(32)`, 84 B), and the module triple before the signature pair.
    function test_order_exactEnd_modulePair_thenPair() public {
        MigraWorld memory w = loadWorld();
        born(w);
        address acct = w.b.acct;
        vm.expectCall(SLH_VERIFIER_ADDR, "", 0);
        EPqOpening memory open = EPqOpening(1, w.ids0);
        // Invalid module pair and a pair in decreasing order.
        bytes memory bad = _tail(open, w.module, bytes32(0), _blank(2, w.pk2), _blank(0, w.pk0));
        expectRefused(acct, bytes.concat(bad, hex"00"), errBadEncoding(), "trailing byte before the module pair");
        expectRefused(acct, _cut(bad, bad.length - 1), errBadEncoding(), "cut before the module pair");
        expectRefused(acct, bad, errBadConfig(), "module without code hash before the pair");
        bad = _tail(open, address(0), w.moduleCodeHash, _blank(2, w.pk2), _blank(0, w.pk0));
        expectRefused(acct, bad, errBadConfig(), "code hash without module before the pair");
        bad = _tail(open, w.module, EMPTY_CODE_HASH, _blank(2, w.pk2), _blank(0, w.pk0));
        expectRefused(acct, bad, errBadConfig(), "hash of the empty code before the pair");
        // An initPolicyHash without a module is an invalid triple.
        bad = GlauxEncoder.opMigra(
            new ECert[](0),
            open,
            address(0),
            bytes32(0),
            keccak256("glaux.migra.initPolicy"),
            _blank(2, w.pk2),
            _blank(0, w.pk0)
        );
        expectRefused(acct, bad, errBadConfig(), "initPolicyHash without a module before the pair");

        // Valid module pair: the pair is refused without a verification.
        address m = w.module;
        bytes32 h = w.moduleCodeHash;
        expectRefused(acct, _tail(open, m, h, _blank(2, w.pk2), _blank(0, w.pk0)), errBadAuth(), "decreasing order");
        expectRefused(acct, _tail(open, m, h, _blank(0, w.pk0), _blank(0, w.pk0)), errBadAuth(), "same position");
        expectRefused(acct, _tail(open, m, h, _blank(0, w.pk0), _blank(1, w.pk2)), errBadAuth(), "empty position");
        expectRefused(acct, _tail(open, m, h, _blank(0, w.pk2), _blank(2, w.pk0)), errBadAuth(), "keys swapped");
        expectRefused(acct, _tail(open, m, h, _blank(0, w.pk0), _blank(2, w.pkNew)), errBadAuth(), "foreign key");
    }

    /// @notice A well-formed operation whose signatures no key produced: BadAuth, after a verification.
    function test_order_pairSignatures_last() public {
        MigraWorld memory w = loadWorld();
        born(w);
        vm.expectCall(SLH_VERIFIER_ADDR, "", 1);
        bytes memory data = plainMigra(w, w.module, w.moduleCodeHash, blankSig(), blankSig());
        expectRefused(w.b.acct, data, errBadAuth(), "blank signatures");
    }

    /// @notice One valid signature is not a pair: the second position decides too.
    function test_order_oneValidSignature_badAuth() public {
        MigraWorld memory w = loadWorld();
        born(w);
        bytes32 d = migraDigest(w.b.acct, w.root0, w.module, w.moduleCodeHash);
        bytes memory a = vectorSig(w, 0, "plain.module.a", w.pk0, d);
        bytes memory b = vectorSig(w, 1, "plain.module.b", w.pk2, d);
        address m = w.module;
        bytes32 h = w.moduleCodeHash;
        expectRefused(w.b.acct, plainMigra(w, m, h, a, blankSig()), errBadAuth(), "second signature blank");
        expectRefused(w.b.acct, plainMigra(w, m, h, blankSig(), b), errBadAuth(), "first signature blank");
        expectRefused(w.b.acct, plainMigra(w, m, h, b, a), errBadAuth(), "signatures swapped");
        // The pair signed for one module pair does not move to another.
        expectRefused(w.b.acct, plainMigra(w, address(0), bytes32(0), a, b), errBadAuth(), "other module pair");
    }

    function _tail(EPqOpening memory o, address module, bytes32 moduleCodeHash, EPqSig memory a, EPqSig memory b)
        private
        pure
        returns (bytes memory)
    {
        return GlauxEncoder.opMigra(new ECert[](0), o, module, moduleCodeHash, a, b);
    }

    function _blank(uint8 index, bytes32 pk) private pure returns (EPqSig memory) {
        return EPqSig(index, pk, blankSig());
    }

    function _cut(bytes memory data, uint256 length) private pure returns (bytes memory out) {
        require(length <= data.length, "_cut: too long");
        out = bytes.concat(data);
        assembly ("memory-safe") {
            mstore(out, length)
        }
    }
}
