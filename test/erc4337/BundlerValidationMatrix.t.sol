// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {BBirth} from "../base/BirthKit.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {GlauxEncoder, ECall} from "../lib/GlauxEncoder.sol";
import {VoteOp} from "../lib/Vote.sol";
import {EconomicPortsKit} from "../account/EconomicPortsKit.sol";

/// @notice ERC-4337 validation matrix of the account against the EntryPoint v0.7 runtime at its canonical address:
/// a secp256k1 2-of-3 quorum with its storage and access profile, P-256 through the 0x100 precompile and through the
/// software fallback, the caller and state guards of validateUserOp, the stale (expectedConfig, expectedUpdateNonce)
/// of an operation validated before a key rotation in the same bundle, and the prefund with and without a deposit.
/// @dev No bundler, tracer or ERC-7562 simulation runs here. The ERC-7562 limits below are measured on the EVM
/// branch only (size of the ABI-encoded operation, gas of the validation frame, storage slots and accounts touched);
/// a green result is evidence for admission, not admission itself. The 0x100 backend is detected at run time, never
/// skipped: under Prague it is absent and is emulated with the software verifier code for the precompile branch; under
/// Osaka the native precompile answers and the software verifier is checked directly.
contract BundlerValidationMatrixTest is EconomicPortsKit {
    /// @dev ERC-7562 canonical mempool limits: maximum userOp size and maximum verification gas.
    uint256 private constant MAX_USEROP_SIZE = 8_192;
    uint256 private constant MAX_VERIFICATION_GAS = 500_000;

    bytes32 private constant M_UOH = keccak256("glaux.test.bundler-matrix.userOpHash");
    uint256 private constant M_MISSING = 0.01 ether;
    uint256 private constant M_SENT = 7 wei;
    uint256 private constant M_FEE = 1 gwei;
    /// @dev The fee operation pays RECIPIENT, which has no balance and no code on the first run: the account then
    /// requires its new-account overhead (250_000) plus 25_396 for the 25_000 transfer budget before the CALL.
    uint256 private constant M_CALL_GAS = 400_000;
    uint256 private constant M_PRE_VERIFICATION_GAS = 50_000;

    /// @dev The known P-256 vector that the account asks 0x100 when a signature is not accepted at the first call.
    bytes32 private constant M_PV_H = 0x547c05d9093cf1004d4426a5d03202cf500c22777a87f05c18ac247e38fc572e;
    bytes32 private constant M_PV_R = 0x56464d0bb7014173461871178e264acd5e981572bc495d8978bb5b16ca4895bb;
    bytes32 private constant M_PV_S = 0x1018fa59ce5f3bdd39e7df090dd93309be390b068a7cd3123a492cccd3524e5d;
    bytes32 private constant M_PV_X = 0xc9b91be23306ebbd29f0f1718a1db88a151200eb10c6aad04aa24f8006704de6;
    bytes32 private constant M_PV_Y = 0x0accddfa8e09bddc03677b1f83a1d4aced4155d44ca7c1fd5226b8d312b7de6f;

    /// @dev One direct validation: its validationData, its gas (no recorder running) and the number of STATICCALLs
    /// that reached the software P-256 verifier (from a second, recorded run of the same call).
    struct MRun {
        uint256 vd;
        uint256 gas;
        uint256 softCalls;
    }

    // ============================================================================ 1. secp256k1 2-of-3 quorum

    /// @notice A 2-of-3 secp256k1 quorum (raw and EIP-712 seats) validates as the EntryPoint: validationData is
    /// exactly validUntil << 160 (sigFailed 0, validAfter 0), no storage is written, every slot read is one of the
    /// account's own slots, no CREATE, SELFDESTRUCT, BALANCE or value transfer happens, no P-256 backend is touched,
    /// and the frame stays below MAX_VERIFICATION_GAS. The same signed operation then runs through handleOps, with
    /// verificationGasLimit = MAX_VERIFICATION_GAS, and execute4337WithCallGas performs its transfer.
    function test_validateUserOp_secp256k1Quorum_storageAndOpcodeProfile() public {
        BBirth memory b = _born(3, _k(3, 4, 1, 0), 0x4337_0001);
        vm.deal(b.acct, P_FUNDS);
        uint40 vu = _vu();
        PackedUserOperation memory op = bundleOp(b, 0, epNonce(b.acct), calls1(payCall(M_SENT)));
        op.accountGasLimits = bytes32((MAX_VERIFICATION_GAS << 128) | uint256(P_CALL_GAS));
        signOp(b, op, 0, 1, vu);
        assertLe(abi.encode(op).length, MAX_USEROP_SIZE, "ERC-7562: ABI-encoded userOp size");

        bytes memory data = abi.encodeCall(IGlauxAccount.validateUserOp, (op, opHash(op), 0));
        uint256 vd = _bmStorageProfile(b.acct, data);
        _bmAssertValidationData(vd, vu);
        _bmAccessProfile(b.acct, data);

        uint256 recipient = RECIPIENT.balance;
        PRun memory r = handle(ops1(op));
        assertTrue(r.ok, "handleOps reverted");
        assertValidatedBeforeExecuted(r.diff, b.acct, 1);
        assertOpSucceeded(r, op);
        assertEq(RECIPIENT.balance, recipient + M_SENT, "execute4337WithCallGas: transfer");
        assertEq(b.acct.balance, P_FUNDS - M_SENT, "account balance after the batch");
        assertEq(epNonce(b.acct), 1, "EntryPoint nonce after the operation");
    }

    /// @dev Validation as the EntryPoint under vm.record: one word returned, no write, every read on an account slot,
    /// STATE_SLOT among them, and the gas of the frame below MAX_VERIFICATION_GAS.
    function _bmStorageProfile(address acct, bytes memory data) private returns (uint256 vd) {
        vm.record();
        uint256 g0 = gasleft();
        vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) = acct.call(data);
        uint256 used = g0 - gasleft();
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(acct);
        assertTrue(ok, "validateUserOp reverted");
        assertEq(ret.length, 32, "validateUserOp returndata is one word");
        vd = abi.decode(ret, (uint256));
        _bmAssertOwnSlots(reads, writes);
        assertLt(used, MAX_VERIFICATION_GAS, "ERC-7562: validation gas of the secp256k1 quorum");
        emit log_named_uint("validateUserOp gas, secp256k1 2-of-3", used);
    }

    function _bmAssertOwnSlots(bytes32[] memory reads, bytes32[] memory writes) private pure {
        assertEq(writes.length, 0, "storage write during validation");
        assertGt(reads.length, 0, "validation read no storage");
        bool sawState;
        for (uint256 i = 0; i < reads.length; i++) {
            uint256 s = uint256(reads[i]);
            bool own = s == STATE_SLOT || s == PQ_ROOT_SLOT || s == MODULE_SLOT || s == MODULE_HASH_SLOT
                || s == PUBLISHED_SLOT;
            assertTrue(own, "ERC-7562: validation read a slot outside the account slots");
            if (s == STATE_SLOT) sawState = true;
        }
        assertTrue(sawState, "validation did not read STATE_SLOT");
    }

    /// @dev Validation as the EntryPoint under the state-diff recorder: every access is checked by _bmAssertAccess.
    function _bmAccessProfile(address acct, bytes memory data) private {
        startDiff();
        vm.prank(ENTRYPOINT);
        (bool ok,) = acct.call(data);
        Vm.AccountAccess[] memory a = stopDiff();
        assertTrue(ok, "validateUserOp reverted under the recorder");
        address[7] memory allowed = [acct, IMPL_ADDR, address(this), address(vm), address(1), address(2), address(4)];
        assertGt(a.length, 0, "state diff recorded no access");
        for (uint256 i = 0; i < a.length; i++) {
            _bmAssertAccess(a[i], allowed);
        }
    }

    /// @dev allowed[0] is the account. No CREATE, SELFDESTRUCT or BALANCE; no value; EXTCODE* only on code; storage
    /// only of the account and read only; touched accounts limited to the account, its implementation, the caller
    /// frames and the ecrecover, sha256 and identity precompiles (so no 0x100, no software P-256 verifier, no
    /// EntryPoint call with missingAccountFunds = 0).
    function _bmAssertAccess(Vm.AccountAccess memory x, address[7] memory allowed) private view {
        VmSafe.AccountAccessKind k = x.kind;
        assertTrue(
            k != VmSafe.AccountAccessKind.Create && k != VmSafe.AccountAccessKind.SelfDestruct,
            "ERC-7562: CREATE or SELFDESTRUCT during validation"
        );
        assertTrue(k != VmSafe.AccountAccessKind.Balance, "ERC-7562: BALANCE during validation");
        assertEq(x.value, 0, "value moved during validation with missingAccountFunds = 0");
        if (
            k == VmSafe.AccountAccessKind.Extcodesize || k == VmSafe.AccountAccessKind.Extcodehash
                || k == VmSafe.AccountAccessKind.Extcodecopy
        ) {
            assertGt(x.account.code.length, 0, "ERC-7562: EXTCODE* on an address without code");
        }
        bool found;
        for (uint256 j = 0; j < allowed.length; j++) {
            if (x.account == allowed[j]) found = true;
        }
        assertTrue(found, string.concat("validation touched ", vm.toString(x.account)));
        for (uint256 j = 0; j < x.storageAccesses.length; j++) {
            assertEq(x.storageAccesses[j].account, allowed[0], "storage of another account during validation");
            assertFalse(x.storageAccesses[j].isWrite, "storage write during validation");
        }
    }

    function _bmAssertValidationData(uint256 vd, uint40 vu) private pure {
        assertEq(vd, uint256(vu) << 160, "validationData");
        assertEq(uint256(uint160(vd)), 0, "sigFailed / aggregator field");
        assertEq(uint256(uint48(vd >> 160)), uint256(vu), "validUntil field");
        assertEq(vd >> 208, 0, "validAfter field");
    }

    // ============================================================== 2. P-256: 0x100 versus software fallback

    /// @notice Two P-256 raw seats. The 0x100 backend is detected with the known vector the account itself uses.
    /// Osaka (0x100 present): the native run validates and never reaches the software verifier, below
    /// MAX_VERIFICATION_GAS. Prague (0x100 absent): the native run validates through the software verifier, exactly
    /// once per seat; with 0x100 then emulated by the software verifier code, the same operation validates with no
    /// call to the software verifier and costs less gas. On both forks the software verifier accepts both seat votes
    /// and the known vector directly, and the operation runs through handleOps on the fork's own backend.
    function test_validateUserOp_p256Precompile0x100_vsSoftwareFallback() public {
        BBirth memory b = _born(3, _k(1, 1, 3, 0), 0x4337_0002);
        vm.deal(b.acct, P_FUNDS);
        uint40 vu = _vu();
        PackedUserOperation memory op = signedOp(b, 0, epNonce(b.acct), calls1(payCall(M_SENT)), 0, 1);
        bytes32 h = opHash(op);
        _bmSoftwareVerifierAccepts(b, h, vu);

        bool native = _cP256NativePresent();
        bytes memory data = abi.encodeCall(IGlauxAccount.validateUserOp, (op, h, 0));
        MRun memory nat = _bmP256Run(b.acct, data);
        assertEq(nat.vd, _vd(vu), "validationData on the fork's own 0x100 backend");
        emit log_named_uint("0x100 present (1) or absent (0)", native ? 1 : 0);
        emit log_named_uint("validateUserOp gas, P-256 2-of-3, fork backend", nat.gas);
        if (native) {
            assertEq(nat.softCalls, 0, "0x100 present: the software verifier was reached");
            assertLt(nat.gas, MAX_VERIFICATION_GAS, "ERC-7562: validation gas through 0x100");
        } else {
            _bmEmulatedPrecompile(b.acct, data, nat, vu);
        }

        uint256 recipient = RECIPIENT.balance;
        PRun memory r = handle(ops1(op));
        assertTrue(r.ok, "handleOps reverted");
        assertOpSucceeded(r, op);
        assertEq(RECIPIENT.balance, recipient + M_SENT, "execute4337WithCallGas: transfer");
    }

    /// @dev Prague branch: 0x100 has no code and the fallback ran once per seat; then 0x100 holds the software
    /// verifier code for one run and is emptied again.
    function _bmEmulatedPrecompile(address acct, bytes memory data, MRun memory fallbackRun, uint40 vu) private {
        assertEq(address(0x100).code.length, 0, "0x100 absent but holds code");
        assertEq(fallbackRun.softCalls, 2, "0x100 absent: one software verification per seat");
        vm.etch(address(0x100), P256_SOFT_ADDR.code);
        MRun memory emu = _bmP256Run(acct, data);
        vm.etch(address(0x100), bytes(""));
        assertEq(emu.vd, _vd(vu), "validationData through the emulated 0x100");
        assertEq(emu.softCalls, 0, "0x100 emulated: the software verifier was reached");
        assertGt(fallbackRun.gas, emu.gas, "the software fallback costs more than the 0x100 branch");
        emit log_named_uint("validateUserOp gas, P-256 2-of-3, emulated 0x100", emu.gas);
    }

    /// @dev One gas-measured run with no recorder, then one recorded run counting STATICCALLs to the software verifier.
    function _bmP256Run(address acct, bytes memory data) private returns (MRun memory m) {
        uint256 g0 = gasleft();
        vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) = acct.call(data);
        m.gas = g0 - gasleft();
        assertTrue(ok, "validateUserOp reverted");
        assertEq(ret.length, 32, "validateUserOp returndata is one word");
        m.vd = abi.decode(ret, (uint256));

        startDiff();
        vm.prank(ENTRYPOINT);
        (ok,) = acct.call(data);
        Vm.AccountAccess[] memory a = stopDiff();
        assertTrue(ok, "validateUserOp reverted under the recorder");
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i].account == P256_SOFT_ADDR && a[i].kind == VmSafe.AccountAccessKind.StaticCall) m.softCalls++;
        }
    }

    /// @dev The software verifier, called directly, accepts the known vector, refuses it over another digest, and
    /// accepts the vote of each P-256 seat on the userOp family.
    function _bmSoftwareVerifierAccepts(BBirth memory b, bytes32 h, uint40 vu) private view {
        assertTrue(_bmSoft(M_PV_H, M_PV_R, M_PV_S, M_PV_X, M_PV_Y), "software verifier: known vector");
        bytes32 otherDigest = M_PV_H ^ bytes32(uint256(1));
        assertFalse(_bmSoft(otherDigest, M_PV_R, M_PV_S, M_PV_X, M_PV_Y), "software verifier: other digest");
        VoteOp memory t = userOpVote(b.acct, h, vu);
        for (uint8 i = 0; i < 2; i++) {
            bytes32 m = voteMessage(b.acct, t.digest, i, b.h.slotHashes[i]);
            assertTrue(_bmSoftSig(m, b.keys[i].key, castVote(b, i, t)), "software verifier: seat vote");
        }
    }

    function _bmSoftSig(bytes32 m, bytes memory key, bytes memory sig) private view returns (bool) {
        (bytes32 x, bytes32 y) = abi.decode(key, (bytes32, bytes32));
        (bytes32 r, bytes32 s) = abi.decode(sig, (bytes32, bytes32));
        return _bmSoft(m, r, s, x, y);
    }

    function _bmSoft(bytes32 m, bytes32 r, bytes32 s, bytes32 x, bytes32 y) private view returns (bool) {
        (bool ok, bytes memory ret) = P256_SOFT_ADDR.staticcall(abi.encode(m, r, s, x, y));
        return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
    }

    // ============================================================================ 3. caller and state guards

    /// @notice validateUserOp returns 1 with no prefund CALL and no storage write for: any caller other than the
    /// EntryPoint (another contract, the test, SenderCreator, the account itself); LOCK; MODE_PQ with no module; an
    /// uninitialized clone whose signature carries no birth segment. Control: the same operation from the EntryPoint on
    /// the clean state validates and pays. Through handleOps, LOCK yields FailedOp "AA24 signature error" and no CALL
    /// of the batch runs; the same operation runs once LOCK is cleared.
    function test_validateUserOp_rejectsNonEntryPointAndBadState() public {
        BBirth memory b = _born(3, _k(3, 4, 1, 0), 0x4337_0003);
        vm.deal(b.acct, P_FUNDS);
        uint40 vu = _vu();
        PackedUserOperation memory op = _userOp(b.acct, _exec(b.c, 0), _uoSig(b, 0, 1, vu, M_UOH));

        address[4] memory others = [CALLER, address(this), SENDER_CREATOR, b.acct];
        for (uint256 i = 0; i < others.length; i++) {
            _bmRejected(b.acct, others[i], op, "caller other than the EntryPoint");
        }

        uint256 st0 = stateOf(b.acct);
        orState(b.acct, LOCK);
        _bmRejected(b.acct, ENTRYPOINT, op, "LOCK");
        vm.store(b.acct, bytes32(STATE_SLOT), bytes32(st0));
        orState(b.acct, MODE_PQ);
        assertEq(moduleWordOf(b.acct), 0, "setup: a module is installed");
        _bmRejected(b.acct, ENTRYPOINT, op, "MODE_PQ without a module");
        vm.store(b.acct, bytes32(STATE_SLOT), bytes32(st0));

        _bmUnbornWithoutSegment(vu);

        VRun memory ok = _validate(b.acct, ENTRYPOINT, 0, op, M_UOH, M_MISSING);
        assertEq(ok.vd, _vd(vu), "control: the EntryPoint on the clean state validates");
        _assertPaid(ok, b.acct, M_MISSING);

        _bmLockedBundle(b);
    }

    function _bmUnbornWithoutSegment(uint40 vu) private {
        BBirth memory u = makeBirth(3, _k(3, 4, 1, 0), 0x4337_0031);
        address unborn = createClone(u.c);
        vm.deal(unborn, P_FUNDS);
        assertEq(stateOf(unborn), 0, "setup: zero state");
        PackedUserOperation memory op = _userOp(unborn, _exec(u.c, 0), _uoSig(u, 0, 1, vu, M_UOH));
        _bmRejected(unborn, ENTRYPOINT, op, "uninitialized, no birth segment");
        assertEq(stateOf(unborn), 0, "an uninitialized clone was born without a segment");

        // Positive control: the same operation with the birth segment appended anchors the clone and validates.
        op.signature = bytes.concat(op.signature, u.segment);
        VRun memory ok = _validate(unborn, ENTRYPOINT, 0, op, M_UOH, M_MISSING);
        assertEq(ok.vd, _vd(vu), "control: uninitialized clone with birth segment");
        assertEq(stateOf(unborn), birthWord(u.c), "control: clone state after birth in validation");
        _assertPaid(ok, unborn, M_MISSING);
    }

    function _bmRejected(address acct, address sender, PackedUserOperation memory op, string memory tag) private {
        uint256[4] memory slots = snapshotSlots(acct);
        VRun memory r = _validate(acct, sender, 0, op, M_UOH, M_MISSING);
        assertEq(r.vd, 1, string.concat(tag, ": validationData"));
        _assertNotPaid(r, acct);
        assertEq(countWrites(r.diff, acct, true), 0, string.concat(tag, ": storage write"));
        assertSlotsUnchanged(acct, slots);
    }

    function _bmLockedBundle(BBirth memory b) private {
        PackedUserOperation memory op = signedOp(b, 0, epNonce(b.acct), calls1(probeCall(P_TAG_A)), 0, 1);
        uint256 st0 = stateOf(b.acct);
        orState(b.acct, LOCK);
        PRun memory r = handle(ops1(op));
        assertFailedOp(r, 0, "AA24 signature error");
        assertEq(probe.count(), 0, "a CALL of the refused operation ran");

        vm.store(b.acct, bytes32(STATE_SLOT), bytes32(st0));
        r = handle(ops1(op));
        assertTrue(r.ok, "control: handleOps reverted");
        assertOpSucceeded(r, op);
        assertEq(probeHits(P_TAG_A), 1, "control: the batch did not run");
    }

    // ====================================================== 4. stale expectedConfig / expectedUpdateNonce

    /// @notice One bundle, two operations of the same account, both validated before either executes: the first
    /// rotates slot 2 (SEL_CONFIG by a self-call, updateNonce 0 -> 1, new commitment); the second carries the old
    /// (expectedConfig, expectedUpdateNonce). The second execution reverts with exactly BadConfig() and none of its
    /// CALLs runs, while the rotation stays. Directly as the EntryPoint afterwards: old config with old nonce, old
    /// config with new nonce and new config with old nonce are BadConfig without effects; new with new runs.
    function test_execute4337_rejectsStaleExpectedConfigOrUpdateNonce() public {
        BBirth memory b = _born(3, _k(3, 4, 3, 0), 0x4337_0004);
        vm.deal(b.acct, P_FUNDS);
        uint256 st0 = stateOf(b.acct);
        PBlock memory k =
            buildChange(b, 0, replaceOf(2, 0, 1, makeKey(4, 0x4337_0041), keccak256("glaux.test.bundler-matrix.salt")));
        PackedUserOperation memory rotate =
            signedOp(b, 0, epNonce(b.acct), calls1(selfCall(b.acct, 0, configCalldata(k))), 0, 1);
        PackedUserOperation memory stale =
            signedOp(b, 0, epNonce(b.acct) + 1, calls2(probeCall(P_TAG_A), payCall(M_SENT)), 0, 1);
        uint256 recipient = RECIPIENT.balance;

        PRun memory r = handle(ops2(rotate, stale));
        assertTrue(r.ok, "handleOps reverted");
        assertValidatedBeforeExecuted(r.diff, b.acct, 2);
        assertOpSucceeded(r, rotate);
        assertOpFailed(r, stale, errBadConfig());
        assertEq(stateOf(b.acct), stateAfterChange(st0, k.post.c), "state word after the rotation");
        assertEq(uint256(updateNonceOf(b.acct)), 1, "updateNonce after the rotation");
        assertEq(probe.count(), 0, "a CALL of the stale batch ran");
        assertEq(RECIPIENT.balance, recipient, "the stale batch moved value");
        assertEq(epNonce(b.acct), 2, "EntryPoint nonces of both operations consumed");

        _bmDirectStale(b.acct, b.c, k.post.c);
    }

    function _bmDirectStale(address acct, bytes32 oldC, bytes32 newC) private {
        ECall[] memory lot = calls1(probeCall(P_TAG_B));
        bytes32[3] memory configs = [oldC, oldC, newC];
        uint16[3] memory nonces = [uint16(0), 1, 0];
        for (uint256 i = 0; i < 3; i++) {
            _bmStaleRefused(acct, GlauxEncoder.opExec4337(configs[i], nonces[i], lot));
        }
        vm.prank(ENTRYPOINT);
        (bool ok,) = callRaw(acct, 0, GlauxEncoder.opExec4337(newC, 1, lot));
        assertTrue(ok, "the current (expectedConfig, expectedUpdateNonce) was refused");
        assertEq(probeHits(P_TAG_B), 1, "the current batch did not run");
    }

    function _bmStaleRefused(address acct, bytes memory data) private {
        uint256[4] memory slots = snapshotSlots(acct);
        uint256 records = probe.count();
        uint256 balance = acct.balance;
        vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) = callRaw(acct, 0, data);
        assertFalse(ok, "a stale (expectedConfig, expectedUpdateNonce) was accepted");
        assertEq(ret, errBadConfig(), "revert data of the stale batch");
        assertSlotsUnchanged(acct, slots);
        assertEq(probe.count(), records, "a CALL of the stale batch ran");
        assertEq(acct.balance, balance, "account balance");
    }

    // ================================================================================== 5. prefund

    /// @notice With fees and no deposit, the EntryPoint asks missingAccountFunds = requiredPrefund = (verification +
    /// call + preVerification gas) x maxFeePerGas; the account pays exactly that in one empty CALL, the operation
    /// runs, the unused part stays as deposit and the beneficiary receives the actual cost. With a deposit that covers
    /// the prefund, missingAccountFunds is 0 and the account makes no CALL to the EntryPoint. Directly, validation
    /// with missingAccountFunds = 0 succeeds without a CALL, and with a positive amount pays it into the deposit.
    function test_validateUserOp_prefundTransferAndZeroPrefund() public {
        BBirth memory b = _born(3, _k(3, 4, 1, 0), 0x4337_0005);
        vm.deal(b.acct, P_FUNDS);
        _bmPrefundPaidByAccount(b);
        _bmPrefundCoveredByDeposit(b);
        _bmDirectPrefund(b);
    }

    function _bmPrefundPaidByAccount(BBirth memory b) private {
        uint256 required = (MAX_VERIFICATION_GAS + M_CALL_GAS + M_PRE_VERIFICATION_GAS) * M_FEE;
        assertEq(IEntryPoint(ENTRYPOINT).balanceOf(b.acct), 0, "setup: deposit");
        PackedUserOperation memory op = _bmFeeOp(b, epNonce(b.acct));
        uint256 account0 = b.acct.balance;
        uint256 coinbase0 = COINBASE.balance;
        PRun memory r = handle(ops1(op));
        assertTrue(r.ok, "handleOps with fees reverted");
        uint256 cost = _bmFeeOutcome(r, op);
        assertEq(_bmPrefundValue(r.diff, b.acct), required, "prefund = missingAccountFunds = requiredPrefund");
        assertEq(b.acct.balance, account0 - required - M_SENT, "account balance: prefund and transfer");
        assertEq(IEntryPoint(ENTRYPOINT).balanceOf(b.acct), required - cost, "deposit: prefund minus actual cost");
        assertEq(COINBASE.balance, coinbase0 + cost, "beneficiary: actual cost");
    }

    function _bmPrefundCoveredByDeposit(BBirth memory b) private {
        IEntryPoint(ENTRYPOINT).depositTo{value: 1 ether}(b.acct);
        uint256 deposit0 = IEntryPoint(ENTRYPOINT).balanceOf(b.acct);
        PackedUserOperation memory op = _bmFeeOp(b, epNonce(b.acct));
        uint256 account0 = b.acct.balance;
        PRun memory r = handle(ops1(op));
        assertTrue(r.ok, "handleOps with a deposit reverted");
        uint256 cost = _bmFeeOutcome(r, op);
        assertEq(_prefundCalls(r.diff, b.acct), 0, "missingAccountFunds = 0: CALL to the EntryPoint");
        assertEq(b.acct.balance, account0 - M_SENT, "account balance: transfer only");
        assertEq(IEntryPoint(ENTRYPOINT).balanceOf(b.acct), deposit0 - cost, "deposit: actual cost only");
    }

    function _bmDirectPrefund(BBirth memory b) private {
        uint40 vu = _vu();
        PackedUserOperation memory op = _userOp(b.acct, _exec(b.c, 0), _uoSig(b, 0, 1, vu, M_UOH));
        VRun memory zero = _validate(b.acct, ENTRYPOINT, 0, op, M_UOH, 0);
        assertEq(zero.vd, _vd(vu), "missingAccountFunds = 0: validationData");
        _assertNotPaid(zero, b.acct);

        uint256 deposit0 = IEntryPoint(ENTRYPOINT).balanceOf(b.acct);
        VRun memory paid = _validate(b.acct, ENTRYPOINT, 0, op, M_UOH, M_MISSING);
        assertEq(paid.vd, _vd(vu), "missingAccountFunds > 0: validationData");
        _assertPaid(paid, b.acct, M_MISSING);
        assertEq(IEntryPoint(ENTRYPOINT).balanceOf(b.acct), deposit0 + M_MISSING, "prefund credited to the deposit");
    }

    /// @dev One transfer, verificationGasLimit = MAX_VERIFICATION_GAS, maxFeePerGas = maxPriorityFeePerGas = M_FEE.
    function _bmFeeOp(BBirth memory b, uint256 nonce) private view returns (PackedUserOperation memory op) {
        op = bundleOp(b, 0, nonce, calls1(payCall(M_SENT)));
        op.accountGasLimits = bytes32((MAX_VERIFICATION_GAS << 128) | M_CALL_GAS);
        op.preVerificationGas = M_PRE_VERIFICATION_GAS;
        op.gasFees = bytes32((M_FEE << 128) | M_FEE);
        signOp(b, op, 0, 1, _vu());
    }

    function _bmFeeOutcome(PRun memory r, PackedUserOperation memory op) private view returns (uint256) {
        POutcome memory o = outcomeOf(r.logs, opHash(op));
        assertEq(o.events, 1, "one UserOperationEvent for the operation");
        assertTrue(o.success, "execution failed");
        assertEq(o.reasons, 0, "revert reason on a successful operation");
        assertEq(o.nonce, op.nonce, "UserOperationEvent nonce");
        assertGt(o.cost, 0, "actual gas cost with fees");
        return o.cost;
    }

    /// @dev The single CALL from the account to the EntryPoint in the trace: empty data, not reverted; its value.
    function _bmPrefundValue(Vm.AccountAccess[] memory a, address acct) private pure returns (uint256 value) {
        uint256 n;
        for (uint256 i = 0; i < a.length; i++) {
            Vm.AccountAccess memory x = a[i];
            if (x.kind != VmSafe.AccountAccessKind.Call || x.accessor != acct || x.account != ENTRYPOINT) continue;
            n++;
            value = x.value;
            assertEq(x.data.length, 0, "prefund data is empty");
            assertFalse(x.reverted, "prefund reverted");
        }
        assertEq(n, 1, "prefund: one CALL to the EntryPoint");
    }
}
