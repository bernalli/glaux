// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ChainCode} from "../base/ChainCode.sol";
import {BBirth} from "../base/BirthKit.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {ECall, EHashOpening, GlauxEncoder} from "../lib/GlauxEncoder.sol";
import {EconomicPortsKit} from "./EconomicPortsKit.sol";
import {ValidationDispatchModel, ValidationObservation, ValidationOutcome} from "./ValidationDispatchModel.sol";

/// @dev What one observed call to the account left behind. Filled by ForeignCallObserver.
struct Seen {
    bool ok;
    bytes ret;
    /// @dev The state word of the account right before the call.
    uint256 stateAtCall;
    /// @dev STATE, PQ_ROOT, MODULE, MODULE_HASH and PUBLISHED slots of the account.
    uint256[5] slotsBefore;
    uint256[5] slotsAfter;
    uint256 accountBefore;
    uint256 accountAfter;
    uint256 entryPointBefore;
    uint256 entryPointAfter;
    /// @dev Balance of the caller, read after the value of the call was dealt to it.
    uint256 callerBefore;
    uint256 callerAfter;
    /// @dev Deposit of the account in the EntryPoint.
    uint256 depositBefore;
    uint256 depositAfter;
    /// @dev The first recorded access is the observed call: a CALL to the account, from the caller, with the value
    /// and the calldata sent. A positive check that the recorder saw the call at all.
    bool entryRecorded;
    /// @dev DELEGATECALLs into the implementation: the forward of the clone, once per frame of the account.
    uint256 delegations;
    /// @dev Every other recorded access after the observed call (calls of any kind, creations, self-destructs,
    /// balance and code reads), whoever issued it. Resume records are not accesses.
    uint256 otherAccesses;
    /// @dev Among those: CALL or CALLCODE with a non-zero value, CREATE and SELFDESTRUCT.
    uint256 valueMoves;
    /// @dev Calls from the account to the EntryPoint, including zero-value or reverted attempts.
    uint256 prefundCalls;
    /// @dev Storage reads recorded on the account; and those of any slot other than the state word.
    uint256 accountReads;
    uint256 accountReadsBeyondState;
    /// @dev Recorded accesses whose account is the EntryPoint, the observed call excluded.
    uint256 entryPointAccesses;
    /// @dev Storage writes recorded on any account, reverted ones included; and those on the account.
    uint256 writes;
    uint256 accountWrites;
    /// @dev Logs recorded from any emitter, those of reverted frames included; and those of the account.
    uint256 logs;
    uint256 accountLogs;
}

/// @notice Calls the account as a chosen sender and reports what the call did: returndata, slots, balances, the
/// deposit in the EntryPoint, and a reading of the state diff and of the logs of that single call.
/// @dev The negatives are read from the kind of each recorded access and from the account it executes or touches,
/// never from its `accessor`: for a DELEGATECALL the recorder names the caller of the delegating frame there. The
/// same reading is checked on calls that do write, log and pay (the probes of the test contract).
/// The contract is itself a caller with code: with `caller == address(this)` no sender is impersonated.
contract ForeignCallObserver {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    address private constant ENTRYPOINT = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;
    uint256 private constant STATE_SLOT = uint256(keccak256("glaux.account.state")) - 1;
    uint256 private constant PQ_ROOT_SLOT = uint256(keccak256("glaux.account.pqRoot")) - 1;
    uint256 private constant MODULE_SLOT = uint256(keccak256("glaux.account.module")) - 1;
    uint256 private constant MODULE_HASH_SLOT = uint256(keccak256("glaux.account.moduleHash")) - 1;
    uint256 private constant PUBLISHED_SLOT = uint256(keccak256("glaux.account.published")) - 1;

    address private immutable IMPLEMENTATION;
    bytes[] private _kept;

    constructor(address implementation) {
        IMPLEMENTATION = implementation;
    }

    /// @notice A typed reader with the ABI of validateUserOp: the lengths of callData and of the signature, read the
    /// way the compiler reads a calldata field. It reverts when one of the two references cannot be followed.
    function validateUserOp(PackedUserOperation calldata op, bytes32, uint256)
        external
        pure
        returns (uint256, uint256)
    {
        return (op.callData.length, op.signature.length);
    }

    /// @notice One call to `account` with `value` and `data`, sent by `caller` (with `origin` as tx.origin when it
    /// is not zero). The value is dealt to the caller first, except when the account calls itself.
    function observe(address account, address caller, address origin, uint256 value, bytes memory data)
        public
        returns (Seen memory s)
    {
        if (value != 0 && caller != account) VM.deal(caller, caller.balance + value);
        s.stateAtCall = uint256(VM.load(account, bytes32(STATE_SLOT)));
        s.slotsBefore = _slots(account);
        s.accountBefore = account.balance;
        s.entryPointBefore = ENTRYPOINT.balance;
        s.callerBefore = caller.balance;
        s.depositBefore = IEntryPoint(ENTRYPOINT).balanceOf(account);
        // The sender is set before the recording starts: a cheatcode call does not consume it, and nothing but the
        // observed call then stands between the start and the stop of the recording.
        if (caller != address(this)) {
            if (origin == address(0)) VM.prank(caller);
            else VM.prank(caller, origin);
        }
        VM.recordLogs();
        VM.startStateDiffRecording();
        (s.ok, s.ret) = account.call{value: value}(data);
        Vm.AccountAccess[] memory diff = VM.stopAndReturnStateDiff();
        Vm.Log[] memory logs = VM.getRecordedLogs();
        s.slotsAfter = _slots(account);
        s.accountAfter = account.balance;
        s.entryPointAfter = ENTRYPOINT.balance;
        s.callerAfter = caller.balance;
        s.depositAfter = IEntryPoint(ENTRYPOINT).balanceOf(account);
        _readLogs(s, logs, account);
        _readDiff(s, diff, account, caller, value, keccak256(data));
    }

    /// @notice The same observation, kept in storage: for a call made from inside an operation of the account,
    /// where the result cannot be returned to the test.
    function observeAndKeep(address account, address caller, uint256 value, bytes calldata data) external {
        _kept.push(abi.encode(observe(account, caller, address(0), value, data)));
    }

    function keptCount() external view returns (uint256) {
        return _kept.length;
    }

    function kept(uint256 i) external view returns (Seen memory) {
        return abi.decode(_kept[i], (Seen));
    }

    function _slots(address account) private view returns (uint256[5] memory s) {
        s[0] = uint256(VM.load(account, bytes32(STATE_SLOT)));
        s[1] = uint256(VM.load(account, bytes32(PQ_ROOT_SLOT)));
        s[2] = uint256(VM.load(account, bytes32(MODULE_SLOT)));
        s[3] = uint256(VM.load(account, bytes32(MODULE_HASH_SLOT)));
        s[4] = uint256(VM.load(account, bytes32(PUBLISHED_SLOT)));
    }

    function _readLogs(Seen memory s, Vm.Log[] memory logs, address account) private pure {
        s.logs = logs.length;
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter == account) s.accountLogs++;
        }
    }

    function _readDiff(
        Seen memory s,
        Vm.AccountAccess[] memory diff,
        address account,
        address caller,
        uint256 value,
        bytes32 dataHash
    ) private view {
        bool first = true;
        for (uint256 i = 0; i < diff.length; i++) {
            Vm.AccountAccess memory x = diff[i];
            // The code-size probe that the compiler puts before a call of this contract to the cheatcode address.
            if (
                i == 0 && x.kind == VmSafe.AccountAccessKind.Extcodesize && x.account == address(VM)
                    && x.accessor == address(this) && x.storageAccesses.length == 0
            ) continue;
            Vm.StorageAccess[] memory sa = x.storageAccesses;
            for (uint256 j = 0; j < sa.length; j++) {
                if (!sa[j].isWrite) {
                    if (sa[j].account == account) {
                        s.accountReads++;
                        if (uint256(sa[j].slot) != STATE_SLOT) s.accountReadsBeyondState++;
                    }
                    continue;
                }
                s.writes++;
                if (sa[j].account == account) s.accountWrites++;
            }
            if (first) {
                first = false;
                s.entryRecorded = x.kind == VmSafe.AccountAccessKind.Call && x.account == account
                    && x.accessor == caller && x.value == value && keccak256(x.data) == dataHash;
                if (s.entryRecorded) continue;
            }
            if (x.account == ENTRYPOINT) s.entryPointAccesses++;
            if (x.kind == VmSafe.AccountAccessKind.Call && x.accessor == account && x.account == ENTRYPOINT) {
                s.prefundCalls++;
            }
            if (x.kind == VmSafe.AccountAccessKind.Resume) continue;
            if (x.kind == VmSafe.AccountAccessKind.DelegateCall && x.account == IMPLEMENTATION) {
                s.delegations++;
                continue;
            }
            s.otherAccesses++;
            if (
                x.kind == VmSafe.AccountAccessKind.Create || x.kind == VmSafe.AccountAccessKind.SelfDestruct
                    || ((x.kind == VmSafe.AccountAccessKind.Call || x.kind == VmSafe.AccountAccessKind.CallCode)
                        && x.value != 0)
            ) s.valueMoves++;
        }
    }
}

/// @notice A declared fixture: a module that leaves every kind of trace if the account ever runs it. Under the
/// DELEGATECALL of the account it writes a slot, emits a log, sends one wei to the EntryPoint and answers the word 0.
/// @dev Installed in the module slots of an account whose MODE_PQ is forced on. validateUserOp is a known selector:
/// the account answers it itself and never forwards it while UPGRADED is off (spec §5.10, §8.1 point 3).
contract ForeignCallTripwireModule {
    address private constant ENTRYPOINT = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;

    event Tripped();

    fallback() external payable {
        emit Tripped();
        address entryPoint = ENTRYPOINT;
        assembly {
            sstore(0x7777, 1)
            pop(call(gas(), entryPoint, 1, 0x00, 0x00, 0x00, 0x00))
            mstore(0x00, 0)
            return(0x00, 0x20)
        }
    }
}

/// @notice validateUserOp called by anyone but the EntryPoint (spec §7.2: "if msg.sender != ENTRYPOINT: return 1",
/// and "the caller other than the EntryPoint receives 1 and causes no prefund"). For every such caller, every state
/// of the account, every amount asked, zero and positive value, and every calldata that gets past the ABI dispatch
/// of validateUserOp(PackedUserOperation,bytes32,uint256), well formed or not:
/// - the returndata is exactly the word 1;
/// - no prefund: the balance of the EntryPoint, the deposit of the account in it and the balance of the account
///   stay as they were, apart from the value that the call itself credits;
/// - no storage write, no log, and no call issued while the account runs.
/// @dev Blind tests: every expected value comes from the spec text; the account is reached through raw calls.
///
/// Which calldata gets past the dispatch. The body of validateUserOp can run only once the dispatcher holds the
/// three head words and the bounds of the tuple head: calldatasize >= 4 + 96, a tuple offset of at most 2^64 - 1,
/// and the nine head words of the tuple inside the calldata. `_entryAccepts` is that rule and nothing more. Below
/// it nothing of the tuple has to be read to answer a foreign caller, since the spec returns 1 before any other
/// step: field offsets and lengths that point anywhere, appended bytes, cut tails and non-canonical words are all
/// inside the property and must give 1. A refused head reverts for every caller before any account effect.
///
/// States. A clone at state zero, a clone at state zero whose calldata carries its own valid birth segment, an
/// account born through the entry contract and an account forged ANCHORED with non-zero counters and PQ root. LOCK
/// and MODE_PQ are forced into the state word with the store cheatcode: declared fixtures, not paths of the
/// account; one MODE_PQ state also has a tripwire module written into the module slots. Two more tests run the
/// calls under the LOCK that a real spend holds.
///
/// Curve votes. Every signature comes from the kit, under its single vote switch. The operations are valid ones,
/// so that an answer other than 1 to a foreign caller cannot hide behind a signature failure; setUp checks that the
/// same bytes validate when the EntryPoint sends them.
contract EconomicPortsForeignCallerTest is EconomicPortsKit {
    bytes32 private constant UOH = keccak256("glaux.ports.foreignCaller.userOpHash");
    uint256 private constant FUNDS = 100 ether;
    uint256 private constant PREFUND = 1 ether;
    /// @dev Signed gas budget of a CALL of a spend that reaches the observer and keeps its report in storage.
    uint32 private constant GAS_OBSERVE = 4_000_000;
    string private constant AA21 = "AA21 didn't pay prefund";
    string private constant AA24 = "AA24 signature error";
    string private constant VALID = "well formed, valid operation";
    string private constant OTHER = "well formed, arbitrary operation";

    // ABI layout of validateUserOp(PackedUserOperation,bytes32,uint256): selector, three head words, then the tuple
    // (nine head words, the offsets of its four bytes fields relative to the tuple start).
    uint256 private constant AT_TUPLE_OFFSET = 4;
    uint256 private constant AT_USEROP_HASH = 36;
    uint256 private constant AT_MISSING = 68;
    uint256 private constant HEAD_END = 100;
    uint256 private constant TUPLE_HEAD = 288;
    uint256 private constant F_SENDER = 0;
    uint256 private constant F_NONCE = 32;
    uint256 private constant F_INIT_CODE = 64;
    uint256 private constant F_CALL_DATA = 96;
    uint256 private constant F_GAS_LIMITS = 128;
    uint256 private constant F_PRE_GAS = 160;
    uint256 private constant F_GAS_FEES = 192;
    uint256 private constant F_PAYMASTER = 224;
    uint256 private constant F_SIGNATURE = 256;

    uint256 private constant TOP = 1 << 255;
    uint256 private constant MAX = type(uint256).max;
    uint256 private constant TWO64 = 1 << 64;

    /// @dev A second deployment of the EntryPoint v0.7 runtime, at another address.
    address private constant OTHER_ENTRYPOINT = address(uint160(0xE4337));

    // States of the generator.
    uint256 private constant S_ZERO = 0;
    uint256 private constant S_ZERO_BIRTH = 1;
    uint256 private constant S_BORN = 2;
    uint256 private constant S_BORN_LOCK = 3;
    uint256 private constant S_BORN_PQ = 4;
    uint256 private constant S_BORN_LOCK_PQ = 5;
    uint256 private constant S_FORGED = 6;
    uint256 private constant S_FORGED_LOCK = 7;
    uint256 private constant S_BORN_PQ_MODULE = 8;

    uint256 private constant FIXED_CALLERS = 7;
    uint256 private constant DRAWN_CALLERS = 9;
    uint256 private constant MUTATIONS = 13;

    ForeignCallObserver private observer;
    ForeignCallTripwireModule private tripwire;
    /// @dev Cases seen from the EntryPoint with a prefund asked: reverted, validated, 1 without prefund, 1 with it.
    uint256[4] private classSeen;
    address private zeroClone;
    address private birthable;
    bytes32 private birthableCommitment;
    address private born;
    address private forged;
    /// @dev Canonical calldata of validateUserOp for a valid operation of `born`, with missingAccountFunds = 0.
    bytes private bornCalldata;
    uint256 private bornValidationData;
    /// @dev The same for `birthable`: its signature is a valid ordinary prefix followed by its own birth segment.
    bytes private birthableCalldata;

    function setUp() public override {
        super.setUp();
        observer = new ForeignCallObserver(IMPL_ADDR);
        vm.label(address(observer), "ForeignCallObserver");
        tripwire = new ForeignCallTripwireModule();
        vm.label(address(tripwire), "ForeignCallTripwireModule");
        vm.setNonce(OTHER_ENTRYPOINT, 1);
        vm.etch(OTHER_ENTRYPOINT, ChainCode.ENTRYPOINT_V07_RUNTIME);
        vm.label(OTHER_ENTRYPOINT, "OtherEntryPoint");
        uint40 vu = _vu();

        BBirth memory b = _born(3, _k(3, 4, 3, 0), 0xf0c1);
        born = b.acct;
        bornCalldata = _encode(_userOp(b.acct, _exec(b.c, 0), pUoSig(b, 0, 1, vu, UOH)), 0);
        bornValidationData = _vd(vu);

        BBirth memory z = makeBirth(3, _k(3, 4, 3, 0), 0xf0c2);
        birthable = createClone(z.c);
        assertEq(birthable, z.acct, "setup: clone at the address of the prepared birth");
        birthableCommitment = z.c;
        birthableCalldata =
            _encode(_userOp(z.acct, _exec(z.c, 0), bytes.concat(pUoSig(z, 0, 1, vu, UOH), z.segment)), 0);

        (zeroClone,) = freshClone();
        EHashOpening memory h = reachableOpening(4, 3);
        h.salt = nextWord();
        (forged,) = anchoredClone(h, 0x0102);
        // 41 spends after the anchor: a non-zero spend counter next to the non-zero update counter.
        vm.store(forged, bytes32(STATE_SLOT), bytes32(stateOf(forged) + 41));

        vm.deal(zeroClone, FUNDS);
        vm.deal(birthable, FUNDS);
        vm.deal(born, FUNDS);
        vm.deal(forged, FUNDS);

        assertEq(stateOf(zeroClone), 0, "setup: clone at state zero");
        assertEq(stateOf(birthable), 0, "setup: clone at state zero");
        assertEq(_w(bornCalldata, AT_TUPLE_OFFSET), 96, "setup: canonical tuple offset");
        assertEq(_w(birthableCalldata, AT_TUPLE_OFFSET), 96, "setup: canonical tuple offset");
        // With missing = 0 a born account pays nothing and validation writes nothing: no state is left behind.
        _assertValidates(born, bornCalldata, bornValidationData);
    }

    // ============================================================================================= the property

    /// @notice Spec §7.2 (first step of validateUserOp, and "the caller other than the EntryPoint receives 1 and
    /// causes no prefund"), §5.5 (validation writes only for the birth, which a foreign caller cannot start). The
    /// generator draws the caller, the state (LOCK and MODE_PQ forced), the amount asked, the value and one mutation
    /// of the calldata of a valid operation. Whatever gets past the dispatch returns exactly 1 and leaves nothing.
    /// forge-config: default.fuzz.runs = 4096
    function testFuzz_foreignCaller_anyCalldata_returns1_noPrefund_noWrite(
        address eoa,
        uint8 callerKind,
        uint8 stateKind,
        uint8 mutation,
        uint8 missingMode,
        uint8 valueMode,
        uint256 a,
        uint256 b,
        bytes memory junk
    ) public {
        vm.assume(_usableSender(eoa));
        _property(
            _draw(eoa, callerKind, mutation, missingMode, valueMode, a, b, junk), bound(stateKind, 0, S_BORN_PQ_MODULE)
        );
    }

    struct Draw {
        address eoa;
        uint256 callerKind;
        uint256 mutation;
        uint256 missingMode;
        uint256 valueMode;
        uint256 a;
        uint256 b;
        bytes junk;
    }

    function _draw(
        address eoa,
        uint8 callerKind,
        uint8 mutation,
        uint8 missingMode,
        uint8 valueMode,
        uint256 a,
        uint256 b,
        bytes memory junk
    ) private pure returns (Draw memory d) {
        d.eoa = eoa;
        d.callerKind = bound(callerKind, 0, DRAWN_CALLERS - 1);
        d.mutation = bound(mutation, 0, MUTATIONS - 1);
        d.missingMode = bound(missingMode, 0, 7);
        d.valueMode = bound(valueMode, 0, 4);
        d.a = a;
        d.b = b;
        d.junk = junk;
    }

    function _property(Draw memory d, uint256 stateKind) private {
        Ctx memory c;
        address acct;
        bytes memory canon;
        (acct, canon, c.state) = _enterState(stateKind);
        address origin;
        (c.callerAddress, origin, c.caller) = _drawCaller(d.callerKind, acct, d.eoa, d.b);
        c.missing = _drawMissing(d.missingMode, d.a, acct);
        c.value = _drawValue(d.valueMode, d.b, acct, c.callerAddress);
        bytes memory data;
        (data, c.what) = _mutate(d.mutation, _put(canon, AT_MISSING, c.missing), d.a, d.b, d.junk);
        Seen memory s = observer.observe(acct, c.callerAddress, origin, c.value, data);
        _assertUntouched(s, acct, c);
        if (s.ok || _entryAccepts(data)) _assertReturnedOne(s, c);
    }

    // ============================================================================================== fixed cases

    /// @notice Spec §7.2, state zero: every fixed case, from every fixed caller, with nothing and with a prefund
    /// asked, with value zero and positive. The second clone carries its own valid birth segment in the signature of
    /// every case that keeps the signature: a foreign caller does not start the birth (spec §5.5).
    function test_fixed_zeroState_everyCase_returns1_noEffects() public {
        _matrix(S_ZERO);
        _matrix(S_ZERO_BIRTH);
    }

    /// @notice Spec §7.2, account born through the entry contract and account forged ANCHORED with non-zero
    /// counters: every fixed case, caller, amount and value.
    function test_fixed_bornAccount_everyCase_returns1_noEffects() public {
        _matrix(S_BORN);
        _matrix(S_FORGED);
    }

    /// @notice Spec §7.2 with LOCK forced on by the fixture: the caller check precedes the state check.
    function test_fixed_lockForced_everyCase_returns1_noEffects() public {
        _matrix(S_BORN_LOCK);
        _matrix(S_FORGED_LOCK);
    }

    /// @notice Spec §7.2 with MODE_PQ forced on by the fixture, alone, with LOCK, and with a module installed that
    /// would write, log, pay and answer 0 if it were run: validateUserOp is not forwarded (spec §5.10).
    function test_fixed_modePqForced_everyCase_returns1_noEffects() public {
        _matrix(S_BORN_PQ);
        _matrix(S_BORN_LOCK_PQ);
        _matrix(S_BORN_PQ_MODULE);
    }

    /// @notice Spec §7.2: the caller is compared on the whole address. Each of the 160 addresses one bit away from
    /// the EntryPoint is a foreign caller: 1 and nothing else, for a valid operation with a prefund asked, on the
    /// born account and on the clone that could be born by the same bytes.
    function test_callerOneBitFromEntryPoint_everyBit_returns1_noEffects() public {
        uint256[2] memory states = [S_BORN, S_ZERO_BIRTH];
        for (uint256 k = 0; k < states.length; k++) {
            Ctx memory c;
            (address acct, bytes memory canon, string memory stateName) = _enterState(states[k]);
            c.state = stateName;
            c.what = VALID;
            c.caller = "the EntryPoint address with one bit flipped";
            c.missing = PREFUND;
            bytes memory data = _put(canon, AT_MISSING, PREFUND);
            for (uint256 bit = 0; bit < 160; bit++) {
                c.callerAddress = address(uint160(ENTRYPOINT) ^ uint160(1 << bit));
                c.value = bit % 2;
                _foreign(acct, address(0), data, c);
            }
        }
    }

    // =================================================================================================== probes

    /// @notice Non-vacuity of the readings above. The very bytes that give 1 and nothing to a foreign caller do
    /// write, log and pay when the EntryPoint sends them: on the clone at state zero the birth writes the state word
    /// and the PQ root and emits Configured, and the prefund is one CALL with value to the EntryPoint (spec §7.2,
    /// §5.5); on the born account the prefund alone. Each is seen by the same observer, then undone, and the foreign
    /// callers follow on the untouched account. After them the birth is still there to be taken.
    function test_probe_entryPointCaller_sameBytes_writesLogAndPrefundAreSeen() public {
        bytes memory data = _put(birthableCalldata, AT_MISSING, PREFUND);
        uint256 snap = vm.snapshotState();
        _assertBirthSeen(observer.observe(birthable, ENTRYPOINT, address(0), 0, data));
        assertTrue(vm.revertToStateAndDelete(snap), "test: snapshot not restored");
        assertEq(stateOf(birthable), 0, "test: clone back at state zero");
        _everyFixedCaller(birthable, "state zero, own valid birth segment in the signature", VALID, data);
        _assertBirthSeen(observer.observe(birthable, ENTRYPOINT, address(0), 0, data));

        data = _put(bornCalldata, AT_MISSING, PREFUND);
        snap = vm.snapshotState();
        Seen memory e = observer.observe(born, ENTRYPOINT, address(0), 0, data);
        assertTrue(e.ok, "probe: validateUserOp from the EntryPoint reverted");
        assertEq(e.ret, abi.encode(bornValidationData), "probe: the operation validates from the EntryPoint");
        assertTrue(e.entryRecorded, "probe: the observed call is not the first recorded access");
        assertEq(e.valueMoves, 1, "probe: the prefund CALL was not seen");
        assertGe(e.entryPointAccesses, 1, "probe: the access to the EntryPoint was not seen");
        assertGt(e.accountReads, 0, "probe: account storage read was not seen");
        assertEq(e.accountWrites, 0, "probe: validation wrote on a born account");
        assertEq(e.accountAfter, e.accountBefore - PREFUND, "probe: account balance after the prefund");
        assertEq(e.entryPointAfter, e.entryPointBefore + PREFUND, "probe: EntryPoint balance after the prefund");
        assertEq(e.depositAfter, e.depositBefore + PREFUND, "probe: deposit after the prefund");
        assertTrue(vm.revertToStateAndDelete(snap), "test: snapshot not restored");
        _everyFixedCaller(born, "born", VALID, data);
    }

    function _assertBirthSeen(Seen memory e) private view {
        assertTrue(e.ok, "probe: validateUserOp from the EntryPoint reverted");
        assertTrue(e.entryRecorded, "probe: the observed call is not the first recorded access");
        assertEq(e.slotsBefore[0], 0, "probe: the clone was not at state zero");
        assertEq(e.slotsAfter[0], birthWord(birthableCommitment), "probe: state word after the birth");
        assertGe(e.accountWrites, 2, "probe: the writes of the birth were not seen");
        assertEq(e.accountLogs, 4, "probe: Configured plus three Discover logs were not seen");
        assertEq(e.valueMoves, 1, "probe: the prefund CALL was not seen");
        assertGe(e.entryPointAccesses, 1, "probe: the access to the EntryPoint was not seen");
        assertGt(e.otherAccesses, 1, "probe: the self-calls of the validation were not seen");
        assertGt(e.delegations, 1, "probe: the forwards of the self-calls were not seen");
        assertEq(e.accountAfter, e.accountBefore - PREFUND, "probe: account balance after the prefund");
        assertEq(e.entryPointAfter, e.entryPointBefore + PREFUND, "probe: EntryPoint balance after the prefund");
        assertEq(e.depositAfter, e.depositBefore + PREFUND, "probe: deposit after the prefund");
    }

    /// @notice Spec §7.3. Each row corrupts one field that the canonical operation reaches. The typed read and
    /// the EntryPoint call both revert. A foreign caller returns before following either reference.
    function test_readFieldUnreadable_entryPointReverts_foreignReturns1() public {
        (bool readable, bytes memory lengths) = address(observer).staticcall(bornCalldata);
        assertTrue(readable, "canonical fields must be readable");
        (uint256 cdLength, uint256 sigLength) = abi.decode(lengths, (uint256, uint256));
        assertTrue(cdLength != 0 && sigLength != 0, "expected two nonempty fields");

        Ctx memory c;
        c.state = "born";
        for (uint256 m = 0; m < 2; m++) {
            c.missing = m * PREFUND;
            Cases memory cs = _newCases();
            _readFieldCases(cs, _put(bornCalldata, AT_MISSING, c.missing));
            for (uint256 i = 0; i < cs.n; i++) {
                c.what = cs.name[i];
                (readable,) = address(observer).staticcall(cs.data[i]);
                assertFalse(readable, _fail(c, "malformed reference was readable"));
                ValidationOutcome memory refused;
                _checkEntryPoint(born, cs.data[i], c, refused);
                _everyFixedCaller(born, c.state, c.what, cs.data[i]);
            }
        }
    }

    /// @notice Spec §7.2 and §7.3. The signed fixture has no birth segment for the clone at state zero.
    function test_sameBytes_entryPointByClass_foreignReturns1() public {
        _compareCallers(S_BORN);
        for (uint256 k = 0; k < classSeen.length; k++) {
            assertGt(classSeen[k], 0, "an EntryPoint class has no case on the born account");
        }
        _compareCallers(S_ZERO);
    }

    function _compareCallers(uint256 stateKind) private {
        (address acct, bytes memory canon, string memory stateName) = _enterState(stateKind);
        ValidationDispatchModel model =
            new ValidationDispatchModel(pSlice(canon, 4, canon.length - 4), bornValidationData, stateKind == S_BORN);
        Ctx memory c;
        c.state = stateName;
        for (uint256 m = 0; m < 2; m++) {
            c.missing = m * PREFUND;
            Cases memory cs = _casesInsideTheProperty(_put(canon, AT_MISSING, c.missing));
            for (uint256 i = 0; i < cs.n; i++) {
                c.what = cs.name[i];
                c.caller = "foreign";
                c.callerAddress = CALLER;
                _foreign(acct, address(0), cs.data[i], c);
                _checkEntryPoint(acct, cs.data[i], c, model.entryPointOutcome(cs.data[i]));
            }
        }
    }

    function _checkEntryPoint(address acct, bytes memory data, Ctx memory c, ValidationOutcome memory expected)
        private
    {
        c.caller = "EntryPoint";
        c.callerAddress = ENTRYPOINT;
        Seen memory s = observer.observe(acct, ENTRYPOINT, address(0), 0, data);
        assertTrue(s.entryRecorded, _fail(c, "unobserved call"));
        assertTrue(ValidationObservation.matches(expected, s.ok, s.ret, s.prefundCalls), _fail(c, "outcome"));
        if (!s.ok && isAccountError(s.ret)) {
            assertTrue(false, _fail(c, "account error instead of a dispatcher revert"));
        }
        _eq(s.accountWrites, 0, c, "account writes");
        _eq(s.accountLogs, 0, c, "account logs");
        if (c.missing != 0) {
            if (!expected.returned) classSeen[0]++;
            else if (expected.word != 1) classSeen[1]++;
            else if (expected.prefund == 0) classSeen[2]++;
            else classSeen[3]++;
        }
        for (uint256 i = 0; i < s.slotsBefore.length; i++) {
            _eq(s.slotsAfter[i], s.slotsBefore[i], c, "account slot");
        }
        _eq(s.accountAfter, s.accountBefore - expected.prefund, c, "account balance");
        _eq(s.entryPointAfter, s.entryPointBefore + expected.prefund, c, "EntryPoint balance");
        _eq(s.depositAfter, s.depositBefore + expected.prefund, c, "EntryPoint deposit");
        _eq(s.valueMoves, expected.prefund == 0 ? 0 : 1, c, "value moves");
        if (expected.prefund == 0) {
            _eq(s.writes, 0, c, "storage writes");
            _eq(s.logs, 0, c, "logs");
        }
    }

    /// @notice Spec §7.3. Run each altered prediction against the same observation as its control.
    function test_dispatchExpectations_rejectMutatedFixtures() public {
        bytes memory canon = _put(bornCalldata, AT_MISSING, PREFUND);
        ValidationDispatchModel model =
            new ValidationDispatchModel(pSlice(canon, 4, canon.length - 4), bornValidationData, true);
        ValidationOutcome memory one = ValidationOutcome(true, 1, 0);

        // Schedule the requested prefund before checking whether the signature splits.
        bytes memory row = _put(canon, HEAD_END + F_SIGNATURE, TOP);
        ValidationOutcome memory correct = model.entryPointOutcome(row);
        _rejectPrediction(
            row, ENTRYPOINT, correct, ValidationOutcome(correct.returned, correct.word, _w(row, AT_MISSING))
        );

        // Make the typed fixture follow initCode as well: substitute its reference for one the reader follows.
        row = _put(canon, HEAD_END + F_INIT_CODE, canon.length);
        correct = model.entryPointOutcome(row);
        bytes memory eager = _put(row, HEAD_END + F_CALL_DATA, _w(row, HEAD_END + F_INIT_CODE));
        (bool readable,) = address(observer).staticcall(eager);
        assertFalse(readable, "eager reader must refuse this reference");
        _rejectPrediction(
            row, ENTRYPOINT, correct, ValidationOutcome(readable, correct.word, readable ? correct.prefund : 0)
        );

        // Answer a foreign caller with the wrong word.
        _rejectPrediction(canon, CALLER, one, ValidationOutcome(true, 0, 0));

        // Narrowing the offset before checking its bounds admits this head as offset zero.
        row = _put(canon, AT_TUPLE_OFFSET, TWO64);
        bool admitted = _entryAccepts(_put(row, AT_TUPLE_OFFSET, uint64(_w(row, AT_TUPLE_OFFSET))));
        ValidationOutcome memory refused;
        _rejectPrediction(row, CALLER, refused, ValidationOutcome(admitted, 1, 0));
    }

    function _rejectPrediction(
        bytes memory data,
        address caller,
        ValidationOutcome memory correct,
        ValidationOutcome memory mutated
    ) private {
        Seen memory seen = observer.observe(born, caller, address(0), 0, data);
        assertTrue(ValidationObservation.matches(correct, seen.ok, seen.ret, seen.prefundCalls), "control prediction");
        assertFalse(ValidationObservation.matches(mutated, seen.ok, seen.ret, seen.prefundCalls), "mutation survived");
    }

    /// @notice Non-vacuity of the state with a tripwire module. The module leaves every trace when it runs: shown on
    /// a plain address that holds its code, where one call writes a slot, emits a log, sends one wei to the
    /// EntryPoint and answers the word 0. And the module is installed where the account looks for it: the module()
    /// view returns the address, the epoch and the code hash that the fixture wrote (spec §5.4). The observer sees
    /// that view read the module slots: the reading that the fixed cases require to be absent.
    function test_probe_tripwireModule_leavesEveryTraceWhenRun_andIsInstalled() public {
        address host = address(uint160(0x7717));
        vm.etch(host, address(tripwire).code);
        vm.deal(host, FUNDS);
        Seen memory t = observer.observe(host, CALLER, address(0), 0, bornCalldata);
        assertTrue(t.ok, "probe: the tripwire reverted");
        assertEq(t.ret, abi.encode(uint256(0)), "probe: answer of the tripwire");
        assertTrue(t.entryRecorded, "probe: the observed call is not the first recorded access");
        assertEq(t.accountWrites, 1, "probe: the write of the tripwire was not seen");
        assertEq(t.accountLogs, 1, "probe: the log of the tripwire was not seen");
        assertEq(t.valueMoves, 1, "probe: the payment of the tripwire was not seen");
        assertGe(t.entryPointAccesses, 1, "probe: the access to the EntryPoint was not seen");
        assertEq(t.entryPointAfter, t.entryPointBefore + 1, "probe: EntryPoint balance after the tripwire");

        (address acct,,) = _enterState(S_BORN_PQ_MODULE);
        assertEq(stateOf(acct) & (MODE_PQ | UPGRADED | LOCK), MODE_PQ, "probe: flags of the state");
        Seen memory v = observer.observe(acct, CALLER, address(0), 0, abi.encodeCall(IGlauxAccount.module, ()));
        assertTrue(v.ok, "probe: module() reverted");
        assertEq(
            v.ret,
            abi.encode(address(tripwire), uint32(1), address(tripwire).codehash),
            "probe: the account does not read the installed module"
        );
        assertGt(v.accountReadsBeyondState, 0, "probe: the read of the module slots was not seen");
    }

    // ================================================================================ LOCK held by a real spend

    /// @notice Spec §7.1 and §7.2: while a native spend runs its CALLs the account holds LOCK. Calls of the spend
    /// reach a contract that calls validateUserOp back as itself, as the account, as another EntryPoint deployment
    /// and as an externally owned account, with a valid operation and with two malformed encodings, value zero and
    /// positive, a prefund asked: each returns 1 and leaves nothing, and each ran with the LOCK of the spend on.
    function test_realLock_callsDuringASpend_return1_noEffects() public {
        (BBirth memory b, bytes memory canon) = _freshBorn(0xf0c3);
        uint256 st0 = stateOf(b.acct);
        uint256[3] memory before = [b.acct.balance, ENTRYPOINT.balance, IEntryPoint(ENTRYPOINT).balanceOf(b.acct)];
        ECall[] memory cs = new ECall[](24);
        for (uint256 i = 0; i < cs.length; i++) {
            cs[i] = callOf(
                address(observer),
                0,
                GAS_OBSERVE,
                abi.encodeCall(
                    ForeignCallObserver.observeAndKeep, (b.acct, _lockCaller(i, b.acct), i / 12, _lockData(i, canon))
                )
            );
        }
        (bytes memory spend,) = spendCalldata(b, 0, 1, 0, _vu(), cs);
        (bool ok, bytes memory ret) = callRaw(b.acct, 0, spend);
        if (!ok) assertEq(ret, bytes(""), "the spend was refused");
        assertTrue(ok, "the spend was refused");
        assertEq(stateOf(b.acct), st0 + 1, "state word after the spend");
        assertEq(observer.keptCount(), cs.length, "observed calls");
        uint256 credited;
        for (uint256 i = 0; i < cs.length; i++) {
            credited += _assertKept(i, b.acct, st0);
        }
        assertEq(b.acct.balance, before[0] + credited, "account balance after the spend");
        assertEq(ENTRYPOINT.balance, before[1], "EntryPoint balance after the spend");
        assertEq(IEntryPoint(ENTRYPOINT).balanceOf(b.acct), before[2], "deposit after the spend");
    }

    function _lockCaller(uint256 i, address acct) private view returns (address) {
        return [address(observer), acct, OTHER_ENTRYPOINT, CALLER][i % 4];
    }

    /// @dev The valid operation, a signature offset with the top bit set, a callData offset beyond calldatasize.
    function _lockData(uint256 i, bytes memory canon) private pure returns (bytes memory) {
        if (i % 3 == 0) return canon;
        if (i % 3 == 1) return _put(canon, HEAD_END + F_SIGNATURE, TOP);
        return _put(canon, HEAD_END + F_CALL_DATA, TWO64);
    }

    /// @dev Checks the i-th kept observation and returns the value it credited to the account.
    function _assertKept(uint256 i, address acct, uint256 st0) private view returns (uint256) {
        Seen memory k = observer.kept(i);
        Ctx memory c;
        c.state = "born, LOCK held by a spend in progress";
        c.caller = "caller of the spend's CALL";
        c.callerAddress = _lockCaller(i, acct);
        c.what = i % 3 == 0 ? VALID : "malformed field offset";
        c.missing = PREFUND;
        c.value = i / 12;
        assertEq(k.stateAtCall, (st0 + 1) | LOCK, _fail(c, "the call did not run under the LOCK of the spend"));
        _assertUntouched(k, acct, c);
        _assertReturnedOne(k, c);
        return c.callerAddress == acct ? 0 : c.value;
    }

    /// @notice Spec §7.1, §7.2: the account as the real sender, not an impersonated one. The CALLs of a native
    /// spend call validateUserOp on the account itself, with a valid operation and with a malformed encoding, value
    /// zero and positive, a prefund asked. The returndata of those CALLs is not observable from outside (the test
    /// above reads it for the impersonated account); here the trace shows that the CALLs ran, that the account
    /// issued no CALL to the EntryPoint, that the only writes are the two of the spend on the state word and the
    /// only log is the Executed of the spend, and the balances did not move.
    function test_realLock_accountCallsItselfDuringASpend_noPrefund() public {
        (BBirth memory b, bytes memory canon) = _freshBorn(0xf0c4);
        bytes memory bent = _put(canon, HEAD_END + F_SIGNATURE, TOP);
        ECall[] memory cs = new ECall[](4);
        cs[0] = selfCall(b.acct, 0, canon);
        cs[1] = selfCall(b.acct, 1, canon);
        cs[2] = selfCall(b.acct, 0, bent);
        cs[3] = selfCall(b.acct, 1, bent);
        (bytes memory spend, bytes32 base) = spendCalldata(b, 0, 1, 0, _vu(), cs);
        address acct = b.acct;
        PWorld memory w0 = worldOf(acct);
        uint256 epBalance = ENTRYPOINT.balance;

        PRun memory r = _recorded(acct, address(0), spend);
        if (!r.ok) assertEq(r.ret, bytes(""), "the spend was refused");
        assertTrue(r.ok, "the spend was refused");
        assertEq(_selfCallsWith(r.diff, acct, keccak256(canon)), 2, "self-calls with the valid operation");
        assertEq(_selfCallsWith(r.diff, acct, keccak256(bent)), 2, "self-calls with the malformed encoding");
        _assertSpendTraceOnly(r, acct, base);

        PWorld memory w = worldOf(acct);
        assertEq(w.slots[0], w0.slots[0] + 1, "state word after the spend");
        w.slots[0] = w0.slots[0];
        assertSameAccountWorld(w, w0, "after the spend");
        assertEq(ENTRYPOINT.balance, epBalance, "EntryPoint balance after the spend");
    }

    /// @dev The account issued no CALL to the EntryPoint and nobody touched it; the only writes are the two of the
    /// spend on the state word (spec §7.1, §5.5); the only log is the anonymous Executed with the spend digest.
    function _assertSpendTraceOnly(PRun memory r, address acct, bytes32 base) private pure {
        assertEq(_prefundCalls(r.diff, acct), 0, "a CALL from the account to the EntryPoint");
        assertNoAccess(r.diff, ENTRYPOINT);
        uint256 n;
        for (uint256 i = 0; i < r.diff.length; i++) {
            Vm.StorageAccess[] memory s = r.diff[i].storageAccesses;
            for (uint256 j = 0; j < s.length; j++) {
                if (!s[j].isWrite) continue;
                assertEq(s[j].account, acct, "storage write outside the account");
                assertEq(uint256(s[j].slot), STATE_SLOT, "storage write outside the state word");
                assertFalse(s[j].reverted, "reverted storage write");
                n++;
            }
        }
        assertEq(n, 2, "storage writes of the spend");
        assertEq(r.logs.length, 1, "logs of the spend");
        assertEq(r.logs[0].emitter, acct, "Executed: emitter");
        assertEq(r.logs[0].topics.length, 1, "Executed: not a LOG1");
        assertEq(r.logs[0].topics[0], base, "Executed: topic is not the digest of the spend");
        assertEq(r.logs[0].data.length, 0, "Executed: data");
    }

    function _selfCallsWith(Vm.AccountAccess[] memory a, address acct, bytes32 dataHash)
        private
        pure
        returns (uint256 n)
    {
        for (uint256 i = 0; i < a.length; i++) {
            if (
                a[i].kind == VmSafe.AccountAccessKind.Call && a[i].accessor == acct && a[i].account == acct
                    && !a[i].reverted && keccak256(a[i].data) == dataHash
            ) n++;
        }
    }

    // =================================================================== another EntryPoint deployment, for real

    /// @notice Spec §7.2 (the EntryPoint is a constant of the account): a second deployment of the EntryPoint
    /// runtime, at another address, runs handleOps with an operation of the account signed on the hash that this
    /// deployment computes. The same operation and hash validate when the EntryPoint of the account sends them, so
    /// only the caller stands between the bundle and the batch. At zero fees the account answers 1 and the deployment
    /// reverts with its signature error; with fees a prefund is due to the deployment, none arrives, and it reverts
    /// for the missing prefund. In both runs the account issues no call and writes nothing, reverted frames
    /// included. Control: the same lot through the EntryPoint of the account runs.
    function test_otherEntryPointDeployment_handleOps_signatureErrorAndNoPrefund() public {
        BBirth memory b = _born(3, _k(3, 4, 3, 0), 0xf0c5);
        vm.deal(b.acct, P_FUNDS);
        ECall[] memory lot = calls1(probeCall(P_TAG_A));
        uint40 vu = _vu();

        PackedUserOperation memory op = bundleOp(b, 0, 0, lot);
        bytes32 h = IEntryPoint(OTHER_ENTRYPOINT).getUserOpHash(op);
        assertTrue(h != opHash(op), "setup: the two deployments compute the same hash");
        op.signature = pUoSig(b, 0, 1, vu, h);
        _assertValidates(b.acct, abi.encodeCall(IGlauxAccount.validateUserOp, (op, h, 0)), _vd(vu));
        _assertRefusedByOtherEntryPoint(b.acct, op, AA24);

        op.gasFees = bytes32((uint256(1 gwei) << 128) | uint256(1 gwei));
        h = IEntryPoint(OTHER_ENTRYPOINT).getUserOpHash(op);
        op.signature = pUoSig(b, 0, 1, vu, h);
        _assertValidates(b.acct, abi.encodeCall(IGlauxAccount.validateUserOp, (op, h, 0)), _vd(vu));
        _assertRefusedByOtherEntryPoint(b.acct, op, AA21);
        assertEq(probe.count(), 0, "a CALL of the batch ran");

        PackedUserOperation memory good = signedOp(b, 0, 0, lot, 0, 1);
        PRun memory r = handle(ops1(good));
        assertTrue(r.ok, "control: handleOps reverted");
        assertOpSucceeded(r, good);
        assertEq(probeHits(P_TAG_A), 1, "control: the batch did not run");
    }

    function _assertRefusedByOtherEntryPoint(address acct, PackedUserOperation memory op, string memory reason)
        private
    {
        PWorld memory w0 = worldOf(acct);
        uint256[2] memory balances = [OTHER_ENTRYPOINT.balance, ENTRYPOINT.balance];
        PRun memory r = _recorded(
            OTHER_ENTRYPOINT,
            ORIGIN,
            abi.encodeWithSelector(IEntryPoint.handleOps.selector, ops1(op), payable(COINBASE))
        );

        assertFailedOp(r, 0, reason);
        PWorld memory w = worldOf(acct);
        assertSameAccountWorld(w, w0, reason);
        assertEq(w.entryPointNonce, w0.entryPointNonce, "nonce of the account in its EntryPoint");
        assertEq(IEntryPoint(OTHER_ENTRYPOINT).getNonce(acct, 0), 0, "nonce of the account in the other deployment");
        assertEq(IEntryPoint(OTHER_ENTRYPOINT).balanceOf(acct), 0, "deposit in the other deployment");
        assertEq(OTHER_ENTRYPOINT.balance, balances[0], "balance of the other deployment");
        assertEq(ENTRYPOINT.balance, balances[1], "EntryPoint balance");

        uint256 validations;
        for (uint256 i = 0; i < r.diff.length; i++) {
            Vm.AccountAccess memory x = r.diff[i];
            if (x.kind != VmSafe.AccountAccessKind.Call || x.account != acct || x.data.length < 4) continue;
            assertEq(x.accessor, OTHER_ENTRYPOINT, "caller of the account in the bundle");
            assertEq(bytes4(x.data), SEL_VALIDATE_USEROP, "the account was called with something else");
            _assertCloneForwardOnly(r.diff, i);
            validations++;
        }
        assertEq(validations, 1, "validateUserOp calls from the other deployment");
        assertEq(countWrites(r.diff, acct, true), 0, "storage write on the account, reverted ones included");
        assertEq(countFrom(r.diff, acct), 0, "a call issued by the account");
        assertNoAccess(r.diff, ENTRYPOINT);
        assertNoLogsFrom(r.logs, acct);
    }

    /// @dev Below the call recorded at `at` (deeper records, those of reverted frames included) there is one access
    /// and no other: the forward of the clone to the implementation. Resume records are not accesses.
    function _assertCloneForwardOnly(Vm.AccountAccess[] memory diff, uint256 at) private pure {
        uint64 depth = diff[at].depth;
        uint256 forwards;
        for (uint256 i = at + 1; i < diff.length && diff[i].depth > depth; i++) {
            Vm.AccountAccess memory x = diff[i];
            if (x.kind == VmSafe.AccountAccessKind.Resume) continue;
            assertTrue(x.kind == VmSafe.AccountAccessKind.DelegateCall, "unexpected validation access");
            assertEq(x.depth, depth + 1, "unexpected validation depth");
            assertEq(x.account, IMPL_ADDR, "unexpected delegate target");
            forwards++;
        }
        assertEq(forwards, 1, "expected the clone forward");
    }

    // ================================================================ outside the property: refused by the dispatch

    /// @notice Spec §7.3. Every invalid outer head reverts before the body, including a call that carries value.
    function test_headRefused_everyCaller_reverts_noEffects() public {
        uint256[2] memory states = [S_ZERO, S_BORN];
        uint256 reverted;
        for (uint256 k = 0; k < states.length; k++) {
            Ctx memory c;
            (address acct, bytes memory canon, string memory stateName) = _enterState(states[k]);
            c.state = stateName;
            for (uint256 m = 0; m < 2; m++) {
                c.missing = m * PREFUND;
                Cases memory cs = _casesOutsideTheProperty(_put(canon, AT_MISSING, c.missing));
                assertEq(cs.n, 11, "refused head cases");
                for (uint256 i = 0; i < cs.n; i++) {
                    c.what = cs.name[i];
                    reverted += _checkRefusedHead(acct, cs.data[i], c);
                }
            }
        }
        assertEq(reverted, 11 * states.length * 2 * (FIXED_CALLERS + 1) * 2, "refused calls");
    }

    function _checkRefusedHead(address acct, bytes memory data, Ctx memory c) private returns (uint256 reverted) {
        for (uint256 k = 0; k <= FIXED_CALLERS; k++) {
            address origin;
            if (k == FIXED_CALLERS) {
                c.callerAddress = ENTRYPOINT;
                c.caller = "EntryPoint";
            } else {
                (c.callerAddress, origin, c.caller) = _fixedCaller(k, acct);
            }
            for (c.value = 0; c.value < 2; c.value++) {
                Seen memory s = observer.observe(acct, c.callerAddress, origin, c.value, data);
                assertFalse(s.ok, _fail(c, "invalid head returned"));
                if (isAccountError(s.ret)) {
                    assertTrue(false, _fail(c, "account error instead of a dispatcher revert"));
                }
                _assertUntouched(s, acct, c);
                _eq(s.accountReads, 0, c, "account read before dispatch refusal");
                if (!s.ok) reverted++;
            }
        }
    }

    // ================================================================================================ generator

    /// @dev The account of the state `k`, the canonical calldata of a valid operation for it (for the clone at state
    /// zero and for the forged account: the valid operation of another account) and a name for the messages. The
    /// flags are forced into the state word by the store cheatcode.
    function _enterState(uint256 k) private returns (address acct, bytes memory canon, string memory name) {
        if (k == S_ZERO) return (zeroClone, bornCalldata, "state zero");
        if (k == S_ZERO_BIRTH) {
            return (birthable, birthableCalldata, "state zero, own valid birth segment in the signature");
        }
        canon = bornCalldata;
        acct = k == S_FORGED || k == S_FORGED_LOCK ? forged : born;
        uint256 bits;
        if (k == S_BORN) name = "born";
        else if (k == S_BORN_LOCK) (bits, name) = (LOCK, "born, LOCK forced");
        else if (k == S_BORN_PQ) (bits, name) = (MODE_PQ, "born, MODE_PQ forced");
        else if (k == S_BORN_LOCK_PQ) (bits, name) = (LOCK | MODE_PQ, "born, LOCK and MODE_PQ forced");
        else if (k == S_FORGED) name = "forged ANCHORED";
        else if (k == S_FORGED_LOCK) (bits, name) = (LOCK, "forged ANCHORED, LOCK forced");
        else if (k == S_BORN_PQ_MODULE) (bits, name) = (MODE_PQ, "born, MODE_PQ forced, tripwire module installed");
        else revert("test: unknown state");
        if (bits != 0) orState(acct, bits);
        if (k == S_BORN_PQ_MODULE) {
            // Module address in bits 0-159 and module epoch 1 in bits 160-191 (spec §5.4), with its code hash.
            vm.store(acct, bytes32(MODULE_SLOT), bytes32(uint256(uint160(address(tripwire))) | (1 << 160)));
            vm.store(acct, bytes32(MODULE_HASH_SLOT), address(tripwire).codehash);
        }
    }

    /// @dev The callers of the fixed cases: none is the EntryPoint.
    function _fixedCaller(uint256 k, address acct)
        private
        view
        returns (address caller, address origin, string memory name)
    {
        if (k == 0) return (CALLER, address(0), "an externally owned account");
        if (k == 1) return (address(observer), address(0), "a contract, as the real sender");
        if (k == 2) return (acct, address(0), "the account itself");
        if (k == 3) return (OTHER_ENTRYPOINT, address(0), "another EntryPoint deployment");
        if (k == 4) {
            return (address(uint160(ENTRYPOINT) ^ 1), address(0), "the EntryPoint address, lowest bit flipped");
        }
        if (k == 5) return (CALLER, ENTRYPOINT, "an externally owned account, tx.origin = the EntryPoint");
        if (k == 6) return (IMPL_ADDR, address(0), "the implementation");
        revert("test: unknown caller");
    }

    /// @dev The callers of the generator: the seven above with the fuzzed address in place of the fixed one, a fresh
    /// EntryPoint deployment at an address drawn from `b`, any of the 160 one-bit neighbours of the EntryPoint, and
    /// a table of addresses that the account or the chain knows.
    function _drawCaller(uint256 k, address acct, address eoa, uint256 b)
        private
        returns (address caller, address origin, string memory name)
    {
        if (k == 0) return (eoa, address(0), "a fuzzed address");
        if (k == 1) return (address(observer), address(0), "a contract, as the real sender");
        if (k == 2) return (acct, address(0), "the account itself");
        if (k == 3) return (OTHER_ENTRYPOINT, address(0), "another EntryPoint deployment");
        if (k == 4) {
            caller = address(uint160(uint256(keccak256(abi.encode("another EntryPoint deployment", b)))));
            vm.setNonce(caller, 1);
            vm.etch(caller, ChainCode.ENTRYPOINT_V07_RUNTIME);
            return (caller, address(0), "a fresh EntryPoint deployment");
        }
        if (k == 5) {
            return (address(uint160(ENTRYPOINT) ^ uint160(1 << (b % 160))), address(0), "the EntryPoint, one bit off");
        }
        if (k == 6) return (IMPL_ADDR, address(0), "the implementation");
        if (k == 7) {
            address[8] memory known =
                [NICK, SENDER_CREATOR, ENTRY_ADDR, address(0), address(1), address(0x100), COINBASE, address(this)];
            return (known[b % 8], address(0), "an address known to the account or to the chain");
        }
        return (eoa, ENTRYPOINT, "a fuzzed address, tx.origin = the EntryPoint");
    }

    /// @dev Senders that the cheatcodes cannot impersonate, and the one sender the property excludes.
    function _usableSender(address x) private pure returns (bool) {
        return x != ENTRYPOINT && x != VM_ADDRESS && x != CONSOLE;
    }

    /// @dev missingAccountFunds: zero, one wei, a payable amount, the whole balance, one wei more than the balance,
    /// 2^128, the largest word, and any word.
    function _drawMissing(uint256 mode, uint256 a, address acct) private view returns (uint256) {
        if (mode == 0) return 0;
        if (mode == 1) return 1;
        if (mode == 2) return bound(a, 2, 10 ether);
        if (mode == 3) return acct.balance;
        if (mode == 4) return acct.balance + 1;
        if (mode == 5) return 1 << 128;
        if (mode == 6) return MAX;
        return a;
    }

    /// @dev Keep small values and draw across the range transferable in this fixture.
    function _drawValue(uint256 mode, uint256 b, address acct, address caller) private view returns (uint256) {
        if (mode < 2) return 0;
        if (mode == 2) return 1;
        if (mode == 3) return bound(b, 2, 10 ether);
        if (caller == acct) return bound(b, 0, acct.balance);
        uint256 largest = acct.balance > caller.balance ? acct.balance : caller.balance;
        return bound(b, 0, MAX - largest);
    }

    /// @dev One mutation of the canonical calldata `canon` (tuple at offset 96). The names say what was done; whether
    /// the result gets past the dispatch is decided by `_entryAccepts`, not here.
    function _mutate(uint256 m, bytes memory canon, uint256 a, uint256 b, bytes memory junk)
        private
        pure
        returns (bytes memory data, string memory what)
    {
        uint256 len = canon.length;
        if (m == 0) return (canon, VALID);
        if (m == 1) return (_put(canon, HEAD_END + _field(a), _hostile(b, len)), "one field offset replaced");
        if (m == 2) {
            uint256 lengthAt = HEAD_END + _w(canon, HEAD_END + _field(a));
            return (_put(canon, lengthAt, _hostile(b, len)), "one field length replaced");
        }
        if (m == 3) {
            data = canon;
            for (uint256 i = 0; i < 4; i++) {
                data = _put(data, HEAD_END + _field(i), uint256(keccak256(abi.encode(a, b, i))));
            }
            return (data, "every field offset random");
        }
        if (m == 4) {
            return (bytes.concat(canon, junk.length == 0 ? _fill(a, 1 + b % 96) : junk), "bytes appended");
        }
        if (m == 5) return (_dirtyStatics(canon, a, b), "static words replaced");
        if (m == 6) {
            // The offset of one field takes the offset of another one, or points inside the tuple head.
            uint256 v = b % 2 == 0 ? _w(canon, HEAD_END + _field(a >> 8)) : ((b >> 8) % 10) * 32;
            return (_put(canon, HEAD_END + _field(a), v), "one field offset aliased");
        }
        if (m == 7) {
            uint256 gap = 1 + a % 320;
            data = bytes.concat(
                _put(_cut(canon, HEAD_END), AT_TUPLE_OFFSET, 96 + gap),
                _fill(b, gap),
                pSlice(canon, HEAD_END, len - HEAD_END)
            );
            return (data, "tuple moved after a gap");
        }
        if (m == 8) {
            return (bytes.concat(_cut(canon, HEAD_END), _fill(a ^ b, TUPLE_HEAD + b % 737)), "random tuple and tails");
        }
        if (m == 9) return (_cut(canon, 4 + a % (len - 4)), "calldata cut");
        if (m == 10) {
            uint256[12] memory t = [
                len - 4 - TUPLE_HEAD, len - 4 - TUPLE_HEAD + 1, len - 4, len, 0, 32, 64, TWO64 - 1, TWO64, TOP, MAX, b
            ];
            return (_put(canon, AT_TUPLE_OFFSET, t[a % 12]), "tuple offset replaced");
        }
        if (m == 11) return (bytes.concat(SEL_VALIDATE_USEROP, junk), "selector followed by fuzzed bytes");
        return (_otherOperation(a, b, junk, _w(canon, AT_MISSING)), OTHER);
    }

    /// @dev The canonical encoding of an arbitrary operation, every field drawn: well formed, and not valid.
    function _otherOperation(uint256 a, uint256 b, bytes memory junk, uint256 missing)
        private
        pure
        returns (bytes memory)
    {
        PackedUserOperation memory op;
        op.sender = address(uint160(a));
        op.nonce = b;
        op.initCode = junk;
        op.callData = _fill(a, b % 300);
        op.accountGasLimits = bytes32(a);
        op.preVerificationGas = b;
        op.gasFees = bytes32(b);
        op.paymasterAndData = _fill(b, a % 100);
        op.signature = bytes.concat(junk, _fill(a ^ b, (a >> 8) % 200));
        return abi.encodeCall(IGlauxAccount.validateUserOp, (op, bytes32(a ^ b), missing));
    }

    /// @dev Position, relative to the tuple start, of the offset word of one of the four bytes fields.
    function _field(uint256 i) private pure returns (uint256) {
        return [F_INIT_CODE, F_CALL_DATA, F_PAYMASTER, F_SIGNATURE][i % 4];
    }

    /// @dev Offsets and lengths that a decoder must not follow: the top bit set, the calldata size and around it,
    /// powers of two beyond any calldata, and a random word.
    function _hostile(uint256 b, uint256 len) private pure returns (uint256) {
        uint256[12] memory h = [
            TOP,
            TOP + 32,
            TOP | ((b >> 8) & 0xffffffff),
            MAX,
            MAX - 31,
            len,
            len - HEAD_END,
            TWO64,
            TWO64 - 1,
            1 << 32,
            len + 1,
            b >> 8
        ];
        return h[b % 12];
    }

    /// @dev Sender with dirty upper bits, random, or the EntryPoint; random nonce, gas words and userOpHash.
    function _dirtyStatics(bytes memory canon, uint256 a, uint256 b) private pure returns (bytes memory data) {
        uint256 sender = _w(canon, HEAD_END + F_SENDER);
        if (b % 3 == 0) sender |= a << 160;
        else if (b % 3 == 1) sender = a;
        else sender = uint256(uint160(ENTRYPOINT));
        data = _put(canon, HEAD_END + F_SENDER, sender);
        data = _put(data, HEAD_END + F_NONCE, uint256(keccak256(abi.encode(a, 1))));
        data = _put(data, HEAD_END + F_GAS_LIMITS, uint256(keccak256(abi.encode(a, 2))));
        data = _put(data, HEAD_END + F_PRE_GAS, uint256(keccak256(abi.encode(a, 3))));
        data = _put(data, HEAD_END + F_GAS_FEES, uint256(keccak256(abi.encode(a, 4))));
        data = _put(data, AT_USEROP_HASH, uint256(keccak256(abi.encode(a, 5))));
    }

    /// @notice What the dispatcher must hold before the body of validateUserOp can run: the three head words, a
    /// tuple offset of at most 2^64 - 1, and the nine head words of the tuple inside the calldata.
    function _entryAccepts(bytes memory d) private pure returns (bool) {
        if (d.length < HEAD_END) return false;
        uint256 t = _w(d, AT_TUPLE_OFFSET);
        if (t > type(uint64).max) return false;
        return 4 + t + TUPLE_HEAD <= d.length;
    }

    // ============================================================================================== fixed lists

    struct Cases {
        string[] name;
        bytes[] data;
        uint256 n;
    }

    function _newCases() private pure returns (Cases memory cs) {
        cs.name = new string[](80);
        cs.data = new bytes[](80);
    }

    function _add(Cases memory cs, string memory name, bytes memory data) private pure {
        cs.name[cs.n] = name;
        cs.data[cs.n] = data;
        cs.n++;
    }

    /// @notice The fixed cases inside the property: each gets past the dispatch (checked against `_entryAccepts`).
    function _casesInsideTheProperty(bytes memory canon) private pure returns (Cases memory cs) {
        cs = _newCases();
        _add(cs, VALID, canon);
        _add(cs, OTHER, _otherOperation(0xa11ce, 0xb0b, hex"c0de", _w(canon, AT_MISSING)));
        _topBitOffsets(cs, canon);
        _unreadFieldOffsets(cs, canon);
        _readFieldCases(cs, canon);
        _otherLengths(cs, canon);
        _tailsAndCuts(cs, canon);
        _nonCanonical(cs, canon);
        _tuplePlacements(cs, canon);
        for (uint256 i = 0; i < cs.n; i++) {
            assertTrue(_entryAccepts(cs.data[i]), string.concat("test: case outside the property: ", cs.name[i]));
        }
    }

    /// @dev A field offset with the top bit set, for the fields that validation reads and for those it does not.
    function _topBitOffsets(Cases memory cs, bytes memory canon) private pure {
        _add(cs, "callData offset = 2^255", _put(canon, HEAD_END + F_CALL_DATA, TOP));
        _add(cs, "callData offset = 2^255 + 32", _put(canon, HEAD_END + F_CALL_DATA, TOP + 32));
        _add(cs, "callData offset = 2^256 - 1", _put(canon, HEAD_END + F_CALL_DATA, MAX));
        _add(cs, "signature offset = 2^255", _put(canon, HEAD_END + F_SIGNATURE, TOP));
        _add(cs, "signature offset = 2^255 + 32", _put(canon, HEAD_END + F_SIGNATURE, TOP + 32));
        _add(cs, "signature offset = 2^256 - 1", _put(canon, HEAD_END + F_SIGNATURE, MAX));
        _add(cs, "initCode offset = 2^255", _put(canon, HEAD_END + F_INIT_CODE, TOP));
        _add(cs, "paymasterAndData offset = 2^255", _put(canon, HEAD_END + F_PAYMASTER, TOP));
        bytes memory all = canon;
        for (uint256 i = 0; i < 4; i++) {
            all = _put(all, HEAD_END + _field(i), MAX);
        }
        _add(cs, "every field offset = 2^256 - 1", all);
    }

    /// @dev Offsets beyond calldatasize of the two fields that validation never reads.
    function _unreadFieldOffsets(Cases memory cs, bytes memory canon) private pure {
        uint256 len = canon.length;
        _add(cs, "initCode offset = calldatasize", _put(canon, HEAD_END + F_INIT_CODE, len));
        _add(cs, "initCode offset = 2^64", _put(canon, HEAD_END + F_INIT_CODE, TWO64));
        _add(cs, "initCode offset = 2^256 - 1", _put(canon, HEAD_END + F_INIT_CODE, MAX));
        _add(cs, "paymasterAndData offset = calldatasize", _put(canon, HEAD_END + F_PAYMASTER, len));
        _add(cs, "paymasterAndData offset = 2^64", _put(canon, HEAD_END + F_PAYMASTER, TWO64));
        _add(cs, "paymasterAndData offset = 2^256 - 1", _put(canon, HEAD_END + F_PAYMASTER, MAX));
    }

    /// @dev Offsets and lengths beyond calldatasize of the two fields that validation reads, callData and the
    /// signature: a read of the field fails on each of them.
    function _readFieldCases(Cases memory cs, bytes memory canon) private pure {
        uint256 len = canon.length;
        _add(cs, "callData offset = calldatasize", _put(canon, HEAD_END + F_CALL_DATA, len));
        _add(cs, "callData offset = 2^64", _put(canon, HEAD_END + F_CALL_DATA, TWO64));
        _add(cs, "callData offset = end of the calldata", _put(canon, HEAD_END + F_CALL_DATA, len - HEAD_END));
        _add(cs, "signature offset = calldatasize", _put(canon, HEAD_END + F_SIGNATURE, len));
        _add(cs, "signature offset = 2^64", _put(canon, HEAD_END + F_SIGNATURE, TWO64));
        _add(cs, "signature offset = end of the calldata", _put(canon, HEAD_END + F_SIGNATURE, len - HEAD_END));
        uint256 cdAt = HEAD_END + _w(canon, HEAD_END + F_CALL_DATA);
        _add(cs, "callData length = calldatasize", _put(canon, cdAt, len));
        _add(cs, "callData length = 2^64", _put(canon, cdAt, TWO64));
        _add(cs, "callData length = 2^255", _put(canon, cdAt, TOP));
        _add(cs, "callData length = 2^256 - 1", _put(canon, cdAt, MAX));
        uint256 sigAt = HEAD_END + _w(canon, HEAD_END + F_SIGNATURE);
        _add(cs, "signature length = calldatasize", _put(canon, sigAt, len));
        _add(cs, "signature length = 2^64", _put(canon, sigAt, TWO64));
        _add(cs, "signature length = 2^255", _put(canon, sigAt, TOP));
        _add(cs, "signature length = 2^256 - 1", _put(canon, sigAt, MAX));
    }

    /// @dev Lengths that stay inside the calldata but do not match the content, and lengths of the unread fields.
    function _otherLengths(Cases memory cs, bytes memory canon) private pure {
        uint256 sigAt = HEAD_END + _w(canon, HEAD_END + F_SIGNATURE);
        uint256 sigLen = _w(canon, sigAt);
        _add(cs, "signature length - 1", _put(canon, sigAt, sigLen - 1));
        _add(cs, "signature length + 1", _put(canon, sigAt, sigLen + 1));
        _add(cs, "signature length = padded length + 1", _put(canon, sigAt, (sigLen + 31) / 32 * 32 + 1));
        _add(cs, "signature length = 0", _put(canon, sigAt, 0));
        uint256 cdAt = HEAD_END + _w(canon, HEAD_END + F_CALL_DATA);
        _add(cs, "callData length = 0", _put(canon, cdAt, 0));
        _add(cs, "callData length + 1", _put(canon, cdAt, _w(canon, cdAt) + 1));
        _add(cs, "initCode length = 2^256 - 1", _put(canon, HEAD_END + _w(canon, HEAD_END + F_INIT_CODE), MAX));
        _add(cs, "paymasterAndData length = 2^64", _put(canon, HEAD_END + _w(canon, HEAD_END + F_PAYMASTER), TWO64));
    }

    /// @dev Bytes after the canonical encoding, and tails cut off while the tuple head stays whole.
    function _tailsAndCuts(Cases memory cs, bytes memory canon) private pure {
        uint256 len = canon.length;
        _add(cs, "one zero byte appended", bytes.concat(canon, hex"00"));
        _add(cs, "31 bytes appended", bytes.concat(canon, _fill(1, 31)));
        _add(cs, "32 bytes appended", bytes.concat(canon, _fill(2, 32)));
        _add(cs, "4096 bytes appended", bytes.concat(canon, _fill(3, 4096)));
        _add(cs, "last byte cut", _cut(canon, len - 1));
        _add(cs, "last word cut", _cut(canon, len - 32));
        _add(cs, "every tail cut, tuple head only", _cut(canon, HEAD_END + TUPLE_HEAD));
    }

    /// @dev Words that a canonical encoder would not produce, with every bound respected.
    function _nonCanonical(Cases memory cs, bytes memory canon) private pure {
        uint256 sender = _w(canon, HEAD_END + F_SENDER);
        _add(cs, "sender with its upper 96 bits set", _put(canon, HEAD_END + F_SENDER, sender | (MAX << 160)));
        _add(cs, "sender = 0", _put(canon, HEAD_END + F_SENDER, 0));
        _add(cs, "sender = the EntryPoint", _put(canon, HEAD_END + F_SENDER, uint256(uint160(ENTRYPOINT))));
        bytes memory words = _put(canon, HEAD_END + F_NONCE, MAX);
        words = _put(words, HEAD_END + F_GAS_LIMITS, MAX);
        words = _put(words, HEAD_END + F_PRE_GAS, MAX);
        words = _put(words, HEAD_END + F_GAS_FEES, MAX);
        _add(cs, "nonce and the three gas words = 2^256 - 1", words);
        _add(cs, "userOpHash = 0", _put(canon, AT_USEROP_HASH, 0));
        uint256 offCd = _w(canon, HEAD_END + F_CALL_DATA);
        uint256 offSig = _w(canon, HEAD_END + F_SIGNATURE);
        _add(
            cs,
            "callData and signature offsets swapped",
            _put(_put(canon, HEAD_END + F_CALL_DATA, offSig), HEAD_END + F_SIGNATURE, offCd)
        );
        _add(cs, "callData offset = signature offset", _put(canon, HEAD_END + F_CALL_DATA, offSig));
        _add(
            cs,
            "signature offset = initCode offset",
            _put(canon, HEAD_END + F_SIGNATURE, _w(canon, HEAD_END + F_INIT_CODE))
        );
        _add(cs, "signature offset = 0, the tuple head read as a tail", _put(canon, HEAD_END + F_SIGNATURE, 0));
        _add(cs, "callData offset = 32", _put(canon, HEAD_END + F_CALL_DATA, 32));
        _add(cs, "last byte of the calldata = 0xff", GlauxEncoder.withByte(canon, canon.length - 1, 0xff));
    }

    /// @dev The tuple somewhere else than right after the head words, its nine head words still inside the calldata.
    function _tuplePlacements(Cases memory cs, bytes memory canon) private pure {
        uint256 len = canon.length;
        bytes memory tuple = pSlice(canon, HEAD_END, len - HEAD_END);
        _add(
            cs,
            "tuple after a gap of 32 bytes",
            bytes.concat(_put(_cut(canon, HEAD_END), AT_TUPLE_OFFSET, 128), new bytes(32), tuple)
        );
        _add(
            cs,
            "tuple after a gap of 1 byte",
            bytes.concat(_put(_cut(canon, HEAD_END), AT_TUPLE_OFFSET, 97), hex"ee", tuple)
        );
        _add(cs, "tuple offset = the last 288 bytes", _put(canon, AT_TUPLE_OFFSET, len - 4 - TUPLE_HEAD));
        _add(cs, "tuple offset = 0, the tuple head over the head words", _put(canon, AT_TUPLE_OFFSET, 0));
        _add(cs, "tuple offset = 32", _put(canon, AT_TUPLE_OFFSET, 32));
    }

    /// @notice Calldata that does not get past the dispatch by the rule of `_entryAccepts`: outside the property.
    function _casesOutsideTheProperty(bytes memory canon) private pure returns (Cases memory cs) {
        cs = _newCases();
        uint256 len = canon.length;
        _add(cs, "tuple offset = calldatasize", _put(canon, AT_TUPLE_OFFSET, len));
        _add(cs, "tuple offset one byte past the last fit", _put(canon, AT_TUPLE_OFFSET, len - 4 - TUPLE_HEAD + 1));
        _add(cs, "tuple offset = 2^64 - 1", _put(canon, AT_TUPLE_OFFSET, TWO64 - 1));
        _add(cs, "tuple offset = 2^64", _put(canon, AT_TUPLE_OFFSET, TWO64));
        _add(cs, "tuple offset = 2^255", _put(canon, AT_TUPLE_OFFSET, TOP));
        _add(cs, "tuple offset = 2^256 - 1", _put(canon, AT_TUPLE_OFFSET, MAX));
        _add(cs, "calldata cut one byte inside the tuple head", _cut(canon, HEAD_END + TUPLE_HEAD - 1));
        _add(cs, "calldata cut to the three head words", _cut(canon, HEAD_END));
        _add(cs, "calldata cut one byte inside the head words", _cut(canon, HEAD_END - 1));
        _add(cs, "selector and one word", _cut(canon, 36));
        _add(cs, "selector only", _cut(canon, 4));
        for (uint256 i = 0; i < cs.n; i++) {
            assertFalse(_entryAccepts(cs.data[i]), string.concat("test: case inside the property: ", cs.name[i]));
        }
    }

    // ================================================================================================== runners

    /// @dev Every fixed case of the state `stateKind`, from every fixed caller, with nothing and with a prefund
    /// asked, with value zero and one wei.
    function _matrix(uint256 stateKind) private {
        uint256 snap = vm.snapshotState();
        Ctx memory c;
        address acct;
        bytes memory canon;
        (acct, canon, c.state) = _enterState(stateKind);
        for (uint256 m = 0; m < 2; m++) {
            c.missing = m * PREFUND;
            Cases memory cs = _casesInsideTheProperty(_put(canon, AT_MISSING, c.missing));
            for (uint256 k = 0; k < FIXED_CALLERS; k++) {
                address origin;
                (c.callerAddress, origin, c.caller) = _fixedCaller(k, acct);
                for (uint256 i = 0; i < cs.n; i++) {
                    c.what = cs.name[i];
                    for (c.value = 0; c.value < 2; c.value++) {
                        _foreign(acct, origin, cs.data[i], c);
                    }
                }
            }
        }
        assertTrue(vm.revertToStateAndDelete(snap), "test: snapshot not restored");
    }

    /// @dev `data` from every fixed caller, value zero and one wei.
    function _everyFixedCaller(address acct, string memory stateName, string memory what, bytes memory data) private {
        Ctx memory c;
        c.state = stateName;
        c.what = what;
        c.missing = _w(data, AT_MISSING);
        for (uint256 k = 0; k < FIXED_CALLERS; k++) {
            address origin;
            (c.callerAddress, origin, c.caller) = _fixedCaller(k, acct);
            for (c.value = 0; c.value < 2; c.value++) {
                _foreign(acct, origin, data, c);
            }
        }
    }

    /// @dev One call inside the property: exactly 1, nothing left behind.
    /// The free memory pointer is restored afterwards: nothing allocated by the case is kept, so that the long loops
    /// do not pay for memory that grows with every case.
    function _foreign(address acct, address origin, bytes memory data, Ctx memory c) private {
        uint256 fmp;
        assembly {
            fmp := mload(0x40)
        }
        Seen memory s = observer.observe(acct, c.callerAddress, origin, c.value, data);
        _assertUntouched(s, acct, c);
        // Spec §7.3 and §8.1 permit only the dispatch read before rejecting the foreign caller.
        _eq(s.accountReadsBeyondState, 0, c, "account storage read outside the state word");
        if (s.accountReads > 1) assertLe(s.accountReads, 1, _fail(c, "repeated dispatch read"));
        _assertReturnedOne(s, c);
        assembly {
            mstore(0x40, fmp)
        }
    }

    /// @dev An account born through the entry contract, funded, and the canonical calldata of a valid operation of
    /// it with a prefund asked. The operation validates when the EntryPoint sends it (checked with nothing asked, so
    /// that the check leaves no trace).
    function _freshBorn(uint256 seed) private returns (BBirth memory b, bytes memory canon) {
        b = _born(3, _k(3, 4, 3, 0), seed);
        vm.deal(b.acct, FUNDS);
        uint40 vu = _vu();
        canon = _encode(_userOp(b.acct, _exec(b.c, 0), pUoSig(b, 0, 1, vu, UOH)), PREFUND);
        _assertValidates(b.acct, _put(canon, AT_MISSING, 0), _vd(vu));
    }

    /// @dev A call with the logs and the state diff of the whole transaction, sent by `sender` as msg.sender and
    /// tx.origin when it is not zero.
    function _recorded(address target, address sender, bytes memory data) private returns (PRun memory r) {
        vm.recordLogs();
        startDiff();
        if (sender != address(0)) vm.prank(sender, sender);
        (r.ok, r.ret) = target.call(data);
        r.diff = stopDiff();
        r.logs = vm.getRecordedLogs();
    }

    // =============================================================================================== assertions

    /// @dev What a failure message says about the case.
    struct Ctx {
        string state;
        string caller;
        address callerAddress;
        string what;
        uint256 missing;
        uint256 value;
    }

    function _fail(Ctx memory c, string memory check) private pure returns (string memory) {
        return string.concat(
            check,
            " [state: ",
            c.state,
            "; caller: ",
            c.caller,
            " ",
            vm.toString(c.callerAddress),
            "; calldata: ",
            c.what,
            "; missing: ",
            vm.toString(c.missing),
            "; value: ",
            vm.toString(c.value),
            "]"
        );
    }

    function _eq(uint256 got, uint256 want, Ctx memory c, string memory check) private pure {
        if (got != want) assertEq(got, want, _fail(c, check));
    }

    /// @notice The call returned, with exactly the word 1 (spec §7.2).
    function _assertReturnedOne(Seen memory s, Ctx memory c) private pure {
        if (!s.ok) {
            assertEq(s.ret, abi.encode(uint256(1)), _fail(c, "the call reverted, the word 1 was expected"));
            assertTrue(false, _fail(c, "the call reverted, the word 1 was expected"));
        }
        if (keccak256(s.ret) != keccak256(abi.encode(uint256(1)))) {
            assertEq(s.ret, abi.encode(uint256(1)), _fail(c, "returndata is not the word 1"));
        }
    }

    /// @notice Nothing is left behind, whether the call returned or reverted: slots, the balance of the EntryPoint
    /// and the deposit of the account in it are as before; the account holds what it held plus the value of a call
    /// that returned (nothing more when it called itself), and the caller lost exactly that; the recorder saw the
    /// call, then the one forward of the clone to the implementation and nothing else: no write on any account
    /// (reverted ones included), no log, no call of any kind, no access to the EntryPoint.
    function _assertUntouched(Seen memory s, address acct, Ctx memory c) private pure {
        if (!s.entryRecorded) assertTrue(false, _fail(c, "the observed call is not the first recorded access"));
        for (uint256 i = 0; i < 5; i++) {
            if (s.slotsAfter[i] != s.slotsBefore[i]) {
                assertEq(s.slotsAfter[i], s.slotsBefore[i], _fail(c, "a slot of the account changed"));
            }
        }
        uint256 credited = s.ok && c.callerAddress != acct ? c.value : 0;
        _eq(s.accountAfter, s.accountBefore + credited, c, "account balance");
        if (c.callerAddress != acct) _eq(s.callerAfter, s.callerBefore - credited, c, "caller balance");
        _eq(s.entryPointAfter, s.entryPointBefore, c, "EntryPoint balance");
        _eq(s.depositAfter, s.depositBefore, c, "deposit of the account in the EntryPoint");
        _eq(s.writes, 0, c, "storage writes recorded, reverted ones included");
        _eq(s.logs, 0, c, "logs recorded");
        _eq(s.valueMoves, 0, c, "calls with value, creations or self-destructs");
        _eq(s.entryPointAccesses, 0, c, "accesses to the EntryPoint");
        _eq(s.otherAccesses, 0, c, "accesses recorded besides the forward of the clone");
        _eq(s.delegations, 1, c, "forwards of the clone to the implementation");
    }

    function _assertValidates(address acct, bytes memory data, uint256 vd) private {
        vm.prank(ENTRYPOINT);
        (bool ok, bytes memory ret) = acct.call(data);
        assertTrue(ok, "setup: the operation reverted when the EntryPoint sent it");
        assertEq(ret, abi.encode(vd), "setup: the operation does not validate when the EntryPoint sends it");
    }

    // ================================================================================================== encoding

    function _encode(PackedUserOperation memory op, uint256 missing) private pure returns (bytes memory) {
        return abi.encodeCall(IGlauxAccount.validateUserOp, (op, UOH, missing));
    }

    function _w(bytes memory d, uint256 at) private pure returns (uint256) {
        require(at + 32 <= d.length, "test: word outside the calldata");
        return uint256(_word(d, at));
    }

    /// @dev A copy of `d` with the word at `at` replaced.
    function _put(bytes memory d, uint256 at, uint256 v) private pure returns (bytes memory out) {
        require(at + 32 <= d.length, "test: word outside the calldata");
        out = bytes.concat(d);
        assembly ("memory-safe") {
            mstore(add(add(out, 32), at), v)
        }
    }

    /// @dev `len` bytes of a keccak stream of `seed`, written a word at a time. The last word may run past `len`:
    /// it stays inside the allocation, which is padded to a whole word.
    function _fill(uint256 seed, uint256 len) private pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i += 32) {
            assembly ("memory-safe") {
                mstore(0x00, seed)
                mstore(0x20, i)
                mstore(add(add(out, 32), i), keccak256(0x00, 0x40))
            }
        }
    }
}
