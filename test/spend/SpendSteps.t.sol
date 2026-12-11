// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {GlauxVerify} from "../../src/lib/GlauxVerify.sol";
import {VoteOp, openingVote, configVoteOp, voteStructHash} from "../lib/Vote.sol";
import {CoreFrames} from "../lib/CoreFrames.sol";
import {Vm, VmSafe} from "forge-std/Vm.sol";
import {Expect} from "../lib/Expect.sol";
import {ESig, ECall, EUpdate, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {CurveSigner} from "./CurveSigner.sol";
import {
    AccountSpec,
    Acct,
    SpendOp,
    ConfigOp,
    SpendLayout,
    SigLayout,
    AccountSnap,
    CurveRef,
    CurveModel,
    CurveOps,
    CurveTokenWorld,
    ICurveTokenFixture,
    ExternalSnap,
    TokenEffects
} from "./CurveFixture.sol";
import {WorldSwap} from "../base/WorldSwap.sol";
import {WorldStateReader} from "../base/WorldStateReader.sol";
import {WorldActionRunner} from "../base/WorldActionRunner.sol";
import {WorldBirth} from "../worlds/WorldBirth.sol";
import {
    STATE_SLOT,
    PQ_ROOT_SLOT,
    MODULE_SLOT,
    MODULE_HASH_SLOT,
    NICK,
    NONCE_MAX,
    MODE_PQ,
    LOCK,
    ROTATED,
    UPGRADED,
    ANCHORED,
    KIND_P256_RAW,
    KIND_P256_WEBAUTHN,
    KIND_SECP256K1_RAW,
    KIND_SECP256K1_EIP712,
    OP_REPLACE,
    KeyChanged
} from "../../src/lib/GlauxConstants.sol";

// Blind tests of the curve spend (SEL_SPEND), one negative per cause for every step of the dispatch specification SPEND and the
// observable effects of step 10. Every negative starts from a valid operation on the injected ANCHORED | ROTATED
// state, changes one field, and asserts the exact revert data with callvalue 0 and > 0 (the credit is undone).
// A rejection is checked on its revert data, on the account (state word, PQ root, balance, code, and no storage
// effect in the state diff) and on the external state of plan C.4 (token balances, allowance, ETH balances). Logs are
// not checked on rejections: the log recorder keeps the logs of reverted frames. At least one negative per step
// spends a batch with an ERC-20 approve and transfer, so that a call run before the rejection would show.
// Test names carry the dispatch step: test_SPEND_<step>_<error>_<cause>.
// SpendWorldBase (below) runs spends across two worlds of the qualified WorldSwap, with the account born by a
// journaled birth in each world; SpendWorldStepsTest holds the step tests that need two worlds or a real birth.

/// @notice Call target of the spend tests: records each call and the caller's state word while the call runs.
contract SpendProbe {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    event Observed(address indexed sender, uint256 value, uint256 stateSeen);

    uint256 public count;
    address public lastSender;
    uint256 public lastValue;
    uint256 public lastStateSeen;

    /// @notice Records caller, value and the caller's STATE_SLOT as it is during the call.
    /// @dev A DELEGATECALL would write these fields into the caller and a STATICCALL would revert, so a recorded
    /// call with the account as sender proves a plain CALL.
    function observe() external payable {
        uint256 seen = uint256(VM.load(msg.sender, bytes32(STATE_SLOT)));
        count += 1;
        lastSender = msg.sender;
        lastValue = msg.value;
        lastStateSeen = seen;
        emit Observed(msg.sender, msg.value, seen);
    }
}

/// @notice Call target that reverts with exactly the bytes it is given.
contract SpendReverter {
    function fail(bytes calldata reason) external payable {
        bytes memory r = reason;
        assembly ("memory-safe") {
            revert(add(r, 32), mload(r))
        }
    }
}

/// @notice Shared cases and helpers of the SPEND step tests.
abstract contract SpendStepsBase is CurveTokenWorld {
    uint256 internal constant ACCOUNT_FUND = 100 ether;
    uint256 internal constant PRESENTER_FUND = 1_000_000 ether;
    /// @dev Second callvalue of every negative: the rejection and its undone credit must not depend on it.
    uint256 internal constant CALL_VALUE = 0.25 ether;
    uint256 internal constant PROBE_VALUE = 1 gwei;
    address internal constant RECIPIENT = address(uint160(uint256(keccak256("glaux.test.spend.recipient"))));
    address internal constant OTHER_ACCOUNT = address(uint160(uint256(keccak256("glaux.test.spend.other-account"))));
    /// @dev Field prime of NIST P-256.
    uint256 internal constant P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF;

    /// @dev An account shape and the pair of slots that signs.
    struct Case {
        uint8 n;
        uint8[4] kinds;
        uint8 i0;
        uint8 i1;
    }

    SpendProbe internal probe;
    SpendReverter internal reverter;

    function setUp() public virtual override {
        super.setUp();
        probe = new SpendProbe();
        reverter = new SpendReverter();
        vm.deal(address(this), PRESENTER_FUND);
    }

    // ------------------------------------------------------------------------------------------------- cases

    /// @notice n = 3 and n = 4, every kind at the first and at the second signing position, every slot pair of each n.
    function _cases() internal pure returns (Case[] memory cs) {
        cs = new Case[](9);
        cs[0] = Case(3, [uint8(1), 2, 3, 0], 0, 1);
        cs[1] = Case(3, [uint8(1), 2, 3, 0], 1, 2);
        cs[2] = Case(3, [uint8(4), 1, 2, 0], 0, 2);
        cs[3] = Case(4, [uint8(3), 4, 1, 2], 0, 1);
        cs[4] = Case(4, [uint8(3), 4, 1, 2], 2, 3);
        cs[5] = Case(4, [uint8(2), 1, 4, 3], 1, 3);
        cs[6] = Case(4, [uint8(2), 1, 4, 3], 0, 2);
        cs[7] = Case(4, [uint8(4), 3, 2, 1], 0, 3);
        cs[8] = Case(4, [uint8(1), 4, 3, 2], 1, 2);
    }

    /// @notice Cases with a WebAuthn signer at position 0, at position 1, and at both.
    function _webauthnCases() internal pure returns (Case[] memory cs) {
        cs = new Case[](3);
        cs[0] = Case(4, [uint8(2), 2, 1, 3], 0, 1);
        cs[1] = Case(3, [uint8(1), 3, 2, 0], 0, 2);
        cs[2] = Case(4, [uint8(2), 4, 3, 1], 0, 3);
    }

    function _seed(string memory tag, uint256 k) internal pure returns (bytes32) {
        return keccak256(abi.encode("glaux.test.spend-steps", tag, k));
    }

    // ---------------------------------------------------------------------------------------------- accounts

    function _fund(Acct memory a) internal {
        vm.deal(a.addr, ACCOUNT_FUND);
        _fundTokens(a.addr);
    }

    /// @notice The addresses whose ETH balance a rejection must leave unchanged (the account is in AccountSnap).
    function _ethWatch() internal view returns (address[] memory w) {
        w = new address[](5);
        w[0] = RECIPIENT;
        w[1] = address(probe);
        w[2] = address(reverter);
        w[3] = OTHER_ACCOUNT;
        w[4] = address(this);
    }

    function _open(Case memory c, bytes32 seed) internal returns (Acct memory a) {
        a = _createAccount(CurveModel.defaultSpec(seed, c.n, c.kinds));
        _fund(a);
    }

    function _openKinds(bytes32 seed, uint8 n, uint8[4] memory kinds) internal returns (Acct memory a) {
        a = _createAccount(CurveModel.defaultSpec(seed, n, kinds));
        _fund(a);
    }

    /// @notice Like `_createAccount`, with the key of slot `j` replaced by `key` (which no secret may match).
    function _createWithKey(AccountSpec memory s, uint8 j, bytes memory key) internal returns (Acct memory a) {
        a = CurveModel.build(s, IMPL);
        a.keys[j] = key;
        a.slotHashes[j] = GlauxRef.slotHash(a.kinds[j], key);
        CurveModel.recommit(a);
        a.addr = CurveRef.accountAddress(a.c, IMPL);
        (bool ok, bytes memory ret) = NICK.call(abi.encodePacked(a.c, CurveRef.cloneInitCode(IMPL)));
        assertTrue(ok, "setup: Nick CREATE2 of the clone failed");
        assertEq(ret.length, 20, "setup: Nick returned no address");
        assertEq(address(bytes20(ret)), a.addr, "setup: clone not at create2(c)");
        vm.store(a.addr, bytes32(STATE_SLOT), bytes32(CurveRef.anchoredState(s.nonce, s.updateNonce, a.c)));
        vm.store(a.addr, bytes32(PQ_ROOT_SLOT), a.pqRoot);
        _fund(a);
    }

    // -------------------------------------------------------------------------------------------- operations

    function _observeData() internal pure returns (bytes memory) {
        return abi.encodeCall(SpendProbe.observe, ());
    }

    function _probeCall() internal view returns (ECall[] memory) {
        return CurveOps.oneCall(address(probe), PROBE_VALUE, _observeData());
    }

    /// @notice A valid spend of case `c` on `a` with one probe call carrying PROBE_VALUE.
    function _validOp(Acct memory a, Case memory c) internal view returns (SpendOp memory) {
        return _spendOp(a, c.i0, c.i1, _probeCall());
    }

    /// @notice The probe call followed by an ERC-20 approve and transfer on TOKEN.
    function _probeAndTokenCalls() internal view returns (ECall[] memory) {
        return _withTokenCalls(_probeCall());
    }

    /// @notice A valid spend of case `c` on `a` whose batch is the probe call, an approve and a transfer (plan C.4).
    function _validTokenOp(Acct memory a, Case memory c) internal view returns (SpendOp memory) {
        return _spendOp(a, c.i0, c.i1, _probeAndTokenCalls());
    }

    function _valueOf(ECall[] memory cs) internal pure returns (uint256 total) {
        for (uint256 i = 0; i < cs.length; i++) {
            total += cs[i].value;
        }
    }

    // ------------------------------------------------------------------------------------- signature access

    function _kindAt(SpendOp memory op, uint256 pos) internal pure returns (uint8) {
        return pos == 0 ? op.opening.kind0 : op.opening.kind1;
    }

    function _skAt(Acct memory a, SpendOp memory op, uint256 pos) internal pure returns (uint256) {
        return a.sks[pos == 0 ? op.opening.i0 : op.opening.i1];
    }

    function _sigAt(SpendOp memory op, uint256 pos) internal pure returns (ESig memory) {
        return pos == 0 ? op.sig0 : op.sig1;
    }

    function _setSig(SpendOp memory op, uint256 pos, ESig memory s) internal pure {
        if (pos == 0) op.sig0 = s;
        else op.sig1 = s;
    }

    function _sigLayoutAt(SpendLayout memory l, uint256 pos) internal pure returns (SigLayout memory) {
        return pos == 0 ? l.sig0 : l.sig1;
    }

    /// @notice A copy of `v` with `r` and `s` replaced (WebAuthn parts shared).
    function _withRS(ESig memory v, bytes32 r, bytes32 s) internal pure returns (ESig memory o) {
        o.kind = v.kind;
        o.authenticatorData = v.authenticatorData;
        o.fields = v.fields;
        o.r = r;
        o.s = s;
    }

    // ------------------------------------------------------------------------------------------ byte editing

    /// @notice A copy of `b` with `v` written at offset `at`.
    function _put(bytes memory b, uint256 at, bytes memory v) internal pure returns (bytes memory out) {
        out = bytes.concat(b);
        for (uint256 i = 0; i < v.length; i++) {
            out[at + i] = v[i];
        }
    }

    /// @notice The first `at` bytes of `b` followed by `tail`.
    function _withTail(bytes memory b, uint256 at, bytes memory tail) internal pure returns (bytes memory) {
        return bytes.concat(GlauxEncoder.prefix(b, at), tail);
    }

    // ------------------------------------------------------------------------------------------- assertions

    /// @notice The spend succeeds: state word st + 1 with flags exactly ANCHORED | ROTATED (LOCK cleared, UPGRADED
    /// never set), STATE_SLOT the only account slot read or written, PQ root and code unchanged, one anonymous
    /// Executed(d) log, the account balance credited and debited exactly, and the token calls of the batch applied.
    function _spendOk(Acct memory a, SpendOp memory op, uint256 callValue) internal {
        AccountSnap memory before = _snap(a.addr);
        ExternalSnap memory ext = _externalSnap(a.addr, new address[](0));
        _recordLogs();
        _recordAccesses();
        _callOk(a.addr, callValue, _spendCalldata(op));
        _assertOnlyStateSlotTouched(a.addr);
        assertEq(_state(a.addr), CurveRef.stateAfterSpend(before.state), "spend: state word is not st + 1");
        assertEq(_flags(a.addr), ANCHORED | ROTATED, "spend: flags changed (LOCK left on or UPGRADED set)");
        assertEq(_pqRootStored(a.addr), before.pqRoot, "spend: PQ root changed");
        assertEq(a.addr.codehash, before.codeHash, "spend: code changed");
        _expectExecuted(a.addr, op.digest);
        assertEq(a.addr.balance, before.balance + callValue - _valueOf(op.calls), "spend: account balance");
        _assertTokenEffects(ext, op.calls);
    }

    /// @notice `_spendOk` for an operation whose only call is the probe: the call ran once, as a CALL from the
    /// account, with PROBE_VALUE, while the state word was (st + 1) | LOCK.
    function _spendObservedOk(Acct memory a, SpendOp memory op) internal {
        uint256 st = _state(a.addr);
        uint256 count = probe.count();
        _spendOk(a, op, 0);
        assertEq(probe.count(), count + 1, "spend: the call did not run once");
        assertEq(probe.lastSender(), a.addr, "spend: the call was not made by the account");
        assertEq(probe.lastValue(), PROBE_VALUE, "spend: call value");
        assertEq(probe.lastStateSeen(), CurveRef.stateAfterSpend(st) | LOCK, "spend: state during the calls");
    }

    /// @notice The spend reverts with exactly `err`, with callvalue 0 and CALL_VALUE. After each call the account
    /// (state, root, balance, code) is unchanged, the state diff shows no storage effect on it, token balances,
    /// allowance and watched ETH balances are unchanged, and the probe has no new record. The allowance is first set
    /// to ALLOWANCE_BEFORE, which no batch approves.
    function _rejects(address account, bytes memory cd, bytes memory err) internal {
        _armAllowance(account);
        AccountSnap memory s = _snap(account);
        ExternalSnap memory x = _externalSnap(account, _ethWatch());
        uint256 count = probe.count();
        _expectRevertNoStorageEffect(account, 0, cd, err);
        _assertUnchanged(account, s);
        _assertExternalUnchanged(x);
        _expectRevertNoStorageEffect(account, CALL_VALUE, cd, err);
        _assertUnchanged(account, s);
        _assertExternalUnchanged(x);
        assertEq(probe.count(), count, "rejected spend reached a call");
    }

    function _rejectsOp(Acct memory a, SpendOp memory op, bytes memory err) internal {
        _rejects(a.addr, _spendCalldata(op), err);
    }

    /// @notice Every prefix of `cd` with length in [from, to) reverts with exactly `err`; the account and the
    /// external state are unchanged.
    function _rejectsPrefixes(address account, bytes memory cd, uint256 from, uint256 to, bytes memory err) internal {
        uint256 full = cd.length;
        require(from <= to && to <= full + 1, "fixture: prefix bounds");
        for (uint256 len = from; len < to; len++) {
            assembly ("memory-safe") {
                mstore(cd, len)
            }
            _expectPreAuthReject(account, 0, cd, err);
            assembly ("memory-safe") {
                mstore(cd, full)
            }
        }
    }
}

/// @notice SPEND steps 1, 2, 3 and 7: state guards, expiry and the nonce bound, plus the order of those checks.
contract SpendGuardStepsTest is SpendStepsBase {
    // SPEND 1; (rejection with callvalue 0 and > 0, credit undone); C.4 (the batch holds an approve and a
    // transfer; token balances and allowance unchanged). Only ANCHORED is cleared from a valid state, so step 1 is
    // the first and only failing check.
    function test_SPEND_1_badState_anchoredOff() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("anchored-off", k));
            SpendOp memory op = _validTokenOp(a, cs[k]);
            _setFlag(a.addr, ANCHORED, false);
            _rejectsOp(a, op, errBadState());
        }
    }

    // SPEND 1;. A clone whose state word is zero (created, never anchored) rejects a valid spend.
    function test_SPEND_1_badState_stateWordZero() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("state-zero", k));
            SpendOp memory op = _validTokenOp(a, cs[k]);
            _setState(a.addr, 0);
            _rejectsOp(a, op, errBadState());
        }
    }

    // SPEND 2;. Only LOCK is set (a spend re-entered during its calls); step 1 passes (ANCHORED on).
    function test_SPEND_2_badState_lockOn() public {
        _rejectsWithFlag(LOCK, "lock");
    }

    // SPEND 2;. Only MODE_PQ is set; step 1 passes.
    function test_SPEND_2_badState_modePqOn() public {
        _rejectsWithFlag(MODE_PQ, "mode-pq");
    }

    // Without a module, upgraded dispatch gives NoModule at both call values (spec §8.1).
    function test_SPEND_2_noModule_upgradedOn() public {
        _rejectsWithFlag(UPGRADED, "upgraded");
    }

    function _rejectsWithFlag(uint256 bit, string memory tag) internal {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed(tag, k));
            SpendOp memory op = _validTokenOp(a, cs[k]);
            _setFlag(a.addr, bit, true);
            _rejectsOp(a, op, bit == UPGRADED ? errNoModule() : errBadState());
        }
    }

    // Base state guards and upgraded dispatch (spec §8.1) reject a bare selector or truncated validUntil
    // before decoding the body.
    function test_SPEND_2_rejected_beforeAnyFieldIsRead() public {
        Acct memory a = _open(_cases()[0], _seed("state-first", 0));
        bytes memory selectorOnly = abi.encodePacked(GlauxEncoder.SPEND);
        bytes memory cutValidUntil = abi.encodePacked(GlauxEncoder.SPEND, uint16(0x0102));
        uint256[3] memory bits = [LOCK, MODE_PQ, UPGRADED];
        for (uint256 i = 0; i < bits.length; i++) {
            _setFlag(a.addr, bits[i], true);
            bytes memory expected = bits[i] == UPGRADED ? errNoModule() : errBadState();
            _rejects(a.addr, selectorOnly, expected);
            _rejects(a.addr, cutValidUntil, expected);
            _setFlag(a.addr, bits[i], false);
        }
        _setFlag(a.addr, ANCHORED, false);
        _rejects(a.addr, selectorOnly, errBadState());
        _rejects(a.addr, cutValidUntil, errBadState());
    }

    // SPEND 3; (validUntil = 0). The operation is re-signed for validUntil = 0, so only step 3 fails; the
    // state guards pass.
    function test_SPEND_3_expired_validUntilZero() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("valid-until-zero", k));
            SpendOp memory op = _validTokenOp(a, cs[k]);
            op.validUntil = 0;
            CurveOps.signSpend(a, op);
            _rejectsOp(a, op, errExpired());
        }
    }

    // SPEND 3;. validUntil one second before block.timestamp, re-signed.
    function test_SPEND_3_expired_validUntilInThePast() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("valid-until-past", k));
            SpendOp memory op = _validTokenOp(a, cs[k]);
            op.validUntil = uint40(block.timestamp - 1);
            CurveOps.signSpend(a, op);
            _rejectsOp(a, op, errExpired());
        }
    }

    // SPEND 3; (+1 second after validUntil). Signed for validUntil = now, presented one second later.
    function test_SPEND_3_expired_oneSecondAfterValidUntil() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("valid-until-plus-one", k));
            SpendOp memory op = _validTokenOp(a, cs[k]);
            op.validUntil = uint40(block.timestamp);
            CurveOps.signSpend(a, op);
            vm.warp(block.timestamp + 1);
            _rejectsOp(a, op, errExpired());
            vm.warp(FIXTURE_TIMESTAMP);
        }
    }

    // SPEND 3 bounds; (validUntil = block.timestamp is valid); the largest uint40 is valid too. C.4 positive
    // control: the approve and transfer of the batch take effect.
    function test_SPEND_3_validUntilBoundsAccepted() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("valid-until-bounds", k));
            SpendOp memory op = _validTokenOp(a, cs[k]);
            op.validUntil = uint40(block.timestamp);
            CurveOps.signSpend(a, op);
            _spendObservedOk(a, op);
            op = _validTokenOp(a, cs[k]);
            op.validUntil = type(uint40).max;
            CurveOps.signSpend(a, op);
            _spendObservedOk(a, op);
        }
    }

    // SPEND 3 (R1): calldata that ends inside validUntil (selector plus 0-4 bytes) is BadEncoding at validUntil;
    // the state guards pass.
    function test_SPEND_3_badEncoding_validUntilTruncated() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("valid-until-cut", k));
            bytes memory cd = _spendCalldata(_validOp(a, cs[k]));
            _rejectsPrefixes(
                a.addr, cd, CurveOps.SELECTOR_LEN, CurveOps.SELECTOR_LEN + CurveOps.VALID_UNTIL_LEN, errBadEncoding()
            );
        }
    }

    // UPDSPEND 2 (R1;): k is missing or zero. With k = 0 the following spend body is valid.
    function test_UPDSPEND_2_badEncoding_kMissingOrZero() public {
        Case memory c = _cases()[0];
        Acct memory a = _open(c, _seed("update-spend-k", 0));
        SpendOp memory op = _validOp(a, c);
        bytes memory body = GlauxEncoder.spendBody(op.validUntil, op.opening, op.sig0, op.sig1, op.calls);

        _rejects(a.addr, abi.encodePacked(GlauxEncoder.UPDATE_SPEND), errBadEncoding());
        _rejects(a.addr, abi.encodePacked(GlauxEncoder.UPDATE_SPEND, uint8(0), body), errBadEncoding());
        _spendObservedOk(a, op);
    }

    // SPEND 3 before 4-9 (PD-01; validUntil = 0 stays Expired): with validUntil = 0, every cut of a later
    // field and the whole operation give Expired, never the BadEncoding of steps 4-6.
    function test_SPEND_3_expired_beforeLaterFields() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("expired-first", k));
            SpendOp memory op = _validOp(a, cs[k]);
            op.validUntil = 0;
            CurveOps.signSpend(a, op);
            bytes memory cd = _spendCalldata(op);
            _rejectsPrefixes(a.addr, cd, CurveOps.SELECTOR_LEN + CurveOps.VALID_UNTIL_LEN, cd.length + 1, errExpired());
            _rejects(a.addr, CurveOps.appendByte(cd, 0), errExpired());
        }
    }

    // SPEND 7: nonce = 2^40 - 1 and the operation signed for that exact nonce, so steps 1-6 pass and only the
    // bound fails (the check precedes any increment).
    function test_SPEND_7_overflow_nonceAtMax() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("nonce-max", k));
            _setNonce(a.addr, uint64(NONCE_MAX));
            _rejectsOp(a, _validTokenOp(a, cs[k]), errOverflow());
        }
    }

    // SPEND 7 boundary: the spend at nonce 2^40 - 2 succeeds and leaves nonce 2^40 - 1 with no carry into
    // updateNonce or flags; the next spend, signed for 2^40 - 1, is Overflow with no effect.
    function test_SPEND_7_lastNonceSucceedsThenOverflow() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("nonce-last", k));
            _setNonce(a.addr, uint64(NONCE_MAX - 1));
            uint16 updateNonce = _updateNonce(a.addr);
            uint256 high = _commitmentHigh(a.addr);
            _spendObservedOk(a, _validTokenOp(a, cs[k]));
            assertEq(uint256(_nonce(a.addr)), NONCE_MAX, "nonce after the last spend");
            assertEq(_updateNonce(a.addr), updateNonce, "carry into updateNonce");
            assertEq(_commitmentHigh(a.addr), high, "commitment changed");
            _rejectsOp(a, _validTokenOp(a, cs[k]), errOverflow());
        }
    }

    // SPEND 7 before 8 and 9 (PD-01): at nonce 2^40 - 1, equal revealed keys or an invalid signature still give
    // Overflow; a trailing byte gives BadEncoding (step 6 precedes step 7).
    function test_SPEND_7_overflow_beforeKeyAndSignatureChecks() public {
        AccountSpec memory s = CurveModel.defaultSpec(_seed("overflow-order", 0), 3, [uint8(1), 2, 3, 0]);
        s.sks[1] = s.sks[0];
        Acct memory dup = _createAccount(s);
        _fund(dup);
        _setNonce(dup.addr, uint64(NONCE_MAX));
        _rejectsOp(dup, _spendOp(dup, 0, 1, _probeCall()), errOverflow());

        Acct memory a = _open(_cases()[3], _seed("overflow-order", 1));
        _setNonce(a.addr, uint64(NONCE_MAX));
        SpendOp memory op = _validOp(a, _cases()[3]);
        bytes memory cd = _spendCalldata(op);
        _rejects(a.addr, CurveOps.appendByte(cd, 0), errBadEncoding());
        op.sig1 = CurveSigner.signOpeningVote(
            CurveModel.deriveKey(_seed("intruder", 0), 0), a.addr, CurveOps.spendVote(a.addr, op), op.opening, 1
        );
        _rejectsOp(a, op, errOverflow());
    }
}

/// @notice SPEND steps 4, 5 and 6: the grammar of CurveOpening, CurveSig and Calls, the commitment check, and the
/// accepted bounds of each grammar.
contract SpendGrammarStepsTest is SpendStepsBase {
    // ----------------------------------------------------------------------------------- step 4, grammar

    // SPEND 4 (R2, hdr bits 5-7 = 0; on SEL_SPEND): each reserved bit of hdr set alone. Steps 1-3 pass.
    function test_SPEND_4_badEncoding_hdrReservedBit() public {
        Case[] memory cs = _cases();
        uint8[3] memory bits = [uint8(0x20), 0x40, 0x80];
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("hdr-bits", k));
            bytes memory cd = _spendCalldata(_validOp(a, cs[k]));
            uint256 at = CurveOps.SELECTOR_LEN + CurveOps.VALID_UNTIL_LEN;
            for (uint256 b = 0; b < bits.length; b++) {
                _rejects(a.addr, GlauxEncoder.withByte(cd, at, uint8(cd[at]) | bits[b]), errBadEncoding());
            }
        }
    }

    // SPEND 4 (R2, i0 < i1 < n; on SEL_SPEND): hdr with i0 == i1, with i0 > i1, and (n = 3) with i1 = 3.
    // Steps 1-3 pass; the rest of the operation is the valid one.
    function test_SPEND_4_badEncoding_hdrSignerIndices() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("hdr-indices", k));
            bytes memory cd = _spendCalldata(_validOp(a, cs[k]));
            uint8[] memory hdrs = _badHdrs(cs[k]);
            for (uint256 h = 0; h < hdrs.length; h++) {
                _rejects(
                    a.addr,
                    GlauxEncoder.withByte(cd, CurveOps.SELECTOR_LEN + CurveOps.VALID_UNTIL_LEN, hdrs[h]),
                    errBadEncoding()
                );
            }
        }
    }

    function _badHdrs(Case memory c) internal pure returns (uint8[] memory hs) {
        uint8 n4 = c.n == 4 ? uint8(0x10) : uint8(0);
        hs = new uint8[](c.n == 3 ? 3 : 2);
        hs[0] = n4 | c.i0 | (c.i0 << 2);
        hs[1] = n4 | c.i1 | (c.i0 << 2);
        if (c.n == 3) hs[2] = c.i0 | uint8(3 << 2);
    }

    // SPEND 4 (R2, kind in {1,2,3,4}; on SEL_SPEND): the kind byte of each revealed slot set to 0, 5, 6,
    // 0x0F, 0xFF, or the valid kind with a non-zero high nibble. Steps 1-3 pass.
    function test_SPEND_4_badEncoding_kindOutOfRange() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("kind-range", k));
            SpendOp memory op = _validOp(a, cs[k]);
            bytes memory cd = _spendCalldata(op);
            SpendLayout memory l = CurveOps.spendLayout(op);
            _rejectsBadKinds(a.addr, cd, l.opening.slotAt[cs[k].i0], op.opening.kind0);
            _rejectsBadKinds(a.addr, cd, l.opening.slotAt[cs[k].i1], op.opening.kind1);
        }
    }

    function _rejectsBadKinds(address account, bytes memory cd, uint256 at, uint8 kind) internal {
        uint8[7] memory bad = [uint8(0), 5, 6, 0x0F, 0xFF, 0x10 | kind, 0xF0 | kind];
        for (uint256 i = 0; i < bad.length; i++) {
            _rejects(account, GlauxEncoder.withByte(cd, at, bad[i]), errBadEncoding());
        }
    }

    // SPEND 4 (R1; on SEL_SPEND): calldata cut at every byte of CurveOpening, from hdr to the last byte of X.
    // Steps 1-3 pass on the intact validUntil.
    function test_SPEND_4_badEncoding_openingTruncated() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("opening-cut", k));
            SpendOp memory op = _validOp(a, cs[k]);
            SpendLayout memory l = CurveOps.spendLayout(op);
            _rejectsPrefixes(a.addr, _spendCalldata(op), l.opening.hdrAt, l.opening.end, errBadEncoding());
        }
    }

    // ------------------------------------------------------------------------------- step 4, commitment

    // SPEND 4 (checkCommitment on a ROTATED state): one bit flipped in the first and in the last byte of every
    // field of the opening (each revealed key, each opaque slotHash, X). The grammar stays valid, so steps 1-3 and
    // the grammar part of step 4 pass and the commitment fails.
    function test_SPEND_4_badConfig_openingFieldMismatch() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("opening-field", k));
            SpendOp memory op = _validTokenOp(a, cs[k]);
            bytes memory cd = _spendCalldata(op);
            uint256[] memory at = _openingFieldOffsets(cs[k], CurveOps.spendLayout(op));
            for (uint256 i = 0; i < at.length; i++) {
                _rejects(a.addr, CurveOps.xorByte(cd, at[i], 0x01), errBadConfig());
            }
        }
    }

    /// @notice First and last byte of each key or slotHash in slot order, then of X.
    function _openingFieldOffsets(Case memory c, SpendLayout memory l) internal pure returns (uint256[] memory at) {
        at = new uint256[](2 * uint256(c.n) + 2);
        uint256 m;
        for (uint256 j = 0; j < c.n; j++) {
            uint256 first = l.opening.slotAt[j];
            uint256 len = 32;
            if (j == c.i0 || j == c.i1) {
                first += 1;
                len = GlauxEncoder.keyLen(c.kinds[j]);
            }
            at[m++] = first;
            at[m++] = first + len - 1;
        }
        at[m++] = l.opening.xAt;
        at[m] = l.opening.xAt + 31;
    }

    // SPEND 4 (checkCommitment): the kind byte of a revealed slot swapped within its curve (1 <-> 2, 3 <-> 4).
    // The key length is unchanged, so the grammar passes and slotHash, hence c, differs.
    function test_SPEND_4_badConfig_kindSwappedWithinCurve() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("kind-swap", k));
            SpendOp memory op = _validOp(a, cs[k]);
            bytes memory cd = _spendCalldata(op);
            SpendLayout memory l = CurveOps.spendLayout(op);
            _rejects(
                a.addr,
                GlauxEncoder.withByte(cd, l.opening.slotAt[cs[k].i0], _sameCurveOther(op.opening.kind0)),
                errBadConfig()
            );
            _rejects(
                a.addr,
                GlauxEncoder.withByte(cd, l.opening.slotAt[cs[k].i1], _sameCurveOther(op.opening.kind1)),
                errBadConfig()
            );
        }
    }

    function _sameCurveOther(uint8 kind) internal pure returns (uint8) {
        if (kind == KIND_P256_RAW) return KIND_P256_WEBAUTHN;
        if (kind == KIND_P256_WEBAUTHN) return KIND_P256_RAW;
        if (kind == KIND_SECP256K1_RAW) return KIND_SECP256K1_EIP712;
        return KIND_SECP256K1_RAW;
    }

    // SPEND 4 (checkCommitment): the account commits to a newer configuration (slot i0 replaced, new salt); a spend
    // correctly signed by the retired configuration opens the old c and fails. Control: the current configuration
    // spends.
    function test_SPEND_4_badConfig_retiredConfiguration() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("retired", k));
            Acct memory next = CurveModel.withSlot(
                a,
                cs[k].i0,
                a.kinds[cs[k].i0],
                CurveModel.deriveKey(_seed("retired-new-key", k), 0),
                _seed("retired-new-salt", k)
            );
            _setState(a.addr, CurveRef.withCommitment(_state(a.addr), next.c));
            _rejectsOp(a, _validOp(a, cs[k]), errBadConfig());
            _spendObservedOk(next, _validOp(next, cs[k]));
        }
    }

    // SPEND 4 (checkCommitment): the opening and signatures of another configuration with the same shape, signed
    // for this account, chain and nonce.
    function test_SPEND_4_badConfig_foreignConfiguration() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("foreign", k));
            Acct memory other =
                CurveModel.build(CurveModel.defaultSpec(_seed("foreign-other", k), cs[k].n, cs[k].kinds), IMPL);
            other.addr = a.addr;
            _rejectsOp(a, _spendOp(other, cs[k].i0, cs[k].i1, _probeAndTokenCalls()), errBadConfig());
        }
    }

    // SPEND 4 before 5-6 (PD-01): with a commitment mismatch (X flipped), every cut after the opening, a trailing
    // byte and a WebAuthn adLen below 37 still give BadConfig.
    function test_SPEND_4_badConfig_beforeSignatureAndCallsGrammar() public {
        Case[] memory cs = _webauthnCases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("config-first", k));
            SpendOp memory op = _validOp(a, cs[k]);
            SpendLayout memory l = CurveOps.spendLayout(op);
            bytes memory cd = CurveOps.xorByte(_spendCalldata(op), l.opening.xAt, 0x01);
            _rejectsPrefixes(a.addr, cd, l.opening.end, cd.length + 1, errBadConfig());
            _rejects(a.addr, CurveOps.appendByte(cd, 0), errBadConfig());
            uint256 pos = _kindAt(op, 0) == KIND_P256_WEBAUTHN ? 0 : 1;
            _setSig(
                op,
                pos,
                CurveSigner.webauthnSigSized(_skAt(a, op, pos), openingVote(a.addr, op.digest, op.opening, pos), 36, 34)
            );
            _rejects(a.addr, CurveOps.xorByte(_spendCalldata(op), l.opening.xAt, 0x01), errBadConfig());
        }
    }

    // ------------------------------------------------------------------------------------------- step 5

    // SPEND 5 (WebAuthn bounds; adLen 36): a WebAuthn signature with authenticatorData shorter than 37 bytes,
    // correctly signed, at each WebAuthn position. Steps 1-4 pass on the intact opening.
    function test_SPEND_5_badEncoding_webauthnAdLenBelowMin() public {
        Case[] memory cs = _webauthnCases();
        uint256[3] memory lens = [uint256(36), 32, 0];
        uint256 applied;
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("ad-len-min", k));
            for (uint256 pos = 0; pos < 2; pos++) {
                for (uint256 i = 0; i < lens.length; i++) {
                    SpendOp memory op = _validTokenOp(a, cs[k]);
                    if (_kindAt(op, pos) != KIND_P256_WEBAUTHN) continue;
                    _setSig(
                        op,
                        pos,
                        CurveSigner.webauthnSigSized(
                            _skAt(a, op, pos), openingVote(a.addr, op.digest, op.opening, pos), lens[i], 34
                        )
                    );
                    _rejectsOp(a, op, errBadEncoding());
                    applied++;
                }
            }
        }
        assertGt(applied, 0, "no WebAuthn position");
    }

    // SPEND 5 (WebAuthn bounds; clientDataJSON of 2,049 bytes): cfLen 1967, correctly signed, and the cfLen
    // field forced to 0xFFFF, at each WebAuthn position.
    function test_SPEND_5_badEncoding_webauthnClientDataAboveMax() public {
        Case[] memory cs = _webauthnCases();
        uint256 applied;
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("cf-len-max", k));
            for (uint256 pos = 0; pos < 2; pos++) {
                SpendOp memory op = _validOp(a, cs[k]);
                if (_kindAt(op, pos) != KIND_P256_WEBAUTHN) continue;
                bytes memory cd = _spendCalldata(op);
                uint256 cfLenAt = _sigLayoutAt(CurveOps.spendLayout(op), pos).cfLenAt;
                _rejects(a.addr, _put(cd, cfLenAt, abi.encodePacked(uint16(0xFFFF))), errBadEncoding());
                _setSig(
                    op,
                    pos,
                    CurveSigner.webauthnSigSized(
                        _skAt(a, op, pos),
                        openingVote(a.addr, op.digest, op.opening, pos),
                        37,
                        CurveSigner.CF_LEN_MAX + 1
                    )
                );
                assertEq(
                    GlauxRef.clientDataJSON(openingVote(a.addr, op.digest, op.opening, pos), _sigAt(op, pos).fields)
                    .length,
                    2049,
                    "setup: JSON length"
                );
                _rejectsOp(a, op, errBadEncoding());
                applied++;
            }
        }
        assertGt(applied, 0, "no WebAuthn position");
    }

    // SPEND 5 bounds (WebAuthn bounds): adLen 37 and 255, cfLen 0, 1965 and 1966 (clientDataJSON 2,047 and 2,048
    // bytes) are accepted at each WebAuthn position.
    function test_SPEND_5_webauthnLengthBoundsAccepted() public {
        Case[] memory cs = _webauthnCases();
        uint256[2][6] memory sizes = [
            [uint256(37), 34],
            [uint256(255), 34],
            [uint256(37), 0],
            [uint256(37), 1965],
            [uint256(37), 1966],
            [uint256(255), 1966]
        ];
        uint256 applied;
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("webauthn-bounds", k));
            for (uint256 pos = 0; pos < 2; pos++) {
                for (uint256 i = 0; i < sizes.length; i++) {
                    SpendOp memory op = _validOp(a, cs[k]);
                    if (_kindAt(op, pos) != KIND_P256_WEBAUTHN) continue;
                    _setSig(
                        op,
                        pos,
                        CurveSigner.webauthnSigSized(
                            _skAt(a, op, pos), openingVote(a.addr, op.digest, op.opening, pos), sizes[i][0], sizes[i][1]
                        )
                    );
                    _spendObservedOk(a, op);
                    applied++;
                }
            }
        }
        assertGt(applied, 0, "no WebAuthn position");
    }

    // SPEND 5 (R1; cfLen past the end): in the last signature, adLen raised to 255 or cfLen raised to
    // 1966 while fewer bytes remain. Both values are inside the grammar range, so only the bounds read fails.
    function test_SPEND_5_badEncoding_webauthnLengthPastEnd() public {
        Acct memory a = _openKinds(_seed("webauthn-past-end", 0), 3, [uint8(1), 2, 3, 0]);
        SpendOp memory op = _spendOp(a, 0, 1, CurveOps.noCalls());
        bytes memory cd = _spendCalldata(op);
        SigLayout memory s1 = CurveOps.spendLayout(op).sig1;
        assertLt(cd.length - (s1.adLenAt + 1), 255, "setup: enough bytes for adLen 255");
        assertLt(cd.length - (s1.cfLenAt + 2), CurveSigner.CF_LEN_MAX, "setup: enough bytes for cfLen 1966");
        _rejects(a.addr, GlauxEncoder.withByte(cd, s1.adLenAt, 255), errBadEncoding());
        _rejects(a.addr, _put(cd, s1.cfLenAt, abi.encodePacked(uint16(CurveSigner.CF_LEN_MAX))), errBadEncoding());
    }

    // SPEND 5 (R1; on SEL_SPEND): calldata cut at every byte of both signatures, for every kind at each
    // position. Steps 1-4 pass on the intact opening.
    function test_SPEND_5_badEncoding_signatureTruncated() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("sig-cut", k));
            SpendOp memory op = _validOp(a, cs[k]);
            SpendLayout memory l = CurveOps.spendLayout(op);
            _rejectsPrefixes(a.addr, _spendCalldata(op), l.sig0.at, l.sig1.end, errBadEncoding());
        }
        Case[] memory ws = _webauthnCases();
        for (uint256 k = 0; k < ws.length; k++) {
            Acct memory a = _open(ws[k], _seed("webauthn-sig-cut", k));
            SpendOp memory op = _validOp(a, ws[k]);
            SpendLayout memory l = CurveOps.spendLayout(op);
            _rejectsPrefixes(a.addr, _spendCalldata(op), l.sig0.at, l.sig1.end, errBadEncoding());
        }
    }

    // ------------------------------------------------------------------------------------------- step 6

    // SPEND 6 (end == calldatasize; on SEL_SPEND): one trailing byte (0x00, 0xFF) and
    // 32 trailing zero bytes after a valid operation with valid signatures.
    function test_SPEND_6_badEncoding_trailingBytes() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("trailing", k));
            bytes memory cd = _spendCalldata(_validTokenOp(a, cs[k]));
            _rejects(a.addr, CurveOps.appendByte(cd, 0x00), errBadEncoding());
            _rejects(a.addr, CurveOps.appendByte(cd, 0xFF), errBadEncoding());
            _rejects(a.addr, bytes.concat(cd, bytes32(0)), errBadEncoding());
        }
    }

    // SPEND 6 before 7 and 9 (PD-01): a trailing byte with invalid signatures, or at nonce 2^40 - 1, is
    // BadEncoding, not BadAuth or Overflow.
    function test_SPEND_6_badEncoding_beforeNonceAndSignatures() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("trailing-first", k));
            SpendOp memory op = _validOp(a, cs[k]);
            op.nonce += 1;
            CurveOps.signSpend(a, op);
            _rejects(a.addr, CurveOps.appendByte(_spendCalldata(op), 0), errBadEncoding());
            _setNonce(a.addr, uint64(NONCE_MAX));
            _rejects(a.addr, CurveOps.appendByte(_spendCalldata(_validOp(a, cs[k])), 0), errBadEncoding());
        }
    }

    // SPEND 6 (R2;): the call count of a two-call batch set to 0, 1 (bytes left over), 3 and 255 (calls
    // missing). Steps 1-5 pass.
    function test_SPEND_6_badEncoding_callCountMismatch() public {
        Case[] memory cs = _cases();
        uint8[4] memory counts = [uint8(0), 1, 3, 255];
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("count", k));
            SpendOp memory op = _spendOp(a, cs[k].i0, cs[k].i1, _twoCalls());
            bytes memory cd = _spendCalldata(op);
            uint256 at = CurveOps.spendLayout(op).calls.countAt;
            for (uint256 i = 0; i < counts.length; i++) {
                _rejects(a.addr, GlauxEncoder.withByte(cd, at, counts[i]), errBadEncoding());
            }
        }
    }

    function _twoCalls() internal view returns (ECall[] memory cs) {
        cs = new ECall[](2);
        cs[0] = ECall(RECIPIENT, 5, 1_000_000, "");
        cs[1] = ECall(address(probe), PROBE_VALUE, 1_000_000, _observeData());
    }

    // SPEND 6 (R2, vlen in [0,32];): vlen 33 and 255, each followed by that many value bytes with a non-zero
    // first byte, so only the range rule fails.
    function test_SPEND_6_badEncoding_valueLengthAbove32() public {
        Case[] memory cs = _cases();
        bytes memory value255 = new bytes(255);
        value255[0] = 0x01;
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("vlen", k));
            SpendOp memory op = _spendOp(a, cs[k].i0, cs[k].i1, CurveOps.oneCall(RECIPIENT, 5, ""));
            bytes memory cd = _spendCalldata(op);
            uint256 at = CurveOps.spendLayout(op).calls.countAt;
            _rejects(
                a.addr,
                _withTail(
                    cd,
                    at,
                    abi.encodePacked(uint8(1), RECIPIENT, uint8(33), uint8(1), bytes32(0), uint32(1_000_000), uint24(0))
                ),
                errBadEncoding()
            );
            _rejects(
                a.addr,
                _withTail(
                    cd, at, abi.encodePacked(uint8(1), RECIPIENT, uint8(255), value255, uint32(1_000_000), uint24(0))
                ),
                errBadEncoding()
            );
        }
    }

    // SPEND 6 (R2, canonical value;): the signed value 5 encoded with a leading zero byte (vlen 2 and 32) and
    // the signed value 0 encoded with vlen 1 and 32. The logical call is the signed one, so without the canonical
    // rule the spend would pass.
    function test_SPEND_6_badEncoding_valueNotCanonical() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("value-canonical", k));
            _rejectsValueEncodings(a, cs[k], 5, _nonCanonical5());
            _rejectsValueEncodings(a, cs[k], 0, _nonCanonical0());
        }
    }

    function _nonCanonical5() internal pure returns (bytes[] memory v) {
        v = new bytes[](2);
        v[0] = abi.encodePacked(uint8(2), uint16(5));
        v[1] = abi.encodePacked(uint8(32), uint256(5));
    }

    function _nonCanonical0() internal pure returns (bytes[] memory v) {
        v = new bytes[](2);
        v[0] = abi.encodePacked(uint8(1), uint8(0));
        v[1] = abi.encodePacked(uint8(32), uint256(0));
    }

    /// @notice `vlenAndValue` replaces the canonical `vlen || value` of a signed one-call batch of `value` wei.
    function _rejectsValueEncodings(Acct memory a, Case memory c, uint256 value, bytes[] memory vlenAndValue) internal {
        SpendOp memory op = _spendOp(a, c.i0, c.i1, CurveOps.oneCall(RECIPIENT, value, ""));
        bytes memory cd = _spendCalldata(op);
        uint256 at = CurveOps.spendLayout(op).calls.countAt;
        assertEq(
            _withTail(
                cd,
                at,
                abi.encodePacked(
                    uint8(1),
                    RECIPIENT,
                    GlauxEncoder.valueBytes(value).length == 0 ? uint8(0) : uint8(1),
                    GlauxEncoder.valueBytes(value),
                    uint32(1_000_000),
                    uint24(0)
                )
            ),
            cd,
            "setup: canonical call bytes"
        );
        for (uint256 i = 0; i < vlenAndValue.length; i++) {
            _rejects(
                a.addr,
                _withTail(cd, at, abi.encodePacked(uint8(1), RECIPIENT, vlenAndValue[i], uint32(1_000_000), uint24(0))),
                errBadEncoding()
            );
        }
    }

    // SPEND 6 (R1/R2;): dlen of the last call raised by one and to 0xFFFFFF (past the end), and lowered by
    // one (a byte left over).
    function test_SPEND_6_badEncoding_dataLengthMismatch() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("dlen", k));
            SpendOp memory op = _validOp(a, cs[k]);
            bytes memory cd = _spendCalldata(op);
            uint256 at = CurveOps.spendLayout(op).calls.dlenAt[0];
            uint24 dlen = uint24(_observeData().length);
            _rejects(a.addr, _put(cd, at, abi.encodePacked(dlen + 1)), errBadEncoding());
            _rejects(a.addr, _put(cd, at, abi.encodePacked(type(uint24).max)), errBadEncoding());
            _rejects(a.addr, _put(cd, at, abi.encodePacked(dlen - 1)), errBadEncoding());
        }
    }

    // SPEND 6 (R1; on SEL_SPEND): calldata cut at every byte of a two-call batch, from count to the last data
    // byte. Steps 1-5 pass.
    function test_SPEND_6_badEncoding_callsTruncated() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("calls-cut", k));
            SpendOp memory op = _spendOp(a, cs[k].i0, cs[k].i1, _twoCalls());
            SpendLayout memory l = CurveOps.spendLayout(op);
            _rejectsPrefixes(a.addr, _spendCalldata(op), l.calls.countAt, l.calls.end, errBadEncoding());
        }
    }

    // SPEND 6 bounds (G-ENC 0-255 calls): an empty batch and a batch of 255 calls are accepted.
    function test_SPEND_6_callCountBoundsAccepted() public {
        Case[] memory cs = _cases();
        Acct memory a = _open(cs[5], _seed("count-bounds", 0));
        _spendOk(a, _spendOp(a, cs[5].i0, cs[5].i1, CurveOps.noCalls()), 0);

        ECall[] memory calls = new ECall[](255);
        for (uint256 i = 0; i < calls.length; i++) {
            calls[i] = ECall(RECIPIENT, 1, 1_000_000, "");
        }
        uint256 before = RECIPIENT.balance;
        _spendOk(a, _spendOp(a, cs[5].i0, cs[5].i1, calls), 0);
        assertEq(RECIPIENT.balance, before + 255, "255 calls: recipient balance");
    }
}

/// @notice SPEND steps 8 and 9: equal revealed keys (PD-03) and the signature rules of every kind.
contract SpendAuthStepsTest is SpendStepsBase {
    // ------------------------------------------------------------------------------------------- step 8

    /// @notice Same-curve slot pairs whose two revealed keys are equal: every ordered kind pair of P-256 (1/1, 1/2,
    /// 2/1, 2/2) and secp256k1 (3/3, 3/4, 4/3, 4/4), with n = 3 and n = 4 and varied slots.
    function _equalKeyCases() internal pure returns (Case[] memory cs) {
        cs = new Case[](8);
        cs[0] = Case(3, [uint8(1), 1, 3, 0], 0, 1);
        cs[1] = Case(3, [uint8(1), 3, 2, 0], 0, 2);
        cs[2] = Case(3, [uint8(3), 2, 1, 0], 1, 2);
        cs[3] = Case(4, [uint8(3), 2, 2, 4], 1, 2);
        cs[4] = Case(4, [uint8(1), 3, 2, 3], 1, 3);
        cs[5] = Case(4, [uint8(3), 1, 2, 4], 0, 3);
        cs[6] = Case(3, [uint8(4), 3, 1, 0], 0, 1);
        cs[7] = Case(4, [uint8(1), 2, 4, 4], 2, 3);
    }

    /// @notice The account of case `c` with the secret of slot i1 equal to that of slot i0.
    function _equalKeyAccount(Case memory c, bytes32 seed) internal returns (Acct memory a) {
        AccountSpec memory s = CurveModel.defaultSpec(seed, c.n, c.kinds);
        s.sks[c.i1] = s.sks[c.i0];
        a = _createAccount(s);
        _fund(a);
    }

    // SPEND 8 (PD-03; V-03 BadAuth at the signature check): the two revealed keys are the same point or address, also
    // across kinds of the same curve. Both signatures are valid, so without the check the spend would pass; steps
    // 1-7 pass.
    function test_SPEND_8_badAuth_equalRevealedKeys() public {
        Case[] memory cs = _equalKeyCases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _equalKeyAccount(cs[k], _seed("equal-keys", k));
            _rejectsOp(a, _validTokenOp(a, cs[k]), errBadAuth());
        }
    }

    // SPEND 8 control (PD-03): the same secret under a P-256 kind and a secp256k1 kind gives a point and an
    // address, which never compare equal; the spend succeeds.
    function test_SPEND_8_sameSecretAcrossCurvesAccepted() public {
        Case[2] memory cs = [Case(3, [uint8(1), 3, 2, 0], 0, 1), Case(4, [uint8(3), 1, 4, 2], 2, 3)];
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _equalKeyAccount(cs[k], _seed("cross-curve", k));
            _spendObservedOk(a, _validOp(a, cs[k]));
        }
    }

    // ------------------------------------------------------------------------------------------- step 9

    // SPEND 9 (V-01): the signature at one position made by a key that is not in that slot, same kind, every
    // kind at each position. Steps 1-8 pass.
    function test_SPEND_9_badAuth_signatureByOtherKey() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("other-key", k));
            for (uint256 pos = 0; pos < 2; pos++) {
                SpendOp memory op = _validTokenOp(a, cs[k]);
                uint256 intruder = CurveModel.deriveKey(_seed("intruder", k), pos);
                _setSig(
                    op,
                    pos,
                    CurveSigner.signVoteAt(
                        _kindAt(op, pos), intruder, a.addr, CurveOps.spendVote(a.addr, op), op.opening, pos
                    )
                );
                _rejectsOp(a, op, errBadAuth());
            }
        }
    }

    // SPEND 9 (V-02): sig0 and sig1 swapped, for pairs whose two signatures have the same encoding.
    function test_SPEND_9_badAuth_signaturesSwapped() public {
        Case[] memory cs = _cases();
        uint256 applied;
        for (uint256 k = 0; k < cs.length; k++) {
            uint8 k0 = cs[k].kinds[cs[k].i0];
            uint8 k1 = cs[k].kinds[cs[k].i1];
            if ((k0 == KIND_P256_WEBAUTHN) != (k1 == KIND_P256_WEBAUTHN)) continue;
            _rejectsSwapped(cs[k], _seed("swapped", k));
            applied++;
        }
        assertGt(applied, 0, "no pair with the same signature encoding");
        _rejectsSwapped(_webauthnCases()[0], _seed("swapped-webauthn", 0));
        _rejectsSwapped(Case(3, [uint8(3), 3, 3, 0], 0, 2), _seed("swapped-secp", 0));
    }

    function _rejectsSwapped(Case memory c, bytes32 seed) internal {
        Acct memory a = _open(c, seed);
        SpendOp memory op = _validOp(a, c);
        ESig memory s0 = op.sig0;
        op.sig0 = op.sig1;
        op.sig1 = s0;
        _rejectsOp(a, op, errBadAuth());
    }

    // SPEND 9 (V-04, one digest input changed at a time with signatures recomputed): another chainId, another
    // account, another nonce. Steps 1-8 pass.
    function test_SPEND_9_badAuth_signedForOtherContext() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("other-context", k));
            SpendOp memory op = _validTokenOp(a, cs[k]);
            op.chainId = block.chainid + 1;
            CurveOps.signSpend(a, op);
            _rejectsOp(a, op, errBadAuth());

            op = _validTokenOp(a, cs[k]);
            Acct memory elsewhere = CurveModel.copy(a);
            elsewhere.addr = OTHER_ACCOUNT;
            CurveOps.signSpend(elsewhere, op);
            _rejectsOp(a, op, errBadAuth());

            op = _validTokenOp(a, cs[k]);
            op.nonce += 1;
            CurveOps.signSpend(a, op);
            _rejectsOp(a, op, errBadAuth());
        }
    }

    // SPEND 9 (V-04, another expiry and another batch): the operation is signed, then validUntil (still in the
    // future, so step 3 passes) or the batch is changed without signing again.
    function test_SPEND_9_badAuth_signedFieldChanged() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("signed-field", k));
            SpendOp memory op = _validOp(a, cs[k]);
            op.validUntil += 1;
            _rejectsOp(a, op, errBadAuth());

            op = _validOp(a, cs[k]);
            op.calls = CurveOps.oneCall(address(probe), PROBE_VALUE + 1, _observeData());
            _rejectsOp(a, op, errBadAuth());
        }
    }

    // SPEND 9 (V-05, digest of another family): both signatures over a configuration vote, or over the spend
    // structHash without the 0x19 0x00 account wrap (kind 4: the GlauxSpend typehash in place of the vote typehash).
    function test_SPEND_9_badAuth_digestOfOtherFamily() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("other-family", k));
            SpendOp memory op = _validOp(a, cs[k]);
            _signBoth(a, op, configVoteOp(a.addr, 1, OP_REPLACE, cs[k].i0, op.digest, bytes32(0)));
            _rejectsOp(a, op, errBadAuth());

            op = _validOp(a, cs[k]);
            bytes32 callsHash = GlauxRef.callsHash(op.calls);
            _signBoth(
                a,
                op,
                VoteOp(
                    CurveRef.spendStructHash(op.chainId, op.nonce, op.validUntil, callsHash),
                    abi.encode(CurveRef.SPEND_TYPEHASH, op.chainId, op.nonce, op.validUntil, callsHash)
                )
            );
            _rejectsOp(a, op, errBadAuth());
        }
    }

    function _signBoth(Acct memory a, SpendOp memory op, VoteOp memory t) internal pure {
        op.sig0 = CurveSigner.signOpeningVote(a.sks[op.opening.i0], a.addr, t, op.opening, 0);
        op.sig1 = CurveSigner.signOpeningVote(a.sks[op.opening.i1], a.addr, t, op.opening, 1);
    }

    // SPEND 9; PD-10 (one world; the domain carries the chainId): a spend signed for chain 1 fails while
    // block.chainid is 2 and succeeds once it is 1 again, so the account reads the chain id at execution.
    // The same spend on a second world is SpendWorldStepsTest.test_SPEND_9_badAuth_sameSpendOnSecondWorld, with a
    // different chain id. No variant with the same chain id is written: WorldSwap.begin refuses two worlds with one
    // chain id (WorldsShareChainId, plan C.4), and spec 5.7 (lines 1157-1159) declares that two networks with the
    // same chain id, account and compatible state may accept the same spend, so that variant has no rejection.
    function test_SPEND_9_badAuth_chainIdReadAtExecution() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("chain-switch", k));
            SpendOp memory op = _validOp(a, cs[k]);
            vm.chainId(FIXTURE_CHAIN_ID + 1);
            _rejectsOp(a, op, errBadAuth());
            vm.chainId(FIXTURE_CHAIN_ID);
            _spendObservedOk(a, op);
        }
    }

    // SPEND 9 (WebAuthn bounds): a WebAuthn assertion correctly signed but without UP, without UV, or without both (flags
    // 0x00, 0x01, 0x04, 0xFA), at each WebAuthn position. The grammar passes (adLen 37), so only the flag rule fails.
    function test_SPEND_9_badAuth_webauthnFlagsMissing() public {
        Case[] memory cs = _webauthnCases();
        uint8[4] memory flags = [uint8(0x00), 0x01, 0x04, 0xFA];
        uint256 applied;
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("flags", k));
            for (uint256 pos = 0; pos < 2; pos++) {
                for (uint256 i = 0; i < flags.length; i++) {
                    SpendOp memory op = _validOp(a, cs[k]);
                    if (_kindAt(op, pos) != KIND_P256_WEBAUTHN) continue;
                    _setSig(op, pos, _webauthnWithAd(a, op, pos, CurveSigner.authenticatorData(flags[i], 37)));
                    _rejectsOp(a, op, errBadAuth());
                    applied++;
                }
            }
        }
        assertGt(applied, 0, "no WebAuthn position");
    }

    function _webauthnWithAd(Acct memory a, SpendOp memory op, uint256 pos, bytes memory ad)
        internal
        pure
        returns (ESig memory)
    {
        return CurveSigner.webauthnSig(
            _skAt(a, op, pos), openingVote(a.addr, op.digest, op.opening, pos), ad, CurveSigner.DEFAULT_FIELDS, false
        );
    }

    // SPEND 9 control (spec 5.2: UP and UV mandatory; rpIdHash and signCount not read): flags with UP|UV plus
    // other bits (0x1D, 0x45), and an arbitrary rpIdHash with a non-zero signCount, are accepted.
    function test_SPEND_9_webauthnOtherFlagsAndRpIdIgnored() public {
        Case[] memory cs = _webauthnCases();
        uint256 applied;
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("flags-ok", k));
            for (uint256 pos = 0; pos < 2; pos++) {
                SpendOp memory op = _validOp(a, cs[k]);
                if (_kindAt(op, pos) != KIND_P256_WEBAUTHN) continue;
                _setSig(op, pos, _webauthnWithAd(a, op, pos, CurveSigner.authenticatorData(0x1D, 37)));
                _spendObservedOk(a, op);

                op = _validOp(a, cs[k]);
                _setSig(op, pos, _webauthnWithAd(a, op, pos, CurveSigner.authenticatorData(0x45, 37)));
                _spendObservedOk(a, op);

                op = _validOp(a, cs[k]);
                bytes memory ad = _put(
                    CurveSigner.authenticatorData(CurveSigner.FLAGS_UP_UV, 37),
                    0,
                    abi.encodePacked(keccak256("another relying party"))
                );
                ad = _put(ad, CurveSigner.FLAGS_OFFSET + 1, abi.encodePacked(uint32(0x01020304)));
                _setSig(op, pos, _webauthnWithAd(a, op, pos, ad));
                _spendObservedOk(a, op);
                applied++;
            }
        }
        assertGt(applied, 0, "no WebAuthn position");
    }

    // SPEND 9: one signed byte of a WebAuthn assertion changed in calldata (first rpIdHash byte, flags byte with an
    // extra bit, first and last fields byte). The lengths are untouched, so the grammar passes and the signature
    // fails.
    function test_SPEND_9_badAuth_webauthnSignedBytesChanged() public {
        Case[] memory cs = _webauthnCases();
        uint256 applied;
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("webauthn-bytes", k));
            for (uint256 pos = 0; pos < 2; pos++) {
                SpendOp memory op = _validOp(a, cs[k]);
                if (_kindAt(op, pos) != KIND_P256_WEBAUTHN) continue;
                bytes memory cd = _spendCalldata(op);
                SigLayout memory s = _sigLayoutAt(CurveOps.spendLayout(op), pos);
                _rejects(a.addr, CurveOps.xorByte(cd, s.adAt, 0x01), errBadAuth());
                _rejects(a.addr, CurveOps.xorByte(cd, s.adAt + CurveSigner.FLAGS_OFFSET, 0x02), errBadAuth());
                _rejects(a.addr, CurveOps.xorByte(cd, s.fieldsAt, 0x01), errBadAuth());
                _rejects(a.addr, CurveOps.xorByte(cd, s.rAt - 1, 0x01), errBadAuth());
                applied++;
            }
        }
        assertGt(applied, 0, "no WebAuthn position");
    }

    // SPEND 9 (spec 5.2: 1 <= r, s < n for P-256): r = 0, s = 0, r = n, s = n, r = 2^256 - 1, at each P-256
    // position of kinds 1 and 2.
    function test_SPEND_9_badAuth_p256ScalarsOutOfRange() public {
        Case[] memory cs = _cases();
        uint256 applied;
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("p256-scalars", k));
            for (uint256 pos = 0; pos < 2; pos++) {
                SpendOp memory op = _validOp(a, cs[k]);
                uint8 kind = _kindAt(op, pos);
                if (kind != KIND_P256_RAW && kind != KIND_P256_WEBAUTHN) continue;
                ESig[] memory bad = _badP256Scalars(_sigAt(op, pos));
                for (uint256 i = 0; i < bad.length; i++) {
                    _setSig(op, pos, bad[i]);
                    _rejectsOp(a, op, errBadAuth());
                }
                applied++;
            }
        }
        assertGt(applied, 0, "no P-256 position");
    }

    function _badP256Scalars(ESig memory v) internal pure returns (ESig[] memory out) {
        bytes32 n = bytes32(CurveSigner.P256_N);
        out = new ESig[](5);
        out[0] = _withRS(v, bytes32(0), v.s);
        out[1] = _withRS(v, v.r, bytes32(0));
        out[2] = _withRS(v, n, v.s);
        out[3] = _withRS(v, v.r, n);
        out[4] = _withRS(v, bytes32(type(uint256).max), v.s);
    }

    // SPEND 9 (spec 5.2 secp256k1: r non-zero and < n, s non-zero in the low half, ecrecover != 0): r = 0,
    // r = n, s = 0, s = n/2 + 1, and the other recovery parity, at each position of kinds 3 and 4.
    function test_SPEND_9_badAuth_secpScalarsOutOfRange() public {
        Case[] memory cs = _cases();
        uint256 applied;
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("secp-scalars", k));
            for (uint256 pos = 0; pos < 2; pos++) {
                SpendOp memory op = _validOp(a, cs[k]);
                uint8 kind = _kindAt(op, pos);
                if (kind != KIND_SECP256K1_RAW && kind != KIND_SECP256K1_EIP712) continue;
                ESig[] memory bad = _badSecpScalars(_sigAt(op, pos));
                for (uint256 i = 0; i < bad.length; i++) {
                    _setSig(op, pos, bad[i]);
                    _rejectsOp(a, op, errBadAuth());
                }
                applied++;
            }
        }
        assertGt(applied, 0, "no secp256k1 position");
    }

    function _badSecpScalars(ESig memory v) internal pure returns (ESig[] memory out) {
        uint256 parity = uint256(v.s) & (uint256(1) << 255);
        out = new ESig[](5);
        out[0] = _withRS(v, bytes32(0), v.s);
        out[1] = _withRS(v, bytes32(CurveSigner.SECP_N), v.s);
        out[2] = _withRS(v, v.r, bytes32(parity));
        out[3] = _withRS(v, v.r, bytes32(parity | (CurveSigner.SECP_HALF_N + 1)));
        out[4] = _withRS(v, v.r, bytes32(uint256(v.s) ^ (uint256(1) << 255)));
    }

    // SPEND 9 (spec 5.2 kind 3 vs kind 4; the EIP-712 envelope binds the account): a kind 3 slot given the readable
    // EIP-712 signature of the same vote; a kind 4 slot given the raw signature of the vote digest, or the readable
    // EIP-712 signature under the domain of another account or of the implementation address.
    function test_SPEND_9_badAuth_secpWrongEnvelope() public {
        Case[] memory cs = _cases();
        uint256 raw;
        uint256 eip712;
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("envelope", k));
            for (uint256 pos = 0; pos < 2; pos++) {
                SpendOp memory op = _validOp(a, cs[k]);
                uint256 sk = _skAt(a, op, pos);
                bytes32 vote = openingVote(a.addr, op.digest, op.opening, pos);
                bytes32 typed = _typedVote(a, op, pos);
                if (_kindAt(op, pos) == KIND_SECP256K1_RAW) {
                    _setSig(op, pos, CurveSigner.signTyped(sk, a.addr, typed));
                    _rejectsOp(a, op, errBadAuth());
                    raw++;
                } else if (_kindAt(op, pos) == KIND_SECP256K1_EIP712) {
                    _setSig(op, pos, CurveSigner.secpRawSig(sk, vote));
                    _rejectsOp(a, op, errBadAuth());
                    _setSig(op, pos, CurveSigner.signTyped(sk, OTHER_ACCOUNT, typed));
                    _rejectsOp(a, op, errBadAuth());
                    _setSig(op, pos, CurveSigner.signTyped(sk, IMPL, typed));
                    _rejectsOp(a, op, errBadAuth());
                    eip712++;
                }
            }
        }
        assertGt(raw, 0, "no kind 3 position");
        assertGt(eip712, 0, "no kind 4 position");
    }

    /// @dev The readable kind 4 vote struct hash of the seat at `pos` on the spend of `op`.
    function _typedVote(Acct memory a, SpendOp memory op, uint256 pos) internal pure returns (bytes32) {
        (, uint8 index, bytes32 slotHash) = CurveSigner.seatOf(op.opening, pos);
        return voteStructHash(CurveOps.spendVote(a.addr, op), index, slotHash);
    }

    // SPEND 9 (spec 5.2: a P-256 key must be a finite point on the curve with coordinates in the field; malformed
    // keys give BadAuth): slot 0 of kind 1 or 2 holds a point off the curve, the zero point, x = p or y = p. The
    // commitment covers the bad key, so steps 1-8 pass.
    function test_SPEND_9_badAuth_invalidP256Key() public {
        uint8[2] memory kinds = [KIND_P256_RAW, KIND_P256_WEBAUTHN];
        for (uint256 k = 0; k < kinds.length; k++) {
            AccountSpec memory s = CurveModel.defaultSpec(_seed("bad-p256-key", k), 3, [kinds[k], 3, 4, 0]);
            bytes[] memory keys = _badP256Keys(CurveSigner.p256Key(s.sks[0]));
            for (uint256 i = 0; i < keys.length; i++) {
                s.salt = _seed("bad-p256-key-salt", k * 16 + i);
                Acct memory a = _createWithKey(s, 0, keys[i]);
                _rejectsOp(a, _spendOp(a, 0, 1, _probeCall()), errBadAuth());
            }
        }
    }

    function _badP256Keys(bytes memory key) internal pure returns (bytes[] memory out) {
        (uint256 x, uint256 y) = abi.decode(key, (uint256, uint256));
        out = new bytes[](4);
        out[0] = abi.encodePacked(x, y ^ 1);
        out[1] = abi.encodePacked(uint256(0), uint256(0));
        out[2] = abi.encodePacked(P256_P, y);
        out[3] = abi.encodePacked(x, P256_P);
    }

    // SPEND 9 (spec 5.2: an ecrecover result of address(0) is an invalid signature; V-08 spend side): slot 0 of
    // kind 3 or 4 holds the zero address; neither the signature of a real key nor r = s = 0 (ecrecover gives 0)
    // authorizes. This state is injected: no birth reaches it. The birth-opening variant of V-08 is
    // SpendWorldStepsTest.test_INIT_5_badConfig_V08_nullSlotBirthAndFirstSpendInEachWorld.
    function test_SPEND_9_badAuth_zeroAddressKey() public {
        uint8[2] memory kinds = [KIND_SECP256K1_RAW, KIND_SECP256K1_EIP712];
        for (uint256 k = 0; k < kinds.length; k++) {
            AccountSpec memory s = CurveModel.defaultSpec(_seed("zero-address-key", k), 3, [kinds[k], 1, 2, 0]);
            Acct memory a = _createWithKey(s, 0, abi.encodePacked(address(0)));
            SpendOp memory op = _spendOp(a, 0, 1, _probeCall());
            _rejectsOp(a, op, errBadAuth());
            op.sig0 = _withRS(op.sig0, bytes32(0), bytes32(0));
            _rejectsOp(a, op, errBadAuth());
        }
    }

    // SPEND 9 and 10; V-06 (native spend; signature bytes are never an identifier): a P-256 signature with s or
    // n - s is accepted once, at each position and at both; the other form of the same operation is then rejected
    // because the nonce moved (BadAuth on the new digest), not because of its bytes.
    function test_SPEND_9_p256HighSAcceptedOnce_replayRejectedByNonce() public {
        Acct memory a = _openKinds(_seed("high-s", 0), 4, [uint8(1), 2, 1, 2]);
        uint8[2][4] memory pairs = [[uint8(0), 1], [uint8(2), 3], [uint8(0), 3], [uint8(1), 2]];
        for (uint256 p = 0; p < pairs.length; p++) {
            for (uint256 form = 0; form < 3; form++) {
                SpendOp memory op = _spendOp(a, pairs[p][0], pairs[p][1], _probeCall());
                bytes memory lowS = _spendCalldata(op);
                if (form != 1) op.sig0 = CurveSigner.flipS(op.sig0);
                if (form != 0) op.sig1 = CurveSigner.flipS(op.sig1);
                _spendObservedOk(a, op);
                _rejects(a.addr, lowS, errBadAuth());
            }
        }
    }

    function test_SPEND_9_badAuth_validHighSSecpSignature() public {
        for (uint8 kind = KIND_SECP256K1_RAW; kind <= KIND_SECP256K1_EIP712; kind++) {
            _validHighSSecpCase(kind, 0);
            _validHighSSecpCase(kind, 1);
        }
    }

    function _validHighSSecpCase(uint8 kind, uint8 pos) internal {
        uint8[4] memory kinds = [uint8(1), 1, 4, 0];
        kinds[pos] = kind;
        Acct memory a = _openKinds(keccak256(abi.encode("valid high-s", kind, pos)), 3, kinds);
        SpendOp memory op = _spendOp(a, 0, 1, _probeAndTokenCalls());
        bytes32 h = keccak256("secp256k1 recovery control");
        bytes32 r = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798;
        uint256 high = CurveSigner.SECP_HALF_N + 1;
        address recovered = ecrecover(h, 27, r, bytes32(high));
        assertTrue(recovered != address(0));
        uint256 low = CurveSigner.SECP_N - high;
        assertEq(ecrecover(h, 28, r, bytes32(low)), recovered);
        assertTrue(GlauxVerify.secp256k1(h, r, bytes32(low | (uint256(1) << 255)), recovered));
        assertFalse(GlauxVerify.secp256k1(h, r, bytes32(high), recovered));

        ESig memory good = _sigAt(op, pos);
        // The vote hashes the committed key: no committed key can recover from a chosen high-s, so the
        // account step is an unrelated-key high-s that must fail closed; the low-s rule is pinned above.
        _assertHighSStray(a, op, kind, pos, good.r, high);
        _setSig(op, pos, ESig(kind, "", "", good.r, bytes32(high)));
        _rejectsOp(a, op, errBadAuth());
        _setSig(op, pos, good);
        _spendObservedOk(a, op);
    }

    function _assertHighSStray(Acct memory a, SpendOp memory op, uint8 kind, uint8 pos, bytes32 r, uint256 high)
        private
    {
        bytes32 vote = kind == KIND_SECP256K1_EIP712
            ? CurveSigner.typedDigest(a.addr, _typedVote(a, op, pos))
            : openingVote(a.addr, op.digest, op.opening, pos);
        address stray = ecrecover(vote, 27, r, bytes32(high));
        assertTrue(stray != address(bytes20(a.keys[pos])), "high-s recovers the committed key");
    }
}

/// @notice SPEND step 10 effects, the storage trace of the spend (N8-3), and value on entry.
contract SpendEffectsTest is SpendStepsBase {
    function test_secondBudgetFailureRevertsFirstCallAndNonce() public {
        Case memory c = _cases()[0];
        Acct memory a = _open(c, keccak256("atomic gas failure"));
        address first = address(0x123456);
        // Store a flag and emit an empty log before returning.
        vm.etch(first, hex"60015f555f5fa000");
        ECall[] memory calls = new ECall[](2);
        calls[0] = ECall(first, 1, 100_000, "");
        calls[1] = ECall(RECIPIENT, 0, type(uint32).max, "");
        bytes memory data = _spendCalldata(_spendOp(a, c.i0, c.i1, calls));
        AccountSnap memory before = _snap(a.addr);
        vm.recordLogs();
        vm.startStateDiffRecording();
        (bool ok, bytes memory reason) = a.addr.call{gas: 3_000_000}(data);
        Vm.AccountAccess[] memory accesses = vm.stopAndReturnStateDiff();
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertFalse(ok);
        assertEq(reason, errBadState());
        _assertUnchanged(a.addr, before);
        assertEq(first.balance, 0);
        assertEq(vm.load(first, 0), bytes32(0));
        _assertRevertedFirstFrame(accesses, a.addr, first);
        // The fixture log helpers refuse a reverted call (the recorder keeps logs of reverted frames), so the log
        // check is done here: the account never reached Executed, and the only attempted log, the one of the first
        // call, belongs to a frame that reverted together with the account frame, so no log of the batch persists.
        uint256 firstLogs;
        for (uint256 i; i < logs.length; ++i) {
            assertTrue(logs[i].emitter != a.addr, "account attempted a log");
            if (logs[i].emitter == first) ++firstLogs;
            else assertTrue(false, "unexpected log emitter");
        }
        assertEq(firstLogs, 1, "first call did not attempt its log");
    }

    /// @dev The account frame and the first call frame both reverted; the second call was never made.
    function _assertRevertedFirstFrame(Vm.AccountAccess[] memory accesses, address account, address first)
        private
        pure
    {
        uint256 seen;
        uint256 accountFrames;
        for (uint256 i; i < accesses.length; ++i) {
            if (accesses[i].kind != VmSafe.AccountAccessKind.Call) continue;
            if (accesses[i].account == account) {
                ++accountFrames;
                assertTrue(accesses[i].reverted, "account frame not reverted");
            }
            if (accesses[i].account == first) {
                ++seen;
                assertTrue(accesses[i].reverted, "first call frame not reverted");
                assertGt(accesses[i].storageAccesses.length, 0);
            }
            assertTrue(accesses[i].account != RECIPIENT);
        }
        assertGt(accountFrames, 0, "account frame not recorded");
        assertEq(seen, 1);
    }

    // SPEND 10; N8-1 (UPGRADED never set); I-05 (LOCK cleared): every slot pair of n = 4 with kinds 1, 2, 3, 4,
    // one spend after the other.
    function test_SPEND_10_success_n4_everyPair_kinds1234() public {
        _spendEveryPair(_seed("pairs-1234", 0), 4, [uint8(1), 2, 3, 4]);
    }

    // SPEND 10; N8-1; I-05: the reversed kinds, so every ordered pair of different kinds signs once.
    function test_SPEND_10_success_n4_everyPair_kinds4321() public {
        _spendEveryPair(_seed("pairs-4321", 0), 4, [uint8(4), 3, 2, 1]);
    }

    // SPEND 10; N8-1; I-05: n = 3 with the same kind in every slot, for each kind.
    function test_SPEND_10_success_n3_everyPair_sameKind() public {
        for (uint8 kind = 1; kind <= 4; kind++) {
            _spendEveryPair(_seed("pairs-same", kind), 3, [kind, kind, kind, 0]);
        }
    }

    // SPEND 10; N8-1; I-05: n = 3 with mixed kinds.
    function test_SPEND_10_success_n3_everyPair_mixedKinds() public {
        _spendEveryPair(_seed("pairs-mixed", 0), 3, [uint8(2), 4, 1, 0]);
        _spendEveryPair(_seed("pairs-mixed", 1), 3, [uint8(3), 1, 4, 0]);
    }

    function _spendEveryPair(bytes32 seed, uint8 n, uint8[4] memory kinds) internal {
        Acct memory a = _openKinds(seed, n, kinds);
        uint64 spends;
        for (uint8 i0 = 0; i0 < n; i0++) {
            for (uint8 i1 = i0 + 1; i1 < n; i1++) {
                _spendObservedOk(a, _spendOp(a, i0, i1, _probeCall()));
                spends++;
            }
        }
        assertEq(_nonce(a.addr), spends, "nonce after every pair");
        assertEq(_updateNonce(a.addr), 0, "updateNonce changed by spends");
    }

    // SPEND 10 (Executed after the calls; spec 7.10 anonymous LOG1): the account emits exactly one log, the last of
    // the transaction, with one topic equal to d and no data, after the log of the call.
    function test_SPEND_10_executedIsAnonymousLog1AfterTheCalls() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("executed", k));
            SpendOp memory op = _validOp(a, cs[k]);
            _recordLogs();
            _callOk(a.addr, 0, _spendCalldata(op));
            _assertExecutedLast(_recordedLogs(a.addr), a.addr, op.digest);
        }
    }

    function _assertExecutedLast(Vm.Log[] memory logs, address account, bytes32 d) internal view {
        uint256 accountLogs;
        uint256 executedAt;
        uint256 observedAt = type(uint256).max;
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter == account) {
                accountLogs++;
                executedAt = i;
            } else if (logs[i].emitter == address(probe)) {
                observedAt = i;
            }
        }
        assertEq(accountLogs, 1, "Executed: account log count");
        _assertExecutedLog(logs[executedAt], d);
        assertTrue(observedAt != type(uint256).max, "the call emitted no log");
        assertLt(observedAt, executedAt, "Executed emitted before the calls");
        assertEq(executedAt, logs.length - 1, "Executed is not the last log");
    }

    // SPEND 10 (calls are CALL only, in signed order, with the signed value and data; spec 7.1): the state diff
    // has one DELEGATECALL (clone to implementation), no CALLCODE or CREATE, and the account's CALLs to non-verifier
    // targets are exactly the batch (ERC-20 approve and transfer included). DELEGATE-ACCESSOR-1: the recorder gives a
    // DELEGATECALL the code address as account and the caller of the clone as accessor, and attributes its storage
    // accesses to the clone; the fixture self-test qualifies this on a clone of a test implementation.
    function test_SPEND_10_callsAreCallsInSignedOrder() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("call-kinds", k));
            ECall[] memory three = new ECall[](3);
            three[0] = ECall(address(probe), 3, 1_000_000, _observeData());
            three[1] = ECall(RECIPIENT, 7, 1_000_000, hex"c0ffee");
            three[2] = ECall(address(probe), 0, 1_000_000, _observeData());
            ECall[] memory calls = _withTokenCalls(three);
            SpendOp memory op = _spendOp(a, cs[k].i0, cs[k].i1, calls);
            vm.startStateDiffRecording();
            _callOkInDiff(a.addr, 0, _spendCalldata(op));
            _assertCallsOnly(vm.stopAndReturnStateDiff(), a.addr, calls);
        }
    }

    function _assertCallsOnly(VmSafe.AccountAccess[] memory acc, address account, ECall[] memory calls) internal view {
        uint256 matched;
        uint256 delegates;
        for (uint256 i = 0; i < acc.length; i++) {
            VmSafe.AccountAccess memory x = acc[i];
            if (x.kind == VmSafe.AccountAccessKind.DelegateCall || x.kind == VmSafe.AccountAccessKind.CallCode) {
                assertTrue(x.kind == VmSafe.AccountAccessKind.DelegateCall, "spend used CALLCODE");
                // DELEGATE-ACCESSOR-1: account = the code run, accessor = the caller of the clone (this contract),
                // storage accesses attributed to the clone. Only the clone entering IMPL fits all three.
                assertEq(x.account, IMPL, "spend delegated outside the implementation");
                assertEq(x.accessor, address(this), "DELEGATECALL not entered from the caller of the clone");
                for (uint256 j = 0; j < x.storageAccesses.length; j++) {
                    assertEq(x.storageAccesses[j].account, account, "delegated storage access outside the clone");
                }
                delegates++;
                continue;
            }
            assertTrue(x.kind != VmSafe.AccountAccessKind.Create, "spend created a contract");
            assertTrue(x.kind != VmSafe.AccountAccessKind.SelfDestruct, "spend self-destructed");
            bool isCall = x.kind == VmSafe.AccountAccessKind.Call || x.kind == VmSafe.AccountAccessKind.StaticCall;
            if (!isCall || x.accessor != account || _isVerifier(x.account)) continue;
            assertLt(matched, calls.length, "call outside the batch");
            assertTrue(x.kind == VmSafe.AccountAccessKind.Call, "batch call not made with CALL");
            assertEq(x.account, calls[matched].to, "batch call target or order");
            assertEq(x.value, calls[matched].value, "batch call value");
            assertEq(x.data, calls[matched].data, "batch call data");
            matched++;
        }
        assertEq(matched, calls.length, "batch calls missing");
        assertEq(delegates, 1, "DELEGATECALL count");
    }

    /// @dev Precompiles (including 0x100) and the software P-256 verifier: signature checks, not batch calls.
    function _isVerifier(address target) internal pure returns (bool) {
        return uint160(target) <= 0x100 || target == P256_SOFT;
    }

    // SPEND 10 (the call revert propagates; spec 7.1; I-05;): a call that reverts with any data
    // (empty, one byte, a selector with arguments, Error(string), Panic, 1,000 bytes) makes the spend revert with
    // exactly that data; the earlier ETH transfer and probe call, the state word, LOCK and the credited value are all
    // undone, with callvalue 0 and > 0.
    function test_SPEND_10_innerRevertBubbledUnchanged_allEffectsUndone() public {
        bytes[] memory reasons = _revertReasons();
        Case[] memory cs = _cases();
        for (uint256 i = 0; i < reasons.length; i++) {
            Case memory c = cs[i % cs.length];
            Acct memory a = _open(c, _seed("inner-revert", i));
            uint256 recipientBefore = RECIPIENT.balance;
            _rejectsOp(a, _spendOp(a, c.i0, c.i1, _revertingBatch(reasons[i], false)), reasons[i]);
            _rejectsOp(a, _spendOp(a, c.i0, c.i1, _revertingBatch(reasons[i], true)), reasons[i]);
            assertEq(RECIPIENT.balance, recipientBefore, "inner revert: transfer not undone");
        }
        // Control: the same batch without the reverting call applies the approve and the transfer.
        Acct memory ok = _open(cs[0], _seed("inner-revert-control", 0));
        ECall[] memory batch = _revertingBatch("", false);
        ECall[] memory applied = new ECall[](batch.length - 1);
        for (uint256 j = 0; j < applied.length; j++) {
            applied[j] = batch[j];
        }
        _spendOk(ok, _spendOp(ok, cs[0].i0, cs[0].i1, applied), 0);
        assertEq(_token().allowance(ok.addr, TOKEN_SPENDER), TOKEN_APPROVED, "control: approve not applied");
    }

    function _revertReasons() internal pure returns (bytes[] memory r) {
        r = new bytes[](6);
        r[0] = "";
        r[1] = hex"2a";
        r[2] = abi.encodeWithSelector(bytes4(keccak256("CallFailed(uint256,address)")), 7, address(0xBEEF));
        r[3] = abi.encodeWithSignature("Error(string)", "inner call failed");
        r[4] = abi.encodeWithSignature("Panic(uint256)", 0x11);
        r[5] = new bytes(1000);
        r[5][0] = 0xAB;
        r[5][999] = 0xCD;
    }

    /// @notice An ETH transfer, a probe call, an ERC-20 approve, an ERC-20 transfer and a reverting call; with
    /// `revertFirst` the reverting call is first, otherwise last (the four effects run, then are undone).
    function _revertingBatch(bytes memory reason, bool revertFirst) internal view returns (ECall[] memory calls) {
        ECall[] memory t = _tokenCalls();
        calls = new ECall[](5);
        uint256 o = revertFirst ? 1 : 0;
        calls[o] = ECall(RECIPIENT, 1 ether, 1_000_000, "");
        calls[o + 1] = ECall(address(probe), PROBE_VALUE, 1_000_000, _observeData());
        calls[o + 2] = t[0];
        calls[o + 3] = t[1];
        calls[revertFirst ? 0 : 4] =
            ECall(address(reverter), 0, 1_000_000, abi.encodeCall(SpendReverter.fail, (reason)));
    }

    // SPEND 10; C.4 positive control: a batch with an ERC-20 approve and transfer moves exactly the signed tokens
    // to the sink and sets the signed allowance, so the comparisons made after every rejection can see these calls.
    function test_SPEND_10_tokenCallsTakeEffect() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("token-effects", k));
            ExternalSnap memory before = _externalSnap(a.addr, new address[](0));
            assertTrue(before.allowance != TOKEN_APPROVED, "setup: allowance already equals the approved amount");
            SpendOp memory op = _validTokenOp(a, cs[k]);
            _spendObservedOk(a, op);
            TokenEffects memory e = _assertTokenEffects(before, op.calls);
            assertEq(e.approvals, 1, "token: approve calls in the batch");
            assertEq(e.transfers, 1, "token: transfer calls in the batch");
            assertEq(_token().balanceOf(a.addr), before.accountTokens - TOKEN_SENT, "token: account balance");
            assertEq(_token().balanceOf(TOKEN_SINK), before.sinkTokens + TOKEN_SENT, "token: sink balance");
            assertEq(_token().allowance(a.addr, TOKEN_SPENDER), TOKEN_APPROVED, "token: allowance");
        }
    }

    // SPEND 10 (value accounting): several calls with values, one with data and no value; the account pays
    // exactly the signed values and each target receives its own.
    function test_SPEND_10_valueAccounting() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("values", k));
            ECall[] memory calls = new ECall[](4);
            calls[0] = ECall(RECIPIENT, 1 ether, 1_000_000, "");
            calls[1] = ECall(address(probe), 3 gwei, 1_000_000, _observeData());
            calls[2] = ECall(OTHER_ACCOUNT, 0, 1_000_000, hex"01");
            calls[3] = ECall(RECIPIENT, 2, 1_000_000, "");
            uint256 recipientBefore = RECIPIENT.balance;
            uint256 probeBefore = address(probe).balance;
            _spendOk(a, _spendOp(a, cs[k].i0, cs[k].i1, calls), 0);
            assertEq(RECIPIENT.balance, recipientBefore + 1 ether + 2, "recipient balance");
            assertEq(address(probe).balance, probeBefore + 3 gwei, "probe balance");
        }
    }

    // SPEND 10; (spend part): the same calldata with callvalue 0 and with callvalue > 0 gives the same digest,
    // the same Executed(d), the same state word and call effects; the value is credited on entry.
    function test_SPEND_10_callValueCredited_digestAndOutcomeUnchanged() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("call-value", k));
            SpendOp memory op = _spendOp(a, cs[k].i0, cs[k].i1, _twoValueCalls());
            uint256 snapshot = vm.snapshotState();
            _spendOk(a, op, 0);
            uint256 stateAfter = _state(a.addr);
            uint256 recipientAfter = RECIPIENT.balance;
            assertTrue(vm.revertToState(snapshot), "setup: snapshot not restored");
            _spendOk(a, op, CALL_VALUE);
            assertEq(_state(a.addr), stateAfter, "state word depends on callvalue");
            assertEq(RECIPIENT.balance, recipientAfter, "call effects depend on callvalue");
        }
    }

    function _twoValueCalls() internal view returns (ECall[] memory cs) {
        cs = new ECall[](2);
        cs[0] = ECall(RECIPIENT, 0.5 ether, 1_000_000, "");
        cs[1] = ECall(address(probe), PROBE_VALUE, 1_000_000, _observeData());
    }

    // SPEND 10; (credited on entry): an account with no balance pays the signed call value out of the
    // callvalue of the same transaction.
    function test_SPEND_10_callValueFundsTheCalls() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("credit-funds", k));
            vm.deal(a.addr, 0);
            uint256 recipientBefore = RECIPIENT.balance;
            _spendOk(a, _spendOp(a, cs[k].i0, cs[k].i1, CurveOps.oneCall(RECIPIENT, CALL_VALUE, "")), CALL_VALUE);
            assertEq(a.addr.balance, 0, "account balance after paying from the credit");
            assertEq(RECIPIENT.balance, recipientBefore + CALL_VALUE, "recipient balance");
        }
    }

    // N8-3 (spend reads only STATE_SLOT, counted as storage reads of the account); spec 5.5 (spend writes only
    // STATE_SLOT): a successful spend of every kind pair reads and writes STATE_SLOT only, and reads it first.
    function test_SPEND_10_readsAndWritesOnlyStateSlot() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("trace", k));
            SpendOp memory op = _validOp(a, cs[k]);
            _recordAccesses();
            _callOk(a.addr, 0, _spendCalldata(op));
            _assertOnlyStateSlotTouched(a.addr);
            (bytes32[] memory reads,) = _accountAccesses(a.addr);
            assertEq(reads[0], bytes32(STATE_SLOT), "first storage read is not STATE_SLOT");
        }
    }

    // N8-3 on rejected spends: a spend rejected at step 4 (BadConfig), 7 (Overflow) or 9 (BadAuth) reads STATE_SLOT
    // only and writes nothing.
    function test_SPEND_4_7_9_rejectedSpendReadsOnlyStateSlot() public {
        Case[] memory cs = _cases();
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("trace-rejected", k));
            SpendOp memory op = _validOp(a, cs[k]);
            bytes memory cd = _spendCalldata(op);
            SpendLayout memory l = CurveOps.spendLayout(op);
            _assertRejectedTrace(a.addr, CurveOps.xorByte(cd, l.opening.xAt, 0x01), errBadConfig());
            _assertRejectedTrace(a.addr, CurveOps.xorByte(cd, l.sig1.sAt - 1, 0x01), errBadAuth());
            _setNonce(a.addr, uint64(NONCE_MAX));
            _assertRejectedTrace(a.addr, _spendCalldata(_validOp(a, cs[k])), errOverflow());
        }
    }

    function _assertRejectedTrace(address account, bytes memory cd, bytes memory err) internal {
        _recordAccesses();
        _expectRevert(account, 0, cd, err);
        (bytes32[] memory reads, bytes32[] memory writes) = _accountAccesses(account);
        assertEq(writes.length, 0, "rejected spend wrote storage");
        assertGt(reads.length, 0, "rejected spend never read the state word");
        _assertSlotsOnly(reads, bytes32(STATE_SLOT), "rejected spend read outside STATE_SLOT");
    }

    // N8-3 behaviour (spec 5.3: ordinary curve spend does not read the anchor; no MODULE_* on the base branch): with
    // PQ_ROOT_SLOT and both module slots holding unrelated words, the spend succeeds and leaves them unchanged.
    function test_SPEND_10_ignoresPqRootAndModuleSlots() public {
        Case[] memory cs = _cases();
        bytes32 junk = keccak256("unrelated word");
        for (uint256 k = 0; k < cs.length; k++) {
            Acct memory a = _open(cs[k], _seed("ignores-root", k));
            _setPqRoot(a.addr, junk);
            vm.store(a.addr, bytes32(MODULE_SLOT), junk);
            vm.store(a.addr, bytes32(MODULE_HASH_SLOT), junk);
            _spendObservedOk(a, _validOp(a, cs[k]));
            assertEq(_pqRootStored(a.addr), junk, "PQ_ROOT_SLOT changed");
            assertEq(vm.load(a.addr, bytes32(MODULE_SLOT)), junk, "MODULE_SLOT changed");
            assertEq(vm.load(a.addr, bytes32(MODULE_HASH_SLOT)), junk, "MODULE_HASH_SLOT changed");
        }
    }
}

// =====================================================================================================================
// Two worlds with journaled births
// =====================================================================================================================

/// @notice Base of the spend tests across two chains (cross-chain scenarios use only
/// the qualified WorldSwap). The account is born by a journaled birth through GlauxEntry in each world that needs it
/// (WorldBirth, spec 5.8), never by copying account slots into the EVM. Every action carries its outcome oracle and
/// a projection oracle over the declared domain (plan C.4): the account (state word, PQ root, code, nonce, ETH), the
/// presenter, the ETH sink, and the token fixture (balances of the account and of the token sink, allowance of the
/// account to the token spender, and the raw slots behind them). The replay of a world re-checks both.
/// @dev The two worlds have distinct chain ids: WorldSwap.begin refuses equal ones. A rejection is a journaled action
/// whose projection oracle is the state before (only the presenter nonce moves, which the runner emulates), and its
/// state diff is checked for calls made before the rejection (`_assertNoApplicationCall`). Events are compared on
/// committed outcomes only: the runner records none for a reverted action, and the log recorder keeps the logs of
/// reverted frames, so no test asserts logs after a rollback. Only births with m = 0 are journaled here: a birth with
/// fingerprints waits for the post-quantum proof format.
abstract contract SpendWorldBase is CurveTokenWorld {
    uint8 internal constant WORLD_A = 0;
    uint8 internal constant WORLD_B = 1;
    uint64 internal constant CHAIN_A = 1001;
    uint64 internal constant CHAIN_B = 2002;
    uint64 internal constant BLOCK_A = 100;
    uint64 internal constant BLOCK_B = 200;
    /// @dev Sender and tx.origin of every action: an address without code that never pays (value 0, gas price 0).
    address internal constant PRESENTER = address(uint160(uint256(keccak256("glaux.test.spend.world.presenter"))));
    address internal constant WORLD_SINK = address(uint160(uint256(keccak256("glaux.test.spend.world.sink"))));
    uint256 internal constant WORLD_FUNDS = 100 ether;
    uint256 internal constant WORLD_PAY = 0.01 ether;
    /// @dev Gas limit of an account action: a block with three P-256 software verifications plus a spend fit.
    uint64 internal constant WORLD_GAS = 10_000_000;

    bytes32 internal constant APPROVAL_TOPIC = keccak256("Approval(address,address,uint256)");
    bytes32 internal constant TRANSFER_TOPIC = keccak256("Transfer(address,address,uint256)");

    /// @dev One session: the two worlds, their domain, the born account's model, its birth, and the raw token slots
    /// of the domain.
    struct Worlds {
        WorldSwap.Session s;
        WorldStateReader.Domain d;
        Acct a;
        WorldBirth.Birth w;
        bytes32 accountTokenSlot;
        bytes32 sinkTokenSlot;
        bytes32 allowanceSlot;
    }

    function setUp() public virtual override {
        super.setUp();
        WorldBirth.installChain();
        deployCodeTo(WorldBirth.ENTRY_ARTIFACT, abi.encode(WorldBirth.IMPL), WorldBirth.ENTRY);
    }

    // -------------------------------------------------------------------------------------------------- session

    /// @notice The birth form of keys derived from `seed`: salt 0, pqEpoch 0, zero PQ vector, both counters 0
    /// (spec 5.8, lines 1218-1221).
    function _bornSpec(bytes32 seed, uint8 n, uint8[4] memory kinds) internal pure returns (AccountSpec memory s) {
        s.n = n;
        for (uint256 j = 0; j < 4; j++) {
            s.kinds[j] = kinds[j];
            s.sks[j] = CurveModel.deriveKey(seed, j);
        }
    }

    /// @notice Opens two worlds over the account of `seed`, n and `kinds`, not yet born in either. The account is
    /// funded with ETH and tokens in the base. `unborn` are further accounts that an action may try to create.
    function _openWorlds(bytes32 seed, uint8 n, uint8[4] memory kinds, address[] memory unborn)
        internal
        returns (Worlds memory f)
    {
        AccountSpec memory sp = _bornSpec(seed, n, kinds);
        f.a = CurveModel.build(sp, IMPL);
        f.w = WorldBirth.fromCurveKeys(n, sp.kinds, sp.sks);
        assertEq(f.w.c, f.a.c, "fixture: birth commitment differs from the model");
        assertEq(f.w.account, f.a.addr, "fixture: birth account differs from the model");
        assertEq(f.a.pqRoot, bytes32(0), "fixture: the birth form has a PQ reserve");
        vm.deal(f.a.addr, WORLD_FUNDS);
        // The presenter and the sink exist in the base, so that the runner's nonce bump and the first payment change
        // only a nonce and a balance (an empty account reads codehash 0, an existing one keccak256("")).
        vm.deal(PRESENTER, WORLD_FUNDS);
        vm.deal(WORLD_SINK, WORLD_FUNDS);
        _fundTokens(f.a.addr);
        f.accountTokenSlot = _tokenSlot(abi.encodeCall(ICurveTokenFixture.balanceOf, (f.a.addr)));
        f.sinkTokenSlot = _tokenSlot(abi.encodeCall(ICurveTokenFixture.balanceOf, (TOKEN_SINK)));
        f.allowanceSlot = _tokenSlot(abi.encodeCall(ICurveTokenFixture.allowance, (f.a.addr, TOKEN_SPENDER)));
        f.d = _worldDomain(f, unborn);
        f.s = WorldSwap.begin(_ctx(WORLD_A), _ctx(WORLD_B), f.d);
    }

    /// @notice The birth domain of the account and of `unborn`, plus the ETH sink, the token holders and TOKEN with
    /// its three raw slots, and the token tables sorted by holder.
    function _worldDomain(Worlds memory f, address[] memory unborn)
        internal
        pure
        returns (WorldStateReader.Domain memory d)
    {
        address[] memory accts = new address[](unborn.length + 1);
        accts[0] = f.a.addr;
        for (uint256 i = 0; i < unborn.length; i++) {
            accts[i + 1] = unborn[i];
        }
        d = WorldBirth.birthDomain(accts, PRESENTER);
        bytes32[] memory none = new bytes32[](0);
        d = WorldBirth.withAccount(d, WORLD_SINK, none);
        d = WorldBirth.withAccount(d, TOKEN_SINK, none);
        d = WorldBirth.withAccount(d, TOKEN_SPENDER, none);
        bytes32[] memory ts = new bytes32[](3);
        ts[0] = f.accountTokenSlot;
        ts[1] = f.sinkTokenSlot;
        ts[2] = f.allowanceSlot;
        d = WorldBirth.withAccount(d, TOKEN, ts);
        bool accountFirst = uint160(f.a.addr) < uint160(TOKEN_SINK);
        d.tokenBalances = new WorldStateReader.TokenBalanceKey[](2);
        d.tokenBalances[0] = WorldStateReader.TokenBalanceKey(TOKEN, accountFirst ? f.a.addr : TOKEN_SINK);
        d.tokenBalances[1] = WorldStateReader.TokenBalanceKey(TOKEN, accountFirst ? TOKEN_SINK : f.a.addr);
        d.allowances = new WorldStateReader.AllowanceKey[](1);
        d.allowances[0] = WorldStateReader.AllowanceKey(TOKEN, f.a.addr, TOKEN_SPENDER);
    }

    /// @notice The single raw slot of TOKEN that the view call reads.
    function _tokenSlot(bytes memory viewCall) internal returns (bytes32 slot) {
        vm.record();
        (bool ok,) = TOKEN.staticcall(viewCall);
        (bytes32[] memory reads,) = vm.accesses(TOKEN);
        vm.stopRecord();
        assertTrue(ok, "fixture: token view call failed");
        assertGt(reads.length, 0, "fixture: token view call read no slot");
        slot = reads[0];
        for (uint256 i = 1; i < reads.length; i++) {
            assertEq(reads[i], slot, "fixture: token view call read two slots");
        }
    }

    function _ctx(uint8 world) internal pure returns (WorldActionRunner.Context memory) {
        if (world == WORLD_A) return WorldBirth.context(CHAIN_A, BLOCK_A, uint64(FIXTURE_TIMESTAMP));
        return WorldBirth.context(CHAIN_B, BLOCK_B, uint64(FIXTURE_TIMESTAMP));
    }

    function _chainOf(uint8 world) internal pure returns (uint256) {
        return world == WORLD_A ? CHAIN_A : CHAIN_B;
    }

    function _worldSeed(string memory tag) internal pure returns (bytes32) {
        return keccak256(abi.encode("glaux.test.spend.world", tag));
    }

    /// @notice Loads `world` and returns its projection.
    function _pre(Worlds memory f, uint8 world) internal returns (WorldStateReader.Projection memory) {
        WorldSwap.activate(f.s, world);
        return WorldSwap.project(f.s);
    }

    // ------------------------------------------------------------------------------------------------ births

    /// @notice Journals the birth of the account in `world`: the oracle of WorldBirth.birthAction (factory return,
    /// one Configured) and the projection of a birth.
    function _bear(Worlds memory f, uint8 world) internal {
        WorldStateReader.Projection memory p = _pre(f, world);
        _bornEffects(f.d, p, f.a.addr, f.a.c, f.a.pqRoot);
        _bumpOrigin(p, f.d);
        WorldActionRunner.Action memory act = WorldBirth.birthAction(f.w, _ctx(world), PRESENTER, PRESENTER);
        WorldBirth.expectPost(act, p);
        WorldSwap.applyAction(f.s, world, act);
        assertEq(_state(f.a.addr), WorldBirth.bornWord(f.a.c), "birth: state word");
    }

    /// @notice The effects of a birth on `p` (spec 5.8 step 8): the clone runtime at `account` with nonce 1,
    /// STATE_SLOT = withCommitment(ANCHORED, c), PQ_ROOT_SLOT = root, Nick's nonce + 1.
    function _bornEffects(
        WorldStateReader.Domain memory d,
        WorldStateReader.Projection memory p,
        address account,
        bytes32 c,
        bytes32 root
    ) internal pure {
        WorldStateReader.AccountView memory v = p.accounts[_idx(d, account)];
        bytes memory runtime = WorldBirth.cloneRuntime();
        v.codeHash = keccak256(runtime);
        v.codeSize = runtime.length;
        v.nonce = 1;
        _setSlot(p, d, account, bytes32(STATE_SLOT), bytes32(WorldBirth.bornWord(c)));
        _setSlot(p, d, account, bytes32(PQ_ROOT_SLOT), root);
        p.accounts[_idx(d, NICK)].nonce += 1;
    }

    // ------------------------------------------------------------------------------------------------ actions

    /// @notice An ACTION_CALL of PRESENTER to `to` with value 0 and gas WORLD_GAS; oracle set by the caller.
    function _action(uint8 world, address to, bytes memory data)
        internal
        pure
        returns (WorldActionRunner.Action memory a)
    {
        a = WorldBirth.callAction(_ctx(world), PRESENTER, PRESENTER, to, 0, data);
        a.gas = WORLD_GAS;
    }

    /// @notice Journals the accepted delivery `cd` to the account in `world`. `configs` are the commitments after each
    /// change of `cd`, in order; `spends` is true when `cd` ends with a spend of `_payment()`. Oracle: success, empty
    /// returndata, exactly `events`, and the projection with the new state word (and the payment effects).
    function _worldAccept(
        Worlds memory f,
        uint8 world,
        bytes memory cd,
        Vm.Log[] memory events,
        bytes32[] memory configs,
        bool spends
    ) internal {
        WorldStateReader.Projection memory p = _pre(f, world);
        uint256 st = _state(f.a.addr);
        for (uint256 i = 0; i < configs.length; i++) {
            st = CurveRef.stateAfterConfig(st, configs[i]);
        }
        if (spends) {
            st = CurveRef.stateAfterSpend(st);
            _payEffects(f, p);
        }
        _setSlot(p, f.d, f.a.addr, bytes32(STATE_SLOT), bytes32(st));
        _bumpOrigin(p, f.d);
        WorldActionRunner.Action memory act = _action(world, f.a.addr, cd);
        WorldBirth.expectOutcome(act, true, "", events);
        WorldBirth.expectPost(act, p);
        WorldSwap.applyAction(f.s, world, act);
        assertEq(_state(f.a.addr), st, "accepted: state word");
        assertEq(_flags(f.a.addr), ANCHORED | ROTATED, "accepted: flags (LOCK left on or UPGRADED set)");
    }

    /// @notice Journals the rejected delivery `cd` to the account in `world`: revert with exactly `err`, no event,
    /// the projection unchanged, and no application call before the rejection in the state diff.
    function _worldReject(Worlds memory f, uint8 world, bytes memory cd, bytes memory err) internal {
        WorldStateReader.Projection memory p = _pre(f, world);
        _bumpOrigin(p, f.d);
        WorldActionRunner.Action memory act = _action(world, f.a.addr, cd);
        WorldBirth.expectOutcome(act, false, err, new Vm.Log[](0));
        WorldBirth.expectPost(act, p);
        WorldActionRunner.Outcome memory o = WorldSwap.applyAction(f.s, world, act);
        _assertNoApplicationCall(o.accesses, f.a.addr);
    }

    /// @notice In the state diff of a rejected account call: no CALLCODE; exactly one clone's DELEGATECALL, to IMPL,
    /// whose accessor is the clone's caller (DELEGATE-ACCESSOR-1); the core delegations (one jump to R, R's
    /// initHash() read) and the calls of R and C have the shape of `CoreFrames.checkOperation` (spec §5.1, lines
    /// 1365-1366, 1372-1388, 1410-1415, 1421-1422; C: lines 1262-1263); from the account frame a STATICCALL only to
    /// the precompiles 0x01-0x11, 0x100 or P256_SOFT, and a CALL only to 0x01, 0x100 or P256_SOFT. No line of the
    /// spec or plan fixes STATICCALL for 0x01, 0x100 and P256_SOFT there, so a CALL to them is admitted.
    /// SLH_VERIFIER is reached by C only, by STATICCALL (spec §5.1, line 1360; lines 1262-1263).
    function _assertNoApplicationCall(VmSafe.AccountAccess[] memory acc, address account) internal pure {
        _assertNoApplicationCall(acc, account, PRESENTER, 1);
    }

    /// @notice Checks account calls and clone delegations for the expected caller and number of entries.
    function _assertNoApplicationCall(
        VmSafe.AccountAccess[] memory acc,
        address account,
        address delegateCaller,
        uint256 expectedDelegates
    ) internal pure {
        uint256 delegates;
        CoreFrames.Frames memory core = CoreFrames.frames(acc, account);
        for (uint256 i = 0; i < acc.length; i++) {
            VmSafe.AccountAccess memory x = acc[i];
            assertTrue(x.kind != VmSafe.AccountAccessKind.CallCode, "rejected: CALLCODE");
            if (x.kind == VmSafe.AccountAccessKind.DelegateCall) {
                // The jump of I to R and the delegation serving R's initHash() read are inside the core: CoreFrames
                // proves their shape below (spec §5.1, lines 1365-1366 and 1421-1422).
                if (CoreFrames.isCoreDelegation(core, acc, i)) continue;
                assertEq(x.account, IMPL, "rejected: unexpected delegation");
                assertEq(x.accessor, delegateCaller, "rejected: delegate caller");
                delegates++;
                continue;
            }
            if (x.accessor != account || !CoreFrames.byAccountFrame(core, i)) continue;
            uint160 t = uint160(x.account);
            if (x.kind == VmSafe.AccountAccessKind.StaticCall) {
                bool verifier = (t >= 1 && t <= 0x11) || t == 0x100 || x.account == P256_SOFT;
                assertTrue(verifier, "rejected: static call before authorization");
            } else if (x.kind == VmSafe.AccountAccessKind.Call) {
                assertTrue(t == 1 || t == 0x100 || x.account == P256_SOFT, "rejected: call before authorization");
            }
        }
        // R and C: closed call lists, one jump per operation, for the closed list only (spec §5.1, lines 1372-1388,
        // 1410-1415; C: lines 1262-1263).
        if (expectedDelegates != 0) CoreFrames.checkOperation(acc, core);
        assertEq(delegates, expectedDelegates, "rejected: delegate count");
    }

    // ------------------------------------------------------------------------------------------- operations

    /// @notice The payment batch: WORLD_PAY wei to WORLD_SINK, then the ERC-20 approve and transfer (plan C.4).
    function _payment() internal pure returns (ECall[] memory) {
        return _withTokenCalls(CurveOps.oneCall(WORLD_SINK, WORLD_PAY, ""));
    }

    /// @notice A spend of `_payment()` by slots i0 < i1 of model `m`, for `nonce` and the chain id of `world`.
    function _spendFor(Acct memory m, uint8 i0, uint8 i1, uint64 nonce, uint8 world)
        internal
        pure
        returns (SpendOp memory)
    {
        return CurveOps.spend(m, i0, i1, DEFAULT_VALID_UNTIL, _payment(), nonce, _chainOf(world));
    }

    /// @notice SEL_UPDATE_SPEND || k || blocks || body of the spend `sp` (spec 5.6, line 1134).
    function _updateAndSpend(EUpdate[] memory blocks, SpendOp memory sp) internal pure returns (bytes memory) {
        return GlauxEncoder.opUpdateSpend(
            blocks, GlauxEncoder.spendBody(sp.validUntil, sp.opening, sp.sig0, sp.sig1, sp.calls)
        );
    }

    function _blocks(ConfigOp memory x) internal pure returns (EUpdate[] memory b) {
        b = new EUpdate[](1);
        b[0] = x.u;
    }

    function _blocks(ConfigOp memory x, ConfigOp memory y) internal pure returns (EUpdate[] memory b) {
        b = new EUpdate[](2);
        b[0] = x.u;
        b[1] = y.u;
    }

    function _configs() internal pure returns (bytes32[] memory) {
        return new bytes32[](0);
    }

    function _configs(bytes32 c0) internal pure returns (bytes32[] memory cs) {
        cs = new bytes32[](1);
        cs[0] = c0;
    }

    function _configs(bytes32 c0, bytes32 c1) internal pure returns (bytes32[] memory cs) {
        cs = new bytes32[](2);
        cs[0] = c0;
        cs[1] = c1;
    }

    // ------------------------------------------------------------------------------------------------- events

    /// @notice KeyChanged(updateNonce, op, index, subject, newSalt) of `op`, emitted by `account` (spec 7.10).
    function _keyChangedLog(address account, ConfigOp memory op) internal pure returns (Vm.Log memory) {
        bytes32[] memory t = new bytes32[](1);
        t[0] = KeyChanged.selector;
        return VmSafe.Log(t, abi.encode(op.updateNonce, op.u.op, op.u.index, op.subject, op.u.newSalt), account);
    }

    function _configLogs(address account, ConfigOp memory op) internal pure returns (Vm.Log[] memory out) {
        bool emitsDiscover = op.u.op == GlauxEncoder.REPLACE || op.u.op == GlauxEncoder.ADD;
        out = new Vm.Log[](emitsDiscover ? 2 : 1);
        out[0] = _keyChangedLog(account, op);
        if (emitsDiscover) {
            out[1] = WorldBirth.discoverLog(account, op.subject);
        }
    }

    function _concatLogs(Vm.Log[] memory a, Vm.Log[] memory b) internal pure returns (Vm.Log[] memory out) {
        out = new Vm.Log[](a.length + b.length);
        for (uint256 i = 0; i < a.length; i++) {
            out[i] = a[i];
        }
        for (uint256 i = 0; i < b.length; i++) {
            out[a.length + i] = b[i];
        }
    }

    function _birthLogs(WorldBirth.Birth memory w) internal pure returns (Vm.Log[] memory out) {
        out = new Vm.Log[](1 + w.n);
        out[0] = WorldBirth.configuredLog(w);
        for (uint256 j = 0; j < w.n; j++) {
            out[1 + j] = WorldBirth.discoverLog(w.account, w.slotHashes[j]);
        }
    }

    function _noLogs() internal pure returns (Vm.Log[] memory) {
        return new Vm.Log[](0);
    }

    function _logs(Vm.Log memory l) internal pure returns (Vm.Log[] memory out) {
        out = new Vm.Log[](1);
        out[0] = l;
    }

    /// @notice `head`, then the events of `_payment()` run by `account` (Approval, Transfer of the token fixture) and
    /// the anonymous Executed(d) LOG1 of the account (spec 7.1: emitted after the calls).
    function _payLogs(Vm.Log[] memory head, address account, bytes32 d) internal pure returns (Vm.Log[] memory out) {
        out = new Vm.Log[](head.length + 3);
        for (uint256 i = 0; i < head.length; i++) {
            out[i] = head[i];
        }
        out[head.length] = _tokenLog(APPROVAL_TOPIC, account, TOKEN_SPENDER, TOKEN_APPROVED);
        out[head.length + 1] = _tokenLog(TRANSFER_TOPIC, account, TOKEN_SINK, TOKEN_SENT);
        bytes32[] memory t = new bytes32[](1);
        t[0] = d;
        out[head.length + 2] = VmSafe.Log(t, "", account);
    }

    function _tokenLog(bytes32 topic, address from, address to, uint256 amount) internal pure returns (Vm.Log memory) {
        bytes32[] memory t = new bytes32[](3);
        t[0] = topic;
        t[1] = bytes32(uint256(uint160(from)));
        t[2] = bytes32(uint256(uint160(to)));
        return VmSafe.Log(t, abi.encode(amount), TOKEN);
    }

    // --------------------------------------------------------------------------------------------- projection

    function _idx(WorldStateReader.Domain memory d, address a) internal pure returns (uint256) {
        for (uint256 i = 0; i < d.accounts.length; i++) {
            if (d.accounts[i].account == a) return i;
        }
        revert("test: address not in the domain");
    }

    function _setSlot(
        WorldStateReader.Projection memory p,
        WorldStateReader.Domain memory d,
        address a,
        bytes32 slot,
        bytes32 value
    ) internal pure {
        uint256 i = _idx(d, a);
        bytes32[] memory slots = d.accounts[i].slots;
        for (uint256 j = 0; j < slots.length; j++) {
            if (slots[j] == slot) {
                p.accounts[i].values[j] = value;
                return;
            }
        }
        revert("test: slot not in the domain");
    }

    function _bumpOrigin(WorldStateReader.Projection memory p, WorldStateReader.Domain memory d) internal pure {
        p.accounts[_idx(d, PRESENTER)].nonce += 1;
    }

    function _tokenKey(WorldStateReader.Domain memory d, address holder) internal pure returns (uint256) {
        for (uint256 k = 0; k < d.tokenBalances.length; k++) {
            if (d.tokenBalances[k].holder == holder) return k;
        }
        revert("test: holder not in the token table");
    }

    /// @notice The effects of `_payment()` on `p`: WORLD_PAY from the account to WORLD_SINK, TOKEN_SENT tokens from
    /// the account to TOKEN_SINK, the allowance to TOKEN_SPENDER set to TOKEN_APPROVED, raw slots included.
    function _payEffects(Worlds memory f, WorldStateReader.Projection memory p) internal pure {
        p.accounts[_idx(f.d, f.a.addr)].balance -= WORLD_PAY;
        p.accounts[_idx(f.d, WORLD_SINK)].balance += WORLD_PAY;
        uint256 ka = _tokenKey(f.d, f.a.addr);
        uint256 ks = _tokenKey(f.d, TOKEN_SINK);
        p.tokenBalances[ka] -= TOKEN_SENT;
        p.tokenBalances[ks] += TOKEN_SENT;
        p.allowances[0] = TOKEN_APPROVED;
        _setSlot(p, f.d, TOKEN, f.accountTokenSlot, bytes32(p.tokenBalances[ka]));
        _setSlot(p, f.d, TOKEN, f.sinkTokenSlot, bytes32(p.tokenBalances[ks]));
        _setSlot(p, f.d, TOKEN, f.allowanceSlot, bytes32(TOKEN_APPROVED));
    }
}

/// @notice SPEND and initialize steps that need two worlds or a real birth: the same spend on a second world, and
/// the birth-opening part of V-08 with the first spend in the same transaction.
contract SpendWorldStepsTest is SpendWorldBase {
    // SPEND 9; PD-10; spec 5.7 (lines 1157-1159: the domain carries the chain id; isolation needs distinct chain
    // ids): the same account born in both worlds, same configuration and nonce, so a spend signed for one chain id
    // differs from its twin only in the chain id of the digest. Steps 1-8 pass in the other world and step 9 fails;
    // applying it in its own world leaves the other world unchanged, and the twin of the other world is still
    // accepted there. Kinds 1 and 4 sign on A, kinds 2 and 3 on B. The replay on A after the nonce moved is BadAuth.
    // A variant with one chain id for both worlds is not written (see SpendAuthStepsTest, chainIdReadAtExecution).
    function test_SPEND_9_badAuth_sameSpendOnSecondWorld() public {
        Worlds memory f = _openWorlds(_worldSeed("second-world"), 4, [uint8(1), 2, 3, 4], new address[](0));
        _bear(f, WORLD_A);
        _bear(f, WORLD_B);
        SpendOp memory onA = _spendFor(f.a, 0, 3, 0, WORLD_A);
        SpendOp memory onB = _spendFor(f.a, 1, 2, 0, WORLD_B);

        _worldReject(f, WORLD_B, _spendCalldata(onA), errBadAuth());
        _worldReject(f, WORLD_A, _spendCalldata(onB), errBadAuth());
        _worldAccept(f, WORLD_A, _spendCalldata(onA), _payLogs(_noLogs(), f.a.addr, onA.digest), _configs(), true);
        _worldReject(f, WORLD_B, _spendCalldata(onA), errBadAuth());
        _worldAccept(f, WORLD_B, _spendCalldata(onB), _payLogs(_noLogs(), f.a.addr, onB.digest), _configs(), true);
        _worldReject(f, WORLD_A, _spendCalldata(onA), errBadAuth());

        assertEq(f.s.journals[WORLD_A].length, 4, "journal A");
        assertEq(f.s.journals[WORLD_B].length, 4, "journal B");
        WorldSwap.activate(f.s, WORLD_A);
        assertEq(_nonce(f.a.addr), 1, "A: one spend applied");
        WorldSwap.activate(f.s, WORLD_B);
        assertEq(_nonce(f.a.addr), 1, "B: one spend applied");
    }

    // Initialize step 5 (spec 5.8, line 1256: for kind 3/4 a non-zero address, else BadConfig, before slotHash and
    // before every proof of step 6); V-08, birth part, spend side. A birth opening with the null address in slot j
    // (kind 3 and kind 4, slot 0 and slot 2 of n = 3) commits that address, so c and the clone address are
    // consistent and the Entry grammar passes. Through GlauxEntry the birth is followed in the same call by a first
    // spend (accountCallData = SEL_SPEND) that reveals the null slot with r = s = 0, the signature for which
    // ecrecover gives address(0). Each world refuses it with BadConfig, also when the null slot's birth proof is
    // r = s = 0 or a real signature of another key; Entry bubbles the revert, so the clone creation, the payment
    // and the token calls are undone (projection unchanged) and the account never calls the sink or the token. In
    // world B the null births are also refused without a spend. Controls: the same keys with a real key in the
    // tested slot are born with the first spend in the same call on A, and by a journaled birth then a spend on B.
    function test_INIT_5_badConfig_V08_nullSlotBirthAndFirstSpendInEachWorld() public {
        bytes32 seed = _worldSeed("null-slot");
        Acct[4] memory nulls;
        address[] memory unborn = new address[](4);
        for (uint256 v = 0; v < 4; v++) {
            nulls[v] = _nullModel(seed, v);
            unborn[v] = nulls[v].addr;
        }
        Worlds memory f = _openWorlds(seed, 3, [uint8(4), 1, 3, 0], unborn);

        uint256 refused;
        for (uint256 v = 0; v < 4; v++) {
            for (uint256 zeroProof = 0; zeroProof < 2; zeroProof++) {
                _refuseNullBirth(f, WORLD_A, nulls[v], _nullSlotOf(v), zeroProof == 1, true);
                refused++;
            }
            _refuseNullBirth(f, WORLD_B, nulls[v], _nullSlotOf(v), true, false);
            refused++;
        }
        assertEq(refused, 12, "null-slot births refused");

        _bornWithFirstSpend(f, WORLD_A);
        _bear(f, WORLD_B);
        SpendOp memory sp = _spendFor(f.a, 0, 2, 0, WORLD_B);
        _worldAccept(f, WORLD_B, _spendCalldata(sp), _payLogs(_noLogs(), f.a.addr, sp.digest), _configs(), true);
    }

    /// @dev Slot of the null address in variant v: slot 0 for v = 0, 1 and slot 2 for v = 2, 3.
    function _nullSlotOf(uint256 v) internal pure returns (uint8) {
        return v < 2 ? 0 : 2;
    }

    /// @dev The model of variant v: the control keys and kinds [4, 1, 3] with the null address of kind 3 (v even) or
    /// kind 4 (v odd) in slot `_nullSlotOf(v)`; salt 0, no reserve, the clone address of its own c. The secret of the
    /// null slot is kept: its signature is a real signature by a key whose address is not zero.
    function _nullModel(bytes32 seed, uint256 v) internal pure returns (Acct memory m) {
        uint8 j = _nullSlotOf(v);
        m = CurveModel.build(_bornSpec(seed, 3, [uint8(4), 1, 3, 0]), IMPL);
        m.kinds[j] = v % 2 == 0 ? KIND_SECP256K1_RAW : KIND_SECP256K1_EIP712;
        m.keys[j] = abi.encodePacked(address(0));
        m.slotHashes[j] = GlauxRef.slotHash(m.kinds[j], m.keys[j]);
        CurveModel.recommit(m);
        m.addr = CurveRef.accountAddress(m.c, IMPL);
    }

    /// @dev The birth of the null model `m`: HashOpening, then per slot kind || key || proof over the birth digest of
    /// that slot; the null slot's proof is r = s = 0 when `zeroProof`, else the signature of its kept secret.
    function _nullBirth(Acct memory m, uint8 j, bool zeroProof) internal pure returns (WorldBirth.Birth memory w) {
        w.entry = WorldBirth.ENTRY;
        w.n = m.n;
        for (uint256 i = 0; i < m.n; i++) {
            w.slotHashes[i] = m.slotHashes[i];
        }
        w.c = WorldBirth.commitmentOf(w);
        require(w.c == m.c, "fixture: null birth commitment");
        w.account = WorldBirth.accountOf(w.c);
        require(w.account == m.addr, "fixture: null birth account");
        bytes memory seg = WorldBirth.hashOpening(w);
        for (uint256 i = 0; i < m.n; i++) {
            ESig memory sig = WorldBirth.signBirth(m.kinds[i], m.sks[i], w.account, w.c, uint8(i), m.slotHashes[i]);
            if (i == j && zeroProof) sig = ESig(m.kinds[i], "", "", bytes32(0), bytes32(0));
            seg = abi.encodePacked(seg, m.kinds[i], m.keys[i], GlauxEncoder.curveSig(sig));
        }
        w.segment = seg;
        w.data = WorldBirth.entryData(w.c, seg);
    }

    /// @dev A spend by the null model that reveals the null slot j and another slot, signed for `world`; the null
    /// slot's signature is r = s = 0 (ecrecover gives address(0)).
    function _nullSpend(Acct memory m, uint8 j, uint8 world) internal pure returns (bytes memory) {
        // j == 0: slots 0 and 1, the null slot first; j == 2: slots 1 and 2, the null slot second.
        SpendOp memory sp = j == 0 ? _spendFor(m, 0, 1, 0, world) : _spendFor(m, 1, 2, 0, world);
        ESig memory zero = ESig(m.kinds[j], "", "", bytes32(0), bytes32(0));
        if (j == 0) sp.sig0 = zero;
        else sp.sig1 = zero;
        return _spendCalldata(sp);
    }

    /// @dev Journals the refused birth of `m` in `world`: through GlauxEntry with the first spend as accountCallData
    /// when `withSpend`, else the plain birth. Oracle: BadConfig, no event, projection unchanged; the null account
    /// never calls the sink or the token.
    function _refuseNullBirth(Worlds memory f, uint8 world, Acct memory m, uint8 j, bool zeroProof, bool withSpend)
        internal
    {
        WorldBirth.Birth memory w = _nullBirth(m, j, zeroProof);
        bytes memory data = withSpend ? bytes.concat(w.data, _nullSpend(m, j, world)) : w.data;
        WorldStateReader.Projection memory p = _pre(f, world);
        _bumpOrigin(p, f.d);
        WorldActionRunner.Action memory act = _action(world, WorldBirth.ENTRY, data);
        act.gas = WorldBirth.BIRTH_GAS;
        WorldBirth.expectOutcome(act, false, errBadConfig(), new Vm.Log[](0));
        WorldBirth.expectPost(act, p);
        WorldActionRunner.Outcome memory o = WorldSwap.applyAction(f.s, world, act);
        assertEq(m.addr.code.length, 0, "refused birth: clone kept");
        // Entry calls state(), then initialize(); both delegate to IMPL and have Entry as their caller.
        _assertNoApplicationCall(o.accesses, m.addr, WorldBirth.ENTRY, 2);
    }

    /// @dev Control: the birth of the account with the first spend as accountCallData in one Entry call. Entry
    /// returns the account's returndata unchanged (spec 5.8, lines 1323-1324; empty for a spend). Events: Configured,
    /// then the payment events and Executed. Projection: the birth, the payment, state word born + 1.
    function _bornWithFirstSpend(Worlds memory f, uint8 world) internal {
        SpendOp memory sp = _spendFor(f.a, 0, 1, 0, world);
        WorldStateReader.Projection memory p = _pre(f, world);
        _bornEffects(f.d, p, f.a.addr, f.a.c, f.a.pqRoot);
        _payEffects(f, p);
        uint256 st = CurveRef.stateAfterSpend(WorldBirth.bornWord(f.a.c));
        _setSlot(p, f.d, f.a.addr, bytes32(STATE_SLOT), bytes32(st));
        _bumpOrigin(p, f.d);
        WorldActionRunner.Action memory act =
            _action(world, WorldBirth.ENTRY, bytes.concat(f.w.data, _spendCalldata(sp)));
        act.gas = WorldBirth.BIRTH_GAS;
        WorldBirth.expectOutcome(act, true, "", _payLogs(_birthLogs(f.w), f.a.addr, sp.digest));
        WorldBirth.expectPost(act, p);
        WorldSwap.applyAction(f.s, world, act);
        assertEq(_state(f.a.addr), st, "born with first spend: state word");
    }
}
