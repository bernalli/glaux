// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {INonceManager} from "account-abstraction/interfaces/INonceManager.sol";
import {IStakeManager} from "account-abstraction/interfaces/IStakeManager.sol";
import {ENTRYPOINT} from "../../src/lib/GlauxConstants.sol";
import {Expect} from "../lib/Expect.sol";
import {WorldSwap} from "../base/WorldSwap.sol";
import {WorldStateReader} from "../base/WorldStateReader.sol";
import {WorldActionRunner} from "../base/WorldActionRunner.sol";
import {WorldChild, WorldSentinel, WorldSentinelFactory, WorldLogger, WorldRecorder} from "./WorldTargets.sol";
import {WorldQualificationBase, IWorldErc20} from "./WorldQualificationBase.sol";

/// @notice Qualification of the world tool (WorldSwap, WorldStateReader, WorldActionRunner) before any consumer
/// uses it: isolation of the full external state, restore of an address outside every account slot, per-world
/// context, journal sealing and every not-well-formed input with its exact cause.
/// @dev Negatives use the `try` forms and compare the exact cause bytes; a few static guards are also checked through
/// the reverting form with Expect.expectRevertExact. Each negative changes one field of a valid input and names the
/// documented check step it reaches. "Mutant:" names the guard mutation that the negative qualifies.
contract WorldSwapQualificationTest is WorldQualificationBase {
    uint8 internal constant NONE = type(uint8).max;
    uint256 internal constant POS_NEW = type(uint256).max;
    uint256 internal constant POS_INITIAL_0 = type(uint256).max - 2;
    uint256 internal constant POS_INITIAL_1 = type(uint256).max - 1;

    /// @notice Expected external state of one world in the isolation proof.
    struct Model {
        uint64 accountNonce;
        uint256 accountBalance;
        uint256 recipientBalance;
        uint256 entryPointBalance;
        uint256 epNonce;
        uint256 deposit;
        uint256 allowance;
    }

    /// @notice The four effects of the isolation proof, with the values one world uses.
    struct Script {
        uint256 increments;
        uint256 deposit;
        uint256 allowance;
        uint256 transfer;
    }

    // ===============================================================================================================
    // Reverting-form entry points (called only through Expect.expectRevertExact)
    // ===============================================================================================================

    function h_begin(
        WorldActionRunner.Context memory a,
        WorldActionRunner.Context memory b,
        WorldStateReader.Domain memory d
    ) external {
        WorldSwap.begin(a, b, d);
    }

    function h_activate(WorldSwap.Session memory s, uint8 world) external {
        WorldSwap.activate(s, world);
    }

    function h_applyAction(WorldSwap.Session memory s, uint8 world, WorldActionRunner.Action memory a) external {
        WorldSwap.applyAction(s, world, a);
    }

    /// @notice Begins a session and applies one action with gas limit `gas`, all inside this frame, whose own gas is
    /// limited by the caller. Snapshot and restore run at the same call depth.
    function h_gasScenario(uint64 gas) external returns (bytes memory cause, uint256 journalLength) {
        WorldSwap.Session memory s = WorldSwap.begin(_ctx(0), _ctx(1), _domain());
        WorldActionRunner.Action memory a = _transferAction(0, RECIPIENT, 1);
        a.gas = gas;
        (, cause) = WorldSwap.tryApplyAction(s, 0, a);
        journalLength = s.journals[0].length;
    }

    function h_project(WorldSwap.Session memory s) external view returns (WorldStateReader.Projection memory) {
        return WorldSwap.project(s);
    }

    function h_assertEqual(WorldStateReader.Projection memory got, WorldStateReader.Projection memory want)
        external
        pure
    {
        WorldStateReader.assertEqual(got, want);
    }

    // ===============================================================================================================
    // Mandatory proofs
    // ===============================================================================================================

    /// @notice Two worlds from identical bases; A consumes an EntryPoint nonce, deposits ETH, changes an allowance
    /// and sends ETH; B sees its own initial values, then changes the same objects with other values; every switch
    /// restores the exact state of the loaded world, A→B→A and B→A→B. The prank of the account by the runner
    /// qualifies isolation only, not any glaux authorisation.
    function test_worlds_independent_external_state() public {
        (WorldSwap.Session memory s, WorldStateReader.Domain memory d, WorldStateReader.Projection memory base) =
            _open();
        Model memory mA = _baseModel();
        Model memory mB = _baseModel();

        WorldSwap.activate(s, 0);
        _assertModel(s, d, base, 0, mA);
        WorldSwap.activate(s, 1);
        _assertModel(s, d, base, 1, mB);

        _runScript(s, d, base, 0, mA, Script({increments: 1, deposit: 1 ether, allowance: 111, transfer: 0.25 ether}));
        _assertModel(s, d, base, 0, mA);
        WorldSwap.activate(s, 1);
        _assertModel(s, d, base, 1, mB);

        _runScript(s, d, base, 1, mB, Script({increments: 2, deposit: 2 ether, allowance: 222, transfer: 0.5 ether}));
        _assertModel(s, d, base, 1, mB);

        // A→B→A
        WorldSwap.activate(s, 0);
        _assertModel(s, d, base, 0, mA);
        WorldSwap.activate(s, 1);
        _assertModel(s, d, base, 1, mB);
        WorldSwap.activate(s, 0);
        _assertModel(s, d, base, 0, mA);

        // B→A→B
        WorldSwap.activate(s, 1);
        _assertModel(s, d, base, 1, mB);
        WorldSwap.activate(s, 0);
        _assertModel(s, d, base, 0, mA);
        WorldSwap.activate(s, 1);
        _assertModel(s, d, base, 1, mB);

        assertEq(s.journals[0].length, 4, "journal A");
        assertEq(s.journals[1].length, 5, "journal B");
    }

    /// @notice A changes storage, code, balance and EVM nonce of a sentinel address with real calls (CREATE2 with
    /// value and a constructor write, then a write and a CREATE by the sentinel). B never sees it; A gets it back
    /// exactly. The sentinel is only declared in the comparison domain: a restore of listed slots would miss its code
    /// and nonce.
    function test_worlds_restore_unlisted_sentinel() public {
        (WorldSwap.Session memory s, WorldStateReader.Domain memory d, WorldStateReader.Projection memory base) =
            _open();
        address sentinel = _sentinel();

        WorldActionRunner.Action memory a = _call(
            0, FACTORY, SENTINEL_VALUE, abi.encodeCall(WorldSentinelFactory.deploy, (SENTINEL_SALT, SENTINEL_MARK))
        );
        _expect(a, true, abi.encode(sentinel), _noLogs());
        _expectPost(a, _sentinelStage(d, base, 1));
        _applyOk(s, 0, a);

        a = _call(0, sentinel, 0, abi.encodeCall(WorldSentinel.spawn, ()));
        _expect(a, true, abi.encode(_sentinelChild()), _noLogs());
        _expectPost(a, _sentinelStage(d, base, 2));
        _applyOk(s, 0, a);
        _assertSentinel(sentinel, true);

        // A→B→A
        WorldSwap.activate(s, 1);
        _assertProjection(WorldSwap.project(s), _at(base, 1), "B while A holds the sentinel");
        _assertSentinel(sentinel, false);
        WorldSwap.activate(s, 0);
        _assertProjection(WorldSwap.project(s), _sentinelStage(d, base, 2), "A restored");
        _assertSentinel(sentinel, true);

        // B→A→B
        WorldSwap.activate(s, 1);
        _assertProjection(WorldSwap.project(s), _at(base, 1), "B again");
        _assertSentinel(sentinel, false);
        WorldSwap.activate(s, 0);
        _assertProjection(WorldSwap.project(s), _sentinelStage(d, base, 2), "A again");
        WorldSwap.activate(s, 1);
        _assertProjection(WorldSwap.project(s), _at(base, 1), "B last");
        _assertSentinel(sentinel, false);
    }

    // ===============================================================================================================
    // Mechanism positives
    // ===============================================================================================================

    /// @notice begin opens on the canonical EntryPoint and SenderCreator, deep-copies its inputs, binds the session
    /// tag to them and starts with no world loaded and two empty journals.
    function test_worlds_begin_opensOnCanonicalFixture() public {
        assertEq(vm.computeCreateAddress(ENTRYPOINT, 1), SENDER_CREATOR, "SenderCreator formula");
        assertEq(vm.computeCreateAddress(ENTRYPOINT, 0), NONCANONICAL_SENDER_CREATOR, "nonce-0 formula");
        assertEq(WorldStateReader.SENDER_CREATOR, SENDER_CREATOR, "reader SenderCreator");
        assertEq(WorldStateReader.NONCANONICAL_SENDER_CREATOR, NONCANONICAL_SENDER_CREATOR, "reader nonce-0 address");
        assertGt(ENTRYPOINT.code.length, 0, "EntryPoint installed");

        WorldStateReader.Domain memory d = _domain();
        WorldStateReader.Projection memory base = _view(d);
        WorldActionRunner.Context memory a = _ctx(0);
        WorldActionRunner.Context memory b = _ctx(1);
        (WorldSwap.Session memory s, bytes memory cause) = WorldSwap.tryBegin(a, b, d);

        assertEq(cause, "", "begin cause");
        assertTrue(s.open, "open");
        assertEq(s.active, NONE, "no world loaded");
        assertEq(s.journals[0].length, 0, "journal A empty");
        assertEq(s.journals[1].length, 0, "journal B empty");
        assertEq(abi.encode(s.initial[0]), abi.encode(a), "initial A");
        assertEq(abi.encode(s.initial[1]), abi.encode(b), "initial B");
        assertEq(abi.encode(s.domain), abi.encode(d), "domain");
        assertEq(s.sessionTag, keccak256(abi.encode(a, b, d)), "session tag");

        WorldSwap.activate(s, 0);
        _assertProjection(WorldSwap.project(s), _at(base, 0), "A at base");
    }

    /// @notice Edits of the inputs of begin and of an applied action after the call never reach the session: the
    /// journal holds its own encoding and the replay still matches.
    function test_worlds_journal_deep_copy() public {
        WorldStateReader.Domain memory d = _domain();
        WorldStateReader.Projection memory base = _view(d);
        WorldStateReader.Domain memory dIn = _domain();
        WorldActionRunner.Context memory ctxA = _ctx(0);
        WorldActionRunner.Context memory ctxB = _ctx(1);
        WorldSwap.Session memory s = WorldSwap.begin(ctxA, ctxB, dIn);
        ctxA.timestamp = 7;
        ctxB.timestamp = 9;
        dIn.epDeposits[0] = STRANGER;
        dIn.accounts[_accountIndex(d, RECIPIENT)].account = STRANGER;
        assertEq(abi.encode(s.domain), abi.encode(d), "domain copied at begin");

        WorldActionRunner.Action memory a = _approveAction(0, SPENDER, 77);
        WorldStateReader.Projection memory post = _approvePost(d, base, 77);
        _expectPost(a, post);
        bytes memory recorded = _encode(a);
        _applyOk(s, 0, a);

        a.data[a.data.length - 1] = bytes1(uint8(a.data[a.data.length - 1]) ^ 1);
        a.ctx.chainId = CHAIN_B;
        a.expected.returndata = abi.encode(false);
        a.expected.events[0].data = abi.encode(uint256(1));
        assertEq(s.journals[0][0].encodedAction, recorded, "journal keeps the encoding taken at apply");

        WorldSwap.activate(s, 1);
        assertEq(block.timestamp, _ctx(1).timestamp, "B context is the one given to begin");
        assertEq(s.initial[1].timestamp, _ctx(1).timestamp, "initial B copied");
        _assertProjection(WorldSwap.project(s), _at(base, 1), "B");

        WorldSwap.activate(s, 0);
        assertEq(s.initial[0].timestamp, _ctx(0).timestamp, "initial A copied");
        _assertProjection(WorldSwap.project(s), post, "A replayed from the journal copy");
    }

    /// @notice Every record is sealed from the documented formulas: tag, index, chain link, encoding, action hash,
    /// outcome hash, projection hash and link.
    function test_worlds_journal_records_sealed() public {
        (WorldSwap.Session memory s, WorldStateReader.Domain memory d, WorldStateReader.Projection memory base) =
            _open();
        assertEq(s.sessionTag, keccak256(abi.encode(_ctx(0), _ctx(1), d)), "session tag");

        WorldActionRunner.Action memory a0 = _transferAction(0, RECIPIENT, 1 ether);
        WorldStateReader.Projection memory post0 = _at(base, 0);
        _addNonce(post0, d, ACCOUNT, 1);
        _subBalance(post0, d, ACCOUNT, 1 ether);
        _addBalance(post0, d, RECIPIENT, 1 ether);
        _expectPost(a0, post0);
        _applyOk(s, 0, a0);

        WorldActionRunner.Action memory a1 = _approveAction(0, SPENDER, 5);
        WorldStateReader.Projection memory post1 = abi.decode(abi.encode(post0), (WorldStateReader.Projection));
        _addNonce(post1, d, ACCOUNT, 1);
        _patchSlot(post1, d, TOKEN, allowanceSlotAccountSpender, bytes32(uint256(5)));
        _patchAllowance(post1, d, ACCOUNT, SPENDER, 5);
        _expectPost(a1, post1);
        _applyOk(s, 0, a1);

        bytes32 tag = keccak256(abi.encode(WORLD_TAG_DOMAIN, s.sessionTag, uint8(0), CHAIN_A));
        _assertRecord(s.journals[0][0], tag, 0, _genesis(tag), a0, post0);
        _assertRecord(s.journals[0][1], tag, 1, s.journals[0][0].link, a1, post1);
        assertEq(s.journals[1].length, 0, "journal B untouched");
    }

    /// @notice Each restore consumes the base id and takes a new one; no earlier id stays alive and no id repeats.
    function test_worlds_no_sibling_snapshots() public {
        (WorldSwap.Session memory s,,) = _open();
        uint256[] memory ids = new uint256[](4);
        ids[0] = s.baseSnapshot;

        WorldSwap.activate(s, 0);
        ids[1] = s.baseSnapshot;
        WorldSwap.applyAction(s, 0, _approveAction(0, SPENDER, 3));
        ids[2] = s.baseSnapshot;
        WorldSwap.activate(s, 1);
        ids[3] = s.baseSnapshot;

        for (uint256 i = 1; i < ids.length; i++) {
            for (uint256 j = 0; j < i; j++) {
                assertNotEq(ids[i], ids[j], "snapshot id reused");
            }
            assertFalse(vm.deleteStateSnapshot(ids[i - 1]), "an earlier base snapshot is still alive");
        }
    }

    /// @notice Each world runs under its own context: after activate the block and transaction context is the
    /// world's initial one, and a replayed action runs under its own context again.
    function test_worlds_context_per_world() public {
        (WorldSwap.Session memory s,,) = _open();
        WorldSwap.activate(s, 0);
        assertEq(s.active, 0, "A loaded");
        _assertContext(_ctx(0));
        WorldSwap.activate(s, 1);
        assertEq(s.active, 1, "B loaded");
        _assertContext(_ctx(1));

        // The action timestamps differ from the initial ones: a replay that kept the initial context records another
        // value.
        uint64 tsA = _ctx(0).timestamp + 5;
        uint64 tsB = _ctx(1).timestamp + 7;
        WorldSwap.applyAction(s, 0, _recordAction(0, tsA));
        WorldSwap.applyAction(s, 1, _recordAction(1, tsB));

        WorldSwap.activate(s, 0);
        assertEq(block.chainid, CHAIN_A, "chain id A");
        assertEq(uint256(vm.load(RECORDER, bytes32(0))), CHAIN_A, "A action saw chain id A");
        assertEq(uint256(vm.load(RECORDER, bytes32(uint256(1)))), tsA, "A action saw its own timestamp");
        WorldSwap.activate(s, 1);
        assertEq(block.chainid, CHAIN_B, "chain id B");
        assertEq(uint256(vm.load(RECORDER, bytes32(0))), CHAIN_B, "B action saw chain id B");
        assertEq(uint256(vm.load(RECORDER, bytes32(uint256(1)))), tsB, "B action saw its own timestamp");
    }

    /// @notice A mocked call left by the test before activate does not survive it: the projection reads the real
    /// token. The snapshot does not restore cheatcode state, so activate must clear it.
    function test_worlds_activate_clearsMockedCalls() public {
        (WorldSwap.Session memory s,, WorldStateReader.Projection memory base) = _open();
        vm.mockCall(TOKEN, abi.encodeCall(IWorldErc20.allowance, (ACCOUNT, SPENDER)), abi.encode(uint256(999)));
        WorldSwap.activate(s, 0);
        assertEq(IWorldErc20(TOKEN).allowance(ACCOUNT, SPENDER), 0, "mock survived activate");
        _assertProjection(WorldSwap.project(s), _at(base, 0), "A at base");
    }

    /// @notice A log recording, an access recording and a state-diff recording left open by the test before
    /// applyAction do not leak into the outcome: its events and accesses are those of the action only. The snapshot
    /// does not restore cheatcode state, so each action opens and consumes its own instrumentation.
    /// Mutant: skip the drain of recorded logs, or let run read a recording it did not open.
    function test_worlds_apply_leftoverRecorders_notInOutcome() public {
        (WorldSwap.Session memory s, WorldStateReader.Domain memory d, WorldStateReader.Projection memory base) =
            _open();
        vm.recordLogs();
        vm.record();
        vm.startStateDiffRecording();
        WorldLogger(LOGGER).emitAndSwallow();

        WorldActionRunner.Action memory a = _approveAction(0, SPENDER, 8);
        _expectPost(a, _approvePost(d, base, 8));
        WorldActionRunner.Outcome memory o = _applyOk(s, 0, a);
        assertGt(o.accesses.length, 0, "the action's accesses are recorded");
        for (uint256 i = 0; i < o.accesses.length; i++) {
            assertNotEq(o.accesses[i].account, LOGGER, "a leftover access leaked into the outcome");
        }
    }

    /// @notice An event word listed as unmodelled is checked for presence only: the oracle holds zero in that word
    /// while the run emits the real amount. The action is accepted, the outcome keeps the real word, the journal
    /// hashes the outcome with the word zeroed, and the replay after a switch matches.
    /// Mutant: compare listed words exactly, or hash the outcome without zeroing them.
    function test_worlds_apply_unmodelledWord_checkedForPresenceOnly() public {
        (WorldSwap.Session memory s, WorldStateReader.Domain memory d, WorldStateReader.Projection memory base) =
            _open();
        WorldActionRunner.Action memory a = _approveAction(0, SPENDER, 7);
        a.expected.events[0].data = abi.encode(uint256(0));
        a.expected.unmodelledWords[0] = new uint256[](1);
        WorldStateReader.Projection memory post = _approvePost(d, base, 7);
        _expectPost(a, post);

        WorldActionRunner.Outcome memory o = WorldSwap.applyAction(s, 0, a);
        assertTrue(o.success, "status");
        assertEq(o.returndata, abi.encode(true), "returndata");
        assertEq(o.events.length, 1, "event count");
        assertEq(o.events[0].data, abi.encode(uint256(7)), "the outcome keeps the real word");
        assertEq(s.journals[0].length, 1, "journaled");
        assertEq(
            s.journals[0][0].outcomeHash,
            _outcomeHash(true, abi.encode(true), a.expected.events),
            "outcome hashed with the unmodelled word zeroed"
        );

        WorldSwap.activate(s, 1);
        WorldSwap.activate(s, 0);
        _assertProjection(WorldSwap.project(s), post, "A replayed");
    }

    /// @notice encodeAction follows the documented layout and decodeAction inverts it into fresh memory; a valid
    /// action and context pass the static checks.
    function test_worlds_codec_roundTrip() public view {
        WorldStateReader.Domain memory d = _domain();
        WorldActionRunner.Action memory a = _approveAction(0, SPENDER, 9);
        _expectPost(a, _at(_view(d), 0));
        a.faults = new WorldActionRunner.Fault[](1);
        a.faults[0] = WorldActionRunner.Fault(TOKEN, allowanceSlotAccountSpender, bytes32(uint256(1)));
        bytes memory expected = _encode(a);

        bytes memory enc = WorldActionRunner.encodeAction(a);
        assertEq(enc, expected, "encoding layout");
        a.data[0] = bytes1(uint8(a.data[0]) ^ 1);
        assertEq(enc, expected, "encoding shares memory with the action");
        a.data[0] = bytes1(uint8(a.data[0]) ^ 1);

        (WorldActionRunner.Action memory b, bytes memory cause) = WorldActionRunner.decodeAction(enc, 3);
        assertEq(cause, "", "decode cause");
        assertEq(abi.encode(b), abi.encode(a), "decoded action");
        b.data[0] = bytes1(uint8(b.data[0]) ^ 1);
        assertEq(enc, expected, "decoded action shares memory with the encoding");

        assertEq(WorldActionRunner.validateAction(a, 3), "", "valid action");
        assertEq(WorldActionRunner.validateContext(_ctx(1), 4), "", "valid context");
    }

    // ===============================================================================================================
    // begin: steps 1-4
    // ===============================================================================================================

    /// @notice begin step 1, context of A then of B: every missing setMask bit alone gives IncompleteContext with
    /// that bit. Mutant: drop the missing-bit check of validateContext, or call it for one context only.
    function test_worlds_begin_step1_incompleteContext_revertsIncompleteContext() public {
        WorldStateReader.Domain memory d = _domain();
        for (uint8 i = 0; i < 7; i++) {
            uint8 bit = uint8(1) << i;
            WorldActionRunner.Context memory a = _ctx(0);
            a.setMask = 0x7f & ~bit;
            _rejectBegin(a, _ctx(1), d, _eIncomplete(POS_INITIAL_0, bit));
            WorldActionRunner.Context memory b = _ctx(1);
            b.setMask = 0x7f & ~bit;
            _rejectBegin(_ctx(0), b, d, _eIncomplete(POS_INITIAL_1, bit));
        }
    }

    /// @notice begin step 1: each out-of-range context field alone (extra setMask bit, chain id 0, basefee, gasprice)
    /// gives FieldOutOfRange at the context position. The setMask has every required bit, so the missing-bit check
    /// passes. Mutant: drop one of the four range checks of validateContext.
    function test_worlds_begin_step1_contextOutOfRange_revertsFieldOutOfRange() public {
        WorldStateReader.Domain memory d = _domain();
        WorldActionRunner.Context memory a = _ctx(0);
        a.setMask = 0xff;
        _rejectBegin(a, _ctx(1), d, _eField(POS_INITIAL_0, WorldActionRunner.FIELD_SET_MASK, 0xff));
        a = _ctx(0);
        a.chainId = 0;
        _rejectBegin(a, _ctx(1), d, _eField(POS_INITIAL_0, WorldActionRunner.FIELD_CHAIN_ID, 0));
        a = _ctx(0);
        a.basefee = 1;
        _rejectBegin(a, _ctx(1), d, _eField(POS_INITIAL_0, WorldActionRunner.FIELD_BASEFEE, 1));
        a = _ctx(0);
        a.gasprice = 1;
        _rejectBegin(a, _ctx(1), d, _eField(POS_INITIAL_0, WorldActionRunner.FIELD_GASPRICE, 1));
        WorldActionRunner.Context memory b = _ctx(1);
        b.chainId = 0;
        _rejectBegin(_ctx(0), b, d, _eField(POS_INITIAL_1, WorldActionRunner.FIELD_CHAIN_ID, 0));
    }

    /// @notice begin step 2: both contexts valid, B carries A's chain id. Mutant: drop the distinct-chain check.
    function test_worlds_begin_step2_sharedChainId_revertsWorldsShareChainId() public {
        WorldStateReader.Domain memory d = _domain();
        WorldActionRunner.Context memory b = _ctx(1);
        b.chainId = CHAIN_A;
        bytes memory want = abi.encodeWithSelector(WorldSwap.WorldsShareChainId.selector, CHAIN_A);
        _rejectBegin(_ctx(0), b, d, want);
        Expect.expectRevertExact(address(this), 0, abi.encodeCall(this.h_begin, (_ctx(0), b, d)), want);
    }

    /// @notice begin step 3, accounts table: a duplicated address and a swapped pair both fail at index 2.
    /// Mutant: drop the strictly-ascending check of the accounts table.
    function test_worlds_begin_step3_accountsUnsorted_revertsDomainUnsorted() public {
        bytes memory want = abi.encodeWithSelector(
            WorldStateReader.DomainUnsorted.selector, WorldStateReader.TABLE_ACCOUNTS, uint256(2)
        );
        WorldStateReader.Domain memory d = _domain();
        d.accounts[2].account = d.accounts[1].account;
        _rejectBegin(_ctx(0), _ctx(1), d, want);

        d = _domain();
        (d.accounts[1], d.accounts[2]) = (d.accounts[2], d.accounts[1]);
        _rejectBegin(_ctx(0), _ctx(1), d, want);
    }

    /// @notice begin step 3, slot lists: the token's two lowest slots swapped; the accounts table is sorted.
    /// Mutant: drop the strictly-ascending check of a slot list.
    function test_worlds_begin_step3_slotsUnsorted_revertsDomainUnsorted() public {
        WorldStateReader.Domain memory d = _domain();
        uint256 t = _accountIndex(d, TOKEN);
        bytes32[] memory slots = d.accounts[t].slots;
        (slots[0], slots[1]) = (slots[1], slots[0]);
        _rejectBegin(
            _ctx(0),
            _ctx(1),
            d,
            abi.encodeWithSelector(WorldStateReader.DomainUnsorted.selector, WorldStateReader.TABLE_SLOTS, t)
        );
    }

    /// @notice begin step 3: the domain omits EntryPoint, then SenderCreator; both tables stay sorted.
    /// Mutant: drop the required-fixture check.
    function test_worlds_begin_step3_fixtureUndeclared_revertsDomainMissingFixture() public {
        _rejectBegin(
            _ctx(0),
            _ctx(1),
            _withoutAccount(_domain(), ENTRYPOINT),
            abi.encodeWithSelector(WorldStateReader.DomainMissingFixture.selector, ENTRYPOINT)
        );
        _rejectBegin(
            _ctx(0),
            _ctx(1),
            _withoutAccount(_domain(), SENDER_CREATOR),
            abi.encodeWithSelector(WorldStateReader.DomainMissingFixture.selector, SENDER_CREATOR)
        );
    }

    /// @notice begin step 3, key tables: an undeclared holder in the first token-balance entry (the table stays
    /// sorted), then swapped allowance entries. Mutant: drop the declared-address check, or the table order check.
    function test_worlds_begin_step3_badKeyTables_revertsExactCause() public {
        WorldStateReader.Domain memory d = _domain();
        d.tokenBalances[0].holder = STRANGER;
        _rejectBegin(
            _ctx(0),
            _ctx(1),
            d,
            abi.encodeWithSelector(
                WorldStateReader.DomainKeyUndeclared.selector, WorldStateReader.TABLE_TOKEN_BALANCES, uint256(0)
            )
        );

        d = _domain();
        (d.allowances[0], d.allowances[1]) = (d.allowances[1], d.allowances[0]);
        _rejectBegin(
            _ctx(0),
            _ctx(1),
            d,
            abi.encodeWithSelector(
                WorldStateReader.DomainUnsorted.selector, WorldStateReader.TABLE_ALLOWANCES, uint256(1)
            )
        );
    }

    /// @notice begin step 3, EntryPoint raw slots: the nonce slot of ACCOUNT, then the stake word of BATCH (second
    /// deposit entry) is not declared under EntryPoint. Mutant: drop one raw-slot check.
    function test_worlds_begin_step3_rawSlotUndeclared_revertsDomainRawSlotMissing() public {
        _rejectBegin(
            _ctx(0),
            _ctx(1),
            _withoutSlot(_domain(), ENTRYPOINT, _epNonceSlot(ACCOUNT, 0)),
            abi.encodeWithSelector(
                WorldStateReader.DomainRawSlotMissing.selector, WorldStateReader.TABLE_EP_NONCES, uint256(0)
            )
        );
        _rejectBegin(
            _ctx(0),
            _ctx(1),
            _withoutSlot(_domain(), ENTRYPOINT, bytes32(uint256(_epDepositSlot(BATCH)) + 1)),
            abi.encodeWithSelector(
                WorldStateReader.DomainRawSlotMissing.selector, WorldStateReader.TABLE_EP_DEPOSITS, uint256(1)
            )
        );
    }

    /// @notice begin step 4: contexts and domain valid, EntryPoint code removed. Mutant: drop the EntryPoint check.
    function test_worlds_begin_step4_entryPointMissing_revertsFixtureNotInstalled() public {
        vm.etch(ENTRYPOINT, "");
        _rejectBegin(
            _ctx(0), _ctx(1), _domain(), abi.encodeWithSelector(WorldSwap.FixtureNotInstalled.selector, ENTRYPOINT)
        );
    }

    /// @notice begin step 4: EntryPoint present, SenderCreator code removed. Mutant: drop the SenderCreator check.
    function test_worlds_begin_step4_senderCreatorMissing_revertsFixtureNotInstalled() public {
        vm.etch(SENDER_CREATOR, "");
        _rejectBegin(
            _ctx(0), _ctx(1), _domain(), abi.encodeWithSelector(WorldSwap.FixtureNotInstalled.selector, SENDER_CREATOR)
        );
    }

    /// @notice begin step 4: both canonical fixtures present, and code at the nonce-0 SenderCreator address.
    /// Mutant: drop the non-canonical check.
    function test_worlds_begin_step4_nonCanonicalSenderCreator_revertsFixtureNotCanonical() public {
        vm.etch(NONCANONICAL_SENDER_CREATOR, hex"00");
        _rejectBegin(
            _ctx(0),
            _ctx(1),
            _domain(),
            abi.encodeWithSelector(WorldSwap.FixtureNotCanonical.selector, NONCANONICAL_SENDER_CREATOR)
        );
    }

    // ===============================================================================================================
    // activate: steps 1-4 (static, Session and EVM unchanged)
    // ===============================================================================================================

    /// @notice activate step 1: a Session that was never begun ("non-existent snapshot"), in the try and the
    /// reverting form. Mutant: drop the open check.
    function test_worlds_activate_step1_neverBegun_revertsNoBaseSnapshot() public {
        WorldSwap.Session memory s;
        bytes memory want = abi.encodeWithSelector(WorldSwap.NoBaseSnapshot.selector);
        assertEq(WorldSwap.tryActivate(s, 0), want, "try form");
        Expect.expectRevertExact(address(this), 0, abi.encodeCall(this.h_activate, (s, uint8(0))), want);
    }

    /// @notice activate step 2: open session, world 2 and world 255. Mutant: drop the world > 1 check.
    function test_worlds_activate_step2_worldOutOfDomain_revertsWorldOutOfDomain() public {
        (WorldSwap.Session memory s,,) = _open();
        _rejectActivateStatic(s, 2, abi.encodeWithSelector(WorldSwap.WorldOutOfDomain.selector, uint8(2)));
        _rejectActivateStatic(s, 255, abi.encodeWithSelector(WorldSwap.WorldOutOfDomain.selector, uint8(255)));
        Expect.expectRevertExact(
            address(this),
            0,
            abi.encodeCall(this.h_activate, (s, uint8(2))),
            abi.encodeWithSelector(WorldSwap.WorldOutOfDomain.selector, uint8(2))
        );
    }

    /// @notice activate step 3: the two initial contexts are one memory object. Mutant: drop the SHARED_INITIAL
    /// check.
    function test_worlds_activate_step3_sharedInitial_revertsSharedBuffer() public {
        (WorldSwap.Session memory s,,) = _open();
        s.initial[1] = s.initial[0];
        _rejectActivateStatic(s, 0, _eShared(WorldSwap.SHARED_INITIAL, 0, 1));
    }

    /// @notice activate step 3: both worlds point at the same non-empty journal array. Mutant: drop the
    /// SHARED_JOURNALS check.
    function test_worlds_activate_step3_sharedJournals_revertsSharedBuffer() public {
        WorldSwap.Session memory s = _sessionWithRecords(1);
        s.journals[1] = s.journals[0];
        _rejectActivateStatic(s, 0, _eShared(WorldSwap.SHARED_JOURNALS, 0, 1));
    }

    /// @notice activate step 3: a B record holds the same encodedAction buffer as A's record 0.
    /// Mutant: drop the SHARED_ACTION check across journals.
    function test_worlds_activate_step3_sharedActionAcrossJournals_revertsSharedBuffer() public {
        WorldSwap.Session memory s = _sessionWithRecords(1);
        WorldSwap.JournalRecord memory r0 = s.journals[0][0];
        bytes32 tagB = _tagOf(s, 1);
        s.journals[1] = _journal(_seal(tagB, 0, _genesis(tagB), r0.encodedAction, r0.outcomeHash, r0.projectionHash));
        _rejectActivateStatic(s, 0, _eShared(WorldSwap.SHARED_ACTION, _flat(0, 0), _flat(1, 0)));
    }

    /// @notice activate step 3: A's record 1 holds the same encodedAction buffer as record 0.
    /// Mutant: drop the SHARED_ACTION check within one journal.
    function test_worlds_activate_step3_sharedActionWithinJournal_revertsSharedBuffer() public {
        WorldSwap.Session memory s = _sessionWithRecords(2);
        WorldSwap.JournalRecord memory r0 = s.journals[0][0];
        WorldSwap.JournalRecord memory r1 = s.journals[0][1];
        s.journals[0] =
            _journal(r0, _seal(r0.worldTag, 1, r0.link, r0.encodedAction, r1.outcomeHash, r1.projectionHash));
        _rejectActivateStatic(s, 0, _eShared(WorldSwap.SHARED_ACTION, _flat(0, 0), _flat(0, 1)));
    }

    /// @notice activate step 4, tag: A's journal holds a valid record of B (fresh buffer). Mutant: drop the tag check.
    function test_worlds_activate_step4_recordOfOtherWorld_revertsJournalWorldMismatch() public {
        WorldSwap.Session memory s = _sessionWithRecords(0);
        WorldSwap.applyAction(s, 1, _transferAction(1, RECIPIENT, 5));
        WorldSwap.JournalRecord memory rb = s.journals[1][0];
        s.journals[0] = _journal(
            _seal(rb.worldTag, 0, rb.prevLink, _copyBytes(rb.encodedAction), rb.outcomeHash, rb.projectionHash)
        );
        _rejectActivateStatic(
            s,
            0,
            abi.encodeWithSelector(WorldSwap.JournalWorldMismatch.selector, uint256(0), _tagOf(s, 0), _tagOf(s, 1))
        );
    }

    /// @notice activate step 4, index: positions 0 and 1 valid, position 2 repeats index 1 with a correct chain link.
    /// Mutant: drop the index < position check.
    function test_worlds_activate_step4_duplicateIndex_revertsDuplicateRecordIndex() public {
        WorldSwap.Session memory s = _sessionWithRecords(2);
        WorldSwap.JournalRecord memory r0 = s.journals[0][0];
        WorldSwap.JournalRecord memory r1 = s.journals[0][1];
        WorldSwap.JournalRecord memory dup =
            _seal(r1.worldTag, 1, r1.link, _copyBytes(r1.encodedAction), r1.outcomeHash, r1.projectionHash);
        s.journals[0] = _journal(r0, r1, dup);
        _rejectActivateStatic(
            s, 0, abi.encodeWithSelector(WorldSwap.DuplicateRecordIndex.selector, uint256(2), uint32(1))
        );
    }

    /// @notice activate step 4, index: record 1 is missing, so position 1 holds index 2. Mutant: drop the
    /// index > position check.
    function test_worlds_activate_step4_missingIndex_revertsMissingOrReorderedIndex() public {
        WorldSwap.Session memory s = _sessionWithRecords(3);
        s.journals[0] = _journal(s.journals[0][0], s.journals[0][2]);
        _rejectActivateStatic(
            s, 0, abi.encodeWithSelector(WorldSwap.MissingOrReorderedIndex.selector, uint256(1), uint32(2))
        );
    }

    /// @notice activate step 4, index: records 0 and 1 swapped, so position 0 holds index 1. Mutant: drop the
    /// index > position check.
    function test_worlds_activate_step4_reorderedIndex_revertsMissingOrReorderedIndex() public {
        WorldSwap.Session memory s = _sessionWithRecords(2);
        s.journals[0] = _journal(s.journals[0][1], s.journals[0][0]);
        _rejectActivateStatic(
            s, 0, abi.encodeWithSelector(WorldSwap.MissingOrReorderedIndex.selector, uint256(0), uint32(1))
        );
    }

    /// @notice activate step 4, predecessor: position 1 has the right tag and index, a consistent link, and names the
    /// genesis link instead of record 0. Mutant: drop the prevLink check.
    function test_worlds_activate_step4_wrongPredecessor_revertsWrongPredecessor() public {
        WorldSwap.Session memory s = _sessionWithRecords(2);
        WorldSwap.JournalRecord memory r0 = s.journals[0][0];
        WorldSwap.JournalRecord memory r1 = s.journals[0][1];
        bytes32 tag = r0.worldTag;
        s.journals[0] =
            _journal(r0, _seal(tag, 1, _genesis(tag), _copyBytes(r1.encodedAction), r1.outcomeHash, r1.projectionHash));
        _rejectActivateStatic(
            s, 0, abi.encodeWithSelector(WorldSwap.WrongPredecessor.selector, uint256(1), r0.link, _genesis(tag))
        );
    }

    /// @notice activate step 4, predecessor: position 0 chains to B's genesis link instead of A's. Mutant: compute
    /// the genesis link without the world tag.
    function test_worlds_activate_step4_otherWorldGenesis_revertsWrongPredecessor() public {
        WorldSwap.Session memory s = _sessionWithRecords(1);
        WorldSwap.JournalRecord memory r0 = s.journals[0][0];
        bytes32 tagA = _tagOf(s, 0);
        bytes32 genesisB = _genesis(_tagOf(s, 1));
        s.journals[0] =
            _journal(_seal(tagA, 0, genesisB, _copyBytes(r0.encodedAction), r0.outcomeHash, r0.projectionHash));
        _rejectActivateStatic(
            s, 0, abi.encodeWithSelector(WorldSwap.WrongPredecessor.selector, uint256(0), _genesis(tagA), genesisB)
        );
    }

    /// @notice activate step 4, link: outcomeHash changed, stored link kept. Mutant: drop the link recomputation.
    function test_worlds_activate_step4_tamperedRecord_revertsRecordTampered() public {
        WorldSwap.Session memory s = _sessionWithRecords(1);
        WorldSwap.JournalRecord memory r0 = s.journals[0][0];
        WorldSwap.JournalRecord memory t = WorldSwap.JournalRecord(
            r0.worldTag,
            r0.index,
            r0.prevLink,
            r0.actionHash,
            r0.outcomeHash ^ bytes32(uint256(1)),
            r0.projectionHash,
            r0.link,
            _copyBytes(r0.encodedAction)
        );
        s.journals[0] = _journal(t);
        _rejectActivateStatic(s, 0, abi.encodeWithSelector(WorldSwap.RecordTampered.selector, uint256(0)));
    }

    /// @notice activate step 4, action hash: one byte of the encoded action changed, actionHash and link kept.
    /// Mutant: drop the actionHash check.
    function test_worlds_activate_step4_actionBytesChanged_revertsActionHashMismatch() public {
        WorldSwap.Session memory s = _sessionWithRecords(1);
        WorldSwap.JournalRecord memory r0 = s.journals[0][0];
        bytes memory enc = _copyBytes(r0.encodedAction);
        enc[enc.length - 1] = bytes1(uint8(enc[enc.length - 1]) ^ 1);
        s.journals[0] = _journal(
            WorldSwap.JournalRecord(
                r0.worldTag, r0.index, r0.prevLink, r0.actionHash, r0.outcomeHash, r0.projectionHash, r0.link, enc
            )
        );
        _rejectActivateStatic(s, 0, abi.encodeWithSelector(WorldSwap.ActionHashMismatch.selector, uint256(0)));
    }

    /// @notice activate step 4, decoder: every strict prefix of a valid encoded action, re-sealed consistently.
    /// Below the header the decoder needs the header; from the header on it needs header + body length.
    /// Mutant: drop either length check of decodeAction, or read the body length from the buffer length.
    function test_worlds_activate_step4_truncatedAction_revertsTruncatedAction() public {
        WorldSwap.Session memory s = _sessionWithRecords(1);
        WorldSwap.JournalRecord memory r0 = s.journals[0][0];
        bytes memory buf = _copyBytes(r0.encodedAction);
        uint256 full = buf.length;
        uint256 bodyLength;
        assembly ("memory-safe") {
            bodyLength := shr(224, mload(add(buf, 36)))
        }
        assertEq(full, 8 + bodyLength, "recorded encoding is exactly header + body");

        for (uint256 len = 0; len < full; len++) {
            assembly ("memory-safe") {
                mstore(buf, len)
            }
            s.journals[0] = _journal(_seal(r0.worldTag, 0, r0.prevLink, buf, r0.outcomeHash, r0.projectionHash));
            bytes memory cause = WorldSwap.tryActivate(s, 0);
            bytes memory want = abi.encodeWithSelector(
                WorldActionRunner.TruncatedAction.selector, uint256(0), len < 8 ? uint256(8) : full, len
            );
            if (keccak256(cause) != keccak256(want)) {
                assembly ("memory-safe") {
                    mstore(buf, full)
                }
                assertEq(cause, want, string.concat("truncated to ", vm.toString(len)));
            }
        }
        assembly ("memory-safe") {
            mstore(buf, full)
        }
    }

    /// @notice activate step 4, decoder: one and 33 bytes after the declared body, re-sealed consistently.
    /// Mutant: accept end < limit in decodeAction.
    function test_worlds_activate_step4_trailingBytes_revertsTrailingBytes() public {
        WorldSwap.Session memory s = _sessionWithRecords(1);
        WorldSwap.JournalRecord memory r0 = s.journals[0][0];
        s.journals[0] = _journal(
            _seal(
                r0.worldTag, 0, r0.prevLink, bytes.concat(r0.encodedAction, hex"00"), r0.outcomeHash, r0.projectionHash
            )
        );
        _rejectActivateStatic(
            s, 0, abi.encodeWithSelector(WorldActionRunner.TrailingBytes.selector, uint256(0), uint256(1))
        );
        s.journals[0] = _journal(
            _seal(
                r0.worldTag,
                0,
                r0.prevLink,
                bytes.concat(r0.encodedAction, new bytes(33)),
                r0.outcomeHash,
                r0.projectionHash
            )
        );
        _rejectActivateStatic(
            s, 0, abi.encodeWithSelector(WorldActionRunner.TrailingBytes.selector, uint256(0), uint256(33))
        );
    }

    /// @notice activate step 4, decoder: the first byte of the magic flipped, re-sealed. Mutant: drop the magic check.
    function test_worlds_activate_step4_badMagic_revertsBadActionMagic() public {
        WorldSwap.Session memory s = _sessionWithRecords(1);
        WorldSwap.JournalRecord memory r0 = s.journals[0][0];
        bytes memory enc = _copyBytes(r0.encodedAction);
        enc[0] = bytes1(uint8(enc[0]) ^ 0xff);
        bytes4 magic;
        assembly ("memory-safe") {
            magic := mload(add(enc, 32))
        }
        s.journals[0] = _journal(_seal(r0.worldTag, 0, r0.prevLink, enc, r0.outcomeHash, r0.projectionHash));
        _rejectActivateStatic(
            s, 0, abi.encodeWithSelector(WorldActionRunner.BadActionMagic.selector, uint256(0), magic)
        );
    }

    /// @notice activate step 4, decoder: a body that decodes but carries 32 extra bytes covered by the declared body
    /// length, re-sealed. Mutant: drop the re-encoding comparison.
    function test_worlds_activate_step4_nonCanonicalBody_revertsNonCanonicalAction() public {
        WorldSwap.Session memory s = _sessionWithRecords(1);
        WorldSwap.JournalRecord memory r0 = s.journals[0][0];
        bytes memory body = new bytes(r0.encodedAction.length - 8);
        for (uint256 i = 0; i < body.length; i++) {
            body[i] = r0.encodedAction[i + 8];
        }
        bytes memory enc = abi.encodePacked(ACTION_MAGIC, uint32(body.length + 32), body, bytes32(0));
        s.journals[0] = _journal(_seal(r0.worldTag, 0, r0.prevLink, enc, r0.outcomeHash, r0.projectionHash));
        _rejectActivateStatic(s, 0, abi.encodeWithSelector(WorldActionRunner.NonCanonicalAction.selector, uint256(0)));
    }

    /// @notice activate step 4, validateAction on a journaled action: gas 0, then a context missing prevrandao.
    /// Mutant: skip validateAction on replayed records.
    function test_worlds_activate_step4_recordOutOfRange_revertsExactCause() public {
        WorldSwap.Session memory s = _sessionWithRecords(0);
        WorldActionRunner.Action memory a = _transferAction(0, RECIPIENT, 1);
        a.gas = 0;
        s.journals[0] = _journal(_forged(s, a));
        _rejectActivateStatic(s, 0, _eField(0, WorldActionRunner.FIELD_GAS, 0));

        a = _transferAction(0, RECIPIENT, 1);
        a.ctx.setMask = 0x7f & ~WorldActionRunner.CTX_PREVRANDAO;
        s.journals[0] = _journal(_forged(s, a));
        _rejectActivateStatic(s, 0, _eIncomplete(0, WorldActionRunner.CTX_PREVRANDAO));
    }

    /// @notice activate step 4: a journaled action of A carries B's (valid) context. Mutant: drop the per-record
    /// chain id check.
    function test_worlds_activate_step4_recordContextOfOtherWorld_revertsContextWorldMismatch() public {
        WorldSwap.Session memory s = _sessionWithRecords(0);
        WorldActionRunner.Action memory a = _transferAction(0, RECIPIENT, 1);
        a.ctx = _ctx(1);
        s.journals[0] = _journal(_forged(s, a));
        _rejectActivateStatic(
            s, 0, abi.encodeWithSelector(WorldSwap.ContextWorldMismatch.selector, uint256(0), CHAIN_A, CHAIN_B)
        );
    }

    // ===============================================================================================================
    // activate: steps 6 and 9
    // ===============================================================================================================

    /// @notice activate step 6: a stale copy of the Session whose base id a later activate consumed ("failed
    /// restore"). Steps 1-4 pass on the copy. Mutant: ignore the boolean of revertToStateAndDelete.
    function test_worlds_activate_step6_staleSession_revertsRestoreFailed() public {
        (WorldSwap.Session memory s,,) = _open();
        WorldSwap.activate(s, 0);
        WorldSwap.Session memory stale = _copySession(s);
        uint256 staleId = stale.baseSnapshot;
        WorldSwap.activate(s, 1);

        assertEq(
            WorldSwap.tryActivate(stale, 0), abi.encodeWithSelector(WorldSwap.RestoreFailed.selector, staleId), "cause"
        );
        assertEq(stale.active, NONE, "a late cause unloads the world");
        WorldSwap.activate(s, 0);
    }

    /// @notice activate step 6: an open Session whose base id was never issued. Mutant: ignore the boolean of
    /// revertToStateAndDelete.
    function test_worlds_activate_step6_unknownSnapshot_revertsRestoreFailed() public {
        (WorldSwap.Session memory s,,) = _open();
        s.baseSnapshot = type(uint256).max;
        assertEq(
            WorldSwap.tryActivate(s, 0),
            abi.encodeWithSelector(WorldSwap.RestoreFailed.selector, type(uint256).max),
            "cause"
        );
        assertEq(s.active, NONE, "a late cause unloads the world");
    }

    /// @notice activate step 9: record 1 is re-sealed with a wrong outcome hash; the chain is consistent.
    /// Mutant: drop the outcome comparison of the replay.
    function test_worlds_activate_step9_replayOutcomeDiffers_revertsReplayMismatch() public {
        WorldSwap.Session memory s = _sessionWithRecords(2);
        WorldSwap.JournalRecord memory r0 = s.journals[0][0];
        WorldSwap.JournalRecord memory r1 = s.journals[0][1];
        s.journals[0] = _journal(
            r0,
            _seal(
                r0.worldTag,
                1,
                r0.link,
                _copyBytes(r1.encodedAction),
                r1.outcomeHash ^ bytes32(uint256(1)),
                r1.projectionHash
            )
        );
        _rejectActivateLate(
            s, 0, abi.encodeWithSelector(WorldSwap.ReplayMismatch.selector, uint256(1), WorldSwap.REPLAY_OUTCOME)
        );
    }

    /// @notice activate step 9: record 1 is re-sealed with a wrong projection hash and the right outcome hash.
    /// Mutant: drop the projection comparison of the replay.
    function test_worlds_activate_step9_replayProjectionDiffers_revertsReplayMismatch() public {
        WorldSwap.Session memory s = _sessionWithRecords(2);
        WorldSwap.JournalRecord memory r0 = s.journals[0][0];
        WorldSwap.JournalRecord memory r1 = s.journals[0][1];
        s.journals[0] = _journal(
            r0,
            _seal(
                r0.worldTag,
                1,
                r0.link,
                _copyBytes(r1.encodedAction),
                r1.outcomeHash,
                r1.projectionHash ^ bytes32(uint256(1))
            )
        );
        _rejectActivateLate(
            s, 0, abi.encodeWithSelector(WorldSwap.ReplayMismatch.selector, uint256(1), WorldSwap.REPLAY_PROJECTION)
        );
    }

    /// @notice activate step 9: record 1 holds the same call with a wrong returndata oracle; recorded outcome and
    /// projection hashes are the real ones. Mutant: skip the oracle comparison on replay.
    function test_worlds_activate_step9_replayOracleDiffers_revertsOracleMismatch() public {
        WorldSwap.Session memory s = _sessionWithRecords(2);
        WorldSwap.JournalRecord memory r0 = s.journals[0][0];
        WorldSwap.JournalRecord memory r1 = s.journals[0][1];
        WorldActionRunner.Action memory a1 = _recordsAction(1);
        a1.expected.returndata = hex"01";
        s.journals[0] = _journal(r0, _seal(r0.worldTag, 1, r0.link, _encode(a1), r1.outcomeHash, r1.projectionHash));
        _rejectActivateLate(
            s,
            0,
            abi.encodeWithSelector(
                WorldSwap.OracleMismatch.selector, uint256(1), WorldSwap.ORACLE_RETURNDATA, uint256(0)
            )
        );
    }

    // ===============================================================================================================
    // applyAction: step 1 (static, journal unchanged)
    // ===============================================================================================================

    /// @notice applyAction step 1: a Session never begun, try and reverting form. Mutant: drop the open check.
    function test_worlds_apply_step1_neverBegun_revertsNoBaseSnapshot() public {
        WorldSwap.Session memory s;
        WorldActionRunner.Action memory a = _transferAction(0, RECIPIENT, 1);
        bytes memory want = abi.encodeWithSelector(WorldSwap.NoBaseSnapshot.selector);
        (, bytes memory cause) = WorldSwap.tryApplyAction(s, 0, a);
        assertEq(cause, want, "try form");
        Expect.expectRevertExact(address(this), 0, abi.encodeCall(this.h_applyAction, (s, uint8(0), a)), want);
    }

    /// @notice applyAction step 1: world 2 on an open session. Mutant: drop the world > 1 check of applyAction.
    function test_worlds_apply_step1_worldOutOfDomain_revertsWorldOutOfDomain() public {
        (WorldSwap.Session memory s,,) = _open();
        WorldActionRunner.Action memory a = _transferAction(0, RECIPIENT, 1);
        bytes memory want = abi.encodeWithSelector(WorldSwap.WorldOutOfDomain.selector, uint8(2));
        _rejectNewStatic(s, 2, a, want);
        Expect.expectRevertExact(address(this), 0, abi.encodeCall(this.h_applyAction, (s, uint8(2), a)), want);
    }

    /// @notice applyAction step 1, validateAction: kind 1 (first unknown) and 255. Mutant: drop the kind check.
    function test_worlds_apply_step1_kindOutOfRange_revertsFieldOutOfRange() public {
        (WorldSwap.Session memory s,,) = _open();
        WorldActionRunner.Action memory a = _transferAction(0, RECIPIENT, 1);
        a.kind = 1;
        _rejectNewStatic(s, 0, a, _eField(POS_NEW, WorldActionRunner.FIELD_KIND, 1));
        a.kind = 255;
        _rejectNewStatic(s, 0, a, _eField(POS_NEW, WorldActionRunner.FIELD_KIND, 255));
    }

    /// @notice applyAction step 1, validateAction then validateContext: every missing setMask bit alone.
    /// Mutant: skip validateContext inside validateAction.
    function test_worlds_apply_step1_incompleteContext_revertsIncompleteContext() public {
        (WorldSwap.Session memory s,,) = _open();
        for (uint8 i = 0; i < 7; i++) {
            uint8 bit = uint8(1) << i;
            WorldActionRunner.Action memory a = _transferAction(0, RECIPIENT, 1);
            a.ctx.setMask = 0x7f & ~bit;
            _rejectNewStatic(s, 0, a, _eIncomplete(POS_NEW, bit));
        }
    }

    /// @notice applyAction step 1: each context range check alone, at the new-action position.
    /// Mutant: drop one range check of validateContext.
    function test_worlds_apply_step1_contextOutOfRange_revertsFieldOutOfRange() public {
        (WorldSwap.Session memory s,,) = _open();
        WorldActionRunner.Action memory a = _transferAction(0, RECIPIENT, 1);
        a.ctx.setMask = 0xff;
        _rejectNewStatic(s, 0, a, _eField(POS_NEW, WorldActionRunner.FIELD_SET_MASK, 0xff));
        a = _transferAction(0, RECIPIENT, 1);
        a.ctx.chainId = 0;
        _rejectNewStatic(s, 0, a, _eField(POS_NEW, WorldActionRunner.FIELD_CHAIN_ID, 0));
        a = _transferAction(0, RECIPIENT, 1);
        a.ctx.basefee = 7;
        _rejectNewStatic(s, 0, a, _eField(POS_NEW, WorldActionRunner.FIELD_BASEFEE, 7));
        a = _transferAction(0, RECIPIENT, 1);
        a.ctx.gasprice = 7;
        _rejectNewStatic(s, 0, a, _eField(POS_NEW, WorldActionRunner.FIELD_GASPRICE, 7));
    }

    /// @notice applyAction step 1: sender 0, origin 0, gas 0 and gas one above the cap, each alone.
    /// Mutant: drop one of the four checks.
    function test_worlds_apply_step1_actionFieldsOutOfRange_revertsFieldOutOfRange() public {
        (WorldSwap.Session memory s,,) = _open();
        WorldActionRunner.Action memory a = _transferAction(0, RECIPIENT, 1);
        a.sender = address(0);
        _rejectNewStatic(s, 0, a, _eField(POS_NEW, WorldActionRunner.FIELD_SENDER, 0));
        a = _transferAction(0, RECIPIENT, 1);
        a.origin = address(0);
        _rejectNewStatic(s, 0, a, _eField(POS_NEW, WorldActionRunner.FIELD_ORIGIN, 0));
        a = _transferAction(0, RECIPIENT, 1);
        a.gas = 0;
        _rejectNewStatic(s, 0, a, _eField(POS_NEW, WorldActionRunner.FIELD_GAS, 0));
        a = _transferAction(0, RECIPIENT, 1);
        a.gas = WorldActionRunner.GAS_CAP + 1;
        _rejectNewStatic(s, 0, a, _eField(POS_NEW, WorldActionRunner.FIELD_GAS, uint256(WorldActionRunner.GAS_CAP) + 1));
    }

    /// @notice applyAction step 1, unmodelled-word lists of an action with one event of one data word: list count
    /// differs from the event count; a list not strictly ascending; an index past the data; a listed word that is not
    /// zero. Each case breaks one rule only. Mutant: drop one of the four rules.
    function test_worlds_apply_step1_unmodelledWords_revertsFieldOutOfRange() public {
        (WorldSwap.Session memory s,,) = _open();
        uint8 field = WorldActionRunner.FIELD_UNMODELLED;

        WorldActionRunner.Action memory a = _approveAction(0, SPENDER, 0);
        a.expected.unmodelledWords = new uint256[][](0);
        _rejectNewStatic(s, 0, a, _eField(POS_NEW, field, 0));

        a = _approveAction(0, SPENDER, 0);
        a.expected.unmodelledWords[0] = new uint256[](2);
        _rejectNewStatic(s, 0, a, _eField(POS_NEW, field, 0));

        a = _approveAction(0, SPENDER, 0);
        a.expected.unmodelledWords[0] = new uint256[](1);
        a.expected.unmodelledWords[0][0] = 1;
        _rejectNewStatic(s, 0, a, _eField(POS_NEW, field, 0));

        a = _approveAction(0, SPENDER, 6);
        a.expected.unmodelledWords[0] = new uint256[](1);
        _rejectNewStatic(s, 0, a, _eField(POS_NEW, field, 0));
    }

    /// @notice applyAction step 1: a valid action of A carries B's context. Mutant: drop the chain id check of
    /// applyAction.
    function test_worlds_apply_step1_contextOfOtherWorld_revertsContextWorldMismatch() public {
        (WorldSwap.Session memory s,,) = _open();
        WorldActionRunner.Action memory a = _transferAction(0, RECIPIENT, 1);
        a.ctx = _ctx(1);
        _rejectNewStatic(
            s, 0, a, abi.encodeWithSelector(WorldSwap.ContextWorldMismatch.selector, POS_NEW, CHAIN_A, CHAIN_B)
        );
    }

    // ===============================================================================================================
    // applyAction: step 5 (oracle), run steps 2-4 and 7-8
    // ===============================================================================================================

    /// @notice applyAction step 5, status: the approve succeeds, the oracle says revert. Mutant: drop the status check.
    function test_worlds_apply_step5_status_revertsOracleMismatch() public {
        (WorldSwap.Session memory s,,) = _open();
        WorldActionRunner.Action memory a = _approveAction(0, SPENDER, 4);
        a.expected.success = false;
        _rejectNew(s, 0, a, _eOracle(WorldSwap.ORACLE_STATUS, 0));
    }

    /// @notice applyAction step 5, returndata: the token returns true, the oracle says false. Mutant: drop the
    /// returndata check.
    function test_worlds_apply_step5_returndata_revertsOracleMismatch() public {
        (WorldSwap.Session memory s,,) = _open();
        WorldActionRunner.Action memory a = _approveAction(0, SPENDER, 4);
        a.expected.returndata = abi.encode(false);
        _rejectNew(s, 0, a, _eOracle(WorldSwap.ORACLE_RETURNDATA, 0));
    }

    /// @notice applyAction step 5, event count: the oracle expects no event. Mutant: drop the count check.
    function test_worlds_apply_step5_eventCount_revertsOracleMismatch() public {
        (WorldSwap.Session memory s,,) = _open();
        WorldActionRunner.Action memory a = _approveAction(0, SPENDER, 4);
        a.expected.events = new Vm.Log[](0);
        a.expected.unmodelledWords = new uint256[][](0);
        _rejectNew(s, 0, a, _eOracle(WorldSwap.ORACLE_EVENT_COUNT, 0));
    }

    /// @notice applyAction step 5, event 0: the Approval data word differs. Mutant: drop the per-event check.
    function test_worlds_apply_step5_event_revertsOracleMismatch() public {
        (WorldSwap.Session memory s,,) = _open();
        WorldActionRunner.Action memory a = _approveAction(0, SPENDER, 4);
        a.expected.events[0].data = abi.encode(uint256(5));
        _rejectNew(s, 0, a, _eOracle(WorldSwap.ORACLE_EVENT, 0));
    }

    /// @notice applyAction step 5, projection: the oracle gives the recipient one wei more; the exact reader cause is
    /// carried. Mutant: skip the projection comparison when checkProjection is set.
    function test_worlds_apply_step5_projection_revertsOracleProjectionMismatch() public {
        (WorldSwap.Session memory s, WorldStateReader.Domain memory d, WorldStateReader.Projection memory base) =
            _open();
        WorldActionRunner.Action memory a = _approveAction(0, SPENDER, 4);
        WorldStateReader.Projection memory post = _approvePost(d, base, 4);
        _addBalance(post, d, RECIPIENT, 1);
        _expectPost(a, post);
        bytes memory readerCause = abi.encodeWithSelector(
            WorldStateReader.ProjectionMismatch.selector,
            WorldStateReader.TABLE_ACCOUNTS,
            _accountIndex(d, RECIPIENT),
            uint256(WorldStateReader.ACCOUNT_BALANCE)
        );
        _rejectNew(s, 0, a, abi.encodeWithSelector(WorldSwap.OracleProjectionMismatch.selector, POS_NEW, readerCause));
    }

    /// @notice run step 2: a fault on an undeclared slot of a declared address, then on an undeclared address.
    /// Mutant: drop the domain check of faults.
    function test_worlds_run_step2_faultOutsideDomain_revertsDomainViolation() public {
        (WorldSwap.Session memory s,,) = _open();
        WorldActionRunner.Action memory a = _transferAction(0, RECIPIENT, 1);
        a.faults = new WorldActionRunner.Fault[](1);
        a.faults[0] = WorldActionRunner.Fault(TOKEN, UNDECLARED_SLOT, bytes32(uint256(1)));
        _rejectNew(s, 0, a, _eDomain(TOKEN, UNDECLARED_SLOT, WorldActionRunner.KIND_FAULT));
        a.faults[0] = WorldActionRunner.Fault(STRANGER, bytes32(0), bytes32(uint256(1)));
        _rejectNew(s, 0, a, _eDomain(STRANGER, bytes32(0), WorldActionRunner.KIND_FAULT));
    }

    /// @notice run step 3: the origin is not declared (its nonce rises with every action); sender stays ACCOUNT.
    /// Mutant: drop the origin domain check.
    function test_worlds_run_step3_originOutsideDomain_revertsDomainViolation() public {
        (WorldSwap.Session memory s,,) = _open();
        WorldActionRunner.Action memory a = _transferAction(0, RECIPIENT, 1);
        a.origin = STRANGER;
        _rejectNew(s, 0, a, _eDomain(STRANGER, bytes32(0), WorldActionRunner.KIND_NONCE));
    }

    /// @notice run step 4: gas equal to the cap, in a frame with less gas left than the call needs. The runner error
    /// is a cause, never a contract revert, and nothing is journaled. Mutant: drop the gas guard (the call would run
    /// with a shortened limit and succeed).
    function test_worlds_run_step4_gasBeyondFrame_revertsRunnerGas() public {
        (bytes memory cause, uint256 journalLength) = this.h_gasScenario{gas: 20_000_000}(WorldActionRunner.GAS_CAP);
        assertEq(
            cause,
            abi.encodeWithSelector(WorldActionRunner.RunnerGas.selector, POS_NEW, WorldActionRunner.GAS_CAP),
            "cause"
        );
        assertEq(journalLength, 0, "journal unchanged");
    }

    /// @notice run step 7, storage: ACCOUNT approves a spender whose allowance slot is not declared.
    /// Mutant: drop the storage-write check.
    function test_worlds_run_step7_undeclaredSlotWrite_revertsDomainViolation() public {
        (WorldSwap.Session memory s,,) = _open();
        WorldActionRunner.Action memory a = _approveAction(0, OTHER_SPENDER, 5);
        _rejectNew(s, 0, a, _eDomain(TOKEN, allowanceSlotAccountOther, WorldActionRunner.KIND_STORAGE));
    }

    /// @notice run step 7, balance: ACCOUNT sends ETH to an undeclared address. Mutant: drop the balance check.
    function test_worlds_run_step7_undeclaredBalance_revertsDomainViolation() public {
        (WorldSwap.Session memory s,,) = _open();
        _rejectNew(
            s, 0, _transferAction(0, STRANGER, 1 ether), _eDomain(STRANGER, bytes32(0), WorldActionRunner.KIND_BALANCE)
        );
    }

    /// @notice run step 7, creation: the declared factory CREATE2s a sentinel at an undeclared address, once with a
    /// successful constructor and once with a reverting one (the reverted entry is checked too).
    /// Mutant: drop the Create check, or skip reverted entries.
    function test_worlds_run_step7_undeclaredCreate2_revertsDomainViolation() public {
        (WorldSwap.Session memory s,,) = _open();
        WorldActionRunner.Action memory a =
            _call(0, FACTORY, 0, abi.encodeCall(WorldSentinelFactory.deploy, (OTHER_SALT, SENTINEL_MARK)));
        _rejectNew(
            s, 0, a, _eDomain(_sentinelFor(OTHER_SALT, SENTINEL_MARK), bytes32(0), WorldActionRunner.KIND_CREATE)
        );

        a = _call(0, FACTORY, 0, abi.encodeCall(WorldSentinelFactory.deploy, (OTHER_SALT, type(uint256).max)));
        _expect(a, false, abi.encodeWithSelector(WorldSentinel.SentinelRefused.selector), _noLogs());
        _rejectNew(
            s, 0, a, _eDomain(_sentinelFor(OTHER_SALT, type(uint256).max), bytes32(0), WorldActionRunner.KIND_CREATE)
        );
    }

    /// @notice run step 8: a successful call whose swallowed subframe emitted a log. On Foundry 1.7.1 the log
    /// recorder keeps the reverted log (probe P-LOGS measured 2 recorded logs, and asserts it), so the committed
    /// events cannot be told apart and the runner refuses with RunnerUnsupported; nothing is journaled.
    /// Mutant: drop the reverted-frame log check of run step 8 (the action would be journaled with both logs).
    function test_worlds_run_step8_revertedSubframeLog_revertsRunnerUnsupported() public {
        (WorldSwap.Session memory s,,) = _open();
        WorldActionRunner.Action memory a = _call(0, LOGGER, 0, abi.encodeCall(WorldLogger.emitAndSwallow, ()));
        _expect(a, true, "", _logs(_plainLog(LOGGER, LOGGED_TOPIC, 0)));
        _rejectNew(
            s,
            0,
            a,
            abi.encodeWithSelector(
                WorldActionRunner.RunnerUnsupported.selector,
                POS_NEW,
                WorldActionRunner.UNSUPPORTED_LOGS_IN_REVERTED_FRAME
            )
        );
        assertEq(s.journals[0].length, 0, "journal unchanged");
    }

    // ===============================================================================================================
    // project and compare
    // ===============================================================================================================

    /// @notice project with no world loaded. Mutant: drop the active check.
    function test_worlds_project_noWorldLoaded_revertsNoActiveWorld() public {
        (WorldSwap.Session memory s,,) = _open();
        (, bytes memory cause) = WorldSwap.tryProject(s);
        assertEq(cause, abi.encodeWithSelector(WorldSwap.NoActiveWorld.selector), "cause");
    }

    /// @notice compare binds projections to their world: A's projection against B's, then A's against a copy with
    /// B's chain id. Mutant: drop the world or the chain id comparison.
    function test_worlds_compare_otherWorld_revertsProjectionWorldMismatch() public {
        (WorldSwap.Session memory s,,) = _open();
        WorldSwap.activate(s, 0);
        WorldStateReader.Projection memory pA = WorldSwap.project(s);
        WorldSwap.activate(s, 1);
        WorldStateReader.Projection memory pB = WorldSwap.project(s);

        assertEq(WorldStateReader.compare(pA, pA), "", "equal projections");
        assertEq(
            WorldStateReader.compare(pA, pB),
            abi.encodeWithSelector(WorldStateReader.ProjectionWorldMismatch.selector, uint8(0), uint8(1)),
            "world"
        );
        WorldStateReader.Projection memory pA2 = abi.decode(abi.encode(pA), (WorldStateReader.Projection));
        pA2.chainId = CHAIN_B;
        assertEq(
            WorldStateReader.compare(pA2, pA),
            abi.encodeWithSelector(WorldStateReader.ProjectionChainMismatch.selector, CHAIN_B, CHAIN_A),
            "chain id"
        );
    }

    /// @notice compare reports the first difference at its exact place. Each case changes one item of a copy of a
    /// real projection, so world, chain id and every other item are equal: an account address and a slot count
    /// (shape), an account field, a slot value, a token balance, an allowance, an EntryPoint nonce and two deposit
    /// fields. The reverting form gives the same bytes. Mutant: drop one comparison, or report another place.
    function test_worlds_compare_firstDifference_revertsExactCause() public {
        WorldStateReader.Domain memory d = _domain();
        WorldStateReader.Projection memory want = _at(_view(d), 0);
        uint256 r = _accountIndex(d, RECIPIENT);
        uint256 t = _accountIndex(d, TOKEN);
        assertEq(WorldStateReader.compare(_at(want, 0), want), "", "equal copies");

        WorldStateReader.Projection memory got = _at(want, 0);
        got.accounts[r].account = STRANGER;
        _rejectCompare(got, want, _eShape(WorldStateReader.TABLE_ACCOUNTS, r));

        got = _at(want, 0);
        got.accounts[t].values = new bytes32[](want.accounts[t].values.length - 1);
        _rejectCompare(got, want, _eShape(WorldStateReader.TABLE_SLOTS, t));

        got = _at(want, 0);
        got.accounts[t].codeHash = keccak256("other code");
        _rejectCompare(got, want, _eValue(WorldStateReader.TABLE_ACCOUNTS, t, WorldStateReader.ACCOUNT_CODE_HASH));

        got = _at(want, 0);
        got.accounts[r].nonce += 1;
        _rejectCompare(got, want, _eValue(WorldStateReader.TABLE_ACCOUNTS, r, WorldStateReader.ACCOUNT_NONCE));

        got = _at(want, 0);
        got.accounts[r].balance += 1;
        bytes memory balanceCause = _eValue(WorldStateReader.TABLE_ACCOUNTS, r, WorldStateReader.ACCOUNT_BALANCE);
        _rejectCompare(got, want, balanceCause);
        Expect.expectRevertExact(address(this), 0, abi.encodeCall(this.h_assertEqual, (got, want)), balanceCause);

        got = _at(want, 0);
        got.accounts[t].values[2] = bytes32(uint256(got.accounts[t].values[2]) ^ 1);
        _rejectCompare(got, want, _eValue(WorldStateReader.TABLE_SLOTS, t, 2));

        got = _at(want, 0);
        got.tokenBalances[1] += 1;
        _rejectCompare(got, want, _eValue(WorldStateReader.TABLE_TOKEN_BALANCES, 1, 0));

        got = _at(want, 0);
        got.allowances[0] += 1;
        _rejectCompare(got, want, _eValue(WorldStateReader.TABLE_ALLOWANCES, 0, 0));

        got = _at(want, 0);
        got.epNonces[0] += 1;
        _rejectCompare(got, want, _eValue(WorldStateReader.TABLE_EP_NONCES, 0, 0));

        got = _at(want, 0);
        got.epDeposits[1].staked = true;
        _rejectCompare(got, want, _eValue(WorldStateReader.TABLE_EP_DEPOSITS, 1, WorldStateReader.DEPOSIT_STAKED));

        got = _at(want, 0);
        got.epDeposits[0].withdrawTime = 1;
        _rejectCompare(
            got, want, _eValue(WorldStateReader.TABLE_EP_DEPOSITS, 0, WorldStateReader.DEPOSIT_WITHDRAW_TIME)
        );
    }

    /// @notice read fails with ReadFailed when a semantic view returns data of the wrong length: the domain names an
    /// address without code as a token, so balanceOf succeeds with empty returndata. The domain is well formed (the
    /// new key is sorted first and its addresses are declared), so begin and activate pass and the read reaches the
    /// first token-balance entry. Mutant: drop the returndata length check of read.
    function test_worlds_read_tokenWithoutCode_revertsReadFailed() public {
        WorldStateReader.Domain memory d = _withStrangerToken(_domain());
        WorldSwap.Session memory s = WorldSwap.begin(_ctx(0), _ctx(1), d);
        WorldSwap.activate(s, 0);
        Expect.expectRevertExact(
            address(this),
            0,
            abi.encodeCall(this.h_project, (s)),
            abi.encodeWithSelector(
                WorldStateReader.ReadFailed.selector, WorldStateReader.TABLE_TOKEN_BALANCES, uint256(0)
            )
        );
    }

    // ===============================================================================================================
    // Helpers
    // ===============================================================================================================

    /// @notice `d` with STRANGER declared as an account and a token-balance key (STRANGER, ACCOUNT) in front.
    function _withStrangerToken(WorldStateReader.Domain memory d)
        internal
        pure
        returns (WorldStateReader.Domain memory)
    {
        WorldStateReader.DomainAccount[] memory acc = new WorldStateReader.DomainAccount[](d.accounts.length + 1);
        for (uint256 i = 0; i < d.accounts.length; i++) {
            acc[i] = d.accounts[i];
        }
        acc[d.accounts.length] = _entry(STRANGER, new bytes32[](0));
        _sortAccounts(acc);
        d.accounts = acc;

        // STRANGER < TOKEN, so the new key sorts first.
        WorldStateReader.TokenBalanceKey[] memory keys =
            new WorldStateReader.TokenBalanceKey[](d.tokenBalances.length + 1);
        keys[0] = WorldStateReader.TokenBalanceKey(STRANGER, ACCOUNT);
        for (uint256 i = 0; i < d.tokenBalances.length; i++) {
            keys[i + 1] = d.tokenBalances[i];
        }
        d.tokenBalances = keys;
        return d;
    }

    function _rejectCompare(
        WorldStateReader.Projection memory got,
        WorldStateReader.Projection memory want,
        bytes memory cause
    ) internal pure {
        assertEq(WorldStateReader.compare(got, want), cause, "compare cause");
    }

    function _eShape(uint8 table, uint256 index) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(WorldStateReader.ProjectionShapeMismatch.selector, table, index);
    }

    function _eValue(uint8 table, uint256 index, uint256 sub) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(WorldStateReader.ProjectionMismatch.selector, table, index, sub);
    }

    function _baseModel() internal view returns (Model memory m) {
        m.accountNonce = vm.getNonce(ACCOUNT);
        m.accountBalance = ACCOUNT.balance;
        m.recipientBalance = RECIPIENT.balance;
        m.entryPointBalance = ENTRYPOINT.balance;
    }

    function _modelPost(
        WorldStateReader.Domain memory d,
        WorldStateReader.Projection memory base,
        uint8 world,
        Model memory m
    ) internal view returns (WorldStateReader.Projection memory p) {
        p = _at(base, world);
        _patchNonce(p, d, ACCOUNT, m.accountNonce);
        _patchBalance(p, d, ACCOUNT, m.accountBalance);
        _patchBalance(p, d, RECIPIENT, m.recipientBalance);
        _patchBalance(p, d, ENTRYPOINT, m.entryPointBalance);
        _patchSlot(p, d, ENTRYPOINT, _epNonceSlot(ACCOUNT, 0), bytes32(m.epNonce));
        _patchSlot(p, d, ENTRYPOINT, _epDepositSlot(ACCOUNT), bytes32(m.deposit));
        _patchSlot(p, d, TOKEN, allowanceSlotAccountSpender, bytes32(m.allowance));
        _patchAllowance(p, d, ACCOUNT, SPENDER, m.allowance);
        _patchEpNonce(p, d, ACCOUNT, m.epNonce);
        _patchDeposit(p, d, ACCOUNT, m.deposit);
    }

    /// @notice Runs the four effects on `world`, each as one journaled action with its full oracle; `m` follows.
    /// Every action raises the origin nonce by one (the runner emulates the transaction nonce).
    function _runScript(
        WorldSwap.Session memory s,
        WorldStateReader.Domain memory d,
        WorldStateReader.Projection memory base,
        uint8 world,
        Model memory m,
        Script memory sc
    ) internal {
        WorldActionRunner.Action memory a;
        for (uint256 i = 0; i < sc.increments; i++) {
            a = _call(world, ENTRYPOINT, 0, abi.encodeCall(INonceManager.incrementNonce, (uint192(0))));
            m.epNonce += 1;
            m.accountNonce += 1;
            _expectPost(a, _modelPost(d, base, world, m));
            _applyOk(s, world, a);
        }

        a = _call(world, ENTRYPOINT, sc.deposit, abi.encodeCall(IStakeManager.depositTo, (ACCOUNT)));
        m.deposit += sc.deposit;
        m.accountBalance -= sc.deposit;
        m.entryPointBalance += sc.deposit;
        m.accountNonce += 1;
        _expect(a, true, "", _logs(_depositedLog(ACCOUNT, m.deposit)));
        _expectPost(a, _modelPost(d, base, world, m));
        _applyOk(s, world, a);

        a = _approveAction(world, SPENDER, sc.allowance);
        m.allowance = sc.allowance;
        m.accountNonce += 1;
        _expectPost(a, _modelPost(d, base, world, m));
        _applyOk(s, world, a);

        a = _transferAction(world, RECIPIENT, sc.transfer);
        m.accountBalance -= sc.transfer;
        m.recipientBalance += sc.transfer;
        m.accountNonce += 1;
        _expectPost(a, _modelPost(d, base, world, m));
        _applyOk(s, world, a);
    }

    /// @notice The loaded world equals `m`: full projection, then each effect read directly from the EVM.
    function _assertModel(
        WorldSwap.Session memory s,
        WorldStateReader.Domain memory d,
        WorldStateReader.Projection memory base,
        uint8 world,
        Model memory m
    ) internal view {
        _assertProjection(
            WorldSwap.project(s), _modelPost(d, base, world, m), world == 0 ? string("world A") : string("world B")
        );
        assertEq(block.chainid, world == 0 ? CHAIN_A : CHAIN_B, "chain id");
        assertEq(INonceManager(ENTRYPOINT).getNonce(ACCOUNT, 0), m.epNonce, "EntryPoint nonce");
        assertEq(IStakeManager(ENTRYPOINT).getDepositInfo(ACCOUNT).deposit, m.deposit, "EntryPoint deposit");
        assertEq(ENTRYPOINT.balance, m.entryPointBalance, "EntryPoint ETH balance");
        assertEq(IWorldErc20(TOKEN).allowance(ACCOUNT, SPENDER), m.allowance, "allowance");
        assertEq(RECIPIENT.balance, m.recipientBalance, "recipient balance");
        assertEq(ACCOUNT.balance, m.accountBalance, "account balance");
        assertEq(vm.getNonce(ACCOUNT), m.accountNonce, "account EVM nonce");
    }

    /// @notice World A after stage 1 (sentinel created) or stage 2 (sentinel spawned a child).
    function _sentinelStage(WorldStateReader.Domain memory d, WorldStateReader.Projection memory base, uint8 stage)
        internal
        pure
        returns (WorldStateReader.Projection memory p)
    {
        address sentinel = _sentinel();
        p = _at(base, 0);
        _addNonce(p, d, ACCOUNT, stage);
        _subBalance(p, d, ACCOUNT, SENTINEL_VALUE);
        _addNonce(p, d, FACTORY, 1);
        _patchCode(p, d, sentinel, type(WorldSentinel).runtimeCode);
        _patchNonce(p, d, sentinel, stage);
        _patchBalance(p, d, sentinel, SENTINEL_VALUE);
        _patchSlot(p, d, sentinel, bytes32(0), bytes32(SENTINEL_MARK + stage - 1));
        if (stage == 2) {
            _patchCode(p, d, _sentinelChild(), type(WorldChild).runtimeCode);
            _patchNonce(p, d, _sentinelChild(), 1);
        }
    }

    function _assertSentinel(address sentinel, bool present) internal view {
        if (present) {
            assertEq(sentinel.code, type(WorldSentinel).runtimeCode, "sentinel code");
            assertEq(vm.getNonce(sentinel), 2, "sentinel nonce");
            assertEq(sentinel.balance, SENTINEL_VALUE, "sentinel balance");
            assertEq(uint256(vm.load(sentinel, bytes32(0))), SENTINEL_MARK + 1, "sentinel storage");
            assertGt(_sentinelChild().code.length, 0, "sentinel child");
        } else {
            assertEq(sentinel.code.length, 0, "sentinel code");
            assertEq(vm.getNonce(sentinel), 0, "sentinel nonce");
            assertEq(sentinel.balance, 0, "sentinel balance");
            assertEq(vm.load(sentinel, bytes32(0)), bytes32(0), "sentinel storage");
            assertEq(_sentinelChild().code.length, 0, "sentinel child");
        }
    }

    /// @notice World A after ACCOUNT approved SPENDER for `amount` in one action.
    function _approvePost(WorldStateReader.Domain memory d, WorldStateReader.Projection memory base, uint256 amount)
        internal
        view
        returns (WorldStateReader.Projection memory p)
    {
        p = _at(base, 0);
        _addNonce(p, d, ACCOUNT, 1);
        _patchSlot(p, d, TOKEN, allowanceSlotAccountSpender, bytes32(amount));
        _patchAllowance(p, d, ACCOUNT, SPENDER, amount);
    }

    function _recordAction(uint8 world, uint64 timestamp) internal pure returns (WorldActionRunner.Action memory a) {
        a = _call(world, RECORDER, 0, abi.encodeCall(WorldRecorder.record, ()));
        a.ctx.timestamp = timestamp;
        _expect(a, true, "", _noLogs());
    }

    function _assertContext(WorldActionRunner.Context memory c) internal view {
        assertEq(block.chainid, c.chainId, "chain id");
        assertEq(block.number, c.number, "block number");
        assertEq(block.timestamp, c.timestamp, "timestamp");
        assertEq(block.basefee, c.basefee, "basefee");
        assertEq(block.coinbase, c.coinbase, "coinbase");
        assertEq(block.prevrandao, uint256(c.prevrandao), "prevrandao");
        assertEq(tx.gasprice, c.gasprice, "gasprice");
    }

    function _assertRecord(
        WorldSwap.JournalRecord memory r,
        bytes32 tag,
        uint32 index,
        bytes32 prevLink,
        WorldActionRunner.Action memory a,
        WorldStateReader.Projection memory post
    ) internal pure {
        bytes memory enc = _encode(a);
        assertEq(r.worldTag, tag, "record tag");
        assertEq(r.index, index, "record index");
        assertEq(r.prevLink, prevLink, "record predecessor");
        assertEq(r.encodedAction, enc, "record encoding");
        assertEq(r.actionHash, keccak256(enc), "record action hash");
        assertEq(
            r.outcomeHash,
            _outcomeHash(a.expected.success, a.expected.returndata, a.expected.events),
            "record outcome hash"
        );
        assertEq(r.projectionHash, keccak256(abi.encode(post)), "record projection hash");
        assertEq(
            r.link,
            keccak256(abi.encode(tag, index, prevLink, r.actionHash, r.outcomeHash, r.projectionHash)),
            "record link"
        );
    }

    /// @notice The action that _sessionWithRecords journals at position `i` of A.
    function _recordsAction(uint256 i) internal pure returns (WorldActionRunner.Action memory) {
        return _transferAction(0, RECIPIENT, 1 + i);
    }

    /// @notice An open session with `count` valid records in A's journal (small ETH transfers, distinct amounts).
    function _sessionWithRecords(uint256 count) internal returns (WorldSwap.Session memory s) {
        s = WorldSwap.begin(_ctx(0), _ctx(1), _domain());
        for (uint256 i = 0; i < count; i++) {
            WorldSwap.applyAction(s, 0, _recordsAction(i));
        }
    }

    /// @notice A consistently sealed position-0 record of A holding the test-side encoding of `a`. Its outcome and
    /// projection hashes are zero: the checks these records target run before any replay.
    function _forged(WorldSwap.Session memory s, WorldActionRunner.Action memory a)
        internal
        pure
        returns (WorldSwap.JournalRecord memory)
    {
        bytes32 tag = _tagOf(s, 0);
        return _seal(tag, 0, _genesis(tag), _encode(a), bytes32(0), bytes32(0));
    }

    function _withoutAccount(WorldStateReader.Domain memory d, address account)
        internal
        pure
        returns (WorldStateReader.Domain memory)
    {
        WorldStateReader.DomainAccount[] memory kept = new WorldStateReader.DomainAccount[](d.accounts.length - 1);
        uint256 n = 0;
        for (uint256 i = 0; i < d.accounts.length; i++) {
            if (d.accounts[i].account != account) kept[n++] = d.accounts[i];
        }
        d.accounts = kept;
        return d;
    }

    function _withoutSlot(WorldStateReader.Domain memory d, address account, bytes32 slot)
        internal
        pure
        returns (WorldStateReader.Domain memory)
    {
        WorldStateReader.DomainAccount memory e = d.accounts[_accountIndex(d, account)];
        bytes32[] memory kept = new bytes32[](e.slots.length - 1);
        uint256 n = 0;
        for (uint256 i = 0; i < e.slots.length; i++) {
            if (e.slots[i] != slot) kept[n++] = e.slots[i];
        }
        e.slots = kept;
        return d;
    }

    function _flat(uint8 world, uint256 position) internal pure returns (uint256) {
        return (uint256(world) << 128) | position;
    }

    function _rejectBegin(
        WorldActionRunner.Context memory a,
        WorldActionRunner.Context memory b,
        WorldStateReader.Domain memory d,
        bytes memory want
    ) internal {
        (WorldSwap.Session memory s, bytes memory cause) = WorldSwap.tryBegin(a, b, d);
        assertEq(cause, want, "begin cause");
        assertFalse(s.open, "a refused begin leaves the session closed");
    }

    /// @notice A cause of activate steps 1-4: exact bytes, and the Session (base id, loaded world, journals) is
    /// unchanged.
    function _rejectActivateStatic(WorldSwap.Session memory s, uint8 world, bytes memory want) internal {
        uint256 baseId = s.baseSnapshot;
        uint8 active = s.active;
        bytes32 journals = keccak256(abi.encode(s.journals));
        assertEq(WorldSwap.tryActivate(s, world), want, "activate cause");
        assertEq(s.baseSnapshot, baseId, "base id unchanged");
        assertEq(s.active, active, "loaded world unchanged");
        assertEq(keccak256(abi.encode(s.journals)), journals, "journals unchanged");
    }

    /// @notice A cause of activate from step 6 on: exact bytes, and no world is loaded.
    function _rejectActivateLate(WorldSwap.Session memory s, uint8 world, bytes memory want) internal {
        assertEq(WorldSwap.tryActivate(s, world), want, "activate cause");
        assertEq(s.active, NONE, "a late cause unloads the world");
    }

    /// @notice A cause of applyAction step 1: exact bytes, no cheatcode ran (base id and loaded world unchanged) and
    /// both journals unchanged.
    function _rejectNewStatic(
        WorldSwap.Session memory s,
        uint8 world,
        WorldActionRunner.Action memory a,
        bytes memory want
    ) internal {
        uint256 baseId = s.baseSnapshot;
        uint8 active = s.active;
        _rejectNew(s, world, a, want);
        assertEq(s.baseSnapshot, baseId, "base id unchanged");
        assertEq(s.active, active, "loaded world unchanged");
    }

    /// @notice A cause of applyAction: exact bytes and both journals unchanged (a runner or comparison cause is never
    /// journaled as an outcome).
    function _rejectNew(WorldSwap.Session memory s, uint8 world, WorldActionRunner.Action memory a, bytes memory want)
        internal
    {
        bytes32 journals = keccak256(abi.encode(s.journals));
        (, bytes memory cause) = WorldSwap.tryApplyAction(s, world, a);
        assertEq(cause, want, "apply cause");
        assertEq(keccak256(abi.encode(s.journals)), journals, "journals unchanged");
    }

    function _eIncomplete(uint256 position, uint8 missing) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(WorldActionRunner.IncompleteContext.selector, position, missing);
    }

    function _eField(uint256 position, uint8 field, uint256 value) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(WorldActionRunner.FieldOutOfRange.selector, position, field, value);
    }

    function _eShared(uint8 kind, uint256 first, uint256 second) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(WorldSwap.SharedBuffer.selector, kind, first, second);
    }

    function _eOracle(uint8 what, uint256 item) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(WorldSwap.OracleMismatch.selector, POS_NEW, what, item);
    }

    function _eDomain(address account, bytes32 slot, uint8 kind) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(WorldActionRunner.DomainViolation.selector, POS_NEW, account, slot, kind);
    }

    function test_worlds_sender_origin_and_fault_replayed() public {
        (WorldSwap.Session memory s, WorldStateReader.Domain memory d, WorldStateReader.Projection memory base) =
            _open();

        for (uint8 world = 0; world < 2; world++) {
            address sender = world == 0 ? RECIPIENT : ACCOUNT;
            address origin = world == 0 ? SPENDER : RECIPIENT;
            uint256 mark = world == 0 ? 777 : 888;
            WorldActionRunner.Action memory a = _call(world, RECORDER, 0, abi.encodeCall(WorldRecorder.observe, ()));
            a.sender = sender;
            a.origin = origin;
            a.faults = new WorldActionRunner.Fault[](1);
            a.faults[0] = WorldActionRunner.Fault(RECORDER, bytes32(0), bytes32(mark));
            _expect(a, true, abi.encode(sender, origin, mark), _noLogs());

            WorldStateReader.Projection memory post = _at(base, world);
            _addNonce(post, d, origin, 1);
            // A nonzero nonce makes either code-free origin an existing account.
            _patchCode(post, d, origin, bytes(""));
            _patchSlot(post, d, RECORDER, bytes32(0), bytes32(mark));
            _expectPost(a, post);
            _applyOk(s, world, a);
        }

        for (uint8 step = 0; step < 4; step++) {
            uint8 world = step % 2;
            WorldSwap.activate(s, world);
            assertEq(uint256(vm.load(RECORDER, bytes32(0))), world == 0 ? 777 : 888, "fault restored by replay");
        }
    }

    function testFuzz_worlds_reader_keyed_nonce(uint192 key) public {
        if (key == 0) key = 1;

        WorldStateReader.Domain memory d = _domain();
        d.epNonces = new WorldStateReader.EpNonceKey[](2);
        d.epNonces[0] = WorldStateReader.EpNonceKey(ACCOUNT, 0);
        d.epNonces[1] = WorldStateReader.EpNonceKey(ACCOUNT, key);

        uint256 ep = _accountIndex(d, ENTRYPOINT);
        bytes32[] memory oldSlots = d.accounts[ep].slots;
        bytes32[] memory slots = new bytes32[](oldSlots.length + 1);
        for (uint256 i = 0; i < oldSlots.length; i++) {
            slots[i] = oldSlots[i];
        }
        slots[oldSlots.length] = _epNonceSlot(ACCOUNT, key);
        d.accounts[ep] = _entry(ENTRYPOINT, slots);

        assertEq(WorldStateReader.epNonceSlot(ACCOUNT, key), _epNonceSlot(ACCOUNT, key), "keyed raw slot");

        vm.prank(ACCOUNT);
        INonceManager(ENTRYPOINT).incrementNonce(0);
        for (uint256 i = 0; i < 3; i++) {
            vm.prank(ACCOUNT);
            INonceManager(ENTRYPOINT).incrementNonce(key);
        }

        WorldStateReader.Projection memory base = _view(d);
        assertEq(base.epNonces[0], 1, "zero key");
        assertEq(base.epNonces[1], (uint256(key) << 64) | 3, "nonzero key");

        WorldSwap.Session memory s = WorldSwap.begin(_ctx(0), _ctx(1), d);
        for (uint8 step = 0; step < 4; step++) {
            uint8 world = step % 2;
            WorldSwap.activate(s, world);
            _assertProjection(WorldSwap.project(s), _at(base, world), "keyed nonce");
        }
    }

    function test_worlds_reader_and_compare_all_deposit_fields() public {
        vm.warp(1_000_000);
        vm.prank(ACCOUNT);
        IStakeManager(ENTRYPOINT).addStake{value: 1 ether}(31);
        vm.prank(BATCH);
        IStakeManager(ENTRYPOINT).addStake{value: 2 ether}(47);
        vm.prank(BATCH);
        IStakeManager(ENTRYPOINT).unlockStake();

        WorldStateReader.Domain memory d = _domain();
        WorldStateReader.Projection memory base = _view(d);
        assertTrue(base.epDeposits[0].staked, "locked stake");
        assertEq(base.epDeposits[0].stake, 1 ether, "locked amount");
        assertEq(base.epDeposits[0].unstakeDelaySec, 31, "locked delay");
        assertFalse(base.epDeposits[1].staked, "unlocked stake");
        assertEq(base.epDeposits[1].stake, 2 ether, "unlocked amount");
        assertEq(base.epDeposits[1].unstakeDelaySec, 47, "unlocked delay");
        assertEq(base.epDeposits[1].withdrawTime, 1_000_047, "withdraw time");

        WorldSwap.Session memory s = WorldSwap.begin(_ctx(0), _ctx(1), d);
        for (uint8 step = 0; step < 4; step++) {
            uint8 world = step % 2;
            WorldSwap.activate(s, world);
            _assertProjection(WorldSwap.project(s), _at(base, world), "stake fields");
        }

        WorldStateReader.Projection memory want = _at(base, 0);
        for (uint8 field = 0; field < 5; field++) {
            WorldStateReader.Projection memory got = _at(want, 0);
            WorldStateReader.DepositView memory v = got.epDeposits[1];
            if (field == 0) v.deposit += 1;
            else if (field == 1) v.staked = !v.staked;
            else if (field == 2) v.stake += 1;
            else if (field == 3) v.unstakeDelaySec += 1;
            else v.withdrawTime += 1;

            _rejectCompare(got, want, _eValue(WorldStateReader.TABLE_EP_DEPOSITS, 1, field));
        }
    }

    function testFuzz_worlds_body_wrong_uint8_width(uint248 high, uint8 low) public {
        bytes memory body = abi.encode(_transferAction(0, RECIPIENT, 1));
        uint256 badKind = (uint256(high) << 8) | 0x100 | uint256(low);
        assembly ("memory-safe") {
            mstore(add(body, 64), badKind)
        }
        _rejectMalformedBody(body);
    }

    function testFuzz_worlds_body_dynamic_offset_outside(uint8 field, uint64 distance) public {
        bytes memory body = abi.encode(_transferAction(0, RECIPIENT, 1));
        uint256 slot = 14 + uint256(field % 3);
        uint256 outside = body.length + 32 + uint256(distance);
        assembly ("memory-safe") {
            mstore(add(add(body, 64), mul(slot, 32)), outside)
        }
        _rejectMalformedBody(body);
    }

    function testFuzz_worlds_body_missing_static_fields(uint8 words) public {
        bytes memory full = abi.encode(_transferAction(0, RECIPIENT, 1));
        bytes memory body = new bytes(32 + uint256(words % 17) * 32);
        for (uint256 i = 0; i < body.length; i++) {
            body[i] = full[i];
        }
        _rejectMalformedBody(body);
    }

    function _rejectMalformedBody(bytes memory body) internal {
        WorldSwap.Session memory s = _sessionWithRecords(0);
        bytes32 tag = _tagOf(s, 0);
        bytes memory encoded = abi.encodePacked(ACTION_MAGIC, uint32(body.length), body);
        s.journals[0] = _journal(_seal(tag, 0, _genesis(tag), encoded, bytes32(0), bytes32(0)));

        WorldStateReader.Projection memory before = _view(s.domain);
        Expect.expectRevertExact(address(this), 0, abi.encodeCall(this.h_activate, (s, uint8(0))), bytes(""));
        _assertProjection(_view(s.domain), before, "malformed body has no effects");
    }
}
