// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {Expect} from "../lib/Expect.sol";
import {EHashOpening} from "../lib/GlauxEncoder.sol";
import {BirthKit, BBirth} from "../base/BirthKit.sol";
import {WorldSwap} from "../base/WorldSwap.sol";
import {WorldStateReader} from "../base/WorldStateReader.sol";
import {WorldActionRunner} from "../base/WorldActionRunner.sol";
import {WorldBirth} from "./WorldBirth.sol";

/// @notice Qualification of the journaled birth: a real birth through GlauxEntry with the kit's Entry calldata is an
/// action of each world's journal, it is recreated by the replay, and the probes show that a birth in one world only,
/// a different segment in each world and a replay that loses the birth are all visible.
/// @dev Needs the GlauxAccount and GlauxEntry artifacts (the setUp of the shared base deploys the first, installEntry
/// the second). Every expected value is computed here from the spec formulas of the shared base and from plain EVM
/// reads, never from WorldBirth: the library only builds the actions and domains that the tests compare. Births with
/// m > 0: each waits for the post-quantum proof format. "Mutant:" names the helper mutation that a test qualifies.
contract WorldBirthQualificationTest is BirthKit {
    uint8 internal constant NONE = type(uint8).max;
    uint256 internal constant POS_NEW = type(uint256).max;
    uint64 internal constant CHAIN_A = 1001;
    uint64 internal constant CHAIN_B = 2002;

    /// @dev Topic of Configured(n, slotHash[4], pqEpoch, keyId[4], salt) (spec §5.8, line 1303).
    bytes32 internal constant CONFIGURED_REF = keccak256("Configured(uint8,bytes32[4],uint32,bytes32[4],bytes32)");

    // Formulas of WorldSwap and WorldActionRunner, written out again so the tests do not read the constants under test.
    string internal constant WORLD_TAG_DOMAIN = "glaux.world";
    string internal constant GENESIS_DOMAIN = "glaux.world.genesis";
    bytes4 internal constant ACTION_MAGIC = bytes4(keccak256("glaux.world.action/1"));

    /// @dev Last byte of r in a kind-1 BirthCurveProofs element: kind(1) || key(64) || r(32) || s(32).
    uint256 internal constant KIND1_R_LAST_BYTE = 1 + 64 + 31;
    /// @dev Last byte of signCount in a 37-byte authenticatorData: rpIdHash(32) || flags(1) || signCount(4).
    uint256 internal constant SIGN_COUNT_LAST_BYTE = 36;

    bytes32 internal constant UNDECLARED_SLOT = keccak256("glaux.world.birth.test.undeclared");
    /// @dev An address that no birth domain declares.
    address internal constant OUTSIDER = address(uint160(0xD001));

    function setUp() public override {
        super.setUp();
        installEntry();
    }

    /// @notice Reverting-form entry point of WorldBirth.fromKit, called only through Expect.expectRevertExact.
    function h_fromKit(BBirth memory b, bytes memory data) external pure returns (WorldBirth.Birth memory) {
        return WorldBirth.fromKit(b, data);
    }

    // ===============================================================================================================
    // The helpers against the kit and the spec
    // ===============================================================================================================

    /// @notice WorldBirth's addresses, slots, bits, domains and formulas equal those of the shared base and kit.
    /// Mutant: any constant or formula of WorldBirth changed.
    function test_worlds_birth_constants_matchBase() public pure {
        assertEq(WorldBirth.NICK, NICK, "Nick");
        assertEq(WorldBirth.IMPL, IMPL_ADDR, "implementation");
        assertEq(WorldBirth.ENTRY, ENTRY_ADDR, "GlauxEntry");
        assertEq(WorldBirth.STATE_SLOT, bytes32(STATE_SLOT), "STATE_SLOT");
        assertEq(WorldBirth.PQ_ROOT_SLOT, bytes32(PQ_ROOT_SLOT), "PQ_ROOT_SLOT");
        assertEq(WorldBirth.MODULE_SLOT, bytes32(MODULE_SLOT), "MODULE_SLOT");
        assertEq(WorldBirth.MODULE_HASH_SLOT, bytes32(MODULE_HASH_SLOT), "MODULE_HASH_SLOT");
        assertEq(WorldBirth.BIRTH_TYPEHASH, BIRTH_TYPEHASH, "BIRTH_TYPEHASH");
        assertEq(WorldBirth.CONFIGURED_TOPIC, CONFIGURED_REF, "Configured topic");
        assertEq(WorldBirth.cloneRuntime(), cloneRuntime(IMPL_ADDR), "clone runtime");
        bytes32[3] memory cs = [bytes32(0), keccak256("glaux.world.birth.test.c"), bytes32(type(uint256).max)];
        for (uint256 i = 0; i < cs.length; i++) {
            bytes32 c = cs[i];
            assertEq(WorldBirth.accountOf(c), cloneAddress(c), "create2 address");
            assertEq(WorldBirth.bornWord(c), birthWord(c), "born state word");
            for (uint8 j = 0; j < 4; j++) {
                bytes32 subject = keccak256(abi.encode("glaux.world.birth.test.subject", i, j));
                assertEq(WorldBirth.birthDigest(cloneAddress(c), c, j, subject), birthDigest(c, j, subject), "digest");
            }
        }
        WorldActionRunner.Context memory x = WorldBirth.context(CHAIN_B, 7, 9);
        assertEq(WorldActionRunner.validateContext(x, POS_NEW), bytes(""), "context complete and in range");
        assertEq(x.chainId, CHAIN_B, "context chain id");
        assertEq(x.number, 7, "context number");
        assertEq(x.timestamp, 9, "context timestamp");
    }

    /// @notice fromKit keeps the kit's birth and sends exactly the kit's entryCalldata(c, segment, ""); the birth
    /// action is one ACTION_CALL to GlauxEntry with value 0 and the oracle abi.encode(acct) plus one Configured; the
    /// refused form expects the exact error and no event; withSegment keeps c and the account. n = 3 and n = 4.
    /// Mutant: another target, value, data or oracle in birthAction, or a shared buffer in withSegment.
    function test_worlds_birth_action_isKitEntryCall() public pure {
        BBirth[] memory bs = _births(0x11, 0x12);
        for (uint256 i = 0; i < bs.length; i++) {
            BBirth memory b = bs[i];
            WorldBirth.Birth memory w = _kitBirth(b);
            assertEq(w.data, entryCalldata(b.c, b.segment, ""), "kit Entry calldata");
            assertEq(w.segment, b.segment, "segment");
            assertEq(w.account, b.acct, "account");
            assertEq(w.c, b.c, "c");
            assertEq(w.entry, ENTRY_ADDR, "entry");
            _assertOpeningFields(w, b.h);

            WorldActionRunner.Action memory a = WorldBirth.birthAction(w, _ctx(1), ORIGIN, CALLER);
            assertEq(a.kind, 0, "ACTION_CALL");
            assertEq(abi.encode(a.ctx), abi.encode(_ctx(1)), "context");
            assertEq(a.sender, ORIGIN, "sender");
            assertEq(a.origin, CALLER, "origin");
            assertEq(a.to, ENTRY_ADDR, "to GlauxEntry");
            assertEq(a.value, 0, "value");
            assertEq(a.data, entryCalldata(b.c, b.segment, ""), "data");
            assertEq(a.faults.length, 0, "faults");
            assertTrue(a.expected.success, "oracle: success");
            assertEq(a.expected.returndata, abi.encode(b.acct), "oracle: factory return");
            _assertConfigured(a.expected.events, b);
            assertEq(a.expected.unmodelledWords.length, 1 + b.n, "oracle: unmodelled list count");
            for (uint256 j = 0; j < 1 + b.n; j++) {
                assertEq(a.expected.unmodelledWords[j].length, 0, "oracle: no unmodelled word");
            }
            assertFalse(a.expected.checkProjection, "oracle: no projection until set");
            assertEq(WorldActionRunner.validateAction(a, POS_NEW), bytes(""), "action valid");

            a = WorldBirth.rejectedBirthAction(w, _ctx(0), ORIGIN, ORIGIN, errBadAuth());
            assertEq(a.data, entryCalldata(b.c, b.segment, ""), "refused: data");
            assertFalse(a.expected.success, "refused: status");
            assertEq(a.expected.returndata, errBadAuth(), "refused: error");
            assertEq(a.expected.events.length, 0, "refused: no event");
            assertEq(a.expected.unmodelledWords.length, 0, "refused: no unmodelled list");

            bytes memory other = bytes.concat(b.segment, hex"00");
            WorldBirth.Birth memory v = WorldBirth.withSegment(w, other);
            assertEq(v.data, entryCalldata(b.c, other, ""), "withSegment: data");
            assertEq(v.c, b.c, "withSegment: c");
            assertEq(v.account, b.acct, "withSegment: account");
            assertEq(w.data, entryCalldata(b.c, b.segment, ""), "withSegment: source unchanged");
        }
    }

    /// @notice fromKit refuses bytes that are not the no-tail Entry calldata of the birth: a tail, another segment,
    /// another c. Mutant: drop the calldata check of fromKit.
    function test_worlds_birth_fromKit_otherCalldata_reverts() public {
        BBirth memory b = _birth3(0x13);
        bytes memory want = abi.encodeWithSignature(
            "Error(string)", "WorldBirth: not the Entry calldata of this birth without accountCallData"
        );
        bytes[] memory bad = new bytes[](3);
        bad[0] = entryCalldata(b.c, b.segment, hex"00");
        bad[1] = entryCalldata(b.c, bytes.concat(b.segment, hex"00"), "");
        bad[2] = entryCalldata(~b.c, b.segment, "");
        for (uint256 i = 0; i < bad.length; i++) {
            Expect.expectRevertExact(address(this), 0, abi.encodeCall(this.h_fromKit, (b, bad[i])), want);
        }
    }

    function testFuzz_worlds_birth_fromKit_malformedData_reverts(uint16 pos, uint8 mutation, bool four) public {
        BBirth memory b = four ? _birth4(0x13) : _birth3(0x13);
        bytes memory data = entryCalldata(b.c, b.segment, "");
        uint256 index = uint256(pos) % data.length;
        if ((mutation & 1) == 0) {
            data[index] = data[index] ^ bytes1(uint8(1 << ((mutation >> 1) & 7)));
        } else {
            data = _prefix(data, index);
        }
        bytes memory want = abi.encodeWithSignature(
            "Error(string)", "WorldBirth: not the Entry calldata of this birth without accountCallData"
        );
        Expect.expectRevertExact(address(this), 0, abi.encodeCall(this.h_fromKit, (b, data)), want);
    }

    function testFuzz_worlds_birth_fromKit_wrongAccount_reverts(uint160 delta) public {
        BBirth memory b = _birth3(0x13);
        bytes memory data = entryCalldata(b.c, b.segment, "");
        b.acct = address(uint160(b.acct) ^ (delta == 0 ? uint160(1) : delta));
        bytes memory want = abi.encodeWithSignature("Error(string)", "WorldBirth: the account is not create2(c)");
        Expect.expectRevertExact(address(this), 0, abi.encodeCall(this.h_fromKit, (b, data)), want);
    }

    /// @notice fromCurveKeys with the kit's keys gives the kit's opening: same slot hashes, c, address and
    /// HashOpening prefix of the segment (spec §5.6, line 1098). Mutant: another salt, epoch or slot hash formula.
    function test_worlds_birth_fromCurveKeys_sameOpeningAsKit() public pure {
        BBirth[] memory bs = _births(0x14, 0x15);
        for (uint256 i = 0; i < bs.length; i++) {
            BBirth memory b = bs[i];
            uint8[4] memory kinds;
            uint256[4] memory sks;
            for (uint256 j = 0; j < b.n; j++) {
                kinds[j] = b.keys[j].kind;
                sks[j] = b.keys[j].sk;
            }
            WorldBirth.Birth memory w = WorldBirth.fromCurveKeys(b.n, kinds, sks);
            assertEq(w.c, b.c, "c");
            assertEq(w.account, b.acct, "account");
            _assertOpeningFields(w, b.h);
            bytes memory opening = encodeHashOpening(b.h);
            assertEq(_prefix(w.segment, opening.length), opening, "HashOpening prefix");
            assertEq(w.data, entryCalldata(w.c, w.segment, ""), "Entry calldata");
        }
    }

    /// @notice birthDomain declares ENTRYPOINT, SENDER_CREATOR, Nick, the implementation, GlauxEntry, the origin and
    /// every account with its four slots, strictly ascending; withAccount merges without duplicates and leaves its
    /// input unchanged. Mutant: a missing address or slot, an unsorted insert, an aliased copy.
    function test_worlds_birth_domain_coversEveryMutation() public pure {
        BBirth memory b3 = _birth3(0x16);
        BBirth memory b4 = _birth4(0x17);
        WorldStateReader.Domain memory d = WorldBirth.birthDomain(_two(b3.acct, b4.acct), ORIGIN);
        assertEq(WorldStateReader.validateDomain(d), bytes(""), "domain well formed");
        address[8] memory want = [ENTRYPOINT, SENDER_CREATOR, NICK, IMPL_ADDR, ENTRY_ADDR, ORIGIN, b3.acct, b4.acct];
        assertEq(d.accounts.length, want.length, "account count");
        for (uint256 i = 1; i < d.accounts.length; i++) {
            assertLt(uint160(d.accounts[i - 1].account), uint160(d.accounts[i].account), "accounts ascending");
        }
        bytes32[] memory four = _accountSlotsRef();
        for (uint256 k = 0; k < want.length; k++) {
            bytes32[] memory slots = d.accounts[_idx(d, want[k])].slots;
            if (want[k] == b3.acct || want[k] == b4.acct) {
                assertEq(slots, four, "account slots");
            } else {
                assertEq(slots.length, 0, "no slot on a fixture address");
            }
        }
        assertEq(d.tokenBalances.length + d.allowances.length + d.epNonces.length + d.epDeposits.length, 0, "tables");

        bytes32[] memory extra = new bytes32[](3);
        extra[0] = UNDECLARED_SLOT;
        extra[1] = bytes32(STATE_SLOT);
        extra[2] = UNDECLARED_SLOT;
        WorldStateReader.Domain memory e = WorldBirth.withAccount(d, b3.acct, extra);
        assertEq(WorldStateReader.validateDomain(e), bytes(""), "merged domain well formed");
        assertEq(e.accounts.length, want.length, "merge adds no account");
        assertEq(e.accounts[_idx(e, b3.acct)].slots.length, 5, "merge adds one slot");
        assertEq(d.accounts[_idx(d, b3.acct)].slots, four, "input unchanged");
        e = WorldBirth.withAccount(d, OUTSIDER, extra);
        assertEq(WorldStateReader.validateDomain(e), bytes(""), "inserted domain well formed");
        assertEq(e.accounts[_idx(e, OUTSIDER)].slots.length, 2, "insert keeps unique slots");
        assertEq(d.accounts.length, want.length, "input unchanged by insert");
    }

    // ===============================================================================================================
    // Journaled births
    // ===============================================================================================================

    /// @notice World 0 journals the births of b3 then b4, world 1 of b4 then b3, each with the kit's Entry calldata;
    /// each outcome is the factory return and one Configured, each projection the born state. A→B→A and B→A→B:
    /// every switch recreates the births of the loaded world from its journal only.
    /// Mutant: a birth copied into the EVM instead of journaled, or a replay that skips a record.
    function test_worlds_birth_journaledInEachWorld_replayRecreatesIt() public {
        BBirth memory b3 = _birth3(0x21);
        BBirth memory b4 = _birth4(0x22);
        (WorldSwap.Session memory s, WorldStateReader.Domain memory d, WorldStateReader.Projection memory base) =
            _open(_two(b3.acct, b4.acct));

        WorldStateReader.Projection memory p0 = _at(base, 0);
        _bornBy(p0, d, b3);
        _applyBirth(s, 0, b3, p0);
        _bornBy(p0, d, b4);
        _applyBirth(s, 0, b4, p0);

        WorldStateReader.Projection memory p1 = _at(base, 1);
        _bornBy(p1, d, b4);
        _applyBirth(s, 1, b4, p1);
        _bornBy(p1, d, b3);
        _applyBirth(s, 1, b3, p1);

        assertEq(s.journals[0].length, 2, "journal A");
        assertEq(s.journals[1].length, 2, "journal B");
        uint8[4] memory order = [uint8(0), 1, 0, 1];
        for (uint256 k = 0; k < order.length; k++) {
            WorldSwap.activate(s, order[k]);
            _assertProjection(WorldSwap.project(s), order[k] == 0 ? p0 : p1, "after switch");
            assertEq(stateOf(b3.acct), birthWord(b3.c), "b3 state after switch");
            assertEq(stateOf(b4.acct), birthWord(b4.c), "b4 state after switch");
        }
        WorldSwap.activate(s, 1);
        WorldSwap.activate(s, 0);
        _assertProjection(WorldSwap.project(s), p0, "B then A");
    }

    /// @notice The consumer path: fromCurveKeys with kinds 1-4, applyBirthInBoth, then each world holds the born
    /// account, recreated by its own journal, with the outcome recorded as factory return plus one Configured.
    /// Mutant: applyBirthInBoth journals one world only, or applyBirth uses the other world's context.
    function test_worlds_birth_curveKeys_bornInBothWorlds() public {
        (WorldBirth.Birth memory w, EHashOpening memory h) = _curveBirth();
        assertEq(w.c, commitmentOf(h), "c from the spec formula");
        assertEq(w.account, cloneAddress(w.c), "account from the clone recipe");

        (WorldSwap.Session memory s, WorldStateReader.Domain memory d, WorldStateReader.Projection memory base) =
            _open(_one(w.account));
        WorldBirth.applyBirthInBoth(s, w, ORIGIN, ORIGIN);
        bytes32 outcome = _outcomeHash(true, abi.encode(w.account), _configuredRef(w.account, h));
        for (uint8 world = 0; world < 2; world++) {
            assertEq(s.journals[world].length, 1, "one record per world");
            assertEq(s.journals[world][0].outcomeHash, outcome, "recorded outcome");
            WorldStateReader.Projection memory p = _at(base, world);
            _born(p, d, w.account, w.c, bytes32(0));
            WorldSwap.activate(s, world);
            _assertProjection(WorldSwap.project(s), p, "born after replay");
            assertEq(block.chainid, world == 0 ? CHAIN_A : CHAIN_B, "context of the world");
        }
    }

    // ===============================================================================================================
    // Probes
    // ===============================================================================================================

    /// @notice Probe: a birth journaled in world 0 only. World 1 has no code at the account, state 0 and Nick's base
    /// nonce; an Entry call without segment there is BadEncoding (spec §5.8: birthLen = 0 only on an ANCHORED
    /// account) and on world 0 returns abi.encode(acct). Each switch keeps the difference.
    /// Mutant: the birth leaks into the other world, or a world's replay keeps a state of the previous world.
    function test_worlds_birth_probe_oneWorldOnly() public {
        BBirth memory b = _birth3(0x31);
        (WorldSwap.Session memory s, WorldStateReader.Domain memory d, WorldStateReader.Projection memory base) =
            _open(_one(b.acct));

        WorldBirth.applyBirth(s, 0, _kitBirth(b), ORIGIN, ORIGIN);
        WorldStateReader.Projection memory p0 = _at(base, 0);
        _bornBy(p0, d, b);
        _assertProjection(WorldSwap.project(s), p0, "A born");

        WorldSwap.activate(s, 1);
        WorldStateReader.Projection memory p1 = _at(base, 1);
        _assertProjection(WorldSwap.project(s), p1, "B unborn");
        assertEq(b.acct.code.length, 0, "B: no code at the account");
        assertEq(stateOf(b.acct), 0, "B: state 0");

        WorldActionRunner.Action memory a = _entryProbe(1, b);
        WorldBirth.expectOutcome(a, false, errBadEncoding(), new Vm.Log[](0));
        _bumpOrigin(p1, d);
        _applyOk(s, 1, a, p1);

        a = _entryProbe(0, b);
        WorldBirth.expectOutcome(a, true, abi.encode(b.acct), new Vm.Log[](0));
        _bumpOrigin(p0, d);
        _applyOk(s, 0, a, p0);

        WorldSwap.activate(s, 1);
        _assertProjection(WorldSwap.project(s), p1, "B still unborn");
        WorldSwap.activate(s, 0);
        _assertProjection(WorldSwap.project(s), p0, "A still born");
    }

    /// @notice Probe: the same account born in both worlds from different segments. Slot 0 (kind 2) signs again
    /// with signCount 1, which the account does not read (spec §5.2, line 949), so c and the account are the same.
    /// Each journal holds its own Entry calldata and each world the born state.
    /// Mutant: a journal entry that shares or swaps the action bytes of the other world.
    function test_worlds_birth_probe_segmentDiffers_bothBorn() public {
        BBirth memory b = _birth3(0x32);
        BBirth memory b1 = _copyBirth(b);
        assertEq(b.keys[0].kind, 2, "precondition: WebAuthn slot 0");
        bytes memory ad = bytes.concat(DEFAULT_AUTH_DATA);
        ad[SIGN_COUNT_LAST_BYTE] = bytes1(0x01);
        bytes32 d0 = birthDigest(b.c, 0, b.h.slotHashes[0]);
        b1.proofs[0] = curveProof(b1.keys[0], signWebAuthn(b1.keys[0], d0, ad, DEFAULT_CLIENT_FIELDS));
        b1.segment = rebuildSegment(b1);
        assertTrue(keccak256(b1.segment) != keccak256(b.segment), "precondition: segments differ");
        assertEq(b1.c, b.c, "precondition: same c");

        (WorldSwap.Session memory s, WorldStateReader.Domain memory d, WorldStateReader.Projection memory base) =
            _open(_one(b.acct));
        WorldStateReader.Projection memory p0 = _at(base, 0);
        _bornBy(p0, d, b);
        _applyBirth(s, 0, b, p0);
        WorldStateReader.Projection memory p1 = _at(base, 1);
        _bornBy(p1, d, b1);
        _applyBirth(s, 1, b1, p1);

        assertTrue(s.journals[0][0].actionHash != s.journals[1][0].actionHash, "the journals hold different actions");
        assertEq(abi.encode(p0.accounts), abi.encode(p1.accounts), "same born state in both worlds");
        WorldSwap.activate(s, 0);
        _assertProjection(WorldSwap.project(s), p0, "A");
        WorldSwap.activate(s, 1);
        _assertProjection(WorldSwap.project(s), p1, "B");
    }

    /// @notice Probe: world 1 journals a segment whose kind-1 proof has r changed in its last bit. The Entry
    /// grammar and c pass, initialize step 6 fails BadAuth (spec §5.8, line 1261), and Entry bubbles it, undoing the
    /// clone creation. The failed attempt is journaled; world 1 stays unborn, world 0 born.
    /// Mutant: a refused birth that leaves the clone, or a failed attempt left out of the journal.
    function test_worlds_birth_probe_segmentDiffers_rejectedInOne() public {
        BBirth memory b = _birth3(0x33);
        assertEq(b.keys[1].kind, 1, "precondition: raw P-256 slot 1");
        BBirth memory bad = _copyBirth(b);
        bytes memory proof = bytes.concat(b.proofs[1]);
        proof[KIND1_R_LAST_BYTE] = proof[KIND1_R_LAST_BYTE] ^ bytes1(0x01);
        bad.proofs[1] = proof;
        bad.segment = rebuildSegment(bad);

        (WorldSwap.Session memory s, WorldStateReader.Domain memory d, WorldStateReader.Projection memory base) =
            _open(_one(b.acct));
        WorldStateReader.Projection memory p0 = _at(base, 0);
        _bornBy(p0, d, b);
        _applyBirth(s, 0, b, p0);

        WorldStateReader.Projection memory p1 = _at(base, 1);
        _bumpOrigin(p1, d);
        WorldActionRunner.Action memory a =
            WorldBirth.rejectedBirthAction(_kitBirth(bad), _ctx(1), ORIGIN, ORIGIN, errBadAuth());
        _applyOk(s, 1, a, p1);
        assertEq(a.data, entryCalldata(bad.c, bad.segment, ""), "kit Entry calldata of the refused segment");

        WorldSwap.activate(s, 0);
        _assertProjection(WorldSwap.project(s), p0, "A born");
        WorldSwap.activate(s, 1);
        _assertProjection(WorldSwap.project(s), p1, "B unborn after the refused birth");
        assertEq(b.acct.code.length, 0, "B: the clone creation is undone");
    }

    /// @notice Probe: a replay that loses the birth. World 0 journals the birth and then an Entry call without
    /// segment, which only an ANCHORED account answers with abi.encode(acct). Dropping the birth record (chain
    /// re-sealed from genesis) or replacing it with the birth of another account makes the replay at position 0
    /// differ from the record: ReplayMismatch(0, REPLAY_OUTCOME). The genuine journal replays to the born state.
    /// Mutant: a replay that does not compare outcomes, or that finds the account already born.
    function test_worlds_birth_probe_replayLosesBirth_revertsReplayMismatch() public {
        BBirth memory b = _birth3(0x34);
        BBirth memory other = _birth4(0x35);
        (WorldSwap.Session memory s, WorldStateReader.Projection memory p0) = _bornThenProbed(b, other);
        WorldSwap.JournalRecord memory r0 = s.journals[0][0];
        WorldSwap.JournalRecord memory r1 = s.journals[0][1];
        bytes memory want =
            abi.encodeWithSelector(WorldSwap.ReplayMismatch.selector, uint256(0), WorldSwap.REPLAY_OUTCOME);

        s.journals[0] = _withoutBirth(s, r1);
        assertEq(WorldSwap.tryActivate(s, 0), want, "birth record dropped");
        assertEq(s.active, NONE, "a late cause unloads the world");

        s.journals[0] = _withOtherBirth(s, r0, r1, other);
        assertEq(WorldSwap.tryActivate(s, 0), want, "birth record replaced by another birth");
        assertEq(s.active, NONE, "a late cause unloads the world");

        WorldSwap.JournalRecord[] memory genuine = new WorldSwap.JournalRecord[](2);
        genuine[0] = r0;
        genuine[1] = r1;
        s.journals[0] = genuine;
        assertEq(WorldSwap.tryActivate(s, 0), bytes(""), "genuine journal");
        _assertProjection(WorldSwap.project(s), p0, "born after the genuine replay");
    }

    /// @dev A session over the birth domain of b and other where world 0 journals the birth of b, then the Entry
    /// call without segment that returns abi.encode(b.acct). Returns the session and world 0's projection.
    function _bornThenProbed(BBirth memory b, BBirth memory other)
        internal
        returns (WorldSwap.Session memory s, WorldStateReader.Projection memory p0)
    {
        WorldStateReader.Domain memory d;
        WorldStateReader.Projection memory base;
        (s, d, base) = _open(_two(b.acct, other.acct));
        p0 = _at(base, 0);
        _bornBy(p0, d, b);
        _applyBirth(s, 0, b, p0);
        WorldActionRunner.Action memory a = _entryProbe(0, b);
        WorldBirth.expectOutcome(a, true, abi.encode(b.acct), new Vm.Log[](0));
        _bumpOrigin(p0, d);
        _applyOk(s, 0, a, p0);
    }

    /// @dev World 0's journal without its birth record: record 1 re-sealed at index 0 from the genesis link.
    function _withoutBirth(WorldSwap.Session memory s, WorldSwap.JournalRecord memory r1)
        internal
        pure
        returns (WorldSwap.JournalRecord[] memory j)
    {
        bytes32 tag = _tagOf(s, 0);
        j = new WorldSwap.JournalRecord[](1);
        j[0] = _seal(tag, 0, _genesis(tag), _copyBytes(r1.encodedAction), r1.outcomeHash, r1.projectionHash);
    }

    /// @dev World 0's journal with the birth action replaced by the birth of `other`, the recorded hashes of r0 and
    /// r1 kept and the chain re-sealed.
    function _withOtherBirth(
        WorldSwap.Session memory s,
        WorldSwap.JournalRecord memory r0,
        WorldSwap.JournalRecord memory r1,
        BBirth memory other
    ) internal pure returns (WorldSwap.JournalRecord[] memory j) {
        bytes32 tag = _tagOf(s, 0);
        WorldActionRunner.Action memory ob = WorldBirth.birthAction(_kitBirth(other), _ctx(0), ORIGIN, ORIGIN);
        j = new WorldSwap.JournalRecord[](2);
        j[0] = _seal(tag, 0, _genesis(tag), _encode(ob), r0.outcomeHash, r0.projectionHash);
        j[1] = _seal(tag, 1, j[0].link, _copyBytes(r1.encodedAction), r1.outcomeHash, r1.projectionHash);
    }

    // ===============================================================================================================
    // Domain of a birth
    // ===============================================================================================================

    /// @notice A domain without the account: the clone creation by Nick is outside it,
    /// DomainViolation(POS_NEW, acct, 0, KIND_CREATE); nothing is journaled. Mutant: withBirth omits the account.
    function test_worlds_birth_run_accountUndeclared_revertsDomainViolation() public {
        BBirth memory b = _birth3(0x41);
        WorldStateReader.Domain memory d = _fixtureOnlyDomain();
        WorldSwap.Session memory s = WorldSwap.begin(_ctx(0), _ctx(1), d);
        (, bytes memory cause) =
            WorldSwap.tryApplyAction(s, 0, WorldBirth.birthAction(_kitBirth(b), _ctx(0), ORIGIN, ORIGIN));
        assertEq(cause, _eDomain(b.acct, bytes32(0), WorldActionRunner.KIND_CREATE), "cause");
        assertEq(s.journals[0].length, 0, "nothing journaled");
        assertEq(s.active, NONE, "a late cause unloads the world");
    }

    /// @notice The account declared without STATE_SLOT: the write of step 8 (spec §5.8, line 1267) is outside the
    /// domain, DomainViolation(POS_NEW, acct, STATE_SLOT, KIND_STORAGE). Mutant: accountSlots omits STATE_SLOT.
    function test_worlds_birth_run_stateSlotUndeclared_revertsDomainViolation() public {
        BBirth memory b = _birth3(0x42);
        bytes32[] memory slots = new bytes32[](3);
        slots[0] = bytes32(PQ_ROOT_SLOT);
        slots[1] = bytes32(MODULE_SLOT);
        slots[2] = bytes32(MODULE_HASH_SLOT);
        WorldStateReader.Domain memory d = WorldBirth.withAccount(_fixtureOnlyDomain(), b.acct, slots);
        WorldSwap.Session memory s = WorldSwap.begin(_ctx(0), _ctx(1), d);
        (, bytes memory cause) =
            WorldSwap.tryApplyAction(s, 0, WorldBirth.birthAction(_kitBirth(b), _ctx(0), ORIGIN, ORIGIN));
        assertEq(cause, _eDomain(b.acct, bytes32(STATE_SLOT), WorldActionRunner.KIND_STORAGE), "cause");
        assertEq(s.journals[0].length, 0, "nothing journaled");
    }

    // ===============================================================================================================
    // Helpers
    // ===============================================================================================================

    /// @dev n = 3 with kinds 2, 1, 3 (WebAuthn at slot 0, raw P-256 at slot 1).
    function _birth3(uint256 seed) internal pure returns (BBirth memory) {
        return makeBirth(3, [uint8(2), 1, 3, 0], seed);
    }

    /// @dev n = 4 with kinds 1, 2, 3, 4.
    function _birth4(uint256 seed) internal pure returns (BBirth memory) {
        return makeBirth(4, [uint8(1), 2, 3, 4], seed);
    }

    /// @dev fromCurveKeys with kinds 1-4 and derived secrets, and the opening rebuilt here from the public keys.
    function _curveBirth() internal pure returns (WorldBirth.Birth memory w, EHashOpening memory h) {
        uint8[4] memory kinds = [uint8(1), 2, 3, 4];
        uint256[4] memory sks;
        h.n = 4;
        for (uint256 j = 0; j < 4; j++) {
            sks[j] = uint256(keccak256(abi.encode("glaux.world.birth.test.curve-key", j))) % (P256_N - 1) + 1;
            h.slotHashes[j] = _slotHashOfView(_keyOf(kinds[j], sks[j]));
        }
        w = WorldBirth.fromCurveKeys(4, kinds, sks);
    }

    function _births(uint256 seed3, uint256 seed4) internal pure returns (BBirth[] memory bs) {
        bs = new BBirth[](2);
        bs[0] = _birth3(seed3);
        bs[1] = _birth4(seed4);
    }

    function _kitBirth(BBirth memory b) internal pure returns (WorldBirth.Birth memory) {
        return WorldBirth.fromKit(b, entryCalldata(b.c, b.segment, ""));
    }

    function _copyBirth(BBirth memory b) internal pure returns (BBirth memory) {
        return abi.decode(abi.encode(b), (BBirth));
    }

    /// @dev The key of `kind` with secret `sk`, built as the kit builds it.
    function _keyOf(uint8 kind, uint256 sk) internal pure returns (BKeyView memory k) {
        k.kind = kind;
        if (kind <= 2) {
            (uint256 x, uint256 y) = vm.publicKeyP256(sk);
            k.key = abi.encodePacked(x, y);
        } else {
            k.key = abi.encodePacked(vm.addr(sk));
        }
    }

    /// @dev A curve key without its secret.
    struct BKeyView {
        uint8 kind;
        bytes key;
    }

    function _slotHashOfView(BKeyView memory k) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(k.kind, k.key));
    }

    /// @dev A complete, in-range context of world 0 (A) or 1 (B), built by hand: fresh memory on every call.
    function _ctx(uint8 world) internal pure returns (WorldActionRunner.Context memory c) {
        c.setMask = 0x7f;
        c.chainId = world == 0 ? CHAIN_A : CHAIN_B;
        c.number = world == 0 ? uint64(100) : uint64(200);
        c.timestamp = world == 0 ? uint64(1_000_000) : uint64(2_000_000);
        c.coinbase = address(world == 0 ? uint160(0xCB0A) : uint160(0xCB0B));
        c.prevrandao = keccak256(abi.encode("glaux.world.birth.test.prevrandao", world));
    }

    function _one(address a) internal pure returns (address[] memory l) {
        l = new address[](1);
        l[0] = a;
    }

    function _two(address a, address b) internal pure returns (address[] memory l) {
        l = new address[](2);
        l[0] = a;
        l[1] = b;
    }

    /// @dev The fixture part of a birth domain, without any account: ENTRYPOINT, SENDER_CREATOR, Nick, GlauxEntry,
    /// the implementation and the origin.
    function _fixtureOnlyDomain() internal pure returns (WorldStateReader.Domain memory d) {
        bytes32[] memory none = new bytes32[](0);
        d = WorldBirth.birthDomain(new address[](0), ORIGIN);
        d = WorldBirth.withAccount(d, NICK, none);
        d = WorldBirth.withAccount(d, ENTRY_ADDR, none);
        d = WorldBirth.withAccount(d, IMPL_ADDR, none);
        d = WorldBirth.withAccount(d, ORIGIN, none);
    }

    /// @dev The four account slots, strictly ascending, from the shared base.
    function _accountSlotsRef() internal pure returns (bytes32[] memory s) {
        s = new bytes32[](4);
        s[0] = bytes32(STATE_SLOT);
        s[1] = bytes32(PQ_ROOT_SLOT);
        s[2] = bytes32(MODULE_SLOT);
        s[3] = bytes32(MODULE_HASH_SLOT);
        for (uint256 i = 1; i < 4; i++) {
            bytes32 x = s[i];
            uint256 j = i;
            while (j > 0 && uint256(s[j - 1]) > uint256(x)) {
                s[j] = s[j - 1];
                j--;
            }
            s[j] = x;
        }
    }

    /// @notice Opens a session over the birth domain of `accts` and returns it with the base observation.
    function _open(address[] memory accts)
        internal
        returns (WorldSwap.Session memory s, WorldStateReader.Domain memory d, WorldStateReader.Projection memory base)
    {
        d = WorldBirth.birthDomain(accts, ORIGIN);
        base = _view(d);
        s = WorldSwap.begin(_ctx(0), _ctx(1), d);
    }

    /// @notice The current EVM state over the account table of `d`, read with plain opcodes and vm.load.
    function _view(WorldStateReader.Domain memory d) internal view returns (WorldStateReader.Projection memory p) {
        assertEq(d.tokenBalances.length + d.allowances.length + d.epNonces.length + d.epDeposits.length, 0, "tables");
        p.accounts = new WorldStateReader.AccountView[](d.accounts.length);
        for (uint256 i = 0; i < d.accounts.length; i++) {
            address a = d.accounts[i].account;
            WorldStateReader.AccountView memory v = p.accounts[i];
            v.account = a;
            v.codeHash = a.codehash;
            v.codeSize = a.code.length;
            v.nonce = vm.getNonce(a);
            v.balance = a.balance;
            bytes32[] memory slots = d.accounts[i].slots;
            v.values = new bytes32[](slots.length);
            for (uint256 j = 0; j < slots.length; j++) {
                v.values[j] = vm.load(a, slots[j]);
            }
        }
    }

    /// @notice A deep copy of `p` bound to `world` and its chain id.
    function _at(WorldStateReader.Projection memory p, uint8 world)
        internal
        pure
        returns (WorldStateReader.Projection memory q)
    {
        q = abi.decode(abi.encode(p), (WorldStateReader.Projection));
        q.world = world;
        q.chainId = world == 0 ? CHAIN_A : CHAIN_B;
    }

    function _idx(WorldStateReader.Domain memory d, address a) internal pure returns (uint256) {
        for (uint256 i = 0; i < d.accounts.length; i++) {
            if (d.accounts[i].account == a) return i;
        }
        revert("address not in the birth domain");
    }

    function _patchSlot(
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
        revert("slot not in the birth domain");
    }

    /// @notice The effects of one successful birth action on `p`: the clone runtime at `acct` with nonce 1,
    /// STATE_SLOT = birthWord(c) and PQ_ROOT_SLOT = root (spec §5.8, step 8), Nick's nonce + 1 (its CREATE2) and
    /// the origin nonce + 1 (the runner's emulation). The module slots stay as they were.
    function _born(
        WorldStateReader.Projection memory p,
        WorldStateReader.Domain memory d,
        address acct,
        bytes32 c,
        bytes32 root
    ) internal pure {
        WorldStateReader.AccountView memory v = p.accounts[_idx(d, acct)];
        bytes memory runtime = cloneRuntime(IMPL_ADDR);
        v.codeHash = keccak256(runtime);
        v.codeSize = runtime.length;
        v.nonce = 1;
        _patchSlot(p, d, acct, bytes32(STATE_SLOT), bytes32(birthWord(c)));
        _patchSlot(p, d, acct, bytes32(PQ_ROOT_SLOT), root);
        p.accounts[_idx(d, NICK)].nonce += 1;
        _bumpOrigin(p, d);
    }

    function _bornBy(WorldStateReader.Projection memory p, WorldStateReader.Domain memory d, BBirth memory b)
        internal
        pure
    {
        _born(p, d, b.acct, b.c, rootOf(b.h));
    }

    function _bumpOrigin(WorldStateReader.Projection memory p, WorldStateReader.Domain memory d) internal pure {
        WorldStateReader.AccountView memory v = p.accounts[_idx(d, ORIGIN)];
        v.nonce += 1;
        if (v.codeHash == bytes32(0)) v.codeHash = keccak256("");
    }

    /// @notice An Entry call with c and no segment (birthLen = 0), from ORIGIN with value 0; oracle set by the caller.
    function _entryProbe(uint8 world, BBirth memory b) internal pure returns (WorldActionRunner.Action memory) {
        return WorldBirth.callAction(_ctx(world), ORIGIN, ORIGIN, ENTRY_ADDR, 0, entryCalldata(b.c, "", ""));
    }

    /// @notice Applies `a` with the projection oracle `post` and checks the outcome, the journal growth, the
    /// journaled bytes and the projection afterwards.
    function _applyOk(
        WorldSwap.Session memory s,
        uint8 world,
        WorldActionRunner.Action memory a,
        WorldStateReader.Projection memory post
    ) internal returns (WorldActionRunner.Outcome memory o) {
        WorldBirth.expectPost(a, post);
        uint256 before = s.journals[world].length;
        o = WorldSwap.applyAction(s, world, a);
        if (!o.success) _assertNoOperationalBirthCalls(o.accesses, cloneAddress(bytes32(a.data)));
        assertEq(o.success, a.expected.success, "apply: status");
        assertEq(o.returndata, a.expected.returndata, "apply: returndata");
        assertEq(o.events.length, a.expected.events.length, "apply: event count");
        assertEq(s.journals[world].length, before + 1, "apply: journal growth");
        assertEq(s.journals[world][before].encodedAction, _encode(a), "apply: journaled action");
        assertEq(s.active, world, "apply: active world");
        _assertProjection(WorldSwap.project(s), post, "apply: projection");
    }

    /// @dev Checks reverted accesses too. Entry, Nick and the clone are birth infrastructure.
    function _assertNoOperationalBirthCalls(Vm.AccountAccess[] memory accesses, address acct) internal pure {
        for (uint256 i = 0; i < accesses.length; i++) {
            Vm.AccountAccess memory x = accesses[i];
            assertTrue(x.kind != VmSafe.AccountAccessKind.CallCode, "birth reject: CALLCODE");
            if (x.kind == VmSafe.AccountAccessKind.DelegateCall) {
                assertEq(x.account, IMPL_ADDR, "birth reject: unexpected DELEGATECALL");
                continue;
            }
            bool infrastructure = x.account == ENTRY_ADDR || x.account == NICK || x.account == acct;
            if (x.kind == VmSafe.AccountAccessKind.Call) {
                bool verifier = x.account == address(1) || x.account == address(0x100) || x.account == P256_SOFT_ADDR;
                assertTrue(infrastructure || verifier, "birth reject: operational CALL");
            } else if (x.kind == VmSafe.AccountAccessKind.StaticCall) {
                uint160 target = uint160(x.account);
                bool verifier = (target >= 1 && target <= 0x11) || target == 0x100 || x.account == P256_SOFT_ADDR
                    || x.account == SLH_VERIFIER_ADDR;
                assertTrue(infrastructure || x.account == IMPL_ADDR || verifier, "birth reject: unexpected STATICCALL");
            }
        }
    }

    /// @notice Journals the kit's birth `b` in `world` and checks the action against the kit and the spec: the kit's
    /// Entry calldata to GlauxEntry, the factory return abi.encode(acct) and exactly one Configured.
    function _applyBirth(
        WorldSwap.Session memory s,
        uint8 world,
        BBirth memory b,
        WorldStateReader.Projection memory post
    ) internal {
        WorldActionRunner.Action memory a = WorldBirth.birthAction(_kitBirth(b), _ctx(world), ORIGIN, ORIGIN);
        assertEq(a.to, ENTRY_ADDR, "birth: GlauxEntry");
        assertEq(a.data, entryCalldata(b.c, b.segment, ""), "birth: kit Entry calldata");
        WorldActionRunner.Outcome memory o = _applyOk(s, world, a, post);
        assertTrue(o.success, "birth: status");
        assertEq(o.returndata, abi.encode(b.acct), "birth: factory return");
        _assertConfigured(o.events, b);
    }

    /// @notice Configured from the account with the birth opening, followed by n Discover(slotHash) events.
    function _assertConfigured(Vm.Log[] memory events, BBirth memory b) internal pure {
        Vm.Log[] memory want = _configuredRef(b.acct, b.h);
        assertEq(events.length, want.length, "Configured: event count");
        for (uint256 i = 0; i < want.length; i++) {
            assertEq(events[i].emitter, want[i].emitter, "Configured/Discover: emitter");
            assertEq(events[i].topics, want[i].topics, "Configured/Discover: topics");
            assertEq(events[i].data, want[i].data, "Configured/Discover: data");
        }
    }

    /// @dev Configured(h) followed by n Discover(slotHashes[j]) events from `acct`.
    function _configuredRef(address acct, EHashOpening memory h) internal pure returns (Vm.Log[] memory l) {
        bytes32[4] memory sh;
        for (uint256 j = 0; j < h.n; j++) {
            sh[j] = h.slotHashes[j];
        }
        bytes32[] memory topics = new bytes32[](1);
        topics[0] = CONFIGURED_REF;
        l = new Vm.Log[](1 + h.n);
        l[0] = VmSafe.Log(topics, abi.encode(h.n, sh, h.pqEpoch, h.keyIds, h.salt), acct);
        bytes32 discoverTopic = keccak256("Discover(bytes32)");
        for (uint256 j = 0; j < h.n; j++) {
            bytes32[] memory dt = new bytes32[](2);
            dt[0] = discoverTopic;
            dt[1] = h.slotHashes[j];
            l[1 + j] = VmSafe.Log(dt, "", acct);
        }
    }

    function _assertOpeningFields(WorldBirth.Birth memory w, EHashOpening memory h) internal pure {
        assertEq(w.n, h.n, "n");
        for (uint256 j = 0; j < 4; j++) {
            assertEq(w.slotHashes[j], j < h.n ? h.slotHashes[j] : bytes32(0), "slot hash");
            assertEq(w.keyIds[j], h.keyIds[j], "keyId");
        }
        assertEq(w.pqEpoch, h.pqEpoch, "pqEpoch");
        assertEq(w.salt, h.salt, "salt");
    }

    /// @notice Projection equality: the exact cause of WorldStateReader.compare, then the full encodings.
    function _assertProjection(
        WorldStateReader.Projection memory got,
        WorldStateReader.Projection memory want,
        string memory label
    ) internal pure {
        assertEq(WorldStateReader.compare(got, want), bytes(""), label);
        assertEq(abi.encode(got), abi.encode(want), label);
    }

    function _eDomain(address account, bytes32 slot, uint8 kind) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(WorldActionRunner.DomainViolation.selector, POS_NEW, account, slot, kind);
    }

    // Test-side journal formulas (from the WorldSwap and WorldActionRunner NatSpec).

    function _encode(WorldActionRunner.Action memory a) internal pure returns (bytes memory) {
        bytes memory body = abi.encode(a);
        return abi.encodePacked(ACTION_MAGIC, uint32(body.length), body);
    }

    function _tagOf(WorldSwap.Session memory s, uint8 world) internal pure returns (bytes32) {
        return keccak256(abi.encode(WORLD_TAG_DOMAIN, s.sessionTag, world, s.initial[world].chainId));
    }

    function _genesis(bytes32 tag) internal pure returns (bytes32) {
        return keccak256(abi.encode(GENESIS_DOMAIN, tag));
    }

    function _outcomeHash(bool success, bytes memory returndata, Vm.Log[] memory events)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(success, returndata, events));
    }

    function _seal(
        bytes32 tag,
        uint32 index,
        bytes32 prevLink,
        bytes memory encodedAction,
        bytes32 outcomeHash,
        bytes32 projectionHash
    ) internal pure returns (WorldSwap.JournalRecord memory r) {
        r.worldTag = tag;
        r.index = index;
        r.prevLink = prevLink;
        r.actionHash = keccak256(encodedAction);
        r.outcomeHash = outcomeHash;
        r.projectionHash = projectionHash;
        r.link = keccak256(abi.encode(tag, index, prevLink, r.actionHash, outcomeHash, projectionHash));
        r.encodedAction = encodedAction;
    }

    function _copyBytes(bytes memory b) internal pure returns (bytes memory) {
        return bytes.concat(b);
    }

    function _prefix(bytes memory b, uint256 n) internal pure returns (bytes memory out) {
        require(n <= b.length, "prefix longer than the bytes");
        out = new bytes(n);
        for (uint256 i = 0; i < n; i++) {
            out[i] = b[i];
        }
    }
}
