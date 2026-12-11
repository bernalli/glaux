// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {EHashOpening} from "../lib/GlauxEncoder.sol";
import {BirthKit, BBirth} from "../base/BirthKit.sol";
import {WorldSwap} from "../base/WorldSwap.sol";
import {WorldStateReader} from "../base/WorldStateReader.sol";
import {WorldActionRunner} from "../base/WorldActionRunner.sol";
import {WorldBirth} from "./WorldBirth.sol";

/// @notice Qualification of a world whose action calls publishConfig (spec §5.4 publication slot, §5.5 whitelist,
/// §7.9 steps 1-5). Such a world declares PUBLISHED_SLOT for the account with WorldBirth.withAccount: the publication
/// is then an ordinary journaled action whose outcome and projection include the slot, each world keeps its own
/// publications, and the replay of a journal recreates them. In the four-slot domain of WorldBirth.accountSlots() the
/// same action is a DomainViolation of kind storage on PUBLISHED_SLOT; a publication that fails at step 3 writes
/// nothing there and stays a journaled revert.
/// @dev Needs the GlauxAccount and GlauxEntry artifacts. Every expected value is written from the spec formulas of the
/// shared base, from the literals of spec §5.4 and from plain EVM reads, never from WorldBirth. Births with m = 0 only,
/// as in the birth qualification.
contract WorldPublishQualificationTest is BirthKit {
    uint8 internal constant NONE = type(uint8).max;
    uint256 internal constant POS_NEW = type(uint256).max;
    uint64 internal constant CHAIN_A = 1001;
    uint64 internal constant CHAIN_B = 2002;

    /// @dev Topic of Configured(n, slotHash[4], pqEpoch, keyId[4], salt) (spec §7.10).
    bytes32 internal constant CONFIGURED_REF = keccak256("Configured(uint8,bytes32[4],uint32,bytes32[4],bytes32)");
    /// @dev Spec §5.4, written out: keccak256("glaux.account.published") - 1, and publishKey of the birth state
    /// (updateNonce 0, pqEpoch 0 for m = 0).
    bytes32 internal constant PUBLISHED_SLOT_LIT = 0x950e3542763b5b6397dce247df4262e41d629b8ac6f68d02015a578f47699b6f;
    uint256 internal constant KEY_0_0_LIT = 0x1000000000000;

    /// @dev Journal formula of WorldActionRunner, written out again: magic || uint32(body length) || abi.encode(action).
    bytes4 internal constant ACTION_MAGIC = bytes4(keccak256("glaux.world.action/1"));

    uint256 internal constant ORIGIN_FUNDS = 10 ether;
    uint256 internal constant PUBLISH_VALUE = 1 ether;

    function setUp() public override {
        super.setUp();
        installEntry();
    }

    // ===============================================================================================================
    // Declared slot
    // ===============================================================================================================

    /// @notice The publication domain is the birth domain with PUBLISHED_SLOT added to the account by withAccount:
    /// five strictly ascending slots including PUBLISHED_SLOT, compared with a separately built birth domain.
    /// Mutant: withAccount drops or duplicates the added slot.
    function test_worlds_publish_domain_declaresPublishedSlot() public pure {
        BBirth memory b = _birth3(0x61);
        WorldStateReader.Domain memory four = _fourSlotDomain(b.acct);
        WorldStateReader.Domain memory d = _publishDomain(b.acct);
        assertEq(bytes32(PUBLISHED_SLOT), PUBLISHED_SLOT_LIT, "fixture slot constant");
        assertEq(WorldStateReader.validateDomain(d), bytes(""), "publication domain well formed");
        bytes32[] memory slots = d.accounts[_idx(d, b.acct)].slots;
        assertEq(slots.length, 5, "five account slots");
        for (uint256 i = 1; i < slots.length; i++) {
            assertLt(uint256(slots[i - 1]), uint256(slots[i]), "slots strictly ascending");
        }
        assertTrue(WorldStateReader.containsSlot(d, b.acct, PUBLISHED_SLOT_LIT), "PUBLISHED_SLOT declared");
        assertFalse(WorldStateReader.containsSlot(four, b.acct, PUBLISHED_SLOT_LIT), "four-slot domain has no slot");
        assertEq(four.accounts[_idx(four, b.acct)].slots.length, 4, "four-slot domain unchanged");
        assertEq(d.accounts.length, four.accounts.length, "no address added");
    }

    /// @notice World 0 and world 1 journal the same birth; PUBLISHED_SLOT is 0 after it (initialize is not a
    /// publication). In world 0 a publication by the origin with value applies: one Configured with the birth
    /// opening, empty returndata, PUBLISHED_SLOT = key(0, 0), the value credited. A second publication by a third
    /// party is a journaled Duplicate that changes only the origin nonce. World 1 is still unpublished after the
    /// switch and publishes once by itself. Replaying world 0 recreates its slot from its journal.
    /// Mutant: the publication leaks into the other world, the replay skips it, or the domain misses the slot.
    function test_worlds_publish_declaredSlot_oncePerWorld_replayRecreatesIt() public {
        BBirth memory b = _birth3(0x62);
        WorldStateReader.Domain memory d = _publishDomain(b.acct);
        vm.deal(ORIGIN, ORIGIN_FUNDS);
        WorldStateReader.Projection memory base = _view(d);
        WorldSwap.Session memory s = WorldSwap.begin(_ctx(0), _ctx(1), d);

        WorldStateReader.Projection memory p0 = _bornIn(s, d, base, 0, b);
        WorldStateReader.Projection memory p1 = _bornIn(s, d, base, 1, b);
        assertEq(_slotIn(p0, d, b.acct, PUBLISHED_SLOT_LIT), bytes32(0), "PUBLISHED_SLOT is 0 after the birth");

        WorldStateReader.Projection memory q0 = _published(p0, d, b.acct, PUBLISH_VALUE);
        _applyPublishOk(s, 0, b, ORIGIN, PUBLISH_VALUE, q0);
        assertEq(publishKey(birthWord(b.c), b.h.pqEpoch), KEY_0_0_LIT, "spec 5.4: key of the birth state");
        assertEq(uint256(vm.load(b.acct, PUBLISHED_SLOT_LIT)), KEY_0_0_LIT, "world 0: PUBLISHED_SLOT is the key");

        WorldStateReader.Projection memory r0 = _copy(q0);
        _bumpOrigin(r0, d);
        _applyPublishRejected(s, 0, b, CALLER, b.h, errDuplicate(), r0);

        WorldSwap.activate(s, 1);
        _assertProjection(WorldSwap.project(s), p1, "world 1 after the switch: born, unpublished");
        assertEq(uint256(vm.load(b.acct, PUBLISHED_SLOT_LIT)), 0, "world 1: PUBLISHED_SLOT is 0");
        WorldStateReader.Projection memory q1 = _published(p1, d, b.acct, 0);
        _applyPublishOk(s, 1, b, ORIGIN, 0, q1);

        WorldSwap.activate(s, 0);
        _assertProjection(WorldSwap.project(s), r0, "world 0 replayed: published once, then Duplicate");
        assertEq(uint256(vm.load(b.acct, PUBLISHED_SLOT_LIT)), KEY_0_0_LIT, "world 0 replayed: the key");
        assertEq(s.journals[0].length, 3, "journal A: birth, publication, Duplicate");
        assertEq(s.journals[1].length, 2, "journal B: birth, publication");
    }

    // ===============================================================================================================
    // Four-slot domain
    // ===============================================================================================================

    /// @notice The same publication in the four-slot domain of WorldBirth.accountSlots(), value 0 and > 0: the write
    /// of step 5 is outside the domain, DomainViolation(POS_NEW, acct, PUBLISHED_SLOT, KIND_STORAGE); nothing is
    /// journaled, the world is unloaded, and its replay holds the birth only (PUBLISHED_SLOT 0). n = 3 and n = 4.
    /// Mutant: the runner skips the storage check, or accountSlots declares the publication slot.
    function test_worlds_publish_fourSlotDomain_revertsDomainViolation() public {
        BBirth[] memory bs = new BBirth[](2);
        bs[0] = _birth3(0x63);
        bs[1] = _birth4(0x64);
        for (uint256 i = 0; i < bs.length; i++) {
            BBirth memory b = bs[i];
            WorldStateReader.Domain memory d = _fourSlotDomain(b.acct);
            vm.deal(ORIGIN, ORIGIN_FUNDS);
            WorldStateReader.Projection memory base = _view(d);
            WorldSwap.Session memory s = WorldSwap.begin(_ctx(0), _ctx(1), d);
            WorldStateReader.Projection memory p0 = _bornIn(s, d, base, 0, b);
            uint256[2] memory values = [uint256(0), PUBLISH_VALUE];
            for (uint256 v = 0; v < values.length; v++) {
                WorldActionRunner.Action memory a = _publishAction(0, b.acct, ORIGIN, values[v], b.h);
                WorldBirth.expectOutcome(a, true, "", _configuredRef(b.acct, b.h));
                (, bytes memory cause) = WorldSwap.tryApplyAction(s, 0, a);
                assertEq(cause, _eDomain(b.acct, PUBLISHED_SLOT_LIT, WorldActionRunner.KIND_STORAGE), "cause");
                assertEq(s.journals[0].length, 1, "nothing journaled after the birth");
                assertEq(s.active, NONE, "a late cause unloads the world");
                WorldSwap.activate(s, 0);
                _assertProjection(WorldSwap.project(s), p0, "replay: birth only");
                assertEq(uint256(vm.load(b.acct, PUBLISHED_SLOT_LIT)), 0, "replay: PUBLISHED_SLOT is 0");
            }
        }
    }

    /// @notice Control: in the four-slot domain a publication that fails at step 3 (the birth opening with another
    /// salt: checkCommitment fails, BadConfig) reaches no write of PUBLISHED_SLOT, so it is a journaled revert that
    /// changes only the origin nonce, value 0 and > 0. The violation above comes from the write of step 5.
    /// Mutant: a runner that turns a reverted account call into a domain cause.
    function test_worlds_publish_fourSlotDomain_badConfigIsJournaled() public {
        BBirth memory b = _birth4(0x65);
        WorldStateReader.Domain memory d = _fourSlotDomain(b.acct);
        vm.deal(ORIGIN, ORIGIN_FUNDS);
        WorldStateReader.Projection memory base = _view(d);
        WorldSwap.Session memory s = WorldSwap.begin(_ctx(0), _ctx(1), d);
        WorldStateReader.Projection memory p = _bornIn(s, d, base, 0, b);
        EHashOpening memory other = _copyOpening(b.h);
        other.salt = ~other.salt;
        uint256[2] memory values = [uint256(0), PUBLISH_VALUE];
        for (uint256 v = 0; v < values.length; v++) {
            p = _copy(p);
            _bumpOrigin(p, d);
            WorldActionRunner.Action memory a = _publishAction(0, b.acct, ORIGIN, values[v], other);
            WorldBirth.expectOutcome(a, false, errBadConfig(), new Vm.Log[](0));
            _applyOk(s, 0, a, p);
        }
        assertEq(s.journals[0].length, 3, "birth and two rejected publications journaled");
        assertEq(uint256(vm.load(b.acct, PUBLISHED_SLOT_LIT)), 0, "PUBLISHED_SLOT is 0");
    }

    // ===============================================================================================================
    // Helpers
    // ===============================================================================================================

    /// @dev n = 3 with kinds 2, 1, 3.
    function _birth3(uint256 seed) internal pure returns (BBirth memory) {
        return makeBirth(3, [uint8(2), 1, 3, 0], seed);
    }

    /// @dev n = 4 with kinds 1, 2, 3, 4.
    function _birth4(uint256 seed) internal pure returns (BBirth memory) {
        return makeBirth(4, [uint8(1), 2, 3, 4], seed);
    }

    /// @dev The birth domain of `acct` with the cold runtime declared (no slots). In v0.6.0 the account delegates
    /// SEL_PUBLISH to COLD, so the DELEGATECALL carries the call value and COLD appears in the diff as an account with
    /// value > 0: a publishing world must declare it. The domain of `acct` is still the four slots of
    /// WorldBirth.accountSlots(): PUBLISHED_SLOT is not declared.
    function _fourSlotDomain(address acct) internal pure returns (WorldStateReader.Domain memory) {
        return WorldBirth.withAccount(WorldBirth.birthDomain(_one(acct), ORIGIN), COLD_ADDR, new bytes32[](0));
    }

    /// @dev The four-slot domain of `acct` with PUBLISHED_SLOT added to the account (the rule for a publishing world).
    function _publishDomain(address acct) internal pure returns (WorldStateReader.Domain memory) {
        bytes32[] memory slots = new bytes32[](1);
        slots[0] = PUBLISHED_SLOT_LIT;
        return WorldBirth.withAccount(_fourSlotDomain(acct), acct, slots);
    }

    /// @dev SEL_PUBLISH || HashOpening (spec §5.6, §7.9) from `sender` with tx.origin ORIGIN to the account.
    function _publishAction(uint8 world, address acct, address sender, uint256 value, EHashOpening memory h)
        internal
        pure
        returns (WorldActionRunner.Action memory)
    {
        bytes memory data = abi.encodePacked(SEL_PUBLISH, encodeHashOpening(h));
        return WorldBirth.callAction(_ctx(world), sender, ORIGIN, acct, value, data);
    }

    /// @dev A publication that applies: empty returndata and one Configured of the account with the opening.
    function _applyPublishOk(
        WorldSwap.Session memory s,
        uint8 world,
        BBirth memory b,
        address sender,
        uint256 value,
        WorldStateReader.Projection memory post
    ) internal {
        WorldActionRunner.Action memory a = _publishAction(world, b.acct, sender, value, b.h);
        WorldBirth.expectOutcome(a, true, "", _configuredRef(b.acct, b.h));
        WorldActionRunner.Outcome memory o = _applyOk(s, world, a, post);
        assertTrue(o.success, "publication: status");
        assertEq(o.returndata, bytes(""), "publication: empty returndata");
        assertEq(o.events.length, 1, "publication: one event");
        Vm.Log[] memory want = _configuredRef(b.acct, b.h);
        assertEq(o.events[0].emitter, b.acct, "Configured: emitter");
        assertEq(o.events[0].topics, want[0].topics, "Configured: topics");
        assertEq(o.events[0].data, want[0].data, "Configured: data");
    }

    /// @dev A publication rejected with exactly `err`, journaled, with no event.
    function _applyPublishRejected(
        WorldSwap.Session memory s,
        uint8 world,
        BBirth memory b,
        address sender,
        EHashOpening memory h,
        bytes memory err,
        WorldStateReader.Projection memory post
    ) internal {
        WorldActionRunner.Action memory a = _publishAction(world, b.acct, sender, 0, h);
        WorldBirth.expectOutcome(a, false, err, new Vm.Log[](0));
        WorldActionRunner.Outcome memory o = _applyOk(s, world, a, post);
        assertFalse(o.success, "rejected publication: status");
        assertEq(o.returndata, err, "rejected publication: error");
        assertEq(o.events.length, 0, "rejected publication: no event");
    }

    /// @dev Journals the kit's birth of `b` in `world` with its projection oracle; returns that projection.
    function _bornIn(
        WorldSwap.Session memory s,
        WorldStateReader.Domain memory d,
        WorldStateReader.Projection memory base,
        uint8 world,
        BBirth memory b
    ) internal returns (WorldStateReader.Projection memory p) {
        p = _bornProjection(d, base, world, b);
        WorldActionRunner.Action memory a = WorldBirth.birthAction(
            WorldBirth.fromKit(b, entryCalldata(b.c, b.segment, "")), _ctx(world), ORIGIN, ORIGIN
        );
        WorldActionRunner.Outcome memory o = _applyOk(s, world, a, p);
        assertTrue(o.success, "birth: status");
        assertEq(o.returndata, abi.encode(b.acct), "birth: factory return");
    }

    /// @dev The effects of one birth on `base` in `world`: the clone runtime at the account with nonce 1, STATE_SLOT =
    /// birthWord(c) and PQ_ROOT_SLOT = root (spec §5.8, step 8), PUBLISHED_SLOT left as it was (0), Nick's nonce + 1
    /// and the origin nonce + 1.
    function _bornProjection(
        WorldStateReader.Domain memory d,
        WorldStateReader.Projection memory base,
        uint8 world,
        BBirth memory b
    ) internal pure returns (WorldStateReader.Projection memory p) {
        p = _at(base, world);
        WorldStateReader.AccountView memory v = p.accounts[_idx(d, b.acct)];
        bytes memory runtime = cloneRuntime(IMPL_ADDR);
        v.codeHash = keccak256(runtime);
        v.codeSize = runtime.length;
        v.nonce = 1;
        _patchSlot(p, d, b.acct, bytes32(STATE_SLOT), bytes32(birthWord(b.c)));
        _patchSlot(p, d, b.acct, bytes32(PQ_ROOT_SLOT), rootOf(b.h));
        p.accounts[_idx(d, NICK)].nonce += 1;
        _bumpOrigin(p, d);
    }

    /// @dev `p` after a publication by ORIGIN with `value`: PUBLISHED_SLOT = key(0, 0), the value moved from the origin
    /// to the account, the origin nonce + 1.
    function _published(
        WorldStateReader.Projection memory p,
        WorldStateReader.Domain memory d,
        address acct,
        uint256 value
    ) internal pure returns (WorldStateReader.Projection memory q) {
        q = _copy(p);
        _patchSlot(q, d, acct, PUBLISHED_SLOT_LIT, bytes32(KEY_0_0_LIT));
        q.accounts[_idx(d, acct)].balance += value;
        q.accounts[_idx(d, ORIGIN)].balance -= value;
        _bumpOrigin(q, d);
    }

    /// @notice Applies `a` with the projection oracle `post` and checks the outcome, the journal growth, the journaled
    /// action and the projection afterwards.
    function _applyOk(
        WorldSwap.Session memory s,
        uint8 world,
        WorldActionRunner.Action memory a,
        WorldStateReader.Projection memory post
    ) internal returns (WorldActionRunner.Outcome memory o) {
        WorldBirth.expectPost(a, post);
        uint256 before = s.journals[world].length;
        o = WorldSwap.applyAction(s, world, a);
        assertEq(o.success, a.expected.success, "apply: status");
        assertEq(o.returndata, a.expected.returndata, "apply: returndata");
        assertEq(o.events.length, a.expected.events.length, "apply: event count");
        assertEq(s.journals[world].length, before + 1, "apply: journal growth");
        bytes memory body = abi.encode(a);
        assertEq(
            s.journals[world][before].encodedAction,
            abi.encodePacked(ACTION_MAGIC, uint32(body.length), body),
            "apply: journaled action"
        );
        assertEq(s.active, world, "apply: active world");
        _assertProjection(WorldSwap.project(s), post, "apply: projection");
    }

    /// @dev The Configured event of `acct` for opening `h`, slot hashes padded to 4 with zero.
    function _configuredRef(address acct, EHashOpening memory h) internal pure returns (Vm.Log[] memory l) {
        bytes32[4] memory sh;
        for (uint256 j = 0; j < h.n; j++) {
            sh[j] = h.slotHashes[j];
        }
        bytes32[] memory topics = new bytes32[](1);
        topics[0] = CONFIGURED_REF;
        l = new Vm.Log[](1);
        l[0] = VmSafe.Log(topics, abi.encode(h.n, sh, h.pqEpoch, h.keyIds, h.salt), acct);
    }

    function _copyOpening(EHashOpening memory h) internal pure returns (EHashOpening memory) {
        return abi.decode(abi.encode(h), (EHashOpening));
    }

    function _copy(WorldStateReader.Projection memory p) internal pure returns (WorldStateReader.Projection memory) {
        return abi.decode(abi.encode(p), (WorldStateReader.Projection));
    }

    /// @dev A complete, in-range context of world 0 (A) or 1 (B): fresh memory on every call.
    function _ctx(uint8 world) internal pure returns (WorldActionRunner.Context memory c) {
        c.setMask = 0x7f;
        c.chainId = world == 0 ? CHAIN_A : CHAIN_B;
        c.number = world == 0 ? uint64(100) : uint64(200);
        c.timestamp = world == 0 ? uint64(1_000_000) : uint64(2_000_000);
        c.coinbase = address(world == 0 ? uint160(0xCB0A) : uint160(0xCB0B));
        c.prevrandao = keccak256(abi.encode("glaux.world.publish.test.prevrandao", world));
    }

    function _one(address a) internal pure returns (address[] memory l) {
        l = new address[](1);
        l[0] = a;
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
        q = _copy(p);
        q.world = world;
        q.chainId = world == 0 ? CHAIN_A : CHAIN_B;
    }

    function _idx(WorldStateReader.Domain memory d, address a) internal pure returns (uint256) {
        for (uint256 i = 0; i < d.accounts.length; i++) {
            if (d.accounts[i].account == a) return i;
        }
        revert("address not in the domain");
    }

    function _slotIn(WorldStateReader.Projection memory p, WorldStateReader.Domain memory d, address a, bytes32 slot)
        internal
        pure
        returns (bytes32)
    {
        uint256 i = _idx(d, a);
        bytes32[] memory slots = d.accounts[i].slots;
        for (uint256 j = 0; j < slots.length; j++) {
            if (slots[j] == slot) return p.accounts[i].values[j];
        }
        revert("slot not in the domain");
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
        revert("slot not in the domain");
    }

    /// @dev The runner advances the origin nonce after every action; a non-empty origin has the empty code hash.
    function _bumpOrigin(WorldStateReader.Projection memory p, WorldStateReader.Domain memory d) internal pure {
        WorldStateReader.AccountView memory v = p.accounts[_idx(d, ORIGIN)];
        v.nonce += 1;
        if (v.codeHash == bytes32(0)) v.codeHash = keccak256("");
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
}
