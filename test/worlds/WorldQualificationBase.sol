// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm, VmSafe} from "forge-std/Vm.sol";
// Imported so that the EntryPoint artifact is always built; it is installed by artifact name below.
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {INonceManager} from "account-abstraction/interfaces/INonceManager.sol";
import {IStakeManager} from "account-abstraction/interfaces/IStakeManager.sol";
import {ENTRYPOINT} from "../../src/lib/GlauxConstants.sol";
import {WorldSwap} from "../base/WorldSwap.sol";
import {WorldStateReader} from "../base/WorldStateReader.sol";
import {WorldActionRunner} from "../base/WorldActionRunner.sol";
import {
    WorldChild,
    WorldSentinel,
    WorldSentinelFactory,
    WorldBatchTarget,
    WorldLogger,
    WorldRecorder
} from "./WorldTargets.sol";

/// @notice The ERC-20 surface of the shared token fixture that the qualification uses.
interface IWorldErc20 {
    function approve(address spender, uint256 amount) external returns (bool);
    function allowance(address owner, address spender) external view returns (uint256);
    function balanceOf(address holder) external view returns (uint256);
}

/// @notice Fixture, comparison domain and test-side references of the world-tool qualification.
/// @dev Everything a test expects is computed here from the documented formulas and from plain EVM reads, never from
/// WorldSwap, WorldStateReader or WorldActionRunner code: the libraries under test only produce the values that the
/// tests compare. The fixture is installed in setUp, before any session is begun, so it is part of every base
/// snapshot. The shared fixtures (token, reverter) are reached by artifact name and local interfaces only.
abstract contract WorldQualificationBase is Test {
    // ---------------------------------------------------------------------------------------------------------------
    // Shared fixture artifacts (oracle fixture semantics, written by the fixture owner)
    // ---------------------------------------------------------------------------------------------------------------

    string internal constant ENTRYPOINT_ARTIFACT = "EntryPoint.sol:EntryPoint";
    string internal constant ERC20_ARTIFACT = "Erc20Fixture.sol:Erc20Fixture";
    string internal constant REVERTER_ARTIFACT = "ReverterFixture.sol:ReverterFixture";

    // ---------------------------------------------------------------------------------------------------------------
    // Addresses
    // ---------------------------------------------------------------------------------------------------------------

    /// @dev CREATE(ENTRYPOINT, nonce 1) and CREATE(ENTRYPOINT, nonce 0).
    address internal constant SENDER_CREATOR = 0xEFC2c1444eBCC4Db75e7613d20C6a62fF67A167C;
    address internal constant NONCANONICAL_SENDER_CREATOR = 0xc1E57FdbC97FaC8f9B080BdcCD1b82d470d7B64F;

    address internal constant ACCOUNT = address(uint160(0xB001));
    address internal constant RECIPIENT = address(uint160(0xB002));
    address internal constant SPENDER = address(uint160(0xB003));
    address internal constant OTHER_SPENDER = address(uint160(0xB004));
    address internal constant STRANGER = address(uint160(0xB005));

    address internal constant TOKEN = address(uint160(0xC001));
    address internal constant REVERTER = address(uint160(0xC002));
    address internal constant BATCH = address(uint160(0xC003));
    address internal constant FACTORY = address(uint160(0xC004));
    address internal constant LOGGER = address(uint160(0xC005));
    address internal constant RECORDER = address(uint160(0xC006));

    // ---------------------------------------------------------------------------------------------------------------
    // Values
    // ---------------------------------------------------------------------------------------------------------------

    uint64 internal constant CHAIN_A = 1001;
    uint64 internal constant CHAIN_B = 2002;
    uint64 internal constant ACTION_GAS = 5_000_000;

    uint256 internal constant ACCOUNT_FUNDS = 100 ether;
    uint256 internal constant RECIPIENT_FUNDS = 1 ether;
    uint256 internal constant BATCH_FUNDS = 10 ether;

    bytes32 internal constant CHILD_SALT = keccak256("glaux.world.test.child");
    bytes32 internal constant SENTINEL_SALT = keccak256("glaux.world.test.sentinel");
    bytes32 internal constant OTHER_SALT = keccak256("glaux.world.test.other");
    uint256 internal constant SENTINEL_MARK = 0x5e17;
    uint256 internal constant SENTINEL_VALUE = 0.75 ether;

    /// @dev A slot that no domain of these tests declares.
    bytes32 internal constant UNDECLARED_SLOT = keccak256("glaux.world.test.undeclared");

    // Formulas of WorldSwap and WorldActionRunner, written out again so the tests do not read the constants under test.
    string internal constant WORLD_TAG_DOMAIN = "glaux.world";
    string internal constant GENESIS_DOMAIN = "glaux.world.genesis";
    bytes4 internal constant ACTION_MAGIC = bytes4(keccak256("glaux.world.action/1"));
    uint256 internal constant EP_DEPOSITS_SLOT = 0;
    uint256 internal constant EP_NONCES_SLOT = 1;

    // Event topics, from the event signatures.
    bytes32 internal constant APPROVAL_TOPIC = keccak256("Approval(address,address,uint256)");
    bytes32 internal constant DEPOSITED_TOPIC = keccak256("Deposited(address,uint256)");
    bytes32 internal constant BATCHED_TOPIC = keccak256("Batched(uint256)");
    bytes32 internal constant TOLERATED_TOPIC = keccak256("Tolerated(uint256)");
    bytes32 internal constant LOGGED_TOPIC = keccak256("Logged(uint256)");

    /// @dev Test-only failure: a helper looked up an address or slot that the test domain does not declare.
    error NotInTestDomain(address account, bytes32 slot);

    // ---------------------------------------------------------------------------------------------------------------
    // Token slots, measured in setUp (the fixture layout belongs to the fixture owner)
    // ---------------------------------------------------------------------------------------------------------------

    bytes32 internal allowanceSlotAccountSpender;
    bytes32 internal allowanceSlotBatchSpender;
    bytes32 internal allowanceSlotAccountOther;
    bytes32 internal allowanceSlotBatchOther;
    bytes32 internal balanceSlotAccount;
    bytes32 internal balanceSlotBatch;

    // ---------------------------------------------------------------------------------------------------------------
    // Fixture
    // ---------------------------------------------------------------------------------------------------------------

    function setUp() public virtual {
        _installEntryPoint();
        // The admin argument is the test contract; the qualification never calls an admin setter.
        deployCodeTo(ERC20_ARTIFACT, abi.encode(address(this)), TOKEN);
        deployCodeTo(REVERTER_ARTIFACT, abi.encode(_revertData()), REVERTER);
        vm.etch(BATCH, type(WorldBatchTarget).runtimeCode);
        vm.etch(FACTORY, type(WorldSentinelFactory).runtimeCode);
        vm.etch(LOGGER, type(WorldLogger).runtimeCode);
        vm.etch(RECORDER, type(WorldRecorder).runtimeCode);
        vm.deal(ACCOUNT, ACCOUNT_FUNDS);
        vm.deal(RECIPIENT, RECIPIENT_FUNDS);
        vm.deal(BATCH, BATCH_FUNDS);

        allowanceSlotAccountSpender = _readSlot(TOKEN, abi.encodeCall(IWorldErc20.allowance, (ACCOUNT, SPENDER)));
        allowanceSlotBatchSpender = _readSlot(TOKEN, abi.encodeCall(IWorldErc20.allowance, (BATCH, SPENDER)));
        allowanceSlotAccountOther = _readSlot(TOKEN, abi.encodeCall(IWorldErc20.allowance, (ACCOUNT, OTHER_SPENDER)));
        allowanceSlotBatchOther = _readSlot(TOKEN, abi.encodeCall(IWorldErc20.allowance, (BATCH, OTHER_SPENDER)));
        balanceSlotAccount = _readSlot(TOKEN, abi.encodeCall(IWorldErc20.balanceOf, (ACCOUNT)));
        balanceSlotBatch = _readSlot(TOKEN, abi.encodeCall(IWorldErc20.balanceOf, (BATCH)));
    }

    /// @notice EntryPoint v0.7 at its canonical address, with SenderCreator at CREATE(ENTRYPOINT, 1).
    function _installEntryPoint() internal {
        vm.setNonce(ENTRYPOINT, 1);
        deployCodeTo(ENTRYPOINT_ARTIFACT, ENTRYPOINT);
        assertGt(SENDER_CREATOR.code.length, 0, "fixture: SenderCreator missing at its canonical address");
        assertEq(NONCANONICAL_SENDER_CREATOR.code.length, 0, "fixture: SenderCreator created at nonce 0");
    }

    /// @notice The single storage slot that a view call of `target` reads.
    function _readSlot(address target, bytes memory viewCall) internal returns (bytes32 slot) {
        vm.record();
        (bool ok,) = target.staticcall(viewCall);
        (bytes32[] memory reads,) = vm.accesses(target);
        vm.stopRecord();
        assertTrue(ok, "fixture: token view call failed");
        assertGt(reads.length, 0, "fixture: token view call read no slot");
        slot = reads[0];
        for (uint256 i = 1; i < reads.length; i++) {
            assertEq(reads[i], slot, "fixture: token view call read more than one slot");
        }
    }

    /// @notice Revert data of the reverter fixture.
    function _revertData() internal pure returns (bytes memory) {
        return abi.encodeWithSelector(bytes4(keccak256("WorldRollbackRefused(uint256)")), uint256(42));
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Derived addresses and EntryPoint slots
    // ---------------------------------------------------------------------------------------------------------------

    function _sentinelFor(bytes32 salt, uint256 initialMark) internal pure returns (address) {
        bytes32 initHash = keccak256(abi.encodePacked(type(WorldSentinel).creationCode, abi.encode(initialMark)));
        return vm.computeCreate2Address(salt, initHash, FACTORY);
    }

    function _sentinel() internal pure returns (address) {
        return _sentinelFor(SENTINEL_SALT, SENTINEL_MARK);
    }

    /// @dev The sentinel's first CREATE uses its nonce 1 (a new contract starts at nonce 1).
    function _sentinelChild() internal pure returns (address) {
        return vm.computeCreateAddress(_sentinel(), 1);
    }

    function _batchChild() internal pure returns (address) {
        return vm.computeCreate2Address(CHILD_SALT, keccak256(type(WorldChild).creationCode), BATCH);
    }

    /// @dev nonceSequenceNumber[sender][key], mapping at EntryPoint slot 1.
    function _epNonceSlot(address sender, uint192 key) internal pure returns (bytes32) {
        return keccak256(abi.encode(key, keccak256(abi.encode(sender, EP_NONCES_SLOT))));
    }

    /// @dev deposits[account].deposit, mapping at EntryPoint slot 0; the packed stake fields are at the next slot.
    function _epDepositSlot(address account) internal pure returns (bytes32) {
        return keccak256(abi.encode(account, EP_DEPOSITS_SLOT));
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Contexts and domain
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice A complete, in-range context of world 0 (A) or 1 (B): fresh memory on every call.
    function _ctx(uint8 world) internal pure returns (WorldActionRunner.Context memory c) {
        c.setMask = 0x7f;
        c.chainId = world == 0 ? CHAIN_A : CHAIN_B;
        c.number = world == 0 ? uint64(100) : uint64(200);
        c.timestamp = world == 0 ? uint64(1_000_000) : uint64(2_000_000);
        c.basefee = 0;
        c.coinbase = address(world == 0 ? uint160(0xCB0A) : uint160(0xCB0B));
        c.prevrandao = keccak256(abi.encode("glaux.world.test.prevrandao", world));
        c.gasprice = 0;
    }

    /// @notice The comparison domain shared by every test: every address and slot an action of these tests may
    /// change, sorted as WorldStateReader requires. Fresh memory on every call.
    function _domain() internal view returns (WorldStateReader.Domain memory d) {
        WorldStateReader.DomainAccount[] memory acc = new WorldStateReader.DomainAccount[](15);
        acc[0] = _entry(ACCOUNT, new bytes32[](0));
        acc[1] = _entry(RECIPIENT, new bytes32[](0));
        acc[2] = _entry(SPENDER, new bytes32[](0));
        acc[3] = _entry(
            TOKEN, _four(allowanceSlotAccountSpender, allowanceSlotBatchSpender, balanceSlotAccount, balanceSlotBatch)
        );
        acc[4] = _entry(REVERTER, new bytes32[](0));
        acc[5] = _entry(BATCH, _one(bytes32(0)));
        acc[6] = _entry(FACTORY, new bytes32[](0));
        acc[7] = _entry(LOGGER, new bytes32[](0));
        acc[8] = _entry(RECORDER, _two(bytes32(0), bytes32(uint256(1))));
        acc[9] = _entry(_sentinel(), _one(bytes32(0)));
        acc[10] = _entry(_sentinelChild(), new bytes32[](0));
        acc[11] = _entry(_batchChild(), new bytes32[](0));
        acc[12] = _entry(address(this), new bytes32[](0));
        acc[13] = _entry(ENTRYPOINT, _entryPointSlots());
        acc[14] = _entry(SENDER_CREATOR, new bytes32[](0));
        _sortAccounts(acc);
        d.accounts = acc;

        // ACCOUNT < BATCH, so both tables below are already sorted.
        d.tokenBalances = new WorldStateReader.TokenBalanceKey[](2);
        d.tokenBalances[0] = WorldStateReader.TokenBalanceKey(TOKEN, ACCOUNT);
        d.tokenBalances[1] = WorldStateReader.TokenBalanceKey(TOKEN, BATCH);
        d.allowances = new WorldStateReader.AllowanceKey[](2);
        d.allowances[0] = WorldStateReader.AllowanceKey(TOKEN, ACCOUNT, SPENDER);
        d.allowances[1] = WorldStateReader.AllowanceKey(TOKEN, BATCH, SPENDER);
        d.epNonces = new WorldStateReader.EpNonceKey[](1);
        d.epNonces[0] = WorldStateReader.EpNonceKey(ACCOUNT, 0);
        d.epDeposits = new address[](2);
        d.epDeposits[0] = ACCOUNT;
        d.epDeposits[1] = BATCH;
    }

    function _entryPointSlots() internal pure returns (bytes32[] memory s) {
        s = new bytes32[](5);
        s[0] = _epNonceSlot(ACCOUNT, 0);
        s[1] = _epDepositSlot(ACCOUNT);
        s[2] = bytes32(uint256(_epDepositSlot(ACCOUNT)) + 1);
        s[3] = _epDepositSlot(BATCH);
        s[4] = bytes32(uint256(_epDepositSlot(BATCH)) + 1);
    }

    function _entry(address account, bytes32[] memory slots)
        internal
        pure
        returns (WorldStateReader.DomainAccount memory e)
    {
        _sortSlots(slots);
        e.account = account;
        e.slots = slots;
    }

    function _one(bytes32 a) internal pure returns (bytes32[] memory s) {
        s = new bytes32[](1);
        s[0] = a;
    }

    function _two(bytes32 a, bytes32 b) internal pure returns (bytes32[] memory s) {
        s = new bytes32[](2);
        s[0] = a;
        s[1] = b;
    }

    function _four(bytes32 a, bytes32 b, bytes32 c, bytes32 e) internal pure returns (bytes32[] memory s) {
        s = new bytes32[](4);
        s[0] = a;
        s[1] = b;
        s[2] = c;
        s[3] = e;
    }

    function _sortAccounts(WorldStateReader.DomainAccount[] memory a) internal pure {
        for (uint256 i = 1; i < a.length; i++) {
            WorldStateReader.DomainAccount memory x = a[i];
            uint256 j = i;
            while (j > 0 && uint160(a[j - 1].account) > uint160(x.account)) {
                a[j] = a[j - 1];
                j--;
            }
            a[j] = x;
        }
    }

    function _sortSlots(bytes32[] memory s) internal pure {
        for (uint256 i = 1; i < s.length; i++) {
            bytes32 x = s[i];
            uint256 j = i;
            while (j > 0 && uint256(s[j - 1]) > uint256(x)) {
                s[j] = s[j - 1];
                j--;
            }
            s[j] = x;
        }
    }

    /// @notice Opens a session over the fixture and returns it with its domain and the base observation.
    /// @dev The base observation is read before begin, so it is the state every world starts from.
    function _open()
        internal
        returns (WorldSwap.Session memory s, WorldStateReader.Domain memory d, WorldStateReader.Projection memory base)
    {
        d = _domain();
        base = _view(d);
        s = WorldSwap.begin(_ctx(0), _ctx(1), d);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Reference observation (plain EVM reads) and expected projections
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice The current EVM state over `d`, read with plain opcodes, vm.load, vm.getNonce and the view calls;
    /// world 0 and chain id 0 until bound with _at.
    function _view(WorldStateReader.Domain memory d) internal view returns (WorldStateReader.Projection memory p) {
        p.accounts = new WorldStateReader.AccountView[](d.accounts.length);
        for (uint256 i = 0; i < d.accounts.length; i++) {
            p.accounts[i] = _accountView(d.accounts[i]);
        }
        p.tokenBalances = new uint256[](d.tokenBalances.length);
        for (uint256 i = 0; i < d.tokenBalances.length; i++) {
            p.tokenBalances[i] = IWorldErc20(d.tokenBalances[i].token).balanceOf(d.tokenBalances[i].holder);
        }
        p.allowances = new uint256[](d.allowances.length);
        for (uint256 i = 0; i < d.allowances.length; i++) {
            WorldStateReader.AllowanceKey memory k = d.allowances[i];
            p.allowances[i] = IWorldErc20(k.token).allowance(k.owner, k.spender);
        }
        p.epNonces = new uint256[](d.epNonces.length);
        for (uint256 i = 0; i < d.epNonces.length; i++) {
            p.epNonces[i] = INonceManager(ENTRYPOINT).getNonce(d.epNonces[i].sender, d.epNonces[i].key);
        }
        p.epDeposits = new WorldStateReader.DepositView[](d.epDeposits.length);
        for (uint256 i = 0; i < d.epDeposits.length; i++) {
            IStakeManager.DepositInfo memory info = IStakeManager(ENTRYPOINT).getDepositInfo(d.epDeposits[i]);
            p.epDeposits[i] = WorldStateReader.DepositView(
                info.deposit, info.staked, info.stake, info.unstakeDelaySec, info.withdrawTime
            );
        }
    }

    function _accountView(WorldStateReader.DomainAccount memory e)
        internal
        view
        returns (WorldStateReader.AccountView memory v)
    {
        address a = e.account;
        v.account = a;
        v.codeHash = a.codehash;
        v.codeSize = a.code.length;
        v.nonce = vm.getNonce(a);
        v.balance = a.balance;
        v.values = new bytes32[](e.slots.length);
        for (uint256 j = 0; j < e.slots.length; j++) {
            v.values[j] = vm.load(a, e.slots[j]);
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

    function _accountIndex(WorldStateReader.Domain memory d, address a) internal pure returns (uint256) {
        for (uint256 i = 0; i < d.accounts.length; i++) {
            if (d.accounts[i].account == a) return i;
        }
        revert NotInTestDomain(a, bytes32(0));
    }

    function _patchBalance(WorldStateReader.Projection memory p, WorldStateReader.Domain memory d, address a, uint256 v)
        internal
        pure
    {
        p.accounts[_accountIndex(d, a)].balance = v;
    }

    function _patchNonce(WorldStateReader.Projection memory p, WorldStateReader.Domain memory d, address a, uint64 n)
        internal
        pure
    {
        p.accounts[_accountIndex(d, a)].nonce = n;
    }

    function _addNonce(WorldStateReader.Projection memory p, WorldStateReader.Domain memory d, address a, uint64 by)
        internal
        pure
    {
        p.accounts[_accountIndex(d, a)].nonce += by;
    }

    function _addBalance(WorldStateReader.Projection memory p, WorldStateReader.Domain memory d, address a, uint256 by)
        internal
        pure
    {
        p.accounts[_accountIndex(d, a)].balance += by;
    }

    function _subBalance(WorldStateReader.Projection memory p, WorldStateReader.Domain memory d, address a, uint256 by)
        internal
        pure
    {
        p.accounts[_accountIndex(d, a)].balance -= by;
    }

    function _patchCode(
        WorldStateReader.Projection memory p,
        WorldStateReader.Domain memory d,
        address a,
        bytes memory runtime
    ) internal pure {
        WorldStateReader.AccountView memory v = p.accounts[_accountIndex(d, a)];
        v.codeHash = keccak256(runtime);
        v.codeSize = runtime.length;
    }

    function _patchSlot(
        WorldStateReader.Projection memory p,
        WorldStateReader.Domain memory d,
        address a,
        bytes32 slot,
        bytes32 value
    ) internal pure {
        uint256 i = _accountIndex(d, a);
        bytes32[] memory slots = d.accounts[i].slots;
        for (uint256 j = 0; j < slots.length; j++) {
            if (slots[j] == slot) {
                p.accounts[i].values[j] = value;
                return;
            }
        }
        revert NotInTestDomain(a, slot);
    }

    function _patchAllowance(
        WorldStateReader.Projection memory p,
        WorldStateReader.Domain memory d,
        address owner,
        address spender,
        uint256 v
    ) internal pure {
        for (uint256 i = 0; i < d.allowances.length; i++) {
            if (d.allowances[i].owner == owner && d.allowances[i].spender == spender) {
                p.allowances[i] = v;
                return;
            }
        }
        revert NotInTestDomain(owner, bytes32(uint256(uint160(spender))));
    }

    function _patchEpNonce(
        WorldStateReader.Projection memory p,
        WorldStateReader.Domain memory d,
        address sender,
        uint256 v
    ) internal pure {
        for (uint256 i = 0; i < d.epNonces.length; i++) {
            if (d.epNonces[i].sender == sender && d.epNonces[i].key == 0) {
                p.epNonces[i] = v;
                return;
            }
        }
        revert NotInTestDomain(sender, bytes32(0));
    }

    function _patchDeposit(
        WorldStateReader.Projection memory p,
        WorldStateReader.Domain memory d,
        address account,
        uint256 v
    ) internal pure {
        for (uint256 i = 0; i < d.epDeposits.length; i++) {
            if (d.epDeposits[i] == account) {
                p.epDeposits[i].deposit = v;
                return;
            }
        }
        revert NotInTestDomain(account, bytes32(0));
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Actions and their oracles
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice A CALL action of `world` from ACCOUNT (sender and origin), expecting success, empty returndata, no
    /// events and no projection check until the caller sets them.
    function _call(uint8 world, address to, uint256 value, bytes memory data)
        internal
        pure
        returns (WorldActionRunner.Action memory a)
    {
        a.kind = 0;
        a.ctx = _ctx(world);
        a.sender = ACCOUNT;
        a.origin = ACCOUNT;
        a.to = to;
        a.value = value;
        a.gas = ACTION_GAS;
        a.data = data;
        a.expected.success = true;
    }

    /// @notice Sets the outcome oracle of `a`, with no unmodelled word in any event.
    function _expect(WorldActionRunner.Action memory a, bool success, bytes memory returndata, Vm.Log[] memory events)
        internal
        pure
    {
        a.expected.success = success;
        a.expected.returndata = returndata;
        a.expected.events = events;
        a.expected.unmodelledWords = new uint256[][](events.length);
    }

    function _expectPost(WorldActionRunner.Action memory a, WorldStateReader.Projection memory post) internal pure {
        a.expected.checkProjection = true;
        a.expected.post = post;
    }

    function _noLogs() internal pure returns (Vm.Log[] memory) {
        return new Vm.Log[](0);
    }

    function _logs(Vm.Log memory x) internal pure returns (Vm.Log[] memory l) {
        l = new Vm.Log[](1);
        l[0] = x;
    }

    function _logs(Vm.Log memory x, Vm.Log memory y) internal pure returns (Vm.Log[] memory l) {
        l = new Vm.Log[](2);
        l[0] = x;
        l[1] = y;
    }

    function _logs(Vm.Log memory x, Vm.Log memory y, Vm.Log memory z) internal pure returns (Vm.Log[] memory l) {
        l = new Vm.Log[](3);
        l[0] = x;
        l[1] = y;
        l[2] = z;
    }

    function _approvalLog(address owner, address spender, uint256 amount) internal pure returns (Vm.Log memory) {
        bytes32[] memory t = new bytes32[](3);
        t[0] = APPROVAL_TOPIC;
        t[1] = bytes32(uint256(uint160(owner)));
        t[2] = bytes32(uint256(uint160(spender)));
        return VmSafe.Log(t, abi.encode(amount), TOKEN);
    }

    function _depositedLog(address account, uint256 total) internal pure returns (Vm.Log memory) {
        bytes32[] memory t = new bytes32[](2);
        t[0] = DEPOSITED_TOPIC;
        t[1] = bytes32(uint256(uint160(account)));
        return VmSafe.Log(t, abi.encode(total), ENTRYPOINT);
    }

    function _plainLog(address emitter, bytes32 topic, uint256 value) internal pure returns (Vm.Log memory) {
        bytes32[] memory t = new bytes32[](1);
        t[0] = topic;
        return VmSafe.Log(t, abi.encode(value), emitter);
    }

    /// @notice ACCOUNT approves `spender` for `amount` on the token: returns true and emits Approval.
    function _approveAction(uint8 world, address spender, uint256 amount)
        internal
        pure
        returns (WorldActionRunner.Action memory a)
    {
        a = _call(world, TOKEN, 0, abi.encodeCall(IWorldErc20.approve, (spender, amount)));
        _expect(a, true, abi.encode(true), _logs(_approvalLog(ACCOUNT, spender, amount)));
    }

    /// @notice ACCOUNT sends `amount` wei to `to` with empty calldata.
    function _transferAction(uint8 world, address to, uint256 amount)
        internal
        pure
        returns (WorldActionRunner.Action memory a)
    {
        a = _call(world, to, amount, "");
        _expect(a, true, "", _noLogs());
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Assertions
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice Applies `a` (whose oracle is complete) to `world` and checks the outcome against the oracle, the
    /// projection of the world afterwards and the journal growth.
    function _applyOk(WorldSwap.Session memory s, uint8 world, WorldActionRunner.Action memory a)
        internal
        returns (WorldActionRunner.Outcome memory o)
    {
        uint256 before = s.journals[world].length;
        o = WorldSwap.applyAction(s, world, a);
        assertEq(o.success, a.expected.success, "apply: status");
        assertEq(o.returndata, a.expected.returndata, "apply: returndata");
        _assertLogs(o.events, a.expected.events);
        assertEq(s.journals[world].length, before + 1, "apply: journal growth");
        assertEq(s.active, world, "apply: active world");
        if (a.expected.checkProjection) {
            _assertProjection(WorldSwap.project(s), a.expected.post, "apply: projection");
        }
    }

    function _assertLogs(Vm.Log[] memory got, Vm.Log[] memory want) internal pure {
        assertEq(got.length, want.length, "events: count");
        for (uint256 i = 0; i < got.length; i++) {
            assertEq(got[i].emitter, want[i].emitter, "events: emitter");
            assertEq(got[i].topics, want[i].topics, "events: topics");
            assertEq(got[i].data, want[i].data, "events: data");
        }
    }

    /// @notice Field-by-field equality of two projections, then equality of their full encodings.
    function _assertProjection(
        WorldStateReader.Projection memory got,
        WorldStateReader.Projection memory want,
        string memory label
    ) internal pure {
        assertEq(got.world, want.world, string.concat(label, ": world"));
        assertEq(got.chainId, want.chainId, string.concat(label, ": chain id"));
        assertEq(got.accounts.length, want.accounts.length, string.concat(label, ": account count"));
        for (uint256 i = 0; i < got.accounts.length; i++) {
            _assertAccount(got.accounts[i], want.accounts[i], label);
        }
        assertEq(got.tokenBalances, want.tokenBalances, string.concat(label, ": token balances"));
        assertEq(got.allowances, want.allowances, string.concat(label, ": allowances"));
        assertEq(got.epNonces, want.epNonces, string.concat(label, ": EntryPoint nonces"));
        assertEq(got.epDeposits.length, want.epDeposits.length, string.concat(label, ": deposit count"));
        for (uint256 i = 0; i < got.epDeposits.length; i++) {
            assertEq(abi.encode(got.epDeposits[i]), abi.encode(want.epDeposits[i]), string.concat(label, ": deposit"));
        }
        assertEq(abi.encode(got), abi.encode(want), string.concat(label, ": encoding"));
    }

    function _assertAccount(
        WorldStateReader.AccountView memory g,
        WorldStateReader.AccountView memory w,
        string memory label
    ) internal pure {
        string memory who = string.concat(label, ": ", vm.toString(w.account));
        assertEq(g.account, w.account, string.concat(who, " address"));
        assertEq(g.codeHash, w.codeHash, string.concat(who, " code hash"));
        assertEq(g.codeSize, w.codeSize, string.concat(who, " code size"));
        assertEq(g.nonce, w.nonce, string.concat(who, " nonce"));
        assertEq(g.balance, w.balance, string.concat(who, " balance"));
        assertEq(g.values, w.values, string.concat(who, " slots"));
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Test-side journal formulas (from the WorldSwap and WorldActionRunner NatSpec)
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice ACTION_MAGIC || uint32(body.length) || body, body = abi.encode(a).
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

    /// @notice A consistently sealed record that keeps the `encodedAction` pointer as given.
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

    /// @notice A fresh copy of `b`: no record built from it shares memory with `b`.
    function _copyBytes(bytes memory b) internal pure returns (bytes memory) {
        return bytes.concat(b);
    }

    function _copySession(WorldSwap.Session memory s) internal pure returns (WorldSwap.Session memory) {
        return abi.decode(abi.encode(s), (WorldSwap.Session));
    }

    function _journal(WorldSwap.JournalRecord memory r0) internal pure returns (WorldSwap.JournalRecord[] memory j) {
        j = new WorldSwap.JournalRecord[](1);
        j[0] = r0;
    }

    function _journal(WorldSwap.JournalRecord memory r0, WorldSwap.JournalRecord memory r1)
        internal
        pure
        returns (WorldSwap.JournalRecord[] memory j)
    {
        j = new WorldSwap.JournalRecord[](2);
        j[0] = r0;
        j[1] = r1;
    }

    function _journal(
        WorldSwap.JournalRecord memory r0,
        WorldSwap.JournalRecord memory r1,
        WorldSwap.JournalRecord memory r2
    ) internal pure returns (WorldSwap.JournalRecord[] memory j) {
        j = new WorldSwap.JournalRecord[](3);
        j[0] = r0;
        j[1] = r1;
        j[2] = r2;
    }
}
