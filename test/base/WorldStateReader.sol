// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {ENTRYPOINT} from "../../src/lib/GlauxConstants.sol";

/// @notice Declared comparison domain and state projection of one world.
/// @dev The projection is an observer only. World isolation comes from the full EVM snapshot taken by WorldSwap;
/// nothing here is ever used to save or restore state. Every function runs in the frame of the test contract (internal
/// library), so a snapshot revert cannot roll back the reader's own data. The reader never measures gas: a recorded
/// account stays warm for the rest of the test.
library WorldStateReader {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    // ---------------------------------------------------------------------------------------------------------------
    // Fixture addresses
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice Canonical SenderCreator of EntryPoint v0.7: CREATE(ENTRYPOINT, nonce 1).
    address internal constant SENDER_CREATOR = 0xEFC2c1444eBCC4Db75e7613d20C6a62fF67A167C;

    /// @notice Address SenderCreator gets when EntryPoint is deployed at nonce 0: CREATE(ENTRYPOINT, nonce 0).
    /// @dev Code at this address means the fixture installed EntryPoint without raising its nonce first.
    address internal constant NONCANONICAL_SENDER_CREATOR = 0xc1E57FdbC97FaC8f9B080BdcCD1b82d470d7B64F;

    /// @notice EntryPoint v0.7 storage slot of the `deposits` mapping (StakeManager is the first stateful base).
    uint256 internal constant EP_DEPOSITS_SLOT = 0;

    /// @notice EntryPoint v0.7 storage slot of the `nonceSequenceNumber` mapping (NonceManager follows StakeManager).
    uint256 internal constant EP_NONCES_SLOT = 1;

    // ---------------------------------------------------------------------------------------------------------------
    // Table identifiers, shared by the domain errors and the projection errors
    // ---------------------------------------------------------------------------------------------------------------

    uint8 internal constant TABLE_ACCOUNTS = 0;
    uint8 internal constant TABLE_SLOTS = 1;
    uint8 internal constant TABLE_TOKEN_BALANCES = 2;
    uint8 internal constant TABLE_ALLOWANCES = 3;
    uint8 internal constant TABLE_EP_NONCES = 4;
    uint8 internal constant TABLE_EP_DEPOSITS = 5;

    // Field identifiers of an AccountView, used as `sub` of ProjectionMismatch for TABLE_ACCOUNTS.
    uint8 internal constant ACCOUNT_CODE_HASH = 0;
    uint8 internal constant ACCOUNT_CODE_SIZE = 1;
    uint8 internal constant ACCOUNT_NONCE = 2;
    uint8 internal constant ACCOUNT_BALANCE = 3;

    // Field identifiers of a DepositView, used as `sub` of ProjectionMismatch for TABLE_EP_DEPOSITS.
    uint8 internal constant DEPOSIT_DEPOSIT = 0;
    uint8 internal constant DEPOSIT_STAKED = 1;
    uint8 internal constant DEPOSIT_STAKE = 2;
    uint8 internal constant DEPOSIT_UNSTAKE_DELAY = 3;
    uint8 internal constant DEPOSIT_WITHDRAW_TIME = 4;

    // Semantic view selectors (ERC-20 and EntryPoint v0.7), so that the reader imports no token or EntryPoint source.
    bytes4 private constant SEL_BALANCE_OF = bytes4(keccak256("balanceOf(address)"));
    bytes4 private constant SEL_ALLOWANCE = bytes4(keccak256("allowance(address,address)"));
    bytes4 private constant SEL_GET_NONCE = bytes4(keccak256("getNonce(address,uint192)"));
    bytes4 private constant SEL_GET_DEPOSIT_INFO = bytes4(keccak256("getDepositInfo(address)"));

    /// @dev Return length of getDepositInfo: five static words.
    uint256 private constant DEPOSIT_INFO_LEN = 160;

    // ---------------------------------------------------------------------------------------------------------------
    // Domain declaration
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice One declared address and the raw storage slots of it that the comparison observes.
    /// @dev `slots` is strictly ascending. A slot that an action writes must be listed here, even when the write is
    /// later reverted; the raw slots behind the semantic views below must be listed too.
    struct DomainAccount {
        address account;
        bytes32[] slots;
    }

    /// @notice An ERC-20 balance observed through `balanceOf(holder)` on `token`.
    struct TokenBalanceKey {
        address token;
        address holder;
    }

    /// @notice An ERC-20 allowance observed through `allowance(owner, spender)` on `token`.
    struct AllowanceKey {
        address token;
        address owner;
        address spender;
    }

    /// @notice An EntryPoint nonce observed through `getNonce(sender, key)` on the canonical EntryPoint.
    struct EpNonceKey {
        address sender;
        uint192 key;
    }

    /// @notice The comparison domain, declared by the fixture before any world action runs.
    /// @dev Every table is strictly ascending in its key tuple, compared field by field in declaration order
    /// (addresses as uint160), so a key appears at most once. `accounts` must contain ENTRYPOINT, SENDER_CREATOR and
    /// every address that appears in another table. The domain serves the comparison only; it is never a save list.
    struct Domain {
        DomainAccount[] accounts;
        TokenBalanceKey[] tokenBalances;
        AllowanceKey[] allowances;
        EpNonceKey[] epNonces;
        address[] epDeposits;
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Projection
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice What the projection observes of one declared address.
    /// @dev `codeHash` is the raw EXTCODEHASH (zero for a non-existent account, keccak256("") for an existing account
    /// without code), so a value transfer that turns a non-existent account into an existing one is visible.
    /// `values[i]` is the raw word at `slots[i]` of the matching DomainAccount, zero included.
    struct AccountView {
        address account;
        bytes32 codeHash;
        uint256 codeSize;
        uint64 nonce;
        uint256 balance;
        bytes32[] values;
    }

    /// @notice EntryPoint v0.7 DepositInfo, field by field, as `getDepositInfo(account)` returns it.
    /// @dev A local mirror of the EntryPoint struct, so that the reader does not import EntryPoint sources.
    struct DepositView {
        uint256 deposit;
        bool staked;
        uint112 stake;
        uint32 unstakeDelaySec;
        uint48 withdrawTime;
    }

    /// @notice The C.4 projection of one world over a domain, explicit zeros included.
    /// @dev Every array is index-aligned with the matching Domain table. `world` and `chainId` bind the projection to
    /// the world it was read in: two projections of different worlds never compare equal.
    struct Projection {
        uint8 world;
        uint64 chainId;
        AccountView[] accounts;
        uint256[] tokenBalances;
        uint256[] allowances;
        uint256[] epNonces;
        DepositView[] epDeposits;
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Errors
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice Domain table `table` is not strictly ascending at `index` (an entry equal to or below its predecessor).
    /// @dev For TABLE_SLOTS, `index` is the position of the DomainAccount whose slot list is out of order.
    error DomainUnsorted(uint8 table, uint256 index);

    /// @notice A required fixture address (ENTRYPOINT or SENDER_CREATOR) is not declared in `accounts`.
    error DomainMissingFixture(address account);

    /// @notice Entry `index` of `table` names an address that is not declared in `accounts`.
    error DomainKeyUndeclared(uint8 table, uint256 index);

    /// @notice Entry `index` of an EntryPoint table has a raw EntryPoint slot that is not declared under ENTRYPOINT.
    error DomainRawSlotMissing(uint8 table, uint256 index);

    /// @notice `read` was called while a prank or broadcast was active; `callerMode` is VmSafe.CallerMode as uint8.
    error ReaderContaminated(uint8 callerMode);

    /// @notice A semantic view call for entry `index` of `table` reverted or returned data of the wrong length.
    error ReadFailed(uint8 table, uint256 index);

    /// @notice The two projections belong to different worlds.
    error ProjectionWorldMismatch(uint8 gotWorld, uint8 wantWorld);

    /// @notice The two projections carry different chain ids.
    error ProjectionChainMismatch(uint64 gotChainId, uint64 wantChainId);

    /// @notice The projections do not have the same shape: a different length of `table`, a different account
    /// address at `index`, or a different slot count for the account at `index` (TABLE_SLOTS).
    /// @dev For a different table length, `index` is the shorter length (the first index present in one only).
    error ProjectionShapeMismatch(uint8 table, uint256 index);

    /// @notice First differing value: entry `index` of `table`, field or slot `sub`.
    /// @dev TABLE_ACCOUNTS: `sub` is an ACCOUNT_* field. TABLE_SLOTS: `index` is the account, `sub` the slot position.
    /// TABLE_EP_DEPOSITS: `sub` is a DEPOSIT_* field. Other tables: `sub` is 0.
    error ProjectionMismatch(uint8 table, uint256 index, uint256 sub);

    // ---------------------------------------------------------------------------------------------------------------
    // Raw EntryPoint slots (layout formulas; probe P-EPLAYOUT measures them against the state diff)
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice Raw EntryPoint slot of `nonceSequenceNumber[sender][key]`.
    function epNonceSlot(address sender, uint192 key) internal pure returns (bytes32) {
        return keccak256(abi.encode(key, keccak256(abi.encode(sender, EP_NONCES_SLOT))));
    }

    /// @notice First raw EntryPoint slot of `deposits[account]` (the `deposit` word); the next slot holds the packed
    /// `staked`, `stake`, `unstakeDelaySec` and `withdrawTime` fields.
    function epDepositSlot(address account) internal pure returns (bytes32) {
        return keccak256(abi.encode(account, EP_DEPOSITS_SLOT));
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Domain checks
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice Checks that a domain is well formed. Returns empty bytes when it is, else the exact cause.
    /// @dev Checks, in this order, stopping at the first cause:
    /// 1. `accounts` strictly ascending by address, else DomainUnsorted(TABLE_ACCOUNTS, i) at the first bad i;
    /// 2. each `accounts[i].slots` strictly ascending, else DomainUnsorted(TABLE_SLOTS, i) at the first bad account;
    /// 3. ENTRYPOINT, then SENDER_CREATOR, declared in `accounts`, else DomainMissingFixture(address);
    /// 4. tables tokenBalances, allowances, epNonces, epDeposits, in this order, each: strictly ascending
    ///    (DomainUnsorted), then every address of each entry declared (DomainKeyUndeclared), then for the two
    ///    EntryPoint tables the raw slots (epNonceSlot; epDepositSlot and epDepositSlot + 1) declared under
    ///    ENTRYPOINT (DomainRawSlotMissing). Within a table the entries are scanned in order and the checks of one
    ///    entry run in the order above.
    /// Raw slots of token fixtures cannot be derived here; the diff check of WorldActionRunner catches a missing one.
    function validateDomain(Domain memory d) internal pure returns (bytes memory cause) {
        cause = _checkAccounts(d);
        if (cause.length != 0) return cause;
        if (!containsAccount(d, ENTRYPOINT)) return abi.encodeWithSelector(DomainMissingFixture.selector, ENTRYPOINT);
        if (!containsAccount(d, SENDER_CREATOR)) {
            return abi.encodeWithSelector(DomainMissingFixture.selector, SENDER_CREATOR);
        }
        cause = _checkTokenBalances(d);
        if (cause.length != 0) return cause;
        cause = _checkAllowances(d);
        if (cause.length != 0) return cause;
        cause = _checkEpNonces(d);
        if (cause.length != 0) return cause;
        return _checkEpDeposits(d);
    }

    /// @notice True when `account` is declared in `d.accounts`.
    function containsAccount(Domain memory d, address account) internal pure returns (bool) {
        return _indexOf(d, account) != type(uint256).max;
    }

    /// @notice True when `slot` is declared under `account` in `d.accounts`.
    function containsSlot(Domain memory d, address account, bytes32 slot) internal pure returns (bool) {
        uint256 i = _indexOf(d, account);
        if (i == type(uint256).max) return false;
        bytes32[] memory slots = d.accounts[i].slots;
        for (uint256 j = 0; j < slots.length; j++) {
            if (slots[j] == slot) return true;
        }
        return false;
    }

    /// @dev Position of `account` in `d.accounts`, or type(uint256).max. Linear: the domain may not be validated yet.
    function _indexOf(Domain memory d, address account) private pure returns (uint256) {
        for (uint256 i = 0; i < d.accounts.length; i++) {
            if (d.accounts[i].account == account) return i;
        }
        return type(uint256).max;
    }

    /// @dev Steps 1 and 2 of validateDomain.
    function _checkAccounts(Domain memory d) private pure returns (bytes memory) {
        DomainAccount[] memory acc = d.accounts;
        for (uint256 i = 1; i < acc.length; i++) {
            if (uint160(acc[i].account) <= uint160(acc[i - 1].account)) {
                return abi.encodeWithSelector(DomainUnsorted.selector, TABLE_ACCOUNTS, i);
            }
        }
        for (uint256 i = 0; i < acc.length; i++) {
            bytes32[] memory slots = acc[i].slots;
            for (uint256 j = 1; j < slots.length; j++) {
                if (uint256(slots[j]) <= uint256(slots[j - 1])) {
                    return abi.encodeWithSelector(DomainUnsorted.selector, TABLE_SLOTS, i);
                }
            }
        }
        return "";
    }

    function _checkTokenBalances(Domain memory d) private pure returns (bytes memory) {
        TokenBalanceKey[] memory t = d.tokenBalances;
        for (uint256 i = 0; i < t.length; i++) {
            if (i > 0 && !_less2(t[i - 1].token, t[i - 1].holder, t[i].token, t[i].holder)) {
                return abi.encodeWithSelector(DomainUnsorted.selector, TABLE_TOKEN_BALANCES, i);
            }
            if (!containsAccount(d, t[i].token) || !containsAccount(d, t[i].holder)) {
                return abi.encodeWithSelector(DomainKeyUndeclared.selector, TABLE_TOKEN_BALANCES, i);
            }
        }
        return "";
    }

    function _checkAllowances(Domain memory d) private pure returns (bytes memory) {
        AllowanceKey[] memory t = d.allowances;
        for (uint256 i = 0; i < t.length; i++) {
            if (i > 0 && !_lessAllowance(t[i - 1], t[i])) {
                return abi.encodeWithSelector(DomainUnsorted.selector, TABLE_ALLOWANCES, i);
            }
            if (!containsAccount(d, t[i].token) || !containsAccount(d, t[i].owner) || !containsAccount(d, t[i].spender))
            {
                return abi.encodeWithSelector(DomainKeyUndeclared.selector, TABLE_ALLOWANCES, i);
            }
        }
        return "";
    }

    function _checkEpNonces(Domain memory d) private pure returns (bytes memory) {
        EpNonceKey[] memory t = d.epNonces;
        for (uint256 i = 0; i < t.length; i++) {
            if (i > 0) {
                bool sorted = uint160(t[i - 1].sender) < uint160(t[i].sender)
                    || (t[i - 1].sender == t[i].sender && t[i - 1].key < t[i].key);
                if (!sorted) return abi.encodeWithSelector(DomainUnsorted.selector, TABLE_EP_NONCES, i);
            }
            if (!containsAccount(d, t[i].sender)) {
                return abi.encodeWithSelector(DomainKeyUndeclared.selector, TABLE_EP_NONCES, i);
            }
            if (!containsSlot(d, ENTRYPOINT, epNonceSlot(t[i].sender, t[i].key))) {
                return abi.encodeWithSelector(DomainRawSlotMissing.selector, TABLE_EP_NONCES, i);
            }
        }
        return "";
    }

    function _checkEpDeposits(Domain memory d) private pure returns (bytes memory) {
        address[] memory t = d.epDeposits;
        for (uint256 i = 0; i < t.length; i++) {
            if (i > 0 && uint160(t[i]) <= uint160(t[i - 1])) {
                return abi.encodeWithSelector(DomainUnsorted.selector, TABLE_EP_DEPOSITS, i);
            }
            if (!containsAccount(d, t[i])) {
                return abi.encodeWithSelector(DomainKeyUndeclared.selector, TABLE_EP_DEPOSITS, i);
            }
            bytes32 first = epDepositSlot(t[i]);
            if (!containsSlot(d, ENTRYPOINT, first) || !containsSlot(d, ENTRYPOINT, bytes32(uint256(first) + 1))) {
                return abi.encodeWithSelector(DomainRawSlotMissing.selector, TABLE_EP_DEPOSITS, i);
            }
        }
        return "";
    }

    /// @dev (a1, b1) < (a2, b2), lexicographic on uint160.
    function _less2(address a1, address b1, address a2, address b2) private pure returns (bool) {
        if (a1 != a2) return uint160(a1) < uint160(a2);
        return uint160(b1) < uint160(b2);
    }

    function _lessAllowance(AllowanceKey memory x, AllowanceKey memory y) private pure returns (bool) {
        if (x.token != y.token) return uint160(x.token) < uint160(y.token);
        return _less2(x.owner, x.spender, y.owner, y.spender);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Reading and comparing
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice Reads the projection of the currently loaded EVM state over `d` and binds it to `world`.
    /// @dev Preconditions: `d` is well formed (validateDomain) and no prank is active; with an active prank or
    /// broadcast it returns nothing and reverts ReaderContaminated(mode), because a prank would change the
    /// `msg.sender` of the view calls. It must run outside any state-diff or log recording window (it is not able to
    /// check this). For every declared account it reads code hash, code size, EVM nonce (`vm.getNonce`), balance and
    /// every declared slot (`vm.load`), zeros included. Token balances and allowances come from `balanceOf` and
    /// `allowance` staticcalls; EntryPoint nonces from `getNonce(sender, key)` (the full returned word, key in the
    /// top 192 bits); deposits from `getDepositInfo(account)`. A view call that reverts or does not return the
    /// expected length reverts ReadFailed(table, index). `chainId` is `block.chainid`. Reading changes no state.
    function read(Domain memory d, uint8 world) internal view returns (Projection memory p) {
        (VmSafe.CallerMode mode,,) = VM.readCallers();
        if (mode != VmSafe.CallerMode.None) revert ReaderContaminated(uint8(mode));
        p.world = world;
        p.chainId = uint64(block.chainid);
        p.accounts = new AccountView[](d.accounts.length);
        for (uint256 i = 0; i < d.accounts.length; i++) {
            p.accounts[i] = _readAccount(d.accounts[i]);
        }
        p.tokenBalances = new uint256[](d.tokenBalances.length);
        for (uint256 i = 0; i < d.tokenBalances.length; i++) {
            TokenBalanceKey memory k = d.tokenBalances[i];
            p.tokenBalances[i] =
                _viewWord(k.token, abi.encodeWithSelector(SEL_BALANCE_OF, k.holder), TABLE_TOKEN_BALANCES, i);
        }
        p.allowances = new uint256[](d.allowances.length);
        for (uint256 i = 0; i < d.allowances.length; i++) {
            AllowanceKey memory k = d.allowances[i];
            p.allowances[i] =
                _viewWord(k.token, abi.encodeWithSelector(SEL_ALLOWANCE, k.owner, k.spender), TABLE_ALLOWANCES, i);
        }
        p.epNonces = new uint256[](d.epNonces.length);
        for (uint256 i = 0; i < d.epNonces.length; i++) {
            EpNonceKey memory k = d.epNonces[i];
            p.epNonces[i] =
                _viewWord(ENTRYPOINT, abi.encodeWithSelector(SEL_GET_NONCE, k.sender, k.key), TABLE_EP_NONCES, i);
        }
        p.epDeposits = new DepositView[](d.epDeposits.length);
        for (uint256 i = 0; i < d.epDeposits.length; i++) {
            p.epDeposits[i] = _readDeposit(d.epDeposits[i], i);
        }
    }

    function _readAccount(DomainAccount memory e) private view returns (AccountView memory v) {
        address a = e.account;
        v.account = a;
        v.codeHash = a.codehash;
        v.codeSize = a.code.length;
        v.nonce = VM.getNonce(a);
        v.balance = a.balance;
        v.values = new bytes32[](e.slots.length);
        for (uint256 j = 0; j < e.slots.length; j++) {
            v.values[j] = VM.load(a, e.slots[j]);
        }
    }

    /// @dev A staticcall that must succeed with exactly one word, else ReadFailed(table, index).
    function _viewWord(address target, bytes memory callData, uint8 table, uint256 index)
        private
        view
        returns (uint256)
    {
        (bool ok, bytes memory ret) = target.staticcall(callData);
        if (!ok || ret.length != 32) revert ReadFailed(table, index);
        return abi.decode(ret, (uint256));
    }

    function _readDeposit(address account, uint256 index) private view returns (DepositView memory v) {
        (bool ok, bytes memory ret) = ENTRYPOINT.staticcall(abi.encodeWithSelector(SEL_GET_DEPOSIT_INFO, account));
        if (!ok || ret.length != DEPOSIT_INFO_LEN) revert ReadFailed(TABLE_EP_DEPOSITS, index);
        v = abi.decode(ret, (DepositView));
    }

    /// @notice Compares two projections. Returns empty bytes when they are equal, else the exact cause.
    /// @dev Order: world (ProjectionWorldMismatch), chain id (ProjectionChainMismatch), then table by table in the
    /// order accounts, slots, tokenBalances, allowances, epNonces, epDeposits: first the shape
    /// (ProjectionShapeMismatch), then the first differing value (ProjectionMismatch). Within an account the fields
    /// are compared in ACCOUNT_* order before its slots are compared. Values are compared exactly; no field is masked.
    /// The shape of the accounts and slots tables is checked over all accounts before any account value.
    function compare(Projection memory got, Projection memory want) internal pure returns (bytes memory cause) {
        if (got.world != want.world) {
            return abi.encodeWithSelector(ProjectionWorldMismatch.selector, got.world, want.world);
        }
        if (got.chainId != want.chainId) {
            return abi.encodeWithSelector(ProjectionChainMismatch.selector, got.chainId, want.chainId);
        }
        cause = _compareAccountShape(got.accounts, want.accounts);
        if (cause.length != 0) return cause;
        cause = _compareAccountValues(got.accounts, want.accounts);
        if (cause.length != 0) return cause;
        cause = _compareWords(got.tokenBalances, want.tokenBalances, TABLE_TOKEN_BALANCES);
        if (cause.length != 0) return cause;
        cause = _compareWords(got.allowances, want.allowances, TABLE_ALLOWANCES);
        if (cause.length != 0) return cause;
        cause = _compareWords(got.epNonces, want.epNonces, TABLE_EP_NONCES);
        if (cause.length != 0) return cause;
        return _compareDeposits(got.epDeposits, want.epDeposits);
    }

    /// @notice Reverting form of `compare`: reverts with the exact cause bytes when the projections differ.
    function assertEqual(Projection memory got, Projection memory want) internal pure {
        bytes memory cause = compare(got, want);
        if (cause.length != 0) {
            assembly ("memory-safe") {
                revert(add(cause, 32), mload(cause))
            }
        }
    }

    /// @notice Hash of a projection as the journal records it: keccak256(abi.encode(p)).
    function projectionHash(Projection memory p) internal pure returns (bytes32) {
        return keccak256(abi.encode(p));
    }

    function _compareAccountShape(AccountView[] memory g, AccountView[] memory w) private pure returns (bytes memory) {
        if (g.length != w.length) {
            return abi.encodeWithSelector(ProjectionShapeMismatch.selector, TABLE_ACCOUNTS, _min(g.length, w.length));
        }
        for (uint256 i = 0; i < g.length; i++) {
            if (g[i].account != w[i].account) {
                return abi.encodeWithSelector(ProjectionShapeMismatch.selector, TABLE_ACCOUNTS, i);
            }
        }
        for (uint256 i = 0; i < g.length; i++) {
            if (g[i].values.length != w[i].values.length) {
                return abi.encodeWithSelector(ProjectionShapeMismatch.selector, TABLE_SLOTS, i);
            }
        }
        return "";
    }

    /// @dev Requires the shapes to be equal (checked first by compare).
    function _compareAccountValues(AccountView[] memory g, AccountView[] memory w) private pure returns (bytes memory) {
        for (uint256 i = 0; i < g.length; i++) {
            uint256 sub = type(uint256).max;
            if (g[i].codeHash != w[i].codeHash) sub = ACCOUNT_CODE_HASH;
            else if (g[i].codeSize != w[i].codeSize) sub = ACCOUNT_CODE_SIZE;
            else if (g[i].nonce != w[i].nonce) sub = ACCOUNT_NONCE;
            else if (g[i].balance != w[i].balance) sub = ACCOUNT_BALANCE;
            if (sub != type(uint256).max) {
                return abi.encodeWithSelector(ProjectionMismatch.selector, TABLE_ACCOUNTS, i, sub);
            }
            bytes32[] memory gv = g[i].values;
            bytes32[] memory wv = w[i].values;
            for (uint256 j = 0; j < gv.length; j++) {
                if (gv[j] != wv[j]) return abi.encodeWithSelector(ProjectionMismatch.selector, TABLE_SLOTS, i, j);
            }
        }
        return "";
    }

    function _compareWords(uint256[] memory g, uint256[] memory w, uint8 table) private pure returns (bytes memory) {
        if (g.length != w.length) {
            return abi.encodeWithSelector(ProjectionShapeMismatch.selector, table, _min(g.length, w.length));
        }
        for (uint256 i = 0; i < g.length; i++) {
            if (g[i] != w[i]) return abi.encodeWithSelector(ProjectionMismatch.selector, table, i, uint256(0));
        }
        return "";
    }

    function _compareDeposits(DepositView[] memory g, DepositView[] memory w) private pure returns (bytes memory) {
        if (g.length != w.length) {
            return abi.encodeWithSelector(ProjectionShapeMismatch.selector, TABLE_EP_DEPOSITS, _min(g.length, w.length));
        }
        for (uint256 i = 0; i < g.length; i++) {
            uint256 sub = type(uint256).max;
            if (g[i].deposit != w[i].deposit) sub = DEPOSIT_DEPOSIT;
            else if (g[i].staked != w[i].staked) sub = DEPOSIT_STAKED;
            else if (g[i].stake != w[i].stake) sub = DEPOSIT_STAKE;
            else if (g[i].unstakeDelaySec != w[i].unstakeDelaySec) sub = DEPOSIT_UNSTAKE_DELAY;
            else if (g[i].withdrawTime != w[i].withdrawTime) sub = DEPOSIT_WITHDRAW_TIME;
            if (sub != type(uint256).max) {
                return abi.encodeWithSelector(ProjectionMismatch.selector, TABLE_EP_DEPOSITS, i, sub);
            }
        }
        return "";
    }

    function _min(uint256 a, uint256 b) private pure returns (uint256) {
        return a < b ? a : b;
    }
}
