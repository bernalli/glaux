// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {BirthKit, BKey, BBirth} from "../base/BirthKit.sol";
import {VoteOp} from "../lib/Vote.sol";
import {GlauxEncoder, GlauxRef, ECall} from "../lib/GlauxEncoder.sol";

// Side-by-side behavior and gas observation of a GlauxAccount (three classical secp256k1 slots, threshold two) and a
// minimal 2-of-3 secp256k1 multisig reference. Both contracts below are clean-room, MIT-licensed test fixtures written
// for this comparison only; no third-party multisig source is copied or imported. The tests assert exact state and
// balance outcomes and only log the measured gas of each side: they make no claim about which side is cheaper.

/// @title MinimalSafe2of3Reference
/// @notice A minimal 2-of-3 secp256k1 multisig used as a comparison baseline. Three distinct owners in a fixed
/// three-slot array, a threshold of two, a monotonic nonce, EIP-712 transaction hashes, low-s ECDSA signatures given
/// in strictly ascending signer order, and owner rotation by self-call only.
/// @dev The storage layout is fixed on purpose: `nonce` is slot 0, so a test can read it with the load cheatcode
/// without calling the contract before a measured execution.
contract MinimalSafe2of3Reference {
    uint256 public nonce;
    address[3] private _owners;

    uint256 public constant THRESHOLD = 2;
    bytes32 public constant DOMAIN_TYPEHASH = keccak256("EIP712Domain(uint256 chainId,address verifyingContract)");
    bytes32 public constant TX_TYPEHASH =
        keccak256("ReferenceTx(address to,uint256 value,bytes32 dataHash,uint256 nonce)");
    uint256 private constant HALF_ORDER =
        uint256(0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141) >> 1;

    event ExecutionSuccess(bytes32 indexed txHash, uint256 indexed usedNonce);
    event OwnerSwapped(address indexed oldOwner, address indexed newOwner);

    error InvalidOwner();
    error UnknownOwner();
    error NotOwner();
    error SignersNotAscending();
    error InvalidSignature();
    error OnlySelf();
    error CallFailed(bytes reason);

    constructor(address[3] memory owners_) {
        for (uint256 i = 0; i < 3; i++) {
            address o = owners_[i];
            if (o == address(0) || o == address(this)) revert InvalidOwner();
            for (uint256 j = 0; j < i; j++) {
                if (owners_[j] == o) revert InvalidOwner();
            }
            _owners[i] = o;
        }
    }

    receive() external payable {}

    function domainSeparator() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, block.chainid, address(this)));
    }

    function getTransactionHash(address to, uint256 value, bytes calldata data, uint256 txNonce)
        public
        view
        returns (bytes32)
    {
        bytes32 structHash = keccak256(abi.encode(TX_TYPEHASH, to, value, keccak256(data), txNonce));
        return keccak256(abi.encodePacked(hex"1901", domainSeparator(), structHash));
    }

    function isOwner(address a) public view returns (bool) {
        if (a == address(0)) return false;
        return a == _owners[0] || a == _owners[1] || a == _owners[2];
    }

    function owners() external view returns (address[3] memory) {
        return _owners;
    }

    /// @notice Executes one call authorized by two distinct owners over the current nonce. `sigA` and `sigB` are
    /// `r || s || v` (65 bytes each), low-s, and their signers must be strictly ascending.
    function execTransaction(address to, uint256 value, bytes calldata data, bytes calldata sigA, bytes calldata sigB)
        external
        returns (bool)
    {
        uint256 used = nonce;
        bytes32 txHash = getTransactionHash(to, value, data, used);
        address a = _recover(txHash, sigA);
        address b = _recover(txHash, sigB);
        if (!isOwner(a) || !isOwner(b)) revert NotOwner();
        if (a >= b) revert SignersNotAscending();
        nonce = used + 1;
        (bool ok, bytes memory ret) = to.call{value: value}(data);
        if (!ok) revert CallFailed(ret);
        emit ExecutionSuccess(txHash, used);
        return true;
    }

    /// @notice Replaces `oldOwner` by `newOwner`. Reachable only through `execTransaction` targeting this contract.
    function swapOwner(address oldOwner, address newOwner) external {
        if (msg.sender != address(this)) revert OnlySelf();
        if (newOwner == address(0) || newOwner == address(this) || isOwner(newOwner)) revert InvalidOwner();
        if (oldOwner != address(0)) {
            for (uint256 i = 0; i < 3; i++) {
                if (_owners[i] == oldOwner) {
                    _owners[i] = newOwner;
                    emit OwnerSwapped(oldOwner, newOwner);
                    return;
                }
            }
        }
        revert UnknownOwner();
    }

    function _recover(bytes32 h, bytes calldata sig) private pure returns (address signer) {
        if (sig.length != 65) revert InvalidSignature();
        bytes32 r = bytes32(sig[0:32]);
        bytes32 s = bytes32(sig[32:64]);
        uint8 v = uint8(sig[64]);
        if (uint256(s) > HALF_ORDER || (v != 27 && v != 28)) revert InvalidSignature();
        signer = ecrecover(h, v, r, s);
        if (signer == address(0)) revert InvalidSignature();
    }
}

/// @title MockERC20
/// @notice Minimal MIT ERC-20 test token with an open mint, 6 decimals.
contract MockERC20 {
    string public constant name = "Mock USD";
    string public constant symbol = "MUSD";
    uint8 public constant decimals = 6;

    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    error InsufficientBalance();
    error InsufficientAllowance();

    function mint(address to, uint256 amount) external {
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        _move(msg.sender, to, amount);
        return true;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        if (allowed < amount) revert InsufficientAllowance();
        if (allowed != type(uint256).max) allowance[from][msg.sender] = allowed - amount;
        _move(from, to, amount);
        return true;
    }

    function _move(address from, address to, uint256 amount) private {
        uint256 held = balanceOf[from];
        if (held < amount) revert InsufficientBalance();
        balanceOf[from] = held - amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
    }
}

/// @notice Behavior and gas comparison of a GlauxAccount born with three kind-3 (raw secp256k1) slots and a
/// MinimalSafe2of3Reference owned by the same three secp256k1 keys.
/// @dev Gas is the `gasleft()` delta around one external CALL from this test contract to each account, with the same
/// call shape on both sides. Values are logged with `log_named_uint` and never compared or asserted.
contract Safe2of3ComparatorTest is BirthKit {
    // ------------------------------------------------------------------------------------------------- constants

    uint256 internal constant SEED_NATIVE = uint256(keccak256("comparison.safe2of3.native"));
    uint256 internal constant SEED_ERC20 = uint256(keccak256("comparison.safe2of3.erc20"));
    uint256 internal constant SEED_ROTATION = uint256(keccak256("comparison.safe2of3.rotation"));
    uint256 internal constant SEED_INVALID = uint256(keccak256("comparison.safe2of3.invalid"));
    uint256 internal constant SEED_NEW_KEY = uint256(keccak256("comparison.safe2of3.new-key"));
    bytes32 internal constant ROTATION_SALT = keccak256("comparison.safe2of3.rotation-salt");

    /// @dev Untouched EOAs, one per side, so that each side pays the same first-credit cost.
    address internal constant GLAUX_RECIPIENT = address(uint160(0xD001));
    address internal constant SAFE_RECIPIENT = address(uint160(0xD002));

    uint256 internal constant FUNDING = 1 ether;
    uint256 internal constant TRANSFER_VALUE = 0.1 ether;
    uint256 internal constant TOKEN_MINT = 5_000e6;
    uint256 internal constant TOKEN_AMOUNT = 1_000e6;

    /// @dev Signed per-call gas budgets of the Glaux call list.
    uint32 internal constant GAS_NATIVE = 25_000;
    uint32 internal constant GAS_TOKEN = 100_000;

    uint8 internal constant OP_REPLACE = GlauxEncoder.REPLACE;
    uint256 internal constant NONCE_MASK = (uint256(1) << 40) - 1;
    /// @dev Storage slot of `MinimalSafe2of3Reference.nonce`.
    bytes32 internal constant SAFE_NONCE_SLOT = bytes32(uint256(0));

    bytes32 internal constant SAFE_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(uint256 chainId,address verifyingContract)");
    bytes32 internal constant SAFE_TX_TYPEHASH =
        keccak256("ReferenceTx(address to,uint256 value,bytes32 dataHash,uint256 nonce)");

    // ------------------------------------------------------------------------------------------------- structs

    /// @dev One Glaux SEL_SPEND request: revealed seats i0 < i1, signed nonce, expiry and call list.
    struct GSpend {
        uint8 i0;
        uint8 i1;
        uint64 nonce;
        uint40 validUntil;
        ECall[] calls;
    }

    /// @dev One Glaux REPLACE request: slot `j` receives `cand`, voted by seats i0 < i1.
    struct GReplace {
        uint8 j;
        uint8 i0;
        uint8 i1;
        BKey cand;
        bytes32 newSalt;
    }

    /// @dev One reference execution request signed by the owners holding `skA` and `skB`.
    struct SafeTx {
        address to;
        uint256 value;
        bytes data;
        uint256 txNonce;
        uint256 skA;
        uint256 skB;
    }

    struct GlauxSnap {
        uint256[4] slots;
        uint256 balance;
        uint256 recipientBalance;
    }

    struct SafeSnap {
        uint256 txNonce;
        uint256 balance;
        uint256 recipientBalance;
        address[3] owners;
    }

    // ======================================================================================================= tests

    function test_compareNativeEthTransferGasAndState() public {
        (BBirth memory b, MinimalSafe2of3Reference safe) = _deployPair(SEED_NATIVE);
        uint256 stPre = stateOf(b.acct);

        (bytes memory gData, bytes32 gDigest) =
            _glauxSpend(b, _gq(0, 1, 0, _oneCall(GLAUX_RECIPIENT, TRANSFER_VALUE, GAS_NATIVE, "")));
        (bytes memory sData, bytes32 sHash) =
            _safeExec(safe, SafeTx(SAFE_RECIPIENT, TRANSFER_VALUE, "", 0, b.keys[0].sk, b.keys[1].sk));

        vm.recordLogs();
        uint256 gGas = _measure(b.acct, gData, "glaux.nativeTransfer.gas");
        uint256 sGas = _measure(address(safe), sData, "reference.nativeTransfer.gas");
        Vm.Log[] memory logs = vm.getRecordedLogs();

        assertGt(gGas, 0, "glaux gas measured");
        assertGt(sGas, 0, "reference gas measured");
        _assertGlauxExecuted(logs, b.acct, gDigest);
        _assertSafeExecuted(logs, address(safe), sHash, 0);

        assertEq(GLAUX_RECIPIENT.balance, TRANSFER_VALUE, "glaux recipient balance");
        assertEq(SAFE_RECIPIENT.balance, TRANSFER_VALUE, "reference recipient balance");
        assertEq(b.acct.balance, FUNDING - TRANSFER_VALUE, "glaux account balance");
        assertEq(address(safe).balance, FUNDING - TRANSFER_VALUE, "reference account balance");
        assertEq(stateOf(b.acct), stPre + 1, "glaux state word: nonce + 1, nothing else");
        assertEq(_gNonce(b.acct), 1, "glaux nonce");
        assertEq(safe.nonce(), 1, "reference nonce");
    }

    function test_compareErc20TransferGasAndState() public {
        (BBirth memory b, MinimalSafe2of3Reference safe) = _deployPair(SEED_ERC20);
        MockERC20 token = MockERC20(deployCode("Safe2of3Comparator.t.sol:MockERC20"));
        token.mint(b.acct, TOKEN_MINT);
        token.mint(address(safe), TOKEN_MINT);
        uint256 stPre = stateOf(b.acct);

        bytes memory gCall = abi.encodeCall(MockERC20.transfer, (GLAUX_RECIPIENT, TOKEN_AMOUNT));
        bytes memory sCall = abi.encodeCall(MockERC20.transfer, (SAFE_RECIPIENT, TOKEN_AMOUNT));
        (bytes memory gData,) = _glauxSpend(b, _gq(0, 1, 0, _oneCall(address(token), 0, GAS_TOKEN, gCall)));
        (bytes memory sData,) = _safeExec(safe, SafeTx(address(token), 0, sCall, 0, b.keys[0].sk, b.keys[1].sk));

        uint256 gGas = _measure(b.acct, gData, "glaux.erc20Transfer.gas");
        uint256 sGas = _measure(address(safe), sData, "reference.erc20Transfer.gas");
        assertGt(gGas, 0, "glaux gas measured");
        assertGt(sGas, 0, "reference gas measured");

        assertEq(token.balanceOf(GLAUX_RECIPIENT), TOKEN_AMOUNT, "glaux recipient tokens");
        assertEq(token.balanceOf(SAFE_RECIPIENT), TOKEN_AMOUNT, "reference recipient tokens");
        assertEq(token.balanceOf(b.acct), TOKEN_MINT - TOKEN_AMOUNT, "glaux account tokens");
        assertEq(token.balanceOf(address(safe)), TOKEN_MINT - TOKEN_AMOUNT, "reference account tokens");
        assertEq(token.totalSupply(), 2 * TOKEN_MINT, "total supply unchanged");
        assertEq(b.acct.balance, FUNDING, "glaux native balance unchanged");
        assertEq(address(safe).balance, FUNDING, "reference native balance unchanged");
        assertEq(stateOf(b.acct), stPre + 1, "glaux state word: nonce + 1, nothing else");
        assertEq(safe.nonce(), 1, "reference nonce");
    }

    function test_compareKeyRotationGasAndState() public {
        (BBirth memory b, MinimalSafe2of3Reference safe) = _deployPair(SEED_ROTATION);
        BKey memory cand = makeKey(3, SEED_NEW_KEY);
        BKey memory retired = b.keys[2];

        (BBirth memory post, uint256 gGas) = _rotateGlaux(b, cand);
        uint256 sGas = _rotateSafe(safe, b, cand);
        assertGt(gGas, 0, "glaux gas measured");
        assertGt(sGas, 0, "reference gas measured");

        _checkGlauxAfterRotation(b, post, retired);
        _checkSafeAfterRotation(safe, b, cand, retired);
    }

    function test_compareInvalidAndDuplicateSignerRejected() public {
        (BBirth memory b, MinimalSafe2of3Reference safe) = _deployPair(SEED_INVALID);
        _rejectGlauxInvalid(b);
        _rejectSafeInvalid(safe, b);

        // Positive controls: the same accounts accept a well-formed operation for the current nonce afterwards.
        ECall[] memory cs = _oneCall(GLAUX_RECIPIENT, TRANSFER_VALUE, GAS_NATIVE, "");
        (bytes memory gData,) = _glauxSpend(b, _gq(0, 1, 0, cs));
        callOkValue(b.acct, 0, gData);
        (bytes memory sData,) =
            _safeExec(safe, SafeTx(SAFE_RECIPIENT, TRANSFER_VALUE, "", 0, b.keys[0].sk, b.keys[1].sk));
        callOkValue(address(safe), 0, sData);
        assertEq(GLAUX_RECIPIENT.balance, TRANSFER_VALUE, "glaux control transfer");
        assertEq(SAFE_RECIPIENT.balance, TRANSFER_VALUE, "reference control transfer");
        assertEq(_gNonce(b.acct), 1, "glaux nonce after control");
        assertEq(safe.nonce(), 1, "reference nonce after control");
    }

    // ============================================================================================ rotation steps

    /// @dev REPLACE of slot 2 by `cand`, voted by seats 0 and 1; measured.
    function _rotateGlaux(BBirth memory b, BKey memory cand) internal returns (BBirth memory post, uint256 used) {
        GReplace memory q = GReplace({j: 2, i0: 0, i1: 1, cand: cand, newSalt: ROTATION_SALT});
        uint256 stPre = stateOf(b.acct);
        bytes32 rootPre = pqRootOf(b.acct);
        bytes memory data = _glauxReplaceData(b, q);
        post = _replacedModel(b, q);

        used = _measure(b.acct, data, "glaux.keyRotation.gas");

        assertEq(stateOf(b.acct), withCommitment(stPre + (uint256(1) << 40), post.c), "glaux state after REPLACE");
        assertEq(_gUpdateNonce(b.acct), 1, "glaux updateNonce after REPLACE");
        assertEq(_gNonce(b.acct), 0, "glaux spend nonce untouched by REPLACE");
        assertEq(pqRootOf(b.acct), rootPre, "glaux PQ root untouched by REPLACE");
    }

    /// @dev swapOwner(owner 2 -> cand) through execTransaction signed by owners 0 and 1; measured.
    function _rotateSafe(MinimalSafe2of3Reference safe, BBirth memory b, BKey memory cand)
        internal
        returns (uint256 used)
    {
        address oldOwner = _addrOf(b.keys[2]);
        address newOwner = _addrOf(cand);
        bytes memory swap = abi.encodeCall(MinimalSafe2of3Reference.swapOwner, (oldOwner, newOwner));
        (bytes memory data,) = _safeExec(safe, SafeTx(address(safe), 0, swap, 0, b.keys[0].sk, b.keys[1].sk));

        used = _measure(address(safe), data, "reference.keyRotation.gas");

        assertFalse(safe.isOwner(oldOwner), "reference: retired owner still listed");
        assertTrue(safe.isOwner(newOwner), "reference: new owner missing");
        assertTrue(safe.isOwner(_addrOf(b.keys[0])), "reference: owner 0 kept");
        assertTrue(safe.isOwner(_addrOf(b.keys[1])), "reference: owner 1 kept");
        assertEq(safe.nonce(), 1, "reference nonce after rotation");
    }

    /// @dev The retired key is refused, both as a seat vote under the new configuration and through the old
    /// opening; then the new key with the remaining owner (seats 1 and 2) pays the recipient.
    function _checkGlauxAfterRotation(BBirth memory pre, BBirth memory post, BKey memory retired) internal {
        ECall[] memory cs = _oneCall(GLAUX_RECIPIENT, TRANSFER_VALUE, GAS_NATIVE, "");
        GlauxSnap memory s = _gSnap(post.acct, GLAUX_RECIPIENT);

        bytes memory forged = _glauxSpendForeignSeat(post, _gq(1, 2, 0, cs), retired);
        expectRevertExactKeepsBalances(post.acct, 0, forged, errBadAuth());
        (bytes memory stale,) = _glauxSpend(pre, _gq(1, 2, 0, cs));
        expectRevertExactKeepsBalances(post.acct, 0, stale, errBadConfig());
        _assertGlauxUnchanged(post.acct, GLAUX_RECIPIENT, s);

        (bytes memory ok,) = _glauxSpend(post, _gq(1, 2, 0, cs));
        callOkValue(post.acct, 0, ok);
        assertEq(GLAUX_RECIPIENT.balance, TRANSFER_VALUE, "glaux: new key + remaining owner transfer");
        assertEq(_gNonce(post.acct), 1, "glaux nonce after post-rotation transfer");
    }

    /// @dev The retired owner is refused; then the new owner with the remaining owner 1 pays the recipient.
    function _checkSafeAfterRotation(
        MinimalSafe2of3Reference safe,
        BBirth memory b,
        BKey memory cand,
        BKey memory retired
    ) internal {
        SafeSnap memory s = _sSnap(safe, SAFE_RECIPIENT);
        bytes memory notOwner = _safeErr(MinimalSafe2of3Reference.NotOwner.selector);
        (bytes memory forged,) =
            _safeExec(safe, SafeTx(SAFE_RECIPIENT, TRANSFER_VALUE, "", 1, retired.sk, b.keys[1].sk));
        expectRevertExactKeepsBalances(address(safe), 0, forged, notOwner);
        _assertSafeUnchanged(safe, SAFE_RECIPIENT, s);

        (bytes memory ok,) = _safeExec(safe, SafeTx(SAFE_RECIPIENT, TRANSFER_VALUE, "", 1, b.keys[1].sk, cand.sk));
        callOkValue(address(safe), 0, ok);
        assertEq(SAFE_RECIPIENT.balance, TRANSFER_VALUE, "reference: new key + remaining owner transfer");
        assertEq(safe.nonce(), 2, "reference nonce after post-rotation transfer");
    }

    // ========================================================================================= rejection steps

    /// @dev Glaux: the same seat revealed twice, one key signing both seats, and a vote over a wrong nonce.
    function _rejectGlauxInvalid(BBirth memory b) internal {
        ECall[] memory cs = _oneCall(GLAUX_RECIPIENT, TRANSFER_VALUE, GAS_NATIVE, "");
        GlauxSnap memory s = _gSnap(b.acct, GLAUX_RECIPIENT);

        expectRevertExactKeepsBalances(b.acct, 0, _glauxSameSeat(b, _gq(0, 0, 0, cs)), errBadEncoding());
        bytes memory dup = _glauxSpendForeignSeat(b, _gq(0, 1, 0, cs), b.keys[0]);
        expectRevertExactKeepsBalances(b.acct, 0, dup, errBadAuth());
        (bytes memory wrongNonce,) = _glauxSpend(b, _gq(0, 1, 1, cs));
        expectRevertExactKeepsBalances(b.acct, 0, wrongNonce, errBadAuth());

        _assertGlauxUnchanged(b.acct, GLAUX_RECIPIENT, s);
    }

    /// @dev Reference: one owner signing twice, unordered signers, a wrong nonce, a high-s signature, and a direct
    /// swapOwner call that bypasses execTransaction.
    function _rejectSafeInvalid(MinimalSafe2of3Reference safe, BBirth memory b) internal {
        SafeSnap memory s = _sSnap(safe, SAFE_RECIPIENT);
        bytes32 h = _safeDigest(address(safe), SAFE_RECIPIENT, TRANSFER_VALUE, "", 0);
        assertEq(safe.getTransactionHash(SAFE_RECIPIENT, TRANSFER_VALUE, "", 0), h, "reference hash recomputed");

        bytes memory one = _safeSig(b.keys[0].sk, h);
        _expectSafeRevert(safe, one, one, MinimalSafe2of3Reference.SignersNotAscending.selector);
        (bytes memory lo, bytes memory hi) = _safeSigsOrdered(b.keys[0].sk, b.keys[1].sk, h);
        _expectSafeRevert(safe, hi, lo, MinimalSafe2of3Reference.SignersNotAscending.selector);
        _expectSafeRevert(safe, _highS(lo), hi, MinimalSafe2of3Reference.InvalidSignature.selector);

        (bytes memory wrongNonce,) =
            _safeExec(safe, SafeTx(SAFE_RECIPIENT, TRANSFER_VALUE, "", 1, b.keys[0].sk, b.keys[1].sk));
        bytes memory notOwner = _safeErr(MinimalSafe2of3Reference.NotOwner.selector);
        expectRevertExactKeepsBalances(address(safe), 0, wrongNonce, notOwner);

        address retiring = _addrOf(b.keys[2]);
        bytes memory direct = abi.encodeCall(MinimalSafe2of3Reference.swapOwner, (retiring, address(0xBEEF)));
        bytes memory onlySelf = _safeErr(MinimalSafe2of3Reference.OnlySelf.selector);
        expectRevertExactKeepsBalances(address(safe), 0, direct, onlySelf);

        _assertSafeUnchanged(safe, SAFE_RECIPIENT, s);
    }

    function _expectSafeRevert(MinimalSafe2of3Reference safe, bytes memory sigA, bytes memory sigB, bytes4 err)
        internal
    {
        bytes memory data = abi.encodeCall(
            MinimalSafe2of3Reference.execTransaction, (SAFE_RECIPIENT, TRANSFER_VALUE, bytes(""), sigA, sigB)
        );
        expectRevertExactKeepsBalances(address(safe), 0, data, _safeErr(err));
    }

    // ============================================================================================ deployment

    /// @dev A Glaux account born through GlauxEntry with three kind-3 slots, and a reference owned by the same three
    /// secp256k1 keys in slot order. Both are funded with FUNDING.
    function _deployPair(uint256 seed) internal returns (BBirth memory b, MinimalSafe2of3Reference safe) {
        b = makeBirth(3, [uint8(3), uint8(3), uint8(3), uint8(0)], seed);
        bornAccount(b);
        safe = MinimalSafe2of3Reference(
            payable(deployCode(
                    "Safe2of3Comparator.t.sol:MinimalSafe2of3Reference",
                    abi.encode([_addrOf(b.keys[0]), _addrOf(b.keys[1]), _addrOf(b.keys[2])])
                ))
        );
        vm.deal(b.acct, FUNDING);
        vm.deal(address(safe), FUNDING);
        vm.label(b.acct, "GlauxAccount2of3");
        vm.label(address(safe), "MinimalSafe2of3Reference");
        assertEq(GLAUX_RECIPIENT.balance, 0, "glaux recipient starts empty");
        assertEq(SAFE_RECIPIENT.balance, 0, "reference recipient starts empty");
    }

    function _addrOf(BKey memory k) internal pure returns (address) {
        require(k.kind == 3 || k.kind == 4, "_addrOf: secp256k1 key required");
        return address(bytes20(k.key));
    }

    // =============================================================================================== measuring

    /// @dev One external CALL with zero value; the call must succeed. Returns and logs the gasleft() delta.
    function _measure(address target, bytes memory data, string memory label) internal returns (uint256 used) {
        uint256 g0 = gasleft();
        (bool ok, bytes memory ret) = target.call(data);
        used = g0 - gasleft();
        if (!ok) emit log_named_bytes(string.concat(label, ": unexpected revert data"), ret);
        assertTrue(ok, string.concat(label, ": call reverted"));
        emit log_named_uint(label, used);
    }

    // ============================================================================================= Glaux side

    function _gNonce(address acct) internal view returns (uint64) {
        return uint64(stateOf(acct) & NONCE_MASK);
    }

    function _gUpdateNonce(address acct) internal view returns (uint16) {
        return uint16(stateOf(acct) >> 40);
    }

    function _gq(uint8 i0, uint8 i1, uint64 nonce, ECall[] memory cs) internal view returns (GSpend memory q) {
        q.i0 = i0;
        q.i1 = i1;
        q.nonce = nonce;
        q.validUntil = uint40(block.timestamp + 1 days);
        q.calls = cs;
    }

    function _oneCall(address to, uint256 value, uint32 minCallGas, bytes memory data)
        internal
        pure
        returns (ECall[] memory cs)
    {
        cs = new ECall[](1);
        cs[0] = ECall({to: to, value: value, minCallGas: minCallGas, data: data});
    }

    function _gVote(BBirth memory b, GSpend memory q) internal view returns (VoteOp memory) {
        return spendVote(b.acct, block.chainid, q.nonce, q.validUntil, GlauxRef.callsHash(q.calls));
    }

    /// @dev SEL_SPEND || validUntil || CurveOpening || CurveSig || CurveSig || Calls.
    function _gAssemble(GSpend memory q, bytes memory opening, bytes memory s0, bytes memory s1)
        internal
        pure
        returns (bytes memory)
    {
        return bytes.concat(SEL_SPEND, abi.encodePacked(q.validUntil, opening, s0, s1), GlauxEncoder.calls(q.calls));
    }

    /// @dev A well-formed spend by seats q.i0 < q.i1 of `b`, and its operation digest (the Executed topic).
    function _glauxSpend(BBirth memory b, GSpend memory q) internal view returns (bytes memory data, bytes32 digest) {
        VoteOp memory t = _gVote(b, q);
        digest = t.digest;
        data = _gAssemble(q, curveOpeningOf(b, q.i0, q.i1), signVote(b, q.i0, t), signVote(b, q.i1, t));
    }

    /// @dev A spend whose opening reveals seats q.i0 < q.i1 of `b`, but whose vote for seat q.i1 is signed by
    /// `signer1` instead of the key of that seat.
    function _glauxSpendForeignSeat(BBirth memory b, GSpend memory q, BKey memory signer1)
        internal
        view
        returns (bytes memory)
    {
        VoteOp memory t = _gVote(b, q);
        bytes memory s1 = signCurve(signer1, b.acct, keyVote(b, q.i1, t));
        return _gAssemble(q, curveOpeningOf(b, q.i0, q.i1), signVote(b, q.i0, t), s1);
    }

    /// @dev A spend whose opening header names seat q.i0 twice (i0 == i1), with the same key's vote given twice.
    function _glauxSameSeat(BBirth memory b, GSpend memory q) internal view returns (bytes memory) {
        require(b.n == 3 && q.i0 == 0 && q.i1 == 0, "_glauxSameSeat: built for seat 0 of a 3-slot account");
        VoteOp memory t = _gVote(b, q);
        bytes32 x = keccak256(abi.encodePacked(uint8(0x11), rootOf(b.h), b.h.salt));
        bytes memory opening =
            abi.encodePacked(uint8(0x00), b.keys[0].kind, b.keys[0].key, b.h.slotHashes[1], b.h.slotHashes[2], x);
        bytes memory s0 = signVote(b, 0, t);
        return _gAssemble(q, opening, s0, s0);
    }

    /// @dev SEL_CONFIG || UpdateBlock of a REPLACE, signed for the next update nonce of the account.
    function _glauxReplaceData(BBirth memory pre, GReplace memory q) internal view returns (bytes memory) {
        uint16 un = _gUpdateNonce(pre.acct) + 1;
        bytes32 subject = slotHashOf(q.cand);
        VoteOp memory t = configVote(pre.acct, un, OP_REPLACE, q.j, subject, q.newSalt);
        bytes32 structHash = keccak256(abi.encode(CONFIG_TYPEHASH, un, OP_REPLACE, q.j, subject, q.newSalt));
        bytes memory tail = abi.encodePacked(q.cand.kind, q.cand.key, signStruct(q.cand, pre.acct, structHash));
        return bytes.concat(SEL_CONFIG, _replaceHead(pre, q, t), tail);
    }

    /// @dev CurveOpening || vote(i0) || vote(i1) || op || index || oldPqRoot || oldSalt || newSalt.
    function _replaceHead(BBirth memory pre, GReplace memory q, VoteOp memory t) internal pure returns (bytes memory) {
        bytes memory votes = abi.encodePacked(signVote(pre, q.i0, t), signVote(pre, q.i1, t));
        return
            abi.encodePacked(
                curveOpeningOf(pre, q.i0, q.i1), votes, OP_REPLACE, q.j, rootOf(pre.h), pre.h.salt, q.newSalt
            );
    }

    /// @dev The client model after the REPLACE `q` on `pre`: a fresh copy, so `pre` stays the pre-state model.
    function _replacedModel(BBirth memory pre, GReplace memory q) internal pure returns (BBirth memory post) {
        post.n = pre.n;
        post.acct = pre.acct;
        post.h.n = pre.h.n;
        post.h.pqEpoch = pre.h.pqEpoch;
        for (uint256 j = 0; j < 4; j++) {
            post.keys[j] = pre.keys[j];
            post.h.slotHashes[j] = pre.h.slotHashes[j];
            post.h.keyIds[j] = pre.h.keyIds[j];
        }
        post.keys[q.j] = q.cand;
        post.h.slotHashes[q.j] = slotHashOf(q.cand);
        post.h.salt = q.newSalt;
        post.c = commitmentOf(post.h);
    }

    function _gSnap(address acct, address recipient) internal view returns (GlauxSnap memory s) {
        s.slots = snapshotSlots(acct);
        s.balance = acct.balance;
        s.recipientBalance = recipient.balance;
    }

    function _assertGlauxUnchanged(address acct, address recipient, GlauxSnap memory s) internal view {
        assertSlotsUnchanged(acct, s.slots);
        assertEq(acct.balance, s.balance, "glaux balance changed by a rejection");
        assertEq(recipient.balance, s.recipientBalance, "glaux recipient changed by a rejection");
    }

    /// @dev Exactly one account log: the anonymous Executed(digest), one topic, empty data.
    function _assertGlauxExecuted(Vm.Log[] memory logs, address acct, bytes32 digest) internal pure {
        uint256 n;
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter != acct) continue;
            n++;
            assertEq(logs[i].topics.length, 1, "glaux Executed: one topic");
            assertEq(logs[i].topics[0], digest, "glaux Executed: digest topic");
            assertEq(logs[i].data.length, 0, "glaux Executed: empty data");
        }
        assertEq(n, 1, "glaux: exactly one account log");
    }

    // ======================================================================================== reference side

    /// @dev EIP-712 hash of a reference transaction, recomputed from the type strings without calling the contract.
    function _safeDigest(address safe, address to, uint256 value, bytes memory data, uint256 txNonce)
        internal
        view
        returns (bytes32)
    {
        bytes32 domain = keccak256(abi.encode(SAFE_DOMAIN_TYPEHASH, block.chainid, safe));
        bytes32 structHash = keccak256(abi.encode(SAFE_TX_TYPEHASH, to, value, keccak256(data), txNonce));
        return keccak256(abi.encodePacked(hex"1901", domain, structHash));
    }

    /// @dev r || s || v, moved to low-s.
    function _safeSig(uint256 sk, bytes32 h) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(sk, h);
        if (uint256(s) > SECP256K1_HALF_N) {
            s = bytes32(SECP256K1_N - uint256(s));
            v = v == 27 ? 28 : 27;
        }
        return abi.encodePacked(r, s, v);
    }

    /// @dev The two signatures in strictly ascending signer order.
    function _safeSigsOrdered(uint256 skA, uint256 skB, bytes32 h)
        internal
        pure
        returns (bytes memory lo, bytes memory hi)
    {
        lo = _safeSig(skA, h);
        hi = _safeSig(skB, h);
        if (vm.addr(skA) > vm.addr(skB)) (lo, hi) = (hi, lo);
    }

    /// @dev The malleated twin of a low-s signature: s' = n - s and the flipped v. Valid ECDSA, refused by low-s.
    function _highS(bytes memory sig) internal pure returns (bytes memory) {
        bytes32 r;
        bytes32 s;
        assembly ("memory-safe") {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
        }
        uint8 v = uint8(sig[64]);
        return abi.encodePacked(r, bytes32(SECP256K1_N - uint256(s)), v == 27 ? uint8(28) : uint8(27));
    }

    /// @dev execTransaction calldata for `t`, and the signed transaction hash (the ExecutionSuccess topic).
    function _safeExec(MinimalSafe2of3Reference safe, SafeTx memory t)
        internal
        view
        returns (bytes memory data, bytes32 h)
    {
        h = _safeDigest(address(safe), t.to, t.value, t.data, t.txNonce);
        (bytes memory lo, bytes memory hi) = _safeSigsOrdered(t.skA, t.skB, h);
        data = abi.encodeCall(MinimalSafe2of3Reference.execTransaction, (t.to, t.value, t.data, lo, hi));
    }

    function _safeErr(bytes4 selector) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(selector);
    }

    function _sNonce(MinimalSafe2of3Reference safe) internal view returns (uint256) {
        return uint256(vm.load(address(safe), SAFE_NONCE_SLOT));
    }

    function _sSnap(MinimalSafe2of3Reference safe, address recipient) internal view returns (SafeSnap memory s) {
        s.txNonce = _sNonce(safe);
        assertEq(s.txNonce, safe.nonce(), "reference nonce slot layout");
        s.balance = address(safe).balance;
        s.recipientBalance = recipient.balance;
        s.owners = safe.owners();
    }

    function _assertSafeUnchanged(MinimalSafe2of3Reference safe, address recipient, SafeSnap memory s) internal view {
        assertEq(safe.nonce(), s.txNonce, "reference nonce changed by a rejection");
        assertEq(address(safe).balance, s.balance, "reference balance changed by a rejection");
        assertEq(recipient.balance, s.recipientBalance, "reference recipient changed by a rejection");
        address[3] memory current = safe.owners();
        for (uint256 i = 0; i < 3; i++) {
            assertEq(current[i], s.owners[i], "reference owners changed by a rejection");
        }
    }

    /// @dev Exactly one reference log: ExecutionSuccess(txHash, usedNonce).
    function _assertSafeExecuted(Vm.Log[] memory logs, address safe, bytes32 h, uint256 usedNonce) internal pure {
        uint256 n;
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter != safe) continue;
            n++;
            assertEq(logs[i].topics.length, 3, "reference ExecutionSuccess: three topics");
            assertEq(logs[i].topics[0], MinimalSafe2of3Reference.ExecutionSuccess.selector, "reference event id");
            assertEq(logs[i].topics[1], h, "reference txHash topic");
            assertEq(uint256(logs[i].topics[2]), usedNonce, "reference nonce topic");
        }
        assertEq(n, 1, "reference: exactly one account log");
    }
}
