// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {BirthKit, BKey, BBirth} from "../base/BirthKit.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {GlauxEncoder, GlauxRef, ECall} from "../lib/GlauxEncoder.sol";
import {VoteOp} from "../lib/Vote.sol";
import {SigCorpus} from "./SigCorpus.sol";

/// @notice Shared fixtures of the wrapper tests (decodeValidation, validateUserOp, isValidSignature): born and forged
/// accounts, the ordinary signature prefix, observed calls with state diff, and the payment checks of VALIDATE.
/// @dev Blind tests: the account is reached only through raw calls; every expected value comes from the spec text
/// (spec 5.6, 5.7, 7.2, 7.3) and from the kit. Births use m = 0 only (no PQ fingerprints).
abstract contract GlauxWrapperKit is SigCorpus {
    /// @dev decodeValidation(uint8,bytes,bytes,bytes32) (spec 5.10, line 1390; 7.2, line 1736).
    bytes4 internal constant W_SEL_DECODE = bytes4(keccak256("decodeValidation(uint8,bytes,bytes,bytes32)"));
    /// @dev ERC-1271 results (spec 7.3, lines 1865-1868).
    bytes4 internal constant W_MAGIC_OK = 0x1626ba7e;
    bytes4 internal constant W_MAGIC_NO = 0xffffffff;
    /// @dev Spec 7.10, line 2206.
    bytes32 internal constant W_CONFIGURED_TOPIC = keccak256("Configured(uint8,bytes32[4],uint32,bytes32[4],bytes32)");
    /// @dev The EM-T witness of spec 7.3, line 1876: validUntil = 1, then a hdr byte with the reserved bits set.
    bytes internal constant W_WITNESS = hex"0000000001e0";
    /// @dev updateNonce of the forged anchors: one curve change after the birth, so expectedUpdateNonce differs from
    /// the born accounts (0) and a test that confuses the two fails.
    uint16 internal constant W_FORGED_UN = 1;
    uint256 internal constant W_T0 = 1_750_000_000;
    uint256 internal constant W_VALIDITY = 1 days;
    uint256 internal constant W_DEFAULT_SEED = 0x5eed;
    uint256 internal constant W_OTHER_SEED = 0xbeef;

    function setUp() public virtual override {
        super.setUp();
        installEntry();
        vm.warp(W_T0);
    }

    // ------------------------------------------------------------------------------------------ accounts

    function _k(uint8 a, uint8 b, uint8 c, uint8 d) internal pure returns (uint8[4] memory k) {
        k = [a, b, c, d];
    }

    /// @notice A real birth through GlauxEntry (m = 0), checked against the expected anchor.
    function _born(uint8 n, uint8[4] memory kinds, uint256 seed) internal returns (BBirth memory b) {
        b = makeBirth(n, kinds, seed);
        assertEq(bornAccount(b), b.acct, "setup: born account address");
        assertEq(stateOf(b.acct), birthWord(b.c), "setup: born state word");
        assertEq(pqRootOf(b.acct), bytes32(0), "setup: born PQ root");
    }

    /// @dev n = 3, kinds secp256k1 raw, secp256k1 EIP-712, P-256 raw; the default pair (0, 1) is secp only.
    function _bornDefault() internal returns (BBirth memory) {
        return _born(3, _k(3, 4, 1, 0), W_DEFAULT_SEED);
    }

    /// @notice An account forged ANCHORED on the HashOpening of `keys` (salt 0, null PQ vector), updateNonce 1.
    /// @dev The opening is built here from slotHash = keccak256(kind || key) (spec 5.3, line 968), so that keys
    /// that no birth accepts (equal material, a forged key) can sit in the configuration.
    function _forged(uint8 n, BKey[4] memory keys) internal returns (BBirth memory b) {
        b.n = n;
        b.keys = keys;
        b.h.n = n;
        for (uint256 j = 0; j < n; j++) {
            b.h.slotHashes[j] = GlauxRef.slotHash(keys[j].kind, keys[j].key);
        }
        (b.acct, b.c) = anchoredClone(b.h, W_FORGED_UN);
    }

    /// @notice Born accounts whose revealed pairs cover every one of the ten kind pairs (n = 4) or a mixed set (n = 3).
    function _pairBirths(uint8 n) internal returns (BBirth[] memory bs) {
        if (n == 4) {
            bs = new BBirth[](3);
            bs[0] = _born(4, _k(1, 2, 3, 4), 0x41);
            bs[1] = _born(4, _k(1, 1, 3, 3), 0x42);
            bs[2] = _born(4, _k(2, 2, 4, 4), 0x43);
        } else {
            bs = new BBirth[](2);
            bs[0] = _born(3, _k(3, 4, 1, 0), 0x31);
            bs[1] = _born(3, _k(2, 1, 4, 0), 0x32);
        }
    }

    // ------------------------------------------------------------------------------- calldata and signatures

    function _vu() internal view returns (uint40) {
        return uint40(block.timestamp + W_VALIDITY);
    }

    /// @dev uint256(validUntil) << 160 (spec 7.2, line 1757; DECODE step 4i).
    function _vd(uint40 vu) internal pure returns (uint256) {
        return uint256(vu) << 160;
    }

    /// @dev SEL_EXEC4337 || expectedConfig || expectedUpdateNonce || Calls with count 0 (spec 5.6, line 1142).
    function _exec(bytes32 c, uint16 un) internal pure returns (bytes memory) {
        return abi.encodePacked(SEL_EXEC4337, c, un, uint8(0));
    }

    /// @dev Ordinary prefix signed on wrap(USEROP_TYPEHASH, userOpHash, validUntil) (spec 5.7, line 1167).
    function _uoSig(BBirth memory b, uint8 i0, uint8 i1, uint40 vu, bytes32 uoh) internal pure returns (bytes memory) {
        return sigPrefix(b, i0, i1, vu, userOpVote(b.acct, uoh, vu));
    }

    /// @dev Ordinary prefix signed on wrap(MESSAGE_TYPEHASH, chainId, hash, validUntil) (spec 5.7, line 1168).
    function _msgSig(BBirth memory b, uint8 i0, uint8 i1, uint40 vu, bytes32 hash)
        internal
        view
        returns (bytes memory)
    {
        return sigPrefix(b, i0, i1, vu, messageVote(b.acct, block.chainid, hash, vu));
    }

    function _decodeData(uint8 mode, bytes memory cd, bytes memory sig, bytes32 digest)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodeWithSelector(W_SEL_DECODE, mode, cd, sig, digest);
    }

    function _flip(bytes memory b, uint256 i) internal pure returns (bytes memory) {
        return GlauxEncoder.withByte(b, i, uint8(b[i]) ^ 1);
    }

    function _cut(bytes memory b, uint256 len) internal pure returns (bytes memory) {
        return GlauxEncoder.prefix(b, len);
    }

    function _word(bytes memory b, uint256 off) internal pure returns (bytes32 w) {
        assembly ("memory-safe") {
            w := mload(add(add(b, 32), off))
        }
    }

    /// @notice `sig` with the lowest byte of X flipped, and the commitment c' that this altered opening opens.
    /// @dev X = keccak256(0x11 || pqRoot || salt) is the last field of CurveOpening (spec 5.6, line 1094); the
    /// signatures do not cover it, so the altered signature reaches the commitment check.
    function _alterX(BBirth memory b, uint8 i0, uint8 i1, bytes memory sig)
        internal
        pure
        returns (bytes memory out, bytes32 cAlt)
    {
        bytes memory opening = curveOpeningOf(b, i0, i1);
        bytes32 x = GlauxRef.commitX(GlauxRef.pqRoot(b.h.pqEpoch, b.h.keyIds), b.h.salt);
        assertEq(_word(opening, opening.length - 32), x, "setup: X is the last field of the opening");
        out = _flip(sig, 5 + opening.length - 1);
        cAlt = GlauxRef.commitC(b.n, GlauxRef.hashOpeningSlotHashes(b.h), x ^ bytes32(uint256(1)));
    }

    // ------------------------------------------------------------------------------------------ DIGEST-ZERO-1

    /// @notice A forged account whose slot 0 holds the key of forgedZeroDigest(kind); slots 1 and 2 are real keys.
    function _digestZeroAccount(uint8 kind) internal returns (BBirth memory b, bytes memory forgedSig) {
        BKey memory zk;
        (zk, forgedSig) = forgedZeroDigest(kind);
        _assertValidOnZeroDigest(zk, forgedSig);
        BKey[4] memory keys;
        keys[0] = zk;
        keys[1] = makeKey(3, 0xd1);
        keys[2] = makeKey(1, 0xd2);
        b = _forged(3, keys);
    }

    /// @dev The forged signature really verifies on d = 0, checked here without the account: ecrecover for kind 3,
    /// the 0x100 precompile for kind 1 when the execution fork has it.
    function _assertValidOnZeroDigest(BKey memory k, bytes memory sig) internal view {
        assertEq(k.sk, 0, "setup: the zero-digest key has no known private key");
        (bytes32 r, bytes32 s) = abi.decode(sig, (bytes32, bytes32));
        if (k.kind == 3) {
            uint8 v = uint8(27 + (uint256(s) >> 255));
            bytes32 low = s & bytes32(type(uint256).max >> 1);
            assertEq(ecrecover(bytes32(0), v, r, low), address(bytes20(k.key)), "setup: forged secp signature on d=0");
        } else {
            (bytes32 x, bytes32 y) = abi.decode(k.key, (bytes32, bytes32));
            (bool ok, bytes memory ret) = address(0x100).staticcall(abi.encode(bytes32(0), r, s, x, y));
            if (ok && ret.length == 32) {
                assertEq(abi.decode(ret, (uint256)), 1, "setup: forged P-256 signature on d=0");
            }
        }
    }

    /// @dev validUntil || CurveOpening(0, 1) || forged signature of slot 0 || honest signature of slot 1 on `t`.
    function _forgedPrefix(BBirth memory b, bytes memory forgedSig, uint40 vu, VoteOp memory t)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(vu, curveOpeningOf(b, 0, 1), forgedSig, signVote(b, 1, t));
    }

    // ------------------------------------------------------------------------------ observed decoder calls

    /// @notice Calls the account, recording state diff and logs: no write (reverted ones included), no log, no
    /// value sent, slots and balance unchanged (spec 5.10, line 1390; DECODE step 6).
    function _decodeObserved(address acct, uint256 value, bytes memory data)
        internal
        returns (bool ok, bytes memory ret)
    {
        uint256[4] memory before = snapshotSlots(acct);
        uint256 balance = acct.balance;
        vm.recordLogs();
        startDiff();
        (ok, ret) = acct.call{value: value}(data);
        Vm.AccountAccess[] memory a = stopDiff();
        assertNoLogs(vm.getRecordedLogs());
        assertEq(countWrites(a, acct, true), 0, "decodeValidation wrote to the account storage");
        _assertNoValueSent(a);
        assertSlotsUnchanged(acct, before);
        assertEq(acct.balance, balance, "decodeValidation changed the account balance");
    }

    function _expectDecodeErr(
        address acct,
        uint8 mode,
        bytes memory cd,
        bytes memory sig,
        bytes32 digest,
        bytes memory err
    ) internal {
        (bool ok, bytes memory ret) = _decodeObserved(acct, 0, _decodeData(mode, cd, sig, digest));
        assertFalse(ok, "decodeValidation succeeded, a revert was expected");
        assertEq(ret, err, "decodeValidation revert data");
    }

    function _expectDecodeOk(
        address acct,
        uint8 mode,
        bytes memory cd,
        bytes memory sig,
        bytes32 digest,
        uint256 ra,
        uint256 rb,
        uint256 rc
    ) internal {
        (bool ok, bytes memory ret) = _decodeObserved(acct, 0, _decodeData(mode, cd, sig, digest));
        if (!ok) {
            assertEq(ret, bytes(""), "decodeValidation reverted, success was expected");
            assertTrue(false, "decodeValidation reverted, success was expected");
        }
        assertEq(ret, abi.encode(ra, rb, rc), "decodeValidation result (three static words)");
    }

    /// @notice Revert check under STATICCALL, for loops: STATICCALL already forbids every write and every log.
    function _expectDecodeErrStatic(
        address acct,
        uint8 mode,
        bytes memory cd,
        bytes memory sig,
        bytes32 digest,
        bytes memory err,
        uint256 tag
    ) internal view {
        (bool ok, bytes memory ret) = acct.staticcall(_decodeData(mode, cd, sig, digest));
        if (ok) assertTrue(false, string.concat("decodeValidation accepted case ", vm.toString(tag)));
        if (keccak256(ret) != keccak256(err)) {
            assertEq(ret, err, string.concat("decodeValidation revert data, case ", vm.toString(tag)));
        }
    }

    /// @notice Every length of `sig` in [from, sig.length) reverts with `err` under STATICCALL.
    /// @dev The length word of `sig` is lowered in place and restored, and the free memory pointer is reset after each
    /// case (nothing allocated by a case is kept), so long loops stay cheap in memory.
    function _truncationsRevert(
        address acct,
        uint8 mode,
        bytes memory cd,
        bytes memory sig,
        bytes32 digest,
        uint256 from,
        bytes memory err
    ) internal view {
        uint256 full = sig.length;
        uint256 fmp;
        assembly {
            fmp := mload(0x40)
        }
        for (uint256 len = from; len < full; len++) {
            assembly {
                mstore(sig, len)
            }
            _expectDecodeErrStatic(acct, mode, cd, sig, digest, err, len);
            assembly {
                mstore(0x40, fmp)
            }
        }
        assembly {
            mstore(sig, full)
        }
    }

    /// @dev No CALL with value issued by anyone but this test contract.
    function _assertNoValueSent(Vm.AccountAccess[] memory a) internal view {
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i].kind == VmSafe.AccountAccessKind.Call && a[i].accessor != address(this)) {
                assertEq(a[i].value, 0, "value transfer from the account");
            }
        }
    }

    function _storageTouches(Vm.AccountAccess[] memory a, address acct) internal pure returns (uint256 n) {
        for (uint256 i = 0; i < a.length; i++) {
            Vm.StorageAccess[] memory s = a[i].storageAccesses;
            for (uint256 j = 0; j < s.length; j++) {
                if (s[j].account == acct) n++;
            }
        }
    }

    /// @dev Self-calls of `kind` from `acct` to `acct` whose calldata starts with `sel`.
    function _selfCalls(Vm.AccountAccess[] memory a, address acct, VmSafe.AccountAccessKind kind, bytes4 sel)
        internal
        pure
        returns (uint256 n)
    {
        for (uint256 i = 0; i < a.length; i++) {
            if (
                a[i].kind == kind && a[i].accessor == acct && a[i].account == acct && a[i].data.length >= 4
                    && bytes4(a[i].data) == sel
            ) n++;
        }
    }

    // ------------------------------------------------------------------------------ observed validateUserOp

    struct VRun {
        uint256 vd;
        uint256 value;
        uint256 acctBefore;
        uint256 epBefore;
        Vm.AccountAccess[] diff;
        Vm.Log[] logs;
    }

    /// @dev Only sender, callData and signature matter to validateUserOp (spec 7.2); the gas fields stay zero.
    function _userOp(address sender, bytes memory callData, bytes memory signature)
        internal
        pure
        returns (PackedUserOperation memory op)
    {
        op.sender = sender;
        op.callData = callData;
        op.signature = signature;
    }

    /// @notice validateUserOp called by `sender` with `value`; it must not revert and must return one word.
    function _validate(
        address acct,
        address sender,
        uint256 value,
        PackedUserOperation memory op,
        bytes32 uoh,
        uint256 missing
    ) internal returns (VRun memory r) {
        bytes memory data = abi.encodeCall(IGlauxAccount.validateUserOp, (op, uoh, missing));
        if (value != 0) vm.deal(sender, sender.balance + value);
        r.value = value;
        r.acctBefore = acct.balance;
        r.epBefore = ENTRYPOINT.balance;
        vm.recordLogs();
        startDiff();
        vm.prank(sender);
        (bool ok, bytes memory ret) = acct.call{value: value}(data);
        r.diff = stopDiff();
        r.logs = vm.getRecordedLogs();
        if (!ok) {
            assertEq(ret, bytes(""), "validateUserOp reverted");
            assertTrue(false, "validateUserOp reverted");
        }
        assertEq(ret.length, 32, "validateUserOp returndata is one word");
        r.vd = abi.decode(ret, (uint256));
    }

    function _prefundCalls(Vm.AccountAccess[] memory a, address acct) internal pure returns (uint256 n) {
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i].kind == VmSafe.AccountAccessKind.Call && a[i].accessor == acct && a[i].account == ENTRYPOINT) n++;
        }
    }

    /// @notice Exactly one CALL from the account to ENTRYPOINT, value = missing, empty data (VALIDATE step 7).
    function _assertPaid(VRun memory r, address acct, uint256 missing) internal view {
        uint256 n;
        for (uint256 i = 0; i < r.diff.length; i++) {
            Vm.AccountAccess memory x = r.diff[i];
            if (x.kind == VmSafe.AccountAccessKind.Call && x.accessor == acct && x.account == ENTRYPOINT) {
                n++;
                assertEq(x.value, missing, "prefund value");
                assertEq(x.data.length, 0, "prefund data is empty");
                assertFalse(x.reverted, "prefund reverted");
            }
        }
        assertEq(n, 1, "prefund: one CALL to EntryPoint");
        assertEq(acct.balance, r.acctBefore + r.value - missing, "prefund: account balance");
        if (r.value == 0) assertEq(ENTRYPOINT.balance, r.epBefore + missing, "prefund: EntryPoint balance");
    }

    function _assertNotPaid(VRun memory r, address acct) internal view {
        assertEq(_prefundCalls(r.diff, acct), 0, "a CALL to EntryPoint was made");
        assertEq(acct.balance, r.acctBefore + r.value, "account balance changed beyond the received value");
        if (r.value == 0) assertEq(ENTRYPOINT.balance, r.epBefore, "EntryPoint balance changed");
    }

    /// @dev One Configured log from the account, followed by n Discover(slotHash) logs (spec 5.8 step 8; 7.10).
    function _assertConfigured(Vm.Log[] memory logs, BBirth memory b) internal pure {
        bytes32[4] memory sh;
        for (uint256 j = 0; j < b.n; j++) {
            sh[j] = b.h.slotHashes[j];
        }
        bytes32 discoverTopic = keccak256("Discover(bytes32)");
        uint256 n;
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter != b.acct) continue;
            if (n == 0) {
                assertEq(logs[i].topics.length, 1, "Configured: one topic");
                assertEq(logs[i].topics[0], W_CONFIGURED_TOPIC, "Configured: topic");
                assertEq(logs[i].data, abi.encode(b.n, sh, b.h.pqEpoch, b.h.keyIds, b.h.salt), "Configured: data");
            } else {
                uint256 slotIdx = n - 1;
                assertLt(slotIdx, b.n, "unexpected extra log from account");
                assertEq(logs[i].topics.length, 2, "Discover: two topics");
                assertEq(logs[i].topics[0], discoverTopic, "Discover: topic0");
                assertEq(logs[i].topics[1], b.h.slotHashes[slotIdx], "Discover: slotHash");
                assertEq(logs[i].data.length, 0, "Discover: empty data");
            }
            n++;
        }
        assertEq(n, 1 + b.n, "Configured plus n Discover logs from the account");
    }

    // ------------------------------------------------------------------------------ observed isValidSignature

    /// @notice isValidSignature under STATICCALL and under CALL with value 0: the same word, no revert, no write,
    /// no log, no value sent (spec 7.3, lines 1867-1868; EIP1271 steps 1-2).
    function _expect1271(address acct, bytes32 hash, bytes memory sig, bytes4 expected) internal {
        bytes memory data = abi.encodeCall(IGlauxAccount.isValidSignature, (hash, sig));
        (bool ok, bytes memory ret) = acct.staticcall(data);
        assertTrue(ok, "isValidSignature reverted under STATICCALL");
        assertEq(ret, abi.encode(expected), "isValidSignature result under STATICCALL");

        uint256[4] memory before = snapshotSlots(acct);
        uint256 balance = acct.balance;
        vm.recordLogs();
        startDiff();
        (ok, ret) = acct.call(data);
        Vm.AccountAccess[] memory a = stopDiff();
        assertNoLogs(vm.getRecordedLogs());
        assertEq(countWrites(a, acct, true), 0, "isValidSignature wrote to the account storage");
        _assertNoValueSent(a);
        assertSlotsUnchanged(acct, before);
        assertEq(acct.balance, balance, "isValidSignature changed the account balance");
        assertTrue(ok, "isValidSignature reverted under CALL with value 0");
        assertEq(ret, abi.encode(expected), "isValidSignature result under CALL");
    }
}

/// @notice decodeValidation (spec 5.10, lines 1390-1395; 7.2, lines 1736-1764; DECODE steps 1-6): the view that
/// splits the ordinary signature (mode 0), verifies a userOp (mode 1) and a 1271 message (mode 2).
contract GlauxDecodeTest is GlauxWrapperKit {
    bytes32 private constant UOH = keccak256("glaux.test.userOpHash");
    bytes32 private constant HASH = keccak256("glaux.test.message");

    /// @notice Spec §11.2, lines 2886-2888, 2920-2921: P-256 scalar boundaries, both decoder modes/backends.
    function test_corpus_decode_p256Scalars_badAuth() public {
        _corpusP256Scalars(0);
    }

    /// @notice Spec §11.2, lines 2920-2921: malformed points reach authentication after commitment checks.
    function test_corpus_decode_p256Points_badAuth() public {
        _corpusP256Points(0);
    }

    /// @notice Spec §11.2, lines 2922-2924: verifier low-s rule discriminates on vote digest; unrelated high-s returns BadAuth.
    function test_corpus_decode_secpLowS_discriminates() public {
        _corpusSecpLowS(0);
    }

    /// @notice Spec §5.2, lines 956-960: malformed secp scalars and the null key give BadAuth.
    function test_corpus_decode_secpScalars_badAuth() public {
        _corpusSecpScalars(0);
    }

    /// @notice Spec §11.2, lines 2902-2904, 2928-2934: complete illegal lengths, flags and byte truncations.
    function test_corpus_decode_webauthn_errorsByCause() public {
        _corpusWebAuthn(0);
    }

    /// @notice Spec §11.2, lines 2898-2899, 2930-2933: native and software failures, including callee OOG.
    function test_corpus_decode_backends_badAuth() public {
        _corpusBackends(0);
    }

    /// @notice Spec §5.7, lines 1167-1168: raw zero-digest forgeries cannot bypass either digest family.
    function test_corpus_decode_zeroDigestForgery_badAuth() public {
        _corpusZeroDigest(0);
    }

    // ================================================================================== step 1: mode domain

    /// @notice DECODE step 1: mode 3..255 is BadEncoding, with otherwise valid arguments (spec 7.3, line 1881).
    function testFuzz_DECODE_1_modeOutOfDomain_badEncoding(uint8 mode) public {
        mode = uint8(bound(mode, 3, 255));
        BBirth memory b = _bornDefault();
        uint40 vu = _vu();
        _expectDecodeErr(b.acct, mode, _exec(b.c, 0), _uoSig(b, 0, 1, vu, UOH), UOH, errBadEncoding());
    }

    /// @notice DECODE step 1 precedes step 3: an out-of-domain mode on a zero-state clone is BadEncoding.
    function test_DECODE_1_modeOutOfDomain_zeroState_badEncoding() public {
        (address acct,) = freshClone();
        _expectDecodeErr(acct, 3, "", W_WITNESS, 0, errBadEncoding());
        _expectDecodeErr(acct, 255, "", "", 0, errBadEncoding());
    }

    // ================================================================================== step 2: mode 0

    /// @notice DECODE step 2: mode 0 returns (prefixEnd, len - prefixEnd, 0); without suffix the tail is 0.
    function test_DECODE_2_mode0_noSuffix_returnsPrefixEnd() public {
        BBirth memory b = _bornDefault();
        bytes memory sig = _uoSig(b, 0, 1, _vu(), UOH);
        _expectDecodeOk(b.acct, 0, "", sig, 0, sig.length, 0, 0);
    }

    /// @notice DECODE step 2 (spec 7.2, lines 1740-1742): with a birth suffix the tail length is the segment.
    function test_DECODE_2_mode0_birthSuffix_returnsSegmentLength() public {
        BBirth memory b = _bornDefault();
        bytes memory prefix = _uoSig(b, 0, 1, _vu(), UOH);
        _expectDecodeOk(b.acct, 0, "", bytes.concat(prefix, b.segment), 0, prefix.length, b.segment.length, 0);
    }

    /// @notice The boundary comes from the grammar of the prefix only, never from the bytes after it
    /// (spec 7.2, line 1797): any tail is reported, not parsed.
    function testFuzz_DECODE_2_mode0_anyTail_reportedNotParsed(bytes memory tail) public {
        BBirth memory b = _bornDefault();
        bytes memory prefix = _uoSig(b, 0, 1, _vu(), UOH);
        _expectDecodeOk(b.acct, 0, "", bytes.concat(prefix, tail), 0, prefix.length, tail.length, 0);
    }

    /// @notice DECODE step 2 on every kind, n = 3 and 4, every i0 < i1, on an unborn zero-state clone (no state is
    /// needed in mode 0).
    function test_DECODE_2_mode0_allKindsAndPairs_zeroStateClone() public {
        BBirth[3] memory bs;
        bs[0] = makeBirth(4, _k(1, 2, 3, 4), 0x61);
        bs[1] = makeBirth(3, _k(2, 1, 4, 0), 0x62);
        bs[2] = makeBirth(4, _k(2, 2, 3, 1), 0x63);
        for (uint256 k = 0; k < bs.length; k++) {
            address acct = createClone(bs[k].c);
            assertEq(stateOf(acct), 0, "setup: clone at state zero");
            for (uint8 i0 = 0; i0 < bs[k].n; i0++) {
                for (uint8 i1 = i0 + 1; i1 < bs[k].n; i1++) {
                    bytes memory sig = _uoSig(bs[k], i0, i1, _vu(), UOH);
                    _expectDecodeOk(acct, 0, "", sig, 0, sig.length, 0, 0);
                }
            }
        }
    }

    /// @notice CurveSig(2) at the extremes of adLen [37, 255] and cfLen [0, 1966] (spec 5.6, line 1095; 5.2, line
    /// 948): the prefix boundary follows the declared lengths.
    function test_DECODE_2_mode0_webauthnExtremeLengths() public {
        BBirth memory b = makeBirth(3, _k(2, 3, 1, 0), 0x64);
        address acct = createClone(b.c);
        uint40 vu = _vu();
        VoteOp memory d = userOpVote(b.acct, UOH, vu);
        bytes memory opening = curveOpeningOf(b, 0, 1);
        bytes memory s1 = signVote(b, 1, d);
        for (uint256 v = 0; v < 2; v++) {
            bytes memory s0 =
                signWebAuthn(b.keys[0], keyVote(b, 0, d), _authData(v == 0 ? 37 : 255), _fields(v == 0 ? 0 : 1966));
            bytes memory sig = abi.encodePacked(vu, opening, s0, s1);
            _expectDecodeOk(acct, 0, "", bytes.concat(sig, hex"ff"), 0, sig.length, 1, 0);
        }
    }

    /// @notice DECODE step 2: mode 0 reads no state. On an account with LOCK, MODE_PQ and UPGRADED it still splits,
    /// and the diff has no storage access to the account.
    function test_DECODE_2_mode0_noStateRead_anyFlags() public {
        BBirth memory b = _bornDefault();
        orState(b.acct, LOCK | MODE_PQ | UPGRADED);
        bytes memory sig = _uoSig(b, 0, 1, _vu(), UOH);
        startDiff();
        (bool ok, bytes memory ret) = b.acct.staticcall(_decodeData(0, "", sig, 0));
        Vm.AccountAccess[] memory a = stopDiff();
        assertTrue(ok, "mode 0 reverted");
        assertEq(ret, abi.encode(sig.length, uint256(0), uint256(0)), "mode 0 result");
        assertEq(_storageTouches(a, b.acct), 0, "mode 0 accessed the account storage");
    }

    /// @notice DECODE step 2 on a fresh clone with a random salt: no storage access to the account.
    function test_DECODE_2_mode0_noStateRead_freshClone() public {
        (address acct,) = freshClone();
        BBirth memory b = makeBirth(3, _k(3, 4, 1, 0), 0x65);
        bytes memory sig = _uoSig(b, 0, 2, _vu(), UOH);
        startDiff();
        (bool ok, bytes memory ret) = acct.staticcall(_decodeData(0, "", sig, 0));
        Vm.AccountAccess[] memory a = stopDiff();
        assertTrue(ok, "mode 0 reverted");
        assertEq(ret, abi.encode(sig.length, uint256(0), uint256(0)), "mode 0 result");
        assertEq(_storageTouches(a, acct), 0, "mode 0 accessed the account storage");
    }

    /// @notice DECODE step 2: every truncation of the prefix is BadEncoding (R1).
    function test_DECODE_2_mode0_truncatedPrefix_badEncoding() public {
        BBirth memory b = _bornDefault();
        bytes memory sig = _uoSig(b, 0, 1, _vu(), UOH);
        _truncationsRevert(b.acct, 0, "", sig, 0, 0, errBadEncoding());
        _expectDecodeErr(b.acct, 0, "", _cut(sig, sig.length - 1), 0, errBadEncoding());
    }

    /// @notice The EM-T witness hex"0000000001e0" (spec 7.3, line 1876) is BadEncoding in mode 0.
    function test_DECODE_2_mode0_witness_badEncoding() public {
        BBirth memory b = _bornDefault();
        _expectDecodeErr(b.acct, 0, "", W_WITNESS, 0, errBadEncoding());
    }

    /// @notice hdr bits 5-7 must be 0 (spec 5.6, line 1093): each set bit is BadEncoding.
    function test_DECODE_2_mode0_hdrReservedBits_badEncoding() public {
        BBirth memory b = _bornDefault();
        bytes memory sig = _uoSig(b, 0, 1, _vu(), UOH);
        assertEq(uint256(uint8(sig[5])), 0x04, "setup: hdr of n = 3, i0 = 0, i1 = 1");
        for (uint8 bit = 5; bit < 8; bit++) {
            bytes memory bad = GlauxEncoder.withByte(sig, 5, uint8(0x04 | (1 << bit)));
            _expectDecodeErr(b.acct, 0, "", bad, 0, errBadEncoding());
        }
    }

    /// @notice hdr requires i0 < i1 < n (spec 5.6, line 1093; V-20 hostile order, line 2944).
    function test_DECODE_2_mode0_hdrOrder_badEncoding() public {
        BBirth memory b = _bornDefault();
        bytes memory sig = _uoSig(b, 0, 1, _vu(), UOH);
        uint8[4] memory bad = [uint8(0x05), 0x01, 0x0c, 0x14]; // i0 = i1; i0 > i1; i1 = n; n4 on an n = 3 opening
        for (uint256 i = 0; i < bad.length; i++) {
            _expectDecodeErr(b.acct, 0, "", GlauxEncoder.withByte(sig, 5, bad[i]), 0, errBadEncoding());
        }
    }

    /// @notice A revealed kind outside {1,2,3,4} is BadEncoding (spec 5.6, line 1094).
    function test_DECODE_2_mode0_kindOutOfDomain_badEncoding() public {
        BBirth memory b = _bornDefault();
        bytes memory sig = _uoSig(b, 0, 1, _vu(), UOH);
        assertEq(uint256(uint8(sig[6])), 3, "setup: kind of slot 0");
        _expectDecodeErr(b.acct, 0, "", GlauxEncoder.withByte(sig, 6, 0), 0, errBadEncoding());
        _expectDecodeErr(b.acct, 0, "", GlauxEncoder.withByte(sig, 6, 5), 0, errBadEncoding());
    }

    /// @notice CurveSig(2) with adLen 36 or cfLen 1967 is BadEncoding (spec 5.6, line 1095; 5.2, line 948).
    function test_DECODE_2_mode0_webauthnLengthsOutOfDomain_badEncoding() public {
        BBirth memory b = makeBirth(3, _k(2, 3, 1, 0), 0x66);
        address acct = createClone(b.c);
        uint40 vu = _vu();
        VoteOp memory d = userOpVote(b.acct, UOH, vu);
        bytes memory opening = curveOpeningOf(b, 0, 1);
        bytes memory s1 = signVote(b, 1, d);
        bytes memory s0 = signWebAuthn(b.keys[0], keyVote(b, 0, d), _authData(37), _fields(10));
        bytes memory sig = abi.encodePacked(vu, opening, s0, s1);
        uint256 at = 5 + opening.length;
        assertEq(uint256(uint8(sig[at])), 37, "setup: adLen");
        _expectDecodeErr(acct, 0, "", GlauxEncoder.withByte(sig, at, 36), 0, errBadEncoding());
        s0 = signWebAuthn(b.keys[0], keyVote(b, 0, d), _authData(37), _fields(1967));
        bytes memory bad = abi.encodePacked(vu, opening, s0, s1);
        _expectDecodeErr(acct, 0, "", bad, 0, errBadEncoding());
    }

    // ================================================================================== step 3: state guard

    /// @notice DECODE step 3: modes 1 and 2 on a zero-state clone are BadState, even with a valid prefix and the
    /// birth segment of that very address (spec 7.3, line 1881).
    function test_DECODE_3_zeroState_badState() public {
        BBirth memory b = makeBirth(3, _k(3, 4, 1, 0), 0x67);
        address acct = createClone(b.c);
        uint40 vu = _vu();
        _expectDecodeErr(acct, 1, _exec(b.c, 0), _uoSig(b, 0, 1, vu, UOH), UOH, errBadState());
        bytes memory withSegment = bytes.concat(_uoSig(b, 0, 1, vu, UOH), b.segment);
        _expectDecodeErr(acct, 1, _exec(b.c, 0), withSegment, UOH, errBadState());
        _expectDecodeErr(acct, 2, "", _msgSig(b, 0, 1, vu, HASH), HASH, errBadState());
    }

    /// @notice DECODE step 3 on a clone with a random salt and state zero.
    function test_DECODE_3_freshClone_badState() public {
        (address acct, bytes32 c) = freshClone();
        _expectDecodeErr(acct, 1, _exec(c, 0), W_WITNESS, UOH, errBadState());
        _expectDecodeErr(acct, 2, "", W_WITNESS, HASH, errBadState());
    }

    /// @notice DECODE step 3: MODE_PQ is BadState in modes 1 and 2 (spec 7.3, line 1881).
    function test_DECODE_3_modePq_badState() public {
        BBirth memory b = _bornDefault();
        orState(b.acct, MODE_PQ);
        uint40 vu = _vu();
        _expectDecodeErr(b.acct, 1, _exec(b.c, 0), _uoSig(b, 0, 1, vu, UOH), UOH, errBadState());
        _expectDecodeErr(b.acct, 2, "", _msgSig(b, 0, 1, vu, HASH), HASH, errBadState());
    }

    /// @notice DECODE step 3: UPGRADED is BadState in modes 1 and 2 (spec 7.3, line 1881).
    function test_DECODE_3_upgraded_badState() public {
        BBirth memory b = _bornDefault();
        orState(b.acct, UPGRADED);
        uint40 vu = _vu();
        _expectDecodeErr(b.acct, 1, _exec(b.c, 0), _uoSig(b, 0, 1, vu, UOH), UOH, errBadState());
        _expectDecodeErr(b.acct, 2, "", _msgSig(b, 0, 1, vu, HASH), HASH, errBadState());
    }

    // ================================================================================== step 4: mode 1

    /// @notice DECODE step 4a: LOCK is BadState in mode 1 (spec 7.3, line 1882), before any parsing.
    function test_DECODE_4a_lock_badState() public {
        BBirth memory b = _bornDefault();
        orState(b.acct, LOCK);
        _expectDecodeErr(b.acct, 1, _exec(b.c, 0), _uoSig(b, 0, 1, _vu(), UOH), UOH, errBadState());
        _expectDecodeErr(b.acct, 1, "", W_WITNESS, UOH, errBadState());
    }

    /// @notice DECODE step 4b: every truncation of the ordinary prefix is BadEncoding in mode 1.
    function test_DECODE_4b_truncatedPrefix_badEncoding() public {
        BBirth memory b = _bornDefault();
        bytes memory sig = _uoSig(b, 0, 1, _vu(), UOH);
        bytes memory cd = _exec(b.c, 0);
        _truncationsRevert(b.acct, 1, cd, sig, UOH, 0, errBadEncoding());
        _expectDecodeErr(b.acct, 1, cd, W_WITNESS, UOH, errBadEncoding());
    }

    /// @notice L-4 (DECODE step 4c): a callData whose selector is not SEL_EXEC4337 is BadEncoding, with the same
    /// body and a valid signature.
    function test_DECODE_4c_selectorNotExec4337_badEncoding() public {
        BBirth memory b = _bornDefault();
        bytes memory sig = _uoSig(b, 0, 1, _vu(), UOH);
        bytes4[4] memory sels = [SEL_SPEND, SEL_INIT, bytes4(0), SEL_VALIDATE_USEROP];
        for (uint256 i = 0; i < sels.length; i++) {
            bytes memory cd = abi.encodePacked(sels[i], b.c, uint16(0), uint8(0));
            _expectDecodeErr(b.acct, 1, cd, sig, UOH, errBadEncoding());
        }
    }

    /// @notice DECODE step 4c: callData shorter than the selector, or the selector alone, is BadEncoding.
    function test_DECODE_4c_shortCallData_badEncoding() public {
        BBirth memory b = _bornDefault();
        bytes memory sig = _uoSig(b, 0, 1, _vu(), UOH);
        bytes memory cd = _exec(b.c, 0);
        for (uint256 len = 0; len < cd.length; len++) {
            _expectDecodeErrStatic(b.acct, 1, _cut(cd, len), sig, UOH, errBadEncoding(), len);
        }
        _expectDecodeErr(b.acct, 1, "", sig, UOH, errBadEncoding());
    }

    /// @notice DECODE step 4c: one byte after Calls is BadEncoding (exact consumption, spec 7.2, line 1749).
    function test_DECODE_4c_callDataExtraByte_badEncoding() public {
        BBirth memory b = _bornDefault();
        bytes memory sig = _uoSig(b, 0, 1, _vu(), UOH);
        _expectDecodeErr(b.acct, 1, bytes.concat(_exec(b.c, 0), hex"00"), sig, UOH, errBadEncoding());
    }

    /// @notice DECODE step 4c: a non-empty Calls is parsed in full; a truncated call is BadEncoding.
    function test_DECODE_4c_nonEmptyCalls_parsedExactly() public {
        BBirth memory b = _bornDefault();
        uint40 vu = _vu();
        bytes memory sig = _uoSig(b, 0, 1, vu, UOH);
        ECall[] memory cs = new ECall[](2);
        cs[0] = ECall({to: RECIPIENT, value: 1 ether, minCallGas: 1_000_000, data: ""});
        cs[1] = ECall({to: TOKEN, value: 0, minCallGas: 1_000_000, data: hex"a9059cbb"});
        bytes memory cd = abi.encodePacked(SEL_EXEC4337, b.c, uint16(0), GlauxEncoder.calls(cs));
        _expectDecodeOk(b.acct, 1, cd, sig, UOH, _vd(vu), 0, 0);
        _expectDecodeErr(b.acct, 1, _cut(cd, cd.length - 1), sig, UOH, errBadEncoding());
    }

    /// @notice Spec 5.6, line 1096; call encoding and bounds, lines 2800-2802: malformed Calls fail in mode 1.
    function test_DECODE_4c_callsGrammar_badEncoding() public {
        BBirth memory b = _bornDefault();
        uint40 vu = _vu();
        bytes memory sig = _uoSig(b, 0, 1, vu, UOH);
        bytes memory head = abi.encodePacked(SEL_EXEC4337, b.c, uint16(0));
        bytes memory dst = abi.encodePacked(RECIPIENT);
        // Element grammar: to(20) || vlen(1) || value(vlen) || minCallGas(4, big-endian, >= 1) || dlen(3) || data.
        bytes memory gasField = hex"0000c350"; // minCallGas = 50_000
        bytes memory one = bytes.concat(dst, hex"0101", gasField, hex"000001aa");
        _expectDecodeOk(b.acct, 1, bytes.concat(head, hex"01", one), sig, UOH, _vd(vu), 0, 0);
        // The smallest positive budget is grammatical.
        _expectDecodeOk(
            b.acct,
            1,
            bytes.concat(head, hex"01", dst, hex"0101", hex"00000001", hex"000001aa"),
            sig,
            UOH,
            _vd(vu),
            0,
            0
        );
        bytes[] memory bad = new bytes[](15);
        bad[0] = bytes.concat(head, hex"01", dst, hex"2101", new bytes(32), gasField, hex"000001aa");
        bad[1] = bytes.concat(head, hex"01", dst, hex"0100", gasField, hex"000001aa");
        bad[2] = bytes.concat(head, hex"01", dst, hex"020001", gasField, hex"000001aa");
        bad[3] = bytes.concat(head, hex"01", dst, hex"0101", gasField, hex"000002aa");
        bad[4] = bytes.concat(head, hex"00", one);
        bad[5] = bytes.concat(head, hex"02", one);
        // minCallGas = 0 is not a budget.
        bad[6] = bytes.concat(head, hex"01", dst, hex"0101", hex"00000000", hex"000001aa");
        // The element ends after the value or inside the four budget bytes.
        bad[7] = bytes.concat(head, hex"01", dst, hex"0101");
        bad[8] = bytes.concat(head, hex"01", dst, hex"0101", hex"00");
        bad[9] = bytes.concat(head, hex"01", dst, hex"0101", hex"0000");
        bad[10] = bytes.concat(head, hex"01", dst, hex"0101", hex"0000c3");
        // An element in the historical grammar (no budget field): its dlen and data byte are read as the budget,
        // and no bytes are left for dlen.
        bad[11] = bytes.concat(head, hex"01", dst, hex"0101000001aa");
        // The element ends after the budget or inside the three dlen bytes.
        bad[12] = bytes.concat(head, hex"01", dst, hex"0101", gasField);
        bad[13] = bytes.concat(head, hex"01", dst, hex"0101", gasField, hex"00");
        bad[14] = bytes.concat(head, hex"01", dst, hex"0101", gasField, hex"0000");
        for (uint256 i = 0; i < bad.length; i++) {
            _expectDecodeErr(b.acct, 1, bad[i], sig, UOH, errBadEncoding());
        }
    }

    /// @notice DECODE step 4d (spec 7.2, lines 1750-1752): the complete birth segment of this very address is
    /// tolerated on a born account, with no verification and no write.
    function test_DECODE_4d_ownBirthSuffix_tolerated() public {
        BBirth memory b = _bornDefault();
        uint40 vu = _vu();
        bytes memory sig = bytes.concat(_uoSig(b, 0, 1, vu, UOH), b.segment);
        _expectDecodeOk(b.acct, 1, _exec(b.c, 0), sig, UOH, _vd(vu), 0, 0);
        // Spec 7.2, line 1751: invalid birth scalars remain grammatical and must not be verified.
        b.proofs[0] = curveProof(b.keys[0], new bytes(64));
        b.segment = rebuildSegment(b);
        sig = bytes.concat(_uoSig(b, 0, 1, vu, UOH), b.segment);
        _expectDecodeOk(b.acct, 1, _exec(b.c, 0), sig, UOH, _vd(vu), 0, 0);
    }

    /// @notice DECODE step 4d: every non-empty truncation of the birth suffix is BadEncoding.
    function test_DECODE_4d_truncatedSuffix_badEncoding() public {
        BBirth memory b = _bornDefault();
        bytes memory prefix = _uoSig(b, 0, 1, _vu(), UOH);
        bytes memory cd = _exec(b.c, 0);
        // Lengths prefix.length + 1 .. full - 1: a suffix of 0 bytes is the no-suffix positive case.
        _truncationsRevert(b.acct, 1, cd, bytes.concat(prefix, b.segment), UOH, prefix.length + 1, errBadEncoding());
        _expectDecodeErr(b.acct, 1, cd, bytes.concat(prefix, hex"03"), UOH, errBadEncoding());
    }

    /// @notice DECODE step 4d: one byte after the birth segment is BadEncoding (exactly one BirthSegment).
    function test_DECODE_4d_suffixExtraByte_badEncoding() public {
        BBirth memory b = _bornDefault();
        bytes memory sig = bytes.concat(_uoSig(b, 0, 1, _vu(), UOH), b.segment, hex"00");
        _expectDecodeErr(b.acct, 1, _exec(b.c, 0), sig, UOH, errBadEncoding());
    }

    /// @notice DECODE step 4d: a complete segment of another configuration is BadConfig (create2Address(H.c) is not
    /// this account).
    function test_DECODE_4d_suffixOfOtherAccount_badConfig() public {
        BBirth memory b = _bornDefault();
        BBirth memory other = makeBirth(3, _k(3, 4, 1, 0), W_OTHER_SEED);
        assertTrue(other.acct != b.acct, "setup: distinct accounts");
        bytes memory sig = bytes.concat(_uoSig(b, 0, 1, _vu(), UOH), other.segment);
        _expectDecodeErr(b.acct, 1, _exec(b.c, 0), sig, UOH, errBadConfig());
    }

    /// @notice Order 4d before 4e: a foreign suffix with validUntil 0 is BadConfig, not Expired.
    function test_DECODE_4d_precedesExpired() public {
        BBirth memory b = _bornDefault();
        BBirth memory other = makeBirth(3, _k(3, 4, 1, 0), W_OTHER_SEED);
        bytes memory sig = bytes.concat(_uoSig(b, 0, 1, 0, UOH), other.segment);
        _expectDecodeErr(b.acct, 1, _exec(b.c, 0), sig, UOH, errBadConfig());
    }

    /// @notice DECODE step 4e: validUntil 0 is Expired, with signatures valid on that validUntil.
    function test_DECODE_4e_validUntilZero_expired() public {
        BBirth memory b = _bornDefault();
        _expectDecodeErr(b.acct, 1, _exec(b.c, 0), _uoSig(b, 0, 1, 0, UOH), UOH, errExpired());
    }

    /// @notice Order 4e before 4f and 4h: validUntil 0 with a wrong expectedConfig and a wrong signature is Expired.
    function test_DECODE_4e_precedesConfigAndAuth() public {
        BBirth memory b = _bornDefault();
        bytes memory sig = _uoSig(b, 0, 1, 0, keccak256("another userOp"));
        _expectDecodeErr(b.acct, 1, _exec(bytes32(uint256(b.c) ^ 1), 7), sig, UOH, errExpired());
    }

    /// @notice DECODE step 4e (spec 5.6, line 1092; 7.2, line 1753): mode 1 reads no TIMESTAMP. A validUntil in the
    /// past is accepted and returned; EntryPoint judges the window.
    function test_DECODE_4e_pastValidUntil_returnedNotJudged() public {
        BBirth memory b = _bornDefault();
        vm.warp(W_T0 + 365 days);
        uint40[2] memory vus = [uint40(1), uint40(W_T0 - 1)];
        for (uint256 i = 0; i < vus.length; i++) {
            _expectDecodeOk(b.acct, 1, _exec(b.c, 0), _uoSig(b, 0, 1, vus[i], UOH), UOH, _vd(vus[i]), 0, 0);
        }
    }

    /// @notice DECODE step 4f: expectedConfig different from opening.c is BadConfig.
    function test_DECODE_4f_wrongExpectedConfig_badConfig() public {
        BBirth memory b = _bornDefault();
        bytes memory sig = _uoSig(b, 0, 1, _vu(), UOH);
        _expectDecodeErr(b.acct, 1, _exec(bytes32(uint256(b.c) ^ 1), 0), sig, UOH, errBadConfig());
        _expectDecodeErr(b.acct, 1, _exec(bytes32(0), 0), sig, UOH, errBadConfig());
    }

    /// @notice DECODE step 4f: expectedUpdateNonce different from updateNonce(st) is BadConfig, on a born account
    /// (updateNonce 0) and on a forged one (updateNonce 1).
    function test_DECODE_4f_wrongExpectedUpdateNonce_badConfig() public {
        BBirth memory b = _bornDefault();
        bytes memory sig = _uoSig(b, 0, 1, _vu(), UOH);
        _expectDecodeErr(b.acct, 1, _exec(b.c, 1), sig, UOH, errBadConfig());
        _expectDecodeErr(b.acct, 1, _exec(b.c, type(uint16).max), sig, UOH, errBadConfig());

        BKey[4] memory keys;
        keys[0] = makeKey(3, 0x71);
        keys[1] = makeKey(4, 0x72);
        keys[2] = makeKey(1, 0x73);
        BBirth memory f = _forged(3, keys);
        bytes memory fsig = _uoSig(f, 0, 1, _vu(), UOH);
        _expectDecodeErr(f.acct, 1, _exec(f.c, 0), fsig, UOH, errBadConfig());
        _expectDecodeErr(f.acct, 1, _exec(f.c, 2), fsig, UOH, errBadConfig());
    }

    /// @notice DECODE step 4g: an opening that does not open the anchored commitment is BadConfig, even when
    /// expectedConfig names that opening.
    function test_DECODE_4g_openingNotCommitted_badConfig() public {
        BBirth memory b = _bornDefault();
        (bytes memory sig, bytes32 cAlt) = _alterX(b, 0, 1, _uoSig(b, 0, 1, _vu(), UOH));
        _expectDecodeErr(b.acct, 1, _exec(cAlt, 0), sig, UOH, errBadConfig());
    }

    /// @notice Order 4f/4g before 4h: a wrong expectedConfig with a wrong signature is BadConfig.
    function test_DECODE_4g_precedesAuth() public {
        BBirth memory b = _bornDefault();
        bytes memory sig = _uoSig(b, 0, 1, _vu(), keccak256("another userOp"));
        _expectDecodeErr(b.acct, 1, _exec(bytes32(uint256(b.c) ^ 1), 0), sig, UOH, errBadConfig());
    }

    /// @notice L-7 / PD-03 (DECODE step 4h): the same P-256 point revealed as kind 1 and kind 2 is BadAuth, even
    /// though both signatures are valid (spec 5.6, line 1094; V-03, line 2892).
    function test_DECODE_4h_equalRevealedP256_badAuth() public {
        BBirth memory f = _forged(3, _equalPair(1, 2));
        _expectDecodeErr(f.acct, 1, _exec(f.c, W_FORGED_UN), _uoSig(f, 0, 1, _vu(), UOH), UOH, errBadAuth());
    }

    /// @notice L-7: the same secp256k1 address revealed as kind 3 and kind 4 is BadAuth with valid signatures.
    function test_DECODE_4h_equalRevealedSecp_badAuth() public {
        BBirth memory f = _forged(3, _equalPair(3, 4));
        _expectDecodeErr(f.acct, 1, _exec(f.c, W_FORGED_UN), _uoSig(f, 0, 1, _vu(), UOH), UOH, errBadAuth());
    }

    /// @notice L-7: the same key with the same kind in two slots is BadAuth with valid signatures.
    function test_DECODE_4h_equalRevealedSameKind_badAuth() public {
        uint8[2] memory kinds = [uint8(1), 3];
        for (uint256 i = 0; i < kinds.length; i++) {
            BBirth memory f = _forged(3, _equalPair(kinds[i], kinds[i]));
            _expectDecodeErr(f.acct, 1, _exec(f.c, W_FORGED_UN), _uoSig(f, 0, 1, _vu(), UOH), UOH, errBadAuth());
        }
    }

    /// @notice DECODE step 4h (V-04, line 2893): signatures on another userOpHash, another validUntil or another
    /// account are BadAuth.
    function test_DECODE_4h_wrongDigest_badAuth() public {
        BBirth memory b = _bornDefault();
        uint40 vu = _vu();
        bytes memory cd = _exec(b.c, 0);
        _expectDecodeErr(b.acct, 1, cd, _uoSig(b, 0, 1, vu, UOH), keccak256("another userOp"), errBadAuth());
        bytes memory sigOtherVu = sigPrefix(b, 0, 1, vu, userOpVote(b.acct, UOH, vu + 1));
        _expectDecodeErr(b.acct, 1, cd, sigOtherVu, UOH, errBadAuth());
        bytes memory sigOtherAcct = sigPrefix(b, 0, 1, vu, userOpVote(RECIPIENT, UOH, vu));
        _expectDecodeErr(b.acct, 1, cd, sigOtherAcct, UOH, errBadAuth());
    }

    /// @notice V-05 (line 2895): a 1271 message signature presented as a userOp signature is BadAuth.
    function test_DECODE_4h_messageFamilyAsUserOp_badAuth() public {
        BBirth memory b = _bornDefault();
        _expectDecodeErr(b.acct, 1, _exec(b.c, 0), _msgSig(b, 0, 1, _vu(), UOH), UOH, errBadAuth());
    }

    /// @notice V-02 (line 2891): the two signatures swapped are BadAuth.
    function test_DECODE_4h_swappedSignatures_badAuth() public {
        BBirth memory b = _born(3, _k(3, 3, 1, 0), 0x74);
        uint40 vu = _vu();
        VoteOp memory d = userOpVote(b.acct, UOH, vu);
        bytes memory sig = abi.encodePacked(vu, curveOpeningOf(b, 0, 1), signVote(b, 1, d), signVote(b, 0, d));
        _expectDecodeErr(b.acct, 1, _exec(b.c, 0), sig, UOH, errBadAuth());
    }

    /// @notice DECODE step 4i on n = 4: every i0 < i1 over the ten kind pairs returns (validUntil << 160, 0, 0).
    function test_DECODE_4i_allPairs_n4() public {
        _mode1AllPairs(_pairBirths(4));
    }

    /// @notice DECODE step 4i on n = 3, mixed kinds.
    function test_DECODE_4i_allPairs_n3() public {
        _mode1AllPairs(_pairBirths(3));
    }

    /// @notice DECODE step 4i on a forged anchor with updateNonce 1 and n = 4.
    function test_DECODE_4i_forgedAnchor_positive() public {
        BKey[4] memory keys;
        keys[0] = makeKey(1, 0x81);
        keys[1] = makeKey(2, 0x82);
        keys[2] = makeKey(3, 0x83);
        keys[3] = makeKey(4, 0x84);
        BBirth memory f = _forged(4, keys);
        uint40 vu = _vu();
        _expectDecodeOk(f.acct, 1, _exec(f.c, W_FORGED_UN), _uoSig(f, 1, 3, vu, UOH), UOH, _vd(vu), 0, 0);
    }

    /// @notice DECODE step 4i with CurveSig(2) at adLen 255 and cfLen 1966 (spec 5.2, line 948).
    function test_DECODE_4i_webauthnMaxLengths_positive() public {
        BBirth memory b = _born(3, _k(2, 3, 1, 0), 0x75);
        uint40 vu = _vu();
        VoteOp memory d = userOpVote(b.acct, UOH, vu);
        bytes memory sig = abi.encodePacked(
            vu,
            curveOpeningOf(b, 0, 1),
            signWebAuthn(b.keys[0], keyVote(b, 0, d), _authData(255), _fields(1966)),
            signVote(b, 1, d)
        );
        _expectDecodeOk(b.acct, 1, _exec(b.c, 0), sig, UOH, _vd(vu), 0, 0);
    }

    // ================================================================================== step 5: mode 2

    /// @notice DECODE step 5a: mode 2 with a non-empty callData is BadEncoding (spec 7.3, line 1881).
    function test_DECODE_5a_nonEmptyCallData_badEncoding() public {
        BBirth memory b = _bornDefault();
        bytes memory sig = _msgSig(b, 0, 1, _vu(), HASH);
        _expectDecodeErr(b.acct, 2, hex"00", sig, HASH, errBadEncoding());
        _expectDecodeErr(b.acct, 2, _exec(b.c, 0), sig, HASH, errBadEncoding());
    }

    /// @notice DECODE step 5b: any byte after the prefix, including the own birth segment, is BadEncoding.
    function test_DECODE_5b_suffix_badEncoding() public {
        BBirth memory b = _bornDefault();
        bytes memory sig = _msgSig(b, 0, 1, _vu(), HASH);
        _expectDecodeErr(b.acct, 2, "", bytes.concat(sig, b.segment), HASH, errBadEncoding());
        _expectDecodeErr(b.acct, 2, "", bytes.concat(sig, hex"00"), HASH, errBadEncoding());
    }

    /// @notice DECODE step 5b: every truncation of the prefix is BadEncoding.
    function test_DECODE_5b_truncated_badEncoding() public {
        BBirth memory b = _bornDefault();
        bytes memory sig = _msgSig(b, 0, 1, _vu(), HASH);
        _truncationsRevert(b.acct, 2, "", sig, HASH, 0, errBadEncoding());
        _expectDecodeErr(b.acct, 2, "", W_WITNESS, HASH, errBadEncoding());
    }

    /// @notice Order 5b before 5c: a suffix with validUntil 0 is BadEncoding.
    function test_DECODE_5b_precedesExpired() public {
        BBirth memory b = _bornDefault();
        bytes memory sig = bytes.concat(_msgSig(b, 0, 1, 0, HASH), hex"00");
        _expectDecodeErr(b.acct, 2, "", sig, HASH, errBadEncoding());
    }

    /// @notice DECODE step 5c: validUntil 0 is Expired.
    function test_DECODE_5c_validUntilZero_expired() public {
        BBirth memory b = _bornDefault();
        _expectDecodeErr(b.acct, 2, "", _msgSig(b, 0, 1, 0, HASH), HASH, errExpired());
    }

    /// @notice DECODE step 5c: block.timestamp > validUntil is Expired; block.timestamp == validUntil passes.
    function test_DECODE_5c_expiry_boundary() public {
        BBirth memory b = _bornDefault();
        uint40 past = uint40(block.timestamp - 1);
        _expectDecodeErr(b.acct, 2, "", _msgSig(b, 0, 1, past, HASH), HASH, errExpired());
        uint40 now_ = uint40(block.timestamp);
        _expectDecodeOk(b.acct, 2, "", _msgSig(b, 0, 1, now_, HASH), HASH, 1, 0, 0);
    }

    /// @notice Order 5c before 5d and 5e: an expired signature over an altered opening is Expired.
    function test_DECODE_5c_precedesConfigAndAuth() public {
        BBirth memory b = _bornDefault();
        uint40 past = uint40(block.timestamp - 1);
        (bytes memory sig,) = _alterX(b, 0, 1, _msgSig(b, 0, 1, past, keccak256("another message")));
        _expectDecodeErr(b.acct, 2, "", sig, HASH, errExpired());
    }

    /// @notice DECODE step 5d: an opening that does not open the anchored commitment is BadConfig.
    function test_DECODE_5d_openingNotCommitted_badConfig() public {
        BBirth memory b = _bornDefault();
        (bytes memory sig,) = _alterX(b, 0, 1, _msgSig(b, 0, 1, _vu(), HASH));
        _expectDecodeErr(b.acct, 2, "", sig, HASH, errBadConfig());
    }

    /// @notice Order 5d before 5e: an altered opening with wrong signatures is BadConfig.
    function test_DECODE_5d_precedesAuth() public {
        BBirth memory b = _bornDefault();
        (bytes memory sig,) = _alterX(b, 0, 1, _msgSig(b, 0, 1, _vu(), keccak256("another message")));
        _expectDecodeErr(b.acct, 2, "", sig, HASH, errBadConfig());
    }

    /// @notice L-7 / PD-03 (DECODE step 5e): equal revealed material is BadAuth with valid signatures.
    function test_DECODE_5e_equalRevealedKeys_badAuth() public {
        uint8[2][3] memory pairs = [[uint8(1), 2], [uint8(3), 4], [uint8(3), 3]];
        for (uint256 i = 0; i < pairs.length; i++) {
            BBirth memory f = _forged(3, _equalPair(pairs[i][0], pairs[i][1]));
            _expectDecodeErr(f.acct, 2, "", _msgSig(f, 0, 1, _vu(), HASH), HASH, errBadAuth());
        }
    }

    /// @notice DECODE step 5e (V-04, V-05): another hash, another chainId, or a userOp signature is BadAuth.
    function test_DECODE_5e_wrongDigest_badAuth() public {
        BBirth memory b = _bornDefault();
        uint40 vu = _vu();
        _expectDecodeErr(b.acct, 2, "", _msgSig(b, 0, 1, vu, HASH), keccak256("another message"), errBadAuth());
        bytes memory otherChain = sigPrefix(b, 0, 1, vu, messageVote(b.acct, block.chainid + 1, HASH, vu));
        _expectDecodeErr(b.acct, 2, "", otherChain, HASH, errBadAuth());
        _expectDecodeErr(b.acct, 2, "", _uoSig(b, 0, 1, vu, HASH), HASH, errBadAuth());
    }

    /// @notice DECODE step 5f on n = 4 over the ten kind pairs: (1, 0, 0).
    function test_DECODE_5f_allPairs_n4() public {
        _mode2AllPairs(_pairBirths(4));
    }

    /// @notice DECODE step 5f on n = 3.
    function test_DECODE_5f_allPairs_n3() public {
        _mode2AllPairs(_pairBirths(3));
    }

    /// @notice DECODE step 3 lists ANCHORED, MODE_PQ and UPGRADED only; LOCK gates mode 1 (step 4a), not mode 2.
    function test_DECODE_5_lockDoesNotGateMode2() public {
        BBirth memory b = _bornDefault();
        orState(b.acct, LOCK);
        _expectDecodeOk(b.acct, 2, "", _msgSig(b, 0, 1, _vu(), HASH), HASH, 1, 0, 0);
    }

    // ================================================================================== step 6 and selector surface/call value

    /// @notice DECODE step 6 / call value (spec 5.10, lines 1404-1406): a CALL with value reverts with empty data before
    /// any step, in every mode and with an out-of-domain mode; the value is not credited.
    function test_DECODE_6_callWithValue_revertsEmpty() public {
        BBirth memory b = _bornDefault();
        uint40 vu = _vu();
        bytes[4] memory data = [
            _decodeData(0, "", _uoSig(b, 0, 1, vu, UOH), 0),
            _decodeData(1, _exec(b.c, 0), _uoSig(b, 0, 1, vu, UOH), UOH),
            _decodeData(2, "", _msgSig(b, 0, 1, vu, HASH), HASH),
            _decodeData(7, "", W_WITNESS, 0)
        ];
        for (uint256 i = 0; i < data.length; i++) {
            (bool ok, bytes memory ret) = _decodeObserved(b.acct, 1 wei, data[i]);
            assertFalse(ok, "decodeValidation accepted a CALL with value");
            assertEq(ret, bytes(""), "revert data is not empty");
        }
    }

    /// @notice The decoder is a view: under STATICCALL modes 1 and 2 return their results.
    function test_DECODE_6_staticcall_positive() public {
        BBirth memory b = _bornDefault();
        uint40 vu = _vu();
        (bool ok, bytes memory ret) = b.acct.staticcall(_decodeData(1, _exec(b.c, 0), _uoSig(b, 0, 1, vu, UOH), UOH));
        assertTrue(ok, "mode 1 under STATICCALL");
        assertEq(ret, abi.encode(_vd(vu), uint256(0), uint256(0)), "mode 1 result");
        (ok, ret) = b.acct.staticcall(_decodeData(2, "", _msgSig(b, 0, 1, vu, HASH), HASH));
        assertTrue(ok, "mode 2 under STATICCALL");
        assertEq(ret, abi.encode(uint256(1), uint256(0), uint256(0)), "mode 2 result");
    }

    /// @notice selector surface (spec 5.6, lines 1150-1151): the decoder selector is the spec signature and differs from every
    /// compact selector, every other ABI selector, the ERC-1155 receiver id and createSender.
    function test_F20_decodeSelector_distinct() public pure {
        assertEq(W_SEL_DECODE, SEL_DECODE_VALIDATION, "kit selector");
        bytes4[] memory c = compactSelectors();
        for (uint256 i = 0; i < c.length; i++) {
            assertTrue(c[i] != W_SEL_DECODE, "collides with a compact selector");
        }
        bytes4[] memory f = abiSelectors();
        uint256 hits;
        for (uint256 i = 0; i < f.length; i++) {
            if (f[i] == W_SEL_DECODE) hits++;
        }
        assertEq(hits, 1, "the decoder selector appears once among the ABI selectors");
        assertTrue(W_SEL_DECODE != IID_ERC1155_RECEIVER && W_SEL_DECODE != SEL_CREATE_SENDER, "collides");
    }

    /// @notice Outside the wrapper domain (spec 7.3, lines 1883-1885): ABI calldata with an offset past calldatasize
    /// reverts in the dispatcher, without effects.
    function test_DECODE_abiMalformed_revertsWithoutEffects() public {
        BBirth memory b = _bornDefault();
        bytes memory data = abi.encodePacked(W_SEL_DECODE, uint256(1), uint256(0x1000), uint256(0x1000), UOH);
        (bool ok,) = _decodeObserved(b.acct, 0, data);
        assertFalse(ok, "malformed ABI calldata accepted");
    }

    // ================================================================================== DIGEST-ZERO-1

    /// @notice DIGEST-ZERO-1, mode 1, kind 1: a P-256 signature valid on d = 0 is BadAuth, with userOpHash 0 too.
    function test_DIGESTZERO1_mode1_kind1_badAuth() public {
        _digestZeroMode1(1);
    }

    /// @notice DIGEST-ZERO-1, mode 1, kind 3: a secp256k1 signature valid on d = 0 is BadAuth, with userOpHash 0 too.
    function test_DIGESTZERO1_mode1_kind3_badAuth() public {
        _digestZeroMode1(3);
    }

    /// @notice DIGEST-ZERO-1, mode 2, kind 1: rejected, with hash 0 too.
    function test_DIGESTZERO1_mode2_kind1_badAuth() public {
        _digestZeroMode2(1);
    }

    /// @notice DIGEST-ZERO-1, mode 2, kind 3: rejected, with hash 0 too.
    function test_DIGESTZERO1_mode2_kind3_badAuth() public {
        _digestZeroMode2(3);
    }

    // ================================================================================== private helpers

    function _digestZeroMode1(uint8 kind) private {
        (BBirth memory b, bytes memory forged) = _digestZeroAccount(kind);
        uint40 vu = _vu();
        bytes memory cd = _exec(b.c, W_FORGED_UN);
        bytes32[2] memory hashes = [bytes32(0), UOH];
        for (uint256 i = 0; i < hashes.length; i++) {
            // Control: the two honest slots authorize, so the configuration and the call data are right.
            _expectDecodeOk(b.acct, 1, cd, _uoSig(b, 1, 2, vu, hashes[i]), hashes[i], _vd(vu), 0, 0);
            bytes memory sig = _forgedPrefix(b, forged, vu, userOpVote(b.acct, hashes[i], vu));
            _expectDecodeErr(b.acct, 1, cd, sig, hashes[i], errBadAuth());
        }
    }

    function _digestZeroMode2(uint8 kind) private {
        (BBirth memory b, bytes memory forged) = _digestZeroAccount(kind);
        uint40 vu = _vu();
        bytes32[2] memory hashes = [bytes32(0), HASH];
        for (uint256 i = 0; i < hashes.length; i++) {
            _expectDecodeOk(b.acct, 2, "", _msgSig(b, 1, 2, vu, hashes[i]), hashes[i], 1, 0, 0);
            bytes memory sig = _forgedPrefix(b, forged, vu, messageVote(b.acct, block.chainid, hashes[i], vu));
            _expectDecodeErr(b.acct, 2, "", sig, hashes[i], errBadAuth());
        }
    }

    function _mode1AllPairs(BBirth[] memory bs) private {
        uint40 vu = _vu();
        for (uint256 k = 0; k < bs.length; k++) {
            for (uint8 i0 = 0; i0 < bs[k].n; i0++) {
                for (uint8 i1 = i0 + 1; i1 < bs[k].n; i1++) {
                    bytes32 uoh = keccak256(abi.encode(k, i0, i1));
                    bytes memory sig = _uoSig(bs[k], i0, i1, vu, uoh);
                    _expectDecodeOk(bs[k].acct, 1, _exec(bs[k].c, 0), sig, uoh, _vd(vu), 0, 0);
                }
            }
        }
    }

    function _mode2AllPairs(BBirth[] memory bs) private {
        uint40 vu = _vu();
        for (uint256 k = 0; k < bs.length; k++) {
            for (uint8 i0 = 0; i0 < bs[k].n; i0++) {
                for (uint8 i1 = i0 + 1; i1 < bs[k].n; i1++) {
                    bytes32 h = keccak256(abi.encode("message", k, i0, i1));
                    _expectDecodeOk(bs[k].acct, 2, "", _msgSig(bs[k], i0, i1, vu, h), h, 1, 0, 0);
                }
            }
        }
    }

    /// @dev Slots 0 and 1 hold the same material under kinds `ka` and `kb`; slot 2 is an independent key.
    function _equalPair(uint8 ka, uint8 kb) private pure returns (BKey[4] memory keys) {
        BKey memory base = makeKey(ka, 0x91);
        keys[0] = base;
        keys[1] = BKey({kind: kb, sk: base.sk, key: base.key});
        keys[2] = makeKey(ka == 3 || ka == 4 ? 1 : 3, 0x92);
        assertTrue(sameMaterial(keys[0], keys[1]), "setup: same material");
    }

    /// @dev authenticatorData of `len` bytes: zero rpIdHash, flags UP|UV = 0x05 (spec 5.2, line 939), zero counter.
    function _authData(uint256 len) private pure returns (bytes memory ad) {
        ad = new bytes(len);
        ad[32] = 0x05;
    }

    function _fields(uint256 len) private pure returns (bytes memory f) {
        f = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            f[i] = 0x61;
        }
    }
}
