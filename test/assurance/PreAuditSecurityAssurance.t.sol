// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {BirthKit, BBirth, BKey} from "../base/BirthKit.sol";
import {ECall, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {VoteOp} from "../lib/Vote.sol";
import {GlauxVerify} from "../../src/lib/GlauxVerify.sol";

/// @notice Pre-audit assurance of the curve authorization paths: equal revealed material stops before any P-256
/// backend call (CURVEOPEN-SAME-1), out-of-range and high-s scalars, forged zero-digest signatures (DIGEST-ZERO-1),
/// update-nonce ordering of presigned configuration blocks, and a bounded fuzz of truncations and bit flips.
/// @dev Accounts are forged anchored clones (updateNonce 0, nonce 0, no PQ reserve). Every negative asserts the exact
/// revert data (or a closed set of custom errors for the fuzz), unchanged slots, balances and no surviving storage
/// write; every test carries an accepted control, so a rejection cannot come from a malformed fixture.
contract PreAuditSecurityAssuranceTest is BirthKit {
    uint256 internal constant A_FUNDS = 1 ether;
    uint256 internal constant A_SENT = 1000;
    uint256 internal constant A_VALIDITY = 1 hours;
    uint256 internal constant A_NONCE_MASK = (uint256(1) << 40) - 1;
    uint256 internal constant A_ONE_UPDATE = uint256(1) << 40;
    address internal constant A_P256_NATIVE = address(0x100);
    bytes4 internal constant A_MAGIC_OK = 0x1626ba7e;
    bytes4 internal constant A_MAGIC_NO = 0xffffffff;
    bytes32 internal constant A_MSG_HASH = keccak256("assurance.message");

    /// @dev A REPLACE of slot `index` by `nk`, signed by seats i0 < i1 for the signed update nonce `un`
    /// (current on-chain updateNonce + 1 when valid).
    struct Replace {
        uint8 i0;
        uint8 i1;
        uint8 index;
        BKey nk;
        bytes32 newSalt;
        uint16 un;
    }

    // ============================================================================ CURVEOPEN-SAME-1

    function test_sameMaterialRejectedBeforeBackendCall_spend() public {
        BBirth memory b = _anchor(_twinKeys());
        _spendOk(b, 0, 2); // control: two independent P-256 seats verify
        _expectNoBackendCall();
        Vm.AccountAccess[] memory diff = _reject(b.acct, _spend(b, 0, 1), errBadAuth());
        assertNoAccess(diff, P256_SOFT_ADDR);
        assertNoAccess(diff, A_P256_NATIVE);
    }

    function test_sameMaterialRejectedBeforeBackendCall_config() public {
        BBirth memory b = _anchor(_twinKeys());
        // Control: an independent pair applies a REPLACE of slot 2; the twins stay in slots 0 and 1.
        b = _configOk(b, Replace(0, 2, 2, makeKey(3, 0xa3), keccak256("assurance.same.salt.1"), 1));
        // A secp256k1 candidate, so that no possession check could reach a P-256 backend either.
        bytes memory cd = _replace(b, Replace(0, 1, 2, makeKey(3, 0xa4), keccak256("assurance.same.salt.2"), 2));
        _expectNoBackendCall();
        Vm.AccountAccess[] memory diff = _reject(b.acct, cd, errBadAuth());
        assertNoAccess(diff, P256_SOFT_ADDR);
        assertNoAccess(diff, A_P256_NATIVE);
    }

    // ============================================================================== scalar ranges

    function test_highS_secp256k1_and_outOfRange_p256_rejected() public {
        BKey[4] memory keys;
        keys[0] = makeKey(1, 0xb1);
        keys[1] = makeKey(3, 0xb2);
        keys[2] = makeKey(1, 0xb3);
        BBirth memory b = _anchor(keys);
        VoteOp memory t = _spendVote(b);
        bytes memory p = signVote(b, 0, t);
        bytes memory k = signVote(b, 1, t);

        uint256[2] memory bad = [uint256(0), P256_N];
        for (uint256 word = 0; word < 2; word++) {
            for (uint256 j = 0; j < bad.length; j++) {
                _reject(b.acct, _spendWith(b, 0, 1, _setWord(p, word * 32, bytes32(bad[j])), k), errBadAuth());
            }
        }

        _assertHighSRejected(b, t, p, k, address(bytes20(keys[1].key)));

        _spendOk(b, 0, 1); // control: the unmutated pair is accepted
    }

    function _assertHighSRejected(BBirth memory b, VoteOp memory t, bytes memory p, bytes memory k, address signer)
        internal
    {
        bytes32 m = keyVoteMessage(b, 1, t);
        _reject(b.acct, _spendWith(b, 0, 1, p, _literalHighS(m, k, signer)), errBadAuth());
        (bytes memory highSig, bytes32 r, bytes32 vsLow, bytes32 vsHigh, address q) = _windowHighS(m, k);
        assertTrue(GlauxVerify.secp256k1(m, r, vsLow, q), "control: low-s twin accepted");
        assertFalse(GlauxVerify.secp256k1(m, r, vsHigh, q), "rejected: high-s twin");
        Vm.AccountAccess[] memory diff = _reject(b.acct, _spendWith(b, 0, 1, p, highSig), errBadAuth());
        assertNoAccess(diff, address(1));
    }

    // ================================================================================ DIGEST-ZERO-1

    function test_forgedZeroDigestSignaturesRejected() public {
        for (uint8 kind = 1; kind <= 3; kind += 2) {
            _zeroDigestCase(kind);
        }
    }

    function _zeroDigestCase(uint8 kind) internal {
        (BKey memory zk, bytes memory forged) = forgedZeroDigest(kind);
        _assertForgedOnZero(zk, forged);
        BKey[4] memory keys;
        keys[0] = zk;
        keys[1] = makeKey(3, uint256(0xc0) + kind);
        keys[2] = makeKey(1, uint256(0xd0) + kind);
        BBirth memory b = _anchor(keys);

        _reject(b.acct, _spendWith(b, 0, 1, forged, signVote(b, 1, _spendVote(b))), errBadAuth());
        bytes32[2] memory hashes = [bytes32(0), A_MSG_HASH];
        for (uint256 i = 0; i < hashes.length; i++) {
            VoteOp memory t = messageVote(b.acct, block.chainid, hashes[i], _vu());
            bytes memory sig = abi.encodePacked(_vu(), curveOpeningOf(b, 0, 1), forged, signVote(b, 1, t));
            _expect1271(b.acct, hashes[i], sig, A_MAGIC_NO);
        }

        // Controls: the two honest seats authorize both surfaces.
        VoteOp memory ok = messageVote(b.acct, block.chainid, A_MSG_HASH, _vu());
        _expect1271(b.acct, A_MSG_HASH, sigPrefix(b, 1, 2, _vu(), ok), A_MAGIC_OK);
        _spendOk(b, 1, 2);
    }

    // ===================================================================== update-nonce ordering

    function test_laggingNetwork_outOfOrderAndDuplicateUpdateNonceRejected() public {
        BKey[4] memory keys;
        keys[0] = makeKey(1, 0xe0);
        keys[1] = makeKey(3, 0xe1);
        keys[2] = makeKey(3, 0xe2);
        BBirth memory b0 = _anchor(keys);

        // Block A (from updateNonce 0) replaces slot 2; block B (from updateNonce 1, presigned on A's result)
        // replaces slot 1, signed by seat 0 and the new seat 2.
        Replace memory ra = Replace(0, 1, 2, makeKey(1, 0xe3), keccak256("assurance.lag.salt.a"), 1);
        bytes memory blockA = _replace(b0, ra);
        BBirth memory b1 = _afterReplace(b0, ra);
        Replace memory rb = Replace(0, 2, 1, makeKey(3, 0xe4), keccak256("assurance.lag.salt.b"), 2);
        bytes memory blockB = _replace(b1, rb);
        BBirth memory b2 = _afterReplace(b1, rb);

        _reject(b0.acct, blockB, errBadConfig()); // B before A
        ra.un = 2; // the current configuration signed for a skipped-ahead update nonce
        _reject(b0.acct, _replace(b0, ra), errBadAuth());

        _applyOk(b0.acct, blockA, b1.c);
        _reject(b0.acct, blockA, errBadConfig()); // replay of A
        rb.un = 1; // the current configuration signed for the already consumed update nonce
        _reject(b0.acct, _replace(b1, rb), errBadAuth());

        _applyOk(b0.acct, blockB, b2.c);
        assertEq((stateOf(b0.acct) >> 40) & 0xffff, 2, "updateNonce after A then B");
        // The replaced slot-1 key is retired: its opening is no longer committed; the new configuration spends.
        _reject(b0.acct, _spend(b1, 0, 1), errBadConfig());
        _spendOk(b2, 0, 1);
    }

    // ====================================================================================== fuzz

    function testFuzz_spendCalldataTruncationAndBitFlipRejected(uint16 cut, uint16 flipIdx, uint8 mask) public {
        BKey[4] memory keys;
        keys[0] = makeKey(1, 0xf1);
        keys[1] = makeKey(3, 0xf2);
        keys[2] = makeKey(1, 0xf3);
        BBirth memory b = _anchor(keys);
        VoteOp memory t = _spendVote(b);
        bytes memory s0 = signVote(b, 0, t);
        bytes memory s1 = signVote(b, 1, t);
        bytes memory valid = _spendWith(b, 0, 1, s0, s1);

        uint256 len = bound(uint256(cut), 4, valid.length - 1);
        (bytes memory ret,) = _rejected(b.acct, GlauxEncoder.prefix(valid, len));
        _assertCleanError(ret);

        // Every post-selector spend byte: validUntil (5), CurveOpening, sig0, sig1 and Calls.
        uint256 at = bound(uint256(flipIdx), 4, valid.length - 1);
        uint8 bit = uint8(1) << (mask % 8);
        (ret,) = _rejected(b.acct, GlauxEncoder.withByte(valid, at, uint8(valid[at]) ^ bit));
        _assertCleanError(ret);

        uint256 st = stateOf(b.acct);
        callOkValue(b.acct, 0, valid); // control: the unmutated payload is accepted
        assertEq(stateOf(b.acct), st + 1, "control: state word");
    }

    // =================================================================================== fixtures

    /// @dev Slots 0 and 1 hold the same P-256 point as kinds 1 and 2 (distinct slot hashes); slot 2 is independent.
    function _twinKeys() internal pure returns (BKey[4] memory keys) {
        keys[0] = makeKey(1, 0xa1);
        keys[1] = BKey({kind: 2, sk: keys[0].sk, key: keys[0].key});
        keys[2] = makeKey(1, 0xa2);
        assertTrue(sameMaterial(keys[0], keys[1]), "setup: same material");
        assertTrue(slotHashOf(keys[0]) != slotHashOf(keys[1]), "setup: distinct slot hashes");
    }

    /// @dev A funded forged anchored clone of three slots holding `keys`: salt 0, no reserve, both counters 0.
    function _anchor(BKey[4] memory keys) internal returns (BBirth memory b) {
        b.n = 3;
        b.keys = keys;
        b.h.n = 3;
        for (uint256 j = 0; j < 3; j++) {
            b.h.slotHashes[j] = slotHashOf(keys[j]);
        }
        (b.acct, b.c) = anchoredClone(b.h, 0);
        vm.deal(b.acct, A_FUNDS);
    }

    /// @dev The configuration after `r` applies on `b`: same account, slot r.index holds r.nk, salt r.newSalt.
    function _afterReplace(BBirth memory b, Replace memory r) internal pure returns (BBirth memory nb) {
        nb.n = b.n;
        nb.acct = b.acct;
        nb.h.n = b.h.n;
        nb.h.pqEpoch = b.h.pqEpoch;
        nb.h.salt = r.newSalt;
        for (uint256 j = 0; j < 4; j++) {
            nb.keys[j] = b.keys[j];
            nb.h.slotHashes[j] = b.h.slotHashes[j];
            nb.h.keyIds[j] = b.h.keyIds[j];
        }
        nb.keys[r.index] = r.nk;
        nb.h.slotHashes[r.index] = slotHashOf(r.nk);
        nb.c = commitmentOf(nb.h);
    }

    function _vu() internal view returns (uint40) {
        return uint40(block.timestamp + A_VALIDITY);
    }

    function _calls() internal pure returns (ECall[] memory cs) {
        cs = new ECall[](1);
        cs[0] = ECall(RECIPIENT, A_SENT, 100_000, "");
    }

    function _spendVote(BBirth memory b) internal view returns (VoteOp memory) {
        uint64 nonce = uint64(stateOf(b.acct) & A_NONCE_MASK);
        return spendVote(b.acct, block.chainid, nonce, _vu(), GlauxRef.callsHash(_calls()));
    }

    function _spend(BBirth memory b, uint8 i0, uint8 i1) internal view returns (bytes memory) {
        VoteOp memory t = _spendVote(b);
        return _spendWith(b, i0, i1, signVote(b, i0, t), signVote(b, i1, t));
    }

    /// @dev SEL_SPEND || validUntil || CurveOpening || sig0 || sig1 || Calls.
    function _spendWith(BBirth memory b, uint8 i0, uint8 i1, bytes memory s0, bytes memory s1)
        internal
        view
        returns (bytes memory)
    {
        return abi.encodePacked(SEL_SPEND, _vu(), curveOpeningOf(b, i0, i1), s0, s1, GlauxEncoder.calls(_calls()));
    }

    /// @dev SEL_CONFIG || CurveOpening || sig0 || sig1 || op || index || pqRoot || oldSalt || newSalt || tail.
    function _replace(BBirth memory b, Replace memory r) internal pure returns (bytes memory) {
        VoteOp memory t = configVote(b.acct, r.un, GlauxEncoder.REPLACE, r.index, slotHashOf(r.nk), r.newSalt);
        bytes memory head =
            abi.encodePacked(SEL_CONFIG, curveOpeningOf(b, r.i0, r.i1), signVote(b, r.i0, t), signVote(b, r.i1, t));
        return bytes.concat(head, _replaceTail(b, r));
    }

    function _replaceTail(BBirth memory b, Replace memory r) internal pure returns (bytes memory) {
        bytes32 sh =
            keccak256(abi.encode(CONFIG_TYPEHASH, r.un, GlauxEncoder.REPLACE, r.index, slotHashOf(r.nk), r.newSalt));
        return abi.encodePacked(
            GlauxEncoder.REPLACE,
            r.index,
            rootOf(b.h),
            b.h.salt,
            r.newSalt,
            r.nk.kind,
            r.nk.key,
            signStruct(r.nk, b.acct, sh)
        );
    }

    // ================================================================================= signatures

    function _setWord(bytes memory b, uint256 at, bytes32 w) internal pure returns (bytes memory out) {
        out = bytes.concat(b);
        assembly ("memory-safe") {
            mstore(add(add(out, 32), at), w)
        }
    }

    /// @dev The malleable twin (r, N - s) of the low-s signature, proven valid for `signer` by ecrecover; it does not
    /// fit the 255-bit s of r || vs, so it is sent as the raw 64 bytes r || (N - s).
    function _literalHighS(bytes32 m, bytes memory sig, address signer) internal pure returns (bytes memory) {
        (bytes32 r, bytes32 vs) = abi.decode(sig, (bytes32, bytes32));
        uint256 flipped = SECP256K1_N - (uint256(vs) & ((uint256(1) << 255) - 1));
        assertGt(flipped, SECP256K1_HALF_N, "precondition: N - s is high");
        assertEq(ecrecover(m, uint8(28 - (uint256(vs) >> 255)), r, bytes32(flipped)), signer, "precondition: twin");
        return abi.encodePacked(r, flipped);
    }

    /// @dev An encodable high s in (N / 2, 2^255) with the parity bit set: recoverable on `m` as `q`, with its low-s
    /// twin recovering the same `q`, so only the low-s guard separates `vsLow` from `vsHigh` in GlauxVerify.secp256k1.
    function _windowHighS(bytes32 m, bytes memory sig)
        internal
        pure
        returns (bytes memory highSig, bytes32 r, bytes32 vsLow, bytes32 vsHigh, address q)
    {
        bytes32 vs;
        (r, vs) = abi.decode(sig, (bytes32, bytes32));
        uint256 v = uint256(vs) >> 255;
        uint256 w = SECP256K1_HALF_N + 1 + uint256(keccak256(sig)) % ((uint256(1) << 255) - SECP256K1_HALF_N - 1);
        q = ecrecover(m, uint8(27 + v), r, bytes32(w));
        assertTrue(q != address(0), "precondition: high-s recovers");
        assertEq(ecrecover(m, uint8(28 - v), r, bytes32(SECP256K1_N - w)), q, "precondition: low-s twin");
        vsLow = bytes32((SECP256K1_N - w) | ((1 - v) << 255));
        vsHigh = bytes32(w | (v << 255));
        highSig = abi.encodePacked(r, vsHigh);
    }

    /// @dev The forged signature verifies on the raw zero digest: ecrecover for kind 3, the software verifier
    /// (present on every fork) for kind 1.
    function _assertForgedOnZero(BKey memory k, bytes memory sig) internal view {
        assertEq(k.sk, 0, "precondition: no private key");
        (bytes32 r, bytes32 s) = abi.decode(sig, (bytes32, bytes32));
        if (k.kind == 3) {
            bytes32 low = s & bytes32(type(uint256).max >> 1);
            address q = ecrecover(bytes32(0), uint8(27 + (uint256(s) >> 255)), r, low);
            assertEq(q, FORGED_SECP_ADDR, "precondition: secp forgery on d = 0");
        } else {
            (bool ok, bytes memory ret) =
                P256_SOFT_ADDR.staticcall(abi.encodePacked(bytes32(0), r, s, FORGED_P256_X, FORGED_P256_Y));
            assertTrue(ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1, "precondition: P-256 forgery");
        }
    }

    // ================================================================================= assertions

    function _expectNoBackendCall() internal {
        vm.expectCall(P256_SOFT_ADDR, bytes(""), uint64(0));
        vm.expectCall(A_P256_NATIVE, bytes(""), uint64(0));
    }

    /// @dev The call reverts and leaves slots, balances and storage untouched.
    function _rejected(address acct, bytes memory cd) internal returns (bytes memory ret, Vm.AccountAccess[] memory d) {
        uint256[4] memory before = snapshotSlots(acct);
        uint256 held = acct.balance;
        uint256 paid = RECIPIENT.balance;
        bool ok;
        startDiff();
        (ok, ret) = acct.call(cd);
        d = stopDiff();
        assertFalse(ok, "rejected: the call succeeded");
        assertSlotsUnchanged(acct, before);
        assertEq(acct.balance, held, "rejected: account balance");
        assertEq(RECIPIENT.balance, paid, "rejected: recipient paid");
        assertEq(countWrites(d, acct, false), 0, "rejected: surviving storage write");
    }

    function _reject(address acct, bytes memory cd, bytes memory err) internal returns (Vm.AccountAccess[] memory d) {
        bytes memory ret;
        (ret, d) = _rejected(acct, cd);
        assertEq(ret, err, "rejected: revert data");
    }

    /// @dev A deliberate custom error of the account: never success, empty data or a panic.
    function _assertCleanError(bytes memory ret) internal pure {
        bytes32 h = keccak256(ret);
        assertTrue(
            h == keccak256(errBadEncoding()) || h == keccak256(errBadConfig()) || h == keccak256(errBadAuth())
                || h == keccak256(errExpired()),
            "rejected: not a clean custom error"
        );
    }

    function _expect1271(address acct, bytes32 hash, bytes memory sig, bytes4 magic) internal view {
        (bool ok, bytes memory ret) = acct.staticcall(abi.encodeWithSelector(SEL_IS_VALID_SIGNATURE, hash, sig));
        assertTrue(ok, "isValidSignature reverted");
        assertEq(ret, abi.encode(magic), "isValidSignature result");
    }

    function _spendOk(BBirth memory b, uint8 i0, uint8 i1) internal {
        uint256 st = stateOf(b.acct);
        uint256 paid = RECIPIENT.balance;
        callOkValue(b.acct, 0, _spend(b, i0, i1));
        assertEq(stateOf(b.acct), st + 1, "spend: state word");
        assertEq(RECIPIENT.balance, paid + A_SENT, "spend: recipient");
    }

    function _configOk(BBirth memory b, Replace memory r) internal returns (BBirth memory nb) {
        nb = _afterReplace(b, r);
        _applyOk(b.acct, _replace(b, r), nb.c);
    }

    function _applyOk(address acct, bytes memory cd, bytes32 cNext) internal {
        uint256 st = stateOf(acct);
        callOkValue(acct, 0, cd);
        assertEq(stateOf(acct), withCommitment(st + A_ONE_UPDATE, cNext), "config: state word");
    }
}
