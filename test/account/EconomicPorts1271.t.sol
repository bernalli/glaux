// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {BBirth} from "../base/BirthKit.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {GlauxEncoder, EPqOpening} from "../lib/GlauxEncoder.sol";
import {EconomicPortsKit} from "./EconomicPortsKit.sol";

/// @notice ERC-1271 and the validation decoder (spec §7.2, §7.3, §5.10): the order of the steps of the message
/// branch, material of the PQ grammar inside the ordinary wrappers, arbitrary and mutated signatures, the ABI
/// dispatch boundary, value sent to either entry point, and the three gas outcomes of the wrapper.
/// @dev Every curve vote comes from the kit (`castVote`, `votedPrefix`, `pMsgSig`, `pUoSig`).
contract EconomicPorts1271Test is EconomicPortsKit {
    bytes32 private constant HASH = keccak256("glaux.ports.message");
    bytes32 private constant UOH = keccak256("glaux.ports.userOpHash");
    uint256 private constant MISSING = 0.01 ether;

    // ============================================================================== order of the steps (§7.2)

    /// @notice Spec §7.2 (decodeValidation, mode 2) and §7.3: state guard, then empty callData, then the exact parse
    /// of the signature, then validUntil, then the commitment, then the pair. Each rung keeps the defects of all the
    /// later steps and adds one earlier defect: the decoder reverts with the error of the earliest failing step and
    /// isValidSignature answers 0xffffffff.
    function test_EIP1271_ladder_firstFailingStepDecides() public {
        BBirth memory b = _born(3, _k(3, 4, 1, 0), 0x1271);
        uint40 vu = _vu();
        uint40 past = uint40(block.timestamp - 1);

        // Control: no defect.
        bytes memory good = pMsgSig(b, 0, 1, vu, HASH);
        _expectDecodeOk(b.acct, 2, "", good, HASH, 1, 0, 0);
        _expect1271(b.acct, HASH, good, W_MAGIC_OK);

        // Last step only: seat 1 votes for another message.
        bytes memory badAuth = _oneWrongVote(b, vu);
        _expectDecodeErr(b.acct, 2, "", badAuth, HASH, errBadAuth());
        _expect1271(b.acct, HASH, badAuth, W_MAGIC_NO);

        // Commitment and pair.
        (bytes memory badConfig,) = _alterX(b, 0, 1, badAuth);
        _expectDecodeErr(b.acct, 2, "", badConfig, HASH, errBadConfig());
        _expect1271(b.acct, HASH, badConfig, W_MAGIC_NO);

        // validUntil in the past, commitment and pair.
        (bytes memory expired,) = _alterX(b, 0, 1, _oneWrongVote(b, past));
        _expectDecodeErr(b.acct, 2, "", expired, HASH, errExpired());
        _expect1271(b.acct, HASH, expired, W_MAGIC_NO);
        // validUntil zero, commitment and pair.
        (bytes memory zero,) = _alterX(b, 0, 1, _oneWrongVote(b, 0));
        _expectDecodeErr(b.acct, 2, "", zero, HASH, errExpired());
        _expect1271(b.acct, HASH, zero, W_MAGIC_NO);

        _ladderUpperRungs(b, good, expired);
        _ladderUnborn(vu);
        // The born account still answers the control after all the negatives.
        _expect1271(b.acct, HASH, good, W_MAGIC_OK);
    }

    /// @dev The rungs above the expiry: exact consumption, empty callData, state guard. `expired` already carries the
    /// expiry, commitment and pair defects.
    function _ladderUpperRungs(BBirth memory b, bytes memory good, bytes memory expired) private {
        // One byte after the signature, on top of the three defects.
        bytes memory extra = bytes.concat(expired, hex"00");
        _expectDecodeErr(b.acct, 2, "", extra, HASH, errBadEncoding());
        _expect1271(b.acct, HASH, extra, W_MAGIC_NO);

        // Non-empty callData, on top (decoder only: the wrapper always passes empty callData).
        _expectDecodeErr(b.acct, 2, hex"00", extra, HASH, errBadEncoding());
        // The same callData defect alone, with a fully valid signature.
        _expectDecodeErr(b.acct, 2, hex"00", good, HASH, errBadEncoding());

        // MODE_PQ, on top of everything: the state guard comes first.
        uint256 st0 = stateOf(b.acct);
        vm.store(b.acct, bytes32(STATE_SLOT), bytes32(st0 | MODE_PQ));
        _expectDecodeErr(b.acct, 2, hex"00", extra, HASH, errBadState());
        _expectDecodeErr(b.acct, 2, "", good, HASH, errBadState());
        _expect1271(b.acct, HASH, good, W_MAGIC_NO);
        // MODE_PQ together with LOCK.
        vm.store(b.acct, bytes32(STATE_SLOT), bytes32(st0 | MODE_PQ | LOCK));
        _expectDecodeErr(b.acct, 2, "", good, HASH, errBadState());
        _expect1271(b.acct, HASH, good, W_MAGIC_NO);
        vm.store(b.acct, bytes32(STATE_SLOT), bytes32(st0));
    }

    /// @dev Not ANCHORED: a clone at state zero with the address of the very configuration that signs.
    function _ladderUnborn(uint40 vu) private {
        BBirth memory u = makeBirth(3, _k(3, 4, 1, 0), 0x1272);
        address unborn = createClone(u.c);
        bytes memory sig = pMsgSig(u, 0, 1, vu, HASH);
        _expectDecodeErr(unborn, 2, hex"00", bytes.concat(sig, hex"00"), HASH, errBadState());
        _expectDecodeErr(unborn, 2, "", sig, HASH, errBadState());
        _expect1271(unborn, HASH, sig, W_MAGIC_NO);
    }

    /// @dev Seat 0 votes for HASH, seat 1 for another message, both with validUntil `vu`.
    function _oneWrongVote(BBirth memory b, uint40 vu) private view returns (bytes memory) {
        return rawPrefix(
            b,
            0,
            1,
            vu,
            castVote(b, 0, messageVote(b.acct, block.chainid, HASH, vu)),
            castVote(b, 1, messageVote(b.acct, block.chainid, keccak256("another message"), vu))
        );
    }

    // ============================================================== PQ grammar inside the ordinary wrappers (V-18)

    /// @notice V-18 / EM-T (spec §7.3, §11.2): material of the PQ grammar presented where the ordinary signature is
    /// expected. A PqSig, a PqPair, the authorization body of a PQ spend (validUntil || PqOpening || PqPair), a valid
    /// ordinary prefix followed by a PqPair, and a valid opening followed by two PqSigs in place of the two CurveSigs:
    /// the decoder reverts BadEncoding in modes 1 and 2, isValidSignature answers 0xffffffff and validateUserOp
    /// answers 1, without revert. Mode 0 reports the boundary whenever the ordinary prefix itself parses.
    function test_V18_pqMaterialInOrdinaryWrappers_negative() public {
        BBirth memory b = _born(3, _k(3, 4, 1, 0), 0x9a1);
        vm.deal(b.acct, P_FUNDS);
        uint40 vu = _vu();
        bytes memory pqSig = abi.encodePacked(uint8(2), _fill(32), _fill(7856));
        bytes memory pqPair = bytes.concat(pqSig, abi.encodePacked(uint8(3), _fill(32), _fill(7856)));
        assertEq(pqSig.length, 7889, "setup: PqSig length");
        assertEq(pqPair.length, 15_778, "setup: PqPair length");
        bytes32[4] memory ids = [keccak256("id0"), keccak256("id1"), keccak256("id2"), keccak256("id3")];

        bytes[5] memory sigs;
        // hdr = 0xa5: reserved bits set.
        sigs[0] = pqSig;
        sigs[1] = pqPair;
        // hdr = 0x00 (first byte of pqEpoch = 1): i0 = i1.
        sigs[2] = bytes.concat(abi.encodePacked(vu), GlauxEncoder.pqOpening(EPqOpening(1, ids)), pqPair);
        // A complete valid prefix, then a PqPair: 15,778 bytes that are not one BirthSegment (n = 2).
        bytes memory prefix = pMsgSig(b, 0, 1, vu, HASH);
        sigs[3] = bytes.concat(prefix, pqPair);
        // The two 64-byte CurveSigs are read from the head of the first PqSig; the rest is a tail (n = 0xa5).
        sigs[4] = bytes.concat(abi.encodePacked(vu), curveOpeningOf(b, 0, 1), pqPair);
        uint256 openedEnd = 5 + curveOpeningOf(b, 0, 1).length + 128;

        bytes memory cd = _exec(b.c, 0);
        for (uint256 i = 0; i < sigs.length; i++) {
            _expectDecodeErr(b.acct, 2, "", sigs[i], HASH, errBadEncoding());
            _expectDecodeErr(b.acct, 1, cd, sigs[i], UOH, errBadEncoding());
            _expect1271(b.acct, HASH, sigs[i], W_MAGIC_NO);
            VRun memory r = _validate(b.acct, ENTRYPOINT, 0, _userOp(b.acct, cd, sigs[i]), UOH, MISSING);
            assertEq(r.vd, 1, "validationData");
            assertEq(countWrites(r.diff, b.acct, true), 0, "storage write in validation");
            assertNoLogsFrom(r.logs, b.acct);
            if (i < 3) {
                // The ordinary prefix does not parse: the split fails and validateUserOp returns before the prefund.
                _expectDecodeErr(b.acct, 0, "", sigs[i], 0, errBadEncoding());
                _assertNotPaid(r, b.acct);
            } else {
                _assertPaid(r, b.acct, MISSING);
            }
        }
        _expectDecodeOk(b.acct, 0, "", sigs[3], 0, prefix.length, pqPair.length, 0);
        _expectDecodeOk(b.acct, 0, "", sigs[4], 0, openedEnd, sigs[4].length - openedEnd, 0);
        // Control: the same account accepts the ordinary signature.
        _expect1271(b.acct, HASH, prefix, W_MAGIC_OK);
    }

    function _fill(uint256 len) private pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = 0xa5;
        }
    }

    // ===================================================================== software backend failures (V-18)

    /// @notice V-18 / EM-T (spec §5.2, §7.3): the software P-256 verifier absent, reverting, or answering 31 bytes,
    /// 64 bytes or the word 2. Where address 0x100 is not a P-256 precompile the vote of a P-256 seat cannot be
    /// verified: the decoder reverts BadAuth, isValidSignature answers 0xffffffff and validateUserOp answers 1 with no
    /// write, without revert; with the verifier restored the same bytes are accepted again. Where 0x100 is the
    /// precompile the software verifier is not consulted and the outcome stays positive. Kinds 1 and 2.
    function test_V18_softwareBackendFailures_wrappersNegative() public {
        bytes[5] memory failures =
            [bytes(""), hex"5f5ffd", hex"60015f52601f6001f3", hex"60015f5260405ff3", hex"60025f5260205ff3"];
        bool native = _cP256NativePresent();
        bytes memory soft = P256_SOFT_ADDR.code;
        for (uint8 kind = 1; kind <= 2; kind++) {
            BBirth memory b = _born(3, _k(kind, 3, 4, 0), 0xbe00 + kind);
            uint40 vu = _vu();
            bytes memory m = pMsgSig(b, 0, 1, vu, HASH);
            bytes memory u = pUoSig(b, 0, 1, vu, UOH);
            for (uint256 j = 0; j < failures.length; j++) {
                _expect1271(b.acct, HASH, m, W_MAGIC_OK);
                vm.etch(P256_SOFT_ADDR, failures[j]);
                if (native) {
                    _expect1271(b.acct, HASH, m, W_MAGIC_OK);
                } else {
                    _expectDecodeErr(b.acct, 2, "", m, HASH, errBadAuth());
                    _expect1271(b.acct, HASH, m, W_MAGIC_NO);
                    _expectDecodeErr(b.acct, 1, _exec(b.c, 0), u, UOH, errBadAuth());
                    VRun memory r = _validate(b.acct, ENTRYPOINT, 0, _userOp(b.acct, _exec(b.c, 0), u), UOH, 0);
                    assertEq(r.vd, 1, "validationData with a failing backend");
                    assertEq(countWrites(r.diff, b.acct, true), 0, "storage write in validation");
                }
                vm.etch(P256_SOFT_ADDR, soft);
            }
            _expect1271(b.acct, HASH, m, W_MAGIC_OK);
        }
    }

    // ================================================================================= decoder from any caller

    /// @notice Spec §5.10: decodeValidation is public, authorizes nothing and has no effect, whoever calls it. The
    /// test contract, the EntryPoint, the account itself and a foreign contract get the same three words for a valid
    /// userOp and a valid message, and the same BadAuth for an invalid one, with no write, no log and no transfer.
    function test_decoder_anyCaller_sameResult_noEffects() public {
        BBirth memory b = _born(3, _k(3, 4, 1, 0), 0xdec0);
        vm.deal(b.acct, P_FUNDS);
        uint40 vu = _vu();
        bytes memory userOp = _decodeData(1, _exec(b.c, 0), pUoSig(b, 0, 1, vu, UOH), UOH);
        bytes memory message = _decodeData(2, "", pMsgSig(b, 0, 1, vu, HASH), HASH);
        bytes memory wrong = _decodeData(2, "", pMsgSig(b, 0, 1, vu, keccak256("another message")), HASH);
        address[4] memory callers = [address(this), ENTRYPOINT, b.acct, CALLER];
        for (uint256 i = 0; i < callers.length; i++) {
            _decodeFrom(callers[i], b.acct, userOp, true, abi.encode(_vd(vu), uint256(0), uint256(0)));
            _decodeFrom(callers[i], b.acct, message, true, abi.encode(uint256(1), uint256(0), uint256(0)));
            _decodeFrom(callers[i], b.acct, wrong, false, errBadAuth());
        }
    }

    function _decodeFrom(address from, address acct, bytes memory data, bool wantOk, bytes memory want) private {
        uint256[4] memory before = snapshotSlots(acct);
        uint256 balance = acct.balance;
        vm.recordLogs();
        startDiff();
        vm.prank(from);
        (bool ok, bytes memory ret) = acct.call(data);
        Vm.AccountAccess[] memory a = stopDiff();
        assertNoLogs(vm.getRecordedLogs());
        assertEq(countWrites(a, acct, true), 0, "decodeValidation wrote to the account storage");
        _assertNoValueSent(a);
        assertSlotsUnchanged(acct, before);
        assertEq(acct.balance, balance, "account balance");
        assertEq(ok, wantOk, "decodeValidation outcome");
        assertEq(ret, want, "decodeValidation data");
    }

    // ============================================================================ arbitrary and mutated input

    /// @notice Spec §7.3: with STATICCALL or with a CALL of value zero the wrapper never reverts, whatever the
    /// signature bytes, in every state: born, born with LOCK, born with MODE_PQ, clone at state zero. Arbitrary bytes
    /// are never a valid signature: the answer is 0xffffffff, with no write, no log and no transfer.
    function testFuzz_EIP1271_arbitrarySignature_neverReverts(bytes32 hash, bytes memory sig, uint8 which) public {
        address acct;
        if (which % 4 == 3) {
            (acct,) = freshClone();
        } else {
            acct = _born(3, _k(3, 4, 3, 0), 0xf021).acct;
            if (which % 4 == 1) orState(acct, LOCK);
            if (which % 4 == 2) orState(acct, MODE_PQ);
        }
        _expect1271(acct, hash, sig, W_MAGIC_NO);
    }

    /// @notice The same property on structured input: a valid signature cut at a random length, extended by a random
    /// tail, or with one random byte changed, answers 0xffffffff without revert.
    function testFuzz_EIP1271_mutatedValidSignature_neverRevertsNeverAccepts(uint256 seed, bytes memory tail) public {
        BBirth memory b = _born(3, _k(3, 4, 3, 0), 0xf022);
        bytes memory sig = pMsgSig(b, uint8(seed % 2), 2, _vu(), HASH);
        vm.assume(tail.length != 0);
        _expect1271(b.acct, HASH, sig, W_MAGIC_OK);
        uint256 at = (seed >> 8) % sig.length;
        _expect1271(b.acct, HASH, _cut(sig, at), W_MAGIC_NO);
        uint8 delta = uint8(1 + ((seed >> 40) % 255));
        _expect1271(b.acct, HASH, GlauxEncoder.withByte(sig, at, uint8(sig[at]) ^ delta), W_MAGIC_NO);
        _expect1271(b.acct, HASH, bytes.concat(sig, tail), W_MAGIC_NO);
    }

    /// @notice byte mutation through the wrapper: one bit changed in each byte of a valid signature, one byte at a time:
    /// validUntil, hdr, the revealed keys, the opaque slot hash, X and both CurveSigs (a WebAuthn envelope and an
    /// EIP-712 signature here). Every byte is bound by the grammar, the commitment or a vote: always 0xffffffff.
    function test_EMT_1271_everyByteChanged_no() public {
        BBirth memory b = _born(3, _k(2, 4, 3, 0), 0xf13);
        bytes memory sig = pMsgSig(b, 0, 1, _vu(), HASH);
        _expect1271(b.acct, HASH, sig, W_MAGIC_OK);
        for (uint256 i = 0; i < sig.length; i++) {
            bytes memory bad = GlauxEncoder.withByte(sig, i, uint8(sig[i]) ^ 1);
            (bool ok, bytes memory ret) = b.acct.staticcall(abi.encodeCall(IGlauxAccount.isValidSignature, (HASH, bad)));
            assertTrue(ok, string.concat("isValidSignature reverted, byte ", vm.toString(i)));
            assertEq(ret, abi.encode(W_MAGIC_NO), string.concat("result, byte ", vm.toString(i)));
        }
    }

    // ==================================================================================== calls with value

    /// @notice Under spec §5.10 and §7.3, both the nonpayable signature check and the decoder view reject
    /// positive value with empty data before execution. The same calls at zero value keep their own outcome.
    function test_F21_viewsWithValue_revertEmpty_everyStateAndMode() public {
        BBirth memory b = _born(3, _k(3, 4, 1, 0), 0xf21);
        uint40 vu = _vu();
        bytes memory msgSig = pMsgSig(b, 0, 1, vu, HASH);
        bytes memory uoSig = pUoSig(b, 0, 1, vu, UOH);
        bytes[6] memory datas;
        datas[0] = abi.encodeCall(IGlauxAccount.isValidSignature, (HASH, msgSig));
        datas[1] = abi.encodeCall(IGlauxAccount.isValidSignature, (HASH, W_WITNESS));
        datas[2] = _decodeData(0, "", uoSig, 0);
        datas[3] = _decodeData(1, _exec(b.c, 0), uoSig, UOH);
        datas[4] = _decodeData(2, "", msgSig, HASH);
        datas[5] = _decodeData(3, "", msgSig, HASH);
        (address unborn,) = freshClone();
        uint256 st0 = stateOf(b.acct);
        uint256[3] memory states = [st0, st0 | LOCK, st0 | MODE_PQ];
        for (uint256 i = 0; i < datas.length; i++) {
            for (uint256 s = 0; s < states.length; s++) {
                vm.store(b.acct, bytes32(STATE_SLOT), bytes32(states[s]));
                uint256[4] memory before = snapshotSlots(b.acct);
                expectRevertExactKeepsBalances(b.acct, 1 wei, datas[i], "");
                assertSlotsUnchanged(b.acct, before);
            }
            vm.store(b.acct, bytes32(STATE_SLOT), bytes32(st0));
            expectRevertExactKeepsBalances(unborn, 1 wei, datas[i], "");
            assertEq(stateOf(unborn), 0, "zero-state clone written");
        }
        // Value zero: the semantics of each call.
        _expect1271(b.acct, HASH, msgSig, W_MAGIC_OK);
        _expectDecodeOk(b.acct, 1, _exec(b.c, 0), uoSig, UOH, _vd(vu), 0, 0);
        _expectDecodeOk(b.acct, 2, "", msgSig, HASH, 1, 0, 0);
        _expectDecodeErr(b.acct, 3, "", msgSig, HASH, errBadEncoding());
    }

    // ============================================================================================ ABI dispatch

    /// @notice Spec §7.3 (outside the wrapper domain): ABI calldata of isValidSignature whose offset or length points
    /// beyond calldatasize is refused by the dispatcher, under CALL and under STATICCALL, with no effect; the revert
    /// is not one of the errors of the account. Offset and length are mutated separately.
    function test_dispatch_1271_offsetOrLengthBeyondCalldata_reverts() public {
        BBirth memory b = _born(3, _k(3, 4, 1, 0), 0xab1);
        bytes memory sig = pMsgSig(b, 0, 1, _vu(), HASH);
        // Control: the hand-built encoding with the canonical offset and length is accepted.
        _raw1271(b.acct, _abi1271(0x40, sig.length, sig), W_MAGIC_OK);
        uint256 size = 4 + 96 + sig.length;
        uint256[5] memory offsets = [size - 4, size - 4 - 31, uint256(1) << 64, uint256(1) << 255, type(uint256).max];
        for (uint256 i = 0; i < offsets.length; i++) {
            _dispatchRefuses(b.acct, _abi1271(offsets[i], sig.length, sig));
        }
        uint256[4] memory lengths = [sig.length + 1, sig.length + 32, uint256(1) << 64, type(uint256).max];
        for (uint256 i = 0; i < lengths.length; i++) {
            _dispatchRefuses(b.acct, _abi1271(0x40, lengths[i], sig));
        }
        // Calldata cut inside the signature bytes, inside the length word, inside the offset word, after the selector.
        bytes memory full = _abi1271(0x40, sig.length, sig);
        uint256[4] memory cuts = [full.length - 1, 4 + 64 + 31, 4 + 32 + 31, 4];
        for (uint256 i = 0; i < cuts.length; i++) {
            _dispatchRefuses(b.acct, _cut(full, cuts[i]));
        }
    }

    /// @notice Spec §7.2 ("the arguments must have passed the ABI dispatch"): with ABI-valid calldata the wrapper
    /// gives its own outcome and never reverts, also when the encoding is not the canonical one: no padding, a gap
    /// before the tail, bytes after the tail, a declared length shorter than the signature.
    function test_dispatch_1271_validAbiVariants_wrapperOutcome() public {
        BBirth memory b = _born(3, _k(3, 4, 1, 0), 0xab2);
        bytes memory sig = pMsgSig(b, 0, 1, _vu(), HASH);
        _raw1271(b.acct, _abi1271(0x40, sig.length, sig), W_MAGIC_OK);
        _raw1271(b.acct, bytes.concat(_abi1271(0x40, sig.length, sig), hex"ffffff"), W_MAGIC_OK);
        bytes memory gapped =
            abi.encodePacked(SEL_IS_VALID_SIGNATURE, HASH, uint256(0x60), bytes32(uint256(7)), sig.length, sig);
        _raw1271(b.acct, gapped, W_MAGIC_OK);
        _raw1271(b.acct, _abi1271(0x40, sig.length - 1, sig), W_MAGIC_NO);
        _raw1271(b.acct, _abi1271(0x40, 0, sig), W_MAGIC_NO);
        bytes memory witness = W_WITNESS;
        _raw1271(b.acct, _abi1271(0x40, witness.length, witness), W_MAGIC_NO);
    }

    /// @notice The same boundary for decodeValidation(uint8,bytes,bytes,bytes32) (spec §7.3): each of its two offsets
    /// and each of its two lengths, moved beyond calldatasize alone, is a dispatcher revert and not a codec error.
    function test_dispatch_decode_offsetOrLengthBeyondCalldata_reverts() public {
        BBirth memory b = _born(3, _k(3, 4, 1, 0), 0xab3);
        uint40 vu = _vu();
        DecodeAbi memory good;
        good.sig = pUoSig(b, 0, 1, vu, UOH);
        good.cd = _exec(b.c, 0);
        good.offCd = 0x80;
        good.offSig = 0x80 + 32 + (good.cd.length + 31) / 32 * 32;
        good.cdLen = good.cd.length;
        good.sigLen = good.sig.length;
        // Control: this hand-built encoding is accepted and verifies.
        (bool ok, bytes memory ret) = b.acct.staticcall(_abiDecode(good));
        assertTrue(ok, "control: hand-built decodeValidation calldata");
        assertEq(ret, abi.encode(_vd(vu), uint256(0), uint256(0)), "control: mode 1 result");

        uint256 size = _abiDecode(good).length;
        uint256[5] memory far = [size - 4, size, uint256(1) << 64, uint256(1) << 255, type(uint256).max];
        for (uint256 i = 0; i < far.length; i++) {
            for (uint256 field = 0; field < 4; field++) {
                _dispatchRefuses(b.acct, _abiDecode(_moved(good, field, far[i])));
            }
        }
        // One byte more than the signature tail holds.
        _dispatchRefuses(b.acct, _abiDecode(_moved(good, 3, good.sigLen + 1)));
    }

    struct DecodeAbi {
        uint256 offCd;
        uint256 offSig;
        uint256 cdLen;
        uint256 sigLen;
        bytes cd;
        bytes sig;
    }

    /// @dev A copy of `g` with one of its four words replaced: 0 = callData offset, 1 = signature offset, 2 = callData
    /// length, 3 = signature length.
    function _moved(DecodeAbi memory g, uint256 field, uint256 v) private pure returns (DecodeAbi memory m) {
        m = DecodeAbi(g.offCd, g.offSig, g.cdLen, g.sigLen, g.cd, g.sig);
        if (field == 0) m.offCd = v;
        else if (field == 1) m.offSig = v;
        else if (field == 2) m.cdLen = v;
        else m.sigLen = v;
    }

    function _abi1271(uint256 offset, uint256 len, bytes memory body) private pure returns (bytes memory) {
        return abi.encodePacked(SEL_IS_VALID_SIGNATURE, HASH, offset, len, body);
    }

    /// @dev decodeValidation calldata, mode 1 and digest UOH, with explicit offsets and lengths; callData is padded to
    /// a word, the signature is not (it is the last tail).
    function _abiDecode(DecodeAbi memory g) private pure returns (bytes memory) {
        bytes memory pad = new bytes((g.cd.length + 31) / 32 * 32 - g.cd.length);
        bytes memory head = abi.encodePacked(W_SEL_DECODE, uint256(1), g.offCd, g.offSig, UOH);
        return abi.encodePacked(head, g.cdLen, g.cd, pad, g.sigLen, g.sig);
    }

    /// @dev The call reverts under CALL and under STATICCALL, with data that is not an error of the account; slots
    /// and balance are unchanged.
    function _dispatchRefuses(address acct, bytes memory data) private {
        uint256[4] memory before = snapshotSlots(acct);
        uint256 balance = acct.balance;
        (bool ok, bytes memory ret) = acct.call(data);
        assertFalse(ok, "malformed ABI calldata accepted under CALL");
        assertFalse(isAccountError(ret), "account error instead of a dispatcher revert");
        (ok, ret) = acct.staticcall(data);
        assertFalse(ok, "malformed ABI calldata accepted under STATICCALL");
        assertFalse(isAccountError(ret), "account error instead of a dispatcher revert (static)");
        assertSlotsUnchanged(acct, before);
        assertEq(acct.balance, balance, "account balance");
    }

    function _raw1271(address acct, bytes memory data, bytes4 expected) private view {
        (bool ok, bytes memory ret) = acct.staticcall(data);
        assertTrue(ok, "isValidSignature reverted on ABI-valid calldata");
        assertEq(ret, abi.encode(expected), "isValidSignature result");
    }

    // ================================================================================================ gas (EM-T)

    /// @notice EM-T (spec §7.3): under any gas limit the wrapper has exactly three outcomes: the positive magic, the
    /// negative magic (an inner out-of-gas is caught and normalized when the gas left is enough), or a revert of its
    /// own frame with empty data. It never surfaces an error of the account and never answers anything else. The
    /// ladder goes from more than the full cost down to a few thousand gas; each of the three outcomes must appear.
    function test_EMT_1271_gasLadder_threeOutcomes() public {
        BBirth memory b = _born(3, _k(1, 2, 3, 0), 0x6a5);
        bytes memory data = abi.encodeCall(IGlauxAccount.isValidSignature, (HASH, pMsgSig(b, 0, 1, _vu(), HASH)));
        uint256[4] memory before = snapshotSlots(b.acct);
        uint256 g0 = gasleft();
        (bool ok0, bytes memory ret0) = b.acct.staticcall(data);
        uint256 full = g0 - gasleft();
        assertTrue(ok0, "control: unbounded call");
        assertEq(ret0, abi.encode(W_MAGIC_OK), "control: valid signature");

        uint256 yes;
        uint256 no;
        uint256 frame;
        for (uint256 g = full * 2; g > 3000; g = g * 96 / 100) {
            (bool ok, bytes memory ret) = b.acct.staticcall{gas: g}(data);
            if (!ok) {
                assertEq(ret.length, 0, string.concat("revert data under gas ", vm.toString(g)));
                frame++;
            } else if (keccak256(ret) == keccak256(abi.encode(W_MAGIC_OK))) {
                yes++;
            } else {
                assertEq(ret, abi.encode(W_MAGIC_NO), string.concat("result under gas ", vm.toString(g)));
                no++;
            }
        }
        assertGt(yes, 0, "no gas limit gave the positive magic");
        assertGt(frame, 0, "no gas limit exhausted the wrapper frame");
        assertSlotsUnchanged(b.acct, before);
        if (_cP256NativePresent()) return;
        // Software verification path: some limit leaves the inner call short and the wrapper able to answer.
        assertGt(no, 0, "no gas limit showed an inner failure caught as the negative magic");
        // An inner out-of-gas for certain: the software verifier loops until its gas is gone. Under a limit that
        // leaves the wrapper enough gas, the answer is the negative magic and not a revert.
        vm.etch(P256_SOFT_ADDR, hex"5b600056");
        (bool okLoop, bytes memory retLoop) = b.acct.staticcall{gas: 3_000_000}(data);
        assertTrue(okLoop, "an inner out-of-gas surfaced as a revert of the wrapper");
        assertEq(retLoop, abi.encode(W_MAGIC_NO), "an inner out-of-gas was not normalized");
    }
}
