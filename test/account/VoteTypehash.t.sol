// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {VoteOp, openingVote, voteFor, voteStructHash} from "../lib/Vote.sol";
import {GlauxEncoder, EUpdate, ESig, ECert, EPqOpening, EPqSig} from "../lib/GlauxEncoder.sol";
import {GlauxWrapperKit, BBirth, BKey} from "./GlauxDecode.t.sol";
import {
    CurveFixture,
    Acct,
    SpendOp,
    ConfigOp,
    AccountSnap,
    CurveOps,
    CurveModel,
    CurveRef,
    AccountSpec
} from "../spend/CurveFixture.sol";
import {
    BindingSlhVerifierDouble,
    InitReserveFixture,
    ReserveOps,
    ReserveOp,
    ReserveRef
} from "../config/InitReserveFixture.sol";
import {CurveSigner} from "../spend/CurveSigner.sol";
import {MigraKit, MigraWorld} from "../migra/MigraKit.sol";
import {VOTE_TYPEHASH} from "../../src/lib/GlauxConstants.sol";
import "../../src/lib/GlauxConstants.sol" as G;

contract VoteWrapperTest is GlauxWrapperKit {
    function test_messageSameKeyMovesBetweenSeats() public {
        BBirth memory b = _born(4, _k(1, 2, 3, 4), 77);
        uint40 vu = _vu();
        bytes32 hash = keccak256("message");
        VoteOp memory t = messageVote(b.acct, block.chainid, hash, vu);
        bytes memory oldVote = signVote(b, 0, t);
        bytes memory companion = signVote(b, 3, t);
        _expect1271(b.acct, hash, abi.encodePacked(vu, curveOpeningOf(b, 0, 3), oldVote, companion), W_MAGIC_OK);
        BKey memory oldKey = b.keys[0];
        b.keys[0] = b.keys[2];
        b.keys[2] = oldKey;
        b.h.slotHashes[0] = slotHashOf(b.keys[0]);
        b.h.slotHashes[2] = slotHashOf(b.keys[2]);
        b.c = commitmentOf(b.h);
        vm.store(b.acct, bytes32(STATE_SLOT), bytes32(withCommitment(stateOf(b.acct) | ROTATED, b.c)));
        bytes memory prefix = abi.encodePacked(vu, curveOpeningOf(b, 2, 3));
        _expect1271(b.acct, hash, bytes.concat(prefix, oldVote, companion), W_MAGIC_NO);
        _expect1271(b.acct, hash, bytes.concat(prefix, signVote(b, 2, t), companion), W_MAGIC_OK);
    }

    function test_userOpAtEntryPoint() public {
        BBirth memory b = _born(4, _k(1, 2, 3, 4), 99);
        uint40 vu = _vu();
        bytes32 hash = keccak256("user operation");
        bytes memory sig = _uoSig(b, 1, 3, vu, hash);
        assertEq(_validate(b.acct, ENTRYPOINT, 0, _userOp(b.acct, _exec(b.c, 0), sig), hash, 0).vd, _vd(vu));
        VoteOp memory t = userOpVote(b.acct, hash, vu);
        sig = abi.encodePacked(vu, curveOpeningOf(b, 1, 3), signCurve(b.keys[1], b.acct, t.digest), signVote(b, 3, t));
        assertEq(_validate(b.acct, ENTRYPOINT, 0, _userOp(b.acct, _exec(b.c, 0), sig), hash, 0).vd, 1);
    }
}

contract VoteAuthorizationTest is InitReserveFixture {
    function _rejectVote(address account, bytes memory wire) private {
        AccountSnap memory before = _snap(account);
        _expectRevert(account, 0, wire, errBadAuth());
        _assertUnchanged(account, before);
    }

    function test_spendSwappedSeatIndices() public {
        Acct memory a = _account4("swapped indices", 1, 2, 3, 4);
        for (uint8 pos; pos < 2; ++pos) {
            SpendOp memory op = _spendOp(a, 1, 3, CurveOps.noCalls());
            uint8 i = pos == 0 ? 1 : 3;
            // The seat signs its own vote under the voter index of the other seat (kind 2 at 1, kind 4 at 3).
            ESig memory sig =
                CurveSigner.signVote(a.kinds[i], a.sks[i], a.addr, spendVote(a.addr, op), 4 - i, a.slotHashes[i]);
            if (pos == 0) op.sig0 = sig;
            else op.sig1 = sig;
            _rejectVote(a.addr, _spendCalldata(op));
        }
        SpendOp memory good = _spendOp(a, 1, 3, CurveOps.noCalls());
        bytes memory wire = _spendCalldata(good);
        _expectRevert(a.addr, 0, GlauxEncoder.withByte(wire, 9, 0x17), errBadEncoding());
        _recordLogs();
        _callOk(a.addr, 0, wire);
        _expectExecuted(a.addr, good.digest);
    }

    function test_removeBindsHashAndAccountWrapper() public {
        Acct memory a = _account4("remove", 1, 2, 3, 4);
        ConfigOp memory op = _removeOp(a, 1, 3, "remove salt");
        bytes32 inner = keccak256(abi.encode(VOTE_TYPEHASH, op.digest, uint8(1), a.slotHashes[1]));
        bytes32[4] memory wrong = [
            voteFor(a.addr, op.digest, 1, a.slotHashes[3]),
            voteFor(a.addr, op.digest, 1, keccak256(a.keys[1])),
            inner,
            voteFor(CHECKS, op.digest, 1, a.slotHashes[1])
        ];
        bytes memory control = _configCalldata(op);
        for (uint256 i; i < wrong.length; ++i) {
            op.u.sig0 = CurveSigner.sign(a.kinds[1], a.sks[1], a.addr, wrong[i]);
            _rejectVote(a.addr, _configCalldata(op));
        }
        _callOk(a.addr, 0, control);
    }

    function test_candidateAndCurrentVoterRoles() public {
        for (uint256 i; i < 2; ++i) {
            Acct memory a = _account3(bytes32(i + 1), 1, 2, 3);
            ConfigOp memory op = i == 0 ? _addOp(a, 0, 2, 4, 91, "add") : _replaceOp(a, 0, 2, 0, 4, 91, "replace");
            bytes memory control = _configCalldata(op);
            ESig memory pop = op.u.newSig;
            // The kind 4 candidate signs a readable seat vote at its index instead of the possession struct.
            op.u.newSig =
                CurveSigner.signVote(op.u.newKind, op.newSk, a.addr, configVote(a.addr, op), op.u.index, op.subject);
            _rejectVote(a.addr, _configCalldata(op));
            op.u.newSig = pop;
            // The current voter of slot 0 signs the candidate possession message instead of its seat vote.
            op.u.sig0 = signCandidate(a.addr, op, a.kinds[0], a.sks[0]);
            _rejectVote(a.addr, _configCalldata(op));
            _callOk(a.addr, 0, control);
        }
    }

    function test_reserveProofBindsBaseConfig() public {
        bytes32[4] memory empty;
        Acct memory a = _reserveAccount("reserve", 4, 0, 0, empty);
        ReserveOp memory op = _reserveOp(a, 1, 3, 1, "new reserve key");
        _appliesReserve(a.addr, op, 0);
        uint8 i = op.proofs[0].index;
        bytes32 vote = openingVote(a.addr, op.digest, op.u.opening, 0);
        op.proofs[0] = ReserveOps.proof(a.addr, vote, op.u.pqRoot, op.newRoot, i, op.newKeyIds[i], op.proofs[0].pk);
        vm.expectCall(SLH_VERIFIER, abi.encodePacked(BindingSlhVerifierDouble.verifyPure.selector), 2);
        _rejectsReserveOp(a.addr, op, errBadAuth());
    }

    function test_batchSecondBlockUsesNewVoter() public {
        Acct memory a = _account4("batch", 1, 2, 3, 4);
        ConfigOp memory first = _replaceOp(a, 1, 3, 1, 3, 91, "first");
        ConfigOp memory second = CurveOps.remove(first.next, 1, 3, "second", first.updateNonce);
        EUpdate[] memory blocks = new EUpdate[](2);
        blocks[0] = first.u;
        blocks[1] = second.u;
        SpendOp memory sp = _spendOp(second.next, 0, 2, CurveOps.noCalls());
        bytes memory body = GlauxEncoder.spendBody(sp.validUntil, sp.opening, sp.sig0, sp.sig1, sp.calls);
        bytes memory control = GlauxEncoder.opUpdateSpend(blocks, body);
        // The new key of slot 1 signs the second block's vote under the slot hash that slot 1 held before the batch.
        blocks[1].sig0 = CurveSigner.signVote(3, 91, a.addr, configVote(a.addr, second), 1, a.slotHashes[1]);
        AccountSnap memory before = _snap(a.addr);
        _expectRevert(a.addr, 0, GlauxEncoder.opUpdateSpend(blocks, body), errBadAuth());
        _assertUnchanged(a.addr, before);
        _recordLogs();
        _callOk(a.addr, 0, control);
        _assertExecutedLog(_accountLogs(a.addr)[3], sp.digest);
        assertEq(_updateNonce(a.addr), second.updateNonce);
        assertEq(_nonce(a.addr), sp.nonce + 1);
    }
}

contract VoteMigraTest is MigraKit {
    /// @dev v0.6.0: the MIGRA vote is the wrapped GlauxMigra(pqRoot, module, moduleCodeHash, initPolicyHash) struct, and
    /// the module triple takes 84 bytes on the wire (initPolicyHash = 0 in the default encoder overloads).
    /// The birth keeps its real possession proofs. The recorded SLH-DSA signatures of the MIGRA vector file were made
    /// over the three-field digest of v0.5.x and cannot be re-made without the Python oracle, so the MIGRA pair is
    /// checked by the declared binding double: a leg is accepted only if it binds the exact (pk, digest) of the
    /// four-field MIGRA of this account. Real-signature coverage returns once gen_migra_vectors.py is rerun.
    function test_migraAcceptsOriginalSlhPair() public {
        installEntry();
        installRealSlhVerifier();
        MigraWorld memory w = loadWorld();
        born(w);
        vm.etch(SLH_VERIFIER_ADDR, address(new BindingSlhVerifierDouble()).code);
        uint256[4] memory before = snapshotSlots(w.b.acct);
        bytes32 d = wrapFor(
            w.b.acct, keccak256(abi.encode(G.MIGRA_TYPEHASH, w.root0, address(0), bytes32(0), bytes32(0)))
        );
        bytes memory wire = GlauxEncoder.opMigra(
            new ECert[](0),
            EPqOpening(1, w.ids0),
            address(0),
            bytes32(0),
            EPqSig(0, w.pk0, ReserveRef.bindingTag(w.pk0, d)),
            EPqSig(2, w.pk2, ReserveRef.bindingTag(w.pk2, d))
        );
        // A pair bound to the old three-field digest is refused.
        bytes32 stale = wrapFor(w.b.acct, keccak256(abi.encode(G.MIGRA_TYPEHASH, w.root0, address(0), bytes32(0))));
        bytes memory staleWire = GlauxEncoder.opMigra(
            new ECert[](0),
            EPqOpening(1, w.ids0),
            address(0),
            bytes32(0),
            EPqSig(0, w.pk0, ReserveRef.bindingTag(w.pk0, stale)),
            EPqSig(2, w.pk2, ReserveRef.bindingTag(w.pk2, stale))
        );
        (bool refused,) = w.b.acct.call(staleWire);
        assertFalse(refused, "a pair signed over the three-field digest was accepted");
        assertSlotsUnchanged(w.b.acct, before);
        vm.expectCall(SLH_VERIFIER_ADDR, "", 2);
        (bool ok,) = w.b.acct.call(wire);
        assertTrue(ok);
        assertMigrated(w.b.acct, before, w.root0, address(0), 0, "MIGRA");
    }
}

contract VoteKnownAnswerTest is CurveFixture {
    address private constant ACCOUNT = address(0xaabb);
    bytes32 private constant BASE = 0x4f903842f6b9d8c2f3ca9e0657757ed1e2ab848ffc961e67dedd36e79653ca3b;

    function test_knownAnswersOnBackendCalls() public {
        for (uint8 kind = 1; kind <= 4; ++kind) {
            _checkVector(kind);
        }
    }

    function _checkVector(uint8 kind) private {
        AccountSpec memory spec = CurveModel.defaultSpec(bytes32(uint256(kind)), 3, [uint8(3), 4, kind, 0]);
        spec.sks[2] = 1;
        Acct memory a = _createAccount(spec);
        vm.etch(ACCOUNT, a.addr.code);
        a.addr = ACCOUNT;
        _setState(ACCOUNT, CurveRef.anchoredState(0, 0, a.c));
        _setPqRoot(ACCOUNT, a.pqRoot);
        SpendOp memory op = _spendOp(a, 0, 2, CurveOps.noCalls());
        assertEq(op.digest, BASE);
        (bytes32 slot, bytes32 inner, bytes32 vote, bytes32 backend) = _vector(kind);
        assertEq(a.slotHashes[2], slot);
        bytes memory words = abi.encode(VOTE_TYPEHASH, BASE, uint8(2), slot);
        assertEq(
            words,
            abi.encodePacked(
                bytes32(0x4a8a28f80b35ca86b34528fe5e1952b42b71474a6d061d1753f340f9fca4f1dc),
                BASE,
                bytes32(uint256(2)),
                slot
            )
        );
        assertEq(words.length, 128);
        assertEq(keccak256(words), inner);
        bytes memory outer = abi.encodePacked(hex"1900", ACCOUNT, inner);
        assertEq(outer.length, 54);
        assertEq(keccak256(outer), vote);
        assertEq(voteFor(ACCOUNT, BASE, 2, slot), vote);
        assertTrue(voteFor(ACCOUNT, BASE, 3, slot) != vote);
        assertTrue(voteFor(ACCOUNT, BASE, 2, slot ^ bytes32(uint256(1))) != vote);
        assertTrue(voteFor(address(0xaabc), BASE, 2, slot) != vote);
        if (kind == CurveSigner.KIND_SECP256K1_EIP712) {
            // Kind 4 recovers on the readable EIP-712 vote, not on the wrapped vote above.
            VoteOp memory t = CurveOps.spendVote(ACCOUNT, op);
            assertEq(t.digest, BASE);
            backend = CurveSigner.typedDigest(ACCOUNT, voteStructHash(t, 2, slot));
            assertTrue(backend != vote);
        }
        vm.expectCall(kind <= 2 ? address(0x100) : address(1), abi.encode(backend));
        _callOk(ACCOUNT, 0, _spendCalldata(op));
    }

    // Fixed scalar-one public keys. Hashes are calculated independently from the ABI words. The kind 4 backend word is
    // zero here: its readable EIP-712 vote message is derived in `_checkVector`.
    function _vector(uint8 kind) private pure returns (bytes32 slot, bytes32 inner, bytes32 vote, bytes32 backend) {
        if (kind == 1) {
            return (
                0xca9e6abecccc7dff89d812801c463022fa25756b5edcad6247ecfa05b103e8bb,
                0xb1c1e7cde350e856d400eba9f993639e1bf1811d3648e0a2e3c1dec1528956cf,
                0xbafe248f09dc52451fb5126323f879e67a91b2cab93587f3ae881f01657621af,
                0xbafe248f09dc52451fb5126323f879e67a91b2cab93587f3ae881f01657621af
            );
        }
        if (kind == 2) {
            return (
                0xd6c0fdccbac4d0467faec571c29111788c19d146ef0a36803856dc4a88fe834d,
                0xd66fa27214bf0db1a1b5628a0f2296d55780c5ed7a77312761834246221cd351,
                0xf3fef4cccb63d55323487fb95781162539077abee57e811907314ea3c7b05746,
                0x432dfebd17c1bd139eea9de5d1cbd541cf700df5dba9f9632d6f197466eab924
            );
        }
        if (kind == 3) {
            return (
                0xdd7ed3ff0a5be7bb7100da62f6cd90a1323b97b6beb584df3926c16ce6d5d5ff,
                0x8f147cfba62cc048098cd560167970a8b8942a5ad0158365c97402daae8e5ef4,
                0x4c60097feb0c64d158de5679a002a13c179e640657ac45511fc67c4213063e9f,
                0x4c60097feb0c64d158de5679a002a13c179e640657ac45511fc67c4213063e9f
            );
        }
        return (
            0xb5192e85cc01424dc154e21da4d01e50ec84a072fffc17b44f40d4193be53f11,
            0x2d8517eca443130f13264d993606ccdfaaa1ac6c60ef140b22d16e839b222bfc,
            0x0f232c19e5f845a47c43e9d72d8577a50965c1e1ab72987f2c56cb3f395c326a,
            bytes32(0)
        );
    }
}
