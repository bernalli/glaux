// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {BKey, BBirth} from "../base/BirthKit.sol";
import {VoteOp, voteStructHash, reserveVoteOp} from "../lib/Vote.sol";
import {GlauxEncoder, GlauxRef, ECall, ECert, EPqOpening, EPqSig} from "../lib/GlauxEncoder.sol";
import {ReserveRef, BindingSlhVerifierDouble} from "../config/InitReserveFixture.sol";
import {CurveMath, WCurve} from "./CurveMath.sol";
import {GlauxWrapperKit} from "./GlauxDecode.t.sol";

/// @notice A CALL target that records who called it, with which value, and the state word of the caller at that
/// moment. A lot that must stop before its first CALL leaves no record; a lot that runs shows whether the caller held
/// LOCK and which nonce it had while the CALL ran.
/// @dev The state word is read with the load cheatcode, so the record does not depend on any view of the account.
contract PortsProbe {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 private constant STATE_SLOT = uint256(keccak256("glaux.account.state")) - 1;

    struct Hit {
        address caller;
        uint256 value;
        uint256 callerState;
        bytes4 tag;
    }

    Hit[] private _hits;

    fallback() external payable {
        bytes4 tag = msg.data.length >= 4 ? bytes4(msg.data) : bytes4(0);
        _hits.push(Hit(msg.sender, msg.value, uint256(VM.load(msg.sender, bytes32(STATE_SLOT))), tag));
    }

    function count() external view returns (uint256) {
        return _hits.length;
    }

    function hit(uint256 i) external view returns (Hit memory) {
        return _hits[i];
    }
}

/// @notice A CALL target that calls `target` back with `data`, optionally as another sender (prank cheatcode), and
/// keeps the outcome. With `propagate` it re-raises a failure with the same bytes; without, it returns normally.
contract PortsReenter {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 public runs;
    bool public lastOk;
    bytes public lastRet;

    function reenter(address target, bytes calldata data, address pranked, bool propagate) external payable {
        if (pranked != address(0)) VM.prank(pranked);
        (bool ok, bytes memory ret) = target.call(data);
        runs++;
        lastOk = ok;
        lastRet = ret;
        if (!ok && propagate) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
    }
}

/// @notice A declared fixture, not a path of the account: when called, it turns MODE_PQ on in the state word of its
/// caller with the store cheatcode. It stands for "a migration was applied earlier in this bundle" on a build whose
/// migration port is not active, so that the recheck of the following operation can be observed alone.
contract PortsForceModePq {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 private constant STATE_SLOT = uint256(keccak256("glaux.account.state")) - 1;
    uint256 private constant MODE_PQ = 1 << 56;

    fallback() external payable {
        uint256 st = uint256(VM.load(msg.sender, bytes32(STATE_SLOT)));
        VM.store(msg.sender, bytes32(STATE_SLOT), bytes32(st | MODE_PQ));
    }
}

/// @notice Shared kit of the economic port tests (ERC-1271, the validation decoder, validateUserOp, execute4337 and
/// bundles through the EntryPoint v0.7 runtime at its canonical address, one world, zero fees).
/// @dev Blind tests: every expected value comes from the spec text. The account is reached through raw calls only.
///
/// Curve votes. Spec §5.7 gives each current curve voter its own message,
/// `vote_A(d_F, i, h) = wrap_A(keccak256(abi.encode(VOTE_TYPEHASH, d_F, uint8(i), bytes32(h))))`, where d_F is the
/// base digest of the family, i the absolute index of the voter in the opening and h its slot hash in the pre-state.
/// Every curve vote of these tests is produced by `voteMessage` below, and PER_SLOT_VOTE is the single switch between
/// that scheme and the scheme in which both voters sign the base digest d_F itself. Tests that assert the per-seat
/// scheme as such call `slotVote` directly: they do not depend on the switch.
///
/// ERC-7562. No test here states that a userOp is admissible to the canonical mempool. Under the default profile
/// address 0x100 has no code, so a P-256 or WebAuthn vote is verified by the software verifier after two STATICCALLs to
/// an address without code; a green result of such a case is an EVM-branch result only.
abstract contract EconomicPortsKit is GlauxWrapperKit {
    /// @dev The single switch of the vote scheme: true = the per-seat vote of spec §5.7, false = both voters sign the
    /// base digest of the family.
    bool internal constant PER_SLOT_VOTE = true;

    /// @dev Spec §5.7.
    bytes32 internal constant VOTE_TYPEHASH =
        keccak256("GlauxVote(bytes32 operationDigest,uint8 voterIndex,bytes32 voterSlotHash)");
    bytes32 internal constant P_MIGRA_TYPEHASH =
        keccak256("GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)");

    /// @dev Spec §7.10.
    bytes32 internal constant P_KEY_CHANGED_TOPIC = keccak256("KeyChanged(uint16,uint8,uint8,bytes32,bytes32)");
    bytes32 internal constant P_PQ_CHANGED_TOPIC = keccak256("PqChanged(uint32,bytes32[4])");
    bytes32 internal constant P_MIGRATED_TOPIC = keccak256("Migrated(address,bytes32,bytes32)");

    /// @dev EntryPoint v0.7 events.
    bytes32 internal constant P_USEROP_EVENT =
        keccak256("UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)");
    bytes32 internal constant P_REVERT_REASON_EVENT =
        keccak256("UserOperationRevertReason(bytes32,address,uint256,bytes)");
    bytes32 internal constant P_BEFORE_EXECUTION_EVENT = keccak256("BeforeExecution()");

    uint8 internal constant P_REPLACE = 1;
    uint8 internal constant P_ADD = 2;
    uint8 internal constant P_REMOVE = 3;
    uint8 internal constant P_INIT_RESERVE = 4;

    /// @dev Gas limits of the bundle operations. Fees are zero, so no prefund is due (missing = 0).
    uint128 internal constant P_VERIFICATION_GAS = 3_000_000;
    uint128 internal constant P_CALL_GAS = 8_000_000;
    /// @dev Signed budgets of the CALLs of a lot (spec §5.6, minCallGas): a plain transfer, a probe record, and a
    /// call of the account to itself that carries a whole compact operation.
    uint32 internal constant P_GAS_TRANSFER = 25_000;
    uint32 internal constant P_GAS_PROBE = 300_000;
    uint32 internal constant P_GAS_SELF = 2_500_000;

    uint256 internal constant P_FUNDS = 10 ether;
    bytes4 internal constant P_TAG_A = 0xa0000001;
    bytes4 internal constant P_TAG_B = 0xb0000002;
    bytes4 internal constant P_TAG_C = 0xc0000003;

    PortsProbe internal probe;
    PortsReenter internal reenterer;
    PortsForceModePq internal forcePq;

    function setUp() public virtual override {
        super.setUp();
        probe = new PortsProbe();
        reenterer = new PortsReenter();
        forcePq = new PortsForceModePq();
        vm.label(address(probe), "PortsProbe");
        vm.label(address(reenterer), "PortsReenter");
        vm.label(address(forcePq), "PortsForceModePq");
    }

    // =============================================================================================== curve votes

    /// @notice The per-seat vote of spec §5.7 for the base digest `base`, voter index `index` and voter slot hash `h`.
    function slotVote(address acct, bytes32 base, uint8 index, bytes32 h) internal pure returns (bytes32) {
        return wrapFor(acct, keccak256(abi.encode(VOTE_TYPEHASH, base, index, h)));
    }

    /// @notice The message a current curve voter signs in these tests: the single switch point of the vote scheme.
    function voteMessage(address acct, bytes32 base, uint8 index, bytes32 h) internal pure returns (bytes32) {
        if (PER_SLOT_VOTE) return slotVote(acct, base, index, h);
        return base;
    }

    /// @notice CurveSig of seat `i` of `b` on its vote for `t`, under the scheme selected by PER_SLOT_VOTE.
    function castVote(BBirth memory b, uint8 i, VoteOp memory t) internal pure returns (bytes memory) {
        if (b.keys[i].kind == 4) {
            return signCurve(b.keys[i], b.acct, voteStructHash(t, i, b.h.slotHashes[i]));
        }
        return signCurve(b.keys[i], b.acct, voteMessage(b.acct, t.digest, i, b.h.slotHashes[i]));
    }

    /// @notice CurveSig of seat `i` of `b` on its per-seat vote of spec §5.7, whatever the switch.
    function castSlotVote(BBirth memory b, uint8 i, VoteOp memory t) internal pure returns (bytes memory) {
        if (b.keys[i].kind == 4) {
            return signCurve(b.keys[i], b.acct, voteStructHash(t, i, b.h.slotHashes[i]));
        }
        return signCurve(b.keys[i], b.acct, slotVote(b.acct, t.digest, i, b.h.slotHashes[i]));
    }

    /// @notice validUntil || CurveOpening(i0, i1) || vote(i0) || vote(i1), under the selected scheme.
    function votedPrefix(BBirth memory b, uint8 i0, uint8 i1, uint40 vu, VoteOp memory t)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(vu, curveOpeningOf(b, i0, i1), castVote(b, i0, t), castVote(b, i1, t));
    }

    /// @notice The same prefix with the per-seat votes of spec §5.7, whatever the switch.
    function slotVotedPrefix(BBirth memory b, uint8 i0, uint8 i1, uint40 vu, VoteOp memory t)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(vu, curveOpeningOf(b, i0, i1), castSlotVote(b, i0, t), castSlotVote(b, i1, t));
    }

    /// @notice validUntil || CurveOpening(i0, i1) || s0 || s1 with the two CurveSigs given.
    function rawPrefix(BBirth memory b, uint8 i0, uint8 i1, uint40 vu, bytes memory s0, bytes memory s1)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(vu, curveOpeningOf(b, i0, i1), s0, s1);
    }

    /// @dev Base digest of the ERC-1271 family on this chain (spec §5.7).
    function msgBase(address acct, bytes32 hash, uint40 vu) internal view returns (bytes32) {
        return messageDigest(acct, block.chainid, hash, vu);
    }

    /// @notice An ERC-1271 signature of `hash`, under the selected vote scheme.
    function pMsgSig(BBirth memory b, uint8 i0, uint8 i1, uint40 vu, bytes32 hash)
        internal
        view
        returns (bytes memory)
    {
        return votedPrefix(b, i0, i1, vu, messageVote(b.acct, block.chainid, hash, vu));
    }

    /// @notice The ordinary prefix of a userOp signature for `uoh`, under the selected vote scheme.
    function pUoSig(BBirth memory b, uint8 i0, uint8 i1, uint40 vu, bytes32 uoh) internal pure returns (bytes memory) {
        return votedPrefix(b, i0, i1, vu, userOpVote(b.acct, uoh, vu));
    }

    // ================================================================================== independent vote oracle

    /// @notice The 32 bytes that the curve of `k.kind` verifies for `v` (spec §5.2): the vote itself for kinds 1 and
    /// 3, sha256(authenticatorData || sha256(clientDataJSON)) for kind 2, the EIP-712 typed digest of the struct hash
    /// `v` for kind 4. `curveSig` is read for the WebAuthn envelope only.
    function effectiveMessage(BKey memory k, address acct, bytes32 v, bytes memory curveSig)
        internal
        pure
        returns (bytes32)
    {
        if (k.kind == 1 || k.kind == 3) return v;
        if (k.kind == 4) return typedDigest(acct, v);
        uint256 adLen = uint8(curveSig[0]);
        uint256 cfLen = (uint256(uint8(curveSig[1 + adLen])) << 8) | uint8(curveSig[2 + adLen]);
        bytes memory ad = pSlice(curveSig, 1, adLen);
        bytes memory fields = pSlice(curveSig, 3 + adLen, cfLen);
        return sha256(abi.encodePacked(ad, sha256(GlauxRef.clientDataJSON(v, fields))));
    }

    /// @notice Verdict of a verifier that shares nothing with the account: textbook ECDSA on P-256 for kinds 1 and
    /// 2, ecrecover with the EIP-2098 and low-s rules for kinds 3 and 4, on the 32 bytes `e`.
    function isolatedVerify(BKey memory k, bytes32 e, bytes memory curveSig) internal pure returns (bool) {
        bytes32 r = _word(curveSig, curveSig.length - 64);
        bytes32 s = _word(curveSig, curveSig.length - 32);
        if (k.kind <= 2) {
            (uint256 qx, uint256 qy) = abi.decode(k.key, (uint256, uint256));
            return CurveMath.verify(CurveMath.secp256r1(), uint256(e), uint256(r), uint256(s), qx, qy);
        }
        uint256 sv = uint256(s) & (type(uint256).max >> 1);
        if (uint256(r) == 0 || uint256(r) >= SECP256K1_N || sv == 0 || sv > SECP256K1_HALF_N) return false;
        address rec = ecrecover(e, uint8(27 + (uint256(s) >> 255)), r, bytes32(sv));
        return rec != address(0) && rec == address(bytes20(k.key));
    }

    /// @notice The oracle of one vote: the per-seat vote of spec §5.7 from `t`, index and slot hash, the effective
    /// message of the kind, and the isolated verdict of `curveSig` on it under the key of seat `i`.
    function oracleAcceptsSlotVote(BBirth memory b, uint8 i, VoteOp memory t, bytes memory curveSig)
        internal
        pure
        returns (bool)
    {
        bytes32 h = GlauxRef.slotHash(b.keys[i].kind, b.keys[i].key);
        bytes32 v = b.keys[i].kind == 4 ? voteStructHash(t, i, h) : slotVote(b.acct, t.digest, i, h);
        return isolatedVerify(b.keys[i], effectiveMessage(b.keys[i], b.acct, v, curveSig), curveSig);
    }

    function pSlice(bytes memory src, uint256 from, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = src[from + i];
        }
    }

    /// @dev A copy of `curveSig` with its last word (s, or vs) replaced.
    function pWithLastWord(bytes memory curveSig, bytes32 w) internal pure returns (bytes memory out) {
        out = bytes.concat(curveSig);
        uint256 at = out.length - 32;
        assembly ("memory-safe") {
            mstore(add(add(out, 32), at), w)
        }
    }

    // ============================================================================================ account model

    /// @dev A deep copy: the model of the account after a change must not alias the model before it.
    function cloneModel(BBirth memory b) internal pure returns (BBirth memory o) {
        o.n = b.n;
        o.h.n = b.h.n;
        o.h.pqEpoch = b.h.pqEpoch;
        o.h.salt = b.h.salt;
        o.c = b.c;
        o.acct = b.acct;
        o.segment = b.segment;
        for (uint256 j = 0; j < 4; j++) {
            o.keys[j] = BKey(b.keys[j].kind, b.keys[j].sk, b.keys[j].key);
            o.h.slotHashes[j] = b.h.slotHashes[j];
            o.h.keyIds[j] = b.h.keyIds[j];
            o.proofs[j] = b.proofs[j];
        }
    }

    function updateNonceOf(address acct) internal view returns (uint16) {
        return uint16(stateOf(acct) >> 40);
    }

    function nonceOf(address acct) internal view returns (uint64) {
        return uint64(stateOf(acct) & (2 ** 40 - 1));
    }

    // ====================================================================================== configuration blocks

    /// @dev One configuration change (spec §7.4). `cand` is the candidate of REPLACE and ADD; `newKeyIds` and `pks`
    /// are the result vector and the SLH public keys of the additions of INIT_RESERVE.
    struct PChange {
        uint8 op;
        uint8 j;
        uint8 i0;
        uint8 i1;
        BKey cand;
        bytes32 newSalt;
        bytes32[4] newKeyIds;
        bytes32[4] pks;
    }

    /// @dev What `buildChange` returns: the UpdateBlock, the base CONFIG digest it signs, its subject, and the model
    /// of the account after the block.
    struct PBlock {
        bytes blockBytes;
        bytes32 digest;
        bytes32 subject;
        uint16 signedUpdateNonce;
        BBirth post;
    }

    /// @dev Base digest of the configuration family (spec §5.7): no chainId, no expiry.
    function configBase(address acct, uint16 un, uint8 op, uint8 j, bytes32 subject, bytes32 newSalt)
        internal
        pure
        returns (bytes32)
    {
        return wrapFor(acct, keccak256(abi.encode(CONFIG_TYPEHASH, un, op, j, subject, newSalt)));
    }

    function replaceOf(uint8 j, uint8 i0, uint8 i1, BKey memory cand, bytes32 newSalt)
        internal
        pure
        returns (PChange memory ch)
    {
        ch.op = P_REPLACE;
        ch.j = j;
        ch.i0 = i0;
        ch.i1 = i1;
        ch.cand = cand;
        ch.newSalt = newSalt;
    }

    function addOf(uint8 i0, uint8 i1, BKey memory cand, bytes32 newSalt) internal pure returns (PChange memory ch) {
        ch = replaceOf(3, i0, i1, cand, newSalt);
        ch.op = P_ADD;
    }

    function removeOf(uint8 i0, uint8 i1, bytes32 newSalt) internal pure returns (PChange memory ch) {
        ch.op = P_REMOVE;
        ch.j = 3;
        ch.i0 = i0;
        ch.i1 = i1;
        ch.newSalt = newSalt;
    }

    /// @dev INIT_RESERVE from the null vector to two fingerprints, at positions 0 and 1 (spec §6.2 R1-c: 0 -> 2).
    function initReserveOf(uint8 i0, uint8 i1, bytes32 newSalt, bytes32 tag) internal pure returns (PChange memory ch) {
        ch.op = P_INIT_RESERVE;
        ch.j = 0;
        ch.i0 = i0;
        ch.i1 = i1;
        ch.newSalt = newSalt;
        for (uint256 i = 0; i < 2; i++) {
            ch.pks[i] = ReserveRef.slhPk(tag, i);
            ch.newKeyIds[i] = ReserveRef.keyIdOf(ch.pks[i]);
        }
    }

    /// @notice The UpdateBlock of `ch` on the pre-state model `pre` with current update nonce `unPre` (spec §5.6,
    /// §7.4): CurveOpening || vote(i0) || vote(i1) || op || index || oldPqRoot || oldSalt || newSalt || tail.
    /// The two current voters vote on the base CONFIG digest through `castVote` with their pre-state slot hashes; the
    /// candidate of REPLACE and ADD signs the base digest itself; each INIT_RESERVE addition carries the proof tag of
    /// the declared verifier double on its PQRESERVEKEY digest.
    function buildChange(BBirth memory pre, uint16 unPre, PChange memory ch) internal pure returns (PBlock memory k) {
        k.post = cloneModel(pre);
        k.signedUpdateNonce = unPre + 1;
        bytes32 oldRoot = rootOf(pre.h);
        if (ch.op == P_REPLACE || ch.op == P_ADD) {
            k.subject = slotHashOf(ch.cand);
            k.post.keys[ch.j] = BKey(ch.cand.kind, ch.cand.sk, ch.cand.key);
            k.post.h.slotHashes[ch.j] = k.subject;
            if (ch.op == P_ADD) {
                k.post.n = 4;
                k.post.h.n = 4;
            }
        } else if (ch.op == P_REMOVE) {
            k.post.n = 3;
            k.post.h.n = 3;
            k.post.h.slotHashes[3] = 0;
            k.post.keys[3] = BKey(0, 0, "");
        } else {
            k.post.h.pqEpoch = pre.h.pqEpoch + 1;
            k.post.h.keyIds = ch.newKeyIds;
            k.subject = rootOf(k.post.h);
        }
        k.post.h.salt = ch.newSalt;
        k.post.c = commitmentOf(k.post.h);
        k.digest = configBase(pre.acct, k.signedUpdateNonce, ch.op, ch.j, k.subject, ch.newSalt);
        VoteOp memory t = ch.op == P_INIT_RESERVE
            ? reserveVoteOp(
                pre.acct, k.signedUpdateNonce, ch.j, k.subject, ch.newSalt, oldRoot, k.post.h.pqEpoch, ch.newKeyIds
            )
            : configVote(pre.acct, k.signedUpdateNonce, ch.op, ch.j, k.subject, ch.newSalt);
        bytes memory head = abi.encodePacked(
            curveOpeningOf(pre, ch.i0, ch.i1),
            castVote(pre, ch.i0, t),
            castVote(pre, ch.i1, t),
            ch.op,
            ch.j,
            oldRoot,
            pre.h.salt,
            ch.newSalt
        );
        k.blockBytes = bytes.concat(head, pChangeTail(pre, ch, k, oldRoot));
    }

    function pChangeTail(BBirth memory pre, PChange memory ch, PBlock memory k, bytes32 oldRoot)
        private
        pure
        returns (bytes memory)
    {
        if (ch.op == P_REPLACE || ch.op == P_ADD) {
            bytes32 structHash =
                keccak256(abi.encode(CONFIG_TYPEHASH, k.signedUpdateNonce, ch.op, ch.j, k.subject, ch.newSalt));
            return abi.encodePacked(ch.cand.kind, ch.cand.key, signStruct(ch.cand, pre.acct, structHash));
        }
        if (ch.op == P_REMOVE) return "";
        uint256 count;
        for (uint256 i = 0; i < 4; i++) {
            if (pre.h.keyIds[i] == 0 && ch.newKeyIds[i] != 0) count++;
        }
        EPqSig[] memory proofs = new EPqSig[](count);
        uint256 at;
        for (uint8 i = 0; i < 4; i++) {
            if (pre.h.keyIds[i] != 0 || ch.newKeyIds[i] == 0) continue;
            bytes32 dk = ReserveRef.reserveKeyDigest(pre.acct, k.digest, oldRoot, k.subject, i, ch.newKeyIds[i]);
            proofs[at++] = EPqSig(i, ch.pks[i], ReserveRef.bindingTag(ch.pks[i], dk));
        }
        return GlauxEncoder.reserveTail(EPqOpening(pre.h.pqEpoch, pre.h.keyIds), ch.newKeyIds, proofs);
    }

    /// @dev SEL_CONFIG || UpdateBlock.
    function configCalldata(PBlock memory k) internal pure returns (bytes memory) {
        return bytes.concat(SEL_CONFIG, k.blockBytes);
    }

    /// @dev The state word after one block applied on `stPre` (spec §7.4): withCommitment(st + (1 << 40), c').
    function stateAfterChange(uint256 stPre, bytes32 cPost) internal pure returns (uint256) {
        return withCommitment(stPre + (uint256(1) << 40), cPost);
    }

    /// @dev Places the declared verifier double of the reserve proofs at the SLH verifier address of the account. It
    /// accepts only the binding tag over (pk, message) and proves no possession; it serves the order of the steps.
    function installSlhDouble() internal {
        vm.etch(SLH_VERIFIER_ADDR, address(new BindingSlhVerifierDouble()).code);
    }

    // ===================================================================================================== spend

    /// @dev Base digest of the spend family (spec §5.7).
    function spendBase(address acct, uint64 nonce, uint40 vu, ECall[] memory cs) internal view returns (bytes32) {
        return wrapFor(acct, keccak256(abi.encode(SPEND_TYPEHASH, block.chainid, nonce, vu, GlauxRef.callsHash(cs))));
    }

    /// @notice SEL_SPEND || validUntil || CurveOpening || vote || vote || Calls for the native nonce `nonce`.
    function spendCalldata(BBirth memory b, uint8 i0, uint8 i1, uint64 nonce, uint40 vu, ECall[] memory cs)
        internal
        view
        returns (bytes memory data, bytes32 base)
    {
        VoteOp memory t = spendVote(b.acct, block.chainid, nonce, vu, GlauxRef.callsHash(cs));
        base = t.digest;
        data = bytes.concat(SEL_SPEND, votedPrefix(b, i0, i1, vu, t), GlauxEncoder.calls(cs));
    }

    // ================================================================================================ migration

    /// @notice SEL_MIGRA with no certificate, the null module pair and a PqPair of positions `ia` < `ib` (spec §5.6,
    /// §7.8), each leg carrying the tag of the declared verifier double on the MIGRA digest of the current root.
    function migraCalldata(BBirth memory b, bytes32[4] memory pks, uint8 ia, uint8 ib)
        internal
        pure
        returns (bytes memory)
    {
        bytes32 d = wrapFor(
            b.acct, keccak256(abi.encode(P_MIGRA_TYPEHASH, rootOf(b.h), address(0), bytes32(0), bytes32(0)))
        );
        EPqSig memory a = EPqSig(ia, pks[ia], ReserveRef.bindingTag(pks[ia], d));
        EPqSig memory bb = EPqSig(ib, pks[ib], ReserveRef.bindingTag(pks[ib], d));
        return GlauxEncoder.opMigra(new ECert[](0), EPqOpening(b.h.pqEpoch, b.h.keyIds), address(0), bytes32(0), a, bb);
    }

    // ==================================================================================================== calls

    function callOf(address to, uint256 value, uint32 minCallGas, bytes memory data)
        internal
        pure
        returns (ECall memory)
    {
        return ECall({to: to, value: value, minCallGas: minCallGas, data: data});
    }

    function probeCall(bytes4 tag) internal view returns (ECall memory) {
        return callOf(address(probe), 0, P_GAS_PROBE, abi.encodePacked(tag));
    }

    function payCall(uint256 value) internal pure returns (ECall memory) {
        return callOf(RECIPIENT, value, P_GAS_TRANSFER, "");
    }

    function selfCall(address acct, uint256 value, bytes memory data) internal pure returns (ECall memory) {
        return callOf(acct, value, P_GAS_SELF, data);
    }

    function calls1(ECall memory a) internal pure returns (ECall[] memory cs) {
        cs = new ECall[](1);
        cs[0] = a;
    }

    function calls2(ECall memory a, ECall memory b) internal pure returns (ECall[] memory cs) {
        cs = new ECall[](2);
        cs[0] = a;
        cs[1] = b;
    }

    function calls3(ECall memory a, ECall memory b, ECall memory c) internal pure returns (ECall[] memory cs) {
        cs = new ECall[](3);
        cs[0] = a;
        cs[1] = b;
        cs[2] = c;
    }

    /// @dev Number of probe records whose tag is `tag`.
    function probeHits(bytes4 tag) internal view returns (uint256 n) {
        uint256 total = probe.count();
        for (uint256 i = 0; i < total; i++) {
            if (probe.hit(i).tag == tag) n++;
        }
    }

    /// @dev The single probe record with tag `tag`.
    function probeHit(bytes4 tag) internal view returns (PortsProbe.Hit memory h) {
        uint256 total = probe.count();
        uint256 n;
        for (uint256 i = 0; i < total; i++) {
            PortsProbe.Hit memory x = probe.hit(i);
            if (x.tag == tag) {
                h = x;
                n++;
            }
        }
        assertEq(n, 1, "probe: exactly one record with the tag");
    }

    // ================================================================================= EntryPoint, one world

    /// @dev A userOp of `b` for the batch `cs`: SEL_EXEC4337 || expectedConfig = b.c || expectedUpdateNonce = `un` ||
    /// Calls, zero fees, no initCode, no paymaster, not signed.
    function bundleOp(BBirth memory b, uint16 un, uint256 nonce, ECall[] memory cs)
        internal
        pure
        returns (PackedUserOperation memory op)
    {
        op.sender = b.acct;
        op.nonce = nonce;
        op.callData = GlauxEncoder.opExec4337(b.c, un, cs);
        op.accountGasLimits = bytes32((uint256(P_VERIFICATION_GAS) << 128) | uint256(P_CALL_GAS));
    }

    function opHash(PackedUserOperation memory op) internal view returns (bytes32) {
        return IEntryPoint(ENTRYPOINT).getUserOpHash(op);
    }

    /// @dev Signs `op` with seats i0 < i1 of `b` on the userOp family, under the selected vote scheme.
    function signOp(BBirth memory b, PackedUserOperation memory op, uint8 i0, uint8 i1, uint40 vu) internal view {
        op.signature = pUoSig(b, i0, i1, vu, opHash(op));
    }

    function signedOp(BBirth memory b, uint16 un, uint256 nonce, ECall[] memory cs, uint8 i0, uint8 i1)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        op = bundleOp(b, un, nonce, cs);
        signOp(b, op, i0, i1, _vu());
    }

    struct PRun {
        bool ok;
        bytes ret;
        Vm.Log[] logs;
        Vm.AccountAccess[] diff;
    }

    /// @notice handleOps sent by an EOA (msg.sender = tx.origin = ORIGIN), beneficiary COINBASE, with the logs and
    /// the state diff of the whole transaction.
    function handle(PackedUserOperation[] memory ops) internal returns (PRun memory r) {
        bytes memory data = abi.encodeWithSelector(IEntryPoint.handleOps.selector, ops, payable(COINBASE));
        vm.recordLogs();
        startDiff();
        vm.prank(ORIGIN, ORIGIN);
        (r.ok, r.ret) = ENTRYPOINT.call(data);
        r.diff = stopDiff();
        r.logs = vm.getRecordedLogs();
    }

    function ops1(PackedUserOperation memory a) internal pure returns (PackedUserOperation[] memory ops) {
        ops = new PackedUserOperation[](1);
        ops[0] = a;
    }

    function ops2(PackedUserOperation memory a, PackedUserOperation memory b)
        internal
        pure
        returns (PackedUserOperation[] memory ops)
    {
        ops = new PackedUserOperation[](2);
        ops[0] = a;
        ops[1] = b;
    }

    struct POutcome {
        uint256 events;
        bool success;
        uint256 nonce;
        uint256 cost;
        uint256 reasons;
        bytes reason;
    }

    /// @notice What the EntryPoint reported for the userOp `h` in a handleOps that did not revert: its
    /// UserOperationEvent and, for a failed execution with non-empty revert data, its UserOperationRevertReason.
    function outcomeOf(Vm.Log[] memory logs, bytes32 h) internal pure returns (POutcome memory o) {
        for (uint256 i = 0; i < logs.length; i++) {
            Vm.Log memory l = logs[i];
            if (l.emitter != ENTRYPOINT || l.topics.length < 2 || l.topics[1] != h) continue;
            if (l.topics[0] == P_USEROP_EVENT) {
                o.events++;
                (o.nonce, o.success, o.cost,) = abi.decode(l.data, (uint256, bool, uint256, uint256));
            } else if (l.topics[0] == P_REVERT_REASON_EVENT) {
                o.reasons++;
                (, o.reason) = abi.decode(l.data, (uint256, bytes));
            }
        }
    }

    function assertOpSucceeded(PRun memory r, PackedUserOperation memory op) internal view {
        POutcome memory o = outcomeOf(r.logs, opHash(op));
        assertEq(o.events, 1, "one UserOperationEvent for the operation");
        if (!o.success) assertEq(o.reason, bytes(""), "execution failed, success was expected");
        assertTrue(o.success, "execution failed, success was expected");
        assertEq(o.reasons, 0, "revert reason on a successful operation");
        assertEq(o.nonce, op.nonce, "UserOperationEvent nonce");
        assertEq(o.cost, 0, "gas charge with zero fees");
    }

    /// @notice The execution of `op` failed inside a handleOps that went through, with exactly `reason`.
    function assertOpFailed(PRun memory r, PackedUserOperation memory op, bytes memory reason) internal view {
        POutcome memory o = outcomeOf(r.logs, opHash(op));
        assertEq(o.events, 1, "one UserOperationEvent for the operation");
        assertFalse(o.success, "execution succeeded, a failure was expected");
        assertEq(o.reasons, 1, "one UserOperationRevertReason for the operation");
        assertEq(o.reason, reason, "revert data of the failed execution");
        assertEq(o.nonce, op.nonce, "UserOperationEvent nonce");
    }

    /// @notice handleOps reverted with exactly FailedOp(opIndex, reason).
    function assertFailedOp(PRun memory r, uint256 opIndex, string memory reason) internal pure {
        assertFalse(r.ok, "handleOps went through, FailedOp was expected");
        assertEq(r.ret, abi.encodeWithSelector(IEntryPoint.FailedOp.selector, opIndex, reason), "FailedOp data");
    }

    function assertNoProbeCall(Vm.AccountAccess[] memory accesses, bytes4 tag) internal view {
        for (uint256 i = 0; i < accesses.length; i++) {
            if (accesses[i].kind == VmSafe.AccountAccessKind.Call && accesses[i].account == address(probe)) {
                assertFalse(
                    keccak256(accesses[i].data) == keccak256(abi.encodePacked(tag)), "refused lot reached probe"
                );
            }
        }
    }

    /// @notice In the trace of one handleOps, the EntryPoint called validateUserOp on `acct` exactly `n` times, then
    /// SEL_EXEC4337 exactly `n` times, and every validation precedes the first execution.
    function assertValidatedBeforeExecuted(Vm.AccountAccess[] memory a, address acct, uint256 n) internal pure {
        uint256 validations;
        uint256 executions;
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i].kind != VmSafe.AccountAccessKind.Call || a[i].accessor != ENTRYPOINT || a[i].account != acct) {
                continue;
            }
            if (a[i].data.length < 4) continue;
            bytes4 sel = bytes4(a[i].data);
            if (sel == SEL_VALIDATE_USEROP) {
                assertEq(executions, 0, "a validation after an execution started");
                validations++;
            } else if (sel == SEL_EXEC4337) {
                executions++;
            }
        }
        assertEq(validations, n, "validateUserOp calls");
        assertEq(executions, n, "execute4337 calls");
    }

    function epNonce(address acct) internal view returns (uint256) {
        return IEntryPoint(ENTRYPOINT).getNonce(acct, 0);
    }

    // ============================================================================================== world view

    struct PWorld {
        uint256[4] slots;
        uint256 accountBalance;
        uint256 recipientBalance;
        uint256 entryPointNonce;
        uint256 entryPointDeposit;
        uint256 probeRecords;
    }

    function worldOf(address acct) internal view returns (PWorld memory w) {
        w.slots = snapshotSlots(acct);
        w.accountBalance = acct.balance;
        w.recipientBalance = RECIPIENT.balance;
        w.entryPointNonce = epNonce(acct);
        w.entryPointDeposit = IEntryPoint(ENTRYPOINT).balanceOf(acct);
        w.probeRecords = probe.count();
    }

    /// @dev Everything but the EntryPoint nonce.
    function assertSameAccountWorld(PWorld memory got, PWorld memory want, string memory tag) internal pure {
        for (uint256 i = 0; i < 4; i++) {
            assertEq(got.slots[i], want.slots[i], string.concat(tag, ": account slot"));
        }
        assertEq(got.accountBalance, want.accountBalance, string.concat(tag, ": account balance"));
        assertEq(got.recipientBalance, want.recipientBalance, string.concat(tag, ": recipient balance"));
        assertEq(got.entryPointDeposit, want.entryPointDeposit, string.concat(tag, ": EntryPoint deposit"));
        assertEq(got.probeRecords, want.probeRecords, string.concat(tag, ": probe records"));
    }

    // =========================================================================================== trace helpers

    /// @dev Accesses of any kind to one of the three curve backends: the P-256 precompile address, the software
    /// P-256 verifier and ecrecover.
    function backendCalls(Vm.AccountAccess[] memory a) internal pure returns (uint256 n) {
        for (uint256 i = 0; i < a.length; i++) {
            address x = a[i].account;
            if (x == address(0x100) || x == P256_SOFT_ADDR || x == address(1)) n++;
        }
    }

    /// @dev Logs emitted by `acct` with first topic `topic0`.
    function countTopic(Vm.Log[] memory logs, address acct, bytes32 topic0) internal pure returns (uint256 n) {
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter == acct && logs[i].topics.length != 0 && logs[i].topics[0] == topic0) n++;
        }
    }

    /// @dev True when `ret` is exactly one of the eight error selectors of the account (spec §7.10).
    function isAccountError(bytes memory ret) internal pure returns (bool) {
        if (ret.length != 4) return false;
        bytes32 k = keccak256(ret);
        return k == keccak256(errBadState()) || k == keccak256(errBadEncoding()) || k == keccak256(errBadConfig())
            || k == keccak256(errBadAuth()) || k == keccak256(errExpired()) || k == keccak256(errOverflow())
            || k == keccak256(errDuplicate()) || k == keccak256(errNoModule());
    }
}
