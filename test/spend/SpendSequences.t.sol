// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {openingVote} from "../lib/Vote.sol";
import {Vm} from "forge-std/Vm.sol";
import {ECall, ESig, EUpdate, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {CurveSigner} from "./CurveSigner.sol";
import {SpendWorldBase} from "./SpendSteps.t.sol";
import {WorldSwap} from "../base/WorldSwap.sol";
import {WorldBirth} from "../worlds/WorldBirth.sol";
import {
    AccountSpec,
    Acct,
    SpendOp,
    ConfigOp,
    AccountSnap,
    CurveRef,
    CurveModel,
    CurveOps,
    CurveTokenWorld,
    ExternalSnap,
    TokenEffects
} from "./CurveFixture.sol";
import {
    STATE_SLOT,
    MODULE_SLOT,
    MODULE_HASH_SLOT,
    NONCE_MAX,
    LOCK,
    ANCHORED,
    ROTATED
} from "../../src/lib/GlauxConstants.sol";

// Sequences of curve spends on one account (spec 7.1; section 11 S-01, S-02, S-04 to S-07, S-12, S-13, S-21): replay
// and order of delivery, spends after REPLACE, ADD and REMOVE, openings of other configurations, re-entry during the
// calls of a spend, receive hooks under LOCK, and the last values of the spend nonce. Each account starts from the
// injected ANCHORED | ROTATED | high(c) state of the fixture. Negatives are named test_SPEND_<step>_<error>_S<nn>_...
// (test_CONFIG_<step>_... for a change used as a precondition) and assert the exact error bytes.
// S-09, S-21 and the rejection rule of G-SEQ (plan C.4): the payment batch of these sequences holds an ETH payment, an
// ERC-20 approve and an ERC-20 transfer. Every rejection compares the account, its storage (state diff), token
// balances, allowance and ETH balances with the state before; every accepted spend checks that the approve and the
// transfer took effect. Logs are checked on accepted operations only: the log recorder keeps reverted logs.
// SpendWorldSequencesTest (at the end) runs S-03, S-08 and the birth family of V-05 inside updateAndSpend across two
// worlds of the qualified WorldSwap, with the account born by a journaled birth in each world (SpendWorldBase).

/// @dev The receive hooks of spec 5.9, as a token contract calls them.
interface IReceiverHooks {
    function onERC721Received(address operator, address from, uint256 tokenId, bytes memory data)
        external
        returns (bytes4);

    function onERC1155Received(address operator, address from, uint256 id, uint256 value, bytes memory data)
        external
        returns (bytes4);

    function onERC1155BatchReceived(
        address operator,
        address from,
        uint256[] memory ids,
        uint256[] memory values,
        bytes memory data
    ) external returns (bytes4);

    function tokensReceived(
        address operator,
        address from,
        address to,
        uint256 amount,
        bytes memory userData,
        bytes memory operatorData
    ) external;
}

/// @notice Called by the account from inside a spend. `poke` calls the armed target with the armed value and payload
/// (or sends the value with `transfer`) and records the outcome; in Bubble mode a failed call reverts with the
/// callee's revert data.
contract Reenterer {
    enum Mode {
        Record,
        Bubble,
        Transfer
    }

    address internal target;
    uint256 internal value;
    bytes internal payload;
    Mode internal mode;

    bool public lastOk;
    bytes public lastRet;
    uint256 public pokes;

    function arm(address target_, uint256 value_, bytes memory payload_, Mode mode_) external {
        target = target_;
        value = value_;
        payload = payload_;
        mode = mode_;
    }

    function poke() external payable {
        pokes++;
        if (mode == Mode.Transfer) {
            payable(target).transfer(value);
            lastOk = true;
            lastRet = "";
            return;
        }
        (bool ok, bytes memory ret) = target.call{value: value}(payload);
        if (!ok && mode == Mode.Bubble) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
        lastOk = ok;
        lastRet = ret;
    }
}

contract SpendSequencesTest is CurveTokenWorld {
    /// @dev Layouts 0-1 have n = 3, layouts 2-4 have n = 4. Over their slot pairs every kind and every unordered pair
    /// of kinds (equal kinds included) is revealed. See `_layout`.
    uint256 internal constant LAYOUTS = 5;
    uint256 internal constant THREE_SLOT_LAYOUTS = 2;
    /// @dev Layout 1 holds kinds 4 and 3 in slots 0 and 1: the cheapest pair, for tests that do not depend on kinds.
    uint256 internal constant SECP_LAYOUT = 1;
    uint8 internal constant KINDS = 4;

    /// @dev hdr bit 4: n = 4 when set, else 3.
    uint8 internal constant N4_BIT = 0x10;

    address internal constant SINK = address(uint160(0xB0B0));
    address internal constant HOOK_OPERATOR = address(uint160(0xC0C0));
    address internal constant HOOK_FROM = address(uint160(0xD0D0));

    uint256 internal constant PAY = 0.01 ether;
    uint256 internal constant TEST_FUNDS = 10_000 ether;
    uint256 internal constant ACCOUNT_FUNDS = 100 ether;
    uint256 internal constant ATTACKER_FUNDS = 10 ether;
    uint256 internal constant PRESENTER_VALUE = 0.25 ether;
    uint256 internal constant REENTRY_VALUE = 1 ether;
    uint256 internal constant OUTER_VALUE = 2 ether;
    uint256 internal constant RETURN_VALUE = 1 ether;
    uint256 internal constant HOOK_VALUE = 0.5 ether;

    bytes4 internal constant ERC721_RECEIVED = 0x150b7a02;
    bytes4 internal constant ERC1155_RECEIVED = 0xf23a6e61;
    bytes4 internal constant ERC1155_BATCH_RECEIVED = 0xbc197c81;

    /// @dev Lengths of the vm.accesses lists of one account at a point in time.
    struct Accesses {
        uint256 reads;
        uint256 writes;
    }

    /// @dev What a successful spend must change, read before it runs.
    struct SpendExpect {
        uint256 state;
        bytes32 root;
        uint256 balance;
        uint256 sinkBalance;
        uint256 outflow;
        uint256 toSink;
    }

    function setUp() public override {
        super.setUp();
        vm.deal(address(this), TEST_FUNDS);
    }

    // ====================================================================================================== S-01

    // S-01 (spend part): a spend already applied is not applied again, with value 0 and > 0.
    function test_SPEND_9_badAuth_S01_replayOfAppliedSpend() public {
        for (uint256 li = 0; li < LAYOUTS; li++) {
            Acct memory a = _fresh("S01.replay", li, 0);
            for (uint8 i0 = 0; i0 < a.n; i0++) {
                for (uint8 i1 = i0 + 1; i1 < a.n; i1++) {
                    SpendOp memory op = _spendOp(a, i0, i1, _pay());
                    _acceptSpend(a, op, 0, 0);
                    // Steps 1-8 pass on the replay: same anchor, same bytes, nonce below the maximum, distinct keys.
                    // Step 9 computes d with the incremented nonce, so neither signature verifies.
                    bytes memory replay = _spendCalldata(op);
                    _reject(a.addr, 0, replay, errBadAuth());
                    _reject(a.addr, PRESENTER_VALUE, replay, errBadAuth());
                }
            }
        }
    }

    // S-01 (spend part): a spend is valid only on the configuration it was signed for; after a change, the replay of
    // an applied spend and a spend signed earlier for the next nonce both stop at the anchor.
    function test_SPEND_4_badConfig_S01_signedOnPreviousAnchor() public {
        for (uint256 li = 0; li < LAYOUTS; li++) {
            Acct memory a = _fresh("S01.anchor", li, 0);
            uint8 last = a.n - 1;
            SpendOp memory applied = _spendOp(a, 0, 1, _pay());
            _acceptSpend(a, applied, 0, 0);
            SpendOp memory pending = _spendOp(a, 0, last, _pay());
            Acct memory b = _replaceSlot(a, last, a.kinds[last]);
            // Steps 1-3 pass; step 4 parses an opening of the previous configuration, which the state word no longer
            // commits to. For the replay, step 4 comes before the nonce of step 9; the pending spend carries the
            // current nonce and would pass step 9.
            _reject(b.addr, 0, _spendCalldata(applied), errBadConfig());
            _reject(b.addr, 0, _spendCalldata(pending), errBadConfig());
            _acceptSpend(b, _spendOp(b, 0, last, _pay()), 0, 0);
        }
    }

    // ====================================================================================================== S-02

    // S-02 (spend part): a spend signed for a later nonce is rejected until the nonces before it are applied; a late
    // delivery of a consumed nonce is rejected.
    function test_SPEND_9_badAuth_S02_skippedNonce() public {
        for (uint256 li = 0; li < LAYOUTS; li++) {
            Acct memory a = _fresh("S02.skip", li, 0);
            for (uint8 i0 = 0; i0 < a.n; i0++) {
                for (uint8 i1 = i0 + 1; i1 < a.n; i1++) {
                    _skipCase(a, i0, i1);
                }
            }
        }
    }

    function _skipCase(Acct memory a, uint8 i0, uint8 i1) internal {
        uint64 n = _nonce(a.addr);
        SpendOp memory current = _spendOp(a, i0, i1, _pay());
        SpendOp memory next = CurveOps.spend(a, i0, i1, DEFAULT_VALID_UNTIL, _pay(), n + 1, block.chainid);
        SpendOp memory skip = CurveOps.spend(a, i0, i1, DEFAULT_VALID_UNTIL, _pay(), n + 2, block.chainid);
        // Steps 1-8 pass; step 9 computes d over the on-chain nonce, not the later one these spends signed.
        _reject(a.addr, 0, _spendCalldata(next), errBadAuth());
        _reject(a.addr, 0, _spendCalldata(skip), errBadAuth());
        _acceptSpend(a, current, 0, 0);
        _reject(a.addr, 0, _spendCalldata(skip), errBadAuth());
        _acceptSpend(a, next, 0, 0);
        _acceptSpend(a, skip, 0, 0);
        // Late delivery of the first spend: its nonce is consumed.
        _reject(a.addr, 0, _spendCalldata(current), errBadAuth());
    }

    // ====================================================================================================== S-04

    // S-04 (spend part): after REPLACE of slot j, the holder of the replaced key cannot sign for slot j, whether the
    // new key has the same kind, the other kind of the same curve, or a kind of the other curve.
    function test_SPEND_9_badAuth_S04_signatureOfReplacedKey() public {
        for (uint256 li = 0; li < LAYOUTS; li++) {
            (uint8 n,) = _layout(li);
            for (uint8 j = 0; j < n; j++) {
                for (uint8 variant = 0; variant < 3; variant++) {
                    _replacedKeySigns(li, j, variant);
                }
            }
        }
    }

    function _replacedKeySigns(uint256 li, uint8 j, uint8 variant) internal {
        Acct memory a = _fresh("S04.signature", li, uint256(j) * 3 + variant);
        uint8 oldKind = a.kinds[j];
        uint8 newKind = variant == 0 ? oldKind : variant == 1 ? _siblingKind(oldKind) : _otherCurveKind(oldKind);
        Acct memory b = _replaceSlot(a, j, newKind);
        for (uint8 i0 = 0; i0 < b.n; i0++) {
            for (uint8 i1 = i0 + 1; i1 < b.n; i1++) {
                if (i0 == j || i1 == j) _staleSignature(b, a.sks[j], j, i0, i1);
            }
        }
        _acceptSpend(b, _spendOp(b, 0, j == 0 ? 1 : j, _pay()), 0, 0);
    }

    function _staleSignature(Acct memory b, uint256 replacedSk, uint8 j, uint8 i0, uint8 i1) internal {
        SpendOp memory op = _spendOp(b, i0, i1, _pay());
        // The replaced key signs the current digest in the format of the kind revealed in slot j. Steps 1-8 pass (the
        // opening is the current one, the keys differ); step 9 rejects the signature of slot j.
        ESig memory stale = CurveSigner.sign(
            b.kinds[j], replacedSk, b.addr, openingVote(b.addr, op.digest, op.opening, i0 == j ? 0 : 1)
        );
        if (i0 == j) op.sig0 = stale;
        else op.sig1 = stale;
        _reject(b.addr, 0, _spendCalldata(op), errBadAuth());
    }

    // S-04 (spend part): after REPLACE of slot j, neither the whole opening of the replaced configuration nor the
    // current opening that reveals the replaced key in slot j is committed.
    function test_SPEND_4_badConfig_S04_openingWithReplacedKey() public {
        for (uint256 li = 0; li < LAYOUTS; li++) {
            (uint8 n,) = _layout(li);
            for (uint8 j = 0; j < n; j++) {
                _replacedKeyOpens(li, j);
            }
        }
    }

    function _replacedKeyOpens(uint256 li, uint8 j) internal {
        Acct memory a = _fresh("S04.opening", li, j);
        Acct memory b = _replaceSlot(a, j, a.kinds[j]);
        for (uint8 i0 = 0; i0 < a.n; i0++) {
            for (uint8 i1 = i0 + 1; i1 < a.n; i1++) {
                _staleOpenings(a, b, j, i0, i1);
            }
        }
        _acceptSpend(b, _spendOp(b, 0, 1, _pay()), 0, 0);
    }

    function _staleOpenings(Acct memory a, Acct memory b, uint8 j, uint8 i0, uint8 i1) internal {
        // Steps 1-3 pass. Each opening is well formed and signed by the keys it reveals over this account's digest;
        // step 4 finds that it does not commit to the current configuration.
        SpendOp memory whole = CurveOps.spend(a, i0, i1, DEFAULT_VALID_UNTIL, _pay(), _nonce(b.addr), block.chainid);
        _reject(b.addr, 0, _spendCalldata(whole), errBadConfig());
        if (i0 != j && i1 != j) return;
        SpendOp memory mixed = _spendOp(b, i0, i1, _pay());
        if (i0 == j) mixed.opening.key0 = bytes.concat(a.keys[j]);
        else mixed.opening.key1 = bytes.concat(a.keys[j]);
        _signWith(b.addr, mixed, i0 == j ? a.sks[j] : b.sks[i0], i1 == j ? a.sks[j] : b.sks[i1]);
        _reject(b.addr, 0, _spendCalldata(mixed), errBadConfig());
    }

    // ====================================================================================================== S-05

    // S-05 (spend part): one key cannot give both signatures of a spend, before and after an ADD of every kind.
    function test_SPEND_9_badAuth_S05_oneSignerSignsTwice() public {
        for (uint256 li = 0; li < THREE_SLOT_LAYOUTS; li++) {
            for (uint8 k = 1; k <= KINDS; k++) {
                Acct memory a = _fresh("S05.one-signer", li, k);
                _oneSignerEveryPair(a);
                Acct memory b = _applyConfig(a, _addOp(a, 0, 1, k, _freshSk(a.addr, 3), _freshSalt(a.addr, 3)));
                _oneSignerEveryPair(b);
                _acceptSpend(b, _spendOp(b, 0, 3, _pay()), 0, 0);
            }
        }
    }

    function _oneSignerEveryPair(Acct memory a) internal {
        for (uint8 i0 = 0; i0 < a.n; i0++) {
            for (uint8 i1 = i0 + 1; i1 < a.n; i1++) {
                SpendOp memory op = _spendOp(a, i0, i1, _pay());
                // Steps 1-8 pass (current opening, distinct revealed keys); step 9 rejects the signature that the key
                // of the other revealed slot gave in its place. Each call changes one signature only.
                _signWith(a.addr, op, a.sks[i0], a.sks[i0]);
                _reject(a.addr, 0, _spendCalldata(op), errBadAuth());
                _signWith(a.addr, op, a.sks[i1], a.sks[i1]);
                _reject(a.addr, 0, _spendCalldata(op), errBadAuth());
            }
        }
    }

    // S-05 (spend part): a spend that carries only one signature.
    function test_SPEND_5_badEncoding_S05_secondSignatureMissing() public {
        for (uint256 li = 0; li < LAYOUTS; li++) {
            Acct memory a = _fresh("S05.missing", li, 0);
            for (uint8 i0 = 0; i0 < a.n; i0++) {
                for (uint8 i1 = i0 + 1; i1 < a.n; i1++) {
                    SpendOp memory op = _spendOp(a, i0, i1, _ethPay());
                    bytes memory oneSignature = abi.encodePacked(
                        GlauxEncoder.SPEND,
                        GlauxEncoder.validUntil(op.validUntil),
                        GlauxEncoder.opening(op.opening),
                        GlauxEncoder.curveSig(op.sig0),
                        GlauxEncoder.calls(op.calls)
                    );
                    // Steps 1-4 pass and sig0 parses. sig1 is read from the 36 bytes of Calls: a 64-byte signature
                    // runs past calldatasize, and for kind 2 the count byte gives adLen = 1 < 37. Step 5.
                    _reject(a.addr, 0, oneSignature, errBadEncoding());
                }
            }
            _acceptSpend(a, _spendOp(a, 0, 1, _pay()), 0, 0);
        }
    }

    // S-05 (spend part): the candidate of an ADD cannot spend before the ADD is applied; afterwards the spend it
    // signed is valid unchanged.
    function test_SPEND_4_badConfig_S05_candidateBeforeAdd() public {
        for (uint256 li = 0; li < THREE_SLOT_LAYOUTS; li++) {
            for (uint8 k = 1; k <= KINDS; k++) {
                _candidateCase(li, k);
            }
        }
    }

    function _candidateCase(uint256 li, uint8 k) internal {
        Acct memory a = _fresh("S05.candidate", li, k);
        uint256 candidateSk = _freshSk(a.addr, 3);
        ConfigOp memory add = _addOp(a, 0, 1, k, candidateSk, _freshSalt(a.addr, 3));
        // Steps 1-3 pass; step 4: the four-slot opening of the configuration not yet applied is not committed.
        SpendOp memory early =
            CurveOps.spend(add.next, 0, 3, DEFAULT_VALID_UNTIL, _pay(), _nonce(a.addr), block.chainid);
        _reject(a.addr, 0, _spendCalldata(early), errBadConfig());
        _candidateInCurrentSlot(a, k, candidateSk);
        Acct memory b = _applyConfig(a, add);
        _acceptSpend(b, early, 0, 0);
        _acceptSpend(b, _spendOp(b, 1, 3, _pay()), 0, 0);
        _acceptSpend(b, _spendOp(b, 2, 3, _pay()), 0, 0);
    }

    function _candidateInCurrentSlot(Acct memory a, uint8 k, uint256 candidateSk) internal {
        for (uint8 i0 = 0; i0 < a.n; i0++) {
            for (uint8 i1 = i0 + 1; i1 < a.n; i1++) {
                SpendOp memory op = _spendOp(a, i0, i1, _pay());
                op.opening.kind1 = k;
                op.opening.key1 = CurveSigner.keyOf(k, candidateSk);
                _signWith(a.addr, op, a.sks[i0], candidateSk);
                // Steps 1-3 pass; step 4: a three-slot opening with the candidate in slot i1 is not committed.
                _reject(a.addr, 0, _spendCalldata(op), errBadConfig());
            }
        }
    }

    // S-05 (spend part): two signatures of the same slot, through an opening that reveals the key of slot i0 also in
    // slot i1, with the same kind or with the other kind of the same curve.
    function test_SPEND_4_badConfig_S05_sameSlotRevealedTwice() public {
        for (uint256 li = 0; li < LAYOUTS; li++) {
            Acct memory a = _fresh("S05.same-slot", li, 0);
            for (uint8 i0 = 0; i0 < a.n; i0++) {
                for (uint8 i1 = i0 + 1; i1 < a.n; i1++) {
                    _sameSlotTwice(a, i0, i1, false);
                    _sameSlotTwice(a, i0, i1, true);
                }
            }
            _acceptSpend(a, _spendOp(a, 0, 1, _pay()), 0, 0);
        }
    }

    function _sameSlotTwice(Acct memory a, uint8 i0, uint8 i1, bool siblingKind) internal {
        SpendOp memory op = _spendOp(a, i0, i1, _pay());
        op.opening.kind1 = siblingKind ? _siblingKind(op.opening.kind0) : op.opening.kind0;
        op.opening.key1 = bytes.concat(op.opening.key0);
        _signWith(a.addr, op, a.sks[i0], a.sks[i0]);
        // Steps 1-3 pass. Slot i1 carries the key of slot i0, so the opening's c is not committed: step 4 rejects it
        // before the equal-keys check of step 8 is reached.
        _reject(a.addr, 0, _spendCalldata(op), errBadConfig());
    }

    // ====================================================================================================== S-06

    // S-06 (spend part): ADD on a four-slot account is rejected and leaves n = 4; every four-slot pair still spends.
    function test_CONFIG_7_badEncoding_S06_addOnFourSlotsThenFourSlotSpends() public {
        for (uint256 li = THREE_SLOT_LAYOUTS; li < LAYOUTS; li++) {
            for (uint8 k = 1; k <= KINDS; k++) {
                Acct memory a = _fresh("S06.add-four", li, k);
                _rejectAddOnFour(a, k, 5);
                _spendEveryPair(a);
            }
        }
    }

    // S-06 (spend part): REMOVE on a three-slot account is rejected and leaves n = 3; every three-slot pair still
    // spends.
    function test_CONFIG_7_badEncoding_S06_removeOnThreeSlotsThenThreeSlotSpends() public {
        for (uint256 li = 0; li < THREE_SLOT_LAYOUTS; li++) {
            Acct memory a = _fresh("S06.remove-three", li, 0);
            _rejectRemoveOnThree(a, 5);
            _spendEveryPair(a);
        }
    }

    // S-06 (spend part): along 3 -> ADD -> 4 -> REMOVE -> 3 no change reaches 2 or 5 slots: a second ADD and a second
    // REMOVE are rejected at each end, and the spends open exactly the current cardinality.
    function test_CONFIG_7_badEncoding_S06_spendPathNeverReachesTwoOrFiveSlots() public {
        for (uint256 li = 0; li < THREE_SLOT_LAYOUTS; li++) {
            for (uint8 k = 1; k <= KINDS; k++) {
                Acct memory three = _fresh("S06.path", li, k);
                _rejectRemoveOnThree(three, 5);
                Acct memory four =
                    _applyConfig(three, _addOp(three, 0, 1, k, _freshSk(three.addr, 3), _freshSalt(three.addr, 3)));
                _rejectAddOnFour(four, k, 6);
                _spendEveryPair(four);
                Acct memory back = _applyConfig(four, _removeOp(four, 0, 2, _freshSalt(four.addr, 4)));
                _rejectRemoveOnThree(back, 7);
                _spendEveryPair(back);
            }
        }
    }

    function _rejectAddOnFour(Acct memory a, uint8 k, uint256 tag) internal {
        ConfigOp memory add = _addOp(a, 0, 1, k, _freshSk(a.addr, tag), _freshSalt(a.addr, tag));
        assertEq(add.next.n, 0, "test: ADD on n = 4 must break the index rule");
        // CONFIG steps 1-6 pass (state, opening, signatures, fields, X, root); step 7 rejects ADD with n = 4.
        _reject(a.addr, 0, _configCalldata(add), errBadEncoding());
    }

    function _rejectRemoveOnThree(Acct memory a, uint256 tag) internal {
        ConfigOp memory remove = _removeOp(a, 0, 1, _freshSalt(a.addr, tag));
        assertEq(remove.next.n, 0, "test: REMOVE on n = 3 must break the index rule");
        // CONFIG steps 1-6 pass; step 7 rejects REMOVE with n = 3.
        _reject(a.addr, 0, _configCalldata(remove), errBadEncoding());
    }

    // S-06 (spend part): after ADD and after REMOVE, the opening of the other cardinality is not committed.
    function test_SPEND_4_badConfig_S06_openingOfOtherCardinality() public {
        for (uint256 li = 0; li < THREE_SLOT_LAYOUTS; li++) {
            for (uint8 k = 1; k <= KINDS; k++) {
                _addRemoveCase(li, k);
            }
        }
    }

    function _addRemoveCase(uint256 li, uint8 k) internal {
        Acct memory three = _fresh("S06.cardinality", li, k);
        Acct memory four =
            _applyConfig(three, _addOp(three, 0, 1, k, _freshSk(three.addr, 3), _freshSalt(three.addr, 3)));
        assertEq(four.n, 4, "ADD: n");
        // Steps 1-3 pass; step 4: the three-slot opening of the predecessor is not committed.
        _reject(four.addr, 0, _spendCalldata(_spendAs(three, 0, 1)), errBadConfig());
        _spendEveryPair(four);
        Acct memory back = _applyConfig(four, _removeOp(four, 1, 2, _freshSalt(four.addr, 4)));
        assertEq(back.n, 3, "REMOVE: n");
        // Step 4: neither the four-slot opening nor the three-slot opening with the original salt is committed.
        _reject(back.addr, 0, _spendCalldata(_spendAs(four, 0, 3)), errBadConfig());
        _reject(back.addr, 0, _spendCalldata(_spendAs(three, 0, 1)), errBadConfig());
        _spendEveryPair(back);
    }

    // S-06 (spend part): the hdr bit that selects n = 4 flipped on a valid spend whose revealed slots stay below 3:
    // the bytes parse as an opening of the other cardinality, which no account of this test commits to.
    function test_SPEND_4_badConfig_S06_cardinalityBitFlipped() public {
        for (uint256 li = 0; li < LAYOUTS; li++) {
            Acct memory a = _fresh("S06.hdr", li, 0);
            for (uint8 i0 = 0; i0 < a.n; i0++) {
                for (uint8 i1 = i0 + 1; i1 < a.n && i1 < 3; i1++) {
                    // Steps 1-3 pass; step 4 parses n = 4 as 3 (the slot 3 hash becomes X) or n = 3 as 4 (X becomes
                    // the slot 3 hash and the next 32 bytes become X): the grammar holds and c is not committed.
                    _rejectCardinalityFlip(a, i0, i1, errBadConfig());
                }
            }
        }
    }

    // S-06 (spend part): the hdr bit flipped on a four-slot spend that reveals slot 3: read as n = 3, i1 = 3 breaks
    // i1 < n.
    function test_SPEND_4_badEncoding_S06_fourSlotsReadAsThreeWithSlotThreeRevealed() public {
        for (uint256 li = THREE_SLOT_LAYOUTS; li < LAYOUTS; li++) {
            Acct memory a = _fresh("S06.hdr-slot3", li, 0);
            for (uint8 i0 = 0; i0 < 3; i0++) {
                // Steps 1-3 pass; step 4, grammar of hdr: i1 = 3 is not below n = 3.
                _rejectCardinalityFlip(a, i0, 3, errBadEncoding());
            }
        }
    }

    function _rejectCardinalityFlip(Acct memory a, uint8 i0, uint8 i1, bytes memory err) internal {
        SpendOp memory op = _spendOp(a, i0, i1, _pay());
        bytes memory flipped = CurveOps.xorByte(_spendCalldata(op), CurveOps.spendLayout(op).opening.hdrAt, N4_BIT);
        _reject(a.addr, 0, flipped, err);
        // The unmutated operation is valid: the flipped bit was the only cause.
        _acceptSpend(a, op, 0, 0);
    }

    // ====================================================================================================== S-07

    // S-07 (spend part): openings of other configurations, each signed by the keys it reveals over this account's
    // digest: another account's keys, another salt, another PQ root, another PQ epoch, another opaque slot hash.
    function test_SPEND_4_badConfig_S07_openingOfAnotherConfiguration() public {
        for (uint256 li = 0; li < LAYOUTS; li++) {
            Acct memory a = _fresh("S07.other", li, 0);
            (uint8 n, uint8[4] memory kinds) = _layout(li);
            Acct memory sibling = CurveModel.build(CurveModel.defaultSpec(_seed("S07.sibling", li, 0), n, kinds), IMPL);
            sibling.addr = a.addr;
            for (uint8 i0 = 0; i0 < a.n; i0++) {
                for (uint8 i1 = i0 + 1; i1 < a.n; i1++) {
                    _otherConfigurations(a, sibling, i0, i1);
                }
            }
            _acceptSpend(a, _spendOp(a, 0, 1, _pay()), 0, 0);
        }
    }

    function _otherConfigurations(Acct memory a, Acct memory sibling, uint8 i0, uint8 i1) internal {
        // Steps 1-3 pass for every case below; step 4 finds an opening whose c is not the committed one.
        _reject(a.addr, 0, _spendCalldata(_spendAs(sibling, i0, i1)), errBadConfig());

        Acct memory m = CurveModel.copy(a);
        m.salt = _freshSalt(a.addr, 1);
        CurveModel.recommit(m);
        _reject(a.addr, 0, _spendCalldata(_spendAs(m, i0, i1)), errBadConfig());

        m = CurveModel.copy(a);
        m.keyIds[2] = keccak256(abi.encode("glaux.test.spend-sequences.key-id", a.addr));
        m.pqRoot = GlauxRef.pqRoot(m.pqEpoch, m.keyIds);
        CurveModel.recommit(m);
        _reject(a.addr, 0, _spendCalldata(_spendAs(m, i0, i1)), errBadConfig());

        m = CurveModel.copy(a);
        m.pqEpoch = a.pqEpoch + 1;
        m.pqRoot = GlauxRef.pqRoot(m.pqEpoch, m.keyIds);
        CurveModel.recommit(m);
        _reject(a.addr, 0, _spendCalldata(_spendAs(m, i0, i1)), errBadConfig());

        // An opaque slot hash replaced in the opening only: X stays, the account derives another c.
        for (uint8 k = 0; k < a.n; k++) {
            if (k == i0 || k == i1) continue;
            m = CurveModel.copy(a);
            m.slotHashes[k] = GlauxRef.slotHash(m.kinds[k], CurveSigner.keyOf(m.kinds[k], _freshSk(a.addr, 100 + k)));
            _reject(a.addr, 0, _spendCalldata(_spendAs(m, i0, i1)), errBadConfig());
        }
    }

    // S-07 (spend part): a spend that opens the configuration of a change not yet delivered is rejected; once the
    // change is applied the same bytes are valid.
    function test_SPEND_4_badConfig_S07_openingOfPendingChangeUntilApplied() public {
        for (uint256 li = 0; li < LAYOUTS; li++) {
            Acct memory a = _fresh("S07.pending", li, 0);
            uint8 last = a.n - 1;
            ConfigOp memory change =
                _replaceOp(a, 0, 1, last, a.kinds[last], _freshSk(a.addr, last), _freshSalt(a.addr, last));
            SpendOp memory early = _spendAs(change.next, 0, last);
            // Steps 1-3 pass; step 4: the opening is that of the change not yet applied.
            _reject(a.addr, 0, _spendCalldata(early), errBadConfig());
            _applyConfig(a, change);
            _acceptSpend(change.next, early, 0, 0);
        }
    }

    // S-07 (spend part): an ADD built on an altered predecessor is rejected and leaves n = 3; spends keep opening the
    // real three-slot configuration and the four-slot opening that ADD would have produced stays uncommitted.
    function test_SPEND_4_badConfig_S07_afterAddOnAlteredPredecessor() public {
        for (uint256 li = 0; li < THREE_SLOT_LAYOUTS; li++) {
            for (uint8 k = 1; k <= KINDS; k++) {
                Acct memory a = _fresh("S07.altered", li, k);
                Acct memory altered = CurveModel.copy(a);
                altered.salt = _freshSalt(a.addr, 10);
                CurveModel.recommit(altered);
                ConfigOp memory add =
                    CurveOps.add(altered, 0, 1, k, _freshSk(a.addr, 3), _freshSalt(a.addr, 3), _updateNonce(a.addr));
                // CONFIG steps 1-2 pass; step 3 parses the opening of the altered predecessor: c not committed.
                _reject(a.addr, 0, _configCalldata(add), errBadConfig());
                // SPEND steps 1-3 pass; step 4: the four-slot configuration does not exist on this account.
                _reject(a.addr, 0, _spendCalldata(_spendAs(add.next, 0, 3)), errBadConfig());
                _spendEveryPair(a);
            }
        }
    }

    // ====================================================================================================== S-12

    // S-12: a call of a spend re-enters the account with a valid SEL_SPEND for the nonce the account holds during the
    // calls, with value 0 and > 0. The inner spend stops at SPEND step 2 (LOCK); the outer spend completes.
    function test_SPEND_2_badState_S12_reentrantSpendUnderLock() public {
        for (uint256 li = 0; li < LAYOUTS; li++) {
            _reentrantSpend(li, 0, 0);
            _reentrantSpend(li, REENTRY_VALUE, 1);
        }
    }

    function _reentrantSpend(uint256 li, uint256 value, uint256 variant) internal {
        Acct memory a = _fresh("S12.spend", li, variant);
        uint8 last = a.n - 1;
        SpendOp memory inner =
            CurveOps.spend(a, 0, last, DEFAULT_VALID_UNTIL, _pay(), _nonce(a.addr) + 1, block.chainid);
        Reenterer att = _reenterer(a.addr, value, _spendCalldata(inner), Reenterer.Mode.Record);
        uint256 attBalance = address(att).balance;
        // The inner spend passes step 1 (ANCHORED) and step 2 finds LOCK on: BadState, recorded by the caller. The
        // refused re-entry is a reverted frame of the account, so the outer spend is checked on state, not on logs.
        _acceptSpendState(a, _spendOp(a, 0, last, _poke(att, 0)), 0, 0);
        _assertReentryRejected(att, attBalance);
        // Outside the LOCK window the same bytes are valid: LOCK was the only cause.
        _acceptSpend(a, inner, 0, 0);
    }

    // S-12: a call of a spend re-enters the account with a valid SEL_CONFIG (REPLACE), with value 0 and > 0. The
    // inner change stops at CONFIG step 1 (LOCK); the outer spend completes.
    function test_CONFIG_1_badState_S12_replaceReenteredFromSpendCall() public {
        for (uint256 li = 0; li < LAYOUTS; li++) {
            _reentrantConfig(li, 0, 0);
            _reentrantConfig(li, REENTRY_VALUE, 1);
        }
    }

    function _reentrantConfig(uint256 li, uint256 value, uint256 variant) internal {
        Acct memory a = _fresh("S12.config", li, variant);
        uint8 last = a.n - 1;
        ConfigOp memory inner =
            _replaceOp(a, 0, 1, last, a.kinds[last], _freshSk(a.addr, last), _freshSalt(a.addr, last));
        Reenterer att = _reenterer(a.addr, value, _configCalldata(inner), Reenterer.Mode.Record);
        uint256 attBalance = address(att).balance;
        // The refused re-entry is a reverted frame of the account: the outer spend is checked on state, not on logs.
        _acceptSpendState(a, _spendOp(a, 0, last, _poke(att, 0)), 0, 0);
        _assertReentryRejected(att, attBalance);
        // Outside the LOCK window the same change is valid: LOCK was the only cause.
        _applyConfig(a, inner);
    }

    // S-12: when the call that re-entered reverts with the BadState it received, the whole spend is undone and
    // returns that revert data unchanged.
    function test_SPEND_10_badState_S12_reentryRevertPropagates() public {
        for (uint256 li = 0; li < LAYOUTS; li++) {
            _reentryBubbles(li, false);
            _reentryBubbles(li, true);
        }
    }

    function _reentryBubbles(uint256 li, bool config) internal {
        Acct memory a = _fresh("S12.bubble", li, config ? 1 : 0);
        Reenterer att = _reenterer(a.addr, 0, _reentryPayload(a, config), Reenterer.Mode.Bubble);
        uint256 attBalance = address(att).balance;
        SpendOp memory outer = _spendOp(a, 0, a.n - 1, _poke(att, OUTER_VALUE));
        // Steps 1-9 pass; step 10 runs the call, whose revert undoes the spend and propagates its reason.
        _reject(a.addr, 0, _spendCalldata(outer), errBadState());
        assertEq(address(att).balance, attBalance, "bubble: caller balance");
        assertEq(att.pokes(), 0, "bubble: caller state kept");
        // The same spend whose call does not re-enter is valid.
        att.arm(SINK, 0, "", Reenterer.Mode.Record);
        _acceptSpend(a, outer, 0, 0);
        assertEq(address(att).balance, attBalance + OUTER_VALUE, "bubble: call value");
    }

    /// @notice A valid SEL_CONFIG (REPLACE of the last slot) or a valid SEL_SPEND for the nonce held during the calls.
    function _reentryPayload(Acct memory a, bool config) internal view returns (bytes memory) {
        uint8 last = a.n - 1;
        if (config) {
            return
                _configCalldata(
                    _replaceOp(a, 0, 1, last, a.kinds[last], _freshSk(a.addr, last), _freshSalt(a.addr, last))
                );
        }
        uint64 duringCalls = _nonce(a.addr) + 1;
        return _spendCalldata(CurveOps.spend(a, 0, last, DEFAULT_VALID_UNTIL, _pay(), duringCalls, block.chainid));
    }

    // S-12, S-13: ERC-721 and ERC-1155 callbacks during a spend (LOCK on) answer their magic value, accept value,
    // add no account storage write, and answer as they do outside the spend (LOCK off).
    function test_S12_spend_hookCallbackDuringSpend_answersWithoutWrites() public {
        (bytes[3] memory hooks, bytes4[3] memory magic) = _hookCalls();
        for (uint256 h = 0; h < 3; h++) {
            _hookDuringSpend(h * 2, hooks[h], magic[h], 0);
            _hookDuringSpend(h * 2 + 1, hooks[h], magic[h], HOOK_VALUE);
        }
    }

    function _hookDuringSpend(uint256 variant, bytes memory hook, bytes4 magic, uint256 value) internal {
        Acct memory a = _fresh("S12.hook", SECP_LAYOUT, variant);
        Reenterer att = _reenterer(SINK, 0, "", Reenterer.Mode.Record);
        uint256 baselineWrites = _acceptSpend(a, _spendOp(a, 0, 1, _poke(att, 0)), 0, 0);
        att.arm(a.addr, value, hook, Reenterer.Mode.Record);
        uint256 attBalance = address(att).balance;
        uint256 hookWrites = _acceptSpend(a, _spendOp(a, 0, 1, _poke(att, 0)), 0, value);
        assertEq(hookWrites, baselineWrites, "hook: account storage write during the spend");
        assertTrue(att.lastOk(), "hook: reverted inside the spend");
        assertEq(att.lastRet(), abi.encode(magic), "hook: answer inside the spend");
        assertEq(address(att).balance, attBalance - value, "hook: value not credited");
        bytes memory outside = _callOk(a.addr, value, hook);
        assertEq(outside, att.lastRet(), "hook: answer differs with LOCK off");
    }

    // S-12: ETH sent to the account during the calls of a spend is accepted, by CALL and by transfer (2,300 gas),
    // with and without value on the call that triggers it.
    function test_S12_spend_ethToAccountDuringCalls_isAccepted() public {
        _ethDuringSpend(0, Reenterer.Mode.Record, 0);
        _ethDuringSpend(1, Reenterer.Mode.Record, OUTER_VALUE);
        _ethDuringSpend(2, Reenterer.Mode.Transfer, 0);
        _ethDuringSpend(3, Reenterer.Mode.Transfer, OUTER_VALUE);
    }

    function _ethDuringSpend(uint256 variant, Reenterer.Mode mode, uint256 outerValue) internal {
        Acct memory a = _fresh("S12.eth", SECP_LAYOUT, variant);
        Reenterer att = _reenterer(a.addr, RETURN_VALUE, "", mode);
        uint256 attBalance = address(att).balance;
        _acceptSpend(a, _spendOp(a, 0, 1, _poke(att, outerValue)), 0, RETURN_VALUE);
        assertEq(att.pokes(), 1, "eth: call not made");
        assertTrue(att.lastOk(), "eth: rejected during the spend");
        assertEq(att.lastRet().length, 0, "eth: returned data");
        assertEq(address(att).balance, attBalance + outerValue - RETURN_VALUE, "eth: sender balance");
    }

    // ====================================================================================================== S-13

    // S-13: receive hooks called with LOCK off and on give the same result and write nothing, with value 0 and > 0;
    // tokensReceived is pure (empty answer, and a revert with empty data when value is sent) in both states.
    function test_S13_hooks_lockOnAndOff_sameResultNoWrites() public {
        Acct memory a = _fresh("S13.hooks", SECP_LAYOUT, 0);
        (bytes[3] memory hooks, bytes4[3] memory magic) = _hookCalls();
        for (uint256 h = 0; h < 3; h++) {
            _hookUnderBothLockStates(a.addr, hooks[h], 0, true, abi.encode(magic[h]));
            _hookUnderBothLockStates(a.addr, hooks[h], HOOK_VALUE, true, abi.encode(magic[h]));
        }
        bytes memory tokens =
            abi.encodeCall(IReceiverHooks.tokensReceived, (HOOK_OPERATOR, HOOK_FROM, a.addr, 7, "", ""));
        _hookUnderBothLockStates(a.addr, tokens, 0, true, "");
        _hookUnderBothLockStates(a.addr, tokens, HOOK_VALUE, false, "");
    }

    function _hookUnderBothLockStates(
        address account,
        bytes memory data,
        uint256 value,
        bool succeeds,
        bytes memory ret
    ) internal {
        uint256 st = _state(account);
        assertEq(st & LOCK, 0, "test: LOCK must start off");
        _hookOnce(account, data, value, succeeds, ret);
        _setState(account, st | LOCK);
        _hookOnce(account, data, value, succeeds, ret);
        _setState(account, st);
    }

    function _hookOnce(address account, bytes memory data, uint256 value, bool succeeds, bytes memory ret) internal {
        AccountSnap memory s = _snap(account);
        Accesses memory before = _markAccesses(account);
        if (succeeds) {
            assertEq(_callOk(account, value, data), ret, "hook: answer");
        } else {
            _expectRevert(account, value, data, ret);
        }
        (, bytes32[] memory writes) = _accountAccesses(account);
        assertEq(writes.length, before.writes, "hook: storage write");
        assertEq(_state(account), s.state, "hook: state word");
        assertEq(_pqRootStored(account), s.pqRoot, "hook: PQ root");
        assertEq(account.balance, succeeds ? s.balance + value : s.balance, "hook: balance");
    }

    // ====================================================================================================== S-21

    // S-21 (nonce): from the declared state nonce = 2^40 - 2, the last spend of every pair succeeds without carry into
    // updateNonce (0 and 2^16 - 1), the flags or the commitment, and the next spend, signed on its exact digest, is
    // Overflow. Value 0 and > 0.
    function test_SPEND_7_overflow_S21_lastIncrementSucceedsThenOverflow() public {
        for (uint256 li = 0; li < LAYOUTS; li++) {
            _lastNonce(li, 0, 0, 0);
            _lastNonce(li, 1, type(uint16).max, PRESENTER_VALUE);
        }
    }

    function _lastNonce(uint256 li, uint256 variant, uint16 updateNonce, uint256 callValue) internal {
        Acct memory a = _freshAt("S21.last", li, variant, uint64(NONCE_MAX - 1), updateNonce);
        for (uint8 i0 = 0; i0 < a.n; i0++) {
            for (uint8 i1 = i0 + 1; i1 < a.n; i1++) {
                // Declared harness state: the nonce goes back to 2^40 - 2 for each pair, nothing else moves.
                _setNonce(a.addr, uint64(NONCE_MAX - 1));
                _lastSpendThenOverflow(a, i0, i1, updateNonce, callValue);
            }
        }
    }

    function _lastSpendThenOverflow(Acct memory a, uint8 i0, uint8 i1, uint16 updateNonce, uint256 callValue) internal {
        uint256 before = _state(a.addr);
        SpendOp memory op = _spendOp(a, i0, i1, _pay());
        assertEq(op.nonce, NONCE_MAX - 1, "test: nonce of the last spend");
        _acceptSpend(a, op, callValue, 0);
        _assertNoCarry(_state(a.addr), before, updateNonce);
        _assertNoModule(a.addr);
        // Steps 1-6 pass; step 7 stops at nonce = 2^40 - 1 before d is computed or any value moves.
        _reject(a.addr, callValue, _spendCalldata(_spendOp(a, i0, i1, _pay())), errOverflow());
        _assertNoModule(a.addr);
    }

    function _assertNoCarry(uint256 st, uint256 before, uint16 updateNonce) internal pure {
        assertEq(CurveRef.nonceOf(st), NONCE_MAX, "nonce: last value");
        assertEq(CurveRef.updateNonceOf(st), updateNonce, "nonce: carry into updateNonce");
        assertEq(CurveRef.flagsOf(st), ANCHORED | ROTATED, "nonce: carry into the flags");
        assertEq(CurveRef.commitmentHighOf(st), CurveRef.commitmentHighOf(before), "nonce: carry into commitment");
    }

    // S-21 (nonce): the declared state nonce = 2^40 - 1 rejects every pair, signed on the exact digest, with value 0
    // and > 0 and updateNonce 0 and 2^16 - 1. The Overflow is the spend counter's own: a change still applies at
    // nonce = 2^40 - 1 and leaves it there, and spends of the new configuration are Overflow too.
    function test_SPEND_7_overflow_S21_nonceAtMaxEveryPair() public {
        for (uint256 li = 0; li < LAYOUTS; li++) {
            Acct memory a = _freshAt("S21.max", li, 0, uint64(NONCE_MAX), 0);
            _overflowEveryPair(a, 0);
            Acct memory b = _replaceSlot(a, a.n - 1, a.kinds[a.n - 1]);
            assertEq(_nonce(b.addr), NONCE_MAX, "nonce: moved by a change");
            _overflowEveryPair(b, 0);

            Acct memory c = _freshAt("S21.max", li, 1, uint64(NONCE_MAX), type(uint16).max);
            _overflowEveryPair(c, PRESENTER_VALUE);
        }
    }

    function _overflowEveryPair(Acct memory a, uint256 callValue) internal {
        for (uint8 i0 = 0; i0 < a.n; i0++) {
            for (uint8 i1 = i0 + 1; i1 < a.n; i1++) {
                SpendOp memory op = _spendOp(a, i0, i1, _pay());
                // Steps 1-6 pass (anchor, expiry, opening, signatures and Calls are well formed); step 7.
                _reject(a.addr, callValue, _spendCalldata(op), errOverflow());
            }
        }
        _assertNoModule(a.addr);
    }

    // ============================================================================================ S-09 control

    // S-09 / G-SEQ positive control: the payment batch of the sequences applies its approve and transfer, so the
    // comparisons made after every rejection can see them. Before the spend the allowance differs from the approved
    // amount; after it the allowance is the approved amount and the tokens are at the sink.
    function test_S09_spendBatch_approveAndTransferTakeEffect() public {
        for (uint256 li = 0; li < LAYOUTS; li++) {
            Acct memory a = _fresh("S09.tokens", li, 0);
            ExternalSnap memory before = _externalSnap(a.addr, new address[](0));
            assertEq(before.allowance, ALLOWANCE_BEFORE, "setup: allowance");
            assertTrue(ALLOWANCE_BEFORE != TOKEN_APPROVED, "setup: allowance equals the approved amount");
            SpendOp memory op = _spendOp(a, 0, a.n - 1, _pay());
            _acceptSpend(a, op, 0, 0);
            TokenEffects memory e = _tokenEffects(op.calls);
            assertEq(e.approvals, 1, "batch: approve calls");
            assertEq(e.transfers, 1, "batch: transfer calls");
            assertEq(_token().allowance(a.addr, TOKEN_SPENDER), TOKEN_APPROVED, "token: allowance");
            assertEq(_token().balanceOf(a.addr), before.accountTokens - TOKEN_SENT, "token: account balance");
            assertEq(_token().balanceOf(TOKEN_SINK), before.sinkTokens + TOKEN_SENT, "token: sink balance");
        }
    }

    // ================================================================================================== helpers

    /// @dev Kinds of slots 0..3 of each layout; slots j >= n are ignored.
    function _layout(uint256 li) internal pure returns (uint8 n, uint8[4] memory kinds) {
        if (li == 0) return (3, [uint8(1), 2, 3, 0]);
        if (li == 1) return (3, [uint8(4), 3, 2, 0]);
        if (li == 2) return (4, [uint8(1), 2, 3, 4]);
        if (li == 3) return (4, [uint8(1), 1, 3, 3]);
        return (4, [uint8(2), 4, 2, 4]);
    }

    function _seed(string memory tag, uint256 li, uint256 variant) internal pure returns (bytes32) {
        return keccak256(abi.encode("glaux.test.spend-sequences", tag, li, variant));
    }

    function _fresh(string memory tag, uint256 li, uint256 variant) internal returns (Acct memory) {
        return _freshAt(tag, li, variant, 0, 0);
    }

    /// @notice A funded account of layout `li` with the declared counters.
    function _freshAt(string memory tag, uint256 li, uint256 variant, uint64 nonce, uint16 updateNonce)
        internal
        returns (Acct memory a)
    {
        (uint8 n, uint8[4] memory kinds) = _layout(li);
        AccountSpec memory s = CurveModel.defaultSpec(_seed(tag, li, variant), n, kinds);
        s.nonce = nonce;
        s.updateNonce = updateNonce;
        a = _createAccount(s);
        vm.deal(a.addr, ACCOUNT_FUNDS);
        _fundTokens(a.addr);
    }

    function _freshSk(address account, uint256 tag) internal pure returns (uint256) {
        return CurveModel.deriveKey(keccak256(abi.encode("glaux.test.spend-sequences.key", account)), tag);
    }

    function _freshSalt(address account, uint256 tag) internal pure returns (bytes32) {
        return keccak256(abi.encode("glaux.test.spend-sequences.salt", account, tag));
    }

    /// @dev 1 <-> 2 and 3 <-> 4: the other kind of the same curve.
    function _siblingKind(uint8 kind) internal pure returns (uint8) {
        return kind % 2 == 1 ? kind + 1 : kind - 1;
    }

    /// @dev 1 <-> 3 and 2 <-> 4: a kind of the other curve.
    function _otherCurveKind(uint8 kind) internal pure returns (uint8) {
        return kind <= 2 ? kind + 2 : kind - 2;
    }

    /// @dev Two signing slots other than `j` (n >= 3).
    function _signersOtherThan(uint8 j) internal pure returns (uint8, uint8) {
        if (j == 0) return (1, 2);
        if (j == 1) return (0, 2);
        return (0, 1);
    }

    /// @notice The payment batch of the sequences: PAY wei to SINK, then an ERC-20 approve and transfer (plan C.4).
    function _pay() internal pure returns (ECall[] memory) {
        return _withTokenCalls(_ethPay());
    }

    /// @notice PAY wei to SINK only: a Calls blob of exactly 36 bytes.
    function _ethPay() internal pure returns (ECall[] memory) {
        return CurveOps.oneCall(SINK, PAY, "");
    }

    /// @notice The addresses whose ETH balance a rejection must leave unchanged (the account is in AccountSnap).
    function _ethWatch() internal view returns (address[] memory w) {
        w = new address[](2);
        w[0] = SINK;
        w[1] = address(this);
    }

    function _poke(Reenterer att, uint256 value) internal pure returns (ECall[] memory) {
        return CurveOps.oneCall(address(att), value, abi.encodeCall(Reenterer.poke, ()));
    }

    function _reenterer(address target, uint256 value, bytes memory payload, Reenterer.Mode mode)
        internal
        returns (Reenterer att)
    {
        att = new Reenterer();
        vm.deal(address(att), ATTACKER_FUNDS);
        att.arm(target, value, payload, mode);
    }

    function _assertReentryRejected(Reenterer att, uint256 attBalance) internal view {
        assertEq(att.pokes(), 1, "re-entry: call not made");
        assertFalse(att.lastOk(), "re-entry: accepted inside the LOCK window");
        assertEq(att.lastRet(), errBadState(), "re-entry: revert data");
        assertEq(address(att).balance, attBalance, "re-entry: value kept by the account");
    }

    /// @notice The three ERC-721/1155 hook calls and their magic answers.
    function _hookCalls() internal pure returns (bytes[3] memory hooks, bytes4[3] memory magic) {
        uint256[] memory ids = new uint256[](2);
        uint256[] memory amounts = new uint256[](2);
        ids[0] = 7;
        ids[1] = 8;
        amounts[0] = 3;
        amounts[1] = 4;
        hooks[0] = abi.encodeCall(IReceiverHooks.onERC721Received, (HOOK_OPERATOR, HOOK_FROM, 7, bytes("token")));
        hooks[1] = abi.encodeCall(IReceiverHooks.onERC1155Received, (HOOK_OPERATOR, HOOK_FROM, 7, 3, bytes("token")));
        hooks[2] = abi.encodeCall(
            IReceiverHooks.onERC1155BatchReceived, (HOOK_OPERATOR, HOOK_FROM, ids, amounts, bytes("token"))
        );
        magic[0] = ERC721_RECEIVED;
        magic[1] = ERC1155_RECEIVED;
        magic[2] = ERC1155_BATCH_RECEIVED;
    }

    /// @notice A spend by slots i0 < i1 of model `m` for the on-chain nonce of m.addr, signed by the keys of `m`.
    function _spendAs(Acct memory m, uint8 i0, uint8 i1) internal view returns (SpendOp memory) {
        return CurveOps.spend(m, i0, i1, DEFAULT_VALID_UNTIL, _pay(), _nonce(m.addr), block.chainid);
    }

    /// @notice Recomputes the digest of `op` for `account` and signs it with `sk0` / `sk1` under the opening kinds.
    function _signWith(address account, SpendOp memory op, uint256 sk0, uint256 sk1) internal pure {
        op.digest = CurveRef.spendDigest(account, op.chainId, op.nonce, op.validUntil, GlauxRef.callsHash(op.calls));
        op.sig0 = CurveSigner.sign(op.opening.kind0, sk0, account, openingVote(account, op.digest, op.opening, 0));
        op.sig1 = CurveSigner.sign(op.opening.kind1, sk1, account, openingVote(account, op.digest, op.opening, 1));
    }

    function _spendEveryPair(Acct memory a) internal {
        for (uint8 i0 = 0; i0 < a.n; i0++) {
            for (uint8 i1 = i0 + 1; i1 < a.n; i1++) {
                _acceptSpend(a, _spendOp(a, i0, i1, _pay()), 0, 0);
            }
        }
    }

    /// @notice REPLACE of slot j by a new key of `newKind`, signed by two other slots, applied and checked.
    function _replaceSlot(Acct memory a, uint8 j, uint8 newKind) internal returns (Acct memory) {
        (uint8 s0, uint8 s1) = _signersOtherThan(j);
        return _applyConfig(a, _replaceOp(a, s0, s1, j, newKind, _freshSk(a.addr, j), _freshSalt(a.addr, j)));
    }

    /// @notice Delivers a valid change: state word with updateNonce + 1 and the new commitment (spend nonce
    /// unchanged), PQ root unchanged, a single KeyChanged log. Returns the new model.
    function _applyConfig(Acct memory a, ConfigOp memory op) internal returns (Acct memory) {
        require(op.next.n != 0, "test: change breaks the index rule of its op");
        uint256 st = _state(a.addr);
        bytes32 root = _pqRootStored(a.addr);
        _recordLogs();
        _callOk(a.addr, 0, _configCalldata(op));
        assertEq(_state(a.addr), CurveRef.stateAfterConfig(st, op.next.c), "config: state word");
        assertEq(_pqRootStored(a.addr), root, "config: PQ root");
        _expectKeyChanged(a.addr, op);
        return op.next;
    }

    /// @notice Delivers a valid spend with `callValue` and checks every effect: state word st + 1 (LOCK off), PQ root,
    /// account balance (+ callValue + inflow - call values), sink balance, a single Executed(d) log, account storage
    /// writes at STATE_SLOT only, and the token balances and allowance set by the approve and transfer calls.
    /// `inflow` is ETH the calls send back to the account. Returns the number of account storage writes the spend
    /// made.
    function _acceptSpend(Acct memory a, SpendOp memory op, uint256 callValue, uint256 inflow)
        internal
        returns (uint256 writes)
    {
        _recordLogs();
        writes = _acceptSpendState(a, op, callValue, inflow);
        _expectExecuted(a.addr, op.digest);
    }

    /// @notice `_acceptSpend` without the log check: every state effect only. For a spend whose call re-enters the
    /// account and is refused: Foundry keeps the logs of that reverted re-entry, so the account logs of the spend
    /// are no evidence, and the spend is judged on its state (nonce + 1, LOCK off) instead.
    function _acceptSpendState(Acct memory a, SpendOp memory op, uint256 callValue, uint256 inflow)
        internal
        returns (uint256 writes)
    {
        SpendExpect memory e = _expectationOf(a.addr, op.calls);
        ExternalSnap memory ext = _externalSnap(a.addr, new address[](0));
        Accesses memory before = _markAccesses(a.addr);
        _callOk(a.addr, callValue, _spendCalldata(op));
        writes = _stateSlotWritesSince(a.addr, before);
        assertEq(_state(a.addr), CurveRef.stateAfterSpend(e.state), "spend: state word");
        assertEq(_pqRootStored(a.addr), e.root, "spend: PQ root");
        assertEq(a.addr.balance, e.balance + callValue + inflow - e.outflow, "spend: account balance");
        assertEq(SINK.balance, e.sinkBalance + e.toSink, "spend: sink balance");
        _assertTokenEffects(ext, op.calls);
    }

    function _expectationOf(address account, ECall[] memory cs) internal view returns (SpendExpect memory e) {
        e.state = _state(account);
        e.root = _pqRootStored(account);
        e.balance = account.balance;
        e.sinkBalance = SINK.balance;
        for (uint256 i = 0; i < cs.length; i++) {
            e.outflow += cs[i].value;
            if (cs[i].to == SINK) e.toSink += cs[i].value;
        }
    }

    /// @notice The operation reverts with exactly `err` (S-09). State word, PQ root, balance and code are unchanged,
    /// the state diff shows no storage effect on the account, and token balances, allowance and the ETH balances of
    /// SINK and of this contract equal those before. The allowance is first set to ALLOWANCE_BEFORE, which no batch
    /// approves, so an approve that ran would show.
    function _reject(address account, uint256 value, bytes memory data, bytes memory err) internal {
        _armAllowance(account);
        AccountSnap memory s = _snap(account);
        ExternalSnap memory x = _externalSnap(account, _ethWatch());
        _expectRevertNoStorageEffect(account, value, data, err);
        _assertUnchanged(account, s);
        _assertExternalUnchanged(x);
    }

    /// @dev Starts (or continues) access recording and returns the current list lengths, so that later counts are
    /// deltas whether vm.record resets the lists or not.
    function _markAccesses(address account) internal returns (Accesses memory m) {
        vm.record();
        (bytes32[] memory reads, bytes32[] memory writes) = _accountAccesses(account);
        m = Accesses(reads.length, writes.length);
    }

    function _stateSlotWritesSince(address account, Accesses memory before) internal view returns (uint256 writes) {
        (, bytes32[] memory all) = _accountAccesses(account);
        writes = all.length - before.writes;
        assertGt(writes, 0, "spend: no storage write");
        for (uint256 i = before.writes; i < all.length; i++) {
            assertEq(all[i], bytes32(STATE_SLOT), "spend: write outside STATE_SLOT");
        }
    }

    function _assertNoModule(address account) internal view {
        assertEq(vm.load(account, bytes32(MODULE_SLOT)), bytes32(0), "module slot written");
        assertEq(vm.load(account, bytes32(MODULE_HASH_SLOT)), bytes32(0), "module hash slot written");
    }
}

/// @notice S-03 and S-08 across two worlds, and the birth family of V-05 inside SEL_UPDATE_SPEND (spec 7.4,
/// updateAndSpend; specification order UPDSPEND). The account is born by a journaled birth in each world; every
/// delivery is a journaled action with its outcome and projection oracle (SpendWorldBase).
/// @dev Changes are delivered either alone (SEL_CONFIG) or as blocks of SEL_UPDATE_SPEND before a spend. In an
/// accepted updateAndSpend the KeyChanged of each block precede the events of the calls and Executed: applyUpdate
/// emits KeyChanged (spec 7.4, line 1940), and the spend runs after every block (lines 1948-1952). Certificates,
/// MIGRA and pqSetModule across two chains belong to the post-quantum suite.
contract SpendWorldSequencesTest is SpendWorldBase {
    /// @dev A change and the slots that spend on the configuration it installs.
    struct Branch {
        ConfigOp op;
        uint8 i0;
        uint8 i1;
    }

    // ===================================================================================================== S-03

    // S-03 (spend side; a declared fork limit): two different changes with the same updateNonce, one applied in
    // each world. Both are accepted, one per world; neither world converges: the change of the other branch opens the
    // birth configuration, which neither world commits any more (CONFIG 3, BadConfig). Each world spends on its own
    // branch, and the spend of the other branch is BadConfig (SPEND 4, opening of another configuration). Here the
    // same two slots sign both changes and the changes replace the same slot with keys of different kinds.
    function test_S03_twoChangesWithOneUpdateNonce_oneAcceptedPerWorld() public {
        Worlds memory f = _openWorlds(_worldSeed("S03.branches"), 3, [uint8(3), 1, 4, 0], new address[](0));
        _bear(f, WORLD_A);
        _bear(f, WORLD_B);
        Branch memory x = Branch(CurveOps.replace(f.a, 0, 1, 2, 2, _sk(1), _salt(1), 0), 0, 2);
        Branch memory y = Branch(CurveOps.replace(f.a, 0, 1, 2, 3, _sk(2), _salt(2), 0), 1, 2);
        _twoBranches(f, x, y);
    }

    // S-03, three devices of one holder (A hostile, H1 and H2 honest; declared limit of diverging branches): A and
    // H1 sign the change of branch X (H2's slot replaced), A and H2 the change of branch Y (H1's slot replaced), with
    // the same updateNonce. Both branches are accepted, one per world, and no honest device approved both. Each world
    // then spends on its branch with its honest device and the new key.
    function test_S03_threeDevices_eachHonestDeviceApprovesOneBranch() public {
        Worlds memory f = _openWorlds(_worldSeed("S03.devices"), 3, [uint8(4), 3, 1, 0], new address[](0));
        _bear(f, WORLD_A);
        _bear(f, WORLD_B);
        Branch memory x = Branch(CurveOps.replace(f.a, 0, 1, 2, 2, _sk(3), _salt(3), 0), 1, 2);
        Branch memory y = Branch(CurveOps.replace(f.a, 0, 2, 1, 4, _sk(4), _salt(4), 0), 1, 2);
        assertEq(x.op.u.opening.i0, 0, "X: the hostile device signs");
        assertEq(x.op.u.opening.i1, 1, "X: H1 signs");
        assertEq(y.op.u.opening.i0, 0, "Y: the hostile device signs");
        assertEq(y.op.u.opening.i1, 2, "Y: H2 signs");
        _twoBranches(f, x, y);
    }

    function _twoBranches(Worlds memory f, Branch memory x, Branch memory y) internal {
        assertEq(x.op.updateNonce, 1, "S-03: X is not the first change");
        assertEq(y.op.updateNonce, 1, "S-03: Y is not the first change");
        assertTrue(x.op.next.c != y.op.next.c, "S-03: the two changes install one configuration");
        _worldAccept(
            f, WORLD_A, _configCalldata(x.op), _logs(_keyChangedLog(f.a.addr, x.op)), _configs(x.op.next.c), false
        );
        _worldAccept(
            f, WORLD_B, _configCalldata(y.op), _logs(_keyChangedLog(f.a.addr, y.op)), _configs(y.op.next.c), false
        );
        _worldReject(f, WORLD_A, _configCalldata(y.op), errBadConfig());
        _worldReject(f, WORLD_B, _configCalldata(x.op), errBadConfig());

        _worldReject(f, WORLD_A, _spendCalldata(_spendFor(y.op.next, y.i0, y.i1, 0, WORLD_A)), errBadConfig());
        _worldReject(f, WORLD_B, _spendCalldata(_spendFor(x.op.next, x.i0, x.i1, 0, WORLD_B)), errBadConfig());
        SpendOp memory sx = _spendFor(x.op.next, x.i0, x.i1, 0, WORLD_A);
        SpendOp memory sy = _spendFor(y.op.next, y.i0, y.i1, 0, WORLD_B);
        _worldAccept(f, WORLD_A, _spendCalldata(sx), _payLogs(_noLogs(), f.a.addr, sx.digest), _configs(), true);
        _worldAccept(f, WORLD_B, _spendCalldata(sy), _payLogs(_noLogs(), f.a.addr, sy.digest), _configs(), true);

        WorldSwap.activate(f.s, WORLD_A);
        assertEq(_commitmentHigh(f.a.addr), _high(x.op.next.c), "A: commits branch X");
        assertEq(_updateNonce(f.a.addr), 1, "A: update nonce");
        WorldSwap.activate(f.s, WORLD_B);
        assertEq(_commitmentHigh(f.a.addr), _high(y.op.next.c), "B: commits branch Y");
        assertEq(_updateNonce(f.a.addr), 1, "B: update nonce");
    }

    // ===================================================================================================== S-08

    // S-08 (spend side, lazy delivery): world A applies change X (SEL_CONFIG), then delivers change Z, signed on the
    // configuration of X, inside an updateAndSpend. World B is behind, still on the birth configuration. Z delivered
    // there alone, in an updateAndSpend or as SEL_CONFIG, opens the configuration of X, which B does not commit:
    // UPDSPEND 3 / CONFIG 3, BadConfig. Control: B accepts X and Z in order inside one updateAndSpend (spec 7.4,
    // line 1957: a network behind by k changes replays them all, in order, inside the first spend).
    function test_CONFIG_3_badConfig_S08_blockOfWorldAOnWorldBehind() public {
        Worlds memory f = _openWorlds(_worldSeed("S08.behind"), 3, [uint8(3), 4, 2, 0], new address[](0));
        (ConfigOp memory x, ConfigOp memory z) = _chainXZ(f);
        _bear(f, WORLD_A);
        _bear(f, WORLD_B);
        _applyXThenZ(f, x, z);

        SpendOp memory spB = _spendFor(z.next, 1, 2, 0, WORLD_B);
        _worldReject(f, WORLD_B, _updateAndSpend(_blocks(z), spB), errBadConfig());
        _worldReject(f, WORLD_B, _configCalldata(z), errBadConfig());
        Vm.Log[] memory kc = _logs2(_keyChangedLog(f.a.addr, x), _keyChangedLog(f.a.addr, z));
        _worldAccept(
            f,
            WORLD_B,
            _updateAndSpend(_blocks(x, z), spB),
            _payLogs(kc, f.a.addr, spB.digest),
            _configs(x.next.c, z.next.c),
            true
        );
        assertEq(_updateNonce(f.a.addr), 2, "B: both changes applied");
    }

    // S-08 (spend side): world B took the other branch Y (same updateNonce as X, spec S-03). The block Z of world A,
    // alone or after X in an updateAndSpend, opens a configuration that B does not commit (X's, or the birth one for
    // the first block X): UPDSPEND 3 / CONFIG 3, BadConfig, nothing of the spend runs. Control: B still spends on
    // its own branch.
    function test_CONFIG_3_badConfig_S08_blockOfWorldAOnOtherBranch() public {
        Worlds memory f = _openWorlds(_worldSeed("S08.branch"), 3, [uint8(3), 4, 2, 0], new address[](0));
        (ConfigOp memory x, ConfigOp memory z) = _chainXZ(f);
        ConfigOp memory y = CurveOps.replace(f.a, 0, 1, 2, 4, _sk(12), _salt(12), 0);
        _bear(f, WORLD_A);
        _bear(f, WORLD_B);
        _applyXThenZ(f, x, z);
        _worldAccept(f, WORLD_B, _configCalldata(y), _logs(_keyChangedLog(f.a.addr, y)), _configs(y.next.c), false);

        SpendOp memory spB = _spendFor(z.next, 1, 2, 0, WORLD_B);
        _worldReject(f, WORLD_B, _updateAndSpend(_blocks(z), spB), errBadConfig());
        _worldReject(f, WORLD_B, _updateAndSpend(_blocks(x, z), spB), errBadConfig());
        SpendOp memory own = _spendFor(y.next, 0, 2, 0, WORLD_B);
        _worldAccept(f, WORLD_B, _spendCalldata(own), _payLogs(_noLogs(), f.a.addr, own.digest), _configs(), true);
    }

    // S-08 (spend side, BadAuth): both worlds commit the same configuration with different update nonces. A applied
    // X (updateNonce 1); B applied X and then W, a REPLACE of slot 2 by the key it already holds with the salt it
    // already has (allowed: the candidate may equal the replaced slot, V-15), so B commits X's configuration with
    // updateNonce 2. Z, signed in A for updateNonce 2, reaches step 11 in B (opening, salt, root, index, candidate,
    // nonce bound all pass) and fails there, because B's digest carries updateNonce 3: UPDSPEND 3 / CONFIG 11,
    // BadAuth, also as SEL_CONFIG. Its twin signed in B for updateNonce 3 is BadAuth in A. Each is accepted at home.
    function test_CONFIG_11_badAuth_S08_blockOfWorldAOnSameConfigurationOtherUpdateNonce() public {
        Worlds memory f = _openWorlds(_worldSeed("S08.nonce"), 3, [uint8(3), 4, 2, 0], new address[](0));
        (ConfigOp memory x, ConfigOp memory z) = _chainXZ(f);
        ConfigOp memory w = CurveOps.replace(x.next, 0, 1, 2, 1, _sk(10), _salt(10), 1);
        ConfigOp memory zB = CurveOps.replace(x.next, 0, 2, 1, 3, _sk(11), _salt(11), 2);
        assertEq(w.next.c, x.next.c, "fixture: W does not keep the configuration of X");
        assertEq(zB.next.c, z.next.c, "fixture: the twins install different configurations");
        _bear(f, WORLD_A);
        _bear(f, WORLD_B);
        _worldAccept(f, WORLD_A, _configCalldata(x), _logs(_keyChangedLog(f.a.addr, x)), _configs(x.next.c), false);
        _worldAccept(f, WORLD_B, _configCalldata(x), _logs(_keyChangedLog(f.a.addr, x)), _configs(x.next.c), false);
        _worldAccept(f, WORLD_B, _configCalldata(w), _logs(_keyChangedLog(f.a.addr, w)), _configs(w.next.c), false);

        SpendOp memory spA = _spendFor(z.next, 1, 2, 0, WORLD_A);
        SpendOp memory spB = _spendFor(z.next, 1, 2, 0, WORLD_B);
        _worldReject(f, WORLD_B, _updateAndSpend(_blocks(z), spB), errBadAuth());
        _worldReject(f, WORLD_B, _configCalldata(z), errBadAuth());
        _worldReject(f, WORLD_A, _updateAndSpend(_blocks(zB), spA), errBadAuth());
        _worldAccept(
            f,
            WORLD_A,
            _updateAndSpend(_blocks(z), spA),
            _payLogs(_logs(_keyChangedLog(f.a.addr, z)), f.a.addr, spA.digest),
            _configs(z.next.c),
            true
        );
        _worldAccept(
            f,
            WORLD_B,
            _updateAndSpend(_blocks(zB), spB),
            _payLogs(_logs(_keyChangedLog(f.a.addr, zB)), f.a.addr, spB.digest),
            _configs(zB.next.c),
            true
        );
    }

    /// @dev X: REPLACE of slot 2 by a P-256 key, signed by slots 0 and 1 for updateNonce 1. Z: on X's configuration,
    /// REPLACE of slot 1 by a secp256k1 key, signed by slots 0 and 2 (the new key of X) for updateNonce 2.
    function _chainXZ(Worlds memory f) internal pure returns (ConfigOp memory x, ConfigOp memory z) {
        x = CurveOps.replace(f.a, 0, 1, 2, 1, _sk(10), _salt(10), 0);
        z = CurveOps.replace(x.next, 0, 2, 1, 3, _sk(11), _salt(11), 1);
    }

    /// @dev World A: X as SEL_CONFIG, then Z inside an updateAndSpend with a spend on Z's configuration.
    function _applyXThenZ(Worlds memory f, ConfigOp memory x, ConfigOp memory z) internal {
        _worldAccept(f, WORLD_A, _configCalldata(x), _logs(_keyChangedLog(f.a.addr, x)), _configs(x.next.c), false);
        SpendOp memory spA = _spendFor(z.next, 1, 2, 0, WORLD_A);
        _worldAccept(
            f,
            WORLD_A,
            _updateAndSpend(_blocks(z), spA),
            _payLogs(_logs(_keyChangedLog(f.a.addr, z)), f.a.addr, spA.digest),
            _configs(z.next.c),
            true
        );
        assertEq(_updateNonce(f.a.addr), 2, "A: both changes applied");
    }

    // ============================================================================== V-05 inside updateAndSpend

    // UPDSPEND 3 / CONFIG 11; V-05 (birth family; spec 5.7, lines 1174 and 1202-1207, and 5.8, line 1248: a
    // birth proof authorises no funds and no change). The account is born in both worlds; the proof its birth
    // published for each revealed slot
    // (the bytes of the journaled BirthSegment) replaces sig0, sig1 or both of the block inside an updateAndSpend.
    // Steps 1-10 pass, step 11 fails: BadAuth, nothing of the spend runs. The honest updateAndSpend is then accepted
    // in each world. Signers: slots 0 (WebAuthn) and 1 (EIP-712); slot 3 replaced by a P-256 key.
    function test_CONFIG_11_badAuth_V05_birthProofAsBlockSignature() public {
        Worlds memory f = _openWorlds(_worldSeed("V05.block"), 4, [uint8(2), 4, 1, 3], new address[](0));
        _bear(f, WORLD_A);
        _bear(f, WORLD_B);
        ConfigOp memory x = CurveOps.replace(f.a, 0, 1, 3, 1, _sk(20), _salt(20), 0);
        SpendOp memory spA = _spendFor(x.next, 1, 2, 0, WORLD_A);
        ESig memory p0 = _birthProof(f, 0);
        ESig memory p1 = _birthProof(f, 1);
        for (uint256 v = 0; v < 3; v++) {
            EUpdate memory u = _copyUpdate(x.u);
            if (v != 1) u.sig0 = p0;
            if (v != 0) u.sig1 = p1;
            _worldReject(f, WORLD_A, _updateAndSpend(_one(u), spA), errBadAuth());
            if (v == 2) {
                _worldReject(f, WORLD_B, _updateAndSpend(_one(u), _spendFor(x.next, 1, 2, 0, WORLD_B)), errBadAuth());
            }
        }
        _acceptHonest(f, x, 1, 2);
    }

    // UPDSPEND 3 / CONFIG 12; V-05, V-15 (birth family, possession): sig0 and sig1 of the block are valid; the
    // possession signature of the candidate is a birth-form proof of its new slot instead of the change digest:
    // wrap(BIRTH_TYPEHASH, c, 3, subject) for this account with the current c, and wrap(BIRTH_TYPEHASH, c', 3,
    // subject) for create2(c') with c' the configuration after the change (its EIP-712 domain for kind 4). Steps 1-11
    // pass, step 12 fails: BadAuth. The honest updateAndSpend is then accepted in each world.
    function test_CONFIG_12_badAuth_V05_birthProofAsPossession() public {
        Worlds memory f = _openWorlds(_worldSeed("V05.possession"), 4, [uint8(2), 4, 1, 3], new address[](0));
        _bear(f, WORLD_A);
        _bear(f, WORLD_B);
        ConfigOp memory x = CurveOps.replace(f.a, 0, 2, 3, 4, _sk(21), _salt(21), 0);
        SpendOp memory spA = _spendFor(x.next, 1, 3, 0, WORLD_A);
        address nextAddr = CurveRef.accountAddress(x.next.c, IMPL);
        assertTrue(nextAddr != f.a.addr, "fixture: the next configuration has this address");
        bytes32[2] memory ds = [
            WorldBirth.birthDigest(f.a.addr, f.a.c, 3, x.subject),
            WorldBirth.birthDigest(nextAddr, x.next.c, 3, x.subject)
        ];
        address[2] memory domains = [f.a.addr, nextAddr];
        for (uint256 v = 0; v < 2; v++) {
            EUpdate memory u = _copyUpdate(x.u);
            u.newSig = CurveSigner.sign(u.newKind, x.newSk, domains[v], ds[v]);
            _worldReject(f, WORLD_A, _updateAndSpend(_one(u), spA), errBadAuth());
        }
        _acceptHonest(f, x, 1, 3);
    }

    // UPDSPEND 4 / SPEND 9; V-05 (birth family on the final spend): the block is honest; the final spend reveals
    // slots 1 (EIP-712) and 2 (P-256), unchanged since the birth, and the proof the birth published for slot 1, for
    // slot 2, or both, replaces its signature. The block passes, the final spend fails at step 9: BadAuth, the change
    // is undone with the rest. The honest updateAndSpend is then accepted in each world.
    function test_SPEND_9_badAuth_V05_birthProofAsFinalSpendSignature() public {
        Worlds memory f = _openWorlds(_worldSeed("V05.final-spend"), 4, [uint8(2), 4, 1, 3], new address[](0));
        _bear(f, WORLD_A);
        _bear(f, WORLD_B);
        ConfigOp memory x = CurveOps.replace(f.a, 0, 3, 0, 3, _sk(22), _salt(22), 0);
        ESig memory p1 = _birthProof(f, 1);
        ESig memory p2 = _birthProof(f, 2);
        for (uint256 v = 0; v < 3; v++) {
            SpendOp memory sp = _spendFor(x.next, 1, 2, 0, WORLD_A);
            if (v != 1) sp.sig0 = p1;
            if (v != 0) sp.sig1 = p2;
            _worldReject(f, WORLD_A, _updateAndSpend(_blocks(x), sp), errBadAuth());
        }
        _acceptHonest(f, x, 1, 2);
    }

    /// @dev The honest updateAndSpend of block `x` and a spend by slots i0, i1 of its configuration, in each world.
    function _acceptHonest(Worlds memory f, ConfigOp memory x, uint8 i0, uint8 i1) internal {
        for (uint8 world = 0; world < 2; world++) {
            SpendOp memory sp = _spendFor(x.next, i0, i1, 0, world);
            _worldAccept(
                f,
                world,
                _updateAndSpend(_blocks(x), sp),
                _payLogs(_logs(_keyChangedLog(f.a.addr, x)), f.a.addr, sp.digest),
                _configs(x.next.c),
                true
            );
        }
    }

    // ================================================================================================== helpers

    /// @notice The proof that the journaled birth published for slot j: CurveSig of wrap(BIRTH_TYPEHASH, c, j,
    /// slotHash[j]) by the slot's key. Checked against the bytes of slot j's element in the BirthSegment.
    function _birthProof(Worlds memory f, uint8 j) internal pure returns (ESig memory s) {
        uint256 at = WorldBirth.hashOpening(f.w).length;
        for (uint8 i = 0; i < j; i++) {
            at += _proofElement(f, i, _proofOf(f, i)).length;
        }
        s = _proofOf(f, j);
        bytes memory el = _proofElement(f, j, s);
        assertEq(_slice(f.w.segment, at, el.length), el, "fixture: not the proof the birth published");
    }

    function _proofOf(Worlds memory f, uint8 j) internal pure returns (ESig memory) {
        bytes32 d = WorldBirth.birthDigest(f.a.addr, f.a.c, j, f.a.slotHashes[j]);
        return CurveSigner.sign(f.a.kinds[j], f.a.sks[j], f.a.addr, d);
    }

    function _proofElement(Worlds memory f, uint8 j, ESig memory s) internal pure returns (bytes memory) {
        return abi.encodePacked(f.a.kinds[j], f.a.keys[j], GlauxEncoder.curveSig(s));
    }

    function _slice(bytes memory b, uint256 at, uint256 len) internal pure returns (bytes memory out) {
        require(at + len <= b.length, "test: slice out of range");
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = b[at + i];
        }
    }

    function _copyUpdate(EUpdate memory u) internal pure returns (EUpdate memory) {
        return abi.decode(abi.encode(u), (EUpdate));
    }

    function _one(EUpdate memory u) internal pure returns (EUpdate[] memory b) {
        b = new EUpdate[](1);
        b[0] = u;
    }

    function _logs2(Vm.Log memory a, Vm.Log memory b) internal pure returns (Vm.Log[] memory out) {
        out = new Vm.Log[](2);
        out[0] = a;
        out[1] = b;
    }

    function _high(bytes32 c) internal pure returns (uint256) {
        return CurveRef.commitmentHighOf(CurveRef.withCommitment(0, c));
    }

    function _sk(uint256 tag) internal pure returns (uint256) {
        return CurveModel.deriveKey(keccak256("glaux.test.spend-world-sequences.key"), tag);
    }

    function _salt(uint256 tag) internal pure returns (bytes32) {
        return keccak256(abi.encode("glaux.test.spend-world-sequences.salt", tag));
    }
}
