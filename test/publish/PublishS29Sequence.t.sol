// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {EHashOpening} from "../lib/GlauxEncoder.sol";
import {Acct, SpendOp, CurveOps, CurveModel} from "../spend/CurveFixture.sol";
import {PublishPathKit, PubBlock, PubChain, BlockReq} from "./PublishPathKit.sol";

/// @notice S-29 and LIJ-01 on real paths of the curve operations (spec §5.4 configuration state, §7.4, §7.9 steps
/// 1-5). From a real birth, n = 3 and n = 4, a sequence of publications, a spend, SEL_CONFIG (REPLACE, ADD, REMOVE,
/// INIT_RESERVE 0 -> 1, INIT_RESERVE 1 -> 2), SEL_UPDATE_SPEND with 1, 2 and 3 blocks and a return to an identical
/// opening runs on one copy. After every step every opening seen so far is offered to publishConfig by a random
/// caller, and the outcome is compared with a model.
/// @dev The model is the set of configuration states (updateNonce, pqEpoch) published with surviving effects on the
/// copy, and the current configuration. For each attempt: the current opening with its pair not in the set ->
/// success, one Configured from the account, PUBLISHED_SLOT = key(pair), the other four slots unchanged; the current
/// opening with its pair in the set -> Duplicate; any other opening (earlier, or intermediate in a bundle) ->
/// BadConfig. Negatives run with value 0 and > 0; successes alternate value 0 and > 0. The five slots and the logs are
/// compared after every attempt; after every step PUBLISHED_SLOT is the key of the last surviving publication (I-11).
/// The configuration part of S-29 that needs certificates, MIGRA, PQ spends and pqSetModule is not reachable here.
contract PublishS29SequenceTest is PublishPathKit {
    uint256 private constant SEEN_CAP = 48;

    /// @dev The model of S-29: per copy, the keys of the pairs published with surviving effects.
    mapping(address => mapping(uint256 => bool)) private publishedPairs;

    /// @dev One run on one copy. `cur` is the current configuration and `u` its updateNonce; `seen` holds every
    /// opening seen so far (with repetitions); `lastKey` is the key of the last surviving publication (0 before the
    /// first); `successes` counts the surviving publications.
    struct Run {
        Acct cur;
        uint16 u;
        EHashOpening[] seen;
        uint256 seenLen;
        uint256 lastKey;
        uint256 successes;
        bytes32 tag;
    }

    /// @notice S-29 for n = 3 and n = 4 from a real birth; see the contract notice for the steps and the model.
    function test_S29_realPaths_oncePerPair_anyCallerAnyValue() public {
        _run(3, [uint8(3), 4, 1, 0], 0xC301);
        _run(4, [uint8(4), 3, 2, 1], 0xC401);
    }

    function _run(uint8 n, uint8[4] memory kinds, uint256 seed) private {
        Run memory r;
        r.cur = bornReal(n, kinds, seed);
        r.seen = new EHashOpening[](SEEN_CAP);
        r.tag = keccak256(abi.encode("glaux.test.publish.s29", seed));
        _see(r, r.cur);

        _publishStep(r); // publish: success
        _attemptAll(r);
        _publishStep(r); // publish: Duplicate
        _attemptAll(r);
        _spendStep(r);
        _attemptAll(r);
        _publishStep(r);
        _attemptAll(r);

        _configStep(r, reqReplace(2, 3));
        _configStep(r, reqResize(r.cur, 2)); // n = 3: ADD; n = 4: REMOVE
        _configStep(r, reqResize(r.cur, 1)); // the other one
        _configStep(r, reqReserve()); // INIT_RESERVE 0 -> 1
        _configStep(r, reqReserve()); // INIT_RESERVE 1 -> 2
        assertEq(r.cur.pqEpoch, 2, "fixture: pqEpoch after two INIT_RESERVE blocks");

        _bundleStep(r, reqs1(reqReplace(0, 3)));
        _bundleStep(r, reqs2(reqResize(r.cur, 4), reqReplace(1, 4))); // ADD or REMOVE, then REPLACE
        _bundleStep(r, reqs3(reqResize(r.cur, 2), reqReplace(2, 1), reqReplace(0, 4))); // the other resize first

        _returnToIdentical(r);
    }

    // ================================================================================================ steps

    /// @dev One attempt of the current opening.
    function _publishStep(Run memory r) private {
        _attempt(r, openingOf(r.cur));
        assertEq(publishedOf(r.cur.addr), r.lastKey, "I-11: PUBLISHED_SLOT after a publish step");
    }

    /// @dev A real spend with one ETH transfer: the configuration state does not change.
    function _spendStep(Run memory r) private {
        address acct = r.cur.addr;
        uint256 accountBalance = acct.balance;
        uint256 recipientBalance = RECIPIENT.balance;
        SpendOp memory sp = spendOn(r.cur, CurveOps.oneCall(RECIPIENT, 1 wei, ""), nonceAt(acct));
        applySpend(acct, sp);
        assertEq(acct.balance, accountBalance - 1 wei, "spend did not debit the account");
        assertEq(RECIPIENT.balance, recipientBalance + 1 wei, "spend did not credit the recipient");
        _checkCounters(r);
    }

    /// @dev One block through SEL_CONFIG, then the attempts.
    function _configStep(Run memory r, BlockReq memory q) private {
        PubChain memory c = buildChain(r.cur, r.u, reqs1(q), keccak256(abi.encode(r.tag, r.u)));
        _attempt(r, openingOf(c.models[1]));
        applyConfig(r.cur.addr, c.blocks[0], c.models[1]);
        r.cur = c.models[1];
        r.u += 1;
        _see(r, r.cur);
        _checkCounters(r);
        _attemptAll(r);
    }

    /// @dev Probe the upcoming openings before delivery. After the bundle, add every block opening to the seen list
    /// and check it against the final configuration.
    function _bundleStep(Run memory r, BlockReq[] memory reqs) private {
        PubChain memory c = buildChain(r.cur, r.u, reqs, keccak256(abi.encode(r.tag, r.u)));
        for (uint256 b = 1; b <= reqs.length; b++) {
            _attempt(r, openingOf(c.models[b]));
        }
        Acct memory fin = c.models[reqs.length];
        applyBundle(r.cur.addr, c, spendOn(fin, CurveOps.noCalls(), nonceAt(r.cur.addr)));
        for (uint256 b = 1; b <= reqs.length; b++) {
            _see(r, c.models[b]);
        }
        r.cur = fin;
        r.u += uint16(reqs.length);
        _checkCounters(r);
        _attemptAll(r);
    }

    /// @dev REPLACE X -> Y, then REPLACE Y -> X with newSalt equal to the salt before the first change: the opening
    /// equals the earlier one, its pair is (u + 2, e), so its publication succeeds with that key.
    function _returnToIdentical(Run memory r) private {
        Acct memory before = r.cur;
        EHashOpening memory hBefore = openingOf(before);
        uint256 keyBefore = pairKey(r.u, before.pqEpoch);
        assertTrue(publishedPairs[before.addr][keyBefore], "fixture: the state before the change is not published");

        BlockReq memory toY = reqReplace(1, 3);
        toY.newSk = CurveModel.deriveKey(keccak256(abi.encode(r.tag, "return.y")), 7);
        PubChain memory c1 = buildChain(before, r.u, reqs1(toY), keccak256(abi.encode(r.tag, "return.1")));
        applyConfig(before.addr, c1.blocks[0], c1.models[1]);
        r.cur = c1.models[1];
        r.u += 1;
        _see(r, r.cur);
        _checkCounters(r);
        _attemptAll(r);

        BlockReq memory toX = reqReplace(1, before.kinds[1]);
        toX.newSk = before.sks[1];
        (PubBlock memory back, Acct memory again) = curveBlock(r.cur, toX, before.salt, r.u);
        assertEq(again.c, before.c, "fixture: the return does not rebuild the earlier commitment");
        assertEq(openingId(openingOf(again)), openingId(hBefore), "fixture: the return opening differs");
        applyConfig(r.cur.addr, back, again);
        r.cur = again;
        r.u += 1;
        _see(r, r.cur);
        _checkCounters(r);

        uint256 keyAfter = pairKey(r.u, again.pqEpoch);
        assertEq(keyAfter, keyBefore + (uint256(2) << 32), "key of the identical opening: updateNonce + 2");
        assertFalse(publishedPairs[again.addr][keyAfter], "fixture: the new pair is already published");
        _attemptAll(r);
        assertEq(publishedOf(again.addr), keyAfter, "the identical opening was not published at (u + 2, e)");
        assertTrue(publishedPairs[again.addr][keyAfter], "the identical opening was not published");
    }

    // ============================================================================================= attempts

    /// @dev Every opening seen so far, in order, once each entry. After the loop PUBLISHED_SLOT is the key of the last
    /// surviving publication.
    function _attemptAll(Run memory r) private {
        for (uint256 i = 0; i < r.seenLen; i++) {
            uint256 mark = memMark();
            _attempt(r, r.seen[i]);
            memRelease(mark);
        }
        assertEq(publishedOf(r.cur.addr), r.lastKey, "I-11: PUBLISHED_SLOT is not the last surviving publication");
    }

    /// @dev One attempt of `h` against the model. Writes only storage and the scalar fields of `r`, so the memory it
    /// allocates can be released by the caller.
    function _attempt(Run memory r, EHashOpening memory h) private {
        address acct = r.cur.addr;
        address caller = _drawCaller(acct);
        if (openingId(h) != openingId(openingOf(r.cur))) {
            publishDirectRejects(acct, h, caller, errBadConfig());
            return;
        }
        uint256 key = pairKey(r.u, r.cur.pqEpoch);
        if (publishedPairs[acct][key]) {
            publishDirectRejects(acct, h, caller, errDuplicate());
            return;
        }
        publishDirectOk(acct, h, caller, r.successes % 2 == 0 ? 0 : PUB_VALUE, key);
        publishedPairs[acct][key] = true;
        r.lastKey = key;
        r.successes += 1;
    }

    /// @dev The account itself, this contract, a fixed third party or a random address without code.
    function _drawCaller(address acct) private returns (address) {
        uint256 w = uint256(nextWord());
        uint256 sel = w % 4;
        if (sel == 0) return acct;
        if (sel == 1) return address(this);
        if (sel == 2) return CALLER;
        address c = address(uint160(bound(w >> 8, 0x10000, type(uint160).max)));
        if (c.code.length != 0 || c == acct || c == address(vm)) return CALLER;
        return c;
    }

    // ============================================================================================== helpers

    function _see(Run memory r, Acct memory a) private pure {
        require(r.seenLen < SEEN_CAP, "fixture: seen list full");
        r.seen[r.seenLen++] = openingOf(a);
    }

    /// @dev The on-chain updateNonce is the model's, and the model's opening opens the stored commitment.
    function _checkCounters(Run memory r) private view {
        assertEq(updateNonceAt(r.cur.addr), r.u, "updateNonce of the copy differs from the model");
        assertEq(commitmentOf(openingOf(r.cur)), r.cur.c, "fixture: model opening and commitment");
        assertEq(pqRootOf(r.cur.addr), r.cur.pqRoot, "PQ root of the copy differs from the model");
    }
}
