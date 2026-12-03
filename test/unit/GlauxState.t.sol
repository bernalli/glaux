// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {HarnessTest, GlauxGen, Rng} from "../lib/GlauxEncoder.sol";
import {ILibHarness, StateOut} from "../harness/ILibHarness.sol";

/// @notice Plan D.4, state word (spec 5.4): counters, overflow at and around every boundary, flag guards, the two
/// storage slots, decodeState and the module word.
/// @dev Values are written from spec 5.4 here, independently of the constants under test.
contract GlauxStateTest is HarnessTest {
    uint256 internal constant NONCE_MASK = 2 ** 40 - 1;
    uint256 internal constant UPDATE_MAX = 2 ** 16 - 1;
    uint256 internal constant B_MODE_PQ = 1 << 56;
    uint256 internal constant B_LOCK = 1 << 57;
    uint256 internal constant B_ROTATED = 1 << 58;
    uint256 internal constant B_UPGRADED = 1 << 59;
    uint256 internal constant B_ANCHORED = 1 << 60;
    // Python: int.from_bytes(keccak(b"glaux.account.state"), "big") - 1, and the same for "glaux.account.pqRoot".
    bytes32 internal constant SLOT_STATE = 0x3550438b409726a1b544ab7c4b3cea9bb069be6d895c0315fa8c17f793549052;
    bytes32 internal constant SLOT_PQ_ROOT = 0x990adddccb028b885bf2ceddbae5dccd5734778017110bafa2e908185cadb6fb;

    // ------------------------------------------------------------------ counters

    function test_D4_nonceAndUpdateNonceFields() public view {
        Rng memory r = Rng(keccak256("seed.state.fields"));
        for (uint256 i = 0; i < 16; i++) {
            uint256 st = GlauxGen.next(r);
            assertEq(h.nonceOf(st), st & NONCE_MASK);
            assertEq(h.updateNonceOf(st), (st >> 40) & UPDATE_MAX);
        }
        assertEq(h.nonceOf(type(uint256).max), NONCE_MASK);
        assertEq(h.updateNonceOf(type(uint256).max), UPDATE_MAX);
        assertEq(h.nonceOf(0), 0);
        assertEq(h.updateNonceOf(NONCE_MASK), 0);
    }

    function test_D4_bumpNonce_aroundBoundary() public view {
        uint256 high = (uint256(keccak256("high")) << 61) | B_ANCHORED | B_ROTATED | (1234 << 40);
        assertEq(h.bumpNonce(high), high + 1);
        assertEq(h.bumpNonce(high | (NONCE_MASK - 2)), high | (NONCE_MASK - 1));
        // NONCE_MAX - 1 -> NONCE_MAX is the last bump.
        assertEq(h.bumpNonce(high | (NONCE_MASK - 1)), high | NONCE_MASK);
        assertEq(h.bumpNonce(0), 1);
    }

    function test_D4_bumpNonce_atMax_Overflow() public {
        uint256[3] memory sts = [NONCE_MASK, NONCE_MASK | B_ANCHORED | (UPDATE_MAX << 40), type(uint256).max];
        for (uint256 i = 0; i < 3; i++) {
            expectErr(abi.encodeCall(ILibHarness.bumpNonce, (sts[i])), errOverflow());
        }
    }

    function test_D4_bumpUpdateNonce_aroundBoundary() public view {
        uint256 other = (uint256(keccak256("high")) << 61) | B_ANCHORED | 77;
        assertEq(h.bumpUpdateNonce(other), other + (1 << 40));
        assertEq(h.bumpUpdateNonce(other | ((UPDATE_MAX - 1) << 40)), other | (UPDATE_MAX << 40));
        // A full nonce field does not carry into the update counter.
        uint256 fullNonce = NONCE_MASK | (5 << 40);
        assertEq(h.bumpUpdateNonce(fullNonce), NONCE_MASK | (6 << 40));
    }

    function test_D4_bumpUpdateNonce_atMax_Overflow() public {
        uint256[3] memory sts = [UPDATE_MAX << 40, (UPDATE_MAX << 40) | B_ANCHORED | 5, type(uint256).max];
        for (uint256 i = 0; i < 3; i++) {
            expectErr(abi.encodeCall(ILibHarness.bumpUpdateNonce, (sts[i])), errOverflow());
        }
    }

    function test_D4_bumpEpoch_aroundBoundary() public {
        assertEq(h.bumpEpoch(0), 1);
        assertEq(h.bumpEpoch(1), 2);
        assertEq(h.bumpEpoch(type(uint32).max - 2), type(uint32).max - 1);
        assertEq(h.bumpEpoch(type(uint32).max - 1), type(uint32).max);
        expectErr(abi.encodeCall(ILibHarness.bumpEpoch, (type(uint32).max)), errOverflow());
    }

    // ------------------------------------------------------------------ flag guards

    function test_D4_requireAnchored() public {
        h.requireAnchored(B_ANCHORED);
        h.requireAnchored(type(uint256).max);
        expectErr(abi.encodeCall(ILibHarness.requireAnchored, (0)), errBadState());
        expectErr(abi.encodeCall(ILibHarness.requireAnchored, (type(uint256).max & ~B_ANCHORED)), errBadState());
    }

    function test_D4_requireClear() public {
        uint256 mask = B_LOCK | B_MODE_PQ | B_UPGRADED;
        uint256 others = type(uint256).max & ~mask;
        h.requireClear(others, mask);
        h.requireClear(0, mask);
        h.requireClear(type(uint256).max, 0);
        uint256[3] memory bits = [B_LOCK, B_MODE_PQ, B_UPGRADED];
        for (uint256 i = 0; i < 3; i++) {
            expectErr(abi.encodeCall(ILibHarness.requireClear, (bits[i], mask)), errBadState());
            expectErr(abi.encodeCall(ILibHarness.requireClear, (others | bits[i], mask)), errBadState());
        }
    }

    // ------------------------------------------------------------------ storage slots

    function test_D4_loadStoreState() public {
        vm.store(address(h), SLOT_STATE, bytes32(uint256(0xabc)));
        assertEq(h.loadState(), 0xabc);
        h.storeState(B_ANCHORED | 9);
        assertEq(uint256(vm.load(address(h), SLOT_STATE)), B_ANCHORED | 9);
        assertEq(vm.load(address(h), SLOT_PQ_ROOT), bytes32(0));
        assertEq(h.loadState(), B_ANCHORED | 9);
    }

    function test_D4_loadStorePqRoot() public {
        vm.store(address(h), SLOT_PQ_ROOT, keccak256("root"));
        assertEq(h.loadPqRoot(), keccak256("root"));
        h.storePqRoot(keccak256("root2"));
        assertEq(vm.load(address(h), SLOT_PQ_ROOT), keccak256("root2"));
        assertEq(vm.load(address(h), SLOT_STATE), bytes32(0));
        assertEq(h.loadState(), 0);
    }

    // ------------------------------------------------------------------ decodeState

    function test_D4_decodeState_fields() public view {
        Rng memory r = Rng(keccak256("seed.state.decode"));
        for (uint256 i = 0; i < 16; i++) {
            uint256 st = GlauxGen.next(r);
            StateOut memory o = h.decodeState(st);
            assertEq(o.nonce, st & NONCE_MASK);
            assertEq(o.updateNonce, (st >> 40) & UPDATE_MAX);
            assertEq(o.modePq, st & B_MODE_PQ != 0);
            assertEq(o.lock, st & B_LOCK != 0);
            assertEq(o.rotated, st & B_ROTATED != 0);
            assertEq(o.upgraded, st & B_UPGRADED != 0);
            assertEq(o.anchored, st & B_ANCHORED != 0);
            assertEq(o.reserved, (st >> 61) & 7);
            assertEq(o.commitmentHigh, st >> 64);
        }
        StateOut memory z = h.decodeState(0);
        assertEq(z.nonce + z.updateNonce + z.reserved + z.commitmentHigh, 0);
        assertFalse(z.modePq || z.lock || z.rotated || z.upgraded || z.anchored);
        StateOut memory rb = h.decodeState(7 << 61);
        assertEq(rb.reserved, 7);
        assertFalse(rb.anchored);
    }

    // ------------------------------------------------------------------ module word (spec 5.4 r.810-811)

    function test_D4_packModule_knownAnswer() public view {
        // module 0x33 * 20 in bits 0-159, moduleEpoch 5 in bits 160-191.
        assertEq(
            h.packModule(0x3333333333333333333333333333333333333333, 5), 0x053333333333333333333333333333333333333333
        );
        assertEq(h.packModule(address(0), type(uint32).max), uint256(type(uint32).max) << 160);
    }

    function test_D4_unpackModule_roundTripAndIgnoresHighBits() public view {
        Rng memory r = Rng(keccak256("seed.state.module"));
        for (uint256 i = 0; i < 8; i++) {
            address m = address(uint160(GlauxGen.next(r)));
            uint32 e = uint32(GlauxGen.next(r));
            uint256 w = h.packModule(m, e);
            assertEq(w, uint256(uint160(m)) | (uint256(e) << 160));
            (address m2, uint32 e2) = h.unpackModule(w);
            assertEq(m2, m);
            assertEq(e2, e);
            (m2, e2) = h.unpackModule(w | (GlauxGen.next(r) << 192));
            assertEq(m2, m);
            assertEq(e2, e);
        }
    }
}
