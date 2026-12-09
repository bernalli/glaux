// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {StateWordPlan} from "../base/fixtures/StateWordModule.sol";
import {UpgradedKit, Photo} from "./UpgradedKit.sol";

/// @notice The comparison of the state word at the return from a delegation, on the updated branches (spec §5.10:
/// M = 0xfe00000000000000, MODE_PQ monotone and the core-slot transitions in PQ mode; §8.1 points 4 and 5; §11.1
/// return guard; §11.3 S-30).
/// On every port that delegates to the module, a module changes one bit of M at the return, in either direction:
/// BadState() of the account, pre-state of the frame intact. MODE_PQ may rise and stay, never fall. In PQ mode with
/// UPGRADED off, the nonce may advance by at most STEP_MAX, every other field of the word stays and the PQ root
/// stays nonzero. Changes undone before the return are propagated. SEL_EXEC4337 never delegates: in PQ mode it is
/// BadState() before the module pair is read.
/// @dev LOCK, the first bit of M, is in UpgradedLockReturnTest. Every updated account is forced in fixture (see
/// UpgradedKit.upgradedAccount). Entry values that no path of the account produces are also written from the test
/// and named below: ROTATED off or ANCHORED off with UPGRADED on, and a reserved bit on. Known ports exercise
/// the return check on these words. At zero value the unknown port refuses an unanchored word before reading
/// the module slots, even when UPGRADED is on (spec §5.10).
/// Each negative states the mutation of the comparison it detects; UpgradedKitSelfTest shows each mutation on the
/// reference model. Each case runs with MODE_PQ off and on, as separate tests (see UpgradedForwardTest).
contract UpgradedStateGuardTest is UpgradedKit {
    bytes private constant OUT = hex"c0ffee00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0011";

    // =========================================================================================== bit 58, ROTATED

    /// @dev Mutation detected: ROTATED removed from the mask.
    function test_WORDRET_bit58_ROTATED_1to0_everyPort_BadState_modePqOff() public {
        _bit(false, 58, true);
    }

    function test_WORDRET_bit58_ROTATED_1to0_everyPort_BadState_modePqOn() public {
        _bit(true, 58, true);
    }

    /// @dev Entry word written from the test: ROTATED off with ANCHORED and UPGRADED on is not reachable.
    function test_WORDRET_bit58_ROTATED_0to1_everyPort_BadState_modePqOff() public {
        _bit(false, 58, false);
    }

    function test_WORDRET_bit58_ROTATED_0to1_everyPort_BadState_modePqOn() public {
        _bit(true, 58, false);
    }

    // ========================================================================================== bit 59, UPGRADED

    /// @dev Mutation detected: UPGRADED removed from the mask. With UPGRADED set at entry the core fails closed
    /// without delegating, so 1->0 cannot happen via forwarding; confirm no delegation occurs.
    function test_WORDRET_bit59_UPGRADED_1to0_everyPort_BadState_modePqOff() public {
        _assertUpgradedNeverForwards(false);
    }

    function test_WORDRET_bit59_UPGRADED_1to0_everyPort_BadState_modePqOn() public {
        _assertUpgradedNeverForwards(true);
    }

    /// @notice Spec §5.10: the comparison of UPGRADED holds at the return from a forward that started with the bit
    /// off. After MIGRA, a module reached through the unknown branch turns UPGRADED on: BadState().
    /// @dev Mutation detected: UPGRADED removed from the mask.
    function test_WORDRET_bit59_UPGRADED_0to1_forwardStartedWithBitOff_BadState() public {
        address acct = migratedAccount();
        address rise = deployModule(flipPlan(UPGRADED, OUT));
        installModule(acct, rise, 1);
        expectGuardBadState(acct, rise, PORT_UNKNOWN, "UPGRADED 0->1");

        address quiet = deployModule(conformantPlan(OUT));
        installModule(acct, quiet, 1);
        expectPropagated(acct, quiet, PORT_UNKNOWN, OUT, "control");
    }

    // ========================================================================================== bit 60, ANCHORED

    /// @dev Mutation detected: ANCHORED removed from the mask.
    function test_WORDRET_bit60_ANCHORED_1to0_everyPort_BadState_modePqOff() public {
        _bit(false, 60, true);
    }

    function test_WORDRET_bit60_ANCHORED_1to0_everyPort_BadState_modePqOn() public {
        _bit(true, 60, true);
    }

    /// @dev Entry word written from the test: ANCHORED off with UPGRADED on is not reachable.
    function test_WORDRET_bit60_ANCHORED_0to1_everyPort_BadState_modePqOff() public {
        _bit(false, 60, false);
    }

    function test_WORDRET_bit60_ANCHORED_0to1_everyPort_BadState_modePqOn() public {
        _bit(true, 60, false);
    }

    // ================================================================================= bits 61 to 63, reserved

    /// @dev Mutation detected: that reserved bit removed from the mask.
    function test_WORDRET_bit61_reserved_0to1_everyPort_BadState_modePqOff() public {
        _bit(false, 61, false);
    }

    function test_WORDRET_bit61_reserved_0to1_everyPort_BadState_modePqOn() public {
        _bit(true, 61, false);
    }

    function test_WORDRET_bit62_reserved_0to1_everyPort_BadState_modePqOff() public {
        _bit(false, 62, false);
    }

    function test_WORDRET_bit62_reserved_0to1_everyPort_BadState_modePqOn() public {
        _bit(true, 62, false);
    }

    function test_WORDRET_bit63_reserved_0to1_everyPort_BadState_modePqOff() public {
        _bit(false, 63, false);
    }

    function test_WORDRET_bit63_reserved_0to1_everyPort_BadState_modePqOn() public {
        _bit(true, 63, false);
    }

    /// @dev Entry word written from the test: a reserved bit on is not reachable.
    function test_WORDRET_bit61_reserved_1to0_everyPort_BadState_modePqOff() public {
        _bit(false, 61, true);
    }

    function test_WORDRET_bit61_reserved_1to0_everyPort_BadState_modePqOn() public {
        _bit(true, 61, true);
    }

    function test_WORDRET_bit62_reserved_1to0_everyPort_BadState_modePqOff() public {
        _bit(false, 62, true);
    }

    function test_WORDRET_bit62_reserved_1to0_everyPort_BadState_modePqOn() public {
        _bit(true, 62, true);
    }

    function test_WORDRET_bit63_reserved_1to0_everyPort_BadState_modePqOff() public {
        _bit(false, 63, true);
    }

    function test_WORDRET_bit63_reserved_1to0_everyPort_BadState_modePqOn() public {
        _bit(true, 63, true);
    }

    // =========================================================================================== bit 56, MODE_PQ

    /// @dev With UPGRADED set at entry, no port delegates to any module regardless of MODE_PQ.
    function test_WORDRET_modePq_0to1_everyPort_admitted() public {
        _assertUpgradedNeverForwards(false);
    }

    /// @notice Spec §5.10: a fall of MODE_PQ is always BadState() on every MODE_PQ forwarding port.
    /// @dev Mutation detected: the monotone rule removed from the comparison.
    function test_WORDRET_modePq_1to0_everyPort_BadState() public {
        address acct = migratedAccount();
        address fall = deployModule(flipPlan(MODE_PQ, OUT));
        installModule(acct, fall, 2);
        for (uint8 port = PORT_VALIDATE; port < PORT_COUNT; port++) {
            if (port == PORT_EXEC4337) {
                expectExec4337Closed(acct, fall, portName(port));
                continue;
            }
            expectGuardBadState(acct, fall, port, portName(port));
        }
    }

    /// @notice Spec §11.3 S-30: after the refused fall of MODE_PQ, the MIGRA that this copy already applied is
    /// BadState() when presented again, with no effect on module and epoch.
    /// @dev The forward starts with UPGRADED off, so that SEL_MIGRA is the account's own operation (§7.8), whose
    /// state check precedes parsing. The body is a well-sized k = 0 body with arbitrary bytes. The second half of
    /// the spec item, the same MIGRA accepted on another eligible copy, needs real PQ signatures and is not here.
    function test_WORDRET_modePqFallRefused_thenMigraPresentedAgain_BadState_noEffect() public {
        address acct = migratedAccount();
        address fall = deployModule(flipPlan(MODE_PQ, OUT));
        installModule(acct, fall, 1);
        expectGuardBadState(acct, fall, PORT_UNKNOWN, "MODE_PQ 1->0");

        Photo memory before = photo(acct);
        bytes memory migra = abi.encodePacked(SEL_MIGRA, uint8(0), randBytes(132 + 20 + 32 + 15_778));
        expectRevertExactKeepsBalances(acct, 0, migra, errBadState());
        assertPhoto(acct, before, "MIGRA presented again");
    }

    // ====================================================================================== what is propagated

    /// @notice Spec §5.10, §11.1 return guard: with M equal, an account in PQ mode admits one change of the fields
    /// outside M, a nonce advanced by at most STEP_MAX; the account propagates the module's data and the written
    /// word stays. A change of updateNonce or commitmentHigh, alone or together, and a nonce moved far from its
    /// value are BadState() (rules S1 and S2; every bound is in ModuleFrameTransitionsTest).
    function test_WORDRET_freeFields_everyPort_modePqOff() public {
        _freeFields(false);
    }

    function test_WORDRET_freeFields_everyPort_nonceStepPropagates_otherChangesBadState_modePqOn() public {
        _freeFields(true);
    }

    /// @notice Spec §10.4 return-guard limitations and §11.3 S-30: a change undone before the return is not seen, for every bit of M
    /// and for MODE_PQ. A declared limit: the comparison looks at the two ends only.
    function test_WORDRET_temporaryChange_undone_everyPort_propagates_modePqOff() public {
        _temporary(false);
    }

    function test_WORDRET_temporaryChange_undone_everyPort_propagates_modePqOn() public {
        _temporary(true);
    }

    // ====================================================================================== the word left at zero

    /// @notice Spec §11.3 S-30: a module that leaves the state word at zero is BadState(), pre-state intact.
    /// @dev ROTATED, UPGRADED and ANCHORED fall together, so no mutation of a single bit is detected here: the
    /// single-bit tests above do that. This case detects a comparison that is skipped or relaxed when the word
    /// read after the delegation is zero.
    function test_WORDRET_wordLeftAtZero_everyPort_BadState_modePqOff() public {
        _zeroed(false);
    }

    function test_WORDRET_wordLeftAtZero_everyPort_BadState_modePqOn() public {
        _zeroed(true);
    }

    // ================================================================= core slots in PQ mode (§5.10 transitions)

    /// @notice Spec §5.10, rule R1: on an account in PQ mode, a module that leaves PQ_ROOT_SLOT at zero is
    /// BadState(), pre-state intact.
    function test_WORDRET_rootLeftAtZero_everyPort_modePqOff() public {
        _rootZero(false);
    }

    function test_WORDRET_rootLeftAtZero_everyPort_BadState_modePqOn() public {
        _rootZero(true);
    }

    /// @notice Spec §5.10, rule S2: on an account in PQ mode, a module that moves the nonce to 2^40 - 1 in one
    /// frame is BadState(), pre-state intact.
    function test_WORDRET_nonceJumpToMaximum_everyPort_modePqOff() public {
        _nonceMax(false);
    }

    function test_WORDRET_nonceJumpToMaximum_everyPort_BadState_modePqOn() public {
        _nonceMax(true);
    }

    // ================================================================================================== runners

    function _withBit(uint256 word, uint256 bit, bool on) private pure returns (uint256) {
        return on ? word | (uint256(1) << bit) : word & ~(uint256(1) << bit);
    }

    function _assertUpgradedNeverForwards(bool modePq) private {
        address acct = upgradedAccount(modePq);
        address module = deployModule(conformantPlan(OUT));
        installModule(acct, module, 2);
        for (uint8 port = 0; port < PORT_COUNT; port++) {
            Photo memory before = photo(acct);
            startDiff();
            (bool ok, bytes memory ret) = send(acct, portCall(acct, port), 0);
            Vm.AccountAccess[] memory a = stopDiff();
            assertEq(delegateCallsTo(a, module), 0, string.concat(portName(port), ": UPGRADED delegated to module"));
            assertEq(moduleSlotAccesses(a, acct), 0, string.concat(portName(port), ": UPGRADED read module slots"));
            if (port == PORT_VALIDATE) {
                assertTrue(ok);
                assertEq(ret, abi.encode(uint256(1)));
            } else if (port == PORT_1271) {
                assertTrue(ok);
                assertEq(ret, abi.encode(NOT_MAGIC_WORD));
            } else if (port == PORT_UNKNOWN) {
                assertFalse(ok);
                assertEq(ret, errNoModule());
            } else {
                assertFalse(ok);
                assertEq(ret, errBadState());
            }
            assertPhoto(acct, before, portName(port));
        }
    }

    /// @dev One bit of M, one direction, every MODE_PQ forwarding port (or UPGRADED fail-closed when modePq is false).
    function _bit(bool modePq, uint256 bit, bool onAtEntry) private {
        if (!modePq) {
            _assertUpgradedNeverForwards(false);
            return;
        }
        address acct = migratedAccount();
        uint256 word = _withBit(stateOf(acct), bit, onAtEntry);
        setWord(acct, word);
        address flip = deployModule(flipPlan(uint256(1) << bit, OUT));
        address quiet = deployModule(conformantPlan(OUT));
        string memory dir = onAtEntry ? " 1->0, " : " 0->1, ";
        for (uint8 port = PORT_VALIDATE; port < PORT_COUNT; port++) {
            string memory tag = string.concat("bit ", vm.toString(bit), dir, portName(port));
            installModule(acct, flip, 2);
            // An unanchored word refuses every port before the module slots; SEL_EXEC4337 is closed in PQ mode.
            if ((word & ANCHORED) == 0 || port == PORT_EXEC4337) {
                Photo memory before = photo(acct);
                startDiff();
                (bool ok, bytes memory ret) = send(acct, portCall(acct, port), 0);
                Vm.AccountAccess[] memory a = stopDiff();
                assertEq(moduleSlotAccesses(a, acct), 0, tag);
                assertEq(delegateCallsTo(a, flip), 0, tag);
                if (port == PORT_VALIDATE) {
                    assertTrue(ok, tag);
                    assertEq(ret, abi.encode(uint256(1)), tag);
                } else if (port == PORT_1271) {
                    assertTrue(ok, tag);
                    assertEq(ret, abi.encode(NOT_MAGIC_WORD), tag);
                } else if (port == PORT_UNKNOWN) {
                    assertFalse(ok, tag);
                    assertEq(ret, errNoModule(), tag);
                } else {
                    assertFalse(ok, tag);
                    assertEq(ret, errBadState(), tag);
                }
                assertPhoto(acct, before, tag);
                continue;
            }
            expectGuardBadState(acct, flip, port, tag);
            installModule(acct, quiet, 2);
            expectPropagated(acct, quiet, port, OUT, string.concat(tag, ", control"));
            assertEq(stateOf(acct), word, string.concat(tag, ": the control changed the word"));
        }
    }

    function _freeFields(bool modePq) private {
        if (!modePq) {
            _assertUpgradedNeverForwards(false);
            return;
        }
        address acct = migratedAccount();

        // Admitted: the nonce advances by one on every delegating port, each time from the word left before.
        address bump = deployModule(bumpPlan(OUT));
        installModule(acct, bump, 2);
        for (uint8 port = PORT_VALIDATE; port < PORT_COUNT; port++) {
            string memory tag = string.concat("nonce + 1, ", portName(port));
            if (port == PORT_EXEC4337) {
                expectExec4337Closed(acct, bump, tag);
                continue;
            }
            uint256 word = stateOf(acct);
            expectPropagated(acct, bump, port, OUT, tag);
            assertEq(stateOf(acct), word + 1, string.concat(tag, ": the written word did not stay"));
        }

        // Refused: the nonce toggled to its complement (S2), updateNonce and commitmentHigh (S1), all together.
        uint256[4] memory fields =
            [NONCE_FIELD, UPDATE_NONCE_FIELD, COMMITMENT_FIELD, NONCE_FIELD | UPDATE_NONCE_FIELD | COMMITMENT_FIELD];
        for (uint256 i = 0; i < fields.length; i++) {
            address module = deployModule(flipPlan(fields[i], OUT));
            installModule(acct, module, 2);
            for (uint8 port = PORT_VALIDATE; port < PORT_COUNT; port++) {
                string memory tag = string.concat("field ", vm.toString(i), ", ", portName(port));
                if (port == PORT_EXEC4337) {
                    expectExec4337Closed(acct, module, tag);
                    continue;
                }
                expectGuardBadState(acct, module, port, tag);
            }
        }
    }

    function _temporary(bool modePq) private {
        if (!modePq) {
            _assertUpgradedNeverForwards(false);
            return;
        }
        address acct = migratedAccount();
        uint256 word = stateOf(acct);
        for (uint256 bit = 56; bit <= 63; bit++) {
            StateWordPlan memory p = rewritePlan(type(uint256).max, 0, OUT);
            p.tempXor = uint256(1) << bit;
            address module = deployModule(p);
            installModule(acct, module, 2);
            for (uint8 port = PORT_VALIDATE; port < PORT_COUNT; port++) {
                string memory tag = string.concat("bit ", vm.toString(bit), ", ", portName(port));
                if (port == PORT_EXEC4337) {
                    expectExec4337Closed(acct, module, tag);
                    continue;
                }
                Vm.AccountAccess[] memory a = expectPropagated(acct, module, port, OUT, tag);
                assertEq(writesByCode(a, module, acct, STATE_SLOT), 2, string.concat(tag, ": change and undo in trace"));
                assertEq(stateOf(acct), word, string.concat(tag, ": the change was not undone"));
            }
        }
    }

    function _zeroed(bool modePq) private {
        if (!modePq) {
            _assertUpgradedNeverForwards(false);
            return;
        }
        address acct = migratedAccount();
        address module = deployModule(rewritePlan(0, 0, OUT));
        installModule(acct, module, 2);
        for (uint8 port = PORT_VALIDATE; port < PORT_COUNT; port++) {
            if (port == PORT_EXEC4337) {
                expectExec4337Closed(acct, module, portName(port));
                continue;
            }
            expectGuardBadState(acct, module, port, portName(port));
        }
    }

    function _rootZero(bool modePq) private {
        if (!modePq) {
            _assertUpgradedNeverForwards(false);
            return;
        }
        address acct = migratedAccount();
        bytes32 root = pqRootOf(acct);
        assertTrue(root != 0, "fixture: the root is already zero");
        StateWordPlan memory p = conformantPlan(OUT);
        p.side = true;
        p.sideSlot = PQ_ROOT_SLOT;
        p.sideValue = 0;
        address module = deployModule(p);
        installModule(acct, module, 2);
        for (uint8 port = PORT_VALIDATE; port < PORT_COUNT; port++) {
            string memory tag = string.concat("root left at zero, ", portName(port));
            if (port == PORT_EXEC4337) {
                expectExec4337Closed(acct, module, tag);
                continue;
            }
            expectGuardBadState(acct, module, portCall(acct, port), PQ_ROOT_SLOT, tag);
            assertEq(pqRootOf(acct), root, string.concat(tag, ": the root changed"));
        }
    }

    function _nonceMax(bool modePq) private {
        if (!modePq) {
            _assertUpgradedNeverForwards(false);
            return;
        }
        address acct = migratedAccount();
        address module = deployModule(rewritePlan(~NONCE_FIELD, NONCE_FIELD, OUT));
        installModule(acct, module, 2);
        uint256 word = stateOf(acct);
        for (uint8 port = PORT_VALIDATE; port < PORT_COUNT; port++) {
            string memory tag = string.concat("nonce to 2^40 - 1, ", portName(port));
            if (port == PORT_EXEC4337) {
                expectExec4337Closed(acct, module, tag);
                continue;
            }
            expectGuardBadState(acct, module, port, tag);
            assertEq(stateOf(acct), word, string.concat(tag, ": the word changed"));
        }
    }
}
