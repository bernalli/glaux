// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {StateWordPlan} from "../base/fixtures/StateWordModule.sol";
import {UpgradedKit, Photo} from "./UpgradedKit.sol";

/// @notice On unlocked upgraded frames the return guard preserves the protected flags and a nonzero PQ root.
/// Entry in PQ mode also limits the nonce step and preserves the remaining state-word fields.
/// @dev Synthetic unanchored states exercise the entry guards. The writable ports exercise the return guard.
/// Relayed ERC-1271 writes and locked operational entries are covered in UpgradedLockReturnTest.
contract UpgradedStateGuardTest is UpgradedKit {
    bytes private constant OUT = hex"c0ffee00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0011";

    // =========================================================================================== bit 58, ROTATED

    /// @dev Mutation detected: ROTATED removed from the mask.
    function test_WORDRET_bit58_ROTATED_1to0_writablePorts_BadState_modePqOff() public {
        _bit(false, 58, true);
    }

    function test_WORDRET_bit58_ROTATED_1to0_writablePorts_BadState_modePqOn() public {
        _bit(true, 58, true);
    }

    /// @dev Clear ROTATED in the fixture to exercise the other direction of the comparison.
    function test_WORDRET_bit58_ROTATED_0to1_writablePorts_BadState_modePqOff() public {
        _bit(false, 58, false);
    }

    function test_WORDRET_bit58_ROTATED_0to1_writablePorts_BadState_modePqOn() public {
        _bit(true, 58, false);
    }

    // ========================================================================================== bit 59, UPGRADED

    /// @dev Mutation detected: UPGRADED removed from the mask on an upgraded frame.
    function test_WORDRET_bit59_UPGRADED_1to0_writablePorts_BadState_modePqOff() public {
        _bit(false, 59, true);
    }

    function test_WORDRET_bit59_UPGRADED_1to0_writablePorts_BadState_modePqOn() public {
        _bit(true, 59, true);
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
    function test_WORDRET_bit60_ANCHORED_1to0_writablePorts_BadState_modePqOff() public {
        _bit(false, 60, true);
    }

    function test_WORDRET_bit60_ANCHORED_1to0_writablePorts_BadState_modePqOn() public {
        _bit(true, 60, true);
    }

    /// @dev Entry word written from the test: ANCHORED off with UPGRADED on is not reachable.
    function test_WORDRET_unanchored_allPorts_refusedBeforeModule_modePqOff() public {
        _bit(false, 60, false);
    }

    function test_WORDRET_unanchored_allPorts_refusedBeforeModule_modePqOn() public {
        _bit(true, 60, false);
    }

    // ================================================================================= bits 61 to 63, reserved

    /// @dev Mutation detected: that reserved bit removed from the mask.
    function test_WORDRET_bit61_reserved_0to1_writablePorts_BadState_modePqOff() public {
        _bit(false, 61, false);
    }

    function test_WORDRET_bit61_reserved_0to1_writablePorts_BadState_modePqOn() public {
        _bit(true, 61, false);
    }

    function test_WORDRET_bit62_reserved_0to1_writablePorts_BadState_modePqOff() public {
        _bit(false, 62, false);
    }

    function test_WORDRET_bit62_reserved_0to1_writablePorts_BadState_modePqOn() public {
        _bit(true, 62, false);
    }

    function test_WORDRET_bit63_reserved_0to1_writablePorts_BadState_modePqOff() public {
        _bit(false, 63, false);
    }

    function test_WORDRET_bit63_reserved_0to1_writablePorts_BadState_modePqOn() public {
        _bit(true, 63, false);
    }

    /// @dev Entry word written from the test: a reserved bit on is not reachable.
    function test_WORDRET_bit61_reserved_1to0_writablePorts_BadState_modePqOff() public {
        _bit(false, 61, true);
    }

    function test_WORDRET_bit61_reserved_1to0_writablePorts_BadState_modePqOn() public {
        _bit(true, 61, true);
    }

    function test_WORDRET_bit62_reserved_1to0_writablePorts_BadState_modePqOff() public {
        _bit(false, 62, true);
    }

    function test_WORDRET_bit62_reserved_1to0_writablePorts_BadState_modePqOn() public {
        _bit(true, 62, true);
    }

    function test_WORDRET_bit63_reserved_1to0_writablePorts_BadState_modePqOff() public {
        _bit(false, 63, true);
    }

    function test_WORDRET_bit63_reserved_1to0_writablePorts_BadState_modePqOn() public {
        _bit(true, 63, true);
    }

    // =========================================================================================== bit 56, MODE_PQ

    /// @notice MODE_PQ may rise on an upgraded frame entered before migration.
    function test_WORDRET_modePq_0to1_writablePorts_admitted() public {
        address acct = upgradedAccount(false);
        uint256 word = stateOf(acct);
        address rise = deployModule(flipPlan(MODE_PQ, OUT));
        installModule(acct, rise, 2);
        for (uint8 port = 0; port < PORT_COUNT; ++port) {
            if (port == PORT_1271) continue;
            setWord(acct, word);
            expectPropagated(acct, rise, port, OUT, portName(port));
            assertEq(stateOf(acct), word | MODE_PQ, portName(port));
        }
    }

    /// @dev Mutation detected: the monotone rule removed from the comparison.
    function test_WORDRET_modePq_1to0_writablePorts_BadState() public {
        _bit(true, 56, true);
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

    /// @notice Before migration the nonce, update nonce and commitment fields can change across an upgraded
    /// frame. Entry in PQ mode adds the nonce step limit and preserves the update nonce and commitment.
    function test_WORDRET_freeFields_writablePorts_modePqOff() public {
        _freeFields(false);
    }

    function test_WORDRET_freeFields_writablePorts_nonceStepPropagates_otherChangesBadState_modePqOn() public {
        _freeFields(true);
    }

    /// @notice Spec §10.4 return-guard limitations and §11.3 S-30: a change undone before the return is not seen, for every bit of M
    /// and for MODE_PQ. A declared limit: the comparison looks at the two ends only.
    function test_WORDRET_temporaryChange_undone_writablePorts_propagates_modePqOff() public {
        _temporary(false);
    }

    function test_WORDRET_temporaryChange_undone_writablePorts_propagates_modePqOn() public {
        _temporary(true);
    }

    // ====================================================================================== the word left at zero

    /// @notice Spec §11.3 S-30: a module that leaves the state word at zero is BadState(), pre-state intact.
    /// @dev ROTATED, UPGRADED and ANCHORED fall together, so no mutation of a single bit is detected here: the
    /// single-bit tests above do that. This case detects a comparison that is skipped or relaxed when the word
    /// read after the delegation is zero.
    function test_WORDRET_wordLeftAtZero_writablePorts_BadState_modePqOff() public {
        _zeroed(false);
    }

    function test_WORDRET_wordLeftAtZero_writablePorts_BadState_modePqOn() public {
        _zeroed(true);
    }

    // ================================================================= core slots in PQ mode (§5.10 transitions)

    /// @notice Leaving PQ_ROOT_SLOT at zero is BadState() in either upgraded mode.
    function test_WORDRET_rootLeftAtZero_writablePorts_modePqOff() public {
        _rootZero(false);
    }

    function test_WORDRET_rootLeftAtZero_writablePorts_BadState_modePqOn() public {
        _rootZero(true);
    }

    /// @notice Spec §5.10, rule S2: on an account in PQ mode, a module that moves the nonce to 2^40 - 1 in one
    /// frame is BadState(), pre-state intact.
    function test_WORDRET_nonceJumpToMaximum_writablePorts_modePqOff() public {
        _nonceMax(false);
    }

    function test_WORDRET_nonceJumpToMaximum_writablePorts_BadState_modePqOn() public {
        _nonceMax(true);
    }

    // ================================================================================================== runners

    function _withBit(uint256 word, uint256 bit, bool on) private pure returns (uint256) {
        return on ? word | (uint256(1) << bit) : word & ~(uint256(1) << bit);
    }

    function _unanchored(address acct, address module) private {
        Photo memory before = photo(acct);
        for (uint8 port = 0; port < PORT_COUNT; ++port) {
            string memory tag = portName(port);
            startDiff();
            (bool ok, bytes memory ret) = send(acct, portCall(acct, port), 0);
            Vm.AccountAccess[] memory a = stopDiff();
            assertEq(moduleSlotAccesses(a, acct), 0, tag);
            assertEq(delegateCallsTo(a, module), 0, tag);
            assertEq(delegateCalls(a), 1, tag);
            if (port == PORT_VALIDATE || port == PORT_1271) {
                assertTrue(ok, tag);
                assertEq(ret, port == PORT_VALIDATE ? abi.encode(uint256(1)) : abi.encode(NOT_MAGIC_WORD), tag);
            } else {
                assertFalse(ok, tag);
                assertEq(ret, port == PORT_UNKNOWN ? errNoModule() : errBadState(), tag);
            }
            assertPhoto(acct, before, tag);
        }
    }

    /// @dev Exercise either direction of one protected bit across each writable port.
    function _bit(bool modePq, uint256 bit, bool onAtEntry) private {
        address acct = upgradedAccount(modePq);
        uint256 word = _withBit(stateOf(acct), bit, onAtEntry);
        setWord(acct, word);
        address flip = deployModule(flipPlan(uint256(1) << bit, OUT));
        installModule(acct, flip, 2);
        if (word & ANCHORED == 0) {
            _unanchored(acct, flip);
            return;
        }

        address quiet = deployModule(conformantPlan(OUT));
        string memory dir = onAtEntry ? " 1->0, " : " 0->1, ";
        for (uint8 port = 0; port < PORT_COUNT; ++port) {
            if (port == PORT_1271) continue;
            string memory tag = string.concat("bit ", vm.toString(bit), dir, portName(port));
            installModule(acct, flip, 2);
            expectGuardBadState(acct, flip, port, tag);
            installModule(acct, quiet, 2);
            expectPropagated(acct, quiet, port, OUT, string.concat(tag, ", control"));
            assertEq(stateOf(acct), word, string.concat(tag, ": the control changed the word"));
        }
    }

    function _freeFields(bool modePq) private {
        address acct = upgradedAccount(modePq);
        address bump = deployModule(bumpPlan(OUT));
        installModule(acct, bump, 2);
        for (uint8 port = 0; port < PORT_COUNT; ++port) {
            if (port == PORT_1271) continue;
            uint256 word = stateOf(acct);
            expectPropagated(acct, bump, port, OUT, portName(port));
            assertEq(stateOf(acct), word + 1, "nonce increment");
        }

        uint256[4] memory fields =
            [NONCE_FIELD, UPDATE_NONCE_FIELD, COMMITMENT_FIELD, NONCE_FIELD | UPDATE_NONCE_FIELD | COMMITMENT_FIELD];
        for (uint256 i = 0; i < fields.length; ++i) {
            address module = deployModule(flipPlan(fields[i], OUT));
            installModule(acct, module, 2);
            for (uint8 port = 0; port < PORT_COUNT; ++port) {
                if (port == PORT_1271) continue;
                string memory tag = string.concat("field ", vm.toString(i), ", ", portName(port));
                if (modePq) {
                    expectGuardBadState(acct, module, port, tag);
                } else {
                    uint256 word = stateOf(acct);
                    expectPropagated(acct, module, port, OUT, tag);
                    assertEq(stateOf(acct), word ^ fields[i], tag);
                }
            }
        }
    }

    function _temporary(bool modePq) private {
        address acct = upgradedAccount(modePq);
        uint256 word = stateOf(acct);
        for (uint256 bit = 56; bit <= 63; bit++) {
            StateWordPlan memory p = rewritePlan(type(uint256).max, 0, OUT);
            p.tempXor = uint256(1) << bit;
            address module = deployModule(p);
            installModule(acct, module, 2);
            for (uint8 port = 0; port < PORT_COUNT; ++port) {
                string memory tag = string.concat("bit ", vm.toString(bit), ", ", portName(port));
                if (port == PORT_1271) continue;
                Vm.AccountAccess[] memory a = expectPropagated(acct, module, port, OUT, tag);
                assertEq(writesByCode(a, module, acct, STATE_SLOT), 2, string.concat(tag, ": change and undo in trace"));
                assertEq(stateOf(acct), word, string.concat(tag, ": the change was not undone"));
            }
        }
    }

    function _zeroed(bool modePq) private {
        address acct = upgradedAccount(modePq);
        address module = deployModule(rewritePlan(0, 0, OUT));
        installModule(acct, module, 2);
        for (uint8 port = 0; port < PORT_COUNT; ++port) {
            if (port == PORT_1271) continue;
            expectGuardBadState(acct, module, port, portName(port));
        }
    }

    function _rootZero(bool modePq) private {
        address acct = upgradedAccount(modePq);
        bytes32 root = pqRootOf(acct);
        assertTrue(root != 0, "fixture: the root is already zero");
        StateWordPlan memory p = conformantPlan(OUT);
        p.side = true;
        p.sideSlot = PQ_ROOT_SLOT;
        p.sideValue = 0;
        address module = deployModule(p);
        installModule(acct, module, 2);
        for (uint8 port = 0; port < PORT_COUNT; ++port) {
            string memory tag = string.concat("root left at zero, ", portName(port));
            if (port == PORT_1271) continue;
            expectGuardBadState(acct, module, portCall(acct, port), PQ_ROOT_SLOT, tag);
            assertEq(pqRootOf(acct), root, string.concat(tag, ": the root changed"));
        }
        p.sideValue = uint256(root) == 1 ? 2 : 1;
        address replacement = deployModule(p);
        installModule(acct, replacement, 2);
        Photo memory expected = photo(acct);
        expectPropagated(acct, replacement, PORT_COMPACT, OUT, "nonzero root replacement");
        expected.slots[1] = p.sideValue;
        assertPhoto(acct, expected, "nonzero root replacement");
    }

    function _nonceMax(bool modePq) private {
        address acct = upgradedAccount(modePq);
        address module = deployModule(rewritePlan(~NONCE_FIELD, NONCE_FIELD, OUT));
        installModule(acct, module, 2);
        uint256 word = stateOf(acct);
        for (uint8 port = 0; port < PORT_COUNT; ++port) {
            if (port == PORT_1271) continue;
            string memory tag = string.concat("nonce to 2^40 - 1, ", portName(port));
            if (modePq) {
                expectGuardBadState(acct, module, port, tag);
            } else {
                setWord(acct, word);
                expectPropagated(acct, module, port, OUT, tag);
                assertEq(stateOf(acct), word | NONCE_FIELD, tag);
            }
        }
    }
}
