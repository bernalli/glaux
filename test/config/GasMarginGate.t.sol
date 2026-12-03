// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test} from "forge-std/Test.sol";
import {GasMargin} from "../lib/GasMargin.sol";

/// @notice The 95 % gate of `GasMargin`, which the four sweeps closest to the 2^30 of a test frame call at their end
/// (ConfigTransitions S21 and S06, ConfigGrammar initReserveEveryIndexAboveZeroN4 and opOutOfDomainInitReserveN4):
/// exactly 95 % passes, one gas more fails with the case, the gas and the share in the message.
contract GasMarginGateTest is Test {
    function gate(uint256 used) external pure {
        GasMargin.check("probe case", used);
    }

    function test_gasMargin_limitIs95PercentOf2Pow30() public pure {
        assertEq(GasMargin.FRAME_GAS, 1_073_741_824, "frame gas");
        assertEq(GasMargin.LIMIT, 1_020_054_732, "95 % of 2^30");
        assertEq(GasMargin.describe("x", 1_001_736_310), "x: 1001736310 gas, 93.29 % of 2^30", "describe");
    }

    function test_gasMargin_refusesOneGasOver95Percent() public {
        (bool ok,) = address(this).call(abi.encodeCall(this.gate, (GasMargin.LIMIT)));
        assertTrue(ok, "control: 95 % exactly is refused");
        bytes memory ret;
        (ok, ret) = address(this).call(abi.encodeCall(this.gate, (GasMargin.LIMIT + 1)));
        assertFalse(ok, "mutant accepted: one gas over 95 %");
        assertEq(
            ret,
            abi.encodeWithSignature(
                "Error(string)", "gas margin over 95 %: probe case: 1020054733 gas, 95.00 % of 2^30"
            ),
            "refusal message"
        );
    }
}
