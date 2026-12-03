// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";

/// @notice Margin gate for the tests that run close to the gas of a forge 1.7.1 test frame, 2^30 gas, which the inline
/// gas_limit key does not raise: a test that uses more than 95 % of it fails with its case, its gas and its share.
library GasMargin {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 internal constant FRAME_GAS = 1 << 30;
    /// @dev 95 % of 2^30, rounded down: 1,020,054,732 gas.
    uint256 internal constant LIMIT = (FRAME_GAS * 95) / 100;

    /// @notice `used` as hundredths of a percent of 2^30, rounded down.
    function basisPoints(uint256 used) internal pure returns (uint256) {
        return (used * 10_000) / FRAME_GAS;
    }

    /// @notice "<case>: <used> gas, <p.pp> % of 2^30".
    function describe(string memory label, uint256 used) internal pure returns (string memory) {
        uint256 bp = basisPoints(used);
        uint256 cents = bp % 100;
        return string.concat(
            label,
            ": ",
            VM.toString(used),
            " gas, ",
            VM.toString(bp / 100),
            ".",
            cents < 10 ? "0" : "",
            VM.toString(cents),
            " % of 2^30"
        );
    }

    /// @notice Fails when `used` exceeds 95 % of 2^30; the message names the case, the gas and the share.
    function check(string memory label, uint256 used) internal pure {
        require(used <= LIMIT, string.concat("gas margin over 95 %: ", describe(label, used)));
    }
}
