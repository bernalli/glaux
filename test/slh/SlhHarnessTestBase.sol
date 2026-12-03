// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {SlhTestBase} from "./SlhTestBase.sol";
import {GlauxSlhVerifierHarness} from "./harness/GlauxSlhVerifierHarness.sol";

/// @notice SlhTestBase plus the test harness that exposes Algorithm 20.
/// @dev The harness is created with `new`, not from its artifact: `forge test --match-path` emits artifacts
/// only for the matching test files and what they import, and nothing else imports the harness.
abstract contract SlhHarnessTestBase is SlhTestBase {
    function setUp() public virtual override {
        super.setUp();
        harness = address(new GlauxSlhVerifierHarness());
    }
}
