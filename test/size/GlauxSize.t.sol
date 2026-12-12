// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test, console} from "forge-std/Test.sol";
import {ChainCode} from "../base/ChainCode.sol";

/// @notice Size limits of the deployed components: EIP-170 (runtime) and EIP-3860 (initcode), read from the compiled
/// artifacts, plus boundary pairs through Nick's factory. Every component is born by CREATE2 through Nick's factory
/// on chain (spec §5.1, lines 916-920), so a component above either limit cannot exist at its address.
/// @dev Size claims belong to the build step of the execution profile, not to these tests: the
/// gate first runs `forge build --sizes` under foundry.osaka.toml and compares the bytecode of both profiles, then
/// runs the tests with the code-size and gas limits raised. Under that test step forge does not refuse an oversize
/// deployment, so no test here expects a refusal under foundry.osaka.toml. The artifact checks below hold in every
/// profile because they read lengths, not deployments.
/// Derives from Test, not from GlauxTestBase: the base embeds the EntryPoint runtime and makes every suite large.
/// The components are reached only by artifact name. Forge compiles only the sources the selected tests reach, so a
/// run filtered to this file alone does not build those artifacts: run it together with the suites that deploy them.
/// Forge 1.7.1 enforces neither limit in the default profile. The profile is read from FOUNDRY_CONFIG.
contract GlauxSizeTest is Test {
    address internal constant NICK = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    // Constructor arguments in the test world (same values as the test base).
    address internal constant IMPL_ADDR = address(0xA001);
    address internal constant P256_SOFT_ADDR = 0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3;
    address internal constant SLH_VERIFIER_ADDR = 0x8E54Ce06A80620061bf0c54251F5F888b800CAf9;
    address internal constant CHECKS_ADDR = 0xD09dfd9DAEF8A1c6b89b54c759351913917D3a2d;
    address internal constant COLD_ADDR = 0x3b7A0Ba150d21F5081Ad382E325D26a9536882da;

    string internal constant ACCOUNT_ARTIFACT = "GlauxAccount.sol:GlauxAccount";
    string internal constant COLD_ARTIFACT = "GlauxCold.sol:GlauxCold";
    string internal constant CHECKS_ARTIFACT = "GlauxChecks.sol:GlauxChecks";
    string internal constant ENTRY_ARTIFACT = "GlauxEntry.sol:GlauxEntry";
    string internal constant P256_SOFT_ARTIFACT = "P256Verifier.sol:P256Verifier";
    string internal constant SLH_VERIFIER_ARTIFACT = "GlauxSlhVerifier.sol:GlauxSlhVerifier";

    uint256 internal constant MAX_RUNTIME = 24_576; // EIP-170
    uint256 internal constant MAX_INITCODE = 49_152; // EIP-3860: twice MAX_RUNTIME
    // Runtime budget of the account that keeps room for the update channel (spec §8.1, line 2267) below EIP-170.
    // Above it the result is a STOP marker for the reader, not a failure: the margin is a measurement.
    uint256 internal constant ACCOUNT_RUNTIME_BUDGET = 22_528;

    string internal constant DEFAULT_CONFIG = "foundry.toml";
    string internal constant OSAKA_CONFIG = "foundry.osaka.toml";

    /// @dev True when the selected profile is foundry.osaka.toml. Under its test step the limits are raised,
    /// so this flag only selects what is asserted, never an expected refusal.
    bool internal osakaProfile;

    function setUp() public {
        vm.etch(NICK, ChainCode.NICK_RUNTIME);
        assertEq(NICK.codehash, ChainCode.NICK_RUNTIME_KECCAK, "Nick runtime hash");

        string memory config = vm.envOr("FOUNDRY_CONFIG", string(""));
        if (_isConfig(config, OSAKA_CONFIG)) {
            osakaProfile = true;
        } else if (_eq(config, "") || _isConfig(config, DEFAULT_CONFIG)) {
            osakaProfile = false;
        } else {
            // An unknown profile has no documented behaviour: refuse it instead of guessing.
            assertTrue(false, string.concat("unknown FOUNDRY_CONFIG: ", config));
        }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Components (spec §5.1, lines 916-920)
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice The account runtime fits EIP-170 (spec §5.1, line 916: born by CREATE2 via Nick).
    function test_EIP170_accountRuntime_withinLimit() public view {
        uint256 runtime = vm.getDeployedCode(ACCOUNT_ARTIFACT).length;
        assertGt(runtime, 0, "account runtime is empty");
        assertLe(runtime, MAX_RUNTIME, "account runtime above EIP-170");
    }

    /// @notice The account initcode, constructor arguments included, fits EIP-3860 (spec §5.1, line 916: the
    /// constructor binds the P-256, cold and checks contracts).
    function test_EIP3860_accountInitcode_withinLimit() public view {
        bytes memory initcode =
            abi.encodePacked(vm.getCode(ACCOUNT_ARTIFACT), abi.encode(P256_SOFT_ADDR, COLD_ADDR, CHECKS_ADDR));
        assertLe(initcode.length, MAX_INITCODE, "account initcode above EIP-3860");
    }

    /// @notice Reports the account runtime against the 22,528 B budget (room for spec §8.1, line 2267). Above
    /// the budget it prints the STOP marker; it fails only above EIP-170.
    function test_N8_6_accountRuntime_reported() public view {
        uint256 runtime = vm.getDeployedCode(ACCOUNT_ARTIFACT).length;
        console.log(
            string.concat(
                "N8-6 GlauxAccount runtime=", vm.toString(runtime), " limit=", vm.toString(ACCOUNT_RUNTIME_BUDGET)
            )
        );
        if (runtime > ACCOUNT_RUNTIME_BUDGET) {
            console.log(
                string.concat(
                    "N8-6 STOP: GlauxAccount runtime ",
                    vm.toString(runtime),
                    " exceeds ",
                    vm.toString(ACCOUNT_RUNTIME_BUDGET),
                    " by ",
                    vm.toString(runtime - ACCOUNT_RUNTIME_BUDGET)
                )
            );
        }
        assertLe(runtime, MAX_RUNTIME, "account runtime above EIP-170");
    }

    /// @notice The entry runtime fits EIP-170 (spec §5.1, line 917: GlauxEntry is born by CREATE2 via Nick).
    function test_EIP170_entryRuntime_withinLimit() public view {
        uint256 runtime = vm.getDeployedCode(ENTRY_ARTIFACT).length;
        assertGt(runtime, 0, "entry runtime is empty");
        assertLe(runtime, MAX_RUNTIME, "entry runtime above EIP-170");
    }

    /// @notice The entry initcode fits EIP-3860 (spec §5.1, line 917).
    /// @dev The spec does not fix the entry constructor. Assumption, declared and shared with the entry tests: one
    /// address argument, the implementation. A different constructor changes this length by a few words only.
    function test_EIP3860_entryInitcode_withinLimit() public view {
        bytes memory initcode = abi.encodePacked(vm.getCode(ENTRY_ARTIFACT), abi.encode(IMPL_ADDR));
        assertLe(initcode.length, MAX_INITCODE, "entry initcode above EIP-3860");
    }

    /// @notice The cold runtime fits EIP-170 (spec §5.1: GlauxCold is born by CREATE2 via Nick).
    function test_EIP170_coldRuntime_withinLimit() public view {
        uint256 runtime = vm.getDeployedCode(COLD_ARTIFACT).length;
        assertGt(runtime, 0, "cold runtime is empty");
        assertLe(runtime, MAX_RUNTIME, "cold runtime above EIP-170");
    }

    /// @notice The cold initcode, constructor arguments included, fits EIP-3860 (spec §5.1: the constructor binds the
    /// curve backend and the checks contract).
    function test_EIP3860_coldInitcode_withinLimit() public view {
        bytes memory initcode = abi.encodePacked(vm.getCode(COLD_ARTIFACT), abi.encode(P256_SOFT_ADDR, CHECKS_ADDR));
        assertLe(initcode.length, MAX_INITCODE, "cold initcode above EIP-3860");
    }

    /// @notice The checks runtime fits EIP-170 (spec §5.1: GlauxChecks is born by CREATE2 via Nick).
    function test_EIP170_checksRuntime_withinLimit() public view {
        uint256 runtime = vm.getDeployedCode(CHECKS_ARTIFACT).length;
        assertGt(runtime, 0, "checks runtime is empty");
        assertLe(runtime, MAX_RUNTIME, "checks runtime above EIP-170");
    }

    /// @notice The checks initcode, constructor arguments included, fits EIP-3860 (spec §5.1: the constructor binds
    /// the curve backend and the SLH verifier).
    function test_EIP3860_checksInitcode_withinLimit() public view {
        bytes memory initcode =
            abi.encodePacked(vm.getCode(CHECKS_ARTIFACT), abi.encode(P256_SOFT_ADDR, SLH_VERIFIER_ADDR));
        assertLe(initcode.length, MAX_INITCODE, "checks initcode above EIP-3860");
    }

    /// @notice The software P-256 verifier runtime fits EIP-170 (spec §5.1, line 919: born by CREATE2 via Nick).
    /// @dev The artifact is the vendored verifier, compiled unmodified and reached by name only.
    function test_EIP170_p256SoftRuntime_withinLimit() public view {
        uint256 runtime = vm.getDeployedCode(P256_SOFT_ARTIFACT).length;
        assertGt(runtime, 0, "software P-256 verifier runtime is empty");
        assertLe(runtime, MAX_RUNTIME, "software P-256 verifier runtime above EIP-170");
    }

    /// @notice The software P-256 verifier initcode fits EIP-3860 (spec §5.1, line 919). It has no constructor
    /// argument.
    function test_EIP3860_p256SoftInitcode_withinLimit() public view {
        uint256 initcode = vm.getCode(P256_SOFT_ARTIFACT).length;
        assertGt(initcode, 0, "software P-256 verifier initcode is empty");
        assertLe(initcode, MAX_INITCODE, "software P-256 verifier initcode above EIP-3860");
    }

    /// @notice The SLH verifier runtime fits EIP-170 (spec §5.1, line 920: born by CREATE2 via Nick).
    function test_EIP170_slhVerifierRuntime_withinLimit() public view {
        uint256 runtime = vm.getDeployedCode(SLH_VERIFIER_ARTIFACT).length;
        assertGt(runtime, 0, "SLH verifier runtime is empty");
        assertLe(runtime, MAX_RUNTIME, "SLH verifier runtime above EIP-170");
    }

    /// @notice The SLH verifier initcode fits EIP-3860 (spec §5.1, line 920). It has no constructor argument.
    function test_EIP3860_slhVerifierInitcode_withinLimit() public view {
        uint256 initcode = vm.getCode(SLH_VERIFIER_ARTIFACT).length;
        assertGt(initcode, 0, "SLH verifier initcode is empty");
        assertLe(initcode, MAX_INITCODE, "SLH verifier initcode above EIP-3860");
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Boundary pairs through Nick's factory, the path every component takes on chain (spec §5.1, lines 916-920)
    // ---------------------------------------------------------------------------------------------------------------

    /// @notice A runtime of exactly 24,576 B deploys in every profile.
    function test_EIP170_runtime24576_deploys() public {
        address deployed = _deployViaNick(bytes32(uint256(1)), _initcodeReturning(MAX_RUNTIME));
        assertEq(deployed.code.length, MAX_RUNTIME, "deployed runtime length");
    }

    /// @notice A runtime of 24,576 + 1 B deploys in the default profile: forge 1.7.1 does not enforce EIP-170 there,
    /// which is why the tests make no size claim. Under foundry.osaka.toml the test step raises the limit:
    /// the outcome is only recorded, and the size claim stays with the build step.
    function test_EIP170_runtime24577_defaultDeploys_osakaRecorded() public {
        // Twin one byte smaller on the same path: a difference below can only come from the extra byte.
        _deployViaNick(bytes32(uint256(2)), _initcodeReturning(MAX_RUNTIME));

        bytes32 salt = bytes32(uint256(3));
        bytes memory initcode = _initcodeReturning(MAX_RUNTIME + 1);
        if (!osakaProfile) {
            address deployed = _deployViaNick(salt, initcode);
            assertEq(deployed.code.length, MAX_RUNTIME + 1, "default profile: oversize runtime deployed");
        } else {
            _recordViaNick("runtime24577", salt, initcode);
        }
    }

    /// @notice An initcode of exactly 49,152 B deploys in every profile.
    function test_EIP3860_initcode49152_deploys() public {
        address deployed = _deployViaNick(bytes32(uint256(4)), _paddedInitcode(MAX_INITCODE));
        assertEq(deployed.code.length, 1, "deployed runtime length");
    }

    /// @notice An initcode of 49,152 + 1 B deploys in the default profile; under foundry.osaka.toml the outcome is
    /// only recorded.
    function test_EIP3860_initcode49153_defaultDeploys_osakaRecorded() public {
        // Twin one byte smaller on the same path: a difference below can only come from the extra byte.
        _deployViaNick(bytes32(uint256(5)), _paddedInitcode(MAX_INITCODE));

        bytes32 salt = bytes32(uint256(6));
        bytes memory initcode = _paddedInitcode(MAX_INITCODE + 1);
        if (!osakaProfile) {
            address deployed = _deployViaNick(salt, initcode);
            assertEq(deployed.code.length, 1, "default profile: oversize initcode deployed");
        } else {
            _recordViaNick("initcode49153", salt, initcode);
        }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------------------------------------------------

    /// @dev Creation code that returns `n` zero bytes as runtime: PUSH2 n, PUSH1 0, RETURN. Fresh memory is zero, and
    /// a runtime starting with 0x00 is not refused by EIP-3541.
    function _initcodeReturning(uint256 n) private pure returns (bytes memory) {
        require(n <= type(uint16).max, "runtime length does not fit PUSH2");
        return abi.encodePacked(hex"61", uint16(n), hex"6000f3");
    }

    /// @dev Creation code of exactly `len` bytes that returns a one-byte runtime: PUSH1 1, PUSH1 0, RETURN, followed
    /// by zero padding that never executes.
    function _paddedInitcode(uint256 len) private pure returns (bytes memory code) {
        bytes memory head = hex"60016000f3";
        require(len >= head.length, "initcode shorter than its head");
        code = new bytes(len);
        for (uint256 i; i < head.length; ++i) {
            code[i] = head[i];
        }
    }

    /// @dev Deploys through Nick and checks the returned address against the CREATE2 recipe.
    function _deployViaNick(bytes32 salt, bytes memory initcode) private returns (address deployed) {
        address expected = vm.computeCreate2Address(salt, keccak256(initcode), NICK);
        assertEq(expected.code.length, 0, "CREATE2 target already has code");
        (bool ok, bytes memory ret) = NICK.call(abi.encodePacked(salt, initcode));
        assertTrue(ok, "Nick deployment reverted");
        assertEq(ret.length, 20, "Nick returndata length");
        deployed = address(bytes20(ret));
        assertEq(deployed, expected, "Nick deployed at another address");
    }

    /// @dev Tries the deployment through Nick and logs the outcome without asserting it. The empty target
    /// beforehand rules out a collision.
    function _recordViaNick(string memory label, bytes32 salt, bytes memory initcode) private {
        address expected = vm.computeCreate2Address(salt, keccak256(initcode), NICK);
        assertEq(expected.code.length, 0, "CREATE2 target already has code");
        (bool ok,) = NICK.call(abi.encodePacked(salt, initcode));
        console.log(
            string.concat(
                "G-OSAKA step 2 ",
                label,
                " call_ok=",
                vm.toString(ok),
                " deployed_len=",
                vm.toString(expected.code.length)
            )
        );
    }

    function testFuzz_configRequiresExactFinalComponent(bytes32 directory, bytes1 extra, uint8 cut) public pure {
        _assertConfigComponent(DEFAULT_CONFIG, OSAKA_CONFIG, directory, extra, cut);
        _assertConfigComponent(OSAKA_CONFIG, DEFAULT_CONFIG, directory, extra, cut);
    }

    function _assertConfigComponent(string memory name, string memory other, bytes32 directory, bytes1 extra, uint8 cut)
        private
        pure
    {
        bytes memory prefix = abi.encodePacked("/", other, "/", directory);
        string memory path = string(abi.encodePacked(prefix, "/", name));

        assertTrue(_isConfig(name, name), "bare name");
        assertTrue(_isConfig(path, name), "exact final component");
        assertFalse(_isConfig(path, other), "earlier component");

        if (extra == bytes1("/")) extra = bytes1("x");
        _assertUnknownConfig(abi.encodePacked(prefix, "/", extra, name));
        _assertUnknownConfig(abi.encodePacked(path, extra));
        _assertUnknownConfig(abi.encodePacked(path, "/"));
        _assertUnknownConfig(abi.encodePacked(prefix, "\\", name));

        bytes memory filename = bytes(name);
        bytes memory truncated = new bytes(uint256(cut) % filename.length);
        for (uint256 i; i < truncated.length; ++i) {
            truncated[i] = filename[i];
        }
        _assertUnknownConfig(abi.encodePacked(prefix, "/", truncated));
    }

    function _assertUnknownConfig(bytes memory candidate) private pure {
        string memory config = string(candidate);
        assertFalse(_isConfig(config, DEFAULT_CONFIG), "unexpected default match");
        assertFalse(_isConfig(config, OSAKA_CONFIG), "unexpected Osaka match");
    }

    /// @dev True when `config` is `name` itself or a path whose last component is exactly `name`.
    function _isConfig(string memory config, string memory name) private pure returns (bool) {
        bytes memory path = bytes(config);
        bytes memory file = bytes(name);
        if (path.length < file.length) return false;
        uint256 start = path.length - file.length;
        if (start != 0 && path[start - 1] != "/") return false;
        for (uint256 i; i < file.length; ++i) {
            if (path[start + i] != file[i]) return false;
        }
        return true;
    }

    function _eq(string memory a, string memory b) private pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }
}
