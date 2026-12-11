// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test, console} from "forge-std/Test.sol";
import {COLD_HASH} from "../../src/GlauxAccount.sol";
import {CHECKS_HASH} from "../../src/GlauxCold.sol";
import {ENTRYPOINT, NICK, P256_SOFT_HASH, SLH_VERIFIER_HASH} from "../../src/lib/GlauxConstants.sol";
import {ChainCode} from "../base/ChainCode.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";

/// @notice The testnet-candidate deployment DAG F -> V -> C -> R -> I -> E through Nick's CREATE2 factory, with the
/// salt keccak256("glaux/deploy/v1/" || role). Every node lands at its CREATE2 address and at the candidate constant
/// of the test fixtures, and the runtime hash at F, V, C and R equals the pin that src/ embeds.
/// @dev Derives from Test, not from GlauxTestBase: the base places F, V, C and R with deployCodeTo, which would occupy
/// the CREATE2 targets. The pins are imported from src/ by name and never restated as literals. The constructors of
/// C, R and I check the same pins on chain, and the constructor of E checks that I reports the creation hash of its
/// own clones, so a node deployed out of order, or against a drifted pin, cannot exist.
contract NickDagTest is Test {
    address internal constant SENDER_CREATOR = 0xEFC2c1444eBCC4Db75e7613d20C6a62fF67A167C;
    address internal constant ERC1820_REGISTRY = 0x1820a4B7618BdE71Dce8cdc73aAB6C95905faD24;

    bytes32 internal constant SALT_F = keccak256("glaux/deploy/v1/F");
    bytes32 internal constant SALT_V = keccak256("glaux/deploy/v1/V");
    bytes32 internal constant SALT_C = keccak256("glaux/deploy/v1/C");
    bytes32 internal constant SALT_R = keccak256("glaux/deploy/v1/R");
    bytes32 internal constant SALT_I = keccak256("glaux/deploy/v1/I");
    bytes32 internal constant SALT_E = keccak256("glaux/deploy/v1/E");

    /// @dev The candidate addresses, as the test fixtures declare them.
    address internal constant ADDR_F = 0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3;
    address internal constant ADDR_V = 0x8E54Ce06A80620061bf0c54251F5F888b800CAf9;
    address internal constant ADDR_C = 0x7eeb55A568A267465A1744B24c2B7C78c388bE7C;
    address internal constant ADDR_R = 0xF787C1aA21a75352B7F72Dba97bDbD3811db4a80;
    address internal constant ADDR_I = 0x00f477C6169B84121A27A1E79c17Ba127f370576;
    address internal constant ADDR_E = 0xf383e8D0C2ECEF63454F75f27b69086c3fC8DE0B;

    /// @dev The candidate runtime codehashes of I and E, matching `deploy/glaux-k1-testnet-candidate.json`.
    bytes32 internal constant IMPL_CODEHASH = 0x918778de6ab82edf837a4e235732dafafc28bccc9f47358ac8458014ceee1bef;
    bytes32 internal constant ENTRY_CODEHASH = 0xebd022f8ad2263edca56a9c938242481a5c691fc527779ab3c4ac557a78f0cb6;

    string internal constant P256_SOFT_ARTIFACT = "P256Verifier.sol:P256Verifier";
    string internal constant SLH_VERIFIER_ARTIFACT = "GlauxSlhVerifier.sol:GlauxSlhVerifier";
    string internal constant CHECKS_ARTIFACT = "GlauxChecks.sol:GlauxChecks";
    string internal constant COLD_ARTIFACT = "GlauxCold.sol:GlauxCold";
    string internal constant ACCOUNT_ARTIFACT = "GlauxAccount.sol:GlauxAccount";
    string internal constant ENTRY_ARTIFACT = "GlauxEntry.sol:GlauxEntry";

    struct Dag {
        address f;
        address v;
        address c;
        address r;
        address i;
        address e;
    }

    function setUp() public {
        vm.etch(NICK, ChainCode.NICK_RUNTIME);
        assertEq(NICK.codehash, ChainCode.NICK_RUNTIME_KECCAK, "Nick runtime hash");
    }

    // ------------------------------------------------------------------------------------------------ addresses

    /// @notice Each salt is keccak256("glaux/deploy/v1/" || role), and each node of the DAG lands both at the CREATE2
    /// address of its salt and initcode and at its candidate constant (checked inside _nick).
    function test_dag_addressesMatchCreate2AndCandidates() public {
        assertEq(SALT_F, keccak256(abi.encodePacked("glaux/deploy/v1/", "F")), "SALT_F");
        assertEq(SALT_V, keccak256(abi.encodePacked("glaux/deploy/v1/", "V")), "SALT_V");
        assertEq(SALT_C, keccak256(abi.encodePacked("glaux/deploy/v1/", "C")), "SALT_C");
        assertEq(SALT_R, keccak256(abi.encodePacked("glaux/deploy/v1/", "R")), "SALT_R");
        assertEq(SALT_I, keccak256(abi.encodePacked("glaux/deploy/v1/", "I")), "SALT_I");
        assertEq(SALT_E, keccak256(abi.encodePacked("glaux/deploy/v1/", "E")), "SALT_E");
        _deployDag();
    }

    /// @notice The six nodes are non-zero, pairwise distinct and disjoint from the bench addresses (0xA001-0xA006,
    /// 0xB001-0xB003, 0xC001-0xC00A) and from the chain addresses (Nick, EntryPoint, SenderCreator, ERC-1820).
    function test_dag_addressesDistinctAndDisjointFromBench() public {
        Dag memory d = _deployDag();
        address[6] memory nodes = [d.f, d.v, d.c, d.r, d.i, d.e];
        for (uint256 a; a < nodes.length; ++a) {
            address x = nodes[a];
            assertTrue(x != address(0), "a node is the zero address");
            for (uint256 b = a + 1; b < nodes.length; ++b) {
                assertTrue(x != nodes[b], "two nodes share an address");
            }
            uint160 n = uint160(x);
            assertFalse(n >= 0xA001 && n <= 0xA006, "a node is a bench component address");
            assertFalse(n >= 0xB001 && n <= 0xB003, "a node is a bench world address");
            assertFalse(n >= 0xC001 && n <= 0xC00A, "a node is a bench fixture address");
            assertTrue(x != NICK && x != ENTRYPOINT, "a node is Nick or the EntryPoint");
            assertTrue(x != SENDER_CREATOR && x != ERC1820_REGISTRY, "a node is SenderCreator or ERC-1820");
        }
    }

    // ----------------------------------------------------------------------------------------------- code hashes

    /// @notice The runtime hash at F, V, C and R equals the pin of src/: P256_SOFT_HASH, SLH_VERIFIER_HASH,
    /// CHECKS_HASH and COLD_HASH; the runtime hash at I and E equals the candidate manifest constants IMPL_CODEHASH
    /// and ENTRY_CODEHASH.
    function test_dag_runtimeHashesEqualSrcPins() public {
        Dag memory d = _deployDag();
        assertEq(d.f.codehash, P256_SOFT_HASH, "F runtime hash differs from P256_SOFT_HASH");
        assertEq(d.v.codehash, SLH_VERIFIER_HASH, "V runtime hash differs from SLH_VERIFIER_HASH");
        assertEq(d.c.codehash, CHECKS_HASH, "C runtime hash differs from CHECKS_HASH");
        assertEq(d.r.codehash, COLD_HASH, "R runtime hash differs from COLD_HASH");
        assertEq(d.i.codehash, IMPL_CODEHASH, "I runtime hash differs from manifest");
        assertEq(d.e.codehash, ENTRY_CODEHASH, "E runtime hash differs from manifest");
        console.log(string.concat("C codehash=", vm.toString(d.c.codehash)));
        console.log(string.concat("R codehash=", vm.toString(d.r.codehash)));
        console.log(string.concat("I codehash=", vm.toString(d.i.codehash)));
        console.log(string.concat("E codehash=", vm.toString(d.e.codehash)));
    }

    /// @notice I binds its own address in INIT_HASH, and E embeds I and the same INIT_HASH, so clones created through
    /// E delegate to I.
    function test_dag_implAndEntryBindTheImplementation() public {
        Dag memory d = _deployDag();
        bytes32 initHash = keccak256(_cloneInitCode(d.i));
        assertEq(IGlauxAccount(d.i).initHash(), initHash, "I: INIT_HASH does not bind I");
        assertGt(_occurrences32(d.e.code, bytes32(uint256(uint160(d.i)))), 0, "E: the runtime does not embed I");
        assertGt(_occurrences32(d.e.code, initHash), 0, "E: the runtime does not embed INIT_HASH of I");
    }

    // --------------------------------------------------------------------------------------------------- order

    /// @notice The constructors enforce the edges of the DAG: C before V, R before C, I before R and E before I fail
    /// through Nick and leave their address empty, and the same initcode succeeds there once the parent exists. E on
    /// a node other than I, here R, fails too. A second CREATE2 of a node fails.
    function test_dag_constructorsEnforceTheOrder() public {
        address f = _nick(SALT_F, vm.getCode(P256_SOFT_ARTIFACT), ADDR_F, "F");
        _expectNickFails(SALT_C, _checksInit(f, ADDR_V), "C before V");
        address v = _nick(SALT_V, vm.getCode(SLH_VERIFIER_ARTIFACT), ADDR_V, "V");
        _expectNickFails(SALT_R, _coldInit(f, ADDR_C), "R before C");
        address c = _nick(SALT_C, _checksInit(f, v), ADDR_C, "C");
        _expectNickFails(SALT_I, _accountInit(f, ADDR_R, c), "I before R");
        address r = _nick(SALT_R, _coldInit(f, c), ADDR_R, "R");
        _expectNickFails(SALT_E, _entryInit(ADDR_I), "E before I");
        _expectNickFails(SALT_E, _entryInit(r), "E on R");
        address i = _nick(SALT_I, _accountInit(f, r, c), ADDR_I, "I");
        _nick(SALT_E, _entryInit(i), ADDR_E, "E");

        (bool ok,) = NICK.call(abi.encodePacked(SALT_F, vm.getCode(P256_SOFT_ARTIFACT)));
        assertFalse(ok, "F: a second CREATE2 succeeded");
        assertEq(f.codehash, P256_SOFT_HASH, "F: the runtime changed");
    }

    // ------------------------------------------------------------------------------------------------- helpers

    function _deployDag() private returns (Dag memory d) {
        d.f = _nick(SALT_F, vm.getCode(P256_SOFT_ARTIFACT), ADDR_F, "F");
        d.v = _nick(SALT_V, vm.getCode(SLH_VERIFIER_ARTIFACT), ADDR_V, "V");
        d.c = _nick(SALT_C, _checksInit(d.f, d.v), ADDR_C, "C");
        d.r = _nick(SALT_R, _coldInit(d.f, d.c), ADDR_R, "R");
        d.i = _nick(SALT_I, _accountInit(d.f, d.r, d.c), ADDR_I, "I");
        d.e = _nick(SALT_E, _entryInit(d.i), ADDR_E, "E");
    }

    function _checksInit(address f, address v) private view returns (bytes memory) {
        return abi.encodePacked(vm.getCode(CHECKS_ARTIFACT), abi.encode(f, v));
    }

    function _coldInit(address f, address c) private view returns (bytes memory) {
        return abi.encodePacked(vm.getCode(COLD_ARTIFACT), abi.encode(f, c));
    }

    function _accountInit(address f, address r, address c) private view returns (bytes memory) {
        return abi.encodePacked(vm.getCode(ACCOUNT_ARTIFACT), abi.encode(f, r, c));
    }

    function _entryInit(address i) private view returns (bytes memory) {
        return abi.encodePacked(vm.getCode(ENTRY_ARTIFACT), abi.encode(i));
    }

    /// @dev CREATE2 of `initcode` with `salt` through Nick. The node must land at the CREATE2 address of the
    /// recipe and at the candidate constant `expected`, and hold code there.
    function _nick(bytes32 salt, bytes memory initcode, address expected, string memory role)
        private
        returns (address deployed)
    {
        address predicted = vm.computeCreate2Address(salt, keccak256(initcode), NICK);
        assertEq(predicted.code.length, 0, string.concat(role, ": the CREATE2 target already holds code"));
        (bool ok, bytes memory ret) = NICK.call(abi.encodePacked(salt, initcode));
        assertTrue(ok, string.concat(role, ": Nick CREATE2 failed"));
        assertEq(ret.length, 20, string.concat(role, ": Nick returndata is not 20 bytes"));
        deployed = address(bytes20(ret));
        assertEq(deployed, predicted, string.concat(role, ": address differs from the CREATE2 recipe"));
        assertEq(deployed, expected, string.concat(role, ": address differs from the candidate constant"));
        assertGt(deployed.code.length, 0, string.concat(role, ": no runtime at the address"));
    }

    /// @dev CREATE2 of `initcode` with `salt` through Nick must fail and leave the target without code.
    function _expectNickFails(bytes32 salt, bytes memory initcode, string memory label) private {
        address target = vm.computeCreate2Address(salt, keccak256(initcode), NICK);
        (bool ok,) = NICK.call(abi.encodePacked(salt, initcode));
        assertFalse(ok, string.concat(label, ": Nick CREATE2 succeeded"));
        assertEq(target.code.length, 0, string.concat(label, ": the refused node holds code"));
    }

    /// @dev The 62-byte creation code of the clone (spec §5.1), written from the spec text.
    function _cloneInitCode(address impl) private pure returns (bytes memory) {
        return abi.encodePacked(
            hex"3d603480600a3d3981f3",
            hex"3615603257",
            hex"363d3d373d3d3d363d73",
            impl,
            hex"5af43d82803e903d91603057fd5bf3",
            hex"5b00"
        );
    }

    /// @dev Occurrences of the 32 bytes of `word` anywhere in `code`.
    function _occurrences32(bytes memory code, bytes32 word) private pure returns (uint256 n) {
        for (uint256 k; k + 32 <= code.length; ++k) {
            bytes32 slice;
            assembly ("memory-safe") {
                slice := mload(add(add(code, 32), k))
            }
            if (slice == word) ++n;
        }
    }
}
