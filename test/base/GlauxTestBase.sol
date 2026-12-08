// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test, console} from "forge-std/Test.sol";
import {Vm, VmSafe} from "forge-std/Vm.sol";
import {Expect} from "../lib/Expect.sol";
import {GlauxEncoder, GlauxRef, GlauxGen, EHashOpening, Rng} from "../lib/GlauxEncoder.sol";
import {ChainCode} from "./ChainCode.sol";
import {IGlauxAccount} from "./IGlauxAccount.sol";
// Imported only so that the vendored EntryPoint v0.7 is compiled: a self-test deploys its artifact by name and
// compares it with the chain runtime that this base installs.
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";

/// @notice Shared base of the account tests: the chain world (Nick, EntryPoint v0.7, SenderCreator), the
/// implementation at a fixed address, clones created through Nick, forged anchored states and the assertion helpers.
/// @dev The source under test is reached only through deployCodeTo by artifact name and through raw calls, never by
/// import: a missing or broken source then fails at run time in the tests that need it, not in the whole build.
/// Every value below is written from the spec text; a self-test cross-checks them with src/lib/GlauxConstants.sol.
abstract contract GlauxTestBase is Test {
    // ------------------------------------------------------------------------------------------- chain addresses

    /// @dev Nick's deployment proxy (spec §5.1, line 924).
    address internal constant NICK = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    /// @dev EntryPoint v0.7 (spec §7.2, line 1729).
    address internal constant ENTRYPOINT = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;
    /// @dev The SenderCreator immutable embedded in the EntryPoint v0.7 chain runtime.
    address internal constant SENDER_CREATOR = 0xEFC2c1444eBCC4Db75e7613d20C6a62fF67A167C;
    /// @dev The ERC-1820 registry. No account path may touch it (spec §5.9, line 1384).
    address internal constant ERC1820_REGISTRY = 0x1820a4B7618BdE71Dce8cdc73aAB6C95905faD24;

    // ------------------------------------------------------------------------------------------- fixed addresses
    // I and E stay at the fixed bench addresses of the vector worlds, so the clone addresses do not move. F, V, C and
    // R are the testnet-candidate NICK CREATE2 addresses (salt keccak256("glaux/deploy/v1/" || role)), which the
    // CHECKS_HASH and COLD_HASH literals of src/ embed.

    address internal constant IMPL_ADDR = address(uint160(0xA001));
    address internal constant ENTRY_ADDR = address(uint160(0xA002));
    address internal constant P256_SOFT_ADDR = 0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3;
    address internal constant SLH_VERIFIER_ADDR = 0x8E54Ce06A80620061bf0c54251F5F888b800CAf9;
    address internal constant CHECKS_ADDR = 0xe57C6AD3eAac7bf64b8D423aE6B80accD467D8C4;
    address internal constant COLD_ADDR = 0xa334c6ca01C9747e2c831fc7eB2fEEB47dF23997;
    address internal constant ORIGIN = address(uint160(0xB001));
    address internal constant COINBASE = address(uint160(0xB002));
    address internal constant RECIPIENT = address(uint160(0xB003));
    address internal constant TOKEN = address(uint160(0xC001));
    address internal constant REVERTER = address(uint160(0xC002));
    address internal constant MODULE = address(uint160(0xC003));
    address internal constant CALLER = address(uint160(0xC004));
    address internal constant FACTORY_EOA = address(uint160(0xC005));
    /// @dev Artifact of the vendored daimo P-256 verifier (lib/p256-verifier), placed at P256_SOFT_ADDR.
    string internal constant P256_SOFT_ARTIFACT = "P256Verifier.sol:P256Verifier";
    // Not used by the vectors.
    address internal constant NFT = address(uint160(0xC006));
    address internal constant MULTI = address(uint160(0xC007));
    address internal constant FUNGIBLE = address(uint160(0xC008));
    address internal constant ROUTER = address(uint160(0xC009));
    address internal constant TOKEN_OUT = address(uint160(0xC00A));

    // ------------------------------------------------------------------ storage slots and state bits (spec §5.4)

    /// @dev Spec §5.4, line 1015.
    uint256 internal constant STATE_SLOT = uint256(keccak256("glaux.account.state")) - 1;
    /// @dev Spec §5.3, line 989.
    uint256 internal constant PQ_ROOT_SLOT = uint256(keccak256("glaux.account.pqRoot")) - 1;
    /// @dev Spec §5.4, lines 1057-1059: module in bits 0-159, moduleEpoch in bits 160-191.
    uint256 internal constant MODULE_SLOT = uint256(keccak256("glaux.account.module")) - 1;
    uint256 internal constant MODULE_HASH_SLOT = uint256(keccak256("glaux.account.moduleHash")) - 1;
    /// @dev Publication slot (spec §5.4): uint32 pqEpoch (bits 0-31) || uint16 updateNonce (bits 32-47) || 1 (bit 48),
    /// bits [49, 256) zero; 0 until the copy publishes. Not part of snapshotSlots, which stays at four slots.
    uint256 internal constant PUBLISHED_SLOT = uint256(keccak256("glaux.account.published")) - 1;

    // Spec §5.4, lines 1018-1026.
    uint256 internal constant MODE_PQ = 1 << 56;
    uint256 internal constant LOCK = 1 << 57;
    uint256 internal constant ROTATED = 1 << 58;
    uint256 internal constant UPGRADED = 1 << 59;
    uint256 internal constant ANCHORED = 1 << 60;
    uint256 internal constant RESERVED_BITS = 7 << 61;
    uint256 internal constant LOW64 = 2 ** 64 - 1;

    // ----------------------------------------------------------------- reception constants (spec §5.9, 1378-1380)

    bytes4 internal constant ERC721_MAGIC = 0x150b7a02;
    bytes4 internal constant ERC1155_MAGIC = 0xf23a6e61;
    bytes4 internal constant ERC1155_BATCH_MAGIC = 0xbc197c81;
    bytes4 internal constant IID_ERC165 = 0x01ffc9a7;
    bytes4 internal constant IID_ERC721_RECEIVER = 0x150b7a02;
    /// @dev 0xf23a6e61 ^ 0xbc197c81.
    bytes4 internal constant IID_ERC1155_RECEIVER = 0x4e2312e0;

    // ----------------------------------------------------- ABI selectors (spec §5.10, lines 1397-1398), from text

    bytes4 internal constant SEL_VALIDATE_USEROP = 0x19822f7c;
    bytes4 internal constant SEL_IS_VALID_SIGNATURE = 0x1626ba7e;
    bytes4 internal constant SEL_SUPPORTS_INTERFACE = 0x01ffc9a7;
    bytes4 internal constant SEL_ON_ERC721_RECEIVED = 0x150b7a02;
    bytes4 internal constant SEL_ON_ERC1155_RECEIVED = 0xf23a6e61;
    bytes4 internal constant SEL_ON_ERC1155_BATCH_RECEIVED = 0xbc197c81;
    bytes4 internal constant SEL_TOKENS_RECEIVED = 0x0023de29;
    bytes4 internal constant SEL_STATE = 0xc19d93fb;
    bytes4 internal constant SEL_MODULE = 0xb86d5298;
    bytes4 internal constant SEL_INIT_HASH = 0xbce633c5;
    bytes4 internal constant SEL_PQ_ROOT = 0x229de4cf;
    /// @dev decodeValidation(uint8,bytes,bytes,bytes32), the twelfth ABI function (spec §5.10, lines 1390 and
    /// 1397-1398).
    bytes4 internal constant SEL_DECODE_VALIDATION = 0x5b9d295d;
    /// @dev SenderCreator.createSender(bytes): the first word of a factory call that EntryPoint routes.
    bytes4 internal constant SEL_CREATE_SENDER = 0x570e1a36;

    // ------------------------------------------------------------------- compact selectors (spec §5.6, 1129-1142)

    bytes4 internal constant SEL_SPEND = GlauxEncoder.SPEND;
    bytes4 internal constant SEL_UPDATE_SPEND = GlauxEncoder.UPDATE_SPEND;
    bytes4 internal constant SEL_CONFIG = GlauxEncoder.CONFIG;
    bytes4 internal constant SEL_PQ_CERT = GlauxEncoder.PQ_CERT;
    bytes4 internal constant SEL_MIGRA = GlauxEncoder.MIGRA;
    bytes4 internal constant SEL_PQ_SPEND = GlauxEncoder.PQ_SPEND;
    bytes4 internal constant SEL_PQ_MODULE = GlauxEncoder.PQ_MODULE;
    bytes4 internal constant SEL_PUBLISH = GlauxEncoder.PUBLISH;
    bytes4 internal constant SEL_INIT = GlauxEncoder.INIT;
    bytes4 internal constant SEL_EXEC4337 = GlauxEncoder.EXEC4337;

    // ------------------------------------------------------------------------------------------------ state

    IGlauxAccount internal impl;
    /// @dev Deterministic generator. A storage struct: draw through nextWord(), which writes the advanced state back.
    Rng internal rng;

    function setUp() public virtual {
        vm.etch(NICK, ChainCode.NICK_RUNTIME);
        _installEntryPoint();
        deployCodeTo("GlauxSlhVerifier.sol:GlauxSlhVerifier", SLH_VERIFIER_ADDR);
        _installP256Soft();
        deployCodeTo("GlauxChecks.sol:GlauxChecks", abi.encode(P256_SOFT_ADDR, SLH_VERIFIER_ADDR), CHECKS_ADDR);
        deployCodeTo("GlauxCold.sol:GlauxCold", abi.encode(P256_SOFT_ADDR, CHECKS_ADDR), COLD_ADDR);
        // The constructor runs at IMPL_ADDR, so the INIT_HASH immutable binds the fixed address.
        deployCodeTo("GlauxAccount.sol:GlauxAccount", abi.encode(P256_SOFT_ADDR, COLD_ADDR, CHECKS_ADDR), IMPL_ADDR);
        impl = IGlauxAccount(IMPL_ADDR);
        vm.deal(address(this), 1_000 ether);
        rng = Rng(keccak256("glaux.g.test"));

        vm.label(NICK, "Nick");
        vm.label(ENTRYPOINT, "EntryPoint");
        vm.label(SENDER_CREATOR, "SenderCreator");
        vm.label(IMPL_ADDR, "GlauxAccount");
    }

    /// @notice Installs the EntryPoint v0.7 chain runtime at ENTRYPOINT and its SenderCreator at SENDER_CREATOR.
    /// @dev The nonce is set first: a deployed contract has nonce 1, and the account must never hold the code with
    /// nonce 0. The SenderCreator address is an immutable of the EntryPoint runtime, so it must be exactly there.
    function _installEntryPoint() internal {
        vm.setNonce(ENTRYPOINT, 1);
        vm.etch(ENTRYPOINT, ChainCode.ENTRYPOINT_V07_RUNTIME);
        vm.etch(SENDER_CREATOR, ChainCode.SENDER_CREATOR_V07_RUNTIME);
        assertEq(keccak256(ENTRYPOINT.code), ChainCode.ENTRYPOINT_V07_RUNTIME_KECCAK, "EntryPoint runtime");
        assertEq(keccak256(SENDER_CREATOR.code), ChainCode.SENDER_CREATOR_V07_RUNTIME_KECCAK, "SenderCreator runtime");
    }

    /// @notice Places the vendored software P-256 verifier at P256_SOFT_ADDR, before the account is deployed.
    /// @dev Under the default profile (prague) 0x100 has no code, so every kind 1/2 signature must reach the
    /// software fallback (spec §5.2, lines 938 and 943-944: if the call to 0x100 fails and the known vector fails
    /// too, the account uses P256_SOFT). Without code there, a valid signature would be BadAuth for the wrong cause.
    /// The artifact is reached by name only: its 0.8.21 pragma does not mix with this file. A distinct message
    /// separates a build that did not compile it from the expected red cause (the account artifact missing).
    function _installP256Soft() internal {
        try vm.getCode(P256_SOFT_ARTIFACT) returns (bytes memory) {}
        catch {
            revert("P256Verifier artifact missing: no source of this build compiles lib/p256-verifier");
        }
        deployCodeTo(P256_SOFT_ARTIFACT, P256_SOFT_ADDR);
        vm.label(P256_SOFT_ADDR, "P256SoftVerifier");
    }

    // ------------------------------------------------------------------------------------------------ randomness

    /// @dev Restarts the generator from `seed` (fuzz tests pass their input here).
    function reseed(bytes32 seed) internal {
        rng = Rng(keccak256(abi.encode("glaux.g.test", seed)));
    }

    function nextWord() internal returns (bytes32 w) {
        Rng memory r = rng;
        w = GlauxGen.word(r);
        rng = r;
    }

    // ------------------------------------------------------------------------- clone recipe (spec §5.1, 916-930)

    /// @dev The 62-byte creation code of the clone (spec §5.1, line 918); the runtime is everything after byte 10.
    function cloneInitCode(address implAddr) internal pure returns (bytes memory) {
        return abi.encodePacked(
            hex"3d603480600a3d3981f3",
            hex"3615603257",
            hex"363d3d373d3d3d363d73",
            implAddr,
            hex"5af43d82803e903d91603057fd5bf3",
            hex"5b00"
        );
    }

    /// @dev The 52-byte runtime: empty calldata stops without a DELEGATECALL.
    function cloneRuntime(address implAddr) internal pure returns (bytes memory) {
        return abi.encodePacked(
            hex"3615603257", hex"363d3d373d3d3d363d73", implAddr, hex"5af43d82803e903d91603057fd5bf3", hex"5b00"
        );
    }

    function initHashOf(address implAddr) internal pure returns (bytes32) {
        return keccak256(cloneInitCode(implAddr));
    }

    /// @dev address(keccak256(0xff || NICK || c || INIT_HASH)[12:]) with the implementation at IMPL_ADDR (spec
    /// §5.1, line 924).
    function cloneAddress(bytes32 c) internal pure returns (address) {
        return GlauxRef.create2(NICK, c, initHashOf(IMPL_ADDR));
    }

    function cloneAddressOf(address implAddr, bytes32 c) internal pure returns (address) {
        return GlauxRef.create2(NICK, c, initHashOf(implAddr));
    }

    /// @notice Creates through Nick the clone of IMPL_ADDR with salt `c`. The clone is uninitialized: state 0.
    function createClone(bytes32 c) internal returns (address) {
        return createCloneOf(IMPL_ADDR, c);
    }

    /// @notice Creates through Nick the clone of `implAddr` with salt `c` and checks the returned address and code.
    /// @dev A clone is never placed with vm.etch: Nick is the path the spec prescribes.
    function createCloneOf(address implAddr, bytes32 c) internal returns (address acct) {
        (bool ok, bytes memory ret) = NICK.call(abi.encodePacked(c, cloneInitCode(implAddr)));
        assertTrue(ok, "Nick: clone creation failed");
        assertEq(ret.length, 20, "Nick: returndata is not 20 bytes");
        acct = address(bytes20(ret));
        assertEq(acct, cloneAddressOf(implAddr, c), "Nick: address differs from the CREATE2 recipe");
        assertEq(keccak256(acct.code), keccak256(cloneRuntime(implAddr)), "Nick: clone runtime differs");
    }

    /// @notice An uninitialized clone of IMPL_ADDR with a random salt.
    function freshClone() internal returns (address acct, bytes32 c) {
        c = nextWord();
        acct = createClone(c);
    }

    // ---------------------------------------------------------------------- openings and forged anchored states

    /// @notice A HashOpening with `n` random slot hashes, salt 0, pqEpoch 1 and `fingerprints` (2 to 4) distinct
    /// non-zero keyIds at random positions of the 4, the others 0. It is also a valid birth opening.
    /// @dev The PQ vector always has 4 positions, whatever n (spec §5.3, line 979). For any m from 0 to 4,
    /// with the epoch rule of birth, use randomBirthOpening. Set `salt` on the result for a salted variant.
    function reachableOpening(uint8 n, uint8 fingerprints) internal returns (EHashOpening memory h) {
        require(fingerprints >= 2 && fingerprints <= 4, "reachableOpening: 2 to 4 fingerprints");
        h = randomBirthOpening(n, fingerprints);
    }

    /// @notice A birth HashOpening (spec §5.8, lines 1218-1221): `n` random slot hashes, salt 0, `fingerprints`
    /// (m, 0 to 4) distinct non-zero keyIds at random positions of the 4, the others 0, and pqEpoch 0 when m = 0,
    /// 1 otherwise (spec §5.3, lines 970-971; §5.6, line 1098).
    function randomBirthOpening(uint8 n, uint8 fingerprints) internal returns (EHashOpening memory h) {
        require(n == 3 || n == 4, "randomBirthOpening: n must be 3 or 4");
        require(fingerprints <= 4, "randomBirthOpening: at most 4 fingerprints");
        Rng memory r = rng;
        h.n = n;
        for (uint256 j = 0; j < n; j++) {
            h.slotHashes[j] = GlauxGen.word(r);
        }
        h.pqEpoch = fingerprints == 0 ? 0 : 1;
        uint256[4] memory pos = [uint256(0), 1, 2, 3];
        for (uint256 i = 3; i > 0; i--) {
            uint256 k = GlauxGen.next(r) % (i + 1);
            (pos[i], pos[k]) = (pos[k], pos[i]);
        }
        for (uint256 i = 0; i < fingerprints; i++) {
            bytes32 id = GlauxGen.word(r);
            require(id != 0, "randomBirthOpening: zero keyId");
            for (uint256 q = 0; q < i; q++) {
                require(id != h.keyIds[pos[q]], "randomBirthOpening: duplicate keyId");
            }
            h.keyIds[pos[i]] = id;
        }
        rng = r;
    }

    /// @dev c of spec §5.3 (lines 968-973), from the reference formula.
    function commitmentOf(EHashOpening memory h) internal pure returns (bytes32) {
        return GlauxRef.hashOpeningC(h);
    }

    /// @dev The PQ root of spec §5.3 (lines 970-971): zero for the zero vector, whatever the epoch field.
    function rootOf(EHashOpening memory h) internal pure returns (bytes32) {
        return GlauxRef.pqRoot(h.pqEpoch, h.keyIds);
    }

    /// @dev Number of non-zero keyIds (m) in a PQ vector.
    function fingerprintCount(bytes32[4] memory keyIds) internal pure returns (uint256 m) {
        for (uint256 i = 0; i < 4; i++) {
            if (keyIds[i] != 0) m++;
        }
    }

    /// @dev withCommitment of spec §5.4 (line 1035): the low 64 bits of `st`, ROTATED, and the high 192 bits
    /// of `c`.
    function withCommitment(uint256 st, bytes32 c) internal pure returns (uint256) {
        return (st & LOW64) | ROTATED | ((uint256(c) >> 64) << 64);
    }

    /// @notice The state word that initialize writes: withCommitment(ANCHORED, c) (spec §5.4, line 1047; §5.8,
    /// step 8, line 1267). ANCHORED and ROTATED on, nonce 0, updateNonce 0, every other flag off.
    function birthWord(bytes32 c) internal pure returns (uint256) {
        return withCommitment(ANCHORED, c);
    }

    /// @notice Forges an anchored state: STATE_SLOT = ANCHORED | ROTATED | high192(c) | updateNonce << 40, and
    /// PQ_ROOT_SLOT = root. Nonce 0, every other flag off.
    /// @dev Every updateNonce is reachable: initialize writes ANCHORED and ROTATED together with updateNonce 0
    /// (spec §5.4, line 1047), and each curve change adds one. `acct` may have been created with any salt: with
    /// ROTATED the commitment is compared on the high 192 bits only (spec §5.4, lines 1032-1035).
    function forgeAnchor(address acct, bytes32 c, bytes32 root, uint16 updateNonce) internal {
        uint256 st = ANCHORED | ROTATED | (uint256(c) & ~LOW64) | (uint256(updateNonce) << 40);
        vm.store(acct, bytes32(STATE_SLOT), bytes32(st));
        vm.store(acct, bytes32(PQ_ROOT_SLOT), root);
    }

    /// @notice A clone created with salt commitmentOf(h), then forged anchored on that commitment and h's root.
    function anchoredClone(EHashOpening memory h, uint16 updateNonce) internal returns (address acct, bytes32 c) {
        c = commitmentOf(h);
        acct = createClone(c);
        forgeAnchor(acct, c, rootOf(h), updateNonce);
    }

    /// @notice Forges the state that a successful initialize leaves (spec §5.8, step 8, lines 1267 and
    /// 1301-1302): STATE_SLOT = birthWord(c) and PQ_ROOT_SLOT = root, zero included.
    function forgeBirth(address acct, bytes32 c, bytes32 root) internal {
        vm.store(acct, bytes32(STATE_SLOT), bytes32(birthWord(c)));
        vm.store(acct, bytes32(PQ_ROOT_SLOT), root);
    }

    /// @notice A clone created with salt commitmentOf(h) and forged in the state of a just-born account. `h` must
    /// have the birth shape of spec §5.8, step 3 (line 1254): salt 0 and pqEpoch 0 when m = 0, 1 otherwise.
    function bornClone(EHashOpening memory h) internal returns (address acct, bytes32 c) {
        require(h.salt == 0, "bornClone: the birth salt is zero");
        require(h.pqEpoch == (fingerprintCount(h.keyIds) == 0 ? 0 : 1), "bornClone: birth epoch is 0 or 1");
        c = commitmentOf(h);
        acct = createClone(c);
        forgeBirth(acct, c, rootOf(h));
    }

    /// @notice A random reachable anchored account with every flag off: half the draws are a just-born account
    /// (bornClone of a random birth opening, n 3 or 4, m 0 to 4), the others an account after 1 to 65535 curve changes
    /// (m 0 to 4, random salt). Spec §5.4, lines 1022 and 1047; §11.3, I-08, line 3121.
    function reachableAnchoredClone() internal returns (address acct, bytes32 c) {
        uint256 r = uint256(nextWord());
        EHashOpening memory h = randomBirthOpening(uint8(3 + (r & 1)), uint8((r >> 32) % 5));
        if (((r >> 8) & 1) == 0) return bornClone(h);
        h.salt = nextWord();
        (acct, c) = anchoredClone(h, uint16(1 + ((r >> 16) % 65_535)));
    }

    /// @notice ORs LOCK, MODE_PQ or UPGRADED into the state word. For property tests that must hold in any state.
    function orState(address acct, uint256 bits) internal {
        require(bits & ~(LOCK | MODE_PQ | UPGRADED) == 0, "orState: only LOCK, MODE_PQ and UPGRADED");
        vm.store(acct, bytes32(STATE_SLOT), bytes32(stateOf(acct) | bits));
    }

    // ------------------------------------------------------------------------------------------- storage reads

    function stateOf(address acct) internal view returns (uint256) {
        return uint256(vm.load(acct, bytes32(STATE_SLOT)));
    }

    function pqRootOf(address acct) internal view returns (bytes32) {
        return vm.load(acct, bytes32(PQ_ROOT_SLOT));
    }

    function moduleWordOf(address acct) internal view returns (uint256) {
        return uint256(vm.load(acct, bytes32(MODULE_SLOT)));
    }

    function moduleHashOf(address acct) internal view returns (bytes32) {
        return vm.load(acct, bytes32(MODULE_HASH_SLOT));
    }

    /// @dev The word in PUBLISHED_SLOT (spec §5.4): 0 before the first surviving publication on the copy.
    function publishedOf(address acct) internal view returns (uint256) {
        return uint256(vm.load(acct, bytes32(PUBLISHED_SLOT)));
    }

    /// @dev publishKey of spec §5.4: (1 << 48) | (updateNonce(st) << 32) | pqEpoch, updateNonce(st) being bits [40, 56)
    /// of the state word. Bit 48 tells the key of the state (0, 0) from a slot never written.
    function publishKey(uint256 st, uint32 pqEpoch) internal pure returns (uint256) {
        return (1 << 48) | (((st >> 40) & 0xffff) << 32) | uint256(pqEpoch);
    }

    /// @dev The four slots of the account, in the order STATE, PQ_ROOT, MODULE, MODULE_HASH.
    function snapshotSlots(address acct) internal view returns (uint256[4] memory s) {
        s[0] = stateOf(acct);
        s[1] = uint256(pqRootOf(acct));
        s[2] = moduleWordOf(acct);
        s[3] = uint256(moduleHashOf(acct));
    }

    function assertSlotsUnchanged(address acct, uint256[4] memory before) internal view {
        uint256[4] memory current = snapshotSlots(acct);
        assertEq(current[0], before[0], "STATE_SLOT changed");
        assertEq(current[1], before[1], "PQ_ROOT_SLOT changed");
        assertEq(current[2], before[2], "MODULE_SLOT changed");
        assertEq(current[3], before[3], "MODULE_HASH_SLOT changed");
    }

    // ------------------------------------------------------------------------------------------------- calls

    function callRaw(address target, uint256 value, bytes memory data) internal returns (bool ok, bytes memory ret) {
        (ok, ret) = target.call{value: value}(data);
    }

    function staticRaw(address target, bytes memory data) internal view returns (bool ok, bytes memory ret) {
        (ok, ret) = target.staticcall(data);
    }

    /// @notice Calls `target` with `value`; the call must succeed. Returns the returndata.
    /// @dev Expect.callOk has no value parameter.
    function callOkValue(address target, uint256 value, bytes memory data) internal returns (bytes memory ret) {
        bool ok;
        (ok, ret) = target.call{value: value}(data);
        if (!ok) {
            assertEq(ret, bytes(""), "call reverted, success was expected");
            assertTrue(false, "call reverted, success was expected");
        }
    }

    // ----------------------------------------------------------------------------------------------- negatives

    /// @notice The call must revert with empty data (the by-construction reverts of spec §5.10, lines 1404-1406).
    function expectRevertEmpty(address target, uint256 value, bytes memory data) internal {
        Expect.expectRevertExact(target, value, data, "");
    }

    /// @notice As Expect.expectRevertExact, and the balances of `target` and of this contract are unchanged: a
    /// revert also undoes the credit of the value (spec §5.10).
    function expectRevertExactKeepsBalances(address target, uint256 value, bytes memory data, bytes memory expected)
        internal
    {
        uint256 targetBefore = target.balance;
        uint256 selfBefore = address(this).balance;
        Expect.expectRevertExact(target, value, data, expected);
        assertEq(target.balance, targetBefore, "target balance changed by a reverted call");
        assertEq(address(this).balance, selfBefore, "caller balance changed by a reverted call");
    }

    // Error data of spec §7.10 (line 2189): exactly the 4-byte selector.

    function errBadState() internal pure returns (bytes memory) {
        return abi.encodeWithSignature("BadState()");
    }

    function errBadEncoding() internal pure returns (bytes memory) {
        return abi.encodeWithSignature("BadEncoding()");
    }

    function errBadConfig() internal pure returns (bytes memory) {
        return abi.encodeWithSignature("BadConfig()");
    }

    function errBadAuth() internal pure returns (bytes memory) {
        return abi.encodeWithSignature("BadAuth()");
    }

    function errExpired() internal pure returns (bytes memory) {
        return abi.encodeWithSignature("Expired()");
    }

    function errOverflow() internal pure returns (bytes memory) {
        return abi.encodeWithSignature("Overflow()");
    }

    function errDuplicate() internal pure returns (bytes memory) {
        return abi.encodeWithSignature("Duplicate()");
    }

    function errNoModule() internal pure returns (bytes memory) {
        return abi.encodeWithSignature("NoModule()");
    }

    // ---------------------------------------------------------------------------------------------------- logs

    function assertNoLogs(Vm.Log[] memory logs) internal pure {
        assertEq(logs.length, 0, "unexpected log");
    }

    function assertNoLogsFrom(Vm.Log[] memory logs, address emitter) internal pure {
        for (uint256 i = 0; i < logs.length; i++) {
            assertTrue(logs[i].emitter != emitter, "unexpected log from the emitter");
        }
    }

    // --------------------------------------------------- state diff (never in a test that measures gas)

    function startDiff() internal {
        vm.startStateDiffRecording();
    }

    function stopDiff() internal returns (Vm.AccountAccess[] memory) {
        return vm.stopAndReturnStateDiff();
    }

    /// @dev Storage writes to `acct`'s storage. Under DELEGATECALL the write is recorded inside the access of the
    /// implementation, so every storage access is inspected by its own account field.
    function countWrites(Vm.AccountAccess[] memory a, address acct, bool includeReverted)
        internal
        pure
        returns (uint256 n)
    {
        for (uint256 i = 0; i < a.length; i++) {
            Vm.StorageAccess[] memory s = a[i].storageAccesses;
            for (uint256 j = 0; j < s.length; j++) {
                if (s[j].account == acct && s[j].isWrite && (includeReverted || !s[j].reverted)) n++;
            }
        }
    }

    /// @notice No write to `acct`'s storage that survived (reverted writes are not state changes).
    function assertNoWrites(Vm.AccountAccess[] memory a, address acct) internal pure {
        assertEq(countWrites(a, acct, false), 0, "storage write on the account");
    }

    /// @notice `x` was not accessed at all.
    function assertNoAccess(Vm.AccountAccess[] memory a, address x) internal pure {
        for (uint256 i = 0; i < a.length; i++) {
            assertTrue(a[i].account != x, "forbidden account accessed");
            Vm.StorageAccess[] memory s = a[i].storageAccesses;
            for (uint256 j = 0; j < s.length; j++) {
                assertTrue(s[j].account != x, "forbidden account storage accessed");
            }
        }
    }

    /// @notice Every accessed account is in `allowed`.
    function assertAccessedSubset(Vm.AccountAccess[] memory a, address[] memory allowed) internal pure {
        for (uint256 i = 0; i < a.length; i++) {
            bool found;
            for (uint256 k = 0; k < allowed.length; k++) {
                if (a[i].account == allowed[k]) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                assertTrue(false, string.concat("account outside the allowed set: ", vm.toString(a[i].account)));
            }
        }
    }

    /// @dev No DELEGATECALL anywhere in the recorded diff. The recorder does not name the delegating account (see
    /// countCalls), so the check covers every DELEGATECALL in the window, not only those issued by `acct`.
    function assertNoDelegateCallFrom(Vm.AccountAccess[] memory a, address acct) internal pure {
        assertEq(countCalls(a, acct, address(0), VmSafe.AccountAccessKind.DelegateCall, true), 0, "DELEGATECALL");
    }

    /// @dev Accesses of `kind` from `from` to `to`. For DELEGATECALL and CALLCODE the recorder sets `accessor` to the
    /// caller of the delegating frame and `account` to the code address, while the storage accesses carry the
    /// delegating account: `from` cannot be matched and is ignored for these two kinds, only `to` (the code) is.
    function countCalls(Vm.AccountAccess[] memory a, address from, address to, VmSafe.AccountAccessKind kind)
        internal
        pure
        returns (uint256)
    {
        return countCalls(a, from, to, kind, false);
    }

    /// @dev Same, with `anyTarget` ignoring `to`.
    function countCalls(
        Vm.AccountAccess[] memory a,
        address from,
        address to,
        VmSafe.AccountAccessKind kind,
        bool anyTarget
    ) internal pure returns (uint256 n) {
        bool delegated = kind == VmSafe.AccountAccessKind.DelegateCall || kind == VmSafe.AccountAccessKind.CallCode;
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i].kind == kind && (delegated || a[i].accessor == from) && (anyTarget || a[i].account == to)) n++;
        }
    }

    /// @dev Accesses of any kind except Resume made by `from`: the calls, creations and selfdestructs it issued.
    function countFrom(Vm.AccountAccess[] memory a, address from) internal pure returns (uint256 n) {
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i].accessor == from && a[i].kind != VmSafe.AccountAccessKind.Resume) n++;
        }
    }

    // ------------------------------------------------------------------------------------------- selector sets

    function compactSelectors() internal pure returns (bytes4[] memory s) {
        s = new bytes4[](10);
        s[0] = SEL_SPEND;
        s[1] = SEL_UPDATE_SPEND;
        s[2] = SEL_CONFIG;
        s[3] = SEL_PQ_CERT;
        s[4] = SEL_MIGRA;
        s[5] = SEL_PQ_SPEND;
        s[6] = SEL_PQ_MODULE;
        s[7] = SEL_PUBLISH;
        s[8] = SEL_INIT;
        s[9] = SEL_EXEC4337;
    }

    /// @notice The 12 ABI functions of spec §5.10 (lines 1397-1398), decodeValidation last.
    function abiSelectors() internal pure returns (bytes4[] memory s) {
        s = new bytes4[](12);
        s[0] = SEL_VALIDATE_USEROP;
        s[1] = SEL_IS_VALID_SIGNATURE;
        s[2] = SEL_SUPPORTS_INTERFACE;
        s[3] = SEL_ON_ERC721_RECEIVED;
        s[4] = SEL_ON_ERC1155_RECEIVED;
        s[5] = SEL_ON_ERC1155_BATCH_RECEIVED;
        s[6] = SEL_TOKENS_RECEIVED;
        s[7] = SEL_STATE;
        s[8] = SEL_MODULE;
        s[9] = SEL_INIT_HASH;
        s[10] = SEL_PQ_ROOT;
        s[11] = SEL_DECODE_VALIDATION;
    }

    /// @notice The reference set of selector surface (spec §5.6, lines 1150-1151; §11.1, lines 2829-2830): the 10 compact
    /// selectors, the 12 ABI selectors, the ERC-1155 receiver interface id and createSender. The ERC-165 and ERC-721
    /// receiver ids coincide with the supportsInterface and onERC721Received selectors, already in the set.
    function knownSelectors() internal pure returns (bytes4[] memory s) {
        bytes4[] memory c = compactSelectors();
        bytes4[] memory f = abiSelectors();
        s = new bytes4[](c.length + f.length + 2);
        uint256 k;
        for (uint256 i = 0; i < c.length; i++) {
            s[k++] = c[i];
        }
        for (uint256 i = 0; i < f.length; i++) {
            s[k++] = f[i];
        }
        s[k++] = IID_ERC1155_RECEIVER;
        s[k++] = SEL_CREATE_SENDER;
    }

    function isKnown(bytes4 sel) internal pure returns (bool) {
        bytes4[] memory s = knownSelectors();
        for (uint256 i = 0; i < s.length; i++) {
            if (s[i] == sel) return true;
        }
        return false;
    }

    // --------------------------------------------------------------------------------------------- not yet here
    //
    // Kept out of this base on purpose:
    // - GlauxEntry placement, Entry calldata, birth segments and proofs, per-kind signers, 4337 and 1271 digests:
    //   BirthKit (which derives from this base) provides them.
    // - The 14 typehashes of spec §5.7 (lines 1179-1196) are not declared here: BirthKit declares the ones it
    //   uses under the same names, and a second declaration in this base would break it.
}
