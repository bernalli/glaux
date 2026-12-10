// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {console} from "forge-std/console.sol";
import {GlauxTestBase} from "../base/GlauxTestBase.sol";
import {ChainCode} from "../base/ChainCode.sol";
import {IGlauxAccount} from "../base/IGlauxAccount.sol";
import {GlauxEncoder, EHashOpening, Rng} from "../lib/GlauxEncoder.sol";
import {
    STATE_SLOT as SRC_STATE_SLOT,
    PQ_ROOT_SLOT as SRC_PQ_ROOT_SLOT,
    MODULE_SLOT as SRC_MODULE_SLOT,
    MODULE_HASH_SLOT as SRC_MODULE_HASH_SLOT,
    MODE_PQ as SRC_MODE_PQ,
    LOCK as SRC_LOCK,
    ROTATED as SRC_ROTATED,
    UPGRADED as SRC_UPGRADED,
    ANCHORED as SRC_ANCHORED,
    RESERVED_BITS as SRC_RESERVED_BITS,
    LOW64 as SRC_LOW64,
    SEL_SPEND as SRC_SEL_SPEND,
    SEL_UPDATE_SPEND as SRC_SEL_UPDATE_SPEND,
    SEL_CONFIG as SRC_SEL_CONFIG,
    SEL_PQ_CERT as SRC_SEL_PQ_CERT,
    SEL_MIGRA as SRC_SEL_MIGRA,
    SEL_PQ_SPEND as SRC_SEL_PQ_SPEND,
    SEL_PQ_MODULE as SRC_SEL_PQ_MODULE,
    SEL_PUBLISH as SRC_SEL_PUBLISH,
    SEL_INIT as SRC_SEL_INIT,
    SEL_EXEC4337 as SRC_SEL_EXEC4337,
    NICK as SRC_NICK,
    ENTRYPOINT as SRC_ENTRYPOINT,
    BadState as SrcBadState,
    BadEncoding as SrcBadEncoding,
    BadConfig as SrcBadConfig,
    BadAuth as SrcBadAuth,
    Expired as SrcExpired,
    Overflow as SrcOverflow,
    Duplicate as SrcDuplicate,
    NoModule as SrcNoModule
} from "../../src/lib/GlauxConstants.sol";

// ------------------------------------------------------------------------------------- literals, from outside

// Keccak of the chain runtimes (read on Ethereum, Base, Optimism and Arbitrum; the same on all four).
bytes32 constant NICK_KECCAK_LIT = 0x2fa86add0aed31f33a762c9d88e807c475bd51d0f52bd0955754b2608f7e4989;
bytes32 constant ENTRYPOINT_KECCAK_LIT = 0x8db5ff695839d655407cc8490bb7a5d82337a86a6b39c3f0258aa6c3b582fc58;
bytes32 constant SENDER_CREATOR_KECCAK_LIT = 0x283c9d14378f5f4c4e24045b87d621d48443fa5b4af7dd7180a599b3756a7689;
uint256 constant NICK_LEN_LIT = 69;
uint256 constant ENTRYPOINT_LEN_LIT = 16035;
uint256 constant SENDER_CREATOR_LEN_LIT = 451;

// The type-1 immediate-return clone (spec §5.1, line 918) around the 20-byte implementation address: 25 + 20 + 17
// bytes of creation code; the runtime drops the first 10 bytes.
bytes constant CLONE_HEAD_LIT = hex"3d603480600a3d3981f33615603257363d3d373d3d3d363d73";
bytes constant CLONE_RUNTIME_HEAD_LIT = hex"3615603257363d3d373d3d3d363d73";
bytes constant CLONE_TAIL_LIT = hex"5af43d82803e903d91603057fd5bf35b00";
// Python keccak of the creation code above with the implementation at 0xA001: the INIT_HASH of the vector world.
bytes32 constant INIT_HASH_A001_LIT = 0xe4cc8caf84e619cb4c36915ab0ccf95d5d1868f27903a9453182cb0758f36cb1;

// A valid P-256 signature (s above n/2) from the tests of the vendored daimo verifier, re-verified in Python.
bytes32 constant P256_VEC_HASH = 0x267f9ea080b54bbea2443dff8aa543604564329783b6a515c6663a691c555490;
bytes32 constant P256_VEC_R = 0x01655c1753db6b61a9717e4ccc5d6c4bf7681623dd54c2d6babc55125756661c;
bytes32 constant P256_VEC_S = 0xf073023b6de130f18510af41f64f067c39adccd59f8789a55dbbe822b0ea2317;
bytes32 constant P256_VEC_X = 0x65a2fa44daad46eab0278703edb6c4dcf5e30b8a9aec09fdc71a56f52aa392e4;
bytes32 constant P256_VEC_Y = 0x4a7a9e4604aa36898209997288e902ac544a555e4b5e0a9efef2b59233f3f437;

// ERC-4337 v0.7 executeUserOp: not exposed by the account, but a selector the compact set must avoid.
bytes4 constant SEL_EXECUTE_USEROP_LIT = 0x8dd7712f;

/// @dev The 20 bytes of `code` starting at `offset`, read as an address. The caller keeps offset + 20 in bounds.
function addressAt(bytes memory code, uint256 offset) pure returns (address a) {
    assembly ("memory-safe") {
        a := shr(96, mload(add(add(code, 32), offset)))
    }
}

/// @dev Occurrences of the 20 bytes of `x` in `code`, at any offset.
function countAddress(bytes memory code, address x) pure returns (uint256 n) {
    for (uint256 i = 0; i + 20 <= code.length; i++) {
        if (addressAt(code, i) == x) n++;
    }
}

/// @dev A copy of `b` from byte `start` to the end.
function bytesFrom(bytes memory b, uint256 start) pure returns (bytes memory out) {
    out = new bytes(b.length - start);
    for (uint256 i = 0; i < out.length; i++) {
        out[i] = b[start + i];
    }
}

/// @notice Target of a clone in the state-diff helper self-tests: writes 1 at SLOT of the calling storage, then
/// reverts when FAIL is set.
contract BaseSelfSlotWriter {
    uint256 private immutable SLOT;
    bool private immutable FAIL;

    constructor(uint256 slot, bool fail) {
        SLOT = slot;
        FAIL = fail;
    }

    fallback() external {
        uint256 slot = SLOT;
        assembly ("memory-safe") {
            sstore(slot, 1)
        }
        if (FAIL) revert();
    }
}

/// @notice Self-tests of the test base that do not need the account implementation: the chain world, the fixed
/// addresses, the constants, the clone recipe through Nick, P-27 and the helpers.
/// @dev setUp installs the same chain world as the base but skips the implementation, so these checks run before
/// the account source exists. The suite below repeats the world checks under the base setUp itself.
contract GlauxBaseWorldSelfTest is GlauxTestBase {
    function setUp() public override {
        vm.etch(NICK, ChainCode.NICK_RUNTIME);
        _installEntryPoint();
        vm.deal(address(this), 1_000 ether);
        rng = Rng(keccak256("glaux.g.test"));
    }

    // ----------------------------------------------------------------------------------------- chain world

    /// Nick's proxy at the address of spec §5.1 (line 924; P-08, line 474).
    function test_G1_nickRuntime_codehash() public view {
        assertEq(NICK.code.length, NICK_LEN_LIT, "Nick runtime length");
        assertEq(keccak256(NICK.code), NICK_KECCAK_LIT, "Nick runtime keccak");
        assertEq(ChainCode.NICK_RUNTIME_LENGTH, NICK_LEN_LIT);
        assertEq(ChainCode.NICK_RUNTIME_KECCAK, NICK_KECCAK_LIT);
    }

    /// EntryPoint v0.7 at its chain address (spec §7.2, line 1729), with the nonce a deployed contract has.
    function test_G1_entryPointChainRuntime_codehash() public view {
        assertEq(ENTRYPOINT.code.length, ENTRYPOINT_LEN_LIT, "EntryPoint runtime length");
        assertEq(keccak256(ENTRYPOINT.code), ENTRYPOINT_KECCAK_LIT, "EntryPoint runtime keccak");
        assertEq(ChainCode.ENTRYPOINT_V07_RUNTIME_LENGTH, ENTRYPOINT_LEN_LIT);
        assertEq(ChainCode.ENTRYPOINT_V07_RUNTIME_KECCAK, ENTRYPOINT_KECCAK_LIT);
        assertEq(vm.getNonce(ENTRYPOINT), 1, "EntryPoint nonce");
    }

    /// The SenderCreator is the first CREATE of the EntryPoint (nonce 1), so its address follows from the
    /// EntryPoint address alone.
    function test_G1_senderCreatorChainRuntime_codehash() public view {
        assertEq(SENDER_CREATOR, vm.computeCreateAddress(ENTRYPOINT, 1), "SenderCreator is not CREATE(EntryPoint, 1)");
        assertEq(SENDER_CREATOR.code.length, SENDER_CREATOR_LEN_LIT, "SenderCreator runtime length");
        assertEq(keccak256(SENDER_CREATOR.code), SENDER_CREATOR_KECCAK_LIT, "SenderCreator runtime keccak");
        assertEq(ChainCode.SENDER_CREATOR_V07_RUNTIME_LENGTH, SENDER_CREATOR_LEN_LIT);
        assertEq(ChainCode.SENDER_CREATOR_V07_RUNTIME_KECCAK, SENDER_CREATOR_KECCAK_LIT);
    }

    /// The EntryPoint runtime calls the SenderCreator through an immutable: exactly two PUSH32 copies of its address,
    /// at offsets 3374 and 12887. A SenderCreator placed elsewhere would leave every factory call without code.
    function test_G1_entryPointChainRuntime_embedsSenderCreator() public view {
        bytes memory code = ENTRYPOINT.code;
        uint256[2] memory offsets = [uint256(3374), 12887];
        for (uint256 k = 0; k < 2; k++) {
            uint256 o = offsets[k];
            assertEq(uint8(code[o - 13]), 0x7f, "not a PUSH32");
            for (uint256 i = 1; i <= 12; i++) {
                assertEq(uint8(code[o - i]), 0, "PUSH32 word not left-padded with zeros");
            }
            assertEq(addressAt(code, o), SENDER_CREATOR, "SenderCreator address not at the expected offset");
        }
        assertEq(countAddress(code, SENDER_CREATOR), 2, "SenderCreator address count");
    }

    /// _installEntryPoint restores the chain layout after a reset of code and nonce.
    function test_G1_installEntryPoint_reinstallsAfterReset() public {
        vm.etch(ENTRYPOINT, "");
        vm.etch(SENDER_CREATOR, "");
        vm.setNonceUnsafe(ENTRYPOINT, 0);
        _installEntryPoint();
        assertEq(keccak256(ENTRYPOINT.code), ENTRYPOINT_KECCAK_LIT);
        assertEq(keccak256(SENDER_CREATOR.code), SENDER_CREATOR_KECCAK_LIT);
        assertEq(vm.getNonce(ENTRYPOINT), 1);
    }

    /// Records the difference between the vendored EntryPoint build and the chain runtime. Only the chain runtime is
    /// asserted: the vendored build uses this repository's compiler settings.
    function test_G1_entryPointVendoredVsChain_recorded() public {
        address scratch = address(uint160(uint256(keccak256("glaux.test.vendoredEntryPoint"))));
        deployCodeTo("EntryPoint.sol:EntryPoint", scratch);
        bytes memory vendored = scratch.code;
        bytes memory chain = ENTRYPOINT.code;
        assertGt(vendored.length, 0, "vendored EntryPoint not deployed");
        assertEq(keccak256(chain), ENTRYPOINT_KECCAK_LIT, "chain EntryPoint changed");
        console.log(
            string.concat(
                "G1-EP-DIFF vendored_len=",
                vm.toString(vendored.length),
                " vendored_keccak=",
                vm.toString(keccak256(vendored)),
                " chain_len=",
                vm.toString(chain.length),
                " chain_keccak=",
                vm.toString(keccak256(chain)),
                " equal=",
                vm.toString(keccak256(vendored) == keccak256(chain))
            )
        );
    }

    // ------------------------------------------------------------------------------------ fixed addresses

    /// The implementation, entry and world addresses are those of the generated vector worlds, so that a vector
    /// replayed here sees the same INIT_HASH and the same account addresses. F, V, C and R are the testnet-candidate
    /// NICK CREATE2 addresses that the CHECKS_HASH and COLD_HASH literals embed.
    function test_G1_fixedAddresses_matchVectorWorld() public pure {
        assertEq(IMPL_ADDR, address(0xA001));
        assertEq(ENTRY_ADDR, address(0xA002));
        assertEq(P256_SOFT_ADDR, 0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3);
        assertEq(SLH_VERIFIER_ADDR, 0x8E54Ce06A80620061bf0c54251F5F888b800CAf9);
        assertEq(CHECKS_ADDR, 0x7eeb55A568A267465A1744B24c2B7C78c388bE7C);
        assertEq(COLD_ADDR, 0xF787C1aA21a75352B7F72Dba97bDbD3811db4a80);
        assertEq(ORIGIN, address(0xB001));
        assertEq(COINBASE, address(0xB002));
        assertEq(RECIPIENT, address(0xB003));
        assertEq(TOKEN, address(0xC001));
        assertEq(REVERTER, address(0xC002));
        assertEq(MODULE, address(0xC003));
        assertEq(CALLER, address(0xC004));
        assertEq(FACTORY_EOA, address(0xC005));
        assertEq(NFT, address(0xC006));
        assertEq(MULTI, address(0xC007));
        assertEq(FUNGIBLE, address(0xC008));
        assertEq(ROUTER, address(0xC009));
        assertEq(TOKEN_OUT, address(0xC00A));
        assertEq(NICK, 0x4e59b44847b379578588920cA78FbF26c0B4956C);
        assertEq(ENTRYPOINT, 0x0000000071727De22E5E9d8BAf0edAc6f37da032);
        assertEq(SENDER_CREATOR, 0xEFC2c1444eBCC4Db75e7613d20C6a62fF67A167C);
        assertEq(ERC1820_REGISTRY, 0x1820a4B7618BdE71Dce8cdc73aAB6C95905faD24);
    }

    /// No two roles share an address, and no fixed address falls on a precompile (the highest is 0x100).
    function test_G1_fixedAddresses_distinctAndOffPrecompiles() public pure {
        address[21] memory all = [
            NICK,
            ENTRYPOINT,
            SENDER_CREATOR,
            ERC1820_REGISTRY,
            IMPL_ADDR,
            ENTRY_ADDR,
            P256_SOFT_ADDR,
            SLH_VERIFIER_ADDR,
            ORIGIN,
            COINBASE,
            RECIPIENT,
            TOKEN,
            REVERTER,
            MODULE,
            CALLER,
            FACTORY_EOA,
            NFT,
            MULTI,
            FUNGIBLE,
            ROUTER,
            TOKEN_OUT
        ];
        for (uint256 i = 0; i < all.length; i++) {
            assertGt(uint160(all[i]), 0x100, "address on a precompile");
            for (uint256 j = i + 1; j < all.length; j++) {
                assertTrue(all[i] != all[j], "two roles share an address");
            }
        }
    }

    // -------------------------------------------------------------------------------------------- constants

    /// The base writes its constants from the spec text; they must equal the merged source constants.
    function test_G1_constants_matchSrcLib() public pure {
        assertEq(STATE_SLOT, SRC_STATE_SLOT, "STATE_SLOT");
        assertEq(PQ_ROOT_SLOT, SRC_PQ_ROOT_SLOT, "PQ_ROOT_SLOT");
        assertEq(MODULE_SLOT, SRC_MODULE_SLOT, "MODULE_SLOT");
        assertEq(MODULE_HASH_SLOT, SRC_MODULE_HASH_SLOT, "MODULE_HASH_SLOT");
        assertEq(MODE_PQ, SRC_MODE_PQ, "MODE_PQ");
        assertEq(LOCK, SRC_LOCK, "LOCK");
        assertEq(ROTATED, SRC_ROTATED, "ROTATED");
        assertEq(UPGRADED, SRC_UPGRADED, "UPGRADED");
        assertEq(ANCHORED, SRC_ANCHORED, "ANCHORED");
        assertEq(RESERVED_BITS, SRC_RESERVED_BITS, "RESERVED_BITS");
        assertEq(LOW64, SRC_LOW64, "LOW64");
        assertEq(SEL_SPEND, SRC_SEL_SPEND, "SEL_SPEND");
        assertEq(SEL_UPDATE_SPEND, SRC_SEL_UPDATE_SPEND, "SEL_UPDATE_SPEND");
        assertEq(SEL_CONFIG, SRC_SEL_CONFIG, "SEL_CONFIG");
        assertEq(SEL_PQ_CERT, SRC_SEL_PQ_CERT, "SEL_PQ_CERT");
        assertEq(SEL_MIGRA, SRC_SEL_MIGRA, "SEL_MIGRA");
        assertEq(SEL_PQ_SPEND, SRC_SEL_PQ_SPEND, "SEL_PQ_SPEND");
        assertEq(SEL_PQ_MODULE, SRC_SEL_PQ_MODULE, "SEL_PQ_MODULE");
        assertEq(SEL_PUBLISH, SRC_SEL_PUBLISH, "SEL_PUBLISH");
        assertEq(SEL_INIT, SRC_SEL_INIT, "SEL_INIT");
        assertEq(SEL_EXEC4337, SRC_SEL_EXEC4337, "SEL_EXEC4337");
        assertEq(NICK, SRC_NICK, "NICK");
        assertEq(ENTRYPOINT, SRC_ENTRYPOINT, "ENTRYPOINT");
        assertEq(errBadState(), abi.encodePacked(SrcBadState.selector), "BadState");
        assertEq(errBadEncoding(), abi.encodePacked(SrcBadEncoding.selector), "BadEncoding");
        assertEq(errBadConfig(), abi.encodePacked(SrcBadConfig.selector), "BadConfig");
        assertEq(errBadAuth(), abi.encodePacked(SrcBadAuth.selector), "BadAuth");
        assertEq(errExpired(), abi.encodePacked(SrcExpired.selector), "Expired");
        assertEq(errOverflow(), abi.encodePacked(SrcOverflow.selector), "Overflow");
        assertEq(errDuplicate(), abi.encodePacked(SrcDuplicate.selector), "Duplicate");
        assertEq(errNoModule(), abi.encodePacked(SrcNoModule.selector), "NoModule");
    }

    /// The same constants against literals computed outside Solidity (Python keccak): slots (spec §5.3, line 989;
    /// §5.4, lines 1015 and 1057-1059), state bits (spec §5.4, lines 1018-1026), compact selectors (§5.6, lines
    /// 1129-1142) and the closed error list (spec §7.10, line 2189), whose revert data is exactly the 4-byte
    /// selector.
    function test_G1_constants_matchSpecLiterals() public pure {
        assertEq(STATE_SLOT, 0x3550438b409726a1b544ab7c4b3cea9bb069be6d895c0315fa8c17f793549052);
        assertEq(PQ_ROOT_SLOT, 0x990adddccb028b885bf2ceddbae5dccd5734778017110bafa2e908185cadb6fb);
        assertEq(MODULE_SLOT, 0x70cb13fb081c2f8ead723c6713ba7dd56a57753859685f7bb98d194761218c8d);
        assertEq(MODULE_HASH_SLOT, 0x7c440aa26a0e3adf8a3372bf19e0886e7a4850d569e2804c11eeda20b5d241e7);
        assertEq(MODE_PQ, 2 ** 56);
        assertEq(LOCK, 2 ** 57);
        assertEq(ROTATED, 2 ** 58);
        assertEq(UPGRADED, 2 ** 59);
        assertEq(ANCHORED, 2 ** 60);
        assertEq(RESERVED_BITS, 2 ** 61 + 2 ** 62 + 2 ** 63);
        assertEq(LOW64, type(uint64).max);
        assertEq(SEL_SPEND, bytes4(0xd8e7e184));
        assertEq(SEL_UPDATE_SPEND, bytes4(0xd1f6a4a3));
        assertEq(SEL_CONFIG, bytes4(0x7cee514a));
        assertEq(SEL_PQ_CERT, bytes4(0x34ac886c));
        assertEq(SEL_MIGRA, bytes4(0x74e58e5c));
        assertEq(SEL_PQ_SPEND, bytes4(0xa9041f7f));
        assertEq(SEL_PQ_MODULE, bytes4(0x9fc03d74));
        assertEq(SEL_PUBLISH, bytes4(0xe8fc1398));
        assertEq(SEL_INIT, bytes4(0x3da5981f));
        assertEq(SEL_EXEC4337, bytes4(0x6249eb4f));
        assertEq(errBadState(), hex"8523b62a");
        assertEq(errBadEncoding(), hex"b04d6d52");
        assertEq(errBadConfig(), hex"07cc321c");
        assertEq(errBadAuth(), hex"d386ef3e");
        assertEq(errExpired(), hex"203d82d8");
        assertEq(errOverflow(), hex"35278d12");
        assertEq(errDuplicate(), hex"1b29ea74");
        assertEq(errNoModule(), hex"f9505712");
    }

    /// PO-16: the publication slot of the fixture and publishKey against literals computed
    /// outside Solidity (Python keccak; spec §5.4), the literals of PO-05.
    function test_PO16_fixtureSlotAndKey_matchLiterals() public pure {
        assertEq(PUBLISHED_SLOT, 0x950e3542763b5b6397dce247df4262e41d629b8ac6f68d02015a578f47699b6f, "PUBLISHED_SLOT");
        assertTrue(PUBLISHED_SLOT != STATE_SLOT && PUBLISHED_SLOT != PQ_ROOT_SLOT, "slot collision");
        assertTrue(PUBLISHED_SLOT != MODULE_SLOT && PUBLISHED_SLOT != MODULE_HASH_SLOT, "slot collision");
        assertEq(publishKey(0, 0), 0x1000000000000, "key(0, 0)");
        assertEq(publishKey(0, 1), 0x1000000000001, "key(0, 1)");
        assertEq(publishKey(uint256(type(uint16).max) << 40, type(uint32).max), 0x1ffffffffffff, "key(max, max)");
    }

    /// Hook magics are the hook selectors; the ERC-1155 receiver id is the XOR of its two hooks (spec §5.9,
    /// lines 1378-1380).
    function test_G1_interfaceIdsAndMagics_fromSelectors() public pure {
        assertEq(IID_ERC165, IGlauxAccount.supportsInterface.selector);
        assertEq(IID_ERC721_RECEIVER, IGlauxAccount.onERC721Received.selector);
        assertEq(ERC721_MAGIC, IGlauxAccount.onERC721Received.selector);
        assertEq(ERC1155_MAGIC, IGlauxAccount.onERC1155Received.selector);
        assertEq(ERC1155_BATCH_MAGIC, IGlauxAccount.onERC1155BatchReceived.selector);
        assertEq(IID_ERC1155_RECEIVER, ERC1155_MAGIC ^ ERC1155_BATCH_MAGIC);
        assertEq(IID_ERC1155_RECEIVER, bytes4(0x4e2312e0));
        assertEq(SEL_CREATE_SENDER, bytes4(keccak256("createSender(bytes)")));
    }

    // ------------------------------------------------------------------------------------- ABI surface, selector surface

    /// The 12 ABI functions, decodeValidation(uint8,bytes,bytes,bytes32) the twelfth (spec §5.10, lines 1390 and
    /// 1397-1398; DS-26, §0, line 298): base constants, signature strings and the test interface agree, in the order
    /// of abiSelectors().
    function test_F10_abiSelectors_matchSignaturesAndInterface() public pure {
        bytes4[12] memory fromSig = [
            bytes4(
                keccak256(
                    "validateUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32,uint256)"
                )
            ),
            bytes4(keccak256("isValidSignature(bytes32,bytes)")),
            bytes4(keccak256("supportsInterface(bytes4)")),
            bytes4(keccak256("onERC721Received(address,address,uint256,bytes)")),
            bytes4(keccak256("onERC1155Received(address,address,uint256,uint256,bytes)")),
            bytes4(keccak256("onERC1155BatchReceived(address,address,uint256[],uint256[],bytes)")),
            bytes4(keccak256("tokensReceived(address,address,address,uint256,bytes,bytes)")),
            bytes4(keccak256("state()")),
            bytes4(keccak256("module()")),
            bytes4(keccak256("initHash()")),
            bytes4(keccak256("pqRoot()")),
            bytes4(keccak256("decodeValidation(uint8,bytes,bytes,bytes32)"))
        ];
        bytes4[12] memory fromIface = [
            IGlauxAccount.validateUserOp.selector,
            IGlauxAccount.isValidSignature.selector,
            IGlauxAccount.supportsInterface.selector,
            IGlauxAccount.onERC721Received.selector,
            IGlauxAccount.onERC1155Received.selector,
            IGlauxAccount.onERC1155BatchReceived.selector,
            IGlauxAccount.tokensReceived.selector,
            IGlauxAccount.state.selector,
            IGlauxAccount.module.selector,
            IGlauxAccount.initHash.selector,
            IGlauxAccount.pqRoot.selector,
            IGlauxAccount.decodeValidation.selector
        ];
        bytes4[] memory base = abiSelectors();
        assertEq(base.length, 12, "ABI selector count");
        for (uint256 i = 0; i < 12; i++) {
            assertEq(base[i], fromSig[i], "base constant differs from the signature");
            assertEq(fromIface[i], fromSig[i], "interface differs from the signature");
        }
        assertEq(SEL_VALIDATE_USEROP, bytes4(0x19822f7c));
        assertEq(SEL_IS_VALID_SIGNATURE, bytes4(0x1626ba7e));
        assertEq(SEL_TOKENS_RECEIVED, bytes4(0x0023de29));
        assertEq(SEL_STATE, bytes4(0xc19d93fb));
        assertEq(SEL_MODULE, bytes4(0xb86d5298));
        assertEq(SEL_INIT_HASH, bytes4(0xbce633c5));
        assertEq(SEL_PQ_ROOT, bytes4(0x229de4cf));
        assertEq(SEL_DECODE_VALIDATION, bytes4(0x5b9d295d));
    }

    /// knownSelectors() is the 10 compact selectors, the 12 ABI selectors, the ERC-1155 receiver id and
    /// createSender, and isKnown() answers exactly for that set (spec §5.6, lines 1129-1144 and 1150-1151).
    function test_F20_knownSelectors_composition() public pure {
        bytes4[] memory k = knownSelectors();
        bytes4[] memory c = compactSelectors();
        bytes4[] memory a = abiSelectors();
        assertEq(c.length, 10, "compact selector count");
        assertEq(a.length, 12, "ABI selector count");
        assertEq(k.length, 24, "known selector count");
        for (uint256 i = 0; i < c.length; i++) {
            assertTrue(isKnown(c[i]), "compact selector not known");
        }
        for (uint256 i = 0; i < a.length; i++) {
            assertTrue(isKnown(a[i]), "ABI selector not known");
        }
        assertTrue(isKnown(IID_ERC1155_RECEIVER), "ERC-1155 receiver id not known");
        assertTrue(isKnown(SEL_CREATE_SENDER), "createSender not known");
        assertTrue(isKnown(SEL_DECODE_VALIDATION), "decodeValidation not known");
        assertFalse(isKnown(bytes4(0)), "0x00000000 known");
        assertFalse(isKnown(bytes4(0xffffffff)), "0xffffffff known");
        assertFalse(isKnown(SEL_EXECUTE_USEROP_LIT), "executeUserOp known");
    }

    /// selector surface (spec §5.6, lines 1150-1151; §11.1, lines 2829-2830): the compact selectors and the 12 ABI functions,
    /// decodeValidation included, are distinct among themselves and from every ERC-165, receiver, ERC-1271 and
    /// ERC-4337 selector. The reserved list for section 8 is empty today.
    function test_F20_knownSelectors_pairwiseDistinct() public pure {
        bytes4[] memory reserved = new bytes4[](0);
        bytes4[] memory k = knownSelectors();
        bytes4[] memory all = new bytes4[](k.length + 1 + reserved.length);
        for (uint256 i = 0; i < k.length; i++) {
            all[i] = k[i];
        }
        all[k.length] = SEL_EXECUTE_USEROP_LIT;
        for (uint256 i = 0; i < reserved.length; i++) {
            all[k.length + 1 + i] = reserved[i];
        }
        for (uint256 i = 0; i < all.length; i++) {
            for (uint256 j = i + 1; j < all.length; j++) {
                assertTrue(
                    all[i] != all[j], string.concat("selector collision: ", vm.toString(abi.encodePacked(all[i])))
                );
            }
        }
    }

    // ------------------------------------------------------------------------------------ clone recipe (DS-01)

    /// The 62-byte creation code and the 52-byte runtime of the clone (spec §5.1, line 918), byte for byte.
    function test_DS01_cloneInitCode_bytesFromSpec() public pure {
        bytes memory init = cloneInitCode(IMPL_ADDR);
        assertEq(init.length, 62, "creation code length");
        assertEq(
            init,
            hex"3d603480600a3d3981f33615603257363d3d373d3d3d363d73000000000000000000000000000000000000a0015af43d82803e903d91603057fd5bf35b00"
        );
        bytes memory runtime = cloneRuntime(IMPL_ADDR);
        assertEq(runtime.length, 52, "runtime length");
        assertEq(runtime, bytesFrom(init, 10), "runtime is not the creation code after byte 10");
        assertEq(initHashOf(IMPL_ADDR), INIT_HASH_A001_LIT, "INIT_HASH of the vector world");
    }

    /// Only the implementation address varies in the recipe.
    function testFuzz_DS01_cloneInitCode_embedsOnlyTheImplementation(address implAddr) public pure {
        assertEq(cloneInitCode(implAddr), abi.encodePacked(CLONE_HEAD_LIT, implAddr, CLONE_TAIL_LIT));
        assertEq(cloneRuntime(implAddr), abi.encodePacked(CLONE_RUNTIME_HEAD_LIT, implAddr, CLONE_TAIL_LIT));
        assertEq(initHashOf(implAddr), keccak256(abi.encodePacked(CLONE_HEAD_LIT, implAddr, CLONE_TAIL_LIT)));
    }

    /// Nick's calldata is salt || initcode and it returns the 20-byte address; the account address is
    /// address(keccak256(0xff || NICK || c || INIT_HASH)[12:]) (spec §5.1, line 924; P-07).
    function testFuzz_DS01_nickCreatesClone_atCreate2Address(bytes32 c) public {
        bytes memory init = abi.encodePacked(CLONE_HEAD_LIT, IMPL_ADDR, CLONE_TAIL_LIT);
        address expected =
            address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), NICK, c, keccak256(init))))));
        assertEq(expected, vm.computeCreate2Address(c, INIT_HASH_A001_LIT, NICK), "two CREATE2 derivations differ");
        assertEq(expected.code.length, 0, "address already has code");

        (bool ok, bytes memory ret) = NICK.call(abi.encodePacked(c, init));
        assertTrue(ok, "Nick creation failed");
        assertEq(ret, abi.encodePacked(expected), "Nick returndata is not the 20-byte address");
        assertEq(expected.code, abi.encodePacked(CLONE_RUNTIME_HEAD_LIT, IMPL_ADDR, CLONE_TAIL_LIT), "clone runtime");
        assertEq(vm.getNonce(expected), 1, "a created contract has nonce 1");
        assertEq(cloneAddress(c), expected, "cloneAddress helper");
    }

    /// The createClone helper produces the address and code of the recipe and works for any implementation,
    /// including one without code.
    function testFuzz_DS01_createCloneHelper_matchesRecipe(bytes32 c, address otherImpl) public {
        vm.assume(otherImpl != IMPL_ADDR);
        address acct = createClone(c);
        assertEq(acct, vm.computeCreate2Address(c, INIT_HASH_A001_LIT, NICK));
        assertEq(acct.code, abi.encodePacked(CLONE_RUNTIME_HEAD_LIT, IMPL_ADDR, CLONE_TAIL_LIT));

        // INIT_HASH binds the implementation: the same salt gives another account for another implementation.
        address other = cloneAddressOf(otherImpl, c);
        assertTrue(other != acct, "implementation not bound by the address");
        assertEq(createCloneOf(otherImpl, c), other);
        assertEq(other.code, abi.encodePacked(CLONE_RUNTIME_HEAD_LIT, otherImpl, CLONE_TAIL_LIT));
    }

    /// CREATE2 onto an address that has code fails, and Nick then reverts with empty data; the clone is untouched.
    /// A failed CREATE2 consumes all the gas it receives, so the second creation carries a bounded gas instead of
    /// the whole test gas. Control: the same bound creates the clone of another salt, so the refusal comes from the
    /// address that has code, not from the bound.
    function test_DS01_nickSecondCreation_revertsEmpty() public {
        uint256 bound = 1_000_000;
        bytes32 c = nextWord();
        address acct = createClone(c);
        bytes32 codeHash = acct.codehash;

        bytes32 other = keccak256(abi.encode(c, "glaux.test.ds01.control"));
        assertEq(cloneAddress(other).code.length, 0, "fixture: the control address holds code");
        (bool ok, bytes memory ret) = NICK.call{gas: bound}(abi.encodePacked(other, cloneInitCode(IMPL_ADDR)));
        assertTrue(ok, "control: Nick failed to create within the bound");
        assertEq(ret, abi.encodePacked(cloneAddress(other)), "control: Nick returned another address");
        assertEq(cloneAddress(other).codehash, codeHash, "control: the clone of the bound has other code");

        (ok, ret) = NICK.call{gas: bound}(abi.encodePacked(c, cloneInitCode(IMPL_ADDR)));
        assertFalse(ok, "Nick created on an address that has code");
        assertEq(ret, "", "Nick revert data is not empty");
        assertEq(acct.codehash, codeHash, "clone code changed");
    }

    // ---------------------------------------------------------------------------------------------- P-27

    /// P-27 (spec, line 493): a CREATE2 address never created has no code and no storage in any account slot.
    function testFuzz_P27_neverCreatedAddress_noCodeNoStorage(bytes32 c) public view {
        address a = cloneAddress(c);
        assertEq(a.code.length, 0, "code");
        assertEq(vm.getNonce(a), 0, "nonce");
        uint256[4] memory s = snapshotSlots(a);
        for (uint256 i = 0; i < 4; i++) {
            assertEq(s[i], 0, "slot not zero");
        }
    }

    /// P-27: a clone freshly created through Nick starts with the four account slots at zero (state 0, not
    /// anchored; spec §5.4, lines 1042-1046).
    function testFuzz_P27_freshClone_allSlotsZero(bytes32 c) public {
        address acct = createClone(c);
        uint256[4] memory s = snapshotSlots(acct);
        for (uint256 i = 0; i < 4; i++) {
            assertEq(s[i], 0, "slot not zero");
        }
    }

    // ----------------------------------------------------------------------------------- opening helpers

    /// reachableOpening gives the shape of the HashOpening grammar (spec §5.6, line 1098): n slot hashes, the PQ
    /// vector on 4 positions (spec §5.3, line 979), a non-zero vector with pqEpoch 1, salt 0; c, X and the root
    /// follow spec §5.3 (lines 968-973).
    function test_BASE_reachableOpening_shapeAndCommitment() public {
        for (uint8 n = 3; n <= 4; n++) {
            for (uint8 f = 2; f <= 4; f++) {
                EHashOpening memory h = reachableOpening(n, f);
                assertEq(h.n, n, "n");
                for (uint256 j = 0; j < 4; j++) {
                    if (j < n) assertTrue(h.slotHashes[j] != 0, "slot hash zero");
                    else assertEq(h.slotHashes[j], bytes32(0), "slot hash beyond n");
                }
                assertEq(h.pqEpoch, 1, "pqEpoch");
                assertEq(h.salt, bytes32(0), "salt");
                uint256 nonZero;
                for (uint256 i = 0; i < 4; i++) {
                    if (h.keyIds[i] != 0) nonZero++;
                    for (uint256 j = i + 1; j < 4; j++) {
                        if (h.keyIds[i] != 0) assertTrue(h.keyIds[i] != h.keyIds[j], "duplicate keyId");
                    }
                }
                assertEq(nonZero, f, "fingerprint count");

                bytes32 root = keccak256(
                    abi.encodePacked(uint8(0x12), uint32(1), h.keyIds[0], h.keyIds[1], h.keyIds[2], h.keyIds[3])
                );
                assertEq(rootOf(h), root, "root");
                bytes32 x = keccak256(abi.encodePacked(uint8(0x11), root, bytes32(0)));
                bytes memory pre = abi.encodePacked(uint8(0x10), n);
                for (uint256 j = 0; j < n; j++) {
                    pre = abi.encodePacked(pre, h.slotHashes[j]);
                }
                assertEq(commitmentOf(h), keccak256(abi.encodePacked(pre, x)), "commitment");
                uint256 openingLen = n == 3 ? uint256(261) : uint256(293);
                assertEq(GlauxEncoder.hashOpening(h).length, openingLen, "HashOpening length");
            }
        }
    }

    /// The forged anchor is the word ANCHORED | ROTATED | high192(c) | updateNonce << 40 with the other flags, the
    /// reserved bits (spec §5.4, line 1025) and the nonce at zero, and it passes the ROTATED branch of
    /// checkCommitment (lines 1032-1033). PQ_ROOT_SLOT holds the root; the module slots stay zero. Every updateNonce
    /// is reachable, 0 included: initialize turns ROTATED on with ANCHORED (§5.4, lines 1022 and 1047).
    function testFuzz_BASE_anchoredClone_forgedWordLayout(bytes32 seed, uint16 updateNonce, uint8 fp, bool four)
        public
    {
        uint8 f = uint8(bound(fp, 2, 4));
        reseed(seed);
        EHashOpening memory h = reachableOpening(four ? uint8(4) : uint8(3), f);
        (address acct, bytes32 c) = anchoredClone(h, updateNonce);
        assertEq(c, commitmentOf(h));
        assertEq(acct, cloneAddress(c), "account not at the CREATE2 address of c");

        uint256 st = stateOf(acct);
        assertTrue(st & ANCHORED != 0, "ANCHORED off");
        assertTrue(st & ROTATED != 0, "ROTATED off");
        assertEq(st & (MODE_PQ | LOCK | UPGRADED), 0, "extra flag");
        assertEq(st & RESERVED_BITS, 0, "reserved bits");
        assertEq(st & (2 ** 40 - 1), 0, "nonce");
        assertEq((st >> 40) & 0xffff, updateNonce, "updateNonce");
        assertEq((uint256(c) ^ st) >> 64, 0, "commitmentHigh");
        assertEq(pqRootOf(acct), rootOf(h), "PQ_ROOT_SLOT");
        assertEq(moduleWordOf(acct), 0, "MODULE_SLOT");
        assertEq(moduleHashOf(acct), bytes32(0), "MODULE_HASH_SLOT");
    }

    /// randomBirthOpening gives every birth shape of spec §5.8 (lines 1218-1221): n in {3,4}, m from 0 to 4
    /// distinct non-zero keyIds, pqEpoch 0 when m = 0 and 1 otherwise, salt 0 (§5.3, lines 970-971; §5.6, line
    /// 1098). The root is zero exactly when m = 0, and the HashOpening keeps its fixed length.
    function test_BASE_randomBirthOpening_everyBirthShape() public {
        for (uint8 n = 3; n <= 4; n++) {
            for (uint8 m = 0; m <= 4; m++) {
                EHashOpening memory h = randomBirthOpening(n, m);
                assertEq(h.n, n, "n");
                assertEq(h.salt, bytes32(0), "salt");
                assertEq(fingerprintCount(h.keyIds), m, "fingerprint count");
                assertEq(h.pqEpoch, m == 0 ? 0 : 1, "pqEpoch");
                for (uint256 i = 0; i < 4; i++) {
                    for (uint256 j = i + 1; j < 4; j++) {
                        if (h.keyIds[i] != 0) assertTrue(h.keyIds[i] != h.keyIds[j], "duplicate keyId");
                    }
                }
                if (m == 0) {
                    assertEq(rootOf(h), bytes32(0), "zero vector: root is not zero");
                } else {
                    bytes32 root = keccak256(
                        abi.encodePacked(uint8(0x12), uint32(1), h.keyIds[0], h.keyIds[1], h.keyIds[2], h.keyIds[3])
                    );
                    assertEq(rootOf(h), root, "root");
                }
                uint256 openingLen = n == 3 ? uint256(261) : uint256(293);
                assertEq(GlauxEncoder.hashOpening(h).length, openingLen, "HashOpening length");
            }
        }
    }

    /// bornClone forges the word initialize writes: withCommitment(ANCHORED, c) = ANCHORED | ROTATED | high192(c),
    /// nonce 0 and updateNonce 0 (spec §5.4, lines 1035 and 1047; §5.8, step 8, line 1267), with PQ_ROOT_SLOT
    /// equal to the root of the opening, zero for m = 0 (§5.4, line 1042). Bits 59 and 61-63 are zero (I-06, §11.3,
    /// line 3114). The account sits at the CREATE2 address of c.
    function testFuzz_BASE_bornClone_birthWord(bytes32 seed, bool four, uint8 m) public {
        reseed(seed);
        EHashOpening memory h = randomBirthOpening(four ? uint8(4) : uint8(3), uint8(bound(m, 0, 4)));
        (address acct, bytes32 c) = bornClone(h);
        assertEq(c, commitmentOf(h), "c");
        assertEq(acct, cloneAddress(c), "account not at the CREATE2 address of c");
        uint256 st = stateOf(acct);
        assertEq(st, ANCHORED | ROTATED | ((uint256(c) >> 64) << 64), "birth word");
        assertEq(st, birthWord(c), "birthWord");
        assertEq(st, withCommitment(ANCHORED, c), "withCommitment(ANCHORED, c)");
        assertEq(st & LOW64, ANCHORED | ROTATED, "low 64 bits: only ANCHORED and ROTATED");
        assertEq(st & (UPGRADED | RESERVED_BITS), 0, "bits 59 and 61-63");
        assertEq(pqRootOf(acct), rootOf(h), "PQ_ROOT_SLOT");
        assertEq(moduleWordOf(acct), 0, "MODULE_SLOT");
        assertEq(moduleHashOf(acct), bytes32(0), "MODULE_HASH_SLOT");
    }

    /// withCommitment keeps the low 64 bits of the state, sets ROTATED and takes the high 192 bits of c (spec
    /// §5.4, line 1035).
    function testFuzz_BASE_withCommitment_formula(uint256 st, bytes32 c) public pure {
        uint256 w = withCommitment(st, c);
        assertEq(w & LOW64, (st & LOW64) | ROTATED, "low 64 bits");
        assertEq(w >> 64, uint256(c) >> 64, "high 192 bits");
    }

    /// reachableAnchoredClone gives anchored accounts that every reachable state shares: ANCHORED and ROTATED on,
    /// commitmentHigh equal to the high bits of c, every other flag and the reserved bits off (I-08, spec §11.3,
    /// line 3121; §5.4, lines 1022-1025).
    function testFuzz_BASE_reachableAnchoredClone_anchoredAndRotated(bytes32 seed) public {
        reseed(seed);
        (address acct, bytes32 c) = reachableAnchoredClone();
        assertEq(acct, cloneAddress(c), "account not at the CREATE2 address of c");
        uint256 st = stateOf(acct);
        assertTrue(st & ANCHORED != 0, "ANCHORED off");
        assertTrue(st & ROTATED != 0, "ROTATED off");
        assertEq(st & (MODE_PQ | LOCK | UPGRADED | RESERVED_BITS), 0, "extra flag or reserved bit");
        assertEq(st & (2 ** 40 - 1), 0, "nonce");
        assertEq((uint256(c) ^ st) >> 64, 0, "commitmentHigh");
    }

    /// With ROTATED only the high 192 bits of c are compared (spec §5.4, line 1033), so forgeAnchor fits a clone
    /// created with any salt.
    function test_BASE_forgeAnchor_anySaltClone_highBitsOfGivenCommitment() public {
        (address acct, bytes32 salt) = freshClone();
        bytes32 c = nextWord();
        bytes32 root = nextWord();
        forgeAnchor(acct, c, root, 7);
        uint256 st = stateOf(acct);
        assertEq((uint256(c) ^ st) >> 64, 0, "commitmentHigh is not c");
        assertTrue((uint256(salt) ^ st) >> 64 != 0, "commitmentHigh is the creation salt");
        assertEq((st >> 40) & 0xffff, 7);
        assertEq(pqRootOf(acct), root);
    }

    /// orState adds only the requested flag and keeps every other bit and slot.
    function test_BASE_orState_setsOnlyRequestedBits() public {
        EHashOpening memory h = reachableOpening(4, 3);
        (address acct,) = anchoredClone(h, 1);
        uint256[4] memory before = snapshotSlots(acct);
        orState(acct, LOCK);
        assertEq(stateOf(acct), before[0] | LOCK);
        orState(acct, MODE_PQ);
        assertEq(stateOf(acct), before[0] | LOCK | MODE_PQ);
        orState(acct, UPGRADED);
        assertEq(stateOf(acct), before[0] | LOCK | MODE_PQ | UPGRADED);
        before[0] = stateOf(acct);
        assertSlotsUnchanged(acct, before);
    }

    /// snapshotSlots reads STATE, PQ_ROOT, MODULE and MODULE_HASH in that order, and the single readers agree.
    function test_BASE_snapshotSlots_order() public {
        (address acct,) = freshClone();
        vm.store(acct, bytes32(STATE_SLOT), bytes32(uint256(1)));
        vm.store(acct, bytes32(PQ_ROOT_SLOT), bytes32(uint256(2)));
        vm.store(acct, bytes32(MODULE_SLOT), bytes32(uint256(3)));
        vm.store(acct, bytes32(MODULE_HASH_SLOT), bytes32(uint256(4)));
        uint256[4] memory s = snapshotSlots(acct);
        for (uint256 i = 0; i < 4; i++) {
            assertEq(s[i], i + 1, "slot order");
        }
        assertEq(stateOf(acct), 1);
        assertEq(pqRootOf(acct), bytes32(uint256(2)));
        assertEq(moduleWordOf(acct), 3);
        assertEq(moduleHashOf(acct), bytes32(uint256(4)));
        assertSlotsUnchanged(acct, s);
    }

    /// The generator advances on every draw and repeats from the same seed, so a fuzz failure replays exactly.
    function test_BASE_nextWord_advancesAndReseedRepeats() public {
        assertEq(nextWord(), keccak256(abi.encodePacked(keccak256("glaux.g.test"))), "first draw of the base seed");
        bytes32 a = nextWord();
        bytes32 b = nextWord();
        assertTrue(a != b, "generator did not advance");
        reseed(bytes32(uint256(42)));
        bytes32 r1 = nextWord();
        reseed(bytes32(uint256(42)));
        assertEq(nextWord(), r1, "reseed does not repeat");
    }

    // ------------------------------------------------------------------------------------ state-diff helpers

    /// Under DELEGATECALL the write lands in the clone's storage: countWrites counts it on the clone and not on the
    /// code account, and countCalls sees one DELEGATECALL from the clone to its implementation.
    function test_BASE_stateDiff_delegatedWriteCountedOnStorageOwner() public {
        BaseSelfSlotWriter writer = new BaseSelfSlotWriter(STATE_SLOT, false);
        address acct = createCloneOf(address(writer), nextWord());
        startDiff();
        (bool ok,) = callRaw(acct, 0, hex"01");
        Vm.AccountAccess[] memory a = stopDiff();
        assertTrue(ok, "delegated write failed");
        assertEq(stateOf(acct), 1, "write not in the clone storage");
        assertEq(countWrites(a, acct, false), 1, "write not counted on the clone");
        assertEq(countWrites(a, address(writer), true), 0, "write counted on the code account");
        assertEq(countCalls(a, address(this), acct, VmSafe.AccountAccessKind.Call), 1, "CALL to the clone");
        assertEq(
            countCalls(a, acct, address(writer), VmSafe.AccountAccessKind.DelegateCall),
            1,
            "DELEGATECALL from the clone"
        );
        // Pins the recorder's attribution that countCalls relies on: the DELEGATECALL entry names the clone's caller
        // as accessor and the code as account, so nothing is attributed to the clone itself.
        uint256 d;
        for (uint256 i = 0; i < a.length; i++) {
            if (a[i].kind == VmSafe.AccountAccessKind.DelegateCall) {
                d++;
                assertEq(a[i].accessor, address(this), "DELEGATECALL accessor is not the clone's caller");
                assertEq(a[i].account, address(writer), "DELEGATECALL account is not the code address");
            }
        }
        assertEq(d, 1, "DELEGATECALL entries");
        assertEq(countFrom(a, acct), 0, "accesses attributed to the clone");
    }

    /// A write inside a reverted frame is not a state change: it counts only with includeReverted.
    function test_BASE_stateDiff_revertedDelegatedWriteCountedOnlyAsReverted() public {
        BaseSelfSlotWriter writer = new BaseSelfSlotWriter(STATE_SLOT, true);
        address acct = createCloneOf(address(writer), nextWord());
        startDiff();
        (bool ok,) = callRaw(acct, 0, hex"01");
        Vm.AccountAccess[] memory a = stopDiff();
        assertFalse(ok, "the writer must revert");
        assertEq(stateOf(acct), 0, "reverted write survived");
        assertEq(countWrites(a, acct, false), 0, "reverted write counted as a state change");
        assertEq(countWrites(a, acct, true), 1, "reverted write not recorded");
    }

    /// Empty calldata stops in the clone before the DELEGATECALL (spec §5.9, line 1377): the helper sees the CALL
    /// and no DELEGATECALL, while the delegated-write test above is the positive control of the same counter.
    function test_BASE_stateDiff_emptyCalldataToClone_noDelegateCall() public {
        BaseSelfSlotWriter writer = new BaseSelfSlotWriter(STATE_SLOT, false);
        address acct = createCloneOf(address(writer), nextWord());
        startDiff();
        (bool ok, bytes memory ret) = callRaw(acct, 1, "");
        Vm.AccountAccess[] memory a = stopDiff();
        assertTrue(ok, "empty calldata rejected");
        assertEq(ret.length, 0, "returndata");
        assertEq(acct.balance, 1, "value not credited");
        assertEq(countCalls(a, address(this), acct, VmSafe.AccountAccessKind.Call), 1, "CALL to the clone");
        assertNoDelegateCallFrom(a, acct);
        assertEq(countWrites(a, acct, true), 0, "write on the clone");
    }
}

/// @notice Self-tests that need the account implementation placed by the base setUp: the installed world, the
/// implementation at its fixed address, the INIT_HASH view and the views of a fresh clone (P-27).
/// @dev Red until the account source exists: setUp fails at deployCodeTo.
contract GlauxBaseSelfTest is GlauxTestBase {
    /// The base setUp installs Nick, EntryPoint and SenderCreator as on chain and the implementation at IMPL_ADDR
    /// (spec §5.1, lines 916 and 924).
    function test_G1_setUp_installsWorldAndImplementation() public view {
        assertEq(keccak256(NICK.code), NICK_KECCAK_LIT, "Nick");
        assertEq(keccak256(ENTRYPOINT.code), ENTRYPOINT_KECCAK_LIT, "EntryPoint");
        assertEq(keccak256(SENDER_CREATOR.code), SENDER_CREATOR_KECCAK_LIT, "SenderCreator");
        assertEq(vm.getNonce(ENTRYPOINT), 1, "EntryPoint nonce");
        assertEq(address(impl), IMPL_ADDR, "impl handle");
        assertGt(IMPL_ADDR.code.length, 0, "no implementation code");
        // Immutables change bytes, not length.
        assertEq(
            IMPL_ADDR.code.length,
            vm.getDeployedCode("GlauxAccount.sol:GlauxAccount").length,
            "implementation is not the GlauxAccount runtime"
        );
        assertEq(address(this).balance, 1_000 ether, "test balance");
    }

    /// The base setUp places the software P-256 verifier at P256_SOFT_ADDR, the fallback of spec §5.2 (lines 938
    /// and 943-944) where 0x100 has no code. It answers a known valid vector with exactly one word equal to 1, and
    /// the same vector with r changed by one bit with one word equal to 0. The vector (hash, r, s, x, y) is the
    /// malleable-s example of the vendored verifier's tests; it was checked independently with a Python P-256
    /// implementation (s above n/2: the verifier accepts both s and n - s, as spec §5.2, line 945, requires).
    function test_G1_setUp_installsP256Soft_acceptsKnownVector() public {
        assertGt(P256_SOFT_ADDR.code.length, 0, "no code at P256_SOFT_ADDR");
        assertEq(
            P256_SOFT_ADDR.code.length,
            vm.getDeployedCode(P256_SOFT_ARTIFACT).length,
            "P256_SOFT_ADDR is not the P256Verifier runtime"
        );
        bytes memory input = abi.encodePacked(P256_VEC_HASH, P256_VEC_R, P256_VEC_S, P256_VEC_X, P256_VEC_Y);
        assertEq(input.length, 160, "precompile input length");
        (bool ok, bytes memory ret) = P256_SOFT_ADDR.call(input);
        assertTrue(ok, "verifier call failed");
        assertEq(ret, abi.encode(uint256(1)), "known vector not accepted");

        bytes memory bad =
            abi.encodePacked(P256_VEC_HASH, P256_VEC_R ^ bytes32(uint256(1)), P256_VEC_S, P256_VEC_X, P256_VEC_Y);
        (ok, ret) = P256_SOFT_ADDR.call(bad);
        assertTrue(ok, "verifier call failed on a bad signature");
        assertEq(ret, abi.encode(uint256(0)), "mutated vector accepted");
    }

    /// INIT_HASH = keccak256(cloneInitCode(GlauxAccount)) (spec §5.1, line 924), read through initHash() (§5.10,
    /// line 1398) on the implementation: the constructor ran at IMPL_ADDR, so it is the vector-world value.
    function test_G1_implDeployed_atFixedAddress_initHashBindsIt() public view {
        (bool ok, bytes memory ret) = staticRaw(IMPL_ADDR, abi.encodeCall(IGlauxAccount.initHash, ()));
        assertTrue(ok, "initHash() failed on the implementation");
        assertEq(ret, abi.encode(INIT_HASH_A001_LIT), "initHash() is not keccak of the clone creation code");
    }

    /// On a clone, initHash() returns the same value, and that value reproduces the clone's own address from its
    /// salt (spec §5.1, line 924).
    function test_DS01_initHashView_cloneEqualsKeccakOfCloneInitCode() public {
        (address acct, bytes32 c) = freshClone();
        (bool ok, bytes memory ret) = staticRaw(acct, abi.encodeCall(IGlauxAccount.initHash, ()));
        assertTrue(ok, "initHash() failed on the clone");
        assertEq(ret, abi.encode(INIT_HASH_A001_LIT), "initHash() on the clone");
        assertEq(ret, abi.encode(initHashOf(IMPL_ADDR)), "initHash() differs from the base recipe");
        bytes32 h = abi.decode(ret, (bytes32));
        assertEq(
            address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), NICK, c, h))))),
            acct,
            "initHash() does not reproduce the clone address"
        );
    }

    /// P-27: the views of a fresh clone read zero: state() and pqRoot() 32 zero bytes, module() 96 zero bytes
    /// (spec §5.10, lines 1397-1398; §5.4, lines 1042-1046).
    function testFuzz_P27_freshClone_viewsReadZero(bytes32 c) public {
        address acct = createClone(c);
        (bool ok, bytes memory ret) = staticRaw(acct, abi.encodeCall(IGlauxAccount.state, ()));
        assertTrue(ok, "state()");
        assertEq(ret, new bytes(32), "state() of a fresh clone");
        (ok, ret) = staticRaw(acct, abi.encodeCall(IGlauxAccount.pqRoot, ()));
        assertTrue(ok, "pqRoot()");
        assertEq(ret, new bytes(32), "pqRoot() of a fresh clone");
        (ok, ret) = staticRaw(acct, abi.encodeCall(IGlauxAccount.module, ()));
        assertTrue(ok, "module()");
        assertEq(ret, new bytes(96), "module() of a fresh clone");
    }
}
