// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {voteFor} from "../lib/Vote.sol";
import {Vm} from "forge-std/Vm.sol";
import {HarnessTest, ExtHarnessTest, GlauxRef, GlauxEncoder} from "../lib/GlauxEncoder.sol";
import {Expect} from "../lib/Expect.sol";
import {ILibHarness} from "../harness/ILibHarness.sol";
import {ILibHarnessPure} from "../harness/ILibHarnessPure.sol";
import {ILibHarnessPq} from "../harness/ILibHarnessPq.sol";
import {ILibHarnessExt} from "../harness/ILibHarnessExt.sol";
import {Discover} from "../../src/lib/GlauxConstants.sol";
import {
    HTAG_PQ_OPENING,
    HTAG_OP_MODE_PQ,
    HTAG_RESERVE_TAIL,
    HTAG_PQ_PROOF,
    HTAG_PQ_PROOFS,
    HTAG_BIRTH_CURVE_PROOFS,
    HTAG_BIRTH_SEGMENT,
    HTAG_ENTRY_PREFIX,
    HTAG_CERTIFICATE
} from "../harness/HarnessTags.sol";
import {
    VOTE_TYPEHASH,
    BIRTHPQ_TYPEHASH,
    PQCERTKEY_TYPEHASH,
    PQSPEND_TYPEHASH,
    BIRTH_TYPEHASH,
    PQRESERVEKEY_TYPEHASH,
    PQ_PROOF_LEN,
    ENTRY_HEAD_LEN,
    SEL_DECODE_VALIDATION
} from "../../src/lib/GlauxConstants.sol";
import {
    HTAG_U8,
    HTAG_U16,
    HTAG_U24,
    HTAG_U32,
    HTAG_U40,
    HTAG_B20,
    HTAG_B32,
    HTAG_VALID_UNTIL,
    HTAG_HDR,
    HTAG_CURVE_OPENING,
    HTAG_CURVE_SIG,
    HTAG_CALLS,
    HTAG_CALLS_HASH,
    HTAG_UPDATE_BLOCK,
    HTAG_HASH_OPENING,
    HTAG_PQ_SIG,
    HTAG_PQ_PAIR,
    HTAG_K_UPDATE_SPEND,
    HTAG_K_PQ_CERT,
    HTAG_K_MIGRA,
    HTAG_OP,
    HTAG_UPDATE_HEAD
} from "../harness/HarnessTags.sol";
import {
    STATE_SLOT,
    PQ_ROOT_SLOT,
    MODULE_SLOT,
    MODULE_HASH_SLOT,
    NONCE_MAX,
    UPDATE_NONCE_MAX,
    EPOCH_MAX,
    MODE_PQ,
    LOCK,
    ROTATED,
    UPGRADED,
    ANCHORED,
    RESERVED_BITS,
    LOW64,
    TAG_C,
    TAG_X,
    TAG_PQ,
    KIND_P256_RAW,
    KIND_P256_WEBAUTHN,
    KIND_SECP256K1_RAW,
    KIND_SECP256K1_EIP712,
    OP_REPLACE,
    OP_ADD,
    OP_REMOVE,
    OP_INIT_RESERVE,
    SEL_SPEND,
    SEL_UPDATE_SPEND,
    SEL_CONFIG,
    SEL_PQ_CERT,
    SEL_MIGRA,
    SEL_PQ_SPEND,
    SEL_PQ_MODULE,
    SEL_PUBLISH,
    SEL_INIT,
    SEL_EXEC4337,
    SPEND_TYPEHASH,
    CALL_TYPEHASH,
    USEROP_TYPEHASH,
    MESSAGE_TYPEHASH,
    CONFIG_TYPEHASH,
    PQCERT_TYPEHASH,
    MIGRA_TYPEHASH,
    PQMODULE_TYPEHASH,
    CONFIG_VOTE_TYPEHASH,
    RESERVE_CONFIG_VOTE_TYPEHASH,
    SPEND_VOTE_TYPEHASH,
    USEROP_VOTE_TYPEHASH,
    MESSAGE_VOTE_TYPEHASH,
    DOMAIN_TYPEHASH,
    DOMAIN_NAME_HASH,
    DOMAIN_VERSION_HASH,
    NICK,
    ENTRYPOINT,
    AD_LEN_MIN,
    AD_LEN_MAX,
    CF_LEN_MAX,
    SLH_PK_LEN,
    SLH_SIG_LEN,
    PQ_SIG_LEN,
    PQ_PAIR_LEN
} from "../../src/lib/GlauxConstants.sol";

/// @notice Plan D.2: constants (spec 5.3, 5.4, 5.6, 5.7), selector uniqueness selector surface, typehash distinction V-14,
/// the eight errors byte-exact and the seven events of spec 7.10.
/// @dev Known-answer literals in this file were computed outside Solidity with Python: `eth_utils.keccak` over the
/// UTF-8 bytes of the quoted string (selectors: first 4 bytes; slots: the 256-bit integer minus 1).
contract GlauxConstantsTest is HarnessTest {
    // ------------------------------------------------------------------ item 0: values from the cited lines

    function test_D2_slots_spec53_54() public pure {
        assertEq(STATE_SLOT, uint256(keccak256("glaux.account.state")) - 1);
        assertEq(PQ_ROOT_SLOT, uint256(keccak256("glaux.account.pqRoot")) - 1);
        assertEq(MODULE_SLOT, uint256(keccak256("glaux.account.module")) - 1);
        assertEq(MODULE_HASH_SLOT, uint256(keccak256("glaux.account.moduleHash")) - 1);
        // Python: int.from_bytes(keccak(b"glaux.account.<name>"), "big") - 1
        assertEq(STATE_SLOT, 0x3550438b409726a1b544ab7c4b3cea9bb069be6d895c0315fa8c17f793549052);
        assertEq(PQ_ROOT_SLOT, 0x990adddccb028b885bf2ceddbae5dccd5734778017110bafa2e908185cadb6fb);
        assertEq(MODULE_SLOT, 0x70cb13fb081c2f8ead723c6713ba7dd56a57753859685f7bb98d194761218c8d);
        assertEq(MODULE_HASH_SLOT, 0x7c440aa26a0e3adf8a3372bf19e0886e7a4850d569e2804c11eeda20b5d241e7);
    }

    function test_D2_stateWordLayout_spec54() public pure {
        assertEq(NONCE_MAX, 2 ** 40 - 1);
        assertEq(UPDATE_NONCE_MAX, 2 ** 16 - 1);
        assertEq(EPOCH_MAX, 2 ** 32 - 1);
        assertEq(MODE_PQ, 1 << 56);
        assertEq(LOCK, 1 << 57);
        assertEq(ROTATED, 1 << 58);
        assertEq(UPGRADED, 1 << 59);
        assertEq(ANCHORED, 1 << 60);
        assertEq(RESERVED_BITS, 7 << 61);
        assertEq(LOW64, 2 ** 64 - 1);
        // The fields of spec 5.4 r.781-789 tile bits [0,64) without overlap.
        uint256 nonceField = NONCE_MAX;
        uint256 updateField = UPDATE_NONCE_MAX << 40;
        uint256 flags = MODE_PQ | LOCK | ROTATED | UPGRADED | ANCHORED;
        assertEq(nonceField & updateField, 0);
        assertEq((nonceField | updateField) & flags, 0);
        assertEq((nonceField | updateField | flags) & RESERVED_BITS, 0);
        assertEq(nonceField | updateField | flags | RESERVED_BITS, LOW64);
    }

    function test_D2_tagsKindsOps_spec52_53_56() public pure {
        assertEq(TAG_C, 0x10);
        assertEq(TAG_X, 0x11);
        assertEq(TAG_PQ, 0x12);
        assertEq(KIND_P256_RAW, 1);
        assertEq(KIND_P256_WEBAUTHN, 2);
        assertEq(KIND_SECP256K1_RAW, 3);
        assertEq(KIND_SECP256K1_EIP712, 4);
        assertEq(OP_REPLACE, 1);
        assertEq(OP_ADD, 2);
        assertEq(OP_REMOVE, 3);
        assertEq(OP_INIT_RESERVE, 4);
        // Spec 5.3: the commitment tags lie outside the kind range 1-4.
        assertGt(TAG_C, KIND_SECP256K1_EIP712);
    }

    function test_D2_addressesAndLengths() public pure {
        assertEq(NICK, 0x4e59b44847b379578588920cA78FbF26c0B4956C);
        assertEq(ENTRYPOINT, 0x0000000071727De22E5E9d8BAf0edAc6f37da032);
        assertEq(AD_LEN_MIN, 37);
        assertEq(AD_LEN_MAX, 255);
        assertEq(CF_LEN_MAX, 1966);
        // clientDataJSON total = 82 + cfLen <= 2048 (spec 5.2).
        assertEq(CF_LEN_MAX + 82, 2048);
        assertEq(SLH_PK_LEN, 32);
        assertEq(SLH_SIG_LEN, 7856);
        assertEq(PQ_SIG_LEN, 7889);
        assertEq(PQ_SIG_LEN, 1 + SLH_PK_LEN + SLH_SIG_LEN);
        assertEq(PQ_PAIR_LEN, 15778);
        assertEq(PQ_PAIR_LEN, 2 * PQ_SIG_LEN);
    }

    function test_D2_domainConstants_spec52() public pure {
        assertEq(DOMAIN_TYPEHASH, keccak256("EIP712Domain(string name,string version,address verifyingContract)"));
        assertEq(DOMAIN_NAME_HASH, keccak256("Glaux"));
        assertEq(DOMAIN_VERSION_HASH, keccak256("1"));
        assertEq(DOMAIN_TYPEHASH, 0x91ab3d17e3a50a9d89e63fd30b92be7f5336b03b287bb946787a83a9d62a2766);
        assertEq(DOMAIN_NAME_HASH, 0x4b304007268152ef76ee0904839cfd397404ba5b26bba425396e86efc2422fae);
        assertEq(DOMAIN_VERSION_HASH, 0xc89efdaa54c0f20c7adf612882df0950f5a951637e0307cdcb4c672f298b8bc6);
    }

    // ------------------------------------------------------------------ selectors (spec 5.6) and selector surface

    function _compactSelectors() internal pure returns (bytes4[10] memory) {
        return [
            SEL_SPEND,
            SEL_UPDATE_SPEND,
            SEL_CONFIG,
            SEL_PQ_CERT,
            SEL_MIGRA,
            SEL_PQ_SPEND,
            SEL_PQ_MODULE,
            SEL_PUBLISH,
            SEL_INIT,
            SEL_EXEC4337
        ];
    }

    function test_D2_compactSelectors_spec56() public pure {
        string[10] memory names = [
            "glaux.spend",
            "glaux.updateAndSpend",
            "glaux.config",
            "glaux.pqCert",
            "glaux.migra",
            "glaux.pqSpend",
            "glaux.pqSetModule",
            "glaux.publishConfig",
            "glaux.initialize",
            "glaux.execute4337WithCallGas"
        ];
        // Python: keccak(b"<string>")[:4]
        bytes4[10] memory kat = [
            bytes4(0xd8e7e184),
            bytes4(0xd1f6a4a3),
            bytes4(0x7cee514a),
            bytes4(0x34ac886c),
            bytes4(0x74e58e5c),
            bytes4(0xa9041f7f),
            bytes4(0x9fc03d74),
            bytes4(0xe8fc1398),
            bytes4(0x3da5981f),
            bytes4(0x6249eb4f)
        ];
        bytes4[10] memory sel = _compactSelectors();
        for (uint256 i = 0; i < 10; i++) {
            assertEq(sel[i], bytes4(keccak256(bytes(names[i]))), names[i]);
            assertEq(sel[i], kat[i], names[i]);
            assertTrue(sel[i] != bytes4(keccak256("glaux.execute4337")));
        }
    }

    /// @dev Signature of PackedUserOperation (ERC-4337 v0.7) used by the two ERC-4337 selectors below.
    string internal constant PUO = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)";

    /// @dev The public ABI functions of spec 5.10 r.991-992.
    function _abiSelectors() internal pure returns (bytes4[] memory s) {
        s = new bytes4[](11);
        s[0] = bytes4(keccak256(abi.encodePacked("validateUserOp(", PUO, ",bytes32,uint256)")));
        s[1] = bytes4(keccak256("isValidSignature(bytes32,bytes)"));
        s[2] = bytes4(keccak256("supportsInterface(bytes4)"));
        s[3] = bytes4(keccak256("onERC721Received(address,address,uint256,bytes)"));
        s[4] = bytes4(keccak256("onERC1155Received(address,address,uint256,uint256,bytes)"));
        s[5] = bytes4(keccak256("onERC1155BatchReceived(address,address,uint256[],uint256[],bytes)"));
        s[6] = bytes4(keccak256("tokensReceived(address,address,address,uint256,bytes,bytes)"));
        s[7] = bytes4(keccak256("state()"));
        s[8] = bytes4(keccak256("module()"));
        s[9] = bytes4(keccak256("initHash()"));
        s[10] = bytes4(keccak256("pqRoot()"));
    }

    /// @dev The third-party selectors enumerated by plan D.2 (literals from the standards; the two ERC-4337 ones
    /// computed with Python keccak over the v0.7 signatures).
    function _thirdPartySelectors() internal pure returns (bytes4[] memory s) {
        s = new bytes4[](8);
        s[0] = 0x01ffc9a7; // ERC-165 supportsInterface
        s[1] = 0x150b7a02; // ERC-721 onERC721Received
        s[2] = 0xf23a6e61; // ERC-1155 onERC1155Received
        s[3] = 0xbc197c81; // ERC-1155 onERC1155BatchReceived
        s[4] = 0x0023de29; // ERC-777 tokensReceived
        s[5] = 0x1626ba7e; // ERC-1271 isValidSignature
        s[6] = 0x19822f7c; // ERC-4337 validateUserOp
        s[7] = 0x8dd7712f; // ERC-4337 executeUserOp
    }

    /// @dev N8-4: selectors reserved by spec section 8. Empty today; section 8 adds its own.
    function _reservedSelectors() internal pure returns (bytes4[] memory s) {
        s = new bytes4[](0);
    }

    function test_F20_abiSelectorsKnownAnswers() public pure {
        bytes4[] memory a = _abiSelectors();
        bytes4[] memory t = _thirdPartySelectors();
        assertEq(a[0], t[6]);
        assertEq(a[1], t[5]);
        assertEq(a[2], t[0]);
        assertEq(a[3], t[1]);
        assertEq(a[4], t[2]);
        assertEq(a[5], t[3]);
        assertEq(a[6], t[4]);
        // Python: keccak(b"state()")[:4] etc.
        assertEq(a[7], bytes4(0xc19d93fb));
        assertEq(a[8], bytes4(0xb86d5298));
        assertEq(a[9], bytes4(0xbce633c5));
        assertEq(a[10], bytes4(0x229de4cf));
        assertEq(bytes4(keccak256(abi.encodePacked("executeUserOp(", PUO, ",bytes32)"))), t[7]);
    }

    function test_F20_reservedListEmpty_N84() public pure {
        assertEq(_reservedSelectors().length, 0);
    }

    function test_F20_selectorsDistinct() public pure {
        bytes4[10] memory c = _compactSelectors();
        bytes4[] memory a = _abiSelectors();
        bytes4[] memory t = _thirdPartySelectors();
        bytes4[] memory r = _reservedSelectors();
        // Compact selectors are distinct among themselves.
        for (uint256 i = 0; i < 10; i++) {
            for (uint256 j = i + 1; j < 10; j++) {
                assertTrue(c[i] != c[j], "compact selectors collide");
            }
        }
        // ABI selectors are distinct among themselves.
        for (uint256 i = 0; i < a.length; i++) {
            for (uint256 j = i + 1; j < a.length; j++) {
                assertTrue(a[i] != a[j], "ABI selectors collide");
            }
        }
        // No compact selector equals an ABI, third-party or reserved selector.
        for (uint256 i = 0; i < 10; i++) {
            for (uint256 j = 0; j < a.length; j++) {
                assertTrue(c[i] != a[j], "compact equals ABI");
            }
            for (uint256 j = 0; j < t.length; j++) {
                assertTrue(c[i] != t[j], "compact equals third-party");
            }
            for (uint256 j = 0; j < r.length; j++) {
                assertTrue(c[i] != r[j], "compact equals reserved");
            }
        }
    }

    // ------------------------------------------------------------------ typehashes (spec 5.7) and V-14

    /// @dev The exact type strings of spec 5.7 for the constants checked by this harness.
    function _typehashes() internal pure returns (bytes32[] memory v, string[] memory s) {
        v = new bytes32[](15);
        s = new string[](15);
        (v[10], s[10]) = (VOTE_TYPEHASH, "GlauxVote(bytes32 operationDigest,uint8 voterIndex,bytes32 voterSlotHash)");
        (v[11], s[11]) =
        (
            RESERVE_CONFIG_VOTE_TYPEHASH,
            "GlauxReserveConfigVote(uint16 updateNonce,bytes32 oldPqRoot,uint32 newPqEpoch,bytes32[4] newKeyIds,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)"
        );
        (v[12], s[12]) =
        (
            SPEND_VOTE_TYPEHASH,
            "GlauxSpendVote(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash,uint8 voterIndex,bytes32 voterSlotHash)"
        );
        (v[13], s[13]) =
        (
            USEROP_VOTE_TYPEHASH,
            "GlauxUserOpVote(bytes32 userOpHash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)"
        );
        (v[14], s[14]) =
        (
            MESSAGE_VOTE_TYPEHASH,
            "GlauxMessageVote(uint256 chainId,bytes32 hash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)"
        );
        (v[0], s[0]) = (SPEND_TYPEHASH, "GlauxSpend(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)");
        (v[1], s[1]) = (CALL_TYPEHASH, "GlauxCall(address to,uint256 value,uint32 minCallGas,bytes32 dataHash)");
        (v[2], s[2]) = (USEROP_TYPEHASH, "GlauxUserOp(bytes32 userOpHash,uint40 validUntil)");
        (v[3], s[3]) = (MESSAGE_TYPEHASH, "GlauxMessage(uint256 chainId,bytes32 hash,uint40 validUntil)");
        (v[4], s[4]) =
        (CONFIG_TYPEHASH, "GlauxConfig(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt)");
        (v[5], s[5]) = (PQCERT_TYPEHASH, "GlauxPqCert(bytes32 oldPqRoot,bytes32 newPqRoot)");
        (v[6], s[6]) = (
            MIGRA_TYPEHASH, "GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)"
        );
        (v[7], s[7]) = (
            PQMODULE_TYPEHASH,
            "GlauxPqModule(bytes32 pqRoot,uint32 moduleEpoch,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)"
        );
        (v[8], s[8]) =
        (
            CONFIG_VOTE_TYPEHASH,
            "GlauxConfigVote(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)"
        );
        (v[9], s[9]) =
        (
            PQRESERVEKEY_TYPEHASH,
            "GlauxPqReserveKey(bytes32 configDigest,bytes32 oldPqRoot,bytes32 newPqRoot,uint8 index,bytes32 keyId)"
        );
    }

    /// @dev Third-party EIP-712 typehashes of plan D.2 (Python keccak over the quoted type strings).
    function _thirdPartyTypehashes() internal pure returns (bytes32[] memory t) {
        t = new bytes32[](5);
        // EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)
        t[0] = 0x8b73c3c69bb8fe3d512ecc4cf759cc79239f7b179b0ffacaa9a75d522b39400f;
        // EIP712Domain(string name,string version,address verifyingContract)
        t[1] = 0x91ab3d17e3a50a9d89e63fd30b92be7f5336b03b287bb946787a83a9d62a2766;
        // Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline) (ERC-2612)
        t[2] = 0x6e71edae12b1b97f4d1f60370fef10105fa2faae0126114a169c64845d6126c9;
        // SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,
        //        uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)
        t[3] = 0xbb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8;
        // SafeMessage(bytes message)
        t[4] = 0x60b3cbf8b4a223d68d641b3b6ddf9a298e7f33710cf3d3a9d1146b5a6150fbca;
    }

    function test_V14_thirdPartyTypehashesKnownAnswers() public pure {
        bytes32[] memory t = _thirdPartyTypehashes();
        assertEq(t[0], keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"));
        assertEq(t[1], keccak256("EIP712Domain(string name,string version,address verifyingContract)"));
        assertEq(t[2], keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"));
        assertEq(
            t[3],
            keccak256(
                "SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)"
            )
        );
        assertEq(t[4], keccak256("SafeMessage(bytes message)"));
    }

    function test_V14_typehashesEqualExactStrings() public pure {
        (bytes32[] memory v, string[] memory s) = _typehashes();
        for (uint256 i = 0; i < v.length; i++) {
            assertEq(v[i], keccak256(bytes(s[i])), s[i]);
        }
        // Python: keccak(b"<type string>")
        assertEq(VOTE_TYPEHASH, 0x4a8a28f80b35ca86b34528fe5e1952b42b71474a6d061d1753f340f9fca4f1dc);
        assertEq(
            voteFor(
                address(0xaabb),
                0x4f903842f6b9d8c2f3ca9e0657757ed1e2ab848ffc961e67dedd36e79653ca3b,
                2,
                0xdd7ed3ff0a5be7bb7100da62f6cd90a1323b97b6beb584df3926c16ce6d5d5ff
            ),
            0x4c60097feb0c64d158de5679a002a13c179e640657ac45511fc67c4213063e9f
        );
        assertEq(SPEND_TYPEHASH, 0x903f72833ba180ce668ae361fd944c7112b29889f7d5e691f8856a7064a3b1d5);
        assertEq(CALL_TYPEHASH, 0x8b073f5e6f1b22320b27ce07e7382c8551132c77e35417afd5d2a82a17d91ed8);
        assertEq(USEROP_TYPEHASH, 0x625174557498fa2348563db4f7f3c1d5c236529fe6a88de7a5200be2012b843c);
        assertEq(MESSAGE_TYPEHASH, 0x04541812a10320e839448a50ceafc965a1c919eb52b50d753ad2d41c08fc9877);
        assertEq(CONFIG_TYPEHASH, 0x6aec1f705c0677f7c30e6d4e8540c1c730390ca7bbe84ed35c983406da2e15b6);
        assertEq(PQCERT_TYPEHASH, 0x90d9ca7e5dd9feabba86ca92ec45e3c3aa54d87eda8d5d144d34cffe8ec2325d);
        assertEq(MIGRA_TYPEHASH, 0x501836021b7a646d2a5da66a9a590353f858c44da248193a125ad87e023e9c12);
        assertEq(PQMODULE_TYPEHASH, 0x578c496621503c0ff8e6ea46d3ac890ccac5644f1af7169ed58308d1ca7c89e8);
        assertEq(PQRESERVEKEY_TYPEHASH, 0xeb0bf4e8c5f17accc57f9204dcbed327c24f1fe156aa079a01b1c238041f6f06);
        // The readable structs a kind 4 seat signs.
        assertEq(CONFIG_VOTE_TYPEHASH, 0x308c1621ac6540424bbe0556029e17580e7a5f79d7b14db51c7a46135b7b1124);
        assertEq(RESERVE_CONFIG_VOTE_TYPEHASH, 0x82f8d2031ba97f8480e5af73ca9ea65f12ecc3e63de16a7afd24079b1e35feec);
        assertEq(SPEND_VOTE_TYPEHASH, 0xbe80396576c65f0a937fdfdac0e06170da3e306fc77396d31d3e1d0f062d9d7d);
        assertEq(USEROP_VOTE_TYPEHASH, 0xdf352cc7244650c110b9fe21b48637320f5a54d1541285ff930496f5e246793e);
        assertEq(MESSAGE_VOTE_TYPEHASH, 0xbb91af2333443f3569fc28555ab5ca159836087bd70251b24d74dce3cd4f406e);
    }

    /// @dev The blind envelope `GlauxAuthorize(bytes32 digest)` is no longer a typehash of the account: no constant
    /// equals it, so no kind 4 signature can be asked over an opaque digest.
    function test_typehashes_blindAuthorizeRemoved() public pure {
        bytes32 blind = keccak256("GlauxAuthorize(bytes32 digest)");
        assertEq(blind, 0xfc88fd8f213faa0b22aceb654503206d9d044ca669f3825c874a4d694e1aeaf5);
        (bytes32[] memory v,) = _typehashes();
        for (uint256 i = 0; i < v.length; i++) {
            assertTrue(v[i] != blind, "the blind authorize typehash is still declared");
        }
        assertTrue(BIRTH_TYPEHASH != blind);
        assertTrue(BIRTHPQ_TYPEHASH != blind);
        assertTrue(PQCERTKEY_TYPEHASH != blind);
        assertTrue(PQSPEND_TYPEHASH != blind);
    }

    function test_V14_typehashesDistinct() public pure {
        (bytes32[] memory v,) = _typehashes();
        bytes32[] memory t = _thirdPartyTypehashes();
        for (uint256 i = 0; i < v.length; i++) {
            for (uint256 j = i + 1; j < v.length; j++) {
                assertTrue(v[i] != v[j], "typehashes collide");
            }
            for (uint256 j = 0; j < t.length; j++) {
                assertTrue(v[i] != t[j], "typehash equals a third-party typehash");
            }
            assertTrue(v[i] != DOMAIN_TYPEHASH, "typehash equals the domain typehash");
        }
    }

    // ------------------------------------------------------------------ errors (spec 7.10), byte-exact

    function test_D2_errorsByteExact() public {
        string[8] memory names = [
            "BadState()",
            "BadEncoding()",
            "BadConfig()",
            "BadAuth()",
            "Expired()",
            "Overflow()",
            "Duplicate()",
            "NoModule()"
        ];
        // Python: keccak(b"<Error>()")[:4]
        bytes4[8] memory kat = [
            bytes4(0x8523b62a),
            bytes4(0xb04d6d52),
            bytes4(0x07cc321c),
            bytes4(0xd386ef3e),
            bytes4(0x203d82d8),
            bytes4(0x35278d12),
            bytes4(0x1b29ea74),
            bytes4(0xf9505712)
        ];
        for (uint8 i = 0; i < 8; i++) {
            bytes memory expected = abi.encodeWithSignature(names[i]);
            assertEq(expected, abi.encodePacked(kat[i]), names[i]);
            expectErr(abi.encodeCall(ILibHarness.raise, (i)), expected);
        }
    }

    function test_D2_raise_unknownIndex_UnknownTag() public {
        for (uint256 i = 8; i < 256; i++) {
            expectErr(abi.encodeCall(ILibHarness.raise, (uint8(i))), errUnknownTag());
        }
    }

    // ------------------------------------------------------------------ events (spec 7.10)

    function _singleLog() internal view returns (Vm.Log memory l) {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1, "exactly one log");
        l = logs[0];
        assertEq(l.emitter, address(h));
    }

    function test_D2_event_Executed_anonymousIndexedDigest() public {
        bytes32 d = keccak256("digest");
        vm.recordLogs();
        h.emitExecuted(d);
        Vm.Log memory l = _singleLog();
        // anonymous: no signature topic; the indexed digest is the only topic; no data.
        assertEq(l.topics.length, 1);
        assertEq(l.topics[0], d);
        assertEq(l.data.length, 0);
    }

    function test_D2_event_KeyChanged() public {
        // Python: keccak(b"KeyChanged(uint16,uint8,uint8,bytes32,bytes32)")
        bytes32 topic0 = 0xb0beba35ec5d161b44bf88332855fb35f96d195c4d384f00180e9f34f8785662;
        assertEq(topic0, keccak256("KeyChanged(uint16,uint8,uint8,bytes32,bytes32)"));
        vm.recordLogs();
        h.emitKeyChanged(0xbeef, 2, 3, keccak256("subject"), keccak256("salt"));
        Vm.Log memory l = _singleLog();
        assertEq(l.topics.length, 1);
        assertEq(l.topics[0], topic0);
        assertEq(l.data, abi.encode(uint16(0xbeef), uint8(2), uint8(3), keccak256("subject"), keccak256("salt")));
    }

    function test_D2_event_PqChanged() public {
        // Python: keccak(b"PqChanged(uint32,bytes32[4])")
        bytes32 topic0 = 0x42a2c873469a7060a20c1fa4598a753a0bb347b69a9f8a87d3550327b6948020;
        assertEq(topic0, keccak256("PqChanged(uint32,bytes32[4])"));
        bytes32[4] memory k = [keccak256("k0"), bytes32(0), keccak256("k2"), keccak256("k3")];
        vm.recordLogs();
        h.emitPqChanged(0xfffffffe, k);
        Vm.Log memory l = _singleLog();
        assertEq(l.topics.length, 1);
        assertEq(l.topics[0], topic0);
        assertEq(l.data, abi.encode(uint32(0xfffffffe), k));
    }

    function test_D2_event_Migrated() public {
        // Python: keccak(b"Migrated(address,bytes32,bytes32)")
        bytes32 topic0 = keccak256("Migrated(address,bytes32,bytes32)");
        address m = address(0x3333333333333333333333333333333333333333);
        vm.recordLogs();
        h.emitMigrated(m, keccak256("code"), keccak256("policy"));
        Vm.Log memory l = _singleLog();
        assertEq(l.topics.length, 1);
        assertEq(l.topics[0], topic0);
        assertEq(l.data, abi.encode(m, keccak256("code"), keccak256("policy")));
    }

    function test_D2_event_ModuleChanged() public {
        // Python: keccak(b"ModuleChanged(uint32,address,bytes32,bytes32)")
        bytes32 topic0 = keccak256("ModuleChanged(uint32,address,bytes32,bytes32)");
        address m = address(0x3333333333333333333333333333333333333333);
        vm.recordLogs();
        h.emitModuleChanged(7, m, keccak256("code"), keccak256("policy"));
        Vm.Log memory l = _singleLog();
        assertEq(l.topics.length, 1);
        assertEq(l.topics[0], topic0);
        assertEq(l.data, abi.encode(uint32(7), m, keccak256("code"), keccak256("policy")));
    }

    function test_D2_event_Configured() public {
        // Python: keccak(b"Configured(uint8,bytes32[4],uint32,bytes32[4],bytes32)")
        bytes32 topic0 = 0x0fff46dbe6c7ad70b3ef1ce9feef81f054fc477bbc1ce6001feeb21da59027ff;
        assertEq(topic0, keccak256("Configured(uint8,bytes32[4],uint32,bytes32[4],bytes32)"));
        bytes32[4] memory sh = [keccak256("s0"), keccak256("s1"), keccak256("s2"), bytes32(0)];
        bytes32[4] memory k = [keccak256("k0"), keccak256("k1"), bytes32(0), bytes32(0)];
        vm.recordLogs();
        h.emitConfigured(3, sh, 1, k, keccak256("salt"));
        Vm.Log memory l = _singleLog();
        assertEq(l.topics.length, 1);
        assertEq(l.topics[0], topic0);
        assertEq(l.data, abi.encode(uint8(3), sh, uint32(1), k, keccak256("salt")));
    }

    /// @notice EVENT-DISCOVERY-1, Option 4B: Discover(bytes32 indexed slotHash) is not anonymous and has one indexed
    /// field, so it is a LOG2 with topic 0 = keccak256("Discover(bytes32)"), topic 1 = the slot hash and empty data.
    /// @dev The library harness has no emitter for this event, so the declaration from src is emitted here directly.
    function test_D2_event_Discover_indexedSlotHash() public {
        bytes32 topic0 = keccak256("Discover(bytes32)");
        assertEq(Discover.selector, topic0, "Discover selector");
        bytes32 slotHash = keccak256("slot");
        vm.recordLogs();
        emit Discover(slotHash);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1, "exactly one log");
        Vm.Log memory l = logs[0];
        assertEq(l.emitter, address(this));
        assertEq(l.topics.length, 2, "Discover is a LOG2");
        assertEq(l.topics[0], topic0);
        assertEq(l.topics[1], slotHash);
        assertEq(l.data.length, 0, "Discover has no data");
    }

    // ------------------------------------------------------------------ harness tags

    function _rawTags() internal pure returns (bytes4[22] memory) {
        return [
            HTAG_U8,
            HTAG_U16,
            HTAG_U24,
            HTAG_U32,
            HTAG_U40,
            HTAG_B20,
            HTAG_B32,
            HTAG_VALID_UNTIL,
            HTAG_HDR,
            HTAG_CURVE_OPENING,
            HTAG_CURVE_SIG,
            HTAG_CALLS,
            HTAG_CALLS_HASH,
            HTAG_UPDATE_BLOCK,
            HTAG_HASH_OPENING,
            HTAG_PQ_SIG,
            HTAG_PQ_PAIR,
            HTAG_K_UPDATE_SPEND,
            HTAG_K_PQ_CERT,
            HTAG_K_MIGRA,
            HTAG_OP,
            HTAG_UPDATE_HEAD
        ];
    }

    function _harnessAbiSelectors() internal pure returns (bytes4[] memory s) {
        bytes4[49] memory a = [
            ILibHarness.parseEmbeddedSig.selector,
            ILibHarness.parseEmbeddedExec4337.selector,
            ILibHarness.checkValidUntil.selector,
            ILibHarness.slotHash.selector,
            ILibHarness.keyId.selector,
            ILibHarness.pqRoot.selector,
            ILibHarness.commitX.selector,
            ILibHarness.commitC.selector,
            ILibHarness.create2Address.selector,
            ILibHarness.checkCommitment.selector,
            ILibHarness.withCommitment.selector,
            ILibHarness.cloneInitCode.selector,
            ILibHarness.initHash.selector,
            ILibHarness.checkIndexRule.selector,
            ILibHarness.wrap.selector,
            ILibHarnessPure.checkedCallHash.selector,
            ILibHarness.spendDigest.selector,
            ILibHarness.userOpDigest.selector,
            ILibHarness.messageDigest.selector,
            ILibHarness.configDigest.selector,
            ILibHarness.pqCertDigest.selector,
            ILibHarness.migraDigest.selector,
            ILibHarness.pqModuleDigest.selector,
            ILibHarness.domainSeparator.selector,
            ILibHarness.eip712TypedDigest.selector,
            ILibHarnessPure.clientDataJSON.selector,
            ILibHarnessPure.webauthnMessage.selector,
            ILibHarnessPure.webauthnMessageRaw.selector,
            ILibHarness.nonceOf.selector,
            ILibHarness.updateNonceOf.selector,
            ILibHarness.bumpNonce.selector,
            ILibHarness.bumpUpdateNonce.selector,
            ILibHarness.bumpEpoch.selector,
            ILibHarness.requireAnchored.selector,
            ILibHarness.requireClear.selector,
            ILibHarness.loadState.selector,
            ILibHarness.storeState.selector,
            ILibHarness.loadPqRoot.selector,
            ILibHarness.storePqRoot.selector,
            ILibHarness.decodeState.selector,
            ILibHarness.packModule.selector,
            ILibHarness.unpackModule.selector,
            ILibHarness.raise.selector,
            ILibHarness.emitExecuted.selector,
            ILibHarness.emitKeyChanged.selector,
            ILibHarness.emitPqChanged.selector,
            ILibHarness.emitMigrated.selector,
            ILibHarness.emitModuleChanged.selector,
            ILibHarness.emitConfigured.selector
        ];
        s = new bytes4[](49);
        for (uint256 i = 0; i < 49; i++) {
            s[i] = a[i];
        }
    }

    function test_harness_rawTagsDistinctFromAbi() public pure {
        bytes4[22] memory t = _rawTags();
        bytes4[] memory a = _harnessAbiSelectors();
        for (uint256 i = 0; i < 22; i++) {
            for (uint256 j = i + 1; j < 22; j++) {
                assertTrue(t[i] != t[j], "raw tags collide");
            }
            for (uint256 j = 0; j < a.length; j++) {
                assertTrue(t[i] != a[j], "raw tag equals an ABI selector");
            }
        }
        assertEq(HTAG_CURVE_OPENING, bytes4(keccak256("harness.curveOpening")));
    }

    function test_harness_unknownTag_UnknownTag() public {
        expectErr(abi.encodePacked(bytes4(0xdeadbeef), uint32(0), hex"00"), errUnknownTag());
    }
}

/// @notice Constants of the birth, reserve-tail and proof-list productions (interface 12.2, 12.6): the Birth typehash, V-14 with every typehash,
/// selector surface with decodeValidation(uint8,bytes,bytes,bytes32), the combined raw-tag collision set of the three harnesses.
/// @dev The production constants are checked against independent reference values.
/// The birth digest known answers additionally bind the digest implementation to the specified typehash.
contract GlauxConstantsExtTest is ExtHarnessTest {
    /// @dev r.1192, V-14: the Birth typehash, exact string and known answer.
    function test_V14_r1192_birthTypehashKnownAnswer() public pure {
        assertEq(BIRTH_TYPEHASH, GlauxRef.BIRTH_TYPEHASH);
        assertEq(BIRTH_TYPEHASH, 0xb8a949ea4a34424e3fa6b3f798781f439a466e864bdc8755899c842bc6aa9b9e);
        assertEq(PQ_PROOF_LEN, 7889);
        assertEq(PQ_PROOF_LEN, PQ_SIG_LEN);
        assertEq(ENTRY_HEAD_LEN, 34);
        assertEq(GlauxRef.BIRTH_TYPEHASH, keccak256("GlauxBirth(bytes32 config,uint8 index,bytes32 subject)"));
        // Python: keccak(b"GlauxBirth(bytes32 config,uint8 index,bytes32 subject)")
        assertEq(GlauxRef.BIRTH_TYPEHASH, 0xb8a949ea4a34424e3fa6b3f798781f439a466e864bdc8755899c842bc6aa9b9e);
    }

    function _libraryTypehashes() internal pure returns (bytes32[19] memory) {
        return [
            SPEND_TYPEHASH,
            CALL_TYPEHASH,
            USEROP_TYPEHASH,
            MESSAGE_TYPEHASH,
            CONFIG_TYPEHASH,
            PQCERT_TYPEHASH,
            MIGRA_TYPEHASH,
            PQSPEND_TYPEHASH,
            PQMODULE_TYPEHASH,
            CONFIG_VOTE_TYPEHASH,
            RESERVE_CONFIG_VOTE_TYPEHASH,
            SPEND_VOTE_TYPEHASH,
            USEROP_VOTE_TYPEHASH,
            MESSAGE_VOTE_TYPEHASH,
            BIRTH_TYPEHASH,
            PQRESERVEKEY_TYPEHASH,
            PQCERTKEY_TYPEHASH,
            BIRTHPQ_TYPEHASH,
            VOTE_TYPEHASH
        ];
    }

    /// @dev Every operation typehash differs from the others, the domain, and the third-party typehashes.
    function test_V14_libraryTypehashesDistinct() public pure {
        bytes32[19] memory v = _libraryTypehashes();
        bytes32 upgrade =
            keccak256("GlauxUpgrade(address destination,bytes32 codeHash,uint32 n,bytes32 pqRoot,bytes32 curveConfig)");
        bytes32[9] memory t = [
            keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
            keccak256("EIP712Domain(string name,string version,address verifyingContract)"),
            keccak256("EIP712Domain(uint256 chainId,address verifyingContract)"),
            keccak256("EIP712Domain(string name,uint256 chainId,address verifyingContract)"),
            keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"),
            keccak256(
                "SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)"
            ),
            keccak256("SafeMessage(bytes message)"),
            keccak256("Delegation(address delegatee,uint256 nonce,uint256 expiry)"),
            keccak256(
                "PackedUserOperation(address sender,uint256 nonce,bytes initCode,bytes callData,bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData)"
            )
        ];
        for (uint256 i = 0; i < v.length; i++) {
            for (uint256 j = i + 1; j < v.length; j++) {
                assertTrue(v[i] != v[j], "typehashes collide");
            }
            assertTrue(v[i] != upgrade, "typehash equals UPGRADE_TYPEHASH");
            for (uint256 j = 0; j < t.length; j++) {
                assertTrue(v[i] != t[j], "typehash equals a third-party typehash");
            }
            assertTrue(v[i] != DOMAIN_TYPEHASH, "typehash equals the domain typehash");
        }
        for (uint256 j = 0; j < t.length; j++) {
            assertTrue(upgrade != t[j], "UPGRADE_TYPEHASH equals a third-party typehash");
        }
        assertTrue(upgrade != DOMAIN_TYPEHASH, "UPGRADE_TYPEHASH equals the domain typehash");
    }

    /// @dev Spec 5.10: the twelve ABI functions of the account, decodeValidation the twelfth (r.1398).
    function _abiTwelve() internal pure returns (bytes4[12] memory s) {
        string memory puo = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)";
        s[0] = bytes4(keccak256(abi.encodePacked("validateUserOp(", puo, ",bytes32,uint256)")));
        s[1] = bytes4(keccak256("isValidSignature(bytes32,bytes)"));
        s[2] = bytes4(keccak256("supportsInterface(bytes4)"));
        s[3] = bytes4(keccak256("onERC721Received(address,address,uint256,bytes)"));
        s[4] = bytes4(keccak256("onERC1155Received(address,address,uint256,uint256,bytes)"));
        s[5] = bytes4(keccak256("onERC1155BatchReceived(address,address,uint256[],uint256[],bytes)"));
        s[6] = bytes4(keccak256("tokensReceived(address,address,address,uint256,bytes,bytes)"));
        s[7] = bytes4(keccak256("state()"));
        s[8] = bytes4(keccak256("module()"));
        s[9] = bytes4(keccak256("initHash()"));
        s[10] = bytes4(keccak256("pqRoot()"));
        s[11] = bytes4(keccak256("decodeValidation(uint8,bytes,bytes,bytes32)"));
    }

    /// @dev selector surface (r.1150-1151, r.2829-2830): the selector of decodeValidation is distinct from every compact selector
    /// and from every listed selector (the other ABI functions, ERC-165, ERC-721/1155/777 receivers, ERC-1271,
    /// ERC-4337 validateUserOp and executeUserOp); the twelve ABI selectors are pairwise distinct.
    function test_F20_decodeValidationSelectorDistinct() public pure {
        bytes4[12] memory a = _abiTwelve();
        assertEq(SEL_DECODE_VALIDATION, a[11]);
        // Python: keccak(b"decodeValidation(uint8,bytes,bytes,bytes32)")[:4]
        assertEq(a[11], bytes4(0x5b9d295d));
        bytes4[10] memory c = [
            SEL_SPEND,
            SEL_UPDATE_SPEND,
            SEL_CONFIG,
            SEL_PQ_CERT,
            SEL_MIGRA,
            SEL_PQ_SPEND,
            SEL_PQ_MODULE,
            SEL_PUBLISH,
            SEL_INIT,
            SEL_EXEC4337
        ];
        bytes4[8] memory t =
            [bytes4(0x01ffc9a7), 0x150b7a02, 0xf23a6e61, 0xbc197c81, 0x0023de29, 0x1626ba7e, 0x19822f7c, 0x8dd7712f];
        for (uint256 i = 0; i < 12; i++) {
            for (uint256 j = i + 1; j < 12; j++) {
                assertTrue(a[i] != a[j], "ABI selectors collide");
            }
            for (uint256 j = 0; j < 10; j++) {
                assertTrue(a[i] != c[j], "ABI selector equals a compact selector");
            }
        }
        for (uint256 j = 0; j < 8; j++) {
            assertTrue(a[11] != t[j], "decodeValidation equals a third-party selector");
        }
    }

    /// @dev The seven new raw tags (Python: keccak(b"harness.<name>")[:4]).
    function test_harness_extTagsKnownAnswers() public pure {
        assertEq(HTAG_RESERVE_TAIL, bytes4(0x5e0e3a16));
        assertEq(HTAG_PQ_PROOF, bytes4(0xd6b9e856));
        assertEq(HTAG_PQ_PROOFS, bytes4(0x7b05acaf));
        assertEq(HTAG_BIRTH_CURVE_PROOFS, bytes4(0x3cfb01dd));
        assertEq(HTAG_BIRTH_SEGMENT, bytes4(0xa29ec604));
        assertEq(HTAG_ENTRY_PREFIX, bytes4(0xe4cee433));
        assertEq(HTAG_CERTIFICATE, bytes4(0x8a606bed));
    }

    function _allTags() internal pure returns (bytes4[31] memory) {
        return [
            HTAG_U8,
            HTAG_U16,
            HTAG_U24,
            HTAG_U32,
            HTAG_U40,
            HTAG_B20,
            HTAG_B32,
            HTAG_VALID_UNTIL,
            HTAG_HDR,
            HTAG_CURVE_OPENING,
            HTAG_CURVE_SIG,
            HTAG_CALLS,
            HTAG_CALLS_HASH,
            HTAG_UPDATE_BLOCK,
            HTAG_HASH_OPENING,
            HTAG_PQ_SIG,
            HTAG_PQ_PAIR,
            HTAG_K_UPDATE_SPEND,
            HTAG_K_PQ_CERT,
            HTAG_K_MIGRA,
            HTAG_OP,
            HTAG_UPDATE_HEAD,
            HTAG_PQ_OPENING,
            HTAG_OP_MODE_PQ,
            HTAG_RESERVE_TAIL,
            HTAG_PQ_PROOF,
            HTAG_PQ_PROOFS,
            HTAG_BIRTH_CURVE_PROOFS,
            HTAG_BIRTH_SEGMENT,
            HTAG_ENTRY_PREFIX,
            HTAG_CERTIFICATE
        ];
    }

    /// @dev Interface 12.6: the raw tags of LibHarness and LibHarnessExt are pairwise distinct and differ from every
    /// ABI selector of ILibHarness, ILibHarnessPure, ILibHarnessPq and ILibHarnessExt.
    function test_harness_rawTagsCombinedSetDistinct() public pure {
        bytes4[31] memory t = _allTags();
        bytes4[] memory base = _harnessAbiSelectorsBase();
        bytes4[11] memory more = [
            ILibHarnessPq.requireHashRoot.selector,
            ILibHarnessPq.requirePqRoot.selector,
            ILibHarnessPq.pqSpendDigest.selector,
            ILibHarnessExt.reserveMask.selector,
            ILibHarnessExt.newKeyMask.selector,
            ILibHarnessExt.nonzeroMask.selector,
            ILibHarnessExt.sameKey.selector,
            ILibHarnessExt.splitEmbeddedUserOpSig.selector,
            ILibHarnessExt.parseEmbeddedUserOpSig.selector,
            ILibHarnessExt.birthDigest.selector,
            ILibHarnessExt.wrap.selector
        ];
        for (uint256 i = 0; i < 31; i++) {
            for (uint256 j = i + 1; j < 31; j++) {
                assertTrue(t[i] != t[j], "raw tags collide");
            }
            for (uint256 j = 0; j < base.length; j++) {
                assertTrue(t[i] != base[j], "raw tag equals an ABI selector");
            }
            for (uint256 j = 0; j < 11; j++) {
                assertTrue(t[i] != more[j], "raw tag equals a PQ or Ext ABI selector");
            }
        }
    }

    function _harnessAbiSelectorsBase() internal pure returns (bytes4[] memory s) {
        bytes4[49] memory a = [
            ILibHarness.parseEmbeddedSig.selector,
            ILibHarness.parseEmbeddedExec4337.selector,
            ILibHarness.checkValidUntil.selector,
            ILibHarness.slotHash.selector,
            ILibHarness.keyId.selector,
            ILibHarness.pqRoot.selector,
            ILibHarness.commitX.selector,
            ILibHarness.commitC.selector,
            ILibHarness.create2Address.selector,
            ILibHarness.checkCommitment.selector,
            ILibHarness.withCommitment.selector,
            ILibHarness.cloneInitCode.selector,
            ILibHarness.initHash.selector,
            ILibHarness.checkIndexRule.selector,
            ILibHarness.wrap.selector,
            ILibHarnessPure.checkedCallHash.selector,
            ILibHarness.spendDigest.selector,
            ILibHarness.userOpDigest.selector,
            ILibHarness.messageDigest.selector,
            ILibHarness.configDigest.selector,
            ILibHarness.pqCertDigest.selector,
            ILibHarness.migraDigest.selector,
            ILibHarness.pqModuleDigest.selector,
            ILibHarness.domainSeparator.selector,
            ILibHarness.eip712TypedDigest.selector,
            ILibHarnessPure.clientDataJSON.selector,
            ILibHarnessPure.webauthnMessage.selector,
            ILibHarnessPure.webauthnMessageRaw.selector,
            ILibHarness.nonceOf.selector,
            ILibHarness.updateNonceOf.selector,
            ILibHarness.bumpNonce.selector,
            ILibHarness.bumpUpdateNonce.selector,
            ILibHarness.bumpEpoch.selector,
            ILibHarness.requireAnchored.selector,
            ILibHarness.requireClear.selector,
            ILibHarness.loadState.selector,
            ILibHarness.storeState.selector,
            ILibHarness.loadPqRoot.selector,
            ILibHarness.storePqRoot.selector,
            ILibHarness.decodeState.selector,
            ILibHarness.packModule.selector,
            ILibHarness.unpackModule.selector,
            ILibHarness.raise.selector,
            ILibHarness.emitExecuted.selector,
            ILibHarness.emitKeyChanged.selector,
            ILibHarness.emitPqChanged.selector,
            ILibHarness.emitMigrated.selector,
            ILibHarness.emitModuleChanged.selector,
            ILibHarness.emitConfigured.selector
        ];
        s = new bytes4[](49);
        for (uint256 i = 0; i < 49; i++) {
            s[i] = a[i];
        }
    }

    /// @dev Framing of LibHarnessExt (interface 12.6): an unknown complete tag -> UnknownTag(); calldata shorter than
    /// the tag -> BadEncoding().
    function test_harness_ext_unknownTagAndShortTag() public {
        Expect.expectRevertExact(
            address(x), 0, abi.encodePacked(bytes4(0xdeadbeef), uint32(0), hex"00"), errUnknownTag()
        );
        Expect.expectRevertExact(address(x), 0, abi.encodePacked(HTAG_OP, uint32(0)), errUnknownTag());
        for (uint256 len = 0; len < 4; len++) {
            Expect.expectRevertExact(
                address(x), 0, GlauxEncoder.prefix(abi.encodePacked(HTAG_RESERVE_TAIL), len), errBadEncoding()
            );
        }
        // A recognised tag with an incomplete off field.
        for (uint256 len = 4; len < 8; len++) {
            Expect.expectRevertExact(
                address(x),
                0,
                GlauxEncoder.prefix(abi.encodePacked(HTAG_BIRTH_SEGMENT, uint32(0)), len),
                errBadEncoding()
            );
        }
    }
}
