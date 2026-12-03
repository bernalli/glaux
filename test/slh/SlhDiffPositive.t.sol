// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {SlhHarnessTestBase} from "./SlhHarnessTestBase.sol";

/// @notice Differential positives (test/vectors/slh-diff/positive.json and boundary.json): signatures of
/// the FIPS 205 oracle, deterministic and hedged, with the account's shape (empty context, 32-byte digest)
/// and with other contexts, message lengths and index boundaries. Every positive is also checked through
/// the harness on its pure encoding.
contract SlhDiffPositiveTest is SlhHarnessTestBase {
    /// @dev Account shape: pure, empty context, exactly 32 bytes; 5 deterministic and 6 hedged signatures
    /// over two keys and the digests d, 0x00..00, 0xff..ff and a second digest.
    function test_SLH_positive_accountShape_deterministicAndHedged_accepted() public view {
        (string memory json, uint256 cases,) = _diffFile("positive.json");
        uint256 deterministic;
        uint256 hedged;
        for (uint256 i = 0; i < cases; ++i) {
            uint256 fmp = _freeMemoryPointer();
            DiffCase memory c = _case(json, i);
            if (_eq(c.category, "positive.v17")) {
                assertEq(c.ctx.length, 0, string.concat(c.id, ": context"));
                assertEq(c.m.length, 32, string.concat(c.id, ": digest length"));
                assertEq(c.pk.length, 32, string.concat(c.id, ": pk length"));
                assertEq(c.sig.length, 7856, string.concat(c.id, ": signature length"));
                _assertCase(c, true);
                if (_eq(c.signer, "pure")) ++deterministic;
                else if (_eq(c.signer, "pure-hedged")) ++hedged;
                else revert(string.concat(c.id, ": unexpected signer"));
            }
            _restoreMemoryPointer(fmp);
        }
        assertEq(deterministic, 5, "deterministic positives");
        assertEq(hedged, 6, "hedged positives");
    }

    /// @dev Contexts of 1, 32, 254 and 255 bytes (the upper bound is accepted).
    function test_SLH_positive_contextLengths_accepted() public view {
        (string memory json, uint256 cases,) = _diffFile("positive.json");
        uint256 seen;
        for (uint256 i = 0; i < cases; ++i) {
            uint256 fmp = _freeMemoryPointer();
            DiffCase memory c = _case(json, i);
            if (_eq(c.category, "positive.context")) {
                uint256 n = c.ctx.length;
                assertTrue(n == 1 || n == 32 || n == 254 || n == 255, string.concat(c.id, ": context length"));
                seen |= n == 1 ? 1 : n == 32 ? 2 : n == 254 ? 4 : 8;
                _assertCase(c, true);
            }
            _restoreMemoryPointer(fmp);
        }
        assertEq(seen, 15, "contexts of 1, 32, 254 and 255 bytes");
    }

    /// @dev Messages with an empty context (M' = 0x0000 for the empty one). The SHA-256 input of H_msg is
    /// R || PK.seed || PK.root || M', 50 + |m| bytes: 5/6 and 69/70 cross the padding boundaries (55/56 and
    /// 119/120 bytes), 14 and 78 fill whole 64-byte blocks, 13-15 and 77-79 sit at 32-byte word boundaries, and
    /// M' is one or two whole words for 30 and 62.
    function test_SLH_positive_messageLengths_accepted() public view {
        (string memory json, uint256 cases,) = _diffFile("positive.json");
        uint8[18] memory lengths = [0, 1, 5, 6, 13, 14, 15, 30, 31, 33, 62, 64, 65, 69, 70, 77, 78, 79];
        uint256 expectedMask;
        for (uint256 i = 0; i < lengths.length; ++i) {
            expectedMask |= uint256(1) << lengths[i];
        }
        uint256 seen;
        uint256 ran;
        for (uint256 i = 0; i < cases; ++i) {
            uint256 fmp = _freeMemoryPointer();
            DiffCase memory c = _case(json, i);
            if (_eq(c.category, "positive.message")) {
                assertEq(c.ctx.length, 0, string.concat(c.id, ": context"));
                assertLt(c.m.length, 256, string.concat(c.id, ": message length"));
                seen |= uint256(1) << c.m.length;
                _assertCase(c, true);
                ++ran;
            }
            _restoreMemoryPointer(fmp);
        }
        assertEq(ran, lengths.length, "message positives");
        assertEq(seen, expectedMask, "message lengths");
    }

    /// @dev One bit of the message of every positive (the last bit), or one byte appended to the empty one:
    /// 11 account-shape positives and 17 non-empty message positives.
    function test_SLH_positive_messageChanged_rejected() public view {
        (string memory json, uint256 cases, uint256 mutations) = _diffFile("positive.json");
        assertEq(_runMutations(json, cases, mutations, "m.flip", 0, 0), 28, "m.flip mutations");
        assertEq(_runMutations(json, cases, mutations, "m.length", 0, 0), 1, "m.length mutations");
    }

    /// @dev For the same key and digest, the deterministic signature and three hedged ones (random, all-zero
    /// and all-one opt_rand) have pairwise different R and are all accepted: the verifier cannot and does not
    /// distinguish the signer profiles.
    function test_SLH_positive_sameDigest_deterministicAndHedged_distinctR_allAccepted() public view {
        (string memory json, uint256 cases,) = _diffFile("positive.json");
        string[4] memory ids =
            ["pos/k0/d0/det", "pos/k0/d0/hedged-random", "pos/k0/d0/hedged-zero", "pos/k0/d0/hedged-ones"];
        bytes32[4] memory r;
        for (uint256 i = 0; i < ids.length; ++i) {
            DiffCase memory c = _case(json, _caseIndex(json, cases, ids[i]));
            assertTrue(_verdict(c, true), string.concat(ids[i], ": rejected"));
            bytes memory sig = c.sig;
            bytes32 word;
            assembly ("memory-safe") {
                word := mload(add(sig, 0x20))
            }
            r[i] = word >> 128;
            for (uint256 j = 0; j < i; ++j) {
                assertTrue(r[i] != r[j], string.concat(ids[i], ": R repeats"));
            }
        }
    }

    // ------------------------------------------------------------------ index boundaries

    /// @dev Positives whose H_msg digest puts idx_leaf at 0 or 511, the layer-1 and layer-6 leaves at 0 or 511,
    /// the discarded high bits of idx_tree and idx_leaf all 1 or all 0, FORS index 0 (tree 0) or 4095 (tree 13).
    function test_SLH_boundary_positives_accepted() public view {
        (string memory json, uint256 cases,) = _diffFile("boundary.json");
        assertEq(_runCases(json, cases, "positive.boundary"), 6, "boundary positives");
    }

    /// @dev One-bit flips of R and of the nodes the boundary indexes select (XMSS layer 0 nodes 0 and 8,
    /// layer 6 node 8, FORS tree 0 node 11, FORS tree 13 nodes 0 and 11), for each boundary positive.
    function test_SLH_boundary_selectedNodeFlips_rejected() public view {
        (string memory json, uint256 cases, uint256 mutations) = _diffFile("boundary.json");
        assertEq(_runMutations(json, cases, mutations, "boundary.flip", 0, 13), 42, "boundary flips");
    }
}
