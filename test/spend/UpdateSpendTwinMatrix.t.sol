// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Acct, SpendOp} from "./CurveFixture.sol";
import {UpdateSpendTwinBase} from "./UpdateSpend.t.sol";
import {OP_REPLACE, OP_ADD, OP_REMOVE, OP_INIT_RESERVE} from "../../src/lib/GlauxConstants.sol";

/// @notice CO-01 and CO-02 for SEL_UPDATE_SPEND, contexts K3b (CONFIG 11 in block j of k, via UPDSPEND 3) and K3f
/// (SPEND 8 in the final spend after k valid blocks, via UPDSPEND 4), and CO-03 for both contexts under a broken
/// P-256 backend.
/// @dev K3b: block j is REPLACE (n = 3, 4), ADD (n = 3), REMOVE (n = 4) or INIT_RESERVE 0->1 (n = 3, 4), for every
/// ordered same-curve kind pair, every twin slot pair, k = 1, 2, 3 and j = 1.. k. K3f: k = 1, 2, 3 with the same
/// kinds, n and slot pairs. The fixtures are those of UpdateSpendTwinBase. Every cell has its own positive control in
/// the same context (the same bundle with the distinct pair in place of the twins), whose verifier calls must be
/// exactly, in order, both signatures, the possession signature and the reserve proofs of every block and both spend
/// signatures, each with its exact verifier input (`_appliesTraced`). Every negative is BadAuth at callvalue 0 and > 0
/// with no effect, and its verifier calls are exactly those of the blocks before the target, in order, with none of
/// the target or of anything after it and no operational call (`_rejectsTraced` with S_BEFORE). Calls to the
/// precompile 0x01 appear in the state diff: the secp256k1 cells read them on the positive control.
contract UpdateSpendTwinMatrixTest is UpdateSpendTwinBase {
    // ============================================================================================== K3b

    function test_UPDSPEND_3_CONFIG_11_badAuth_CO01_CO02_replace_kinds11() public {
        _k3b(OP_REPLACE, 1, 1);
    }

    function test_UPDSPEND_3_CONFIG_11_badAuth_CO01_CO02_replace_kinds12() public {
        _k3b(OP_REPLACE, 1, 2);
    }

    function test_UPDSPEND_3_CONFIG_11_badAuth_CO01_CO02_replace_kinds21() public {
        _k3b(OP_REPLACE, 2, 1);
    }

    function test_UPDSPEND_3_CONFIG_11_badAuth_CO01_CO02_replace_kinds22() public {
        _k3b(OP_REPLACE, 2, 2);
    }

    function test_UPDSPEND_3_CONFIG_11_badAuth_CO01_CO02_replace_kinds33() public {
        _k3b(OP_REPLACE, 3, 3);
    }

    function test_UPDSPEND_3_CONFIG_11_badAuth_CO01_CO02_replace_kinds34() public {
        _k3b(OP_REPLACE, 3, 4);
    }

    function test_UPDSPEND_3_CONFIG_11_badAuth_CO01_CO02_replace_kinds43() public {
        _k3b(OP_REPLACE, 4, 3);
    }

    function test_UPDSPEND_3_CONFIG_11_badAuth_CO01_CO02_replace_kinds44() public {
        _k3b(OP_REPLACE, 4, 4);
    }

    function test_UPDSPEND_3_CONFIG_11_badAuth_CO01_CO02_addRemove_kinds11() public {
        _k3bAddRemove(1, 1);
    }

    function test_UPDSPEND_3_CONFIG_11_badAuth_CO01_CO02_addRemove_kinds12() public {
        _k3bAddRemove(1, 2);
    }

    function test_UPDSPEND_3_CONFIG_11_badAuth_CO01_CO02_addRemove_kinds21() public {
        _k3bAddRemove(2, 1);
    }

    function test_UPDSPEND_3_CONFIG_11_badAuth_CO01_CO02_addRemove_kinds22() public {
        _k3bAddRemove(2, 2);
    }

    function test_UPDSPEND_3_CONFIG_11_badAuth_CO01_CO02_addRemove_kinds33() public {
        _k3bAddRemove(3, 3);
    }

    function test_UPDSPEND_3_CONFIG_11_badAuth_CO01_CO02_addRemove_kinds34() public {
        _k3bAddRemove(3, 4);
    }

    function test_UPDSPEND_3_CONFIG_11_badAuth_CO01_CO02_addRemove_kinds43() public {
        _k3bAddRemove(4, 3);
    }

    function test_UPDSPEND_3_CONFIG_11_badAuth_CO01_CO02_addRemove_kinds44() public {
        _k3bAddRemove(4, 4);
    }

    function test_UPDSPEND_3_CONFIG_11_badAuth_CO01_CO02_initReserve_kinds11() public {
        _k3b(OP_INIT_RESERVE, 1, 1);
    }

    function test_UPDSPEND_3_CONFIG_11_badAuth_CO01_CO02_initReserve_kinds12() public {
        _k3b(OP_INIT_RESERVE, 1, 2);
    }

    function test_UPDSPEND_3_CONFIG_11_badAuth_CO01_CO02_initReserve_kinds21() public {
        _k3b(OP_INIT_RESERVE, 2, 1);
    }

    function test_UPDSPEND_3_CONFIG_11_badAuth_CO01_CO02_initReserve_kinds22() public {
        _k3b(OP_INIT_RESERVE, 2, 2);
    }

    function test_UPDSPEND_3_CONFIG_11_badAuth_CO01_CO02_initReserve_kinds33() public {
        _k3b(OP_INIT_RESERVE, 3, 3);
    }

    function test_UPDSPEND_3_CONFIG_11_badAuth_CO01_CO02_initReserve_kinds34() public {
        _k3b(OP_INIT_RESERVE, 3, 4);
    }

    function test_UPDSPEND_3_CONFIG_11_badAuth_CO01_CO02_initReserve_kinds43() public {
        _k3b(OP_INIT_RESERVE, 4, 3);
    }

    function test_UPDSPEND_3_CONFIG_11_badAuth_CO01_CO02_initReserve_kinds44() public {
        _k3b(OP_INIT_RESERVE, 4, 4);
    }

    function _k3bAddRemove(uint8 ka, uint8 kb) internal {
        _k3b(OP_ADD, ka, kb);
        _k3b(OP_REMOVE, ka, kb);
    }

    /// @dev Every n the op admits as input (ADD 3, REMOVE 4, the others 3 and 4), every slot pair, every (k, j); the
    /// cell count is checked against the expected total (3 slot pairs for n = 3, 6 for n = 4; 6 (k, j) pairs).
    function _k3b(uint8 op, uint8 ka, uint8 kb) internal {
        uint8 nLo = op == OP_REMOVE ? 4 : 3;
        uint8 nHi = op == OP_ADD ? 3 : 4;
        uint256 cells;
        for (uint8 n = nLo; n <= nHi; n++) {
            for (uint8 i0 = 0; i0 < n; i0++) {
                for (uint8 i1 = i0 + 1; i1 < n; i1++) {
                    cells += _k3bPair(_twinCfg(ka, kb, n, i0, i1), op);
                }
            }
        }
        uint256 pairs = (nLo == 3 ? 3 : 0) + (nHi == 4 ? 6 : 0);
        assertEq(cells, pairs * 6, "matrix: cells");
    }

    function _k3bPair(Twin memory g, uint8 op) internal returns (uint256 cells) {
        uint256 mark = _reserveMemMark();
        Acct memory a = _twinAccount(g, keccak256(abi.encode("matrix", op)));
        for (uint8 k = 1; k <= 3; k++) {
            for (uint8 j = 1; j <= k; j++) {
                _k3bCell(g, a, op, k, j);
                cells++;
            }
        }
        _reserveMemRelease(mark);
    }

    function _k3bCell(Twin memory g, Acct memory a, uint8 op, uint8 k, uint8 j) internal {
        uint256 mark = _reserveMemMark();
        Case3 memory c;
        c.n = _opChain(g, a, op, k, j, true);
        c.p = _opChain(g, a, op, k, j, false);
        _caseSpend(g, a, c, k);
        _appliesTraced(_atP(a.addr, c, k), c.p, c.dataP);
        _rejectsTraced(_atN(a.addr, c, j - 1), c.dataN, errBadAuth(), _step(S_BEFORE));
        _reserveMemRelease(mark);
    }

    // ============================================================================================== K3f

    function test_UPDSPEND_4_SPEND_8_badAuth_CO01_CO02_twinSpend_kinds11() public {
        _k3f(1, 1);
    }

    function test_UPDSPEND_4_SPEND_8_badAuth_CO01_CO02_twinSpend_kinds12() public {
        _k3f(1, 2);
    }

    function test_UPDSPEND_4_SPEND_8_badAuth_CO01_CO02_twinSpend_kinds21() public {
        _k3f(2, 1);
    }

    function test_UPDSPEND_4_SPEND_8_badAuth_CO01_CO02_twinSpend_kinds22() public {
        _k3f(2, 2);
    }

    function test_UPDSPEND_4_SPEND_8_badAuth_CO01_CO02_twinSpend_kinds33() public {
        _k3f(3, 3);
    }

    function test_UPDSPEND_4_SPEND_8_badAuth_CO01_CO02_twinSpend_kinds34() public {
        _k3f(3, 4);
    }

    function test_UPDSPEND_4_SPEND_8_badAuth_CO01_CO02_twinSpend_kinds43() public {
        _k3f(4, 3);
    }

    function test_UPDSPEND_4_SPEND_8_badAuth_CO01_CO02_twinSpend_kinds44() public {
        _k3f(4, 4);
    }

    function _k3f(uint8 ka, uint8 kb) internal {
        uint256 cells;
        for (uint8 n = 3; n <= 4; n++) {
            for (uint8 i0 = 0; i0 < n; i0++) {
                for (uint8 i1 = i0 + 1; i1 < n; i1++) {
                    cells += _k3fPair(_twinCfg(ka, kb, n, i0, i1));
                }
            }
        }
        assertEq(cells, 9 * 3, "matrix: cells");
    }

    function _k3fPair(Twin memory g) internal returns (uint256 cells) {
        uint256 mark = _reserveMemMark();
        Acct memory a = _twinAccount(g, "matrix-final");
        for (uint8 k = 1; k <= 3; k++) {
            uint256 m = _reserveMemMark();
            Final memory f = _final(g, a, k);
            _appliesTraced(_atF(a.addr, f, false), f.c, f.dp);
            _rejectsTraced(_atF(a.addr, f, true), f.dn, errBadAuth(), _step(S_BEFORE));
            _reserveMemRelease(m);
            cells++;
        }
        _reserveMemRelease(mark);
    }

    // ============================================================================================== CO-03

    // CO-03. Prague: 0x100 replaced by a backend that reverts, returns nothing, returns 31 bytes or returns a 32-byte
    // word other than 1, and P256_SOFT by one that reverts. P-256 twins (kinds 1/1, 1/2, 2/1, 2/2 at slots 0 and 1,
    // n = 4) in block j of a K3b bundle (k = 2, j = 1 and 2) and in the final spend after one block (K3f): BadAuth at
    // callvalue 0 and > 0, nothing written, no call to 0x100 or P256_SOFT at all. The other steps are signed by the
    // secp256k1 slots 2 and 3, which the fault does not touch, and the steps before the target are verified in full.
    // Control under the same fault: the distinct pair (0, 2) reaches 0x100 with the exact input of its P-256
    // signature, the known-vector probe on 0x100 and P256_SOFT with the same input, and is BadAuth.
    // Osaka: 0x100 is the native precompile, which forge refuses to etch, so there is no fault and no control: one run
    // per twin kind pair, with P256_SOFT reverting, in which the same twins are BadAuth with no call to 0x100 or
    // P256_SOFT at all. The control under a rejecting backend is the r = 0 run of the trace test.
    function test_UPDSPEND_3_4_badAuth_CO03_twinKeysWithBrokenP256Backend() public {
        bool native = _p256Native();
        uint8[4] memory ka = [1, 1, 2, 2];
        uint8[4] memory kb = [1, 2, 1, 2];
        for (uint256 i = 0; i < 4; i++) {
            Twin memory g = _twinCfg(ka[i], kb[i], 4, 0, 1);
            Acct memory a = _twinAccount(g, "co03");
            for (uint256 fault = 0; fault < (native ? 1 : 4); fault++) {
                uint256 mark = _reserveMemMark();
                uint256 id = vm.snapshotState();
                if (!native) vm.etch(address(0x100), _fault(fault));
                vm.etch(P256_SOFT, REVERT_RUNTIME);
                _co03Block(a, 1, !native);
                _co03Block(a, 2, !native);
                _co03Spend(a, !native);
                assertTrue(vm.revertToStateAndDelete(id), "fixture: snapshot not restored");
                _reserveMemRelease(mark);
            }
        }
    }

    bytes internal constant REVERT_RUNTIME = hex"60006000fd";

    /// @dev 0: revert; 1: empty return; 2: 31 bytes ending in 0x01; 3: the 32-byte word 2.
    function _fault(uint256 f) internal pure returns (bytes memory) {
        if (f == 0) return REVERT_RUNTIME;
        if (f == 1) return hex"60006000f3";
        if (f == 2) return hex"6001600052601f6001f3";
        return hex"600260005260206000f3";
    }

    /// @dev Two blocks replacing slot 3 by a fresh secp256k1 key; block j signed by (0, 1) or (0, 2), the other by
    /// (2, 3); the spend by (2, 3).
    function _co03Chain(Acct memory a, uint8 j, bool twin) internal view returns (UpdChain memory) {
        BlockSpec[] memory s = new BlockSpec[](2);
        for (uint8 b = 0; b < 2; b++) {
            if (b + 1 != j) s[b] = _replaceSpec(2, 3, 3, 3);
            else s[b] = twin ? _replaceSpec(0, 1, 3, 3) : _replaceSpec(0, 2, 3, 3);
        }
        return _updBuild(a, s, _updateNonce(a.addr), keccak256(abi.encode("co03", j)));
    }

    /// @dev The twin bundle is BadAuth before any verifier call of block j. With `control`, the distinct pair of the
    /// same block is BadAuth at its first signature, which needs the faulty 0x100 of the Prague run.
    function _co03Block(Acct memory a, uint8 j, bool control) internal {
        UpdChain memory cn = _co03Chain(a, j, true);
        UpdChain memory cp = _co03Chain(a, j, false);
        SpendOp memory sp = _spendOn(cp.models[2], 2, 3, _payCalls(), _nonce(a.addr));
        _rejectsTraced(_attr(a.addr, cn.recs, j - 1, sp), _updBundle(cn, sp), errBadAuth(), _step(S_BEFORE));
        if (control) {
            _rejectsTraced(_attr(a.addr, cp.recs, j - 1, sp), _updBundle(cp, sp), errBadAuth(), _step(S_SIG0));
        }
    }

    /// @dev The twin spend is BadAuth before any verifier call of the spend. With `control`, the distinct pair is
    /// BadAuth at its first signature, which needs the faulty 0x100 of the Prague run.
    function _co03Spend(Acct memory a, bool control) internal {
        BlockSpec[] memory s = new BlockSpec[](1);
        s[0] = _replaceSpec(2, 3, 3, 3);
        UpdChain memory c = _updBuild(a, s, _updateNonce(a.addr), "co03-final");
        SpendOp memory sn = _spendOn(c.models[1], 0, 1, _payCalls(), _nonce(a.addr));
        SpendOp memory sd = _spendOn(c.models[1], 0, 2, _payCalls(), _nonce(a.addr));
        _rejectsTraced(_attr(a.addr, c.recs, 1, sn), _updBundle(c, sn), errBadAuth(), _step(S_BEFORE));
        if (control) {
            _rejectsTraced(_attr(a.addr, c.recs, 1, sd), _updBundle(c, sd), errBadAuth(), _step(S_SIG0));
        }
    }
}
