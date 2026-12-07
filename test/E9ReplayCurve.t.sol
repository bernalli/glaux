// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {console} from "forge-std/Test.sol";
import {ECall, EUpdate, GlauxEncoder} from "./lib/GlauxEncoder.sol";
import {
    KIND_P256_RAW,
    KIND_P256_WEBAUTHN,
    KIND_SECP256K1_RAW,
    KIND_SECP256K1_EIP712
} from "../src/lib/GlauxConstants.sol";
import {Acct, ConfigOp, SpendOp, CurveFixture, CurveModel, CurveOps} from "./spend/CurveFixture.sol";

/// @notice Empirical E9 long-history replay cost curve across k in {1, 10, 50, 100, 255} sequential rotations.
contract E9ReplayCurveTest is CurveFixture {
    uint256 internal constant EIP7825_TX_GAS_CAP = 16_777_216;
    address internal constant DEST = address(uint160(0xB003));
    /// @dev Empty account called after each measured call to detect `isolate = true`; no measured call touches it.
    address internal constant ISOLATION_PROBE = address(uint160(0xB004));

    // Known-valid P-256 vector from GlauxVerify to distinguish active 0x100 precompile from software fallback.
    bytes32 private constant PV_H = 0x547c05d9093cf1004d4426a5d03202cf500c22777a87f05c18ac247e38fc572e;
    bytes32 private constant PV_R = 0x56464d0bb7014173461871178e264acd5e981572bc495d8978bb5b16ca4895bb;
    bytes32 private constant PV_S = 0x1018fa59ce5f3bdd39e7df090dd93309be390b068a7cd3123a492cccd3524e5d;
    bytes32 private constant PV_X = 0xc9b91be23306ebbd29f0f1718a1db88a151200eb10c6aad04aa24f8006704de6;
    bytes32 private constant PV_Y = 0x0accddfa8e09bddc03677b1f83a1d4aced4155d44ca7c1fd5226b8d312b7de6f;

    struct ByteCounts {
        uint256 totalBytes;
        uint256 zeroBytes;
        uint256 nonzeroBytes;
        uint256 eip7623Floor;
    }

    struct ReplayMetrics {
        uint256 execGas;
        uint256 totalTxGasEst;
        ByteCounts bc;
    }

    struct ChunkCfg {
        bytes32 seed;
        uint8 newKind;
        uint256 totalK;
        uint256 chunkSize;
    }

    struct ChunkStats {
        uint256 sumExecGas;
        uint256 sumBytes;
        uint256 sumFloor;
        uint256 txCount;
        uint256 maxTxGas;
        uint256 sumTxGas;
    }

    /// @dev Under `isolate = true` forge runs each top-level CALL as a separate transaction and charges the caller the
    /// whole transaction gas, intrinsic cost included, so a value-free call to an empty account costs at least 21,000.
    /// Without isolation the same call costs one cold account access (2,600) plus the call overhead.
    function _callsAreIsolated() internal returns (bool) {
        uint256 g0 = gasleft();
        (bool ok,) = ISOLATION_PROBE.call("");
        uint256 used = g0 - gasleft();
        assertTrue(ok, "isolation probe failed");
        return used >= 21_000;
    }

    /// @dev Splits the gas measured across one top-level call into execution gas (without the intrinsic cost) and the
    /// transaction gas. Isolated: the measurement already is the transaction gas, so the intrinsic cost is subtracted.
    /// Not isolated: the measurement is execution only, so the intrinsic cost is added. In both cases the transaction
    /// gas is raised to the EIP-7623 floor if needed (the floor does not bind for any payload measured here).
    function _splitGas(uint256 measured, ByteCounts memory bc, bool isolated)
        internal
        pure
        returns (uint256 execGas, uint256 txGas)
    {
        uint256 intrinsic = 21_000 + 4 * bc.zeroBytes + 16 * bc.nonzeroBytes;
        if (isolated) {
            txGas = measured;
            execGas = measured > intrinsic ? measured - intrinsic : 0;
        } else {
            execGas = measured;
            txGas = measured + intrinsic;
        }
        if (bc.eip7623Floor > txGas) txGas = bc.eip7623Floor;
    }

    function _hasP256Precompile() internal view returns (bool) {
        (bool ok, bytes memory ret) = address(0x100).staticcall(abi.encode(PV_H, PV_R, PV_S, PV_X, PV_Y));
        return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
    }

    function _countCalldataBytes(bytes memory data) internal pure returns (ByteCounts memory b) {
        b.totalBytes = data.length;
        for (uint256 i = 0; i < data.length; i++) {
            if (data[i] == 0) b.zeroBytes++;
            else b.nonzeroBytes++;
        }
        b.eip7623Floor = 21_000 + 10 * b.zeroBytes + 40 * b.nonzeroBytes;
    }

    function _stepBlock(Acct memory sim, bytes32 seed, uint8 newKind, uint256 globalStep)
        internal
        pure
        returns (EUpdate memory blk, Acct memory nextSim)
    {
        ConfigOp memory cop = CurveOps.replace(
            sim,
            0,
            1,
            uint8(globalStep % 2 == 0 ? 2 : 3),
            newKind,
            uint256(keccak256(abi.encode(seed, "rot", globalStep))),
            keccak256(abi.encode(seed, "salt", globalStep)),
            uint16(globalStep)
        );
        blk = cop.u;
        nextSim = cop.next;
    }

    function _buildReplayPayload(Acct memory liveAcct, bytes32 seed, uint8 newKind, uint256 k)
        internal
        view
        returns (bytes memory payload)
    {
        Acct memory sim = CurveModel.copy(liveAcct);
        EUpdate[] memory blocks = new EUpdate[](k);
        for (uint256 step = 0; step < k; step++) {
            (blocks[step], sim) = _stepBlock(sim, seed, newKind, step);
        }
        ECall[] memory calls = CurveOps.oneCall(DEST, 1, "");
        SpendOp memory sp = CurveOps.spend(sim, 0, 1, DEFAULT_VALID_UNTIL, calls, 0, block.chainid);
        bytes memory body = GlauxEncoder.spendBody(sp.validUntil, sp.opening, sp.sig0, sp.sig1, sp.calls);
        payload = GlauxEncoder.opUpdateSpend(blocks, body);
    }

    function _measureReplay(string memory label, bytes32 seed, uint8[4] memory kinds, uint8 newKind, uint256 k)
        internal
        returns (ReplayMetrics memory m)
    {
        Acct memory liveAcct = _createAccount(CurveModel.defaultSpec(seed, 4, kinds));
        vm.deal(liveAcct.addr, 1 ether);
        vm.deal(DEST, 1 ether);
        uint256 destBefore = DEST.balance;
        bytes memory payload = _buildReplayPayload(liveAcct, seed, newKind, k);
        m.bc = _countCalldataBytes(payload);

        address target = liveAcct.addr;
        bool ok;
        uint256 g0 = gasleft();
        assembly ("memory-safe") {
            ok := call(gas(), target, 0, add(payload, 32), mload(payload), 0, 0)
        }
        m.execGas = g0 - gasleft();
        assertTrue(ok, "replay call failed");
        assertEq(_updateNonce(liveAcct.addr), k, "updateNonce after replay");
        assertEq(_nonce(liveAcct.addr), 1, "spend nonce after replay");
        assertEq(DEST.balance, destBefore + 1, "recipient balance after replay");

        (m.execGas, m.totalTxGasEst) = _splitGas(m.execGas, m.bc, _callsAreIsolated());

        console.log(label);
        console.log("  k:", k, "bytes:", m.bc.totalBytes);
        console.log("  zeros:", m.bc.zeroBytes, "nonzeros:", m.bc.nonzeroBytes);
        console.log("  execGas:", m.execGas, "eip7623Floor:", m.bc.eip7623Floor);
        console.log("  estTotalTxGas:", m.totalTxGasEst, "fits16_7M:", m.totalTxGasEst <= EIP7825_TX_GAS_CAP ? 1 : 0);
    }

    function _buildChunkPayload(Acct memory sim, ChunkCfg memory cfg, uint256 startStep, uint256 take, uint64 txNonce)
        internal
        view
        returns (bytes memory payload, Acct memory nextSim)
    {
        EUpdate[] memory blocks = new EUpdate[](take);
        for (uint256 j = 0; j < take; j++) {
            (blocks[j], sim) = _stepBlock(sim, cfg.seed, cfg.newKind, startStep + j);
        }
        ECall[] memory calls = (startStep + take == cfg.totalK) ? CurveOps.oneCall(DEST, 1, "") : CurveOps.noCalls();
        SpendOp memory sp = CurveOps.spend(sim, 0, 1, DEFAULT_VALID_UNTIL, calls, txNonce, block.chainid);
        bytes memory body = GlauxEncoder.spendBody(sp.validUntil, sp.opening, sp.sig0, sp.sig1, sp.calls);
        payload = GlauxEncoder.opUpdateSpend(blocks, body);
        nextSim = sim;
    }

    function _runChunkedTx(
        Acct memory liveAcct,
        Acct memory sim,
        ChunkCfg memory cfg,
        ChunkStats memory st,
        uint256 step
    ) internal returns (Acct memory nextSim, uint256 take) {
        take = cfg.totalK - step;
        if (take > cfg.chunkSize) take = cfg.chunkSize;
        bytes memory payload;
        (payload, nextSim) = _buildChunkPayload(sim, cfg, step, take, uint64(st.txCount));
        ByteCounts memory bc = _countCalldataBytes(payload);

        address target = liveAcct.addr;
        bool ok;
        uint256 g0 = gasleft();
        assembly ("memory-safe") {
            ok := call(gas(), target, 0, add(payload, 32), mload(payload), 0, 0)
        }
        uint256 execGas = g0 - gasleft();
        assertTrue(ok, "chunked replay tx failed");

        uint256 txEst;
        (execGas, txEst) = _splitGas(execGas, bc, _callsAreIsolated());
        if (txEst > st.maxTxGas) st.maxTxGas = txEst;
        st.sumTxGas += txEst;
        st.sumExecGas += execGas;
        st.sumBytes += bc.totalBytes;
        st.sumFloor += bc.eip7623Floor;
        st.txCount++;
    }

    function _measureChunkedReplay(string memory label, ChunkCfg memory cfg, uint8[4] memory kinds)
        internal
        returns (ChunkStats memory st)
    {
        Acct memory liveAcct = _createAccount(CurveModel.defaultSpec(cfg.seed, 4, kinds));
        vm.deal(liveAcct.addr, 1 ether);
        vm.deal(DEST, 1 ether);
        uint256 destBefore = DEST.balance;
        Acct memory sim = CurveModel.copy(liveAcct);

        uint256 step = 0;
        while (step < cfg.totalK) {
            uint256 take;
            (sim, take) = _runChunkedTx(liveAcct, sim, cfg, st, step);
            step += take;
        }
        assertEq(_updateNonce(liveAcct.addr), cfg.totalK, "chunked updateNonce");
        assertEq(_nonce(liveAcct.addr), st.txCount, "chunked spend nonce");
        assertEq(DEST.balance, destBefore + 1, "recipient balance after chunked replay");
        console.log(label);
        console.log("  totalK:", cfg.totalK, "chunkSize:", cfg.chunkSize);
        console.log("  txCount:", st.txCount, "sumBytes:", st.sumBytes);
        console.log("  sumExecGas:", st.sumExecGas, "maxTxGasEst:", st.maxTxGas);
        console.log("  sumFloor:", st.sumFloor, "sumTxGasEst:", st.sumTxGas);
    }

    function test_e9_curve_p256_webauthn() public {
        bool hasPrecompile = _hasP256Precompile();
        uint8[4] memory kinds = [KIND_P256_RAW, KIND_P256_WEBAUTHN, KIND_P256_RAW, KIND_P256_WEBAUTHN];
        uint256[5] memory ks = [uint256(1), 10, 50, 100, 255];
        for (uint256 i = 0; i < ks.length; i++) {
            ReplayMetrics memory m =
                _measureReplay("P256_RAW+WEBAUTHN", keccak256(abi.encode("p256-wa", i)), kinds, KIND_P256_RAW, ks[i]);
            if (ks[i] == 10) assertLe(m.totalTxGasEst, EIP7825_TX_GAS_CAP, "k=10 fits EIP-7825");
            if (ks[i] == 100 && hasPrecompile) {
                assertLe(m.totalTxGasEst, EIP7825_TX_GAS_CAP, "k=100 fits EIP-7825 on 0x100");
            }
            if (ks[i] == 255) assertGt(m.totalTxGasEst, EIP7825_TX_GAS_CAP, "k=255 exceeds EIP-7825");
        }
    }

    function test_e9_curve_p256_raw() public {
        bool hasPrecompile = _hasP256Precompile();
        uint8[4] memory kinds = [KIND_P256_RAW, KIND_P256_RAW, KIND_P256_RAW, KIND_P256_RAW];
        uint256[5] memory ks = [uint256(1), 10, 50, 100, 255];
        for (uint256 i = 0; i < ks.length; i++) {
            ReplayMetrics memory m =
                _measureReplay("P256_RAW_ONLY", keccak256(abi.encode("p256-raw", i)), kinds, KIND_P256_RAW, ks[i]);
            if (ks[i] == 10) assertLe(m.totalTxGasEst, EIP7825_TX_GAS_CAP, "k=10 fits EIP-7825");
            if (ks[i] == 100 && hasPrecompile) {
                assertLe(m.totalTxGasEst, EIP7825_TX_GAS_CAP, "k=100 fits EIP-7825 on 0x100");
            }
            if (ks[i] == 255) assertGt(m.totalTxGasEst, EIP7825_TX_GAS_CAP, "k=255 exceeds EIP-7825");
        }
    }

    function test_e9_curve_secp256k1() public {
        uint8[4] memory kinds = [KIND_SECP256K1_RAW, KIND_SECP256K1_EIP712, KIND_SECP256K1_RAW, KIND_SECP256K1_EIP712];
        uint256[5] memory ks = [uint256(1), 10, 50, 100, 255];
        for (uint256 i = 0; i < ks.length; i++) {
            ReplayMetrics memory m =
                _measureReplay("SECP256K1", keccak256(abi.encode("secp", i)), kinds, KIND_SECP256K1_RAW, ks[i]);
            if (ks[i] <= 100) assertLe(m.totalTxGasEst, EIP7825_TX_GAS_CAP, "secp256k1 k<=100 fits EIP-7825");
            if (ks[i] == 255) assertGt(m.totalTxGasEst, EIP7825_TX_GAS_CAP, "secp256k1 k=255 exceeds EIP-7825");
        }
    }

    function test_e9_chunked_255_step14() public {
        uint8[4] memory p256Wa = [KIND_P256_RAW, KIND_P256_WEBAUTHN, KIND_P256_RAW, KIND_P256_WEBAUTHN];
        ChunkStats memory st14 = _measureChunkedReplay(
            "CHUNKED_255_WA_STEP14", ChunkCfg(keccak256("chunk-wa-14"), KIND_P256_RAW, 255, 14), p256Wa
        );
        assertEq(st14.txCount, 19, "chunk=14 tx count");
        assertLe(st14.maxTxGas, EIP7825_TX_GAS_CAP, "chunk=14 fits EIP-7825 on both 0x100 and P256Soft");
    }

    function test_e9_chunked_255_step15() public {
        bool hasPrecompile = _hasP256Precompile();
        uint8[4] memory p256Wa = [KIND_P256_RAW, KIND_P256_WEBAUTHN, KIND_P256_RAW, KIND_P256_WEBAUTHN];
        ChunkStats memory st15 = _measureChunkedReplay(
            "CHUNKED_255_WA_STEP15", ChunkCfg(keccak256("chunk-wa-15"), KIND_P256_RAW, 255, 15), p256Wa
        );
        assertEq(st15.txCount, 17, "chunk=15 tx count");
        if (hasPrecompile) {
            assertLe(st15.maxTxGas, EIP7825_TX_GAS_CAP, "chunk=15 fits EIP-7825 on 0x100");
        } else {
            assertGt(st15.maxTxGas, EIP7825_TX_GAS_CAP, "chunk=15 exceeds EIP-7825 on P256Soft");
        }
    }

    function test_e9_chunked_255_step64() public {
        bool hasPrecompile = _hasP256Precompile();
        uint8[4] memory p256Wa = [KIND_P256_RAW, KIND_P256_WEBAUTHN, KIND_P256_RAW, KIND_P256_WEBAUTHN];
        ChunkStats memory st64 = _measureChunkedReplay(
            "CHUNKED_255_WA_STEP64", ChunkCfg(keccak256("chunk-wa-64"), KIND_P256_RAW, 255, 64), p256Wa
        );
        assertEq(st64.txCount, 4, "chunk=64 tx count");
        if (hasPrecompile) {
            assertLe(st64.maxTxGas, EIP7825_TX_GAS_CAP, "chunk=64 fits EIP-7825 on 0x100");
        } else {
            assertGt(st64.maxTxGas, EIP7825_TX_GAS_CAP, "chunk=64 exceeds EIP-7825 on P256Soft");
        }
    }

    function test_e9_splitGas_isolated_accounting() public {
        ByteCounts memory bc = ByteCounts({
            totalBytes: 1_000, zeroBytes: 100, nonzeroBytes: 900, eip7623Floor: 21_000 + 10 * 100 + 40 * 900
        });
        uint256 intrinsic = 21_000 + 4 * bc.zeroBytes + 16 * bc.nonzeroBytes;
        uint256 rawExec = 200_000;

        // Isolated (`isolate = true`): measured already includes intrinsic; txGas must not double-count.
        (uint256 execIso, uint256 txIso) = _splitGas(rawExec + intrinsic, bc, true);
        assertEq(execIso, rawExec, "isolated execGas strips intrinsic once");
        assertEq(txIso, rawExec + intrinsic, "isolated txGas does not double-count intrinsic");

        // Non-isolated (`isolate = false`): measured is execution only; txGas adds intrinsic once.
        (uint256 execNonIso, uint256 txNonIso) = _splitGas(rawExec, bc, false);
        assertEq(execNonIso, rawExec, "non-isolated execGas unchanged");
        assertEq(txNonIso, rawExec + intrinsic, "non-isolated txGas adds intrinsic once");

        // EIP-7623 floor binds when measured tx gas is below floor.
        (, uint256 txFloor) = _splitGas(intrinsic + 100, bc, true);
        assertEq(txFloor, bc.eip7623Floor, "EIP-7623 floor binds");

        // Active profile check: Osaka (`0x100` active in foundry.osaka.toml) runs with `isolate = true`.
        assertEq(_callsAreIsolated(), _hasP256Precompile(), "isolation probe matches profile");
    }
}
