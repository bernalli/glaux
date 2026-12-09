// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {console} from "forge-std/Test.sol";
import {ECall, EUpdate, GlauxEncoder, GlauxRef} from "./lib/GlauxEncoder.sol";
import {VoteOp} from "./lib/Vote.sol";
import {
    AD_LEN_MAX,
    AD_LEN_MIN,
    CF_LEN_MAX,
    KIND_P256_RAW,
    KIND_P256_WEBAUTHN,
    KIND_SECP256K1_RAW,
    KIND_SECP256K1_EIP712
} from "../src/lib/GlauxConstants.sol";
import {Acct, ConfigOp, SpendOp, CurveFixture, CurveModel, CurveOps} from "./spend/CurveFixture.sol";
import {CurveSigner} from "./spend/CurveSigner.sol";

/// @notice Empirical E9 long-history replay cost curve across k in {1, 10, 50, 100, 255} sequential rotations,
/// chunked catch-up of 255 rotations, and rotations to WebAuthn keys up to the longest block of the grammar.
/// @dev Every replay transaction runs twice on the same state (`_runReplayTx`): first under a transaction gas limit
/// of exactly EIP7825_TX_GAS_CAP on a snapshot, then with all the gas of the test frame for the measurement.
/// `requiredTxGasLimit` bounds from above the least gas limit under which the transaction succeeds, through the
/// EIP-150 63/64 rule of the delegation chain clone -> GlauxAccount -> GlauxCold -> GlauxChecks -> P256Verifier (or
/// 0x100) or GlauxSlhVerifier. Both profiles run it: foundry.toml (Prague, P256Soft, one transaction per test) and
/// foundry.osaka.toml (0x100 active, `isolate = true`).
contract E9ReplayCurveTest is CurveFixture {
    uint256 internal constant EIP7825_TX_GAS_CAP = 16_777_216;
    /// @dev Longest UpdateBlock of the grammar, the bound of GlauxCold: REPLACE with n = 4 and three WebAuthn
    /// signatures at AD_LEN_MAX and CF_LEN_MAX (`_webAuthnBlockLen`).
    uint256 internal constant CHANGE_BODY_MAX = 7254;
    /// @dev Frames below the clone on the deepest path of a replay: GlauxAccount (DELEGATECALL), GlauxCold
    /// (DELEGATECALL), GlauxChecks (STATICCALL), the P-256 backend (P256Verifier or 0x100) or GlauxSlhVerifier
    /// (STATICCALL), and the precompile that P256Verifier (modexp) or GlauxSlhVerifier (sha256) calls (STATICCALL).
    uint256 internal constant CALL_CHAIN_DEPTH = 5;
    /// @dev Gas that GlauxChecksBridge keeps back on every call into GlauxChecks.
    uint256 internal constant CHECKS_RESERVE = 5_000;
    /// @dev CALL_OVERHEAD of GlauxAccount: its guard bound before a signed call to an account that holds a balance.
    uint256 internal constant ACCOUNT_CALL_OVERHEAD = 39_456;
    address internal constant DEST = address(uint160(0xB003));
    /// @dev Empty account called before each replay transaction to detect `isolate = true`; no replay touches it.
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

    /// @dev One replay transaction. `okAtCap` is the outcome of its execution under a transaction gas limit of
    /// exactly EIP7825_TX_GAS_CAP; `requiredTxGasLimit` is an upper bound of the least limit under which it succeeds.
    struct ReplayMetrics {
        uint256 execGas;
        uint256 totalTxGasEst;
        ByteCounts bc;
        uint256 requiredTxGasLimit;
        bool okAtCap;
    }

    /// @dev `totalK` rotations, at most `chunkSize` per transaction (`chunkSize == totalK` for a single transaction).
    /// Each rotation is a REPLACE of slot 2 or 3 by a key of `newKind`, voted by slots 0 and 1. `adLen` and `cfLen`
    /// size every kind 2 signature of the rotation blocks; `adLen == 0` keeps the default envelope of CurveSigner.
    struct ReplayCfg {
        bytes32 seed;
        uint8 newKind;
        uint256 totalK;
        uint256 chunkSize;
        uint256 adLen;
        uint256 cfLen;
    }

    struct ChunkStats {
        uint256 sumExecGas;
        uint256 sumBytes;
        uint256 sumFloor;
        uint256 txCount;
        uint256 maxTxGas;
        uint256 sumTxGas;
        uint256 maxRequired;
        uint256 failedAtCap;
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

    /// @dev EIP-2028 intrinsic gas: 21,000 + 4 per zero byte + 16 per non-zero byte.
    function _intrinsicGas(ByteCounts memory bc) internal pure returns (uint256) {
        return 21_000 + 4 * bc.zeroBytes + 16 * bc.nonzeroBytes;
    }

    /// @dev Splits the gas measured across one top-level call into execution gas (without the intrinsic cost) and the
    /// transaction gas. Isolated: the measurement already is the transaction gas, so the intrinsic cost is subtracted.
    /// Not isolated: the measurement is execution only, so the intrinsic cost is added. In both cases the transaction
    /// gas is raised to the EIP-7623 floor if needed. Where the floor binds under isolation (blocks at
    /// CHANGE_BODY_MAX on 0x100), the measurement holds it and the execution gas derived from it is an upper bound.
    function _splitGas(uint256 measured, ByteCounts memory bc, bool isolated)
        internal
        pure
        returns (uint256 execGas, uint256 txGas)
    {
        uint256 intrinsic = _intrinsicGas(bc);
        if (isolated) {
            txGas = measured;
            execGas = measured > intrinsic ? measured - intrinsic : 0;
        } else {
            execGas = measured;
            txGas = measured + intrinsic;
        }
        if (bc.eip7623Floor > txGas) txGas = bc.eip7623Floor;
    }

    /// @dev Least gas a frame must hold at a call for the callee to receive `child`: EIP-150 leaves x - floor(x / 64)
    /// to the callee and child + floor((child - 1) / 63) is the least such x. CHECKS_RESERVE is added on every hop:
    /// GlauxChecksBridge forwards gas() - 5,000, which keeps back more than 1/64 below 320,000 gas.
    function _hopGas(uint256 child) internal pure returns (uint256) {
        if (child == 0) return CHECKS_RESERVE;
        return child + (child - 1) / 63 + CHECKS_RESERVE;
    }

    /// @dev Gas GlauxAccount requires before the signed call of CurveOps.oneCall to the funded DEST:
    /// CALL_OVERHEAD + m + floor((m - 1) / 63). The call does not consume it, so no measurement contains it.
    function _signedCallGuard() internal pure returns (uint256) {
        uint256 m = CurveOps.oneCall(DEST, 1, "")[0].minCallGas;
        return ACCOUNT_CALL_OVERHEAD + m + (m - 1) / 63;
    }

    /// @notice Upper bound of the least transaction gas limit under which a replay with execution gas `execGas`
    /// succeeds. A frame needs at most its own gas plus, at each call, what EIP-150 keeps back from the callee, so
    /// `_hopGas` applied CALL_CHAIN_DEPTH times over the whole execution gas covers every frame of the chain on both
    /// backends. With a signed call, its guard is added first. The intrinsic gas enters once; the EIP-7623 floor
    /// raises the result when it is higher.
    function _requiredTxGasLimit(uint256 execGas, ByteCounts memory bc, bool withCall)
        internal
        pure
        returns (uint256 required)
    {
        required = execGas + (withCall ? _signedCallGuard() : 0);
        for (uint256 i = 0; i < CALL_CHAIN_DEPTH; i++) {
            required = _hopGas(required);
        }
        required += _intrinsicGas(bc);
        if (bc.eip7623Floor > required) required = bc.eip7623Floor;
    }

    function _hasP256Precompile() internal view returns (bool) {
        (bool ok, bytes memory ret) = address(0x100).staticcall(abi.encode(PV_H, PV_R, PV_S, PV_X, PV_Y));
        return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
    }

    function _countCalldataBytes(bytes memory data) internal pure returns (ByteCounts memory b) {
        uint256 zeros;
        assembly ("memory-safe") {
            let p := add(data, 32)
            let end := add(p, mload(data))
            for {} lt(p, end) { p := add(p, 1) } { zeros := add(zeros, iszero(byte(0, mload(p)))) }
        }
        b.totalBytes = data.length;
        b.zeroBytes = zeros;
        b.nonzeroBytes = data.length - zeros;
        b.eip7623Floor = 21_000 + 10 * b.zeroBytes + 40 * b.nonzeroBytes;
    }

    /// @dev Executes `payload` on `target` under a transaction gas limit of exactly EIP7825_TX_GAS_CAP, on a snapshot
    /// restored afterwards. Isolated: the call gas is the transaction gas limit. Not isolated: the call receives the
    /// cap less the intrinsic gas. A payload whose EIP-7623 floor alone exceeds the cap is no valid transaction under
    /// it and is not executed.
    function _runAtCap(address target, bytes memory payload, ByteCounts memory bc, bool isolated)
        internal
        returns (bool ok)
    {
        if (bc.eip7623Floor > EIP7825_TX_GAS_CAP) return false;
        uint256 limit = isolated ? EIP7825_TX_GAS_CAP : EIP7825_TX_GAS_CAP - _intrinsicGas(bc);
        assertGt(gasleft(), limit + limit / 63 + 1_000_000, "the test frame cannot forward the capped gas");
        uint256 snap = vm.snapshotState();
        (ok,) = target.call{gas: limit}(payload);
        assertTrue(vm.revertToStateAndDelete(snap), "capped run: snapshot restore");
    }

    /// @notice Runs one replay transaction under the EIP-7825 cap on a snapshot, then again with all the gas of the
    /// test frame to measure it; the measured run must succeed and stays applied. `withCall`: the spend carries the
    /// signed call of CurveOps.oneCall.
    function _runReplayTx(address target, bytes memory payload, bool withCall)
        internal
        returns (ReplayMetrics memory m)
    {
        m.bc = _countCalldataBytes(payload);
        bool isolated = _callsAreIsolated();
        m.okAtCap = _runAtCap(target, payload, m.bc, isolated);
        bool ok;
        uint256 g0 = gasleft();
        assembly ("memory-safe") {
            ok := call(gas(), target, 0, add(payload, 32), mload(payload), 0, 0)
        }
        m.execGas = g0 - gasleft();
        assertTrue(ok, "replay transaction failed");
        (m.execGas, m.totalTxGasEst) = _splitGas(m.execGas, m.bc, isolated);
        m.requiredTxGasLimit = _requiredTxGasLimit(m.execGas, m.bc, withCall);
        _assertCapOutcome(m);
    }

    /// @dev `requiredTxGasLimit` is an upper bound of the least gas limit and the transaction gas a lower bound: at or
    /// under the cap the capped run must succeed, above it the capped run cannot. Between the two bounds the capped
    /// run alone decides.
    function _assertCapOutcome(ReplayMetrics memory m) internal pure {
        assertGe(m.requiredTxGasLimit, m.totalTxGasEst, "requiredTxGasLimit below the transaction gas");
        if (m.requiredTxGasLimit <= EIP7825_TX_GAS_CAP) {
            assertTrue(m.okAtCap, "requiredTxGasLimit fits EIP-7825 but the capped run failed");
        }
        if (m.totalTxGasEst > EIP7825_TX_GAS_CAP) {
            assertFalse(m.okAtCap, "transaction gas exceeds EIP-7825 but the capped run succeeded");
        }
    }

    function _assertFitsCap(ReplayMetrics memory m, string memory what) internal pure {
        assertLe(m.totalTxGasEst, EIP7825_TX_GAS_CAP, string.concat(what, ": transaction gas"));
        assertTrue(m.okAtCap, string.concat(what, ": capped run"));
    }

    function _assertExceedsCap(ReplayMetrics memory m, string memory what) internal pure {
        assertGt(m.totalTxGasEst, EIP7825_TX_GAS_CAP, string.concat(what, ": transaction gas"));
        assertFalse(m.okAtCap, string.concat(what, ": capped run"));
    }

    /// @dev Length of a REPLACE block with n = 4, both voters and the new key WebAuthn, every signature in the
    /// envelope (adLen, cfLen): CurveOpening = hdr(1) + 2 revealed slots (1 + 64) + 2 slot hashes (32) + X(32) = 227;
    /// three CurveSigs of adLen(1) + adLen + cfLen(2) + cfLen + r + s; op + index + pqRoot + oldSalt + newSalt = 98;
    /// newKind + newKey = 65.
    function _webAuthnBlockLen(uint256 adLen, uint256 cfLen) internal pure returns (uint256) {
        return 227 + 3 * (1 + adLen + 2 + cfLen + 64) + 98 + 65;
    }

    /// @dev Re-signs every kind 2 signature of the rotation `cop` on `a` in the envelope of `cfg`. The vote digests and
    /// the CONFIG struct do not cover the signatures, so the block stays valid.
    function _applyEnvelope(Acct memory a, ConfigOp memory cop, ReplayCfg memory cfg) internal pure {
        if (cfg.adLen == 0) return;
        EUpdate memory u = cop.u;
        VoteOp memory t = CurveOps.configVote(a.addr, cop);
        bytes32 d;
        if (u.opening.kind0 == KIND_P256_WEBAUTHN) {
            d = CurveSigner.openingVoteMessage(a.addr, t, u.opening, 0);
            u.sig0 = CurveSigner.webauthnSigSized(a.sks[u.opening.i0], d, cfg.adLen, cfg.cfLen);
        }
        if (u.opening.kind1 == KIND_P256_WEBAUTHN) {
            d = CurveSigner.openingVoteMessage(a.addr, t, u.opening, 1);
            u.sig1 = CurveSigner.webauthnSigSized(a.sks[u.opening.i1], d, cfg.adLen, cfg.cfLen);
        }
        if (u.newKind == KIND_P256_WEBAUTHN) {
            d = GlauxRef.wrap(a.addr, CurveOps.configStructOf(cop));
            u.newSig = CurveSigner.webauthnSigSized(cop.newSk, d, cfg.adLen, cfg.cfLen);
        }
    }

    function _stepBlock(Acct memory sim, ReplayCfg memory cfg, uint256 globalStep)
        internal
        pure
        returns (EUpdate memory blk, Acct memory nextSim)
    {
        ConfigOp memory cop = CurveOps.replace(
            sim,
            0,
            1,
            uint8(globalStep % 2 == 0 ? 2 : 3),
            cfg.newKind,
            uint256(keccak256(abi.encode(cfg.seed, "rot", globalStep))),
            keccak256(abi.encode(cfg.seed, "salt", globalStep)),
            uint16(globalStep)
        );
        _applyEnvelope(sim, cop, cfg);
        blk = cop.u;
        nextSim = cop.next;
    }

    /// @dev A single transaction of `k` rotations to `newKind` in the default WebAuthn envelope.
    function _singleTx(bytes32 seed, uint8 newKind, uint256 k) internal pure returns (ReplayCfg memory) {
        return ReplayCfg(seed, newKind, k, k, 0, 0);
    }

    /// @dev `k` rotations to WebAuthn keys, `chunkSize` per transaction, every signature of the blocks at AD_LEN_MAX
    /// and CF_LEN_MAX: with WebAuthn voters every block is CHANGE_BODY_MAX bytes long.
    function _maxEnvelope(bytes32 seed, uint256 k, uint256 chunkSize) internal pure returns (ReplayCfg memory) {
        return ReplayCfg(seed, KIND_P256_WEBAUTHN, k, chunkSize, AD_LEN_MAX, CF_LEN_MAX);
    }

    function _measureReplay(string memory label, ReplayCfg memory cfg, uint8[4] memory kinds)
        internal
        returns (ReplayMetrics memory m)
    {
        Acct memory liveAcct = _createAccount(CurveModel.defaultSpec(cfg.seed, 4, kinds));
        vm.deal(liveAcct.addr, 1 ether);
        vm.deal(DEST, 1 ether);
        uint256 destBefore = DEST.balance;
        (bytes memory payload,) = _buildChunkPayload(CurveModel.copy(liveAcct), cfg, 0, cfg.totalK, 0);
        m = _runReplayTx(liveAcct.addr, payload, true);
        assertEq(_updateNonce(liveAcct.addr), cfg.totalK, "updateNonce after replay");
        assertEq(_nonce(liveAcct.addr), 1, "spend nonce after replay");
        assertEq(DEST.balance, destBefore + 1, "recipient balance after replay");
        _logReplay(label, cfg, m);
    }

    function _logReplay(string memory label, ReplayCfg memory cfg, ReplayMetrics memory m) internal pure {
        console.log(label);
        console.log("  k:", cfg.totalK, "bytes:", m.bc.totalBytes);
        console.log("  newKind:", uint256(cfg.newKind), "adLen:", cfg.adLen);
        console.log("  cfLen:", cfg.cfLen);
        console.log("  zeros:", m.bc.zeroBytes, "nonzeros:", m.bc.nonzeroBytes);
        console.log("  execGas:", m.execGas, "eip7623Floor:", m.bc.eip7623Floor);
        console.log("  estTotalTxGas:", m.totalTxGasEst, "fits16_7M:", m.totalTxGasEst <= EIP7825_TX_GAS_CAP ? 1 : 0);
        console.log("  requiredTxGasLimit:", m.requiredTxGasLimit, "okAtCap:", m.okAtCap ? 1 : 0);
    }

    function _buildChunkPayload(Acct memory sim, ReplayCfg memory cfg, uint256 startStep, uint256 take, uint64 txNonce)
        internal
        view
        returns (bytes memory payload, Acct memory nextSim)
    {
        EUpdate[] memory blocks = new EUpdate[](take);
        for (uint256 j = 0; j < take; j++) {
            (blocks[j], sim) = _stepBlock(sim, cfg, startStep + j);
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
        ReplayCfg memory cfg,
        ChunkStats memory st,
        uint256 step
    ) internal returns (Acct memory nextSim, uint256 take) {
        take = cfg.totalK - step;
        if (take > cfg.chunkSize) take = cfg.chunkSize;
        bytes memory payload;
        (payload, nextSim) = _buildChunkPayload(sim, cfg, step, take, uint64(st.txCount));
        ReplayMetrics memory m = _runReplayTx(liveAcct.addr, payload, step + take == cfg.totalK);
        if (m.totalTxGasEst > st.maxTxGas) st.maxTxGas = m.totalTxGasEst;
        if (m.requiredTxGasLimit > st.maxRequired) st.maxRequired = m.requiredTxGasLimit;
        if (!m.okAtCap) st.failedAtCap++;
        st.sumTxGas += m.totalTxGasEst;
        st.sumExecGas += m.execGas;
        st.sumBytes += m.bc.totalBytes;
        st.sumFloor += m.bc.eip7623Floor;
        st.txCount++;
    }

    function _measureChunkedReplay(string memory label, ReplayCfg memory cfg, uint8[4] memory kinds)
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
        _logChunked(label, cfg, st);
    }

    function _logChunked(string memory label, ReplayCfg memory cfg, ChunkStats memory st) internal pure {
        console.log(label);
        console.log("  totalK:", cfg.totalK, "chunkSize:", cfg.chunkSize);
        console.log("  newKind:", uint256(cfg.newKind), "adLen:", cfg.adLen);
        console.log("  cfLen:", cfg.cfLen);
        console.log("  txCount:", st.txCount, "sumBytes:", st.sumBytes);
        console.log("  sumExecGas:", st.sumExecGas, "maxTxGasEst:", st.maxTxGas);
        console.log("  sumFloor:", st.sumFloor, "sumTxGasEst:", st.sumTxGas);
        console.log("  maxRequiredTxGasLimit:", st.maxRequired, "failedAtCap:", st.failedAtCap);
    }

    function test_e9_curve_p256_webauthn() public {
        bool hasPrecompile = _hasP256Precompile();
        uint8[4] memory kinds = [KIND_P256_RAW, KIND_P256_WEBAUTHN, KIND_P256_RAW, KIND_P256_WEBAUTHN];
        uint256[5] memory ks = [uint256(1), 10, 50, 100, 255];
        for (uint256 i = 0; i < ks.length; i++) {
            ReplayCfg memory cfg = _singleTx(keccak256(abi.encode("p256-wa", i)), KIND_P256_RAW, ks[i]);
            ReplayMetrics memory m = _measureReplay("P256_RAW+WEBAUTHN", cfg, kinds);
            if (ks[i] == 10) {
                _assertFitsCap(m, "k=10 fits EIP-7825");
                assertLe(m.requiredTxGasLimit, EIP7825_TX_GAS_CAP, "k=10 requiredTxGasLimit fits EIP-7825");
            }
            if (ks[i] == 100 && hasPrecompile) {
                _assertFitsCap(m, "k=100 fits EIP-7825 on 0x100");
                assertLe(m.requiredTxGasLimit, EIP7825_TX_GAS_CAP, "k=100 requiredTxGasLimit fits EIP-7825 on 0x100");
            }
            if (ks[i] == 255) _assertExceedsCap(m, "k=255 exceeds EIP-7825");
        }
    }

    function test_e9_curve_p256_raw() public {
        bool hasPrecompile = _hasP256Precompile();
        uint8[4] memory kinds = [KIND_P256_RAW, KIND_P256_RAW, KIND_P256_RAW, KIND_P256_RAW];
        uint256[5] memory ks = [uint256(1), 10, 50, 100, 255];
        for (uint256 i = 0; i < ks.length; i++) {
            ReplayCfg memory cfg = _singleTx(keccak256(abi.encode("p256-raw", i)), KIND_P256_RAW, ks[i]);
            ReplayMetrics memory m = _measureReplay("P256_RAW_ONLY", cfg, kinds);
            if (ks[i] == 10) {
                _assertFitsCap(m, "k=10 fits EIP-7825");
                assertLe(m.requiredTxGasLimit, EIP7825_TX_GAS_CAP, "k=10 requiredTxGasLimit fits EIP-7825");
            }
            if (ks[i] == 100 && hasPrecompile) {
                _assertFitsCap(m, "k=100 fits EIP-7825 on 0x100");
                assertLe(m.requiredTxGasLimit, EIP7825_TX_GAS_CAP, "k=100 requiredTxGasLimit fits EIP-7825 on 0x100");
            }
            if (ks[i] == 255) _assertExceedsCap(m, "k=255 exceeds EIP-7825");
        }
    }

    function test_e9_curve_secp256k1() public {
        uint8[4] memory kinds = [KIND_SECP256K1_RAW, KIND_SECP256K1_EIP712, KIND_SECP256K1_RAW, KIND_SECP256K1_EIP712];
        uint256[5] memory ks = [uint256(1), 10, 50, 100, 255];
        for (uint256 i = 0; i < ks.length; i++) {
            ReplayCfg memory cfg = _singleTx(keccak256(abi.encode("secp", i)), KIND_SECP256K1_RAW, ks[i]);
            ReplayMetrics memory m = _measureReplay("SECP256K1", cfg, kinds);
            if (ks[i] <= 100) {
                _assertFitsCap(m, "secp256k1 k<=100 fits EIP-7825");
                assertLe(m.requiredTxGasLimit, EIP7825_TX_GAS_CAP, "secp256k1 k<=100 requiredTxGasLimit fits EIP-7825");
            }
            if (ks[i] == 255) _assertExceedsCap(m, "secp256k1 k=255 exceeds EIP-7825");
        }
    }

    function test_e9_chunked_255_step14() public {
        uint8[4] memory p256Wa = [KIND_P256_RAW, KIND_P256_WEBAUTHN, KIND_P256_RAW, KIND_P256_WEBAUTHN];
        ChunkStats memory st14 = _measureChunkedReplay(
            "CHUNKED_255_WA_STEP14", ReplayCfg(keccak256("chunk-wa-14"), KIND_P256_RAW, 255, 14, 0, 0), p256Wa
        );
        assertEq(st14.txCount, 19, "chunk=14 tx count");
        assertLe(st14.maxTxGas, EIP7825_TX_GAS_CAP, "chunk=14 fits EIP-7825 on both 0x100 and P256Soft");
        assertEq(st14.failedAtCap, 0, "chunk=14 runs under a 2^24 gas limit on both 0x100 and P256Soft");
    }

    function test_e9_chunked_255_step15() public {
        bool hasPrecompile = _hasP256Precompile();
        uint8[4] memory p256Wa = [KIND_P256_RAW, KIND_P256_WEBAUTHN, KIND_P256_RAW, KIND_P256_WEBAUTHN];
        ChunkStats memory st15 = _measureChunkedReplay(
            "CHUNKED_255_WA_STEP15", ReplayCfg(keccak256("chunk-wa-15"), KIND_P256_RAW, 255, 15, 0, 0), p256Wa
        );
        assertEq(st15.txCount, 17, "chunk=15 tx count");
        if (hasPrecompile) {
            assertLe(st15.maxTxGas, EIP7825_TX_GAS_CAP, "chunk=15 fits EIP-7825 on 0x100");
            assertEq(st15.failedAtCap, 0, "chunk=15 runs under a 2^24 gas limit on 0x100");
        } else {
            assertGt(st15.maxTxGas, EIP7825_TX_GAS_CAP, "chunk=15 exceeds EIP-7825 on P256Soft");
            assertGt(st15.failedAtCap, 0, "chunk=15 fails under a 2^24 gas limit on P256Soft");
        }
    }

    function test_e9_chunked_255_step64() public {
        bool hasPrecompile = _hasP256Precompile();
        uint8[4] memory p256Wa = [KIND_P256_RAW, KIND_P256_WEBAUTHN, KIND_P256_RAW, KIND_P256_WEBAUTHN];
        ChunkStats memory st64 = _measureChunkedReplay(
            "CHUNKED_255_WA_STEP64", ReplayCfg(keccak256("chunk-wa-64"), KIND_P256_RAW, 255, 64, 0, 0), p256Wa
        );
        assertEq(st64.txCount, 4, "chunk=64 tx count");
        if (hasPrecompile) {
            assertLe(st64.maxTxGas, EIP7825_TX_GAS_CAP, "chunk=64 fits EIP-7825 on 0x100");
            assertEq(st64.failedAtCap, 0, "chunk=64 runs under a 2^24 gas limit on 0x100");
        } else {
            assertGt(st64.maxTxGas, EIP7825_TX_GAS_CAP, "chunk=64 exceeds EIP-7825 on P256Soft");
            assertGt(st64.failedAtCap, 0, "chunk=64 fails under a 2^24 gas limit on P256Soft");
        }
    }

    /// @notice The longest rotation block: n = 4, both voters and the new key WebAuthn, every signature at AD_LEN_MAX
    /// and CF_LEN_MAX, is exactly CHANGE_BODY_MAX bytes; the shortest envelope follows the same layout.
    function test_e9_webauthn_change_body_max_block() public pure {
        uint8[4] memory kinds = [KIND_P256_WEBAUTHN, KIND_P256_WEBAUTHN, KIND_P256_WEBAUTHN, KIND_P256_WEBAUTHN];
        bytes32 seed = keccak256("wa-change-body-max");
        Acct memory sim = CurveModel.build(CurveModel.defaultSpec(seed, 4, kinds), IMPL);
        assertEq(_webAuthnBlockLen(AD_LEN_MAX, CF_LEN_MAX), CHANGE_BODY_MAX, "layout of the longest block");

        (EUpdate memory blk,) = _stepBlock(sim, _maxEnvelope(seed, 1, 1), 0);
        assertEq(uint256(blk.newKind), uint256(KIND_P256_WEBAUTHN), "rotation to a WebAuthn key");
        assertEq(GlauxEncoder.updateBlock(blk).length, CHANGE_BODY_MAX, "longest WebAuthn REPLACE block");

        (blk,) = _stepBlock(sim, ReplayCfg(seed, KIND_P256_WEBAUTHN, 1, 1, AD_LEN_MIN, 0), 0);
        uint256 shortest = _webAuthnBlockLen(AD_LEN_MIN, 0);
        assertEq(GlauxEncoder.updateBlock(blk).length, shortest, "shortest WebAuthn REPLACE block");
    }

    /// @notice Single-transaction replay of rotations to WebAuthn keys in blocks of CHANGE_BODY_MAX bytes. k = 1 and
    /// k = 8 run under the cap on both backends; k = 16 only on 0x100; at k = 72 the EIP-7623 floor of the calldata
    /// alone exceeds the cap.
    function test_e9_curve_webauthn_change_body_max() public {
        bool hasPrecompile = _hasP256Precompile();
        uint8[4] memory kinds = [KIND_P256_WEBAUTHN, KIND_P256_WEBAUTHN, KIND_P256_WEBAUTHN, KIND_P256_WEBAUTHN];
        uint256[4] memory ks = [uint256(1), 8, 16, 72];
        for (uint256 i = 0; i < ks.length; i++) {
            ReplayCfg memory cfg = _maxEnvelope(keccak256(abi.encode("wa-max", i)), ks[i], ks[i]);
            ReplayMetrics memory m = _measureReplay("WEBAUTHN_CHANGE_BODY_MAX", cfg, kinds);
            assertGt(m.bc.totalBytes, ks[i] * CHANGE_BODY_MAX, "blocks at CHANGE_BODY_MAX");
            if (ks[i] <= 8 || (ks[i] == 16 && hasPrecompile)) {
                _assertFitsCap(m, "max WebAuthn envelope fits EIP-7825");
                assertLe(m.requiredTxGasLimit, EIP7825_TX_GAS_CAP, "max WebAuthn requiredTxGasLimit fits EIP-7825");
            }
            if (ks[i] == 16 && !hasPrecompile) _assertExceedsCap(m, "max WebAuthn k=16 exceeds EIP-7825 on P256Soft");
            if (ks[i] == 72) {
                assertGt(m.bc.eip7623Floor, EIP7825_TX_GAS_CAP, "max WebAuthn k=72 EIP-7623 floor exceeds EIP-7825");
                _assertExceedsCap(m, "max WebAuthn k=72 exceeds EIP-7825");
            }
        }
    }

    /// @notice 24 rotations to WebAuthn keys in blocks of CHANGE_BODY_MAX bytes, 8 per transaction: every transaction
    /// runs under the cap and its requiredTxGasLimit fits it, on both backends.
    function test_e9_chunked_webauthn_change_body_max_step8() public {
        uint8[4] memory kinds = [KIND_P256_WEBAUTHN, KIND_P256_WEBAUTHN, KIND_P256_WEBAUTHN, KIND_P256_WEBAUTHN];
        ReplayCfg memory cfg = _maxEnvelope(keccak256("chunk-wa-max-8"), 24, 8);
        ChunkStats memory st = _measureChunkedReplay("CHUNKED_24_WA_MAX_STEP8", cfg, kinds);
        assertEq(st.txCount, 3, "max WebAuthn chunk=8 tx count");
        assertGt(st.sumBytes, 24 * CHANGE_BODY_MAX, "blocks at CHANGE_BODY_MAX");
        assertLe(st.maxTxGas, EIP7825_TX_GAS_CAP, "max WebAuthn chunk=8 fits EIP-7825");
        assertEq(st.failedAtCap, 0, "max WebAuthn chunk=8 runs under a 2^24 gas limit");
        assertLe(st.maxRequired, EIP7825_TX_GAS_CAP, "max WebAuthn chunk=8 requiredTxGasLimit fits EIP-7825");
    }

    /// @notice The arithmetic of requiredTxGasLimit: each hop is the least EIP-150 input plus the checks reserve, the
    /// signed call guard is that of GlauxAccount for the budget of CurveOps.oneCall, the intrinsic gas enters once,
    /// and the EIP-7623 floor binds when it is higher.
    function test_e9_requiredTxGasLimit_chain() public pure {
        uint256[5] memory children = [uint256(1), 63, 64, 1_000_000, EIP7825_TX_GAS_CAP];
        for (uint256 i = 0; i < children.length; i++) {
            uint256 x = _hopGas(children[i]) - CHECKS_RESERVE;
            assertGe(x - x / 64, children[i], "hop input leaves less than the callee needs");
            assertLt((x - 1) - (x - 1) / 64, children[i], "hop input is not the least");
        }
        assertEq(_signedCallGuard(), 39_456 + 1_000_000 + 15_873, "signed call guard");

        ByteCounts memory bc = ByteCounts({
            totalBytes: 1_000, zeroBytes: 100, nonzeroBytes: 900, eip7623Floor: 21_000 + 10 * 100 + 40 * 900
        });
        uint256 exec = 2_000_000;
        uint256 chained = exec;
        for (uint256 i = 0; i < CALL_CHAIN_DEPTH; i++) {
            chained = chained + (chained - 1) / 63 + CHECKS_RESERVE;
        }
        uint256 bare = _requiredTxGasLimit(exec, bc, false);
        assertEq(bare, chained + _intrinsicGas(bc), "five hops over the execution gas, intrinsic once");
        assertGe(_requiredTxGasLimit(exec, bc, true), bare + _signedCallGuard(), "signed call guard enters the chain");

        bc.eip7623Floor = 100_000_000;
        assertEq(_requiredTxGasLimit(exec, bc, false), 100_000_000, "EIP-7623 floor binds");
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
