// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {console} from "forge-std/Test.sol";
import {ECall, EUpdate, GlauxEncoder} from "../lib/GlauxEncoder.sol";
import {
    KIND_P256_RAW,
    KIND_P256_WEBAUTHN,
    KIND_SECP256K1_RAW,
    KIND_SECP256K1_EIP712
} from "../../src/lib/GlauxConstants.sol";
import {Acct, ConfigOp, SpendOp, CurveFixture, CurveModel, CurveOps} from "../spend/CurveFixture.sol";

/// @notice Permanent gate on the memory of `glaux.updateAndSpend`: the execution gas of one more rotation must not
/// depend on how many rotations came before it. The cold runtime applies the k blocks in one frame, so any memory
/// that a block allocates and keeps makes the memory-expansion cost, and with it the gas per rotation, grow with k.
/// The gate measures k = 1, 5, 50 and 100 sequential REPLACE blocks followed by one spend, and bounds the growth of
/// the marginal gas per rotation by 3 %.
/// @dev What remains above zero is small and bounded: the checks contract receives at most 7,254 bytes per block,
/// fewer for the last blocks of an operation, and the clone and the account each copy the calldata once. Together
/// they stay below 1 % of one rotation at k = 100.
contract MemoryLinearityGateTest is CurveFixture {
    address internal constant DEST = address(uint160(0xB003));
    /// @dev Empty account, called once to detect `isolate = true`; no measured call touches it.
    address internal constant ISOLATION_PROBE = address(uint160(0xB004));

    /// @dev The marginal gas per rotation at k = 50 and k = 100, in percent of the marginal gas at k = 5, at most.
    uint256 internal constant MARGINAL_LIMIT_PERCENT = 103;

    /// @dev Execution gas of one `updateAndSpend` with 1, 5, 50 and 100 blocks.
    struct Curve {
        uint256 exec1;
        uint256 exec5;
        uint256 exec50;
        uint256 exec100;
    }

    /// @dev Marginal execution gas per rotation over k = 1..5, 5..50 and 50..100.
    struct Marginals {
        uint256 m5;
        uint256 m50;
        uint256 m100;
    }

    // ---------------------------------------------------------------------------------------------- measurement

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

    /// @dev 21,000 + 4 per zero byte + 16 per nonzero byte.
    function _intrinsicGas(bytes memory data) internal pure returns (uint256) {
        uint256 zeros;
        for (uint256 i = 0; i < data.length; i++) {
            if (data[i] == 0) zeros++;
        }
        return 21_000 + 4 * zeros + 16 * (data.length - zeros);
    }

    /// @dev k REPLACE blocks, alternating slots 2 and 3 and signed by slots 0 and 1, then a spend of 1 wei to DEST.
    function _buildPayload(Acct memory liveAcct, bytes32 seed, uint8 newKind, uint256 k)
        internal
        view
        returns (bytes memory)
    {
        Acct memory sim = CurveModel.copy(liveAcct);
        EUpdate[] memory blocks = new EUpdate[](k);
        for (uint256 step = 0; step < k; step++) {
            ConfigOp memory cop = CurveOps.replace(
                sim,
                0,
                1,
                uint8(step % 2 == 0 ? 2 : 3),
                newKind,
                // Slots 0 to 3 hold deriveKey(seed, 0..3): every replacement key is a new one.
                CurveModel.deriveKey(seed, 4 + step),
                keccak256(abi.encode(seed, "salt", step)),
                uint16(step)
            );
            blocks[step] = cop.u;
            sim = cop.next;
        }
        ECall[] memory calls = CurveOps.oneCall(DEST, 1, "");
        SpendOp memory sp = CurveOps.spend(sim, 0, 1, DEFAULT_VALID_UNTIL, calls, 0, block.chainid);
        bytes memory body = GlauxEncoder.spendBody(sp.validUntil, sp.opening, sp.sig0, sp.sig1, sp.calls);
        return GlauxEncoder.opUpdateSpend(blocks, body);
    }

    /// @dev Execution gas of one `updateAndSpend` with k blocks on a new account, without the intrinsic cost: under
    /// isolation the measurement is the transaction gas and the intrinsic cost is subtracted.
    function _execGas(bytes32 seed, uint8[4] memory kinds, uint8 newKind, uint256 k, bool isolated)
        internal
        returns (uint256 execGas)
    {
        Acct memory liveAcct = _createAccount(CurveModel.defaultSpec(seed, 4, kinds));
        vm.deal(liveAcct.addr, 1 ether);
        vm.deal(DEST, 1 ether);
        bytes memory payload = _buildPayload(liveAcct, seed, newKind, k);

        address target = liveAcct.addr;
        bool ok;
        uint256 g0 = gasleft();
        // Issue the CALL directly over `payload` so Solidity does not copy `payload` onto the test harness heap.
        assembly ("memory-safe") {
            ok := call(gas(), target, 0, add(payload, 32), mload(payload), 0, 0)
        }
        execGas = g0 - gasleft();
        assertTrue(ok, "updateAndSpend failed");
        assertEq(_updateNonce(liveAcct.addr), k, "updateNonce after updateAndSpend");
        assertEq(_nonce(liveAcct.addr), 1, "spend nonce after updateAndSpend");
        assertEq(DEST.balance, 1 ether + 1, "recipient balance after updateAndSpend");

        if (isolated) {
            uint256 intrinsic = _intrinsicGas(payload);
            assertGt(execGas, intrinsic, "isolated measurement below the intrinsic cost");
            execGas -= intrinsic;
        }
    }

    function _measure(string memory label, uint8[4] memory kinds, uint8 newKind) internal returns (Curve memory c) {
        bool isolated = _callsAreIsolated();
        // Without isolation the whole test is one transaction: the first operation pays the cold access of every
        // shared contract (implementation, cold runtime, checks contract, curve backend, recipient) and the later
        // ones do not. One discarded operation warms them, so that no measured operation carries that one-off cost.
        _execGas(keccak256(abi.encode(label, "warm-up")), kinds, newKind, 1, isolated);

        c.exec1 = _execGas(keccak256(abi.encode(label, uint256(1))), kinds, newKind, 1, isolated);
        c.exec5 = _execGas(keccak256(abi.encode(label, uint256(5))), kinds, newKind, 5, isolated);
        c.exec50 = _execGas(keccak256(abi.encode(label, uint256(50))), kinds, newKind, 50, isolated);
        c.exec100 = _execGas(keccak256(abi.encode(label, uint256(100))), kinds, newKind, 100, isolated);
    }

    // ----------------------------------------------------------------------------------------------------- gate

    function _marginals(Curve memory c) internal pure returns (Marginals memory m) {
        m.m5 = (c.exec5 - c.exec1) / 4;
        m.m50 = (c.exec50 - c.exec5) / 45;
        m.m100 = (c.exec100 - c.exec50) / 50;
    }

    /// @dev The gate: the marginal gas per rotation at k = 50 and at k = 100 is at most 103 % of the one at k = 5.
    function _isLinear(Marginals memory m) internal pure returns (bool) {
        return m.m50 * 100 <= m.m5 * MARGINAL_LIMIT_PERCENT && m.m100 * 100 <= m.m5 * MARGINAL_LIMIT_PERCENT;
    }

    function _assertLinear(string memory label, Curve memory c) internal pure {
        Marginals memory m = _marginals(c);
        console.log(label);
        console.log("  exec1:", c.exec1, "exec5:", c.exec5);
        console.log("  exec50:", c.exec50, "exec100:", c.exec100);
        console.log("  m5:", m.m5, "m50:", m.m50);
        console.log("  m100:", m.m100);
        assertGt(m.m5, 0, "no marginal gas per rotation at k = 5");
        assertLe(m.m50 * 100, m.m5 * MARGINAL_LIMIT_PERCENT, "marginal gas per rotation grows over 3 % by k = 50");
        assertLe(m.m100 * 100, m.m5 * MARGINAL_LIMIT_PERCENT, "marginal gas per rotation grows over 3 % by k = 100");
    }

    // ---------------------------------------------------------------------------------------------------- tests

    function test_memoryLinearity_secp256k1() public {
        uint8[4] memory kinds = [KIND_SECP256K1_RAW, KIND_SECP256K1_EIP712, KIND_SECP256K1_RAW, KIND_SECP256K1_EIP712];
        _assertLinear("SECP256K1", _measure("SECP256K1", kinds, KIND_SECP256K1_RAW));
    }

    function test_memoryLinearity_p256_raw() public {
        uint8[4] memory kinds = [KIND_P256_RAW, KIND_P256_RAW, KIND_P256_RAW, KIND_P256_RAW];
        _assertLinear("P256_RAW_ONLY", _measure("P256_RAW_ONLY", kinds, KIND_P256_RAW));
    }

    function test_memoryLinearity_p256_webauthn() public {
        uint8[4] memory kinds = [KIND_P256_RAW, KIND_P256_WEBAUTHN, KIND_P256_RAW, KIND_P256_WEBAUTHN];
        _assertLinear("P256_RAW+WEBAUTHN", _measure("P256_RAW+WEBAUTHN", kinds, KIND_P256_RAW));
    }

    /// @notice The gate passes a curve with a constant cost per rotation and refuses the same curve with a memory
    /// that grows by a fixed amount per rotation: gas(k) = fixed + perRotation * k + leak * k^2.
    function test_memoryLinearity_gateRefusesQuadraticCurve() public pure {
        assertTrue(_isLinear(_marginals(_syntheticCurve(0))), "control: a linear curve is refused");
        // Each rotation costs about 800 gas more than the one before it: the growth measured on secp256k1 before the
        // cold runtime released the memory of each block.
        assertFalse(_isLinear(_marginals(_syntheticCurve(400))), "mutant accepted: quadratic memory growth");
        // A leak twenty times smaller is still refused, at k = 100.
        assertFalse(_isLinear(_marginals(_syntheticCurve(20))), "mutant accepted: slow quadratic memory growth");
    }

    function _syntheticCurve(uint256 leak) private pure returns (Curve memory c) {
        c.exec1 = _syntheticGas(1, leak);
        c.exec5 = _syntheticGas(5, leak);
        c.exec50 = _syntheticGas(50, leak);
        c.exec100 = _syntheticGas(100, leak);
    }

    function _syntheticGas(uint256 k, uint256 leak) private pure returns (uint256) {
        return 58_000 + 64_800 * k + leak * k * k;
    }
}
