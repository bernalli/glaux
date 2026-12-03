// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {IVerifyProbeHarness} from "./IVerifyProbeHarness.sol";
import {GlauxVerify} from "../../src/lib/GlauxVerify.sol";

/// @notice Diagnostic forwarder for GlauxVerify. Each entry point makes exactly one internal library
/// call and observes free memory around it in the same EVM frame, so a library that lowers the free
/// memory pointer, dirties the zero slot or overwrites live allocations shows up in the report.
/// @dev The normative forwarder is VerifyHarness; this contract only adds observations. It never
/// duplicates a library guard, never catches a library failure and never substitutes a verdict.
contract VerifyProbeHarness is IVerifyProbeHarness {
    /// @dev Byte i of the canary is i XOR CANARY_MASK; byte i of the fresh allocation is i XOR FRESH_MASK.
    uint256 private constant CANARY_LENGTH = 64;
    uint8 private constant CANARY_MASK = 0x5a;
    uint256 private constant FRESH_LENGTH = 65;
    uint8 private constant FRESH_MASK = 0xa5;

    /// @dev A diagnostic range that does not fit its backing buffer is a malformed harness envelope,
    /// not a library input, so it reverts instead of producing a report.
    error RangeOutsideBuffer(uint256 start, uint256 length, uint256 bufferLength);

    address private immutable soft;

    constructor(address soft_) {
        soft = soft_;
    }

    /// @dev The surroundings bytes are hostile calldata that the scalar verifier must never depend on.
    function p256(Curve calldata c, bytes calldata) external view returns (Report memory q) {
        _forwardP256(q, c.d, c.r, c.s, c.x, c.y);
    }

    /// @dev The surroundings bytes are hostile calldata that the scalar verifier must never depend on.
    function secp256k1(K1 calldata c, bytes calldata) external view returns (Report memory q) {
        _forwardSecp256k1(q, c.d, c.r, c.vs, c.signer);
    }

    /// @dev The key range is diagnostic metadata on this path: it is validated like every range, but
    /// its contents never replace c.x or c.y.
    function webauthn(Curve calldata c, Slices calldata slices) external view returns (Report memory q) {
        _view(slices.buffer, slices.key);
        _forwardWebauthn(
            q,
            c.d,
            _view(slices.buffer, slices.authenticatorData),
            _view(slices.buffer, slices.fields),
            c.r,
            c.s,
            c.x,
            c.y
        );
    }

    /// @dev Kind 4 hashes with address(this), which is this diagnostic harness: no external self-call.
    function verify(uint8 kind, Slices calldata slices, bytes32 r, bytes32 s, bytes32 d)
        external
        view
        returns (Report memory q)
    {
        _forwardVerify(
            q,
            kind,
            _view(slices.buffer, slices.key),
            _view(slices.buffer, slices.authenticatorData),
            _view(slices.buffer, slices.fields),
            r,
            s,
            d
        );
    }

    // The four forwarders below share one shape: canary, beforePtr, the library call, then the
    // post-call snapshot with no allocation in between. Each takes its arguments already prepared,
    // so nothing between the beforePtr sample and the call touches memory, and each keeps only its
    // own call's operands on the stack, which keeps the legacy pipeline within its stack limit.
    // Allocation order of step 1: the Report is the return variable, allocated on function entry,
    // and the calldata views allocate nothing, so the canary is the last allocation of the frame
    // before beforePtr. canaryEnd measures that adjacency instead of assuming it.

    function _forwardP256(Report memory q, bytes32 d, bytes32 r, bytes32 s, bytes32 x, bytes32 y) private view {
        bytes memory canary = _canary(q);
        q.beforePtr = _freePointer();
        q.verdict = GlauxVerify.p256(d, r, s, x, y, soft);
        _snapshot(q);
        _finish(q, canary);
    }

    function _forwardSecp256k1(Report memory q, bytes32 d, bytes32 r, bytes32 vs, address signer) private view {
        bytes memory canary = _canary(q);
        q.beforePtr = _freePointer();
        q.verdict = GlauxVerify.secp256k1(d, r, vs, signer);
        _snapshot(q);
        _finish(q, canary);
    }

    function _forwardWebauthn(
        Report memory q,
        bytes32 d,
        bytes calldata authenticatorData,
        bytes calldata fields,
        bytes32 r,
        bytes32 s,
        bytes32 x,
        bytes32 y
    ) private view {
        bytes memory canary = _canary(q);
        q.beforePtr = _freePointer();
        q.verdict = GlauxVerify.webauthn(d, authenticatorData, fields, r, s, x, y, soft);
        _snapshot(q);
        _finish(q, canary);
    }

    function _forwardVerify(
        Report memory q,
        uint8 kind,
        bytes calldata key,
        bytes calldata authenticatorData,
        bytes calldata fields,
        bytes32 r,
        bytes32 s,
        bytes32 d
    ) private view {
        bytes memory canary = _canary(q);
        q.beforePtr = _freePointer();
        q.verdict = GlauxVerify.verify(kind, key, authenticatorData, fields, r, s, d, soft);
        _snapshot(q);
        _finish(q, canary);
    }

    /// @dev Calldata view over exactly [start, start + length) of the buffer. The order check comes
    /// before the subtraction so the second comparison cannot underflow; the slice is a view, never
    /// a copy, so the library sees the buffer bytes in place, without padding or alignment.
    function _view(bytes calldata buffer, Range calldata range) private pure returns (bytes calldata) {
        uint256 start = range.start;
        uint256 length = range.length;
        if (start > buffer.length || length > buffer.length - start) {
            revert RangeOutsideBuffer(start, length, buffer.length);
        }
        return buffer[start:start + length];
    }

    /// @dev Step 1: a live allocation made before the call, whose contents must survive it. It is the
    /// last allocation before beforePtr, so a library that writes even one byte below its entry pointer
    /// lands in the canary. canaryEnd is read from the canary as initialized (length-word address + 32
    /// + stored length), not computed from CANARY_LENGTH, so any allocation slipped in between the
    /// canary and the beforePtr sample shows up as canaryEnd != beforePtr. Hashing the canary only
    /// reads memory and the stores into the report allocate nothing, so neither moves the pointer.
    function _canary(Report memory q) private pure returns (bytes memory canary) {
        canary = new bytes(CANARY_LENGTH);
        for (uint256 i; i < CANARY_LENGTH; ++i) {
            // casting to 'uint8' is safe because i < CANARY_LENGTH < 256
            // forge-lint: disable-next-line(unsafe-typecast)
            canary[i] = bytes1(uint8(i) ^ CANARY_MASK);
        }
        q.canaryBefore = keccak256(canary);
        uint256 canaryEnd;
        assembly ("memory-safe") {
            canaryEnd := add(add(canary, 0x20), mload(canary))
        }
        q.canaryEnd = canaryEnd;
    }

    /// @dev Step 3: called right after the library returns. It only reads memory and writes into the
    /// report allocated before the call, so the pointer and the zero slot are seen as the library left
    /// them, without repair or alignment.
    function _snapshot(Report memory q) private pure {
        uint256 afterPtr;
        bytes32 zeroSlot;
        assembly ("memory-safe") {
            afterPtr := mload(0x40)
            zeroSlot := mload(0x60)
        }
        q.afterPtr = afterPtr;
        q.zeroSlot = zeroSlot;
    }

    /// @dev Steps 4 and 5: an ordinary allocation from the pointer the library left, then the canary
    /// is hashed again only after the fresh bytes are written, so an overlap between them is visible.
    function _finish(Report memory q, bytes memory canary) private pure {
        bytes memory fresh = new bytes(FRESH_LENGTH);
        uint256 allocationPtr;
        uint256 afterAllocationPtr;
        assembly ("memory-safe") {
            allocationPtr := fresh
            afterAllocationPtr := mload(0x40)
        }
        q.allocationPtr = allocationPtr;
        q.afterAllocationPtr = afterAllocationPtr;
        for (uint256 i; i < FRESH_LENGTH; ++i) {
            // casting to 'uint8' is safe because i < FRESH_LENGTH < 256
            // forge-lint: disable-next-line(unsafe-typecast)
            fresh[i] = bytes1(uint8(i) ^ FRESH_MASK);
        }
        q.allocationHash = keccak256(fresh);
        q.canaryAfter = keccak256(canary);
    }

    function _freePointer() private pure returns (uint256 p) {
        assembly ("memory-safe") {
            p := mload(0x40)
        }
    }
}
