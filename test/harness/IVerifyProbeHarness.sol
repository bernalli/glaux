// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @notice Diagnostic surface only; the normative forwarding harness remains unchanged.
interface IVerifyProbeHarness {
    struct Range {
        uint256 start;
        uint256 length;
    }

    /// @dev Each range is relative to buffer.offset, independently bounded by buffer.length.
    /// The harness passes calldata views, never copies or pads the slices before verification.
    struct Slices {
        bytes buffer;
        Range key;
        Range authenticatorData;
        Range fields;
    }

    struct Curve {
        bytes32 d;
        bytes32 r;
        bytes32 s;
        bytes32 x;
        bytes32 y;
    }

    struct K1 {
        bytes32 d;
        bytes32 r;
        bytes32 vs;
        address signer;
    }

    /// @dev All observations belong to the frame executing the internal library call.
    /// Allocate this report, then a 64-byte canary (byte i = i XOR 0x5a) as the LAST allocation
    /// before sampling beforePtr; the measured canaryEnd must equal beforePtr.
    /// Snapshot afterPtr and zeroSlot immediately on return, before any further allocation.
    /// Do not repair/align the pointer or zero slot. Then allocate new bytes(65), fill byte i with
    /// i XOR 0xa5, and record its length-word address, the resulting pointer and keccak256(payload).
    /// Hash the canary before the call and again AFTER filling the fresh allocation.
    /// Valid: beforePtr >= 0x80, afterPtr >= beforePtr, zeroSlot == 0; alignment is NOT required.
    /// allocationPtr == afterPtr; afterAllocationPtr >= allocationPtr + 128 without overflow.
    /// Canary length/content must survive; fresh length/content must equal the prescribed 65 bytes.
    struct Report {
        bool verdict;
        uint256 beforePtr;
        uint256 afterPtr;
        uint256 allocationPtr;
        uint256 afterAllocationPtr;
        bytes32 canaryBefore;
        bytes32 canaryAfter;
        bytes32 allocationHash;
        bytes32 zeroSlot;
        /// @dev Exclusive end of the canary data: its length-word address + 32 + its length,
        /// measured after canary initialization and before sampling beforePtr, in the call frame.
        uint256 canaryEnd;
    }

    /// @dev Constructor of VerifyProbeHarness: constructor(address soft_), immutable backend.
    /// Scalar entry points receive no library slices. surroundings is hostile, unused calldata.
    function p256(Curve calldata c, bytes calldata surroundings) external view returns (Report memory);
    function secp256k1(K1 calldata c, bytes calldata surroundings) external view returns (Report memory);
    function webauthn(Curve calldata c, Slices calldata slices) external view returns (Report memory);
    function verify(uint8 kind, Slices calldata slices, bytes32 r, bytes32 s, bytes32 d)
        external
        view
        returns (Report memory);

    /// @dev Reserved for the qualification overlay, NEVER an accepted library verdict.
    /// Independent entry bounds must guard every logical calldata read, even discarded reads.
    /// Logical widths, copies, slices and helper accesses require a complete Solidity/Yul AST inventory.
    /// Ordinary verdict comparisons alone do not establish absence of out-of-slice reads.
    error QualificationReadPastLimit(uint256 readSite);
}
