// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Vm} from "forge-std/Vm.sol";

/// @notice A window on the storage accesses that Forge records: opened before a call, read after it, and never
/// closed by the reader.
/// @dev Forge keeps one record for each call made while a state diff recording is open, and inside each record
/// the storage accesses of that frame. `vm.stopAndReturnStateDiff()` returns every record to the memory of the
/// test. One SLH-DSA verification calls the SHA-256 precompile between one and three thousand times, so a test
/// cannot afford that readout around a delivery on the real verifier. `vm.getStorageAccesses()` returns the
/// storage accesses alone: one entry for each SLOAD and SSTORE, in the order of execution, with the owner of the
/// storage (also under DELEGATECALL), the slot, the value before and after, and whether the frame of the access,
/// or one of its callers, reverted. StorageAccessesCalibration.t.sol pins all of this on the pinned forge,
/// against the state diff of the same recording.
/// A window is the part of that list that follows its mark. `open` starts a recording and takes the mark from the
/// list itself, right after the recording starts: the window is right whether a recording that starts while an
/// earlier one is still open empties the list or goes on from it. The calibration pins which of the two this
/// forge does, and that a state diff read later in the same test does not return the records of an earlier
/// window.
/// `read` resets and stops the recording right after reading the storage accesses, so no later setup or real
/// SLH-DSA verification runs under an open state diff recorder.
/// Storage accesses of the calling test contract itself are not part of a window: the recorder attributes
/// accesses to the frames of recorded calls.
library StorageWindow {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    /// @notice Starts a recording and returns the mark of the window that begins here.
    function open() internal returns (uint256 mark) {
        VM.startStateDiffRecording();
        mark = VM.getStorageAccesses().length;
    }

    /// @notice The storage accesses made since `mark`, one entry for each access, in the order of execution.
    /// @dev Resets the recorder before stopping it so zero records are copied into EVM memory.
    function read(uint256 mark) internal returns (Vm.StorageAccess[] memory window) {
        Vm.StorageAccess[] memory all = VM.getStorageAccesses();
        require(all.length >= mark, "StorageWindow: the list is shorter than its mark");
        window = new Vm.StorageAccess[](all.length - mark);
        for (uint256 i = 0; i < window.length; i++) {
            window[i] = all[mark + i];
        }
        VM.startStateDiffRecording();
        VM.stopAndReturnStateDiff();
    }

    /// @notice Every SSTORE executed in the window, in any storage, also when its frame was undone later.
    function attemptedStores(Vm.StorageAccess[] memory window) internal pure returns (uint256 n) {
        for (uint256 i = 0; i < window.length; i++) {
            if (window[i].isWrite) n++;
        }
    }

    /// @notice The SSTOREs of the window, in any storage, that no revert undid.
    function keptStores(Vm.StorageAccess[] memory window) internal pure returns (uint256 n) {
        for (uint256 i = 0; i < window.length; i++) {
            if (window[i].isWrite && !window[i].reverted) n++;
        }
    }

    /// @notice Every SSTORE executed in the storage of `owner`, also when its frame was undone later.
    function attemptedStoresOf(Vm.StorageAccess[] memory window, address owner) internal pure returns (uint256 n) {
        for (uint256 i = 0; i < window.length; i++) {
            if (window[i].isWrite && window[i].account == owner) n++;
        }
    }

    /// @notice The SSTOREs in the storage of `owner` that no revert undid.
    function keptStoresOf(Vm.StorageAccess[] memory window, address owner) internal pure returns (uint256 n) {
        for (uint256 i = 0; i < window.length; i++) {
            if (window[i].isWrite && !window[i].reverted && window[i].account == owner) n++;
        }
    }

    /// @notice Every SSTORE executed in `slot` of the storage of `owner`, also with the value already held and
    /// also when its frame was undone later.
    function attemptedStoresAt(Vm.StorageAccess[] memory window, address owner, uint256 slot)
        internal
        pure
        returns (uint256 n)
    {
        for (uint256 i = 0; i < window.length; i++) {
            if (window[i].isWrite && window[i].account == owner && uint256(window[i].slot) == slot) n++;
        }
    }

    /// @notice Every access, SLOAD or SSTORE, to `slot` of the storage of `owner`. Zero means that no frame of
    /// the window touched the slot.
    function accessesAt(Vm.StorageAccess[] memory window, address owner, uint256 slot)
        internal
        pure
        returns (uint256 n)
    {
        for (uint256 i = 0; i < window.length; i++) {
            if (window[i].account == owner && uint256(window[i].slot) == slot) n++;
        }
    }

    /// @notice Every access, SLOAD or SSTORE, to the storage of `owner`.
    function accessesOf(Vm.StorageAccess[] memory window, address owner) internal pure returns (uint256 n) {
        for (uint256 i = 0; i < window.length; i++) {
            if (window[i].account == owner) n++;
        }
    }

    /// @notice The owners of the storage accessed in the window, each once, in the order of their first access.
    function owners(Vm.StorageAccess[] memory window) internal pure returns (address[] memory found) {
        address[] memory seen = new address[](window.length);
        uint256 n;
        for (uint256 i = 0; i < window.length; i++) {
            address owner = window[i].account;
            uint256 j;
            while (j < n && seen[j] != owner) j++;
            if (j == n) seen[n++] = owner;
        }
        found = new address[](n);
        for (uint256 i = 0; i < n; i++) {
            found[i] = seen[i];
        }
    }

    /// @notice The stores of the window, in their order.
    function stores(Vm.StorageAccess[] memory window) internal pure returns (Vm.StorageAccess[] memory found) {
        found = new Vm.StorageAccess[](attemptedStores(window));
        uint256 n;
        for (uint256 i = 0; i < window.length; i++) {
            if (window[i].isWrite) found[n++] = window[i];
        }
    }

    /// @notice The stores inside the records of a state diff, record after record, in the order of each record.
    function storesOf(Vm.AccountAccess[] memory records) internal pure returns (Vm.StorageAccess[] memory found) {
        uint256 n;
        for (uint256 i = 0; i < records.length; i++) {
            n += attemptedStores(records[i].storageAccesses);
        }
        found = new Vm.StorageAccess[](n);
        n = 0;
        for (uint256 i = 0; i < records.length; i++) {
            Vm.StorageAccess[] memory inside = records[i].storageAccesses;
            for (uint256 j = 0; j < inside.length; j++) {
                if (inside[j].isWrite) found[n++] = inside[j];
            }
        }
    }

    /// @notice Whether two lists hold the same entries in the same order: owner, slot, read or store, value
    /// before, value after and undone, for each entry.
    function same(Vm.StorageAccess[] memory a, Vm.StorageAccess[] memory b) internal pure returns (bool) {
        if (a.length != b.length) return false;
        for (uint256 i = 0; i < a.length; i++) {
            if (keccak256(abi.encode(a[i])) != keccak256(abi.encode(b[i]))) return false;
        }
        return true;
    }
}

/// @notice The storage opcodes of a deployed code, for the fixtures that a test uses as a positive control of a
/// store list: an optimizer that drops or merges their stores would leave the control without its stores.
library StorageOpcodes {
    uint8 private constant SLOAD = 0x54;
    uint8 private constant SSTORE = 0x55;
    uint8 private constant PUSH1 = 0x60;
    uint8 private constant PUSH32 = 0x7f;

    /// @notice The SLOAD and SSTORE opcodes of `code`, swept from the first byte to the last one; the data of
    /// PUSH1 to PUSH32 and any trailing solc CBOR metadata are skipped.
    /// @dev A count is the number of opcodes in the code, not of accesses in a run: an opcode in a loop, or in a
    /// function called twice, runs more than once.
    function count(bytes memory code) internal pure returns (uint256 sloads, uint256 sstores) {
        uint256 end = _codeEnd(code);
        for (uint256 i = 0; i < end; i++) {
            uint8 op = uint8(code[i]);
            if (op == SLOAD) sloads++;
            if (op == SSTORE) sstores++;
            if (op >= PUSH1 && op <= PUSH32) i += op - PUSH1 + 1;
        }
    }

    /// @dev Strips a trailing solc CBOR metadata block (map header 0xa1..0xa3 with key ipfs/bzzr/bzzr0/solc and a
    /// 2-byte big-endian length trailer) when present.
    function _codeEnd(bytes memory code) private pure returns (uint256 end) {
        end = code.length;
        if (end < 12) return end;
        uint256 metaLen = (uint256(uint8(code[end - 2])) << 8) | uint256(uint8(code[end - 1]));
        if (metaLen < 10 || metaLen + 2 > end) return end;
        uint256 start = end - 2 - metaLen;
        bytes1 head = code[start];
        if (head != 0xa1 && head != 0xa2 && head != 0xa3) return end;
        if (code[start + 1] == 0x64) {
            bytes4 key = bytes4(
                (uint32(uint8(code[start + 2])) << 24) | (uint32(uint8(code[start + 3])) << 16)
                    | (uint32(uint8(code[start + 4])) << 8) | uint32(uint8(code[start + 5]))
            );
            if (key == bytes4("ipfs") || key == bytes4("bzzr") || key == bytes4("solc")) return start;
        }
        if (code[start + 1] == 0x65) {
            bytes5 key5 = bytes5(
                (uint40(uint8(code[start + 2])) << 32) | (uint40(uint8(code[start + 3])) << 24)
                    | (uint40(uint8(code[start + 4])) << 16) | (uint40(uint8(code[start + 5])) << 8)
                    | uint40(uint8(code[start + 6]))
            );
            if (key5 == bytes5("bzzr0")) return start;
        }
    }
}
