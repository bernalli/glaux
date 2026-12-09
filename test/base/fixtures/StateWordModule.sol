// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @dev The plan of one StateWordModule. Every field becomes an immutable (the two byte strings live in the runtime
/// of data contracts), so each plan has its own code hash.
struct StateWordPlan {
    /// When `quiet` is set and the first four bytes of the calldata equal `quietSelector`, the module runs a second,
    /// short behaviour instead of the plan below: if `quietXor` is non-zero it stores state ^ quietXor, then it
    /// returns `quietOut`. No log, no call. With `quietXor` zero it is legal under STATICCALL.
    bool quiet;
    bytes4 quietSelector;
    uint256 quietXor;
    bytes quietOut;
    /// Emit Reached. Must be false when the module runs under STATICCALL.
    bool log;
    /// Non-zero: first SSTORE(STATE_SLOT, entry ^ tempXor), a temporary change of the state word.
    uint256 tempXor;
    /// SSTORE(sideSlot, sideValue) in the account's storage.
    bool side;
    uint256 sideSlot;
    uint256 sideValue;
    /// Non-zero: send `pay` wei to msg.sender with empty calldata (the prefund of an ERC-4337 validation).
    uint256 pay;
    /// Non-zero: CALL `callTarget` with `callData` and value 0. A failure is ignored unless `relay` is set.
    address callTarget;
    bytes callData;
    /// The output of that CALL replaces `out`; a failure of that CALL reverts with its data.
    bool relay;
    /// abi.encode(success, returndata) of that CALL replaces `out`; a failure does not revert. Wins over `relay`.
    bool capture;
    /// Last, SSTORE(STATE_SLOT, ((entry & finalAnd) ^ finalXor) + finalAdd), `entry` being the word read at entry and
    /// the addition taken modulo 2^256. A non-zero `finalAdd` advances the nonce instead of toggling it.
    bool writeFinal;
    uint256 finalAnd;
    uint256 finalXor;
    uint256 finalAdd;
    /// REVERT with the output instead of RETURN.
    bool exitRevert;
    bytes out;
}

/// @notice Test module reached by DELEGATECALL from an account: it rewrites the account's state word according to a
/// fixed plan and returns or reverts with fixed bytes.
/// @dev Under DELEGATECALL every SLOAD, SSTORE and LOG acts on the account, so the configuration lives in code only.
/// The fallback is payable: a DELEGATECALL keeps the value of the frame that entered the account. Zero selectors.
contract StateWordModule {
    uint256 private constant STATE_SLOT = uint256(keccak256("glaux.account.state")) - 1;

    event Reached(bytes32 calldataHash, address caller, uint256 value, uint256 stateAtEntry);

    error PayFailed();

    bool private immutable QUIET;
    bytes4 private immutable QUIET_SELECTOR;
    uint256 private immutable QUIET_XOR;
    address private immutable QUIET_OUT;
    bool private immutable LOG;
    uint256 private immutable TEMP_XOR;
    bool private immutable SIDE;
    uint256 private immutable SIDE_SLOT;
    uint256 private immutable SIDE_VALUE;
    uint256 private immutable PAY;
    address private immutable CALL_TARGET;
    address private immutable CALL_DATA;
    bool private immutable RELAY;
    bool private immutable CAPTURE;
    bool private immutable WRITE_FINAL;
    uint256 private immutable FINAL_AND;
    uint256 private immutable FINAL_XOR;
    uint256 private immutable FINAL_ADD;
    bool private immutable EXIT_REVERT;
    address private immutable OUT;

    constructor(StateWordPlan memory p) {
        QUIET = p.quiet;
        QUIET_SELECTOR = p.quietSelector;
        QUIET_XOR = p.quietXor;
        QUIET_OUT = address(new StateWordBlob(p.quietOut));
        LOG = p.log;
        TEMP_XOR = p.tempXor;
        SIDE = p.side;
        SIDE_SLOT = p.sideSlot;
        SIDE_VALUE = p.sideValue;
        PAY = p.pay;
        CALL_TARGET = p.callTarget;
        CALL_DATA = address(new StateWordBlob(p.callData));
        RELAY = p.relay;
        CAPTURE = p.capture;
        WRITE_FINAL = p.writeFinal;
        FINAL_AND = p.finalAnd;
        FINAL_XOR = p.finalXor;
        FINAL_ADD = p.finalAdd;
        EXIT_REVERT = p.exitRevert;
        OUT = address(new StateWordBlob(p.out));
    }

    fallback(bytes calldata input) external payable returns (bytes memory output) {
        uint256 slot = STATE_SLOT;
        uint256 entry;
        assembly ("memory-safe") {
            entry := sload(slot)
        }
        if (QUIET && input.length >= 4 && bytes4(input[:4]) == QUIET_SELECTOR) {
            uint256 quietWord = entry ^ QUIET_XOR;
            if (quietWord != entry) {
                assembly ("memory-safe") {
                    sstore(slot, quietWord)
                }
            }
            return _read(QUIET_OUT);
        }
        if (LOG) emit Reached(keccak256(input), msg.sender, msg.value, entry);

        uint256 word = entry ^ TEMP_XOR;
        if (word != entry) {
            assembly ("memory-safe") {
                sstore(slot, word)
            }
        }
        if (SIDE) {
            uint256 sideSlot = SIDE_SLOT;
            uint256 sideValue = SIDE_VALUE;
            assembly ("memory-safe") {
                sstore(sideSlot, sideValue)
            }
        }
        if (PAY != 0) {
            (bool paid,) = msg.sender.call{value: PAY}("");
            if (!paid) revert PayFailed();
        }

        output = _read(OUT);
        if (CALL_TARGET != address(0)) {
            (bool ok, bytes memory ret) = CALL_TARGET.call(_read(CALL_DATA));
            if (CAPTURE) {
                output = abi.encode(ok, ret);
            } else if (RELAY) {
                if (!ok) _revert(ret);
                output = ret;
            }
        }

        if (WRITE_FINAL) {
            unchecked {
                word = ((entry & FINAL_AND) ^ FINAL_XOR) + FINAL_ADD;
            }
            assembly ("memory-safe") {
                sstore(slot, word)
            }
        }
        if (EXIT_REVERT) _revert(output);
    }

    function _revert(bytes memory data) private pure {
        assembly ("memory-safe") {
            revert(add(data, 32), mload(data))
        }
    }

    /// @dev The blob runtime is 0x00 followed by the data.
    function _read(address blob) private view returns (bytes memory data) {
        uint256 len = blob.code.length - 1;
        data = new bytes(len);
        assembly ("memory-safe") {
            extcodecopy(blob, add(data, 32), 1, len)
        }
    }
}

/// @notice Data contract that holds a byte string of a StateWordModule in its runtime.
/// @dev The runtime is 0x00 followed by the data: the leading STOP makes a call to it a no-op and keeps a payload
/// that starts with 0xEF deployable.
contract StateWordBlob {
    constructor(bytes memory data) {
        bytes memory runtime = abi.encodePacked(bytes1(0x00), data);
        assembly ("memory-safe") {
            return(add(runtime, 32), mload(runtime))
        }
    }
}
