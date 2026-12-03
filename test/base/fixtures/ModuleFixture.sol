// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @notice Module reached by DELEGATECALL from an account.
/// @dev Under DELEGATECALL, SLOAD and SSTORE act on the account's storage, so the whole configuration lives in code:
/// the behaviour, slot and value are immutables, and the revert data sits in the runtime of a ModuleFixtureBlob whose
/// address is an immutable. Every configuration therefore has its own code hash; tests write
/// `address(module).codehash` into MODULE_HASH_SLOT. Deploy with deployCodeTo at a fixed address: the blob is
/// created with CREATE2 from that address, so the same configuration at the same address always gives the same
/// code hash, and a second deployment of it reuses the blob.
/// Behaviour 0 (Echo): return the calldata verbatim, including 0-3 byte calldata.
/// Behaviour 1 (Write): SSTORE `value` at `slot` in the account's storage, return empty.
/// Behaviour 2 (Revert): revert with the configured data verbatim.
/// Zero selectors: only a fallback and no receive.
contract ModuleFixture {
    uint8 private constant BEHAVIOR_ECHO = 0;
    uint8 private constant BEHAVIOR_WRITE = 1;
    uint8 private constant BEHAVIOR_REVERT = 2;

    uint8 private immutable BEHAVIOR;
    uint256 private immutable SLOT;
    uint256 private immutable VALUE;
    address private immutable DATA;

    /// @dev A behaviour outside {0, 1, 2} reverts with empty data, so a misconfigured fixture never deploys.
    constructor(uint8 behavior, uint256 slot, uint256 value, bytes memory revertData) {
        if (behavior > BEHAVIOR_REVERT) revert();
        BEHAVIOR = behavior;
        SLOT = slot;
        VALUE = value;
        DATA = _blob(revertData);
    }

    /// @dev Non-payable, as every fixture function of the model. The account forwards to a module only with value
    /// 0, so a value check on the delegate is never observable from the account.
    fallback(bytes calldata input) external returns (bytes memory output) {
        if (BEHAVIOR == BEHAVIOR_ECHO) return input;
        if (BEHAVIOR == BEHAVIOR_WRITE) {
            uint256 slot = SLOT;
            uint256 value = VALUE;
            assembly ("memory-safe") {
                sstore(slot, value)
            }
            return output;
        }
        address data = DATA;
        assembly ("memory-safe") {
            // The blob runtime is 0x00 followed by the revert data.
            let len := sub(extcodesize(data), 1)
            let ptr := mload(0x40)
            extcodecopy(data, ptr, 1, len)
            revert(ptr, len)
        }
    }

    /// @dev CREATE2 with salt 0 from this address; an existing blob at the predicted address is reused after its
    /// code hash is checked, so a redeployment of the same configuration at the same address does not collide.
    function _blob(bytes memory revertData) private returns (address blob) {
        bytes memory init = abi.encodePacked(type(ModuleFixtureBlob).creationCode, abi.encode(revertData));
        blob = address(
            uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), bytes32(0), keccak256(init)))))
        );
        if (blob.code.length == 0) {
            if (address(new ModuleFixtureBlob{salt: bytes32(0)}(revertData)) != blob) revert();
        }
        if (blob.codehash != keccak256(abi.encodePacked(bytes1(0x00), revertData))) revert();
    }
}

/// @notice Data contract that holds the revert data of a ModuleFixture in its runtime (SSTORE2 style).
/// @dev The runtime is 0x00 followed by the data: the leading STOP makes a call to it a no-op, and it keeps a
/// payload that starts with 0xEF deployable (EIP-3541).
contract ModuleFixtureBlob {
    constructor(bytes memory revertData) {
        bytes memory runtime = abi.encodePacked(bytes1(0x00), revertData);
        assembly ("memory-safe") {
            return(add(runtime, 32), mload(runtime))
        }
    }
}
