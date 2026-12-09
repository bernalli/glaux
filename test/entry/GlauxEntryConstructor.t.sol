// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {GlauxTestBase} from "../base/GlauxTestBase.sol";

/// @dev Answers every call with the bytes stored by set(), or reverts with them once setRevert() was called.
contract InitHashReplyMock {
    bytes private reply;
    bool private reverts;

    function set(bytes calldata r) external {
        reply = r;
    }

    function setRevert() external {
        reverts = true;
    }

    fallback() external payable {
        bytes memory r = reply;
        bool rev = reverts;
        assembly {
            if rev { revert(add(r, 32), mload(r)) }
            return(add(r, 32), mload(r))
        }
    }
}

/// @notice The GlauxEntry constructor accepts an implementation only when a STATICCALL of initHash() on it succeeds
/// with exactly one word equal to the creation hash of the clones of that address (spec §5.1). Every refusal is
/// BadState() and leaves no code at the CREATE address.
contract GlauxEntryConstructorTest is GlauxTestBase {
    string internal constant ENTRY_ARTIFACT = "GlauxEntry.sol:GlauxEntry";

    /// @notice The implementation at IMPL_ADDR is accepted, and the runtime embeds it and the creation hash of its
    /// clones.
    function test_ENTRY_ctor_implementation_accepted() public {
        (address entry, bytes memory err) = _create(IMPL_ADDR);
        assertTrue(entry != address(0), string.concat("refused: ", vm.toString(err)));
        assertGt(_occurrences32(entry.code, bytes32(uint256(uint160(IMPL_ADDR)))), 0, "runtime does not embed IMPL");
        assertGt(_occurrences32(entry.code, initHashOf(IMPL_ADDR)), 0, "runtime does not embed INIT_HASH");
    }

    /// @notice The check is structural, not a code pin: other code that answers the exact creation hash of its own
    /// clones is accepted.
    function test_ENTRY_ctor_foreignCodeWithTheExactWord_accepted() public {
        InitHashReplyMock mock = new InitHashReplyMock();
        mock.set(abi.encode(initHashOf(address(mock))));
        (address entry,) = _create(address(mock));
        assertTrue(entry != address(0), "exact word refused");
    }

    /// @notice An address without code: the STATICCALL succeeds with no return data.
    function test_ENTRY_ctor_codeless_badState() public {
        address codeless = address(uint160(0xBEE1));
        assertEq(codeless.code.length, 0, "precondition: codeless");
        _expectRefused(codeless, "codeless");
    }

    /// @notice The vendored P-256 verifier, a contract with code but without initHash().
    function test_ENTRY_ctor_p256Verifier_badState() public {
        assertGt(P256_SOFT_ADDR.code.length, 0, "precondition: verifier code");
        _expectRefused(P256_SOFT_ADDR, "P-256 verifier");
    }

    /// @notice One word, but not the creation hash of the clones of the answering address.
    function test_ENTRY_ctor_wrongHash_badState() public {
        InitHashReplyMock mock = new InitHashReplyMock();
        mock.set(abi.encode(initHashOf(IMPL_ADDR)));
        _expectRefused(address(mock), "hash of another implementation");
        mock.set(abi.encode(bytes32(0)));
        _expectRefused(address(mock), "zero word");
        mock.set(abi.encode(initHashOf(address(mock)) ^ bytes32(uint256(1))));
        _expectRefused(address(mock), "one bit off");
    }

    /// @notice The exact word with 31 or 33 bytes of return data, or as revert data.
    function test_ENTRY_ctor_wrongLengthOrRevert_badState() public {
        InitHashReplyMock mock = new InitHashReplyMock();
        bytes32 h = initHashOf(address(mock));
        mock.set(_prefix(abi.encode(h), 31));
        _expectRefused(address(mock), "31 bytes");
        mock.set(abi.encodePacked(h, bytes1(0)));
        _expectRefused(address(mock), "33 bytes");
        mock.set(abi.encodePacked(h, h));
        _expectRefused(address(mock), "64 bytes");
        mock.set(abi.encode(h));
        mock.setRevert();
        _expectRefused(address(mock), "revert with the word");
        vm.etch(address(mock), hex"fe");
        _expectRefused(address(mock), "invalid instruction");
    }

    /// @notice The implementation runtime copied to another address answers the creation hash of the clones of
    /// IMPL_ADDR, bound by its INIT_HASH immutable, and is refused there.
    function test_ENTRY_ctor_implementationEtchedElsewhere_badState() public {
        address other = address(uint160(0xA0F1));
        vm.etch(other, IMPL_ADDR.code);
        (bool ok, bytes memory ret) = other.staticcall(abi.encodeWithSelector(SEL_INIT_HASH));
        assertTrue(ok, "precondition: initHash() answers");
        assertEq(ret, abi.encode(initHashOf(IMPL_ADDR)), "precondition: the word binds IMPL_ADDR");
        _expectRefused(other, "implementation etched elsewhere");
    }

    // ------------------------------------------------------------------------------------------------- helpers

    function _expectRefused(address implAddr, string memory label) private {
        (address entry, bytes memory err) = _create(implAddr);
        assertEq(entry, address(0), string.concat(label, ": accepted"));
        assertEq(err, errBadState(), string.concat(label, ": revert data"));
    }

    /// @dev CREATE of GlauxEntry with `implAddr`; on failure, the revert data of the constructor.
    function _create(address implAddr) private returns (address deployed, bytes memory err) {
        bytes memory initcode = abi.encodePacked(vm.getCode(ENTRY_ARTIFACT), abi.encode(implAddr));
        assembly {
            deployed := create(0, add(initcode, 32), mload(initcode))
            if iszero(deployed) {
                err := mload(0x40)
                mstore(err, returndatasize())
                returndatacopy(add(err, 32), 0, returndatasize())
                mstore(0x40, add(add(err, 32), and(add(returndatasize(), 31), not(31))))
            }
        }
    }

    function _prefix(bytes memory b, uint256 len) private pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 k; k < len; ++k) {
            out[k] = b[k];
        }
    }

    /// @dev Occurrences of the 32 bytes of `word` anywhere in `code`.
    function _occurrences32(bytes memory code, bytes32 word) private pure returns (uint256 n) {
        for (uint256 k; k + 32 <= code.length; ++k) {
            bytes32 slice;
            assembly ("memory-safe") {
                slice := mload(add(add(code, 32), k))
            }
            if (slice == word) ++n;
        }
    }
}
