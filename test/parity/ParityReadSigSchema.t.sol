// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ParitySig} from "./ParitySig.sol";
import {ParityJson} from "./ParityJson.sol";

/// @notice Schema properties of the signature adapter, independently of signature validity.
/// @dev Duplicate JSON keys and document framing are qualified by the strict Python gate before Solidity runs.
contract ParityReadSigSchema is ParitySig {
    function setUp() public {
        assertLe(address(this).code.length, 24576, "schema runner exceeds EIP-170");
        reader = ParityJson(deployCode("ParityJson.sol:ParityJson"));
        assertLe(address(reader).code.length, 24576, "reader exceeds EIP-170");
    }

    function parse(string memory v) external view returns (bytes32) {
        return keccak256(abi.encode(_sigInput(v)));
    }

    function _members(bool signature) internal view returns (string[5] memory keys, string[5] memory values) {
        string memory zero = _q(reader.hexBytes(new bytes(32)));
        if (signature) {
            keys = ["kind", "word0", "word1", "authenticatorData", "clientDataFields"];
            values = ['"0x1"', zero, zero, '"0x"', '"0x"'];
        } else {
            keys = ["kind", "key", "digest", "sig", "account"];
            (string[5] memory sk, string[5] memory sv) = _members(true);
            values = [
                '"0x1"',
                _q(reader.hexBytes(new bytes(64))),
                zero,
                _object(sk, sv, 5, false),
                '"0x1111111111111111111111111111111111111111"'
            ];
        }
    }

    function _object(string[5] memory keys, string[5] memory values, uint256 omit, bool reverse)
        internal
        pure
        returns (string memory out)
    {
        out = "{";
        bool comma;
        for (uint256 j; j < 5; ++j) {
            uint256 i = reverse ? 4 - j : j;
            if (i == omit) continue;
            out = string.concat(out, comma ? "," : "", '"', keys[i], '":', values[i]);
            comma = true;
        }
        return string.concat(out, "}");
    }

    function _vector(bool signature, string memory object) internal view returns (string memory) {
        if (signature) {
            (string[5] memory keys, string[5] memory values) = _members(false);
            values[3] = object;
            object = _object(keys, values, 5, false);
        }
        return string.concat('{"pre":', object, "}");
    }

    function _reject(string memory v) internal view {
        (bool ok,) = address(this).staticcall(abi.encodeCall(this.parse, (v)));
        assertFalse(ok, "malformed signature vector accepted");
    }

    function testFuzz_sigSchema_missingAndExtraKeys(bool signature, uint8 field) public view {
        (string[5] memory keys, string[5] memory values) = _members(signature);
        this.parse(_vector(signature, _object(keys, values, 5, false)));
        uint256 i = field % 5;
        _reject(_vector(signature, _object(keys, values, i, false)));
        string memory object = _object(keys, values, 5, false);
        _reject(_vector(signature, string.concat(reader.slice(object, 0, bytes(object).length - 1), ',"extra":false}')));
    }

    function testFuzz_sigSchema_wrongTypes(bool signature, uint8 field, uint8 typeSeed) public view {
        (string[5] memory keys, string[5] memory values) = _members(signature);
        this.parse(_vector(signature, _object(keys, values, 5, false)));
        string[5] memory wrong = ["null", "true", "1", "[]", "{}"];
        values[field % 5] = wrong[typeSeed % 5];
        _reject(_vector(signature, _object(keys, values, 5, false)));
    }

    function testFuzz_sigSchema_fixedBytesRejectEveryWrongLength(uint8 field, uint8 lengthSeed) public view {
        uint256 i = field % 5;
        bool signature = i < 2;
        (string[5] memory keys, string[5] memory values) = _members(signature);
        uint256 index = signature ? i + 1 : (i == 2 ? 1 : (i == 3 ? 2 : 4));
        uint256 width = i == 2 ? 64 : (i == 4 ? 20 : 32);
        uint256 length = lengthSeed;
        if (length == width) ++length;
        values[index] = _q(reader.hexBytes(new bytes(length)));
        _reject(_vector(signature, _object(keys, values, 5, false)));
    }

    function testFuzz_sigSchema_kindRangeAndAgreement(uint16 invalid) public view {
        (string[5] memory keys, string[5] memory values) = _members(true);
        // Any different kind, including values that do not fit uint8, must fail before execution.
        uint256 other = invalid;
        if (other == 1) other = 0;
        values[0] = _q(reader.hexUint(other));
        _reject(_vector(true, _object(keys, values, 5, false)));
        (keys, values) = _members(false);
        values[0] = _q(reader.hexUint(other));
        _reject(_vector(false, _object(keys, values, 5, false)));
    }

    function testFuzz_sigSchema_agreeingKindOutOfRange(uint16 invalid) public view {
        // Both kinds agree and the key has the width read for that kind (64 bytes up to kind 2, 20 above): a
        // kind that fits uint8 can be rejected only by the range rule.
        uint256 kind = invalid;
        if (kind >= 1 && kind <= 4) kind += 4;
        (string[5] memory sk, string[5] memory sv) = _members(true);
        sv[0] = _q(reader.hexUint(kind));
        (string[5] memory keys, string[5] memory values) = _members(false);
        values[0] = sv[0];
        values[1] = _q(reader.hexBytes(new bytes(kind <= 2 ? 64 : 20)));
        values[3] = _object(sk, sv, 5, false);
        _reject(string.concat('{"pre":', _object(keys, values, 5, false), "}"));
    }

    /// @dev The lower bound, deterministically: kind 0 agrees on both sides and carries a 64-byte key.
    function test_sigSchema_agreeingKindZero() public view {
        testFuzz_sigSchema_agreeingKindOutOfRange(0);
    }

    function testFuzz_sigSchema_nonWebAuthnExtras(uint8 field, bytes memory extra) public view {
        if (extra.length == 0) extra = hex"00";
        (string[5] memory keys, string[5] memory values) = _members(true);
        values[3 + field % 2] = _q(reader.hexBytes(extra));
        _reject(_vector(true, _object(keys, values, 5, false)));
    }

    function testFuzz_sigSchema_objectOrderingDoesNotChangeInput(bool reversePre, bool reverseSig) public view {
        (string[5] memory keys, string[5] memory values) = _members(false);
        bytes32 expected = this.parse(_vector(false, _object(keys, values, 5, false)));
        (string[5] memory sk, string[5] memory sv) = _members(true);
        values[3] = _object(sk, sv, 5, reverseSig);
        assertEq(this.parse(_vector(false, _object(keys, values, 5, reversePre))), expected);
    }
}
