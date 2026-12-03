// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ParityContext} from "./ParityContext.sol";
import {IVerifyHarness} from "../harness/IVerifyHarness.sol";
// Keep the harness artifact reachable in filtered parity builds. The software backend has its own compiler pragma.
import {VerifyHarness} from "../harness/VerifyHarness.sol";

/// @dev Signature vector execution, shared by the read and write engines.
abstract contract ParitySig is ParityContext {
    struct SigInput {
        uint8 kind;
        bytes key;
        bytes authenticatorData;
        bytes fields;
        bytes32 r;
        bytes32 s;
        bytes32 digest;
        address account;
    }

    function _sigInput(string memory v) internal view returns (SigInput memory x) {
        reader.requireKeys(v, ".pre", "kind,key,digest,sig,account");
        reader.requireKeys(v, ".pre.sig", "kind,word0,word1,authenticatorData,clientDataFields");
        x.kind = uint8(reader.readUint(v, ".pre.kind", 8));
        require(x.kind >= 1 && x.kind <= 4, "sig: unknown kind");
        require(reader.readUint(v, ".pre.sig.kind", 8) == x.kind, "sig: kind mismatch");
        x.key = reader.readBytesK(v, ".pre.key", x.kind <= 2 ? 64 : 20);
        x.authenticatorData = reader.readBytes(v, ".pre.sig.authenticatorData");
        x.fields = reader.readBytes(v, ".pre.sig.clientDataFields");
        require(x.kind == 2 || (x.authenticatorData.length == 0 && x.fields.length == 0), "sig: non-WebAuthn extras");
        x.r = reader.readBytes32(v, ".pre.sig.word0");
        x.s = reader.readBytes32(v, ".pre.sig.word1");
        x.digest = reader.readBytes32(v, ".pre.digest");
        x.account = reader.readAddress(v, ".pre.account");
    }

    /// @dev Probe with the normative known-good signature, never with a vector whose validity is under test.
    function _nativeP256() internal view returns (bool) {
        (bool ok, bytes memory out) = address(0x100)
            .staticcall(
                hex"547c05d9093cf1004d4426a5d03202cf500c22777a87f05c18ac247e38fc572e56464d0bb7014173461871178e264acd5e981572bc495d8978bb5b16ca4895bb1018fa59ce5f3bdd39e7df090dd93309be390b068a7cd3123a492cccd3524e5dc9b91be23306ebbd29f0f1718a1db88a151200eb10c6aad04aa24f8006704de60accddfa8e09bddc03677b1f83a1d4aced4155d44ca7c1fd5226b8d312b7de6f"
            );
        return ok && out.length == 32 && abi.decode(out, (uint256)) == 1;
    }

    function _computeSig(string memory v) internal returns (Outcome memory o) {
        SigInput memory x = _sigInput(v);
        if (sigSoft == address(0)) {
            // The 0.8.21 anchor of the software verifier cannot be imported here: a filtered run on a clean build
            // does not compile it. Name that cause instead of a raw cheatcode revert on every vector.
            try vm.getCode("P256Verifier.sol:P256Verifier") returns (bytes memory) {}
            catch {
                revert("sig: P256Verifier artifact missing (run a full forge build first)");
            }
            sigSoft = deployCode("P256Verifier.sol:P256Verifier");
            require(sigSoft.code.length > 0 && sigSoft.code.length <= 24576, "sig: software artifact size");
            reserved[sigSoft] = true;
        }
        // Reuse the account collision guard before placing the constructor-patched VerifyHarness runtime.
        require(x.account != address(0x100), "sig: account is the backend slot");
        _placeHarness(x.account);
        bytes memory held = address(0x100).code;
        bool nativePresent = held.length == 0 && _nativeP256();
        if (!nativePresent) vm.etch(address(0x100), hex"");
        deployCodeTo("VerifyHarness.sol:VerifyHarness", abi.encode(sigSoft), x.account);
        require(nativePresent || address(0x100).code.length == 0, "sig: backend slot not empty");
        require(IVerifyHarness(x.account).soft() == sigSoft, "sig: software fallback not wired");
        bool softwareOrNative = _verifySig(x);

        // Disabling fallback proves that a present backend actually handles the same input.
        // Osaka refuses to etch a precompile: both calls use the real native backend on that profile.
        if (!nativePresent) vm.etch(address(0x100), sigSoft.code);
        deployCodeTo("VerifyHarness.sol:VerifyHarness", abi.encode(address(0)), x.account);
        require(
            nativePresent || keccak256(address(0x100).code) == keccak256(sigSoft.code), "sig: backend not installed"
        );
        require(IVerifyHarness(x.account).soft() == address(0), "sig: fallback not disabled");
        bool present = _verifySig(x);
        if (!nativePresent) vm.etch(address(0x100), held);
        require(softwareOrNative == present, "sig: backend verdicts differ");
        o.json = string.concat('{"valid":', _jBool(present), "}");
    }

    function _verifySig(SigInput memory x) internal view returns (bool) {
        return IVerifyHarness(x.account).verify(x.kind, x.key, x.authenticatorData, x.fields, x.r, x.s, x.digest);
    }

    function _compareSig(Cmp memory c) internal {
        _ck(c, "", "valid");
        _cBool(c, ".valid");
    }
}
