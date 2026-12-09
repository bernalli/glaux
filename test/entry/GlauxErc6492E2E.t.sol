// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {BirthKit, BBirth, BKey} from "../base/BirthKit.sol";
import {VoteOp} from "../lib/Vote.sol";

/// @notice A verifier-side ERC-6492 validator, written from the ERC-6492 text. A wrapped signature is
/// abi.encodePacked(abi.encode(factory, factoryCalldata, innerSig), ERC6492_MAGIC). When the signer has no code, the
/// factory is called first; the inner signature is then checked through ERC-1271.
/// @dev Departures from the reference, declared: a failed or non-deploying factory call and a reverting ERC-1271 call
/// answer false instead of reverting, and the ecrecover fallback for EOAs is omitted (every signer here is a contract).
contract UniversalSigValidator6492 {
    bytes32 internal constant ERC6492_MAGIC = 0x6492649264926492649264926492649264926492649264926492649264926492;
    bytes4 internal constant ERC1271_MAGIC = 0x1626ba7e;

    /// @notice The ERC-6492 envelope of `innerSig`.
    function wrap(address factory, bytes memory factoryCalldata, bytes memory innerSig)
        external
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(abi.encode(factory, factoryCalldata, innerSig), ERC6492_MAGIC);
    }

    /// @notice Deploys the signer through the factory when it has no code yet, then asks it through ERC-1271.
    function isValidSigWithSideEffects(address signer, bytes32 hash, bytes calldata sig) public returns (bool) {
        bytes memory inner = sig;
        if (sig.length >= 32 && bytes32(sig[sig.length - 32:]) == ERC6492_MAGIC) {
            address factory;
            bytes memory factoryCalldata;
            (factory, factoryCalldata, inner) = abi.decode(sig[:sig.length - 32], (address, bytes, bytes));
            if (signer.code.length == 0) {
                (bool deployed,) = factory.call(factoryCalldata);
                if (!deployed || signer.code.length == 0) return false;
            }
        }
        if (signer.code.length == 0) return false;
        (bool ok, bytes memory ret) = signer.staticcall(abi.encodeWithSelector(ERC1271_MAGIC, hash, inner));
        return ok && ret.length == 32 && bytes32(ret) == bytes32(ERC1271_MAGIC);
    }

    /// @notice The side-effect-free check: the whole validation runs inside a constructor that always reverts with
    /// one byte, 0x01 or 0x00, so a counterfactual deployment never persists.
    function isValidSigOffchain(address signer, bytes32 hash, bytes calldata sig) external returns (bool) {
        try new ValidateSigOffchain6492(signer, hash, sig) {
            revert("ValidateSigOffchain6492 returned");
        } catch (bytes memory r) {
            return r.length == 1 && r[0] == 0x01;
        }
    }
}

/// @notice The ERC-6492 ValidateSigOffchain pattern: validates in the constructor, then reverts with the verdict.
/// @dev Calls back into its creator instead of creating a validator, which would be a creation cycle.
contract ValidateSigOffchain6492 {
    constructor(address signer, bytes32 hash, bytes memory sig) {
        bool valid;
        try UniversalSigValidator6492(msg.sender).isValidSigWithSideEffects(signer, hash, sig) returns (bool v) {
            valid = v;
        } catch {}
        assembly ("memory-safe") {
            mstore(0, valid)
            revert(31, 1)
        }
    }
}

/// @notice A post-MIGRA ERC-1271 module double: accepts exactly one (hash, signature) pair. Reached by DELEGATECALL in
/// the account's frame; it reads and writes no storage.
contract PqSigModule6492 {
    bytes32 private immutable ACCEPTED;

    constructor(bytes32 hash, bytes memory sig) {
        ACCEPTED = keccak256(abi.encode(hash, sig));
    }

    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4) {
        return keccak256(abi.encode(hash, sig)) == ACCEPTED ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
    }
}

/// @notice ERC-6492 end to end: counterfactual Glaux accounts are verified before deployment, without and with side
/// effects, through the real GlauxEntry factory format c(32) || birthLen(2) || BirthSegment, then after deployment,
/// after a key rotation, and after MIGRA with and without an admissible module.
contract GlauxErc6492E2ETest is BirthKit {
    uint8 private constant KIND_P256_RAW = 1;
    uint8 private constant KIND_P256_WEBAUTHN = 2;
    uint8 private constant KIND_SECP256K1_RAW = 3;
    uint8 private constant KIND_SECP256K1_EIP712 = 4;
    uint8 private constant OP_REPLACE = 1;

    bytes32 private constant HASH = keccak256("glaux.test.erc6492.message");
    bytes32 private constant MAGIC_OK = bytes32(bytes4(0x1626ba7e));
    bytes32 private constant MAGIC_NO = bytes32(bytes4(0xffffffff));
    bytes private constant MODULE_SIG = hex"9e0d0000000000000000000000000000000000000000000000000000000000009e0d";

    UniversalSigValidator6492 private validator;

    function setUp() public override {
        super.setUp();
        installEntry();
        validator = new UniversalSigValidator6492();
        vm.warp(1_700_000_000);
    }

    // ============================================================================================== positives

    /// @notice Before deployment, 2-of-3 and 2-of-4 signatures over all four curve kinds verify off-chain with no
    /// state left, then with side effects: the validator deploys the account through GlauxEntry and accepts.
    function test_erc6492_counterfactualAllFourCurveKinds_2of3_and_2of4() public {
        uint8[4] memory k3 = [KIND_SECP256K1_RAW, KIND_P256_WEBAUTHN, KIND_SECP256K1_EIP712, 0];
        _counterfactual(makeBirth(3, k3, 0x6492_0003), 0, 2, 1, 2);
        uint8[4] memory k4 = [KIND_P256_RAW, KIND_P256_WEBAUTHN, KIND_SECP256K1_RAW, KIND_SECP256K1_EIP712];
        _counterfactual(makeBirth(4, k4, 0x6492_0004), 0, 1, 2, 3);
    }

    /// @notice On a deployed account the wrapped signature skips the factory and the raw ERC-1271 one is accepted.
    function test_erc6492_alreadyDeployed_wrappedAndUnwrapped() public {
        uint8[4] memory kinds = [KIND_P256_RAW, KIND_SECP256K1_EIP712, KIND_P256_WEBAUTHN, KIND_SECP256K1_RAW];
        BBirth memory b = makeBirth(4, kinds, 0x6492_0010);
        bornAccount(b);
        bytes memory fc = _factoryCalldata(b);
        bytes memory inner = _msgSig(b, 1, 3, _vu(), block.chainid);
        bytes memory wrapped = validator.wrap(ENTRY_ADDR, fc, inner);
        uint256 st = stateOf(b.acct);

        vm.expectCall(ENTRY_ADDR, fc, 0);
        assertTrue(validator.isValidSigWithSideEffects(b.acct, HASH, wrapped), "wrapped, deployed");
        assertTrue(validator.isValidSigWithSideEffects(b.acct, HASH, inner), "unwrapped, deployed");
        assertTrue(validator.isValidSigOffchain(b.acct, HASH, wrapped), "wrapped, deployed, off-chain");
        assertTrue(validator.isValidSigOffchain(b.acct, HASH, inner), "unwrapped, deployed, off-chain");
        assertEq(_word(b.acct, inner), MAGIC_OK, "direct ERC-1271 word");
        assertEq(stateOf(b.acct), st, "state word changed by a verification");
    }

    // ============================================================================================== negatives

    /// @notice One vote, a foreign signer, an expired or zero validUntil, another chainId, a wrong commitment and a
    /// factory that does not deploy: false, and the account stays undeployed.
    function test_erc6492_negativeCases_rejected() public {
        uint8[4] memory kinds = [KIND_SECP256K1_RAW, KIND_P256_RAW, KIND_SECP256K1_EIP712, 0];
        BBirth memory b = makeBirth(3, kinds, 0x6492_0020);
        bytes memory fc = _factoryCalldata(b);
        uint40 vu = _vu();
        {
            VoteOp memory t = messageVote(b.acct, block.chainid, HASH, vu);
            bytes memory head = abi.encodePacked(vu, curveOpeningOf(b, 0, 1), signVote(b, 0, t));
            _rejectedOffchain(b, fc, head, "one key");
            BKey memory outsider = makeKey(b.keys[1].kind, 0x0bad);
            bytes memory foreign = signCurve(outsider, b.acct, keyVote(b, 1, t));
            _rejectedOffchain(b, fc, bytes.concat(head, foreign), "wrong signer");
        }
        _rejectedOffchain(b, fc, _msgSig(b, 0, 1, uint40(block.timestamp - 1), block.chainid), "expired");
        _rejectedOffchain(b, fc, _msgSig(b, 0, 1, 0, block.chainid), "validUntil zero");
        _rejectedOffchain(b, fc, _msgSig(b, 0, 1, vu, block.chainid + 1), "wrong chainId");

        bytes memory good = _msgSig(b, 0, 1, vu, block.chainid);
        bytes memory badC = entryCalldata(b.c ^ bytes32(uint256(1)), b.segment, "");
        assertFalse(validator.isValidSigWithSideEffects(b.acct, HASH, validator.wrap(ENTRY_ADDR, badC, good)), "bad c");
        assertEq(b.acct.code.length, 0, "deployed by a wrong commitment");
        assertFalse(validator.isValidSigWithSideEffects(b.acct, HASH, validator.wrap(RECIPIENT, fc, good)), "no-op");
        assertEq(b.acct.code.length, 0, "deployed by a non-deploying factory");

        // Positive control: the same inner signature with the true factory call verifies off-chain, then deploys and verifies.
        assertTrue(
            validator.isValidSigOffchain(b.acct, HASH, validator.wrap(ENTRY_ADDR, fc, good)), "control, off-chain"
        );
        assertEq(b.acct.code.length, 0, "control off-chain deployed");
        assertTrue(validator.isValidSigWithSideEffects(b.acct, HASH, validator.wrap(ENTRY_ADDR, fc, good)), "control");
        assertGt(b.acct.code.length, 0, "control did not deploy");
        _assertNo(b.acct, _msgSig(b, 0, 1, vu, block.chainid + 1), "wrong chainId, deployed");
    }

    /// @notice After REPLACE of slot 0, a signature by the retired key and key 1 is false, under the old and under
    /// the new opening; the replacement key with key 1 is true.
    function test_erc6492_keyRotationInvalidatesRetiredSigner() public {
        uint8[4] memory kinds = [KIND_P256_WEBAUTHN, KIND_SECP256K1_RAW, KIND_SECP256K1_EIP712, 0];
        BBirth memory b = makeBirth(3, kinds, 0x6492_0030);
        bornAccount(b);
        uint40 vu = _vu();
        bytes memory stale = _msgSig(b, 0, 1, vu, block.chainid);
        assertTrue(validator.isValidSigWithSideEffects(b.acct, HASH, stale), "before rotation");

        BKey memory retired = b.keys[0];
        BKey memory cand = makeKey(KIND_P256_RAW, 0x6492_0031);
        callOkValue(b.acct, 0, _replaceSlot0(b, cand, keccak256("glaux.test.erc6492.rotation.salt")));
        assertEq((stateOf(b.acct) >> 40) & 0xffff, 1, "updateNonce after REPLACE");
        assertEq(stateOf(b.acct) & ~LOW64, uint256(b.c) & ~LOW64, "commitment after REPLACE");

        _assertNo(b.acct, stale, "retired key, old opening");
        {
            VoteOp memory t = messageVote(b.acct, block.chainid, HASH, vu);
            bytes memory retiredNew = abi.encodePacked(
                vu,
                curveOpeningOf(b, 0, 1),
                signCurve(BKey(cand.kind, retired.sk, retired.key), b.acct, keyVote(b, 0, t)),
                signVote(b, 1, t)
            );
            _assertNo(b.acct, retiredNew, "retired key, new opening");
        }
        bytes memory fresh = _msgSig(b, 0, 1, vu, block.chainid);
        assertTrue(validator.isValidSigWithSideEffects(b.acct, HASH, fresh), "replacement key");
        assertEq(_word(b.acct, fresh), MAGIC_OK, "replacement key, direct word");
    }

    /// @notice After MIGRA: no module gives 0xffffffff even for a valid curve signature; an admissible module
    /// pinned by EXTCODEHASH answers for itself, wrapped or not; a moved code hash closes the port again.
    /// @dev Forced in fixture: the state that a MIGRA leaves is written with vm.store.
    function test_erc6492_postMigra_noModuleRejected_and_admissibleModuleForwarded() public {
        uint8[4] memory kinds = [KIND_SECP256K1_EIP712, KIND_P256_RAW, KIND_SECP256K1_RAW, 0];
        BBirth memory b = makeBirth(3, kinds, 0x6492_0040);
        bornAccount(b);
        bytes memory curveSig = _msgSig(b, 0, 1, _vu(), block.chainid);
        assertTrue(validator.isValidSigWithSideEffects(b.acct, HASH, curveSig), "before MIGRA");

        _forceMigra(b.acct, address(0), bytes32(0));
        _assertNo(b.acct, curveSig, "no module, curve signature");
        _assertNo(b.acct, MODULE_SIG, "no module, module signature");

        address module = address(new PqSigModule6492(HASH, MODULE_SIG));
        _forceMigra(b.acct, module, module.codehash);
        assertEq(_word(b.acct, MODULE_SIG), MAGIC_OK, "module signature, direct word");
        assertTrue(validator.isValidSigWithSideEffects(b.acct, HASH, MODULE_SIG), "module signature");
        bytes memory wrapped = validator.wrap(ENTRY_ADDR, _factoryCalldata(b), MODULE_SIG);
        assertTrue(validator.isValidSigWithSideEffects(b.acct, HASH, wrapped), "module signature, wrapped");
        assertTrue(validator.isValidSigOffchain(b.acct, HASH, wrapped), "module signature, wrapped, off-chain");
        _assertNo(b.acct, bytes.concat(MODULE_SIG, hex"00"), "module, bad signature");
        _assertNo(b.acct, curveSig, "module, curve signature");

        _forceMigra(b.acct, module, bytes32(uint256(module.codehash) ^ 1));
        _assertNo(b.acct, MODULE_SIG, "code hash differs");
    }

    // ================================================================================================ helpers

    function _counterfactual(BBirth memory b, uint8 a0, uint8 a1, uint8 s0, uint8 s1) private {
        assertEq(b.acct.code.length, 0, "account deployed before the check");
        bytes memory fc = _factoryCalldata(b);
        assertEq(fc, abi.encodePacked(b.c, uint16(b.segment.length), b.segment), "GlauxEntry calldata layout");

        bytes memory off = validator.wrap(ENTRY_ADDR, fc, _msgSig(b, a0, a1, _vu(), block.chainid));
        assertTrue(validator.isValidSigOffchain(b.acct, HASH, off), "counterfactual, off-chain");
        assertEq(b.acct.code.length, 0, "off-chain check left code");
        assertEq(stateOf(b.acct), 0, "off-chain check left state");

        bytes memory live = validator.wrap(ENTRY_ADDR, fc, _msgSig(b, s0, s1, _vu(), block.chainid));
        assertTrue(validator.isValidSigWithSideEffects(b.acct, HASH, live), "counterfactual, side effects");
        assertGt(b.acct.code.length, 0, "account not deployed by the factory");
        assertEq(stateOf(b.acct), birthWord(b.c), "state after the factory birth");
        assertEq(_word(b.acct, _msgSig(b, a0, a1, _vu(), block.chainid)), MAGIC_OK, "first pair after deployment");
    }

    function _rejectedOffchain(BBirth memory b, bytes memory fc, bytes memory inner, string memory tag) private {
        assertFalse(validator.isValidSigOffchain(b.acct, HASH, validator.wrap(ENTRY_ADDR, fc, inner)), tag);
        assertEq(b.acct.code.length, 0, string.concat(tag, ": account deployed"));
    }

    function _assertNo(address acct, bytes memory sig, string memory tag) private {
        assertEq(_word(acct, sig), MAGIC_NO, string.concat(tag, ": direct word"));
        assertFalse(validator.isValidSigWithSideEffects(acct, HASH, sig), tag);
    }

    /// @dev The GlauxEntry factory call with no account call data: c(32) || birthLen(2) || BirthSegment.
    function _factoryCalldata(BBirth memory b) private pure returns (bytes memory) {
        return entryCalldata(b.c, b.segment, "");
    }

    function _vu() private view returns (uint40) {
        return uint40(block.timestamp + 1 days);
    }

    function _msgSig(BBirth memory b, uint8 i0, uint8 i1, uint40 vu, uint256 chainId)
        private
        pure
        returns (bytes memory)
    {
        return sigPrefix(b, i0, i1, vu, messageVote(b.acct, chainId, HASH, vu));
    }

    /// @dev The 32-byte answer of isValidSignature(HASH, sig) by STATICCALL; the call must not revert.
    function _word(address acct, bytes memory sig) private view returns (bytes32) {
        (bool ok, bytes memory ret) = acct.staticcall(abi.encodeWithSelector(SEL_IS_VALID_SIGNATURE, HASH, sig));
        assertTrue(ok, "isValidSignature reverted");
        assertEq(ret.length, 32, "isValidSignature returndata length");
        return bytes32(ret);
    }

    /// @dev SEL_CONFIG REPLACE of slot 0 voted by seats 1 and 2 (spec §7.4), then the model of `b` is moved to the
    /// post-state: slot 0 holds `cand`, the salt is `newSalt` and `b.c` is the new commitment.
    function _replaceSlot0(BBirth memory b, BKey memory cand, bytes32 newSalt) private view returns (bytes memory) {
        uint16 un = uint16(stateOf(b.acct) >> 40) + 1;
        bytes32 subject = slotHashOf(cand);
        VoteOp memory t = configVote(b.acct, un, OP_REPLACE, 0, subject, newSalt);
        bytes32 structHash = keccak256(abi.encode(CONFIG_TYPEHASH, un, OP_REPLACE, uint8(0), subject, newSalt));
        bytes memory head = abi.encodePacked(SEL_CONFIG, curveOpeningOf(b, 1, 2), signVote(b, 1, t), signVote(b, 2, t));
        bytes memory body = abi.encodePacked(OP_REPLACE, uint8(0), rootOf(b.h), b.h.salt, newSalt);
        bytes memory tail = abi.encodePacked(cand.kind, cand.key, signStruct(cand, b.acct, structHash));
        b.keys[0] = cand;
        b.h.slotHashes[0] = subject;
        b.h.salt = newSalt;
        b.c = commitmentOf(b.h);
        return bytes.concat(head, body, tail);
    }

    /// @dev The shape a MIGRA leaves: MODE_PQ on, nonzero pqRoot, module pair at epoch 1 (or null), pinned code hash.
    function _forceMigra(address acct, address module, bytes32 codeHash) private {
        if (vm.load(acct, bytes32(PQ_ROOT_SLOT)) == bytes32(0)) {
            vm.store(acct, bytes32(PQ_ROOT_SLOT), bytes32(uint256(1)));
        }
        vm.store(acct, bytes32(STATE_SLOT), bytes32(stateOf(acct) | MODE_PQ));
        uint256 word = module == address(0) ? 0 : uint256(uint160(module)) | (uint256(1) << 160);
        vm.store(acct, bytes32(MODULE_SLOT), bytes32(word));
        vm.store(acct, bytes32(MODULE_HASH_SLOT), codeHash);
    }
}
