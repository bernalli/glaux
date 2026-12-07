// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {
    VoteOp,
    voteFor,
    voteStructHash,
    spendVoteOp,
    configVoteOp,
    messageVoteOp,
    userOpVoteOp,
    CONFIG_VOTE_TYPEHASH,
    SPEND_VOTE_TYPEHASH
} from "../lib/Vote.sol";
import {ESig, ECall, EUpdate, EOpening, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {CurveSigner} from "./CurveSigner.sol";
import {
    AccountSpec,
    Acct,
    SpendOp,
    ConfigOp,
    AccountSnap,
    CurveRef,
    CurveModel,
    CurveOps,
    CurveTokenWorld
} from "./CurveFixture.sol";
import {STATE_SLOT, ANCHORED} from "../../src/lib/GlauxConstants.sol";

/// @notice Signature authorization of the curve spend (SEL_SPEND) and of the curve change (SEL_CONFIG), spec 11.2
/// V-01 to V-06 and V-15, against the account reached through raw calls only.
/// @dev Every negative starts from a valid operation and changes one thing only (the signatures, or the possession
/// signature), so the grammar, the commitment and the counters still pass and the operation stops at the signature
/// step of the dispatch specification: SPEND step 8 or 9, CONFIG step 9, 11 or 12. The revert data is compared byte for byte. A
/// rejected operation must leave the state word, PQ root, balance and code unchanged, and must not pay the call
/// recipient.
///
/// Generator: 144 signer cases. For n = 3 and n = 4 it takes every slot pair i0 < i1, every kind at i0 and every kind
/// at i1; the other slots get rotating kinds. Callvalue of the negatives: variant v of case id is sent with 0 or a
/// positive value, alternating on id + v; a case with a single variant is sent with both values. So every kind pair of
/// every slot pair meets callvalue 0 and > 0. The positives run both values from the same pre-state.
contract SpendAuthTest is CurveTokenWorld {
    // ------------------------------------------------------------------------------------------------ constants

    /// @dev Spec 5.7 typehashes of the families that the fixture does not build.
    bytes32 internal constant MESSAGE_TYPEHASH =
        keccak256("GlauxMessage(uint256 chainId,bytes32 hash,uint40 validUntil)");
    bytes32 internal constant USEROP_TYPEHASH = keccak256("GlauxUserOp(bytes32 userOpHash,uint40 validUntil)");
    bytes32 internal constant BIRTH_TYPEHASH = keccak256("GlauxBirth(bytes32 config,uint8 index,bytes32 subject)");

    uint64 internal constant START_NONCE = 7;
    uint16 internal constant START_UPDATE_NONCE = 2;
    uint256 internal constant FUNDS = 1 ether;
    uint256 internal constant CALLVALUE = 0.25 ether;
    uint256 internal constant SENT = 1000;
    bytes internal constant CALL_DATA = hex"c0ffee";
    uint256 internal constant OTHER_CHAIN_ID = FIXTURE_CHAIN_ID + 1;

    uint256 internal constant SIGNER_CASES = 144;
    uint256 internal constant N3_SIGNER_CASES = 48;
    uint256 internal constant KIND_PAIRS = 16;
    uint256 internal constant CHANGES = 32;
    uint256 internal constant COLLISIONS = 21;

    // ------------------------------------------------------------------------------------------------ generator

    /// @dev One signer case: n, the revealed pair and the kind of each revealed slot.
    struct SignerCase {
        uint256 id;
        uint8 n;
        uint8 i0;
        uint8 i1;
        uint8 k0;
        uint8 k1;
    }

    /// @dev One change with a fresh candidate: REPLACE of slot `index` or ADD of slot 3, candidate of `newKind`.
    struct Change {
        uint256 id;
        uint8 n;
        uint8 op;
        uint8 index;
        uint8 newKind;
        uint8 i0;
        uint8 i1;
    }

    /// @dev One change whose candidate carries the key of slot `other` (REPLACE of `index` or ADD of slot 3).
    struct Collision {
        uint256 id;
        uint8 n;
        uint8 op;
        uint8 index;
        uint8 other;
        uint8 i0;
        uint8 i1;
    }

    // =============================================================================================== spend

    // V-01, V-02, V-03, V-04, V-05, V-06 (baseline of every spend negative below): every signer case is accepted
    // with callvalue 0 and > 0 and leaves exactly the expected observable effects.
    function test_spend_everySignerKindAndPair_accepted() public {
        for (uint256 id = 0; id < SIGNER_CASES; id++) {
            SignerCase memory c = _signerCase(id);
            Acct memory a = _signerAccount(c, "spend.accepted");
            SpendOp memory op = _spendOp(a, c.i0, c.i1, _calls(id));
            _spendAcceptedBothValues(a, op);
        }
    }

    // V-01. Step 9: sig0 is a valid signature of kind0 over the right digest, but by a key that is not the key of
    // slot i0: an outsider, the other revealed slot, an opaque slot. Steps 1-8 pass: the opening, the signature
    // lengths, the calls and the counters are those of a valid spend, and the revealed keys still differ.
    function test_SPEND_9_badAuth_sig0NotByItsSlotKey_V01() public {
        _rejectSpendVariants("v01.spend.sig0", _sig0NotByItsSlotKey, errBadAuth());
    }

    // V-01. Step 9: as above, for sig1 and slot i1.
    function test_SPEND_9_badAuth_sig1NotByItsSlotKey_V01() public {
        _rejectSpendVariants("v01.spend.sig1", _sig1NotByItsSlotKey, errBadAuth());
    }

    // V-02. Step 9: sig0 and sig1 swapped. Only kind pairs whose signatures have the same grammar (both WebAuthn, or
    // both 64-byte) are swapped, so steps 5-6 still pass; a WebAuthn signature in a 64-byte position is a grammar
    // mutation, not a swap.
    function test_SPEND_9_badAuth_swappedSignatureBytes_V02() public {
        _rejectSpendVariants("v02.spend", _swappedSpendSignatures, errBadAuth());
    }

    // V-03 (spend part). Step 8: the same key in both revealed slots, with the same kind (1/1, 2/2, 3/3, 4/4) and with
    // different kinds of the same curve (1/2, 2/1, 3/4, 4/3). Both signatures are valid, so only step 8 can reject;
    // steps 1-7 pass because the injected commitment holds both slots.
    function test_SPEND_8_badAuth_sameKeyInBothRevealedSlots_V03() public {
        uint256 rejected;
        for (uint256 id = 0; id < SIGNER_CASES; id++) {
            SignerCase memory c = _signerCase(id);
            if (_isP256(c.k0) != _isP256(c.k1)) continue;
            AccountSpec memory s = _signerSpec(c, "v03.same-key");
            s.sks[c.i1] = s.sks[c.i0];
            Acct memory a = _createFunded(s);
            SpendOp memory op = _spendOp(a, c.i0, c.i1, _calls(id));
            assertEq(op.opening.key0, op.opening.key1, "fixture: revealed keys differ");
            _rejectBothValues(a.addr, _recipient(id), _spendCalldata(op), errBadAuth());
            rejected++;
        }
        assertEq(rejected, SIGNER_CASES / 2, "same-curve cases");
    }

    // V-03 (boundary). One secret behind a P-256 slot and a secp256k1 slot gives a point and an address: two
    // different keys, so the spend is accepted.
    function test_spend_sameSecretOnBothCurves_accepted() public {
        uint256 accepted;
        for (uint256 id = 0; id < SIGNER_CASES; id++) {
            SignerCase memory c = _signerCase(id);
            if (_isP256(c.k0) == _isP256(c.k1)) continue;
            AccountSpec memory s = _signerSpec(c, "v03.cross-curve");
            s.sks[c.i1] = s.sks[c.i0];
            Acct memory a = _createFunded(s);
            SpendOp memory op = _spendOp(a, c.i0, c.i1, _calls(id));
            _spendAccepted(a, op, _spendCalldata(op), _valueFor(id, 0));
            accepted++;
        }
        assertEq(accepted, SIGNER_CASES / 2, "cross-curve cases");
    }

    // V-03, V-15. The sibling kind commits to the same material with a different slot hash.
    function test_CONFIG_9_duplicate_samePointUnderSiblingKind_V03_V15() public {
        Collision[] memory list = _collisions();
        for (uint256 k = 0; k < list.length; k++) {
            Collision memory x = list[k];
            Acct memory a = _rotatedAccount(x.n, x.id, "v03.sibling");
            ConfigOp memory op = _collisionOp(a, x, _sibling(a.kinds[x.other]));
            assertTrue(op.subject != a.slotHashes[x.other], "fixture: sibling slotHash equals the other slot");
            _rejectBothValues(a.addr, address(0), _configCalldata(op), errDuplicate());
        }
    }

    // V-04. Step 9: both signatures over the spend digest of another chainId (+1, and +2^64 to catch a truncated
    // chainId). The calldata carries no chainId, so steps 1-8 see a valid spend.
    function test_SPEND_9_badAuth_otherChainId_V04() public {
        _rejectSpendVariants("v04.spend.chain", _spendSignedForOtherChainId, errBadAuth());
    }

    // V-04. Step 9: both signatures over the digest of another account: the implementation address, and a twin
    // account with the same keys and another salt (its own valid signatures). For kind 4 also the EIP-712 envelope of
    // another account around the right or the wrong digest. The account address is not in the calldata, so steps 1-8
    // pass.
    function test_SPEND_9_badAuth_otherAccount_V04() public {
        _rejectSpendVariants("v04.spend.account", _spendSignedForOtherAccount, errBadAuth());
    }

    // V-04. Step 9: both signatures over the digest of the next and of the previous nonce. The nonce is not in the
    // calldata and is below the maximum, so step 7 passes.
    function test_SPEND_9_badAuth_otherNonce_V04() public {
        _rejectSpendVariants("v04.spend.nonce", _spendSignedForOtherNonce, errBadAuth());
    }

    // V-04. Step 9: the calldata carries validUntil, the signatures cover validUntil - 1 and validUntil + 1. The
    // encoded validUntil is not expired, so step 3 passes.
    function test_SPEND_9_badAuth_otherValidUntil_V04() public {
        _rejectSpendVariants("v04.spend.valid-until", _spendSignedForOtherValidUntil, errBadAuth());
    }

    // V-04. Step 9: the calldata carries one call, the signatures cover another batch: other target, other value,
    // other data, empty data, no call, the call twice. The encoded Calls are well formed, so step 6 passes.
    function test_SPEND_9_badAuth_otherBatch_V04() public {
        _rejectSpendVariants("v04.spend.batch", _spendSignedForOtherBatch, errBadAuth());
    }

    // V-05. Step 9: both signatures over a configuration digest: a real change digest of the account, and the spend
    // fields hashed under CONFIG_TYPEHASH.
    function test_SPEND_9_badAuth_configFamilyDigest_V05() public {
        _rejectSpendVariants("v05.spend.config", _spendSignedOverConfigFamily, errBadAuth());
    }

    // V-05 (birth family, spec 5.7). Step 9: each revealed slot j gives a valid signature in the birth domain of its
    // own slot, wrap(BIRTH_TYPEHASH, config, j, slotHash[j]) with its own key and kind: config = the commitment of the
    // account, config = the salt-zero commitment of the same keys and reserve, and config = the spend digest itself,
    // all for this account; and the exact proofs of that salt-zero configuration for its own account create2(c0)
    // (the proofs its birth publishes). A birth proof authorises no spend. Steps 1-8 pass: the calldata is the valid
    // spend with only the signatures replaced. The PQ birth family (BIRTHPQ) waits for the post-quantum proof format.
    function test_SPEND_9_badAuth_birthFamilyDigest_V05() public {
        _rejectSpendVariants("v05.spend.birth", _spendSignedOverBirthFamily, errBadAuth());
    }

    // V-05 (birth family, born form). The account is in the state its birth leaves (spec 5.8): salt zero, no PQ
    // reserve (m = 0), both counters zero, c = the birth commitment, address create2(c), ANCHORED | ROTATED. The
    // birth proof of each revealed slot, wrap(BIRTH_TYPEHASH, c, j, slotHash[j]) for this account, is public once the
    // birth is on chain. Put in place of sig0, of sig1 and of both, it stops the spend at step 9; steps 1-8 pass. The
    // unmutated spend is then accepted. A born form with a PQ reserve waits for the post-quantum proof format.
    function test_SPEND_9_badAuth_bornFormOwnBirthProofs_V05() public {
        uint256 rejected;
        for (uint256 id = 0; id < SIGNER_CASES; id++) {
            SignerCase memory c = _signerCase(id);
            Acct memory a = _bornFormAccount(c, "v05.spend.born");
            SpendOp memory op = _spendOp(a, c.i0, c.i1, _calls(id));
            (ESig memory b0, ESig memory b1) = _birthSigned(a, op.opening, a.c);
            bytes[] memory cds = new bytes[](3);
            cds[0] = _spendWith(op, b0, op.sig1);
            cds[1] = _spendWith(op, op.sig0, b1);
            cds[2] = _spendWith(op, b0, b1);
            rejected += _rejectEach(a.addr, _recipient(id), id, cds, errBadAuth());
            _spendAccepted(a, op, _spendCalldata(op), _valueFor(id, 0));
        }
        assertEq(rejected, 3 * SIGNER_CASES, "born-form rejections");
    }

    // V-05. Step 9: both signatures over an ERC-1271 message digest (same chainId and validUntil) whose hash is the
    // spend digest, or the spend struct hash.
    function test_SPEND_9_badAuth_messageFamilyDigest_V05() public {
        _rejectSpendVariants("v05.spend.message", _spendSignedOverMessageFamily, errBadAuth());
    }

    // V-05. Step 9: both signatures over a UserOp digest (same validUntil) whose userOpHash is the spend digest, or the
    // spend struct hash.
    function test_SPEND_9_badAuth_userOpFamilyDigest_V05() public {
        _rejectSpendVariants("v05.spend.user-op", _spendSignedOverUserOpFamily, errBadAuth());
    }

    // V-05. Step 9: both signatures over the spend struct hash without the 0x19 0x00 wrap, and wrapped without the
    // account address.
    function test_SPEND_9_badAuth_unwrappedDigest_V05() public {
        _rejectSpendVariants("v05.spend.unwrapped", _spendSignedOverUnwrapped, errBadAuth());
    }

    // V-06 (native spend). For every case with a P-256 kind (1 or 2) in a revealed slot, each of these forms is
    // accepted from the same pre-state for the same digest: the low form, the high form (n - s) in each P-256
    // position, and both high.
    function test_spend_p256LowAndHighS_bothAcceptedForTheSameDigest() public {
        uint256 accepted;
        for (uint256 id = 0; id < SIGNER_CASES; id++) {
            SignerCase memory c = _signerCase(id);
            (bool p0, bool p1) = (_isP256(c.k0), _isP256(c.k1));
            if (!p0 && !p1) continue;
            Acct memory a = _signerAccount(c, "v06.forms");
            SpendOp memory op = _spendOp(a, c.i0, c.i1, _calls(id));
            bytes[] memory forms = _sForms(op, p0, p1);
            uint256 snap = vm.snapshotState();
            for (uint256 f = 0; f < forms.length; f++) {
                assertTrue(vm.revertToState(snap), "snapshot");
                _spendAccepted(a, op, forms[f], _valueFor(id, f));
                accepted++;
            }
            vm.deleteStateSnapshot(snap);
        }
        assertGt(accepted, 0, "no P-256 case");
    }

    // V-06 (native spend). Step 9: once one s form is accepted, every other form of the same spend is rejected,
    // because the digest now uses the next nonce; the signature bytes are not an identifier. Steps 1-8 pass: the spend
    // did not change the commitment and the nonce is below the maximum. The next nonce signed in the high form is
    // accepted, so the rejection comes from the nonce, not from the form.
    function test_SPEND_9_badAuth_p256OtherSFormAfterTheSpend_V06() public {
        uint256 rejected;
        for (uint256 id = 0; id < SIGNER_CASES; id++) {
            SignerCase memory c = _signerCase(id);
            (bool p0, bool p1) = (_isP256(c.k0), _isP256(c.k1));
            if (!p0 && !p1) continue;
            Acct memory a = _signerAccount(c, "v06.replay");
            SpendOp memory op = _spendOp(a, c.i0, c.i1, _calls(id));
            bytes[] memory forms = _sForms(op, p0, p1);
            uint256 snap = vm.snapshotState();
            for (uint256 f = 0; f < forms.length; f++) {
                assertTrue(vm.revertToState(snap), "snapshot");
                _spendAccepted(a, op, forms[f], 0);
                for (uint256 g = 0; g < forms.length; g++) {
                    if (g == f) continue;
                    _expectRejectedSpend(a.addr, _recipient(id), forms[g], errBadAuth(), _valueFor(id, g));
                    rejected++;
                }
            }
            vm.deleteStateSnapshot(snap);
            SpendOp memory next = _spendOp(a, c.i0, c.i1, _calls(id));
            bytes[] memory nextForms = _sForms(next, p0, p1);
            _spendAccepted(a, next, nextForms[nextForms.length - 1], 0);
        }
        assertGt(rejected, 0, "no P-256 case");
    }

    // ============================================================================================== config

    // V-01, V-02, V-04, V-05 (baseline of the config negatives below): every signer case applies a valid REPLACE, ADD
    // (n = 3) or REMOVE (n = 4) with callvalue 0 and > 0; the new configuration then spends.
    function test_config_everySignerKindAndPair_accepted() public {
        for (uint256 id = 0; id < SIGNER_CASES; id++) {
            SignerCase memory c = _signerCase(id);
            Acct memory a = _signerAccount(c, "config.accepted");
            ConfigOp memory op = _signerConfig(a, c);
            _configAcceptedBothValues(a, op);
            _spendPairAccepted(op.next, 0, 1);
        }
    }

    // V-01. Step 11: sig0 is a valid signature of kind0 over the change digest, by a key that is not the key of slot
    // i0 (an outsider, the other revealed slot, an opaque slot). Steps 1-10 pass: opening, X, root, index rule,
    // candidate and counter are those of a valid change.
    function test_CONFIG_11_badAuth_sig0NotByItsSlotKey_V01() public {
        _rejectConfigVariants("v01.config.sig0", _configSig0NotByItsSlotKey, errBadAuth());
    }

    // V-01. Step 11: as above, for sig1 and slot i1.
    function test_CONFIG_11_badAuth_sig1NotByItsSlotKey_V01() public {
        _rejectConfigVariants("v01.config.sig1", _configSig1NotByItsSlotKey, errBadAuth());
    }

    // V-02. Step 11: sig0 and sig1 swapped, for kind pairs whose signatures have the same grammar (see the spend case).
    function test_CONFIG_11_badAuth_swappedSignatureBytes_V02() public {
        _rejectConfigVariants("v02.config", _swappedConfigSignatures, errBadAuth());
    }

    // V-04. Step 11: sig0 and sig1 over a change digest that differs from the encoded block in one signed field: the
    // current and the skipped updateNonce, another op, another index, another subject, another newSalt. The
    // possession signature stays valid, so step 11 is the step that rejects.
    function test_CONFIG_11_badAuth_otherSignedField_V04() public {
        _rejectConfigVariants("v04.config.field", _configSignedForOtherField, errBadAuth());
    }

    // V-04. Step 11: sig0 and sig1 over the change digest of another account: the implementation address, and a twin
    // account with the same keys and another salt. For kind 4 also the EIP-712 envelope of another account around the
    // right or the wrong digest.
    function test_CONFIG_11_badAuth_otherAccount_V04() public {
        _rejectConfigVariants("v04.config.account", _configSignedForOtherAccount, errBadAuth());
    }

    // V-04 (counterpart). The change digest has no chainId and the EIP-712 domain has none: a change signed once is
    // accepted under another chainId.
    function test_config_noChainIdInDigest_acceptedUnderAnotherChainId() public {
        for (uint256 id = 0; id < SIGNER_CASES; id++) {
            SignerCase memory c = _signerCase(id);
            Acct memory a = _signerAccount(c, "v04.config.chain");
            ConfigOp memory op = _signerConfig(a, c);
            vm.chainId(OTHER_CHAIN_ID);
            _configAccepted(a, op, _valueFor(id, 0));
            vm.chainId(FIXTURE_CHAIN_ID);
        }
    }

    // V-05. Step 11: sig0 and sig1 over a digest of another family: a spend digest of the account, the change fields
    // under SPEND_TYPEHASH, an ERC-1271 message and a UserOp whose hash is the change digest, the unwrapped change
    // struct hash.
    function test_CONFIG_11_badAuth_otherFamilyDigest_V05() public {
        _rejectConfigVariants("v05.config", _configSignedOverOtherFamily, errBadAuth());
    }

    // V-05 (birth family, spec 5.7). Step 11: sig0 and sig1 are each a valid signature in the birth domain of their
    // own slot j, wrap(BIRTH_TYPEHASH, config, j, slotHash[j]): config = the commitment of the account, the salt-zero
    // commitment of the same keys and reserve, and the change digest itself, all for this account; and the exact
    // proofs of the salt-zero configuration for its own account create2(c0). A birth proof authorises no change of
    // key. The possession signature stays valid and steps 1-10 pass. The PQ birth family (BIRTHPQ) waits for the
    // post-quantum proof format.
    function test_CONFIG_11_badAuth_birthFamilyDigest_V05() public {
        _rejectConfigVariants("v05.config.birth", _configSignedOverBirthFamily, errBadAuth());
    }

    // V-05 (birth family, born form; see the spend case for the state). Step 11: the published birth proof of each
    // revealed slot in place of sig0, of sig1 and of both; the possession signature stays valid and steps 1-10 pass.
    // The unmutated change is then accepted.
    function test_CONFIG_11_badAuth_bornFormOwnBirthProofs_V05() public {
        uint256 rejected;
        for (uint256 id = 0; id < SIGNER_CASES; id++) {
            SignerCase memory c = _signerCase(id);
            Acct memory a = _bornFormAccount(c, "v05.config.born");
            ConfigOp memory op = _signerConfig(a, c);
            EUpdate memory u = op.u;
            (ESig memory b0, ESig memory b1) = _birthSigned(a, u.opening, a.c);
            bytes[] memory cds = new bytes[](3);
            cds[0] = _configWith(op, b0, u.sig1, u.newSig);
            cds[1] = _configWith(op, u.sig0, b1, u.newSig);
            cds[2] = _configWith(op, b0, b1, u.newSig);
            rejected += _rejectEach(a.addr, address(0), id, cds, errBadAuth());
            _configAccepted(a, op, _valueFor(id, 0));
        }
        assertEq(rejected, 3 * SIGNER_CASES, "born-form rejections");
    }

    // V-05, V-15 (birth family, possession). Step 12: sig0 and sig1 are valid; the possession signature of the
    // candidate is a birth-domain signature of its own new slot instead of the change digest:
    // wrap(BIRTH_TYPEHASH, c', index, subject) for the account create2(c'), c' the commitment after the change, the
    // same struct for this account, and wrap(BIRTH_TYPEHASH, c, index, subject) with the current commitment c.
    // Steps 1-11 pass.
    function test_CONFIG_12_badAuth_possessionIsABirthProof_V05_V15() public {
        _rejectChangeVariants("v15.possession.birth", _possessionAsBirthProof, errBadAuth());
    }

    // V-15 (baseline of the possession negatives below): every candidate kind, every REPLACE index for n = 3 and
    // n = 4, and ADD, is accepted; the new key then signs a spend with another slot.
    function test_config_everyCandidateKindAndIndex_accepted() public {
        for (uint256 id = 0; id < CHANGES; id++) {
            Change memory ch = _change(id);
            Acct memory a = _rotatedAccount(ch.n, id, "v15.accepted");
            ConfigOp memory op = _changeOp(a, ch);
            _configAcceptedBothValues(a, op);
            _spendPairAccepted(op.next, ch.index, ch.index == 0 ? 1 : 0);
        }
    }

    // V-15, V-05. Step 12: sig0 and sig1 are valid; the possession signature of the candidate is over another digest:
    // current or skipped updateNonce, another op, another index, the subject of the sibling kind, another newSalt,
    // another account, a spend digest, the unwrapped struct hash; for a kind 4 candidate also the right digest in the
    // EIP-712 envelope of another account. Steps 1-11 pass.
    function test_CONFIG_12_badAuth_possessionSignedOverOtherDigest_V15() public {
        _rejectChangeVariants("v15.possession.digest", _possessionOverOtherDigest, errBadAuth());
    }

    // V-01, V-15. Step 12: the possession signature is over the right digest, under the candidate kind, but by
    // another key: an outsider, the first signer, a slot other than the signers. Steps 1-11 pass.
    function test_CONFIG_12_badAuth_possessionNotByTheCandidate_V01_V15() public {
        _rejectChangeVariants("v15.possession.key", _possessionNotByTheCandidate, errBadAuth());
    }

    // V-15, V-03 (change part). Step 9: the candidate equals the key and kind of another slot (REPLACE of every index
    // with every other slot for n = 3 and n = 4, ADD with every slot): same slotHash, so Duplicate. Steps 1-8 pass,
    // and Duplicate comes before the counter and the signatures, which are all valid here.
    function test_CONFIG_9_duplicate_candidateIsAnotherSlotKeyAndKind_V03_V15() public {
        Collision[] memory list = _collisions();
        for (uint256 k = 0; k < list.length; k++) {
            Collision memory x = list[k];
            Acct memory a = _rotatedAccount(x.n, x.id, "v15.duplicate");
            ConfigOp memory op = _collisionOp(a, x, a.kinds[x.other]);
            assertEq(op.subject, a.slotHashes[x.other], "fixture: candidate differs from the other slot");
            _rejectBothValues(a.addr, address(0), _configCalldata(op), errDuplicate());
        }
    }

    // V-15. A candidate equal to the replaced slot only (same kind, same key) is allowed, for every slot of every
    // signer pair, including a signer that replaces itself.
    function test_config_candidateEqualsTheReplacedSlot_accepted() public {
        uint256 id;
        for (uint8 n = 3; n <= 4; n++) {
            for (uint256 p = 0; p < _pairCount(n); p++) {
                (uint8 i0, uint8 i1) = _pair(n, p);
                for (uint8 j = 0; j < n; j++) {
                    Acct memory a = _rotatedAccount(n, id, "v15.same-slot");
                    ConfigOp memory op = _replaceOp(a, i0, i1, j, a.kinds[j], a.sks[j], _newSalt(id));
                    assertEq(op.subject, a.slotHashes[j], "fixture: candidate differs from the replaced slot");
                    _configAccepted(a, op, _valueFor(id, 0));
                    _spendPairAccepted(op.next, i0, i1);
                    id++;
                }
            }
        }
    }

    // ===================================================================================== spend variants

    function _sig0NotByItsSlotKey(SignerCase memory c, Acct memory a, SpendOp memory op)
        internal
        pure
        returns (bytes[] memory out)
    {
        uint8 kind = op.opening.kind0;
        bytes32 vote = CurveSigner.openingVoteMessage(a.addr, CurveOps.spendVote(a.addr, op), op.opening, 0);
        out = new bytes[](3);
        out[0] = _spendWith(op, CurveSigner.sign(kind, _outsider(c.id), a.addr, vote), op.sig1);
        out[1] = _spendWith(op, CurveSigner.sign(kind, a.sks[c.i1], a.addr, vote), op.sig1);
        out[2] = _spendWith(op, CurveSigner.sign(kind, a.sks[_opaqueSlot(c.n, c.i0, c.i1)], a.addr, vote), op.sig1);
    }

    function _sig1NotByItsSlotKey(SignerCase memory c, Acct memory a, SpendOp memory op)
        internal
        pure
        returns (bytes[] memory out)
    {
        uint8 kind = op.opening.kind1;
        bytes32 vote = CurveSigner.openingVoteMessage(a.addr, CurveOps.spendVote(a.addr, op), op.opening, 1);
        out = new bytes[](3);
        out[0] = _spendWith(op, op.sig0, CurveSigner.sign(kind, _outsider(c.id), a.addr, vote));
        out[1] = _spendWith(op, op.sig0, CurveSigner.sign(kind, a.sks[c.i0], a.addr, vote));
        out[2] = _spendWith(op, op.sig0, CurveSigner.sign(kind, a.sks[_opaqueSlot(c.n, c.i0, c.i1)], a.addr, vote));
    }

    function _swappedSpendSignatures(SignerCase memory c, Acct memory, SpendOp memory op)
        internal
        pure
        returns (bytes[] memory out)
    {
        if (!_sameSigGrammar(c.k0, c.k1)) return new bytes[](0);
        out = new bytes[](1);
        out[0] = _spendWith(op, op.sig1, op.sig0);
    }

    function _spendSignedForOtherChainId(SignerCase memory, Acct memory a, SpendOp memory op)
        internal
        pure
        returns (bytes[] memory out)
    {
        bytes32 ch = GlauxRef.callsHash(op.calls);
        out = new bytes[](2);
        out[0] = _spendVotedOver(a, op, a.addr, spendVoteOp(a.addr, op.chainId + 1, op.nonce, op.validUntil, ch));
        out[1] = _spendVotedOver(
            a, op, a.addr, spendVoteOp(a.addr, op.chainId + (uint256(1) << 64), op.nonce, op.validUntil, ch)
        );
    }

    /// @dev Variants 0-1 for every case; variants 2-4 only when a revealed slot is of kind 4 (the other kinds ignore
    /// the EIP-712 domain, so for them these would repeat the valid signature).
    function _spendSignedForOtherAccount(SignerCase memory c, Acct memory a, SpendOp memory op)
        internal
        pure
        returns (bytes[] memory out)
    {
        VoteOp memory tImpl = spendVoteOp(IMPL, op.chainId, op.nonce, op.validUntil, GlauxRef.callsHash(op.calls));
        Acct memory twin = _twinModel(a);
        SpendOp memory twinOp = CurveOps.spend(twin, c.i0, c.i1, op.validUntil, op.calls, op.nonce, op.chainId);
        out = new bytes[](_hasKind4(c.k0, c.k1) ? 5 : 2);
        // The kind 4 struct carries no account, so variant 0 keeps a foreign kind 4 body: the account binding of kind
        // 4 lies in the domain alone, which variants 2-4 move.
        out[0] = _spendSignedOver(a, op, a.addr, tImpl.digest);
        out[1] = _spendWith(op, twinOp.sig0, twinOp.sig1);
        if (out.length == 5) {
            out[2] = _spendVotedOver(a, op, IMPL, tImpl);
            out[3] = _spendVotedOver(a, op, IMPL, CurveOps.spendVote(a.addr, op));
            out[4] = _spendVotedOver(a, op, twin.addr, CurveOps.spendVote(a.addr, op));
        }
    }

    function _spendSignedForOtherNonce(SignerCase memory, Acct memory a, SpendOp memory op)
        internal
        pure
        returns (bytes[] memory out)
    {
        bytes32 ch = GlauxRef.callsHash(op.calls);
        out = new bytes[](2);
        out[0] = _spendVotedOver(a, op, a.addr, spendVoteOp(a.addr, op.chainId, op.nonce + 1, op.validUntil, ch));
        out[1] = _spendVotedOver(a, op, a.addr, spendVoteOp(a.addr, op.chainId, op.nonce - 1, op.validUntil, ch));
    }

    function _spendSignedForOtherValidUntil(SignerCase memory, Acct memory a, SpendOp memory op)
        internal
        pure
        returns (bytes[] memory out)
    {
        bytes32 ch = GlauxRef.callsHash(op.calls);
        out = new bytes[](2);
        out[0] = _spendVotedOver(a, op, a.addr, spendVoteOp(a.addr, op.chainId, op.nonce, op.validUntil - 1, ch));
        out[1] = _spendVotedOver(a, op, a.addr, spendVoteOp(a.addr, op.chainId, op.nonce, op.validUntil + 1, ch));
    }

    function _spendSignedForOtherBatch(SignerCase memory, Acct memory a, SpendOp memory op)
        internal
        pure
        returns (bytes[] memory out)
    {
        ECall memory k = op.calls[0];
        ECall[][] memory batches = new ECall[][](6);
        batches[0] = CurveOps.oneCall(address(uint160(k.to) ^ 1), k.value, k.data);
        batches[1] = CurveOps.oneCall(k.to, k.value + 1, k.data);
        batches[2] = CurveOps.oneCall(k.to, k.value, CurveOps.xorByte(k.data, 0, 1));
        batches[3] = CurveOps.oneCall(k.to, k.value, "");
        batches[4] = CurveOps.noCalls();
        batches[5] = new ECall[](2);
        batches[5][0] = k;
        batches[5][1] = k;
        out = new bytes[](batches.length);
        for (uint256 i = 0; i < batches.length; i++) {
            VoteOp memory t = spendVoteOp(a.addr, op.chainId, op.nonce, op.validUntil, GlauxRef.callsHash(batches[i]));
            out[i] = _spendVotedOver(a, op, a.addr, t);
        }
    }

    function _spendSignedOverConfigFamily(SignerCase memory c, Acct memory a, SpendOp memory op)
        internal
        pure
        returns (bytes[] memory out)
    {
        bytes32 candidate = GlauxRef.slotHash(CurveSigner.KIND_P256_RAW, CurveSigner.p256Key(_outsider(c.id)));
        VoteOp memory change =
            configVoteOp(a.addr, START_UPDATE_NONCE + 1, GlauxEncoder.REPLACE, 0, candidate, _newSalt(c.id));
        bytes32 ch = GlauxRef.callsHash(op.calls);
        // The spend fields under the CONFIG typehash; kind 4 votes on them under the CONFIG vote typehash.
        VoteOp memory confused = VoteOp(
            GlauxRef.wrap(
                a.addr, keccak256(abi.encode(CurveRef.CONFIG_TYPEHASH, op.chainId, op.nonce, op.validUntil, ch))
            ),
            abi.encode(CONFIG_VOTE_TYPEHASH, op.chainId, op.nonce, op.validUntil, ch)
        );
        out = new bytes[](2);
        out[0] = _spendVotedOver(a, op, a.addr, change);
        out[1] = _spendVotedOver(a, op, a.addr, confused);
    }

    function _spendSignedOverMessageFamily(SignerCase memory, Acct memory a, SpendOp memory op)
        internal
        pure
        returns (bytes[] memory out)
    {
        bytes32 structHash = _spendStructHash(op);
        out = new bytes[](2);
        out[0] = _spendVotedOver(a, op, a.addr, messageVoteOp(a.addr, op.chainId, op.digest, op.validUntil));
        out[1] = _spendVotedOver(a, op, a.addr, messageVoteOp(a.addr, op.chainId, structHash, op.validUntil));
    }

    function _spendSignedOverUserOpFamily(SignerCase memory, Acct memory a, SpendOp memory op)
        internal
        pure
        returns (bytes[] memory out)
    {
        bytes32 structHash = _spendStructHash(op);
        out = new bytes[](2);
        out[0] = _spendVotedOver(a, op, a.addr, userOpVoteOp(a.addr, op.digest, op.validUntil));
        out[1] = _spendVotedOver(a, op, a.addr, userOpVoteOp(a.addr, structHash, op.validUntil));
    }

    function _spendSignedOverUnwrapped(SignerCase memory, Acct memory a, SpendOp memory op)
        internal
        pure
        returns (bytes[] memory out)
    {
        bytes32 structHash = _spendStructHash(op);
        out = new bytes[](2);
        out[0] = _spendSignedOver(a, op, a.addr, structHash);
        out[1] = _spendSignedOver(a, op, a.addr, keccak256(abi.encodePacked(bytes1(0x19), bytes1(0x00), structHash)));
    }

    function _spendSignedOverBirthFamily(SignerCase memory, Acct memory a, SpendOp memory op)
        internal
        pure
        returns (bytes[] memory out)
    {
        bytes32[3] memory configs = _birthConfigs(a, op.digest);
        out = new bytes[](configs.length + 1);
        for (uint256 i = 0; i < configs.length; i++) {
            (ESig memory s0, ESig memory s1) = _birthSigned(a, op.opening, configs[i]);
            out[i] = _spendWith(op, s0, s1);
        }
        (ESig memory t0, ESig memory t1) = _birthProofsOfSaltZero(a, op.opening, configs[1]);
        out[configs.length] = _spendWith(op, t0, t1);
    }

    // ==================================================================================== config variants

    function _configSig0NotByItsSlotKey(SignerCase memory c, Acct memory a, ConfigOp memory op)
        internal
        pure
        returns (bytes[] memory out)
    {
        EUpdate memory u = op.u;
        uint8 kind = u.opening.kind0;
        bytes32 vote = CurveSigner.openingVoteMessage(a.addr, CurveOps.configVote(a.addr, op), u.opening, 0);
        out = new bytes[](3);
        out[0] = _configWith(op, CurveSigner.sign(kind, _outsider(c.id), a.addr, vote), u.sig1, u.newSig);
        out[1] = _configWith(op, CurveSigner.sign(kind, a.sks[c.i1], a.addr, vote), u.sig1, u.newSig);
        out[2] = _configWith(
            op, CurveSigner.sign(kind, a.sks[_opaqueSlot(c.n, c.i0, c.i1)], a.addr, vote), u.sig1, u.newSig
        );
    }

    function _configSig1NotByItsSlotKey(SignerCase memory c, Acct memory a, ConfigOp memory op)
        internal
        pure
        returns (bytes[] memory out)
    {
        EUpdate memory u = op.u;
        uint8 kind = u.opening.kind1;
        bytes32 vote = CurveSigner.openingVoteMessage(a.addr, CurveOps.configVote(a.addr, op), u.opening, 1);
        out = new bytes[](3);
        out[0] = _configWith(op, u.sig0, CurveSigner.sign(kind, _outsider(c.id), a.addr, vote), u.newSig);
        out[1] = _configWith(op, u.sig0, CurveSigner.sign(kind, a.sks[c.i0], a.addr, vote), u.newSig);
        out[2] = _configWith(
            op, u.sig0, CurveSigner.sign(kind, a.sks[_opaqueSlot(c.n, c.i0, c.i1)], a.addr, vote), u.newSig
        );
    }

    function _swappedConfigSignatures(SignerCase memory c, Acct memory, ConfigOp memory op)
        internal
        pure
        returns (bytes[] memory out)
    {
        if (!_sameSigGrammar(c.k0, c.k1)) return new bytes[](0);
        out = new bytes[](1);
        out[0] = _configWith(op, op.u.sig1, op.u.sig0, op.u.newSig);
    }

    function _configSignedForOtherField(SignerCase memory, Acct memory a, ConfigOp memory op)
        internal
        pure
        returns (bytes[] memory out)
    {
        EUpdate memory u = op.u;
        uint16 un = op.updateNonce;
        VoteOp[6] memory ts;
        ts[0] = configVoteOp(a.addr, un - 1, u.op, u.index, op.subject, u.newSalt);
        ts[1] = configVoteOp(a.addr, un + 1, u.op, u.index, op.subject, u.newSalt);
        ts[2] = configVoteOp(a.addr, un, _otherOp(u.op), u.index, op.subject, u.newSalt);
        ts[3] = configVoteOp(a.addr, un, u.op, (u.index + 1) % 4, op.subject, u.newSalt);
        ts[4] = configVoteOp(a.addr, un, u.op, u.index, op.subject ^ bytes32(uint256(1)), u.newSalt);
        ts[5] = configVoteOp(a.addr, un, u.op, u.index, op.subject, u.newSalt ^ bytes32(uint256(1)));
        out = new bytes[](ts.length);
        for (uint256 i = 0; i < ts.length; i++) {
            out[i] = _configVotedOver(a, op, a.addr, ts[i]);
        }
    }

    /// @dev Variants 0-1 for every case; variants 2-4 only when a revealed slot is of kind 4 (see the spend case).
    function _configSignedForOtherAccount(SignerCase memory c, Acct memory a, ConfigOp memory op)
        internal
        pure
        returns (bytes[] memory out)
    {
        VoteOp memory tImpl = CurveOps.configVote(IMPL, op);
        Acct memory twin = _twinModel(a);
        VoteOp memory tTwin = CurveOps.configVote(twin.addr, op);
        ESig memory t0 = CurveSigner.signOpeningVote(twin.sks[c.i0], twin.addr, tTwin, op.u.opening, 0);
        ESig memory t1 = CurveSigner.signOpeningVote(twin.sks[c.i1], twin.addr, tTwin, op.u.opening, 1);
        out = new bytes[](_hasKind4(c.k0, c.k1) ? 5 : 2);
        // Variant 0 keeps a foreign kind 4 body: the kind 4 struct carries no account (see the spend case).
        out[0] = _configSignedOver(a, op, a.addr, tImpl.digest);
        out[1] = _configWith(op, t0, t1, op.u.newSig);
        if (out.length == 5) {
            out[2] = _configVotedOver(a, op, IMPL, tImpl);
            out[3] = _configVotedOver(a, op, IMPL, CurveOps.configVote(a.addr, op));
            out[4] = _configVotedOver(a, op, twin.addr, CurveOps.configVote(a.addr, op));
        }
    }

    function _configSignedOverOtherFamily(SignerCase memory, Acct memory a, ConfigOp memory op)
        internal
        pure
        returns (bytes[] memory out)
    {
        VoteOp[5] memory ts = _otherFamilyVotes(a, op);
        out = new bytes[](ts.length);
        for (uint256 i = 0; i < ts.length; i++) {
            out[i] = _configVotedOver(a, op, a.addr, ts[i]);
        }
    }

    function _configSignedOverBirthFamily(SignerCase memory, Acct memory a, ConfigOp memory op)
        internal
        pure
        returns (bytes[] memory out)
    {
        bytes32[3] memory configs = _birthConfigs(a, op.digest);
        out = new bytes[](configs.length + 1);
        for (uint256 i = 0; i < configs.length; i++) {
            (ESig memory s0, ESig memory s1) = _birthSigned(a, op.u.opening, configs[i]);
            out[i] = _configWith(op, s0, s1, op.u.newSig);
        }
        (ESig memory t0, ESig memory t1) = _birthProofsOfSaltZero(a, op.u.opening, configs[1]);
        out[configs.length] = _configWith(op, t0, t1, op.u.newSig);
    }

    function _possessionAsBirthProof(Change memory, Acct memory a, ConfigOp memory op)
        internal
        pure
        returns (bytes[] memory out)
    {
        EUpdate memory u = op.u;
        bytes32 cNext = op.next.c;
        address nextAddr = CurveRef.accountAddress(cNext, IMPL);
        bytes32[3] memory hs = [
            _birthStruct(cNext, u.index, op.subject),
            _birthStruct(cNext, u.index, op.subject),
            _birthStruct(a.c, u.index, op.subject)
        ];
        address[3] memory domains = [nextAddr, a.addr, a.addr];
        out = new bytes[](hs.length);
        for (uint256 i = 0; i < hs.length; i++) {
            out[i] = _configWith(op, u.sig0, u.sig1, CurveSigner.signStruct(u.newKind, op.newSk, domains[i], hs[i]));
        }
    }

    function _possessionOverOtherDigest(Change memory, Acct memory a, ConfigOp memory op)
        internal
        pure
        returns (bytes[] memory out)
    {
        EUpdate memory u = op.u;
        uint16 un = op.updateNonce;
        bytes32 siblingSubject = GlauxRef.slotHash(_sibling(u.newKind), u.newKey);
        // Struct hashes: wrapped for their account (IMPL for entry 6, a.addr otherwise) for kinds 1 to 3, signed under
        // the EIP-712 domain of that account for kind 4.
        bytes32[8] memory hs;
        hs[0] = CurveRef.configStructHash(un - 1, u.op, u.index, op.subject, u.newSalt);
        hs[1] = CurveRef.configStructHash(un + 1, u.op, u.index, op.subject, u.newSalt);
        hs[2] = CurveRef.configStructHash(un, _otherOp(u.op), u.index, op.subject, u.newSalt);
        hs[3] = CurveRef.configStructHash(un, u.op, (u.index + 1) % 4, op.subject, u.newSalt);
        hs[4] = CurveRef.configStructHash(un, u.op, u.index, siblingSubject, u.newSalt);
        hs[5] = CurveRef.configStructHash(un, u.op, u.index, op.subject, u.newSalt ^ bytes32(uint256(1)));
        hs[6] = CurveRef.configStructHash(un, u.op, u.index, op.subject, u.newSalt);
        hs[7] = CurveRef.spendStructHash(FIXTURE_CHAIN_ID, START_NONCE, DEFAULT_VALID_UNTIL, keccak256(""));
        bool kind4 = u.newKind == CurveSigner.KIND_SECP256K1_EIP712;
        out = new bytes[](kind4 ? hs.length + 2 : hs.length + 1);
        for (uint256 i = 0; i < hs.length; i++) {
            ESig memory s = CurveSigner.signStruct(u.newKind, op.newSk, i == 6 ? IMPL : a.addr, hs[i]);
            out[i] = _configWith(op, u.sig0, u.sig1, s);
        }
        // The unwrapped change struct hash, signed as is (kind 4: without the EIP-712 envelope).
        out[hs.length] = _configWith(op, u.sig0, u.sig1, _unwrappedSig(u.newKind, op.newSk, a.addr, hs[6]));
        // A kind 4 candidate: the right struct inside the EIP-712 envelope of the implementation.
        if (kind4) {
            out[hs.length + 1] = _configWith(op, u.sig0, u.sig1, CurveOps.signCandidate(IMPL, op, u.newKind, op.newSk));
        }
    }

    /// @dev A signature of `kind` over `h` itself: `sign` for kinds 1 to 3, a bare secp256k1 signature over `h` with
    /// the kind 4 tag for kind 4 (no EIP-712 envelope).
    function _unwrappedSig(uint8 kind, uint256 sk, address account, bytes32 h) internal pure returns (ESig memory s) {
        if (kind != CurveSigner.KIND_SECP256K1_EIP712) return CurveSigner.sign(kind, sk, account, h);
        s.kind = kind;
        (s.r, s.s) = CurveSigner.secpCompact(sk, h);
    }

    function _possessionNotByTheCandidate(Change memory ch, Acct memory a, ConfigOp memory op)
        internal
        pure
        returns (bytes[] memory out)
    {
        EUpdate memory u = op.u;
        uint256[3] memory sks = [_outsider(ch.id), a.sks[ch.i0], a.sks[_opaqueSlot(ch.n, ch.i0, ch.i1)]];
        out = new bytes[](sks.length);
        for (uint256 i = 0; i < sks.length; i++) {
            out[i] = _configWith(op, u.sig0, u.sig1, CurveOps.signCandidate(a.addr, op, u.newKind, sks[i]));
        }
    }

    /// @dev Votes of other families for a change of `a`: a spend, the change fields under SPEND_TYPEHASH (kind 4:
    /// under the SPEND vote typehash), an ERC-1271 message and a UserOp whose hash is the change digest, the unwrapped
    /// change struct hash (kind 4: a foreign one-word body).
    function _otherFamilyVotes(Acct memory a, ConfigOp memory op) internal pure returns (VoteOp[5] memory ts) {
        EUpdate memory u = op.u;
        ts[0] = spendVoteOp(a.addr, FIXTURE_CHAIN_ID, START_NONCE, DEFAULT_VALID_UNTIL, keccak256(""));
        ts[1] = VoteOp(
            GlauxRef.wrap(
                a.addr,
                keccak256(abi.encode(CurveRef.SPEND_TYPEHASH, op.updateNonce, u.op, u.index, op.subject, u.newSalt))
            ),
            abi.encode(SPEND_VOTE_TYPEHASH, op.updateNonce, u.op, u.index, op.subject, u.newSalt)
        );
        ts[2] = messageVoteOp(a.addr, FIXTURE_CHAIN_ID, op.digest, DEFAULT_VALID_UNTIL);
        ts[3] = userOpVoteOp(a.addr, op.digest, DEFAULT_VALID_UNTIL);
        ts[4] = _foreign(CurveRef.configStructHash(op.updateNonce, u.op, u.index, op.subject, u.newSalt));
    }

    // ============================================================================================ runners

    /// @dev For every signer case: a fresh account and a valid spend; each calldata built by `variants` must revert
    /// with exactly `err` and leave no effect.
    function _rejectSpendVariants(
        bytes32 tag,
        function(SignerCase memory, Acct memory, SpendOp memory) internal returns (bytes[] memory) variants,
        bytes memory err
    ) internal {
        uint256 rejected;
        for (uint256 id = 0; id < SIGNER_CASES; id++) {
            SignerCase memory c = _signerCase(id);
            Acct memory a = _signerAccount(c, tag);
            SpendOp memory op = _spendOp(a, c.i0, c.i1, _calls(id));
            rejected += _rejectEach(a.addr, _recipient(id), id, variants(c, a, op), err);
        }
        assertGt(rejected, 0, "no case exercised");
    }

    /// @dev For every signer case: a fresh account and a valid change; each calldata built by `variants` must revert
    /// with exactly `err` and leave no effect.
    function _rejectConfigVariants(
        bytes32 tag,
        function(SignerCase memory, Acct memory, ConfigOp memory) internal returns (bytes[] memory) variants,
        bytes memory err
    ) internal {
        uint256 rejected;
        for (uint256 id = 0; id < SIGNER_CASES; id++) {
            SignerCase memory c = _signerCase(id);
            Acct memory a = _signerAccount(c, tag);
            ConfigOp memory op = _signerConfig(a, c);
            rejected += _rejectEach(a.addr, address(0), id, variants(c, a, op), err);
        }
        assertGt(rejected, 0, "no case exercised");
    }

    /// @dev For every change with a fresh candidate: a fresh account and the valid change; each calldata built by
    /// `variants` must revert with exactly `err` and leave no effect.
    function _rejectChangeVariants(
        bytes32 tag,
        function(Change memory, Acct memory, ConfigOp memory) internal returns (bytes[] memory) variants,
        bytes memory err
    ) internal {
        uint256 rejected;
        for (uint256 id = 0; id < CHANGES; id++) {
            Change memory ch = _change(id);
            Acct memory a = _rotatedAccount(ch.n, id, tag);
            ConfigOp memory op = _changeOp(a, ch);
            rejected += _rejectEach(a.addr, address(0), id, variants(ch, a, op), err);
        }
        assertGt(rejected, 0, "no case exercised");
    }

    /// @dev Variant v of case `id` is sent with callvalue `_valueFor(id, v)`; a single variant is sent with both
    /// values. Returns the number of variants.
    function _rejectEach(address account, address recipient, uint256 id, bytes[] memory cds, bytes memory err)
        internal
        returns (uint256)
    {
        if (cds.length == 1) {
            _rejectBothValues(account, recipient, cds[0], err);
            return 1;
        }
        for (uint256 v = 0; v < cds.length; v++) {
            _expectRejectedSpend(account, recipient, cds[v], err, _valueFor(id, v));
        }
        return cds.length;
    }

    /// @dev `cd` reverts with exactly `err`, with callvalue 0 and with CALLVALUE, and leaves no effect.
    function _rejectBothValues(address account, address recipient, bytes memory cd, bytes memory err) internal {
        _expectRejectedSpend(account, recipient, cd, err, 0);
        _expectRejectedSpend(account, recipient, cd, err, CALLVALUE);
    }

    // ==================================================================================== accepted paths

    /// @dev The spend `cd` of `op` succeeds with `value`: state word + 1 (LOCK off again), only STATE_SLOT read and
    /// written, one anonymous Executed(op.digest), PQ root and code unchanged, value credited, every call paid.
    function _spendAccepted(Acct memory a, SpendOp memory op, bytes memory cd, uint256 value) internal {
        AccountSnap memory s = _snap(a.addr);
        uint256[] memory before = new uint256[](op.calls.length);
        uint256 sent;
        for (uint256 i = 0; i < op.calls.length; i++) {
            before[i] = op.calls[i].to.balance;
            sent += op.calls[i].value;
        }
        _recordLogs();
        _recordAccesses();
        _callOk(a.addr, value, cd);
        _assertOnlyStateSlotTouched(a.addr);
        _expectExecuted(a.addr, op.digest);
        assertEq(_state(a.addr), CurveRef.stateAfterSpend(s.state), "spend: state word");
        assertEq(_pqRootStored(a.addr), s.pqRoot, "spend: PQ root");
        assertEq(a.addr.balance, s.balance + value - sent, "spend: account balance");
        assertEq(a.addr.codehash, s.codeHash, "spend: code");
        for (uint256 i = 0; i < op.calls.length; i++) {
            assertEq(op.calls[i].to.balance, before[i] + op.calls[i].value, "spend: call value not paid");
        }
    }

    /// @dev The valid spend `op` succeeds from the same pre-state with callvalue 0 and with CALLVALUE.
    function _spendAcceptedBothValues(Acct memory a, SpendOp memory op) internal {
        bytes memory cd = _spendCalldata(op);
        uint256 snap = vm.snapshotState();
        _spendAccepted(a, op, cd, 0);
        assertTrue(vm.revertToState(snap), "snapshot");
        _spendAccepted(a, op, cd, CALLVALUE);
        vm.deleteStateSnapshot(snap);
    }

    /// @dev A spend without calls by slots x and y (any order) of `m` is accepted.
    function _spendPairAccepted(Acct memory m, uint8 x, uint8 y) internal {
        (uint8 lo, uint8 hi) = x < y ? (x, y) : (y, x);
        SpendOp memory op = _spendOp(m, lo, hi, CurveOps.noCalls());
        _spendAccepted(m, op, _spendCalldata(op), 0);
    }

    /// @dev The change `op` succeeds with `value`: state word = withCommitment(st + 1 << 40, c'), only STATE_SLOT
    /// written, one KeyChanged, PQ root and code unchanged, value credited.
    function _configAccepted(Acct memory a, ConfigOp memory op, uint256 value) internal {
        assertTrue(op.next.n != 0, "fixture: change without a successor");
        AccountSnap memory s = _snap(a.addr);
        _recordLogs();
        _recordAccesses();
        _callOk(a.addr, value, _configCalldata(op));
        _assertWritesOnlyState(a.addr);
        _expectKeyChanged(a.addr, op);
        assertEq(_state(a.addr), CurveRef.stateAfterConfig(s.state, op.next.c), "config: state word");
        assertEq(_pqRootStored(a.addr), s.pqRoot, "config: PQ root");
        assertEq(a.addr.balance, s.balance + value, "config: balance");
        assertEq(a.addr.codehash, s.codeHash, "config: code");
    }

    /// @dev The change `op` succeeds from the same pre-state with callvalue 0 and with CALLVALUE.
    function _configAcceptedBothValues(Acct memory a, ConfigOp memory op) internal {
        uint256 snap = vm.snapshotState();
        _configAccepted(a, op, 0);
        assertTrue(vm.revertToState(snap), "snapshot");
        _configAccepted(a, op, CALLVALUE);
        vm.deleteStateSnapshot(snap);
    }

    /// @dev Since `_recordAccesses`, `account` wrote STATE_SLOT only, at least once. A change also reads the PQ root,
    /// so reads are not restricted here.
    function _assertWritesOnlyState(address account) internal view {
        (, bytes32[] memory writes) = _accountAccesses(account);
        assertGt(writes.length, 0, "access: no write");
        _assertSlotsOnly(writes, bytes32(STATE_SLOT), "access: write outside STATE_SLOT");
    }

    // ==================================================================================== rejected paths

    /// @dev The call reverts with exactly `err`; state word, PQ root, balance and code stay as before, and
    /// `recipient` (address(0) when the operation carries no call) is not paid.
    function _expectRejectedSpend(address account, address recipient, bytes memory cd, bytes memory err, uint256 value)
        internal
    {
        AccountSnap memory s = _snap(account);
        uint256 paid = recipient.balance;
        _expectPreAuthReject(account, value, cd, err);
        _assertUnchanged(account, s);
        assertEq(recipient.balance, paid, "rejected: recipient paid");
    }

    // ============================================================================================ encoding

    /// @dev The spend calldata of `op` with signatures s0 and s1.
    function _spendWith(SpendOp memory op, ESig memory s0, ESig memory s1) internal pure returns (bytes memory) {
        return GlauxEncoder.opSpend(op.validUntil, op.opening, s0, s1, op.calls);
    }

    /// @dev The spend calldata of `op` with both signatures by the revealed slots of `a` over the vote of `d` (EIP-712
    /// domain of `domain` for kind 4, whose struct is then a foreign one-word body: no kind 4 operation matches it).
    function _spendSignedOver(Acct memory a, SpendOp memory op, address domain, bytes32 d)
        internal
        pure
        returns (bytes memory)
    {
        return _spendVotedOver(a, op, domain, _foreign(d));
    }

    /// @dev The spend calldata of `op` with both signatures by the revealed slots of `a` voting on `t`: kinds 1 to 3
    /// sign vote_A(t.digest) wrapped for a.addr, kind 4 signs the readable vote struct of `t` under the domain of
    /// `domain`.
    function _spendVotedOver(Acct memory a, SpendOp memory op, address domain, VoteOp memory t)
        internal
        pure
        returns (bytes memory)
    {
        return _spendWith(op, _seatVote(a, op.opening, 0, domain, t), _seatVote(a, op.opening, 1, domain, t));
    }

    /// @dev The vote on `t` of the seat at `pos` of `o` by its own secret in `a` (see `_spendVotedOver`).
    function _seatVote(Acct memory a, EOpening memory o, uint256 pos, address domain, VoteOp memory t)
        internal
        pure
        returns (ESig memory)
    {
        (uint8 kind, uint8 index, bytes32 slotHash) = CurveSigner.seatOf(o, pos);
        if (kind == CurveSigner.KIND_SECP256K1_EIP712) {
            return CurveSigner.signTyped(a.sks[index], domain, voteStructHash(t, index, slotHash));
        }
        return CurveSigner.sign(kind, a.sks[index], domain, voteFor(a.addr, t.digest, index, slotHash));
    }

    /// @dev A voted operation with digest `d` and a one-word kind 4 body that no family produces.
    function _foreign(bytes32 d) internal pure returns (VoteOp memory) {
        return VoteOp(d, abi.encode(d));
    }

    /// @dev The change calldata of `op` with signatures s0, s1 and possession signature `ns`; `op` is left as it was.
    function _configWith(ConfigOp memory op, ESig memory s0, ESig memory s1, ESig memory ns)
        internal
        pure
        returns (bytes memory out)
    {
        EUpdate memory u = op.u;
        (ESig memory keep0, ESig memory keep1, ESig memory keepNew) = (u.sig0, u.sig1, u.newSig);
        (u.sig0, u.sig1, u.newSig) = (s0, s1, ns);
        out = _configCalldata(op);
        (u.sig0, u.sig1, u.newSig) = (keep0, keep1, keepNew);
    }

    /// @dev The change calldata of `op` with sig0 and sig1 by the revealed slots of `a` over the vote of `d` (EIP-712
    /// domain of `domain` for kind 4, on a foreign one-word body); the possession signature is unchanged.
    function _configSignedOver(Acct memory a, ConfigOp memory op, address domain, bytes32 d)
        internal
        pure
        returns (bytes memory)
    {
        return _configVotedOver(a, op, domain, _foreign(d));
    }

    /// @dev The change calldata of `op` with sig0 and sig1 by the revealed slots of `a` voting on `t` (see
    /// `_spendVotedOver`); the possession signature is unchanged.
    function _configVotedOver(Acct memory a, ConfigOp memory op, address domain, VoteOp memory t)
        internal
        pure
        returns (bytes memory)
    {
        EOpening memory o = op.u.opening;
        return _configWith(op, _seatVote(a, o, 0, domain, t), _seatVote(a, o, 1, domain, t), op.u.newSig);
    }

    /// @dev The calldata forms of `op` that differ only in s: low/low, then n - s in each P-256 position, then both.
    function _sForms(SpendOp memory op, bool p0, bool p1) internal pure returns (bytes[] memory forms) {
        forms = new bytes[](1 + (p0 ? 1 : 0) + (p1 ? 1 : 0) + (p0 && p1 ? 1 : 0));
        uint256 f;
        forms[f++] = _spendWith(op, op.sig0, op.sig1);
        if (p0) forms[f++] = _spendWith(op, CurveSigner.flipS(op.sig0), op.sig1);
        if (p1) forms[f++] = _spendWith(op, op.sig0, CurveSigner.flipS(op.sig1));
        if (p0 && p1) forms[f++] = _spendWith(op, CurveSigner.flipS(op.sig0), CurveSigner.flipS(op.sig1));
    }

    // ============================================================================================ digests

    function _spendStructHash(SpendOp memory op) internal pure returns (bytes32) {
        return CurveRef.spendStructHash(op.chainId, op.nonce, op.validUntil, GlauxRef.callsHash(op.calls));
    }

    /// @dev Spec 5.7, ERC-1271 message family: wrap(MESSAGE_TYPEHASH, chainId, hash, validUntil).
    function _messageDigest(address account, uint256 chainId, bytes32 hash, uint40 validUntil)
        internal
        pure
        returns (bytes32)
    {
        return GlauxRef.wrap(account, keccak256(abi.encode(MESSAGE_TYPEHASH, chainId, hash, validUntil)));
    }

    /// @dev Spec 5.7, UserOp family: wrap(USEROP_TYPEHASH, userOpHash, validUntil).
    function _userOpDigest(address account, bytes32 userOpHash, uint40 validUntil) internal pure returns (bytes32) {
        return GlauxRef.wrap(account, keccak256(abi.encode(USEROP_TYPEHASH, userOpHash, validUntil)));
    }

    /// @dev Spec 5.7, birth family: wrap(BIRTH_TYPEHASH, config, uint8 index, subject), subject = slotHash[index].
    function _birthDigest(address account, bytes32 config, uint8 index, bytes32 subject)
        internal
        pure
        returns (bytes32)
    {
        return GlauxRef.wrap(account, _birthStruct(config, index, subject));
    }

    /// @dev keccak256(abi.encode(BIRTH_TYPEHASH, config, uint8 index, subject)): the readable kind 4 birth struct.
    function _birthStruct(bytes32 config, uint8 index, bytes32 subject) internal pure returns (bytes32) {
        return keccak256(abi.encode(BIRTH_TYPEHASH, config, index, subject));
    }

    /// @dev The `config` words of the birth swaps: the commitment of `a`, the commitment of the same keys and reserve
    /// with salt zero (the birth form), and `d`, the digest the operation should carry.
    function _birthConfigs(Acct memory a, bytes32 d) internal pure returns (bytes32[3] memory configs) {
        Acct memory saltZero = CurveModel.copy(a);
        saltZero.salt = 0;
        CurveModel.recommit(saltZero);
        require(saltZero.c != a.c, "fixture: the account salt is zero");
        configs[0] = a.c;
        configs[1] = saltZero.c;
        configs[2] = d;
    }

    /// @dev sig0 and sig1 of opening `o`: each revealed slot j signs its own birth digest over `config` (slotHash[j],
    /// its own key and kind; EIP-712 domain of the account for kind 4).
    function _birthSigned(Acct memory a, EOpening memory o, bytes32 config)
        internal
        pure
        returns (ESig memory, ESig memory)
    {
        return _birthProofsFor(a, o, config, a.addr);
    }

    /// @dev The birth proofs of the revealed slots of `o` as the birth of the salt-zero configuration `c0` (same keys
    /// and reserve as `a`) publishes them: wrapped for its own account create2(c0), the EIP-712 domain of that account
    /// for kind 4 (spec 5.7: `account` is create2Address(c)).
    function _birthProofsOfSaltZero(Acct memory a, EOpening memory o, bytes32 c0)
        internal
        pure
        returns (ESig memory, ESig memory)
    {
        address born = CurveRef.accountAddress(c0, IMPL);
        require(born != a.addr, "fixture: the salt-zero account is this account");
        return _birthProofsFor(a, o, c0, born);
    }

    /// @dev sig0 and sig1 of opening `o`: each revealed slot j signs wrap(BIRTH_TYPEHASH, config, j, slotHash[j])
    /// wrapped for `account`, with its own key and kind (kind 4: the readable birth struct under the EIP-712 domain of
    /// `account`).
    function _birthProofsFor(Acct memory a, EOpening memory o, bytes32 config, address account)
        internal
        pure
        returns (ESig memory s0, ESig memory s1)
    {
        bytes32 h0 = _birthStruct(config, o.i0, a.slotHashes[o.i0]);
        bytes32 h1 = _birthStruct(config, o.i1, a.slotHashes[o.i1]);
        s0 = CurveSigner.signStruct(o.kind0, a.sks[o.i0], account, h0);
        s1 = CurveSigner.signStruct(o.kind1, a.sks[o.i1], account, h1);
    }

    // ========================================================================================== generators

    /// @dev ids 0..47: n = 3 (3 pairs x 16 kind pairs); ids 48..143: n = 4 (6 pairs x 16 kind pairs).
    function _signerCase(uint256 id) internal pure returns (SignerCase memory c) {
        require(id < SIGNER_CASES, "signer case out of range");
        uint256 r = id < N3_SIGNER_CASES ? id : id - N3_SIGNER_CASES;
        c.id = id;
        c.n = id < N3_SIGNER_CASES ? 3 : 4;
        (c.i0, c.i1) = _pair(c.n, r / KIND_PAIRS);
        c.k0 = uint8((r % KIND_PAIRS) / 4) + 1;
        c.k1 = uint8(r % 4) + 1;
    }

    /// @dev Kinds k0 at i0 and k1 at i1, rotating kinds elsewhere; keys and salt from (tag, id); nonce START_NONCE,
    /// updateNonce START_UPDATE_NONCE, reserve at positions 0 and 1.
    function _signerSpec(SignerCase memory c, bytes32 tag) internal pure returns (AccountSpec memory s) {
        uint8[4] memory kinds;
        for (uint256 j = 0; j < 4; j++) {
            kinds[j] = uint8((uint256(c.k0) + c.k1 + j) % 4) + 1;
        }
        kinds[c.i0] = c.k0;
        kinds[c.i1] = c.k1;
        s = CurveModel.defaultSpec(keccak256(abi.encode(tag, c.id)), c.n, kinds);
        s.nonce = START_NONCE;
        s.updateNonce = START_UPDATE_NONCE;
    }

    function _signerAccount(SignerCase memory c, bytes32 tag) internal returns (Acct memory) {
        return _createFunded(_signerSpec(c, tag));
    }

    /// @dev The signer case in the state its birth leaves (spec 5.8): salt zero, no PQ reserve (m = 0, pqEpoch 0, so
    /// PQ root zero), nonce and updateNonce zero; STATE_SLOT = withCommitment(ANCHORED, c) as initialize writes it.
    function _bornFormAccount(SignerCase memory c, bytes32 tag) internal returns (Acct memory a) {
        AccountSpec memory s = _signerSpec(c, tag);
        s.salt = 0;
        s.pqEpoch = 0;
        for (uint256 j = 0; j < 4; j++) {
            s.keyIds[j] = 0;
        }
        s.nonce = 0;
        s.updateNonce = 0;
        a = _createFunded(s);
        assertEq(a.pqRoot, bytes32(0), "fixture: born form has a PQ reserve");
        assertEq(_state(a.addr), CurveRef.withCommitment(ANCHORED, a.c), "fixture: not the initialize state");
    }

    /// @dev A valid change for a signer case: REPLACE when the id is even, otherwise ADD (n = 3) or REMOVE (n = 4);
    /// fresh candidate of a rotating kind at a rotating index.
    function _signerConfig(Acct memory a, SignerCase memory c) internal view returns (ConfigOp memory) {
        uint8 newKind = uint8((c.id / 2) % 4) + 1;
        if (c.id % 2 == 1) {
            if (c.n == 3) return _addOp(a, c.i0, c.i1, newKind, _candidate(c.id), _newSalt(c.id));
            return _removeOp(a, c.i0, c.i1, _newSalt(c.id));
        }
        uint8 index = uint8((c.id / 2) % c.n);
        return _replaceOp(a, c.i0, c.i1, index, newKind, _candidate(c.id), _newSalt(c.id));
    }

    /// @dev ids 0..11: n = 3, REPLACE of index id / 4; ids 12..15: n = 3, ADD; ids 16..31: n = 4, REPLACE of index
    /// (id - 16) / 4. The candidate kind is id % 4 + 1; the signer pair rotates.
    function _change(uint256 id) internal pure returns (Change memory ch) {
        require(id < CHANGES, "change out of range");
        ch.id = id;
        ch.newKind = uint8(id % 4) + 1;
        if (id < 12) {
            (ch.n, ch.op, ch.index) = (3, GlauxEncoder.REPLACE, uint8(id / 4));
        } else if (id < 16) {
            (ch.n, ch.op, ch.index) = (3, GlauxEncoder.ADD, 3);
        } else {
            (ch.n, ch.op, ch.index) = (4, GlauxEncoder.REPLACE, uint8((id - 16) / 4));
        }
        (ch.i0, ch.i1) = _pair(ch.n, id % _pairCount(ch.n));
    }

    function _changeOp(Acct memory a, Change memory ch) internal view returns (ConfigOp memory) {
        if (ch.op == GlauxEncoder.ADD) return _addOp(a, ch.i0, ch.i1, ch.newKind, _candidate(ch.id), _newSalt(ch.id));
        return _replaceOp(a, ch.i0, ch.i1, ch.index, ch.newKind, _candidate(ch.id), _newSalt(ch.id));
    }

    /// @dev Every REPLACE of slot j with the key of slot o != j for n = 3 and n = 4, and every ADD with the key of
    /// slot o < 3; the signer pair rotates.
    function _collisions() internal pure returns (Collision[] memory list) {
        list = new Collision[](COLLISIONS);
        uint256 k;
        for (uint8 n = 3; n <= 4; n++) {
            for (uint8 j = 0; j < n; j++) {
                for (uint8 o = 0; o < n; o++) {
                    if (o == j) continue;
                    list[k] = _collision(k, n, GlauxEncoder.REPLACE, j, o);
                    k++;
                }
            }
            if (n == 3) {
                for (uint8 o = 0; o < 3; o++) {
                    list[k] = _collision(k, 3, GlauxEncoder.ADD, 3, o);
                    k++;
                }
            }
        }
        require(k == COLLISIONS, "collision count");
    }

    function _collision(uint256 id, uint8 n, uint8 op, uint8 index, uint8 other)
        internal
        pure
        returns (Collision memory x)
    {
        (x.id, x.n, x.op, x.index, x.other) = (id, n, op, index, other);
        (x.i0, x.i1) = _pair(n, id % _pairCount(n));
    }

    /// @dev The change of `x` whose candidate is the secret of slot `x.other` under `newKind`.
    function _collisionOp(Acct memory a, Collision memory x, uint8 newKind) internal view returns (ConfigOp memory) {
        uint256 sk = a.sks[x.other];
        if (x.op == GlauxEncoder.ADD) return _addOp(a, x.i0, x.i1, newKind, sk, _newSalt(x.id));
        return _replaceOp(a, x.i0, x.i1, x.index, newKind, sk, _newSalt(x.id));
    }

    /// @dev An account of n slots with kind (id + j) % 4 + 1 at slot j; keys and salt from (tag, id).
    function _rotatedAccount(uint8 n, uint256 id, bytes32 tag) internal returns (Acct memory) {
        uint8[4] memory kinds;
        for (uint256 j = 0; j < 4; j++) {
            kinds[j] = uint8((id + j) % 4) + 1;
        }
        AccountSpec memory s = CurveModel.defaultSpec(keccak256(abi.encode(tag, id)), n, kinds);
        s.nonce = START_NONCE;
        s.updateNonce = START_UPDATE_NONCE;
        return _createFunded(s);
    }

    function _createFunded(AccountSpec memory s) internal returns (Acct memory a) {
        a = _createAccount(s);
        vm.deal(a.addr, FUNDS);
        _fundTokens(a.addr);
    }

    /// @dev The model of an account with the keys, kinds and reserve of `a` and another salt, hence another address.
    /// Only its address enters the digests, so it is not created on chain.
    function _twinModel(Acct memory a) internal pure returns (Acct memory) {
        AccountSpec memory s;
        s.n = a.n;
        for (uint256 j = 0; j < 4; j++) {
            s.kinds[j] = a.kinds[j];
            s.sks[j] = a.sks[j];
            s.keyIds[j] = a.keyIds[j];
        }
        s.pqEpoch = a.pqEpoch;
        s.salt = keccak256(abi.encode("glaux.test.twin-salt", a.salt));
        return CurveModel.build(s, IMPL);
    }

    // ============================================================================================== small

    function _pairCount(uint8 n) internal pure returns (uint256) {
        return n == 3 ? 3 : 6;
    }

    /// @dev The p-th pair i0 < i1 < n in lexicographic order.
    function _pair(uint8 n, uint256 p) internal pure returns (uint8, uint8) {
        uint256 k;
        for (uint8 x = 0; x < n; x++) {
            for (uint8 y = x + 1; y < n; y++) {
                if (k == p) return (x, y);
                k++;
            }
        }
        revert("pair out of range");
    }

    /// @dev The lowest slot below n that is neither i0 nor i1.
    function _opaqueSlot(uint8 n, uint8 i0, uint8 i1) internal pure returns (uint8) {
        for (uint8 j = 0; j < n; j++) {
            if (j != i0 && j != i1) return j;
        }
        revert("no opaque slot");
    }

    /// @dev The other kind of the same curve: 1 <-> 2 (P-256), 3 <-> 4 (secp256k1).
    function _sibling(uint8 kind) internal pure returns (uint8) {
        if (kind == CurveSigner.KIND_P256_RAW) return CurveSigner.KIND_P256_WEBAUTHN;
        if (kind == CurveSigner.KIND_P256_WEBAUTHN) return CurveSigner.KIND_P256_RAW;
        if (kind == CurveSigner.KIND_SECP256K1_RAW) return CurveSigner.KIND_SECP256K1_EIP712;
        return CurveSigner.KIND_SECP256K1_RAW;
    }

    function _otherOp(uint8 op) internal pure returns (uint8) {
        return op == GlauxEncoder.REPLACE ? GlauxEncoder.ADD : GlauxEncoder.REPLACE;
    }

    function _isP256(uint8 kind) internal pure returns (bool) {
        return kind == CurveSigner.KIND_P256_RAW || kind == CurveSigner.KIND_P256_WEBAUTHN;
    }

    function _hasKind4(uint8 k0, uint8 k1) internal pure returns (bool) {
        return k0 == CurveSigner.KIND_SECP256K1_EIP712 || k1 == CurveSigner.KIND_SECP256K1_EIP712;
    }

    /// @dev Two signatures have the same grammar when both are WebAuthn or both are 64-byte signatures.
    function _sameSigGrammar(uint8 k0, uint8 k1) internal pure returns (bool) {
        return (k0 == CurveSigner.KIND_P256_WEBAUTHN) == (k1 == CurveSigner.KIND_P256_WEBAUTHN);
    }

    /// @dev Callvalue of variant v of case id: 0 and CALLVALUE alternate.
    function _valueFor(uint256 id, uint256 v) internal pure returns (uint256) {
        return (id + v) % 2 == 0 ? 0 : CALLVALUE;
    }

    function _recipient(uint256 id) internal pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encode("glaux.test.recipient", id)))));
    }

    function _calls(uint256 id) internal pure returns (ECall[] memory) {
        return CurveOps.oneCall(_recipient(id), SENT, CALL_DATA);
    }

    function _outsider(uint256 id) internal pure returns (uint256) {
        return CurveModel.deriveKey(keccak256(abi.encode("glaux.test.outsider", id)), 0);
    }

    function _candidate(uint256 id) internal pure returns (uint256) {
        return CurveModel.deriveKey(keccak256(abi.encode("glaux.test.candidate", id)), 0);
    }

    function _newSalt(uint256 id) internal pure returns (bytes32) {
        return keccak256(abi.encode("glaux.test.new-salt", id));
    }

    function test_EIP1271_birthFamilyDoesNotAuthorizeMessage_V05() public {
        for (uint256 id = 0; id < SIGNER_CASES; id++) {
            SignerCase memory c = _signerCase(id);
            Acct memory a = _signerAccount(c, "v05.message.birth");
            SpendOp memory op = _spendOp(a, c.i0, c.i1, CurveOps.noCalls());
            bytes32 hash = keccak256(abi.encode("message", id));
            VoteOp memory t = messageVoteOp(a.addr, block.chainid, hash, op.validUntil);
            ESig memory honest0 = CurveSigner.signVoteAt(c.k0, a.sks[c.i0], a.addr, t, op.opening, 0);
            ESig memory honest1 = CurveSigner.signVoteAt(c.k1, a.sks[c.i1], a.addr, t, op.opening, 1);

            _assert1271Reply(a.addr, hash, op, honest0, honest1, 0x1626ba7e);

            bytes32[3] memory configs = _birthConfigs(a, t.digest);
            for (uint256 k = 0; k < configs.length; k++) {
                (ESig memory birth0, ESig memory birth1) = _birthSigned(a, op.opening, configs[k]);
                _assert1271Reply(a.addr, hash, op, birth0, honest1, 0xffffffff);
                _assert1271Reply(a.addr, hash, op, honest0, birth1, 0xffffffff);
                _assert1271Reply(a.addr, hash, op, birth0, birth1, 0xffffffff);
            }
            (ESig memory twin0, ESig memory twin1) = _birthProofsOfSaltZero(a, op.opening, configs[1]);
            _assert1271Reply(a.addr, hash, op, twin0, twin1, 0xffffffff);
        }
    }

    // V-05 (birth family, born form; see the spend case for the state): the published birth proofs of the revealed
    // slots in place of sig0, of sig1 and of both get 0xffffffff; the honest signatures get 0x1626ba7e.
    function test_EIP1271_bornFormOwnBirthProofsDoNotAuthorizeMessage_V05() public {
        for (uint256 id = 0; id < SIGNER_CASES; id++) {
            SignerCase memory c = _signerCase(id);
            Acct memory a = _bornFormAccount(c, "v05.message.born");
            SpendOp memory op = _spendOp(a, c.i0, c.i1, CurveOps.noCalls());
            bytes32 hash = keccak256(abi.encode("born message", id));
            VoteOp memory t = messageVoteOp(a.addr, block.chainid, hash, op.validUntil);
            ESig memory honest0 = CurveSigner.signVoteAt(c.k0, a.sks[c.i0], a.addr, t, op.opening, 0);
            ESig memory honest1 = CurveSigner.signVoteAt(c.k1, a.sks[c.i1], a.addr, t, op.opening, 1);
            (ESig memory birth0, ESig memory birth1) = _birthSigned(a, op.opening, a.c);

            _assert1271Reply(a.addr, hash, op, honest0, honest1, 0x1626ba7e);
            _assert1271Reply(a.addr, hash, op, birth0, honest1, 0xffffffff);
            _assert1271Reply(a.addr, hash, op, honest0, birth1, 0xffffffff);
            _assert1271Reply(a.addr, hash, op, birth0, birth1, 0xffffffff);
        }
    }

    function _assert1271Reply(
        address account,
        bytes32 hash,
        SpendOp memory op,
        ESig memory s0,
        ESig memory s1,
        bytes4 expected
    ) internal view {
        bytes memory signature = GlauxEncoder.sigBody(op.validUntil, op.opening, s0, s1);
        (bool ok, bytes memory ret) =
            account.staticcall(abi.encodeWithSignature("isValidSignature(bytes32,bytes)", hash, signature));
        assertTrue(ok, "1271 reverted");
        assertEq(ret, abi.encode(expected), "1271 verdict");
    }
}
