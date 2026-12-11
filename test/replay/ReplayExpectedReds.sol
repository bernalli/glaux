// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

error UnknownReplayBase(bytes32 implementationHash, bytes32 corpusHash);

/// @notice Closed lists of expected differences, with one `<id> <cause>` per line.
/// @dev The base key uses the deployed implementation's Keccak-256, with constructor immutables bound, and the
/// corpus digest. The digest starts with SHA-256 of the machine MANIFEST (which commits to the shard bytes checked
/// on load). In filename order, fold in each sequence with SHA-256 of the previous digest, the SHA-256 of its
/// filename and the SHA-256 of its contents, concatenated as three bytes32 words. The recorder, other runtime
/// components and fixtures are assumed to follow the replay setup. An unknown key fails closed.
/// Each list is closed in both directions: a listed entry that replays green and an unlisted entry that replays red
/// both fail the replay. Machine ids are used as written and sequence steps append `/<step index>` to the sequence id.
/// The budget base (the candidate with a signed gas budget per call, and its regenerated corpus) stubs the same
/// selectors as the candidate and replays the same 116 entries with the same causes, so it uses the candidate list.
/// The post-quantum birth base uses the budget corpus. Its birth verifies each supplied PQ fingerprint and its proof.
/// All eight former birth differences now match the oracle, leaving 108 expected reds.
/// The causes:
/// - `pq-birth`: on the initial, candidate and budget bases, a parsed birth with a nonzero PQ mask at the birth guard
///   reverts with BadState. This includes oracle cases that expect a successful birth or a PQ proof error.
/// - `inactive:<name>`: the compact selector is a BadState stub. The initial base stubs spend,
///   updateAndSpend, config, pqCert, migra, pqSpend and pqSetModule. The candidate, budget and post-quantum birth
///   bases stub pqCert, migra, pqSpend and pqSetModule.
/// - `inactive:module`: the oracle expects MODE_PQ forwarding. On each pinned base the fallback reverts with
///   NoModule on an unrecognized zero-value call.
/// - `cascade:<step>`: restoring the named, observed red predecessor's missing clone-slot changes and replaying the
///   intervening steps removes the observed difference. A `+` joins two required predecessors in chronological order.
/// The v0.4.0 base (the v0.4.0 implementation and the corpus generated under the oracle's v0.4.0 profile) expects
/// no difference: its list is empty. Its two hashes are pinned from the `UnknownReplayBase` revert of the first
/// replay of that pair. While a hash is zero the base is unpinned and selects nothing, so the key still fails closed.
library ReplayExpectedReds {
    bytes32 private constant INITIAL_IMPLEMENTATION =
        0xbdf5dd786f9285fe956b25aed961e8524ded10130dafffbfa56ecd5aefe2fe0f;
    bytes32 private constant INITIAL_CORPUS = 0xab830eadde4b409518edc918f433a6c14e48d26fb4dc6b6a0e1922c9ef1e829c;
    bytes32 private constant CANDIDATE_IMPLEMENTATION =
        0xdc978dbd1bef24ee771070e3a2c631621875ebeb6e90dcca5d106953dbba8166;
    bytes32 private constant CANDIDATE_CORPUS = 0x6e0202e4149da88d2157961ba600d2275fac977fb148cd9ef18d3afb8059920f;
    bytes32 private constant BUDGET_IMPLEMENTATION = 0x96abc312eed6099c2c2f4aca9e0e6048e24edc6bbb986ae40986d7d09f0c92de;
    bytes32 private constant BUDGET_CORPUS = 0x2926feb1fee79502381b9ad453983cc99ea3a303f0101d5097550f6942f722c2;
    bytes32 private constant PQ_BIRTH_IMPLEMENTATION =
        0xab36a3c4bc14f7aa2cac2f0a3a619b129db724e2c6cfd1d534ea7945b0b94503;
    /// @dev `IMPL_ADDR.codehash` of the v0.4.0 implementation as the replay deploys it.
    bytes32 private constant V040_IMPLEMENTATION = 0x1e307d65e7fa0bc05ab34dbecd1697609d39d00ebd858631a27a438c4d1b7604;
    /// @dev The corpus digest of the v0.4.0-profile corpus.
    bytes32 private constant V040_CORPUS = 0xa1cffda4819aec5097ebc41b0db0c6b5764eb2c058fb59432d72050c5c146aa5;
    // Pin both hashes to select the empty list for the v0.5.0 replay base.
    bytes32 private constant V050_IMPLEMENTATION = 0xc6401ee6887542e541e87783c1e21b884dac49e24debb19100ea37f8b3665083;
    bytes32 private constant V050_CORPUS = 0xb69330d8a409931f613d9c0363524c15c076fc39ea3437dfbfce29c08f68c0da;
    // Pin both hashes to select the empty list for the v0.6.0 replay base.
    bytes32 private constant V060_IMPLEMENTATION = 0x3d43700593f5440eda762f35140dd8747329498944c73e1a7a11a5c17f2aca8c;
    bytes32 private constant V060_CORPUS = 0x6d9973d19d7ba8d74e2185c852e075ea57fc539bbc437b8b7deb151c19aa42f6;

    function text(bytes32 implementationHash, bytes32 corpusHash) external pure returns (string memory, uint256) {
        if (implementationHash == INITIAL_IMPLEMENTATION && corpusHash == INITIAL_CORPUS) {
            return (ReplayInitialReds.text(), 229);
        }
        if (implementationHash == CANDIDATE_IMPLEMENTATION && corpusHash == CANDIDATE_CORPUS) {
            return (ReplayCandidateReds.text(), 116);
        }
        if (implementationHash == BUDGET_IMPLEMENTATION && corpusHash == BUDGET_CORPUS) {
            return (ReplayCandidateReds.text(), 116);
        }
        if (implementationHash == PQ_BIRTH_IMPLEMENTATION && corpusHash == BUDGET_CORPUS) {
            return (ReplayPqBirthReds.text(), 108);
        }
        if (
            _v040(implementationHash, corpusHash) || _v050(implementationHash, corpusHash)
                || _v060(implementationHash, corpusHash)
        ) {
            return ("", 0);
        }
        revert UnknownReplayBase(implementationHash, corpusHash);
    }

    /// @dev The v0.4.0 pair, once both of its hashes are pinned; an unpinned (zero) hash never selects it.
    function _v040(bytes32 implementationHash, bytes32 corpusHash) private pure returns (bool) {
        if (V040_IMPLEMENTATION == bytes32(0) || V040_CORPUS == bytes32(0)) return false;
        return implementationHash == V040_IMPLEMENTATION && corpusHash == V040_CORPUS;
    }

    function _v050(bytes32 implementationHash, bytes32 corpusHash) private pure returns (bool) {
        if (V050_IMPLEMENTATION == bytes32(0) || V050_CORPUS == bytes32(0)) return false;
        return implementationHash == V050_IMPLEMENTATION && corpusHash == V050_CORPUS;
    }

    function _v060(bytes32 implementationHash, bytes32 corpusHash) private pure returns (bool) {
        if (V060_IMPLEMENTATION == bytes32(0) || V060_CORPUS == bytes32(0)) return false;
        return implementationHash == V060_IMPLEMENTATION && corpusHash == V060_CORPUS;
    }
}

/// @notice Expected reds for the initial base. Replay selects this list through `ReplayExpectedReds.text`.
/// @dev A separate library keeps each deployed runtime under the EIP-170 code size limit.
library ReplayInitialReds {
    function text() external pure returns (string memory) {
        return "machine-tx/a-init/pqproof/pos-n4-one-key pq-birth\n"
            "machine-tx/a-init/pqproof/pos-n4-one-key/mut/calldata/n7-key-id pq-birth\n"
            "machine-tx/a-init/pqproof/pos-n4-one-key/mut/calldata/n7-signature pq-birth\n"
            "machine-tx/a-init/pqproof/pos-two-keys pq-birth\n"
            "machine-tx/a-entry/pos-birth-and-spend inactive:spend\n"
            "machine-tx/a-entry/pos-anchored/mut/calldata/n7-account-revert inactive:spend\n"
            "machine-tx/a-entry/pqproof/pos-birth pq-birth\n"
            "machine-tx/a-entry/pqproof/pos-birth/mut/calldata/account-data-one-byte pq-birth\n"
            "machine-tx/a-spend/pos inactive:spend\n" "machine-tx/a-spend/pos/mut/ctx.action.value inactive:spend\n"
            "machine-tx/a-spend/pos/mut/calldata/n3-truncated inactive:spend\n"
            "machine-tx/a-spend/pos/mut/calldata/n3-expired inactive:spend\n"
            "machine-tx/a-spend/pos/mut/calldata/n3-zero inactive:spend\n"
            "machine-tx/a-spend/pos/mut/calldata/n4-grammar inactive:spend\n"
            "machine-tx/a-spend/pos/mut/calldata/n4-commitment inactive:spend\n"
            "machine-tx/a-spend/pos/mut/calldata/n5-signature inactive:spend\n"
            "machine-tx/a-spend/pos/mut/calldata/n6-calls inactive:spend\n"
            "machine-tx/a-spend/pos/mut/calldata/n6-trailing inactive:spend\n"
            "machine-tx/a-spend/pos/mut/pre.world.accounts.0xbe3b0881454747f5047d5e3c1c5957df84b05fc9.storage.0x3550438b409726a1b544ab7c4b3cea9bb069be6d895c0315fa8c17f793549052/n7-overflow inactive:spend\n"
            "machine-tx/a-spend/pos/mut/calldata/n9-signature inactive:spend\n"
            "machine-tx/a-spend/pos/mut/calldata/n10-call-revert inactive:spend\n"
            "machine-tx/a-spend/pos-twin inactive:spend\n"
            "machine-tx/a-spend/pos-twin/mut/calldata/n8-same-key inactive:spend\n"
            "machine-tx/a-spend/pos-twin-p256 inactive:spend\n"
            "machine-tx/a-spend/pos-twin-p256/mut/calldata/n8-same-key inactive:spend\n"
            "machine-tx/a-config/pos-replace inactive:config\n"
            "machine-tx/a-config/pos-replace/mut/ctx.action.value inactive:config\n"
            "machine-tx/a-config/pos-replace/mut/pre.world.accounts.0xf0602a41bd7f426a22e8793870f862a0daa3bc59.storage.0x3550438b409726a1b544ab7c4b3cea9bb069be6d895c0315fa8c17f793549052/n10-overflow inactive:config\n"
            "machine-tx/a-config/pos-replace/mut/calldata/n3-grammar inactive:config\n"
            "machine-tx/a-config/pos-replace/mut/calldata/n3-commitment inactive:config\n"
            "machine-tx/a-config/pos-replace/mut/calldata/n3-signature inactive:config\n"
            "machine-tx/a-config/pos-replace/mut/calldata/n4-op inactive:config\n"
            "machine-tx/a-config/pos-replace/mut/calldata/n4-truncated inactive:config\n"
            "machine-tx/a-config/pos-replace/mut/calldata/n5-old-salt inactive:config\n"
            "machine-tx/a-config/pos-replace/mut/pre.world.accounts.0xf0602a41bd7f426a22e8793870f862a0daa3bc59.storage.0x990adddccb028b885bf2ceddbae5dccd5734778017110bafa2e908185cadb6fb/n6-root inactive:config\n"
            "machine-tx/a-config/pos-replace/mut/calldata/n7-replace-index inactive:config\n"
            "machine-tx/a-config/pos-replace/mut/calldata/n7-remove-three inactive:config\n"
            "machine-tx/a-config/pos-replace/mut/calldata/n9-new-kind inactive:config\n"
            "machine-tx/a-config/pos-replace/mut/calldata/n9-zero-address inactive:config\n"
            "machine-tx/a-config/pos-replace/mut/calldata/n9-duplicate inactive:config\n"
            "machine-tx/a-config/pos-replace/mut/calldata/n11-signature inactive:config\n"
            "machine-tx/a-config/pos-replace/mut/calldata/n12-possession inactive:config\n"
            "machine-tx/a-config/pos-replace/mut/calldata/n13-trailing inactive:config\n"
            "machine-tx/a-config/pos-replace/mut/calldata/s05-candidate-signer inactive:config\n"
            "machine-tx/a-config/pos-add inactive:config\n" "machine-tx/a-config/pos-remove inactive:config\n"
            "machine-tx/a-config/pos-remove/mut/calldata/n7-add-four inactive:config\n"
            "machine-tx/a-migra/pqproof/pos-four-certificates inactive:migra\n"
            "machine-tx/a-config/pqproof/pos-init-reserve inactive:config\n"
            "machine-tx/a-config/pqproof/pos-init-reserve/mut/calldata/n7-reserve-index inactive:config\n"
            "machine-tx/a-config/pqproof/pos-init-reserve/mut/calldata/n8a-epoch-rule inactive:config\n"
            "machine-tx/a-config/pqproof/pos-init-reserve/mut/calldata/n8b-truncated inactive:config\n"
            "machine-tx/a-config/pqproof/pos-init-reserve/mut/calldata/n8c-old-opening inactive:config\n"
            "machine-tx/a-config/pqproof/pos-init-reserve/mut/calldata/n8f-no-addition inactive:config\n"
            "machine-tx/a-config/pqproof/pos-init-reserve/mut/calldata/n8f-duplicate inactive:config\n"
            "machine-tx/a-config/pqproof/pos-init-reserve/mut/pre.world.accounts.0x4f38198374c5f5b85eaec931279c919c3ec0f9e5.storage.0x3550438b409726a1b544ab7c4b3cea9bb069be6d895c0315fa8c17f793549052/n10-overflow inactive:config\n"
            "machine-tx/a-config/pqproof/pos-init-reserve/mut/calldata/n10b-missing-proof inactive:config\n"
            "machine-tx/a-config/pqproof/pos-init-reserve/mut/calldata/n10b-proof-index inactive:config\n"
            "machine-tx/a-config/pqproof/pos-init-reserve/mut/calldata/n10b-extra-proof inactive:config\n"
            "machine-tx/a-config/pqproof/pos-init-reserve/mut/calldata/n13-trailing inactive:config\n"
            "machine-tx/a-config/pqproof/pos-init-reserve/mut/calldata/n12b-key-id inactive:config\n"
            "machine-tx/a-config/pqproof/pos-init-reserve/mut/calldata/n12b-signature inactive:config\n"
            "machine-tx/a-config/pqproof/pos-init-reserve-zero-to-two inactive:config\n"
            "machine-tx/a-config/pqproof/pos-init-reserve-one-to-two inactive:config\n"
            "machine-tx/a-config/pqproof/pos-init-reserve-one-to-two/mut/calldata/n8e-changed-key inactive:config\n"
            "machine-tx/a-config/pqproof/pos-init-reserve-one-to-two/mut/calldata/n8f-same-vector inactive:config\n"
            "machine-tx/a-config/pqproof/pos-publish-last-epoch/mut/calldata/n8g-overflow inactive:config\n"
            "machine-tx/a-config/pqproof/pos-init-reserve-last-epoch inactive:config\n"
            "machine-tx/a-config/pqproof/pos-replace-reserved inactive:config\n"
            "machine-tx/a-config/pqproof/pos-replace-reserved/mut/calldata/n8d-reserve-set inactive:config\n"
            "machine-tx/a-config/pos-twin-p256 inactive:config\n"
            "machine-tx/a-config/pos-twin-p256/mut/calldata/n11-same-key inactive:config\n"
            "machine-tx/a-config/pos-twin-k1 inactive:config\n"
            "machine-tx/a-config/pos-twin-k1/mut/calldata/n11-same-key inactive:config\n"
            "machine-tx/a-updspend/pos inactive:updateAndSpend\n"
            "machine-tx/a-updspend/pos/mut/ctx.action.value inactive:updateAndSpend\n"
            "machine-tx/a-updspend/pos/mut/calldata/n2-zero-blocks inactive:updateAndSpend\n"
            "machine-tx/a-updspend/pos/mut/calldata/n2-zero-blocks-valid-spend inactive:updateAndSpend\n"
            "machine-tx/a-updspend/pos/mut/calldata/n3-block-signature inactive:updateAndSpend\n"
            "machine-tx/a-updspend/pos/mut/calldata/n4-stale-spend inactive:updateAndSpend\n"
            "machine-tx/a-updspend/pos/mut/calldata/n5-call-revert inactive:updateAndSpend\n"
            "machine-tx/a-updspend/pqproof/pos-init-reserve inactive:updateAndSpend\n"
            "machine-tx/a-updspend/pqproof/pos-init-reserve/mut/calldata/n4-trailing inactive:updateAndSpend\n"
            "machine-tx/a-updspend/pqproof/pos-init-reserve-batch inactive:updateAndSpend\n"
            "machine-tx/a-updspend/pqproof/pos-init-reserve-batch/mut/calldata/n8d-zero-two-three inactive:updateAndSpend\n"
            "machine-tx/a-updspend/pos-twin-p256 inactive:updateAndSpend\n"
            "machine-tx/a-updspend/pos-twin-p256/mut/calldata/n3-same-key inactive:updateAndSpend\n"
            "machine-tx/a-updspend/pos-twin-k1 inactive:updateAndSpend\n"
            "machine-tx/a-updspend/pos-twin-k1/mut/calldata/n3-same-key inactive:updateAndSpend\n"
            "machine-tx/a-validate/pqproof/pos-birth pq-birth\n"
            "machine-tx/a-unknown/pos2-delegate-echo inactive:module\n"
            "machine-tx/a-unknown/pos2-delegate-write inactive:module\n"
            "machine-tx/a-pqcert/curve/pqproof/pos inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/ctx.action.value inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n2-zero inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n2-five inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n2-zero-alone inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n3a-grammar inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n3a-commitment inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/pre.world.accounts.0x0fecf05663ad71cb48520005cda9b95db8295f0a.storage.0x990adddccb028b885bf2ceddbae5dccd5734778017110bafa2e908185cadb6fb/n3b-root inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n3c-key-ids inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n3e-index inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n3e-signature inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n3g-missing-proof inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n3g-proof-index inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n3g-key-id inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n3g-signature inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n4-trailing inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pos-publish-zero-root/mut/calldata/n3b-zero-root inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pos-two-certificates inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pos-two-certificates/mut/calldata/n3a-repeated inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/ctx.action.value inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n2-zero inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n2-five inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n2-zero-alone inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n3a-grammar inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/pre.world.accounts.0x0fecf05663ad71cb48520005cda9b95db8295f0a.storage.0x990adddccb028b885bf2ceddbae5dccd5734778017110bafa2e908185cadb6fb/n3b-root inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n3c-key-ids inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n3e-index inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n3e-signature inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n3g-missing-proof inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n3g-proof-index inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n3g-key-id inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n3g-signature inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n4-trailing inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pos-publish-zero-root/mut/calldata/n3b-zero-root inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pos-two-certificates inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pos-two-certificates/mut/calldata/n3b-repeated inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pos-publish-exhausted/mut/calldata/n3d-overflow inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pos-last-epoch inactive:pqCert\n" "machine-tx/a-migra/pos-module inactive:migra\n"
            "machine-tx/a-migra/pos-module/mut/calldata/n2-five inactive:migra\n"
            "machine-tx/a-migra/pos-module/mut/calldata/n4-grammar inactive:migra\n"
            "machine-tx/a-migra/pos-module/mut/pre.world.accounts.0xbfccd87601770f4ae9207050b4199b64dfe6fd0c.storage.0x990adddccb028b885bf2ceddbae5dccd5734778017110bafa2e908185cadb6fb/n4-root inactive:migra\n"
            "machine-tx/a-migra/pos-module/mut/calldata/n5-truncated inactive:migra\n"
            "machine-tx/a-migra/pos-module/mut/calldata/n5-trailing inactive:migra\n"
            "machine-tx/a-migra/pos-module/mut/calldata/n6-module-pair inactive:migra\n"
            "machine-tx/a-migra/pos-module/mut/calldata/n7-signature inactive:migra\n"
            "machine-tx/a-migra/pqproof/pos-certificate-no-module inactive:migra\n"
            "machine-tx/a-migra/pqproof/pos-certificate-no-module/mut/ctx.action.value inactive:migra\n"
            "machine-tx/a-migra/pqproof/pos-certificate-no-module/mut/calldata/n5-trailing inactive:migra\n"
            "machine-tx/a-migra/pqproof/pos-certificate-no-module/mut/calldata/n3-certificate-signature inactive:migra\n"
            "machine-tx/a-pqspend/pos inactive:pqSpend\n"
            "machine-tx/a-pqspend/pos/mut/ctx.action.value inactive:pqSpend\n"
            "machine-tx/a-pqspend/pos/mut/calldata/n2-truncated inactive:pqSpend\n"
            "machine-tx/a-pqspend/pos/mut/calldata/n2-trailing inactive:pqSpend\n"
            "machine-tx/a-pqspend/pos/mut/calldata/n3-expired inactive:pqSpend\n"
            "machine-tx/a-pqspend/pos/mut/pre.world.accounts.0xbec1180ee9c6d14d996f9dc7ade26279834152c6.storage.0x990adddccb028b885bf2ceddbae5dccd5734778017110bafa2e908185cadb6fb/n4-root inactive:pqSpend\n"
            "machine-tx/a-pqspend/pos/mut/pre.world.accounts.0xbec1180ee9c6d14d996f9dc7ade26279834152c6.storage.0x3550438b409726a1b544ab7c4b3cea9bb069be6d895c0315fa8c17f793549052/n5-overflow inactive:pqSpend\n"
            "machine-tx/a-pqspend/pos/mut/calldata/n6-signature inactive:pqSpend\n"
            "machine-tx/a-pqspend/pos/mut/calldata/n7-call-revert inactive:pqSpend\n"
            "machine-tx/a-pqmod/pos inactive:pqSetModule\n"
            "machine-tx/a-pqmod/pos/mut/ctx.action.value inactive:pqSetModule\n"
            "machine-tx/a-pqmod/pos/mut/calldata/n2-truncated inactive:pqSetModule\n"
            "machine-tx/a-pqmod/pos/mut/pre.world.accounts.0xb23705964370542c9ce75e9216683a22c5398d4e.storage.0x990adddccb028b885bf2ceddbae5dccd5734778017110bafa2e908185cadb6fb/n3-root inactive:pqSetModule\n"
            "machine-tx/a-pqmod/pos/mut/calldata/n4-module-pair inactive:pqSetModule\n"
            "machine-tx/a-pqmod/pos/mut/pre.world.accounts.0xb23705964370542c9ce75e9216683a22c5398d4e.storage.0x70cb13fb081c2f8ead723c6713ba7dd56a57753859685f7bb98d194761218c8d/n5-overflow inactive:pqSetModule\n"
            "machine-tx/a-pqmod/pos/mut/calldata/n6-signature inactive:pqSetModule\n"
            "machine-tx/a-pqmod/pos-last-epoch inactive:pqSetModule\n"
            "machine-tx/a-pqmod/pos-last-epoch/mut/pre.world.accounts.0xb23705964370542c9ce75e9216683a22c5398d4e.storage.0x70cb13fb081c2f8ead723c6713ba7dd56a57753859685f7bb98d194761218c8d/n5-overflow inactive:pqSetModule\n"
            "machine-tx/s05/pos-add inactive:config\n"
            "machine-tx/s05/pos-add/mut/calldata/same-post-twice inactive:config\n"
            "machine-tx/s12/reentry-catch inactive:spend\n"
            "machine-tx/s12/reentry-catch/mut/pre.world.accounts.0x000000000000000000000000000000000000c004.fixture.mode/reentry-bubble inactive:spend\n"
            "machine-tx/s14/native-spend-in-execute4337 inactive:spend\n"
            "machine-tx/s16/migra-then-stale-userop inactive:migra\n"
            "machine-tx/s18/config-then-stale-userop inactive:config\n"
            "machine-tx/s23/pqproof/initialize-one-key pq-birth\n"
            "machine-tx/entrypoint/pos-lock-catch inactive:spend\n"
            "machine-tx/entrypoint/pos-lock-catch/mut/pre.world.accounts.0x000000000000000000000000000000000000c004.fixture.mode/bubble inactive:spend\n"
            "machine-tx/a-migra/pos-certificate-same-keys inactive:migra\n"
            "machine-tx/a-migra/pos-k0-no-root-write inactive:migra\n" "sequence/s-01-replay/0 inactive:config\n"
            "sequence/s-01-replay/1 inactive:config\n" "sequence/s-01-replay/2 inactive:config\n"
            "sequence/s-01-replay/3 inactive:config\n" "sequence/s-02-skip/0 inactive:config\n"
            "sequence/s-02-skip/1 inactive:config\n" "sequence/s-03-fork/0 inactive:config\n"
            "sequence/s-03-fork/1 inactive:config\n" "sequence/s-04-replaced-signer/0 inactive:config\n"
            "sequence/s-04-replaced-signer/1 inactive:config\n" "sequence/s-04-replaced-signer/2 inactive:config\n"
            "sequence/s-08-cross-chain/0 inactive:config\n" "sequence/s-08-cross-chain/1 inactive:config\n"
            "sequence/s-08-cross-chain/2 inactive:config\n" "sequence/s-08-cross-chain/3 inactive:config\n"
            "sequence/s-10-certificate-epochs/0 inactive:pqCert\n"
            "sequence/s-10-certificate-epochs/1 inactive:pqCert\n"
            "sequence/s-10-certificate-epochs/2 inactive:pqCert\n"
            "sequence/s-10-certificate-epochs/3 inactive:pqCert\n" "sequence/s-11-after-migra/2 inactive:migra\n"
            "sequence/s-11-after-migra/10 inactive:pqSpend\n" "sequence/s-17-init-reserve/0 inactive:config\n"
            "sequence/s-17-init-reserve/2 inactive:config\n" "sequence/s-17-init-reserve/3 inactive:pqCert\n"
            "sequence/s-20-modules/0 inactive:pqSetModule\n" "sequence/s-20-modules/2 inactive:pqSetModule\n"
            "sequence/s-20-modules/3 inactive:pqSetModule\n" "sequence/s-20-modules/5 inactive:pqSetModule\n"
            "sequence/s-21-native-counter/0 inactive:spend\n" "sequence/s-21-native-counter/1 inactive:spend\n"
            "sequence/s-21-update-counter/0 inactive:config\n" "sequence/s-21-update-counter/1 inactive:config\n"
            "sequence/s-25-pq-spend-snapshot-control/0 inactive:pqSpend\n"
            "sequence/s-25-pq-spend-snapshot-kept-signers/0 inactive:pqCert\n"
            "sequence/s-25-pq-spend-snapshot-kept-signers/1 inactive:pqSpend\n"
            "sequence/s-25-pq-spend-snapshot-kept-signers/2 inactive:pqSpend\n"
            "sequence/s-25-pq-spend-snapshot-kept-signers/3 inactive:pqSpend\n"
            "sequence/s-25-pq-spend-snapshot-reinserted-signer/0 inactive:pqCert\n"
            "sequence/s-25-pq-spend-snapshot-reinserted-signer/1 inactive:pqCert\n"
            "sequence/s-25-pq-spend-snapshot-reinserted-signer/2 inactive:pqSpend\n"
            "sequence/s-25-pq-spend-snapshot-reinserted-signer/3 inactive:pqSpend\n"
            "sequence/s-25-pq-spend-snapshot-reinserted-signer/4 inactive:pqSpend\n"
            "sequence/s-26-migra-after-curve-update/0 inactive:config\n"
            "sequence/s-26-migra-after-curve-update/1 inactive:migra\n"
            "sequence/s-11-after-migra/3 cascade:sequence/s-11-after-migra/2\n"
            "sequence/s-11-after-migra/4 cascade:sequence/s-11-after-migra/2\n"
            "sequence/s-11-after-migra/5 cascade:sequence/s-11-after-migra/2\n"
            "sequence/s-11-after-migra/6 cascade:sequence/s-11-after-migra/2\n"
            "sequence/s-11-after-migra/7 cascade:sequence/s-11-after-migra/2\n"
            "sequence/s-11-after-migra/8 cascade:sequence/s-11-after-migra/2\n"
            "sequence/s-11-after-migra/9 cascade:sequence/s-11-after-migra/2\n"
            "sequence/s-17-init-reserve/1 cascade:sequence/s-17-init-reserve/0\n"
            "sequence/s-20-modules/1 inactive:module\n" "sequence/s-20-modules/4 cascade:sequence/s-20-modules/3\n"
            "sequence/s-20-modules/6 inactive:module\n"
            "sequence/s-26-migra-after-curve-update/2 cascade:sequence/s-26-migra-after-curve-update/0+sequence/s-26-migra-after-curve-update/1\n";
    }
}

/// @notice Expected reds for the candidate and budget bases. Replay selects this list through
/// `ReplayExpectedReds.text`.
/// @dev A separate library keeps each deployed runtime under the EIP-170 code size limit.
library ReplayCandidateReds {
    function text() external pure returns (string memory) {
        return "machine-tx/a-entry/pqproof/pos-birth pq-birth\n"
            "machine-tx/a-entry/pqproof/pos-birth/mut/calldata/account-data-one-byte pq-birth\n"
            "machine-tx/a-init/pqproof/pos-n4-one-key pq-birth\n" "machine-tx/a-init/pqproof/pos-two-keys pq-birth\n"
            "machine-tx/a-init/pqproof/pos-n4-one-key/mut/calldata/n7-key-id pq-birth\n"
            "machine-tx/a-init/pqproof/pos-n4-one-key/mut/calldata/n7-signature pq-birth\n"
            "machine-tx/a-migra/pos-certificate-same-keys inactive:migra\n"
            "machine-tx/a-migra/pos-k0-no-root-write inactive:migra\n" "machine-tx/a-migra/pos-module inactive:migra\n"
            "machine-tx/a-migra/pos-module/mut/calldata/n2-five inactive:migra\n"
            "machine-tx/a-migra/pos-module/mut/calldata/n4-grammar inactive:migra\n"
            "machine-tx/a-migra/pos-module/mut/calldata/n5-trailing inactive:migra\n"
            "machine-tx/a-migra/pos-module/mut/calldata/n5-truncated inactive:migra\n"
            "machine-tx/a-migra/pos-module/mut/calldata/n6-module-pair inactive:migra\n"
            "machine-tx/a-migra/pos-module/mut/calldata/n7-signature inactive:migra\n"
            "machine-tx/a-migra/pos-module/mut/pre.world.accounts.0xbfccd87601770f4ae9207050b4199b64dfe6fd0c.storage.0x990adddccb028b885bf2ceddbae5dccd5734778017110bafa2e908185cadb6fb/n4-root inactive:migra\n"
            "machine-tx/a-migra/pqproof/pos-certificate-no-module inactive:migra\n"
            "machine-tx/a-migra/pqproof/pos-four-certificates inactive:migra\n"
            "machine-tx/a-migra/pqproof/pos-certificate-no-module/mut/ctx.action.value inactive:migra\n"
            "machine-tx/a-migra/pqproof/pos-certificate-no-module/mut/calldata/n3-certificate-signature inactive:migra\n"
            "machine-tx/a-migra/pqproof/pos-certificate-no-module/mut/calldata/n5-trailing inactive:migra\n"
            "machine-tx/a-pqcert/curve/pos-two-certificates inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pos-publish-zero-root/mut/calldata/n3b-zero-root inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pos-two-certificates/mut/calldata/n3a-repeated inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/ctx.action.value inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n2-five inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n2-zero inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n2-zero-alone inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n3a-commitment inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n3a-grammar inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n3c-key-ids inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n3e-index inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n3e-signature inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n3g-key-id inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n3g-missing-proof inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n3g-proof-index inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n3g-signature inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n4-trailing inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/pre.world.accounts.0x0fecf05663ad71cb48520005cda9b95db8295f0a.storage.0x990adddccb028b885bf2ceddbae5dccd5734778017110bafa2e908185cadb6fb/n3b-root inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pos-last-epoch inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pos-two-certificates inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pos-publish-exhausted/mut/calldata/n3d-overflow inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pos-publish-zero-root/mut/calldata/n3b-zero-root inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pos-two-certificates/mut/calldata/n3b-repeated inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/ctx.action.value inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n2-five inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n2-zero inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n2-zero-alone inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n3a-grammar inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n3c-key-ids inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n3e-index inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n3e-signature inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n3g-key-id inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n3g-missing-proof inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n3g-proof-index inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n3g-signature inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n4-trailing inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/pre.world.accounts.0x0fecf05663ad71cb48520005cda9b95db8295f0a.storage.0x990adddccb028b885bf2ceddbae5dccd5734778017110bafa2e908185cadb6fb/n3b-root inactive:pqCert\n"
            "machine-tx/a-pqmod/pos inactive:pqSetModule\n" "machine-tx/a-pqmod/pos-last-epoch inactive:pqSetModule\n"
            "machine-tx/a-pqmod/pos-last-epoch/mut/pre.world.accounts.0xb23705964370542c9ce75e9216683a22c5398d4e.storage.0x70cb13fb081c2f8ead723c6713ba7dd56a57753859685f7bb98d194761218c8d/n5-overflow inactive:pqSetModule\n"
            "machine-tx/a-pqmod/pos/mut/ctx.action.value inactive:pqSetModule\n"
            "machine-tx/a-pqmod/pos/mut/calldata/n2-truncated inactive:pqSetModule\n"
            "machine-tx/a-pqmod/pos/mut/calldata/n4-module-pair inactive:pqSetModule\n"
            "machine-tx/a-pqmod/pos/mut/calldata/n6-signature inactive:pqSetModule\n"
            "machine-tx/a-pqmod/pos/mut/pre.world.accounts.0xb23705964370542c9ce75e9216683a22c5398d4e.storage.0x70cb13fb081c2f8ead723c6713ba7dd56a57753859685f7bb98d194761218c8d/n5-overflow inactive:pqSetModule\n"
            "machine-tx/a-pqmod/pos/mut/pre.world.accounts.0xb23705964370542c9ce75e9216683a22c5398d4e.storage.0x990adddccb028b885bf2ceddbae5dccd5734778017110bafa2e908185cadb6fb/n3-root inactive:pqSetModule\n"
            "machine-tx/a-pqspend/pos inactive:pqSpend\n"
            "machine-tx/a-pqspend/pos/mut/ctx.action.value inactive:pqSpend\n"
            "machine-tx/a-pqspend/pos/mut/calldata/n2-trailing inactive:pqSpend\n"
            "machine-tx/a-pqspend/pos/mut/calldata/n2-truncated inactive:pqSpend\n"
            "machine-tx/a-pqspend/pos/mut/calldata/n3-expired inactive:pqSpend\n"
            "machine-tx/a-pqspend/pos/mut/calldata/n6-signature inactive:pqSpend\n"
            "machine-tx/a-pqspend/pos/mut/calldata/n7-call-revert inactive:pqSpend\n"
            "machine-tx/a-pqspend/pos/mut/pre.world.accounts.0xbec1180ee9c6d14d996f9dc7ade26279834152c6.storage.0x3550438b409726a1b544ab7c4b3cea9bb069be6d895c0315fa8c17f793549052/n5-overflow inactive:pqSpend\n"
            "machine-tx/a-pqspend/pos/mut/pre.world.accounts.0xbec1180ee9c6d14d996f9dc7ade26279834152c6.storage.0x990adddccb028b885bf2ceddbae5dccd5734778017110bafa2e908185cadb6fb/n4-root inactive:pqSpend\n"
            "machine-tx/a-unknown/pos2-delegate-echo inactive:module\n"
            "machine-tx/a-unknown/pos2-delegate-write inactive:module\n"
            "machine-tx/a-validate/pqproof/pos-birth pq-birth\n"
            "machine-tx/s16/migra-then-stale-userop inactive:migra\n"
            "machine-tx/s23/pqproof/initialize-one-key pq-birth\n"
            "sequence/s-10-certificate-epochs/0 inactive:pqCert\n"
            "sequence/s-10-certificate-epochs/1 inactive:pqCert\n"
            "sequence/s-10-certificate-epochs/2 inactive:pqCert\n"
            "sequence/s-10-certificate-epochs/3 inactive:pqCert\n" "sequence/s-11-after-migra/2 inactive:migra\n"
            "sequence/s-11-after-migra/3 cascade:sequence/s-11-after-migra/2\n"
            "sequence/s-11-after-migra/4 cascade:sequence/s-11-after-migra/2\n"
            "sequence/s-11-after-migra/5 cascade:sequence/s-11-after-migra/2\n"
            "sequence/s-11-after-migra/6 cascade:sequence/s-11-after-migra/2\n"
            "sequence/s-11-after-migra/7 cascade:sequence/s-11-after-migra/2\n"
            "sequence/s-11-after-migra/8 cascade:sequence/s-11-after-migra/2\n"
            "sequence/s-11-after-migra/9 cascade:sequence/s-11-after-migra/2\n"
            "sequence/s-11-after-migra/10 inactive:pqSpend\n" "sequence/s-17-init-reserve/3 inactive:pqCert\n"
            "sequence/s-20-modules/0 inactive:pqSetModule\n" "sequence/s-20-modules/1 inactive:module\n"
            "sequence/s-20-modules/2 inactive:pqSetModule\n" "sequence/s-20-modules/3 inactive:pqSetModule\n"
            "sequence/s-20-modules/4 cascade:sequence/s-20-modules/3\n" "sequence/s-20-modules/5 inactive:pqSetModule\n"
            "sequence/s-20-modules/6 inactive:module\n" "sequence/s-25-pq-spend-snapshot-control/0 inactive:pqSpend\n"
            "sequence/s-25-pq-spend-snapshot-kept-signers/0 inactive:pqCert\n"
            "sequence/s-25-pq-spend-snapshot-kept-signers/1 inactive:pqSpend\n"
            "sequence/s-25-pq-spend-snapshot-kept-signers/2 inactive:pqSpend\n"
            "sequence/s-25-pq-spend-snapshot-kept-signers/3 inactive:pqSpend\n"
            "sequence/s-25-pq-spend-snapshot-reinserted-signer/0 inactive:pqCert\n"
            "sequence/s-25-pq-spend-snapshot-reinserted-signer/1 inactive:pqCert\n"
            "sequence/s-25-pq-spend-snapshot-reinserted-signer/2 inactive:pqSpend\n"
            "sequence/s-25-pq-spend-snapshot-reinserted-signer/3 inactive:pqSpend\n"
            "sequence/s-25-pq-spend-snapshot-reinserted-signer/4 inactive:pqSpend\n"
            "sequence/s-26-migra-after-curve-update/1 inactive:migra\n"
            "sequence/s-26-migra-after-curve-update/2 cascade:sequence/s-26-migra-after-curve-update/1\n";
    }
}

/// @notice Expected reds for the post-quantum birth base.
library ReplayPqBirthReds {
    function text() external pure returns (string memory) {
        return "machine-tx/a-migra/pos-certificate-same-keys inactive:migra\n"
            "machine-tx/a-migra/pos-k0-no-root-write inactive:migra\n" "machine-tx/a-migra/pos-module inactive:migra\n"
            "machine-tx/a-migra/pos-module/mut/calldata/n2-five inactive:migra\n"
            "machine-tx/a-migra/pos-module/mut/calldata/n4-grammar inactive:migra\n"
            "machine-tx/a-migra/pos-module/mut/calldata/n5-trailing inactive:migra\n"
            "machine-tx/a-migra/pos-module/mut/calldata/n5-truncated inactive:migra\n"
            "machine-tx/a-migra/pos-module/mut/calldata/n6-module-pair inactive:migra\n"
            "machine-tx/a-migra/pos-module/mut/calldata/n7-signature inactive:migra\n"
            "machine-tx/a-migra/pos-module/mut/pre.world.accounts.0xbfccd87601770f4ae9207050b4199b64dfe6fd0c.storage.0x990adddccb028b885bf2ceddbae5dccd5734778017110bafa2e908185cadb6fb/n4-root inactive:migra\n"
            "machine-tx/a-migra/pqproof/pos-certificate-no-module inactive:migra\n"
            "machine-tx/a-migra/pqproof/pos-four-certificates inactive:migra\n"
            "machine-tx/a-migra/pqproof/pos-certificate-no-module/mut/ctx.action.value inactive:migra\n"
            "machine-tx/a-migra/pqproof/pos-certificate-no-module/mut/calldata/n3-certificate-signature inactive:migra\n"
            "machine-tx/a-migra/pqproof/pos-certificate-no-module/mut/calldata/n5-trailing inactive:migra\n"
            "machine-tx/a-pqcert/curve/pos-two-certificates inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pos-publish-zero-root/mut/calldata/n3b-zero-root inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pos-two-certificates/mut/calldata/n3a-repeated inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/ctx.action.value inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n2-five inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n2-zero inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n2-zero-alone inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n3a-commitment inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n3a-grammar inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n3c-key-ids inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n3e-index inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n3e-signature inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n3g-key-id inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n3g-missing-proof inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n3g-proof-index inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n3g-signature inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/calldata/n4-trailing inactive:pqCert\n"
            "machine-tx/a-pqcert/curve/pqproof/pos/mut/pre.world.accounts.0x0fecf05663ad71cb48520005cda9b95db8295f0a.storage.0x990adddccb028b885bf2ceddbae5dccd5734778017110bafa2e908185cadb6fb/n3b-root inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pos-last-epoch inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pos-two-certificates inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pos-publish-exhausted/mut/calldata/n3d-overflow inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pos-publish-zero-root/mut/calldata/n3b-zero-root inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pos-two-certificates/mut/calldata/n3b-repeated inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/ctx.action.value inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n2-five inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n2-zero inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n2-zero-alone inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n3a-grammar inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n3c-key-ids inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n3e-index inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n3e-signature inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n3g-key-id inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n3g-missing-proof inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n3g-proof-index inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n3g-signature inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/calldata/n4-trailing inactive:pqCert\n"
            "machine-tx/a-pqcert/pq/pqproof/pos/mut/pre.world.accounts.0x0fecf05663ad71cb48520005cda9b95db8295f0a.storage.0x990adddccb028b885bf2ceddbae5dccd5734778017110bafa2e908185cadb6fb/n3b-root inactive:pqCert\n"
            "machine-tx/a-pqmod/pos inactive:pqSetModule\n" "machine-tx/a-pqmod/pos-last-epoch inactive:pqSetModule\n"
            "machine-tx/a-pqmod/pos-last-epoch/mut/pre.world.accounts.0xb23705964370542c9ce75e9216683a22c5398d4e.storage.0x70cb13fb081c2f8ead723c6713ba7dd56a57753859685f7bb98d194761218c8d/n5-overflow inactive:pqSetModule\n"
            "machine-tx/a-pqmod/pos/mut/ctx.action.value inactive:pqSetModule\n"
            "machine-tx/a-pqmod/pos/mut/calldata/n2-truncated inactive:pqSetModule\n"
            "machine-tx/a-pqmod/pos/mut/calldata/n4-module-pair inactive:pqSetModule\n"
            "machine-tx/a-pqmod/pos/mut/calldata/n6-signature inactive:pqSetModule\n"
            "machine-tx/a-pqmod/pos/mut/pre.world.accounts.0xb23705964370542c9ce75e9216683a22c5398d4e.storage.0x70cb13fb081c2f8ead723c6713ba7dd56a57753859685f7bb98d194761218c8d/n5-overflow inactive:pqSetModule\n"
            "machine-tx/a-pqmod/pos/mut/pre.world.accounts.0xb23705964370542c9ce75e9216683a22c5398d4e.storage.0x990adddccb028b885bf2ceddbae5dccd5734778017110bafa2e908185cadb6fb/n3-root inactive:pqSetModule\n"
            "machine-tx/a-pqspend/pos inactive:pqSpend\n"
            "machine-tx/a-pqspend/pos/mut/ctx.action.value inactive:pqSpend\n"
            "machine-tx/a-pqspend/pos/mut/calldata/n2-trailing inactive:pqSpend\n"
            "machine-tx/a-pqspend/pos/mut/calldata/n2-truncated inactive:pqSpend\n"
            "machine-tx/a-pqspend/pos/mut/calldata/n3-expired inactive:pqSpend\n"
            "machine-tx/a-pqspend/pos/mut/calldata/n6-signature inactive:pqSpend\n"
            "machine-tx/a-pqspend/pos/mut/calldata/n7-call-revert inactive:pqSpend\n"
            "machine-tx/a-pqspend/pos/mut/pre.world.accounts.0xbec1180ee9c6d14d996f9dc7ade26279834152c6.storage.0x3550438b409726a1b544ab7c4b3cea9bb069be6d895c0315fa8c17f793549052/n5-overflow inactive:pqSpend\n"
            "machine-tx/a-pqspend/pos/mut/pre.world.accounts.0xbec1180ee9c6d14d996f9dc7ade26279834152c6.storage.0x990adddccb028b885bf2ceddbae5dccd5734778017110bafa2e908185cadb6fb/n4-root inactive:pqSpend\n"
            "machine-tx/a-unknown/pos2-delegate-echo inactive:module\n"
            "machine-tx/a-unknown/pos2-delegate-write inactive:module\n"
            "machine-tx/s16/migra-then-stale-userop inactive:migra\n"
            "sequence/s-10-certificate-epochs/0 inactive:pqCert\n"
            "sequence/s-10-certificate-epochs/1 inactive:pqCert\n"
            "sequence/s-10-certificate-epochs/2 inactive:pqCert\n"
            "sequence/s-10-certificate-epochs/3 inactive:pqCert\n" "sequence/s-11-after-migra/2 inactive:migra\n"
            "sequence/s-11-after-migra/3 cascade:sequence/s-11-after-migra/2\n"
            "sequence/s-11-after-migra/4 cascade:sequence/s-11-after-migra/2\n"
            "sequence/s-11-after-migra/5 cascade:sequence/s-11-after-migra/2\n"
            "sequence/s-11-after-migra/6 cascade:sequence/s-11-after-migra/2\n"
            "sequence/s-11-after-migra/7 cascade:sequence/s-11-after-migra/2\n"
            "sequence/s-11-after-migra/8 cascade:sequence/s-11-after-migra/2\n"
            "sequence/s-11-after-migra/9 cascade:sequence/s-11-after-migra/2\n"
            "sequence/s-11-after-migra/10 inactive:pqSpend\n" "sequence/s-17-init-reserve/3 inactive:pqCert\n"
            "sequence/s-20-modules/0 inactive:pqSetModule\n" "sequence/s-20-modules/1 inactive:module\n"
            "sequence/s-20-modules/2 inactive:pqSetModule\n" "sequence/s-20-modules/3 inactive:pqSetModule\n"
            "sequence/s-20-modules/4 cascade:sequence/s-20-modules/3\n" "sequence/s-20-modules/5 inactive:pqSetModule\n"
            "sequence/s-20-modules/6 inactive:module\n" "sequence/s-25-pq-spend-snapshot-control/0 inactive:pqSpend\n"
            "sequence/s-25-pq-spend-snapshot-kept-signers/0 inactive:pqCert\n"
            "sequence/s-25-pq-spend-snapshot-kept-signers/1 inactive:pqSpend\n"
            "sequence/s-25-pq-spend-snapshot-kept-signers/2 inactive:pqSpend\n"
            "sequence/s-25-pq-spend-snapshot-kept-signers/3 inactive:pqSpend\n"
            "sequence/s-25-pq-spend-snapshot-reinserted-signer/0 inactive:pqCert\n"
            "sequence/s-25-pq-spend-snapshot-reinserted-signer/1 inactive:pqCert\n"
            "sequence/s-25-pq-spend-snapshot-reinserted-signer/2 inactive:pqSpend\n"
            "sequence/s-25-pq-spend-snapshot-reinserted-signer/3 inactive:pqSpend\n"
            "sequence/s-25-pq-spend-snapshot-reinserted-signer/4 inactive:pqSpend\n"
            "sequence/s-26-migra-after-curve-update/1 inactive:migra\n"
            "sequence/s-26-migra-after-curve-update/2 cascade:sequence/s-26-migra-after-curve-update/1\n";
    }
}
