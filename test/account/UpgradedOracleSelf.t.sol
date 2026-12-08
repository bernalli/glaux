// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {GlauxTestBase} from "../base/GlauxTestBase.sol";
import {GlauxRef} from "../lib/GlauxEncoder.sol";
import {UpgradedOracle, ChannelOutcome, UpgradeContext, KnownPortAnswer} from "./UpgradedOracle.sol";
import {
    OracleGuardsBeforeTag,
    OracleIgnoresLock,
    OracleOverflowBeforeTruncation,
    OracleStaleBeforeOverflow,
    OracleBodyBeforeStale,
    OracleNextEpochOnly,
    OracleEpochIgnoresUpgraded,
    OracleEpochReadsHighBits,
    OracleAuthorityBeforeAnchor,
    OracleDestinationBeforeAuthority,
    OracleCurveVotesInPqMode,
    OracleSkipsPredicate,
    OracleTransportValueBeforePayload,
    OracleTransportWithoutModePq,
    OracleForgetsUpdateSelector,
    OracleKnowsHistoricSelector,
    OracleDigestWithoutAccount,
    OracleDigestWithWiderEpoch,
    OracleKnownPortFallsBack,
    OracleKnownPortExtraDelegation
} from "./UpgradedOracleMutants.sol";
import {UpgradedVectors} from "./UpgradedVectors.sol";

/// @notice Tests of the test oracle of the code channel (UpgradedOracle) against examples worked out by hand from
/// spec §8.1 points 3, 4(a) and 5, §5.6 and §5.7, and against two decision tables written here.
/// @dev Each test runs one battery of examples twice: on the reference oracle, which must miss none, and on the
/// mutants that break the rule under test, each of which must miss at least one. A battery is an external view
/// function, so that the memory of a run is released at its return. A battery of examples returns a bit mask of
/// the cells it missed (cell k is bit k); a grid returns the number of cells missed.
/// The examples use no account: the oracle is pure and takes the state word, the slots and the context as inputs.
contract UpgradedOracleSelfTest is GlauxTestBase {
    /// @dev Entry guards admitted, no commitment: enough for a frame with two or more fingerprints.
    uint256 private constant OPEN = ANCHORED | ROTATED;
    uint256 private constant EPOCH_MAX = 2 ** 32 - 1;

    address private constant DESTINATION = 0x2222222222222222222222222222222222222222;
    bytes32 private constant CODE_HASH = 0x3333333333333333333333333333333333333333333333333333333333333333;
    address private constant MODULE_A = address(uint160(0xA11CE));
    address private constant SCHEME_B = address(uint160(0xB0B));
    bytes private constant SCHEME_CODE = hex"600160005260206000f3";

    bytes32 private constant PK_A = keccak256("glaux.test.oracle.key.a");
    bytes32 private constant PK_B = keccak256("glaux.test.oracle.key.b");

    /// @dev Spec §11.2, hashing vectors of the update: account 0x11^20, destination 0x22^20, code hash 0x33^32,
    /// signed epoch 0x01020304.
    bytes32 private constant TYPEHASH = 0xf091746748441496ee9ea2c96649f55ac4872bbc7bb4148a401ad0b5889dc3fc;
    address private constant VECTOR_ACCOUNT = 0x1111111111111111111111111111111111111111;
    bytes32 private constant FOURS = 0x4444444444444444444444444444444444444444444444444444444444444444;
    bytes32 private constant FIVES = 0x5555555555555555555555555555555555555555555555555555555555555555;
    bytes32 private constant H1_STRUCT = 0xc7d43609891eb619be1dd65ed2b0c91b86468a092c1ace7830346d4179e5d7f0;
    bytes32 private constant H1_DIGEST = 0xa82fadee75fae5e851f2b0dba6f24e52783f2c800adf3e7488ff2369049b1c32;
    bytes32 private constant H2_STRUCT = 0x806da9403479265808dcc710fa671baa658769c8e4f0745f29b467d0b00d935c;
    bytes32 private constant H2_DIGEST = 0x35de9658f60032ff29495a033d55c5fbea04a534a7561936535211bb5d2cda5a;

    UpgradedOracle private ref;

    function setUp() public override {
        super.setUp();
        ref = new UpgradedOracle();
    }

    // ============================================================================================== selectors

    /// @notice Spec §5.6 and §5.10: the oracle knows 23 distinct selectors: the ten compact selectors and the
    /// twelve ABI selectors of the test base, and the selector of the update point, 0x0a802238. The value that an
    /// earlier revision gave to execute4337, 0xad7b2e10, is not one of them.
    function test_ORACLE_knownSelectors_theTwentyThree() public {
        assertEq(this.selectorMisses(ref), 0, "known selectors");
        assertGt(this.selectorMisses(new OracleForgetsUpdateSelector()), 0, "mutant: update selector forgotten");
        assertGt(this.selectorMisses(new OracleKnowsHistoricSelector()), 0, "mutant: historic selector known");
    }

    function selectorMisses(UpgradedOracle o) external view returns (uint256 mask) {
        bytes4[23] memory s = o.knownSelectors();
        bytes4[] memory compact = compactSelectors();
        bytes4[] memory abiOnes = abiSelectors();
        for (uint256 i = 0; i < 10; i++) {
            if (s[i] != compact[i]) mask |= 1;
        }
        if (s[10] != bytes4(0x0a802238) || o.SEL_UPGRADE() != bytes4(0x0a802238)) mask |= 2;
        for (uint256 i = 0; i < 12; i++) {
            if (s[11 + i] != abiOnes[i]) mask |= 4;
        }
        for (uint256 i = 0; i < 23; i++) {
            if (!o.isKnownSelector(s[i])) mask |= 8;
            for (uint256 j = 0; j < i; j++) {
                if (s[i] == s[j]) mask |= 16;
            }
        }
        if (o.isKnownSelector(0xad7b2e10)) mask |= 32;
        if (o.isKnownSelector(0x7a3c91e5) || o.isKnownSelector(0x00000000)) mask |= 64;
    }

    // ============================================================================================ known ports

    /// @notice Spec §8.1 point 3: with UPGRADED on and an admissible update module the port is forwarded by one
    /// more DELEGATECALL; with a module that is null, without code or with another code hash the core answers
    /// itself: the ten compact ports revert with the four bytes of NoModule(), validateUserOp returns the word 1,
    /// isValidSignature returns 0xffffffff padded to 32 bytes, with one DELEGATECALL only. ANCHORED, LOCK and
    /// MODE_PQ do not enter. With UPGRADED off the updated branch is not taken.
    function test_ORACLE_knownPorts_closedAnswers() public {
        assertEq(this.knownPortMisses(ref), 0, "known ports");
        assertGt(this.knownPortMisses(new OracleKnownPortFallsBack()), 0, "mutant: base body answers");
        assertGt(this.knownPortMisses(new OracleKnownPortExtraDelegation()), 0, "mutant: second traversal");
    }

    function knownPortMisses(UpgradedOracle o) external pure returns (uint256 mask) {
        uint256 word = uint256(uint160(MODULE_A)) | (uint256(7) << 160);
        bytes4[23] memory s = o.knownSelectors();
        uint256[4] memory states = [UPGRADED, UPGRADED | OPEN, UPGRADED | OPEN | LOCK, UPGRADED | OPEN | MODE_PQ];
        for (uint256 i = 0; i < 12; i++) {
            bytes4 sel = i < 10 ? s[i] : s[i + 1];
            for (uint256 j = 0; j < 4; j++) {
                uint256 st = states[j];
                if (!_forwarded(o.knownPortAnswer(st, sel, word, CODE_HASH, 10, CODE_HASH))) mask |= 1;
                bytes memory closed = i < 10
                    ? abi.encodeWithSignature("NoModule()")
                    : (i == 10 ? abi.encode(uint256(1)) : abi.encodePacked(bytes4(0xffffffff), bytes28(0)));
                if (!_closed(o.knownPortAnswer(st, sel, 7 << 160, 0, 0, 0), i >= 10, closed)) mask |= 2;
                if (!_closed(o.knownPortAnswer(st, sel, word, CODE_HASH, 0, 0), i >= 10, closed)) mask |= 4;
                if (!_closed(o.knownPortAnswer(st, sel, word, CODE_HASH, 10, FOURS), i >= 10, closed)) mask |= 8;
            }
            KnownPortAnswer memory base = o.knownPortAnswer(OPEN, sel, word, CODE_HASH, 10, CODE_HASH);
            if (base.updatedBranch || base.forwarded || base.delegateCalls != 0) mask |= 16;
        }
    }

    function _forwarded(KnownPortAnswer memory a) private pure returns (bool) {
        return a.updatedBranch && a.forwarded && a.delegateCalls == 2 && a.returndata.length == 0;
    }

    function _closed(KnownPortAnswer memory a, bool success, bytes memory returndata) private pure returns (bool) {
        return a.updatedBranch && !a.forwarded && a.delegateCalls == 1 && a.success == success
            && keccak256(a.returndata) == keccak256(returndata) && a.returndata.length == (success ? 32 : 4);
    }

    // ========================================================================================== channel epoch

    /// @notice Spec §8.1 point 4(a): the channel epoch is zero while UPGRADED is off, also with a positive epoch
    /// field in MODULE_SLOT; with UPGRADED on it is the uint32 field of bits 160-191, and bits 192-255 do not
    /// enter it.
    function test_ORACLE_channelEpoch_derivedFromThePreState() public {
        assertEq(this.epochMisses(ref), 0, "channel epoch");
        assertGt(this.epochMisses(new OracleEpochIgnoresUpgraded()), 0, "mutant: UPGRADED ignored");
        assertGt(this.epochMisses(new OracleEpochReadsHighBits()), 0, "mutant: high bits read");
    }

    function epochMisses(UpgradedOracle o) external pure returns (uint256 mask) {
        uint256 a = uint256(uint160(MODULE_A));
        if (o.channelEpoch(OPEN, a | (9 << 160)) != 0) mask |= 1;
        if (o.channelEpoch(OPEN | MODE_PQ, a | (EPOCH_MAX << 160)) != 0) mask |= 2;
        if (o.channelEpoch(OPEN | UPGRADED, a) != 0) mask |= 4;
        if (o.channelEpoch(OPEN | UPGRADED, a | (1 << 160)) != 1) mask |= 8;
        if (o.channelEpoch(OPEN | UPGRADED, a | (7 << 160)) != 7) mask |= 16;
        if (o.channelEpoch(UPGRADED, a | (EPOCH_MAX << 160)) != EPOCH_MAX) mask |= 32;
        if (o.channelEpoch(OPEN | UPGRADED, a | (7 << 160) | (8 << 192)) != 7) mask |= 64;
        if (o.channelEpoch(OPEN | UPGRADED, a | (7 << 160) | (1 << 255)) != 7) mask |= 128;
        // Through the update point: with UPGRADED off and a physical epoch 9, the signed epoch 5 is not stale;
        // with (A, 7) and bits above the field, the signed epoch 8 is not stale.
        bytes memory frame = _validPqFrame(5);
        if (_five(o, OPEN, a | (9 << 160), frame, _validContext()) != ChannelOutcome.Applied) mask |= 256;
        frame = _validPqFrame(8);
        uint256 word = a | (7 << 160) | (8 << 192);
        if (_five(o, OPEN | UPGRADED, word, frame, _validContext()) != ChannelOutcome.Applied) mask |= 512;
    }

    // ==================================================================================== tag and entry guards

    /// @notice Spec §8, precedence of the tag: after the selector of the update point the tag is read before value,
    /// state or slots. A frame of four bytes or a tag other than 0x00 and 0x01 is BadEncoding() in every state,
    /// with LOCK on or off, at value zero and positive.
    function test_ORACLE_tag_readBeforeStateAndValue() public {
        assertEq(this.tagMisses(ref), 0, "tag");
        assertGt(this.tagMisses(new OracleGuardsBeforeTag()), 0, "mutant: guards before the tag");
    }

    function tagMisses(UpgradedOracle o) external pure returns (uint256 mask) {
        uint256[4] memory states = [uint256(0), ROTATED, OPEN | LOCK, OPEN];
        bytes memory body = _validPqFrame(1);
        bytes[4] memory frames = [
            abi.encodePacked(bytes4(0x0a802238)),
            abi.encodePacked(bytes4(0x0a802238), uint8(0x02)),
            UpgradedVectors.withByte(body, 4, 0x7f),
            UpgradedVectors.withByte(body, 4, 0xff)
        ];
        UpgradeContext memory ctx = _validContext();
        for (uint256 i = 0; i < 4; i++) {
            for (uint256 j = 0; j < 4; j++) {
                for (uint256 value = 0; value < 2; value++) {
                    ChannelOutcome got = o.channelOutcome(states[i], 0, value, frames[j], ctx, 0, 0, "");
                    if (got != ChannelOutcome.BadEncoding) mask |= 1 << (i * 4 + j);
                }
            }
        }
    }

    /// @notice Spec §8.1 point 5, entry guards with tag 0x00: ANCHORED on and LOCK off, otherwise BadState(); a
    /// clone with state zero is BadState(). They come before the presence of the signed epoch and before the
    /// exhausted channel, and a positive value does not change them.
    function test_ORACLE_entryGuards_BadState_beforeTheSignedEpoch() public {
        assertEq(this.guardMisses(ref), 0, "entry guards");
        assertGt(this.guardMisses(new OracleIgnoresLock()), 0, "mutant: LOCK ignored");
    }

    function guardMisses(UpgradedOracle o) external pure returns (uint256 mask) {
        uint256[4] memory closed = [uint256(0), ROTATED, OPEN | LOCK, ROTATED | UPGRADED | LOCK];
        uint256 exhausted = uint256(uint160(MODULE_A)) | (EPOCH_MAX << 160);
        bytes memory whole = _validPqFrame(1);
        bytes memory noEpoch = UpgradedVectors.prefix(whole, 5);
        UpgradeContext memory ctx = _validContext();
        for (uint256 i = 0; i < 4; i++) {
            for (uint256 value = 0; value < 2; value++) {
                if (o.upgradeOutcome(closed[i], 0, value, whole, ctx) != ChannelOutcome.BadState) mask |= 1 << i;
                if (o.upgradeOutcome(closed[i], 0, value, noEpoch, ctx) != ChannelOutcome.BadState) mask |= 16 << i;
                ChannelOutcome got = o.upgradeOutcome(closed[i] | UPGRADED, exhausted, value, whole, ctx);
                if (got != ChannelOutcome.BadState) mask |= 256 << i;
            }
        }
        if (_five(o, OPEN, 0, whole, ctx) != ChannelOutcome.Applied) mask |= 1 << 12;
        if (o.upgradeOutcome(OPEN, 0, 1 ether, whole, ctx) != ChannelOutcome.Applied) mask |= 1 << 13;
    }

    // ============================================================================ signed epoch: order of checks

    /// @notice Spec §8.1 point 5, first check after the guards: with fewer than nine bytes the signed epoch is
    /// absent or truncated and the frame is BadEncoding(), also when the channel is exhausted.
    function test_ORACLE_signedEpochAbsentOrTruncated_BadEncoding_alsoWhenExhausted() public {
        assertEq(this.presenceMisses(ref), 0, "presence of the signed epoch");
        assertGt(this.presenceMisses(new OracleOverflowBeforeTruncation()), 0, "mutant: Overflow first");
    }

    function presenceMisses(UpgradedOracle o) external pure returns (uint256 mask) {
        bytes memory whole = _validPqFrame(1);
        uint256 a = uint256(uint160(MODULE_A));
        UpgradeContext memory ctx = _validContext();
        for (uint256 len = 5; len <= 8; len++) {
            bytes memory frame = UpgradedVectors.prefix(whole, len);
            if (_five(o, OPEN, 0, frame, ctx) != ChannelOutcome.BadEncoding) mask |= 1 << (len - 5);
            if (_five(o, OPEN | UPGRADED, a | (7 << 160), frame, ctx) != ChannelOutcome.BadEncoding) mask |= 16;
            ChannelOutcome got = _five(o, OPEN | UPGRADED, a | (EPOCH_MAX << 160), frame, ctx);
            if (got != ChannelOutcome.BadEncoding) mask |= 32 << (len - 5);
        }
        // Nine bytes: the signed epoch is present, and the missing body is the fourth check.
        if (_five(o, OPEN, 0, UpgradedVectors.prefix(whole, 9), ctx) != ChannelOutcome.BadEncoding) mask |= 1 << 10;
    }

    /// @notice Second check: with the channel epoch at 2^32-1 the channel is exhausted and every signed epoch that
    /// is present gives Overflow(), zero and the stale ones included, also with a body that is not well formed.
    function test_ORACLE_exhaustedChannel_Overflow_forEverySignedEpoch() public {
        assertEq(this.exhaustedMisses(ref), 0, "exhausted channel");
        assertGt(this.exhaustedMisses(new OracleStaleBeforeOverflow()), 0, "mutant: stale first");
    }

    function exhaustedMisses(UpgradedOracle o) external pure returns (uint256 mask) {
        uint256 word = uint256(uint160(MODULE_A)) | (EPOCH_MAX << 160);
        uint32[4] memory epochs = [uint32(0), 1, type(uint32).max - 1, type(uint32).max];
        UpgradeContext memory ctx = _validContext();
        for (uint256 i = 0; i < 4; i++) {
            bytes memory whole = _validPqFrame(epochs[i]);
            if (_five(o, OPEN | UPGRADED, word, whole, ctx) != ChannelOutcome.Overflow) mask |= 1 << i;
            bytes memory headOnly = UpgradedVectors.prefix(whole, 9);
            if (_five(o, OPEN | UPGRADED, word, headOnly, ctx) != ChannelOutcome.Overflow) mask |= 16 << i;
            bytes memory longer = abi.encodePacked(whole, bytes1(0));
            if (_five(o, OPEN | UPGRADED | MODE_PQ, word, longer, ctx) != ChannelOutcome.Overflow) mask |= 256 << i;
        }
        // One below the maximum is not exhausted: the last epoch can still be delivered.
        word = uint256(uint160(MODULE_A)) | ((EPOCH_MAX - 1) << 160);
        bytes memory last = _validPqFrame(type(uint32).max);
        if (_five(o, OPEN | UPGRADED, word, last, ctx) != ChannelOutcome.Applied) mask |= 1 << 12;
    }

    /// @notice Third check: a signed epoch that is not above the channel epoch, zero included, is BadState() before
    /// the body is read, also with a body that is not well formed. Every signed epoch above it is admissible:
    /// the next one, a jump and 2^32-1.
    function test_ORACLE_staleSignedEpoch_BadState_beforeTheBody_andEveryHigherOneAdmitted() public {
        assertEq(this.staleMisses(ref), 0, "stale signed epoch");
        assertGt(this.staleMisses(new OracleBodyBeforeStale()), 0, "mutant: body first");
        assertGt(this.staleMisses(new OracleNextEpochOnly()), 0, "mutant: only the next epoch");
    }

    function staleMisses(UpgradedOracle o) external pure returns (uint256 mask) {
        uint256 word = uint256(uint160(MODULE_A)) | (7 << 160);
        UpgradeContext memory ctx = _validContext();
        uint32[3] memory stale = [uint32(0), 6, 7];
        for (uint256 i = 0; i < 3; i++) {
            bytes memory whole = _validPqFrame(stale[i]);
            if (_five(o, OPEN | UPGRADED, word, whole, ctx) != ChannelOutcome.BadState) mask |= 1 << i;
            bytes memory headOnly = UpgradedVectors.prefix(whole, 9);
            if (_five(o, OPEN | UPGRADED, word, headOnly, ctx) != ChannelOutcome.BadState) mask |= 8 << i;
            bytes memory longer = abi.encodePacked(whole, bytes1(0));
            if (_five(o, OPEN | UPGRADED, word, longer, ctx) != ChannelOutcome.BadState) mask |= 64 << i;
        }
        if (_five(o, OPEN, 0, _validPqFrame(0), ctx) != ChannelOutcome.BadState) mask |= 1 << 9;
        if (_five(o, OPEN, 0, UpgradedVectors.prefix(_validPqFrame(0), 9), ctx) != ChannelOutcome.BadState) {
            mask |= 1 << 10;
        }
        uint32[4] memory fresh = [uint32(8), 12, 1007, type(uint32).max];
        for (uint256 i = 0; i < 4; i++) {
            if (_five(o, OPEN | UPGRADED, word, _validPqFrame(fresh[i]), ctx) != ChannelOutcome.Applied) {
                mask |= 1 << (11 + i);
            }
        }
        if (_five(o, OPEN, 0, _validPqFrame(5), ctx) != ChannelOutcome.Applied) mask |= 1 << 15;
    }

    // ======================================================================================= body: fourth check

    /// @notice Spec §5.6, fourth check with two or more fingerprints, in the closed order: grammar and exact end
    /// (BadEncoding); the root of the opening against the whole anchor (BadConfig); the PqPair (BadAuth, and
    /// BadState when the SLH verifier does not answer); the destination (NoModule).
    function test_ORACLE_body_pqVotes_closedOrder() public {
        assertEq(this.pqBodyMisses(ref), 0, "body with a PqPair");
        assertGt(this.pqBodyMisses(new OracleAuthorityBeforeAnchor()), 0, "mutant: authority before the anchor");
        assertGt(this.pqBodyMisses(new OracleDestinationBeforeAuthority()), 0, "mutant: destination first");
        assertGt(this.pqBodyMisses(new OracleSkipsPredicate()), 0, "mutant: predicate skipped");
    }

    function pqBodyMisses(UpgradedOracle o) external view returns (uint256 mask) {
        bytes memory frame = _validPqFrame(1);
        UpgradeContext memory ctx = _validContext();
        if (_five(o, OPEN, 0, frame, ctx) != ChannelOutcome.Applied) mask |= 1;
        // MODE_PQ does not change a body with two fingerprints, and no commitment is opened.
        if (_five(o, OPEN | MODE_PQ | (uint256(FOURS) << 64), 0, frame, ctx) != ChannelOutcome.Applied) mask |= 2;

        // Everything wrong at once: each earlier step wins.
        UpgradeContext memory bad = _validContext();
        bad.signaturesValid = false;
        bad.destinationCodeLength = 0;
        if (_five(o, OPEN, 0, frame, bad) != ChannelOutcome.BadAuth) mask |= 4;
        bad.anchor = FIVES;
        if (_five(o, OPEN, 0, frame, bad) != ChannelOutcome.BadConfig) mask |= 8;
        bytes memory longer = abi.encodePacked(frame, bytes1(0));
        if (_five(o, OPEN, 0, longer, bad) != ChannelOutcome.BadEncoding) mask |= 16;
        if (_five(o, OPEN, 0, UpgradedVectors.prefix(frame, frame.length - 1), bad) != ChannelOutcome.BadEncoding) {
            mask |= 32;
        }

        // The verifier does not answer: BadState, whatever the verdict on the signatures would be.
        UpgradeContext memory fault = _validContext();
        fault.verifierFault = true;
        if (_five(o, OPEN, 0, frame, fault) != ChannelOutcome.BadState) mask |= 64;
        fault.signaturesValid = false;
        if (_five(o, OPEN, 0, frame, fault) != ChannelOutcome.BadState) mask |= 128;
        fault.anchor = FIVES;
        if (_five(o, OPEN, 0, frame, fault) != ChannelOutcome.BadConfig) mask |= 256;

        // The destination: null in the frame, without code, with another code hash.
        UpgradeContext memory dest = _validContext();
        dest.destinationCodeLength = 0;
        if (_five(o, OPEN, 0, frame, dest) != ChannelOutcome.NoModule) mask |= 512;
        dest = _validContext();
        dest.destinationCodeHash = FOURS;
        if (_five(o, OPEN, 0, frame, dest) != ChannelOutcome.NoModule) mask |= 1024;
        bytes memory nullDestination = _pqFrame(1, address(0), _ids(), 0, PK_A, 1, PK_B);
        if (_five(o, OPEN, 0, nullDestination, ctx) != ChannelOutcome.NoModule) mask |= 2048;
        mask |= this.pqPredicateMisses(o) << 12;
    }

    /// @dev Spec §6.2, conditions that need no verifier, one at a time, with the verdict on the signatures set to
    /// valid: equal indices; falling indices; a position with no fingerprint; rising indices on equal
    /// fingerprints; a key that is not the preimage of its fingerprint. Each is BadAuth, after the anchor.
    function pqPredicateMisses(UpgradedOracle o) external pure returns (uint256 mask) {
        bytes32[4] memory ids = _ids();
        bytes32 root = GlauxRef.pqRoot(1, ids);
        UpgradeContext memory ctx = _validContext();
        ctx.anchor = root;
        bytes[6] memory frames = [
            _pqFrame(1, DESTINATION, ids, 0, PK_A, 0, PK_A),
            _pqFrame(1, DESTINATION, ids, 1, PK_B, 0, PK_A),
            _pqFrame(1, DESTINATION, ids, 0, PK_A, 2, PK_B),
            _pqFrame(1, DESTINATION, ids, 0, PK_B, 1, PK_B),
            _pqFrame(1, DESTINATION, ids, 0, PK_A, 1, PK_A),
            _pqFrame(1, DESTINATION, ids, 2, PK_A, 3, PK_B)
        ];
        for (uint256 i = 0; i < 6; i++) {
            if (!o.shapeOf(frames[i]).wellFormed) mask |= 1 << i;
            if (_five(o, OPEN, 0, frames[i], ctx) != ChannelOutcome.BadAuth) mask |= 64 << i;
        }
        // Rising indices on two positions that hold the same fingerprint.
        bytes32[4] memory twins = _ids();
        twins[1] = twins[0];
        ctx.anchor = GlauxRef.pqRoot(1, twins);
        bytes memory frame = _pqFrame(1, DESTINATION, twins, 0, PK_A, 1, PK_A);
        if (_five(o, OPEN, 0, frame, ctx) != ChannelOutcome.BadAuth) mask |= 1 << 12;
        // Positions 1 and 3 of a vector with four fingerprints: the predicate holds.
        bytes32[4] memory four = [keccak256("x"), ids[0], keccak256("y"), ids[1]];
        ctx.anchor = GlauxRef.pqRoot(1, four);
        frame = _pqFrame(1, DESTINATION, four, 1, PK_A, 3, PK_B);
        if (_five(o, OPEN, 0, frame, ctx) != ChannelOutcome.Applied) mask |= 1 << 13;
    }

    /// @notice Fourth check with fewer than two fingerprints: the null opening counts zero fingerprints; with
    /// MODE_PQ on the frame is BadConfig() without curve authentication; with MODE_PQ off the commitment of the
    /// CurveOpening must open the high 192 bits of the state word, otherwise BadConfig(); two revealed keys that
    /// are equal do not authorise (BadAuth). A fault of the SLH verifier does not concern curve votes.
    function test_ORACLE_body_curveVotes_closedOrder() public {
        assertEq(this.curveBodyMisses(ref), 0, "body with curve votes");
        assertGt(this.curveBodyMisses(new OracleCurveVotesInPqMode()), 0, "mutant: curve votes in PQ mode");
        assertGt(this.curveBodyMisses(new OracleSkipsPredicate()), 0, "mutant: predicate skipped");
        assertGt(this.curveBodyMisses(new OracleAuthorityBeforeAnchor()), 0, "mutant: authority before anchor");
    }

    function curveBodyMisses(UpgradedOracle o) external pure returns (uint256 mask) {
        bytes memory frame = UpgradedVectors.curveFrame();
        // The commitment of the vector, from the reference formula of the test library.
        bytes32[4] memory slotHashes = [
            GlauxRef.slotHash(3, UpgradedVectors.rep(0x11, 20)),
            GlauxRef.slotHash(3, UpgradedVectors.rep(0x22, 20)),
            CODE_HASH,
            bytes32(0)
        ];
        bytes32 c = GlauxRef.commitC(3, slotHashes, FOURS);
        if (o.shapeOf(frame).curveConfig != c || o.shapeOf(frame).m != 0) mask |= 1;
        uint256 st = OPEN | (uint256(c) & ~LOW64) | 0x0003000000000005;
        UpgradeContext memory ctx = _validContext();
        ctx.anchor = bytes32(0);
        if (_five(o, st, 0, frame, ctx) != ChannelOutcome.Applied) mask |= 2;
        ctx.verifierFault = true;
        if (_five(o, st, 0, frame, ctx) != ChannelOutcome.Applied) mask |= 4;
        ctx.verifierFault = false;

        UpgradeContext memory bad = _validContext();
        bad.anchor = bytes32(0);
        bad.signaturesValid = false;
        bad.destinationCodeLength = 0;
        if (_five(o, st, 0, frame, bad) != ChannelOutcome.BadAuth) mask |= 8;
        if (_five(o, st ^ (1 << 64), 0, frame, bad) != ChannelOutcome.BadConfig) mask |= 16;
        if (_five(o, st ^ (1 << 255), 0, frame, bad) != ChannelOutcome.BadConfig) mask |= 32;
        if (_five(o, st | MODE_PQ, 0, frame, ctx) != ChannelOutcome.BadConfig) mask |= 64;
        bad.anchor = FIVES;
        if (_five(o, st, 0, frame, bad) != ChannelOutcome.BadConfig) mask |= 128;

        // The second revealed key equal to the first: bytes [216, 236) take the value of bytes [195, 215).
        bytes memory twins = bytes.concat(frame);
        for (uint256 i = 0; i < 20; i++) {
            twins[216 + i] = 0x11;
        }
        slotHashes[1] = slotHashes[0];
        uint256 twinState = OPEN | (uint256(GlauxRef.commitC(3, slotHashes, FOURS)) & ~LOW64);
        if (_five(o, twinState, 0, twins, ctx) != ChannelOutcome.BadAuth) mask |= 256;

        // One fingerprint: the opening has epoch 1 and one non-zero position; the anchor is its root.
        bytes memory one = bytes.concat(frame);
        one[64] = 0x01;
        for (uint256 i = 0; i < 32; i++) {
            one[65 + i] = 0x77;
        }
        bytes32[4] memory ids;
        ids[0] = 0x7777777777777777777777777777777777777777777777777777777777777777;
        ctx.anchor = GlauxRef.pqRoot(1, ids);
        if (o.shapeOf(one).m != 1 || _five(o, st, 0, one, ctx) != ChannelOutcome.Applied) mask |= 512;
        if (_five(o, st | MODE_PQ, 0, one, ctx) != ChannelOutcome.BadConfig) mask |= 1024;
        ctx.anchor = bytes32(0);
        if (_five(o, st, 0, one, ctx) != ChannelOutcome.BadConfig) mask |= 2048;
    }

    // ================================================================================================ transport

    /// @notice Spec §8.1 point 4(a), tag 0x01, in the closed order: the payload (empty, or starting with a known
    /// selector: BadEncoding, also with a positive value); the value (an admitted payload with a positive value
    /// is credited before the state is read); the state (ANCHORED, MODE_PQ and UPGRADED on and LOCK off, otherwise
    /// NoModule); the PQ scheme pair (null, without code or with another hash: NoModule); then the delegation.
    function test_ORACLE_transport_closedOrder() public {
        assertEq(this.transportMisses(ref), 0, "transport");
        assertGt(this.transportMisses(new OracleTransportValueBeforePayload()), 0, "mutant: value first");
        assertGt(this.transportMisses(new OracleTransportWithoutModePq()), 0, "mutant: MODE_PQ not required");
        assertGt(this.transportMisses(new OracleForgetsUpdateSelector()), 0, "mutant: update selector admitted");
        assertGt(this.transportMisses(new OracleKnowsHistoricSelector()), 0, "mutant: historic selector refused");
    }

    function transportMisses(UpgradedOracle o) external pure returns (uint256 mask) {
        mask = _transportPayloadMisses(o);
        mask |= _transportStateMisses(o);
    }

    function _transportPayloadMisses(UpgradedOracle o) private pure returns (uint256 mask) {
        uint256 ready = ANCHORED | MODE_PQ | UPGRADED | ROTATED;
        uint256 scheme = uint256(uint160(SCHEME_B)) | (uint256(3) << 160);
        bytes32 schemeHash = keccak256(SCHEME_CODE);
        bytes memory unknown = _transport(abi.encodePacked(bytes4(0x7a3c91e5), FOURS));

        ChannelOutcome got = o.transportOutcome(ready, 0, unknown, scheme, schemeHash, SCHEME_CODE);
        if (got != ChannelOutcome.Delegated) mask |= 1;
        // The payload first, whatever the value and the state.
        bytes memory empty = _transport("");
        bytes memory inner = _transport(abi.encodePacked(bytes4(0x0a802238), uint8(1), bytes4(0x7a3c91e5)));
        for (uint256 value = 0; value < 2; value++) {
            got = o.transportOutcome(ready, value, empty, scheme, schemeHash, SCHEME_CODE);
            if (got != ChannelOutcome.BadEncoding) mask |= 2;
            if (o.transportOutcome(0, value, empty, 0, 0, "") != ChannelOutcome.BadEncoding) mask |= 4;
            got = o.transportOutcome(ready, value, inner, scheme, schemeHash, SCHEME_CODE);
            if (got != ChannelOutcome.BadEncoding) mask |= 8;
        }
        // One to three bytes and the historic selector are unknown calldata.
        bytes[4] memory admitted = [
            _transport(hex"0a"),
            _transport(hex"0a80"),
            _transport(hex"0a8022"),
            _transport(abi.encodePacked(bytes4(0xad7b2e10), FOURS))
        ];
        for (uint256 i = 0; i < 4; i++) {
            got = o.transportOutcome(ready, 0, admitted[i], scheme, schemeHash, SCHEME_CODE);
            if (got != ChannelOutcome.Delegated) mask |= 16 << i;
            // A positive value is credited before the state: also on a clone with state zero and no scheme.
            if (o.transportOutcome(0, 1, admitted[i], 0, 0, "") != ChannelOutcome.Credited) mask |= 256 << i;
        }
    }

    function _transportStateMisses(UpgradedOracle o) private pure returns (uint256 mask) {
        uint256 ready = ANCHORED | MODE_PQ | UPGRADED | ROTATED;
        uint256 scheme = uint256(uint160(SCHEME_B)) | (uint256(3) << 160);
        bytes32 schemeHash = keccak256(SCHEME_CODE);
        bytes memory unknown = _transport(abi.encodePacked(bytes4(0x7a3c91e5), FOURS));
        // The state, at value zero: each of the four conditions alone closes the transport.
        uint256[4] memory closed = [ready & ~ANCHORED, ready & ~MODE_PQ, ready & ~UPGRADED, ready | LOCK];
        for (uint256 i = 0; i < 4; i++) {
            if (o.transportOutcome(closed[i], 0, unknown, scheme, schemeHash, SCHEME_CODE) != ChannelOutcome.NoModule) {
                mask |= 4096 << i;
            }
        }
        // The PQ scheme pair.
        if (o.transportOutcome(ready, 0, unknown, 3 << 160, 0, "") != ChannelOutcome.NoModule) mask |= 1 << 16;
        if (o.transportOutcome(ready, 0, unknown, scheme, schemeHash, "") != ChannelOutcome.NoModule) mask |= 1 << 17;
        if (o.transportOutcome(ready, 0, unknown, scheme, FOURS, SCHEME_CODE) != ChannelOutcome.NoModule) {
            mask |= 1 << 18;
        }
        if (o.transportOutcome(ready, 0, unknown, scheme, schemeHash, hex"00") != ChannelOutcome.NoModule) {
            mask |= 1 << 19;
        }
    }

    /// @notice Each of the 23 known selectors at the head of the payload is BadEncoding(), alone and followed by a
    /// body, at value zero and positive.
    function test_ORACLE_transport_everyKnownSelector_BadEncoding() public {
        assertEq(this.knownPayloadMisses(ref), 0, "known payloads");
        assertGt(this.knownPayloadMisses(new OracleForgetsUpdateSelector()), 0, "mutant: update selector admitted");
        assertGt(this.knownPayloadMisses(new OracleTransportValueBeforePayload()), 0, "mutant: value first");
    }

    function knownPayloadMisses(UpgradedOracle o) external view returns (uint256 mask) {
        uint256 ready = ANCHORED | MODE_PQ | UPGRADED | ROTATED;
        uint256 scheme = uint256(uint160(SCHEME_B)) | (uint256(3) << 160);
        bytes32 schemeHash = keccak256(SCHEME_CODE);
        bytes4[23] memory s = ref.knownSelectors();
        for (uint256 i = 0; i < 23; i++) {
            for (uint256 value = 0; value < 2; value++) {
                bytes memory alone = _transport(abi.encodePacked(s[i]));
                bytes memory withBody = _transport(abi.encodePacked(s[i], FIVES, FOURS));
                ChannelOutcome got = o.transportOutcome(ready, value, alone, scheme, schemeHash, SCHEME_CODE);
                if (got != ChannelOutcome.BadEncoding) mask |= 1 << i;
                got = o.transportOutcome(ready, value, withBody, scheme, schemeHash, SCHEME_CODE);
                if (got != ChannelOutcome.BadEncoding) mask |= 1 << i;
            }
        }
    }

    // =================================================================================================== digest

    /// @notice Spec §5.7 and §11.2: the type hash, and the two hashing vectors of the update with their struct
    /// hashes and digests. Changing the account, the destination, the code hash, the signed epoch or the authority
    /// changes the digest; the chain id, the channel epoch and the epoch of the PQ scheme are not inputs.
    function test_ORACLE_upgradeDigest_vectorsAndMutations() public {
        assertEq(this.digestMisses(ref), 0, "digest");
        assertGt(this.digestMisses(new OracleDigestWithoutAccount()), 0, "mutant: account not bound");
        assertGt(this.digestMisses(new OracleDigestWithWiderEpoch()), 0, "mutant: wider epoch signed");
        vm.chainId(1);
        assertEq(this.digestMisses(ref), 0, "digest on another chain");
    }

    function digestMisses(UpgradedOracle o) external view returns (uint256 mask) {
        uint32 n = 0x01020304;
        if (o.UPGRADE_TYPEHASH() != TYPEHASH) mask |= 1;
        if (o.upgradeStructHash(DESTINATION, CODE_HASH, n, bytes32(0), FOURS) != H1_STRUCT) mask |= 2;
        if (o.upgradeDigest(VECTOR_ACCOUNT, DESTINATION, CODE_HASH, n, bytes32(0), FOURS) != H1_DIGEST) mask |= 4;
        if (o.upgradeStructHash(DESTINATION, CODE_HASH, n, FIVES, bytes32(0)) != H2_STRUCT) mask |= 8;
        if (o.upgradeDigest(VECTOR_ACCOUNT, DESTINATION, CODE_HASH, n, FIVES, bytes32(0)) != H2_DIGEST) mask |= 16;

        bytes32 d = o.upgradeDigest(VECTOR_ACCOUNT, DESTINATION, CODE_HASH, n, FIVES, bytes32(0));
        if (o.upgradeDigest(MODULE_A, DESTINATION, CODE_HASH, n, FIVES, bytes32(0)) == d) mask |= 32;
        if (o.upgradeDigest(VECTOR_ACCOUNT, MODULE_A, CODE_HASH, n, FIVES, bytes32(0)) == d) mask |= 64;
        if (o.upgradeDigest(VECTOR_ACCOUNT, DESTINATION, FOURS, n, FIVES, bytes32(0)) == d) mask |= 128;
        if (o.upgradeDigest(VECTOR_ACCOUNT, DESTINATION, CODE_HASH, n + 1, FIVES, bytes32(0)) == d) mask |= 256;
        if (o.upgradeDigest(VECTOR_ACCOUNT, DESTINATION, CODE_HASH, n, FOURS, bytes32(0)) == d) mask |= 512;
        if (o.upgradeDigest(VECTOR_ACCOUNT, DESTINATION, CODE_HASH, n, FIVES, FOURS) == d) mask |= 1024;

        // The digest that the votes of a frame must sign: the fields of the frame and the root of its opening.
        bytes memory frame = _validPqFrame(n);
        bytes32 root = GlauxRef.pqRoot(1, _ids());
        bytes32 expected =
            GlauxRef.wrap(VECTOR_ACCOUNT, keccak256(abi.encode(TYPEHASH, DESTINATION, CODE_HASH, n, root, bytes32(0))));
        if (o.frameDigest(VECTOR_ACCOUNT, frame) != expected) mask |= 2048;
        // The curve vector signs the first hashing vector's fields with its own commitment.
        bytes memory curve = UpgradedVectors.curveFrame();
        bytes32 c = o.shapeOf(curve).curveConfig;
        expected =
            GlauxRef.wrap(VECTOR_ACCOUNT, keccak256(abi.encode(TYPEHASH, DESTINATION, CODE_HASH, n, bytes32(0), c)));
        if (o.frameDigest(VECTOR_ACCOUNT, curve) != expected) mask |= 4096;
    }

    // ============================================================================ decision table: update point

    /// @notice Property of the update point over the grid tag x state x value x channel epoch x signed epoch x body:
    /// the oracle agrees with the decision table of spec §8.1 point 5 written below, cell by cell. Signed epochs
    /// are computed as mathematical integers, kept when they fit 32 bits and tried once per value.
    function test_ORACLE_property_updatePoint_grid() public {
        (uint256 misses, uint256 cells) = this.updateGrid(ref);
        assertEq(misses, 0, "the oracle and the table disagree");
        assertGt(cells, 2000, "grid too small");
        _gridMutant(new OracleGuardsBeforeTag(), "guards before the tag");
        _gridMutant(new OracleIgnoresLock(), "LOCK ignored");
        _gridMutant(new OracleOverflowBeforeTruncation(), "Overflow before the presence check");
        _gridMutant(new OracleStaleBeforeOverflow(), "stale before Overflow");
    }

    /// @notice The same grid detects the mutants of the signed epoch and of the channel epoch.
    function test_ORACLE_property_updatePoint_grid_epochMutants() public {
        (uint256 misses,) = this.updateGrid(ref);
        assertEq(misses, 0, "the oracle and the table disagree");
        _gridMutant(new OracleBodyBeforeStale(), "body before the stale check");
        _gridMutant(new OracleNextEpochOnly(), "only the next epoch");
        _gridMutant(new OracleEpochIgnoresUpgraded(), "UPGRADED ignored in the epoch");
        _gridMutant(new OracleEpochReadsHighBits(), "high bits in the epoch");
    }

    function _gridMutant(UpgradedOracle mutant, string memory name) private view {
        (uint256 misses,) = this.updateGrid(mutant);
        assertGt(misses, 0, string.concat("the grid does not detect the mutant: ", name));
    }

    struct GridCell {
        uint256 st;
        uint256 word;
        uint256 u;
        uint256 value;
        ChannelOutcome body;
    }

    function updateGrid(UpgradedOracle o) external view returns (uint256 misses, uint256 cells) {
        bytes memory good = UpgradedVectors.curveFrame();
        uint256 commitment = uint256(ref.shapeOf(good).curveConfig) & ~LOW64;
        bytes[5] memory bodies = [
            good,
            UpgradedVectors.prefix(good, good.length - 1),
            abi.encodePacked(good, bytes1(0)),
            UpgradedVectors.withByte(good, 193, 0x24),
            good
        ];
        uint256[4] memory states = [uint256(0), ROTATED | commitment, OPEN | commitment | LOCK, OPEN | commitment];
        uint256[6] memory epochs = [uint256(0), 0, 1, 7, EPOCH_MAX - 1, EPOCH_MAX];
        GridCell memory cell;
        for (uint256 s = 0; s < 4; s++) {
            for (uint256 e = 0; e < 6; e++) {
                // Two pre-states with channel epoch zero: UPGRADED off over a physical epoch 9, and UPGRADED on
                // over epoch 0. Bits above the epoch field are set in every word.
                cell.u = epochs[e];
                cell.st = states[s] | (e == 0 ? 0 : UPGRADED);
                cell.word = uint256(uint160(MODULE_A)) | ((e == 0 ? 9 : epochs[e]) << 160) | (uint256(0xabcd) << 192);
                for (cell.value = 0; cell.value < 2; cell.value++) {
                    for (uint256 b = 0; b < 5; b++) {
                        cell.body = b == 0 ? ChannelOutcome.Applied : ChannelOutcome.BadEncoding;
                        if (b == 4) cell.body = ChannelOutcome.BadConfig;
                        (uint256 m, uint256 c) = _gridRow(o, cell, bodies[b], b == 4);
                        misses += m;
                        cells += c;
                    }
                }
            }
        }
    }

    /// @dev One pre-state and one body against every tag and every signed epoch.
    function _gridRow(UpgradedOracle o, GridCell memory cell, bytes memory body, bool wrongAnchor)
        private
        pure
        returns (uint256 misses, uint256 cells)
    {
        UpgradeContext memory ctx = _validContext();
        ctx.anchor = wrongAnchor ? FIVES : bytes32(0);
        misses = _tagCells(o, cell, body, ctx) + _truncatedCells(o, cell, body, ctx);
        cells = 7;
        // Tag 0x00, signed epochs as integers: 0, u - 1, u, u + 1, u + 1000, 2^32 - 1.
        int256 u = int256(cell.u);
        int256[6] memory candidates = [int256(0), u - 1, u, u + 1, u + 1000, int256(EPOCH_MAX)];
        for (uint256 i = 0; i < 6; i++) {
            if (candidates[i] < 0 || candidates[i] > int256(EPOCH_MAX)) continue;
            bool repeated;
            for (uint256 j = 0; j < i; j++) {
                if (candidates[j] == candidates[i]) repeated = true;
            }
            if (repeated) continue;
            misses += _epochCell(o, cell, body, ctx, uint256(candidates[i]));
            cells++;
        }
    }

    /// @dev Tag absent and two tags other than 0x00 and 0x01: BadEncoding in every pre-state.
    function _tagCells(UpgradedOracle o, GridCell memory cell, bytes memory body, UpgradeContext memory ctx)
        private
        pure
        returns (uint256 misses)
    {
        bytes[3] memory tagged = [
            abi.encodePacked(bytes4(0x0a802238)),
            UpgradedVectors.withByte(body, 4, 0x02),
            UpgradedVectors.withByte(body, 4, 0xff)
        ];
        for (uint256 i = 0; i < 3; i++) {
            ChannelOutcome got = o.upgradeOutcome(cell.st, cell.word, cell.value, tagged[i], ctx);
            if (got != ChannelOutcome.BadEncoding) misses++;
        }
    }

    /// @dev Tag 0x00 with the signed epoch absent or truncated to 1, 2, 3 bytes.
    function _truncatedCells(UpgradedOracle o, GridCell memory cell, bytes memory body, UpgradeContext memory ctx)
        private
        pure
        returns (uint256 misses)
    {
        for (uint256 len = 5; len <= 8; len++) {
            bytes memory cut = UpgradedVectors.prefix(body, len);
            ChannelOutcome got = o.upgradeOutcome(cell.st, cell.word, cell.value, cut, ctx);
            if (got != _table(cell, false, 0)) misses++;
        }
    }

    function _epochCell(UpgradedOracle o, GridCell memory cell, bytes memory body, UpgradeContext memory ctx, uint256 n)
        private
        pure
        returns (uint256)
    {
        bytes memory frame = UpgradedVectors.withEpoch(body, uint32(n));
        ChannelOutcome got = o.upgradeOutcome(cell.st, cell.word, cell.value, frame, ctx);
        return got == _table(cell, true, n) ? 0 : 1;
    }

    /// @dev Spec §8.1 point 5 as a table, for a frame with tag 0x00: guards; presence of the signed epoch;
    /// exhausted channel; stale epoch; then what the body gives.
    function _table(GridCell memory cell, bool epochPresent, uint256 n) private pure returns (ChannelOutcome) {
        if ((cell.st & ANCHORED) == 0 || (cell.st & LOCK) != 0) return ChannelOutcome.BadState;
        if (!epochPresent) return ChannelOutcome.BadEncoding;
        if (cell.u == EPOCH_MAX) return ChannelOutcome.Overflow;
        if (n <= cell.u) return ChannelOutcome.BadState;
        return cell.body;
    }

    // =============================================================================== decision table: transport

    /// @notice Property of the transport over the grid payload x value x the 16 combinations of ANCHORED, MODE_PQ,
    /// UPGRADED and LOCK x PQ scheme: the oracle agrees with the decision table of spec §8.1 point 4(a) written
    /// below. The update module is not an input of the oracle: the transport does not read it.
    function test_ORACLE_property_transport_grid() public {
        (uint256 misses, uint256 cells) = this.transportGrid(ref);
        assertEq(misses, 0, "the oracle and the table disagree");
        assertEq(cells, 29 * 2 * 16 * 4, "cells");
        (misses,) = this.transportGrid(new OracleTransportValueBeforePayload());
        assertGt(misses, 0, "mutant: value first");
        (misses,) = this.transportGrid(new OracleTransportWithoutModePq());
        assertGt(misses, 0, "mutant: MODE_PQ not required");
        (misses,) = this.transportGrid(new OracleForgetsUpdateSelector());
        assertGt(misses, 0, "mutant: update selector admitted");
        (misses,) = this.transportGrid(new OracleKnowsHistoricSelector());
        assertGt(misses, 0, "mutant: historic selector refused");
    }

    function transportGrid(UpgradedOracle o) external view returns (uint256 misses, uint256 cells) {
        bytes4[23] memory known = ref.knownSelectors();
        for (uint256 p = 0; p < 29; p++) {
            // 0 empty; 1-3 short; 4 unknown selector with a body; 5 the historic selector; 6-28 the known ones.
            bytes memory payload;
            if (p >= 1 && p <= 3) payload = UpgradedVectors.rep(0x0a, p);
            if (p == 4) payload = abi.encodePacked(bytes4(0x7a3c91e5), FOURS);
            if (p == 5) payload = abi.encodePacked(bytes4(0xad7b2e10), FOURS);
            if (p >= 6) payload = abi.encodePacked(known[p - 6], FIVES);
            (uint256 m, uint256 c) = _transportRows(o, _transport(payload), p >= 1 && p <= 5);
            misses += m;
            cells += c;
        }
    }

    function _transportRows(UpgradedOracle o, bytes memory frame, bool admitted)
        private
        pure
        returns (uint256 misses, uint256 cells)
    {
        uint256 scheme = uint256(uint160(SCHEME_B)) | (uint256(3) << 160);
        bytes32 schemeHash = keccak256(SCHEME_CODE);
        for (uint256 bits = 0; bits < 16; bits++) {
            uint256 st = ROTATED | ((bits & 1) != 0 ? ANCHORED : 0) | ((bits & 2) != 0 ? MODE_PQ : 0)
                | ((bits & 4) != 0 ? UPGRADED : 0) | ((bits & 8) != 0 ? LOCK : 0);
            for (uint256 value = 0; value < 2; value++) {
                // PQ scheme: null, without code, another hash, valid.
                for (uint256 b = 0; b < 4; b++) {
                    ChannelOutcome got = o.transportOutcome(
                        st,
                        value,
                        frame,
                        b == 0 ? uint256(3) << 160 : scheme,
                        b == 2 ? FOURS : schemeHash,
                        b == 1 ? bytes("") : SCHEME_CODE
                    );
                    ChannelOutcome want = ChannelOutcome.NoModule;
                    if (!admitted) want = ChannelOutcome.BadEncoding;
                    else if (value != 0) want = ChannelOutcome.Credited;
                    else if (bits == 7 && b == 3) want = ChannelOutcome.Delegated;
                    if (got != want) misses++;
                    cells++;
                }
            }
        }
    }

    // =================================================================================================== inputs

    function _five(UpgradedOracle o, uint256 st, uint256 word, bytes memory frame, UpgradeContext memory ctx)
        private
        pure
        returns (ChannelOutcome)
    {
        return o.upgradeOutcome(st, word, 0, frame, ctx);
    }

    function _transport(bytes memory payload) private pure returns (bytes memory) {
        return abi.encodePacked(bytes4(0x0a802238), uint8(0x01), payload);
    }

    /// @dev Two fingerprints at positions 0 and 1: the hashes of PK_A and PK_B.
    function _ids() private pure returns (bytes32[4] memory ids) {
        ids[0] = keccak256(abi.encodePacked(PK_A));
        ids[1] = keccak256(abi.encodePacked(PK_B));
    }

    /// @dev A frame with tag 0x00 and a PqPair with zero signatures: the oracle takes the verdict on the
    /// signatures from the context.
    function _pqFrame(uint32 n, address destination, bytes32[4] memory ids, uint8 a, bytes32 pkA, uint8 b, bytes32 pkB)
        private
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(
            bytes4(0x0a802238),
            uint8(0x00),
            n,
            destination,
            CODE_HASH,
            uint32(1),
            abi.encodePacked(ids[0], ids[1], ids[2], ids[3]),
            a,
            pkA,
            new bytes(7856),
            b,
            pkB,
            new bytes(7856)
        );
    }

    /// @dev Well formed, positions 0 and 1 with their keys: the predicate of the PqPair holds.
    function _validPqFrame(uint32 n) private pure returns (bytes memory) {
        return _pqFrame(n, DESTINATION, _ids(), 0, PK_A, 1, PK_B);
    }

    /// @dev The anchor of _validPqFrame, valid signatures, and the signed code at the destination.
    function _validContext() private pure returns (UpgradeContext memory ctx) {
        ctx.anchor = GlauxRef.pqRoot(1, _ids());
        ctx.signaturesValid = true;
        ctx.destinationCodeLength = 10;
        ctx.destinationCodeHash = CODE_HASH;
    }
}
