// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {UpgradedOracle, ChannelOutcome, UpgradeContext, KnownPortAnswer} from "./UpgradedOracle.sol";

// Mutants of the test oracle. Each one breaks a single rule of spec §8.1 and keeps the rest; the tests of the
// oracle must fail on each of them.

/// @dev The entry guards are evaluated before the tag.
contract OracleGuardsBeforeTag is UpgradedOracle {
    function upgradeOutcome(
        uint256 st,
        uint256 moduleWord,
        uint256 value,
        bytes calldata frame,
        UpgradeContext calldata ctx
    ) public pure override returns (ChannelOutcome) {
        if (_guardsClosed(st)) return ChannelOutcome.BadState;
        return super.upgradeOutcome(st, moduleWord, value, frame, ctx);
    }
}

/// @dev LOCK is not an entry guard of the update point.
contract OracleIgnoresLock is UpgradedOracle {
    function _guardsClosed(uint256 st) internal pure override returns (bool) {
        return (st & ANCHORED) == 0;
    }
}

/// @dev The exhausted channel is reported before the presence of the signed epoch is checked.
contract OracleOverflowBeforeTruncation is UpgradedOracle {
    function upgradeOutcome(
        uint256 st,
        uint256 moduleWord,
        uint256 value,
        bytes calldata frame,
        UpgradeContext calldata ctx
    ) public pure override returns (ChannelOutcome) {
        if (_tagIs(frame, 0x00) && !_guardsClosed(st) && channelEpoch(st, moduleWord) == EPOCH_MAX) {
            return ChannelOutcome.Overflow;
        }
        return super.upgradeOutcome(st, moduleWord, value, frame, ctx);
    }
}

/// @dev A stale signed epoch is reported before the exhausted channel.
contract OracleStaleBeforeOverflow is UpgradedOracle {
    function upgradeOutcome(
        uint256 st,
        uint256 moduleWord,
        uint256 value,
        bytes calldata frame,
        UpgradeContext calldata ctx
    ) public pure override returns (ChannelOutcome) {
        bool reached = _tagIs(frame, 0x00) && !_guardsClosed(st) && frame.length >= AT_DESTINATION;
        if (reached && _stale(signedEpoch(frame), channelEpoch(st, moduleWord))) return ChannelOutcome.BadState;
        return super.upgradeOutcome(st, moduleWord, value, frame, ctx);
    }
}

/// @dev The grammar of the body is read before the stale epoch is refused.
contract OracleBodyBeforeStale is UpgradedOracle {
    function upgradeOutcome(
        uint256 st,
        uint256 moduleWord,
        uint256 value,
        bytes calldata frame,
        UpgradeContext calldata ctx
    ) public pure override returns (ChannelOutcome) {
        bool reached = _tagIs(frame, 0x00) && !_guardsClosed(st) && frame.length >= AT_DESTINATION;
        if (reached && channelEpoch(st, moduleWord) != EPOCH_MAX && !shapeOf(frame).wellFormed) {
            return ChannelOutcome.BadEncoding;
        }
        return super.upgradeOutcome(st, moduleWord, value, frame, ctx);
    }
}

/// @dev Only the next epoch is admitted: a jump is refused.
contract OracleNextEpochOnly is UpgradedOracle {
    function _stale(uint32 n, uint32 u) internal pure override returns (bool) {
        return uint256(n) != uint256(u) + 1;
    }
}

/// @dev The epoch field is read also while UPGRADED is off.
contract OracleEpochIgnoresUpgraded is UpgradedOracle {
    function channelEpoch(uint256, uint256 moduleWord) public pure override returns (uint32) {
        return uint32(moduleWord >> 160);
    }
}

/// @dev Bits above the uint32 field enter the epoch.
contract OracleEpochReadsHighBits is UpgradedOracle {
    function channelEpoch(uint256 st, uint256 moduleWord) public pure override returns (uint32) {
        return (st & UPGRADED) != 0 ? uint32((moduleWord >> 160) | (moduleWord >> 192)) : 0;
    }
}

/// @dev The authority is checked before the anchor.
contract OracleAuthorityBeforeAnchor is UpgradedOracle {
    function _bodyOutcome(uint256 st, bytes calldata frame, UpgradeContext calldata ctx)
        internal
        pure
        override
        returns (ChannelOutcome)
    {
        Shape memory s = shapeOf(frame);
        if (!s.wellFormed) return ChannelOutcome.BadEncoding;
        ChannelOutcome step = _authorityStep(s, ctx);
        if (step != ChannelOutcome.Applied) return step;
        step = _anchorStep(st, s, ctx);
        if (step != ChannelOutcome.Applied) return step;
        return _destinationStep(frame, ctx);
    }
}

/// @dev The destination is checked before the authority.
contract OracleDestinationBeforeAuthority is UpgradedOracle {
    function _bodyOutcome(uint256 st, bytes calldata frame, UpgradeContext calldata ctx)
        internal
        pure
        override
        returns (ChannelOutcome)
    {
        Shape memory s = shapeOf(frame);
        if (!s.wellFormed) return ChannelOutcome.BadEncoding;
        ChannelOutcome step = _anchorStep(st, s, ctx);
        if (step != ChannelOutcome.Applied) return step;
        step = _destinationStep(frame, ctx);
        if (step != ChannelOutcome.Applied) return step;
        return _authorityStep(s, ctx);
    }
}

/// @dev With MODE_PQ on, fewer than two fingerprints still reach the curve votes.
contract OracleCurveVotesInPqMode is UpgradedOracle {
    function _anchorStep(uint256 st, Shape memory s, UpgradeContext calldata ctx)
        internal
        pure
        override
        returns (ChannelOutcome)
    {
        if (s.openingRoot != ctx.anchor) return ChannelOutcome.BadConfig;
        if (s.m >= 2) return ChannelOutcome.Applied;
        if (((uint256(s.curveConfig) ^ st) >> 64) != 0) return ChannelOutcome.BadConfig;
        return ChannelOutcome.Applied;
    }
}

/// @dev Equal revealed keys and unordered legs are left to the signature verdict.
contract OracleSkipsPredicate is UpgradedOracle {
    function _authorityStep(Shape memory s, UpgradeContext calldata ctx)
        internal
        pure
        override
        returns (ChannelOutcome)
    {
        if (s.m >= 2 && ctx.verifierFault) return ChannelOutcome.BadState;
        if (!ctx.signaturesValid) return ChannelOutcome.BadAuth;
        return ChannelOutcome.Applied;
    }
}

/// @dev On the transport a positive value is credited before the payload is classified.
contract OracleTransportValueBeforePayload is UpgradedOracle {
    function transportOutcome(
        uint256 st,
        uint256 value,
        bytes calldata frame,
        uint256 schemeWord,
        bytes32 schemeHash,
        bytes calldata schemeCode
    ) public pure override returns (ChannelOutcome) {
        if (_tagIs(frame, 0x01) && value != 0) return ChannelOutcome.Credited;
        return super.transportOutcome(st, value, frame, schemeWord, schemeHash, schemeCode);
    }
}

/// @dev The transport does not require MODE_PQ.
contract OracleTransportWithoutModePq is UpgradedOracle {
    function _transportClosed(uint256 st) internal pure override returns (bool) {
        return (st & (ANCHORED | UPGRADED | LOCK)) != (ANCHORED | UPGRADED);
    }
}

/// @dev The selector of the update point is missing from the known selectors: it is admitted as a payload.
contract OracleForgetsUpdateSelector is UpgradedOracle {
    function knownSelectors() public pure override returns (bytes4[23] memory s) {
        s = super.knownSelectors();
        s[10] = s[0];
    }
}

/// @dev The historic selector of execute4337 is treated as known.
contract OracleKnowsHistoricSelector is UpgradedOracle {
    function knownSelectors() public pure override returns (bytes4[23] memory s) {
        s = super.knownSelectors();
        s[9] = bytes4(keccak256("glaux.execute4337"));
    }
}

/// @dev The digest does not bind the account.
contract OracleDigestWithoutAccount is UpgradedOracle {
    function upgradeDigest(
        address,
        address destination,
        bytes32 codeHash,
        uint32 n,
        bytes32 pqRoot,
        bytes32 curveConfig
    ) public pure override returns (bytes32) {
        bytes32 structHash = upgradeStructHash(destination, codeHash, n, pqRoot, curveConfig);
        return keccak256(abi.encodePacked(bytes1(0x19), bytes1(0x00), structHash));
    }
}

/// @dev The signed epoch enters the struct hash as a whole word that also carries the channel epoch above it.
contract OracleDigestWithWiderEpoch is UpgradedOracle {
    function upgradeStructHash(address destination, bytes32 codeHash, uint32 n, bytes32 pqRoot, bytes32 curveConfig)
        public
        pure
        override
        returns (bytes32)
    {
        uint256 wide = uint256(n) | (1 << 32);
        return keccak256(abi.encode(UPGRADE_TYPEHASH, destination, codeHash, wide, pqRoot, curveConfig));
    }
}

/// @dev With an inadmissible update module the compact ports answer as the base body would.
contract OracleKnownPortFallsBack is UpgradedOracle {
    function knownPortAnswer(
        uint256 st,
        bytes4 selector,
        uint256 moduleWord,
        bytes32 moduleHash,
        uint256 codeLength,
        bytes32 codeHash
    ) public pure override returns (KnownPortAnswer memory answer) {
        answer = super.knownPortAnswer(st, selector, moduleWord, moduleHash, codeLength, codeHash);
        if (answer.updatedBranch && !answer.forwarded && !answer.success) {
            answer.returndata = abi.encodeWithSignature("BadState()");
        }
    }
}

/// @dev With an inadmissible update module the two ABI ports are answered through a second traversal.
contract OracleKnownPortExtraDelegation is UpgradedOracle {
    function knownPortAnswer(
        uint256 st,
        bytes4 selector,
        uint256 moduleWord,
        bytes32 moduleHash,
        uint256 codeLength,
        bytes32 codeHash
    ) public pure override returns (KnownPortAnswer memory answer) {
        answer = super.knownPortAnswer(st, selector, moduleWord, moduleHash, codeLength, codeHash);
        if (answer.updatedBranch && !answer.forwarded && answer.success) answer.delegateCalls = 2;
    }
}

/// @dev The reserved bits of hdr are not checked.
contract OracleAcceptsReservedHdrBits is UpgradedOracle {
    function _hdrDomainOk(uint8) internal pure override returns (bool) {
        return true;
    }
}

/// @dev The index of a PqSig may be 4.
contract OracleAcceptsIndexFour is UpgradedOracle {
    function _pqIndexOk(uint8 index) internal pure override returns (bool) {
        return index <= 4;
    }
}

/// @dev Bytes after the end of the body are ignored.
contract OracleAcceptsTrailingBytes is UpgradedOracle {
    function _exactEnd(uint256 end, uint256 length) internal pure override returns (bool) {
        return end <= length;
    }
}

/// @dev Only the first three fingerprint positions count for the choice of the production.
contract OracleCountsThreeFingerprints is UpgradedOracle {
    function _fingerprintPlaces() internal pure override returns (uint256) {
        return 3;
    }
}

/// @dev A PqPair may end right after the key of its second leg.
contract OracleEndsAtTheSecondKey is UpgradedOracle {
    function _pairPresent(uint256 length) internal pure override returns (bool) {
        return length >= AT_VOTES + PQ_SIG_BYTES + 33;
    }

    function _exactEnd(uint256 end, uint256 length) internal pure override returns (bool) {
        return end == length || length == AT_VOTES + PQ_SIG_BYTES + 33;
    }
}

/// @dev The CurveSig of kind 2 is read as the two scalars alone, like the other kinds.
contract OracleReadsKindTwoAsFixed is UpgradedOracle {
    function _hasDeclaredLengths(uint8) internal pure override returns (bool) {
        return false;
    }
}

/// @dev adLen may be 36.
contract OracleAcceptsShortAuthenticatorData is UpgradedOracle {
    function _adLengthOk(uint256 adLength) internal pure override returns (bool) {
        return adLength >= 36;
    }
}

/// @dev cfLen may be 1967.
contract OracleAcceptsLongClientFields is UpgradedOracle {
    function _fieldsLengthOk(uint256 fieldsLength) internal pure override returns (bool) {
        return fieldsLength <= 1967;
    }
}

/// @dev A CurveSig ends after one scalar.
contract OracleReadsOneScalar is UpgradedOracle {
    function _scalarBytes() internal pure override returns (uint256) {
        return 32;
    }
}
