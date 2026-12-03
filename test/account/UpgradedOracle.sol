// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

/// @dev The closed outcomes of a frame that starts with the selector of the update point (spec §8.1 points 4(a)
/// and 5). Applied: the update is committed. Delegated: the payload reaches the PQ scheme module. Credited: the
/// value is credited and the call returns empty. The others are the reverts of the account, four bytes each.
enum ChannelOutcome {
    Applied,
    Delegated,
    Credited,
    BadEncoding,
    BadState,
    Overflow,
    BadConfig,
    BadAuth,
    NoModule
}

/// @dev What the oracle is told, because it verifies neither SLH-DSA nor curve signatures and reads no chain state:
/// the anchor of the account (PQ_ROOT_SLOT), whether both signatures verify on the signed digest, whether the SLH
/// verifier fails to answer, and the code that the destination has locally.
struct UpgradeContext {
    bytes32 anchor;
    bool signaturesValid;
    bool verifierFault;
    uint256 destinationCodeLength;
    bytes32 destinationCodeHash;
}

/// @dev The answer on a known port of an updated account (spec §8.1 point 3). `updatedBranch` false: UPGRADED is
/// off and the base body answers, which this oracle does not model. `forwarded`: one DELEGATECALL to the update
/// module, whose outcome is propagated. Otherwise the closed answer of the core: `success` and `returndata`.
/// `delegateCalls` counts the frames clone to core and core to module.
struct KnownPortAnswer {
    bool updatedBranch;
    bool forwarded;
    bool success;
    bytes returndata;
    uint256 delegateCalls;
}

/// @notice Test oracle of the code channel of spec §8, written from the spec text only: the known ports on an
/// updated account, the channel epoch, the update point with the signed epoch in calldata, the 0x01 transport to
/// the PQ scheme module, and the digest of an update.
/// @dev Every function is pure. The steps are virtual so that the oracle's own tests can run mutants that break one
/// rule each. The oracle reads the grammar of the frame and the conditions that need no signature verification
/// (anchor, commitment, positions and fingerprints of a PqPair, equal curve keys); the verdict on the signatures
/// comes from the context.
/// There is no rule "signed epoch = channel epoch + 1": every signed epoch above the channel epoch is admissible.
contract UpgradedOracle {
    uint256 internal constant MODE_PQ = 1 << 56;
    uint256 internal constant LOCK = 1 << 57;
    uint256 internal constant ROTATED = 1 << 58;
    uint256 internal constant UPGRADED = 1 << 59;
    uint256 internal constant ANCHORED = 1 << 60;
    uint32 internal constant EPOCH_MAX = type(uint32).max;

    bytes4 public constant SEL_UPGRADE = bytes4(keccak256("glaux.upgrade"));
    bytes32 public constant UPGRADE_TYPEHASH =
        keccak256("GlauxUpgrade(address destination,bytes32 codeHash,uint32 n,bytes32 pqRoot,bytes32 curveConfig)");

    /// @dev Offsets in a frame with tag 0x00: selector(4), tag(1), n(4), destination(20), codeHash(32),
    /// PqOpening(132), then the votes.
    uint256 internal constant AT_TAG = 4;
    uint256 internal constant AT_EPOCH = 5;
    uint256 internal constant AT_DESTINATION = 9;
    uint256 internal constant AT_CODE_HASH = 29;
    uint256 internal constant AT_OPENING = 61;
    uint256 internal constant AT_VOTES = 193;
    uint256 internal constant PQ_SIG_BYTES = 7889;
    uint256 internal constant PQ_PAIR_BYTES = 15778;

    /// @dev What the grammar and the signature-free conditions give for a body with tag 0x00.
    struct Shape {
        bool wellFormed;
        uint256 m;
        bytes32 openingRoot;
        bytes32 curveConfig;
        bool predicate;
    }

    struct CurveScan {
        uint256 p;
        uint8[2] kinds;
        bytes32[2] keyHashes;
        bytes preimage;
    }

    // ============================================================================================ selectors

    /// @notice The 23 selectors that the account knows (spec §5.6 and §5.10): the 11 compact ones, the selector of
    /// the update point included, and the 12 ABI functions.
    function knownSelectors() public pure virtual returns (bytes4[23] memory s) {
        s[0] = bytes4(keccak256("glaux.spend"));
        s[1] = bytes4(keccak256("glaux.updateAndSpend"));
        s[2] = bytes4(keccak256("glaux.config"));
        s[3] = bytes4(keccak256("glaux.pqCert"));
        s[4] = bytes4(keccak256("glaux.migra"));
        s[5] = bytes4(keccak256("glaux.pqSpend"));
        s[6] = bytes4(keccak256("glaux.pqSetModule"));
        s[7] = bytes4(keccak256("glaux.publishConfig"));
        s[8] = bytes4(keccak256("glaux.initialize"));
        s[9] = bytes4(keccak256("glaux.execute4337WithCallGas"));
        s[10] = SEL_UPGRADE;
        s[11] = bytes4(
            keccak256(
                "validateUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32,uint256)"
            )
        );
        s[12] = bytes4(keccak256("isValidSignature(bytes32,bytes)"));
        s[13] = bytes4(keccak256("supportsInterface(bytes4)"));
        s[14] = bytes4(keccak256("onERC721Received(address,address,uint256,bytes)"));
        s[15] = bytes4(keccak256("onERC1155Received(address,address,uint256,uint256,bytes)"));
        s[16] = bytes4(keccak256("onERC1155BatchReceived(address,address,uint256[],uint256[],bytes)"));
        s[17] = bytes4(keccak256("tokensReceived(address,address,address,uint256,bytes,bytes)"));
        s[18] = bytes4(keccak256("state()"));
        s[19] = bytes4(keccak256("module()"));
        s[20] = bytes4(keccak256("initHash()"));
        s[21] = bytes4(keccak256("pqRoot()"));
        s[22] = bytes4(keccak256("decodeValidation(uint8,bytes,bytes,bytes32)"));
    }

    function isKnownSelector(bytes4 selector) public pure returns (bool) {
        bytes4[23] memory s = knownSelectors();
        for (uint256 i = 0; i < 23; i++) {
            if (s[i] == selector) return true;
        }
        return false;
    }

    // ========================================================================================== known ports

    /// @notice Spec §8.1 point 3: the answer of the core on one of the 12 forwarded ports. `selector` is one of
    /// the ten forwarded compact selectors, validateUserOp or isValidSignature; `moduleWord` and `moduleHash` are
    /// MODULE_SLOT and MODULE_HASH_SLOT; `codeLength` and `codeHash` describe the code at the module address now.
    /// @dev The core selects UPGRADED and checks the module before any base guard: it filters neither ANCHORED,
    /// LOCK, MODE_PQ nor the caller. A module that is null, without code or with another code hash is never
    /// called and no base body answers in its place.
    function knownPortAnswer(
        uint256 st,
        bytes4 selector,
        uint256 moduleWord,
        bytes32 moduleHash,
        uint256 codeLength,
        bytes32 codeHash
    ) public pure virtual returns (KnownPortAnswer memory answer) {
        bytes4[23] memory s = knownSelectors();
        bool compact;
        for (uint256 i = 0; i < 10; i++) {
            if (s[i] == selector) compact = true;
        }
        require(compact || selector == s[11] || selector == s[12], "oracle: not a forwarded port");
        if ((st & UPGRADED) == 0) return answer;
        answer.updatedBranch = true;
        if (address(uint160(moduleWord)) != address(0) && codeLength != 0 && codeHash == moduleHash) {
            answer.forwarded = true;
            answer.delegateCalls = 2;
            return answer;
        }
        answer.delegateCalls = 1;
        if (selector == s[11]) {
            answer.success = true;
            answer.returndata = abi.encode(uint256(1));
        } else if (selector == s[12]) {
            answer.success = true;
            answer.returndata = abi.encode(bytes4(0xffffffff));
        } else {
            answer.returndata = abi.encodeWithSignature("NoModule()");
        }
    }

    // ======================================================================================== channel epoch

    /// @notice Spec §8.1 point 4(a): the channel epoch is zero while UPGRADED is off, whatever MODULE_SLOT holds;
    /// with UPGRADED on it is the uint32 field in bits 160 to 191 of MODULE_SLOT, and no higher bit enters it.
    function channelEpoch(uint256 st, uint256 moduleWord) public pure virtual returns (uint32) {
        return (st & UPGRADED) != 0 ? uint32(moduleWord >> 160) : 0;
    }

    // ========================================================================================= update point

    /// @notice The outcome of any frame that starts with the selector of the update point: the tag is read first
    /// (spec §8), then tag 0x00 is the update and tag 0x01 the transport.
    function channelOutcome(
        uint256 st,
        uint256 moduleWord,
        uint256 value,
        bytes calldata frame,
        UpgradeContext calldata ctx,
        uint256 schemeWord,
        bytes32 schemeHash,
        bytes calldata schemeCode
    ) external pure returns (ChannelOutcome) {
        if (frame.length > AT_TAG && frame[AT_TAG] == 0x01) {
            return transportOutcome(st, value, frame, schemeWord, schemeHash, schemeCode);
        }
        return upgradeOutcome(st, moduleWord, value, frame, ctx);
    }

    /// @notice Spec §8.1 point 5 on a frame whose tag is absent, unknown or 0x00, in the closed order: the tag;
    /// the entry guards; the presence of the signed epoch; the exhausted channel; the stale epoch; then the body.
    /// @dev `value` does not enter the outcome: with tag 0x00 a positive value is credited and the update follows
    /// the same rules.
    function upgradeOutcome(
        uint256 st,
        uint256 moduleWord,
        uint256 value,
        bytes calldata frame,
        UpgradeContext calldata ctx
    ) public pure virtual returns (ChannelOutcome) {
        value;
        require(frame.length >= 4 && bytes4(frame[:4]) == SEL_UPGRADE, "oracle: not the update point");
        if (!_tagIs(frame, 0x00)) {
            require(!_tagIs(frame, 0x01), "oracle: tag 0x01 is the transport");
            return ChannelOutcome.BadEncoding;
        }
        if (_guardsClosed(st)) return ChannelOutcome.BadState;
        if (frame.length < AT_DESTINATION) return ChannelOutcome.BadEncoding;
        uint32 u = channelEpoch(st, moduleWord);
        if (u == EPOCH_MAX) return ChannelOutcome.Overflow;
        if (_stale(signedEpoch(frame), u)) return ChannelOutcome.BadState;
        return _bodyOutcome(st, frame, ctx);
    }

    /// @notice The signed epoch: bytes [5, 9) of the frame, big-endian, read as exactly four bytes.
    function signedEpoch(bytes calldata frame) public pure returns (uint32) {
        return uint32(bytes4(frame[AT_EPOCH:AT_DESTINATION]));
    }

    function _tagIs(bytes calldata frame, bytes1 tag) internal pure returns (bool) {
        return frame.length > AT_TAG && frame[AT_TAG] == tag;
    }

    /// @dev Entry guards of the update point: ANCHORED on and LOCK off. A clone with state zero is closed.
    function _guardsClosed(uint256 st) internal pure virtual returns (bool) {
        return (st & (ANCHORED | LOCK)) != ANCHORED;
    }

    /// @dev A signed epoch that is not above the channel epoch is stale, zero included.
    function _stale(uint32 n, uint32 u) internal pure virtual returns (bool) {
        return n <= u;
    }

    /// @dev The fourth step of spec §8.1 point 5, in the order of spec §5.6: grammar and exact end; anchor and
    /// mode; authority; destination.
    function _bodyOutcome(uint256 st, bytes calldata frame, UpgradeContext calldata ctx)
        internal
        pure
        virtual
        returns (ChannelOutcome)
    {
        Shape memory s = shapeOf(frame);
        if (!s.wellFormed) return ChannelOutcome.BadEncoding;
        ChannelOutcome step = _anchorStep(st, s, ctx);
        if (step != ChannelOutcome.Applied) return step;
        step = _authorityStep(s, ctx);
        if (step != ChannelOutcome.Applied) return step;
        return _destinationStep(frame, ctx);
    }

    /// @dev The whole root of the opening against the anchor; with fewer than two fingerprints, MODE_PQ must be
    /// off and the commitment of the CurveOpening must open the state word.
    function _anchorStep(uint256 st, Shape memory s, UpgradeContext calldata ctx)
        internal
        pure
        virtual
        returns (ChannelOutcome)
    {
        if (s.openingRoot != ctx.anchor) return ChannelOutcome.BadConfig;
        if (s.m >= 2) return ChannelOutcome.Applied;
        if ((st & MODE_PQ) != 0) return ChannelOutcome.BadConfig;
        require((st & ROTATED) != 0, "oracle: ANCHORED without ROTATED is outside its domain");
        if (((uint256(s.curveConfig) ^ st) >> 64) != 0) return ChannelOutcome.BadConfig;
        return ChannelOutcome.Applied;
    }

    /// @dev The conditions that need no verifier come first; a verifier that does not answer is BadState().
    function _authorityStep(Shape memory s, UpgradeContext calldata ctx)
        internal
        pure
        virtual
        returns (ChannelOutcome)
    {
        if (!s.predicate) return ChannelOutcome.BadAuth;
        if (s.m >= 2 && ctx.verifierFault) return ChannelOutcome.BadState;
        if (!ctx.signaturesValid) return ChannelOutcome.BadAuth;
        return ChannelOutcome.Applied;
    }

    /// @dev The destination is not null, has code locally, and that code has the signed hash.
    function _destinationStep(bytes calldata frame, UpgradeContext calldata ctx)
        internal
        pure
        virtual
        returns (ChannelOutcome)
    {
        address destination = address(bytes20(frame[AT_DESTINATION:AT_CODE_HASH]));
        bytes32 codeHash = bytes32(frame[AT_CODE_HASH:AT_OPENING]);
        if (destination == address(0) || ctx.destinationCodeLength == 0 || ctx.destinationCodeHash != codeHash) {
            return ChannelOutcome.NoModule;
        }
        return ChannelOutcome.Applied;
    }

    // ============================================================================================== grammar

    /// @notice Grammar of the body with tag 0x00 (spec §5.6) and the conditions that follow from its bytes alone.
    /// @dev `m` is the number of non-zero fingerprints of the PqOpening and only selects the production of the
    /// votes: a PqPair for two or more, a CurveOpening and two CurveSig otherwise. `openingRoot` is the PQ root of
    /// the opening. With a PqPair, `predicate` is conditions (1) to (4) of spec §6.2 and `curveConfig` is zero;
    /// with curve votes, `predicate` is "the two revealed keys differ" and `curveConfig` is the whole commitment
    /// of the CurveOpening.
    function shapeOf(bytes calldata frame) public pure returns (Shape memory s) {
        if (frame.length < AT_VOTES) return s;
        uint32 pqEpoch = uint32(bytes4(frame[AT_OPENING:AT_OPENING + 4]));
        bytes32[4] memory ids;
        for (uint256 i = 0; i < _fingerprintPlaces(); i++) {
            ids[i] = bytes32(frame[AT_OPENING + 4 + 32 * i:AT_OPENING + 36 + 32 * i]);
            if (ids[i] != 0) s.m++;
        }
        if ((s.m == 0) != (pqEpoch == 0)) return s;
        if (s.m != 0) s.openingRoot = keccak256(abi.encodePacked(uint8(0x12), frame[AT_OPENING:AT_VOTES]));
        if (s.m >= 2) {
            if (!_pairPresent(frame.length) || !_exactEnd(AT_VOTES + PQ_PAIR_BYTES, frame.length)) return s;
            uint8 a = uint8(frame[AT_VOTES]);
            uint8 b = uint8(frame[AT_VOTES + PQ_SIG_BYTES]);
            if (!_pqIndexOk(a) || !_pqIndexOk(b)) return s;
            s.wellFormed = true;
            if (a > 3 || b > 3) return s;
            bytes32 idA = ids[a];
            bytes32 idB = ids[b];
            s.predicate = a < b && idA != 0 && idB != 0 && idA != idB
                && keccak256(frame[AT_VOTES + 1:AT_VOTES + 33]) == idA
                && keccak256(frame[AT_VOTES + PQ_SIG_BYTES + 1:AT_VOTES + PQ_SIG_BYTES + 33]) == idB;
            return s;
        }
        bool same;
        (s.wellFormed, s.curveConfig, same) = _curveVotes(frame);
        s.predicate = s.wellFormed && !same;
    }

    /// @dev hdr: bits 0-1 the first revealed slot, bits 2-3 the second, bit 4 set for four slots, bits 5-7 zero.
    function _hdrDomainOk(uint8 hdr) internal pure virtual returns (bool) {
        return (hdr & 0xe0) == 0;
    }

    /// @dev The index of a PqSig is at most 3.
    function _pqIndexOk(uint8 index) internal pure virtual returns (bool) {
        return index <= 3;
    }

    /// @dev The body ends exactly where the calldata ends.
    function _exactEnd(uint256 end, uint256 length) internal pure virtual returns (bool) {
        return end == length;
    }

    /// @dev The PqOpening has four fingerprint positions, and all of them count for the choice of the production.
    function _fingerprintPlaces() internal pure virtual returns (uint256) {
        return 4;
    }

    /// @dev The frame holds the whole PqPair: two legs of index, key and signature.
    function _pairPresent(uint256 length) internal pure virtual returns (bool) {
        return length >= AT_VOTES + PQ_PAIR_BYTES;
    }

    /// @dev The CurveSig of kind 2 is the one with declared lengths.
    function _hasDeclaredLengths(uint8 kind) internal pure virtual returns (bool) {
        return kind == 2;
    }

    /// @dev adLen is one byte, at least 37.
    function _adLengthOk(uint256 adLength) internal pure virtual returns (bool) {
        return adLength >= 37;
    }

    /// @dev cfLen is two bytes, at most 1966.
    function _fieldsLengthOk(uint256 fieldsLength) internal pure virtual returns (bool) {
        return fieldsLength <= 1966;
    }

    /// @dev Every CurveSig ends with the two scalars r and s, 32 bytes each.
    function _scalarBytes() internal pure virtual returns (uint256) {
        return 64;
    }

    /// @dev CurveOpening, CurveSig of the first revealed kind, CurveSig of the second, exact end.
    function _curveVotes(bytes calldata frame) internal pure returns (bool ok, bytes32 c, bool same) {
        if (frame.length <= AT_VOTES) return (false, 0, false);
        uint8 hdr = uint8(frame[AT_VOTES]);
        if (!_hdrDomainOk(hdr)) return (false, 0, false);
        uint256 i0 = hdr & 3;
        uint256 i1 = (hdr >> 2) & 3;
        uint256 n = (hdr & 0x10) != 0 ? 4 : 3;
        if (i0 >= i1 || i1 >= n) return (false, 0, false);
        CurveScan memory scan;
        scan.p = AT_VOTES + 1;
        scan.preimage = abi.encodePacked(uint8(0x10), uint8(n));
        for (uint256 j = 0; j < n; j++) {
            if (!_scanSlot(frame, scan, j == i0 ? 0 : (j == i1 ? 1 : 2))) return (false, 0, false);
        }
        if (scan.p + 32 > frame.length) return (false, 0, false);
        c = keccak256(abi.encodePacked(scan.preimage, frame[scan.p:scan.p + 32]));
        scan.p += 32;
        if (!_scanSig(frame, scan, scan.kinds[0]) || !_scanSig(frame, scan, scan.kinds[1])) return (false, 0, false);
        if (!_exactEnd(scan.p, frame.length)) return (false, 0, false);
        bool sameCurve = (scan.kinds[0] <= 2) == (scan.kinds[1] <= 2);
        return (true, c, sameCurve && scan.keyHashes[0] == scan.keyHashes[1]);
    }

    /// @dev One slot of a CurveOpening: `revealed` 0 or 1 for kind(1) and key (64 bytes for kinds 1 and 2, 20 for
    /// kinds 3 and 4), 2 for an opaque slot hash of 32 bytes. Appends the slot hash to the commitment preimage.
    function _scanSlot(bytes calldata frame, CurveScan memory scan, uint256 revealed) private pure returns (bool) {
        uint256 p = scan.p;
        if (revealed == 2) {
            if (p + 32 > frame.length) return false;
            scan.preimage = abi.encodePacked(scan.preimage, frame[p:p + 32]);
            scan.p = p + 32;
            return true;
        }
        if (p >= frame.length) return false;
        uint8 kind = uint8(frame[p]);
        if (kind < 1 || kind > 4) return false;
        uint256 keyLength = kind <= 2 ? 64 : 20;
        if (p + 1 + keyLength > frame.length) return false;
        scan.kinds[revealed] = kind;
        scan.keyHashes[revealed] = keccak256(frame[p + 1:p + 1 + keyLength]);
        scan.preimage = abi.encodePacked(scan.preimage, keccak256(frame[p:p + 1 + keyLength]));
        scan.p = p + 1 + keyLength;
        return true;
    }

    /// @dev CurveSig(kind): 64 bytes for kinds 1, 3 and 4; for kind 2 adLen(1) in [37, 255], authenticatorData,
    /// cfLen(2) at most 1966, fields, r and s.
    function _scanSig(bytes calldata frame, CurveScan memory scan, uint8 kind) private pure returns (bool) {
        uint256 p = scan.p;
        if (_hasDeclaredLengths(kind)) {
            if (p >= frame.length) return false;
            uint256 adLength = uint8(frame[p]);
            if (!_adLengthOk(adLength)) return false;
            p += 1 + adLength;
            if (p + 2 > frame.length) return false;
            uint256 fieldsLength = uint16(bytes2(frame[p:p + 2]));
            if (!_fieldsLengthOk(fieldsLength)) return false;
            p += 2 + fieldsLength;
        }
        if (p + _scalarBytes() > frame.length) return false;
        scan.p = p + _scalarBytes();
        return true;
    }

    // ============================================================================================ transport

    /// @notice Spec §8.1 point 4(a), tag 0x01, in the closed order: the tag; the payload; the value; the state;
    /// the PQ scheme pair. `schemeWord` and `schemeHash` are PQ_SCHEME_SLOT and PQ_SCHEME_HASH_SLOT, and
    /// `schemeCode` is the code at the scheme address now. The update module is not an input: the transport
    /// neither reads MODULE_SLOT and MODULE_HASH_SLOT nor checks that module.
    function transportOutcome(
        uint256 st,
        uint256 value,
        bytes calldata frame,
        uint256 schemeWord,
        bytes32 schemeHash,
        bytes calldata schemeCode
    ) public pure virtual returns (ChannelOutcome) {
        require(frame.length >= 4 && bytes4(frame[:4]) == SEL_UPGRADE, "oracle: not the update point");
        if (!_tagIs(frame, 0x01)) {
            require(!_tagIs(frame, 0x00), "oracle: tag 0x00 is the update");
            return ChannelOutcome.BadEncoding;
        }
        if (!_payloadAdmitted(frame[AT_EPOCH:])) return ChannelOutcome.BadEncoding;
        if (value != 0) return ChannelOutcome.Credited;
        if (_transportClosed(st)) return ChannelOutcome.NoModule;
        if (address(uint160(schemeWord)) == address(0) || schemeCode.length == 0) return ChannelOutcome.NoModule;
        if (keccak256(schemeCode) != schemeHash) return ChannelOutcome.NoModule;
        return ChannelOutcome.Delegated;
    }

    /// @dev The payload is everything after the tag. Empty is refused; so is a payload that starts with a known
    /// selector, the selector of the update point included. One to three bytes are unknown calldata, admitted.
    function _payloadAdmitted(bytes calldata payload) internal pure virtual returns (bool) {
        if (payload.length == 0) return false;
        if (payload.length < 4) return true;
        return !isKnownSelector(bytes4(payload[:4]));
    }

    /// @dev At value zero the transport needs ANCHORED, MODE_PQ and UPGRADED on and LOCK off.
    function _transportClosed(uint256 st) internal pure virtual returns (bool) {
        return (st & (ANCHORED | MODE_PQ | UPGRADED | LOCK)) != (ANCHORED | MODE_PQ | UPGRADED);
    }

    // =============================================================================================== digest

    /// @notice Spec §5.7, update of the core: the struct hash binds destination, code hash, signed epoch, the
    /// whole anchor and the curve configuration; neither chainId nor the channel epoch nor the epoch of the PQ
    /// scheme enters it.
    function upgradeStructHash(address destination, bytes32 codeHash, uint32 n, bytes32 pqRoot, bytes32 curveConfig)
        public
        pure
        virtual
        returns (bytes32)
    {
        return keccak256(abi.encode(UPGRADE_TYPEHASH, destination, codeHash, n, pqRoot, curveConfig));
    }

    /// @notice The digest that authorises an update of `account`: keccak256(0x19 || 0x00 || account || structHash).
    function upgradeDigest(
        address account,
        address destination,
        bytes32 codeHash,
        uint32 n,
        bytes32 pqRoot,
        bytes32 curveConfig
    ) public pure virtual returns (bytes32) {
        bytes32 structHash = upgradeStructHash(destination, codeHash, n, pqRoot, curveConfig);
        return keccak256(abi.encodePacked(bytes1(0x19), bytes1(0x00), account, structHash));
    }

    /// @notice The digest that the votes of a well-formed frame with tag 0x00 must sign for `account`: the fields
    /// of the frame, the root of its opening and, with curve votes, the commitment of its CurveOpening.
    function frameDigest(address account, bytes calldata frame) external pure returns (bytes32) {
        Shape memory s = shapeOf(frame);
        require(s.wellFormed, "oracle: the frame is not well formed");
        return upgradeDigest(
            account,
            address(bytes20(frame[AT_DESTINATION:AT_CODE_HASH])),
            bytes32(frame[AT_CODE_HASH:AT_OPENING]),
            signedEpoch(frame),
            s.openingRoot,
            s.curveConfig
        );
    }
}
