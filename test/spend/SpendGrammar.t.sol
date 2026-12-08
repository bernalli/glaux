// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {ESig, ECall, GlauxEncoder, GlauxRef} from "../lib/GlauxEncoder.sol";
import {CurveSigner} from "./CurveSigner.sol";
import {
    Acct,
    SpendOp,
    ConfigOp,
    SpendLayout,
    SigLayout,
    AccountSnap,
    CurveRef,
    CurveModel,
    CurveOps,
    CurveTokenWorld
} from "./CurveFixture.sol";
import {NICK, NONCE_MAX} from "../../src/lib/GlauxConstants.sol";

// Blind tests of the closed SEL_SPEND grammar (spec 5.6) through the account: truncation of every field, bytes after
// the end, hdr, kind, CurveSig (WebAuthn length limits included), Calls, validUntil, bit flips in every byte of the
// CurveOpening, and one mutation per field of a valid spend. The pre-state is the injected ANCHORED | ROTATED state of
// CurveFixture. Every negative starts from a valid spend, changes one field, asserts the exact revert data of the
// dispatch step that the input reaches first, checks that the account is unchanged, and is followed by the
// unmutated spend succeeding in the same state. Test names carry the dispatch step.
// No test uses an ANCHORED state with ROTATED off: initialize sets both flags in one write, so that state is
// unreachable (spec 5.4, 11.1). Uninitialized clones (st == 0) are tested below to verify no opening enables a spend
// (SPEND step 1).

/// @notice Test-side reference of SPEND steps 3-6: validUntil (Expired), CurveOpening grammar and checkCommitment
/// (BadEncoding, BadConfig), both CurveSig (BadEncoding), Calls and the end of calldata (BadEncoding). Written from the
/// spec 5.6 grammar table, spec 5.4 checkCommitment and the dispatch specification only. Every read checks the calldata length first
/// (rule R1) and every element is validated while it is read (rule R2).
/// @dev Used to derive the single expected error of generated mutations that change the layout of the opening (other
/// hdr indices, a kind of the other curve); the hand-derived causes of every other test do not depend on it.
library SpendGrammarRef {
    enum Verdict {
        Pass,
        Expired,
        BadEncoding,
        BadConfig
    }

    uint256 internal constant SELECTOR_LEN = 4;
    uint256 internal constant VALID_UNTIL_LEN = 5;
    uint256 internal constant WORD_LEN = 32;
    uint256 internal constant P256_KEY_LEN = 64;
    uint256 internal constant SECP_KEY_LEN = 20;
    uint256 internal constant SCALAR_PAIR_LEN = 64;
    uint256 internal constant CF_LEN_LEN = 2;
    uint256 internal constant TO_LEN = 20;
    uint256 internal constant VALUE_LEN_MAX = 32;
    uint256 internal constant DATA_LEN_LEN = 3;
    uint256 internal constant HDR_RESERVED_MASK = 0xe0;
    uint256 internal constant HDR_N4 = 0x10;
    uint256 internal constant HDR_INDEX_MASK = 3;
    uint256 internal constant HDR_I1_SHIFT = 2;

    /// @dev The calldata under parse and the read position.
    struct Cursor {
        bytes cd;
        uint256 p;
    }

    /// @dev A decoded hdr: `ok` false when bits 5-7 are set or i0 < i1 < n does not hold.
    struct Hdr {
        bool ok;
        uint256 i0;
        uint256 i1;
        uint8 n;
    }

    /// @dev A parsed CurveOpening: `ok` false on any grammar violation or read past the end.
    struct Opening {
        bool ok;
        uint8 kind0;
        uint8 kind1;
        bytes32 c;
    }

    /// @notice The outcome of steps 3-6 for SEL_SPEND calldata `cd` on state word `st` (steps 1-2 assumed to pass).
    function steps3to6(bytes memory cd, uint256 st, address account, bytes32 creationHash, uint256 timestamp)
        internal
        pure
        returns (Verdict)
    {
        Cursor memory k = Cursor(cd, SELECTOR_LEN);
        (bool ok, uint256 validUntil) = read(k, VALID_UNTIL_LEN);
        if (!ok) return Verdict.BadEncoding;
        if (validUntil == 0 || timestamp > validUntil) return Verdict.Expired;
        Opening memory o = opening(k);
        if (!o.ok) return Verdict.BadEncoding;
        if (!CurveRef.commitmentHolds(st, o.c, account, creationHash)) return Verdict.BadConfig;
        if (!curveSig(k, o.kind0) || !curveSig(k, o.kind1)) return Verdict.BadEncoding;
        if (!calls(k) || k.p != cd.length) return Verdict.BadEncoding;
        return Verdict.Pass;
    }

    /// @notice Reads a big-endian integer of `len` <= 32 bytes; false, without moving, when it ends past the data.
    function read(Cursor memory k, uint256 len) internal pure returns (bool ok, uint256 v) {
        if (k.p + len > k.cd.length) return (false, 0);
        for (uint256 i = 0; i < len; i++) {
            v = (v << 8) | uint8(k.cd[k.p + i]);
        }
        k.p += len;
        return (true, v);
    }

    function skip(Cursor memory k, uint256 len) internal pure returns (bool) {
        if (k.p + len > k.cd.length) return false;
        k.p += len;
        return true;
    }

    function header(uint256 hdr) internal pure returns (Hdr memory h) {
        if ((hdr & HDR_RESERVED_MASK) != 0) return h;
        h.i0 = hdr & HDR_INDEX_MASK;
        h.i1 = (hdr >> HDR_I1_SHIFT) & HDR_INDEX_MASK;
        h.n = (hdr & HDR_N4) != 0 ? uint8(4) : uint8(3);
        h.ok = h.i0 < h.i1 && h.i1 < h.n;
    }

    /// @notice hdr; for j < n a revealed slot (j in {i0, i1}) or a 32-byte slotHash; then X. Computes c.
    function opening(Cursor memory k) internal pure returns (Opening memory o) {
        (bool ok, uint256 hdr) = read(k, 1);
        if (!ok) return o;
        Hdr memory h = header(hdr);
        if (!h.ok) return o;
        bytes32[4] memory sh;
        for (uint256 j = 0; j < h.n; j++) {
            if (j == h.i0 || j == h.i1) {
                (bool good, uint8 kind, bytes32 slotHash) = revealedSlot(k);
                if (!good) return o;
                sh[j] = slotHash;
                if (j == h.i0) o.kind0 = kind;
                else o.kind1 = kind;
            } else {
                uint256 w;
                (ok, w) = read(k, WORD_LEN);
                if (!ok) return o;
                sh[j] = bytes32(w);
            }
        }
        uint256 x;
        (ok, x) = read(k, WORD_LEN);
        if (!ok) return o;
        o.c = GlauxRef.commitC(h.n, sh, bytes32(x));
        o.ok = true;
    }

    /// @notice kind(1) in {1,2,3,4} then its key (64 B for P-256 kinds, 20 B for secp256k1 kinds); returns slotHash.
    function revealedSlot(Cursor memory k) internal pure returns (bool ok, uint8 kind, bytes32 h) {
        uint256 v;
        (ok, v) = read(k, 1);
        if (!ok || v < CurveSigner.KIND_P256_RAW || v > CurveSigner.KIND_SECP256K1_EIP712) {
            return (false, 0, bytes32(0));
        }
        kind = uint8(v);
        uint256 keyLen = kind <= CurveSigner.KIND_P256_WEBAUTHN ? P256_KEY_LEN : SECP_KEY_LEN;
        if (k.p + keyLen > k.cd.length) return (false, 0, bytes32(0));
        h = GlauxRef.slotHash(kind, slice(k.cd, k.p, keyLen));
        k.p += keyLen;
    }

    /// @notice kinds 1, 3, 4: r || s; kind 2: adLen in [37, 255], authenticatorData, cfLen <= 1966, fields, r, s.
    function curveSig(Cursor memory k, uint8 kind) internal pure returns (bool) {
        if (kind != CurveSigner.KIND_P256_WEBAUTHN) return skip(k, SCALAR_PAIR_LEN);
        (bool ok, uint256 adLen) = read(k, 1);
        if (!ok || adLen < CurveSigner.AD_LEN_MIN || !skip(k, adLen)) return false;
        uint256 cfLen;
        (ok, cfLen) = read(k, CF_LEN_LEN);
        if (!ok || cfLen > CurveSigner.CF_LEN_MAX || !skip(k, cfLen)) return false;
        return skip(k, SCALAR_PAIR_LEN);
    }

    function calls(Cursor memory k) internal pure returns (bool) {
        (bool ok, uint256 count) = read(k, 1);
        if (!ok) return false;
        for (uint256 i = 0; i < count; i++) {
            if (!oneCall(k)) return false;
        }
        return true;
    }

    /// @notice to(20), vlen(1) in [0, 32], value(vlen) with a nonzero first byte when vlen > 0, minCallGas(4) > 0, dlen(3), data(dlen).
    function oneCall(Cursor memory k) internal pure returns (bool) {
        if (!skip(k, TO_LEN)) return false;
        (bool ok, uint256 vlen) = read(k, 1);
        if (!ok || vlen > VALUE_LEN_MAX || k.p + vlen > k.cd.length) return false;
        if (vlen > 0 && uint8(k.cd[k.p]) == 0) return false;
        k.p += vlen;
        (bool complete, uint256 budget) = read(k, 4);
        if (!complete || budget == 0) return false;
        uint256 dlen;
        (ok, dlen) = read(k, DATA_LEN_LEN);
        return ok && skip(k, dlen);
    }

    function slice(bytes memory b, uint256 at, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = b[at + i];
        }
    }
}

/// @notice Call target of the grammar tests: accepts any call and value and keeps an ordered trace of them.
contract GrammarSink {
    uint256 public hits;
    uint256 public received;
    bytes32 public trace;

    receive() external payable {
        _record();
    }

    fallback() external payable {
        _record();
    }

    function _record() private {
        hits += 1;
        received += msg.value;
        trace = keccak256(abi.encode(trace, msg.sender, msg.value, msg.data));
    }
}

/// @notice Account shapes, sample calls, byte helpers and the reference verdict shared by the grammar tests and the
/// self-test of the reference.
abstract contract SpendGrammarBase is CurveTokenWorld {
    /// @dev The slot count and the kinds of an account.
    struct Shape {
        uint8 n;
        uint8[4] kinds;
    }

    uint256 internal constant VALID_UNTIL_AT = 4;
    uint256 internal constant OPENING_AT = 9;
    /// @dev Call data of the sample calls: starts with no selector of GrammarSink and ends with zero bytes, so that a
    /// reader that took zero padding past the end of calldata would accept a truncation.
    bytes internal constant SAMPLE_DATA = hex"c0ffee0000";

    /// @notice n = 4 and n = 3; with every slot pair of each, every ordered pair of distinct kinds and every kind
    /// paired with itself appears as (kind0, kind1).
    function _shapes() internal pure returns (Shape[6] memory s) {
        s[0] = Shape(4, [uint8(1), 2, 3, 4]);
        s[1] = Shape(4, [uint8(4), 3, 2, 1]);
        s[2] = Shape(4, [uint8(1), 1, 3, 3]);
        s[3] = Shape(4, [uint8(2), 2, 4, 4]);
        s[4] = Shape(3, [uint8(2), 4, 1, 0]);
        s[5] = Shape(3, [uint8(3), 1, 2, 0]);
    }

    function _seed(string memory tag, uint256 i) internal pure returns (bytes32) {
        return keccak256(abi.encode("glaux.test.spend-grammar", tag, i));
    }

    /// @notice Three calls to `to`: a one-byte value with data ending in zero bytes, a zero value with empty data,
    /// and a two-byte value with one zero data byte (the last byte of the calldata is zero).
    function _sampleCalls(address to) internal pure returns (ECall[] memory cs) {
        cs = new ECall[](3);
        cs[0] = ECall(to, 1, 1_000_000, SAMPLE_DATA);
        cs[1] = ECall(to, 0, 1_000_000, "");
        cs[2] = ECall(to, 0x0100, 1_000_000, hex"00");
    }

    /// @notice hdr bits 5-7 clear and i0 < i1 < n.
    function _hdrValid(uint8 h) internal pure returns (bool) {
        if ((h & 0xe0) != 0) return false;
        uint8 i0 = h & 3;
        uint8 i1 = (h >> 2) & 3;
        uint8 n = (h & 0x10) != 0 ? uint8(4) : uint8(3);
        return i0 < i1 && i1 < n;
    }

    function _refVerdict(bytes memory cd, uint256 st, address account) internal view returns (SpendGrammarRef.Verdict) {
        return SpendGrammarRef.steps3to6(cd, st, account, CurveRef.initHash(IMPL), block.timestamp);
    }

    /// @notice The revert data of a reference verdict; a mutation that passes steps 3-6 is a defect of the test.
    function _errOf(SpendGrammarRef.Verdict v) internal pure returns (bytes memory) {
        if (v == SpendGrammarRef.Verdict.Expired) return errExpired();
        if (v == SpendGrammarRef.Verdict.BadEncoding) return errBadEncoding();
        if (v == SpendGrammarRef.Verdict.BadConfig) return errBadConfig();
        revert("reference: the mutated spend passes steps 3-6");
    }

    // ------------------------------------------------------------------------------------------------- bytes

    function _readUint(bytes memory b, uint256 at, uint256 len) internal pure returns (uint256 v) {
        for (uint256 i = 0; i < len; i++) {
            v = (v << 8) | uint8(b[at + i]);
        }
    }

    /// @notice Writes `v` big-endian in the `len` bytes of `b` at `at`, in place.
    function _writeUint(bytes memory b, uint256 at, uint256 len, uint256 v) internal pure {
        for (uint256 i = 0; i < len; i++) {
            b[at + len - 1 - i] = bytes1(uint8(v >> (8 * i)));
        }
    }

    function _suffix(bytes memory b, uint256 from) internal pure returns (bytes memory out) {
        out = new bytes(b.length - from);
        for (uint256 i = 0; i < out.length; i++) {
            out[i] = b[from + i];
        }
    }

    /// @notice `b` with the `cut` bytes at `at` replaced by `ins`.
    function _splice(bytes memory b, uint256 at, uint256 cut, bytes memory ins) internal pure returns (bytes memory) {
        return bytes.concat(GlauxEncoder.prefix(b, at), ins, _suffix(b, at + cut));
    }

    function _filled(uint256 len, uint8 v) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = bytes1(v);
        }
    }
}

/// @notice SEL_SPEND grammar through the account.
contract SpendGrammarTest is SpendGrammarBase {
    /// @dev The mutation family a generated case applies to its valid spend. The groups are contiguous: boundaries
    /// (prefixes, validUntil), trailing data, opening, signatures, calls.
    enum Sweep {
        None,
        PrefixValidUntil,
        PrefixOpening,
        PrefixSignatures,
        PrefixCalls,
        ExpiredZeroPrefixes,
        ExpiredPastPrefixes,
        ValidUntilZero,
        ValidUntilPast,
        ValidUntilLater,
        TrailingByte,
        TrailingLengths,
        TrailingCall,
        TrailingWithBadSignature,
        HdrReservedBits,
        HdrInvalidIndices,
        HdrOtherValidIndices,
        KindOutOfRange,
        KindSameCurve,
        KindOtherCurve,
        OpeningBitFlips,
        SignatureWords,
        WebauthnSignedBytes,
        CallCountMismatch,
        ValueLengthAbove32,
        DataLengthPastEnd,
        DataLengthShort,
        CallFields
    }

    enum Slice {
        All,
        Part1,
        Part2,
        Part3
    }

    /// @dev The WebAuthn length family a generated case applies at one kind-2 signature position.
    enum WebSweep {
        AdLenBelowMin,
        AdLenWithinBounds,
        ClientDataAboveMax,
        ClientDataWithinBounds,
        ClientDataLengthPastEnd,
        AdLenPastEnd
    }

    /// @dev A kind-2 signature position: the signing pair and which of its two signatures (0 or 1).
    struct WebSlot {
        uint8 i0;
        uint8 i1;
        uint256 pos;
    }

    /// @dev Snapshot of the sink before a successful spend.
    struct SinkView {
        uint256 hits;
        uint256 received;
        uint256 balance;
        bytes32 trace;
    }

    /// @dev Which Calls a generated case uses: none, the three sample calls, or both in turn.
    uint8 internal constant NO_CALLS = 1;
    uint8 internal constant SAMPLE_CALLS = 2;
    uint8 internal constant BOTH_CALLS = 3;

    uint256 internal constant PRESENTER_FUND = 1_000_000 ether;
    uint256 internal constant ACCOUNT_FUND = 1_000 ether;
    /// @dev The callvalue of the control spend of a sample-calls case (the no-calls case sends none).
    uint256 internal constant CONTROL_CALL_VALUE = 1 ether;
    /// @dev Client data fields length of the default WebAuthn cases (the length of CurveSigner.DEFAULT_FIELDS).
    uint256 internal constant WEB_FIELDS_LEN = 34;
    /// @dev clientDataJSON = 82 fixed bytes || fields, so cfLen 1966 is a 2048-byte clientDataJSON.
    uint256 internal constant CLIENT_DATA_JSON_MAX = 2048;
    uint256 internal constant CF_LEN_FIELD = 2;
    uint256 internal constant DATA_LEN_FIELD = 3;
    uint256 internal constant DATA_LEN_MAX = 0xffffff;
    uint256 internal constant VALUE_LEN_MAX = 32;
    uint256 internal constant BYTE_VALUES = 256;
    uint8 internal constant HDR_RESERVED_SHIFT = 5;
    uint8 internal constant HDR_VALUES_WITHOUT_RESERVED = 32;

    GrammarSink internal sink;
    /// @dev Number of generated cases a conditional sweep actually applied (a sweep that applied none is a defect).
    uint256 internal applied;
    /// @dev Tally of the kind-out-of-range sweep, read at the end of each of its parts.
    KindTally internal kindTally;

    /// @dev What the kind-out-of-range sweep ran: the kind positions it visited (their count and the ordered chain
    /// of their account, offset and unmutated calldata), the number of mutated calls, the bitmap of the byte values
    /// it wrote and the sum modulo 2^256 of one hash per (position, value) case. The parts of the split sweep emit
    /// it, so their union can be compared with the sweep over every value.
    struct KindTally {
        uint256 sites;
        bytes32 siteChain;
        uint256 cases;
        uint256 values;
        uint256 caseSum;
    }

    /// @dev The kind-out-of-range sweep runs in this many parts of the byte values [0, 256).
    uint256 internal constant KIND_RANGE_PARTS = 3;

    function setUp() public override {
        super.setUp();
        sink = new GrammarSink();
        vm.deal(address(this), PRESENTER_FUND);
    }

    // ========================================================================================================
    // Positive domain: every shape, pair and Calls variant; Calls, value, data and validUntil bounds.
    // ========================================================================================================

    /// (controls), G-ENC: every shape, every pair, with no calls and with calls, callvalue 0 and > 0.
    function test_spend_everyShapeAndPair_withAndWithoutCalls_succeeds() public {
        _forEveryShapeAndPair(Sweep.None, BOTH_CALLS, "ok");
    }

    /// (bounds): count 0 and 255 are accepted.
    function test_spend_callCountZeroAnd255_succeeds() public {
        Acct memory a = _shapeAccount(_shapes()[0], _seed("count.bounds", 0));
        _assertSpendOk(a, _spendOp(a, 0, 1, CurveOps.noCalls()), 0);
        ECall[] memory cs = new ECall[](255);
        for (uint256 i = 0; i < cs.length; i++) {
            cs[i] = ECall(address(sink), 1, 1_000_000, "");
        }
        _assertSpendOk(a, _spendOp(a, 2, 3, cs), CONTROL_CALL_VALUE);
    }

    /// (bounds): vlen 0 and every vlen 1-32 with a canonical value are accepted and pay exactly that value.
    function test_spend_valueLengthEvery0To32_succeeds() public {
        Acct memory a = _shapeAccount(_shapes()[4], _seed("value.bounds", 0));
        ECall[] memory cs = new ECall[](VALUE_LEN_MAX + 1);
        uint256 total;
        for (uint256 k = 0; k <= VALUE_LEN_MAX; k++) {
            uint256 value = k == 0 ? 0 : uint256(1) << (8 * (k - 1));
            cs[k] = ECall(address(sink), value, 1_000_000, SAMPLE_DATA);
            total += value;
        }
        vm.deal(a.addr, total + ACCOUNT_FUND);
        SpendOp memory op = _spendOp(a, 0, 2, cs);
        bytes memory cd = _spendCalldata(op);
        SpendLayout memory l = CurveOps.spendLayout(op);
        for (uint256 k = 0; k <= VALUE_LEN_MAX; k++) {
            assertEq(uint256(uint8(cd[l.calls.vlenAt[k]])), k, "fixture: canonical value length");
        }
        _assertSpendOk(a, op, 0);
    }

    /// (bounds): dlen 0, 1-4, 31-33 and 4096 are accepted and deliver exactly the data.
    function test_spend_dataLengthBounds_succeeds() public {
        Acct memory a = _shapeAccount(_shapes()[1], _seed("data.bounds", 0));
        uint256[9] memory lens = [uint256(0), 1, 2, 3, 4, 31, 32, 33, 4096];
        ECall[] memory cs = new ECall[](lens.length);
        for (uint256 i = 0; i < lens.length; i++) {
            cs[i] = ECall(address(sink), i, 1_000_000, _payload(lens[i]));
        }
        _assertSpendOk(a, _spendOp(a, 1, 3, cs), CONTROL_CALL_VALUE);
    }

    /// validUntil == block.timestamp is valid, for every shape and pair.
    function test_spend_validUntilEqualsTimestamp_succeeds() public {
        Shape[6] memory shapes = _shapes();
        for (uint256 s = 0; s < shapes.length; s++) {
            Acct memory a = _shapeAccount(shapes[s], _seed("vu.equal", s));
            for (uint8 i0 = 0; i0 < a.n; i0++) {
                for (uint8 i1 = i0 + 1; i1 < a.n; i1++) {
                    _assertSpendOk(a, _spendOpUntil(a, i0, i1, uint40(block.timestamp)), i1 % 2);
                }
            }
        }
    }

    /// (bound): the largest 5-byte validUntil is valid.
    function test_spend_validUntilMaximum_succeeds() public {
        Acct memory a = _shapeAccount(_shapes()[5], _seed("vu.max", 0));
        _assertSpendOk(a, _spendOpUntil(a, 1, 2, type(uint40).max), 0);
    }

    /// adLen 37, 38, 254 and 255 are accepted at every kind-2 signature position.
    function test_spend_webauthnAdLenWithinBounds_succeeds() public {
        _forEveryWebauthnSignature(WebSweep.AdLenWithinBounds, "web.ad.ok");
    }

    /// clientDataJSON of 82, 83, 2047 and 2048 bytes (cfLen 0, 1, 1965, 1966) is accepted.
    function test_spend_webauthnClientDataJsonUpTo2048_succeeds() public {
        _forEveryWebauthnSignature(WebSweep.ClientDataWithinBounds, "web.cf.ok");
    }

    // ========================================================================================================
    // truncation of every field (every strict prefix that keeps the selector).
    // ========================================================================================================

    /// prefixes ending inside validUntil fail its read (rule R1) at step 3.
    function test_SPEND_3_badEncoding_everyPrefixInsideValidUntil_F01() public {
        _forEveryShapeAndPair(Sweep.PrefixValidUntil, BOTH_CALLS, "cut.vu");
    }

    /// prefixes ending inside the CurveOpening; steps 1-3 pass (state, validUntil intact).
    function test_SPEND_4_badEncoding_everyPrefixInsideOpening_F01() public {
        _forEveryShapeAndPair(Sweep.PrefixOpening, BOTH_CALLS, "cut.opening");
    }

    /// prefixes ending inside either CurveSig; the complete opening matches the commitment (step 4 passes).
    function test_SPEND_5_badEncoding_everyPrefixInsideSignatures_F01() public {
        _forEveryShapeAndPair(Sweep.PrefixSignatures, BOTH_CALLS, "cut.sig");
    }

    /// prefixes ending inside Calls (count included); steps 3-5 pass.
    function test_SPEND_6_badEncoding_everyPrefixInsideCalls_F01() public {
        _forEveryShapeAndPair(Sweep.PrefixCalls, BOTH_CALLS, "cut.calls");
    }

    /// validUntil = 0 stays Expired whatever is cut after it (step 3 precedes steps 4-6); a cut inside
    /// validUntil itself is a read past the end.
    function test_SPEND_3_expired_validUntilZeroWithEveryLaterCut_F01_F09_part1of3() public {
        _forEveryShapeAndPair(Sweep.ExpiredZeroPrefixes, BOTH_CALLS, "cut.vu.zero", Slice.Part1);
    }

    function test_SPEND_3_expired_validUntilZeroWithEveryLaterCut_F01_F09_part2of3() public {
        _forEveryShapeAndPair(Sweep.ExpiredZeroPrefixes, BOTH_CALLS, "cut.vu.zero", Slice.Part2);
    }

    function test_SPEND_3_expired_validUntilZeroWithEveryLaterCut_F01_F09_part3of3() public {
        _forEveryShapeAndPair(Sweep.ExpiredZeroPrefixes, BOTH_CALLS, "cut.vu.zero", Slice.Part3);
    }

    /// validUntil one second before block.timestamp, every later cut: Expired.
    function test_SPEND_3_expired_validUntilPastWithEveryLaterCut_F01_F09_part1of3() public {
        _forEveryShapeAndPair(Sweep.ExpiredPastPrefixes, BOTH_CALLS, "cut.vu.past", Slice.Part1);
    }

    function test_SPEND_3_expired_validUntilPastWithEveryLaterCut_F01_F09_part2of3() public {
        _forEveryShapeAndPair(Sweep.ExpiredPastPrefixes, BOTH_CALLS, "cut.vu.past", Slice.Part2);
    }

    function test_SPEND_3_expired_validUntilPastWithEveryLaterCut_F01_F09_part3of3() public {
        _forEveryShapeAndPair(Sweep.ExpiredPastPrefixes, BOTH_CALLS, "cut.vu.past", Slice.Part3);
    }

    // ========================================================================================================
    // and the end-of-calldata check of the operation (no parser enforces it): bytes after a valid spend.
    // ========================================================================================================

    /// one trailing byte of every value 0x00-0xff after a valid spend, step 6.
    function test_SPEND_6_badEncoding_oneTrailingByteOfEveryValue_F02_part1of3() public {
        _forEveryShapeAndPair(Sweep.TrailingByte, BOTH_CALLS, "tail.one", Slice.Part1);
    }

    function test_SPEND_6_badEncoding_oneTrailingByteOfEveryValue_F02_part2of3() public {
        _forEveryShapeAndPair(Sweep.TrailingByte, BOTH_CALLS, "tail.one", Slice.Part2);
    }

    function test_SPEND_6_badEncoding_oneTrailingByteOfEveryValue_F02_part3of3() public {
        _forEveryShapeAndPair(Sweep.TrailingByte, BOTH_CALLS, "tail.one", Slice.Part3);
    }

    /// 2-256 trailing bytes, all zero and all 0xff, step 6.
    function test_SPEND_6_badEncoding_trailingBytesOfSeveralLengths_F02() public {
        _forEveryShapeAndPair(Sweep.TrailingLengths, BOTH_CALLS, "tail.lengths");
    }

    /// a well-formed call appended without raising count is trailing data, step 6.
    function test_SPEND_6_badEncoding_trailingWellFormedCallNotCounted_F02_F08() public {
        _forEveryShapeAndPair(Sweep.TrailingCall, BOTH_CALLS, "tail.call");
    }

    /// (order): an invalid signature alone is BadAuth at step 9; with one trailing byte it is BadEncoding,
    /// because the end check of step 6 precedes the signature check.
    function test_SPEND_6_badEncoding_trailingByteWithBadSignature_F02() public {
        _forEveryShapeAndPair(Sweep.TrailingWithBadSignature, SAMPLE_CALLS, "tail.badsig");
    }

    /// (order): at nonce 2^40 - 1 the spend alone is Overflow at step 7; with one trailing byte it is
    /// BadEncoding, because step 6 precedes step 7.
    function test_SPEND_6_badEncoding_trailingByteWithNonceAtMax_F02() public {
        Shape[6] memory shapes = _shapes();
        for (uint256 s = 0; s < shapes.length; s++) {
            Acct memory a = _shapeAccount(shapes[s], _seed("tail.nonce", s));
            _setNonce(a.addr, uint64(NONCE_MAX));
            AccountSnap memory before = _snap(a.addr);
            for (uint8 i0 = 0; i0 < a.n; i0++) {
                for (uint8 i1 = i0 + 1; i1 < a.n; i1++) {
                    bytes memory cd = _spendCalldata(_spendOp(a, i0, i1, _sampleCalls(address(sink))));
                    _expectRevertLean(a.addr, 0, cd, errOverflow(), i1);
                    _expectRevertLean(a.addr, 1, CurveOps.appendByte(cd, 0), errBadEncoding(), i1);
                }
            }
            _assertUnchanged(a.addr, before);
        }
    }

    // ========================================================================================================
    // hdr and kind of the CurveOpening.
    // ========================================================================================================

    /// hdr bits 5-7 set, one at a time and in every combination, step 4.
    function test_SPEND_4_badEncoding_hdrReservedBitsEveryCombination_F03() public {
        _forEveryShapeAndPair(Sweep.HdrReservedBits, SAMPLE_CALLS, "hdr.reserved");
    }

    /// every hdr with bits 5-7 clear and i0 == i1, i0 > i1 or i1 >= n (n from bit 4), step 4.
    function test_SPEND_4_badEncoding_hdrEveryInvalidSignerIndex_F04() public {
        _forEveryShapeAndPair(Sweep.HdrInvalidIndices, SAMPLE_CALLS, "hdr.indices");
    }

    /// (complement): every other valid hdr re-lays the opening out; each input asserts the step-4 error the
    /// reference derives for it (a grammar violation further on, or a commitment mismatch).
    function test_SPEND_4_byReference_hdrOtherValidIndices_F04() public {
        _forEveryShapeAndPair(Sweep.HdrOtherValidIndices, SAMPLE_CALLS, "hdr.relayout");
    }

    /// kind 0 and 5-255 (every nonzero high nibble included) at both revealed slots, step 4. The byte values
    /// are split in three disjoint parts that cover [0, 256); every part visits every shape and pair.
    function test_SPEND_4_badEncoding_kindOutOfRangeEveryValue_F05_part1of3() public {
        _kindOutOfRangePart(Slice.Part1);
    }

    function test_SPEND_4_badEncoding_kindOutOfRangeEveryValue_F05_part2of3() public {
        _kindOutOfRangePart(Slice.Part2);
    }

    function test_SPEND_4_badEncoding_kindOutOfRangeEveryValue_F05_part3of3() public {
        _kindOutOfRangePart(Slice.Part3);
    }

    /// @notice One part of the sweep: every kind position of every shape and pair took exactly the
    /// out-of-range values of the part. The tally is emitted for the comparison of the parts with the whole.
    function _kindOutOfRangePart(Slice slice) internal {
        _forEveryShapeAndPair(Sweep.KindOutOfRange, SAMPLE_CALLS, "kind.range", slice);
        (uint256 from, uint256 to) = _byteSlice(slice, 0, KIND_RANGE_PARTS);
        uint256 values;
        uint256 count;
        for (uint256 v = from; v < to; v++) {
            if (v >= CurveSigner.KIND_P256_RAW && v <= CurveSigner.KIND_SECP256K1_EIP712) continue;
            values |= 1 << v;
            ++count;
        }
        Shape[6] memory shapes = _shapes();
        uint256 sites;
        for (uint256 s = 0; s < shapes.length; s++) {
            // Two kind positions for each pair i0 < i1 of the shape.
            sites += uint256(shapes[s].n) * (shapes[s].n - 1);
        }
        KindTally memory t = kindTally;
        assertEq(t.sites, sites, "sweep: kind positions visited");
        assertEq(t.values, values, "sweep: byte values written");
        assertEq(t.cases, sites * count, "sweep: mutated calls");
        emit log_named_uint("kind.range sites", t.sites);
        emit log_named_bytes32("kind.range siteChain", t.siteChain);
        emit log_named_uint("kind.range cases", t.cases);
        emit log_named_bytes32("kind.range values", bytes32(t.values));
        emit log_named_bytes32("kind.range caseSum", bytes32(t.caseSum));
    }

    /// (complement): the other kind of the same curve keeps the layout and changes the slotHash, step 4.
    function test_SPEND_4_badConfig_kindOtherKindSameCurve_F05() public {
        _forEveryShapeAndPair(Sweep.KindSameCurve, SAMPLE_CALLS, "kind.same");
    }

    /// (complement): a kind of the other curve changes the key length; each input asserts the step-4 error the
    /// reference derives for it.
    function test_SPEND_4_byReference_kindOtherCurve_F05() public {
        _forEveryShapeAndPair(Sweep.KindOtherCurve, SAMPLE_CALLS, "kind.curve");
    }

    // ========================================================================================================
    // a bit flip in every byte of the CurveOpening.
    // ========================================================================================================

    /// every bit of every opening byte, n = 4, every pair (ROTATED on: injected state).
    function test_SPEND_4_byReference_bitFlipEveryOpeningByteN4_F13_part1of4() public {
        _openingBitFlipsN4(0);
    }

    function test_SPEND_4_byReference_bitFlipEveryOpeningByteN4_F13_part2of4() public {
        _openingBitFlipsN4(1);
    }

    function test_SPEND_4_byReference_bitFlipEveryOpeningByteN4_F13_part3of4() public {
        _openingBitFlipsN4(2);
    }

    function test_SPEND_4_byReference_bitFlipEveryOpeningByteN4_F13_part4of4() public {
        _openingBitFlipsN4(3);
    }

    function _openingBitFlipsN4(uint256 shape) internal {
        _forEveryPair(Sweep.OpeningBitFlips, SAMPLE_CALLS, _shapeAccount(_shapes()[shape], _seed("flip.n4", shape)));
    }

    /// every bit of every opening byte, n = 3, every pair (ROTATED on: injected state).
    function test_SPEND_4_byReference_bitFlipEveryOpeningByteN3_F13() public {
        _forShapes(Sweep.OpeningBitFlips, SAMPLE_CALLS, 3, "flip.n3", Slice.All);
    }

    /// after a REPLACE (n = 4 and n = 3), every bit of every opening byte of the new configuration.
    function test_SPEND_4_byReference_bitFlipEveryOpeningByteAfterReplace_F13() public {
        _forEveryPair(Sweep.OpeningBitFlips, SAMPLE_CALLS, _replaced(0, "flip.replace"));
        _forEveryPair(Sweep.OpeningBitFlips, SAMPLE_CALLS, _replaced(5, "flip.replace"));
    }

    /// after an ADD (n 3 -> 4), every bit of every opening byte of the new configuration.
    function test_SPEND_4_byReference_bitFlipEveryOpeningByteAfterAdd_F13() public {
        Acct memory a = _shapeAccount(_shapes()[4], _seed("flip.add", 0));
        ConfigOp memory c =
            _addOp(a, 1, 2, CurveSigner.KIND_SECP256K1_RAW, _newSecret("flip.add", 0), _newSalt("flip.add", 0));
        _forEveryPair(Sweep.OpeningBitFlips, SAMPLE_CALLS, _applyChange(a, c));
    }

    /// after a REMOVE (n 4 -> 3), every bit of every opening byte of the new configuration.
    function test_SPEND_4_byReference_bitFlipEveryOpeningByteAfterRemove_F13() public {
        Acct memory a = _shapeAccount(_shapes()[1], _seed("flip.remove", 0));
        ConfigOp memory c = _removeOp(a, 0, 2, _newSalt("flip.remove", 0));
        _forEveryPair(Sweep.OpeningBitFlips, SAMPLE_CALLS, _applyChange(a, c));
    }

    /// (state zero), n = 4, every pair: on the clone with st == 0 and PQ root zero, the valid spend (its opening
    /// meets the CREATE2 relation of checkCommitment) and every bit flip of every opening byte stop at step 1.
    // This replaces the ROTATED-off variants: an ANCHORED state with ROTATED off is unreachable (spec 11.1).
    function test_SPEND_1_badState_everyOpeningBitFlipWithZeroStateN4_F13() public {
        _zeroStateFlips(4, "flip.zero.n4");
    }

    /// (state zero), n = 3, every pair: as above.
    function test_SPEND_1_badState_everyOpeningBitFlipWithZeroStateN3_F13() public {
        _zeroStateFlips(3, "flip.zero.n3");
    }

    // ========================================================================================================
    // WebAuthn CurveSig lengths.
    // ========================================================================================================

    /// adLen 0-36 at every kind-2 signature position, step 5.
    function test_SPEND_5_badEncoding_webauthnAdLenEvery0To36_F14() public {
        _forEveryWebauthnSignature(WebSweep.AdLenBelowMin, "web.ad.low");
    }

    /// clientDataJSON of 2049 bytes and more (cfLen 1967, 1968, 2048; 65535 once), step 5.
    function test_SPEND_5_badEncoding_webauthnClientDataJsonAbove2048_F14() public {
        _forEveryWebauthnSignature(WebSweep.ClientDataAboveMax, "web.cf.high");
    }

    /// cfLen within the limit but past the end of calldata, step 5.
    function test_SPEND_5_badEncoding_webauthnClientDataLengthPastEnd_F14() public {
        _forEveryWebauthnSignature(WebSweep.ClientDataLengthPastEnd, "web.cf.end");
    }

    /// adLen within [37, 255] but past the end of calldata, step 5.
    function test_SPEND_5_badEncoding_webauthnAdLenPastEnd_F01_F14() public {
        _forEveryWebauthnSignature(WebSweep.AdLenPastEnd, "web.ad.end");
    }

    // ========================================================================================================
    // Calls.
    // ========================================================================================================

    /// every count 0-255 other than the number of calls present (0 or 3), step 6.
    function test_SPEND_6_badEncoding_everyOtherCallCount_F08_part1of3() public {
        _forEveryShapeAndPair(Sweep.CallCountMismatch, BOTH_CALLS, "count", Slice.Part1);
    }

    function test_SPEND_6_badEncoding_everyOtherCallCount_F08_part2of3() public {
        _forEveryShapeAndPair(Sweep.CallCountMismatch, BOTH_CALLS, "count", Slice.Part2);
    }

    function test_SPEND_6_badEncoding_everyOtherCallCount_F08_part3of3() public {
        _forEveryShapeAndPair(Sweep.CallCountMismatch, BOTH_CALLS, "count", Slice.Part3);
    }

    /// with 255 calls present, count 254 leaves a call as trailing data and count 0 leaves all of them.
    function test_SPEND_6_badEncoding_callCountBelow255Present_F08() public {
        Acct memory a = _shapeAccount(_shapes()[2], _seed("count.255", 0));
        ECall[] memory cs = new ECall[](255);
        for (uint256 i = 0; i < cs.length; i++) {
            cs[i] = ECall(address(sink), 0, 1_000_000, "");
        }
        SpendOp memory op = _spendOp(a, 0, 3, cs);
        bytes memory cd = _spendCalldata(op);
        uint256 at = CurveOps.spendLayout(op).calls.countAt;
        AccountSnap memory before = _snap(a.addr);
        _expectRevertWithByte(a.addr, 0, cd, at, 254, errBadEncoding());
        _expectRevertWithByte(a.addr, 1, cd, at, 0, errBadEncoding());
        _assertUnchanged(a.addr, before);
        _assertSpendOk(a, op, 0);
    }

    /// vlen 33-255 at every call, step 6.
    function test_SPEND_6_badEncoding_valueLength33To255_F06_part1of3() public {
        _forEveryShapeAndPair(Sweep.ValueLengthAbove32, SAMPLE_CALLS, "vlen", Slice.Part1);
    }

    function test_SPEND_6_badEncoding_valueLength33To255_F06_part2of3() public {
        _forEveryShapeAndPair(Sweep.ValueLengthAbove32, SAMPLE_CALLS, "vlen", Slice.Part2);
    }

    function test_SPEND_6_badEncoding_valueLength33To255_F06_part3of3() public {
        _forEveryShapeAndPair(Sweep.ValueLengthAbove32, SAMPLE_CALLS, "vlen", Slice.Part3);
    }

    /// a value with one leading zero byte, for every canonical length 1-31 (so up to 32 bytes), step 6.
    function test_SPEND_6_badEncoding_valueWithLeadingZero_F06() public {
        Acct memory a = _shapeAccount(_shapes()[0], _seed("value.lead", 0));
        AccountSnap memory before = _snap(a.addr);
        for (uint256 k = 1; k < VALUE_LEN_MAX; k++) {
            uint256 value = uint256(1) << (8 * (k - 1));
            SpendOp memory op = _spendOp(a, 0, 1, CurveOps.oneCall(address(sink), value, SAMPLE_DATA));
            bytes memory cd = _spendCalldata(op);
            uint256 at = CurveOps.spendLayout(op).calls.vlenAt[0];
            assertEq(uint256(uint8(cd[at])), k, "fixture: canonical value length");
            _assertReferencePasses(a, cd);
            _leadingZeroAt(a.addr, k % 2, cd, at);
        }
        _assertUnchanged(a.addr, before);
    }

    /// inside the sample batch, call 0 (0x01 -> 0x0001) and call 2 (0x0100 -> 0x000100), every shape, step 6.
    function test_SPEND_6_badEncoding_valueWithLeadingZeroInBatch_F06() public {
        Shape[6] memory shapes = _shapes();
        for (uint256 s = 0; s < shapes.length; s++) {
            Acct memory a = _shapeAccount(shapes[s], _seed("value.lead.batch", s));
            SpendOp memory op = _spendOp(a, 0, 1, _sampleCalls(address(sink)));
            bytes memory cd = _spendCalldata(op);
            SpendLayout memory l = CurveOps.spendLayout(op);
            AccountSnap memory before = _snap(a.addr);
            _leadingZeroAt(a.addr, 0, cd, l.calls.vlenAt[0]);
            _leadingZeroAt(a.addr, 1, cd, l.calls.vlenAt[2]);
            _assertUnchanged(a.addr, before);
            _assertSpendOk(a, op, 0);
        }
    }

    /// value 0 written with vlen 1-32 (all zero bytes) instead of vlen 0, step 6.
    function test_SPEND_6_badEncoding_zeroValueWithNonZeroLength_F06() public {
        Acct memory a = _shapeAccount(_shapes()[3], _seed("value.zero", 0));
        SpendOp memory op = _spendOp(a, 1, 2, _sampleCalls(address(sink)));
        bytes memory cd = _spendCalldata(op);
        uint256 at = CurveOps.spendLayout(op).calls.vlenAt[1];
        assertEq(uint256(uint8(cd[at])), uint256(0), "fixture: call 1 has value 0");
        AccountSnap memory before = _snap(a.addr);
        for (uint256 k = 1; k <= VALUE_LEN_MAX; k++) {
            bytes memory bad = _splice(cd, at, 1, abi.encodePacked(uint8(k), new bytes(k)));
            _expectRevertLean(a.addr, k % 2, bad, errBadEncoding(), k);
        }
        _assertUnchanged(a.addr, before);
        _assertSpendOk(a, op, 0);
    }

    /// dlen of every call raised past the end of calldata (by 1, 2, 33, 4096 bytes, and to 2^24 - 1), step 6.
    function test_SPEND_6_badEncoding_dataLengthPastEnd_F07() public {
        _forEveryShapeAndPair(Sweep.DataLengthPastEnd, SAMPLE_CALLS, "dlen.end");
    }

    /// (complement): dlen one short of the data; the rest of the batch no longer ends at calldatasize, step 6.
    function test_SPEND_6_badEncoding_dataLengthShort_F07() public {
        _forEveryShapeAndPair(Sweep.DataLengthShort, SAMPLE_CALLS, "dlen.short");
    }

    // ========================================================================================================
    // and one mutation per remaining field of a valid spend.
    // ========================================================================================================

    /// validUntil = 0 (signed as such), step 3.
    function test_SPEND_3_expired_validUntilZeroSigned_F09() public {
        _forEveryShapeAndPair(Sweep.ValidUntilZero, SAMPLE_CALLS, "vu.zero");
    }

    /// validUntil = block.timestamp - 1 (signed as such), step 3.
    function test_SPEND_3_expired_validUntilOneSecondBeforeNow_F09() public {
        _forEveryShapeAndPair(Sweep.ValidUntilPast, SAMPLE_CALLS, "vu.past");
    }

    /// one second after validUntil the same signed spend is Expired; at validUntil it succeeds.
    function test_SPEND_3_expired_sameSpendOneSecondAfterValidUntil_F09() public {
        Shape[6] memory shapes = _shapes();
        for (uint256 s = 0; s < shapes.length; s++) {
            Acct memory a = _shapeAccount(shapes[s], _seed("vu.plus-one", s));
            SpendOp memory op = _spendOpUntil(a, 0, 1, uint40(block.timestamp));
            bytes memory cd = _spendCalldata(op);
            AccountSnap memory before = _snap(a.addr);
            vm.warp(FIXTURE_TIMESTAMP + 1);
            _expectRevertLean(a.addr, 0, cd, errExpired(), s);
            _expectRevertLean(a.addr, 1, cd, errExpired(), s);
            vm.warp(FIXTURE_TIMESTAMP);
            _assertUnchanged(a.addr, before);
            _assertSpendOk(a, op, 0);
        }
    }

    /// One field: validUntil raised to a later valid time without re-signing changes the digest, step 9.
    function test_SPEND_9_badAuth_validUntilRaisedWithoutResigning() public {
        _forEveryShapeAndPair(Sweep.ValidUntilLater, SAMPLE_CALLS, "vu.later");
    }

    /// One field: a byte of r or s of either signature (s top bit and low bits), every kind, step 9.
    function test_SPEND_9_badAuth_signatureWordByteFlipped() public {
        _forEveryShapeAndPair(Sweep.SignatureWords, SAMPLE_CALLS, "sig.words");
    }

    /// One field: a signed WebAuthn byte (rpIdHash, flags UP, UV and another flag, signCount, first and last
    /// client data field byte) at every kind-2 signature position, step 9.
    function test_SPEND_9_badAuth_webauthnSignedByteFlipped() public {
        applied = 0;
        _forEveryShapeAndPair(Sweep.WebauthnSignedBytes, SAMPLE_CALLS, "web.signed");
        assertGt(applied, 0, "no kind-2 signature was mutated");
    }

    /// One field: to, value or data of a signed call changes the calls hash, step 9.
    function test_SPEND_9_badAuth_callFieldChangedWithoutResigning() public {
        _forEveryShapeAndPair(Sweep.CallFields, SAMPLE_CALLS, "call.fields");
    }

    // ========================================================================================================
    // Generators
    // ========================================================================================================

    function _forEveryShapeAndPair(Sweep w, uint8 variants, string memory tag) internal {
        _forEveryShapeAndPair(w, variants, tag, Slice.All);
    }

    function _forEveryShapeAndPair(Sweep w, uint8 variants, string memory tag, Slice slice) internal {
        _forShapes(w, variants, 0, tag, slice);
    }

    /// @notice Runs sweep `w` for every shape with `n` slots (every shape when `n` is 0) and every pair of it.
    function _forShapes(Sweep w, uint8 variants, uint8 n, string memory tag, Slice slice) internal {
        Shape[6] memory shapes = _shapes();
        for (uint256 s = 0; s < shapes.length; s++) {
            if (n != 0 && shapes[s].n != n) continue;
            _forEveryPair(w, variants, _shapeAccount(shapes[s], _seed(tag, s)), slice);
        }
    }

    function _forEveryPair(Sweep w, uint8 variants, Acct memory a) internal {
        _forEveryPair(w, variants, a, Slice.All);
    }

    function _forEveryPair(Sweep w, uint8 variants, Acct memory a, Slice slice) internal {
        for (uint8 i0 = 0; i0 < a.n; i0++) {
            for (uint8 i1 = i0 + 1; i1 < a.n; i1++) {
                if ((variants & NO_CALLS) != 0) _runCase(w, a, i0, i1, false, slice);
                if ((variants & SAMPLE_CALLS) != 0) _runCase(w, a, i0, i1, true, slice);
            }
        }
    }

    /// @notice One valid spend of slots i0 < i1 at the current nonce: the sweep rejects mutated copies of its
    /// calldata, the account is unchanged afterwards, and then the unmutated spend succeeds in that same state.
    function _runCase(Sweep w, Acct memory a, uint8 i0, uint8 i1, bool withCalls, Slice slice) internal {
        SpendOp memory op = _spendOp(a, i0, i1, withCalls ? _sampleCalls(address(sink)) : CurveOps.noCalls());
        AccountSnap memory before = _snap(a.addr);
        _sweep(w, a, op, slice);
        _assertUnchanged(a.addr, before);
        _assertSpendOk(a, op, withCalls ? CONTROL_CALL_VALUE : 0);
    }

    function _sweep(Sweep w, Acct memory a, SpendOp memory op, Slice slice) internal {
        if (w == Sweep.None) return;
        bytes memory cd = _spendCalldata(op);
        SpendLayout memory l = CurveOps.spendLayout(op);
        uint256 g = uint256(w);
        if (g <= uint256(Sweep.ValidUntilLater)) _sweepBoundaries(w, a, op, cd, l, slice);
        else if (g <= uint256(Sweep.TrailingWithBadSignature)) _sweepTrailing(w, a.addr, cd, l, slice);
        else if (g <= uint256(Sweep.OpeningBitFlips)) _sweepOpening(w, a, op, cd, l, slice);
        else if (g <= uint256(Sweep.WebauthnSignedBytes)) _sweepSignatures(w, a.addr, op, cd, l);
        else _sweepCalls(w, a, op, cd, l, slice);
    }

    // ---------------------------------------------------------------------------------- prefixes, validUntil

    function _sweepBoundaries(
        Sweep w,
        Acct memory a,
        SpendOp memory op,
        bytes memory cd,
        SpendLayout memory l,
        Slice slice
    ) internal {
        if (w == Sweep.PrefixValidUntil) {
            _prefixes(a.addr, cd, l.validUntilAt, l.opening.hdrAt, errBadEncoding());
        } else if (w == Sweep.PrefixOpening) {
            _prefixes(a.addr, cd, l.opening.hdrAt, l.opening.end, errBadEncoding());
        } else if (w == Sweep.PrefixSignatures) {
            _prefixes(a.addr, cd, l.sig0.at, l.sig1.end, errBadEncoding());
        } else if (w == Sweep.PrefixCalls) {
            _prefixes(a.addr, cd, l.calls.countAt, l.end, errBadEncoding());
        } else if (w == Sweep.ExpiredZeroPrefixes) {
            _expiredPrefixes(a, op, 0, l, slice);
        } else if (w == Sweep.ExpiredPastPrefixes) {
            _expiredPrefixes(a, op, uint40(block.timestamp - 1), l, slice);
        } else if (w == Sweep.ValidUntilZero) {
            _expiredWhole(a, op, 0);
        } else if (w == Sweep.ValidUntilPast) {
            _expiredWhole(a, op, uint40(block.timestamp - 1));
        } else {
            _validUntilLater(a.addr, cd);
        }
    }

    /// @notice Every prefix of length in [from, to) reverts with exactly `err`; callvalue alternates 0 and 1 wei.
    function _prefixes(address target, bytes memory cd, uint256 from, uint256 to, bytes memory err) internal {
        assertLt(from, to, "fixture: empty prefix region");
        for (uint256 len = from; len < to; len++) {
            _expectRevertPrefixLean(target, len % 2, cd, len, err);
        }
    }

    /// @notice The same spend signed with validUntil `vu` (0 or past): cuts inside validUntil fail its read, every
    /// other prefix and the whole calldata are Expired.
    function _expiredPrefixes(Acct memory a, SpendOp memory op, uint40 vu, SpendLayout memory l, Slice slice) internal {
        // Re-signing changes the contents but keeps every field length.
        bytes memory cd = _spendCalldata(_resignedUntil(a, op, vu));
        if (slice == Slice.All || slice == Slice.Part1) {
            _prefixes(a.addr, cd, l.validUntilAt, l.opening.hdrAt, errBadEncoding());
            _prefixes(a.addr, cd, l.opening.hdrAt, l.opening.xAt, errExpired());
        }
        if (slice == Slice.All || slice == Slice.Part2) {
            _prefixes(a.addr, cd, l.opening.xAt, l.sig1.at, errExpired());
        }
        if (slice == Slice.All || slice == Slice.Part3) {
            _prefixes(a.addr, cd, l.sig1.at, cd.length + 1, errExpired());
        }
    }

    function _expiredWhole(Acct memory a, SpendOp memory op, uint40 vu) internal {
        bytes memory cd = _spendCalldata(_resignedUntil(a, op, vu));
        _expectRevertLean(a.addr, 0, cd, errExpired(), vu);
        _expectRevertLean(a.addr, 1, cd, errExpired(), vu);
    }

    /// @notice The signatures cover validUntil: a later, still valid time reaches step 9 with the old digest.
    function _validUntilLater(address target, bytes memory cd) internal {
        uint40[2] memory later = [DEFAULT_VALID_UNTIL + 1, type(uint40).max];
        for (uint256 i = 0; i < later.length; i++) {
            _expectRevertWithUint(target, i, cd, VALID_UNTIL_AT, CurveOps.VALID_UNTIL_LEN, later[i], errBadAuth());
        }
    }

    // ---------------------------------------------------------------------------------------------- trailing

    function _sweepTrailing(Sweep w, address target, bytes memory cd, SpendLayout memory l, Slice slice) internal {
        if (w == Sweep.TrailingByte) {
            bytes memory ext = CurveOps.appendByte(cd, 0);
            (uint256 from, uint256 to) = _byteSlice(slice, 0, 3);
            for (uint256 v = from; v < to; v++) {
                ext[cd.length] = bytes1(uint8(v));
                _expectRevertLean(target, v % 2, ext, errBadEncoding(), v);
            }
        } else if (w == Sweep.TrailingLengths) {
            uint256[12] memory lens = [uint256(2), 3, 4, 5, 20, 24, 31, 32, 33, 64, 65, 256];
            for (uint256 i = 0; i < lens.length; i++) {
                _expectRevertLean(target, 0, bytes.concat(cd, new bytes(lens[i])), errBadEncoding(), lens[i]);
                _expectRevertLean(target, 1, bytes.concat(cd, _filled(lens[i], 0xff)), errBadEncoding(), lens[i]);
            }
        } else if (w == Sweep.TrailingCall) {
            bytes memory empty = GlauxEncoder.callBytes(ECall(address(sink), 0, 1_000_000, ""));
            bytes memory full = GlauxEncoder.callBytes(ECall(address(sink), 1, 1_000_000, SAMPLE_DATA));
            _expectRevertLean(target, 0, bytes.concat(cd, empty), errBadEncoding(), empty.length);
            _expectRevertLean(target, 1, bytes.concat(cd, full), errBadEncoding(), full.length);
        } else {
            _badSignatureThenTrailing(target, cd, l.sig0.rAt);
            _badSignatureThenTrailing(target, cd, l.sig1.rAt);
        }
    }

    /// @notice The first r byte of a signature flipped: alone BadAuth (step 9), with one trailing byte BadEncoding.
    function _badSignatureThenTrailing(address target, bytes memory cd, uint256 rAt) internal {
        cd[rAt] = cd[rAt] ^ bytes1(0x01);
        _expectRevertLean(target, 0, cd, errBadAuth(), rAt);
        _expectRevertLean(target, 1, CurveOps.appendByte(cd, 0), errBadEncoding(), rAt);
        cd[rAt] = cd[rAt] ^ bytes1(0x01);
    }

    // ----------------------------------------------------------------------------------------------- opening

    function _sweepOpening(
        Sweep w,
        Acct memory a,
        SpendOp memory op,
        bytes memory cd,
        SpendLayout memory l,
        Slice slice
    ) internal {
        // Only the kind-out-of-range sweep is split; every other opening sweep runs whole.
        require(slice == Slice.All || w == Sweep.KindOutOfRange, "fixture: slice of an unsplit opening sweep");
        uint256 hdrAt = l.opening.hdrAt;
        uint256[2] memory kindAt = [l.opening.slotAt[op.opening.i0], l.opening.slotAt[op.opening.i1]];
        if (w == Sweep.HdrReservedBits) {
            _hdrReservedBits(a.addr, cd, hdrAt);
        } else if (w == Sweep.HdrInvalidIndices) {
            _hdrInvalidIndices(a.addr, cd, hdrAt);
        } else if (w == Sweep.HdrOtherValidIndices) {
            _hdrOtherValidIndices(a, cd, hdrAt);
        } else if (w == Sweep.KindOutOfRange) {
            _kindOutOfRange(a.addr, cd, kindAt[0], slice);
            _kindOutOfRange(a.addr, cd, kindAt[1], slice);
        } else if (w == Sweep.KindSameCurve) {
            _expectRevertWithByte(a.addr, 0, cd, kindAt[0], _sameCurveSibling(uint8(cd[kindAt[0]])), errBadConfig());
            _expectRevertWithByte(a.addr, 1, cd, kindAt[1], _sameCurveSibling(uint8(cd[kindAt[1]])), errBadConfig());
        } else if (w == Sweep.KindOtherCurve) {
            _kindOtherCurve(a, cd, kindAt[0]);
            _kindOtherCurve(a, cd, kindAt[1]);
        } else {
            _openingBitFlips(a, cd, hdrAt, kindAt, l.opening.end);
        }
    }

    function _hdrReservedBits(address target, bytes memory cd, uint256 hdrAt) internal {
        uint8 hdr = uint8(cd[hdrAt]);
        for (uint8 m = 1; m < 8; m++) {
            _expectRevertWithByte(target, m % 2, cd, hdrAt, hdr | (m << HDR_RESERVED_SHIFT), errBadEncoding());
        }
    }

    function _hdrInvalidIndices(address target, bytes memory cd, uint256 hdrAt) internal {
        for (uint8 h = 0; h < HDR_VALUES_WITHOUT_RESERVED; h++) {
            if (!_hdrValid(h)) _expectRevertWithByte(target, h % 2, cd, hdrAt, h, errBadEncoding());
        }
    }

    function _hdrOtherValidIndices(Acct memory a, bytes memory cd, uint256 hdrAt) internal {
        uint8 hdr = uint8(cd[hdrAt]);
        for (uint8 h = 0; h < HDR_VALUES_WITHOUT_RESERVED; h++) {
            if (!_hdrValid(h) || h == hdr) continue;
            bytes memory err = _refErrWithByte(a, cd, hdrAt, h);
            _expectRevertWithByte(a.addr, h % 2, cd, hdrAt, h, err);
        }
    }

    /// @notice Every value of the part `slice` of [0, 256) outside the kind domain at `kindAt`, counted in the tally.
    function _kindOutOfRange(address target, bytes memory cd, uint256 kindAt, Slice slice) internal {
        (uint256 from, uint256 to) = _byteSlice(slice, 0, KIND_RANGE_PARTS);
        bytes32 site = keccak256(abi.encode(target, kindAt, keccak256(cd)));
        KindTally memory t = kindTally;
        t.sites += 1;
        t.siteChain = keccak256(abi.encode(t.siteChain, site));
        for (uint256 v = from; v < to; v++) {
            if (v >= CurveSigner.KIND_P256_RAW && v <= CurveSigner.KIND_SECP256K1_EIP712) continue;
            _expectRevertWithByte(target, v % 2, cd, kindAt, uint8(v), errBadEncoding());
            uint256 h;
            assembly ("memory-safe") {
                mstore(0, site)
                mstore(0x20, v)
                h := keccak256(0, 0x40)
            }
            unchecked {
                t.caseSum += h;
            }
            t.cases += 1;
            t.values |= 1 << v;
        }
        kindTally = t;
    }

    function _kindOtherCurve(Acct memory a, bytes memory cd, uint256 kindAt) internal {
        uint8[2] memory others = _otherCurveKinds(uint8(cd[kindAt]));
        for (uint256 i = 0; i < others.length; i++) {
            bytes memory err = _refErrWithByte(a, cd, kindAt, others[i]);
            _expectRevertWithByte(a.addr, i, cd, kindAt, others[i], err);
        }
    }

    /// @notice Every bit of every byte in [hdrAt, end), each bit flipped alone.
    function _openingBitFlips(Acct memory a, bytes memory cd, uint256 hdrAt, uint256[2] memory kindAt, uint256 end)
        internal
    {
        for (uint256 i = hdrAt; i < end; i++) {
            bool structural = i == hdrAt || i == kindAt[0] || i == kindAt[1];
            _flipEveryBit(a, cd, i, structural, i == hdrAt);
        }
    }

    /// @notice A flip in a key, an opaque slotHash or X keeps the layout and changes c: BadConfig. A flip of hdr
    /// bits 5-7, or of a kind to a value outside 1-4: BadEncoding. Any other flip of hdr or of a kind re-lays the
    /// opening out: the reference gives the step-4 error.
    function _flipEveryBit(Acct memory a, bytes memory cd, uint256 at, bool structural, bool isHdr) internal {
        for (uint256 bit = 0; bit < 8; bit++) {
            uint8 mask = uint8(uint256(1) << bit);
            bytes memory err = structural ? _structuralFlipErr(a, cd, at, mask, isHdr) : errBadConfig();
            _expectRevertFlipped(a.addr, (at + bit) % 2, cd, at, mask, err);
        }
    }

    function _structuralFlipErr(Acct memory a, bytes memory cd, uint256 at, uint8 mask, bool isHdr)
        internal
        view
        returns (bytes memory)
    {
        uint8 v = uint8(cd[at]) ^ mask;
        if (isHdr && (v & 0xe0) != 0) return errBadEncoding();
        if (!isHdr && (v < CurveSigner.KIND_P256_RAW || v > CurveSigner.KIND_SECP256K1_EIP712)) {
            return errBadEncoding();
        }
        return _refErrWithByte(a, cd, at, v);
    }

    /// @notice For the first shape with `n` slots and every pair of it: STATE_SLOT and PQ_ROOT_SLOT set to zero (the
    /// clone before initialize), the valid spend and every bit flip of every opening byte rejected with BadState, the
    /// account unchanged; then the injected state put back and the same spend accepted, so st == 0 was the only cause.
    /// @dev One shape per n: at step 1 the opening is never parsed, so its layout does not change the expected error.
    function _zeroStateFlips(uint8 n, string memory tag) internal {
        Shape[6] memory shapes = _shapes();
        uint256 s;
        while (shapes[s].n != n) {
            s++;
        }
        Acct memory a = _shapeAccount(shapes[s], _seed(tag, s));
        applied = 0;
        for (uint8 i0 = 0; i0 < a.n; i0++) {
            for (uint8 i1 = i0 + 1; i1 < a.n; i1++) {
                _zeroStateCase(a, i0, i1);
            }
        }
        assertGt(applied, 0, "no opening bit was flipped");
    }

    function _zeroStateCase(Acct memory a, uint8 i0, uint8 i1) internal {
        // Built before the state is cleared: the control spend below needs the nonce of the injected state.
        SpendOp memory op = _spendOp(a, i0, i1, _sampleCalls(address(sink)));
        bytes memory cd = _spendCalldata(op);
        SpendLayout memory l = CurveOps.spendLayout(op);
        uint256 st = _state(a.addr);
        bytes32 root = _pqRootStored(a.addr);
        _setState(a.addr, 0);
        _setPqRoot(a.addr, 0);
        assertEq(
            GlauxRef.create2(NICK, a.c, CurveRef.initHash(IMPL)),
            a.addr,
            "fixture: the opening misses the CREATE2 relation"
        );
        assertFalse(
            CurveRef.commitmentHolds(0, a.c, a.addr, CurveRef.initHash(IMPL)), "fixture: st == 0 holds no commitment"
        );
        AccountSnap memory before = _snap(a.addr);
        _expectRevertLean(a.addr, 0, cd, errBadState(), 0);
        _expectRevertLean(a.addr, 1, cd, errBadState(), 0);
        for (uint256 at = l.opening.hdrAt; at < l.opening.end; at++) {
            for (uint256 bit = 0; bit < 8; bit++) {
                _expectRevertFlipped(a.addr, (at + bit) % 2, cd, at, uint8(uint256(1) << bit), errBadState());
                applied++;
            }
        }
        _assertUnchanged(a.addr, before);
        _setState(a.addr, st);
        _setPqRoot(a.addr, root);
        _assertSpendOk(a, op, CONTROL_CALL_VALUE);
    }

    function _sameCurveSibling(uint8 kind) internal pure returns (uint8) {
        if (kind == CurveSigner.KIND_P256_RAW) return CurveSigner.KIND_P256_WEBAUTHN;
        if (kind == CurveSigner.KIND_P256_WEBAUTHN) return CurveSigner.KIND_P256_RAW;
        if (kind == CurveSigner.KIND_SECP256K1_RAW) return CurveSigner.KIND_SECP256K1_EIP712;
        return CurveSigner.KIND_SECP256K1_RAW;
    }

    function _otherCurveKinds(uint8 kind) internal pure returns (uint8[2] memory) {
        if (kind <= CurveSigner.KIND_P256_WEBAUTHN) {
            return [CurveSigner.KIND_SECP256K1_RAW, CurveSigner.KIND_SECP256K1_EIP712];
        }
        return [CurveSigner.KIND_P256_RAW, CurveSigner.KIND_P256_WEBAUTHN];
    }

    // -------------------------------------------------------------------------------------------- signatures

    function _sweepSignatures(Sweep w, address target, SpendOp memory op, bytes memory cd, SpendLayout memory l)
        internal
    {
        if (w == Sweep.SignatureWords) {
            _signatureWordFlips(target, cd, l.sig0);
            _signatureWordFlips(target, cd, l.sig1);
            return;
        }
        if (op.opening.kind0 == CurveSigner.KIND_P256_WEBAUTHN) _webauthnSignedByteFlips(target, cd, l.sig0);
        if (op.opening.kind1 == CurveSigner.KIND_P256_WEBAUTHN) _webauthnSignedByteFlips(target, cd, l.sig1);
    }

    /// @notice r and s stay in their 32-byte words; the s top bit is the parity bit of an EIP-2098 vs word and takes
    /// a P-256 s out of range: every case passes the grammar and fails the signature check.
    function _signatureWordFlips(address target, bytes memory cd, SigLayout memory s) internal {
        _expectRevertFlipped(target, 0, cd, s.rAt, 0x01, errBadAuth());
        _expectRevertFlipped(target, 1, cd, s.rAt + 31, 0x01, errBadAuth());
        _expectRevertFlipped(target, 0, cd, s.sAt, 0x01, errBadAuth());
        _expectRevertFlipped(target, 1, cd, s.sAt, 0x80, errBadAuth());
        _expectRevertFlipped(target, 0, cd, s.sAt + 31, 0x01, errBadAuth());
    }

    /// @notice Every byte of authenticatorData and of the fields is signed (the account does not read rpIdHash or
    /// signCount, but they are part of the signed message); UP and UV are mandatory.
    function _webauthnSignedByteFlips(address target, bytes memory cd, SigLayout memory s) internal {
        applied++;
        uint256 flagsAt = s.adAt + CurveSigner.FLAGS_OFFSET;
        _expectRevertFlipped(target, 0, cd, s.adAt, 0x01, errBadAuth());
        _expectRevertFlipped(target, 1, cd, flagsAt, 0x01, errBadAuth());
        _expectRevertFlipped(target, 0, cd, flagsAt, 0x04, errBadAuth());
        _expectRevertFlipped(target, 1, cd, flagsAt, 0x40, errBadAuth());
        _expectRevertFlipped(target, 0, cd, flagsAt + 1, 0x01, errBadAuth());
        _expectRevertFlipped(target, 1, cd, s.fieldsAt, 0x01, errBadAuth());
        _expectRevertFlipped(target, 0, cd, s.rAt - 1, 0x01, errBadAuth());
    }

    // ------------------------------------------------------------------------------------------------- calls

    function _sweepCalls(Sweep w, Acct memory a, SpendOp memory op, bytes memory cd, SpendLayout memory l, Slice slice)
        internal
    {
        if (w == Sweep.CallCountMismatch) {
            _countMismatch(a.addr, cd, l.calls.countAt, op.calls.length, slice);
            return;
        }
        for (uint256 i = 0; i < op.calls.length; i++) {
            if (w == Sweep.ValueLengthAbove32) {
                _valueLengthAbove32(a.addr, cd, l.calls.vlenAt[i], slice);
            } else if (w == Sweep.DataLengthPastEnd) {
                _dataLengthPastEnd(a.addr, cd, l.calls.dlenAt[i], cd.length - l.calls.dataAt[i]);
            } else if (w == Sweep.DataLengthShort) {
                if (op.calls[i].data.length > 0) _dataLengthShort(a, cd, l.calls.dlenAt[i], op.calls[i].data.length);
            } else {
                _callFields(a.addr, cd, l, i);
            }
        }
    }

    function _countMismatch(address target, bytes memory cd, uint256 countAt, uint256 present, Slice slice) internal {
        (uint256 from, uint256 to) = _byteSlice(slice, 0, 3);
        for (uint256 c = from; c < to; c++) {
            if (c != present) _expectRevertWithByte(target, c % 2, cd, countAt, uint8(c), errBadEncoding());
        }
    }

    function _valueLengthAbove32(address target, bytes memory cd, uint256 vlenAt, Slice slice) internal {
        (uint256 from, uint256 to) = _byteSlice(slice, VALUE_LEN_MAX + 1, 3);
        for (uint256 v = from; v < to; v++) {
            _expectRevertWithByte(target, v % 2, cd, vlenAt, uint8(v), errBadEncoding());
        }
    }

    /// @dev Half-open bounds of one slice of [start, 256).
    function _byteSlice(Slice slice, uint256 start, uint256 parts) internal pure returns (uint256 from, uint256 to) {
        if (slice == Slice.All) return (start, BYTE_VALUES);
        uint256 part = uint256(slice) - 1;
        require(part < parts, "fixture: slice outside the split");
        uint256 size = BYTE_VALUES - start;
        return (start + size * part / parts, start + size * (part + 1) / parts);
    }

    /// @notice One zero byte inserted before the value at `vlenAt` and vlen raised by one.
    function _leadingZeroAt(address target, uint256 value, bytes memory cd, uint256 vlenAt) internal {
        bytes memory bad = _splice(cd, vlenAt, 1, abi.encodePacked(uint8(cd[vlenAt]) + 1, uint8(0)));
        _expectRevertLean(target, value, bad, errBadEncoding(), vlenAt);
    }

    /// @notice dlen one past the end, a few bytes more, and 2^24 - 1; `rem` = bytes from the data start to the end.
    function _dataLengthPastEnd(address target, bytes memory cd, uint256 dlenAt, uint256 rem) internal {
        uint256[5] memory dlens = [rem + 1, rem + 2, rem + 33, rem + 4096, DATA_LEN_MAX];
        for (uint256 i = 0; i < dlens.length; i++) {
            _expectRevertWithUint(target, i % 2, cd, dlenAt, DATA_LEN_FIELD, dlens[i], errBadEncoding());
        }
    }

    /// @notice dlen one short: the parse goes on one byte early; the reference confirms it cannot end at
    /// calldatasize, so the cause is BadEncoding at step 6.
    function _dataLengthShort(Acct memory a, bytes memory cd, uint256 dlenAt, uint256 len) internal {
        _writeUint(cd, dlenAt, DATA_LEN_FIELD, len - 1);
        assertEq(
            uint256(_refVerdict(cd, _state(a.addr), a.addr)),
            uint256(SpendGrammarRef.Verdict.BadEncoding),
            "reference: a short dlen must fail the Calls grammar or the end check"
        );
        _expectRevertLean(a.addr, len % 2, cd, errBadEncoding(), dlenAt);
        _writeUint(cd, dlenAt, DATA_LEN_FIELD, len);
    }

    /// @notice The first `to` byte, the last value byte (the first one stays nonzero) and the first and last data
    /// byte of call `i`: the signed calls hash changes, step 9.
    function _callFields(address target, bytes memory cd, SpendLayout memory l, uint256 i) internal {
        _expectRevertFlipped(target, 0, cd, l.calls.toAt[i], 0x01, errBadAuth());
        uint256 gasAt = l.calls.dlenAt[i] - 4;
        _callValueFlip(target, cd, l.calls.valueAt[i], gasAt);
        for (uint256 j; j < 4; ++j) {
            _expectRevertFlipped(target, 0, cd, gasAt + j, 1, errBadAuth());
        }
        _expectRevertWithUint(target, 0, cd, gasAt, 4, 0, errBadEncoding());
        uint256 dataEnd = i + 1 < l.calls.toAt.length ? l.calls.toAt[i + 1] : l.calls.end;
        _callDataFlips(target, cd, l.calls.dataAt[i], dataEnd);
    }

    function _callValueFlip(address target, bytes memory cd, uint256 valueAt, uint256 valueEnd) internal {
        if (valueEnd == valueAt) return;
        uint256 last = valueEnd - 1;
        uint8 mask = last == valueAt ? uint8(0x02) : uint8(0x01);
        _expectRevertFlipped(target, 1, cd, last, mask, errBadAuth());
    }

    function _callDataFlips(address target, bytes memory cd, uint256 dataAt, uint256 dataEnd) internal {
        if (dataEnd == dataAt) return;
        _expectRevertFlipped(target, 0, cd, dataAt, 0x01, errBadAuth());
        _expectRevertFlipped(target, 1, cd, dataEnd - 1, 0x01, errBadAuth());
    }

    // -------------------------------------------------------------------------------------------- WebAuthn

    /// @notice Runs `w` at every kind-2 signature position of every shape and pair, with no calls.
    function _forEveryWebauthnSignature(WebSweep w, string memory tag) internal {
        applied = 0;
        Shape[6] memory shapes = _shapes();
        for (uint256 s = 0; s < shapes.length; s++) {
            Acct memory a = _shapeAccount(shapes[s], _seed(tag, s));
            for (uint8 i0 = 0; i0 < a.n; i0++) {
                for (uint8 i1 = i0 + 1; i1 < a.n; i1++) {
                    if (a.kinds[i0] == CurveSigner.KIND_P256_WEBAUTHN) _runWebCase(w, a, WebSlot(i0, i1, 0));
                    if (a.kinds[i1] == CurveSigner.KIND_P256_WEBAUTHN) _runWebCase(w, a, WebSlot(i0, i1, 1));
                }
            }
        }
        assertGt(applied, 0, "no kind-2 signature position was exercised");
    }

    function _runWebCase(WebSweep w, Acct memory a, WebSlot memory ws) internal {
        if (w == WebSweep.AdLenWithinBounds) {
            _webAdLenWithinBounds(a, ws);
        } else if (w == WebSweep.ClientDataWithinBounds) {
            _webClientDataWithinBounds(a, ws);
        } else {
            AccountSnap memory before = _snap(a.addr);
            _webNegatives(w, a, ws);
            _assertUnchanged(a.addr, before);
            _assertSpendOk(a, _spendOp(a, ws.i0, ws.i1, CurveOps.noCalls()), 0);
        }
    }

    function _webAdLenWithinBounds(Acct memory a, WebSlot memory ws) internal {
        uint256[4] memory adLens = [uint256(37), 38, 254, 255];
        for (uint256 i = 0; i < adLens.length; i++) {
            _assertSpendOk(a, _webOp(a, ws, adLens[i], WEB_FIELDS_LEN), i % 2);
        }
        applied++;
    }

    function _webClientDataWithinBounds(Acct memory a, WebSlot memory ws) internal {
        uint256[4] memory cfLens = [uint256(0), 1, CurveSigner.CF_LEN_MAX - 1, CurveSigner.CF_LEN_MAX];
        for (uint256 i = 0; i < cfLens.length; i++) {
            SpendOp memory op = _webOp(a, ws, CurveSigner.AD_LEN_MIN, cfLens[i]);
            ESig memory sig = ws.pos == 0 ? op.sig0 : op.sig1;
            assertEq(
                GlauxRef.clientDataJSON(_seatMessage(a.addr, op, ws.pos), sig.fields).length,
                cfLens[i] + CurveSigner.CLIENT_DATA_FIXED_LEN,
                "fixture: clientDataJSON length"
            );
            _assertSpendOk(a, op, i % 2);
        }
        assertEq(
            CurveSigner.CF_LEN_MAX + CurveSigner.CLIENT_DATA_FIXED_LEN,
            CLIENT_DATA_JSON_MAX,
            "fixture: the largest accepted clientDataJSON is 2048 bytes"
        );
        applied++;
    }

    function _webNegatives(WebSweep w, Acct memory a, WebSlot memory ws) internal {
        if (w == WebSweep.AdLenBelowMin) {
            for (uint256 adLen = 0; adLen < CurveSigner.AD_LEN_MIN; adLen++) {
                bytes memory cd = _spendCalldata(_webOp(a, ws, adLen, WEB_FIELDS_LEN));
                _expectRevertLean(a.addr, adLen % 2, cd, errBadEncoding(), adLen);
            }
            applied++;
        } else if (w == WebSweep.ClientDataAboveMax) {
            _webClientDataAboveMax(a, ws);
        } else {
            SpendOp memory op = _spendOp(a, ws.i0, ws.i1, CurveOps.noCalls());
            bytes memory cd = _spendCalldata(op);
            SpendLayout memory l = CurveOps.spendLayout(op);
            SigLayout memory s = ws.pos == 0 ? l.sig0 : l.sig1;
            if (w == WebSweep.ClientDataLengthPastEnd) _cfLenPastEnd(a.addr, cd, s);
            else _adLenPastEnd(a.addr, cd, s);
        }
    }

    /// @notice cfLen 1967 and 1968 (clientDataJSON 2049 and 2050 bytes) and 2048, with real signatures; 65535 once.
    function _webClientDataAboveMax(Acct memory a, WebSlot memory ws) internal {
        uint256[3] memory cfLens = [CurveSigner.CF_LEN_MAX + 1, CurveSigner.CF_LEN_MAX + 2, CLIENT_DATA_JSON_MAX];
        for (uint256 i = 0; i < cfLens.length; i++) {
            bytes memory cd = _spendCalldata(_webOp(a, ws, CurveSigner.AD_LEN_MIN, cfLens[i]));
            _expectRevertLean(a.addr, i % 2, cd, errBadEncoding(), cfLens[i]);
        }
        if (applied == 0) {
            uint256 widest = type(uint16).max;
            bytes memory cd = _spendCalldata(_webOp(a, ws, CurveSigner.AD_LEN_MIN, widest));
            _expectRevertLean(a.addr, 1, cd, errBadEncoding(), widest);
        }
        applied++;
    }

    /// @notice cfLen one past the end and cfLen = 1966, both within the limit and both past the end.
    function _cfLenPastEnd(address target, bytes memory cd, SigLayout memory s) internal {
        uint256 rem = cd.length - s.fieldsAt;
        assertLt(rem, CurveSigner.CF_LEN_MAX, "fixture: calldata too long for a past-end cfLen");
        _expectRevertWithUint(target, 0, cd, s.cfLenAt, CF_LEN_FIELD, rem + 1, errBadEncoding());
        _expectRevertWithUint(target, 1, cd, s.cfLenAt, CF_LEN_FIELD, CurveSigner.CF_LEN_MAX, errBadEncoding());
        applied++;
    }

    /// @notice adLen one past the end and 255, when both are in [37, 255] and past the end.
    function _adLenPastEnd(address target, bytes memory cd, SigLayout memory s) internal {
        uint256 rem = cd.length - s.adAt;
        if (rem + 1 > CurveSigner.AD_LEN_MAX) return;
        _expectRevertWithByte(target, 0, cd, s.adLenAt, uint8(rem + 1), errBadEncoding());
        _expectRevertWithByte(target, 1, cd, s.adLenAt, uint8(CurveSigner.AD_LEN_MAX), errBadEncoding());
        applied++;
    }

    /// @notice A valid spend (no calls) whose signature at `ws.pos` is a kind-2 signature with the given lengths.
    function _webOp(Acct memory a, WebSlot memory ws, uint256 adLen, uint256 cfLen)
        internal
        view
        returns (SpendOp memory op)
    {
        op = _spendOp(a, ws.i0, ws.i1, CurveOps.noCalls());
        uint256 sk = a.sks[ws.pos == 0 ? ws.i0 : ws.i1];
        ESig memory sig = CurveSigner.webauthnSigSized(sk, _seatMessage(a.addr, op, ws.pos), adLen, cfLen);
        if (ws.pos == 0) op.sig0 = sig;
        else op.sig1 = sig;
    }

    /// @dev The message that the seat at signature position `pos` of `op` signs for `account` under its kind.
    function _seatMessage(address account, SpendOp memory op, uint256 pos) internal pure returns (bytes32) {
        return CurveSigner.openingVoteMessage(account, spendVote(account, op), op.opening, pos);
    }

    // ========================================================================================================
    // Accounts, operations and assertions
    // ========================================================================================================

    function _shapeAccount(Shape memory sh, bytes32 seed) internal returns (Acct memory a) {
        a = _createAccount(CurveModel.defaultSpec(seed, sh.n, sh.kinds));
        vm.deal(a.addr, ACCOUNT_FUND);
        _fundTokens(a.addr);
    }

    function _newSecret(string memory tag, uint256 i) internal pure returns (uint256) {
        return CurveModel.deriveKey(keccak256(abi.encode("glaux.test.spend-grammar.new-key", tag, i)), 0);
    }

    function _newSalt(string memory tag, uint256 i) internal pure returns (bytes32) {
        return keccak256(abi.encode("glaux.test.spend-grammar.new-salt", tag, i));
    }

    /// @notice The account of shape `s` after a REPLACE of slot s mod n by a new key of another kind, signed by
    /// slots 0 and 1 (a signing slot may replace itself).
    function _replaced(uint256 s, string memory tag) internal returns (Acct memory) {
        Acct memory a = _shapeAccount(_shapes()[s], _seed(tag, s));
        uint8 index = uint8(s % a.n);
        uint8 newKind = uint8(1 + ((s + 1) % 4));
        ConfigOp memory c = _replaceOp(a, 0, 1, index, newKind, _newSecret(tag, s), _newSalt(tag, s));
        return _applyChange(a, c);
    }

    /// @notice Applies a valid change through SEL_CONFIG and returns the model of the new configuration.
    function _applyChange(Acct memory a, ConfigOp memory c) internal returns (Acct memory) {
        assertTrue(c.next.n != 0, "fixture: the change breaks the index rule of its op");
        uint256 st = _state(a.addr);
        _recordLogs();
        _callOk(a.addr, 0, _configCalldata(c));
        _expectKeyChanged(a.addr, c);
        assertEq(_state(a.addr), CurveRef.stateAfterConfig(st, c.next.c), "change: state word after");
        return c.next;
    }

    /// @notice A valid spend with sample calls for the current nonce and validUntil `vu`.
    function _spendOpUntil(Acct memory a, uint8 i0, uint8 i1, uint40 vu) internal view returns (SpendOp memory) {
        return CurveOps.spend(a, i0, i1, vu, _sampleCalls(address(sink)), _nonce(a.addr), block.chainid);
    }

    /// @notice A new operation equal to `op` but signed (validly) for validUntil `vu`; `op` is not modified.
    function _resignedUntil(Acct memory a, SpendOp memory op, uint40 vu) internal pure returns (SpendOp memory) {
        return CurveOps.spend(a, op.opening.i0, op.opening.i1, vu, op.calls, op.nonce, op.chainId);
    }

    /// @notice Call data of `len` bytes: no GrammarSink selector at the start, a zero last byte when len > 1.
    function _payload(uint256 len) internal pure returns (bytes memory b) {
        b = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            b[i] = bytes1(uint8(i == 0 ? 0xc0 : i % 251));
        }
        if (len > 1) b[len - 1] = 0;
    }

    function _assertReferencePasses(Acct memory a, bytes memory cd) internal view {
        assertEq(
            uint256(_refVerdict(cd, _state(a.addr), a.addr)),
            uint256(SpendGrammarRef.Verdict.Pass),
            "reference: the unmutated spend must pass steps 3-6"
        );
    }

    /// @notice The reference error of `cd` with byte `at` set to `v` (restored afterwards).
    function _refErrWithByte(Acct memory a, bytes memory cd, uint256 at, uint8 v)
        internal
        view
        returns (bytes memory err)
    {
        bytes1 old = cd[at];
        cd[at] = bytes1(v);
        err = _errOf(_refVerdict(cd, _state(a.addr), a.addr));
        cd[at] = old;
    }

    /// @notice The spend succeeds with callvalue `callValue`: the state word is st + 1 (nonce + 1, LOCK off), only
    /// STATE_SLOT is read and written, the account emits exactly Executed(d), the PQ root and code are unchanged, the
    /// value balance is exact, and the sink received every call in order with its value and data.
    function _assertSpendOk(Acct memory a, SpendOp memory op, uint256 callValue) internal {
        bytes memory cd = _spendCalldata(op);
        AccountSnap memory s = _snap(a.addr);
        SinkView memory k = _sinkView();
        _recordLogs();
        _recordAccesses();
        _callOk(a.addr, callValue, cd);
        _assertOnlyStateSlotTouched(a.addr);
        vm.stopRecord();
        _expectExecuted(a.addr, op.digest);
        assertEq(_state(a.addr), CurveRef.stateAfterSpend(s.state), "spend: state word after");
        assertEq(_pqRootStored(a.addr), s.pqRoot, "spend: PQ root changed");
        assertEq(a.addr.codehash, s.codeHash, "spend: code changed");
        assertEq(a.addr.balance, s.balance + callValue - _valueOut(op.calls), "spend: account balance");
        _assertSinkAfter(k, a.addr, op.calls);
    }

    function _sinkView() internal view returns (SinkView memory) {
        return SinkView(sink.hits(), sink.received(), address(sink).balance, sink.trace());
    }

    function _assertSinkAfter(SinkView memory k, address from, ECall[] memory cs) internal view {
        uint256 out = _valueOut(cs);
        assertEq(sink.hits(), k.hits + cs.length, "sink: call count");
        assertEq(sink.received(), k.received + out, "sink: value received");
        assertEq(address(sink).balance, k.balance + out, "sink: balance");
        assertEq(sink.trace(), _sinkTrace(k.trace, from, cs), "sink: calls, order, value or data");
    }

    function _sinkTrace(bytes32 t, address from, ECall[] memory cs) internal view returns (bytes32) {
        for (uint256 i = 0; i < cs.length; i++) {
            require(cs[i].to == address(sink), "test: calls target the sink only");
            t = keccak256(abi.encode(t, from, cs[i].value, cs[i].data));
        }
        return t;
    }

    function _valueOut(ECall[] memory cs) internal pure returns (uint256 out) {
        for (uint256 i = 0; i < cs.length; i++) {
            out += cs[i].value;
        }
    }

    // ========================================================================================================
    // Exact-revert helpers for long generated sweeps
    // ========================================================================================================

    /// @notice Calls `target` with `value` and `data`; the call must revert with exactly `err`. The memory the call
    /// used is released afterwards, so sweeps of tens of thousands of calls do not grow memory. `where` (a byte
    /// offset, a length or a value) is reported on failure.
    function _expectRevertLean(address target, uint256 value, bytes memory data, bytes memory err, uint256 where)
        internal
    {
        uint256 freePtr;
        assembly ("memory-safe") {
            freePtr := mload(0x40)
        }
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (ok || keccak256(ret) != keccak256(err)) _failAt(ok, ret, err, where);
        assembly ("memory-safe") {
            mstore(0x40, freePtr)
        }
        _expectPreAuthReject(target, value, data, err);
    }

    function _failAt(bool ok, bytes memory ret, bytes memory err, uint256 where) internal pure {
        string memory at = vm.toString(where);
        assertFalse(ok, string.concat("call accepted where a revert was expected, at ", at));
        assertEq(ret, err, string.concat("revert data differs, at ", at));
    }

    /// @notice The first `len` bytes of `data`, without copying (the length word is lowered and restored).
    function _expectRevertPrefixLean(address target, uint256 value, bytes memory data, uint256 len, bytes memory err)
        internal
    {
        uint256 full = data.length;
        require(len <= full, "test: prefix longer than data");
        assembly ("memory-safe") {
            mstore(data, len)
        }
        _expectRevertLean(target, value, data, err, len);
        assembly ("memory-safe") {
            mstore(data, full)
        }
    }

    /// @notice `data` with byte `at` set to `v`, in place and restored afterwards.
    function _expectRevertWithByte(
        address target,
        uint256 value,
        bytes memory data,
        uint256 at,
        uint8 v,
        bytes memory err
    ) internal {
        bytes1 old = data[at];
        data[at] = bytes1(v);
        _expectRevertLean(target, value, data, err, at);
        data[at] = old;
    }

    /// @notice `data` with byte `at` XOR `mask`, in place and restored afterwards.
    function _expectRevertFlipped(
        address target,
        uint256 value,
        bytes memory data,
        uint256 at,
        uint8 mask,
        bytes memory err
    ) internal {
        data[at] = data[at] ^ bytes1(mask);
        _expectRevertLean(target, value, data, err, at);
        data[at] = data[at] ^ bytes1(mask);
    }

    /// @notice `data` with the `len`-byte big-endian field at `at` set to `v`, in place and restored afterwards.
    function _expectRevertWithUint(
        address target,
        uint256 value,
        bytes memory data,
        uint256 at,
        uint256 len,
        uint256 v,
        bytes memory err
    ) internal {
        uint256 old = _readUint(data, at, len);
        _writeUint(data, at, len, v);
        _expectRevertLean(target, value, data, err, at);
        _writeUint(data, at, len, old);
    }
}

/// @notice Qualifies the reference of SPEND steps 3-6 without the account implementation: valid spends pass, and
/// inputs with one known cause (or two causes in a known order) get the error the dispatch specification gives them.
contract SpendGrammarReferenceSelfTest is SpendGrammarBase {
    address internal constant TARGET = address(uint160(0xC0FFEE));

    /// @dev The model of a shape (never deployed), one of its valid spends, its layout and the injected state word.
    struct Model {
        Acct a;
        SpendOp op;
        bytes cd;
        SpendLayout l;
        uint256 st;
    }

    /// @dev No account implementation: chain id and time only (the reference reads no code).
    function setUp() public override {
        _installCurveEnvironment();
    }

    function test_reference_everyShapeAndPair_passes() public view {
        Shape[6] memory shapes = _shapes();
        for (uint256 s = 0; s < shapes.length; s++) {
            for (uint8 i0 = 0; i0 < shapes[s].n; i0++) {
                for (uint8 i1 = i0 + 1; i1 < shapes[s].n; i1++) {
                    Model memory m = _model(s, i0, i1, true, DEFAULT_VALID_UNTIL);
                    _assertVerdict(m, m.cd, SpendGrammarRef.Verdict.Pass, "valid spend with calls");
                    m = _model(s, i0, i1, false, DEFAULT_VALID_UNTIL);
                    _assertVerdict(m, m.cd, SpendGrammarRef.Verdict.Pass, "valid spend without calls");
                }
            }
        }
    }

    function test_reference_everyStrictPrefix_isBadEncoding() public view {
        uint256[2] memory picks = [uint256(0), 4];
        for (uint256 i = 0; i < picks.length; i++) {
            Model memory m = _model(picks[i], 0, 1, true, DEFAULT_VALID_UNTIL);
            _assertPrefixes(m, VALID_UNTIL_AT, m.cd.length, SpendGrammarRef.Verdict.BadEncoding);
        }
    }

    function test_reference_validUntilZeroOrPast_isExpiredBeforeLaterFields() public view {
        uint40[2] memory vus = [uint40(0), uint40(FIXTURE_TIMESTAMP - 1)];
        for (uint256 i = 0; i < vus.length; i++) {
            Model memory m = _model(3, 1, 2, true, vus[i]);
            _assertPrefixes(m, VALID_UNTIL_AT, OPENING_AT, SpendGrammarRef.Verdict.BadEncoding);
            _assertPrefixes(m, OPENING_AT, m.cd.length + 1, SpendGrammarRef.Verdict.Expired);
            bytes memory kindZero = GlauxEncoder.withByte(m.cd, m.l.opening.slotAt[1], 0);
            _assertVerdict(m, kindZero, SpendGrammarRef.Verdict.Expired, "Expired before an opening violation");
        }
        Model memory atNow = _model(3, 1, 2, true, uint40(FIXTURE_TIMESTAMP));
        _assertVerdict(atNow, atNow.cd, SpendGrammarRef.Verdict.Pass, "validUntil == timestamp");
    }

    function test_reference_trailingBytes_isBadEncoding() public view {
        Model memory m = _model(1, 0, 3, false, DEFAULT_VALID_UNTIL);
        _assertVerdict(m, CurveOps.appendByte(m.cd, 0), SpendGrammarRef.Verdict.BadEncoding, "one zero byte");
        _assertVerdict(m, bytes.concat(m.cd, new bytes(32)), SpendGrammarRef.Verdict.BadEncoding, "32 zero bytes");
    }

    function test_reference_commitmentMismatch_isBadConfigBeforeSignatureAndCallsGrammar() public view {
        Model memory m = _model(3, 0, 1, true, DEFAULT_VALID_UNTIL);
        for (uint256 i = m.l.opening.slotAt[0] + 1; i < m.l.opening.end; i++) {
            if (i == m.l.opening.slotAt[1]) continue;
            _assertVerdict(m, CurveOps.xorByte(m.cd, i, 0x01), SpendGrammarRef.Verdict.BadConfig, "key, hash or X");
        }
        bytes memory cd = CurveOps.xorByte(m.cd, m.l.opening.xAt, 0x80);
        cd[m.l.sig0.adLenAt] = bytes1(uint8(CurveSigner.AD_LEN_MIN - 1));
        cd[m.l.calls.vlenAt[0]] = bytes1(uint8(33));
        _assertVerdict(m, cd, SpendGrammarRef.Verdict.BadConfig, "commitment before CurveSig and Calls grammar");
        uint256 otherState = CurveRef.anchoredState(0, 0, keccak256("another configuration"));
        assertEq(
            uint256(_refVerdict(m.cd, otherState, m.a.addr)),
            uint256(SpendGrammarRef.Verdict.BadConfig),
            "state of another configuration"
        );
    }

    function test_reference_grammarViolations_isBadEncoding() public view {
        Model memory m = _model(3, 0, 1, true, DEFAULT_VALID_UNTIL);
        SpendGrammarRef.Verdict bad = SpendGrammarRef.Verdict.BadEncoding;
        uint256 hdrAt = m.l.opening.hdrAt;
        for (uint8 h = 0; h < 32; h++) {
            if (!_hdrValid(h)) _assertVerdict(m, GlauxEncoder.withByte(m.cd, hdrAt, h), bad, "hdr indices");
        }
        for (uint256 bit = 5; bit < 8; bit++) {
            uint8 hdr = uint8(m.cd[hdrAt]) | uint8(uint256(1) << bit);
            _assertVerdict(m, GlauxEncoder.withByte(m.cd, hdrAt, hdr), bad, "hdr reserved bit");
        }
        uint8[4] memory kinds = [uint8(0), 5, 0x11, 0xff];
        for (uint256 i = 0; i < kinds.length; i++) {
            _assertVerdict(m, GlauxEncoder.withByte(m.cd, m.l.opening.slotAt[0], kinds[i]), bad, "kind");
        }
        _assertVerdict(m, GlauxEncoder.withByte(m.cd, m.l.sig0.adLenAt, 36), bad, "adLen 36");
        bytes memory cd = bytes.concat(m.cd);
        _writeUint(cd, m.l.sig1.cfLenAt, 2, CurveSigner.CF_LEN_MAX + 1);
        _assertVerdict(m, cd, bad, "cfLen 1967");
        _assertVerdict(m, GlauxEncoder.withByte(m.cd, m.l.calls.vlenAt[0], 33), bad, "vlen 33");
        _assertVerdict(m, GlauxEncoder.withByte(m.cd, m.l.calls.countAt, 4), bad, "count above");
        _assertVerdict(m, GlauxEncoder.withByte(m.cd, m.l.calls.countAt, 2), bad, "count below");
        uint256 at = m.l.calls.vlenAt[0];
        _assertVerdict(m, _splice(m.cd, at, 1, abi.encodePacked(uint8(2), uint8(0))), bad, "leading zero");
        _assertVerdict(m, _splice(m.cd, m.l.calls.vlenAt[1], 1, hex"0100"), bad, "zero value, vlen 1");
    }

    function _model(uint256 s, uint8 i0, uint8 i1, bool withCalls, uint40 vu) internal view returns (Model memory m) {
        Shape memory sh = _shapes()[s];
        m.a = CurveModel.build(CurveModel.defaultSpec(_seed("reference", s), sh.n, sh.kinds), IMPL);
        ECall[] memory cs = withCalls ? _sampleCalls(TARGET) : CurveOps.noCalls();
        m.op = CurveOps.spend(m.a, i0, i1, vu, cs, 0, block.chainid);
        m.cd = _spendCalldata(m.op);
        m.l = CurveOps.spendLayout(m.op);
        m.st = CurveRef.anchoredState(0, 0, m.a.c);
    }

    function _assertVerdict(Model memory m, bytes memory cd, SpendGrammarRef.Verdict want, string memory what)
        internal
        view
    {
        assertEq(uint256(_refVerdict(cd, m.st, m.a.addr)), uint256(want), what);
    }

    /// @dev Every prefix length in [from, to) gets verdict `want`; the length word is lowered in place.
    function _assertPrefixes(Model memory m, uint256 from, uint256 to, SpendGrammarRef.Verdict want) internal view {
        bytes memory cd = m.cd;
        uint256 full = cd.length;
        for (uint256 len = from; len < to; len++) {
            assembly ("memory-safe") {
                mstore(cd, len)
            }
            uint256 got = uint256(_refVerdict(cd, m.st, m.a.addr));
            assembly ("memory-safe") {
                mstore(cd, full)
            }
            if (got != uint256(want)) {
                assertEq(got, uint256(want), string.concat("prefix length ", vm.toString(len)));
            }
        }
    }
}
