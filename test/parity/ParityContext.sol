// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {Test, console} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {VectorReader as R, VectorV3 as V3, BadVector} from "../lib/VectorReader.sol";
import {GlauxEncoder, GlauxRef, ECall} from "../lib/GlauxEncoder.sol";
import "../harness/ILibHarness.sol";
import {ILibHarnessPq, PqOpeningOut} from "../harness/ILibHarnessPq.sol";
import {
    ILibHarnessExt,
    PqProofsOut,
    ReserveTailOut,
    BirthCurveProofOut,
    BirthCurveProofsOut,
    BirthSegmentOut,
    EntryPrefixOut,
    CertificateOut
} from "../harness/ILibHarnessExt.sol";
import "../harness/HarnessTags.sol";
import {
    SEL_SPEND,
    SEL_UPDATE_SPEND,
    SEL_CONFIG,
    SEL_PQ_CERT,
    SEL_MIGRA,
    SEL_PQ_SPEND,
    SEL_PQ_MODULE,
    SEL_PUBLISH,
    SEL_INIT,
    SEL_EXEC4337,
    SEL_UPGRADE,
    SPEND_TYPEHASH,
    USEROP_TYPEHASH,
    MESSAGE_TYPEHASH,
    CONFIG_TYPEHASH,
    PQCERT_TYPEHASH,
    MIGRA_TYPEHASH,
    PQSPEND_TYPEHASH,
    PQMODULE_TYPEHASH,
    ENTRYPOINT
} from "../../src/lib/GlauxConstants.sol";
// Imported only so that a filtered run (--match-contract) compiles the artifacts that deployCode reads: forge
// compiles only the sources the selected tests reach.
import {LibHarness} from "../harness/LibHarness.sol";
import {LibHarnessPure} from "../harness/LibHarnessPure.sol";
import {LibHarnessExt} from "../harness/LibHarnessExt.sol";
import {ILibHarnessPure} from "../harness/ILibHarnessPure.sol";
// Imported so that the vendored EntryPoint v0.7 is compiled and its artifact can be placed at the canonical address.
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

import {ParityJson} from "./ParityJson.sol";

/// @notice Shared engine of the two-way parity: reads a vector strictly, runs the library harness on its inputs and
/// expresses the harness result in the encoding of the vector's `expected` (schema v3 §4.1-§4.5).
/// @dev `ParityRead` compares that result with `expected` field by field; `ParityWrite` writes it to disk for the
/// Python comparison. The result is always computed from the harness, never copied from `expected`.
abstract contract ParityContext is Test {
    /// @dev A harness outcome expressed in the `expected` encoding, or the reason it cannot be expressed.
    struct Outcome {
        string json; // the result object, shaped as `expected`
        string anomaly; // non-empty: no result can be written (an unexpected revert or an inconsistent output)
        bool unrunnable; // the vector cannot be executed in this environment as section 11.4 prescribes
    }

    /// @dev Expected side (`e`, under `.expected`) and Solidity side (`r`, at the root) of one comparison.
    struct Cmp {
        string e;
        string r;
        string id;
    }

    /// @dev One covered vector file with the bounds of its vectors in `doc`.
    struct VectorFile {
        string path; // relative to test/vectors, as in the MANIFEST
        string op;
        bytes32 sha;
        uint256 count;
        string doc;
        uint256[] starts;
        uint256[] ends;
    }

    /// @dev Interface 12.2: the Birth typehash, from the string of spec 5.7 (the library constant is bound to it by
    /// `wrap(structHash) == birthDigest` on every digest.birth vector).
    bytes32 internal constant BIRTH_TH = keccak256("GlauxBirth(bytes32 config,uint8 index,bytes32 subject)");
    string internal constant VECTORS = "test/vectors/";
    string internal constant MANIFEST = "test/vectors/MANIFEST.json";
    string internal constant SELECTOR_NAMES = "SEL_SPEND,SEL_UPDATE_SPEND,SEL_CONFIG,SEL_PQ_CERT,SEL_MIGRA,SEL_PQ_SPEND,SEL_PQ_MODULE,SEL_PUBLISH,SEL_INIT,"
        "SEL_EXEC4337,SEL_UPGRADE";
    uint256 internal constant MAX_LOGGED = 30;
    uint256 internal constant INLINE_BYTES_MAX = 256;

    address internal h;
    address internal ph;
    /// @dev LibHarnessExt, deployed on first use by the op ids of the birth, reserve-tail and proof-list productions.
    address internal xh;
    /// @dev Write mode: a `bytes` value longer than 256 bytes is written as `{sha256, length}`.
    bool internal hashLong;

    uint256 internal diffFields;
    uint256 internal diffVectors;
    uint256 internal unrunnable;
    uint256 internal failures;
    uint256 internal logged;

    ParityJson internal reader;
    address internal sigSoft;
    mapping(address => bool) internal reserved;

    // ------------------------------------------------------ codec: elements

    function _elementTag(bytes32 k) internal pure returns (bytes4) {
        if (k == keccak256("codec.validUntil")) return HTAG_VALID_UNTIL;
        if (k == keccak256("codec.hdr")) return HTAG_HDR;
        if (k == keccak256("codec.curveOpening")) return HTAG_CURVE_OPENING;
        if (k == keccak256("codec.curveSig")) return HTAG_CURVE_SIG;
        if (k == keccak256("codec.calls")) return HTAG_CALLS;
        if (k == keccak256("codec.updateBlock")) return HTAG_UPDATE_BLOCK;
        if (k == keccak256("codec.hashOpening")) return HTAG_HASH_OPENING;
        if (k == keccak256("codec.pqSig")) return HTAG_PQ_SIG;
        if (k == keccak256("codec.pqPair")) return HTAG_PQ_PAIR;
        if (k == keccak256("codec.pqOpening")) return HTAG_PQ_OPENING;
        if (k == keccak256("codec.reserveTail")) return HTAG_RESERVE_TAIL;
        if (k == keccak256("codec.pqProofs")) return HTAG_PQ_PROOFS;
        if (k == keccak256("codec.birthCurveProofs")) return HTAG_BIRTH_CURVE_PROOFS;
        if (k == keccak256("codec.birthSegment")) return HTAG_BIRTH_SEGMENT;
        if (k == keccak256("codec.entryPrefix")) return HTAG_ENTRY_PREFIX;
        if (k == keccak256("codec.certificate")) return HTAG_CERTIFICATE;
        revert("codec op not covered");
    }

    /// @dev Interface 12.8: the raw tags of the birth, reserve-tail and proof-list productions live in LibHarnessExt.
    function _isExtTag(bytes4 tag) internal pure returns (bool) {
        return tag == HTAG_RESERVE_TAIL || tag == HTAG_PQ_PROOFS || tag == HTAG_BIRTH_CURVE_PROOFS
            || tag == HTAG_BIRTH_SEGMENT || tag == HTAG_ENTRY_PREFIX || tag == HTAG_CERTIFICATE;
    }

    /// @dev LibHarnessExt, deployed on first use.
    function _ext() internal returns (address) {
        if (xh == address(0)) xh = deployCode("LibHarnessExt.sol:LibHarnessExt");
        return xh;
    }

    /// @dev The raw call of an element vector: `tag || off || [param] || calldata`, the parameter byte from `pre`
    /// (curveSig: kind; pqProofs: mask; birthCurveProofs: n; certificate: modePq).
    function _elementCall(bytes4 tag, string memory v, bytes memory cd) internal pure returns (bytes memory) {
        string memory keys = "offset";
        string memory param;
        if (tag == HTAG_CURVE_SIG) (keys, param) = ("offset,kind", ".pre.kind");
        else if (tag == HTAG_PQ_PROOFS) (keys, param) = ("offset,mask", ".pre.mask");
        else if (tag == HTAG_BIRTH_CURVE_PROOFS) (keys, param) = ("offset,n", ".pre.n");
        else if (tag == HTAG_CERTIFICATE) (keys, param) = ("offset,modePq", "");
        R.requireKeys(v, ".pre", keys);
        uint32 off = uint32(R.readUint(v, ".pre.offset", 32));
        if (tag == HTAG_CERTIFICATE) {
            return abi.encodePacked(tag, off, uint8(R.readBool(v, ".pre.modePq") ? 1 : 0), cd);
        }
        if (bytes(param).length != 0) return abi.encodePacked(tag, off, uint8(R.readUint(v, param, 8)), cd);
        return abi.encodePacked(tag, off, cd);
    }

    function _computeElement(bytes32 k, string memory v, bytes memory cd) internal returns (Outcome memory o) {
        if (k == keccak256("codec.userOpSplit")) return _computeUserOpSplit(v, cd);
        bytes4 tag = _elementTag(k);
        bytes memory call = _elementCall(tag, v, cd);
        (bool ok, bytes memory ret) = (_isExtTag(tag) ? _ext() : h).call(call);
        if (tag == HTAG_CALLS) return _callsOutcome(call, ok, ret);
        if (!ok) return _elementError(ret);
        (string memory value, uint256 end, string memory anomaly) = _elementValue(tag, ret, call);
        o.anomaly = anomaly;
        o.json = string.concat('{"status":"ok","error":null,"end":', _ju(end), ',"value":', value, "}");
    }

    /// @dev codec.userOpSplit (`pre` = {}): splitEmbeddedUserOpSig on the calldata; end = prefixLength.
    function _computeUserOpSplit(string memory v, bytes memory cd) internal returns (Outcome memory o) {
        R.requireKeys(v, ".pre", "");
        (bool ok, bytes memory ret) = _ext().call(abi.encodeCall(ILibHarnessExt.splitEmbeddedUserOpSig, (cd)));
        if (!ok) return _elementError(ret);
        (, uint256 pl, uint256 sl) = abi.decode(ret, (SigBodyOut, uint256, uint256));
        if (pl + sl != cd.length) o.anomaly = "userOpSplit prefix and suffix lengths do not add up to the slice";
        o.json = string.concat(
            '{"status":"ok","error":null,"end":',
            _ju(pl),
            ',"value":{"prefixLength":',
            _ju(pl),
            ',"suffixLength":',
            _ju(sl),
            "}}"
        );
    }

    function _elementError(bytes memory ret) internal pure returns (Outcome memory o) {
        if (_isError(ret, "BadEncoding()")) {
            o.json = '{"status":"error","error":"BadEncoding","end":null,"value":null}';
        } else {
            o.anomaly = string.concat("unexpected revert ", R.hexBytes(ret));
        }
    }

    function _elementValue(bytes4 tag, bytes memory ret, bytes memory call)
        internal
        virtual
        returns (string memory value, uint256 end, string memory anomaly)
    {
        if (tag == HTAG_VALID_UNTIL) {
            ValueOut memory x = abi.decode(ret, (ValueOut));
            return (string.concat('{"validUntil":', _ju(x.value), "}"), x.end, "");
        }
        if (tag == HTAG_HDR) {
            HdrOut memory x = abi.decode(ret, (HdrOut));
            return (string.concat('{"i0":', _ju(x.i0), ',"i1":', _ju(x.i1), ',"n":', _ju(x.n), "}"), x.end, "");
        }
        if (tag == HTAG_CURVE_OPENING) {
            CurveOpeningOut memory x = abi.decode(ret, (CurveOpeningOut));
            return (_jOpening(x), x.end, "");
        }
        if (tag == HTAG_CURVE_SIG) {
            CurveSigOut memory x = abi.decode(ret, (CurveSigOut));
            return (_jSig(x), x.end, "");
        }
        if (tag == HTAG_UPDATE_BLOCK) {
            UpdateBlockOut memory x = abi.decode(ret, (UpdateBlockOut));
            (value, anomaly) = _jUpdate(x, call);
            return (value, x.end, anomaly);
        }
        if (_isExtTag(tag)) return _extValue(tag, ret);
        if (tag == HTAG_HASH_OPENING) {
            HashOpeningOut memory x = abi.decode(ret, (HashOpeningOut));
            return (_jHashOpening(x), x.end, "");
        }
        if (tag == HTAG_PQ_SIG) {
            PqSigOut memory x = abi.decode(ret, (PqSigOut));
            return (_jPqSig(x), x.end, "");
        }
        if (tag == HTAG_PQ_PAIR) {
            PqPairOut memory x = abi.decode(ret, (PqPairOut));
            return (string.concat('{"a":', _jPqSig(x.a), ',"b":', _jPqSig(x.b), "}"), x.end, "");
        }
        PqOpeningOut memory q = abi.decode(ret, (PqOpeningOut));
        value = string.concat(
            '{"pqEpoch":', _ju(q.pqEpoch), ',"keyIds":', _jArr(q.keyIds, 4), ',"pqRoot":', _j32(q.pqRoot), "}"
        );
        return (value, q.end, "");
    }

    /// @dev The values of the LibHarnessExt raw tags, in the schema v3 encoding.
    function _extValue(bytes4 tag, bytes memory ret)
        internal
        view
        returns (string memory value, uint256 end, string memory anomaly)
    {
        if (tag == HTAG_RESERVE_TAIL) {
            ReserveTailOut memory t = abi.decode(ret, (ReserveTailOut));
            value = string.concat('{"oldPqOpening":', _jPqOpening(t.oldOpening), ',"newKeyIds":', _jArr(t.newKeyIds, 4));
            value = string.concat(value, ',"mask":', _ju(t.mask), ',"proofs":', _jPqSigs(t.proofs), "}");
            return (value, t.end, "");
        }
        if (tag == HTAG_PQ_PROOFS) {
            PqProofsOut memory q = abi.decode(ret, (PqProofsOut));
            return (string.concat('{"proofs":', _jPqSigs(q.proofs), "}"), q.end, "");
        }
        if (tag == HTAG_BIRTH_CURVE_PROOFS) {
            BirthCurveProofsOut memory c = abi.decode(ret, (BirthCurveProofsOut));
            return (string.concat('{"proofs":', _jCurveProofs(c.proofs), "}"), c.end, "");
        }
        if (tag == HTAG_BIRTH_SEGMENT) {
            BirthSegmentOut memory b = abi.decode(ret, (BirthSegmentOut));
            return (_jBirthSegment(b), b.end, "");
        }
        if (tag == HTAG_ENTRY_PREFIX) {
            EntryPrefixOut memory e = abi.decode(ret, (EntryPrefixOut));
            if (e.hasBirth != (e.birthLen != 0)) anomaly = "entryPrefix hasBirth disagrees with birthLen";
            if (!e.hasBirth && e.birth.end != 0) anomaly = "entryPrefix birth filled without a segment";
            value = string.concat('{"c":', _j32(e.c), ',"birthLen":', _ju(e.birthLen), ',"birth":');
            value = string.concat(value, e.hasBirth ? _jBirthSegment(e.birth) : "null");
            value = string.concat(value, ',"accountDataOffset":', _ju(e.accountDataOffset), "}");
            return (value, e.accountDataOffset, anomaly);
        }
        CertificateOut memory k = abi.decode(ret, (CertificateOut));
        if (k.modePq ? k.hashOpening.end != 0 : k.pqOpening.end != 0) {
            anomaly = "certificate fills the opening its mode does not select";
        }
        value = string.concat('{"modePq":', _jBool(k.modePq), ',"hashOpening":');
        value = string.concat(value, k.modePq ? "null" : _jHashOpening(k.hashOpening), ',"pqOpening":');
        value = string.concat(value, k.modePq ? _jPqOpening(k.pqOpening) : "null", ',"newKeyIds":');
        value = string.concat(value, _jArr(k.newKeyIds, 4), ',"pair":{"a":', _jPqSig(k.pair.a), ',"b":');
        value = string.concat(value, _jPqSig(k.pair.b), '},"newMask":', _ju(k.newMask));
        value = string.concat(value, ',"proofs":', _jPqSigs(k.proofs), "}");
        return (value, k.end, anomaly);
    }

    /// @dev `codec.calls`: the `calls` tag gives the list, the `callsHash` tag on the same input gives the hash.
    function _callsOutcome(bytes memory call, bool ok, bytes memory ret) internal returns (Outcome memory o) {
        bytes memory hashCall = bytes.concat(HTAG_CALLS_HASH, _from(call, 4));
        (bool ok2, bytes memory ret2) = h.call(hashCall);
        if (ok != ok2) {
            o.anomaly = "the calls and callsHash tags disagree on success";
            return o;
        }
        if (!ok) {
            o = _elementError(ret);
            if (bytes(o.anomaly).length == 0 && keccak256(ret) != keccak256(ret2)) {
                o.anomaly = "the calls and callsHash tags revert differently";
            }
            return o;
        }
        CallsOut memory x = abi.decode(ret, (CallsOut));
        HashOut memory hh = abi.decode(ret2, (HashOut));
        if (hh.end != x.end) o.anomaly = "the calls and callsHash tags end at different offsets";
        o.json = string.concat(
            '{"status":"ok","error":null,"end":',
            _ju(x.end),
            ',"value":{"calls":',
            _jCalls(x.calls),
            ',"callsHash":',
            _j32(hh.hash),
            "}}"
        );
    }

    function _compareElement(bytes32 k, Cmp memory c) internal {
        _ck(c, "", "status,error,end,value");
        _cEnum(c, ".status", "ok,error");
        if (!_cNull(c, ".error")) _cEnum(c, ".error", "BadEncoding");
        if (!_cNull(c, ".end")) _cU(c, ".end", 32);
        if (_cNull(c, ".value")) return;
        string memory p = ".value";
        if (k == keccak256("codec.validUntil")) {
            _ck(c, p, "validUntil");
            _cU(c, ".value.validUntil", 40);
        } else if (k == keccak256("codec.hdr")) {
            _ck(c, p, "i0,i1,n");
            _cU(c, ".value.i0", 8);
            _cU(c, ".value.i1", 8);
            _cU(c, ".value.n", 8);
        } else if (k == keccak256("codec.curveOpening")) {
            _cOpening(c, p);
        } else if (k == keccak256("codec.curveSig")) {
            _cSig(c, p);
        } else if (k == keccak256("codec.calls")) {
            _ck(c, p, "calls,callsHash");
            _cCalls(c, ".value.calls");
            _cK(c, ".value.callsHash", 32);
        } else if (k == keccak256("codec.updateBlock")) {
            _cUpdate(c, p);
        } else if (k == keccak256("codec.hashOpening")) {
            _cHashOpening(c, p);
        } else if (k == keccak256("codec.pqSig")) {
            _cPqSig(c, p);
        } else if (k == keccak256("codec.pqPair")) {
            _ck(c, p, "a,b");
            _cPqSig(c, ".value.a");
            _cPqSig(c, ".value.b");
        } else if (k == keccak256("codec.reserveTail")) {
            V3.checkReserveTail(c.e, _ep(p));
            _ck(c, p, "oldPqOpening,newKeyIds,mask,proofs");
            _cPqOpeningObj(c, ".value.oldPqOpening");
            _cArr(c, ".value.newKeyIds", 4);
            _cU(c, ".value.mask", 8);
            _cPqSigs(c, ".value.proofs");
        } else if (k == keccak256("codec.pqProofs")) {
            V3.checkPqProofs(c.e, _ep(p), R.readUint(c.e, ".pre.mask", 8));
            _ck(c, p, "proofs");
            _cPqSigs(c, ".value.proofs");
        } else if (k == keccak256("codec.birthCurveProofs")) {
            V3.checkCurveProofs(c.e, _ep(p), R.readUint(c.e, ".pre.n", 8));
            _ck(c, p, "proofs");
            _cCurveProofs(c, ".value.proofs");
        } else if (k == keccak256("codec.birthSegment")) {
            V3.checkBirthSegment(c.e, _ep(p));
            _cBirthSegment(c, p);
        } else if (k == keccak256("codec.entryPrefix")) {
            V3.checkEntryPrefix(c.e, _ep(p), R.readUint(c.e, ".pre.offset", 32), R.readUint(c.e, _ep(".end"), 32));
            _ck(c, p, "c,birthLen,birth,accountDataOffset");
            _cK(c, ".value.c", 32);
            _cU(c, ".value.birthLen", 16);
            if (!_cNull(c, ".value.birth")) _cBirthSegment(c, ".value.birth");
            _cU(c, ".value.accountDataOffset", 32);
        } else if (k == keccak256("codec.certificate")) {
            V3.checkCertificate(c.e, _ep(p));
            _cCertificate(c, p);
        } else if (k == keccak256("codec.userOpSplit")) {
            V3.checkUserOpSplit(c.e, _ep(p), R.readUint(c.e, _ep(".end"), 32));
            _ck(c, p, "prefixLength,suffixLength");
            _cU(c, ".value.prefixLength", 32);
            _cU(c, ".value.suffixLength", 32);
        } else {
            _ck(c, p, "pqEpoch,keyIds,pqRoot");
            _cU(c, ".value.pqEpoch", 32);
            _cArr(c, ".value.keyIds", 4);
            _cK(c, ".value.pqRoot", 32);
        }
    }

    // ----------------------------------------------------- codec: operation

    function _computeOperation(string memory v, bytes memory cd) internal returns (Outcome memory o) {
        R.requireKeys(v, ".pre", "form,modePq");
        uint256 form = R.readEnum(v, ".pre.form", "calldata,wrapperSignature,userOpSignature");
        bool modePq = R.readBool(v, ".pre.modePq");
        if (form != 0) {
            require(!modePq, "inconsistent vector: modePq true on a wrapper or userOp signature");
            // wrapperSignature: the ERC-1271 format (exact); userOpSignature: the ERC-4337 format, prefix plus an
            // optional BirthSegment ending exactly at the end (interface 12.8).
            (bool okW, bytes memory retW) = form == 1
                ? h.call(abi.encodeCall(ILibHarness.parseEmbeddedSig, (cd)))
                : _ext().call(abi.encodeCall(ILibHarnessExt.parseEmbeddedUserOpSig, (cd)));
            if (okW) {
                o.json = '{"status":"ok","error":null,"selector":null}';
            } else if (_isError(retW, "BadEncoding()")) {
                o.json = '{"status":"error","error":"BadEncoding","selector":null}';
            } else {
                o.anomaly = string.concat("unexpected revert ", R.hexBytes(retW));
            }
            return o;
        }
        require(cd.length >= 4, "inconsistent vector: calldata shorter than a selector");
        bytes4 sel = bytes4(cd);
        require(!modePq || sel == SEL_PQ_CERT, "inconsistent vector: modePq true on a selector other than SEL_PQ_CERT");
        (bool ok, bytes memory ret) = h.call(abi.encodePacked(modePq ? HTAG_OP_MODE_PQ : HTAG_OP, cd));
        if (ok) {
            OpOut memory x = abi.decode(ret, (OpOut));
            if (x.end != cd.length) o.anomaly = "op output end differs from the calldata length";
            sel = x.selector;
        } else if (!_isError(ret, "BadEncoding()")) {
            o.anomaly = string.concat("unexpected revert ", R.hexBytes(ret));
            return o;
        }
        // On a BadEncoding the selector is the one of the input: the harness returns none.
        (string memory name, bool known) = _selectorName(sel);
        if (!known) {
            o.anomaly = string.concat("selector without a name ", R.hexBytes(abi.encodePacked(sel)));
            return o;
        }
        o.json = ok
            ? string.concat('{"status":"ok","error":null,"selector":"', name, '"}')
            : string.concat('{"status":"error","error":"BadEncoding","selector":"', name, '"}');
    }

    function _compareOperation(Cmp memory c) internal {
        _ck(c, "", "status,error,selector");
        _cEnum(c, ".status", "ok,error");
        if (!_cNull(c, ".error")) _cEnum(c, ".error", "BadEncoding");
        if (!_cNull(c, ".selector")) _cEnum(c, ".selector", SELECTOR_NAMES);
    }

    function _selectorName(bytes4 s) internal pure returns (string memory, bool) {
        bytes4[11] memory sels = [
            SEL_SPEND,
            SEL_UPDATE_SPEND,
            SEL_CONFIG,
            SEL_PQ_CERT,
            SEL_MIGRA,
            SEL_PQ_SPEND,
            SEL_PQ_MODULE,
            SEL_PUBLISH,
            SEL_INIT,
            SEL_EXEC4337,
            SEL_UPGRADE
        ];
        string[] memory names = R.splitCsv(SELECTOR_NAMES);
        for (uint256 i; i < sels.length; ++i) {
            if (sels[i] == s) return (names[i], true);
        }
        return ("", false);
    }

    // -------------------------------------------------------------- commit

    function _computeCommit(bytes32 k, string memory v) internal returns (Outcome memory o) {
        bytes memory call;
        uint256 t; // result type: 0 bytes32, 1 address, 2 uint256
        if (k == keccak256("commit.slotHash")) {
            R.requireKeys(v, ".pre", "kind,key");
            call = abi.encodeCall(
                ILibHarness.slotHash, (uint8(R.readUint(v, ".pre.kind", 8)), R.readBytes(v, ".pre.key"))
            );
        } else if (k == keccak256("commit.keyId")) {
            R.requireKeys(v, ".pre", "pk");
            call = abi.encodeCall(ILibHarness.keyId, (R.readBytes32(v, ".pre.pk")));
        } else if (k == keccak256("commit.pqRoot")) {
            R.requireKeys(v, ".pre", "pqEpoch,keyIds");
            call = abi.encodeCall(
                ILibHarness.pqRoot, (uint32(R.readUint(v, ".pre.pqEpoch", 32)), _arr4(v, ".pre.keyIds", 4))
            );
        } else if (k == keccak256("commit.x")) {
            R.requireKeys(v, ".pre", "pqRoot,salt");
            call = abi.encodeCall(ILibHarness.commitX, (R.readBytes32(v, ".pre.pqRoot"), R.readBytes32(v, ".pre.salt")));
        } else if (k == keccak256("commit.c")) {
            R.requireKeys(v, ".pre", "n,slotHashes,x");
            uint256 n = R.readUint(v, ".pre.n", 8);
            require(n == 3 || n == 4, "commit.c: n outside {3,4} cannot be passed to the harness");
            call = abi.encodeCall(
                ILibHarness.commitC, (uint8(n), _arr4(v, ".pre.slotHashes", n), R.readBytes32(v, ".pre.x"))
            );
        } else if (k == keccak256("commit.create2Address")) {
            R.requireKeys(v, ".pre", "salt,initHash");
            call = abi.encodeCall(
                ILibHarness.create2Address, (R.readBytes32(v, ".pre.salt"), R.readBytes32(v, ".pre.initHash"))
            );
            t = 1;
        } else if (k == keccak256("commit.withCommitment")) {
            R.requireKeys(v, ".pre", "st,c");
            call =
                abi.encodeCall(ILibHarness.withCommitment, (R.readUint(v, ".pre.st", 256), R.readBytes32(v, ".pre.c")));
            t = 2;
        } else if (k == keccak256("commit.initHash")) {
            return _computeInitHash(v);
        } else {
            return _computeCheckCommitment(v);
        }
        (bool ok, bytes memory ret) = h.call(call);
        if (!ok) {
            o.anomaly = string.concat("unexpected revert ", R.hexBytes(ret));
            return o;
        }
        string memory value;
        if (t == 0) value = _j32(abi.decode(ret, (bytes32)));
        else if (t == 1) value = _ja(abi.decode(ret, (address)));
        else value = _ju(abi.decode(ret, (uint256)));
        o.json = string.concat('{"value":', value, "}");
    }

    function _computeInitHash(string memory v) internal view returns (Outcome memory o) {
        R.requireKeys(v, ".pre", "impl");
        address impl = R.readAddress(v, ".pre.impl");
        bytes32 hash = ILibHarness(h).initHash(impl);
        bytes memory code = ILibHarness(h).cloneInitCode(impl);
        o.json = string.concat('{"value":', _j32(hash), ',"initCode":', _jb(code), "}");
    }

    function _computeCheckCommitment(string memory v) internal returns (Outcome memory o) {
        R.requireKeys(v, ".pre", "st,c,account,initHash");
        address account = _placeHarness(R.readAddress(v, ".pre.account"));
        (bool ok, bytes memory ret) = account.call(
            abi.encodeCall(
                ILibHarness.checkCommitment,
                (R.readUint(v, ".pre.st", 256), R.readBytes32(v, ".pre.c"), R.readBytes32(v, ".pre.initHash"))
            )
        );
        if (ok) {
            o.json = '{"value":true}';
        } else if (_isError(ret, "BadConfig()")) {
            o.json = '{"value":false}';
        } else {
            o.anomaly = string.concat("unexpected revert ", R.hexBytes(ret));
        }
    }

    function _compareCommit(bytes32 k, Cmp memory c) internal {
        if (k == keccak256("commit.initHash")) {
            _ck(c, "", "value,initCode");
            _cK(c, ".value", 32);
            _cB(c, ".initCode");
            return;
        }
        _ck(c, "", "value");
        if (k == keccak256("commit.create2Address")) _cK(c, ".value", 20);
        else if (k == keccak256("commit.checkCommitment")) _cBool(c, ".value");
        else if (k == keccak256("commit.withCommitment")) _cU(c, ".value", 256);
        else _cK(c, ".value", 32);
    }

    // --------------------------------------------------------------- state

    function _computeState(bytes32 k, string memory v) internal view returns (Outcome memory o) {
        ILibHarness x = ILibHarness(h);
        if (k == keccak256("state.decode")) {
            R.requireKeys(v, ".pre", "st");
            StateOut memory s = x.decodeState(R.readUint(v, ".pre.st", 256));
            o.json = string.concat(
                '{"nonce":',
                _ju(s.nonce),
                ',"updateNonce":',
                _ju(s.updateNonce),
                ',"modePq":',
                _jBool(s.modePq),
                ',"lock":',
                _jBool(s.lock),
                ',"rotated":',
                _jBool(s.rotated)
            );
            o.json = string.concat(
                o.json,
                ',"upgraded":',
                _jBool(s.upgraded),
                ',"anchored":',
                _jBool(s.anchored),
                ',"reserved":',
                _ju(s.reserved),
                ',"commitmentHigh":',
                _ju(s.commitmentHigh),
                "}"
            );
        } else if (k == keccak256("state.packModule")) {
            R.requireKeys(v, ".pre", "module,moduleEpoch");
            uint256 w = x.packModule(R.readAddress(v, ".pre.module"), uint32(R.readUint(v, ".pre.moduleEpoch", 32)));
            o.json = string.concat('{"value":', _ju(w), "}");
        } else {
            R.requireKeys(v, ".pre", "word");
            (address m, uint32 e) = x.unpackModule(R.readUint(v, ".pre.word", 256));
            o.json = string.concat('{"module":', _ja(m), ',"moduleEpoch":', _ju(e), "}");
        }
    }

    function _compareState(bytes32 k, Cmp memory c) internal {
        if (k == keccak256("state.decode")) {
            _ck(c, "", "nonce,updateNonce,modePq,lock,rotated,upgraded,anchored,reserved,commitmentHigh");
            _cU(c, ".nonce", 40);
            _cU(c, ".updateNonce", 16);
            _cBool(c, ".modePq");
            _cBool(c, ".lock");
            _cBool(c, ".rotated");
            _cBool(c, ".upgraded");
            _cBool(c, ".anchored");
            _cU(c, ".reserved", 8);
            _cU(c, ".commitmentHigh", 192);
        } else if (k == keccak256("state.packModule")) {
            _ck(c, "", "value");
            _cU(c, ".value", 256);
        } else {
            _ck(c, "", "module,moduleEpoch");
            _cK(c, ".module", 20);
            _cU(c, ".moduleEpoch", 32);
        }
    }

    // -------------------------------------------------------------- digest

    function _computeDigest(bytes32 k, string memory v) internal returns (Outcome memory o) {
        if (k == keccak256("digest.call")) {
            R.requireKeys(v, ".pre", "to,value,minCallGas,data");
            ECall memory call = ECall(
                R.readAddress(v, ".pre.to"),
                R.readUint(v, ".pre.value", 256),
                uint32(R.readUint(v, ".pre.minCallGas", 32)),
                R.readBytes(v, ".pre.data")
            );
            bytes32 d = GlauxRef.checkedCallHash(ILibHarnessPure(ph), call);
            o.json = string.concat('{"value":', _j32(d), "}");
            return o;
        }
        if (k == keccak256("digest.calls")) return _computeCalls(v);
        if (k == keccak256("digest.clientDataJson")) {
            R.requireKeys(v, ".pre", "digest,fields");
            bytes memory j =
                ILibHarnessPure(ph).clientDataJSON(R.readBytes32(v, ".pre.digest"), R.readBytes(v, ".pre.fields"));
            o.json = string.concat('{"value":', _jb(j), "}");
            return o;
        }
        if (k == keccak256("digest.webauthnMessage")) {
            R.requireKeys(v, ".pre", "authenticatorData,clientDataJson");
            bytes32 d = ILibHarnessPure(ph)
                .webauthnMessageRaw(R.readBytes(v, ".pre.authenticatorData"), R.readBytes(v, ".pre.clientDataJson"));
            o.json = string.concat('{"value":', _j32(d), "}");
            return o;
        }
        if (k == keccak256("digest.userOpHash")) return _computeUserOpHash(v);
        if (k == keccak256("digest.birth")) return _computeBirth(v);
        if (k == keccak256("digest.authorize")) {
            R.requireKeys(v, ".pre", "account,digest");
            ILibHarness a = ILibHarness(_placeHarness(R.readAddress(v, ".pre.account")));
            o.json = string.concat(
                '{"domainSeparator":',
                _j32(a.domainSeparator()),
                ',"value":',
                _j32(a.eip712TypedDigest(R.readBytes32(v, ".pre.digest"))),
                "}"
            );
            return o;
        }
        return _computeFamily(k, v);
    }

    /// @dev `digest.calls`: the hash of a list, from the library through the `callsHash` raw tag on the encoded list,
    /// and through the composition of `callHash` (section 7 formula); the two must agree.
    /// @dev digest.birth (interface 12.8): LibHarnessExt placed at the account; birthDigest, and wrap(structHash) with
    /// the struct hash of spec 5.7 computed here must equal it.
    function _computeBirth(string memory v) internal returns (Outcome memory o) {
        R.requireKeys(v, ".pre", "account,c,index,subject");
        address account = _placeExt(R.readAddress(v, ".pre.account"));
        bytes32 c = R.readBytes32(v, ".pre.c");
        uint8 index = uint8(R.readUint(v, ".pre.index", 8));
        bytes32 subject = R.readBytes32(v, ".pre.subject");
        bytes32 sh = keccak256(abi.encode(BIRTH_TH, c, index, subject));
        (bool ok, bytes memory ret) = account.call(abi.encodeCall(ILibHarnessExt.birthDigest, (c, index, subject)));
        if (!ok) {
            o.anomaly = string.concat("unexpected revert ", R.hexBytes(ret));
            return o;
        }
        bytes32 value = abi.decode(ret, (bytes32));
        if (ILibHarnessExt(account).wrap(sh) != value) o.anomaly = "wrap(structHash) differs from the birth digest";
        o.json = string.concat('{"structHash":', _j32(sh), ',"value":', _j32(value), "}");
    }

    function _computeCalls(string memory v) internal returns (Outcome memory o) {
        R.requireKeys(v, ".pre", "calls");
        uint256 n = R.objectArrayLength(v, ".pre.calls");
        ECall[] memory cs = new ECall[](n);
        bytes memory hashes;
        for (uint256 i; i < n; ++i) {
            string memory p = R.index(".pre.calls", i);
            R.requireKeys(v, p, "to,value,minCallGas,data");
            cs[i] = ECall(
                R.readAddress(v, R.child(p, "to")),
                R.readUint(v, R.child(p, "value"), 256),
                uint32(R.readUint(v, R.child(p, "minCallGas"), 32)),
                R.readBytes(v, R.child(p, "data"))
            );
            hashes = bytes.concat(hashes, GlauxRef.checkedCallHash(ILibHarnessPure(ph), cs[i]));
        }
        bytes memory element = GlauxEncoder.calls(cs);
        (bool ok, bytes memory ret) = h.call(abi.encodePacked(HTAG_CALLS_HASH, uint32(0), element));
        if (!ok) {
            o.anomaly = string.concat("callsHash tag reverted ", R.hexBytes(ret));
            return o;
        }
        HashOut memory x = abi.decode(ret, (HashOut));
        if (x.end != element.length) o.anomaly = "callsHash tag did not consume the encoded list";
        if (x.hash != keccak256(hashes)) o.anomaly = "callsHash tag differs from the composition of callHash";
        o.json = string.concat('{"value":', _j32(x.hash), "}");
    }

    function _computeUserOpHash(string memory v) internal returns (Outcome memory o) {
        R.requireKeys(v, ".pre", "userOp,chainId");
        R.requireKeys(
            v,
            ".pre.userOp",
            "sender,nonce,initCode,callData,accountGasLimits,preVerificationGas,gasFees,paymasterAndData,signature"
        );
        PackedUserOperation memory u;
        u.sender = R.readAddress(v, ".pre.userOp.sender");
        u.nonce = R.readUint(v, ".pre.userOp.nonce", 256);
        u.initCode = R.readBytes(v, ".pre.userOp.initCode");
        u.callData = R.readBytes(v, ".pre.userOp.callData");
        u.accountGasLimits = R.readBytes32(v, ".pre.userOp.accountGasLimits");
        u.preVerificationGas = R.readUint(v, ".pre.userOp.preVerificationGas", 256);
        u.gasFees = R.readBytes32(v, ".pre.userOp.gasFees");
        u.paymasterAndData = R.readBytes(v, ".pre.userOp.paymasterAndData");
        u.signature = R.readBytes(v, ".pre.userOp.signature");
        if (!_setChainId(R.readUint(v, ".pre.chainId", 256), o)) return o;
        o.json = string.concat('{"value":', _j32(EntryPoint(payable(ENTRYPOINT)).getUserOpHash(u)), "}");
    }

    /// @dev The families with a struct hash. The struct hash is computed here from the formula of spec section 5.7
    /// and bound to the library: `wrap(structHash)` on the harness must equal the family digest of the harness.
    function _computeFamily(bytes32 k, string memory v) internal returns (Outcome memory o) {
        bytes32 sh;
        bytes memory call;
        address account;
        if (k == keccak256("digest.spend")) {
            bool set;
            (account, sh, call, set) = _spendCall(v, o);
            if (!set) return o;
        } else if (k == keccak256("digest.userOp")) {
            R.requireKeys(v, ".pre", "account,userOpHash,validUntil");
            account = _placeHarness(R.readAddress(v, ".pre.account"));
            bytes32 uh = R.readBytes32(v, ".pre.userOpHash");
            uint40 vu = uint40(R.readUint(v, ".pre.validUntil", 40));
            sh = keccak256(abi.encode(USEROP_TYPEHASH, uh, vu));
            call = abi.encodeCall(ILibHarness.userOpDigest, (uh, vu));
        } else if (k == keccak256("digest.message")) {
            bool set;
            (account, sh, call, set) = _messageCall(v, o);
            if (!set) return o;
        } else if (k == keccak256("digest.config")) {
            (account, sh, call) = _configCall(v);
        } else if (k == keccak256("digest.pqCert")) {
            R.requireKeys(v, ".pre", "account,oldPqRoot,newPqRoot");
            account = _placeHarness(R.readAddress(v, ".pre.account"));
            bytes32 a = R.readBytes32(v, ".pre.oldPqRoot");
            bytes32 b = R.readBytes32(v, ".pre.newPqRoot");
            sh = keccak256(abi.encode(PQCERT_TYPEHASH, a, b));
            call = abi.encodeCall(ILibHarness.pqCertDigest, (a, b));
        } else if (k == keccak256("digest.migra")) {
            (account, sh, call) = _migraCall(v);
        } else if (k == keccak256("digest.pqModule")) {
            (account, sh, call) = _pqModuleCall(v);
        } else if (k == keccak256("digest.pqSpend")) {
            bool set;
            (account, sh, call, set) = _pqSpendCall(v, o);
            if (!set) return o;
        } else {
            revert("digest op not covered");
        }
        (bool ok, bytes memory ret) = account.call(call);
        if (!ok) {
            o.anomaly = string.concat("unexpected revert ", R.hexBytes(ret));
            return o;
        }
        bytes32 value = abi.decode(ret, (bytes32));
        if (ILibHarness(account).wrap(sh) != value) o.anomaly = "wrap(structHash) differs from the family digest";
        o.json = string.concat('{"structHash":', _j32(sh), ',"value":', _j32(value), "}");
    }

    function _spendCall(string memory v, Outcome memory o)
        internal
        returns (address account, bytes32 sh, bytes memory call, bool set)
    {
        R.requireKeys(v, ".pre", "account,chainId,nonce,validUntil,callsHash");
        account = _placeHarness(R.readAddress(v, ".pre.account"));
        uint256 chainId = R.readUint(v, ".pre.chainId", 256);
        uint64 nonce = uint64(R.readUint(v, ".pre.nonce", 64));
        uint40 vu = uint40(R.readUint(v, ".pre.validUntil", 40));
        bytes32 ch = R.readBytes32(v, ".pre.callsHash");
        set = _setChainId(chainId, o);
        sh = keccak256(abi.encode(SPEND_TYPEHASH, chainId, nonce, vu, ch));
        call = abi.encodeCall(ILibHarness.spendDigest, (nonce, vu, ch));
    }

    function _messageCall(string memory v, Outcome memory o)
        internal
        returns (address account, bytes32 sh, bytes memory call, bool set)
    {
        R.requireKeys(v, ".pre", "account,chainId,hash,validUntil");
        account = _placeHarness(R.readAddress(v, ".pre.account"));
        uint256 chainId = R.readUint(v, ".pre.chainId", 256);
        bytes32 hash = R.readBytes32(v, ".pre.hash");
        uint40 vu = uint40(R.readUint(v, ".pre.validUntil", 40));
        set = _setChainId(chainId, o);
        sh = keccak256(abi.encode(MESSAGE_TYPEHASH, chainId, hash, vu));
        call = abi.encodeCall(ILibHarness.messageDigest, (hash, vu));
    }

    function _configCall(string memory v) internal returns (address account, bytes32 sh, bytes memory call) {
        R.requireKeys(v, ".pre", "account,updateNonce,op,index,subject,newSalt");
        account = _placeHarness(R.readAddress(v, ".pre.account"));
        uint16 un = uint16(R.readUint(v, ".pre.updateNonce", 16));
        uint8 op = uint8(R.readUint(v, ".pre.op", 8));
        uint8 ix = uint8(R.readUint(v, ".pre.index", 8));
        bytes32 subject = R.readBytes32(v, ".pre.subject");
        bytes32 salt = R.readBytes32(v, ".pre.newSalt");
        sh = keccak256(abi.encode(CONFIG_TYPEHASH, un, op, ix, subject, salt));
        call = abi.encodeCall(ILibHarness.configDigest, (un, op, ix, subject, salt));
    }

    function _migraCall(string memory v) internal returns (address account, bytes32 sh, bytes memory call) {
        R.requireKeys(v, ".pre", "account,pqRoot,module,moduleCodeHash,initPolicyHash");
        account = _placeHarness(R.readAddress(v, ".pre.account"));
        bytes32 root = R.readBytes32(v, ".pre.pqRoot");
        address m = R.readAddress(v, ".pre.module");
        bytes32 mh = R.readBytes32(v, ".pre.moduleCodeHash");
        bytes32 ph_ = R.readBytes32(v, ".pre.initPolicyHash");
        sh = keccak256(abi.encode(MIGRA_TYPEHASH, root, m, mh, ph_));
        call = abi.encodeCall(ILibHarness.migraDigest, (root, m, mh, ph_));
    }

    function _pqModuleCall(string memory v) internal returns (address account, bytes32 sh, bytes memory call) {
        R.requireKeys(v, ".pre", "account,pqRoot,moduleEpoch,module,moduleCodeHash,initPolicyHash");
        account = _placeHarness(R.readAddress(v, ".pre.account"));
        bytes32 root = R.readBytes32(v, ".pre.pqRoot");
        uint32 e = uint32(R.readUint(v, ".pre.moduleEpoch", 32));
        address m = R.readAddress(v, ".pre.module");
        bytes32 mh = R.readBytes32(v, ".pre.moduleCodeHash");
        bytes32 ph_ = R.readBytes32(v, ".pre.initPolicyHash");
        sh = keccak256(abi.encode(PQMODULE_TYPEHASH, root, e, m, mh, ph_));
        call = abi.encodeCall(ILibHarness.pqModuleDigest, (root, e, m, mh, ph_));
    }

    function _pqSpendCall(string memory v, Outcome memory o)
        internal
        returns (address account, bytes32 sh, bytes memory call, bool set)
    {
        R.requireKeys(v, ".pre", "account,pqRoot,chainId,nonce,validUntil,callsHash");
        account = _placeHarness(R.readAddress(v, ".pre.account"));
        bytes32 root = R.readBytes32(v, ".pre.pqRoot");
        uint256 chainId = R.readUint(v, ".pre.chainId", 256);
        uint64 nonce = uint64(R.readUint(v, ".pre.nonce", 64));
        uint40 vu = uint40(R.readUint(v, ".pre.validUntil", 40));
        bytes32 ch = R.readBytes32(v, ".pre.callsHash");
        set = _setChainId(chainId, o);
        sh = keccak256(abi.encode(PQSPEND_TYPEHASH, root, chainId, nonce, vu, ch));
        call = abi.encodeCall(ILibHarnessPq.pqSpendDigest, (root, nonce, vu, ch));
    }

    function _compareDigest(bytes32 k, Cmp memory c) internal {
        if (k == keccak256("digest.authorize")) {
            _ck(c, "", "domainSeparator,value");
            _cK(c, ".domainSeparator", 32);
            _cK(c, ".value", 32);
            return;
        }
        if (k == keccak256("digest.clientDataJson")) {
            _ck(c, "", "value");
            _cB(c, ".value");
            return;
        }
        if (
            k == keccak256("digest.call") || k == keccak256("digest.calls") || k == keccak256("digest.webauthnMessage")
                || k == keccak256("digest.userOpHash")
        ) {
            _ck(c, "", "value");
            _cK(c, ".value", 32);
            return;
        }
        _ck(c, "", "structHash,value");
        _cK(c, ".structHash", 32);
        _cK(c, ".value", 32);
        // Section 11.4: wrap(expected.structHash) = expected.value on the harness placed at the account.
        address account = R.readAddress(c.e, ".pre.account");
        bytes32 es = R.readBytes32(c.e, ".expected.structHash");
        bytes32 ev = R.readBytes32(c.e, ".expected.value");
        bytes32 w = ILibHarness(account).wrap(es);
        if (w != ev) {
            _diff(c, ".structHash", string.concat("wrap(structHash)=", R.hexBytes(abi.encodePacked(w))), "value");
        }
    }

    /// @dev Sets the chain id; a value forge cannot set (2^64 or more) makes the vector unrunnable.
    function _setChainId(uint256 chainId, Outcome memory o) internal returns (bool) {
        if (chainId >= 2 ** 64) {
            o.unrunnable = true;
            o.anomaly = string.concat("chainId ", R.hexUint(chainId), " is 2^64 or more: vm.chainId cannot set it");
            return false;
        }
        vm.chainId(chainId);
        return true;
    }

    /// @dev Places the harness code at `account` (the digests and the commitment check use `address(this)`).
    function _placeHarness(address account) internal returns (address) {
        // The collision check below needs xh deployed, never still address(0).
        _ext();
        require(
            !reserved[account] && account != address(reader) && account != address(this) && account != h
                && account != ph && account != xh && account != address(vm) && account != ENTRYPOINT
                && account != CONSOLE && account != CREATE2_FACTORY,
            "vector account collides with a test address"
        );
        vm.etch(account, h.code);
        return account;
    }

    /// @dev Places the LibHarnessExt code at `account` (the birth digest uses `address(this)`).
    function _placeExt(address account) internal returns (address) {
        address ext = _ext();
        _placeHarness(account);
        vm.etch(account, ext.code);
        return account;
    }

    // ------------------------------------------------- shared value objects

    function _jOpening(CurveOpeningOut memory x) internal view returns (string memory s) {
        s = string.concat(
            '{"n":', _ju(x.n), ',"i0":', _ju(x.i0), ',"i1":', _ju(x.i1), ',"kind0":', _ju(x.kind0), ',"key0":'
        );
        s = string.concat(s, _jb(x.key0), ',"kind1":', _ju(x.kind1), ',"key1":', _jb(x.key1), ',"slotHashes":');
        s = string.concat(s, _jArr(x.slotHashes, x.n), ',"x":', _j32(x.x), ',"c":', _j32(x.c), "}");
    }

    function _jSig(CurveSigOut memory x) internal view returns (string memory) {
        return string.concat(
            '{"kind":',
            _ju(x.kind),
            ',"word0":',
            _j32(x.r),
            ',"word1":',
            _j32(x.s),
            ',"authenticatorData":',
            _jb(x.authenticatorData),
            ',"clientDataFields":',
            _jb(x.fields),
            "}"
        );
    }

    function _jCalls(CallOut[] memory cs) internal view returns (string memory s) {
        s = "[";
        for (uint256 i; i < cs.length; ++i) {
            s = string.concat(
                s,
                i == 0 ? "" : ",",
                '{"to":',
                _ja(cs[i].to),
                ',"value":',
                _ju(cs[i].value),
                ',"minCallGas":',
                _ju(cs[i].minCallGas),
                ',"data":',
                _jb(cs[i].data),
                "}"
            );
        }
        s = string.concat(s, "]");
    }

    /// @dev The schema's UpdateBlock: the tail is derived from the harness `op`, and the zeroed harness fields of the
    /// other ops must be zero, so a value the harness fills where the schema has none is reported, not dropped. For op 4
    /// the PqOpeningOld and the proofs come from LibHarnessExt `reserveTail` on the same input at sig1.end + 98
    /// (interface 12.5), whose newKeyIds and end must equal those of `updateBlock`.
    function _jUpdate(UpdateBlockOut memory x, bytes memory call)
        internal
        returns (string memory s, string memory anomaly)
    {
        s = string.concat('{"opening":', _jOpening(x.opening), ',"sig0":', _jSig(x.sig0), ',"sig1":', _jSig(x.sig1));
        s = string.concat(s, ',"op":', _ju(x.op), ',"index":', _ju(x.index), ',"pqRoot":', _j32(x.pqRoot));
        s = string.concat(s, ',"oldSalt":', _j32(x.oldSalt), ',"newSalt":', _j32(x.newSalt));
        s = string.concat(s, ',"newKind":', _ju(x.newKind), ',"newKey":', _jb(x.newKey), ',"possessionSig":');
        bool withKey = x.op == 1 || x.op == 2;
        bool zeroIds = x.newKeyIds[0] == 0 && x.newKeyIds[1] == 0 && x.newKeyIds[2] == 0 && x.newKeyIds[3] == 0;
        if (x.op < 1 || x.op > 5) anomaly = "updateBlock op outside 1-5 accepted";
        if (!withKey && (x.newKind != 0 || x.newKey.length != 0 || !_zeroSig(x.newSig))) {
            anomaly = "updateBlock key tail filled for an op without one";
        }
        if (x.op != 4 && !zeroIds) anomaly = "updateBlock newKeyIds filled for an op without them";
        if (x.op != 5 && (x.module != address(0) || x.moduleCodeHash != bytes32(0) || x.initPolicyHash != bytes32(0))) {
            anomaly = "updateBlock policy tail filled for an op without one";
        }
        string memory ids = x.op == 4 ? _jArr(x.newKeyIds, 4) : "[]";
        s = string.concat(s, withKey ? _jSig(x.newSig) : "null", ',"newKeyIds":', ids);
        if (x.op == 5) {
            return (
                string.concat(
                    s,
                    ',"oldPqOpening":null,"reserveProofs":[],"module":',
                    _ja(x.module),
                    ',"moduleCodeHash":',
                    _j32(x.moduleCodeHash),
                    ',"initPolicyHash":',
                    _j32(x.initPolicyHash),
                    "}"
                ),
                anomaly
            );
        }
        if (x.op != 4) return (string.concat(s, ',"oldPqOpening":null,"reserveProofs":[]}'), anomaly);
        // The raw input after the 8-byte header of the updateBlock call, re-framed for reserveTail.
        bytes memory input = _from(call, 8);
        (bool ok, bytes memory ret) = _ext().call(abi.encodePacked(HTAG_RESERVE_TAIL, uint32(x.sig1.end + 98), input));
        if (!ok) return (s, string.concat("reserveTail at the head end reverted ", R.hexBytes(ret)));
        ReserveTailOut memory t = abi.decode(ret, (ReserveTailOut));
        for (uint256 j; j < 4; ++j) {
            if (t.newKeyIds[j] != x.newKeyIds[j]) anomaly = "reserveTail newKeyIds differ from updateBlock";
        }
        if (t.end != x.end) anomaly = "reserveTail end differs from the updateBlock end";
        s = string.concat(
            s, ',"oldPqOpening":', _jPqOpening(t.oldOpening), ',"reserveProofs":', _jPqSigs(t.proofs), "}"
        );
    }

    function _zeroSig(CurveSigOut memory x) internal pure returns (bool) {
        return
            x.kind == 0 && x.authenticatorData.length == 0 && x.fields.length == 0 && x.r == 0 && x.s == 0 && x.end == 0;
    }

    function _jHashOpening(HashOpeningOut memory x) internal pure returns (string memory s) {
        s = string.concat('{"n":', _ju(x.n), ',"slotHashes":', _jArr(x.slotHashes, x.n), ',"pqEpoch":', _ju(x.pqEpoch));
        s = string.concat(s, ',"keyIds":', _jArr(x.keyIds, 4), ',"salt":', _j32(x.salt), ',"pqRoot":', _j32(x.pqRoot));
        s = string.concat(s, ',"x":', _j32(x.x), ',"c":', _j32(x.c), "}");
    }

    function _jPqOpening(PqOpeningOut memory x) internal pure returns (string memory) {
        return string.concat(
            '{"pqEpoch":', _ju(x.pqEpoch), ',"keyIds":', _jArr(x.keyIds, 4), ',"pqRoot":', _j32(x.pqRoot), "}"
        );
    }

    function _jPqSigs(PqSigOut[] memory xs) internal pure returns (string memory s) {
        s = "[";
        for (uint256 i; i < xs.length; ++i) {
            s = string.concat(s, i == 0 ? "" : ",", _jPqSig(xs[i]));
        }
        s = string.concat(s, "]");
    }

    function _jCurveProofs(BirthCurveProofOut[] memory xs) internal view returns (string memory s) {
        s = "[";
        for (uint256 i; i < xs.length; ++i) {
            s = string.concat(s, i == 0 ? "" : ",", '{"kind":', _ju(xs[i].kind), ',"key":', _jb(xs[i].key));
            s = string.concat(s, ',"slotHash":', _j32(xs[i].slotHash), ',"sig":', _jSig(xs[i].sig), "}");
        }
        s = string.concat(s, "]");
    }

    function _jBirthSegment(BirthSegmentOut memory x) internal view returns (string memory s) {
        s = string.concat('{"opening":', _jHashOpening(x.opening), ',"curveProofs":', _jCurveProofs(x.curveProofs));
        s = string.concat(s, ',"pqMask":', _ju(x.pqMask), ',"pqProofs":', _jPqSigs(x.pqProofs));
        if (x.opening.n != 0) return string.concat(s, "}");
        s = string.concat(s, ',"initialModule":', _ja(x.initialModule));
        s = string.concat(s, ',"initialModuleCodeHash":', _j32(x.initialModuleCodeHash));
        s = string.concat(s, ',"initPolicyHash":', _j32(x.initPolicyHash), "}");
    }

    function _jPqSig(PqSigOut memory x) internal pure returns (string memory) {
        return
            string.concat('{"index":', _ju(x.index), ',"pk":', _j32(x.pk), ',"sigKeccak":', _j32(keccak256(x.sig)), "}");
    }

    // ------------------------------------------------------ JSON writing

    function _q(string memory s) internal pure returns (string memory) {
        return string.concat('"', s, '"');
    }

    function _ju(uint256 v) internal pure returns (string memory) {
        return _q(R.hexUint(v));
    }

    function _j32(bytes32 v) internal pure returns (string memory) {
        return _q(R.hexBytes(abi.encodePacked(v)));
    }

    function _ja(address a) internal pure returns (string memory) {
        return _q(R.hexBytes(abi.encodePacked(a)));
    }

    function _jBool(bool b) internal pure returns (string memory) {
        return b ? "true" : "false";
    }

    /// @dev A `bytes` value; in write mode one longer than 256 bytes is `{"sha256", "length"}`.
    function _jb(bytes memory b) internal view returns (string memory) {
        if (hashLong && b.length > INLINE_BYTES_MAX) {
            return
                string.concat(
                    '{"sha256":', _q(R.hexBytes(abi.encodePacked(sha256(b)))), ',"length":', _ju(b.length), "}"
                );
        }
        return _q(R.hexBytes(b));
    }

    /// @dev The first `n` words of `a` as a JSON array (n is at most 4).
    function _jArr(bytes32[4] memory a, uint256 n) internal pure returns (string memory s) {
        s = "[";
        for (uint256 i; i < n && i < 4; ++i) {
            s = string.concat(s, i == 0 ? "" : ",", _j32(a[i]));
        }
        s = string.concat(s, "]");
    }

    // ---------------------------------------------------------- comparing

    function _ep(string memory p) internal pure returns (string memory) {
        return string.concat(".expected", p);
    }

    function _ck(Cmp memory c, string memory p, string memory csv) internal pure {
        R.requireKeys(c.e, _ep(p), csv);
        R.requireKeys(c.r, p, csv);
    }

    function _cU(Cmp memory c, string memory p, uint256 bits) internal {
        uint256 a = R.readUint(c.e, _ep(p), bits);
        uint256 b = R.readUint(c.r, p, bits);
        if (a != b) _diff(c, p, R.hexUint(b), R.hexUint(a));
    }

    /// @dev A `bytesK` value (k = 20 for addresses, 32 for words).
    function _cK(Cmp memory c, string memory p, uint256 k) internal {
        bytes memory a = R.readBytesK(c.e, _ep(p), k);
        bytes memory b = R.readBytesK(c.r, p, k);
        if (keccak256(a) != keccak256(b)) _diff(c, p, R.hexBytes(b), R.hexBytes(a));
    }

    function _cB(Cmp memory c, string memory p) internal {
        _cBytes(c, p, R.readBytes(c.e, _ep(p)));
    }

    function _cBytes(Cmp memory c, string memory p, bytes memory a) internal {
        bytes memory b = R.readBytes(c.r, p);
        if (keccak256(a) != keccak256(b)) _diff(c, p, _show(b), _show(a));
    }

    function _cBool(Cmp memory c, string memory p) internal {
        bool a = R.readBool(c.e, _ep(p));
        bool b = R.readBool(c.r, p);
        if (a != b) _diff(c, p, _jBool(b), _jBool(a));
    }

    function _cEnum(Cmp memory c, string memory p, string memory csv) internal {
        uint256 a = R.readEnum(c.e, _ep(p), csv);
        uint256 b = R.readEnum(c.r, p, csv);
        if (a != b) {
            string[] memory names = R.splitCsv(csv);
            _diff(c, p, names[b], names[a]);
        }
    }

    /// @dev True when the comparison of `p` is over: both null, or exactly one null (a difference).
    function _cNull(Cmp memory c, string memory p) internal returns (bool) {
        bool a = R.isNull(c.e, _ep(p));
        bool b = R.isNull(c.r, p);
        if (a != b) _diff(c, p, b ? "null" : "a value", a ? "null" : "a value");
        return a || b;
    }

    /// @dev A `bytes32` array; `len` is the length the schema states for the expected side.
    function _cArr(Cmp memory c, string memory p, uint256 len) internal {
        bytes32[] memory a = R.readBytes32Array(c.e, _ep(p), len);
        bytes32[] memory b = R.readBytes32Array(c.r, p, type(uint256).max);
        if (a.length != b.length) {
            _diff(c, string.concat(p, ".length"), vm.toString(b.length), vm.toString(a.length));
            return;
        }
        for (uint256 i; i < a.length; ++i) {
            if (a[i] != b[i]) {
                _diff(c, R.index(p, i), R.hexBytes(abi.encodePacked(b[i])), R.hexBytes(abi.encodePacked(a[i])));
            }
        }
    }

    function _cOpening(Cmp memory c, string memory p) internal {
        _ck(c, p, "n,i0,i1,kind0,key0,kind1,key1,slotHashes,x,c");
        _cU(c, string.concat(p, ".n"), 8);
        _cU(c, string.concat(p, ".i0"), 8);
        _cU(c, string.concat(p, ".i1"), 8);
        _cKey(c, p, "0");
        _cKey(c, p, "1");
        _cArr(c, string.concat(p, ".slotHashes"), R.readUint(c.e, _ep(string.concat(p, ".n")), 8));
        _cK(c, string.concat(p, ".x"), 32);
        _cK(c, string.concat(p, ".c"), 32);
    }

    /// @dev `kind<j>` and `key<j>`; the expected key has the length its kind states (64 for kinds 1-2, 20 for 3-4).
    function _cKey(Cmp memory c, string memory p, string memory j) internal {
        string memory kp = string.concat(p, ".kind", j);
        string memory keyp = string.concat(p, ".key", j);
        _cU(c, kp, 8);
        uint256 kind = R.readUint(c.e, _ep(kp), 8);
        if (kind < 1 || kind > 4) revert BadVector("enum.value", _ep(kp));
        _cBytes(c, keyp, R.readBytesK(c.e, _ep(keyp), kind <= 2 ? 64 : 20));
    }

    function _cSig(Cmp memory c, string memory p) internal {
        _ck(c, p, "kind,word0,word1,authenticatorData,clientDataFields");
        _cU(c, string.concat(p, ".kind"), 8);
        _cK(c, string.concat(p, ".word0"), 32);
        _cK(c, string.concat(p, ".word1"), 32);
        _cB(c, string.concat(p, ".authenticatorData"));
        _cB(c, string.concat(p, ".clientDataFields"));
    }

    function _cCalls(Cmp memory c, string memory p) internal {
        uint256 a = R.objectArrayLength(c.e, _ep(p));
        uint256 b = R.objectArrayLength(c.r, p);
        if (a != b) {
            _diff(c, string.concat(p, ".length"), vm.toString(b), vm.toString(a));
            return;
        }
        for (uint256 i; i < a; ++i) {
            string memory q = R.index(p, i);
            _ck(c, q, "to,value,minCallGas,data");
            _cK(c, string.concat(q, ".to"), 20);
            _cU(c, string.concat(q, ".value"), 256);
            _cU(c, string.concat(q, ".minCallGas"), 32);
            _cB(c, string.concat(q, ".data"));
        }
    }

    function _cUpdate(Cmp memory c, string memory p) internal {
        V3.checkUpdateBlock(c.e, _ep(p));
        uint256 op = R.readUint(c.e, _ep(".value.op"), 8);
        _ck(
            c,
            p,
            op == 5
                ? "opening,sig0,sig1,op,index,pqRoot,oldSalt,newSalt,newKind,newKey,possessionSig,newKeyIds,oldPqOpening,reserveProofs,module,moduleCodeHash,initPolicyHash"
                : "opening,sig0,sig1,op,index,pqRoot,oldSalt,newSalt,newKind,newKey,possessionSig,newKeyIds,oldPqOpening,reserveProofs"
        );
        _cOpening(c, ".value.opening");
        _cSig(c, ".value.sig0");
        _cSig(c, ".value.sig1");
        _cU(c, ".value.op", 8);
        _cU(c, ".value.index", 8);
        _cK(c, ".value.pqRoot", 32);
        _cK(c, ".value.oldSalt", 32);
        _cK(c, ".value.newSalt", 32);
        _cU(c, ".value.newKind", 8);
        _cB(c, ".value.newKey");
        if (!_cNull(c, ".value.possessionSig")) _cSig(c, ".value.possessionSig");
        // Stated length: 4 entries for INIT_RESERVE, none otherwise.
        _cArr(c, ".value.newKeyIds", op == 4 ? 4 : 0);
        if (!_cNull(c, ".value.oldPqOpening")) _cPqOpeningObj(c, ".value.oldPqOpening");
        _cPqSigs(c, ".value.reserveProofs");
        if (op == 5) {
            _cK(c, ".value.module", 20);
            _cK(c, ".value.moduleCodeHash", 32);
            _cK(c, ".value.initPolicyHash", 32);
        }
    }

    function _cHashOpening(Cmp memory c, string memory p) internal {
        _ck(c, p, "n,slotHashes,pqEpoch,keyIds,salt,pqRoot,x,c");
        _cU(c, string.concat(p, ".n"), 8);
        _cArr(c, string.concat(p, ".slotHashes"), R.readUint(c.e, _ep(string.concat(p, ".n")), 8));
        _cU(c, string.concat(p, ".pqEpoch"), 32);
        _cArr(c, string.concat(p, ".keyIds"), 4);
        _cK(c, string.concat(p, ".salt"), 32);
        _cK(c, string.concat(p, ".pqRoot"), 32);
        _cK(c, string.concat(p, ".x"), 32);
        _cK(c, string.concat(p, ".c"), 32);
    }

    function _cPqOpeningObj(Cmp memory c, string memory p) internal {
        _ck(c, p, "pqEpoch,keyIds,pqRoot");
        _cU(c, string.concat(p, ".pqEpoch"), 32);
        _cArr(c, string.concat(p, ".keyIds"), 4);
        _cK(c, string.concat(p, ".pqRoot"), 32);
    }

    /// @dev An array of PqSig objects, element by element; a length difference is one difference.
    function _cPqSigs(Cmp memory c, string memory p) internal {
        uint256 a = R.objectArrayLength(c.e, _ep(p));
        uint256 b = R.objectArrayLength(c.r, p);
        if (a != b) {
            _diff(c, string.concat(p, ".length"), vm.toString(b), vm.toString(a));
            return;
        }
        for (uint256 i; i < a; ++i) {
            _cPqSig(c, R.index(p, i));
        }
    }

    function _cCurveProofs(Cmp memory c, string memory p) internal {
        uint256 a = R.objectArrayLength(c.e, _ep(p));
        uint256 b = R.objectArrayLength(c.r, p);
        if (a != b) {
            _diff(c, string.concat(p, ".length"), vm.toString(b), vm.toString(a));
            return;
        }
        for (uint256 i; i < a; ++i) {
            string memory q = R.index(p, i);
            _ck(c, q, "kind,key,slotHash,sig");
            _cU(c, string.concat(q, ".kind"), 8);
            _cB(c, string.concat(q, ".key"));
            _cK(c, string.concat(q, ".slotHash"), 32);
            _cSig(c, string.concat(q, ".sig"));
        }
    }

    function _cBirthSegment(Cmp memory c, string memory p) internal {
        uint256 n = R.readUint(c.e, _ep(string.concat(p, ".opening.n")), 8);
        _ck(
            c,
            p,
            n == 0
                ? "opening,curveProofs,pqMask,pqProofs,initialModule,initialModuleCodeHash,initPolicyHash"
                : "opening,curveProofs,pqMask,pqProofs"
        );
        _cHashOpening(c, string.concat(p, ".opening"));
        _cCurveProofs(c, string.concat(p, ".curveProofs"));
        _cU(c, string.concat(p, ".pqMask"), 8);
        _cPqSigs(c, string.concat(p, ".pqProofs"));
        if (n == 0) {
            _cK(c, string.concat(p, ".initialModule"), 20);
            _cK(c, string.concat(p, ".initialModuleCodeHash"), 32);
            _cK(c, string.concat(p, ".initPolicyHash"), 32);
        }
    }

    function _cCertificate(Cmp memory c, string memory p) internal {
        _ck(c, p, "modePq,hashOpening,pqOpening,newKeyIds,pair,newMask,proofs");
        _cBool(c, string.concat(p, ".modePq"));
        if (!_cNull(c, string.concat(p, ".hashOpening"))) _cHashOpening(c, string.concat(p, ".hashOpening"));
        if (!_cNull(c, string.concat(p, ".pqOpening"))) _cPqOpeningObj(c, string.concat(p, ".pqOpening"));
        _cArr(c, string.concat(p, ".newKeyIds"), 4);
        _ck(c, string.concat(p, ".pair"), "a,b");
        _cPqSig(c, string.concat(p, ".pair.a"));
        _cPqSig(c, string.concat(p, ".pair.b"));
        _cU(c, string.concat(p, ".newMask"), 8);
        _cPqSigs(c, string.concat(p, ".proofs"));
    }

    function _cPqSig(Cmp memory c, string memory p) internal {
        _ck(c, p, "index,pk,sigKeccak");
        _cU(c, string.concat(p, ".index"), 8);
        _cK(c, string.concat(p, ".pk"), 32);
        _cK(c, string.concat(p, ".sigKeccak"), 32);
    }

    function _diff(Cmp memory c, string memory p, string memory sol, string memory exp) internal {
        ++diffFields;
        string memory field = bytes(p).length == 0 ? "(result)" : p;
        _log(string.concat("DIFF ", c.id, " field=", field, " solidity=", sol, " expected=", exp));
    }

    function _log(string memory s) internal {
        if (logged < MAX_LOGGED) console.log(s);
        ++logged;
    }

    // ------------------------------------------------------------- helpers

    function _show(bytes memory b) internal pure returns (string memory) {
        if (b.length <= 64) return R.hexBytes(b);
        return string.concat("len=", vm.toString(b.length), " keccak=", R.hexBytes(abi.encodePacked(keccak256(b))));
    }

    /// @dev The bytes32 array at `path` (stated length `n`, at most 4), zero-padded to 4 entries.
    function _arr4(string memory v, string memory path, uint256 n) internal pure returns (bytes32[4] memory out) {
        bytes32[] memory a = R.readBytes32Array(v, path, n);
        for (uint256 i; i < a.length; ++i) {
            out[i] = a[i];
        }
    }

    function _isError(bytes memory ret, string memory sig) internal pure returns (bool) {
        return keccak256(ret) == keccak256(abi.encodeWithSignature(sig));
    }

    function _from(bytes memory b, uint256 start) internal pure returns (bytes memory out) {
        out = new bytes(b.length - start);
        for (uint256 i; i < out.length; ++i) {
            out[i] = b[start + i];
        }
    }

    function _eq(string memory a, string memory b) internal pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }

    function _startsWith(string memory s, string memory prefix) internal pure returns (bool) {
        bytes memory a = bytes(s);
        bytes memory p = bytes(prefix);
        if (a.length < p.length) return false;
        for (uint256 i; i < p.length; ++i) {
            if (a[i] != p[i]) return false;
        }
        return true;
    }

    /// @dev Byte-wise order of two strings (the MANIFEST is sorted by path).
    function _less(string memory a, string memory b) internal pure returns (bool) {
        bytes memory x = bytes(a);
        bytes memory y = bytes(b);
        uint256 n = x.length < y.length ? x.length : y.length;
        for (uint256 i; i < n; ++i) {
            if (x[i] != y[i]) return x[i] < y[i];
        }
        return x.length < y.length;
    }

    /// @dev The revert reason of a failed vector, for the log.
    function _reason(bytes memory err) internal pure returns (string memory) {
        if (err.length >= 4) {
            bytes4 s = bytes4(err);
            bytes memory body = _from(err, 4);
            if (s == BadVector.selector) {
                (string memory rule, string memory path) = abi.decode(body, (string, string));
                return string.concat("BadVector(", rule, ", ", path, ")");
            }
            if (s == bytes4(keccak256("Error(string)"))) return abi.decode(body, (string));
        }
        return R.hexBytes(err);
    }
}
